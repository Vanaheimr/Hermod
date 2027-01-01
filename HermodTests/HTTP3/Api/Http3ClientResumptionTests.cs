/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr Hermod <https://www.github.com/Vanaheimr/Hermod>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod.HTTP3;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Packets;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Ech;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Handshake;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP3.Api
{

    /// <summary>
    /// Resumption and 0-RTT with the <see cref="Http3Client"/>: a ticket taken from one client, and given
    /// to the next. All over real sockets, through a relay that shows what the client sent: that a request
    /// was early is a matter of 0-RTT packets, not of what the client says.
    /// </summary>
    [TestFixture]
    public class Http3ClientResumptionTests
    {

        #region Data

        private const string SecretName = "secret.example";

        private static readonly TimeSpan Patience = TestPatience.ForAnAnswer;

        private ServerCertificate _certificate = null!;
        private ServerResumptionCache _cache = null!;
        private List<string> _handled = null!;
        private List<string> _askedWhileEarly = null!;

        [SetUp]
        public void SetUp()
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
            var san = new SubjectAlternativeNameBuilder();
            foreach (string name in new[] { "localhost", SecretName, "public.example" })
                san.AddDnsName(name);
            request.CertificateExtensions.Add(san.Build());
            _certificate = ServerCertificate.From(request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30)));
            _cache = new ServerResumptionCache();
            _handled = [];
            _askedWhileEarly = [];
        }

        [TearDown]
        public void TearDown() => _certificate.Dispose();

        /// <summary>
        /// A server that takes early data. It is asked about a request only while the handshake is not
        /// complete, which notes down those that did come early.
        /// </summary>
        private Http3Server Server(int status = 200, bool accept = true, ServerResumptionCache? cache = null,
                                   uint maxEarlyDataSize = 0xffffffff, EchServerOptions? ech = null)
        {
            var server = new Http3Server(IPPort.Zero, () => new Http3ServerConnection(
                _certificate,
                request =>
                {
                    lock (_handled)
                    {
                        _handled.Add($"{request.Method} {request.Path}");
                        return new Http3Response { Status = _handled.Count(line => line.EndsWith("/425", StringComparison.Ordinal)) == 1 ? 425 : status, Body = request.Body };
                    }
                },
                resumptionCache: cache ?? _cache,
                maxEarlyDataSize: maxEarlyDataSize,
                acceptEarlyData: request => { lock (_handled) _askedWhileEarly.Add(request.Path); return accept; },
                ech: ech));
            server.Start();
            return server;
        }

        private Http3Client Client(IPPort port, ResumptionTicket? ticket = null, string serverName = "localhost",
                                   IReadOnlyList<EchConfig>? echConfigs = null)
            => new("127.0.0.1", port,
                   new CertificateValidationOptions { CustomTrustRoots = [_certificate.Certificate] },
                   serverName: serverName,
                   echConfigs: echConfigs ?? [],
                   resumptionTicket: ticket);

        private static Http3Request Get(string path) => Http3Request.Get("localhost", path);

        /// <summary>
        /// The ticket of a first connection.
        /// </summary>
        private async Task<ResumptionTicket> TicketAsync(IPPort port, string serverName = "localhost", IReadOnlyList<EchConfig>? echConfigs = null)
        {
            await using Http3Client client = Client(port, serverName: serverName, echConfigs: echConfigs);
            await client.ConnectAsync(Patience);
            ResumptionTicket? ticket = await client.TakeResumptionTicketAsync(Patience);
            Assert.That(ticket, Is.Not.Null);
            return ticket!;
        }

        /// <summary>
        /// A UDP relay between one client and the server, that counts the client's 0-RTT packets and can
        /// keep the client's Finished from the server.
        /// </summary>
        private sealed class Relay : IAsyncDisposable
        {
            private readonly UdpClient _toClient = new(new IPEndPoint(System.Net.IPAddress.Loopback, 0));
            private readonly UdpClient _toServer = new(new IPEndPoint(System.Net.IPAddress.Loopback, 0));
            private readonly CancellationTokenSource _stop = new();
            private readonly Task _pumps;
            private volatile IPEndPoint? _client;
            private int _zeroRttPackets;

            public IPPort Port => IPPort.Parse(((IPEndPoint) _toClient.Client.LocalEndPoint!).Port);
            public int ZeroRttPackets => Volatile.Read(ref _zeroRttPackets);

            public Relay(IPPort server, bool withholdFinished = false)
            {
                _toServer.Connect(new IPEndPoint(System.Net.IPAddress.Loopback, server.ToInt32()));
                _pumps = Task.WhenAll(
                    PumpAsync(_toClient, async result =>
                    {
                        _client = result.RemoteEndPoint;
                        if (withholdFinished && HasFinishedOrLater(result.Buffer))
                            return;
                        if ((result.Buffer[0] & 0xf0) == 0xd0) // QUIC v1, RFC 9000 §17.2: never first in a datagram with another packet
                            Interlocked.Increment(ref _zeroRttPackets);
                        await _toServer.SendAsync(result.Buffer, _stop.Token);
                    }),
                    PumpAsync(_toServer, async result => await _toClient.SendAsync(result.Buffer, _client!, _stop.Token)));
            }

            /// <summary>
            /// Whether a datagram of the client has a Handshake or a 1-RTT packet. By the packet, not by the
            /// time: the server may answer the first datagram of a ClientHello that takes several, and what
            /// follows, the early request too, has to reach it.
            /// </summary>
            private static bool HasFinishedOrLater(ReadOnlySpan<byte> datagram)
            {
                while (!datagram.IsEmpty)
                {
                    if (PacketFormat.IsShortHeader(datagram[0]))
                        return true;
                    if (!LongHeader.TryParse(datagram, out LongHeaderPrefix? header))
                        return false;
                    if (header!.Type == LongPacketType.Handshake)
                        return true;
                    datagram = datagram[header.PacketEndOffset..]; // coalesced, RFC 9000 §12.2
                }
                return false;
            }

            private async Task PumpAsync(UdpClient socket, Func<UdpReceiveResult, Task> pass)
            {
                while (!_stop.IsCancellationRequested)
                {
                    try { await pass(await socket.ReceiveAsync(_stop.Token)); }
                    catch (OperationCanceledException) { return; }
                    catch (SocketException) { } // Windows: an ICMP "port unreachable" of an end that is gone
                }
            }

            public async ValueTask DisposeAsync()
            {
                _stop.Cancel();
                await _pumps;
                _toClient.Dispose();
                _toServer.Dispose();
                _stop.Dispose();
            }
        }

        #endregion

        #region The ticket

        [Test]
        public async Task ATicket_ResumesTheNextConnection_ButSendsNothingEarlyByItself()
        {
            await using Http3Server server = Server();
            ResumptionTicket ticket = await TicketAsync(server.Port);
            await using var relay = new Relay(server.Port);

            await using Http3Client client = Client(relay.Port, ticket);
            await client.ConnectAsync(Patience);
            Http3Response response = await client.SendAsync(Get("/again")).WaitAsync(Patience);

            Assert.That(response.Status, Is.EqualTo(200));
            Assert.That(await client.QueryAsync(c => c.ResumptionAccepted), Is.True);
            Assert.That(relay.ZeroRttPackets, Is.Zero, "RFC 8470 §3: early data can be replayed, so it has to be asked for.");
            Assert.That(_askedWhileEarly, Is.Empty);
        }

        [Test]
        public async Task ATicket_IsHandedOutOnce()
        {
            // RFC 8446 §C.4: "Clients SHOULD NOT reuse a ticket for multiple connections."
            await using Http3Server server = Server();
            await using Http3Client client = Client(server.Port);
            await client.ConnectAsync(Patience);

            var taken = new List<ResumptionTicket>();
            while (taken.Count < 10 && // a ticket handed out again and again must not go on forever
                   await client.TakeResumptionTicketAsync(taken.Count == 0 ? Patience : TimeSpan.FromMilliseconds(300)) is { } ticket)
                taken.Add(ticket);

            Assert.That(taken, Is.Not.Empty.And.Unique);
            Assert.That(taken.Select(ticket => ticket.ApplicationState), Is.All.Not.Null, "RFC 9114 §7.2.4.2: with the SETTINGS.");
            Assert.That(await client.QueryAsync(c => c.NewSessionTickets.Count), Is.EqualTo(taken.Count));
        }

        [Test]
        public async Task AServerWithoutTickets_GivesNone()
        {
            await using var server = new Http3Server(_certificate, request => new Http3Response { Status = 200 }, port: IPPort.Zero);
            server.Start();
            await using Http3Client client = Client(server.Port);
            await client.ConnectAsync(Patience);

            Assert.That(await client.TakeResumptionTicketAsync(TimeSpan.FromMilliseconds(300)), Is.Null);
        }

        [TestCase("localhost",     0,       true,  TestName = "{m}(good)")]
        [TestCase("LOCALHOST",     0,       true,  TestName = "{m}(good, a name has no case)")]
        [TestCase("localhost",     3599,    true,  TestName = "{m}(good for another second)")]
        [TestCase("localhost",     3600,    false, TestName = "{m}(expired)")]
        [TestCase("other.example", 0,       false, TestName = "{m}(of another server)")]
        public void OnlyAGoodTicket_IsOffered(string issuedFor, int age, bool offered)
        {
            // RFC 8446 §4.6.1. The identity goes over the wire as it is, so it is there or it is not.
            byte[] identity = RandomNumberGenerator.GetBytes(48);
            var clock = new FakeTimeProvider();
            var ticket = new ResumptionTicket(new byte[32], identity, 0, CipherSuite.Aes128GcmSha256, issuedFor, 3600, 0, [],
                                              receivedAt: clock.GetUtcNow().AddSeconds(-age));
            using var tls = new TlsClientHandshake("localhost", [], resumptionTicket: ticket, timeProvider: clock);
            tls.Start();

            Assert.That(tls.TryGetOutgoingCrypto(out _, out byte[] clientHello), Is.True);
            Assert.That(clientHello.AsSpan().IndexOf(identity) >= 0, Is.EqualTo(offered));
        }

        [Test]
        public void ATicket_IsGoodForSevenDaysAtMost()
        {
            // RFC 8446 §4.6.1: "Clients MUST NOT cache tickets for longer than 7 days, regardless of the ticket_lifetime".
            DateTimeOffset issued = DateTimeOffset.UtcNow;
            var ticket = new ResumptionTicket(new byte[32], [1], 0, CipherSuite.Aes128GcmSha256, "localhost", uint.MaxValue, 0, [], receivedAt: issued);

            Assert.That(ticket.IsExpired(issued.AddDays(7).AddSeconds(-1)), Is.False);
            Assert.That(ticket.IsExpired(issued.AddDays(7)), Is.True);
        }

        #endregion

        #region The early request

        [Test]
        public async Task ConnectAndSend_WithATicket_SendsTheRequestIn0RttPackets()
        {
            await using Http3Server server = Server();
            ResumptionTicket ticket = await TicketAsync(server.Port);
            await using var relay = new Relay(server.Port);

            await using Http3Client client = Client(relay.Port, ticket);
            Http3Response response = await client.ConnectAndSendAsync(Get("/early"), Patience);

            Assert.That(response.Status, Is.EqualTo(200));
            Assert.That(relay.ZeroRttPackets, Is.GreaterThan(0));
            Assert.That(_askedWhileEarly, Is.EqualTo(new[] { "/early" }), "It was there before the handshake was complete.");
            Assert.That(await client.QueryAsync(c => c.EarlyDataAccepted), Is.True);

            // The connection goes on as any other.
            Assert.That((await client.SendAsync(Get("/next")).WaitAsync(Patience)).Status, Is.EqualTo(200));
            Assert.That(_handled, Is.EqualTo(new[] { "GET /early", "GET /next" }));
        }

        [Test]
        public async Task TheResponse_IsNotHeldUpByTheConfirmationOfTheHandshake()
        {
            // The server never hears of the client's Finished here, so nothing confirms the handshake.
            await using Http3Server server = Server();
            ResumptionTicket ticket = await TicketAsync(server.Port);
            await using var relay = new Relay(server.Port, withholdFinished: true);

            await using Http3Client client = Client(relay.Port, ticket);
            Http3Response response = await client.ConnectAndSendAsync(Get("/early"), Patience);

            Assert.That(response.Status, Is.EqualTo(200));
            Assert.That(await client.QueryAsync(c => c.HandshakeConfirmed), Is.False);
        }

        [Test]
        public async Task AnUnsafeRequest_WaitsForTheHandshake()
        {
            await using Http3Server server = Server();
            ResumptionTicket ticket = await TicketAsync(server.Port);

            await using Http3Client client = Client(server.Port, ticket);
            Http3Response response = await client.ConnectAndSendAsync(Http3Request.Post("localhost", "/order", [1, 2, 3], "application/octet-stream"), Patience);

            Assert.That(response.Body, Is.EqualTo(new byte[] { 1, 2, 3 }));
            Assert.That(_askedWhileEarly, Is.Empty, "RFC 8470 §4: no unsafe method in early data.");
            Assert.That(_handled, Is.EqualTo(new[] { "POST /order" }));
        }

        [TestCase(false, TestName = "{m}(no ticket)")]
        [TestCase(true,  TestName = "{m}(a ticket the server does not know)")]
        public async Task WithoutAGoodTicket_TheRequestGoesAfterTheHandshake(bool unknownTicket)
        {
            await using Http3Server server = Server();
            ResumptionTicket? ticket = unknownTicket ? await TicketAsync(server.Port) : null;
            await using Http3Server another = Server(cache: new ServerResumptionCache());

            await using Http3Client client = Client(another.Port, ticket);
            Http3Response response = await client.ConnectAndSendAsync(Get("/"), Patience);

            Assert.That(response.Status, Is.EqualTo(200));
            Assert.That(await client.QueryAsync(c => c.ResumptionAccepted || c.EarlyDataAccepted), Is.False);
            Assert.That(_askedWhileEarly, Is.Empty);
            Assert.That(_handled, Is.EqualTo(new[] { "GET /" }));
        }

        [Test]
        public async Task ATooEarly_IsRepeatedOnce_AfterTheHandshake()
        {
            // RFC 8470 §5.2: "SHOULD retry automatically, but any retries MUST NOT be sent in early data."
            await using Http3Server server = Server();
            ResumptionTicket ticket = await TicketAsync(server.Port);

            await using Http3Client client = Client(server.Port, ticket);
            Http3Response response = await client.ConnectAndSendAsync(Get("/425"), Patience);

            Assert.That(response.Status, Is.EqualTo(200));
            Assert.That(_handled, Is.EqualTo(new[] { "GET /425", "GET /425" }));
        }

        [Test]
        public async Task ATooEarly_ToARequestThatWasNot_IsTheAnswer()
        {
            await using Http3Server server = Server();
            await using Http3Client client = Client(server.Port);

            Assert.That((await client.ConnectAndSendAsync(Get("/425"), Patience)).Status, Is.EqualTo(425));
            Assert.That(_handled, Is.EqualTo(new[] { "GET /425" }));
        }

        [Test]
        public async Task ASecondTooEarly_IsTheAnswer()
        {
            await using Http3Server server = Server(status: 425);
            ResumptionTicket ticket = await TicketAsync(server.Port);

            await using Http3Client client = Client(server.Port, ticket);

            Assert.That((await client.ConnectAndSendAsync(Get("/"), Patience)).Status, Is.EqualTo(425));
            Assert.That(_handled, Is.EqualTo(new[] { "GET /", "GET /" }));
        }

        [Test]
        public async Task AfterARejectedEch_TheRequestGoesWithTheSecondConnection_AndTheTicketToo([Values("GET", "POST")] string method)
        {
            // RFC 9849 §6.1.6. The server cannot read the first attempt, so the request is handled once.
            EchServerKey stale = EchServerKey.Generate(1, "public.example");
            EchServerKey current = EchServerKey.Generate(2, "public.example");
            await using Http3Server server = Server(ech: new EchServerOptions { Keys = [current] });
            ResumptionTicket ticket = await TicketAsync(server.Port, SecretName, [current.Config]);

            await using Http3Client client = Client(server.Port, ticket, SecretName, [stale.Config]);
            Http3Request request = method == "GET" ? Http3Request.Get(SecretName, "/") : Http3Request.Post(SecretName, "/", [1], "text/plain");
            Http3Response response = await client.ConnectAndSendAsync(request, Patience);

            Assert.That(response.Status, Is.EqualTo(200));
            Assert.That(client.ConnectionAttempts, Is.EqualTo(2));
            Assert.That(await client.QueryAsync(c => c.EchStatus), Is.EqualTo(EchStatus.Accepted));
            Assert.That(await client.QueryAsync(c => c.ResumptionAccepted), Is.True);
            Assert.That(_handled, Is.EqualTo(new[] { $"{method} /" }));
        }

        #endregion

        #region Failures

        [Test]
        public async Task ConnectAndSend_SaysWhyTheHandshakeFailed()
        {
            await using Http3Server server = Server();
            await using var client = new Http3Client("127.0.0.1", server.Port, serverName: "localhost", echConfigs: []); // trusts nobody

            await Assert.ThrowsAsync<IOException>(async () => await client.ConnectAndSendAsync(Get("/"), Patience));
            Assert.That(_handled, Is.Empty);
        }

        [Test]
        public async Task ConnectAndSend_CanBeCancelled_WhileItWaitsForTheResponse()
        {
            var handling = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            await using var server = new Http3Server(_certificate, async (request, token) =>
            {
                handling.TrySetResult();
                await Task.Delay(Timeout.Infinite, token);
                return new Http3Response { Status = 200 };
            }, port: IPPort.Zero);
            server.Start();
            await using Http3Client client = Client(server.Port);
            using var cancel = new CancellationTokenSource();

            Task<Http3Response> response = client.ConnectAndSendAsync(Get("/"), Patience, cancel.Token);
            await handling.Task.WaitAsync(Patience);
            cancel.Cancel();

            Assert.That(async () => await response.WaitAsync(Patience), Throws.InstanceOf<OperationCanceledException>());
        }

        #endregion

    }

}
