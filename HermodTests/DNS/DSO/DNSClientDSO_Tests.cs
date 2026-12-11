/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.Clients;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DSO
{

    /// <summary>
    /// The client half of DNS Stateful Operations (RFC 8490) in the TCP and TLS
    /// DNS clients: a session established by a Keepalive, kept by Keepalives
    /// when nothing else is said, closed gracefully when idle, ended by a Retry
    /// Delay, and aborted for what a compliant server never sends.
    /// </summary>
    /// <remarks>
    /// Most of these talk to a server that is a script on a raw socket, which
    /// can say what a real one would not, and which sees how the client leaves:
    /// a FIN is a graceful close, a RST a forcible abort (§5.3). The rest talk
    /// to Hermod's own DNS server, the one the client is most likely to meet.
    /// </remarks>
    [TestFixture]
    public class DNSClientDSO_Tests
    {

        #region Helpers

        private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);

        /// <summary>
        /// How long establishing a session with Hermod's DNS server may take: the
        /// client's own EstablishmentTimeout. It begins with the connection, the
        /// first TLS handshake of the process among it, and that took longer than
        /// the 10 s of Wait while the other suites ran beside it (2026-12-07).
        /// </summary>
        private static readonly TimeSpan EstablishWait = TimeSpan.FromSeconds(30);

        private static readonly DomainName Name = DomainName.Parse("api.example.test.");

        /// <summary>
        /// A DNS server that is whatever the test makes of the connections it accepts.
        /// </summary>
        private sealed class ScriptedServer : IDisposable
        {

            private readonly TcpListener listener = new (System.Net.IPAddress.Loopback, 0);

            public IPPort Port { get; }

            public ScriptedServer()
            {
                listener.Start();
                Port = IPPort.Parse(((IPEndPoint) listener.LocalEndpoint).Port);
            }

            public async Task<Peer> AcceptAsync()
                => new (await listener.AcceptTcpClientAsync().WaitAsync(Wait));

            /// <summary>
            /// Whether a client is waiting to be accepted.
            /// </summary>
            public Boolean Pending
                => listener.Pending();

            public void Dispose()
                => listener.Stop();

        }

        /// <summary>
        /// The server's end of one connection.
        /// </summary>
        private sealed class Peer(TcpClient Client) : IDisposable
        {

            private readonly NetworkStream stream = Client.GetStream();

            public async Task SendAsync(Byte[] Message)
            {

                var framed = new Byte[Message.Length + 2];

                BinaryPrimitives.WriteUInt16BigEndian(framed, (UInt16) Message.Length);
                Message.CopyTo(framed, 2);

                await stream.WriteAsync(framed);
                await stream.FlushAsync();

            }

            public Task SendAsync(DSOMessage Message)
                => SendAsync(Message.ToByteArray());

            public async Task<Byte[]> ReceiveAsync()
            {

                using var timeout = new CancellationTokenSource(Wait);

                var length = new Byte[2];
                await stream.ReadExactlyAsync(length, timeout.Token);

                var message = new Byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
                await stream.ReadExactlyAsync(message, timeout.Token);

                return message;

            }

            public async Task<DSOMessage> ReceiveDSOAsync()
            {

                var bytes = await ReceiveAsync();

                Assert.That(DSOMessage.TryParse(bytes, out var message, out var failure), Is.True, failure?.ToString());

                return message!;

            }

            /// <summary>
            /// How the client left: "FIN" for a graceful close, "RST" for a
            /// forcible abort, or "more" when it sent something instead.
            /// </summary>
            public async Task<String> EndAsync()
            {

                using var timeout = new CancellationTokenSource(Wait);

                try
                {
                    return await stream.ReadAsync(new Byte[1], timeout.Token) == 0
                               ? "FIN"
                               : "more";
                }
                catch (IOException e) when (IsReset(e))
                {
                    return "RST";
                }

            }

            public void Dispose()
                => Client.Dispose();

        }

        private static Boolean IsReset(Exception? Exception)
        {

            for (var e = Exception; e is not null; e = e.InnerException)
                if (e is SocketException { SocketErrorCode: SocketError.ConnectionReset or SocketError.ConnectionAborted })
                    return true;

            return false;

        }

        private static DNSTCPClient NewClient(ScriptedServer Server)
        {

            var client = new DNSTCPClient(IPv4Address.Localhost,
                                          Port:          Server.Port,
                                          QueryTimeout:  Wait);

            // The server's keepalive interval may not be below ten seconds
            // (§6.5.2); a test cannot wait that long for every Keepalive.
            client.DSO.MinimumKeepaliveInterval = TimeSpan.FromMilliseconds(100);

            return client;

        }

        /// <summary>
        /// Let the client establish a session, the server granting the given timeouts.
        /// </summary>
        private static async Task<Peer> Establish(DNSTCPClient    Client,
                                                  ScriptedServer  Server,
                                                  TimeSpan        InactivityTimeout,
                                                  TimeSpan        KeepaliveInterval)
        {

            var establishing  = Client.EstablishDSOAsync(TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1));
            var peer          = await Server.AcceptAsync();
            var keepalive     = await peer.ReceiveDSOAsync();

            Assert.That(keepalive.Kind,        Is.EqualTo(DSOMessageKind.Request), "a Keepalive establishes the session (§5.1)");
            Assert.That(keepalive.MessageId,   Is.Not.Zero);
            Assert.That(keepalive.PrimaryTLV,  Is.TypeOf<DSOKeepaliveTLV>());

            await peer.SendAsync(DSOMessage.Response(keepalive.MessageId,
                                                     DNSResponseCodes.NoError,
                                                     new DSOKeepaliveTLV(InactivityTimeout, KeepaliveInterval)));

            var established = await establishing.WaitAsync(Wait);

            Assert.That(established.Result,      Is.EqualTo(DSOEstablishmentResults.Established));
            Assert.That(Client.DSOSessionState,  Is.EqualTo(DSOSessionStates.Established));

            return peer;

        }

        /// <summary>
        /// Answer the next query on the connection.
        /// </summary>
        private static async Task AnswerAsync(Peer Peer, UInt16? EDNSKeepaliveTimeout = null)
        {

            var query = await Peer.ReceiveAsync();

            Assert.That(DSOMessage.IsDSO(query), Is.False, "a query, not a DSO message");

            await Peer.SendAsync(ScriptedDNSTCPServer.Answer(query, EDNSKeepaliveTimeout));

        }

        /// <summary>
        /// Whether a query carries an edns-tcp-keepalive option (RFC 7828 §3.1).
        /// </summary>
        private static Boolean CarriesEDNSKeepalive(Byte[] Query)
        {

            var position = 12;

            // The question: its name, its type and its class.
            while (Query[position] != 0)
                position += 1 + Query[position];

            position += 5;

            for (var record = 0; record < BinaryPrimitives.ReadUInt16BigEndian(Query.AsSpan(10)); record++)
            {

                // The OPT record has the root as its name.
                var type    = BinaryPrimitives.ReadUInt16BigEndian(Query.AsSpan(position + 1));
                var length  = BinaryPrimitives.ReadUInt16BigEndian(Query.AsSpan(position + 9));
                var rdata   = position + 11;

                if (type == 41)
                    for (var option = rdata; option < rdata + length; option += 4 + BinaryPrimitives.ReadUInt16BigEndian(Query.AsSpan(option + 2)))
                        if (BinaryPrimitives.ReadUInt16BigEndian(Query.AsSpan(option)) == 11)
                            return true;

                position = rdata + length;

            }

            return false;

        }

        private static readonly IDNSRequestHandler Zone = new AuthoritativeDNSRequestHandler(
                                                              new InMemoryDNSZone().Add(new A(Name,
                                                                                              DNSQueryClasses.IN,
                                                                                              TimeSpan.   FromMinutes(5),
                                                                                              IPv4Address.Parse("127.0.0.42")))
                                                          );

        private static async Task<DNSServer> StartHermod(DNSServerOptions Options)
        {

            var server = new DNSServer(
                             Zone,
                             new DNSServerOptions {
                                 EnableUDPUnicast      = false,
                                 EnableUDPMulticast    = false,
                                 TCPUnicastSocket      = new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                                 EnableTLSUnicast      = Options.TLSServerCertificate is not null,
                                 TLSUnicastSocket      = new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                                 TLSServerCertificate  = Options.TLSServerCertificate,
                                 EnableDSO             = Options.EnableDSO,
                                 DSOInactivityTimeout  = Options.DSOInactivityTimeout,
                                 DSOKeepaliveInterval  = Options.DSOKeepaliveInterval,
                                 DSORetryDelayOnStop   = Options.DSORetryDelayOnStop,
                                 DSOStopGracePeriod    = Options.DSOStopGracePeriod
                             }
                         );

            await server.Start();

            return server;

        }

        /// <summary>
        /// A TCP or TLS client of the given Hermod DNS server, as one: the two
        /// share their DSO half, and nothing here tells them apart.
        /// </summary>
        private sealed class HermodClient(DNSServer Server, Boolean TLS) : IAsyncDisposable
        {

            private readonly DNSTCPClient?  tcp  = TLS ? null : new DNSTCPClient(IPv4Address.Localhost,
                                                                                 Port:          Server.ActiveTCPUnicastSocket!.Value.Port,
                                                                                 QueryTimeout:  Wait);

            private readonly DNSTLSClient?  tls  = TLS ? new DNSTLSClient(IPv4Address.Localhost,
                                                                          TCPPort:                     Server.ActiveTLSUnicastSocket!.Value.Port,
                                                                          QueryTimeout:                Wait,
                                                                          TLSHostname:                 "localhost",
                                                                          RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success())
                                                       : null;

            public Task<DSOEstablishment> EstablishDSOAsync(TimeSpan? InactivityTimeout = null, TimeSpan? KeepaliveInterval = null)
                => tcp?.EstablishDSOAsync(InactivityTimeout, KeepaliveInterval) ?? tls!.EstablishDSOAsync(InactivityTimeout, KeepaliveInterval);

            public Task<DNSInfo<A>> Query()
                => tcp?.Query<A>(Name) ?? tls!.Query<A>(Name);

            public DSOSessionStates  DSOSessionState       => tcp?.DSOSessionState      ?? tls!.DSOSessionState;
            public TimeSpan?         DSOKeepaliveInterval  => tcp?.DSOKeepaliveInterval ?? tls!.DSOKeepaliveInterval;
            public DateTimeOffset?   DSORetryNotBefore     => tcp is not null ? tcp.DSORetryNotBefore    : tls!.DSORetryNotBefore;
            public DateTimeOffset?   DSONotSupportedUntil  => tcp is not null ? tcp.DSONotSupportedUntil : tls!.DSONotSupportedUntil;

            public async ValueTask DisposeAsync()
            {
                if (tcp is not null) await tcp.DisposeAsync();
                if (tls is not null) await tls.DisposeAsync();
            }

        }

        private static X509Certificate2 CreateSelfSignedServerCertificate()
        {

            using var rsa = RSA.Create(2048);

            var request = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.1") ], false));

            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName("localhost");
            request.CertificateExtensions.Add(san.Build());

            using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));

            return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);

        }

        #endregion


        #region Against Hermod's DNS server

        [Test]
        public async Task Hermod_GrantsTheSession_AndQueriesGoOnOnIt([Values(false, true)] Boolean TLS)
        {

            using var certificate  = TLS ? CreateSelfSignedServerCertificate() : null;

            var server             = await StartHermod(new DNSServerOptions {
                                                           TLSServerCertificate  = certificate,
                                                           DSOInactivityTimeout  = TimeSpan.FromMinutes(5),
                                                           DSOKeepaliveInterval  = TimeSpan.FromHours(2)
                                                       });

            try
            {

                await using var client = new HermodClient(server, TLS);

                var established = await client.EstablishDSOAsync(TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1)).WaitAsync(EstablishWait);

                Assert.That(established.Result,             Is.EqualTo(DSOEstablishmentResults.Established));
                Assert.That(established.InactivityTimeout,  Is.EqualTo(TimeSpan.FromMinutes(5)), "the server decides (§7.1)");
                Assert.That(established.KeepaliveInterval,  Is.EqualTo(TimeSpan.FromHours(2)));
                Assert.That(client.DSOKeepaliveInterval,    Is.EqualTo(TimeSpan.FromHours(2)));

                // Read by the session's reader now, which hands the answers on.
                for (var i = 0; i < 3; i++)
                {

                    var answer = await client.Query().WaitAsync(Wait);

                    Assert.That(answer.IsValid,                                                   Is.True, $"query {i + 1}");
                    Assert.That(answer.FilteredAnswers.Select(a => a.IPv4Address.ToString()),     Is.EqualTo(new[] { "127.0.0.42" }));

                }

                Assert.That(client.DSOSessionState, Is.EqualTo(DSOSessionStates.Established), "the queries went on the session");

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task Hermod_WithoutDSO_AnswersNOTIMP_AndIsNotAskedAgainForAnHour()
        {

            var server = await StartHermod(new DNSServerOptions { EnableDSO = false });

            try
            {

                await using var client = new HermodClient(server, TLS: false);

                var refused = await client.EstablishDSOAsync().WaitAsync(EstablishWait);

                Assert.That(refused.Result,        Is.EqualTo(DSOEstablishmentResults.NotSupported));
                Assert.That(refused.ResponseCode,  Is.EqualTo(DNSResponseCodes.NotImplemented));
                Assert.That(refused.Until,         Is.GreaterThan(DateTimeOffset.UtcNow.AddMinutes(59)), "§5.1.1: at least an hour");
                Assert.That(client.DSOSessionState, Is.EqualTo(DSOSessionStates.None));

                // Plain DNS goes on.
                Assert.That((await client.Query().WaitAsync(Wait)).IsValid, Is.True);

                var again = await client.EstablishDSOAsync().WaitAsync(Wait);

                Assert.That(again.Result, Is.EqualTo(DSOEstablishmentResults.KnownNotToSupport), "not asked again");

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task Hermod_Stop_EndsTheSessionWithARetryDelay_TheClientClosesAndStaysAway([Values(false, true)] Boolean TLS)
        {

            using var certificate  = TLS ? CreateSelfSignedServerCertificate() : null;

            var server             = await StartHermod(new DNSServerOptions {
                                                           TLSServerCertificate  = certificate,
                                                           DSORetryDelayOnStop   = TimeSpan.FromSeconds(30),
                                                           DSOStopGracePeriod    = TimeSpan.FromSeconds(20)
                                                       });

            await using var client = new HermodClient(server, TLS);

            try
            {
                Assert.That((await client.EstablishDSOAsync().WaitAsync(EstablishWait)).IsEstablished, Is.True);
            }
            catch
            {
                await server.Stop();
                throw;
            }

            // Stop returns once every client has closed after its Retry Delay,
            // or after the grace period: well before it, if this one did.
            var stopping = Stopwatch.StartNew();

            await server.Stop().WaitAsync(TimeSpan.FromSeconds(25));

            Assert.That(stopping.Elapsed, Is.LessThan(TimeSpan.FromSeconds(10)), "the client closed the connection after the Retry Delay (§6.6.1)");

            Assert.That(client.DSORetryNotBefore, Is.GreaterThan(DateTimeOffset.UtcNow.AddSeconds(20)), "the delay is noted (§6.6.1)");
            Assert.That(client.DSOSessionState,   Is.EqualTo(DSOSessionStates.None));

            var asking = Stopwatch.StartNew();
            var answer = await client.Query().WaitAsync(Wait);

            Assert.That(answer.IsValid,   Is.False);
            Assert.That(asking.Elapsed,   Is.LessThan(TimeSpan.FromSeconds(2)), "refused at once, not timed out: no connecting before the delay has passed (§6.6.3)");

        }

        #endregion


        #region Establishing a session

        [Test]
        public async Task AServerThatDoesNotAnswer_IsAborted_AndMarkedAsNotSupportingDSO()
        {

            using var server        = new ScriptedServer();
            await using var client  = NewClient(server);

            client.DSO.EstablishmentTimeout = TimeSpan.FromMilliseconds(500);

            var establishing  = client.EstablishDSOAsync();
            using var peer    = await server.AcceptAsync();

            await peer.ReceiveDSOAsync();

            var result = await establishing.WaitAsync(Wait);

            Assert.That(result.Result,              Is.EqualTo(DSOEstablishmentResults.NoResponse));
            Assert.That(await peer.EndAsync(),      Is.EqualTo("RST"), "§5.1.1: the client MUST forcibly abort the connection");
            Assert.That(client.DSONotSupportedUntil, Is.GreaterThan(DateTimeOffset.UtcNow.AddMinutes(59)));

            var again = await client.EstablishDSOAsync().WaitAsync(Wait);

            Assert.That(again.Result,   Is.EqualTo(DSOEstablishmentResults.KnownNotToSupport));
            Assert.That(server.Pending, Is.False, "nothing connected to ask again");

        }

        [Test]
        public async Task AServerThatDropsTheConnection_IsMarkedAsNotSupportingDSO()
        {

            using var server        = new ScriptedServer();
            await using var client  = NewClient(server);

            var establishing  = client.EstablishDSOAsync();
            var peer          = await server.AcceptAsync();

            await peer.ReceiveDSOAsync();
            peer.Dispose();

            var result = await establishing.WaitAsync(Wait);

            Assert.That(result.Result,               Is.EqualTo(DSOEstablishmentResults.ConnectionDropped));
            Assert.That(client.DSONotSupportedUntil, Is.Not.Null, "§5.1.1: not asked again for at least an hour");

        }

        [Test]
        public async Task NOTIMP_LeavesTheConnectionAsItWas_WithoutASession()
        {

            using var server        = new ScriptedServer();
            await using var client  = NewClient(server);

            var establishing  = client.EstablishDSOAsync();
            using var peer    = await server.AcceptAsync();
            var keepalive     = await peer.ReceiveDSOAsync();

            await peer.SendAsync(DSOMessage.Response(keepalive.MessageId, DNSResponseCodes.NotImplemented));

            var result = await establishing.WaitAsync(Wait);

            Assert.That(result.Result,        Is.EqualTo(DSOEstablishmentResults.NotSupported));
            Assert.That(result.ResponseCode,  Is.EqualTo(DNSResponseCodes.NotImplemented));

            // §5.1.1: "the client is permitted to continue operating without a DSO
            // Session" - on the same connection.
            var query = client.Query<A>(Name);

            await AnswerAsync(peer);

            Assert.That((await query.WaitAsync(Wait)).IsValid, Is.True);
            Assert.That(server.Pending,                        Is.False, "no new connection");

        }

        [Test]
        public async Task TheKeepaliveAsksForTheCallersValues_AndTheServersAreUsed()
        {

            using var server        = new ScriptedServer();
            await using var client  = NewClient(server);

            var establishing  = client.EstablishDSOAsync(TimeSpan.FromMinutes(7), TimeSpan.FromMinutes(3));
            using var peer    = await server.AcceptAsync();
            var keepalive     = await peer.ReceiveDSOAsync();
            var asked         = (DSOKeepaliveTLV) keepalive.PrimaryTLV!;

            Assert.That(asked.InactivityTimeout, Is.EqualTo(TimeSpan.FromMinutes(7)));
            Assert.That(asked.KeepaliveInterval, Is.EqualTo(TimeSpan.FromMinutes(3)));

            await peer.SendAsync(DSOMessage.Response(keepalive.MessageId,
                                                     DNSResponseCodes.NoError,
                                                     new DSOKeepaliveTLV(Timeout.InfiniteTimeSpan, TimeSpan.FromHours(1))));

            var result = await establishing.WaitAsync(Wait);

            Assert.That(result.InactivityTimeout,     Is.EqualTo(Timeout.InfiniteTimeSpan));
            Assert.That(result.KeepaliveInterval,     Is.EqualTo(TimeSpan.FromHours(1)));
            Assert.That(client.DSOInactivityTimeout,  Is.EqualTo(Timeout.InfiniteTimeSpan));

            // Asked again on an established session: the same session.
            var again = await client.EstablishDSOAsync().WaitAsync(Wait);

            Assert.That(again.IsEstablished,  Is.True);
            Assert.That(server.Pending,       Is.False);

        }

        #endregion


        #region The session's timers

        [Test]
        public async Task AKeepaliveIsSent_WhenTheKeepaliveIntervalPassesWithoutAMessage()
        {

            using var server        = new ScriptedServer();
            await using var client  = NewClient(server);
            using var peer          = await Establish(client, server, Timeout.InfiniteTimeSpan, TimeSpan.FromMilliseconds(600));

            for (var round = 1; round <= 2; round++)
            {

                var silence    = Stopwatch.StartNew();
                var keepalive  = await peer.ReceiveDSOAsync();

                Assert.That(keepalive.Kind,        Is.EqualTo(DSOMessageKind.Request), $"round {round}: §7.1, a request");
                Assert.That(keepalive.PrimaryTLV,  Is.TypeOf<DSOKeepaliveTLV>());
                Assert.That(((DSOKeepaliveTLV) keepalive.PrimaryTLV!).InactivityTimeout, Is.EqualTo(TimeSpan.FromMinutes(1)), "the client asks for its values again (§7.1)");
                Assert.That(silence.Elapsed,       Is.GreaterThan(TimeSpan.FromMilliseconds(450)), $"round {round}: not before the interval has passed");

                await peer.SendAsync(DSOMessage.Response(keepalive.MessageId,
                                                         DNSResponseCodes.NoError,
                                                         new DSOKeepaliveTLV(Timeout.InfiniteTimeSpan, TimeSpan.FromMilliseconds(600))));

            }

            Assert.That(client.DSOSessionState, Is.EqualTo(DSOSessionStates.Established));

        }

        [Test]
        public async Task AKeepaliveLeftUnanswered_IsFollowedByTheNextOne()
        {

            using var server        = new ScriptedServer();
            await using var client  = NewClient(server);
            using var peer          = await Establish(client, server, Timeout.InfiniteTimeSpan, TimeSpan.FromMilliseconds(600));

            var first   = await peer.ReceiveDSOAsync();

            Assert.That(first.PrimaryTLV, Is.TypeOf<DSOKeepaliveTLV>());

            // §6.5.1: the interval passes again "without any DNS messages being
            // sent or received" - the unanswered Keepalive was the last one.
            var silence = Stopwatch.StartNew();
            var second  = await peer.ReceiveDSOAsync();

            Assert.That(second.Kind,       Is.EqualTo(DSOMessageKind.Request));
            Assert.That(second.PrimaryTLV, Is.TypeOf<DSOKeepaliveTLV>());
            Assert.That(second.MessageId,  Is.Not.EqualTo(first.MessageId), "a MESSAGE ID of its own while the first is outstanding (§5.4.1)");
            Assert.That(silence.Elapsed,   Is.GreaterThan(TimeSpan.FromMilliseconds(450)), "an interval after the first, not at once");

            foreach (var keepalive in new[] { second, first })
                await peer.SendAsync(DSOMessage.Response(keepalive.MessageId,
                                                         DNSResponseCodes.NoError,
                                                         new DSOKeepaliveTLV(Timeout.InfiniteTimeSpan, TimeSpan.FromMilliseconds(600))));

            var third   = await peer.ReceiveDSOAsync();

            Assert.That(third.PrimaryTLV,       Is.TypeOf<DSOKeepaliveTLV>(), "and with both answered, out of order, the session goes on");
            Assert.That(client.DSOSessionState, Is.EqualTo(DSOSessionStates.Established));

        }

        [Test]
        public async Task AnIdleSession_IsClosedGracefully_OnceItsInactivityTimeoutHasPassed()
        {

            using var server        = new ScriptedServer();
            await using var client  = NewClient(server);
            var idle                = Stopwatch.StartNew();
            using var peer          = await Establish(client, server, TimeSpan.FromMilliseconds(400), Timeout.InfiniteTimeSpan);

            Assert.That(await peer.EndAsync(),  Is.EqualTo("FIN"), "§6.4.1: the client MUST close the connection gracefully");
            Assert.That(idle.Elapsed,           Is.GreaterThan(TimeSpan.FromMilliseconds(350)));

            Assert.That(client.DSOSessionState, Is.EqualTo(DSOSessionStates.None));

            // The next query connects anew, without a session.
            var query           = client.Query<A>(Name);
            using var nextPeer  = await server.AcceptAsync();

            await AnswerAsync(nextPeer);

            Assert.That((await query.WaitAsync(Wait)).IsValid, Is.True);

        }

        [Test]
        public async Task AQueryWaitingForItsAnswer_KeepsTheSessionOpen()
        {

            using var server        = new ScriptedServer();
            await using var client  = NewClient(server);
            using var peer          = await Establish(client, server, TimeSpan.FromMilliseconds(300), Timeout.InfiniteTimeSpan);

            var query     = client.Query<A>(Name);
            var question  = await peer.ReceiveAsync();

            // §6.3: the inactivity timer "remains cleared until reception of the
            // corresponding response" - however long that takes.
            await Task.Delay(TimeSpan.FromMilliseconds(1200));

            await peer.SendAsync(ScriptedDNSTCPServer.Answer(question));

            var answered = Stopwatch.StartNew();

            Assert.That((await query.WaitAsync(Wait)).IsValid, Is.True,         "the answer arrived on an open connection");
            Assert.That(await peer.EndAsync(),                 Is.EqualTo("FIN"));
            Assert.That(answered.Elapsed,                      Is.GreaterThan(TimeSpan.FromMilliseconds(250)), "idle from the answer on");

        }

        [Test]
        public async Task AServerKeepalive_ThatShortensTheInactivityTimeout_ClosesAnIdleSessionAtOnce()
        {

            using var server        = new ScriptedServer();
            await using var client  = NewClient(server);
            using var peer          = await Establish(client, server, TimeSpan.FromHours(1), Timeout.InfiniteTimeSpan);

            await Task.Delay(TimeSpan.FromMilliseconds(500));

            // §7.1.1: idle for longer than the new timeout already - "the client
            // MUST immediately begin closing this DSO Session".
            var told = Stopwatch.StartNew();

            await peer.SendAsync(DSOMessage.Unidirectional(new DSOKeepaliveTLV(TimeSpan.FromMilliseconds(100), Timeout.InfiniteTimeSpan)));

            Assert.That(await peer.EndAsync(), Is.EqualTo("FIN"));
            Assert.That(told.Elapsed,          Is.LessThan(TimeSpan.FromSeconds(3)));

        }

        [Test]
        public void TheTimers_FollowRFC8490()
        {

            const UInt32 Infinity = DSOKeepaliveTLV.Infinity;

            static (Int64 At, DNSStreamDSO.Due Action)? Next(Boolean Busy = false,
                                                             Int64 LastActivity = 1000, Int64 LastMessage = 1000,
                                                             UInt32 Inactivity = 15_000, UInt32 Keepalive = 3_600_000)

                => DNSStreamDSO.Next(Busy, LastActivity, LastMessage, Inactivity, Keepalive, 5000);

            Assert.That(Next(),                                         Is.EqualTo((16_000L, DNSStreamDSO.Due.Close)),     "idle: closed after the inactivity timeout (§6.4.1)");
            Assert.That(Next(Inactivity: Infinity, Keepalive: Infinity), Is.Null,                                          "infinity is no timer");
            Assert.That(Next(Inactivity: Infinity, Keepalive: 10_000),  Is.EqualTo((11_000L, DNSStreamDSO.Due.Keepalive)), "a Keepalive after the interval (§6.5.1)");

            // A Keepalive is a message but no activity (§6.4.1).
            Assert.That(Next(LastActivity: 1000, LastMessage: 4000, Inactivity: 10_000, Keepalive: 10_000), Is.EqualTo((11_000L, DNSStreamDSO.Due.Close)), "a close that is due wins");
            Assert.That(Next(LastActivity: 4000, LastMessage: 1000, Inactivity: 10_000, Keepalive: 10_000), Is.EqualTo((11_000L, DNSStreamDSO.Due.Keepalive)));

            // An operation in progress clears the inactivity timer (§6.3).
            Assert.That(Next(Busy: true, Keepalive: Infinity),           Is.EqualTo((20_000L, DNSStreamDSO.Due.Check)));
            Assert.That(Next(Busy: true, Inactivity: 0, Keepalive: Infinity), Is.EqualTo((5_100L, DNSStreamDSO.Due.Check)), "no busy loop for a timeout of 0");

            // A Keepalive waiting for its response is a message sent: the next
            // one is due an interval after it (§6.5.1).
            Assert.That(Next(LastMessage: 4000, Inactivity: Infinity, Keepalive: 10_000), Is.EqualTo((14_000L, DNSStreamDSO.Due.Keepalive)));

        }

        #endregion


        #region Retry Delay

        [Test]
        public async Task ARetryDelay_FailsWhatIsOutstanding_ClosesGracefully_AndKeepsTheClientAway()
        {

            using var server        = new ScriptedServer();
            await using var client  = NewClient(server);
            using var peer          = await Establish(client, server, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);

            var asking  = Stopwatch.StartNew();
            var query   = client.Query<A>(Name);

            await peer.ReceiveAsync();

            await peer.SendAsync(DSOMessage.Unidirectional(new DSORetryDelayTLV(TimeSpan.FromMinutes(1)), DNSResponseCodes.ServerFailure));

            // §6.6.1.1: what is outstanding "will now certainly not be receiving
            // any response" - it fails, rather than wait for its deadline.
            var answer = await query.WaitAsync(Wait);

            Assert.That(answer.IsValid,          Is.False);
            Assert.That(asking.Elapsed,          Is.LessThan(TimeSpan.FromSeconds(5)), $"failed at once, not after the {Wait} deadline");
            Assert.That(await peer.EndAsync(),   Is.EqualTo("FIN"), "§6.6.1: then immediately close the connection gracefully");

            Assert.That(client.DSORetryNotBefore, Is.GreaterThan(DateTimeOffset.UtcNow.AddSeconds(50)));
            Assert.That(client.DSOSessionState,   Is.EqualTo(DSOSessionStates.None));

            // §6.6.3: no new connection before the delay has passed.
            var refused = await client.Query<A>(Name).WaitAsync(Wait);
            var again   = await client.EstablishDSOAsync().WaitAsync(Wait);

            Assert.That(refused.IsValid,  Is.False);
            Assert.That(again.Result,     Is.EqualTo(DSOEstablishmentResults.RetryDelay));
            Assert.That(server.Pending,   Is.False, "nothing connected");

        }

        #endregion


        #region What the server may ask, and what is fatal

        [Test]
        public async Task AnUnknownRequest_IsAnsweredDSOTYPENI_AndTheSessionStays()
        {

            using var server        = new ScriptedServer();
            await using var client  = NewClient(server);
            using var peer          = await Establish(client, server, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);

            await peer.SendAsync(DSOMessage.Request(0x4242, new DSOTLV((DSOType) 0xF903, [ 1, 2, 3 ])));

            var response = await peer.ReceiveDSOAsync();

            Assert.That(response.Kind,          Is.EqualTo(DSOMessageKind.Response));
            Assert.That(response.MessageId,     Is.EqualTo(0x4242));
            Assert.That(response.ResponseCode,  Is.EqualTo(DNSResponseCodes.DSOTypeNotImplemented), "§5.4.5");
            Assert.That(response.TLVs,          Is.Empty, "\"MUST NOT contain a copy of the unrecognized Primary TLV\"");

            Assert.That(client.DSOSessionState, Is.EqualTo(DSOSessionStates.Established));

        }

        private static IEnumerable<TestCaseData> FatalMessages()
        {

            yield return new TestCaseData(DSOMessage.Response(0x7777, DNSResponseCodes.NoError).ToByteArray()).
                             SetName("A response to no request (§5.5.2)");

            yield return new TestCaseData(DSOMessage.Request(0x0101, new DSOKeepaliveTLV(TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1))).ToByteArray()).
                             SetName("A Keepalive as a request (§7.1)");

            yield return new TestCaseData(DSOMessage.Unidirectional(new DSOTLV((DSOType) 0xF902, [ 0 ])).ToByteArray()).
                             SetName("An unknown unidirectional message (§5.4.5)");

            yield return new TestCaseData(DSOMessage.Unidirectional(new DSOEncryptionPaddingTLV(4)).ToByteArray()).
                             SetName("Padding as the Primary TLV (§7.3)");

            yield return new TestCaseData(DSOMessage.Unidirectional(new DSOKeepaliveTLV(TimeSpan.FromMinutes(1), TimeSpan.FromMilliseconds(50))).ToByteArray()).
                             SetName("A keepalive interval below the minimum (§6.5.2)");

            yield return new TestCaseData(new Byte[] { 0x00, 0x00, 0x30, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x01, 0x00 }).
                             SetName("A truncated TLV (§5.3.1)");

        }

        [TestCaseSource(nameof(FatalMessages))]
        public async Task AMessageNoCompliantServerSends_AbortsTheConnection(Byte[] Message)
        {

            using var server        = new ScriptedServer();
            await using var client  = NewClient(server);
            using var peer          = await Establish(client, server, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);

            await peer.SendAsync(Message);

            Assert.That(await peer.EndAsync(),         Is.EqualTo("RST"), "§5.3.1: forcibly abort the connection immediately");
            Assert.That(client.DSOSessionState,        Is.EqualTo(DSOSessionStates.None));
            Assert.That(client.DSONotSupportedUntil,   Is.Not.Null,       "§6.6.3.1: marked as not supporting DSO");

        }

        [Test]
        public async Task AKeepaliveResponseWithoutAKeepaliveTLV_IsAProtocolError()
        {

            using var server        = new ScriptedServer();
            await using var client  = NewClient(server);

            var establishing  = client.EstablishDSOAsync();
            using var peer    = await server.AcceptAsync();
            var keepalive     = await peer.ReceiveDSOAsync();

            await peer.SendAsync(DSOMessage.Response(keepalive.MessageId, DNSResponseCodes.NoError));

            Assert.That((await establishing.WaitAsync(Wait)).Result, Is.EqualTo(DSOEstablishmentResults.ProtocolError));
            Assert.That(await peer.EndAsync(),                       Is.EqualTo("RST"));

        }

        [Test]
        public async Task AnEDNSKeepaliveOption_OnAnEstablishedSession_AbortsTheConnection()
        {

            using var server        = new ScriptedServer();
            await using var client  = NewClient(server);
            using var peer          = await Establish(client, server, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);

            _ = client.Query<A>(Name);

            await AnswerAsync(peer, EDNSKeepaliveTimeout: 100);

            Assert.That(await peer.EndAsync(), Is.EqualTo("RST"), "§7.1.2: a fatal error");

        }

        [Test]
        public async Task NoEDNSKeepaliveOptionGoesOut_OnceTheKeepaliveHas()
        {

            using var server        = new ScriptedServer();
            await using var client  = NewClient(server);

            client.EDNSOptions.Add(new EDNSKeepaliveOption());

            var before   = client.Query<A>(Name);
            using var peer = await server.AcceptAsync();
            var question = await peer.ReceiveAsync();

            Assert.That(CarriesEDNSKeepalive(question), Is.True, "asked for before DSO");

            await peer.SendAsync(ScriptedDNSTCPServer.Answer(question));
            await before.WaitAsync(Wait);

            // The session goes on the same connection.
            var establishing  = client.EstablishDSOAsync();
            var keepalive     = await peer.ReceiveDSOAsync();

            await peer.SendAsync(DSOMessage.Response(keepalive.MessageId,
                                                     DNSResponseCodes.NoError,
                                                     new DSOKeepaliveTLV(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan)));

            Assert.That((await establishing.WaitAsync(Wait)).IsEstablished, Is.True);

            var after = client.Query<A>(Name);

            question = await peer.ReceiveAsync();

            Assert.That(CarriesEDNSKeepalive(question), Is.False, "§7.1.2: not from the point a DSO message was sent on");

            await peer.SendAsync(ScriptedDNSTCPServer.Answer(question));

            Assert.That((await after.WaitAsync(Wait)).IsValid, Is.True);

        }

        #endregion

    }

}
