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
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DSO
{

    /// <summary>
    /// DNS Stateful Operations sessions on the TCP and TLS listeners of the DNS
    /// server (RFC 8490): established by a Keepalive, answered DSOTYPENI for what
    /// the server does not know, forcibly aborted - a TCP RST - for what a
    /// compliant client never sends and for a client that stays idle too long,
    /// and ended with a Retry Delay when the server stops.
    /// </summary>
    /// <remarks>
    /// The clients here are raw sockets that write the octets of RFC 8490
    /// themselves: the DNS clients of Hermod do not speak DSO yet.
    /// </remarks>
    [TestFixture]
    public class DNSServerDSOSession_Tests
    {

        #region Helpers

        private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);

        private static readonly DSOKeepaliveTLV ClientKeepalive = new (TimeSpan.FromSeconds(1), TimeSpan.FromMinutes(10));

        private static readonly IDNSRequestHandler Zone = new AuthoritativeDNSRequestHandler(
                                                              new InMemoryDNSZone().Add(new A(DomainName. Parse("api.example.test."),
                                                                                              DNSQueryClasses.IN,
                                                                                              TimeSpan.   FromMinutes(5),
                                                                                              IPv4Address.Parse("127.0.0.42")))
                                                          );

        /// <summary>
        /// Answers as the zone does, after a while.
        /// </summary>
        private sealed class Slow(TimeSpan Delay) : IDNSRequestHandler
        {
            public async Task<DNSResponse?> ProcessDNSRequest(DNSPacket          Request,
                                                              CancellationToken  CancellationToken = default)
            {
                await Task.Delay(Delay, CancellationToken);
                return await Zone.ProcessDNSRequest(Request, CancellationToken);
            }
        }

        private static async Task<DNSServer> StartServer(DNSServerOptions?    Options   = null,
                                                         IDNSRequestHandler?  Handler   = null)
        {

            var options = Options ?? new DNSServerOptions();

            var server  = new DNSServer(
                              Handler ?? Zone,
                              new DNSServerOptions {
                                  EnableUDPUnicast      = false,
                                  EnableUDPMulticast    = false,
                                  TCPUnicastSocket      = new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                                  EnableTLSUnicast      = options.TLSServerCertificate is not null,
                                  TLSUnicastSocket      = new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                                  TLSServerCertificate  = options.TLSServerCertificate,
                                  TCPReadTimeout        = options.TCPReadTimeout,
                                  EnableDSO             = options.EnableDSO,
                                  DSOInactivityTimeout  = options.DSOInactivityTimeout,
                                  DSOKeepaliveInterval  = options.DSOKeepaliveInterval,
                                  DSORetryDelayOnStop   = options.DSORetryDelayOnStop,
                                  DSOStopGracePeriod    = options.DSOStopGracePeriod,
                                  DSOMinimumAbortDelay  = options.DSOMinimumAbortDelay
                              }
                          );

            await server.Start();

            return server;

        }

        internal static async Task<(TcpClient Client, Stream Stream)> Connect(DNSServer server)
        {

            var client = new TcpClient();

            await client.ConnectAsync("127.0.0.1", server.ActiveTCPUnicastSocket!.Value.Port.ToUInt16());

            return (client, client.GetStream());

        }

        internal static async Task<(TcpClient Client, Stream Stream)> ConnectTLS(DNSServer server)
        {

            var client = new TcpClient();

            await client.ConnectAsync("127.0.0.1", server.ActiveTLSUnicastSocket!.Value.Port.ToUInt16());

            var tls    = new SslStream(client.GetStream(), false, (_, _, _, _) => true);

            await tls.AuthenticateAsClientAsync("localhost");

            return (client, tls);

        }

        internal static async Task Send(Stream Stream, Byte[] Message)
        {

            var framed = new Byte[Message.Length + 2];

            BinaryPrimitives.WriteUInt16BigEndian(framed, (UInt16) Message.Length);
            Message.CopyTo(framed, 2);

            await Stream.WriteAsync(framed);
            await Stream.FlushAsync();

        }

        internal static async Task<Byte[]> Receive(Stream Stream, TimeSpan? Timeout = null)
        {

            using var timeout = new CancellationTokenSource(Timeout ?? Wait);

            var length = new Byte[2];
            await Stream.ReadExactlyAsync(length, timeout.Token);

            var message = new Byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
            await Stream.ReadExactlyAsync(message, timeout.Token);

            return message;

        }

        internal static async Task<DSOMessage> ReceiveDSO(Stream Stream)
        {

            var bytes = await Receive(Stream);

            Assert.That(DSOMessage.TryParse(bytes, out var message, out var failure), Is.True, failure?.ToString());

            return message!;

        }

        /// <summary>
        /// The connection ends with a TCP RST - "forcibly abort" (RFC 8490 §5.3) -
        /// and not with a FIN, and nothing more arrives before it.
        /// </summary>
        internal static async Task ExpectReset(Stream Stream, String Because)
        {

            using var timeout = new CancellationTokenSource(Wait);

            try
            {

                var read = await Stream.ReadAsync(new Byte[1], timeout.Token);

                Assert.Fail(read == 0
                                ? $"The server closed the connection gracefully; {Because} must abort it."
                                : $"The server sent more; {Because} must abort the connection.");

            }
            catch (IOException e) when (IsReset(e))
            { }

        }

        /// <summary>
        /// Whether the other side ended the connection with a reset. Who writes
        /// to it then is told so on Windows and Linux, and on macOS that the pipe
        /// is broken (EPIPE), which .NET calls SocketError.Shutdown.
        /// </summary>
        internal static Boolean IsReset(Exception? Exception)
        {

            for (var e = Exception; e is not null; e = e.InnerException)
                if (e is SocketException { SocketErrorCode: SocketError.ConnectionReset or SocketError.ConnectionAborted or SocketError.Shutdown })
                    return true;

            return false;

        }

        /// <summary>
        /// An A query for api.example.test., with an edns-tcp-keepalive option if asked for.
        /// </summary>
        internal static Byte[] Query(UInt16 Id, Boolean EDNSKeepalive = false)
        {

            var query = new List<Byte> { (Byte) (Id >> 8), (Byte) Id, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, (Byte) (EDNSKeepalive ? 1 : 0) };

            foreach (var label in new[] { "api", "example", "test" })
            {
                query.Add((Byte) label.Length);
                query.AddRange(System.Text.Encoding.ASCII.GetBytes(label));
            }

            query.AddRange([ 0x00, 0x00, 0x01, 0x00, 0x01 ]);

            // OPT: root, type 41, payload size 4096, TTL 0, one option: code 11, length 0 (RFC 7828 §3.1).
            if (EDNSKeepalive)
                query.AddRange([ 0x00, 0x00, 0x29, 0x10, 0x00, 0, 0, 0, 0, 0x00, 0x04, 0x00, 0x0B, 0x00, 0x00 ]);

            return [ .. query ];

        }

        internal static async Task ExpectAnswer(Stream Stream, UInt16 Id)
        {

            await Send(Stream, Query(Id));

            var answer = await Receive(Stream);

            Assert.That(BinaryPrimitives.ReadUInt16BigEndian(answer), Is.EqualTo(Id));
            Assert.That(answer[3] & 0x0F,                             Is.Zero, "NOERROR");

        }

        internal static async Task<DSOKeepaliveTLV> Establish(Stream Stream, UInt16 Id = 0x0D50)
        {

            await Send(Stream, DSOMessage.Request(Id, ClientKeepalive).ToByteArray());

            var response = await ReceiveDSO(Stream);

            Assert.That(response.Kind,          Is.EqualTo(DSOMessageKind.Response));
            Assert.That(response.MessageId,     Is.EqualTo(Id));
            Assert.That(response.ResponseCode,  Is.EqualTo(DNSResponseCodes.NoError));
            Assert.That(response.TLVs,          Has.Exactly(1).TypeOf<DSOKeepaliveTLV>());

            return (DSOKeepaliveTLV) response.TLVs[0];

        }

        internal static X509Certificate2 CreateSelfSignedServerCertificate()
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


        #region Establishing a session

        [Test]
        public async Task AKeepalive_EstablishesTheSession_WithTheValuesTheServerGrants()
        {

            var server = await StartServer(new DNSServerOptions {
                                               DSOInactivityTimeout  = TimeSpan.FromSeconds(20),
                                               DSOKeepaliveInterval  = TimeSpan.FromHours(2)
                                           });

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                // The client asked for one second and ten minutes; what counts is
                // what the server answers (RFC 8490 §7.1).
                var granted = await Establish(stream);

                Assert.That(granted.InactivityTimeout,  Is.EqualTo(TimeSpan.FromSeconds(20)));
                Assert.That(granted.KeepaliveInterval,  Is.EqualTo(TimeSpan.FromHours(2)));

                // Ordinary DNS goes on over the same connection (§5.4.6).
                await ExpectAnswer(stream, 0x0101);

                // And a second Keepalive is answered as the first.
                Assert.That((await Establish(stream, 0x0D51)).InactivityTimeout, Is.EqualTo(TimeSpan.FromSeconds(20)));

            }
            finally
            {
                await server.Stop();
            }

        }


        [Test]
        public async Task AnUnknownPrimaryTLV_IsAnsweredDSOTYPENI_AndEstablishesNothing()
        {

            var server = await StartServer();

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                // A type no specification has defined yet.
                await Send(stream, DSOMessage.Request(0x0042, new DSOTLV((DSOType) 0x7777, [ 0x00, 0x00, 0x01, 0x00, 0x01 ])).ToByteArray());

                var response = await ReceiveDSO(stream);

                Assert.That(response.Kind,          Is.EqualTo(DSOMessageKind.Response));
                Assert.That(response.MessageId,     Is.EqualTo(0x0042));
                Assert.That(response.ResponseCode,  Is.EqualTo(DNSResponseCodes.DSOTypeNotImplemented));
                Assert.That(response.TLVs,          Is.Empty);

                // No session (§5.1.1): an edns-tcp-keepalive option is still just an
                // option, where on a session it would be fatal (§7.1.2).
                await Send(stream, Query(0x0102, EDNSKeepalive: true));

                Assert.That(BinaryPrimitives.ReadUInt16BigEndian(await Receive(stream)), Is.EqualTo(0x0102));

            }
            finally
            {
                await server.Stop();
            }

        }


        [Test]
        public async Task APaddedRequest_GetsAPaddedResponse_OverTLS()
        {

            using var certificate = CreateSelfSignedServerCertificate();

            var server = await StartServer(new DNSServerOptions { TLSServerCertificate = certificate });

            try
            {

                var (client, stream) = await ConnectTLS(server);
                using var _ = client;
                await using var __ = stream;

                await Send(stream, DSOMessage.Request(0x0D50, ClientKeepalive).WithPadding(DNSPadding.QueryBlockSize).ToByteArray());

                var response = await ReceiveDSO(stream);

                // RFC 8490 §7.3: "the DSO response MUST also include an Encryption Padding TLV".
                Assert.That(response.TLVs[0],                Is.TypeOf<DSOKeepaliveTLV>());
                Assert.That(response.TLVs[^1],               Is.TypeOf<DSOEncryptionPaddingTLV>());
                Assert.That(response.Length,                 Is.EqualTo(DNSPadding.ResponseBlockSize));

                await ExpectAnswer(stream, 0x0103);

            }
            finally
            {
                await server.Stop();
            }

        }


        [Test]
        public async Task ARequestWithNonZeroCounts_IsAnsweredFORMERR_AndTheConnectionStays()
        {

            var server = await StartServer();

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                var request = DSOMessage.Request(0x0BAD, ClientKeepalive).ToByteArray();
                request[5]  = 1;   // QDCOUNT

                await Send(stream, request);

                var response = await ReceiveDSO(stream);

                Assert.That(response.Kind,          Is.EqualTo(DSOMessageKind.Response));
                Assert.That(response.MessageId,     Is.EqualTo(0x0BAD));
                Assert.That(response.ResponseCode,  Is.EqualTo(DNSResponseCodes.FormatError));

                await Establish(stream);

            }
            finally
            {
                await server.Stop();
            }

        }


        [Test]
        public async Task WithoutDSO_AKeepaliveIsAnsweredNOTIMP_AsAnyUnknownOpcode()
        {

            var server = await StartServer(new DNSServerOptions { EnableDSO = false });

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                await Send(stream, DSOMessage.Request(0x0D50, ClientKeepalive).ToByteArray());

                var response = await Receive(stream);

                Assert.That(BinaryPrimitives.ReadUInt16BigEndian(response), Is.EqualTo(0x0D50));
                Assert.That(response[3] & 0x0F,                             Is.EqualTo((Int32) DNSResponseCodes.NotImplemented));

            }
            finally
            {
                await server.Stop();
            }

        }


        [Test]
        public void AKeepaliveIntervalBelowTenSeconds_CannotBeConfigured()
        {

            var server = new DNSServer(null, new DNSServerOptions {
                                                 EnableUDPUnicast      = false,
                                                 EnableUDPMulticast    = false,
                                                 EnableTCPUnicast      = false,
                                                 DSOKeepaliveInterval  = TimeSpan.FromSeconds(9)
                                             });

            Assert.That(async () => await server.Start(), Throws.InvalidOperationException);

        }

        #endregion

        #region What a compliant client never sends

        private static IEnumerable<TestCaseData> FatalMessages()
        {

            static Byte[] Unknown(UInt16 Id, Byte[] Rest) => [ .. DSOMessage.Request(Id, new DSOTLV((DSOType) 0x7777, [])).ToByteArray()[..12], .. Rest ];

            yield return new TestCaseData(false, DSOMessage.Unidirectional(new DSOKeepaliveTLV(TimeSpan.FromSeconds(1), TimeSpan.FromMinutes(1))).ToByteArray()).
                             SetName("A Keepalive with MESSAGE ID zero (§7.1)");

            yield return new TestCaseData(false, DSOMessage.Request(0x0001, new DSORetryDelayTLV(1000)).ToByteArray()).
                             SetName("A Retry Delay from the client (§7.2.1)");

            yield return new TestCaseData(false, DSOMessage.Unidirectional(new DSOTLV((DSOType) 0x7777, [])).ToByteArray()).
                             SetName("A unidirectional message of unknown type (§5.4.5)");

            yield return new TestCaseData(false, DSOMessage.Response(0x4711, DNSResponseCodes.NoError).ToByteArray()).
                             SetName("A response to a request the server never sent (§5.5.2)");

            yield return new TestCaseData(false, Unknown(0x0001, [ 0x77, 0x77, 0x00, 0x09, 0x01 ])).
                             SetName("A TLV that runs past the end of the message");

            yield return new TestCaseData(true,  Query(0x0104, EDNSKeepalive: true)).
                             SetName("An edns-tcp-keepalive option on a DSO session (§7.1.2)");

        }

        [TestCaseSource(nameof(FatalMessages))]
        public async Task AMessageNoCompliantClientSends_AbortsTheConnection(Boolean  OnSession,
                                                                             Byte[]   Message)
        {

            var server = await StartServer();

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                if (OnSession)
                    await Establish(stream);

                await Send(stream, Message);

                await ExpectReset(stream, "a message no compliant client sends");

            }
            finally
            {
                await server.Stop();
            }

        }


        [Test]
        public async Task AFatalMessageOverTLS_AbortsTheConnectionToo()
        {

            using var certificate = CreateSelfSignedServerCertificate();

            var server = await StartServer(new DNSServerOptions { TLSServerCertificate = certificate });

            try
            {

                var (client, stream) = await ConnectTLS(server);
                using var _ = client;
                await using var __ = stream;

                await Establish(stream);

                await Send(stream, DSOMessage.Request(0x0001, new DSORetryDelayTLV(1000)).ToByteArray());

                await ExpectReset(stream, "a Retry Delay from the client");

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

        #region Timers

        [Test]
        public async Task AnIdleSession_IsAborted_AfterTwiceItsInactivityTimeout()
        {

            // Twice 400 ms, above the floor of 500 ms that stands in for the five
            // seconds of RFC 8490 §6.4.1.
            var server = await StartServer(new DNSServerOptions {
                                               DSOInactivityTimeout  = TimeSpan.FromMilliseconds(400),
                                               DSOMinimumAbortDelay  = TimeSpan.FromMilliseconds(500)
                                           });

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                await Establish(stream);

                var idle = Stopwatch.StartNew();

                await ExpectReset(stream, "a client idle for twice its inactivity timeout");

                Assert.That(idle.Elapsed, Is.GreaterThanOrEqualTo(TimeSpan.FromMilliseconds(700)), "not before twice the inactivity timeout");

            }
            finally
            {
                await server.Stop();
            }

        }


        [Test]
        public async Task Queries_KeepASessionAlive_KeepalivesAloneDoNot()
        {

            // Twice two seconds until the abort, against a query every 250 ms.
            var abortAfter = TimeSpan.FromSeconds(4);

            var server = await StartServer(new DNSServerOptions {
                                               DSOInactivityTimeout  = abortAfter / 2,
                                               DSOMinimumAbortDelay  = TimeSpan.FromMilliseconds(500)
                                           });

            try
            {

                // Queries are activity: well past twice the inactivity timeout,
                // the session is still there.
                //
                // That holds as long as the queries come, and on a loaded machine
                // they sometimes do not: the Debian runner once let 9.6 seconds
                // pass between two of them, a Debian under the load of two full
                // test suites up to 6.4 (2026-12-06). The server's activity of a
                // query is never earlier than the client sent it, so a reset less
                // than the abort delay after the previous query was sent is the
                // server's fault, and fails at once; a later one means the
                // exchange stalled, and the queries begin anew on a new
                // connection, three times at most.
                //
                // Measured from the send, not from the answer: a client that
                // stalls after the answer has arrived starts its clock late, and
                // a reset after four seconds of real idleness then looked like
                // one after 247 ms.
                var stalls = new List<String>();

                while (await QueriesKeepTheSession(server, abortAfter) is String stall)
                {

                    stalls.Add(stall);

                    if (stalls.Count == 3)
                        Assert.Fail($"the exchange stalled in each of {stalls.Count} attempts (the server aborts a session idle for {abortAfter.TotalMilliseconds} ms): {String.Join("; ", stalls)}");

                }

                // A Keepalive "resets only the keepalive timer" (RFC 8490 §6.3,
                // §7.1): a client that sends nothing else is idle all the same.
                var (keepaliveClient, keepaliveStream) = await Connect(server);
                using var __ = keepaliveClient;

                await Establish(keepaliveStream);

                var idle = Stopwatch.StartNew();

                Assert.That(async () => {
                                for (var i = 0; i < 60; i++)
                                {
                                    await Task.Delay(250);
                                    await Establish(keepaliveStream, (UInt16) (0x0300 + i));
                                }
                            },
                            Throws.InstanceOf<Exception>().With.Matches<Exception>(IsReset),
                            "keepalives alone do not keep the session");

                Assert.That(idle.Elapsed, Is.LessThan(TimeSpan.FromSeconds(12)));

            }
            finally
            {
                await server.Stop();
            }

        }

        /// <summary>
        /// Twenty queries, one every 250 ms, on a new session: null when all of
        /// them were answered, what stalled when the exchange did - a late reset,
        /// or no answer within the read timeout. A reset that can only be the
        /// server's fails the test.
        /// </summary>
        private static async Task<String?> QueriesKeepTheSession(DNSServer  Server,
                                                                 TimeSpan   AbortAfter)
        {

            // Started before the connect: until the first query the server's
            // activity is the connection's beginning.
            var clock         = Stopwatch.StartNew();
            var previousSent  = 0L;

            var (client, stream) = await Connect(Server);
            using var _ = client;

            try
            {
                await Establish(stream);
            }
            catch (OperationCanceledException)
            {
                return $"the session was not established within {Wait.TotalSeconds} s";
            }

            for (var i = 0; i < 20; i++)
            {

                await Task.Delay(250);

                var sent = clock.ElapsedMilliseconds;

                try
                {
                    await ExpectAnswer(stream, (UInt16) (0x0200 + i));
                }
                catch (IOException e) when (IsReset(e))
                {

                    var sincePrevious = clock.ElapsedMilliseconds - previousSent;

                    // Less a little for the coarse tick count the server keeps
                    // its time with.
                    if (sincePrevious < AbortAfter.TotalMilliseconds - 50)
                        Assert.Fail($"query {i + 1} was answered with a reset {sincePrevious} ms after the query before it was sent; the server aborts only after {AbortAfter.TotalMilliseconds} ms without activity, and a query is activity");

                    return $"query {i + 1} reset {sincePrevious} ms after the one before it was sent";

                }
                catch (OperationCanceledException)
                {

                    // Neither an answer nor a reset within the read timeout: the
                    // machine stood still (the Debian under two full test suites
                    // let a DoH test take 15 s in the same 20 s, 2026-12-06). A
                    // server that never answers fails all three attempts.
                    return $"query {i + 1} got neither an answer nor a reset within {Wait.TotalSeconds} s";

                }

                previousSent = sent;

            }

            return null;

        }


        [Test]
        public async Task ARequestThatTakesLong_IsNoIdleTime()
        {

            // RFC 8490 §6.3: "the inactivity timer is cleared upon reception of a
            // request and remains cleared until transmission of the corresponding
            // response". The answer takes three times as long as the session may
            // be idle: twice the inactivity timeout, 1.5 s from the connection on.
            //
            // The query must come within those 1.5 s, and on a loaded machine it
            // sometimes does not: with 800 ms the answer neither came nor was
            // reset within 10 s while the other suites ran beside it
            // (2026-12-07). A reset of a query sent well within the idle time
            // is the server's fault, and fails at once; a later reset, or
            // nothing at all within the read timeout, means the exchange
            // stalled, and it begins anew on a new connection, three times at
            // most.
            var idleFor = TimeSpan.FromMilliseconds(1500);

            var server  = await StartServer(new DNSServerOptions {
                                                DSOInactivityTimeout  = idleFor / 2,
                                                DSOMinimumAbortDelay  = TimeSpan.FromMilliseconds(500)
                                            },
                                            new Slow(3 * idleFor));

            try
            {

                var stalls = new List<String>();

                while (await ALongRequestKeepsTheSession(server, idleFor) is String stall)
                {

                    stalls.Add(stall);

                    if (stalls.Count == 3)
                        Assert.Fail($"the exchange stalled in each of {stalls.Count} attempts (the server aborts a session idle for {idleFor.TotalMilliseconds} ms): {String.Join("; ", stalls)}");

                }

            }
            finally
            {
                await server.Stop();
            }

        }

        /// <summary>
        /// A query on a new session whose answer takes longer than the session
        /// may be idle: null when it was answered, what stalled when the exchange
        /// did. A reset that can only be the server's fails the test.
        /// </summary>
        private static async Task<String?> ALongRequestKeepsTheSession(DNSServer  Server,
                                                                       TimeSpan   IdleFor)
        {

            // Started before the connect: until the query the server's activity
            // is the connection's beginning, never earlier than this.
            var clock = Stopwatch.StartNew();

            var (client, stream) = await Connect(Server);
            using var _ = client;

            Int64 sent;

            try
            {

                await Establish(stream);

                await Send(stream, Query(0x0400));
                sent = clock.ElapsedMilliseconds;

            }
            catch (IOException e) when (IsReset(e))
            {
                return $"reset before the query was sent, {clock.ElapsedMilliseconds} ms after the connect began";
            }
            catch (OperationCanceledException)
            {
                return $"the session was not established within {Wait.TotalSeconds} s";
            }

            try
            {

                var answer = await Receive(stream, 3 * IdleFor + Wait);

                Assert.That(BinaryPrimitives.ReadUInt16BigEndian(answer), Is.EqualTo(0x0400));
                Assert.That(answer[3] & 0x0F,                             Is.Zero, "NOERROR");

                return null;

            }
            catch (IOException e) when (IsReset(e))
            {

                var resetAt = clock.ElapsedMilliseconds;

                // The server's fault where the query came well within the idle
                // time - less a little for the coarse tick count the server keeps
                // its time with, and for the query's way to the server - and the
                // reset before the answer was due. A later reset may follow an
                // answer the client did not read in time: the session is idle
                // again once it is sent, and a reset takes what was received but
                // not read with it. Under the load of three runs of the suite at
                // once, queries sent after 72 and 184 ms were reset after 6.9 s,
                // 2.3 s after their answers were due (2026-12-07).
                if (sent < IdleFor.TotalMilliseconds / 2 &&
                    resetAt - sent < (3 * IdleFor).TotalMilliseconds)
                {
                    Assert.Fail($"the query sent {sent} ms after the connect began was answered with a reset {resetAt} ms after the connect began, before its answer was due; a session is not idle while a request is being processed (RFC 8490 §6.3)");
                }

                return $"the query sent {sent} ms after the connect began was reset, {resetAt} ms after the connect began";

            }
            catch (OperationCanceledException)
            {
                return $"the query got neither an answer nor a reset within {(3 * IdleFor + Wait).TotalSeconds} s";
            }

        }


        [Test]
        public async Task BeforeASession_TheReadTimeoutStillClosesGracefully()
        {

            // RFC 8490 §5: without a session "standard DNS-over-TCP inactivity
            // timeout handling is in effect" - a FIN, as before, not a RST.
            var server = await StartServer(new DNSServerOptions {
                                               TCPReadTimeout        = TimeSpan.FromMilliseconds(500),
                                               DSOInactivityTimeout  = TimeSpan.FromMilliseconds(100),
                                               DSOMinimumAbortDelay  = TimeSpan.FromMilliseconds(100)
                                           });

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                await ExpectAnswer(stream, 0x0105);

                using var timeout = new CancellationTokenSource(Wait);

                Assert.That(await stream.ReadAsync(new Byte[1], timeout.Token), Is.Zero, "closed gracefully");

            }
            finally
            {
                await server.Stop();
            }

        }


        [Test]
        public void TheDeadline_FollowsTheTimersOfRFC8490()
        {

            const UInt32 Infinity = DSOKeepaliveTLV.Infinity;

            static Int64? At(Boolean Established = true, Boolean Busy = false, Int64 LastActivity = 1000, Int64 LastMessage = 1000,
                             UInt32 Inactivity = 15_000, UInt32 Keepalive = 3_600_000, Int64? RetryDelaySentAt = null, Boolean LongLived = false)

                => DNSStreamSession.Deadline(Established, Busy, LongLived, LastActivity, LastMessage, Inactivity, Keepalive, RetryDelaySentAt, 5_000, 5_000)?.At;

            Assert.That(At(Established: false),                         Is.Null,         "no session: the read timeout keeps the time");
            Assert.That(At(),                                           Is.EqualTo(31_000), "twice the inactivity timeout");
            Assert.That(At(Inactivity: 1_000),                          Is.EqualTo(6_000),  "but five seconds at least");
            Assert.That(At(Inactivity: 0),                              Is.EqualTo(6_000),  "an inactivity timeout of zero, too");
            Assert.That(At(Busy: true),                                 Is.Null,         "no timer runs while a request is processed (§6.3)");
            Assert.That(At(Inactivity: Infinity, Keepalive: Infinity),  Is.Null,         "infinity is no deadline");
            Assert.That(At(Inactivity: Infinity, Keepalive: 10_000),    Is.EqualTo(21_000), "twice the keepalive interval");

            // A Keepalive is a message but no activity: it moves the keepalive
            // deadline, not the inactivity deadline.
            Assert.That(At(LastActivity: 1000, LastMessage: 50_000, Keepalive: 10_000), Is.EqualTo(31_000));
            Assert.That(At(LastActivity: 1000, LastMessage: 2_000,  Keepalive: 10_000), Is.EqualTo(22_000));

            // A subscription is an operation in progress: no inactivity, but the
            // client must still keep the session alive (§6.3, §6.5.1).
            Assert.That(At(LongLived: true),                                       Is.EqualTo(7_201_000), "a subscription suspends the inactivity timer only");
            Assert.That(At(LongLived: true, Keepalive: 10_000),                    Is.EqualTo(21_000));
            Assert.That(At(LongLived: true, Keepalive: Infinity),                  Is.Null);

            // After a Retry Delay only the grace period counts, busy or not.
            Assert.That(At(RetryDelaySentAt: 7_000, Busy: true, Inactivity: Infinity, Keepalive: Infinity), Is.EqualTo(12_000));

        }

        #endregion

        #region Stopping the server

        [Test]
        public async Task Stop_SendsARetryDelay_AndReturnsOnceTheClientHasClosed()
        {

            var server = await StartServer(new DNSServerOptions {
                                               DSORetryDelayOnStop  = TimeSpan.FromSeconds(7),
                                               DSOStopGracePeriod   = TimeSpan.FromSeconds(30)
                                           });

            var (client, stream) = await Connect(server);
            using var _ = client;

            await Establish(stream);

            var stopping   = Stopwatch.StartNew();
            var stop       = server.Stop();

            var retryDelay = await ReceiveDSO(stream);

            // RFC 8490 §7.2.1: unidirectional, NOERROR for "a routine shutdown or restart".
            Assert.That(retryDelay.Kind,          Is.EqualTo(DSOMessageKind.Unidirectional));
            Assert.That(retryDelay.ResponseCode,  Is.EqualTo(DNSResponseCodes.NoError));
            Assert.That(retryDelay.PrimaryTLV,    Is.TypeOf<DSORetryDelayTLV>());
            Assert.That(((DSORetryDelayTLV) retryDelay.PrimaryTLV!).Delay, Is.EqualTo(TimeSpan.FromSeconds(7)));

            Assert.That(stop.IsCompleted, Is.False, "Stop waits for the client to close");

            client.Close();

            await stop.WaitAsync(Wait);

            Assert.That(stopping.Elapsed, Is.LessThan(TimeSpan.FromSeconds(15)), "Stop returned once the client had closed, not after the grace period");

        }


        [Test]
        public async Task AfterARetryDelay_RequestsAreIgnored_AndAClientThatStaysIsAborted()
        {

            var server = await StartServer(new DNSServerOptions { DSOStopGracePeriod = TimeSpan.FromMilliseconds(800) });

            var (client, stream) = await Connect(server);
            using var _ = client;

            await Establish(stream);

            var stop = server.Stop();

            Assert.That((await ReceiveDSO(stream)).PrimaryTLV, Is.TypeOf<DSORetryDelayTLV>());

            // RFC 8490 §6.6.1.1: "MUST silently ignore such incoming requests".
            await Send(stream, Query(0x0106));

            await ExpectReset(stream, "a client that stays after a Retry Delay");

            await stop.WaitAsync(Wait);

        }


        [Test]
        public async Task Stop_DoesNotWait_ForConnectionsWithoutASession()
        {

            var server = await StartServer(new DNSServerOptions { DSOStopGracePeriod = TimeSpan.FromSeconds(30) });

            var (client, stream) = await Connect(server);
            using var _ = client;

            await ExpectAnswer(stream, 0x0107);

            var stopping = Stopwatch.StartNew();

            await server.Stop().WaitAsync(Wait);

            Assert.That(stopping.Elapsed, Is.LessThan(TimeSpan.FromSeconds(5)));

        }

        #endregion

    }

}
