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

using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.HTTP3;
using org.GraphDefined.Vanaheimr.Hermod.HTTP3.Qpack;
using org.GraphDefined.Vanaheimr.Hermod.Quic;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Connection;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Core.Buffers;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Frames;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Packets;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Handshake;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP3.Security
{

    /// <summary>
    /// What goes over the wire with 0-RTT: that the request does leave in 0-RTT packets, by the limits
    /// and the SETTINGS remembered with the ticket (RFC 9000 §7.4.1, RFC 9114 §7.2.4.2), what happens to
    /// it when the server does not take them, and what of it is processed when (RFC 8470).
    /// </summary>
    [TestFixture]
    public class ZeroRttPacketTests
    {
        private const uint MaxEarly = 0xffffffff;

        #region Data

        private ServerCertificate _certificate = null!;
        private ServerResumptionCache _cache = null!;
        private List<string> _handled = null!;

        [SetUp]
        public void SetUp()
        {
            _certificate = ServerCertificate.CreateSelfSigned("localhost");
            _cache = new ServerResumptionCache();
            _handled = [];
        }

        [TearDown]
        public void TearDown() => _certificate.Dispose();

        private static bool IsZeroRtt(byte[] datagram) => (datagram[0] & 0xf0) == 0xd0; // QUIC v1, RFC 9000 §17.2

        private static bool Safe(Http3Request request) => request.Method.IsSafe;

        private Http3ServerConnection Server(TransportParameters? parameters = null, Func<Http3Request, bool>? acceptEarlyData = null,
                                             uint maxEarlyDataSize = MaxEarly, ulong? maxFieldSectionSize = null,
                                             ulong qpackMaxTableCapacity = 4096, bool requireRetry = false,
                                             IReadOnlyList<NamedGroup>? preferredGroups = null)
            => new(_certificate,
                   request =>
                   {
                       _handled.Add($"{request.Method} {request.Path.Split('?')[0]}");
                       return new Http3Response { Status = 200, Body = [.. request.Body] };
                   },
                   parameters, requireRetry: requireRetry, qpackMaxTableCapacity: qpackMaxTableCapacity,
                   preferredGroups: preferredGroups, resumptionCache: _cache, maxEarlyDataSize: maxEarlyDataSize,
                   maxFieldSectionSize: maxFieldSectionSize, acceptEarlyData: acceptEarlyData);

        private Http3ClientConnection Client(ResumptionTicket? ticket)
            => new("localhost",
                   certificateValidation: new CertificateValidationOptions { CustomTrustRoots = [_certificate.Certificate] },
                   resumptionTicket: ticket);

        /// <summary>
        /// Passes datagrams on until <paramref name="done"/>, and returns the client's.
        /// </summary>
        private static List<byte[]> Run(Http3ClientConnection client, Http3ServerConnection server, Func<bool> done, int rounds = 40)
        {
            var sent = new List<byte[]>();
            for (int round = 0; round < rounds && !done(); round++)
            {
                foreach (byte[] datagram in client.GetDatagramsToSend().ToArray())
                {
                    sent.Add([.. datagram]);
                    server.ProcessDatagram(datagram);
                }
                foreach (byte[] datagram in server.GetDatagramsToSend().ToArray())
                    client.ProcessDatagram(datagram);
            }
            return sent;
        }

        /// <summary>
        /// A ticket of a first connection to this server.
        /// </summary>
        private ResumptionTicket Ticket(Http3ServerConnection server)
        {
            using (server)
            using (Http3ClientConnection client = Client(null))
            {
                client.Start();
                client.InitializeHttp3();
                Run(client, server, () => client.HandshakeConfirmed && client.NewSessionTickets is [{ ApplicationState: not null }, ..]);
                Assert.That(client.NewSessionTickets, Is.Not.Empty);
                Assert.That(client.NewSessionTickets[0].ApplicationState, Is.Not.Null, "The server's SETTINGS go with the ticket.");
                return client.NewSessionTickets[0];
            }
        }

        private static Http3Response? Response(Http3ClientConnection client, ulong stream)
            => client.TryGetResponse(stream, out Http3Response? response) ? response : null;

        /// <summary>
        /// The very ticket, but the client remembers something else with it: what the server sends then
        /// falls short of it, though the server itself sees nothing amiss.
        /// </summary>
        private static ResumptionTicket Remembering(ResumptionTicket ticket, Action<TransportParameters>? change = null, byte[]? settings = null)
        {
            Assert.That(TransportParameters.TryDecode(ticket.PeerTransportParameters, out TransportParameters? parameters), Is.True);
            change?.Invoke(parameters!);
            return new ResumptionTicket(ticket.Psk, ticket.Identity, ticket.AgeAdd, ticket.CipherSuite, ticket.ServerName,
                                        ticket.LifetimeSeconds, ticket.MaxEarlyDataSize, parameters!.Encode(), ticket.ReceivedAt,
                                        ticket.ServerKeyPin)
                   { ApplicationState = settings ?? ticket.ApplicationState };
        }

        private static byte[] Settings(params (ulong Id, ulong Value)[] settings)
        {
            var writer = new BufferWriter();
            foreach ((ulong id, ulong value) in settings)
            {
                writer.WriteVarInt(id);
                writer.WriteVarInt(value);
            }
            return writer.WrittenSpan.ToArray();
        }

        #endregion

        #region The request in the first flight

        [Test]
        public void TheRequest_IsInTheFirstFlight_AndHandledFromItAlone()
        {
            ResumptionTicket ticket = Ticket(Server());
            using Http3ServerConnection server = Server(acceptEarlyData: Safe);
            using Http3ClientConnection client = Client(ticket);
            client.Start();
            client.InitializeHttp3();
            ulong stream = client.SendRequest(Http3Request.Get("localhost", "/early"));

            byte[][] firstFlight = [.. client.GetDatagramsToSend()];
            Assert.That(firstFlight.Any(IsZeroRtt), Is.True, "The request goes along with the ClientHello.");
            foreach (byte[] datagram in firstFlight)
                server.ProcessDatagram(datagram);
            Assert.That(_handled, Is.EqualTo(new[] { "GET /early" }), "Without another round trip.");

            Run(client, server, () => Response(client, stream) is not null);
            Assert.That(Response(client, stream)?.Status, Is.EqualTo(200));
            Assert.That(client.EarlyDataAccepted, Is.True);
            Assert.That(_handled, Has.Count.EqualTo(1));
        }

        [Test]
        public void WithoutConsent_TheRequestWaitsForTheHandshake([Values] bool streaming)
        {
            // RFC 8470 §3: absent explicit information no request is processed before the handshake is complete.
            ResumptionTicket ticket = Ticket(Server());
            using Http3ServerConnection server = !streaming
                ? Server()
                : new Http3ServerConnection(_certificate,
                                            (request, _, _) =>
                                            {
                                                _handled.Add($"{request.Method} {request.Path}");
                                                return Task.FromResult(new Http3Response { Status = 200 });
                                            },
                                            resumptionCache: _cache, maxEarlyDataSize: MaxEarly);
            using Http3ClientConnection client = Client(ticket);
            client.Start();
            client.InitializeHttp3();
            ulong stream = client.SendRequest(Http3Request.Get("localhost", "/early"));

            byte[][] firstFlight = [.. client.GetDatagramsToSend()];
            Assert.That(firstFlight.Any(IsZeroRtt), Is.True);
            foreach (byte[] datagram in firstFlight)
                server.ProcessDatagram(datagram);
            Assert.That(server.EarlyDataAccepted, Is.True, "It is accepted, and read ...");
            Assert.That(_handled, Is.Empty, "... but not handled yet.");

            Run(client, server, () => Response(client, stream) is not null);
            Assert.That(Response(client, stream)?.Status, Is.EqualTo(200));
            Assert.That(_handled, Is.EqualTo(new[] { "GET /early" }));
        }

        [Test]
        public void APost_IsNotSentAsEarlyData()
        {
            // RFC 8470 §4: no unsafe method in early data. The GET beside it goes ahead.
            ResumptionTicket ticket = Ticket(Server());
            using Http3ServerConnection server = Server(acceptEarlyData: _ => true);
            using Http3ClientConnection client = Client(ticket);
            client.Start();
            client.InitializeHttp3();
            ulong post = client.SendRequest(new Http3Request(HTTPMethod.POST, URIScheme.https, "localhost", "/order") { Body = [1, 2, 3] });
            byte[][] flight = [.. client.GetDatagramsToSend()];
            foreach (byte[] datagram in flight)
                server.ProcessDatagram(datagram);
            Assert.That(server.EarlyDataAccepted, Is.True);
            Assert.That(_handled, Is.Empty, "This server would have handled it at once.");

            ulong get = client.SendRequest(Http3Request.Get("localhost", "/early"));
            foreach (byte[] datagram in client.GetDatagramsToSend().ToArray())
                server.ProcessDatagram(datagram);
            Assert.That(_handled, Is.EqualTo(new[] { "GET /early" }));

            Run(client, server, () => Response(client, post) is not null && Response(client, get) is not null);
            Assert.That(Response(client, post)?.Body, Is.EqualTo(new byte[] { 1, 2, 3 }));
            Assert.That(_handled, Is.EqualTo(new[] { "GET /early", "POST /order" }));
        }

        [Test]
        public void LostEarlyData_IsSentAgain()
        {
            ResumptionTicket ticket = Ticket(Server());
            using Http3ServerConnection server = Server(acceptEarlyData: Safe);
            using Http3ClientConnection client = Client(ticket);
            client.Start();
            client.InitializeHttp3();
            ulong stream = client.SendRequest(Http3Request.Get("localhost", "/early"));
            int lost = 0;
            foreach (byte[] datagram in client.GetDatagramsToSend().ToArray())
                if (IsZeroRtt(datagram))
                    lost++;
                else
                    server.ProcessDatagram(datagram);
            Assert.That(lost, Is.Positive);

            for (int k = 0; k < 400 && Response(client, stream) is null; k++)
            {
                client.CheckTimeouts();
                Run(client, server, () => false, rounds: 1);
                Thread.Sleep(5);
            }
            Assert.That(Response(client, stream)?.Status, Is.EqualTo(200));
            Assert.That(client.EarlyDataAccepted, Is.True);
            Assert.That(_handled, Has.Count.EqualTo(1));
        }

        #endregion

        #region The remembered limits (RFC 9000 §7.4.1)

        [Test]
        public void EarlyData_StaysWithinTheRememberedLimits([Values("stream", "connection", "streams")] string limit)
        {
            TransportParameters Limits() => limit switch
            {
                "stream"     => new TransportParameters { InitialMaxStreamDataBidiRemoteValue = 300 },
                "connection" => new TransportParameters { InitialMaxDataValue = 300 },
                _            => new TransportParameters { InitialMaxStreamsBidiValue = 1 },
            };
            ResumptionTicket ticket = Ticket(Server(Limits()));
            using Http3ServerConnection server = Server(Limits(), Safe);
            using Http3ClientConnection client = Client(ticket);
            client.Start();
            ulong stream = client.SendRequest(Http3Request.Get("localhost", "/early?" + new string('x', limit == "streams" ? 10 : 2000)));
            if (limit == "streams")
                Assert.That(() => client.SendRequest(Http3Request.Get("localhost", "/second")), Throws.TypeOf<QuicStreamLimitException>());

            byte[][] early = [.. client.GetDatagramsToSend().Where(datagram => { server.ProcessDatagram(datagram); return IsZeroRtt(datagram); })];
            Assert.That(early, Has.Length.EqualTo(1));
            if (limit != "streams")
                Assert.That(early[0], Has.Length.InRange(300, 360), "As much as the limit allows, and no more.");

            client.InitializeHttp3();
            Run(client, server, () => Response(client, stream) is not null);
            Assert.That(Response(client, stream)?.Status, Is.EqualTo(200), "The rest follows as the server grants more.");
            Assert.That(server.Quic.LocalCloseErrorCode, Is.Null);
        }

        [Test]
        public void AServerThatLoweredALimit_RejectsEarlyData_AndTheRequestIsSentByTheNewOnes(
            [Values("data", "stream data", "streams", "none")] string lowered)
        {
            ResumptionTicket ticket = Ticket(Server());
            TransportParameters parameters = lowered switch
            {
                "data"        => new TransportParameters { InitialMaxDataValue = 300 },
                "stream data" => new TransportParameters { InitialMaxStreamDataBidiRemoteValue = 300 },
                "streams"     => new TransportParameters { InitialMaxStreamsBidiValue = 1 },
                _             => new TransportParameters(),
            };
            using Http3ServerConnection server = Server(parameters, Safe);
            using Http3ClientConnection client = Client(ticket);
            client.Start();
            client.InitializeHttp3();
            ulong[] streams = [.. Enumerable.Range(1, 3).Select(k => client.SendRequest(Http3Request.Get("localhost", $"/{k}?" + new string('x', 2000))))];
            List<byte[]> sent = Run(client, server, () => streams.All(stream => Response(client, stream) is not null), rounds: 80);

            Assert.That(sent.Count(IsZeroRtt), Is.GreaterThan(3));
            Assert.That(client.EarlyDataAccepted, Is.EqualTo(lowered == "none"));
            Assert.That(server.Quic.LocalCloseErrorCode, Is.Null, $"The client went beyond a limit: {server.Quic.LocalCloseReason}");
            Assert.That(streams.Select(stream => Response(client, stream)?.Status), Is.All.EqualTo(200));
            Assert.That(_handled, Is.EquivalentTo(new[] { "GET /1", "GET /2", "GET /3" }), "Each once.");
        }

        [Test]
        public void EarlyDataAcceptedWithALoweredLimit_IsAProtocolViolation()
        {
            ResumptionTicket ticket = Remembering(Ticket(Server()), parameters => parameters.InitialMaxDataValue++);
            using Http3ServerConnection server = Server(acceptEarlyData: Safe);
            using Http3ClientConnection client = Client(ticket);
            client.Start();
            client.SendRequest(Http3Request.Get("localhost", "/early"));
            Run(client, server, () => client.Quic.LocalCloseErrorCode is not null);

            Assert.That(client.Quic.LocalCloseErrorCode, Is.EqualTo((ulong)TransportError.ProtocolViolation));
            Assert.That(client.Quic.LocalCloseReason, Does.Contain("initial_max_data"));
        }

        #endregion

        #region The remembered SETTINGS (RFC 9114 §7.2.4.2, RFC 9204 §3.2.3)

        [Test]
        public void AServerWithOtherSettings_AcceptsEarlyDataOnlyWhereTheyKeepTheirPromise(
            [Values("same", "larger section", "smaller section", "no section", "other table")] string change)
        {
            ResumptionTicket ticket = Ticket(Server(maxFieldSectionSize: 8000));
            using Http3ServerConnection server = Server(
                acceptEarlyData: Safe,
                maxFieldSectionSize: change switch { "larger section" => 9000, "smaller section" => 7000, "no section" => null, _ => 8000 },
                qpackMaxTableCapacity: change == "other table" ? 8192UL : 4096);
            using Http3ClientConnection client = Client(ticket);
            client.Start();
            client.InitializeHttp3();
            ulong stream = client.SendRequest(Http3Request.Get("localhost", "/early"));
            Run(client, server, () => Response(client, stream) is not null && client.HandshakeConfirmed);

            Assert.That(client.EarlyDataAccepted, Is.EqualTo(change is "same" or "larger section"));
            Assert.That(Response(client, stream)?.Status, Is.EqualTo(200));
            Assert.That(client.Quic.LocalCloseErrorCode, Is.Null);
        }

        [TestCase(Http3Setting.MaxFieldSectionSize,   20000UL, Http3Error.SettingsError)]
        [TestCase(Http3Setting.QpackBlockedStreams,   20000UL, Http3Error.SettingsError)]
        [TestCase(Http3Setting.EnableConnectProtocol, 1UL,     Http3Error.SettingsError)]
        [TestCase(Http3Setting.H3Datagram,            1UL,     Http3Error.SettingsError)]
        [TestCase(Http3Setting.QpackMaxTableCapacity, 100UL,   Http3Error.QpackDecoderStreamError)]
        public void EarlyDataAcceptedWithLoweredSettings_IsAConnectionError(ulong setting, ulong remembered, ulong error)
        {
            ResumptionTicket ticket = Remembering(Ticket(Server(maxFieldSectionSize: 8000)),
                                                  settings: Settings((Http3Setting.MaxFieldSectionSize, setting == Http3Setting.MaxFieldSectionSize ? remembered : 8000),
                                                                     (setting == Http3Setting.MaxFieldSectionSize ? 0x21UL : setting, remembered)));
            using Http3ServerConnection server = Server(acceptEarlyData: Safe, maxFieldSectionSize: 8000);
            using Http3ClientConnection client = Client(ticket);
            client.Start();
            client.InitializeHttp3();
            client.SendRequest(Http3Request.Get("localhost", "/early"));
            Run(client, server, () => client.Quic.LocalCloseErrorCode is not null);

            Assert.That(client.EarlyDataAccepted, Is.True);
            Assert.That(client.Quic.LocalCloseErrorCode, Is.EqualTo(error));
        }

        [Test]
        public void TheRememberedFieldSectionLimit_HoldsForEarlyData()
        {
            ResumptionTicket ticket = Ticket(Server(maxFieldSectionSize: 500));
            using Http3ClientConnection client = Client(ticket);
            client.Start();
            Assert.That(() => client.SendRequest(Http3Request.Get("localhost", "/" + new string('x', 600))), Throws.ArgumentException);
            Assert.That(() => client.SendRequest(Http3Request.Get("localhost", "/early")), Throws.Nothing);
        }

        #endregion

        #region HelloRetryRequest and Retry

        [Test]
        public void AfterAHelloRetryRequest_NothingMoreGoesOutAsEarlyData()
        {
            // RFC 9001 §4.6.2: a HelloRetryRequest rejects 0-RTT. The client offers P-384, but sends no key for it.
            ResumptionTicket ticket = Ticket(Server());
            using Http3ServerConnection server = Server(acceptEarlyData: Safe, preferredGroups: [NamedGroup.Secp384r1]);
            using Http3ClientConnection client = Client(ticket);
            client.Start();
            client.InitializeHttp3();
            ulong first = client.SendRequest(Http3Request.Get("localhost", "/first"));
            List<byte[]> flight = Run(client, server, () => false, rounds: 1);
            Assert.That(flight.Any(IsZeroRtt), Is.True);

            ulong second = client.SendRequest(Http3Request.Get("localhost", "/second"));
            List<byte[]> rest = Run(client, server, () => Response(client, first) is not null && Response(client, second) is not null);
            Assert.That(rest.Any(IsZeroRtt), Is.False);
            Assert.That(client.EarlyDataAccepted, Is.False);
            Assert.That(_handled, Is.EquivalentTo(new[] { "GET /first", "GET /second" }));
        }

        [Test]
        public void AfterARetry_TheRequestGoesOutAsEarlyDataAgain()
        {
            // RFC 9000 §17.2.3: the server has dropped the first packets; the client should send the data
            // again in 0-RTT packets, and with new packet numbers.
            ResumptionTicket ticket = Ticket(Server());
            using Http3ServerConnection server = Server(acceptEarlyData: Safe, requireRetry: true);
            using Http3ClientConnection client = Client(ticket);
            client.Start();
            client.InitializeHttp3();
            ulong stream = client.SendRequest(Http3Request.Get("localhost", "/early"));
            Assert.That(Run(client, server, () => false, rounds: 1).Any(IsZeroRtt), Is.True);
            Assert.That(_handled, Is.Empty);

            byte[][] second = [.. client.GetDatagramsToSend()];
            Assert.That(second.Any(IsZeroRtt), Is.True);
            foreach (byte[] datagram in second)
                server.ProcessDatagram(datagram);
            Assert.That(_handled, Is.EqualTo(new[] { "GET /early" }));

            Run(client, server, () => Response(client, stream) is not null);
            Assert.That(Response(client, stream)?.Status, Is.EqualTo(200));
            Assert.That(client.EarlyDataAccepted, Is.True);
            Assert.That(server.Quic.LargestReceivedForTest, Is.GreaterThanOrEqualTo(1), "Packet number 0 was not used twice.");
        }

        #endregion

        #region Frames that do not belong in a 0-RTT packet (RFC 9000 §12.5)

        private static IEnumerable<TestCaseData> Frames()
        {
            yield return new TestCaseData(PingFrame.Instance, true).SetArgDisplayNames("PING");
            yield return new TestCaseData(new AckFrame([new PacketNumberRange(0, 0)], 0), false).SetArgDisplayNames("ACK");
            yield return new TestCaseData(new CryptoFrame(0, new byte[] { 1 }), false).SetArgDisplayNames("CRYPTO");
            yield return new TestCaseData(new NewTokenFrame(new byte[] { 1 }), false).SetArgDisplayNames("NEW_TOKEN");
            yield return new TestCaseData(new PathResponseFrame(1), false).SetArgDisplayNames("PATH_RESPONSE");
            yield return new TestCaseData(new RetireConnectionIdFrame(0), false).SetArgDisplayNames("RETIRE_CONNECTION_ID");
            yield return new TestCaseData(HandshakeDoneFrame.Instance, false).SetArgDisplayNames("HANDSHAKE_DONE");
        }

        [TestCaseSource(nameof(Frames))]
        public void AFrameInAZeroRttPacket(Frame frame, bool allowed)
        {
            ResumptionTicket ticket = Ticket(Server());
            using Http3ServerConnection server = Server();
            using Http3ClientConnection client = Client(ticket);
            client.Start();
            foreach (byte[] datagram in client.GetDatagramsToSend().ToArray())
                server.ProcessDatagram(datagram);
            server.ProcessDatagram(client.Quic.BuildZeroRttPacketForTest(frame));

            Assert.That(server.EarlyDataAccepted, Is.True);
            Assert.That(server.Quic.LocalCloseErrorCode, Is.EqualTo(allowed ? null : (ulong?)TransportError.ProtocolViolation));
        }

        #endregion
    }

}
