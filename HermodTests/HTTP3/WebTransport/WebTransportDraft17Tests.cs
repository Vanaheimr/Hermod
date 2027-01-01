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

using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.HTTP3;
using org.GraphDefined.Vanaheimr.Hermod.HTTP3.WebTransport;
using org.GraphDefined.Vanaheimr.Hermod.HTTP3.Qpack;
using org.GraphDefined.Vanaheimr.Hermod.Quic;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Connection;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Core.Buffers;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Streams;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Handshake;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP3.WebTransport
{

    /// <summary>
    /// What draft-ietf-webtrans-http3-17 asks beyond draft-13, which was implemented until 2026-12-29:
    /// the choice of the draft, flow control within a session, resets that keep the stream header,
    /// and what ends a session or the connection.
    /// </summary>
    [TestFixture]
    public class WebTransportDraft17Tests
    {

        #region (helpers) Our client and our server

        private sealed class Pair : IDisposable
        {
            public required ServerCertificate      Certificate     { get; init; }
            public required Http3ClientConnection  Client          { get; init; }
            public required Http3ServerConnection  Server          { get; init; }
            public          List<WebTransportSession> ServerSessions { get; } = [];

            public void Pump(int rounds = 1)
            {
                for (int round = 0; round < rounds; round++)
                {
                    Client.CheckTimeouts();
                    foreach (byte[] datagram in Client.GetDatagramsToSend())
                        Server.ProcessDatagram(datagram);
                    foreach (byte[] datagram in Server.GetDatagramsToSend())
                        Client.ProcessDatagram(datagram);
                }
            }

            public (WebTransportSession Client, WebTransportSession Server) Open()
            {
                ulong id = Client.ConnectWebTransport("localhost", "/wt");
                Pump(5);
                Assert.That(Client.TryGetWebTransportSession(id, out WebTransportSession? session), Is.True, "the client's session");
                return (session!, ServerSessions[^1]);
            }

            /// <summary>
            /// The client's CONNECT stream, to write on it what our client would not.
            /// </summary>
            public QuicStream ConnectStream(WebTransportSession session) => Client.Quic.Streams[session.SessionId];

            public void Dispose()
            {
                Client.Dispose();
                Server.Dispose();
                Certificate.Dispose();
            }
        }

        private static Pair OpenPair(ulong serverMaxData = 1_048_576, ulong serverMaxStreams = 16, ulong clientLimits = 16,
                                     Func<Http3Request, string, bool>? originAllowed = null)
        {
            var cert = ServerCertificate.CreateSelfSigned("localhost");
            Pair? pair = null;
            var server = new Http3ServerConnection(cert, _ => new Http3Response { Status = 200, Body = [] },
                                                   webTransportMaxSessions: 4,
                                                   webTransportHandler: _ => session => pair!.ServerSessions.Add(session))
            {
                LocalInitialMaxData        = serverMaxData,
                LocalInitialMaxStreamsUni  = serverMaxStreams,
                LocalInitialMaxStreamsBidi = serverMaxStreams,
                WebTransportOriginAllowed  = originAllowed,
            };
            var client = new Http3ClientConnection("localhost",
                                                   certificateValidation: new CertificateValidationOptions { CustomTrustRoots = [cert.Certificate] },
                                                   webTransportMaxSessions: 4)
            {
                LocalInitialMaxData        = clientLimits * 65536,
                LocalInitialMaxStreamsUni  = clientLimits,
                LocalInitialMaxStreamsBidi = clientLimits,
            };
            pair = new Pair { Certificate = cert, Client = client, Server = server };
            client.Start();
            for (int round = 0; round < 20 && !client.HandshakeConfirmed; round++)
                pair.Pump();
            client.InitializeHttp3();
            pair.Pump(5);
            Assert.That(client.ServerSupportsWebTransport, Is.True, "the server's SETTINGS");
            return pair;
        }

        private static byte[] Capsule(ulong type, params byte[] value)
            => Http3Frames.Build(Http3FrameType.Data, WebTransportCapsule.Build(type, value));

        private static byte[] Limit(ulong type, ulong value)
            => Http3Frames.Build(Http3FrameType.Data, WebTransportCapsule.BuildVarIntCapsule(type, value));

        private static List<HeaderField> Decode(Http3Frame headers)
        {
            Assert.That(QpackDecoder.Decode(headers.Payload.Span, out List<HeaderField> fields), Is.EqualTo(QpackResult.Ok));
            return fields;
        }

        private static byte[] VarInts(params ulong[] values)
        {
            var writer = new BufferWriter(64);
            try
            {
                foreach (ulong value in values)
                    writer.WriteVarInt(value);
                return writer.WrittenSpan.ToArray();
            }
            finally { writer.Dispose(); }
        }

        #endregion

        #region (helpers) A raw client against our server

        private sealed class RawClient : IDisposable
        {
            public required ServerCertificate      Certificate  { get; init; }
            public required QuicClientConnection   Client       { get; init; }
            public required Http3ServerConnection  Server       { get; init; }
            public          List<WebTransportSession> Sessions  { get; } = [];
            public          QuicStream?            Control      { get; private set; }

            public void Pump(int rounds = 5)
            {
                for (int round = 0; round < rounds; round++)
                {
                    Client.CheckLossDetectionTimeout();
                    foreach (byte[] datagram in Client.GetDatagramsToSend())
                        Server.ProcessDatagram(datagram);
                    foreach (byte[] datagram in Server.GetDatagramsToSend())
                        Client.ProcessDatagram(datagram);
                }
            }

            public void SendSettings(params ulong[] idsAndValues)
            {
                Control = Client.OpenUnidirectionalStream();
                Control.Write([(byte)Http3StreamType.Control]);
                Control.Write(Http3Frames.Build(Http3FrameType.Settings, VarInts([Http3Setting.H3Datagram, 1, .. idsAndValues])));
            }

            public QuicStream Connect(string protocol, params HeaderField[] more)
            {
                QuicStream stream = Client.OpenBidirectionalStream();
                stream.Write(Http3Frames.Build(Http3FrameType.Headers, QpackEncoder.Encode([
                    new(":method", "CONNECT"), new(":scheme", "https"), new(":authority", "localhost"),
                    new(":path", "/wt"), new(":protocol", protocol), .. more])));
                return stream;
            }

            public static int? Status(QuicStream stream)
            {
                if (!Http3Frames.TryReadAll(stream.Read(), out List<Http3Frame> frames, out _) || frames.Count == 0)
                    return null;
                return int.Parse(Decode(frames[0]).First(h => h.Name == ":status").Value);
            }

            public void Dispose()
            {
                Client.Dispose();
                Server.Dispose();
                Certificate.Dispose();
            }
        }

        private static RawClient OpenRawClient(bool resetStreamAt = true)
        {
            var cert = ServerCertificate.CreateSelfSigned("localhost");
            RawClient? raw = null;
            var server = new Http3ServerConnection(cert, _ => new Http3Response { Status = 200, Body = [] },
                                                   webTransportMaxSessions: 4,
                                                   webTransportHandler: _ => session => raw!.Sessions.Add(session));
            var client = new QuicClientConnection("localhost",
                                                  new TransportParameters { MaxDatagramFrameSizeValue = 65535, ResetStreamAtSupported = resetStreamAt },
                                                  certificateValidation: new CertificateValidationOptions { CustomTrustRoots = [cert.Certificate] });
            raw = new RawClient { Certificate = cert, Client = client, Server = server };
            client.Start();
            for (int round = 0; round < 20 && !client.HandshakeConfirmed; round++)
                raw.Pump(1);
            Assert.That(client.HandshakeConfirmed, Is.True);
            return raw;
        }

        #endregion

        #region (helpers) A raw server against our client

        private sealed class RawServer : IDisposable
        {
            public required ServerCertificate      Certificate  { get; init; }
            public required Http3ClientConnection  Client       { get; init; }
            public required QuicServerConnection   Server       { get; init; }

            public void Pump(int rounds = 5)
            {
                for (int round = 0; round < rounds; round++)
                {
                    Client.CheckTimeouts();
                    foreach (byte[] datagram in Client.GetDatagramsToSend())
                        Server.ProcessDatagram(datagram);
                    foreach (byte[] datagram in Server.GetDatagramsToSend())
                        Client.ProcessDatagram(datagram);
                }
            }

            public void Dispose()
            {
                Client.Dispose();
                Server.Dispose();
                Certificate.Dispose();
            }
        }

        private static RawServer OpenRawServer(ulong[] settings, bool resetStreamAt = true)
        {
            var cert = ServerCertificate.CreateSelfSigned("localhost");
            var client = new Http3ClientConnection("localhost",
                                                   certificateValidation: new CertificateValidationOptions { CustomTrustRoots = [cert.Certificate] },
                                                   webTransportMaxSessions: 4);
            var server = new QuicServerConnection(cert, new TransportParameters { MaxDatagramFrameSizeValue = 65535, ResetStreamAtSupported = resetStreamAt });
            var raw = new RawServer { Certificate = cert, Client = client, Server = server };
            client.Start();
            for (int round = 0; round < 20 && !client.HandshakeConfirmed; round++)
                raw.Pump(1);
            client.InitializeHttp3();
            QuicStream control = server.OpenUnidirectionalStream();
            control.Write([(byte)Http3StreamType.Control]);
            control.Write(Http3Frames.Build(Http3FrameType.Settings,
                                            VarInts([Http3Setting.H3Datagram, 1, Http3Setting.EnableConnectProtocol, 1, .. settings])));
            raw.Pump();
            return raw;
        }

        #endregion


        #region The draft in use (§3.1, §7.1)

        [TestCase(new[] { WebTransportConstants.SettingEnabled, WebTransportConstants.SettingMaxSessionsDraft07 }, "webtransport-h3", WebTransportVersion.Draft17)]
        [TestCase(new[] { WebTransportConstants.SettingEnabledDraft15, WebTransportConstants.SettingMaxSessions }, "webtransport-h3", WebTransportVersion.Draft15)]
        [TestCase(new[] { WebTransportConstants.SettingMaxSessions, WebTransportConstants.SettingMaxSessionsDraft07 }, "webtransport", WebTransportVersion.Draft13)]
        [TestCase(new[] { WebTransportConstants.SettingMaxSessionsDraft07 }, "webtransport", WebTransportVersion.Draft07)]
        [TestCase(new ulong[0], "webtransport-h3", WebTransportVersion.Draft17)]
        [TestCase(new ulong[0], "webtransport", WebTransportVersion.Draft07)]
        public void TheServerTakesTheHighestDraftTheClientSpeaks(ulong[] settings, string token, WebTransportVersion expected)
        {
            using RawClient raw = OpenRawClient();
            raw.SendSettings([.. settings.SelectMany(id => new[] { id, 1UL })]);
            QuicStream connect = raw.Connect(token);
            raw.Pump();

            Assert.That(RawClient.Status(connect), Is.EqualTo(200));
            Assert.That(raw.Sessions.Single().Version, Is.EqualTo(expected));
        }

        [TestCase(new[] { WebTransportConstants.SettingEnabled, WebTransportConstants.SettingMaxSessions }, "webtransport-h3")]
        [TestCase(new[] { WebTransportConstants.SettingEnabledDraft15 }, "webtransport-h3")]
        [TestCase(new[] { WebTransportConstants.SettingMaxSessions }, "webtransport")]
        [TestCase(new[] { WebTransportConstants.SettingMaxSessionsDraft07 }, "webtransport")]
        public void TheClientAsksInTheDraftTheServerSpeaks(ulong[] settings, string expectedToken)
        {
            using RawServer raw = OpenRawServer([.. settings.SelectMany(id => new[] { id, 1UL })]);
            ulong id = raw.Client.ConnectWebTransport("localhost", "/wt");
            raw.Pump();

            Assert.That(Http3Frames.TryReadAll(raw.Server.Streams[id].Read(), out List<Http3Frame> frames, out _), Is.True);
            Assert.That(Decode(frames[0]).Single(h => h.Name == ":protocol").Value, Is.EqualTo(expectedToken));
        }

        [Test]
        public void AWebTransportRequest_WaitsForTheClientsSettings()
        {
            using RawClient raw = OpenRawClient();
            QuicStream connect = raw.Connect("webtransport-h3");
            // What belongs to the session may be here before it as well (§4.6), and keeps its order.
            for (byte i = 1; i <= 3; i++)
            {
                QuicStream early = raw.Client.OpenUnidirectionalStream();
                early.Write([.. VarInts(WebTransportConstants.UniStreamType, connect.Id.Value), i]);
                early.Finish();
            }
            raw.Client.TrySendDatagram([.. VarInts(connect.Id.Value / 4), 42]);
            raw.Pump();
            Assert.That(raw.Sessions, Is.Empty, "the draft is not known yet");
            Assert.That(connect.Read(), Is.Empty, "no answer yet");

            raw.SendSettings(WebTransportConstants.SettingEnabled, 1);
            raw.Pump();
            Assert.That(RawClient.Status(connect), Is.EqualTo(200));
            WebTransportSession session = raw.Sessions.Single();
            for (byte i = 1; i <= 3; i++)
                Assert.That(session.AcceptUnidirectionalStream()?.Read(), Is.EqualTo(new[] { i }));
            Assert.That(session.TryReceiveDatagram(out byte[]? datagram), Is.True);
            Assert.That(datagram, Is.EqualTo(new byte[] { 42 }));
        }

        [Test]
        public void AServerThatEnablesMoreThanOne_IsASettingsError()
        {
            using RawServer raw = OpenRawServer([WebTransportConstants.SettingEnabled, 2]);
            Assert.That(raw.Client.Quic.LocalCloseErrorCode, Is.EqualTo(Http3Error.SettingsError));
        }

        /// <summary>
        /// Draft-17 cannot do without RESET_STREAM_AT (§3.1); browsers of older drafts may lack it.
        /// </summary>
        [Test]
        public void WithoutResetStreamAt_ThereIsNoDraft17()
        {
            using RawClient current = OpenRawClient(resetStreamAt: false);
            current.SendSettings(WebTransportConstants.SettingEnabled, 1);
            QuicStream refused = current.Connect("webtransport-h3");
            current.Pump();
            Assert.That(RawClient.Status(refused), Is.EqualTo(400));

            using RawClient old = OpenRawClient(resetStreamAt: false);
            old.SendSettings(WebTransportConstants.SettingMaxSessionsDraft07, 1);
            QuicStream accepted = old.Connect("webtransport");
            old.Pump();
            Assert.That(RawClient.Status(accepted), Is.EqualTo(200));

            using RawServer server = OpenRawServer([WebTransportConstants.SettingEnabled, 1], resetStreamAt: false);
            Assert.That(server.Client.ServerSupportsWebTransport, Is.False);
        }

        [Test]
        public void AForeignOrigin_IsForbidden()
        {
            using Pair pair = OpenPair(originAllowed: (_, origin) => origin == "https://good.example");
            ulong bad = pair.Client.ConnectWebTransport("localhost", "/wt", [new("origin", "https://bad.example")]);
            pair.Pump(5);
            Assert.That(pair.Client.WebTransportConnectStatus(bad), Is.EqualTo(403));

            ulong good = pair.Client.ConnectWebTransport("localhost", "/wt", [new("origin", "https://good.example")]);
            pair.Pump(5);
            Assert.That(pair.Client.WebTransportConnectStatus(good), Is.EqualTo(200));
        }

        #endregion

        #region The application protocol (§3.3)

        [TestCase("\"chat\"",   false, null)]
        [TestCase("\"other\"",  false, WebTransportConstants.AlpnError)]
        [TestCase(null,         false, null)]
        [TestCase("chat",       false, null)] // a token, not a string: as if it were not there
        [TestCase(null,         true,  WebTransportConstants.AlpnError)]
        [TestCase("chat",       true,  WebTransportConstants.AlpnError)]
        public void AProtocolTheClientDidNotOffer_EndsTheSession(string? answer, bool required, ulong? expected)
        {
            using RawServer raw = OpenRawServer([WebTransportConstants.SettingEnabled, 1]);
            ulong id = raw.Client.ConnectWebTransport("localhost", "/wt", availableProtocols: ["chat"], requireProtocol: required);
            raw.Pump();
            List<HeaderField> fields = [new(":status", "200")];
            if (answer is not null)
                fields.Add(new("wt-protocol", answer));
            QuicStream connect = raw.Server.Streams[id];
            connect.Write(Http3Frames.Build(Http3FrameType.Headers, QpackEncoder.Encode(fields)));
            raw.Pump();

            Assert.That(raw.Client.TryGetWebTransportSession(id, out WebTransportSession? session), Is.True);
            Assert.That(session!.SessionErrorCode, Is.EqualTo(expected));
            Assert.That(session.IsClosed, Is.EqualTo(expected is not null));
            Assert.That(connect.PeerResetErrorCode, Is.EqualTo(expected));
        }

        #endregion

        #region Flow control (§5)

        [Test]
        public void DataBeyondTheSessionsLimit_WaitsUntilTheReaderHasRead()
        {
            using Pair pair = OpenPair(serverMaxData: 1000);
            (WebTransportSession client, WebTransportSession server) = pair.Open();

            byte[] sent = [.. Enumerable.Range(0, 10_000).Select(i => (byte)(i * 7))];
            WebTransportStream first  = client.OpenUnidirectionalStream()!;
            WebTransportStream second = client.OpenBidirectionalStream()!;
            first.Write(sent.AsSpan(0, 6000));
            first.Finish();
            second.Write(sent.AsSpan(6000));
            second.Finish();
            pair.Pump(10);

            Assert.That(first.BlockedBytes + second.BlockedBytes, Is.EqualTo(9000));
            Assert.That(server.IsClosed, Is.False);

            WebTransportStream? uni = null, bidi = null;
            List<byte> one = [], two = [];
            for (int round = 0; round < 100 && (one.Count < 6000 || two.Count < 4000); round++)
            {
                uni  ??= server.AcceptUnidirectionalStream();
                bidi ??= server.AcceptBidirectionalStream();
                one.AddRange(uni?.Read() ?? []);
                two.AddRange(bidi?.Read() ?? []);
                pair.Pump();
            }
            pair.Pump(2);
            one.AddRange(uni!.Read());
            two.AddRange(bidi!.Read());
            Assert.That(one.Concat(two), Is.EqualTo(sent));
            Assert.That(uni.IsReceiveComplete && bidi.IsReceiveComplete, Is.True, "the FIN follows what waited");
            Assert.That(client.IsClosed || server.IsClosed, Is.False);
        }

        /// <summary>
        /// Both sides have to agree on what a reset stream used up, sent or not, read or not (§5.4).
        /// </summary>
        [Test]
        public void ResetStreams_UseUpWhatTheySent_AndNoMore([Values] bool sentFirst, [Values] bool readerStops)
        {
            using Pair pair = OpenPair(serverMaxData: 1000);
            (WebTransportSession client, WebTransportSession server) = pair.Open();

            for (int i = 0; i < 20; i++)
            {
                WebTransportStream stream = client.OpenUnidirectionalStream()!;
                Assert.That(stream, Is.Not.Null);
                stream.Write(new byte[1500]); // more than there is
                if (sentFirst)
                    pair.Pump(2);
                if (readerStops && sentFirst)
                    server.AcceptUnidirectionalStream()!.StopSending(3);
                else
                    stream.Reset(3);
                pair.Pump(4);
                server.AcceptUnidirectionalStream();
            }

            WebTransportStream last = client.OpenUnidirectionalStream()!;
            last.Write(new byte[1000]);
            pair.Pump(4);
            Assert.That(last.BlockedBytes, Is.Zero, "the whole window is there again");
            Assert.That(server.AcceptUnidirectionalStream()!.Read(), Has.Length.EqualTo(1000));
            Assert.That(client.SessionErrorCode ?? server.SessionErrorCode, Is.Null);
        }

        [Test]
        public void StreamsBeyondTheSessionsLimit_WaitUntilOneIsOver()
        {
            using Pair pair = OpenPair(serverMaxStreams: 2);
            (WebTransportSession client, WebTransportSession server) = pair.Open();

            WebTransportStream first = client.OpenUnidirectionalStream()!;
            Assert.That(client.OpenUnidirectionalStream(), Is.Not.Null);
            Assert.That(client.OpenUnidirectionalStream(), Is.Null);
            pair.Pump(5);
            Assert.That(client.OpenUnidirectionalStream(), Is.Null, "both are still open");

            first.Finish();
            pair.Pump(5);
            Assert.That(client.OpenUnidirectionalStream(), Is.Not.Null);
            Assert.That(server.IsClosed, Is.False);
        }

        [Test]
        public void DataBeyondWhatWasGranted_EndsTheSession()
        {
            using Pair pair = OpenPair(serverMaxData: 1000);
            (WebTransportSession client, WebTransportSession server) = pair.Open();
            WebTransportStream stream = client.OpenUnidirectionalStream()!;
            stream.Write(new byte[1000]);
            pair.Pump(5);
            Assert.That(server.IsClosed, Is.False, "the limit itself is fine, and the header does not count");

            pair.Client.Quic.Streams[stream.StreamId].Write([1]); // past our own accounting
            pair.Pump(5);
            Assert.That(server.SessionErrorCode, Is.EqualTo(WebTransportConstants.FlowControlError));
            Assert.That(client.SessionErrorCode, Is.EqualTo(WebTransportConstants.FlowControlError));
            Assert.That(pair.Server.Quic.IsClosing, Is.False, "the connection goes on");
        }

        [Test]
        public void StreamsBeyondWhatWasGranted_EndTheSession()
        {
            using Pair pair = OpenPair(serverMaxStreams: 2);
            (WebTransportSession client, WebTransportSession server) = pair.Open();
            for (int i = 0; i < 2; i++)
                pair.Client.Quic.OpenUnidirectionalStream().Write(VarInts(WebTransportConstants.UniStreamType, client.SessionId));
            pair.Pump(5);
            Assert.That(server.IsClosed, Is.False);

            pair.Client.Quic.OpenUnidirectionalStream().Write(VarInts(WebTransportConstants.UniStreamType, client.SessionId));
            pair.Pump(5);
            Assert.That(server.SessionErrorCode, Is.EqualTo(WebTransportConstants.FlowControlError));
        }

        // The client announces 16 streams of each kind and 1 MiB of data.
        [TestCase(WebTransportConstants.CapsuleMaxStreamsUni,      17UL,              true)]
        [TestCase(WebTransportConstants.CapsuleMaxStreamsUni,      16UL,              false)]
        [TestCase(WebTransportConstants.CapsuleMaxStreamsBidi,     15UL,              false)]
        [TestCase(WebTransportConstants.CapsuleMaxStreamsBidi,     1UL << 60,         true)]
        [TestCase(WebTransportConstants.CapsuleMaxStreamsBidi,     (1UL << 60) + 1,   false)]
        [TestCase(WebTransportConstants.CapsuleMaxData,            1_048_577UL,       true)]
        [TestCase(WebTransportConstants.CapsuleMaxData,            1_048_576UL,       false)]
        [TestCase(WebTransportConstants.CapsuleStreamsBlockedUni,  1UL << 60,         true)]
        [TestCase(WebTransportConstants.CapsuleStreamsBlockedUni,  (1UL << 60) + 1,   false)]
        [TestCase(WebTransportConstants.CapsuleDataBlocked,        (1UL << 60) + 1,   true)]
        [TestCase(WebTransportConstants.CapsuleMaxStreamData,      1UL,               false)]
        [TestCase(WebTransportConstants.CapsuleStreamDataBlocked,  1UL,               false)]
        public void ALimitThatMakesNoSense_EndsTheSession(ulong capsule, ulong value, bool fine)
        {
            using Pair pair = OpenPair();
            (WebTransportSession client, WebTransportSession server) = pair.Open();
            pair.ConnectStream(client).Write(Limit(capsule, value));
            pair.Pump(5);

            Assert.That(server.SessionErrorCode, Is.EqualTo(fine ? null : WebTransportConstants.FlowControlError));
            Assert.That(client.SessionErrorCode, Is.EqualTo(server.SessionErrorCode));
        }

        /// <summary>
        /// A client that announces no limit takes no part in flow control (§5.1).
        /// </summary>
        [Test]
        public void WithoutFlowControl_ThereIsOneSessionAtATime_AndItsCapsulesAreIgnored()
        {
            using Pair pair = OpenPair(clientLimits: 0);
            (WebTransportSession client, WebTransportSession server) = pair.Open();
            Assert.That(client.FlowControlEnabled || server.FlowControlEnabled, Is.False);
            Assert.That(() => pair.Client.ConnectWebTransport("localhost", "/wt"), Throws.InvalidOperationException);

            ulong second = pair.Client.SendExtendedConnect("localhost", "/wt", "webtransport-h3");
            pair.ConnectStream(client).Write(Limit(WebTransportConstants.CapsuleMaxStreamsUni, 0));
            pair.Pump(5);
            Assert.That(pair.Client.Quic.Streams[second].PeerResetErrorCode, Is.EqualTo(Http3Error.RequestRejected));
            Assert.That(server.IsClosed, Is.False);

            client.Close();
            pair.Pump(5);
            Assert.That(pair.Open().Client.IsClosed, Is.False, "one after the other is fine");
        }

        [Test]
        public void WithFlowControl_SessionsShareTheConnection()
        {
            using Pair pair = OpenPair();
            (WebTransportSession first, _) = pair.Open();
            (WebTransportSession second, _) = pair.Open();
            Assert.That(first.FlowControlEnabled && second.FlowControlEnabled, Is.True);
            Assert.That(first.IsClosed || second.IsClosed, Is.False);
        }

        #endregion

        #region Resets keep the header (§4.4)

        [Test]
        public void AStreamResetBeforeItWasSent_StillReachesItsSession([Values] bool bidirectional, [Values] bool fromServer,
                                                                       [Values(0, 3)] int reliable)
        {
            using Pair pair = OpenPair();
            (WebTransportSession client, WebTransportSession server) = pair.Open();
            (WebTransportSession sender, WebTransportSession reader) = fromServer ? (server, client) : (client, server);

            WebTransportStream stream = (bidirectional ? sender.OpenBidirectionalStream() : sender.OpenUnidirectionalStream())!;
            stream.Write("abcdef"u8);
            stream.Reset(7, reliableSize: (ulong)reliable);
            pair.Pump(5);

            WebTransportStream? arrived = bidirectional ? reader.AcceptBidirectionalStream() : reader.AcceptUnidirectionalStream();
            Assert.That(arrived, Is.Not.Null);
            Assert.That(arrived!.IsResetByPeer, Is.True);
            Assert.That(arrived.PeerResetErrorCode, Is.EqualTo(7U));
            Assert.That(Encoding.UTF8.GetString(arrived.Read()), Is.EqualTo("abcdef"[..reliable]));
            Assert.That(pair.Client.Quic.IsClosing || pair.Server.Quic.IsClosing, Is.False);
        }

        /// <summary>
        /// Such a stream may end before its header is complete, and must then not be waited for.
        /// </summary>
        [Test]
        public void AStreamThatEndsWithinItsHeader_IsLetGo([Values] bool fromServer, [Values] bool reset)
        {
            using Pair pair = OpenPair();
            pair.Open();
            int before = fromServer ? pair.Client.Quic.Streams.Count : pair.Server.Quic.Streams.Count;

            QuicStream stream = fromServer ? pair.Server.Quic.OpenBidirectionalStream() : pair.Client.Quic.OpenUnidirectionalStream();
            stream.Write(VarInts(fromServer ? WebTransportConstants.BidiStreamSignal : WebTransportConstants.UniStreamType));
            if (reset) stream.ResetAt(1, 2);
            else       stream.Finish();
            pair.Pump(8);

            Assert.That(fromServer ? pair.Client.Quic.Streams.Count : pair.Server.Quic.Streams.Count, Is.EqualTo(before));
            Assert.That(pair.Client.Quic.IsClosing || pair.Server.Quic.IsClosing, Is.False);
        }

        #endregion

        #region What names no session, and signals out of place (§4, §4.3)

        [Test]
        public void ASessionIdThatIsNoRequestStream_EndsTheConnection([Values(1UL, 2UL, 3UL)] ulong sessionId, [Values] bool bidirectional)
        {
            using RawClient raw = OpenRawClient();
            raw.SendSettings(WebTransportConstants.SettingEnabled, 1);
            QuicStream stream = bidirectional ? raw.Client.OpenBidirectionalStream() : raw.Client.OpenUnidirectionalStream();
            stream.Write(VarInts(bidirectional ? WebTransportConstants.BidiStreamSignal : WebTransportConstants.UniStreamType, sessionId));
            raw.Pump();
            Assert.That(raw.Server.Quic.LocalCloseErrorCode, Is.EqualTo(Http3Error.IdError));
        }

        public enum Place { Control, Request, Connect }

        [Test]
        public void TheStreamSignalAnywhereElse_EndsTheConnection([Values] Place place)
        {
            using RawClient raw = OpenRawClient();
            raw.SendSettings(WebTransportConstants.SettingEnabled, 1);
            // Read as a frame it would be one of a length still to come.
            byte[] signal = VarInts(WebTransportConstants.BidiStreamSignal, 4);
            switch (place)
            {
                case Place.Control:
                    raw.Control!.Write([.. signal, 0, 0, 0, 0]);
                    break;
                case Place.Request:
                    QuicStream request = raw.Client.OpenBidirectionalStream();
                    request.Write(Http3Frames.Build(0x21, [])); // grease comes first
                    request.Write(signal);
                    break;
                case Place.Connect:
                    QuicStream connect = raw.Connect("webtransport-h3");
                    raw.Pump();
                    Assert.That(raw.Sessions, Has.Count.EqualTo(1));
                    connect.Write(signal);
                    break;
            }
            raw.Pump();
            Assert.That(raw.Server.Quic.LocalCloseErrorCode, Is.EqualTo(Http3Error.FrameUnexpected));
        }

        #endregion

        #region The end of a session (§4.7, §6)

        [Test]
        public void ADrainingSession_GoesOn([Values] bool goAway)
        {
            using Pair pair = OpenPair();
            (WebTransportSession client, WebTransportSession server) = pair.Open();
            if (goAway) pair.Server.InitiateGracefulShutdown();
            else        server.Drain();
            pair.Pump(5);

            Assert.That(client.IsDraining, Is.True);
            Assert.That(server.IsDraining, Is.False);
            Assert.That(client.IsClosed, Is.False);
            client.OpenUnidirectionalStream()!.Write("still here"u8);
            pair.Pump(5);
            Assert.That(server.AcceptUnidirectionalStream()?.Read(), Is.EqualTo("still here"u8.ToArray()));
        }

        /// <summary>
        /// 1024 bytes at most, and no half characters (§6): the receiver has to refuse those.
        /// </summary>
        [Test]
        public void ALongReason_IsCutBetweenCharacters()
        {
            using Pair pair = OpenPair();
            (WebTransportSession client, WebTransportSession server) = pair.Open();
            client.Close(9, new string('a', 1023) + "€uro");
            pair.Pump(5);
            Assert.That(server.CloseErrorCode, Is.EqualTo(9U));
            Assert.That(server.CloseReason, Is.EqualTo(new string('a', 1023)));
            Assert.That(server.SessionErrorCode, Is.Null);
        }

        private static IEnumerable<TestCaseData> MalformedEnds()
        {
            yield return new TestCaseData(Capsule(WebTransportConstants.CapsuleCloseSession, new byte[4 + 1025]))      .SetArgDisplayNames("too long");
            yield return new TestCaseData(Capsule(WebTransportConstants.CapsuleCloseSession, 0, 0, 0, 1, 0xC3))        .SetArgDisplayNames("not UTF-8");
            yield return new TestCaseData(Capsule(WebTransportConstants.CapsuleCloseSession, 0, 0, 1))                 .SetArgDisplayNames("no code");
            yield return new TestCaseData(Capsule(WebTransportConstants.CapsuleDrainSession, 0))                       .SetArgDisplayNames("drain with a value");
            yield return new TestCaseData(Capsule(WebTransportConstants.CapsuleMaxData, 0x40))                         .SetArgDisplayNames("half a limit");
            yield return new TestCaseData((byte[])[.. Capsule(WebTransportConstants.CapsuleCloseSession, 0, 0, 0, 1),
                                                   .. Capsule(WebTransportConstants.CapsuleDrainSession)])             .SetArgDisplayNames("more after the end");
            yield return new TestCaseData(Http3Frames.Build(Http3FrameType.Data,
                                                  [.. WebTransportCapsule.BuildCloseSession(1, "bye"),
                                                   .. WebTransportCapsule.Build(WebTransportConstants.CapsuleDrainSession, [])]))
                                                                                                                       .SetArgDisplayNames("more after the end, in one frame");
        }

        [TestCaseSource(nameof(MalformedEnds))]
        public void AMalformedCapsule_ResetsTheConnectStream(byte[] data)
        {
            using Pair pair = OpenPair();
            (WebTransportSession client, WebTransportSession server) = pair.Open();
            QuicStream connect = pair.ConnectStream(client);
            connect.Write(data);
            pair.Pump(5);
            Assert.That(server.IsClosed, Is.True);
            Assert.That(server.SessionErrorCode, Is.EqualTo(Http3Error.MessageError));
            Assert.That(connect.PeerResetErrorCode, Is.EqualTo(Http3Error.MessageError));
            Assert.That(pair.Server.Quic.IsClosing, Is.False, "the connection goes on");
        }

        [Test]
        public void AConnectStreamThatEndsWithinACapsule_IsMalformed()
        {
            using Pair pair = OpenPair();
            (WebTransportSession client, WebTransportSession server) = pair.Open();
            QuicStream connect = pair.ConnectStream(client);
            connect.Write(Http3Frames.Build(Http3FrameType.Data, VarInts(WebTransportConstants.CapsuleCloseSession, 4)));
            connect.Finish();
            pair.Pump(5);
            Assert.That(server.SessionErrorCode, Is.EqualTo(Http3Error.MessageError));
        }

        /// <summary>
        /// Frames and capsules may be split anywhere, and one we do not know may be of any length: it is
        /// skipped as it comes, not collected.
        /// </summary>
        [Test]
        public void CapsulesArriveInPieces_AndUnknownOnesAreSkipped()
        {
            using Pair pair = OpenPair();
            (WebTransportSession client, WebTransportSession server) = pair.Open();
            QuicStream connect = pair.ConnectStream(client);

            byte[] unknown = WebTransportCapsule.Build(0x1234567, new byte[100_000]);
            for (int at = 0; at < unknown.Length; at += 30_000)
            {
                connect.Write(Http3Frames.Build(Http3FrameType.Data, unknown.AsSpan(at, Math.Min(30_000, unknown.Length - at))));
                pair.Pump(5);
            }
            foreach (byte b in WebTransportCapsule.BuildCloseSession(5, "bye"))
            {
                foreach (byte piece in Http3Frames.Build(Http3FrameType.Data, [b]))
                {
                    connect.Write([piece]);
                    pair.Pump();
                }
            }
            pair.Pump(5);
            Assert.That(server.CloseErrorCode, Is.EqualTo(5U));
            Assert.That(server.CloseReason, Is.EqualTo("bye"));
            Assert.That(server.SessionErrorCode, Is.Null);
        }

        [Test]
        public void DatagramsNobodyTakes_DoNotPileUp()
        {
            using Pair pair = OpenPair();
            (WebTransportSession client, WebTransportSession server) = pair.Open();
            for (int i = 0; i < 1100; i++)
            {
                Assert.That(client.SendDatagram(BitConverter.GetBytes(i)), Is.True);
                if (i % 10 == 9)
                    pair.Pump(2);
            }
            pair.Pump(5);
            List<int> kept = [];
            while (server.TryReceiveDatagram(out byte[]? datagram))
                kept.Add(BitConverter.ToInt32(datagram!));
            Assert.That(kept, Is.EqualTo(Enumerable.Range(1100 - 1024, 1024)), "the latest");
        }

        #endregion

    }

}
