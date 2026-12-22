/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Hermod <https://www.github.com/Vanaheimr/Hermod>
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

using System.Net.Sockets;
using System.Net.Security;
using System.Buffers.Binary;

using org.GraphDefined.Vanaheimr.Hermod.HTTP2;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP2
{

    /// <summary>
    /// Slowloris / timeout hardening: a server is driven by raw TCP/TLS clients
    /// that stall at each stage (preface, partial header block, withheld payload,
    /// missing SETTINGS-ACK, no TLS ClientHello), verifying the server reclaims
    /// each one when its timeout is up, while normal requests keep working.
    /// In-process.
    ///
    /// The server's timeouts run on a clock whose timers the test fires. They
    /// used to be the wall clock's, a second or two long, with a second or two
    /// of margin, and under load that was too little in both directions: a TLS
    /// handshake of the test outlasted the server's two seconds, and the
    /// server's handshake timer fired more than two seconds late. With the test
    /// fixtures run in parallel, one of these tests failed in five runs of 21
    /// of the HTTP/2 tests. Now a timeout is up when the test says so, and only
    /// then; that it is the one configured is checked by its length.
    /// </summary>
    [TestFixture]
    public class TimeoutHardeningTests
    {

        #region Server (held timeouts)

        // Each timeout of its own length, so that a held timer says which one
        // it is. Their lengths do not matter otherwise: the test fires them.
        // Idle and every other length run on the system's clock.
        private static readonly TimeSpan Handshake   = TimeSpan.FromSeconds(6);
        private static readonly TimeSpan Preface     = TimeSpan.FromSeconds(3);
        private static readonly TimeSpan SettingsAck = TimeSpan.FromSeconds(4);
        private static readonly TimeSpan InProgress  = TimeSpan.FromSeconds(5);

        // How long the test waits for the server's side of a step.
        private static readonly TimeSpan Step        = TimeSpan.FromSeconds(10);

        private readonly HeldTimeouts clock = new(Handshake, Preface, SettingsAck, InProgress);

        private static Task<(List<(String, String)>, Byte[]?)> Handler(UInt32 sid, List<(String Name, String Value)> h, Byte[]? body, CancellationToken ct)
            => Task.FromResult<(List<(String, String)>, Byte[]?)>(
                   ([(":status", "200"), ("content-length", "2")], "ok"u8.ToArray()));

        private TestH2Server srv = null!;

        [OneTimeSetUp]
        public async Task StartServer()
            => srv = await TestH2Server.StartAsync(Handler,
                                                   Timeouts: new HTTP2Timeouts {
                                                                 Handshake    = Handshake,
                                                                 Preface      = Preface,
                                                                 SettingsAck  = SettingsAck,
                                                                 Idle         = TimeSpan.FromSeconds(30),
                                                                 InProgress   = InProgress,
                                                                 TimeProvider = clock
                                                             });

        [OneTimeTearDown]
        public async Task StopServer()
            => await srv.DisposeAsync();

        #endregion

        #region (helpers)

        // Read one frame within a timeout; null on EOF / timeout / error.
        private static async Task<HTTP2Frame?> ReadFrameAsync(Stream s, TimeSpan timeout)
        {
            try
            {
                using var cts = new CancellationTokenSource(timeout);
                return await H2Raw.ReadFrameAsync(s, cts.Token);
            }
            catch { return null; }
        }

        // True if the connection closes within 'within' (a read returns 0 / errors).
        private static async Task<Boolean> ClosesWithinAsync(Stream s, TimeSpan within)
        {
            try
            {
                using var cts = new CancellationTokenSource(within);
                var buf = new Byte[4096];
                while (true)
                {
                    var n = await s.ReadAsync(buf, cts.Token);
                    if (n == 0) return true;   // clean close
                }
            }
            catch (OperationCanceledException) { return false; }   // still open
            catch                              { return true;  }   // reset / error == closed
        }

        // Send preface + our SETTINGS, wait for the server's SETTINGS, optionally ACK.
        private static async Task HandshakeAsync(SslStream ssl, Boolean ackServerSettings)
        {
            await ssl.WriteAsync(H2Raw.Preface);
            await ssl.WriteAsync(HTTP2Frame.CreateSettings().Serialize());
            await ssl.FlushAsync();

            var deadline = DateTime.UtcNow + Step;
            while (DateTime.UtcNow < deadline)
            {
                var f = await ReadFrameAsync(ssl, Step);
                if (f is null) break;
                if (f.Type == HTTP2FrameType.SETTINGS && !f.IsAck)
                {
                    if (ackServerSettings)
                    {
                        await ssl.WriteAsync(HTTP2Frame.CreateSettingsAck().Serialize());
                        await ssl.FlushAsync();
                    }
                    return;
                }
            }
        }

        private async Task<String?> SendGetAndReadStatusAsync(SslStream ssl, IPPort? port = null)
        {
            var enc   = new HPACKEncoder();
            var block = enc.EncodeHeaderBlock(
                [(":method", "GET"), (":scheme", "https"), (":authority", $"localhost:{port ?? srv.Port}"), (":path", "/")]);
            await ssl.WriteAsync(HTTP2Frame.CreateHeaders(1, block, EndStream: true, EndHeaders: true).Serialize());
            await ssl.FlushAsync();

            var dec      = new HPACKDecoder();
            var deadline = DateTime.UtcNow + Step;
            while (DateTime.UtcNow < deadline)
            {
                var f = await ReadFrameAsync(ssl, Step);
                if (f is null) break;
                if (f.Type == HTTP2FrameType.HEADERS)
                    return dec.DecodeHeaderBlock(f.Payload).FirstOrDefault(h => h.Name == ":status").Value;
            }
            return null;
        }

        #endregion

        #region NormalRequest_UnderShortTimeouts_200()

        [Test]
        public async Task NormalRequest_UnderShortTimeouts_200()
        {
            using var ssl = await H2Raw.ConnectTlsAsync(srv.Port);
            await HandshakeAsync(ssl, ackServerSettings: true);
            Assert.That(await SendGetAndReadStatusAsync(ssl), Is.EqualTo("200"), "normal GET returns 200");
        }

        #endregion

        #region StalledPreface_ConnectionClosed()

        [Test]
        public async Task StalledPreface_ConnectionClosed()
        {
            var since = clock.Mark;
            using var ssl = await H2Raw.ConnectTlsAsync(srv.Port);
            // Send nothing after TLS — the preface timeout must reclaim us.
            Assert.That(await clock.FireAsync(Preface, since, Step), Is.True, "the server set its preface timeout");
            Assert.That(await ClosesWithinAsync(ssl, Step),         Is.True, "connection closed after preface timeout");
        }

        #endregion

        #region PartialHeaderBlock_ConnectionClosed()

        [Test]
        public async Task PartialHeaderBlock_ConnectionClosed()
        {
            using var ssl = await H2Raw.ConnectTlsAsync(srv.Port);
            await HandshakeAsync(ssl, ackServerSettings: true);

            var since = clock.Mark;
            var enc   = new HPACKEncoder();
            var block = enc.EncodeHeaderBlock(
                [(":method", "GET"), (":scheme", "https"), (":authority", $"localhost:{srv.Port}"), (":path", "/")]);
            // END_HEADERS deliberately NOT set — the server now expects CONTINUATION.
            await ssl.WriteAsync(HTTP2Frame.CreateHeaders(1, block, EndStream: false, EndHeaders: false).Serialize());
            await ssl.FlushAsync();

            // The first in-progress timeout is that of the payload of this HEADERS
            // frame, the second that of the CONTINUATION. The first one, fired just
            // as the server had read the payload, ended nothing: the connection
            // stayed open.
            Assert.That(await clock.FireAsync(InProgress, since, Step, Skip: 1), Is.True, "the server set its in-progress timeout for the CONTINUATION");
            Assert.That(await ClosesWithinAsync(ssl, Step),                     Is.True, "connection closed after in-progress (header block) timeout");
        }

        #endregion

        #region WithheldFramePayload_ConnectionClosed()

        [Test]
        public async Task WithheldFramePayload_ConnectionClosed()
        {
            using var ssl = await H2Raw.ConnectTlsAsync(srv.Port);
            await HandshakeAsync(ssl, ackServerSettings: true);

            // A DATA frame header on stream 1 declaring 100 payload bytes — then nothing.
            var since = clock.Mark;
            var hdr   = new Byte[9];
            hdr[0] = 0; hdr[1] = 0; hdr[2] = 100;                     // length = 100
            hdr[3] = (Byte) HTTP2FrameType.DATA;                      // type = DATA
            hdr[4] = 0;                                               // flags
            BinaryPrimitives.WriteUInt32BigEndian(hdr.AsSpan(5), 1);  // stream 1
            await ssl.WriteAsync(hdr);
            await ssl.FlushAsync();

            Assert.That(await clock.FireAsync(InProgress, since, Step), Is.True, "the server set its in-progress timeout");
            Assert.That(await ClosesWithinAsync(ssl, Step),            Is.True, "connection closed after in-progress (payload) timeout");
        }

        #endregion

        #region SettingsAckTimeout_Goaway()

        [Test]
        public async Task SettingsAckTimeout_Goaway()
        {
            var since = clock.Mark;
            using var ssl = await H2Raw.ConnectTlsAsync(srv.Port);
            await HandshakeAsync(ssl, ackServerSettings: false);   // deliberately never ACK

            Assert.That(await clock.FireAsync(SettingsAck, since, Step), Is.True, "the server set its SETTINGS-ACK timeout");

            HTTP2ErrorCode? goawayCode = null;
            var deadline = DateTime.UtcNow + Step;
            while (DateTime.UtcNow < deadline)
            {
                var f = await ReadFrameAsync(ssl, Step);
                if (f is null) break;
                if (f.Type == HTTP2FrameType.GOAWAY)
                {
                    goawayCode = (HTTP2ErrorCode) BinaryPrimitives.ReadUInt32BigEndian(f.Payload.AsSpan(4, 4));
                    break;
                }
            }
            Assert.That(goawayCode, Is.EqualTo(HTTP2ErrorCode.SETTINGS_TIMEOUT), "GOAWAY with SETTINGS_TIMEOUT when ACK withheld");
        }

        #endregion

        #region TlsHandshakeTimeout_RawTcpDropped()

        [Test]
        public async Task TlsHandshakeTimeout_RawTcpDropped()
        {
            var since = clock.Mark;
            using var tcp = new TcpClient();
            await tcp.ConnectAsync("127.0.0.1", srv.Port.ToInt32());
            var raw = tcp.GetStream();
            // Never start TLS — the handshake timeout must drop the raw TCP.
            Assert.That(await clock.FireAsync(Handshake, since, Step), Is.True, "the server set its handshake timeout");
            Assert.That(await ClosesWithinAsync(raw, Step),           Is.True, "raw TCP dropped after handshake timeout");
        }

        #endregion

        #region ATimeoutThatFiresAsItsOperationEnds_ThrowsNothing()

        /// <summary>
        /// A timer that fires as the handshake or the read it bounds completes
        /// runs its callback when both are over. It threw an
        /// ObjectDisposedException then, on a thread of the pool: the end of
        /// the process.
        /// </summary>
        [Test]
        public async Task ATimeoutThatFiresAsItsOperationEnds_ThrowsNothing()
        {

            var idle       = TimeSpan.FromSeconds(7);
            var lateClock  = new HeldTimeouts(Handshake, Preface, InProgress, idle);

            await using (var server = await TestH2Server.StartAsync(Handler,
                                                                    Timeouts: new HTTP2Timeouts {
                                                                                  Handshake    = Handshake,
                                                                                  Preface      = Preface,
                                                                                  SettingsAck  = SettingsAck,
                                                                                  Idle         = idle,
                                                                                  InProgress   = InProgress,
                                                                                  TimeProvider = lateClock
                                                                              }))
            {
                using var ssl = await H2Raw.ConnectTlsAsync(server.Port);
                await HandshakeAsync(ssl, ackServerSettings: true);
                Assert.That(await SendGetAndReadStatusAsync(ssl, server.Port), Is.EqualTo("200"));
            }

            Assert.That(lateClock.Mark,               Is.GreaterThan(3), "handshake, preface and frames were bounded");
            Assert.That(lateClock.RunEveryCallback,   Throws.Nothing);

        }

        #endregion

        #region ServerStillHealthy_AfterAbuse()

        [Test]
        public async Task ServerStillHealthy_AfterAbuse()
        {
            using var ssl = await H2Raw.ConnectTlsAsync(srv.Port);
            await HandshakeAsync(ssl, ackServerSettings: true);
            Assert.That(await SendGetAndReadStatusAsync(ssl), Is.EqualTo("200"), "follow-up GET still returns 200");
        }

        #endregion

    }

}
