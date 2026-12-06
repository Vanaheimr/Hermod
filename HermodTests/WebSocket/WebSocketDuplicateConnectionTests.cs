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

using System.Text;
using System.Net.Sockets;
using System.Collections.Concurrent;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP.WebSockets
{

    /// <summary>
    /// A second connection of an identity that is still connected (white paper
    /// "EVQI Transport", chapter 12): refused with 409 and a Retry-After while
    /// the first answers a probe, let in where the first is dead, and judged
    /// by the policy of the server.
    /// </summary>
    /// <remarks>
    /// A connection that is to answer the probe is a WebSocket client of
    /// Hermod's own, which answers every ping. One that is not to answer it is a
    /// plain TCP client that sends its upgrade and reads nothing after its 101,
    /// as a station whose path went away does - and whose bytes tell the close
    /// code it was sent. Over HTTP/2 (RFC 8441) the newcomer, or the one it
    /// takes the place of, is a client of Hermod's own over HTTP/2: one
    /// identity is one, whichever version of HTTP its connections came over.
    /// </remarks>
    [TestFixture]
    public class WebSocketDuplicateConnectionTests
    {

        #region (private class) ByPathServer

        /// <summary>
        /// A server whose connections are of the identity the last segment of
        /// their path names, if any.
        /// </summary>
        private sealed class ByPathServer() : WebSocketServer(HTTPPort:               IPPort.Zero,
                                                              RequireAuthentication:  false,
                                                              AutoStart:              true)
        {

            protected override WebSocketDuplicateIdentity? DuplicateIdentityOf(WebSocketServerConnection  Connection,
                                                                               HTTPRequest                Request)
            {

                var path = Request.Path.ToString();
                var last = path[(path.LastIndexOf('/') + 1)..];

                return last.Length > 0
                           ? new WebSocketDuplicateIdentity(last)
                           : null;

            }

        }

        #endregion

        #region Data

        private AWebSocketServer?                                server;
        private readonly ConcurrentQueue<WebSocketDuplicateConnection>  duplicates  = new ();
        private readonly List<IDisposable>                       toDispose   = [];
        private readonly List<WebSocketClient>                   clients     = [];

        #endregion

        #region Shutdown()

        [TearDown]
        public async Task Shutdown()
        {

            foreach (var client in clients)
                await client.DisposeAsync();

            foreach (var disposable in toDispose)
                disposable.Dispose();

            if (server is not null)
            {
                await server.Shutdown(Wait: true);
                await server.DisposeAsync();
            }

            server = null;
            clients.  Clear();
            toDispose.Clear();
            duplicates.Clear();

        }

        #endregion


        #region (private) Serve(Configure = null)

        /// <summary>
        /// A server judging by the path, with what it decides on the books of this test.
        /// </summary>
        private ByPathServer Serve(Action<ByPathServer>? Configure = null)
        {

            var byPath = new ByPathServer();

            byPath.OnDuplicateConnection += (timestamp, sender, duplicate, ct) => {
                duplicates.Enqueue(duplicate);
                return Task.CompletedTask;
            };

            Configure?.Invoke(byPath);

            server = byPath;

            return byPath;

        }

        #endregion

        #region (private) ConnectAnswering(Port, Identity)

        /// <summary>
        /// A WebSocket client of Hermod's own, which answers every ping: its
        /// connection and the server's answer.
        /// </summary>
        private async Task<(WebSocketClientConnection? Connection, HTTPResponse Response)> ConnectAnswering(IPPort  Port,
                                                                                                         String  Identity)
        {

            var client = new WebSocketClient(URL.Parse($"ws://127.0.0.1:{Port}/{Identity}"));

            clients.Add(client);

            var (connection, response) = await client.Connect().WaitAsync(TimeSpan.FromSeconds(20));

            return (connection, response);

        }

        #endregion

        #region (private) ConnectSilent(Port, Identity)

        /// <summary>
        /// A plain TCP client that sends its upgrade, reads the answer, and
        /// nothing more until asked to: the answer, and the client.
        /// </summary>
        private async Task<(String Response, TcpClient Client)> ConnectSilent(IPPort  Port,
                                                                            String  Identity)
        {

            var client = new TcpClient();

            toDispose.Add(client);

            await client.ConnectAsync("127.0.0.1", Port.ToInt32());

            await client.GetStream().WriteAsync(
                      Encoding.ASCII.GetBytes(
                         $"GET /{Identity} HTTP/1.1\r\n" +
                         $"Host: 127.0.0.1:{Port}\r\n" +
                          "Upgrade: websocket\r\n" +
                          "Connection: Upgrade\r\n" +
                          "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
                          "Sec-WebSocket-Version: 13\r\n" +
                          "\r\n"
                      )
                  );

            // The answer alone, byte by byte, so that not a byte after it is taken off the socket.
            var received = new List<Byte>();
            var buffer   = new Byte[1];

            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));

            while (!Encoding.ASCII.GetString([.. received]).EndsWith("\r\n\r\n", StringComparison.Ordinal))
            {

                if (await client.GetStream().ReadAsync(buffer, timeout.Token) == 0)
                    break;

                received.Add(buffer[0]);

            }

            // A refusal is the last thing said on its connection: its body, up to the close.
            if (!Encoding.ASCII.GetString([.. received]).StartsWith("HTTP/1.1 101", StringComparison.Ordinal))
            {
                while (await client.GetStream().ReadAsync(buffer, timeout.Token) > 0)
                    received.Add(buffer[0]);
            }

            return (Encoding.ASCII.GetString([.. received]), client);

        }

        #endregion

        #region (private static) CloseCodeReceived(Client)

        /// <summary>
        /// The status code of the close frame the server sent the given plain
        /// TCP client after its answer - past the pings before it - or null
        /// where none came within ten seconds.
        /// </summary>
        private static async Task<UInt16?> CloseCodeReceived(TcpClient Client)
        {

            var received = new List<Byte>();
            var buffer   = new Byte[4096];

            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));

            try
            {
                while (true)
                {

                    // Unmasked frames from the server, none of them longer than 125 bytes here.
                    var at = 0;

                    while (received.Count >= at + 2)
                    {

                        var opcode = received[at] & 0x0F;
                        var length = received[at + 1] & 0x7F;

                        if (received.Count < at + 2 + length)
                            break;

                        if (opcode == 0x8)
                            return length >= 2
                                       ? (UInt16) ((received[at + 2] << 8) | received[at + 3])
                                       : null;

                        at += 2 + length;

                    }

                    var read = await Client.GetStream().ReadAsync(buffer, timeout.Token);

                    if (read == 0)
                        return null;

                    received.AddRange(buffer.Take(read));

                }
            }
            catch (OperationCanceledException)
            {
                return null;
            }

        }

        #endregion

        #region (private static) RetryAfterOf(Response)

        private static UInt32? RetryAfterOf(String Response)
        {

            var line = Response.Split("\r\n").FirstOrDefault(line => line.StartsWith("Retry-After:", StringComparison.OrdinalIgnoreCase));

            return line is not null && UInt32.TryParse(line["Retry-After:".Length..].Trim(), out var seconds)
                       ? seconds
                       : null;

        }

        #endregion

        #region (private) ConnectOverHTTP2(Port, Identity, Told)

        /// <summary>
        /// A WebSocket client of Hermod's own over HTTP/2 (RFC 8441), which
        /// answers every ping and tells what it hears of a second connection
        /// into the given queue: the client, and the server's answer.
        /// </summary>
        private async Task<(WebSocketClient Client, HTTPResponse Response)> ConnectOverHTTP2(IPPort                                    Port,
                                                                                            String                                    Identity,
                                                                                            ConcurrentQueue<WebSocketDuplicateSignal>  Told)
        {

            var client = new WebSocketClient(URL.Parse($"ws://127.0.0.1:{Port}/{Identity}")) {
                             WebSocketOver = WebSocketHTTPVersion.HTTP2
                         };

            client.OnDuplicateSignal += (timestamp, sender, signal, refusalsInARow, nextAttemptIn, ct) => {
                Told.Enqueue(signal);
                return Task.CompletedTask;
            };

            clients.Add(client);

            var (_, response) = await client.Connect().WaitAsync(TimeSpan.FromSeconds(20));

            return (client, response);

        }

        #endregion

        #region (private static) Eventually(Condition, Seconds = 10)

        private static async Task<Boolean> Eventually(Func<Boolean> Condition, Int32 Seconds = 10)
        {

            var until = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(Seconds);

            while (!Condition())
            {

                if (DateTimeOffset.UtcNow > until)
                    return false;

                await Task.Delay(20);

            }

            return true;

        }

        #endregion


        #region ALiveConnection_KeepsItsIdentity_AndTheNewcomerIsRefusedWith409()

        /// <summary>
        /// The first connection answers the probe: the newcomer is answered 409
        /// with a Retry-After between DuplicateRetryAfter and twice that, the
        /// first stays the identity's one connection, and the decision is told.
        /// </summary>
        [Test]
        public async Task ALiveConnection_KeepsItsIdentity_AndTheNewcomerIsRefusedWith409()
        {

            var byPath                          = Serve();

            var (first, firstResponse)          = await ConnectAnswering(byPath.IPPort, "cp1");

            Assert.That(firstResponse.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

            var served                          = byPath.ConnectionsOf("cp1").Single();

            var (newcomer, newcomerClient)      = await ConnectSilent(byPath.IPPort, "cp1");

            Assert.Multiple(() => {

                Assert.That(newcomer,                          Does.StartWith("HTTP/1.1 409"));
                Assert.That(RetryAfterOf(newcomer),            Is.InRange(30, 60), newcomer);
                Assert.That(newcomer,                          Does.Contain("'cp1' has a connection that is alive."));

                Assert.That(byPath.ConnectionsOf("cp1"),       Is.EqualTo(new[] { served }), "The newcomer took the place of the live connection.");
                Assert.That(served.IsClosed,                   Is.False);
                Assert.That(byPath.IdentityOf(served),         Is.EqualTo("cp1"));

                Assert.That(duplicates.Single().Decision,      Is.EqualTo(WebSocketDuplicateDecision.Refused));
                Assert.That(duplicates.Single().Policy,        Is.EqualTo(WebSocketDuplicatePolicy.Probe));
                Assert.That(duplicates.Single().Existing,      Is.EqualTo(new[] { served }));
                Assert.That(duplicates.Single().RetryAfter,    Is.EqualTo(TimeSpan.FromSeconds(RetryAfterOf(newcomer) ?? 0)));

            });

            // And the refused newcomer's connection is closed: no 101, nothing after its answer.
            Assert.That(await newcomerClient.GetStream().ReadAsync(new Byte[1]).AsTask().WaitAsync(TimeSpan.FromSeconds(10)), Is.Zero);

        }

        #endregion

        #region ADeadConnection_IsReplaced_AndClosedAsUnresponsive()

        /// <summary>
        /// The first connection does not answer the probe: within the probe
        /// timeout the newcomer is answered 101 and is the identity's one
        /// connection, and the first is closed with 4001.
        /// </summary>
        [Test]
        public async Task ADeadConnection_IsReplaced_AndClosedAsUnresponsive()
        {

            var byPath                     = Serve(server => server.ProbeTimeout = TimeSpan.FromMilliseconds(500));

            var (deadResponse, dead)       = await ConnectSilent(byPath.IPPort, "cp1");

            Assert.That(deadResponse, Does.StartWith("HTTP/1.1 101"));

            var deadConnection             = byPath.ConnectionsOf("cp1").Single();

            var (newcomer, newcomerResponse) = await ConnectAnswering(byPath.IPPort, "cp1");

            Assert.Multiple(() => {

                Assert.That(newcomerResponse.HTTPStatusCode,   Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
                Assert.That(byPath.ConnectionsOf("cp1"),       Has.Count.EqualTo(1));
                Assert.That(byPath.ConnectionsOf("cp1")[0],    Is.Not.SameAs(deadConnection));
                Assert.That(byPath.IdentityOf(deadConnection), Is.Null);

                Assert.That(duplicates.Single().Decision,      Is.EqualTo(WebSocketDuplicateDecision.ReplacedUnresponsive));

            });

            Assert.That(await CloseCodeReceived(dead), Is.EqualTo((UInt16) WebSocketFrame.ClosingStatusCode.Unresponsive));

        }

        #endregion

        #region APongToAnotherPing_IsNoAnswerToTheProbe()

        /// <summary>
        /// The first connection sends pongs of its own all along - unasked, or
        /// late answers to pings of long ago - but none to the probe's ping: it
        /// is not taken for alive, and is closed with 4001 for the newcomer.
        /// </summary>
        [Test]
        public async Task APongToAnotherPing_IsNoAnswerToTheProbe()
        {

            var byPath                       = Serve(server => server.ProbeTimeout = TimeSpan.FromMilliseconds(500));

            var (staleResponse, stale)       = await ConnectSilent(byPath.IPPort, "cp1");

            Assert.That(staleResponse, Does.StartWith("HTTP/1.1 101"));

            using var stopPonging            = new CancellationTokenSource();

            var ponging                      = Task.Run(async () => {

                                                   // A masked pong of "stale", as a client sends it.
                                                   Byte[] mask  = [ 0x12, 0x34, 0x56, 0x78 ];
                                                   var payload  = "stale"u8.ToArray();
                                                   var frame    = new Byte[2 + 4 + payload.Length];

                                                   frame[0] = 0x8A;
                                                   frame[1] = (Byte) (0x80 | payload.Length);
                                                   mask.CopyTo(frame, 2);

                                                   for (var i = 0; i < payload.Length; i++)
                                                       frame[6 + i] = (Byte) (payload[i] ^ mask[i % 4]);

                                                   try
                                                   {
                                                       while (!stopPonging.IsCancellationRequested)
                                                       {
                                                           await stale.GetStream().WriteAsync(frame, stopPonging.Token);
                                                           await Task.Delay(TimeSpan.FromMilliseconds(50), stopPonging.Token);
                                                       }
                                                   }
                                                   catch (Exception)
                                                   { }

                                               });

            var (newcomer, newcomerResponse) = await ConnectAnswering(byPath.IPPort, "cp1");

            await stopPonging.CancelAsync();
            await ponging;

            Assert.Multiple(() => {
                Assert.That(newcomerResponse.HTTPStatusCode,   Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
                Assert.That(duplicates.Single().Decision,      Is.EqualTo(WebSocketDuplicateDecision.ReplacedUnresponsive));
            });

            Assert.That(await CloseCodeReceived(stale), Is.EqualTo((UInt16) WebSocketFrame.ClosingStatusCode.Unresponsive));

        }

        #endregion

        #region UnderReplace_TheNewestWins_AndTheOldIsClosedAsSuperseded()

        /// <summary>
        /// Replace asks nothing: the newcomer is answered 101 at once, and the
        /// old connection is closed with 4000.
        /// </summary>
        [Test]
        public async Task UnderReplace_TheNewestWins_AndTheOldIsClosedAsSuperseded()
        {

            var byPath                    = Serve(server => server.DuplicatePolicy = WebSocketDuplicatePolicy.Replace);

            var (oldResponse, old)        = await ConnectSilent(byPath.IPPort, "cp1");
            var (newResponse, _)          = await ConnectSilent(byPath.IPPort, "cp1");

            Assert.Multiple(() => {
                Assert.That(oldResponse,                       Does.StartWith("HTTP/1.1 101"));
                Assert.That(newResponse,                       Does.StartWith("HTTP/1.1 101"));
                Assert.That(byPath.ConnectionsOf("cp1"),       Has.Count.EqualTo(1));
                Assert.That(duplicates.Single().Decision,      Is.EqualTo(WebSocketDuplicateDecision.Replaced));
            });

            Assert.That(await CloseCodeReceived(old), Is.EqualTo((UInt16) WebSocketFrame.ClosingStatusCode.Superseded));

        }

        #endregion

        #region UnderKeepExisting_EvenADeadConnectionKeepsItsIdentity()

        /// <summary>
        /// KeepExisting probes nothing: the newcomer is refused while the old
        /// connection is on the books, whether it answers or not.
        /// </summary>
        [Test]
        public async Task UnderKeepExisting_EvenADeadConnectionKeepsItsIdentity()
        {

            var byPath                    = Serve(server => server.DuplicatePolicy = WebSocketDuplicatePolicy.KeepExisting);

            var (oldResponse, _)          = await ConnectSilent(byPath.IPPort, "cp1");
            var (newResponse, _)          = await ConnectSilent(byPath.IPPort, "cp1");

            Assert.Multiple(() => {
                Assert.That(oldResponse,                       Does.StartWith("HTTP/1.1 101"));
                Assert.That(newResponse,                       Does.StartWith("HTTP/1.1 409"));
                Assert.That(byPath.ConnectionsOf("cp1"),       Has.Count.EqualTo(1));
                Assert.That(duplicates.Single().Decision,      Is.EqualTo(WebSocketDuplicateDecision.Refused));
            });

        }

        #endregion

        #region UnderParallel_ConnectionsAreServedSideBySide_UpToMaxPerIdentity()

        /// <summary>
        /// Parallel serves the newcomer beside the old connections, until the
        /// identity has MaxPerIdentity of them.
        /// </summary>
        [Test]
        public async Task UnderParallel_ConnectionsAreServedSideBySide_UpToMaxPerIdentity()
        {

            var byPath                    = Serve(server => {
                                                server.DuplicatePolicy  = WebSocketDuplicatePolicy.Parallel;
                                                server.MaxPerIdentity   = 2;
                                            });

            var (first,  _)               = await ConnectSilent(byPath.IPPort, "cp1");
            var (second, _)               = await ConnectSilent(byPath.IPPort, "cp1");
            var (third,  _)               = await ConnectSilent(byPath.IPPort, "cp1");

            Assert.Multiple(() => {
                Assert.That(first,                             Does.StartWith("HTTP/1.1 101"));
                Assert.That(second,                            Does.StartWith("HTTP/1.1 101"));
                Assert.That(third,                             Does.StartWith("HTTP/1.1 409"));
                Assert.That(third,                             Does.Contain("'cp1' has as many connections as it may."));
                Assert.That(byPath.ConnectionsOf("cp1"),       Has.Count.EqualTo(2));
                Assert.That(duplicates.Select(duplicate => duplicate.Decision),
                            Is.EqualTo(new[] { WebSocketDuplicateDecision.ServedAlongside, WebSocketDuplicateDecision.RefusedOverLimit }));
            });

        }

        #endregion

        #region AnotherIdentity_IsNoDuplicate()

        /// <summary>
        /// A connection of another identity is nobody's second connection.
        /// </summary>
        [Test]
        public async Task AnotherIdentity_IsNoDuplicate()
        {

            var byPath                    = Serve(server => server.DuplicatePolicy = WebSocketDuplicatePolicy.KeepExisting);

            var (first,  _)               = await ConnectSilent(byPath.IPPort, "cp1");
            var (second, _)               = await ConnectSilent(byPath.IPPort, "cp2");

            Assert.Multiple(() => {
                Assert.That(first,                             Does.StartWith("HTTP/1.1 101"));
                Assert.That(second,                            Does.StartWith("HTTP/1.1 101"));
                Assert.That(duplicates,                        Is.Empty);
            });

        }

        #endregion

        #region WithoutAnIdentity_NothingIsJudged()

        /// <summary>
        /// A server that names no identity - every server of its own, as
        /// DuplicateIdentityOf names none by default - lets in what it let in
        /// before: two connections of the same path alike.
        /// </summary>
        [Test]
        public async Task WithoutAnIdentity_NothingIsJudged()
        {

            server                        = new WebSocketMirrorServer(HTTPPort: IPPort.Zero, RequireAuthentication: false, AutoStart: true);
            server.DuplicatePolicy        = WebSocketDuplicatePolicy.KeepExisting;

            var (first,  _)               = await ConnectSilent(server.IPPort, "cp1");
            var (second, _)               = await ConnectSilent(server.IPPort, "cp1");

            Assert.Multiple(() => {
                Assert.That(first,                             Does.StartWith("HTTP/1.1 101"));
                Assert.That(second,                            Does.StartWith("HTTP/1.1 101"));
            });

        }

        #endregion

        #region AConnectionThatEnded_LeavesItsIdentityFree()

        /// <summary>
        /// A connection that ended is off the books of its identity: the next
        /// connection of it is no second one, under any policy.
        /// </summary>
        [Test]
        public async Task AConnectionThatEnded_LeavesItsIdentityFree()
        {

            var byPath                    = Serve(server => server.DuplicatePolicy = WebSocketDuplicatePolicy.KeepExisting);

            var (first, firstClient)      = await ConnectSilent(byPath.IPPort, "cp1");

            Assert.That(first, Does.StartWith("HTTP/1.1 101"));

            firstClient.Close();

            Assert.That(SpinWait.SpinUntil(() => byPath.ConnectionsOf("cp1").Count == 0, TimeSpan.FromSeconds(10)), Is.True,
                        "The connection that ended is still on the books of its identity.");

            var (second, _)               = await ConnectSilent(byPath.IPPort, "cp1");

            Assert.Multiple(() => {
                Assert.That(second,                            Does.StartWith("HTTP/1.1 101"));
                Assert.That(duplicates,                        Is.Empty);
            });

        }

        #endregion

        #region OverHTTP2_ANewcomerOfALiveConnection_IsRefusedWith409AndARetryAfter()

        /// <summary>
        /// The first connection came over HTTP/1.1 and answers the probe; the
        /// newcomer comes over HTTP/2. It is the same identity, and the newcomer
        /// is refused as over HTTP/1.1: its extended CONNECT is answered 409
        /// with a Retry-After between DuplicateRetryAfter and twice that, and
        /// the client is told it was refused.
        /// </summary>
        [Test]
        public async Task OverHTTP2_ANewcomerOfALiveConnection_IsRefusedWith409AndARetryAfter()
        {

            var byPath                          = Serve(server => server.AcceptHTTP2 = true);

            var (_, firstResponse)              = await ConnectAnswering(byPath.IPPort, "cp1");

            Assert.That(firstResponse.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

            var served                          = byPath.ConnectionsOf("cp1").Single();

            var told                            = new ConcurrentQueue<WebSocketDuplicateSignal>();
            var (newcomer, newcomerResponse)    = await ConnectOverHTTP2(byPath.IPPort, "cp1", told);

            var retryAfter                      = UInt32.TryParse(newcomerResponse.GetHeaderField("Retry-After"), out var seconds) ? seconds : (UInt32?) null;

            Assert.Multiple(() => {

                Assert.That(newcomer.HTTPVersionInUse,         Is.EqualTo(HTTPVersion.HTTP_2_0));
                Assert.That(newcomerResponse.HTTPStatusCode,   Is.EqualTo(HTTPStatusCode.Conflict));
                Assert.That(retryAfter,                        Is.InRange(30, 60));

                Assert.That(byPath.ConnectionsOf("cp1"),       Is.EqualTo(new[] { served }), "The newcomer took the place of the live connection.");
                Assert.That(served.IsClosed,                   Is.False);
                Assert.That(served.HTTPVersion,                Is.EqualTo(HTTPVersion.HTTP_1_1));

                Assert.That(duplicates.Single().Decision,      Is.EqualTo(WebSocketDuplicateDecision.Refused));
                Assert.That(duplicates.Single().Existing,      Is.EqualTo(new[] { served }));
                Assert.That(duplicates.Single().RetryAfter,    Is.EqualTo(TimeSpan.FromSeconds(retryAfter ?? 0)));

            });

            Assert.That(await Eventually(() => !told.IsEmpty), Is.True, "The refused client was not told.");
            Assert.That(told.Single(),                         Is.EqualTo(WebSocketDuplicateSignal.Refused));

        }

        #endregion

        #region OverHTTP2_UnderReplace_TheOldIsToldItWasSuperseded()

        /// <summary>
        /// Under Replace, the old connection came over HTTP/2 and the newcomer
        /// over HTTP/1.1: the newcomer is answered 101, and the old connection
        /// - a stream of an HTTP/2 connection - is closed with 4000, which its
        /// client hears as being superseded.
        /// </summary>
        [Test]
        public async Task OverHTTP2_UnderReplace_TheOldIsToldItWasSuperseded()
        {

            var byPath                          = Serve(server => {
                                                      server.AcceptHTTP2      = true;
                                                      server.DuplicatePolicy  = WebSocketDuplicatePolicy.Replace;
                                                  });

            var told                            = new ConcurrentQueue<WebSocketDuplicateSignal>();
            var (old, oldResponse)              = await ConnectOverHTTP2(byPath.IPPort, "cp1", told);

            Assert.That(oldResponse.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

            var served                          = byPath.ConnectionsOf("cp1").Single();

            var (_, newcomerResponse)           = await ConnectAnswering(byPath.IPPort, "cp1");

            Assert.Multiple(() => {

                Assert.That(old.HTTPVersionInUse,              Is.EqualTo(HTTPVersion.HTTP_2_0));
                Assert.That(served.HTTPVersion,                Is.EqualTo(HTTPVersion.HTTP_2_0));

                Assert.That(newcomerResponse.HTTPStatusCode,   Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
                Assert.That(byPath.ConnectionsOf("cp1"),       Has.Count.EqualTo(1));
                Assert.That(byPath.ConnectionsOf("cp1"),       Does.Not.Contain(served));

                Assert.That(duplicates.Single().Decision,      Is.EqualTo(WebSocketDuplicateDecision.Replaced));
                Assert.That(duplicates.Single().Existing,      Is.EqualTo(new[] { served }));

            });

            Assert.That(await Eventually(() => !told.IsEmpty), Is.True, "The superseded client was not told.");

            // The client hears the close frame before the server's close is
            // done: that waits for the client to close in turn, and only then
            // says the connection is closed. Read at once, it is often not yet.
            Assert.That(await Eventually(() => served.IsClosed), Is.True, "The server did not close the superseded connection.");

            Assert.That(told.Single(), Is.EqualTo(WebSocketDuplicateSignal.Superseded));

        }

        #endregion

    }

}
