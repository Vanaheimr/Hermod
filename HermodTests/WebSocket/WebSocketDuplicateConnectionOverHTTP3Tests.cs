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

using System.Collections.Concurrent;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP.WebSockets
{

    /// <summary>
    /// A second connection of an identity that is still connected, where one
    /// of the two came over HTTP/3 (RFC 9220): judged as over HTTP/1.1 and
    /// HTTP/2 (white paper "EVQI Transport", chapter 12). One identity is one,
    /// whichever version of HTTP its connections came over.
    /// </summary>
    /// <remarks>
    /// HTTP/3 needs TLS, and the UDP port of the number of the server's TCP
    /// port: the server here is started on a port free for both, as in
    /// <see cref="WebSocketOverHTTP3Tests"/>, and with its certificates.
    /// </remarks>
    [TestFixture]
    public class WebSocketDuplicateConnectionOverHTTP3Tests : AWebSocketTLSServerTests
    {

        #region (private class) ByPathServer

        /// <summary>
        /// A TLS server whose connections are of the identity the last segment
        /// of their path names, if any.
        /// </summary>
        private sealed class ByPathServer(IPPort Port, X509Certificate2 Certificate) : WebSocketServer(HTTPPort:                   Port,
                                                                                                       RequireAuthentication:      false,
                                                                                                       ServerCertificateSelector:  (tcpServer, tcpClient) => Certificate,
                                                                                                       AutoStart:                  true)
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

        private readonly ConcurrentQueue<WebSocketDuplicateConnection>  duplicates  = new ();
        private readonly List<WebSocketClient>                          clients     = [];

        #endregion

        #region DisposeWhatATestMade()

        [TearDown]
        public async Task DisposeWhatATestMade()
        {

            foreach (var client in clients)
                try { await client.DisposeAsync(); } catch { }

            clients.   Clear();
            duplicates.Clear();

            WebSocketAlternativeServices.Forget(URL.Parse($"wss://127.0.0.1:{HTTPPort}/"));

        }

        #endregion


        #region (private) ServeOverHTTP3(Configure = null)

        /// <summary>
        /// In place of the server SetUp started: one judging by the path, taking
        /// WebSockets over HTTP/3 as well, with what it decides on the books of
        /// this test. The UDP port of the number of a TCP port may be another
        /// socket's, and then it is another port.
        /// </summary>
        private async Task<ByPathServer> ServeOverHTTP3(Action<ByPathServer>? Configure = null)
        {

            String? whyNot = null;

            for (var attempt = 0; attempt < 20; attempt++)
            {

                await Shutdown_WebSocketTLSServer();

                ByPathServer byPath;

                try
                {
                    byPath = new ByPathServer(WebSocketOverHTTP3Tests.APortFreeForBoth(), serverCertificate!);
                }
                catch
                {
                    // Not free for TCP any more.
                    continue;
                }

                webSocketServer = byPath;
                HTTPPort        = byPath.IPPort;

                byPath.OnDuplicateConnection += (timestamp, sender, duplicate, ct) => {
                    duplicates.Enqueue(duplicate);
                    return Task.CompletedTask;
                };

                Configure?.Invoke(byPath);

                byPath.AcceptHTTP3 = true;

                if (byPath.HTTP3Port == byPath.IPPort)
                    return byPath;

                whyNot = byPath.WhyNoHTTP3;

            }

            Assert.Fail("The server takes no WebSockets over HTTP/3: " + whyNot);
            return null!;

        }

        #endregion

        #region (private) Connect(Version, Identity, Told)

        /// <summary>
        /// A WebSocket client of Hermod's own over the given version of HTTP,
        /// which answers every ping and tells what it hears of a second
        /// connection into the given queue: the client, and the server's answer.
        /// </summary>
        private async Task<(WebSocketClient Client, HTTPResponse Response)> Connect(WebSocketHTTPVersion                       Version,
                                                                                   String                                     Identity,
                                                                                   ConcurrentQueue<WebSocketDuplicateSignal>  Told)
        {

            var client = new WebSocketClient(
                             URL.Parse($"wss://127.0.0.1:{HTTPPort}/{Identity}"),
                             RemoteCertificateValidator:  (sender, certificate, certificateChain, tlsClient, policyErrors) =>
                                                              certificate is not null && certificate.Thumbprint == serverCertificate!.Thumbprint
                                                                  ? TLSValidationResult.Success()
                                                                  : TLSValidationResult.Failed("Unexpected server certificate!"),
                             ConnectTimeout:              TimeSpan.FromSeconds(20)
                         ) {
                             WebSocketOver = Version
                         };

            client.OnDuplicateSignal += (timestamp, sender, signal, refusalsInARow, nextAttemptIn, ct) => {
                Told.Enqueue(signal);
                return Task.CompletedTask;
            };

            clients.Add(client);

            var (_, response) = await client.Connect().WaitAsync(TimeSpan.FromSeconds(30));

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


        #region OverHTTP3_ANewcomerOfALiveConnection_IsRefusedWith409AndARetryAfter()

        /// <summary>
        /// The first connection came over HTTP/1.1 and answers the probe; the
        /// newcomer comes over HTTP/3. It is the same identity, and the newcomer
        /// is refused as over HTTP/1.1: its extended CONNECT is answered 409
        /// with a Retry-After between DuplicateRetryAfter and twice that, and
        /// the client is told it was refused.
        /// </summary>
        [Test]
        public async Task OverHTTP3_ANewcomerOfALiveConnection_IsRefusedWith409AndARetryAfter()
        {

            var byPath                          = await ServeOverHTTP3();

            var (first, firstResponse)          = await Connect(WebSocketHTTPVersion.HTTP1_1, "cp1", new ConcurrentQueue<WebSocketDuplicateSignal>());

            Assert.That(firstResponse.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

            var served                          = byPath.ConnectionsOf("cp1").Single();

            var told                            = new ConcurrentQueue<WebSocketDuplicateSignal>();
            var (newcomer, newcomerResponse)    = await Connect(WebSocketHTTPVersion.HTTP3, "cp1", told);

            var retryAfter                      = UInt32.TryParse(newcomerResponse.GetHeaderField("Retry-After"), out var seconds) ? seconds : (UInt32?) null;

            Assert.Multiple(() => {

                Assert.That(first.   HTTPVersionInUse,         Is.EqualTo(HTTPVersion.HTTP_1_1));
                Assert.That(newcomer.HTTPVersionInUse,         Is.EqualTo(HTTPVersion.HTTP_3_0));
                Assert.That(newcomerResponse.HTTPStatusCode,   Is.EqualTo(HTTPStatusCode.Conflict));
                Assert.That(retryAfter,                        Is.InRange(30, 60));

                Assert.That(byPath.ConnectionsOf("cp1"),       Is.EqualTo(new[] { served }), "The newcomer took the place of the live connection.");
                Assert.That(served.IsClosed,                   Is.False);

                Assert.That(duplicates.Single().Decision,      Is.EqualTo(WebSocketDuplicateDecision.Refused));
                Assert.That(duplicates.Single().Existing,      Is.EqualTo(new[] { served }));
                Assert.That(duplicates.Single().RetryAfter,    Is.EqualTo(TimeSpan.FromSeconds(retryAfter ?? 0)));

            });

            Assert.That(await Eventually(() => !told.IsEmpty), Is.True, "The refused client was not told.");
            Assert.That(told.Single(),                         Is.EqualTo(WebSocketDuplicateSignal.Refused));

        }

        #endregion

        #region OverHTTP3_UnderReplace_TheOldIsToldItWasSuperseded()

        /// <summary>
        /// Under Replace, the old connection came over HTTP/3 and the newcomer
        /// over HTTP/2: the newcomer is let in, and the old connection - a
        /// stream of a QUIC connection - is closed with 4000, which its client
        /// hears as being superseded.
        /// </summary>
        [Test]
        public async Task OverHTTP3_UnderReplace_TheOldIsToldItWasSuperseded()
        {

            var byPath                          = await ServeOverHTTP3(server => {
                                                      server.AcceptHTTP2      = true;
                                                      server.DuplicatePolicy  = WebSocketDuplicatePolicy.Replace;
                                                  });

            var told                            = new ConcurrentQueue<WebSocketDuplicateSignal>();
            var (old, oldResponse)              = await Connect(WebSocketHTTPVersion.HTTP3, "cp1", told);

            Assert.That(oldResponse.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

            var served                          = byPath.ConnectionsOf("cp1").Single();

            var (newcomer, newcomerResponse)    = await Connect(WebSocketHTTPVersion.HTTP2, "cp1", new ConcurrentQueue<WebSocketDuplicateSignal>());

            Assert.Multiple(() => {

                Assert.That(old.     HTTPVersionInUse,         Is.EqualTo(HTTPVersion.HTTP_3_0));
                Assert.That(served.  HTTPVersion,              Is.EqualTo(HTTPVersion.HTTP_3_0));
                Assert.That(newcomer.HTTPVersionInUse,         Is.EqualTo(HTTPVersion.HTTP_2_0));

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
