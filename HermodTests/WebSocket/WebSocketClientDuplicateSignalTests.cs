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

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP.WebSockets
{

    /// <summary>
    /// What a WebSocket client does when the server tells it of another
    /// connection of its identity (white paper "EVQI Transport", section 12.6):
    /// a 409 is tried again after its Retry-After, a 4000 keeps it away for
    /// SupersededBackOff, a 4001 is a loss like any other - and each is told.
    /// </summary>
    /// <remarks>
    /// The client took a 409 as the end, so that a station refused once never
    /// came back, and a 4000 as a loss to come back from at once - so that two
    /// clients of one identity, under a server that lets the newest win,
    /// replaced each other every second for as long as both ran.
    /// </remarks>
    [TestFixture]
    public class WebSocketClientDuplicateSignalTests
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

        #region (private record) Told

        private sealed record Told(WebSocketDuplicateSignal  Signal,
                                   UInt32                    RefusalsInARow,
                                   TimeSpan?                 NextAttemptIn);

        #endregion

        #region Data

        private static WebSocketClientReconnectPolicy Quickly
            => new (InitialDelay: TimeSpan.FromMilliseconds(100),
                    MaxDelay:     TimeSpan.FromMilliseconds(200));

        private ByPathServer?                                            server;
        private readonly ConcurrentQueue<WebSocketDuplicateConnection>  decisions  = new ();
        private readonly List<WebSocketClient>                           clients    = [];

        #endregion

        #region Shutdown()

        [TearDown]
        public async Task Shutdown()
        {

            foreach (var client in clients)
                await client.DisposeAsync();

            if (server is not null)
            {
                await server.Shutdown(Wait: true);
                await server.DisposeAsync();
            }

            server = null;
            clients.  Clear();
            decisions.Clear();

        }

        #endregion


        #region (private) Serve(Policy, RetryAfter)

        /// <summary>
        /// A server judging by the path, by the given policy, with what it decides on the books of this test.
        /// </summary>
        private ByPathServer Serve(WebSocketDuplicatePolicy  Policy,
                                   TimeSpan?                 RetryAfter = null)
        {

            server = new ByPathServer {
                         DuplicatePolicy      = Policy,
                         DuplicateRetryAfter  = RetryAfter ?? TimeSpan.FromSeconds(30)
                     };

            server.OnDuplicateConnection += (timestamp, sender, duplicate, ct) => {
                decisions.Enqueue(duplicate);
                return Task.CompletedTask;
            };

            return server;

        }

        #endregion

        #region (private) ClientOf(Identity, Policy, Told, Accepted)

        /// <summary>
        /// A WebSocket client of the given identity, with the given reconnect
        /// policy, and what it is told and how often it is let in on the books
        /// of this test.
        /// </summary>
        private WebSocketClient ClientOf(String                           Identity,
                                         WebSocketClientReconnectPolicy?  Policy,
                                         ConcurrentQueue<Told>            Told,
                                         Action?                          Accepted = null)
        {

            var client = new WebSocketClient(URL.Parse($"ws://127.0.0.1:{server!.IPPort}/{Identity}")) {
                             ReconnectPolicy = Policy
                         };

            client.OnDuplicateSignal += (timestamp, sender, signal, refusalsInARow, nextAttemptIn, ct) => {
                Told.Enqueue(new Told(signal, refusalsInARow, nextAttemptIn));
                return Task.CompletedTask;
            };

            client.OnWebSocketConnectionAccepted += (timestamp, sender, connection, response, ct) => {
                Accepted?.Invoke();
                return Task.CompletedTask;
            };

            clients.Add(client);

            return client;

        }

        #endregion

        #region (private static) Eventually(Condition, Within)

        private static async Task<Boolean> Eventually(Func<Boolean>      Condition,
                                                      TimeSpan           Within,
                                                      CancellationToken  CancellationToken = default)
        {

            var until = DateTimeOffset.UtcNow + Within;

            while (DateTimeOffset.UtcNow < until)
            {

                if (Condition())
                    return true;

                await Task.Delay(20, CancellationToken);

            }

            return Condition();

        }

        #endregion


        #region ARefusedClient_TriesAgainAfterTheRetryAfter_AndGetsInOnceTheOtherIsGone()

        /// <summary>
        /// Under the default policy the first connection answers the probe: the
        /// second client is refused with 409, keeps its distance as the
        /// Retry-After asks, never takes the first one's place - and is let in
        /// at its next attempt once the first is gone.
        /// </summary>
        [Test]
        [CancelAfter(60_000)]
        public async Task ARefusedClient_TriesAgainAfterTheRetryAfter_AndGetsInOnceTheOtherIsGone(CancellationToken CancellationToken)
        {

            var byPath          = Serve(WebSocketDuplicatePolicy.Probe, RetryAfter: TimeSpan.FromSeconds(1));

            var firstTold       = new ConcurrentQueue<Told>();
            var first           = ClientOf("cp1", null, firstTold);

            var (_, firstResponse) = await first.Connect();

            Assert.That(firstResponse.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

            var served          = byPath.ConnectionsOf("cp1").Single();

            var secondTold      = new ConcurrentQueue<Told>();
            var secondAccepted  = 0;
            var second          = ClientOf("cp1", Quickly, secondTold, () => Interlocked.Increment(ref secondAccepted));

            var (_, secondResponse) = await second.Connect();

            Assert.That(await Eventually(() => secondTold.Count >= 2, TimeSpan.FromSeconds(15), CancellationToken), Is.True,
                        $"The refused client was told {secondTold.Count} time(s) of a 409, and stopped trying: {String.Join(", ", secondTold)}.");

            var refusals        = decisions.Where(decision => decision.Decision == WebSocketDuplicateDecision.Refused).ToArray();

            Assert.Multiple(() => {

                Assert.That(secondResponse.HTTPStatusCode,            Is.EqualTo(HTTPStatusCode.Conflict));

                Assert.That(secondTold.Take(2).Select(told => told.Signal),          Is.All.EqualTo(WebSocketDuplicateSignal.Refused));
                Assert.That(secondTold.Take(2).Select(told => told.RefusalsInARow),  Is.EqualTo(new UInt32[] { 1, 2 }));

                // The server asked for one to two seconds, which the backoff of a
                // fifth of one would not have waited.
                foreach (var told in secondTold.Take(2))
                    Assert.That(told.NextAttemptIn, Is.GreaterThanOrEqualTo(TimeSpan.FromSeconds(1)),
                                "The refused client came back before the Retry-After was over.");

                Assert.That(refusals.Length,                          Is.GreaterThanOrEqualTo(2));
                Assert.That(decisions.Select(decision => decision.Decision),
                            Has.None.EqualTo(WebSocketDuplicateDecision.Replaced).And.None.EqualTo(WebSocketDuplicateDecision.ReplacedUnresponsive),
                            "The refused client took the place of the live one.");
                Assert.That(byPath.ConnectionsOf("cp1"),              Is.EqualTo(new[] { served }));
                Assert.That(second.KeepsTrying,                       Is.True);
                Assert.That(secondAccepted,                           Is.Zero);

            });

            await first.Close();

            Assert.That(await Eventually(() => Volatile.Read(ref secondAccepted) == 1, TimeSpan.FromSeconds(15), CancellationToken), Is.True,
                        "The refused client did not get in once the other one was gone.");

            Assert.That(await Eventually(() => second.DuplicateRefusalsInARow == 0, TimeSpan.FromSeconds(5), CancellationToken), Is.True,
                        "The refusals in a row were not forgotten once the client was let in.");

        }

        #endregion

        #region TwoClientsOfOneIdentity_NoLongerAlternate_UnderReplace()

        /// <summary>
        /// Under Replace the newcomer is let in and the first is closed with
        /// 4000 - and that one stays away for its SupersededBackOff instead of
        /// coming back at once to take the newcomer's place in turn.
        /// </summary>
        [Test]
        [CancelAfter(60_000)]
        public async Task TwoClientsOfOneIdentity_NoLongerAlternate_UnderReplace(CancellationToken CancellationToken)
        {

            var byPath          = Serve(WebSocketDuplicatePolicy.Replace);

            var firstTold       = new ConcurrentQueue<Told>();
            var first           = ClientOf("cp1", Quickly, firstTold);

            var secondTold      = new ConcurrentQueue<Told>();
            var second          = ClientOf("cp1", Quickly, secondTold);

            Assert.That((await first. Connect()).Item2.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
            Assert.That((await second.Connect()).Item2.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

            Assert.That(await Eventually(() => !firstTold.IsEmpty, TimeSpan.FromSeconds(10), CancellationToken), Is.True,
                        "The superseded client was not told so.");

            var served          = byPath.ConnectionsOf("cp1");

            // Long enough for a dozen takeovers at the clients' own pace.
            await Task.Delay(TimeSpan.FromSeconds(3), CancellationToken);

            Assert.Multiple(() => {

                Assert.That(decisions.Select(decision => decision.Decision),  Is.EqualTo(new[] { WebSocketDuplicateDecision.Replaced }),
                            "The two clients took each other's place again and again.");

                Assert.That(firstTold.Single().Signal,                       Is.EqualTo(WebSocketDuplicateSignal.Superseded));
                Assert.That(firstTold.Single().NextAttemptIn,                Is.GreaterThanOrEqualTo(TimeSpan.FromMinutes(5)));
                Assert.That(first.KeepsTrying,                               Is.True, "The superseded client gave up instead of waiting.");

                Assert.That(secondTold,                                      Is.Empty);
                Assert.That(byPath.ConnectionsOf("cp1"),                     Is.EqualTo(served).And.Count.EqualTo(1));

            });

        }

        #endregion

        #region AClientClosedAsUnresponsive_ComesBackAtItsUsualPace()

        /// <summary>
        /// A 4001 says the connection did not answer the server's probe: a
        /// network problem, and the client comes back at its backoff.
        /// </summary>
        [Test]
        [CancelAfter(60_000)]
        public async Task AClientClosedAsUnresponsive_ComesBackAtItsUsualPace(CancellationToken CancellationToken)
        {

            var byPath    = Serve(WebSocketDuplicatePolicy.Probe);

            var told      = new ConcurrentQueue<Told>();
            var accepted  = 0;
            var client    = ClientOf("cp1", Quickly, told, () => Interlocked.Increment(ref accepted));

            Assert.That((await client.Connect()).Item2.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

            await byPath.ConnectionsOf("cp1").Single().Close(WebSocketFrame.ClosingStatusCode.Unresponsive);

            Assert.That(await Eventually(() => Volatile.Read(ref accepted) == 2, TimeSpan.FromSeconds(10), CancellationToken), Is.True,
                        "The client closed as unresponsive did not come back.");

            Assert.Multiple(() => {
                Assert.That(told.Single().Signal,         Is.EqualTo(WebSocketDuplicateSignal.Unresponsive));
                Assert.That(told.Single().NextAttemptIn,  Is.LessThanOrEqualTo(TimeSpan.FromMilliseconds(200)));
            });

        }

        #endregion

        #region ARefusedClientWithoutAPolicy_StopsAndSaysSo()

        /// <summary>
        /// Without a reconnect policy a 409 ends the client's attempts, as any
        /// other answer does - and it is told that no next attempt comes.
        /// </summary>
        [Test]
        [CancelAfter(60_000)]
        public async Task ARefusedClientWithoutAPolicy_StopsAndSaysSo(CancellationToken CancellationToken)
        {

            Serve(WebSocketDuplicatePolicy.Probe);

            var first     = ClientOf("cp1", null, new ConcurrentQueue<Told>());

            Assert.That((await first.Connect()).Item2.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

            var told      = new ConcurrentQueue<Told>();
            var second    = ClientOf("cp1", null, told);

            Assert.That((await second.Connect()).Item2.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.Conflict));

            Assert.That(await Eventually(() => !told.IsEmpty && !second.KeepsTrying, TimeSpan.FromSeconds(10), CancellationToken), Is.True,
                        $"The refused client was told {told.Count} time(s), and keeps trying: {second.KeepsTrying}.");

            Assert.That(told.Single(), Is.EqualTo(new Told(WebSocketDuplicateSignal.Refused, 1, null)));

        }

        #endregion

    }

}
