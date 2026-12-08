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

using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP.WebSockets
{

    /// <summary>
    /// A client with a reconnect policy comes back when its server goes away
    /// and comes back - and a client without one, or one its application
    /// closed, does not.
    /// </summary>
    /// <remarks>
    /// The policy was only ever consulted for a connection that failed on its
    /// way up. One that was established and then ended by the other side - a
    /// close frame, a socket closed underneath, pings no longer answered - left
    /// a ClientCloseMessage behind, and the loop took that for a close its own
    /// application had asked for: the client stopped, whatever its policy said.
    /// A charging station whose CSMS restarted stayed off the network until
    /// somebody restarted the station too.
    ///
    /// Whenever the test's server is not on its port, the test holds the port
    /// itself - see ClosedPort - so that a client trying again meets a refusal
    /// there and nothing else. A port that was merely free a moment ago was
    /// taken by another test run now and then, whose server answered 401 - and
    /// a client that is told no stops trying.
    /// </remarks>
    [TestFixture]
    public class WebSocketClientReconnectTests
    {

        #region Data

        /// <summary>
        /// Reconnect attempts close together, so that a test does not wait on
        /// the default second.
        /// </summary>
        private static WebSocketClientReconnectPolicy Quickly
            => new (InitialDelay: TimeSpan.FromMilliseconds(200),
                    MaxDelay:     TimeSpan.FromMilliseconds(500));

        private WebSocketMirrorServer?  server;
        private WebSocketClient?        client;

        #endregion

        #region TearDown()

        [TearDown]
        public async Task TearDown()
        {

            if (client is not null)
                await client.DisposeAsync();

            if (server is not null)
            {
                await server.Shutdown();
                await server.DisposeAsync();
            }

            client  = null;
            server  = null;

        }

        #endregion


        #region AClientWithAPolicyComesBackWhenItsServerIsShutDownAndStartedAgain()

        /// <summary>
        /// A server shut down tells its clients with a close frame; the client
        /// answers it, and comes back once the server is there again.
        /// </summary>
        [Test]
        public async Task AClientWithAPolicyComesBackWhenItsServerIsShutDownAndStartedAgain()
        {

            using var port = new ClosedPort();

            await Connect(port, Quickly);

            await server!.Shutdown("Restarting.");

            // Nothing on the port but the test until the server is back.
            port.TakeBack();

            Assert.That(await ComesBack(port, TimeSpan.FromSeconds(10)), Is.True,
                        "The server was shut down and started again, and the client did not come back.");

        }

        #endregion

        #region AClientWithAPolicyComesBackWhenItsServerIsStoppedAndStartedAgain()

        /// <summary>
        /// A server stopped closes the sockets and says nothing; the client
        /// comes back all the same.
        /// </summary>
        [Test]
        public async Task AClientWithAPolicyComesBackWhenItsServerIsStoppedAndStartedAgain()
        {

            using var port = new ClosedPort();

            await Connect(port, Quickly);

            await server!.Stop();

            port.TakeBack();

            Assert.That(await ComesBack(port, TimeSpan.FromSeconds(10)), Is.True,
                        "The server was stopped and started again, and the client did not come back.");

        }

        #endregion

        #region AClientWithoutAPolicyStaysAway()

        /// <summary>
        /// No policy, no reconnect: that is what leaving it null says.
        /// </summary>
        [Test]
        public async Task AClientWithoutAPolicyStaysAway()
        {

            using var port = new ClosedPort();

            await Connect(port, null);

            await server!.Shutdown();

            port.TakeBack();

            Assert.That(await ComesBack(port, TimeSpan.FromSeconds(3)), Is.False,
                        "A client without a reconnect policy reconnected.");

        }

        #endregion

        #region AClientItsApplicationClosedStaysAway()

        /// <summary>
        /// A close the application asked for is not a loss, whatever the
        /// policy says - and the server is still there to be reconnected to.
        /// </summary>
        [Test]
        public async Task AClientItsApplicationClosedStaysAway()
        {

            using var port = new ClosedPort();

            await Connect(port, Quickly);

            await client!.Close();

            await AsyncTestSync.WaitUntilAsync(() => !server!.WebSocketConnections.Any(),
                                               TimeSpan.FromSeconds(3),
                                               "The client closed by its application was still connected.");

            await Task.Delay(TimeSpan.FromSeconds(2));

            Assert.That(server!.WebSocketConnections.Any(), Is.False,
                        "The client closed by its application came back.");

        }

        #endregion


        #region AClientWithAPolicyComesBackAfterItsServerStayedAwayForAWhile()

        /// <summary>
        /// The server is gone for a while - long enough for several attempts
        /// to find nothing listening - and the client comes back all the same.
        /// </summary>
        /// <remarks>
        /// The first attempt that found nothing listening ended the client: the
        /// answer to it was built from a request there was not yet, and the
        /// exception that made escaped the catch it was built in. A server that
        /// was back before the first attempt was reached; one that took longer,
        /// which is every real restart, was not.
        /// </remarks>
        [Test]
        public async Task AClientWithAPolicyComesBackAfterItsServerStayedAwayForAWhile()
        {

            using var port  = new ClosedPort();
            var attempts    = 0;

            await Connect(port, Quickly);

            client!.OnReconnecting += (timestamp, sender, attempt, delay, cancellationToken) => {
                Interlocked.Increment(ref attempts);
                return Task.CompletedTask;
            };

            await server!.Stop();

            port.TakeBack();

            // At least three attempts into the silence, however the backoff
            // falls. On Windows an attempt that is refused takes two seconds
            // of its own - the SYN is sent again twice after the RST - so the
            // third is told of after some five seconds, and later on a busy
            // machine: it is given twenty.
            await AsyncTestSync.WaitUntilAsync(() => Volatile.Read(ref attempts) >= 3,
                                               TimeSpan.FromSeconds(20),
                                               $"The client made {Volatile.Read(ref attempts)} attempt(s) while its server was away, and stopped trying.");

            Assert.That(await ComesBack(port, TimeSpan.FromSeconds(20)), Is.True,
                        "The server came back after a while, and the client did not.");

        }

        #endregion

        #region AClientWithAPolicyIsToldOfItsFirstAttemptAndGoesOnTrying()

        /// <summary>
        /// A client with a policy whose first attempt finds nothing listening
        /// is told so at once, and connects by itself once there is something
        /// to connect to.
        /// </summary>
        /// <remarks>
        /// Connect() waited for an answer for as long as the policy kept trying,
        /// up to the request timeout - ten minutes by default. A caller that
        /// sets a policy before the first attempt, so that a server that is not
        /// there yet is reached when it is, was held for all of that: a
        /// charging station started while its CSMS was down would not have
        /// finished starting.
        /// </remarks>
        [Test]
        public async Task AClientWithAPolicyIsToldOfItsFirstAttemptAndGoesOnTrying()
        {

            using var port = new ClosedPort();

            client     = new WebSocketClient(URL.Parse($"ws://127.0.0.1:{port}"),
                                             RequestTimeout: TimeSpan.FromSeconds(20)) {
                             ReconnectPolicy = Quickly
                         };

            var took   = System.Diagnostics.Stopwatch.StartNew();
            var (_, response) = await client.Connect();
            took.Stop();

            Assert.Multiple(() => {
                Assert.That(took.Elapsed,                    Is.LessThan(TimeSpan.FromSeconds(5)),
                            "Connect() held its caller while the policy went on trying.");
                Assert.That(response.HTTPStatusCode.Code,    Is.Not.EqualTo(101),
                            "There was nothing to connect to, and the first attempt said it had connected.");
            });

            Assert.That(await ComesBack(port, TimeSpan.FromSeconds(10)), Is.True,
                        "The client did not connect by itself once the server was there.");

        }

        #endregion

        #region AClientSaysWhetherItKeepsTrying()

        /// <summary>
        /// After a first attempt that failed, a client says whether it goes on:
        /// with a policy, it does; without one, it does not; and closed, it
        /// does not either.
        /// </summary>
        [Test]
        public async Task AClientSaysWhetherItKeepsTrying()
        {

            using var port     = new ClosedPort();

            await using var withPolicy     = new WebSocketClient(URL.Parse($"ws://127.0.0.1:{port}")) { ReconnectPolicy = Quickly };
            await using var withoutPolicy  = new WebSocketClient(URL.Parse($"ws://127.0.0.1:{port}"));

            try
            {

                await withPolicy.   Connect();
                await withoutPolicy.Connect();

                Assert.Multiple(() => {
                    Assert.That(withPolicy.   KeepsTrying, Is.True,  "A client with a policy whose first attempt failed said it had given up.");
                    Assert.That(withoutPolicy.KeepsTrying, Is.False, "A client without a policy whose first attempt failed said it kept trying.");
                });

                await withPolicy.Close();

                Assert.That(withPolicy.KeepsTrying, Is.False, "A client that was closed said it kept trying.");

            }
            finally
            {
                await withPolicy.   Close();
                await withoutPolicy.Close();
            }

        }

        #endregion


        #region (private) Connect(Port, Policy)

        /// <summary>
        /// A server on the port, and the client connected to it.
        /// </summary>
        private async Task Connect(ClosedPort                       Port,
                                   WebSocketClientReconnectPolicy?  Policy)
        {

            Port.HandOver();

            server  = new WebSocketMirrorServer(HTTPPort: Port.Number, RequireAuthentication: false, AutoStart: true);

            client  = new WebSocketClient(URL.Parse($"ws://127.0.0.1:{Port}")) {
                          ReconnectPolicy = Policy
                      };

            await client.Connect();

            await AsyncTestSync.WaitUntilAsync(() => server.WebSocketConnections.Any(),
                                               TimeSpan.FromSeconds(5),
                                               "The client did not get connected to begin with.");

        }

        #endregion

        #region (private) ComesBack(Port, Within)

        /// <summary>
        /// Whether the client connects to a server started again on the port,
        /// within the given time. The server is the test's from then on.
        /// </summary>
        private async Task<Boolean> ComesBack(ClosedPort  Port,
                                              TimeSpan    Within)
        {

            // The server the client was connected to, which the test stopped or
            // shut down, and which nothing else will dispose of once its place
            // is taken.
            if (server is not null)
                await server.DisposeAsync();

            Port.HandOver();

            server = new WebSocketMirrorServer(HTTPPort: Port.Number, RequireAuthentication: false, AutoStart: true);

            var giveUp = DateTimeOffset.UtcNow + Within;

            while (DateTimeOffset.UtcNow < giveUp)
            {

                if (server.WebSocketConnections.Any())
                    return true;

                await Task.Delay(50);

            }

            return false;

        }

        #endregion

    }

}
