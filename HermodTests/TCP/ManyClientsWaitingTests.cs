/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using NUnit.Framework;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.TCP
{

    /// <summary>
    /// Clients that come faster than a server accepts them wait at its listening
    /// socket, and a server asks the operating system for as many places there as
    /// it takes connections.
    ///
    /// Windows gave it 200, whatever it asked for, and refused the next client:
    /// when all the charging stations of a town come back after a power cut, or
    /// when the thread pool of the server is busy for a moment.
    /// </summary>
    [TestFixture]
    public class ManyClientsWaitingTests
    {

        #region TheyWait_AndAreServed(StartedAgain)

        /// <summary>
        /// Clients of a server that listens and does not accept yet: none of them is
        /// refused, on neither of its two sockets, and every one is served as soon as it
        /// accepts. The same for a server that was stopped and started again, which binds
        /// its sockets in another place.
        /// </summary>
        [TestCase(false)]
        [TestCase(true)]
        [Platform(Exclude = "MacOsX", Reason = WaitingClients.NotOnMacOS)]
        public async Task TheyWait_AndAreServed(Boolean StartedAgain)
        {

            using var timeout      = new CancellationTokenSource(WaitingClients.Patience);
            await using var server = new TCPEchoTestServer(IPvXAddress.Localhost, IPPort.Auto);

            if (StartedAgain)
            {
                await server.Start();
                await server.Stop();
            }

            // The server says that it has started when its sockets listen and before it
            // accepts the first client, and waits for whoever hears it.
            var mayAccept = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            server.OnTCPServerStarted += (tcpServer, timestamp, eventTrackingId, message) => mayAccept.Task;

            try
            {

                await server.Start();

                var port          = server.TCPPort.ToUInt16();

                using var clients = await WaitingClients.Connect(
                                              timeout.Token,
                                              new System.Net.IPEndPoint(System.Net.IPAddress.Loopback,     port),
                                              new System.Net.IPEndPoint(System.Net.IPAddress.IPv6Loopback, port)
                                          );

                mayAccept.SetResult();

                Assert.That(await clients.HearText(4, timeout.Token, "ping"), Has.All.EqualTo("ping"));

            }
            finally
            {
                // A server that does not get to accept does not get to stop either.
                mayAccept.TrySetResult();
            }

        }

        #endregion

    }

}
