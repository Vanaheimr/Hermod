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
using System.Text;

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

        #region Data

        /// <summary>
        /// How many clients wait at each address: more than the 200 of Windows.
        /// </summary>
        private const           Int32     Waiting  = 300;

        /// <summary>
        /// For what is certain to come, on a machine that may be busy.
        /// </summary>
        private static readonly TimeSpan  Patience = TimeSpan.FromSeconds(30);

        #endregion


        #region (private static) Connect(Address, Port, CancellationToken)

        /// <summary>
        /// A client connected to the given address, or why there is none.
        /// </summary>
        private static async Task<(TcpClient? Client, String? Refusal)> Connect(System.Net.IPAddress  Address,
                                                                                UInt16                Port,
                                                                                CancellationToken     CancellationToken)
        {

            var client = new TcpClient(Address.AddressFamily);

            try
            {

                await client.ConnectAsync(Address, Port, CancellationToken);

                return (client, null);

            }
            catch (Exception e) when (e is SocketException or OperationCanceledException)
            {

                client.Dispose();

                return (null, $"{Address}: {e.Message}");

            }

        }

        #endregion

        #region (private static) Echo   (Client, CancellationToken)

        /// <summary>
        /// What the echo server says to the "ping" of the given client.
        /// </summary>
        private static async Task<String> Echo(TcpClient          Client,
                                               CancellationToken  CancellationToken)
        {

            var stream = Client.GetStream();

            await stream.WriteAsync(Encoding.ASCII.GetBytes("ping"), CancellationToken);

            var echo = new Byte[4];
            var read = await stream.ReadAtLeastAsync(echo, echo.Length, throwOnEndOfStream: false, CancellationToken);

            return Encoding.ASCII.GetString(echo, 0, read);

        }

        #endregion


        #region TheyWait_AndAreServed(StartedAgain)

        /// <summary>
        /// Clients of a server that listens and does not accept yet: none of them is
        /// refused, on neither of its two sockets, and every one is served as soon as it
        /// accepts. The same for a server that was stopped and started again, which binds
        /// its sockets in another place.
        /// </summary>
        [TestCase(false)]
        [TestCase(true)]
        [Platform(Exclude = "MacOsX", Reason = "kern.ipc.somaxconn lets no more than 128 clients wait there, and a program cannot ask for more")]
        public async Task TheyWait_AndAreServed(Boolean StartedAgain)
        {

            using var timeout     = new CancellationTokenSource(Patience);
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

            var clients   = Array.Empty<(TcpClient? Client, String? Refusal)>();

            try
            {

                await server.Start();

                clients = await Task.WhenAll(
                                    Enumerable.Range(0, 2 * Waiting).
                                               Select(number => Connect(
                                                                    number % 2 == 0
                                                                        ? System.Net.IPAddress.Loopback
                                                                        : System.Net.IPAddress.IPv6Loopback,
                                                                    server.TCPPort.ToUInt16(),
                                                                    timeout.Token
                                                                ))
                                );

                var refusals = clients.Where(client => client.Client is null).ToArray();

                Assert.That(refusals.Length, Is.Zero, $"Clients that were not let in, the first: {refusals.FirstOrDefault().Refusal}");

                mayAccept.SetResult();

                var answers = await Task.WhenAll(clients.Select(client => Echo(client.Client!, timeout.Token)));

                Assert.That(answers, Has.All.EqualTo("ping"));

            }
            finally
            {

                mayAccept.TrySetResult();

                foreach (var (client, _) in clients)
                    client?.Dispose();

            }

        }

        #endregion

    }

}
