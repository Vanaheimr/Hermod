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

using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;
using org.GraphDefined.Vanaheimr.Hermod.TCP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.TCP
{

    /// <summary>
    /// A server given a socket that somebody else bound and made listen -
    /// systemd, starting a service by socket activation, hands it the sockets
    /// of its .socket unit - accepts on that socket rather than binding one of
    /// its own, takes its address and port from it, and leaves it open when it
    /// stops: the socket is its giver's.
    /// </summary>
    [TestFixture]
    public class HandedOverSocketTests
    {

        #region (private static) ListeningSocket()

        /// <summary>
        /// A socket on 127.0.0.1, on a port of the system's choosing, listening -
        /// what systemd would hand over.
        /// </summary>
        private static Socket ListeningSocket()
        {

            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);

            socket.Bind(new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, 0));
            socket.Listen(16);

            return socket;

        }

        private static UInt16 PortOf(Socket Socket)
            => (UInt16) ((System.Net.IPEndPoint) Socket.LocalEndPoint!).Port;

        #endregion

        #region (private static) Echo(Port)

        /// <summary>
        /// What the echo server on 127.0.0.1 at the given port says to "ping".
        /// </summary>
        private static async Task<String> Echo(UInt16 Port)
        {

            using var client   = new TcpClient(AddressFamily.InterNetwork);
            using var timeout  = new CancellationTokenSource(TimeSpan.FromSeconds(10));

            await client.ConnectAsync(System.Net.IPAddress.Loopback, Port, timeout.Token);

            var stream = client.GetStream();

            await stream.WriteAsync(Encoding.ASCII.GetBytes("ping"), timeout.Token);

            var echo = new Byte[4];
            var read = 0;

            while (read < echo.Length)
            {

                var justRead = await stream.ReadAsync(echo.AsMemory(read), timeout.Token);

                if (justRead == 0)
                    break;

                read += justRead;

            }

            return Encoding.ASCII.GetString(echo, 0, read);

        }

        #endregion


        #region ATCPServerAcceptsOnTheSocketItIsGiven()

        /// <summary>
        /// Made for a port of the system's choosing on another address, given a
        /// socket: it is where the socket is, answers there, and - stopped and
        /// started again - answers there again, the socket still open.
        /// </summary>
        [Test]
        public async Task ATCPServerAcceptsOnTheSocketItIsGiven()
        {

            using var socket = ListeningSocket();
            var port         = PortOf(socket);

            await using var server = new TCPEchoTestServer(IPvXAddress.Localhost, IPPort.Auto);

            server.ListenOn(socket);

            Assert.Multiple(() => {
                Assert.That(server.TCPPort.ToUInt16(),  Is.EqualTo(port));
                Assert.That(server.IPAddress.ToString(), Is.EqualTo("127.0.0.1"));
            });

            await server.Start();

            Assert.That(await Echo(port), Is.EqualTo("ping"));

            await server.Stop();

            Assert.That(socket.SafeHandle.IsClosed, Is.False, "the socket is its giver's, and stays open");

            await server.Start();

            Assert.That(await Echo(port), Is.EqualTo("ping"), "started again, it accepts on the same socket");

        }

        #endregion

        #region ASocketThatDoesNotListenIsRefused()

        /// <summary>
        /// A socket that is bound but not listening is no socket to accept on.
        /// </summary>
        [Test]
        public async Task ASocketThatDoesNotListenIsRefused()
        {

            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);

            socket.Bind(new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, 0));

            await using var server = new TCPEchoTestServer(IPv4Address.Localhost, IPPort.Auto);

            Assert.Throws<ArgumentException>(() => server.ListenOn(socket));

        }

        #endregion

        #region ARunningServerIsNotGivenASocket()

        /// <summary>
        /// A server that is running is stopped before it is given a socket.
        /// </summary>
        [Test]
        public async Task ARunningServerIsNotGivenASocket()
        {

            using var socket = ListeningSocket();

            await using var server = new TCPEchoTestServer(IPv4Address.Localhost, IPPort.Auto);

            await server.Start();

            Assert.Throws<InvalidOperationException>(() => server.ListenOn(socket));

        }

        #endregion

        #region AnSSHServerAcceptsOnTheSocketItIsGivenAndLeavesItOpen()

        /// <summary>
        /// An SSH server started on a socket greets whoever connects to it, stops
        /// at once - nobody connecting is waited for - and leaves the socket
        /// open, for the next one to accept on.
        /// </summary>
        [Test]
        public async Task AnSSHServerAcceptsOnTheSocketItIsGivenAndLeavesItOpen()
        {

            using var socket = ListeningSocket();
            var port         = PortOf(socket);

            for (var start = 1; start <= 2; start++)
            {

                var server = new SshServer(new SshServerOptions {
                                 HostKeys       = [ SshHostKey.GenerateEd25519() ],
                                 Authenticator  = SshUserAuthenticator.ForAuthorizedKeys(SshHostKey.GenerateEd25519().PublicKeyBlob)
                             });

                await server.StartAsync(socket);

                Assert.That(server.LocalEndPoint.Port.ToUInt16(), Is.EqualTo(port));

                using (var client = new TcpClient(AddressFamily.InterNetwork))
                {

                    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));

                    await client.ConnectAsync(System.Net.IPAddress.Loopback, port, timeout.Token);

                    var greeting = new Byte[8];
                    var read     = 0;

                    while (read < greeting.Length)
                    {

                        var justRead = await client.GetStream().ReadAsync(greeting.AsMemory(read), timeout.Token);

                        if (justRead == 0)
                            break;

                        read += justRead;

                    }

                    Assert.That(Encoding.ASCII.GetString(greeting, 0, read), Is.EqualTo("SSH-2.0-"), $"start {start}");

                }

                Assert.That(server.DisposeAsync().AsTask().Wait(TimeSpan.FromSeconds(15)), Is.True, $"start {start}: the stop waited for a client");

                Assert.That(socket.SafeHandle.IsClosed, Is.False, $"start {start}: the socket is its giver's, and stays open");

            }

        }

        #endregion

    }

}
