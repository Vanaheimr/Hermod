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

using System.Net.Sockets;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.TCP
{

    /// <summary>
    /// The port of a TCP server that was made on port 0, asked for before the
    /// server is started.
    ///
    /// The constructor binds there and then when the operating system is to
    /// choose the port, and TCPPort and IPSocket name that port from then on -
    /// so that a URL can be made of it before the first client is let in. A
    /// server on IPv4Address.Localhost alone was the exception: its port was
    /// bound like all the others, but not read back, and both properties said
    /// 0 until Start() had run.
    /// </summary>
    [TestFixture]
    public class PortBeforeStartTests
    {

        #region AServerOnAPortOfTheSystemsChoosingNamesItBeforeItIsStarted(Kind)

        /// <summary>
        /// Every kind of address on port 0: the server names its port as soon
        /// as it is made, it is the port it listens on, and starting the server
        /// does not change it.
        /// </summary>
        [Test]
        [TestCaseSource(typeof(StopAndStartAgainTests), nameof(StopAndStartAgainTests.Kinds))]
        public async Task AServerOnAPortOfTheSystemsChoosingNamesItBeforeItIsStarted(StopAndStartAgainTests.Kind Kind)
        {

            if (Kind.NeedsIPv6 && !Socket.OSSupportsIPv6)
                Assert.Ignore("IPv6 is not available on this host.");

            await using var server = new TCPEchoTestServer(
                                         IPAddress:  Kind.IPAddress,
                                         TCPPort:    IPPort.Zero
                                     );

            var port = server.TCPPort;

            Assert.That(port.IsZero,           Is.False,         "TCPPort does not name the port the constructor bound");
            Assert.That(server.IPSocket.Port,  Is.EqualTo(port), "IPSocket and TCPPort disagree about the port");

            // The socket listens already, so the operating system completes the
            // handshake, although nobody accepts the connection yet.
            foreach (var address in Kind.ReachedOn)
            {

                using var client   = new TcpClient(address.AddressFamily);
                using var timeout  = new CancellationTokenSource(TimeSpan.FromSeconds(10));

                Assert.That(async () => await client.ConnectAsync(address, port.ToUInt16(), timeout.Token),
                            Throws.Nothing,
                            $"nobody listens on port {port} of {address}");

            }

            await server.Start();

            Assert.That(server.TCPPort,        Is.EqualTo(port), "TCPPort changed when the server was started");
            Assert.That(server.IPSocket.Port,  Is.EqualTo(port), "IPSocket changed when the server was started");

        }

        #endregion

    }

}
