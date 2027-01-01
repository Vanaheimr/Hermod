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

using org.GraphDefined.Vanaheimr.Hermod.TCP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests
{

    /// <summary>
    /// Another program on this machine that wants the port of a server.
    /// </summary>
    internal static class SomebodyElse
    {

        /// <summary>
        /// Why the tests of TCP with somebody else on 127.0.0.1 are not for macOS. Those of
        /// UDP are.
        /// </summary>
        public const String NotOnMacOS = "macOS lets somebody else listen on 127.0.0.1 beside a TCP server on every address, as .NET sets SO_REUSEADDR";

        #region On(Address, Protocol, Port, Exclusively = false)

        /// <summary>
        /// A socket on the given address and port - and listening, for TCP.
        /// </summary>
        /// <param name="Address">The address to bind.</param>
        /// <param name="Protocol">TCP or UDP.</param>
        /// <param name="Port">The port to bind, 0 for one of the operating system's choosing.</param>
        /// <param name="Exclusively">Whether to have nobody else there, as Windows has to be told.</param>
        /// <exception cref="SocketException">The port cannot be had.</exception>
        public static Socket On(System.Net.IPAddress  Address,
                                ProtocolType          Protocol,
                                IPPort                Port,
                                Boolean               Exclusively   = false)
        {

            var socket = new Socket(Address.AddressFamily,
                                    Protocol == ProtocolType.Udp ? SocketType.Dgram : SocketType.Stream,
                                    Protocol);

            try
            {

                if (Exclusively && OperatingSystem.IsWindows())
                    socket.ExclusiveAddressUse = true;

                socket.Bind(new System.Net.IPEndPoint(Address, Port.ToUInt16()));

                if (Protocol == ProtocolType.Tcp)
                    socket.Listen();

                return socket;

            }
            catch
            {
                socket.Dispose();
                throw;
            }

        }

        #endregion

        #region PortOf(Socket)

        /// <summary>
        /// The port a socket is bound to.
        /// </summary>
        public static IPPort PortOf(Socket Socket)
            => IPPort.Parse(((System.Net.IPEndPoint) Socket.LocalEndPoint!).Port);

        #endregion

        #region DoesNotGet(Protocol, Port)

        /// <summary>
        /// Assert that nobody else gets the port of a running server on 127.0.0.1.
        /// </summary>
        /// <param name="Protocol">TCP or UDP.</param>
        /// <param name="Port">The port of the server.</param>
        public static void DoesNotGet(ProtocolType  Protocol,
                                      IPPort        Port)
        {

            var thrown = Assert.Catch<SocketException>(() => On(System.Net.IPAddress.Loopback, Protocol, Port).Dispose(),
                                                       $"somebody else got port {Port}/{Protocol} of a running server on 127.0.0.1");

            Assert.That(thrown!.SaysPortIsTaken(), Is.True, thrown.ToString());

        }

        #endregion

    }

}
