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

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.TCP
{

    /// <summary>
    /// A TCP listener at whose socket as many clients can wait to be accepted as
    /// it is asked for, on Windows too.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Windows takes a backlog of more than 200 for 200 and says nothing about
    /// it, and refuses the client after them. It gives more only to whoever asks
    /// with SOMAXCONN_HINT(n), which is the negative number, and from 200 up to
    /// 65,535: see the documentation of listen() in Winsock 2.
    /// </para>
    /// <para>
    /// <see cref="TcpListener.Start(Int32)"/> refuses a negative number, and a
    /// second listen() on the same socket changes nothing. So there the socket of
    /// the listener is bound and made to listen here. The listener does not know
    /// of it, and what it says about itself is not true then: use
    /// <see cref="BoundTo"/> and <see cref="Accept"/>, and not its LocalEndpoint
    /// and its AcceptTcpClientAsync().
    /// </para>
    /// </remarks>
    /// <param name="Address">The address to listen on.</param>
    /// <param name="Port">The TCP port to listen on, or 0 for one of the operating system's choosing.</param>
    internal sealed class LongQueueTcpListener(System.Net.IPAddress  Address,
                                               UInt16                Port)

        : TcpListener(Address, Port)

    {

        #region Data

        /// <summary>
        /// What Windows makes of any larger backlog that is not a hint.
        /// </summary>
        private const Int32   WindowsBacklog   = 200;

        /// <summary>
        /// The most a hint can ask for.
        /// </summary>
        private const Int32   WindowsMaxHint   = 65535;

        /// <summary>
        /// The socket of this listener, when it was made to listen here.
        /// </summary>
        private       Socket? listening;

        #endregion

        #region Properties

        /// <summary>
        /// Where this listener is bound to, or is going to be.
        /// </summary>
        public System.Net.IPEndPoint BoundTo
            => (System.Net.IPEndPoint) (Server.LocalEndPoint ?? LocalEndpoint);

        #endregion


        #region Listen(Waiting)

        /// <summary>
        /// Bind and listen. Does nothing when this listener listens already.
        /// </summary>
        /// <param name="Waiting">How many clients may wait to be accepted; as many as the operating system allows, if not given. It may allow fewer than asked for: on Linux, net.core.somaxconn.</param>
        public void Listen(Int32 Waiting = Int32.MaxValue)
        {

            Server.KeepPortToItself();

            if (!OperatingSystem.IsWindows() || Waiting <= WindowsBacklog)
            {
                Start(Waiting);
                return;
            }

            if (Server.IsBound)
                return;

            var socket = Server;

            socket.Bind(LocalEndpoint);

            try
            {
                socket.Listen(-Math.Min(Waiting, WindowsMaxHint));
            }
            catch (SocketException)
            {
                // As Start() does: a port that nobody listens on is not kept.
                Stop();
                throw;
            }

            listening = socket;

        }

        #endregion

        #region Accept(CancellationToken)

        /// <summary>
        /// The next client.
        /// </summary>
        /// <param name="CancellationToken">A cancellation token to stop waiting for it.</param>
        public async ValueTask<TcpClient> Accept(CancellationToken CancellationToken)

            => listening is null
                   ? await AcceptTcpClientAsync(CancellationToken)
                   : (await listening.AcceptAsync(CancellationToken)).AsTcpClient();

        #endregion

    }

}
