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

using System.Net.Sockets;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.TCP
{

    /// <summary>
    /// Extension methods for sockets.
    /// </summary>
    public static class SocketExtensions
    {

        #region Poll(this Socket, Mode, CancellationToken)

        public static void Poll(this Socket        Socket,
                                SelectMode         Mode,
                                CancellationToken  CancellationToken)
        {

            if (!CancellationToken.CanBeCanceled)
                return;

            if (Socket is not null)
            {
                do
                {
                    CancellationToken.ThrowIfCancellationRequested();
                } while (!Socket.Poll(1000, Mode));
            }

            else
                CancellationToken.ThrowIfCancellationRequested();

        }

        #endregion

        #region (internal) AsTcpClient(this Accepted)

        /// <summary>
        /// A TcpClient around a socket that was accepted. TcpClient has no public constructor
        /// for a connected socket, and the one it opens of its own is closed before it is
        /// replaced.
        /// </summary>
        /// <param name="Accepted">The accepted socket.</param>
        internal static TcpClient AsTcpClient(this Socket Accepted)
        {

            var client = new TcpClient(Accepted.AddressFamily);

            client.Client.Dispose();
            client.Client = Accepted;

            return client;

        }

        #endregion


        #region (internal) KeepPortToItself(this Socket)

        /// <summary>
        /// Have nobody else on the port this socket is going to be bound to. To be called
        /// before it is bound; it does nothing for a socket that is.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Windows has to be told. There somebody else may otherwise bind 127.0.0.1
        /// beside a server on 0.0.0.0 or [::], on the same port, and gets the clients of
        /// 127.0.0.1 - and neither of the two hears of the other. The other way around, a
        /// server starts beside whoever is on 127.0.0.1 already, and is not told that it will
        /// not be reached there. See "Using SO_REUSEADDR and SO_EXCLUSIVEADDRUSE" in the
        /// documentation of Winsock 2.
        /// </para>
        /// <para>
        /// On macOS the same holds for TCP, and cannot be had otherwise: .NET sets SO_REUSEADDR
        /// on a TCP socket it binds, and there that lets two share the port, one on every
        /// address and one on 127.0.0.1. Linux shares no port somebody listens on.
        /// </para>
        /// <para>
        /// No unicast socket is to be given SocketOptionName.ReuseAddress: outside of Windows
        /// that is SO_REUSEPORT as well, and two sockets that have it listen on the very same
        /// address and port, on Linux and on macOS, each with a part of the clients. What .NET
        /// sets by itself is enough to bind a port again at once.
        /// </para>
        /// <para>
        /// For a TcpListener, its Server and before every start: a stopped one gets a new
        /// socket. Not its own ExclusiveAddressUse, which it sets again whenever its Server is
        /// asked for, and that throws once the socket is bound.
        /// </para>
        /// </remarks>
        /// <param name="Socket">A socket not yet bound.</param>
        internal static void KeepPortToItself(this Socket Socket)
        {
            if (OperatingSystem.IsWindows() && !Socket.IsBound)
                Socket.ExclusiveAddressUse = true;
        }

        #endregion

        #region (internal) SaysPortIsTaken(this Exception)

        /// <summary>
        /// Whether a bind failed because somebody else has the port, so that another port may
        /// be had.
        /// </summary>
        /// <remarks>
        /// Windows says AccessDenied (WSAEACCES) and not AddressAlreadyInUse where somebody
        /// holds the port of the wildcard address for themselves and 127.0.0.1 is asked for,
        /// and of a port in a range the system has set aside. Elsewhere AccessDenied is about
        /// the rights of the process, and another port is no answer to it.
        /// </remarks>
        /// <param name="Exception">What the bind threw.</param>
        internal static Boolean SaysPortIsTaken(this SocketException Exception)

            => Exception.SocketErrorCode == SocketError.AddressAlreadyInUse ||
              (Exception.SocketErrorCode == SocketError.AccessDenied && OperatingSystem.IsWindows());

        #endregion

    }

}
