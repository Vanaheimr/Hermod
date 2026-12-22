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

using System.Net;
using System.Net.Sockets;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests
{

    /// <summary>
    /// A TCP port on 127.0.0.1 that leaves every connect to it pending: nobody
    /// refuses it, and nobody makes room for it.
    /// </summary>
    /// <remarks>
    /// On Windows and Linux it is a listener that never accepts, with a backlog
    /// of none that one connection fills. Linux drops the SYN of every connect
    /// after that one, and the connect waits for an answer until it gives up.
    /// Windows answers it with a reset, and the connect tries again for about
    /// two seconds before it reports the refusal.
    ///
    /// On macOS a backlog of none is one of the system's own length, 128
    /// connections, and the connects meant to stay pending went through. There,
    /// a socket that is bound and does not listen does it: macOS drops the SYN
    /// to such a port rather than refusing it, and the connect tries for some
    /// seconds.
    /// </remarks>
    public sealed class FullListener : IDisposable
    {

        #region Data

        private static readonly TimeSpan  Patience  = TimeSpan.FromSeconds(10);

        private readonly Socket   listener;
        private readonly Socket?  filler;

        #endregion

        #region Properties

        /// <summary>
        /// The number of the port.
        /// </summary>
        public UInt16  Port    { get; }

        #endregion

        #region Constructor(s)

        private FullListener(Socket   Listener,
                             Socket?  Filler)
        {

            this.listener  = Listener;
            this.filler    = Filler;
            this.Port      = (UInt16) ((IPEndPoint) Listener.LocalEndPoint!).Port;

        }

        #endregion


        #region (static) Start()

        /// <summary>
        /// Take a port the operating system chooses, and leave no room on it.
        /// </summary>
        public static async Task<FullListener> Start()
        {

            var listener  = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            Socket? filler = null;

            try
            {

                listener.Bind(new IPEndPoint(System.Net.IPAddress.Loopback, 0));

                if (!OperatingSystem.IsMacOS())
                {

                    listener.Listen(0);

                    // There is room for this one, on Windows and on Linux alike,
                    // and none for any after it.
                    filler = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                    await filler.ConnectAsync(listener.LocalEndPoint!).WaitAsync(Patience);

                }

                return new FullListener(listener, filler);

            }
            catch
            {
                filler?. Dispose();
                listener.Dispose();
                throw;
            }

        }

        #endregion

        #region Dispose()

        public void Dispose()
        {
            filler?. Dispose();
            listener.Dispose();
        }

        #endregion

    }

}
