/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using System.Net.Security;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod
{

    /// <summary>
    /// The end of a TLS connection.
    /// </summary>
    internal static class TLSCloseNotify
    {

        /// <summary>
        /// How long the alert may take: a peer that reads no more must not hold the end of the
        /// connection up.
        /// </summary>
        private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(2);

        /// <summary>
        /// Tell the peer that this is the end of the connection. RFC 8446 §6.1: "Each party MUST
        /// send a "close_notify" alert before closing its write side of the connection, unless it
        /// has already sent some error alert" - without it the peer cannot tell the end from a
        /// connection somebody else has cut. SslStream does not do this by itself, neither when it
        /// is disposed nor when its socket is closed. Best effort: where the handshake was not
        /// completed, or the connection is gone, there is nothing to tell.
        /// </summary>
        /// <param name="Stream">The stream of the connection, TLS or not.</param>
        internal static async Task SayAsync(Stream? Stream)
        {

            if (Stream is not SslStream { IsAuthenticated: true } sslStream)
                return;

            try
            {

                var shutdown = sslStream.ShutdownAsync();

                try
                {
                    await shutdown.WaitAsync(Timeout).ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                    // Ends when the socket is closed, and nobody waits for it any more.
                    _ = shutdown.ContinueWith(task => task.Exception, TaskContinuationOptions.OnlyOnFaulted);
                }

            }
            catch
            {
                // the peer is gone already, or another write is still under way
            }

        }

    }

}
