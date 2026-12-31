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

using System.Diagnostics.Tracing;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.HTTP2;
using org.GraphDefined.Vanaheimr.Hermod.Tests.TCP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP2
{

    /// <summary>
    /// More clients at once than the server accepts at that moment: they wait at its
    /// listening socket, on Windows as well, where 200 of them did and the next one was
    /// refused.
    /// </summary>
    [TestFixture]
    [NonParallelizable] // Subscribes to process-wide HTTP/2 EventSource telemetry.
    public class ManyClientsWaitingTests
    {

        #region (class) HeldBeforeAccepting

        /// <summary>
        /// Does not return from the event that a server listens until it may, and with it
        /// the server, which raises it before it accepts the first client.
        /// </summary>
        private sealed class HeldBeforeAccepting : EventListener
        {

            // Static, since the base constructor may already call OnEventSourceCreated,
            // and events may follow at once.
            private static readonly AsyncLocal<ManualResetEventSlim?> mayAccept = new();

            /// <summary>
            /// Run the given server, and hold it until the event is set.
            /// </summary>
            public static Task Run(HTTP2Server Server, ManualResetEventSlim MayAccept)

                => Task.Run(() => {
                       mayAccept.Value = MayAccept;
                       return Server.RunAsync();
                   });

            protected override void OnEventSourceCreated(EventSource Source)
            {
                if (Source.Name == "Vanaheimr-Hermod-HTTP2")
                    EnableEvents(Source, EventLevel.Informational);
            }

            protected override void OnEventWritten(EventWrittenEventArgs Event)
            {
                if (Event.EventName == "ServerListening")
                    mayAccept.Value?.Wait(WaitingClients.Patience);
            }

        }

        #endregion


        #region TheyWait_AndAreServed()

        /// <summary>
        /// None of them is refused, and every one gets the SETTINGS a server begins with.
        /// </summary>
        [Test]
        [Platform(Exclude = "MacOsX", Reason = WaitingClients.NotOnMacOS)]
        public async Task TheyWait_AndAreServed()
        {

            using var timeout    = new CancellationTokenSource(WaitingClients.Patience);
            using var holding    = new HeldBeforeAccepting();
            using var mayAccept  = new ManualResetEventSlim(false);

            var server           = new HTTP2Server(
                                       System.Net.IPAddress.Loopback,
                                       IPPort.Zero,
                                       Certificate:     null,
                                       RequestHandler:  (streamId, headers, body, token) => throw new InvalidOperationException("Nobody asks for anything here!"),
                                       Cleartext:       true
                                   );

            var running          = HeldBeforeAccepting.Run(server, mayAccept);

            try
            {

                var endPoint      = await server.BoundEndPoint.WaitAsync(timeout.Token);

                using var clients = await WaitingClients.Connect(timeout.Token, endPoint);

                mayAccept.Set();

                // The connection preface and an empty SETTINGS frame, RFC 9113, section 3.4.
                var frames        = await clients.Hear(9, timeout.Token, [ .. "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"u8,
                                                                           0, 0, 0, 4, 0, 0, 0, 0, 0 ]);

                Assert.That(frames.Select(frame => frame.Length == 9 ? frame[3] : -1), Has.All.EqualTo(4), "the type of the first frame");

            }
            finally
            {

                mayAccept.Set();

                await server.StopAsync();

                try { await running.WaitAsync(timeout.Token); } catch (OperationCanceledException) { }

            }

        }

        #endregion

    }

}
