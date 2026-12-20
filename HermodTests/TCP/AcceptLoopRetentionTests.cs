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
using System.Diagnostics;
using System.Collections.Concurrent;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.TCP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.TCP
{

    /// <summary>
    /// The accept loop of a TCP server holds on to no client that it has
    /// handed on: once a connection has ended, nothing of the server's keeps
    /// its TcpClient reachable, while the loop waits for the next one.
    /// </summary>
    /// <remarks>
    /// Hermod is built with runtime-async. A method suspended at an await
    /// keeps what it needs afterwards in one continuation object, for as long
    /// as it runs, and unoptimised, as in a Debug build, that is every local,
    /// the dead ones included. The accept loop was one such method, and
    /// waiting for its next client it still held the last one it had
    /// accepted, in a temporary of the await that had returned it. On Linux a
    /// disposed TcpClient still reaches its connection's token source, through
    /// its socket's cached receive operation, and WebSocketConnectionTokenTests
    /// found the last of 25 ended connections reachable there: in the Debug
    /// build that this repository's consumers test, never in the Release build
    /// that Hermod's own CI tests. This test asks for the client itself, which
    /// the loop held on every platform.
    /// </remarks>
    [TestFixture]
    public class AcceptLoopRetentionTests
    {

        #region Data

        /// <summary>
        /// How long a test waits for a server, or for a client, to be done.
        /// </summary>
        private static readonly TimeSpan  Patience     = TimeSpan.FromSeconds(10);

        /// <summary>
        /// How many connections, one after another.
        /// </summary>
        private const           Int32     Connections  = 3;

        #endregion

        #region (class) TestTCPServer

        /// <summary>
        /// A TCP server whose handler notes a weak reference to each client it
        /// is given, and ends at once.
        /// </summary>
        private sealed class TestTCPServer()

            : ATCPServer(TCPPort:                  IPPort.Zero,
                         DisableMaintenanceTasks:  true,
                         DisableWardenTasks:       true)

        {

            public ConcurrentQueue<WeakReference> Clients { get; } = new();

            protected override Task HandleConnection(TCPConnection      Connection,
                                                     CancellationToken  Token)
            {

                Clients.Enqueue(new WeakReference(Connection.TCPClient));

                return Task.CompletedTask;

            }

        }

        #endregion


        #region TheAcceptLoopHoldsNoClientItHasHandedOn()

        /// <summary>
        /// Three connections, one after another, each hung up on by the server:
        /// once all three have been reported closed, none of the server's three
        /// clients is still reachable - the last one included, which the accept
        /// loop had been holding until a fourth came.
        /// </summary>
        [Test]
        public async Task TheAcceptLoopHoldsNoClientItHasHandedOn()
        {

            await using var server  = new TestTCPServer();
            var             closed  = 0;

            server.OnTCPConnectionClosed += (sender, timestamp, eventTrackingId, remoteSocket, connectionId, closedBy) => {
                Interlocked.Increment(ref closed);
                return Task.CompletedTask;
            };

            await server.Start();

            for (var i = 0; i < Connections; i++)
            {

                using var client   = new TcpClient();
                using var timeout  = new CancellationTokenSource(Patience);

                await client.ConnectAsync(System.Net.IPAddress.Loopback, server.TCPPort.ToUInt16(), timeout.Token);

                // Until the server hangs up.
                while (await client.GetStream().ReadAsync(new Byte[16], timeout.Token) > 0)
                { }

            }

            var allClosed = SpinWait.SpinUntil(() => Volatile.Read(ref closed) >= Connections, Patience);

            Assert.That(allClosed, Is.True, $"Only {Volatile.Read(ref closed)} of {Connections} connections were reported closed.");

            var reachable = await StillReachable(server.Clients);

            Assert.Multiple(() => {
                Assert.That(server.Clients,  Has.Count.EqualTo(Connections));
                Assert.That(reachable,       Is.Zero, $"{reachable} of {Connections} clients of ended connections are still reachable.");
            });

        }

        #endregion


        #region (private static) StillReachable(References)

        /// <summary>
        /// How many of the given objects are still reachable once the garbage
        /// collector has had every chance to prove otherwise.
        /// </summary>
        /// <remarks>
        /// Several collections, a moment apart, rather than one: the last of the
        /// connections may still be on its way out - it has been reported
        /// closed, and the server's task for it has not returned yet.
        /// </remarks>
        private static async Task<Int32> StillReachable(IEnumerable<WeakReference> References)
        {

            var waited     = Stopwatch.StartNew();
            var reachable  = 0;

            do
            {

                GC.Collect();
                GC.WaitForPendingFinalizers();
                GC.Collect();

                reachable = References.Count(reference => reference.IsAlive);

                if (reachable == 0)
                    break;

                await Task.Delay(100);

            }
            while (waited.Elapsed < TimeSpan.FromSeconds(5));

            return reachable;

        }

        #endregion

    }

}
