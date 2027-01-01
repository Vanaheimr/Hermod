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

using System.Net.Sockets;

using NUnit.Framework;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests
{

    /// <summary>
    /// What the emulated link must not add to the tests that run over it.
    /// </summary>
    [TestFixture]
    public class TcpLinkEmulatorTests
    {

        #region AServerThatIsGone_EndsTheConnectionOfTheClient

        /// <summary>
        /// A server that resets its connection in the middle of a transfer: the client's writing fails, as
        /// it would without the link between them, rather than waiting for ever in full buffers.
        /// </summary>
        [Test]
        [CancelAfter(60000)]
        public async Task AServerThatIsGone_EndsTheConnectionOfTheClient(CancellationToken CancellationToken)
        {

            using var listener    = new TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();

            var direction         = new LinkDirection(10_000_000, TimeSpan.FromMilliseconds(1), TimeSpan.FromSeconds(1));
            await using var link  = TcpLinkEmulator.Start(IPPort.Parse(((System.Net.IPEndPoint) listener.LocalEndpoint).Port.ToString()), direction, direction);

            using var client      = new Socket(SocketType.Stream, ProtocolType.Tcp);
            await client.ConnectAsync(System.Net.IPAddress.Loopback, link.Port.ToInt32(), CancellationToken);

            var server            = await listener.AcceptSocketAsync(CancellationToken);

            var writing           = Task.Run(async () => {
                                        while (true)
                                            await client.SendAsync(new Byte[64 * 1024], SocketFlags.None, CancellationToken);
                                    }, CancellationToken);

            await server.ReceiveAsync(new Byte[1024], SocketFlags.None, CancellationToken);

            server.LingerState    = new LingerOption(true, 0);
            server.Dispose();

            await Assert.ThatAsync(async () => await writing.WaitAsync(TimeSpan.FromSeconds(15), CancellationToken), Throws.InstanceOf<SocketException>());

        }

        #endregion

    }

}
