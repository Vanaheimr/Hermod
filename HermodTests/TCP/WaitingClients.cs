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

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.TCP
{

    /// <summary>
    /// Clients that connect to a server while it accepts none of them.
    /// </summary>
    internal sealed class WaitingClients : IDisposable
    {

        #region Data

        /// <summary>
        /// How many clients wait at each address: more than the 200 Windows lets wait,
        /// where it is not asked in the way it wants to be asked.
        /// </summary>
        public const            Int32        AtEach           = 300;

        /// <summary>
        /// For what is certain to come, on a machine that may be busy.
        /// </summary>
        public static readonly  TimeSpan     Patience         = TimeSpan.FromSeconds(30);

        /// <summary>
        /// Why the tests with these clients are not for macOS.
        /// </summary>
        public const            String       NotOnMacOS       = "kern.ipc.somaxconn lets no more than 128 clients wait there, and a program cannot ask for more";

        private        readonly TcpClient[]  clients;

        #endregion

        #region Constructor(s)

        private WaitingClients(TcpClient[] Clients)
        {
            clients = Clients;
        }

        #endregion


        #region (static) Connect(CancellationToken, params EndPoints)

        /// <summary>
        /// Connect <see cref="AtEach"/> clients to each of the given end points, all at the same
        /// time. Fails when one of them is refused.
        /// </summary>
        public static async Task<WaitingClients> Connect(CancellationToken             CancellationToken,
                                                         params System.Net.IPEndPoint[] EndPoints)
        {

            var attempts  = await Task.WhenAll(
                                      Enumerable.Range (0, AtEach).
                                                 SelectMany(_        => EndPoints).
                                                 Select    (endPoint => Connect(endPoint, CancellationToken))
                                  );

            var waiting   = new WaitingClients([.. attempts.Select(attempt => attempt.Client).OfType<TcpClient>()]);
            var refusals  = attempts.Select(attempt => attempt.Refusal).OfType<String>().ToArray();

            if (refusals.Length > 0)
            {
                waiting.Dispose();
                Assert.Fail($"{refusals.Length} of {attempts.Length} clients were not let in, the first: {refusals[0]}");
            }

            return waiting;

        }

        private static async Task<(TcpClient? Client, String? Refusal)> Connect(System.Net.IPEndPoint  EndPoint,
                                                                                CancellationToken      CancellationToken)
        {

            var client = new TcpClient(EndPoint.AddressFamily);

            try
            {

                await client.ConnectAsync(EndPoint, CancellationToken);

                return (client, null);

            }
            catch (Exception e) when (e is SocketException or OperationCanceledException)
            {

                client.Dispose();

                return (null, $"{EndPoint}: {e.Message}");

            }

        }

        #endregion

        #region Hear(Length, CancellationToken, Say = null)

        /// <summary>
        /// The first octets every one of the clients hears from the server, after it has said
        /// something itself where the server waits for that.
        /// </summary>
        /// <param name="Length">How many octets to read. Fewer come when the server closes the connection before.</param>
        /// <param name="CancellationToken">A cancellation token to stop waiting for them.</param>
        /// <param name="Say">What the clients say first.</param>
        public Task<Byte[][]> Hear(Int32              Length,
                                   CancellationToken  CancellationToken,
                                   Byte[]?            Say   = null)

            => Task.WhenAll(
                   clients.Select(async client => {

                       var stream  = client.GetStream();

                       if (Say is not null)
                           await stream.WriteAsync(Say, CancellationToken);

                       var heard   = new Byte[Length];
                       var read    = await stream.ReadAtLeastAsync(heard, Length, throwOnEndOfStream: false, CancellationToken);

                       return heard[..read];

                   })
               );

        /// <summary>
        /// The same as text.
        /// </summary>
        public async Task<String[]> HearText(Int32              Length,
                                             CancellationToken  CancellationToken,
                                             String?            Say   = null)

            => [.. (await Hear(Length, CancellationToken, Say is null ? null : Encoding.ASCII.GetBytes(Say))).
                       Select(Encoding.ASCII.GetString)];

        #endregion


        #region Dispose()

        public void Dispose()
        {
            foreach (var client in clients)
                client.Dispose();
        }

        #endregion

    }

}
