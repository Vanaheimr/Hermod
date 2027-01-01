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

using System.Net;
using System.Text;
using System.Net.Sockets;
using System.Buffers.Binary;
using System.Security.Cryptography;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP.WebSockets
{

    /// <summary>
    /// What a client does with a server that agrees on a subprotocol nobody offered, or on none: it
    /// closes the connection with 1002, as the server takes it for open once its 101 is sent.
    /// </summary>
    [TestFixture]
    [CancelAfter(30000)]
    public class WebSocketClientSubprotocolTests
    {

        #region (helper) Ask(Chosen, RequireSubprotocol, Offered)

        /// <summary>
        /// Connect to a server that answers with a 101 and the given subprotocol, whatever was offered.
        /// </summary>
        /// <returns>The connection made, how the client says it ended it, and the close frame the server received: its code and its reason; null where there was none.</returns>
        private static async Task<(WebSocketClientConnection? Connection, String? Why, HTTPResponse Response, Int32? CloseCode, String? CloseReason)>

            Ask(String?            Chosen,
                Boolean            RequireSubprotocol,
                CancellationToken  CancellationToken,
                params String[]    Offered)

        {

            using var listener = new TcpListener(System.Net.IPAddress.Loopback, 0);

            listener.Start();

            var connected = new TaskCompletionSource<Boolean>(TaskCreationOptions.RunContinuationsAsynchronously);

            var serving = Task.Run(async () => {

                using var tcpClient  = await listener.AcceptTcpClientAsync(CancellationToken);
                var       stream     = tcpClient.GetStream();
                var       request    = new StringBuilder();
                var       one        = new Byte[1];

                while (!request.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
                {
                    await stream.ReadExactlyAsync(one, CancellationToken);
                    request.Append((Char) one[0]);
                }

                var key     = request.ToString().Split("\r\n").
                                      First(line => line.StartsWith("Sec-WebSocket-Key:", StringComparison.OrdinalIgnoreCase)).
                                      Split(':', 2)[1].Trim();

                var accept  = Convert.ToBase64String(SHA1.HashData(Encoding.ASCII.GetBytes(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));

                await stream.WriteAsync(Encoding.ASCII.GetBytes(
                          "HTTP/1.1 101 Switching Protocols\r\n" +
                          "Upgrade: websocket\r\n" +
                          "Connection: Upgrade\r\n" +
                         $"Sec-WebSocket-Accept: {accept}\r\n" +
                          (Chosen is not null ? $"Sec-WebSocket-Protocol: {Chosen}\r\n" : "") +
                          "\r\n"
                      ), CancellationToken);

                try
                {

                    // Where the client has a connection, half a second in which nothing comes is enough
                    // to say that it did not close it.
                    using var enough = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
                    enough.CancelAfter(TimeSpan.FromSeconds(20));

                    _ = connected.Task.ContinueWith(made => {
                            if (made.Result)
                                enough.CancelAfter(TimeSpan.FromMilliseconds(500));
                        },
                        TaskScheduler.Default);

                    var head     = new Byte[6];
                    await stream.ReadExactlyAsync(head, enough.Token);

                    // A close frame, and masked, as everything a client sends.
                    Assert.That(head[0], Is.EqualTo(0x88));
                    Assert.That(head[1] & 0x80, Is.EqualTo(0x80));

                    var payload  = new Byte[head[1] & 0x7f];
                    await stream.ReadExactlyAsync(payload, enough.Token);

                    for (var i = 0; i < payload.Length; i++)
                        payload[i] ^= head[2 + i % 4];

                    return ((Int32?) BinaryPrimitives.ReadUInt16BigEndian(payload), (String?) Encoding.UTF8.GetString(payload.AsSpan(2)));

                }
                catch (Exception e) when (e is OperationCanceledException or IOException && !CancellationToken.IsCancellationRequested)
                {
                    return (null, null);
                }

            }, CancellationToken);

            await using var client = new WebSocketClient(
                                         URL.Parse($"ws://127.0.0.1:{((IPEndPoint) listener.LocalEndpoint).Port}"),
                                         SecWebSocketProtocols:  Offered,
                                         DisableWebSocketPings:  true
                                     ) {
                                         RequireSubprotocol = RequireSubprotocol
                                     };

            var accepted = 0;

            client.OnWebSocketConnectionAccepted += (timestamp, sender, connection, response, cancellationToken) => {
                Interlocked.Increment(ref accepted);
                return Task.CompletedTask;
            };

            var (connection, httpResponse)  = await client.Connect().WaitAsync(CancellationToken);

            // Read before the server hangs up, which would be a reason of its own.
            var why                         = client.ClientCloseMessage;

            connected.SetResult(connection is not null);

            var (closeCode, closeReason)    = await serving.WaitAsync(CancellationToken);

            Assert.That(accepted, Is.EqualTo(connection is null ? 0 : 1), "Whoever is told of a connection has one.");

            return (connection, why, httpResponse, closeCode, closeReason);

        }

        #endregion


        #region ASubprotocolNobodyOffered_IsClosedWith1002(RequireSubprotocol)

        [TestCase(false)]
        [TestCase(true)]
        public async Task ASubprotocolNobodyOffered_IsClosedWith1002(Boolean            RequireSubprotocol,
                                                                     CancellationToken  CancellationToken)
        {

            var (connection, why, response, closeCode, closeReason) = await Ask("ocpp1.6", RequireSubprotocol, CancellationToken, "ocpp2.1", "ocpp2.0.1");

            Assert.Multiple(() => {
                Assert.That(response.HTTPStatusCode.Code,  Is.EqualTo(101));
                Assert.That(connection,                    Is.Null);
                Assert.That(why,                           Does.Contain("'ocpp1.6'"));
                Assert.That(closeCode,                     Is.EqualTo(1002));
                Assert.That(closeReason,                   Does.Contain("unsolicited"));
            });

        }

        #endregion

        #region ALongSubprotocolNobodyOffered_StillFitsIntoACloseFrame()

        /// <summary>
        /// The payload of a close frame has 125 bytes at most: a server that chooses the name does not
        /// choose the length of the reason.
        /// </summary>
        [Test]
        public async Task ALongSubprotocolNobodyOffered_StillFitsIntoACloseFrame(CancellationToken CancellationToken)
        {

            var (connection, _, _, closeCode, _) = await Ask(new String('x', 500), false, CancellationToken, "ocpp2.1");

            Assert.That(connection,  Is.Null);
            Assert.That(closeCode,   Is.EqualTo(1002));

        }

        #endregion

        #region NoSubprotocol_IsClosedWith1002_WhereOneIsRequired()

        [Test]
        public async Task NoSubprotocol_IsClosedWith1002_WhereOneIsRequired(CancellationToken CancellationToken)
        {

            var (connection, why, _, closeCode, closeReason) = await Ask(null, true, CancellationToken, "ocpi2.3.0");

            Assert.Multiple(() => {
                Assert.That(connection,   Is.Null);
                Assert.That(why,          Is.Not.Null);
                Assert.That(closeCode,    Is.EqualTo(1002));
                Assert.That(closeReason,  Does.Contain("no WebSocket subprotocol"));
            });

        }

        #endregion

        #region NoSubprotocol_IsAConnection_WhereNoneIsRequired()

        /// <summary>
        /// RFC 6455 leaves it to the client.
        /// </summary>
        [Test]
        public async Task NoSubprotocol_IsAConnection_WhereNoneIsRequired(CancellationToken CancellationToken)
        {

            var (connection, why, _, closeCode, _) = await Ask(null, false, CancellationToken, "ocpp2.1");

            Assert.Multiple(() => {
                Assert.That(connection,  Is.Not.Null);
                Assert.That(why,         Is.Null);
                Assert.That(closeCode,   Is.Null);
            });

        }

        #endregion

        #region AnOfferedSubprotocol_IsAConnection()

        [Test]
        public async Task AnOfferedSubprotocol_IsAConnection(CancellationToken CancellationToken)
        {

            var (connection, _, _, closeCode, _) = await Ask("ocpp2.0.1", true, CancellationToken, "ocpp2.1", "ocpp2.0.1");

            Assert.Multiple(() => {
                Assert.That(connection?.Subprotocol,  Is.EqualTo("ocpp2.0.1"));
                Assert.That(closeCode,                Is.Null);
            });

        }

        #endregion

    }

}
