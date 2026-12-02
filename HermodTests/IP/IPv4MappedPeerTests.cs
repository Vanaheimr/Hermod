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
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

using HermodIPAddress = org.GraphDefined.Vanaheimr.Hermod.IPAddress;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.IP
{

    /// <summary>
    /// A client that comes over IPv4 to a server listening on [::] in dual mode
    /// is that IPv4 address at the server, not ::ffff:a.b.c.d: in the SSH log,
    /// in `who`, in the HTTP request and at the WebSocket connection.
    /// </summary>
    /// <remarks>
    /// Found by the Gateway CLI under systemd with --any: ssh from 127.0.0.1
    /// was logged as signed in "from [0000:0000:0000:0000:0000:ffff:7f00:0001]".
    /// The DNS server and the Modbus/TLS front end gave such an address back
    /// as IPv4 already; SSH, HTTP and WebSocket did not.
    /// </remarks>
    [TestFixture]
    public class IPv4MappedPeerTests
    {

        #region AMappedAddressIsGivenBackAsIPv4()

        [Test]
        public void AMappedAddressIsGivenBackAsIPv4()
        {

            var socket = IPSocket.FromAcceptedEndPoint(new IPEndPoint(System.Net.IPAddress.Parse("::ffff:192.0.2.7"), 2350));

            Assert.Multiple(() => {
                Assert.That(socket.IPAddress.IsIPv4,     Is.True);
                Assert.That(socket.IPAddress.ToString(), Is.EqualTo("192.0.2.7"));
                Assert.That(socket.Port.ToUInt16(),      Is.EqualTo(2350));
                Assert.That(socket.ToString(),           Is.EqualTo("192.0.2.7:2350"));
            });

        }

        #endregion

        #region AnIPv6AndAnIPv4AddressAreKeptAsTheyAre()

        [Test]
        public void AnIPv6AndAnIPv4AddressAreKeptAsTheyAre()
        {

            var ipv6 = IPSocket.FromAcceptedEndPoint(new IPEndPoint(System.Net.IPAddress.Parse("2001:db8::1"), 22350));
            var ipv4 = IPSocket.FromAcceptedEndPoint((EndPoint) new IPEndPoint(System.Net.IPAddress.Parse("192.0.2.7"), 22350));

            Assert.Multiple(() => {
                Assert.That(ipv6,                       Is.EqualTo(IPSocket.FromIPEndPoint(new IPEndPoint(System.Net.IPAddress.Parse("2001:db8::1"), 22350))));
                Assert.That(ipv6.IPAddress.IsIPv6,      Is.True);
                Assert.That(ipv4?.ToString(),           Is.EqualTo("192.0.2.7:22350"));
                Assert.That(IPSocket.FromAcceptedEndPoint((EndPoint?) null), Is.Null);
            });

        }

        #endregion


        #region SSH_AnIPv4ClientOfADualModeListenerIsIPv4()

        [Test]
        [CancelAfter(15000)]
        public async Task SSH_AnIPv4ClientOfADualModeListenerIsIPv4(CancellationToken CancellationToken)
        {

            if (!Socket.OSSupportsIPv6)
                Assert.Ignore("IPv6 is not available on this host.");

            using var listener = SshTcpListener.Start(new IPSocket(IPv6Address.Any, IPPort.Auto));

            var accepted       = listener.AcceptWithEndpointsAsync(CancellationToken);

            using var client   = new TcpClient(AddressFamily.InterNetwork);
            await client.ConnectAsync(System.Net.IPAddress.Loopback, listener.LocalEndPoint.Port.ToInt32(), CancellationToken);

            var (pipe, peer, local) = await accepted;

            Assert.Multiple(() => {
                Assert.That(peer?. IPAddress.ToString(), Is.EqualTo("127.0.0.1"));
                Assert.That(local?.IPAddress.ToString(), Is.EqualTo("127.0.0.1"));
                Assert.That(peer?. Port.ToInt32(),       Is.EqualTo(((IPEndPoint) client.Client.LocalEndPoint!).Port));
            });

            await pipe.Input. CompleteAsync();
            await pipe.Output.CompleteAsync();

        }

        #endregion

        #region HTTP_AnIPv4ClientOfADualModeServerIsIPv4()

        [Test]
        [CancelAfter(15000)]
        public async Task HTTP_AnIPv4ClientOfADualModeServerIsIPv4(CancellationToken CancellationToken)
        {

            if (!Socket.OSSupportsIPv6)
                Assert.Ignore("IPv6 is not available on this host.");

            String? seen       = null;
            String? connection = null;

            // IPAddress.Any is [::] in dual mode, as a node started with --any.
            await using var httpServer = await HTTPServer.StartNew(
                                                   IPAddress: HermodIPAddress.Any,
                                                   TCPPort:   IPPort.Zero
                                               );

            httpServer.OnNewTCPConnection += (server, timestamp, eventTrackingId, remoteSocket, connectionId, tcpConnection) => {
                connection = $"{remoteSocket} {tcpConnection.RemoteSocket} {tcpConnection.LocalSocket.IPAddress}";
                return Task.CompletedTask;
            };

            httpServer.AddHTTPAPI().AddHandler(
                HTTPPath.Root,
                HTTPMethod:   HTTPMethod.GET,
                HTTPDelegate: request => {
                                  seen = $"{request.RemoteSocket} {request.LocalSocket.IPAddress}";
                                  return Task.FromResult(
                                             new HTTPResponse.Builder(request) {
                                                 HTTPStatusCode  = HTTPStatusCode.OK,
                                                 ContentType     = HTTPContentType.Text.PLAIN,
                                                 Content         = "ok".ToUTF8Bytes(),
                                                 Connection      = ConnectionType.Close
                                             }.AsImmutable
                                         );
                              }
            );

            using var client = new TcpClient(AddressFamily.InterNetwork);
            await client.ConnectAsync(System.Net.IPAddress.Loopback, httpServer.TCPPort.ToInt32(), CancellationToken);

            var stream = client.GetStream();
            await stream.WriteAsync(Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"), CancellationToken);

            var buffer = new Byte[4096];
            while (await stream.ReadAsync(buffer, CancellationToken) > 0) { }

            var port = ((IPEndPoint) client.Client.LocalEndPoint!).Port;

            Assert.Multiple(() => {
                Assert.That(seen,       Is.EqualTo($"127.0.0.1:{port} 127.0.0.1"),                 "the request");
                Assert.That(connection, Is.EqualTo($"127.0.0.1:{port} 127.0.0.1:{port} 127.0.0.1"), "the connection");
            });

        }

        #endregion

        #region TCP_AnIPv4ClientTurnedAwayByADualModeServerIsIPv4()

        [Test]
        [CancelAfter(15000)]
        public async Task TCP_AnIPv4ClientTurnedAwayByADualModeServerIsIPv4(CancellationToken CancellationToken)
        {

            if (!Socket.OSSupportsIPv6)
                Assert.Ignore("IPv6 is not available on this host.");

            var first    = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var rejected = new TaskCompletionSource<String>(TaskCreationOptions.RunContinuationsAsynchronously);

            await using var httpServer = new HTTPServer(
                                             IPAddress:             HermodIPAddress.Any,
                                             TCPPort:               IPPort.Zero,
                                             MaxClientConnections:  1,
                                             AutoStart:             false
                                         );

            httpServer.OnNewTCPConnection         += (server, timestamp, eventTrackingId, remoteSocket, connectionId, tcpConnection) => {
                first.TrySetResult();
                return Task.CompletedTask;
            };

            httpServer.OnNewTCPConnectionRejected += (server, timestamp, eventTrackingId, remoteSocket, connectionId, reason) => {
                rejected.TrySetResult(remoteSocket.ToString());
                return Task.CompletedTask;
            };

            await httpServer.Start();

            // The one connection it takes, held open.
            using var holder = new TcpClient(AddressFamily.InterNetwork);
            await holder.ConnectAsync(System.Net.IPAddress.Loopback, httpServer.TCPPort.ToInt32(), CancellationToken);
            await first.Task.WaitAsync(CancellationToken);

            using var second = new TcpClient(AddressFamily.InterNetwork);
            await second.ConnectAsync(System.Net.IPAddress.Loopback, httpServer.TCPPort.ToInt32(), CancellationToken);

            var port = ((IPEndPoint) second.Client.LocalEndPoint!).Port;

            Assert.That(await rejected.Task.WaitAsync(CancellationToken), Is.EqualTo($"127.0.0.1:{port}"));

        }

        #endregion

        #region WebSocket_AnIPv4ClientOfADualModeServerIsIPv4()

        [Test]
        [CancelAfter(15000)]
        public async Task WebSocket_AnIPv4ClientOfADualModeServerIsIPv4(CancellationToken CancellationToken)
        {

            if (!Socket.OSSupportsIPv6)
                Assert.Ignore("IPv6 is not available on this host.");

            var seen = new TaskCompletionSource<String>(TaskCreationOptions.RunContinuationsAsynchronously);

            var webSocketServer = new WebSocketMirrorServer(
                                      IPAddress:              HermodIPAddress.Any,
                                      HTTPPort:               IPPort.Zero,
                                      RequireAuthentication:  false,
                                      AutoStart:              true
                                  );

            try
            {

                webSocketServer.OnNewWebSocketConnection += (timestamp, server, connection, eventTrackingId, sharedSubprotocols, selectedSubprotocol, cancellationToken) => {
                    seen.TrySetResult($"{connection.RemoteSocket.IPAddress} {connection.LocalSocket.IPAddress}");
                    return Task.CompletedTask;
                };

                await using var webSocketClient = new WebSocketClient(URL.Parse($"ws://127.0.0.1:{webSocketServer.IPPort}"));
                await webSocketClient.Connect();

                Assert.That(await seen.Task.WaitAsync(CancellationToken), Is.EqualTo("127.0.0.1 127.0.0.1"));

                await webSocketClient.Close();

            }
            finally
            {
                await webSocketServer.Shutdown(Wait: true);
                await webSocketServer.DisposeAsync();
            }

        }

        #endregion

    }

}
