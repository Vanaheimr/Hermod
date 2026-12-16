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

using System.IO.Pipelines;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;

using HermodIPAddress = org.GraphDefined.Vanaheimr.Hermod.IPAddress;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.TCP
{

    /// <summary>
    /// <see cref="ATCPServer.MaxConnectionsPerAddress"/>, and the address a connection is
    /// counted against: an IPv6 one by its /64, over TCP and over SSH alike - its host picks
    /// any of its 2^64 addresses at will, and counted one by one they would be no limit.
    /// </summary>
    [TestFixture]
    public class ConnectionsPerAddressTests
    {

        #region AnAddress_IsCountedAs

        [TestCase("192.0.2.7",                 "192.0.2.7")]
        [TestCase("::ffff:192.0.2.7",          "192.0.2.7")]
        [TestCase("2001:db8:1:2:aaaa::1",      "2001:db8:1:2::/64")]
        [TestCase("2001:db8:1:2:ffff:ffff::9", "2001:db8:1:2::/64")]
        [TestCase("2001:db8:1:3::1",           "2001:db8:1:3::/64")]
        [TestCase("::1",                       "::/64")]
        public void AnAddress_IsCountedAs(String Address, String Expected)

            => Assert.That(SourceAddress.KeyOf(System.Net.IPAddress.Parse(Address)), Is.EqualTo(Expected));

        #endregion


        #region OneAddress_GetsNoMoreConnections_ThanItsLimit

        /// <summary>
        /// Two connections from 127.0.0.1 are taken and a third is turned away, while ::1, another
        /// address, still gets one. Once one of the two has ended, 127.0.0.1 gets one again.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task OneAddress_GetsNoMoreConnections_ThanItsLimit(CancellationToken CancellationToken)
        {

            if (!Socket.OSSupportsIPv6)
                Assert.Ignore("IPv6 is not available on this host.");

            var accepted = Channel.CreateUnbounded<String>();
            var rejected = Channel.CreateUnbounded<String>();
            var closed   = Channel.CreateUnbounded<String>();

            await using var httpServer = new HTTPServer(
                                             IPAddress:  HermodIPAddress.Any,
                                             TCPPort:    IPPort.Zero,
                                             AutoStart:  false
                                         ) {
                                             MaxConnectionsPerAddress = 2
                                         };

            httpServer.OnNewTCPConnection         += (server, timestamp, eventTrackingId, remoteSocket, connectionId, tcpConnection) => {
                accepted.Writer.TryWrite(remoteSocket.ToString());
                return Task.CompletedTask;
            };

            httpServer.OnNewTCPConnectionRejected += (server, timestamp, eventTrackingId, remoteSocket, connectionId, reason) => {
                rejected.Writer.TryWrite($"{remoteSocket} {reason}");
                return Task.CompletedTask;
            };

            httpServer.OnTCPConnectionClosed      += (server, timestamp, eventTrackingId, remoteSocket, connectionId, closedBy) => {
                closed.Writer.TryWrite(remoteSocket.ToString());
                return Task.CompletedTask;
            };

            await httpServer.Start();

            async Task<(TcpClient Client, String From)> ConnectAsync(System.Net.IPAddress Address)
            {
                var client = new TcpClient(Address.AddressFamily);
                await client.ConnectAsync(Address, httpServer.TCPPort.ToInt32(), CancellationToken);
                var from   = ((IPEndPoint) client.Client.LocalEndPoint!).Port;
                return (client, Address.AddressFamily == AddressFamily.InterNetworkV6 ? $"[::1]:{from}" : $"127.0.0.1:{from}");
            }

            var (first,  firstFrom)  = await ConnectAsync(System.Net.IPAddress.Loopback);
            Assert.That(await accepted.Reader.ReadAsync(CancellationToken), Is.EqualTo(firstFrom),  "the first from 127.0.0.1");

            var (second, secondFrom) = await ConnectAsync(System.Net.IPAddress.Loopback);
            Assert.That(await accepted.Reader.ReadAsync(CancellationToken), Is.EqualTo(secondFrom), "the second from 127.0.0.1");

            var (third,  thirdFrom)  = await ConnectAsync(System.Net.IPAddress.Loopback);
            Assert.That(await rejected.Reader.ReadAsync(CancellationToken),
                        Does.StartWith(thirdFrom).And.Contains("2 concurrent connections from 127.0.0.1"),
                        "the third from 127.0.0.1");

            var (other,  otherFrom)  = await ConnectAsync(System.Net.IPAddress.IPv6Loopback);
            // Its port only: an IPv6 loopback address is written "[[::1]]" there.
            Assert.That(await accepted.Reader.ReadAsync(CancellationToken), Does.EndWith(otherFrom[otherFrom.LastIndexOf(':')..]), "one from ::1");

            first.Dispose();
            Assert.That(await closed.Reader.ReadAsync(CancellationToken),   Is.EqualTo(firstFrom),  "the first, closed");

            var (again,  againFrom)  = await ConnectAsync(System.Net.IPAddress.Loopback);
            Assert.That(await accepted.Reader.ReadAsync(CancellationToken), Is.EqualTo(againFrom),  "one from 127.0.0.1 once the first has ended");

            Assert.That(rejected.Reader.TryRead(out var more), Is.False, $"also turned away: {more}");

            foreach (var client in new[] { second, third, other, again })
                client.Dispose();

        }

        #endregion

        #region WithoutALimit_OneAddressGetsMany

        [Test]
        [CancelAfter(20000)]
        public async Task WithoutALimit_OneAddressGetsMany(CancellationToken CancellationToken)
        {

            var accepted = Channel.CreateUnbounded<String>();
            var rejected = 0;

            await using var httpServer = new HTTPServer(
                                             IPAddress:  HermodIPAddress.Localhost,
                                             TCPPort:    IPPort.Zero,
                                             AutoStart:  false
                                         );

            Assert.That(httpServer.MaxConnectionsPerAddress, Is.Null, "the default");

            httpServer.OnNewTCPConnection         += (server, timestamp, eventTrackingId, remoteSocket, connectionId, tcpConnection) => {
                accepted.Writer.TryWrite(remoteSocket.ToString());
                return Task.CompletedTask;
            };

            httpServer.OnNewTCPConnectionRejected += (server, timestamp, eventTrackingId, remoteSocket, connectionId, reason) => {
                Interlocked.Increment(ref rejected);
                return Task.CompletedTask;
            };

            await httpServer.Start();

            var clients = new List<TcpClient>();

            for (var i = 0; i < 10; i++)
            {
                var client = new TcpClient(AddressFamily.InterNetwork);
                clients.Add(client);
                await client.ConnectAsync(System.Net.IPAddress.Loopback, httpServer.TCPPort.ToInt32(), CancellationToken);
                await accepted.Reader.ReadAsync(CancellationToken);
            }

            Assert.That(rejected, Is.Zero);

            foreach (var client in clients)
                client.Dispose();

        }

        #endregion


        #region SSH_TheUnauthenticatedOfOneSlash64_AreCountedTogether

        /// <summary>
        /// <see cref="SshServerLimits.MaxUnauthenticatedPerAddress"/> of 1: a connection from
        /// 2001:db8::1 that has not authenticated keeps out one from 2001:db8::2, of the same /64,
        /// but not one from 2001:db8:0:1::1.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task SSH_TheUnauthenticatedOfOneSlash64_AreCountedTogether(CancellationToken CancellationToken)
        {

            var audit = new CollectingAuditSink();

            await using var server = new SshServer(new SshServerOptions {
                                         HostKeys       = [ SshHostKey.GenerateEd25519() ],
                                         Authenticator  = SshUserAuthenticator.ForAuthorizedKeys(SshHostKey.GenerateEd25519().PublicKeyBlob),
                                         AuditSink      = audit,
                                         Limits         = new SshServerLimits { MaxUnauthenticatedPerAddress = 1 }
                                     });

            var ends = new List<Pipe>();

            Task Serve(String Address)
            {
                var toServer   = new Pipe();
                var fromServer = new Pipe();
                ends.Add(toServer);
                return server.ServeAsync(new TestPipe(toServer.Reader, fromServer.Writer),
                                         IPSocket.FromIPEndPoint(new IPEndPoint(System.Net.IPAddress.Parse(Address), 50022)),
                                         CancellationToken: CancellationToken);
            }

            var first    = Serve("2001:db8::1");
            var sameNet  = Serve("2001:db8::2");
            var otherNet = Serve("2001:db8:0:1::1");

            await sameNet.WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);

            Assert.Multiple(() => {
                Assert.That(first.   IsCompleted, Is.False, "the first from 2001:db8::/64 was turned away");
                Assert.That(otherNet.IsCompleted, Is.False, "the one from 2001:db8:0:1::/64 was turned away");
                Assert.That(audit.Events.OfType<LimitExceededEvent>().Select(e => e.Detail),
                            Is.EqualTo(new[] { "1 connection(s) from 2001:db8::/64 have not authenticated yet" }));
            });

            foreach (var end in ends)
                await end.Writer.CompleteAsync();

            await Task.WhenAll(first, otherNet).WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);

        }

        private sealed record TestPipe(PipeReader Input, PipeWriter Output) : IDuplexPipe;

        #endregion

    }

}
