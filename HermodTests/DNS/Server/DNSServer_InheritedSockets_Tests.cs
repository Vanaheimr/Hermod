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

using System.Net;
using DotNetIP = System.Net.IPAddress;
using System.Net.Sockets;
using System.Buffers.Binary;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.Server
{

    /// <summary>
    /// Sockets somebody else bound - systemd, for a .socket unit - answered on
    /// instead of binding (DNSServerOptions.InheritedUDPUnicastSockets and
    /// InheritedTCPUnicastSockets), and left open by Stop(), because they are
    /// the caller's.
    /// </summary>
    [TestFixture]
    public class DNSServer_InheritedSockets_Tests
    {

        #region Data

        private static readonly IPv4Address Answer = IPv4Address.Parse("127.0.0.42");

        #endregion

        #region (private static) Zone() / Query(Id)

        private static IDNSRequestHandler Zone()

            => new AuthoritativeDNSRequestHandler(
                   new InMemoryDNSZone().Add(new A(DomainName.Parse("api.example.test."),
                                                   DNSQueryClasses.IN,
                                                   TimeSpan.FromMinutes(5),
                                                   Answer)));

        /// <summary>
        /// An A query for api.example.test., as it goes on the wire.
        /// </summary>
        private static Byte[] Query(UInt16 Id)
        {

            var query = new List<Byte> { (Byte) (Id >> 8), (Byte) Id, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

            foreach (var label in new[] { "api", "example", "test" })
            {
                query.Add((Byte) label.Length);
                query.AddRange(System.Text.Encoding.ASCII.GetBytes(label));
            }

            query.AddRange([ 0x00, 0x00, 0x01, 0x00, 0x01 ]);

            return [ .. query ];

        }

        #endregion

        #region (private static) BoundUDP() / ListeningTCP()

        /// <summary>
        /// A UDP socket bound on the loopback address, as a service manager
        /// hands it over.
        /// </summary>
        private static Socket BoundUDP()
        {
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            socket.Bind(new IPEndPoint(DotNetIP.Loopback, 0));
            return socket;
        }

        /// <summary>
        /// A TCP socket listening on the loopback address, as a service manager
        /// hands it over.
        /// </summary>
        private static Socket ListeningTCP()
        {
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new IPEndPoint(DotNetIP.Loopback, 0));
            socket.Listen(10);
            return socket;
        }

        private static UInt16 PortOf(Socket Socket)
            => (UInt16) ((IPEndPoint) Socket.LocalEndPoint!).Port;

        #endregion

        #region (private static) OverUDP(Port, Id) / OverTCP(Port, Id)

        /// <summary>
        /// The answer to a query over UDP, or null where none came in time.
        /// </summary>
        private static async Task<Byte[]?> OverUDP(UInt16 Port, UInt16 Id, Int32 Milliseconds = 5000)
        {

            using var udp     = new UdpClient(AddressFamily.InterNetwork);
            using var timeout = new CancellationTokenSource(Milliseconds);

            try
            {
                await udp.SendAsync(Query(Id), new IPEndPoint(DotNetIP.Loopback, Port), timeout.Token);
                return (await udp.ReceiveAsync(timeout.Token)).Buffer;
            }
            catch (OperationCanceledException)
            {
                return null;
            }

        }

        private static async Task<Byte[]> OverTCP(UInt16 Port, UInt16 Id)
        {

            using var tcp     = new TcpClient();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));

            await tcp.ConnectAsync("127.0.0.1", Port, timeout.Token);

            var stream  = tcp.GetStream();
            var message = Query(Id);
            var length  = new Byte[2];

            BinaryPrimitives.WriteUInt16BigEndian(length, (UInt16) message.Length);
            await stream.WriteAsync(length,  timeout.Token);
            await stream.WriteAsync(message, timeout.Token);

            await stream.ReadExactlyAsync(length, timeout.Token);

            var answer = new Byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
            await stream.ReadExactlyAsync(answer, timeout.Token);

            return answer;

        }

        /// <summary>
        /// Whether the answer is to the query with the given id, and carries the
        /// address of the zone: its last four bytes, the RDATA of the one A record.
        /// </summary>
        private static Boolean Answers(Byte[]? Response, UInt16 Id)

            => Response is not null &&
               Response.Length > 16 &&
               BinaryPrimitives.ReadUInt16BigEndian(Response) == Id &&
               Response[^4..].SequenceEqual(new Byte[] { 127, 0, 0, 42 });

        #endregion


        #region AnswersOnTheSocketsItWasHanded_AndBindsNothingOfItsOwn()

        /// <summary>
        /// The handed sockets are answered on, and UDPUnicastSocket and
        /// TCPUnicastSocket are not looked at: they say a port that is taken,
        /// and a bind of it would have thrown.
        /// </summary>
        [Test]
        public async Task AnswersOnTheSocketsItWasHanded_AndBindsNothingOfItsOwn()
        {

            using var udp    = BoundUDP();
            using var tcp    = ListeningTCP();
            using var taken  = ListeningTCP();

            var server = new DNSServer(Zone(),
                                       new DNSServerOptions {
                                           UDPUnicastSocket            = new IPSocket(IPv4Address.Localhost, IPPort.Parse(PortOf(taken))),
                                           TCPUnicastSocket            = new IPSocket(IPv4Address.Localhost, IPPort.Parse(PortOf(taken))),
                                           EnableUDPMulticast          = false,
                                           InheritedUDPUnicastSockets  = [ udp ],
                                           InheritedTCPUnicastSockets  = [ tcp ]
                                       });

            try
            {

                await server.Start();

                Assert.That(server.ActiveUDPUnicastSocket?.Port.ToUInt16(), Is.EqualTo(PortOf(udp)));
                Assert.That(server.ActiveTCPUnicastSocket?.Port.ToUInt16(), Is.EqualTo(PortOf(tcp)));

                Assert.That(Answers(await OverUDP(PortOf(udp), 1), 1), Is.True);
                Assert.That(Answers(await OverTCP(PortOf(tcp), 2), 2), Is.True);

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

        #region StopLeavesTheHandedSocketsOpen_AndAStartAnswersOnThemAgain()

        /// <summary>
        /// Stop() does not close what it was handed: binding it is what the
        /// server was spared, so a closed one could not be had back. A second
        /// Start() answers on the same sockets.
        /// </summary>
        [Test]
        public async Task StopLeavesTheHandedSocketsOpen_AndAStartAnswersOnThemAgain()
        {

            using var udp = BoundUDP();
            using var tcp = ListeningTCP();

            var server = new DNSServer(Zone(),
                                       new DNSServerOptions {
                                           EnableUDPMulticast          = false,
                                           InheritedUDPUnicastSockets  = [ udp ],
                                           InheritedTCPUnicastSockets  = [ tcp ]
                                       });

            await server.Start();
            await server.Stop();

            // Still bound, and still listening.
            Assert.That(udp.LocalEndPoint,              Is.Not.Null);
            Assert.That(tcp.LocalEndPoint,              Is.Not.Null);
            Assert.That(tcp.GetSocketOption(SocketOptionLevel.Socket, SocketOptionName.AcceptConnection), Is.Not.EqualTo(0));

            try
            {

                await server.Start();

                Assert.That(Answers(await OverUDP(PortOf(udp), 3), 3), Is.True);
                Assert.That(Answers(await OverTCP(PortOf(tcp), 4), 4), Is.True);

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

        #region AnIPv4ClientOnASocketOfBothFamilies_IsSeenAsItself()

        /// <summary>
        /// Remembers where every request came from, and answers as the zone does.
        /// </summary>
        private sealed class Remembering(IDNSRequestHandler Inner) : IDNSRequestHandler
        {

            public List<IPSocket> From { get; } = [];

            public Task<DNSResponse?> ProcessDNSRequest(DNSPacket          Request,
                                                        CancellationToken  CancellationToken = default)
            {
                lock (From)
                    From.Add(Request.RemoteSocket);
                return Inner.ProcessDNSRequest(Request, CancellationToken);
            }

        }

        /// <summary>
        /// A socket of both families - what systemd binds for ListenDatagram=53
        /// with BindIPv6Only=both - sees an IPv4 client as ::ffff:127.0.0.1.
        /// The handler is told 127.0.0.1, which is what a zone transfer is
        /// granted to and a cookie made of; and the answer reaches the client,
        /// over UDP and TCP.
        /// </summary>
        [Test]
        public async Task AnIPv4ClientOnASocketOfBothFamilies_IsSeenAsItself()
        {

            using var udp = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram,  ProtocolType.Udp) { DualMode = true };
            using var tcp = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp) { DualMode = true };

            udp.Bind(new IPEndPoint(System.Net.IPAddress.IPv6Any, 0));
            tcp.Bind(new IPEndPoint(System.Net.IPAddress.IPv6Any, 0));
            tcp.Listen(10);

            var remembering = new Remembering(Zone());

            var server = new DNSServer(remembering,
                                       new DNSServerOptions {
                                           EnableUDPMulticast          = false,
                                           InheritedUDPUnicastSockets  = [ udp ],
                                           InheritedTCPUnicastSockets  = [ tcp ]
                                       });

            try
            {

                await server.Start();

                Assert.That(Answers(await OverUDP(PortOf(udp), 8), 8), Is.True, "the answer over UDP reached the IPv4 client");
                Assert.That(Answers(await OverTCP(PortOf(tcp), 9), 9), Is.True, "the answer over TCP reached the IPv4 client");

                Assert.That(remembering.From.Select(from => from.IPAddress.ToString()),
                            Is.EqualTo(new[] { "127.0.0.1", "127.0.0.1" }));

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

        #region StopClosesWhatItBoundItself()

        /// <summary>
        /// What the server bound for itself is its own, and Stop() lets go of
        /// it: the ports can be bound again at once - and a second Start()
        /// answers on its new ones, with no listener of the first left over.
        /// </summary>
        [Test]
        public async Task StopClosesWhatItBoundItself()
        {

            var server = new DNSServer(Zone(),
                                       new DNSServerOptions {
                                           UDPUnicastSocket    = new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                                           TCPUnicastSocket    = new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                                           EnableUDPMulticast  = false
                                       });

            await server.Start();

            var udpPort = server.ActiveUDPUnicastSocket!.Value.Port.ToUInt16();
            var tcpPort = server.ActiveTCPUnicastSocket!.Value.Port.ToUInt16();

            // No connection before the stop: one would leave a TIME_WAIT on
            // the port, and whether that keeps a bind off it depends on the
            // operating system, not on the server.
            await server.Stop();

            using (var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram,  ProtocolType.Udp))
                Assert.DoesNotThrow(() => udp.Bind(new IPEndPoint(DotNetIP.Loopback, udpPort)));

            using (var tcp = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                Assert.DoesNotThrow(() => { tcp.Bind(new IPEndPoint(DotNetIP.Loopback, tcpPort)); tcp.Listen(1); });

            try
            {

                await server.Start();

                Assert.That(Answers(await OverUDP(server.ActiveUDPUnicastSocket!.Value.Port.ToUInt16(), 6), 6), Is.True);
                Assert.That(Answers(await OverTCP(server.ActiveTCPUnicastSocket!.Value.Port.ToUInt16(), 7), 7), Is.True);

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

    }

}
