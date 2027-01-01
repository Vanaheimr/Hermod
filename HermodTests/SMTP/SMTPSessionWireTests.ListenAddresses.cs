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

using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// Where the server listens: the configured addresses, IPv4 and IPv6, and port 0 for "any
    /// free port" - with the end points actually bound readable from the server.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        /// <summary>
        /// A server on the given addresses, every port 0, started; disposed with the result.
        /// </summary>
        private static async Task<(SMTPServer Server, IAsyncDisposable Stop)> ListeningOn(params System.Net.IPAddress[] Addresses)
        {

            var directory  = Directory.CreateTempSubdirectory("hermod-smtp-").FullName;
            var server     = new SMTPServer(new SMTPServerConfig {
                                                Hostname           = "mx.hermod.test",
                                                ListenAddresses    = Addresses,
                                                Port               = IPPort.Zero,
                                                SubmissionPort     = IPPort.Zero,
                                                EnableImplicitTls  = false,
                                                MailStoragePath    = directory,
                                                LocalDomains       = [ "hermod.test" ]
                                            },
                                            new NoDNS(),
                                            new QuietLogger(),
                                            mailStorage: new MemoryStorage());

            var running    = server.Start();

            return (server, new Stopper(async () => {
                try { await server.DisposeAsync(); } catch { }
                try { await running.WaitAsync(TimeSpan.FromSeconds(5)); } catch { }
                try { Directory.Delete(directory, recursive: true); } catch { }
            }));

        }

        private sealed class Stopper(Func<Task> Stop) : IAsyncDisposable
        {
            public async ValueTask DisposeAsync() => await Stop();
        }

        /// <summary>
        /// Whether ::1 can be bound here. Socket.OSSupportsIPv6 is not enough: a container may have
        /// the IPv6 stack and IPv6 switched off on its interfaces, and the test would fail on the
        /// bind instead of being skipped.
        /// </summary>
        private static Boolean IPv6LoopbackUsable()
        {
            try
            {
                using var socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
                socket.Bind(new System.Net.IPEndPoint(System.Net.IPAddress.IPv6Loopback, 0));
                return true;
            }
            catch (SocketException)
            {
                return false;
            }
        }

        private static async Task<String> GreetingFrom(System.Net.IPEndPoint EndPoint)
        {
            using var tcp    = new TcpClient(EndPoint.AddressFamily);
            await tcp.ConnectAsync(EndPoint);
            var buffer       = new Byte[512];
            var read         = await tcp.GetStream().ReadAsync(buffer).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            return Encoding.ASCII.GetString(buffer, 0, read);
        }


        /// <summary>
        /// On every address, the server has its ports for itself: Windows would let somebody
        /// else have them on 127.0.0.1, see ExclusivePortsTests.
        /// </summary>
        [Test]
        [Platform(Exclude = "MacOsX", Reason = SomebodyElse.NotOnMacOS)]
        public async Task Nobody_else_gets_a_port_of_the_server_on_the_loopback()
        {

            var (server, stop) = await ListeningOn(System.Net.IPAddress.Any);
            await using var _  = stop;

            SomebodyElse.DoesNotGet(ProtocolType.Tcp, IPPort.Parse(server.MtaEndPoints[0].Port));
            SomebodyElse.DoesNotGet(ProtocolType.Tcp, IPPort.Parse(server.SubmissionEndPoints[0].Port));

        }

        [Test]
        public async Task Port_0_binds_a_free_port_and_the_server_tells_which()
        {

            var (server, stop) = await ListeningOn(System.Net.IPAddress.Loopback);
            await using var _  = stop;

            Assert.That(server.MtaEndPoints,        Has.Count.EqualTo(1));
            Assert.That(server.SubmissionEndPoints, Has.Count.EqualTo(1));
            Assert.That(server.MtaEndPoints[0].Address, Is.EqualTo(System.Net.IPAddress.Loopback));
            Assert.That(server.MtaEndPoints[0].Port,    Is.Not.Zero);
            Assert.That(server.SubmissionEndPoints[0].Port, Is.Not.EqualTo(server.MtaEndPoints[0].Port));
            Assert.That(server.ImplicitTlsEndPoints, Is.Empty, "no certificate, no implicit TLS");

            Assert.That(await GreetingFrom(server.MtaEndPoints[0]),        Does.StartWith("220 "));
            Assert.That(await GreetingFrom(server.SubmissionEndPoints[0]), Does.StartWith("220 "));

        }


        [Test]
        public async Task The_server_listens_on_IPv6()
        {

            Assume.That(IPv6LoopbackUsable(), "no IPv6 loopback on this host");

            var (server, stop) = await ListeningOn(System.Net.IPAddress.IPv6Loopback);
            await using var _  = stop;

            Assert.That(server.MtaEndPoints.Single().AddressFamily, Is.EqualTo(AddressFamily.InterNetworkV6));
            Assert.That(await GreetingFrom(server.MtaEndPoints[0]), Does.StartWith("220 "));

        }


        /// <summary>
        /// IPv4 and IPv6 side by side: each listener keeps to its own family, so both bind.
        /// </summary>
        [Test]
        public async Task IPv4_and_IPv6_loopback_together()
        {

            Assume.That(IPv6LoopbackUsable(), "no IPv6 loopback on this host");

            var (server, stop) = await ListeningOn(System.Net.IPAddress.Loopback, System.Net.IPAddress.IPv6Loopback);
            await using var _  = stop;

            Assert.That(server.MtaEndPoints.Select(endPoint => endPoint.AddressFamily),
                        Is.EquivalentTo(new[] { AddressFamily.InterNetwork, AddressFamily.InterNetworkV6 }));

            foreach (var endPoint in server.MtaEndPoints)
                Assert.That(await GreetingFrom(endPoint), Does.StartWith("220 "), endPoint.ToString());

        }


        /// <summary>
        /// A server on the given addresses and ports, not started, and the directory it stores into.
        /// </summary>
        private static (SMTPServer Server, String Directory) NotStarted(IPPort Port, IPPort SubmissionPort, params System.Net.IPAddress[] Addresses)
        {

            var directory = Directory.CreateTempSubdirectory("hermod-smtp-").FullName;

            return (new SMTPServer(new SMTPServerConfig {
                                       Hostname           = "mx.hermod.test",
                                       ListenAddresses    = Addresses,
                                       Port               = Port,
                                       SubmissionPort     = SubmissionPort,
                                       EnableImplicitTls  = false,
                                       MailStoragePath    = directory,
                                       LocalDomains       = [ "hermod.test" ]
                                   },
                                   new NoDNS(),
                                   new QuietLogger(),
                                   mailStorage: new MemoryStorage()),
                    directory);

        }

        /// <summary>
        /// Whether a listener can be bound to the given address and port just now.
        /// </summary>
        private static Boolean Bindable(System.Net.IPAddress Address, Int32 Port)
        {

            var listener = new TcpListener(Address, Port);

            try
            {
                listener.Start();
                return true;
            }
            catch (SocketException)
            {
                return false;
            }
            finally
            {
                listener.Stop();
            }

        }


        /// <summary>
        /// A port in use throws at Start itself, not in the task it returns: a server keeps that
        /// task for later, and went on without the port, while a client of it reached whoever held
        /// it. Nothing is published as bound.
        /// </summary>
        [Test]
        public async Task A_port_in_use_throws_at_Start()
        {

            var held = new TcpListener(System.Net.IPAddress.Loopback, 0);
            held.Start();

            var (server, directory) = NotStarted(IPPort.Zero,
                                                 IPPort.Parse(((System.Net.IPEndPoint) held.LocalEndpoint).Port),
                                                 System.Net.IPAddress.Loopback);

            try
            {

                Task? running = null;

                var thrown = Assert.Throws<SocketException>(() => running = server.Start());

                Assert.Multiple(() => {
                    Assert.That(thrown!.SocketErrorCode,    Is.EqualTo(SocketError.AddressAlreadyInUse));
                    Assert.That(running,                    Is.Null,  "no task that fails later");
                    Assert.That(server.MtaEndPoints,        Is.Empty, "the MTA port, bound before, is not published");
                    Assert.That(server.SubmissionEndPoints, Is.Empty);
                });

            }
            finally
            {
                held.Stop();
                await server.DisposeAsync();
                try { Directory.Delete(directory, recursive: true); } catch { }
            }

        }


        /// <summary>
        /// What was bound before the port that could not be is let go again: here 127.0.0.1,
        /// bound before ::1 on the same port, which another listener holds.
        /// </summary>
        [Test]
        public async Task What_was_bound_before_a_port_in_use_is_let_go()
        {

            Assume.That(IPv6LoopbackUsable(), "no IPv6 loopback on this host");

            var held = new TcpListener(System.Net.IPAddress.IPv6Loopback, 0);
            held.Start();

            var port = ((System.Net.IPEndPoint) held.LocalEndpoint).Port;

            var (server, directory) = NotStarted(IPPort.Parse(port),
                                                 IPPort.Zero,
                                                 System.Net.IPAddress.Loopback, System.Net.IPAddress.IPv6Loopback);

            try
            {

                Assume.That(Bindable(System.Net.IPAddress.Loopback, port), "127.0.0.1 has the port of the ::1 listener in use already");

                Assert.Throws<SocketException>(() => server.Start(), "::1 is held");

                Assert.That(Bindable(System.Net.IPAddress.Loopback, port), Is.True, "127.0.0.1 let go of again");

            }
            finally
            {
                held.Stop();
                await server.DisposeAsync();
                try { Directory.Delete(directory, recursive: true); } catch { }
            }

        }


        [Test]
        public void By_default_the_server_listens_on_every_IPv4_address()

            => Assert.That(new SMTPServerConfig { Hostname = "mx.hermod.test" }.ListenAddresses,
                           Is.EqualTo(new[] { System.Net.IPAddress.Any }));

    }

}
