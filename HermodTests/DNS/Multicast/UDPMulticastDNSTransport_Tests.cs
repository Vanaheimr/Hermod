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

using System.Collections.Concurrent;
using System.Net.NetworkInformation;
using System.Net.Sockets;

using Microsoft.Extensions.Logging;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.Multicast
{

    /// <summary>
    /// Multicast DNS over real UDP sockets (category "Multicast": needs a network interface
    /// supporting multicast and is skipped where none exists). Two transports of one process
    /// share a private port, so that the host's own Multicast DNS responder stays out of the way.
    /// </summary>
    [TestFixture]
    [Category("Multicast")]
    public class UDPMulticastDNSTransport_Tests
    {

        #region Helpers

        #region (private) Notes

        /// <summary>
        /// What the transports logged, sends that failed included: a network
        /// that takes no multicast is told of nowhere else, and a test only sees
        /// that nothing came.
        /// </summary>
        private sealed class Notes : ILoggerFactory
        {

            private readonly ConcurrentQueue<String> notes = new();

            public void Clear()
                => notes.Clear();

            public IEnumerable<String> All
                => notes.ToArray();

            public ILogger CreateLogger(String CategoryName)
                => new Logger(notes);

            public void AddProvider(ILoggerProvider Provider)
            { }

            public void Dispose()
            { }

            private sealed class Logger(ConcurrentQueue<String> Notes) : ILogger
            {

                public IDisposable? BeginScope<TState>(TState state)
                    where TState : notnull
                    => null;

                public Boolean IsEnabled(LogLevel logLevel)
                    => true;

                public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, String> formatter)
                    => Notes.Enqueue($"{DateTime.UtcNow:HH:mm:ss.fff} {logLevel}: {formatter(state, exception)}{(exception is null ? "" : $" ({exception.GetType().Name}: {exception.Message})")}");

            }

        }

        private readonly Notes notes = new();

        [SetUp]
        public void ForgetTheNotesOfTheLastTest()
            => notes.Clear();

        [TearDown]
        public void TellTheNotesOfAFailedTest()
        {

            if (TestContext.CurrentContext.Result.Outcome.Status != NUnit.Framework.Interfaces.TestStatus.Failed)
                return;

            foreach (var note in notes.All.Take(100))
                TestContext.Out.WriteLine(note);

        }

        #endregion

        private static UDPMulticastDNSTransportOptions TransportOptions(IPPort Port)
            => new () {
                   Port         = Port,
                   EnableIPv6   = false
               };

        private async Task<UDPMulticastDNSTransport> StartTransportAsync(IPPort Port)
        {

            var transport = new UDPMulticastDNSTransport(TransportOptions(Port), LoggerFactory: notes);

            try
            {
                await transport.StartAsync();
            }
            catch (InvalidOperationException e)
            {
                await transport.DisposeAsync();
                Assert.Ignore($"No multicast capable network interface: {e.Message}");
            }

            return transport;

        }

        /// <summary>
        /// Ignore the test where macOS lets nobody send a multicast. It asks
        /// every program for the permission to use the local network, and to one
        /// that has none - on a CI machine there is nobody to give it - every
        /// send fails with "No route to host". Asked with a socket of the test's
        /// own, so that a transport that cannot send for a reason of its own is
        /// still found.
        /// </summary>
        /// <param name="LocalAddress">An IPv4 address of the interface to send from.</param>
        /// <param name="Port">The port to send to.</param>
        private static void IgnoreWhereMulticastIsForbidden(System.Net.IPAddress LocalAddress, IPPort Port)
        {

            if (!OperatingSystem.IsMacOS())
                return;

            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);

            try
            {
                socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastInterface, LocalAddress.GetAddressBytes());
                socket.SendTo([ 0 ], new System.Net.IPEndPoint(System.Net.IPAddress.Parse("224.0.0.251"), Port.ToInt32()));
            }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.HostUnreachable)
            {
                Assert.Ignore($"This machine lets no multicast be sent from {LocalAddress}: {e.Message}");
            }

        }

        private static IPPort TestPort()
            => IPPort.Parse((UInt16) (5400 + Random.Shared.Next(0, 100)));

        #endregion


        #region Transport_StartsAndReportsAddresses()

        [Test]
        public async Task Transport_StartsAndReportsAddresses()
        {

            await using var transport = await StartTransportAsync(TestPort());

            Assert.Multiple(() => {
                Assert.That(transport.IsRunning,          Is.True);
                Assert.That(transport.LocalAddresses,     Is.Not.Empty);
                Assert.That(transport.InterfaceIndexes,   Is.Not.Empty);
            });

            await transport.StopAsync();

            Assert.That(transport.IsRunning, Is.False);

        }

        #endregion

        #region Responder_And_Client_OnSeparateSockets_ResolveAndBrowse()

        [Test]
        public async Task Responder_And_Client_OnSeparateSockets_ResolveAndBrowse()
        {

            var port = TestPort();

            await using var serverTransport = await StartTransportAsync(port);
            await using var clientTransport = await StartTransportAsync(port);

            var address      = serverTransport.LocalAddresses.Select(address => address.Value).OfType<IPv4Address>().First();

            IgnoreWhereMulticastIsForbidden(System.Net.IPAddress.Parse(address.ToString()), port);

            var responderOptions = new MulticastDNSResponderOptions {
                                       ProbeInterval               = TimeSpan.FromMilliseconds(50),
                                       MaxInitialProbeDelay        = TimeSpan.Zero,
                                       AnnouncementInterval        = TimeSpan.FromMilliseconds(50),
                                       MinRecordMulticastInterval  = TimeSpan.Zero
                                   };

            // Two sockets bound to the same port receive every multicast, but a unicast reaches
            // only one of them, so the client asks for multicast responses here.
            var clientOptions    = new MulticastDNSClientOptions {
                                       QueryTimeout               = TimeSpan.FromSeconds(2),
                                       ResponseGracePeriod        = TimeSpan.FromMilliseconds(100),
                                       RetransmissionInterval     = TimeSpan.FromMilliseconds(300),
                                       RequestUnicastResponses    = false,
                                       CacheSweepInterval         = TimeSpan.FromMilliseconds(100),
                                       GoodbyeDelay               = TimeSpan.Zero,
                                       BrowseMaintenanceInterval  = TimeSpan.FromMilliseconds(100),
                                       InitialBrowseInterval      = TimeSpan.FromMilliseconds(200)
                                   };

            await using var responder  = new MulticastDNSResponder(serverTransport, responderOptions);
            await using var client     = new MulticastDNSClient   (clientTransport, clientOptions);

            await responder.StartAsync();
            await client.   StartAsync();

            var publication  = await responder.PublishAsync(
                                   MulticastDNS_SmokeTests.ServiceRecords("mdnstest-host.local.", address.ToString(), IPPort.Parse(8443), "_mdnstest._tcp.local.")
                               );

            Assert.That(publication.State, Is.EqualTo(MulticastDNSPublicationState.Published));

            var addresses = (await client.Query_IPv4Addresses(DomainName.Parse("mdnstest-host.local."))).ToArray();
            Assert.That(addresses, Is.EqualTo(new[] { address }));

            var browser = await client.BrowseAsync(DNSServiceName.Parse("_mdnstest._tcp.local."));

            await AsyncTestSync.WaitUntilAsync(() => browser.Instances.Count > 0,
                                               TimeSpan.FromSeconds(5),
                                               "Expected mDNS browser to discover the published instance.");

            Assert.That(browser.Instances, Has.Count.EqualTo(1));

            var instance = browser.Instances[0];

            Assert.Multiple(() => {
                Assert.That(instance.InstanceName.FullName,   Is.EqualTo("mdnstest-host._mdnstest._tcp.local."));
                Assert.That(instance.HostName?.FullName,      Is.EqualTo("mdnstest-host.local."));
                Assert.That(instance.Port?.ToUInt16(),        Is.EqualTo((UInt16) 8443));
                Assert.That(instance.TXT?.KeyValues["txtver"], Is.EqualTo("1"));
            });

            await publication.WithdrawAsync();

            await AsyncTestSync.WaitUntilAsync(() => browser.Instances.Count == 0,
                                               TimeSpan.FromSeconds(5),
                                               "Expected mDNS browser to remove the withdrawn instance.");

            Assert.That(browser.Instances, Is.Empty);

        }

        #endregion

        #region Browser_DoesNotTakeItsOwnIPv6QueryForAnotherHosts()

        /// <summary>
        /// RFC 6762 §7.3 lets another host's query stand in for one's own. A host hears its own
        /// queries as well, and over IPv6 they come back from the interface's link-local address,
        /// which LocalAddresses does not list by default. Taken for another host's, the copy of
        /// each query cost the browser its next one.
        /// </summary>
        [Test]
        public async Task Browser_DoesNotTakeItsOwnIPv6QueryForAnotherHosts()
        {

            var link = NetworkInterface.GetAllNetworkInterfaces().
                           Where (nic => nic.OperationalStatus    == OperationalStatus.Up &&
                                         nic.SupportsMulticast                            &&
                                         nic.NetworkInterfaceType != NetworkInterfaceType.Loopback).
                           Select(nic => nic.GetIPProperties().UnicastAddresses.Select(unicast => unicast.Address).ToArray()).
                           FirstOrDefault(addresses => addresses.Any(address => address.AddressFamily == AddressFamily.InterNetwork) &&
                                                       addresses.Any(address => address.IsIPv6LinkLocal));

            if (link is null)
                Assert.Ignore("No multicast capable interface carries an IPv4 and an IPv6 link-local address.");

            var ipv4         = link.First(address => address.AddressFamily == AddressFamily.InterNetwork).GetAddressBytes();
            var port         = TestPort();

            IgnoreWhereMulticastIsForbidden(new System.Net.IPAddress(ipv4), port);

            // A service type of this run's own: test runs in other processes on this machine may
            // have drawn the same port, and their queries come from the same IPv4 address. Counted,
            // they made 7 queries of 4; observed by the browser, they would stand in for its own.
            var serviceType  = DNSServiceName.Parse($"_own{Random.Shared.Next(0x10000):x4}._tcp.local.");

            // Default options: IPv6 on, link-local addresses left out of LocalAddresses.
            await using var listener   = new UDPMulticastDNSTransport(new UDPMulticastDNSTransportOptions { Port = port }, LoggerFactory: notes);
            await using var transport  = new UDPMulticastDNSTransport(new UDPMulticastDNSTransportOptions { Port = port }, LoggerFactory: notes);

            var queries = new ConcurrentQueue<MulticastDNSDatagram>();
            listener.OnDatagramReceived += (_, _, datagram, _) => {
                if (datagram.RemoteSocket.IPAddress.GetBytes().SequenceEqual(ipv4) &&
                    MulticastDNSMessage.TryParse(datagram.Payload, out var message, out _) &&
                    message is not null && message.IsQuery &&
                    message.Questions.Any(question => question.Name.Equals(serviceType)))
                {
                    queries.Enqueue(datagram);
                }
                return Task.CompletedTask;
            };

            await listener. StartAsync();
            await transport.StartAsync();

            await using var client = new MulticastDNSClient(transport, new MulticastDNSClientOptions {
                                                                           InitialBrowseInterval  = TimeSpan.FromMilliseconds(200),
                                                                           MinInitialBrowseDelay  = TimeSpan.Zero,
                                                                           MaxInitialBrowseDelay  = TimeSpan.Zero
                                                                       });
            await client.StartAsync();
            await client.BrowseAsync(serviceType);

            // Queries at 0, 200, 600 and 1400 ms. A browser that took the copy of each of its
            // queries for another host's would skip every second one: 0, 600, 3000 and 12600 ms.
            // Counted after a fixed 2300 ms, as here once, a machine kept busy by other test suites
            // delayed the fourth query past the count. Now it is waited for, up to 10 s: time for a
            // late fourth query, and none for the fourth of a browser that skips.
            await AsyncTestSync.WaitUntilAsync(() => queries.Count >= 4,
                                               TimeSpan.FromSeconds(10),
                                               "The browser did not send 4 queries: it took its own for another host's.");

        }

        #endregion

    }

}
