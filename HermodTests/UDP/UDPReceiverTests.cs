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

using org.GraphDefined.Vanaheimr.Hermod.UDP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.UDP
{

    [TestFixture]
    public class UDPReceiverTests
    {

        #region UDPPacket_StoresSocketsTimestampAndPayload()

        [Test]
        public void UDPPacket_StoresSocketsTimestampAndPayload()
        {

            var timestamp = DateTimeOffset.UtcNow;
            var local     = new IPSocket(IPv4Address.Localhost, IPPort.Parse(5000));
            var remote    = new IPSocket(IPv4Address.Localhost, IPPort.Parse(5001));
            var packet    = new UDPPacket<String>(null, timestamp, local, remote, "hello-udp");

            Assert.Multiple(() => {
                Assert.That(packet.UDPReceiver,     Is.Null);
                Assert.That(packet.ServerTimestamp, Is.EqualTo(timestamp));
                Assert.That(packet.LocalSocket,     Is.EqualTo(local));
                Assert.That(packet.RemoteSocket,    Is.EqualTo(remote));
                Assert.That(packet.Payload,         Is.EqualTo("hello-udp"));
                Assert.That(packet.ToString(),      Does.Contain("5001").And.Contain("5000"));
            });

        }

        #endregion

        #region UdpHeader_ByteOrderRoundTrip()

        [Test]
        public void UdpHeader_ByteOrderRoundTrip()
        {

            var header = new UdpHeader {
                SourcePort      = IPPort.Parse(12345),
                DestinationPort = IPPort.Parse(53),
                Length          = 512,
                Checksum        = 0xABCD
            };

            Assert.Multiple(() => {
                Assert.That(header.SourcePort,      Is.EqualTo(IPPort.Parse(12345)));
                Assert.That(header.DestinationPort, Is.EqualTo(IPPort.Parse(53)));
                Assert.That(header.Length,          Is.EqualTo((UInt16) 512));
                Assert.That(header.Checksum,        Is.EqualTo((UInt16) 0xABCD));
            });

        }

        #endregion

        #region UDPReceiver_ConstructorRequiresMapperOrMapReduce()

        [Test]
        public void UDPReceiver_ConstructorRequiresMapperOrMapReduce()
        {

            using var port = new ClosedPort();

            Assert.Throws<ArgumentNullException>(() => {
                _ = new UDPReceiver<Byte[]>(
                        new IPSocket(IPv4Address.Localhost, port.Number),
                        Mapper:    null,
                        MapReduce: null
                    );
            });

        }

        #endregion

        #region UDPReceiver_ReceivesLoopbackDatagramAndShutsDownCleanly()

        [Test]
        public async Task UDPReceiver_ReceivesLoopbackDatagramAndShutsDownCleanly()
        {

            var received = AsyncTestSync.CreateSignal<String>();

            // Port 0: a number taken from somewhere else and let go of may be bound by now.
            // A ClosedPort's was not even free for UDP: it holds the TCP port, and in a busy
            // test run another socket held the UDP port of that number (AccessDenied on bind).
            using var receiver = new UDPReceiver<String>(
                                     new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                                     Mapper: (_, _, _, _, bytes) => Encoding.UTF8.GetString(bytes),
                                     AutoStart: false
                                 );

            var listenPort = receiver.LocalSocket.Port;

            Assert.That(listenPort, Is.Not.EqualTo(IPPort.Zero), "The receiver names the port it was given.");

            receiver.ReceiveTimeout = 200;

            receiver.OnNotification += (_, packet) => {
                received.TrySetResult(packet.Payload);
            };

            try
            {

                var started = await receiver.Start();
                Assert.That(started, Is.True);

                await AsyncTestSync.WaitUntilAsync(() => receiver.IsRunning,
                                                   TimeSpan.FromSeconds(3),
                                                   "UDPReceiver did not enter running state.");

                using var sender = new UdpClient();
                var payload      = Encoding.UTF8.GetBytes("ping-hermod-udp");
                await sender.SendAsync(payload, payload.Length, new IPEndPoint(System.Net.IPAddress.Loopback, listenPort.ToInt32()));

                var text = await AsyncTestSync.WaitAsync(received,
                                                         TimeSpan.FromSeconds(5),
                                                         "UDPReceiver did not deliver loopback datagram.");

                Assert.That(text, Is.EqualTo("ping-hermod-udp"));

            }
            finally
            {
                await receiver.Shutdown(Wait: true);
            }

            Assert.That(receiver.IsRunning, Is.False);

        }

        #endregion

    }

}
