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

using org.GraphDefined.Vanaheimr.Hermod.HTTP3;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Packets;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Handshake;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP3.Security
{

    /// <summary>
    /// 1-RTT packets that reach the server before the client's Finished (RFC 9001 §5.7). The server has
    /// the keys for them already, but neither processes nor acknowledges them: nobody has shown yet who
    /// the client is.
    /// </summary>
    [TestFixture]
    public class OneRttBeforeFinishedTests
    {
        private ServerCertificate _certificate = null!;
        private List<string> _handled = null!;

        [SetUp]
        public void SetUp()
        {
            _certificate = ServerCertificate.CreateSelfSigned("localhost");
            _handled = [];
        }

        [TearDown]
        public void TearDown() => _certificate.Dispose();

        /// <summary>
        /// A client with a request, and what it sends once it has the server's first flight: the
        /// Handshake packets with its Finished, and the 1-RTT packets with the request.
        /// </summary>
        private (Http3ClientConnection Client, Http3ServerConnection Server, byte[][] Handshake, byte[][] OneRtt) SecondFlight(
            bool requireClientCertificate = false)
        {
            var server = new Http3ServerConnection(_certificate,
                                                   request => { _handled.Add(request.Path); return new Http3Response { Status = 200 }; },
                                                   clientCertificate: requireClientCertificate
                                                       ? new ClientCertificateOptions { Mode = ClientCertificateMode.Require }
                                                       : null);
            var client = new Http3ClientConnection("localhost",
                                                   certificateValidation: new CertificateValidationOptions { CustomTrustRoots = [_certificate.Certificate] });
            client.Start();
            client.InitializeHttp3();
            client.SendRequest(Http3Request.Get("localhost", "/request"));
            foreach (byte[] datagram in client.GetDatagramsToSend().ToArray())
                server.ProcessDatagram(datagram);
            foreach (byte[] datagram in server.GetDatagramsToSend().ToArray())
                client.ProcessDatagram(datagram);

            ILookup<bool, byte[]> flight = client.GetDatagramsToSend().Select(datagram => datagram.ToArray())
                                                 .ToLookup(datagram => PacketFormat.IsLongHeader(datagram[0]));
            Assert.That(flight[true],  Is.Not.Empty, "Handshake packets");
            Assert.That(flight[false], Is.Not.Empty, "1-RTT packets");
            return (client, server, [.. flight[true]], [.. flight[false]]);
        }

        [Test]
        public void WithoutTheFinished_NothingIsHandledNorAcknowledged([Values] bool requireClientCertificate)
        {
            // With a client certificate required, this client has none, and keeps that to itself.
            var (client, server, _, oneRtt) = SecondFlight(requireClientCertificate);
            using (client) using (server)
            {
                foreach (byte[] datagram in oneRtt)
                    server.ProcessDatagram(datagram);
                foreach (byte[] datagram in server.GetDatagramsToSend().ToArray())
                    client.ProcessDatagram(datagram);

                Assert.That(server.HandshakeComplete, Is.False);
                Assert.That(_handled, Is.Empty);
                Assert.That(client.Quic.ApplicationSpaceForTest.LargestAckedByPeer, Is.EqualTo(-1), "An ACK says that it was processed.");
            }
        }

        [Test]
        public void OnceTheFinishedIsIn_WhatCameBeforeItIsHandled()
        {
            var (client, server, handshake, oneRtt) = SecondFlight();
            using (client) using (server)
            {
                foreach (byte[] datagram in oneRtt)
                    server.ProcessDatagram(datagram);
                Assert.That(_handled, Is.Empty);
                foreach (byte[] datagram in handshake)
                    server.ProcessDatagram(datagram);

                Assert.That(server.HandshakeComplete, Is.True);
                Assert.That(_handled, Is.EqualTo(new[] { "/request" }), "The client need not send it again.");
                foreach (byte[] datagram in server.GetDatagramsToSend().ToArray())
                    client.ProcessDatagram(datagram);
                Assert.That(client.Quic.ApplicationSpaceForTest.LargestAckedByPeer, Is.GreaterThanOrEqualTo(0));
            }
        }

        [Test]
        public void WhatTheServerHolds_IsBounded()
        {
            var (client, server, handshake, oneRtt) = SecondFlight();
            using (client) using (server)
            {
                for (int k = 0; k < 2000; k++)
                    foreach (byte[] datagram in oneRtt)
                        server.ProcessDatagram(datagram);
                Assert.That(server.Quic.HeldBytesForTest, Is.InRange(1, 16 * 1500));

                foreach (byte[] datagram in handshake)
                    server.ProcessDatagram(datagram);
                Assert.That(server.Quic.HeldBytesForTest, Is.Zero);
                Assert.That(_handled, Is.EqualTo(new[] { "/request" }));
            }
        }
    }

}
