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

using System.Buffers.Binary;
using System.Diagnostics;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.Server
{

    /// <summary>
    /// A client that connects and then does nothing, or asks and never reads, does not keep its
    /// place for ever: "DNS servers are advised to engage in TCP connection management"
    /// (RFC 7766 §10).
    /// </summary>
    [TestFixture]
    public class DNSServer_StreamLimits_Tests
    {

        #region Data

        private static readonly TimeSpan Short = TimeSpan.FromSeconds(2);

        /// <summary>A query for the TXT record of big.example.test., framed for a stream.</summary>
        private static readonly Byte[] Query = DNSServer.FramedDNSMessage(
            [ 0x12, 0x34, 1, 0,  0, 1,  0, 0,  0, 0,  0, 0,  3, .. "big"u8,  7, .. "example"u8,  4, .. "test"u8,  0,  0, 16,  0, 1 ]
        );

        #endregion

        #region (private) StartServer(Certificate = null, WriteTimeout = null)

        private static async Task<DNSServer> StartServer(X509Certificate2?  Certificate    = null,
                                                          TimeSpan?          WriteTimeout   = null)
        {

            var zone    = new InMemoryDNSZone().Add(
                              new TXT(
                                  DomainName.Parse("big.example.test."),
                                  DNSQueryClasses.IN,
                                  TimeSpan.FromMinutes(5),
                                  new String('x', 50_000)
                              )
                          );

            var server  = new DNSServer(
                              new AuthoritativeDNSRequestHandler(zone),
                              new DNSServerOptions {
                                  EnableUDPUnicast      = false,
                                  EnableUDPMulticast    = false,
                                  EnableTCPUnicast      = Certificate is null,
                                  EnableTLSUnicast      = Certificate is not null,
                                  TCPUnicastSocket      = new IPSocket(IPv4Address.Localhost, IPPort.Parse(0)),
                                  TLSUnicastSocket      = new IPSocket(IPv4Address.Localhost, IPPort.Parse(0)),
                                  TLSServerCertificate  = Certificate,
                                  TCPReadTimeout        = Certificate is null ? TimeSpan.FromMinutes(5) : Short,
                                  TCPWriteTimeout       = WriteTimeout ?? Short
                              }
                          );

            await server.Start();

            return server;

        }

        private static async Task<Socket> Connect(IPSocket Server)
        {

            // A small window of its own, or the system lets it grow by megabytes.
            var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { ReceiveBufferSize = 8192 };

            await client.ConnectAsync(Server.ToIPEndPoint());

            return client;

        }

        private static async Task<Boolean> Becomes(Func<Boolean> Condition, TimeSpan Within)
        {

            var until = DateTime.UtcNow + Within;

            while (!Condition())
            {

                if (DateTime.UtcNow > until)
                    return false;

                await Task.Delay(20);

            }

            return true;

        }

        #endregion


        #region AClientThatNeverReads_LosesItsConnection()

        [Test]
        public async Task AClientThatNeverReads_LosesItsConnection()
        {

            var server = await StartServer();

            try
            {

                using var client = await Connect(server.ActiveTCPUnicastSocket!.Value);

                Assert.That(await Becomes(() => server.ActiveStreamConnections == 1, TimeSpan.FromSeconds(10)), Is.True, "the control: it was connected");

                await client.SendAsync(Enumerable.Repeat(Query, 400).SelectMany(query => query).ToArray());

                Assert.That(await Becomes(() => server.ActiveStreamConnections == 0, TimeSpan.FromSeconds(10)), Is.True, "and is let go of");

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

        #region AClientThatReadsSlowly_GetsAllOfIt()

        /// <summary>
        /// The time is that of one message, not of the connection. A message waits for about one
        /// pause of the client; on a busy machine 200 ms of pause were up to 923 ms.
        /// </summary>
        [Test]
        public async Task AClientThatReadsSlowly_GetsAllOfIt()
        {

            var writeTimeout  = TimeSpan.FromSeconds(4);
            var server        = await StartServer(WriteTimeout: writeTimeout);

            try
            {

                using var client = await Connect(server.ActiveTCPUnicastSocket!.Value);
                using var stream = new NetworkStream(client);

                const Int32 queries = 30;

                var started = Stopwatch.GetTimestamp();

                for (var i = 0; i < queries; i++)
                    await client.SendAsync(Query);

                for (var i = 0; i < queries; i++)
                {

                    var length = new Byte[2];
                    await stream.ReadExactlyAsync(length);

                    var message = new Byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
                    await stream.ReadExactlyAsync(message);

                    Assert.That(message, Has.Length.GreaterThan(50_000));

                    await Task.Delay(200);

                }

                Assert.That(Stopwatch.GetElapsedTime(started), Is.GreaterThan(writeTimeout), "the control: all of them together took longer than one may");

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

        #region AClientWithoutATLSHandshake_LosesItsConnection(Octets)

        /// <summary>
        /// Nothing at all, and the begin of a ClientHello.
        /// </summary>
        [TestCase(0)]
        [TestCase(3)]
        public async Task AClientWithoutATLSHandshake_LosesItsConnection(Int32 Octets)
        {

            using var key          = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var selfSigned   = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256).
                                         CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            using var certificate  = X509CertificateLoader.LoadPkcs12(selfSigned.Export(X509ContentType.Pfx), null);

            var server = await StartServer(certificate);

            try
            {

                using var client = await Connect(server.ActiveTLSUnicastSocket!.Value);

                await client.SendAsync(new Byte[] { 22, 3, 1 }.AsMemory(0, Octets));

                Assert.That(await Becomes(() => server.ActiveStreamConnections == 1, TimeSpan.FromSeconds(10)), Is.True, "the control: it was connected");
                Assert.That(await Becomes(() => server.ActiveStreamConnections == 0, TimeSpan.FromSeconds(10)), Is.True, "and is let go of");

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

    }

}
