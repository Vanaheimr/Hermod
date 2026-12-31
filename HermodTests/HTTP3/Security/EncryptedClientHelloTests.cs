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

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP3;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Connection;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Ech;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Handshake;

using HttpsRecord = org.GraphDefined.Vanaheimr.Hermod.DNS.HTTPS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP3.Security
{

    /// <summary>
    /// Encrypted Client Hello (RFC 9849) over QUIC: the outcome reaches the connections - on the
    /// client what became of ECH and what to retry with, on the server whether it decrypted and the
    /// name the client really asked for - and a client that ends a handshake with ech_required closes
    /// the connection with CRYPTO_ERROR 0x179 (RFC 9001 §4.8: 0x100 + the alert).
    /// </summary>
    [TestFixture]
    public class EncryptedClientHelloTests
    {

        private const string SecretName = "secret.example";
        private const string PublicName = "public.example";

        private static ServerCertificate Certificate(params string[] names)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest($"CN={names[0]}", key, HashAlgorithmName.SHA256);
            var san = new SubjectAlternativeNameBuilder();
            foreach (string name in names)
                san.AddDnsName(name);
            request.CertificateExtensions.Add(san.Build());
            DateTimeOffset now = DateTimeOffset.UtcNow;
            return ServerCertificate.From(request.CreateSelfSigned(now.AddDays(-1), now.AddDays(30)));
        }

        private static (QuicClientConnection Client, QuicServerConnection Server) Handshake(
            ServerCertificate certificate, EchServerOptions? serverEch, IReadOnlyList<EchConfig> clientEch)
        {
            var server = new QuicServerConnection(certificate, ech: serverEch);
            var client = new QuicClientConnection(SecretName,
                                                  certificateValidation: new CertificateValidationOptions { CustomTrustRoots = [certificate.Certificate] },
                                                  echConfigs: clientEch);
            client.Start();
            for (int round = 0; round < 20; round++)
            {
                foreach (byte[] datagram in client.GetDatagramsToSend()) server.ProcessDatagram(datagram);
                foreach (byte[] datagram in server.GetDatagramsToSend()) client.ProcessDatagram(datagram);
            }
            return (client, server);
        }

        [Test]
        public void AcceptedEch_CompletesTheQuicHandshake_ForTheSecretName()
        {
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey key = EchServerKey.Generate(1, PublicName);

            var (client, server) = Handshake(certificate, new EchServerOptions { Keys = [key] }, [key.Config]);

            Assert.That(client.HandshakeComplete && server.HandshakeComplete, Is.True);
            Assert.That(client.EchStatus, Is.EqualTo(EchStatus.Accepted));
            Assert.That(server.EchAccepted, Is.True);
            Assert.That(server.RequestedServerName, Is.EqualTo(SecretName));
        }

        [Test]
        public void ARejectedEch_ClosesTheConnectionWithEchRequired_AndLeavesTheRetryConfigs()
        {
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey stale = EchServerKey.Generate(1, PublicName);
            EchServerKey current = EchServerKey.Generate(2, PublicName);

            var (client, server) = Handshake(certificate, new EchServerOptions { Keys = [current] }, [stale.Config]);

            Assert.That(client.HandshakeComplete, Is.False);
            Assert.That(client.EchStatus, Is.EqualTo(EchStatus.Rejected));
            Assert.That(client.LocalCloseErrorCode, Is.EqualTo(0x100UL + (ulong)TlsAlert.EchRequired));
            Assert.That(server.PeerCloseFrame?.ErrorCode, Is.EqualTo(0x100UL + (ulong)TlsAlert.EchRequired));
            Assert.That(server.EchAccepted, Is.False);
            Assert.That(server.RequestedServerName, Is.EqualTo(PublicName));

            Assert.That(client.EchRetryConfigs?.Select(config => config.ConfigId), Is.EqualTo(new byte[] { 2 }));
        }

        [Test]
        public async Task AnHttp3Request_GoesThroughWithEch_OverUdp()
        {
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey key = EchServerKey.Generate(1, PublicName);

            await using var server = new Http3Server(certificate,
                                                     request => new Http3Response { Status = 200, Body = Encoding.UTF8.GetBytes("hello") },
                                                     port: IPPort.Zero,
                                                     ech: new EchServerOptions { Keys = [key] });
            server.Start();

            // The client has the list as it would come out of the server's HTTPS record.
            Assert.That(EchConfigList.TryParse(new EchServerOptions { Keys = [key] }.EncodeConfigList(), out List<EchConfig> published), Is.True);

            await using var client = new Http3Client("localhost", server.Port,
                                                     new CertificateValidationOptions { CustomTrustRoots = [certificate.Certificate] },
                                                     serverName: SecretName,
                                                     echConfigs: published);
            await client.ConnectAsync(TestPatience.ForAnAnswer);
            Http3Response response = await client.GetAsync("/").WaitAsync(TestPatience.ForAnAnswer);

            Assert.That(response.Status, Is.EqualTo(200));
            Assert.That(Encoding.UTF8.GetString(response.Body), Is.EqualTo("hello"));
            Assert.That(client.Connection.EchStatus, Is.EqualTo(EchStatus.Accepted));
        }

        #region Resumption and 0-RTT (RFC 9849 §6.1.2)

        /// <summary>
        /// A request made before the handshake, with the ticket and the ECH configuration given: what
        /// the server got to read, and the response. With a ticket it leaves as early data, and the
        /// server handles it at once.
        /// </summary>
        private static (Http3ClientConnection Client, Http3ServerConnection Server, Http3Response? Response) Request(
            ServerCertificate certificate, ServerResumptionCache cache, EchServerKey serverKey, EchConfig config,
            ResumptionTicket? ticket, List<string> requested)
        {
            var server = new Http3ServerConnection(certificate,
                                                   request => { requested.Add(request.Path); return new Http3Response { Status = 200 }; },
                                                   resumptionCache: cache, maxEarlyDataSize: 0xffffffff,
                                                   acceptEarlyData: _ => true,
                                                   ech: new EchServerOptions { Keys = [serverKey] });
            var client = new Http3ClientConnection(SecretName,
                                                   certificateValidation: new CertificateValidationOptions { CustomTrustRoots = [certificate.Certificate] },
                                                   resumptionTicket: ticket,
                                                   echConfigs: [config]);
            client.Start();
            client.InitializeHttp3();
            ulong stream = client.SendRequest(Http3Request.Get(SecretName, "/early"));
            Http3Response? response = null;
            for (int round = 0; round < 40 && (response is null || client.NewSessionTickets.Count == 0); round++)
            {
                byte[][] flight = [.. client.GetDatagramsToSend()];
                if (round == 0)
                    Assert.That(flight.Any(datagram => (datagram[0] & 0xf0) == 0xd0), Is.EqualTo(ticket is not null), "0-RTT packets");
                foreach (byte[] datagram in flight) server.ProcessDatagram(datagram);
                if (round == 0)
                    Assert.That(requested, Has.Count.EqualTo(server.EarlyDataAccepted ? 1 : 0), "Read from the first flight, or not at all.");
                foreach (byte[] datagram in server.GetDatagramsToSend().ToArray()) client.ProcessDatagram(datagram);
                client.TryGetResponse(stream, out response);
            }
            return (client, server, response);
        }

        [Test]
        public void ATicket_ResumesTheConnection_AndEarlyDataIsAccepted()
        {
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey key = EchServerKey.Generate(1, PublicName);
            var cache = new ServerResumptionCache();

            var (first, firstServer, _) = Request(certificate, cache, key, key.Config, null, []);
            using (first) using (firstServer)
                Assert.That(first.NewSessionTickets, Is.Not.Empty);

            var (client, server, response) = Request(certificate, cache, key, key.Config, first.NewSessionTickets[0], []);
            using (client) using (server)
            {
                Assert.That(client.EchStatus, Is.EqualTo(EchStatus.Accepted));
                Assert.That(client.ResumptionAccepted, Is.True);
                Assert.That(client.EarlyDataAccepted && server.EarlyDataAccepted, Is.True);
                Assert.That(response?.Status, Is.EqualTo(200));
            }
        }

        [Test]
        public void ARequestWithATicket_IsNotReadByAServerThatDoesNotAcceptEch()
        {
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey key = EchServerKey.Generate(1, PublicName);
            var cache = new ServerResumptionCache();
            var (first, firstServer, _) = Request(certificate, cache, key, key.Config, null, []);
            using (first) using (firstServer) { }

            var requested = new List<string>();
            var (client, server, response) = Request(certificate, cache, EchServerKey.Generate(2, PublicName), key.Config,
                                                     first.NewSessionTickets[0], requested);
            using (client) using (server)
            {
                Assert.That(client.EchStatus, Is.EqualTo(EchStatus.Rejected));
                Assert.That(client.Quic.LocalCloseErrorCode, Is.EqualTo(0x100UL + (ulong)TlsAlert.EchRequired));
                Assert.That(client.EarlyDataAccepted || server.EarlyDataAccepted, Is.False);
                Assert.That(response, Is.Null);
                Assert.That(requested, Is.Empty, "The request is for the secret name: the server never gets to read it.");
            }
        }

        #endregion

        #region Http3Client: the configurations from DNS, and the retry (RFC 9849 §6.1.6)

        private static Http3Server Server(ServerCertificate certificate, EchServerOptions? ech)
        {
            var server = new Http3Server(certificate,
                                         request => new Http3Response { Status = 200, Body = Encoding.UTF8.GetBytes("hello") },
                                         port: IPPort.Zero,
                                         ech: ech);
            server.Start();
            return server;
        }

        private static Http3Client Client(ServerCertificate certificate, IPPort port,
                                          IReadOnlyList<EchConfig>? echConfigs = null, IDNSClient? dnsClient = null)
            => dnsClient is null
                   ? new Http3Client("127.0.0.1", port,
                                     new CertificateValidationOptions { CustomTrustRoots = [certificate.Certificate] },
                                     serverName: SecretName,
                                     echConfigs: echConfigs)
                   : new Http3Client(SecretName, port,
                                     new CertificateValidationOptions { CustomTrustRoots = [certificate.Certificate] },
                                     dnsClient: dnsClient,
                                     echConfigs: echConfigs);

        /// <summary>
        /// A DNS client that names the loopback for every host, and has an HTTPS record for the
        /// server's port: ServiceMode, the target given, and the ECHConfigList given.
        /// </summary>
        private static FakeDNSClient Dns(IPPort port, byte[]? echConfigList, string target = ".", ushort priority = 1)
        {
            var dns = new FakeDNSClient();
            dns.IPv4Addresses.Add(IPv4Address.Localhost);
            var parameters = new List<SVCParameter> { new(1, [2, (byte)'h', (byte)'3']) };
            if (echConfigList is not null)
                parameters.Add(new SVCParameter(5, echConfigList));
            dns.HTTPSRecords.Add(new HttpsRecord(DomainName.ParseLenient($"_{port.ToInt32()}._https.{SecretName}"),
                                                 DNSQueryClasses.IN, TimeSpan.FromMinutes(5), priority,
                                                 DomainName.ParseLenient(target), parameters));
            return dns;
        }

        private static async Task<string> GetAsync(Http3Client client)
        {
            await client.ConnectAsync(TestPatience.ForAnAnswer);
            Http3Response response = await client.GetAsync("/").WaitAsync(TestPatience.ForAnAnswer);
            Assert.That(response.Status, Is.EqualTo(200));
            return Encoding.UTF8.GetString(response.Body);
        }

        [Test]
        public async Task TheClient_TakesTheConfigurationsFromTheHttpsRecord()
        {
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey key = EchServerKey.Generate(1, PublicName);
            var options = new EchServerOptions { Keys = [key] };
            await using Http3Server server = Server(certificate, options);
            FakeDNSClient dns = Dns(server.Port, options.EncodeConfigList());

            await using Http3Client client = Client(certificate, server.Port, dnsClient: dns);

            Assert.That(await GetAsync(client), Is.EqualTo("hello"));
            Assert.That(client.Connection.EchStatus, Is.EqualTo(EchStatus.Accepted));
            Assert.That(client.DiscoveredEchConfigs?.Select(config => config.ConfigId), Is.EqualTo(new byte[] { 1 }));
            Assert.That(client.ConnectionAttempts, Is.EqualTo(1));
            Assert.That(dns.Queries.Where(query => query.Types.Contains(DNSResourceRecordTypes.HTTPS))
                                   .Select(query => query.Name.FullName.TrimEnd('.')),
                        Is.EqualTo(new[] { $"_{server.Port.ToInt32()}._https.{SecretName}" }),
                        "RFC 9460 §9.1: the HTTPS record of a port other than 443 is at _port._https.");
        }

        [TestCase("other.example", (ushort)1, TestName = "{m}(another target)")]
        [TestCase(".",             (ushort)0, TestName = "{m}(AliasMode)")]
        public async Task TheClient_TakesNoConfigurationFromARecordThatIsNotTheServers(string target, ushort priority)
        {
            // The configuration of another target is that target's, at its own addresses; an
            // AliasMode record has no parameters to take (RFC 9460 §2.4.2).
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey key = EchServerKey.Generate(1, PublicName);
            var options = new EchServerOptions { Keys = [key] };
            await using Http3Server server = Server(certificate, options);

            await using Http3Client client = Client(certificate, server.Port, dnsClient: Dns(server.Port, options.EncodeConfigList(), target, priority));

            Assert.That(await GetAsync(client), Is.EqualTo("hello"));
            Assert.That(client.DiscoveredEchConfigs, Is.Null);
            Assert.That(client.Connection.EchStatus, Is.EqualTo(EchStatus.NotOffered));
            Assert.That(client.Connection.EchGreased, Is.True);
        }

        [Test]
        public async Task TheClient_DoesNotAskTheDns_WhereItWasGivenItsConfigurations()
        {
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            await using Http3Server server = Server(certificate, null);
            FakeDNSClient dns = Dns(server.Port, null);

            // An empty list: no ECH, and none to be looked for.
            await using Http3Client client = Client(certificate, server.Port, echConfigs: [], dnsClient: dns);

            Assert.That(await GetAsync(client), Is.EqualTo("hello"));
            Assert.That(dns.Queries.Any(query => query.Types.Contains(DNSResourceRecordTypes.HTTPS)), Is.False);
            Assert.That(client.Connection.EchStatus, Is.EqualTo(EchStatus.NotOffered));
        }

        [Test]
        public async Task ARejectedConfiguration_IsRetried_WithTheRetryConfigs()
        {
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey stale = EchServerKey.Generate(1, PublicName);
            EchServerKey current = EchServerKey.Generate(2, PublicName);
            await using Http3Server server = Server(certificate, new EchServerOptions { Keys = [current] });

            await using Http3Client client = Client(certificate, server.Port, echConfigs: [stale.Config]);

            Assert.That(await GetAsync(client), Is.EqualTo("hello"));
            Assert.That(client.ConnectionAttempts, Is.EqualTo(2));
            Assert.That(client.Connection.EchStatus, Is.EqualTo(EchStatus.Accepted));
        }

        [Test]
        public async Task AServerWithEchDisabled_IsRetried_WithoutEch()
        {
            // No retry_configs from a server authenticated for the public name: ECH is securely
            // disabled there, and the second connection goes without (§6.1.6).
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey key = EchServerKey.Generate(1, PublicName);
            await using Http3Server server = Server(certificate, null);

            await using Http3Client client = Client(certificate, server.Port, echConfigs: [key.Config]);

            Assert.That(await GetAsync(client), Is.EqualTo("hello"));
            Assert.That(client.ConnectionAttempts, Is.EqualTo(2));
            Assert.That(client.Connection.EchStatus, Is.EqualTo(EchStatus.NotOffered));
        }

        [Test]
        public async Task AServerThatTurnsDownItsOwnRetryConfigs_IsNotRetriedAgain()
        {
            // The server hands out a configuration it has no key for: the client retries with it
            // once, and does not take the retry_configs of that retry (§6.1.6).
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey stale = EchServerKey.Generate(1, PublicName);
            EchServerKey current = EchServerKey.Generate(2, PublicName);
            EchServerKey unknown = EchServerKey.Generate(3, PublicName);
            await using Http3Server server = Server(certificate, new EchServerOptions { Keys = [current], RetryConfigs = [unknown.Config] });

            await using Http3Client client = Client(certificate, server.Port, echConfigs: [stale.Config]);

            var e = await Assert.ThrowsAsync<IOException>(async () => await client.ConnectAsync(TestPatience.ForAnAnswer));
            Assert.That(e!.Message, Does.Contain("did not accept the ECH configurations it handed out itself"));
            Assert.That(client.ConnectionAttempts, Is.EqualTo(2));
        }

        [Test]
        public async Task AServerNotAuthenticatedForThePublicName_IsNotRetried()
        {
            // §6.1.6: where the outer handshake fails, the client MUST NOT use the retry configs.
            using ServerCertificate certificate = Certificate(SecretName);
            EchServerKey stale = EchServerKey.Generate(1, PublicName);
            EchServerKey current = EchServerKey.Generate(2, PublicName);
            await using Http3Server server = Server(certificate, new EchServerOptions { Keys = [current] });

            await using Http3Client client = Client(certificate, server.Port, echConfigs: [stale.Config]);

            await Assert.ThrowsAsync<IOException>(async () => await client.ConnectAsync(TestPatience.ForAnAnswer));
            Assert.That(client.ConnectionAttempts, Is.EqualTo(1));
        }

        #endregion

    }

}
