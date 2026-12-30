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

using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Crypto;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Ech;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Handshake;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Messages;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.QUIC.TLS
{

    /// <summary>
    /// Session resumption together with Encrypted Client Hello (RFC 9849 §6.1.2): the ticket goes into
    /// the ClientHelloInner alone, and a GREASE pre_shared_key stands in its place in the
    /// ClientHelloOuter. Until 2026-12-29 a client that offered ECH offered no ticket. And what
    /// resumption asks of a client with or without ECH: the binder after a HelloRetryRequest, no early
    /// data after one, and what a server may say to a ticket (RFC 8446 §4.1.2, §4.2.10, §4.2.11).
    /// </summary>
    [TestFixture]
    public class EchResumptionTests
    {

        private const string SecretName = "secret.example";
        private const string PublicName = "public.example";

        private static readonly byte[] TransportParameters = [0x0f, 0x00];

        private ServerCertificate     certificate = null!;
        private ServerResumptionCache cache       = null!;
        private EchServerKey          key         = null!;

        [SetUp]
        public void SetUp()
        {
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest($"CN={SecretName}", ecdsa, HashAlgorithmName.SHA256);
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName(SecretName);
            san.AddDnsName(PublicName);
            request.CertificateExtensions.Add(san.Build());
            DateTimeOffset now = DateTimeOffset.UtcNow;
            certificate = ServerCertificate.From(request.CreateSelfSigned(now.AddDays(-1), now.AddDays(30)));
            cache       = new ServerResumptionCache();
            key         = EchServerKey.Generate(7, PublicName);
        }

        [TearDown]
        public void TearDown() => certificate.Dispose();

        #region Helpers

        private TlsClientHandshake Client(ResumptionTicket? ticket, bool ech = true, EchServerKey? echKey = null,
                                          IReadOnlyList<NamedGroup>? keyShareGroups = null,
                                          IReadOnlyList<CipherSuite>? cipherSuites = null, KeyLog? keyLog = null)
            => new(SecretName, TransportParameters,
                   keyShareGroups: keyShareGroups,
                   supportedGroups: [NamedGroup.X25519, NamedGroup.Secp256r1],
                   certificateValidation: new CertificateValidationOptions { CustomTrustRoots = [certificate.Certificate] },
                   cipherSuites: cipherSuites,
                   resumptionTicket: ticket,
                   keyLog: keyLog,
                   echConfigs: ech ? [(echKey ?? key).Config] : null);

        private TlsServerHandshake Server(uint maxEarlyDataSize = 0, EchServerKey? echKey = null,
                                          IReadOnlyList<CipherSuite>? cipherSuites = null,
                                          IReadOnlyList<NamedGroup>? preferredGroups = null, KeyLog? keyLog = null)
            => new(certificate, TransportParameters,
                   preferredGroups: preferredGroups,
                   preferredCipherSuites: cipherSuites,
                   resumptionCache: cache,
                   maxEarlyDataSize: maxEarlyDataSize,
                   keyLog: keyLog,
                   ech: new EchServerOptions { Keys = [echKey ?? key] });

        private static void Pump(ITlsHandshake from, ITlsHandshake to, List<byte[]>? clientHellos = null)
        {
            while (from.TryGetOutgoingCrypto(out EncryptionLevel level, out byte[] data))
            {
                if (level == EncryptionLevel.Initial)
                    clientHellos?.Add(data);
                to.ProvideCrypto(level, data);
            }
        }

        /// <summary>
        /// Runs the handshake to its end on both sides, the tickets the server issues after it
        /// included, and returns the ClientHellos as they were sent.
        /// </summary>
        private static List<byte[]> Run(TlsClientHandshake client, TlsServerHandshake server)
        {
            var clientHellos = new List<byte[]>();
            client.Start();
            for (int round = 0; round < 6; round++)
            {
                Pump(client, server, clientHellos);
                Pump(server, client);
            }
            Assert.That(client.IsComplete && server.IsComplete, Is.True, "The handshake is complete.");
            Assert.That(server.ApplicationSecrets!.ClientApplicationTrafficSecret,
                        Is.EqualTo(client.ApplicationSecrets!.ClientApplicationTrafficSecret));
            return clientHellos;
        }

        /// <summary>
        /// The ticket of a full handshake.
        /// </summary>
        private ResumptionTicket Ticket(uint maxEarlyDataSize = 0, bool ech = true, IReadOnlyList<CipherSuite>? cipherSuites = null)
        {
            using TlsClientHandshake client = Client(null, ech, cipherSuites: cipherSuites);
            using TlsServerHandshake server = Server(maxEarlyDataSize);
            Run(client, server);
            Assert.That(client.NewSessionTickets, Has.Count.EqualTo(1));
            return client.NewSessionTickets[0];
        }

        private static ClientHelloInfo Parse(byte[] clientHello)
        {
            Assert.That(ClientHelloParser.TryParse(clientHello, out ClientHelloInfo? info), Is.True);
            return info!;
        }

        private static bool Contains(byte[] haystack, byte[] needle)
            => haystack.AsSpan().IndexOf(needle) >= 0;

        /// <summary>
        /// A ServerHello made by hand, with a valid key share.
        /// </summary>
        private static byte[] ServerHelloSelecting(ushort? pskIdentity, CipherSuite cipherSuite = CipherSuite.Aes128GcmSha256)
        {
            using IKeyExchange share = KeyExchange.Create(NamedGroup.X25519);
            return ServerHello.Build(cipherSuite, NamedGroup.X25519, share.PublicKey, pskIdentity);
        }

        /// <summary>
        /// EncryptedExtensions with nothing but early_data.
        /// </summary>
        private static readonly byte[] EncryptedExtensionsWithEarlyData =
            [(byte)HandshakeType.EncryptedExtensions, 0, 0, 6, 0, 4, 0, (byte)ExtensionType.EarlyData, 0, 0];

        private static TlsAlert? AlertOf(TlsClientHandshake client, EncryptionLevel level, byte[] message)
            => Assert.Throws<TlsHandshakeException>(() => client.ProvideCrypto(level, message))!.Alert;

        #endregion

        #region Accepted

        [Test]
        public void ATicket_ResumesTheSession_AndNeverShowsOutsideTheInner()
        {
            ResumptionTicket ticket = Ticket();
            using TlsClientHandshake client = Client(ticket);
            using TlsServerHandshake server = Server();

            List<byte[]> hellos = Run(client, server);

            Assert.That(client.EchStatus, Is.EqualTo(EchStatus.Accepted));
            Assert.That(server.ServerName, Is.EqualTo(SecretName));
            Assert.That(client.ResumptionAccepted && server.ResumptionAccepted, Is.True);
            Assert.That(client.ServerCertificateValid, Is.False, "A resumption shows no certificate.");

            Assert.That(hellos, Has.Count.EqualTo(1));
            Assert.That(Contains(hellos[0], ticket.Identity), Is.False, "The ticket is encrypted.");
            ClientHelloInfo outer = Parse(hellos[0]);
            Assert.That(outer.OffersPskDheKe, Is.True, "psk_key_exchange_modes goes along (§6.1, rule 6).");
            Assert.That(outer.OfferedPsks, Has.Count.EqualTo(1), "A GREASE pre_shared_key.");
            Assert.That(outer.OfferedPsks[0].Identity, Has.Length.EqualTo(ticket.Identity.Length));
            Assert.That(outer.OfferedPsks[0].Binder, Has.Length.EqualTo(32));
            Assert.That(outer.OffersEarlyData, Is.False, "The ticket allows none.");
        }

        [Test]
        public void TheGrease_IsDrawnAnewForEveryConnection()
        {
            ResumptionTicket ticket = Ticket();

            OfferedPsk Grease()
            {
                using TlsClientHandshake client = Client(ticket);
                client.Start();
                Assert.That(client.TryGetOutgoingCrypto(out _, out byte[] hello), Is.True);
                return Parse(hello).OfferedPsks[0];
            }

            OfferedPsk one = Grease(), other = Grease();
            Assert.That(one.Identity, Is.Not.EqualTo(other.Identity));
            Assert.That(one.Binder, Is.Not.EqualTo(other.Binder));
            Assert.That(one.ObfuscatedAge, Is.Not.EqualTo(other.ObfuscatedAge));
        }

        [Test]
        public void WithoutATicket_TheOuterHasNoPreSharedKey()
        {
            using TlsClientHandshake client = Client(null);
            client.Start();
            Assert.That(client.TryGetOutgoingCrypto(out _, out byte[] hello), Is.True);

            Assert.That(Parse(hello).OfferedPsks, Is.Empty);
        }

        [Test]
        public void ATicketFromAConnectionWithoutEch_ResumesWithIt()
        {
            ResumptionTicket ticket = Ticket(ech: false);
            using TlsClientHandshake client = Client(ticket);
            using TlsServerHandshake server = Server();

            Run(client, server);

            Assert.That(client.EchStatus, Is.EqualTo(EchStatus.Accepted));
            Assert.That(client.ResumptionAccepted, Is.True);
        }

        [Test]
        public void EarlyData_IsProtectedForTheInner_AndOfferedInBoth()
        {
            ResumptionTicket ticket = Ticket(maxEarlyDataSize: 0xffffffff);
            var clientLog = new List<string>();
            var serverLog = new List<string>();
            using TlsClientHandshake client = Client(ticket, keyLog: new KeyLog(clientLog.Add));
            using TlsServerHandshake server = Server(maxEarlyDataSize: 0xffffffff, keyLog: new KeyLog(serverLog.Add));

            List<byte[]> hellos = Run(client, server);

            Assert.That(client.EarlyDataAccepted && server.EarlyDataAccepted, Is.True);
            Assert.That(client.EarlyTrafficSecret, Is.Not.Null);
            Assert.That(server.EarlyTrafficSecret, Is.EqualTo(client.EarlyTrafficSecret));
            Assert.That(Parse(hellos[0]).OffersEarlyData, Is.True, "early_data goes along (§6.1, rule 7).");

            string Early(List<string> log) => log.Single(line => line.StartsWith(KeyLog.ClientEarlyTrafficSecret + " "));
            Assert.That(Early(clientLog), Is.EqualTo(Early(serverLog)), "Both sides log it under the random of the inner.");
        }

        #endregion

        #region After a HelloRetryRequest

        [TestCase(true)]
        [TestCase(false)]
        public void ATicket_ResumesTheSession_ThroughAHelloRetryRequest_WithoutEarlyData(bool ech)
        {
            // The client shares a P-256 key alone, the server wants X25519. The binder of the second
            // ClientHello covers the first and the HelloRetryRequest as well (RFC 8446 §4.2.11.2), and
            // early_data has to go (§4.1.2).
            ResumptionTicket ticket = Ticket(maxEarlyDataSize: 0xffffffff, ech: ech);
            using TlsClientHandshake client = Client(ticket, ech, keyShareGroups: [NamedGroup.Secp256r1]);
            using TlsServerHandshake server = Server(maxEarlyDataSize: 0xffffffff, preferredGroups: [NamedGroup.X25519]);

            List<byte[]> hellos = Run(client, server);

            Assert.That(server.SentHelloRetryRequest, Is.True);
            Assert.That(client.EchStatus, Is.EqualTo(ech ? EchStatus.Accepted : EchStatus.NotOffered));
            Assert.That(client.ResumptionAccepted && server.ResumptionAccepted, Is.True);
            Assert.That(client.EarlyDataAccepted || server.EarlyDataAccepted, Is.False);

            Assert.That(hellos, Has.Count.EqualTo(2));
            ClientHelloInfo first = Parse(hellos[0]), second = Parse(hellos[1]);
            Assert.That(first.OffersEarlyData, Is.True);
            Assert.That(second.OffersEarlyData, Is.False);
            Assert.That(second.OfferedPsks[0].Identity, Is.EqualTo(first.OfferedPsks[0].Identity), "The same identity, GREASE or not.");
            Assert.That(second.OfferedPsks[0].Binder, Is.Not.EqualTo(first.OfferedPsks[0].Binder));
            Assert.That(hellos.Select(hello => Contains(hello, ticket.Identity)), Is.All.EqualTo(!ech));
        }

        [Test]
        public void TheBinderOfTheSecondClientHello_IsTheOneOfRfc8446()
        {
            // Worked out here from the messages, not by what either side of the handshake does:
            // HMAC over message_hash(ClientHello1) || HelloRetryRequest || Truncate(ClientHello2).
            ResumptionTicket ticket = Ticket(ech: false);
            using TlsClientHandshake client = Client(ticket, ech: false, keyShareGroups: [NamedGroup.Secp256r1]);
            client.Start();
            Assert.That(client.TryGetOutgoingCrypto(out _, out byte[] hello1), Is.True);
            byte[] helloRetryRequest = ServerHello.BuildHelloRetryRequest(CipherSuite.Aes128GcmSha256, NamedGroup.X25519);
            client.ProvideCrypto(EncryptionLevel.Initial, helloRetryRequest);
            Assert.That(client.TryGetOutgoingCrypto(out _, out byte[] hello2), Is.True);

            ClientHelloInfo second = Parse(hello2);
            byte[] transcript = [0xfe, 0, 0, 32, .. SHA256.HashData(hello1), .. helloRetryRequest, .. hello2[..second.PskBinderListOffset]];
            var keySchedule = new KeySchedule(CipherSuite.Aes128GcmSha256);
            byte[] expected = keySchedule.FinishedVerifyData(keySchedule.ResumptionBinderKey(ticket.Psk), SHA256.HashData(transcript));

            Assert.That(second.OfferedPsks[0].Binder, Is.EqualTo(expected));
        }

        [TestCase(true)]
        [TestCase(false)]
        public void ATicketOfAnotherHash_IsLeftOutOfTheSecondClientHello(bool ech)
        {
            // The ticket is one of SHA-384, the HelloRetryRequest names a suite of SHA-256.
            ResumptionTicket ticket = Ticket(ech: ech, cipherSuites: [CipherSuite.Aes256GcmSha384]);
            using TlsClientHandshake client = Client(ticket, ech, keyShareGroups: [NamedGroup.Secp256r1]);
            using TlsServerHandshake server = Server(cipherSuites: [CipherSuite.Aes128GcmSha256], preferredGroups: [NamedGroup.X25519]);

            List<byte[]> hellos = Run(client, server);

            Assert.That(hellos.Select(hello => Parse(hello).OfferedPsks.Count), Is.EqualTo(new[] { 1, 0 }));
            Assert.That(client.ResumptionAccepted, Is.False);
            Assert.That(client.ServerCertificateValid, Is.True);
        }

        [Test]
        public void AServerHelloOfAnotherSuiteThanTheHelloRetryRequest_IsIllegalParameter()
        {
            using TlsClientHandshake client = Client(null, ech: false, keyShareGroups: [NamedGroup.Secp256r1]);
            client.Start();
            client.ProvideCrypto(EncryptionLevel.Initial, ServerHello.BuildHelloRetryRequest(CipherSuite.Aes128GcmSha256, NamedGroup.X25519));

            Assert.That(AlertOf(client, EncryptionLevel.Initial, ServerHelloSelecting(null, CipherSuite.Aes256GcmSha384)),
                        Is.EqualTo(TlsAlert.IllegalParameter));
        }

        #endregion

        #region ECH not accepted

        [Test]
        public void ARejectedEch_LeavesTheTicketUnused_AndTheRetryResumesWithIt()
        {
            ResumptionTicket ticket = Ticket(maxEarlyDataSize: 0xffffffff);
            EchServerKey current = EchServerKey.Generate(8, PublicName);
            int tickets = cache.Count;

            using (TlsClientHandshake client = Client(ticket))
            using (TlsServerHandshake server = Server(maxEarlyDataSize: 0xffffffff, echKey: current))
            {
                client.Start();
                Pump(client, server);
                var alert = Assert.Throws<TlsHandshakeException>(() => Pump(server, client));

                Assert.That(alert!.Alert, Is.EqualTo(TlsAlert.EchRequired));
                Assert.That(client.ServerCertificateValid, Is.True, "Authenticated - for the public name.");
                Assert.That(client.ResumptionAccepted || server.ResumptionAccepted, Is.False);
                Assert.That(client.EarlyDataAccepted || server.EarlyDataAccepted, Is.False);
                Assert.That(server.EarlyTrafficSecret, Is.Null);
                Assert.That(cache.Count, Is.EqualTo(tickets), "The server never saw the ticket.");
            }

            using TlsClientHandshake retry = Client(ticket, echKey: current);
            using TlsServerHandshake second = Server(maxEarlyDataSize: 0xffffffff, echKey: current);
            Run(retry, second);
            Assert.That(retry.EchStatus, Is.EqualTo(EchStatus.Accepted));
            Assert.That(retry.ResumptionAccepted && retry.EarlyDataAccepted, Is.True);
        }

        [Test]
        public void ARejectedEch_HoldsThroughAHelloRetryRequest_WithATicket()
        {
            ResumptionTicket ticket = Ticket(maxEarlyDataSize: 0xffffffff);
            using TlsClientHandshake client = Client(ticket, keyShareGroups: [NamedGroup.Secp256r1]);
            using TlsServerHandshake server = Server(echKey: EchServerKey.Generate(8, PublicName), preferredGroups: [NamedGroup.X25519]);

            var hellos = new List<byte[]>();
            client.Start();
            Pump(client, server, hellos);
            Pump(server, client);
            Pump(client, server, hellos);
            var alert = Assert.Throws<TlsHandshakeException>(() => Pump(server, client));

            Assert.That(alert!.Alert, Is.EqualTo(TlsAlert.EchRequired));
            Assert.That(hellos, Has.Count.EqualTo(2));
            Assert.That(hellos.Select(hello => Contains(hello, ticket.Identity)), Is.All.False);
        }

        [Test]
        public void AServerThatTakesTheGrease_IsIllegalParameter()
        {
            // §6.1.2: the ServerHello does not confirm ECH, and selects the identity of the outer.
            using TlsClientHandshake client = Client(Ticket());
            client.Start();

            Assert.That(AlertOf(client, EncryptionLevel.Initial, ServerHelloSelecting(0)), Is.EqualTo(TlsAlert.IllegalParameter));
            Assert.That(client.EchStatus, Is.EqualTo(EchStatus.Rejected));
            Assert.That(client.ResumptionAccepted, Is.False);
        }

        #endregion

        #region What a server may say to a ticket (RFC 8446 §4.2.10, §4.2.11), without ECH

        [Test]
        public void ATicketTheServerDoesNotTake_DoesNotBindTheClientToItsHash()
        {
            // The ticket is one of SHA-384, the server chooses a suite of SHA-256: a full handshake.
            ResumptionTicket ticket = Ticket(ech: false, cipherSuites: [CipherSuite.Aes256GcmSha384]);
            using TlsClientHandshake client = Client(ticket, ech: false);
            using TlsServerHandshake server = Server();

            Run(client, server);

            Assert.That(client.NegotiatedCipherSuite, Is.EqualTo(CipherSuite.Aes128GcmSha256));
            Assert.That(client.ResumptionAccepted, Is.False);
            Assert.That(client.ServerCertificateValid, Is.True);
        }

        [Test]
        public void EarlyDataOfAnotherSuite_IsNotAccepted_TheTicketIs()
        {
            // Both suites are of SHA-256: the ticket holds, but the early data came under the suite of
            // the ticket, which is not the one of the handshake (§4.2.10).
            ResumptionTicket ticket = Ticket(maxEarlyDataSize: 0xffffffff, ech: false, cipherSuites: [CipherSuite.Aes128GcmSha256]);
            using TlsClientHandshake client = Client(ticket, ech: false, cipherSuites: [CipherSuite.ChaCha20Poly1305Sha256]);
            using TlsServerHandshake server = Server(maxEarlyDataSize: 0xffffffff);

            Run(client, server);

            Assert.That(client.ResumptionAccepted && server.ResumptionAccepted, Is.True);
            Assert.That(client.EarlyDataAccepted || server.EarlyDataAccepted, Is.False);
        }

        [Test]
        public void APreSharedKeyThatWasNotOffered_IsUnsupportedExtension()
        {
            using TlsClientHandshake client = Client(null, ech: false);
            client.Start();

            Assert.That(AlertOf(client, EncryptionLevel.Initial, ServerHelloSelecting(0)), Is.EqualTo(TlsAlert.UnsupportedExtension));
        }

        [TestCase((ushort)1, CipherSuite.Aes128GcmSha256)]
        [TestCase((ushort)0, CipherSuite.Aes256GcmSha384)]
        public void APreSharedKeyOfAnotherIdentityOrHash_IsIllegalParameter(ushort identity, CipherSuite cipherSuite)
        {
            using TlsClientHandshake client = Client(Ticket(ech: false), ech: false);
            client.Start();

            Assert.That(AlertOf(client, EncryptionLevel.Initial, ServerHelloSelecting(identity, cipherSuite)), Is.EqualTo(TlsAlert.IllegalParameter));
        }

        [Test]
        public void EarlyDataThatWasNotOffered_IsUnsupportedExtension()
        {
            using TlsClientHandshake client = Client(null, ech: false);
            client.Start();
            client.ProvideCrypto(EncryptionLevel.Initial, ServerHelloSelecting(null));

            Assert.That(AlertOf(client, EncryptionLevel.Handshake, EncryptedExtensionsWithEarlyData), Is.EqualTo(TlsAlert.UnsupportedExtension));
            Assert.That(client.EarlyDataAccepted, Is.False);
        }

        [Test]
        public void EarlyDataAcceptedWithoutTheTicket_IsIllegalParameter()
        {
            using TlsClientHandshake client = Client(Ticket(maxEarlyDataSize: 0xffffffff, ech: false), ech: false);
            client.Start();
            client.ProvideCrypto(EncryptionLevel.Initial, ServerHelloSelecting(null));

            Assert.That(AlertOf(client, EncryptionLevel.Handshake, EncryptedExtensionsWithEarlyData), Is.EqualTo(TlsAlert.IllegalParameter));
            Assert.That(client.EarlyDataAccepted, Is.False);
        }

        #endregion

    }

}
