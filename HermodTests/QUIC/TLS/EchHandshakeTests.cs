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

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Crypto;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Ech;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Handshake;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Messages;

#endregion

#pragma warning disable SYSLIB5009 // HPKE in .NET 11 is experimental: a ClientHelloOuter is sealed here by hand

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.QUIC.TLS
{

    /// <summary>
    /// Encrypted Client Hello (RFC 9849) in the TLS 1.3 handshake, client and shared-mode server run
    /// against each other in-process: accepted, accepted after a HelloRetryRequest, and not accepted -
    /// where the client completes the handshake with the ClientHelloOuter, authenticates the server
    /// for the public name and ends with ech_required - and what a server does with a ClientHello that
    /// breaks the rules of §7.
    /// </summary>
    [TestFixture]
    public class EchHandshakeTests
    {

        private const string SecretName = "secret.example";
        private const string PublicName = "public.example";

        private static readonly byte[] TransportParameters = [0x0f, 0x00];

        #region Helpers

        /// <summary>
        /// A self-signed ECDSA P-256 certificate for the given names.
        /// </summary>
        private static ServerCertificate Certificate(params string[] names)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest($"CN={names[0]}", key, HashAlgorithmName.SHA256);
            var san = new SubjectAlternativeNameBuilder();
            foreach (string name in names)
                san.AddDnsName(name);
            request.CertificateExtensions.Add(san.Build());
            DateTimeOffset now = DateTimeOffset.UtcNow;
            X509Certificate2 certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
            return ServerCertificate.From(certificate);
        }

        private static CertificateValidationOptions Trusting(ServerCertificate certificate)
            => new() { CustomTrustRoots = [certificate.Certificate] };

        private static TlsClientHandshake Client(ServerCertificate trusted,
                                                 IReadOnlyList<EchConfig>? echConfigs,
                                                 IReadOnlyList<NamedGroup>? keyShareGroups = null,
                                                 bool greaseEch = true)
            => new(SecretName, TransportParameters,
                   keyShareGroups: keyShareGroups,
                   supportedGroups: [NamedGroup.X25519, NamedGroup.Secp256r1],
                   certificateValidation: Trusting(trusted),
                   echConfigs: echConfigs,
                   greaseEch: greaseEch);

        private static TlsServerHandshake Server(ServerCertificate certificate, EchServerOptions? ech,
                                                 IReadOnlyList<NamedGroup>? preferredGroups = null)
            => new(certificate, TransportParameters, preferredGroups: preferredGroups, ech: ech);

        private static EchServerOptions Options(params EchServerKey[] keys)
            => new() { Keys = keys };

        /// <summary>
        /// Pumps both ways until both sides are complete, keeping every ClientHello the client sent.
        /// </summary>
        private static List<byte[]> RunHandshake(TlsClientHandshake client, TlsServerHandshake server)
        {
            var clientHellos = new List<byte[]>();
            client.Start();
            for (int round = 0; round < 10 && !(client.IsComplete && server.IsComplete); round++)
            {
                Pump(client, server, clientHellos);
                Pump(server, client);
            }
            Assert.That(client.IsComplete, Is.True, "Client handshake incomplete.");
            Assert.That(server.IsComplete, Is.True, "Server handshake incomplete.");
            return clientHellos;
        }

        private static void Pump(ITlsHandshake from, ITlsHandshake to, List<byte[]>? clientHellos = null)
        {
            while (from.TryGetOutgoingCrypto(out EncryptionLevel level, out byte[] data))
            {
                if (clientHellos is not null && level == EncryptionLevel.Initial)
                    clientHellos.Add(data);
                to.ProvideCrypto(level, data);
            }
        }

        /// <summary>
        /// Runs a handshake the server does not accept ECH in, up to the alert the client ends it with.
        /// </summary>
        private static TlsHandshakeException RunRejectedHandshake(TlsClientHandshake client, TlsServerHandshake server)
        {
            client.Start();
            Pump(client, server);
            return Assert.Throws<TlsHandshakeException>(() => Pump(server, client))!;
        }

        /// <summary>
        /// Runs a handshake the server does not accept ECH in, with the retry_configs of its
        /// EncryptedExtensions broken on the way, up to the alert the client ends it with.
        /// </summary>
        private static TlsHandshakeException RunHandshakeWithBrokenRetryConfigs(TlsClientHandshake client, TlsServerHandshake server)
        {
            client.Start();
            Pump(client, server);
            bool broken = false;
            TlsHandshakeException alert = Assert.Throws<TlsHandshakeException>(() =>
            {
                while (server.TryGetOutgoingCrypto(out EncryptionLevel level, out byte[] data))
                {
                    if (level == EncryptionLevel.Handshake && !broken)
                        broken = BreakRetryConfigs(data);
                    client.ProvideCrypto(level, data);
                }
            })!;
            Assert.That(broken, Is.True, "The server sent retry_configs to break.");
            return alert;
        }

        /// <summary>
        /// Raises the length of the ECHConfigList in the encrypted_client_hello of the
        /// EncryptedExtensions a flight starts with by one, so that the list claims a byte more than
        /// it holds. The lengths around it stay as they were: the extension still reads, its contents
        /// are no ECHConfigList. False where the flight has no such extension.
        /// </summary>
        private static bool BreakRetryConfigs(byte[] flight)
        {
            if (flight[0] != (byte)HandshakeType.EncryptedExtensions)
                return false;
            int position = 4 + 2;   // the message header, the length of the extensions
            int end      = position + BinaryPrimitives.ReadUInt16BigEndian(flight.AsSpan(4));
            while (position + 4 <= end)
            {
                ushort type   = BinaryPrimitives.ReadUInt16BigEndian(flight.AsSpan(position));
                ushort length = BinaryPrimitives.ReadUInt16BigEndian(flight.AsSpan(position + 2));
                if (type == (ushort)ExtensionType.EncryptedClientHello)
                {
                    Span<byte> listLength = flight.AsSpan(position + 4, 2);
                    BinaryPrimitives.WriteUInt16BigEndian(listLength, (ushort)(BinaryPrimitives.ReadUInt16BigEndian(listLength) + 1));
                    return true;
                }
                position += 4 + length;
            }
            return false;
        }

        private static bool Contains(byte[] haystack, string needle)
            => haystack.AsSpan().IndexOf(Encoding.ASCII.GetBytes(needle)) >= 0;

        private static void AssertMatchingSecrets(ITlsHandshake client, ITlsHandshake server)
        {
            Assert.That(server.HandshakeSecrets!.ServerHandshakeTrafficSecret, Is.EqualTo(client.HandshakeSecrets!.ServerHandshakeTrafficSecret));
            Assert.That(server.ApplicationSecrets!.ClientApplicationTrafficSecret, Is.EqualTo(client.ApplicationSecrets!.ClientApplicationTrafficSecret));
        }

        #endregion

        #region Accepted

        [Test]
        public void AcceptedEch_RunsTheHandshakeOnTheInner_AndTheSecretNameNeverCrossesTheWire()
        {
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey key = EchServerKey.Generate(7, PublicName);
            using TlsClientHandshake client = Client(certificate, [key.Config]);
            using TlsServerHandshake server = Server(certificate, Options(key));

            List<byte[]> hellos = RunHandshake(client, server);

            Assert.That(client.EchStatus, Is.EqualTo(EchStatus.Accepted));
            Assert.That(server.EchAccepted, Is.True);
            Assert.That(server.ServerName, Is.EqualTo(SecretName), "The server answers for the name of the inner.");
            Assert.That(client.ServerCertificateValid, Is.True);
            Assert.That(server.ClientFinishedValid, Is.True);
            AssertMatchingSecrets(client, server);

            Assert.That(hellos, Has.Count.EqualTo(1));
            Assert.That(Contains(hellos[0], PublicName), Is.True, "The ClientHelloOuter names the public name.");
            Assert.That(Contains(hellos[0], SecretName), Is.False, "The secret name is encrypted.");
            Assert.That(client.EchRetryConfigs, Is.Null);
        }

        [Test]
        public void AcceptedEch_HoldsThroughAHelloRetryRequest()
        {
            // The client shares a P-256 key alone, the server wants X25519: a HelloRetryRequest, which
            // confirms ECH itself, and a second ClientHelloOuter sealed with the same context.
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey key = EchServerKey.Generate(7, PublicName);
            using TlsClientHandshake client = Client(certificate, [key.Config], keyShareGroups: [NamedGroup.Secp256r1]);
            using TlsServerHandshake server = Server(certificate, Options(key), preferredGroups: [NamedGroup.X25519]);

            List<byte[]> hellos = RunHandshake(client, server);

            Assert.That(server.SentHelloRetryRequest, Is.True);
            Assert.That(client.EchStatus, Is.EqualTo(EchStatus.Accepted));
            Assert.That(server.EchAccepted, Is.True);
            Assert.That(server.ServerName, Is.EqualTo(SecretName));
            Assert.That(client.NegotiatedGroup, Is.EqualTo(NamedGroup.X25519));
            AssertMatchingSecrets(client, server);

            Assert.That(hellos, Has.Count.EqualTo(2));
            Assert.That(hellos.Select(hello => Contains(hello, SecretName)), Is.All.False);
        }

        [Test]
        public void TheEncodedInner_IsPaddedToTheLongestName()
        {
            // §6.1.3: with maximum_name_length the length of the ClientHelloOuter does not tell names
            // apart that are not longer.
            using ServerCertificate certificate = Certificate("a.example", "a-much-longer-name.example", PublicName);
            EchServerKey key = EchServerKey.Generate(7, PublicName, maximumNameLength: 64);

            int LengthFor(string name)
            {
                using var client = new TlsClientHandshake(name, TransportParameters,
                                                          certificateValidation: Trusting(certificate), echConfigs: [key.Config]);
                client.Start();
                Assert.That(client.TryGetOutgoingCrypto(out _, out byte[] hello), Is.True);
                return hello.Length;
            }

            Assert.That(LengthFor("a.example"), Is.EqualTo(LengthFor("a-much-longer-name.example")));
        }

        [Test]
        public void AServerHelloThatDoesNotConfirm_AfterAHelloRetryRequestThatDid_IsIllegalParameter()
        {
            // §6.1.5: once the HelloRetryRequest accepted ECH, the ServerHello has to as well. The
            // confirmation in its random is changed on the way here.
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey key = EchServerKey.Generate(7, PublicName);
            using TlsClientHandshake client = Client(certificate, [key.Config], keyShareGroups: [NamedGroup.Secp256r1]);
            using TlsServerHandshake server = Server(certificate, Options(key), preferredGroups: [NamedGroup.X25519]);

            client.Start();
            Pump(client, server);                                                  // ClientHelloOuter 1
            Pump(server, client);                                                  // HelloRetryRequest, confirming
            Pump(client, server);                                                  // ClientHelloOuter 2

            Assert.That(server.TryGetOutgoingCrypto(out EncryptionLevel level, out byte[] serverHello), Is.True);
            Assert.That(level, Is.EqualTo(EncryptionLevel.Initial));
            serverHello[EchCodec.AcceptConfirmationOffset] ^= 0x01;

            var e = Assert.Throws<TlsHandshakeException>(() => client.ProvideCrypto(level, serverHello));
            Assert.That(e!.Alert, Is.EqualTo(TlsAlert.IllegalParameter));
        }

        #endregion

        #region Not accepted

        [Test]
        public void AServerWithOtherKeys_HandsOutItsConfigs_AndTheClientEndsWithEchRequired()
        {
            // The client has a configuration of the same config_id whose key the server no longer
            // has: trial decryption fails, and the handshake runs on the outer.
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey old = EchServerKey.Generate(7, PublicName);
            EchServerKey current = EchServerKey.Generate(7, PublicName);
            using TlsClientHandshake client = Client(certificate, [old.Config]);
            using TlsServerHandshake server = Server(certificate, Options(current));

            TlsHandshakeException alert = RunRejectedHandshake(client, server);

            Assert.That(alert.Alert, Is.EqualTo(TlsAlert.EchRequired));
            Assert.That(client.EchStatus, Is.EqualTo(EchStatus.Rejected));
            Assert.That(server.EchAccepted, Is.False);
            Assert.That(server.ServerName, Is.EqualTo(PublicName), "The server sees the outer only.");
            Assert.That(client.ServerCertificateValid, Is.True, "Authenticated - for the public name.");
            Assert.That(client.IsComplete, Is.False, "No client Finished: the alert comes instead.");

            Assert.That(client.EchRetryConfigs, Has.Count.EqualTo(1));
            Assert.That(client.EchRetryConfigs![0].Encoded.ToArray(), Is.EqualTo(current.Config.Encoded.ToArray()));
        }

        [Test]
        public void RetryConfigsThatAreNotAnEchConfigList_AreDecodeError()
        {
            // The retry_configs of a server that did not accept ECH have to be an ECHConfigList; where
            // they are not, the client aborts with decode_error (§6.1.6) and keeps nothing to retry with.
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey old = EchServerKey.Generate(7, PublicName);
            EchServerKey current = EchServerKey.Generate(7, PublicName);
            using TlsClientHandshake client = Client(certificate, [old.Config]);
            using TlsServerHandshake server = Server(certificate, Options(current));

            TlsHandshakeException alert = RunHandshakeWithBrokenRetryConfigs(client, server);

            Assert.That(client.EchStatus, Is.EqualTo(EchStatus.Rejected));
            Assert.That(alert.Alert, Is.EqualTo(TlsAlert.DecodeError));
            Assert.That(alert.Message, Does.Contain("ECHConfigList"));
            Assert.That(client.EchRetryConfigs, Is.Null);
        }

        [Test]
        public void AServerWithoutEch_DisablesIt_AndTheClientEndsWithEchRequired()
        {
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey key = EchServerKey.Generate(7, PublicName);
            using TlsClientHandshake client = Client(certificate, [key.Config]);
            using TlsServerHandshake server = Server(certificate, ech: null);

            TlsHandshakeException alert = RunRejectedHandshake(client, server);

            Assert.That(alert.Alert, Is.EqualTo(TlsAlert.EchRequired));
            Assert.That(client.EchStatus, Is.EqualTo(EchStatus.Rejected));
            Assert.That(client.EchRetryConfigs, Is.Null, "No retry_configs: the server has ECH disabled (§6.1.6).");
        }

        [Test]
        public void ANotAcceptingServer_IsAuthenticatedForThePublicName_NotTheSecretOne()
        {
            // §6.1.7: the certificate has to be valid for the public name - one for the secret name
            // alone is refused, and its retry_configs are not taken.
            using ServerCertificate certificate = Certificate(SecretName);
            EchServerKey key = EchServerKey.Generate(7, PublicName);
            using TlsClientHandshake client = Client(certificate, [key.Config]);
            using TlsServerHandshake server = Server(certificate, Options(EchServerKey.Generate(9, PublicName)));

            client.Start();
            Pump(client, server);
            Assert.Throws(Is.InstanceOf<Exception>(), () => Pump(server, client));

            Assert.That(client.EchStatus, Is.EqualTo(EchStatus.Rejected));
            Assert.That(client.ServerCertificateValid, Is.False);
            Assert.That(client.EchRetryConfigs, Is.Null, "Retry configurations of an unauthenticated server are not used.");
        }

        [Test]
        public void AClientWithoutAUsableConfig_DoesNotOfferEch()
        {
            // A configuration with a mandatory extension this client does not know (§4.2): not usable,
            // and with no other - and no GREASE - the ClientHello goes out as it always did, the
            // secret name in it.
            using ServerCertificate certificate = Certificate(SecretName);
            EchServerKey key = EchServerKey.Generate(7, PublicName, extensions: [new EchConfigExtension(0x8001, Array.Empty<byte>())]);
            using TlsClientHandshake client = Client(certificate, [key.Config], greaseEch: false);
            using TlsServerHandshake server = Server(certificate, Options(key));

            List<byte[]> hellos = RunHandshake(client, server);

            Assert.That(client.EchStatus, Is.EqualTo(EchStatus.NotOffered));
            Assert.That(server.EchAccepted, Is.False);
            Assert.That(Contains(hellos[0], SecretName), Is.True);
            Assert.That(ClientHelloParser.TryParse(hellos[0], out ClientHelloInfo? info), Is.True);
            Assert.That(info!.EncryptedClientHello, Is.Null, "No encrypted_client_hello at all - not an empty one.");
        }

        [Test]
        public void AServerWithoutAnyConfiguration_SendsNoRetryConfigs_AndTheClientEndsWithEchRequired()
        {
            // A server given ECH options without a key has nothing to decrypt with and nothing to
            // retry with: it is a server without ECH, and sends no retry_configs - not an empty
            // ECHConfigList, which a client would have to refuse with decode_error (§4). Their
            // absence says: ECH is disabled here (§6.1.6).
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey offered = EchServerKey.Generate(7, PublicName);
            using TlsClientHandshake client = Client(certificate, [offered.Config]);
            using TlsServerHandshake server = Server(certificate, new EchServerOptions { Keys = [] });

            var e = RunRejectedHandshake(client, server);

            Assert.That(e.Alert, Is.EqualTo(TlsAlert.EchRequired));
            Assert.That(client.EchStatus, Is.EqualTo(EchStatus.Rejected));
            Assert.That(client.EchRetryConfigs, Is.Null);
        }

        #endregion

        #region GREASE (§6.2.1)

        /// <summary>
        /// The encrypted_client_hello of the first ClientHello a handshake sent.
        /// </summary>
        private static EchClientHelloExtension EchOf(byte[] clientHello)
        {
            Assert.That(ClientHelloParser.TryParse(clientHello, out ClientHelloInfo? info), Is.True);
            Assert.That(info!.EncryptedClientHello, Is.Not.Null, "An encrypted_client_hello.");
            return EchClientHelloExtension.Parse(info.EncryptedClientHello!);
        }

        [Test]
        public void AClientWithoutAConfig_SendsAGreaseExtension_ThatLooksLikeARealOne()
        {
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey key = EchServerKey.Generate(7, PublicName);

            using TlsClientHandshake greasing = Client(certificate, null);
            using TlsServerHandshake plain = Server(certificate, null);
            List<byte[]> greased = RunHandshake(greasing, plain);

            using TlsClientHandshake offering = Client(certificate, [key.Config]);
            using TlsServerHandshake server = Server(certificate, Options(key));
            List<byte[]> offered = RunHandshake(offering, server);

            Assert.That(greasing.EchGreased, Is.True);
            Assert.That(greasing.EchStatus, Is.EqualTo(EchStatus.NotOffered), "GREASE is not ECH.");
            Assert.That(offering.EchGreased, Is.False);

            EchClientHelloExtension grease = EchOf(greased[0]);
            EchClientHelloExtension real   = EchOf(offered[0]);
            Assert.That(grease.Type, Is.EqualTo(EchClientHelloType.Outer));
            Assert.That(grease.CipherSuite.Kdf, Is.EqualTo(HpkeKdfId.HkdfSha256));
            Assert.That(grease.CipherSuite.Aead, Is.AnyOf(HpkeAeadId.Aes128Gcm, HpkeAeadId.ChaCha20Poly1305));
            Assert.That(grease.Enc.Length, Is.EqualTo(real.Enc.Length), "An X25519 key, as enc is.");
            Assert.That(grease.Payload.Length, Is.EqualTo(real.Payload.Length),
                        "As long as the sealed ClientHelloInner of the same hello would be.");
        }

        [Test]
        public void AGreasingClient_IgnoresTheRetryConfigs_OfAServerWithEch()
        {
            // The server takes the GREASE for an ECH it cannot decrypt and hands out its
            // configurations: the client checks them for their syntax and does not keep them.
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey key = EchServerKey.Generate(7, PublicName);
            using TlsClientHandshake client = Client(certificate, null);
            using TlsServerHandshake server = Server(certificate, Options(key));

            RunHandshake(client, server);

            Assert.That(client.EchGreased, Is.True);
            Assert.That(client.EchStatus, Is.EqualTo(EchStatus.NotOffered));
            Assert.That(client.EchRetryConfigs, Is.Null);
            Assert.That(server.EchAccepted, Is.False);
            Assert.That(server.ServerName, Is.EqualTo(SecretName));
        }

        [Test]
        public void AGreasingClient_RefusesRetryConfigsThatAreNotAnEchConfigList()
        {
            // Ignored, the retry_configs that answer a GREASE extension are checked for their syntax
            // all the same: where they are not an ECHConfigList, the client aborts with decode_error
            // (§6.2.1), as it would after a real offer.
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey key = EchServerKey.Generate(7, PublicName);
            using TlsClientHandshake client = Client(certificate, null);
            using TlsServerHandshake server = Server(certificate, Options(key));

            TlsHandshakeException alert = RunHandshakeWithBrokenRetryConfigs(client, server);

            Assert.That(client.EchGreased, Is.True);
            Assert.That(client.EchStatus, Is.EqualTo(EchStatus.NotOffered));
            Assert.That(alert.Alert, Is.EqualTo(TlsAlert.DecodeError));
            Assert.That(alert.Message, Does.Contain("ECHConfigList"));
        }

        [Test]
        public void AGreasingClient_SendsTheSameExtension_InItsSecondClientHello()
        {
            using ServerCertificate certificate = Certificate(SecretName);
            using TlsClientHandshake client = Client(certificate, null, keyShareGroups: [NamedGroup.Secp256r1]);
            using TlsServerHandshake server = Server(certificate, null, preferredGroups: [NamedGroup.X25519]);

            List<byte[]> hellos = RunHandshake(client, server);

            Assert.That(hellos, Has.Count.EqualTo(2), "A HelloRetryRequest in between.");
            Assert.That(ClientHelloParser.TryParse(hellos[0], out ClientHelloInfo? first), Is.True);
            Assert.That(ClientHelloParser.TryParse(hellos[1], out ClientHelloInfo? second), Is.True);
            Assert.That(second!.EncryptedClientHello, Is.EqualTo(first!.EncryptedClientHello));
        }

        [Test]
        public void AGreasingClient_RefusesAHelloRetryRequestConfirmation_OfTheWrongLength()
        {
            using ServerCertificate certificate = Certificate(SecretName);
            using TlsClientHandshake client = Client(certificate, null, keyShareGroups: [NamedGroup.Secp256r1]);
            client.Start();
            Assert.That(client.TryGetOutgoingCrypto(out _, out _), Is.True);

            byte[] hrr = ServerHello.BuildHelloRetryRequest(CipherSuite.Aes128GcmSha256, NamedGroup.X25519, new byte[7]);

            var e = Assert.Throws<TlsHandshakeException>(() => client.ProvideCrypto(EncryptionLevel.Initial, hrr));
            Assert.That(e!.Alert, Is.EqualTo(TlsAlert.DecodeError));
        }

        [Test]
        public void AGreasingClient_IgnoresAHelloRetryRequestConfirmation_OfTheRightLength()
        {
            using ServerCertificate certificate = Certificate(SecretName);
            using TlsClientHandshake client = Client(certificate, null, keyShareGroups: [NamedGroup.Secp256r1]);
            client.Start();
            Assert.That(client.TryGetOutgoingCrypto(out _, out _), Is.True);

            client.ProvideCrypto(EncryptionLevel.Initial,
                                 ServerHello.BuildHelloRetryRequest(CipherSuite.Aes128GcmSha256, NamedGroup.X25519, new byte[8]));

            Assert.That(client.EchStatus, Is.EqualTo(EchStatus.NotOffered));
            Assert.That(client.TryGetOutgoingCrypto(out EncryptionLevel level, out _), Is.True, "A second ClientHello.");
            Assert.That(level, Is.EqualTo(EncryptionLevel.Initial));
        }

        [Test]
        public void AClientToldNotToGrease_SendsNoEncryptedClientHello()
        {
            using ServerCertificate certificate = Certificate(SecretName);
            using TlsClientHandshake client = Client(certificate, null, greaseEch: false);
            using TlsServerHandshake server = Server(certificate, null);

            List<byte[]> hellos = RunHandshake(client, server);

            Assert.That(client.EchGreased, Is.False);
            Assert.That(ClientHelloParser.TryParse(hellos[0], out ClientHelloInfo? info), Is.True);
            Assert.That(info!.EncryptedClientHello, Is.Null);
        }

        #endregion

        #region What a server refuses (§7)

        /// <summary>
        /// A ClientHello with a key share for X25519 and the given encrypted_client_hello payload.
        /// </summary>
        private static byte[] PlainClientHello(byte[]? echPayload, NamedGroup group = NamedGroup.X25519)
        {
            using IKeyExchange kex = KeyExchange.Create(group);
            return ClientHello.Build(new ClientHelloOptions
            {
                ServerName = PublicName,
                KeyShares = [new KeyShareEntry(group, kex.PublicKey)],
                QuicTransportParameters = TransportParameters,
                EncryptedClientHello = echPayload,
            });
        }

        [Test]
        public void AnInnerFromTheNetwork_IsIllegalParameter()
        {
            using ServerCertificate certificate = Certificate(PublicName);
            using TlsServerHandshake server = Server(certificate, Options(EchServerKey.Generate(7, PublicName)));

            var e = Assert.Throws<TlsHandshakeException>(
                        () => server.ProvideCrypto(EncryptionLevel.Initial, PlainClientHello(EchClientHelloExtension.InnerPayload)));
            Assert.That(e!.Alert, Is.EqualTo(TlsAlert.IllegalParameter));
        }

        /// <summary>
        /// A ClientHelloOuter sealed for <paramref name="key"/> as a client would, around a
        /// ClientHelloInner that a client would not send: with or without the inner extension, and
        /// changed by <paramref name="change"/> before it is encoded.
        /// </summary>
        private static byte[] SealedOuter(EchServerKey key, bool innerExtension = true, Action<byte[], ClientHelloLayout>? change = null)
        {
            using IKeyExchange kex = KeyExchange.Create(NamedGroup.X25519);
            KeyShareEntry[] shares = [new(NamedGroup.X25519, kex.PublicKey)];
            var suite = new HpkeSymmetricCipherSuite(HpkeKdfId.HkdfSha256, HpkeAeadId.Aes128Gcm);

            byte[] inner = ClientHello.Build(new ClientHelloOptions
            {
                ServerName = SecretName,
                KeyShares = shares,
                QuicTransportParameters = TransportParameters,
                EncryptedClientHello = innerExtension ? EchClientHelloExtension.InnerPayload : null,
            });
            Assert.That(ClientHelloLayout.TryReadMessage(inner, out ClientHelloLayout? innerLayout), Is.True);
            change?.Invoke(inner, innerLayout!);
            byte[] encoded = EchCodec.EncodeInner(inner, [], 0);

            Assert.That(HpkeSuites.TryCreate(key.Config.KemId, suite, out HpkeSuite? hpkeSuite), Is.True);
            using Hpke publicKey = Hpke.ImportEncapsulationKey(hpkeSuite!, key.Config.PublicKey.Span);
            using HpkeSender sender = publicKey.CreateSender(out byte[] enc, EchCodec.HpkeInfo(key.Config));

            int payloadLength = encoded.Length + EchCodec.AeadTagLength;
            byte[] outer = ClientHello.Build(new ClientHelloOptions
            {
                ServerName = PublicName,
                KeyShares = shares,
                QuicTransportParameters = TransportParameters,
                EncryptedClientHello = EchClientHelloExtension.Outer(suite, key.Config.ConfigId, enc, new byte[payloadLength]),
            });
            Assert.That(ClientHelloLayout.TryReadMessage(outer, out ClientHelloLayout? layout), Is.True);
            (int offset, int length) = EchCodec.PayloadPosition(layout!, payloadLength);
            byte[] aad = EchCodec.OuterAad(outer, offset, length);
            sender.Seal(encoded, aad).CopyTo(outer, offset);
            return outer;
        }

        [Test]
        public void AnOuterSealedByHand_IsDecrypted()
        {
            // The control for the two below: as it is, the server takes it.
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey key = EchServerKey.Generate(7, PublicName);
            using TlsServerHandshake server = Server(certificate, Options(key));

            server.ProvideCrypto(EncryptionLevel.Initial, SealedOuter(key));

            Assert.That(server.EchAccepted, Is.True);
            Assert.That(server.ServerName, Is.EqualTo(SecretName));
        }

        [Test]
        public void AnInnerWithoutTheInnerExtension_IsIllegalParameter()
        {
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey key = EchServerKey.Generate(7, PublicName);
            using TlsServerHandshake server = Server(certificate, Options(key));

            var e = Assert.Throws<TlsHandshakeException>(
                        () => server.ProvideCrypto(EncryptionLevel.Initial, SealedOuter(key, innerExtension: false)));
            Assert.That(e!.Alert, Is.EqualTo(TlsAlert.IllegalParameter));
        }

        [Test]
        public void AnInnerThatOffersTls12_IsIllegalParameter()
        {
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey key = EchServerKey.Generate(7, PublicName);
            using TlsServerHandshake server = Server(certificate, Options(key));

            // supported_versions: [0x0304] becomes [0x0303].
            byte[] outer = SealedOuter(key, change: (inner, layout) =>
                               inner[layout.Find((ushort)ExtensionType.SupportedVersions)!.Value.DataStart + 2] = 0x03);

            var e = Assert.Throws<TlsHandshakeException>(() => server.ProvideCrypto(EncryptionLevel.Initial, outer));
            Assert.That(e!.Alert, Is.EqualTo(TlsAlert.IllegalParameter));
        }

        [Test]
        public void AnOuterThatWasChangedOnTheWay_IsNotDecrypted()
        {
            // §5.2: the outer is the AAD - one changed byte, and the inner does not open; the server
            // goes on with the outer.
            using ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey key = EchServerKey.Generate(7, PublicName);
            using TlsClientHandshake client = Client(certificate, [key.Config]);
            using TlsServerHandshake server = Server(certificate, Options(key));

            client.Start();
            Assert.That(client.TryGetOutgoingCrypto(out EncryptionLevel level, out byte[] hello), Is.True);
            hello[4 + 2] ^= 0x01;                                                  // the outer's random
            server.ProvideCrypto(level, hello);

            Assert.That(server.EchAccepted, Is.False);
            Assert.That(server.ServerName, Is.EqualTo(PublicName));
        }

        /// <summary>
        /// The server's state after the first, accepted ClientHelloOuter and its HelloRetryRequest -
        /// and the second ClientHelloOuter the client sent in answer.
        /// </summary>
        private static (TlsServerHandshake Server, byte[] SecondHello, ServerCertificate Certificate, TlsClientHandshake Client)
            AfterHelloRetryRequest()
        {
            ServerCertificate certificate = Certificate(SecretName, PublicName);
            EchServerKey key = EchServerKey.Generate(7, PublicName);
            TlsClientHandshake client = Client(certificate, [key.Config], keyShareGroups: [NamedGroup.Secp256r1]);
            TlsServerHandshake server = Server(certificate, Options(key), preferredGroups: [NamedGroup.X25519]);

            client.Start();
            Pump(client, server);
            Assert.That(server.SentHelloRetryRequest && server.EchAccepted, Is.True);
            Pump(server, client);
            Assert.That(client.TryGetOutgoingCrypto(out _, out byte[] second), Is.True);
            return (server, second, certificate, client);
        }

        [Test]
        public void ASecondOuterWithoutEch_AfterItWasAccepted_IsMissingExtension()
        {
            var (server, _, certificate, client) = AfterHelloRetryRequest();
            using (server) using (certificate) using (client)
            {
                var e = Assert.Throws<TlsHandshakeException>(
                            () => server.ProvideCrypto(EncryptionLevel.Initial, PlainClientHello(null)));
                Assert.That(e!.Alert, Is.EqualTo(TlsAlert.MissingExtension));
            }
        }

        [Test]
        public void ASecondOuterWithAnEnc_IsIllegalParameter()
        {
            var (server, _, certificate, client) = AfterHelloRetryRequest();
            using (server) using (certificate) using (client)
            {
                byte[] withEnc = EchClientHelloExtension.Outer(new(HpkeKdfId.HkdfSha256, HpkeAeadId.Aes128Gcm), 7,
                                                               new byte[32], new byte[64]);
                var e = Assert.Throws<TlsHandshakeException>(
                            () => server.ProvideCrypto(EncryptionLevel.Initial, PlainClientHello(withEnc, NamedGroup.X25519)));
                Assert.That(e!.Alert, Is.EqualTo(TlsAlert.IllegalParameter));
            }
        }

        [Test]
        public void ASecondOuterThatDoesNotDecrypt_IsDecryptError()
        {
            var (server, second, certificate, client) = AfterHelloRetryRequest();
            using (server) using (certificate) using (client)
            {
                second[^1] ^= 0x01;                                                // the last byte of the payload
                var e = Assert.Throws<TlsHandshakeException>(() => server.ProvideCrypto(EncryptionLevel.Initial, second));
                Assert.That(e!.Alert, Is.EqualTo(TlsAlert.DecryptError));
            }
        }

        #endregion

        #region Keys

        [Test]
        public void AServerKey_IsKeptAndRestored()
        {
            EchServerKey key = EchServerKey.Generate(3, PublicName);
            EchServerKey restored = EchServerKey.FromPrivateKey(key.Config, key.ExportPrivateKey());
            Assert.That(restored.Config, Is.SameAs(key.Config));

            EchServerKey other = EchServerKey.Generate(3, PublicName);
            Assert.Throws<ArgumentException>(() => EchServerKey.FromPrivateKey(key.Config, other.ExportPrivateKey()));
        }

        [Test]
        public void TheOptions_PublishTheConfigsOfTheirKeys()
        {
            EchServerKey a = EchServerKey.Generate(1, PublicName);
            EchServerKey b = EchServerKey.Generate(2, PublicName);
            var options = new EchServerOptions { Keys = [a, b] };

            Assert.That(EchConfigList.TryParse(options.EncodeConfigList(), out List<EchConfig> configs), Is.True);
            Assert.That(configs.Select(config => config.ConfigId), Is.EqualTo(new byte[] { 1, 2 }));

            var newestOnly = new EchServerOptions { Keys = [a, b], RetryConfigs = [b.Config] };
            Assert.That(EchConfigList.TryParse(newestOnly.EncodeConfigList(), out configs), Is.True);
            Assert.That(configs.Select(config => config.ConfigId), Is.EqualTo(new byte[] { 2 }));
        }

        #endregion

    }

}
