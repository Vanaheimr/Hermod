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

using System.Text;

using Org.BouncyCastle.Bcpg;
using Org.BouncyCastle.Bcpg.OpenPgp;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// What the keys say of themselves - revoked, expired, for what they are (RFC 9580 §5.2.1,
    /// §5.2.3) -, and the packets around a signature or a ciphertext: several signatures, marker
    /// packets, a passphrase beside the recipients' keys, a transfer encoding.
    /// </summary>
    public sealed partial class PgpMimeTests
    {

        #region Keys with a past

        private const Int32 Certify  = 0x01;
        private const Int32 Signs    = 0x02;
        private const Int32 Encrypts = 0x04 | 0x08;

        private static readonly DateTime Today = DateTime.UtcNow;

        /// <summary>
        /// RSA key pairs are slow to make: a few, each used in many rings - at most once in one.
        /// </summary>
        private static readonly Lazy<AsymmetricCipherKeyPair>[] Pairs
            = [ .. Enumerable.Range(0, 3).Select(_ => new Lazy<AsymmetricCipherKeyPair>(() => {
                                                          var rsa = new RsaKeyPairGenerator();
                                                          rsa.Init(new RsaKeyGenerationParameters(BigInteger.ValueOf(0x10001), new SecureRandom(), 2048, 25));
                                                          return rsa.GenerateKeyPair();
                                                      })) ];

        private static PgpSignatureSubpacketVector Hashed(Int32 Flags, DateTime SignedAt, TimeSpan? ValidFor)
        {
            var packets = new PgpSignatureSubpacketGenerator();
            packets.SetSignatureCreationTime(false, SignedAt);
            packets.SetKeyFlags(true, Flags);
            if (ValidFor is { } validFor)
                packets.SetKeyExpirationTime(true, (Int64) validFor.TotalSeconds);
            return packets.Generate();
        }

        /// <summary>
        /// Alice's ring: a primary key with the flags given and a subkey for each of the others,
        /// made 400 days ago, each valid for the time given, or for ever.
        /// </summary>
        private static (PgpSecretKeyRing Secret, PgpPublicKeyRing Public) Ring(Int32 PrimaryFlags, TimeSpan? ValidFor = null, params (Int32 Flags, TimeSpan? ValidFor)[] Subkeys)
        {

            var made      = Today.AddDays(-400);
            var generator = new PgpKeyRingGenerator(PgpSignature.PositiveCertification,
                                                    new PgpKeyPair(PublicKeyAlgorithmTag.RsaGeneral, Pairs[0].Value, made),
                                                    "Alice <alice@example.com>", SymmetricKeyAlgorithmTag.Aes256, Passphrase.ToCharArray(),
                                                    true, Hashed(PrimaryFlags, made, ValidFor), null, new SecureRandom());

            for (var i = 0; i < Subkeys.Length; i++)
            {
                var pair = new PgpKeyPair(PublicKeyAlgorithmTag.RsaGeneral, Pairs[i + 1].Value, made.AddSeconds(i + 1));
                if (Subkeys[i].Flags == Signs)
                    generator.AddSubKey(pair, Hashed(Subkeys[i].Flags, made, Subkeys[i].ValidFor), null, HashAlgorithmTag.Sha256, HashAlgorithmTag.Sha256);
                else
                    generator.AddSubKey(pair, Hashed(Subkeys[i].Flags, made, Subkeys[i].ValidFor), null, HashAlgorithmTag.Sha256);
            }

            return (generator.GenerateSecretKeyRing(), generator.GeneratePublicKeyRing());

        }

        private static PgpSecretKey Key(PgpSecretKeyRing Ring, Int32 Index)
            => Ring.GetSecretKeys().Cast<PgpSecretKey>().ElementAt(Index);

        private static PgpPublicKey Key(PgpPublicKeyRing Ring, Int32 Index)
            => Ring.GetPublicKeys().Cast<PgpPublicKey>().ElementAt(Index);

        /// <summary>
        /// The ring with one of its keys revoked (RFC 9580 §5.2.1.11, §5.2.1.12) - by its primary
        /// key, or by somebody else's.
        /// </summary>
        private static PgpPublicKeyRing Revoked(PgpPublicKeyRing Ring, Int32 Index, PgpSecretKeyRing By, RevocationReasonTag Reason, DateTime At)
        {

            var signer    = Key(By, 0);
            var key       = Key(Ring, Index);
            var generator = new PgpSignatureGenerator(signer.PublicKey.Algorithm, HashAlgorithmTag.Sha256);
            var packets   = new PgpSignatureSubpacketGenerator();

            packets.SetSignatureCreationTime(false, At);
            packets.SetRevocationReason(false, Reason, "");

            generator.InitSign(Index == 0 ? PgpSignature.KeyRevocation : PgpSignature.SubkeyRevocation, signer.ExtractPrivateKey(Passphrase.ToCharArray()));
            generator.SetHashedSubpackets(packets.Generate());

            return PgpPublicKeyRing.InsertPublicKey(Ring, PgpPublicKey.AddCertification(key, Index == 0
                                                                                                 ? generator.GenerateCertification(key)
                                                                                                 : generator.GenerateCertification(Key(Ring, 0), key)));

        }

        private static PgpSignature SignatureOf(Byte[] Data, PgpSecretKey Key, DateTime At, TimeSpan? ValidFor = null)
        {

            var generator = new PgpSignatureGenerator(Key.PublicKey.Algorithm, HashAlgorithmTag.Sha256);
            var packets   = new PgpSignatureSubpacketGenerator();

            packets.SetSignatureCreationTime(false, At);
            if (ValidFor is { } validFor)
                packets.SetSignatureExpirationTime(true, (Int64) validFor.TotalSeconds);

            generator.InitSign(PgpSignature.BinaryDocument, Key.ExtractPrivateKey(Passphrase.ToCharArray()));
            generator.SetHashedSubpackets(packets.Generate());
            generator.Update(Data);

            return generator.Generate();

        }

        private static Byte[] Packets(params Object[] Packets)
        {

            using var output = new MemoryStream();

            foreach (var packet in Packets)
            {
                if (packet is PgpSignature signature)
                    signature.Encode(output);
                else
                    output.Write((Byte[]) packet);
            }

            return output.ToArray();

        }

        /// <summary>
        /// A Marker packet (RFC 9580 §5.8): its type ID 10 in the OpenPGP format, three octets, "PGP".
        /// </summary>
        private static readonly Byte[] Marker10 = [ 0xCA, 3, (Byte) 'P', (Byte) 'G', (Byte) 'P' ];

        private static PgpVerificationStatus Verified(Byte[] Signatures, PgpPublicKeyRing Sender)
            => Parse(SignedMessage(ForeignSignedPart, SignaturePart(Armor(Signatures)))).VerifyPgpSignature(Sender).Status;

        private static Byte[] Foreign
            => Encoding.ASCII.GetBytes(ForeignSignedPart);

        #endregion


        #region G-7: a signature, a ciphertext in a transfer encoding

        /// <summary>
        /// The armor in base64, or in quoted-printable - which has to encode "=", and may encode
        /// any other octet (RFC 2045 §6.7, rule 1): here the first of every long line.
        /// </summary>
        private static String Encoded(String Armored, String Encoding)
        {

            var lines = Armored.Replace("\r\n", "\n").TrimEnd().Split('\n');

            return Encoding == "base64"
                       ? Convert.ToBase64String(System.Text.Encoding.ASCII.GetBytes(String.Join("\r\n", lines)), Base64FormattingOptions.InsertLineBreaks)
                       : String.Join("\r\n", lines.Select(line => line.Length > 60
                                                                       ? $"={(Int32) line[0]:X2}" + line[1..].Replace("=", "=3D")
                                                                       : line.Replace("=", "=3D")));

        }

        private const String RFC2049_2 = "RFC 2049 §2: a MIME-conformant mail user agent MUST \"Recognize the Content-Transfer-Encoding header field and decode all received data encoded by either quoted-printable or base64 implementations\"; RFC 3156 §3: \"it would be wise for an implementation to accept messages with any content-transfer-encoding\"";

        [TestCase("quoted-printable")]
        [TestCase("base64")]
        [Description(RFC2049_2 + " - a signature part whose armor is in quoted-printable or in base64 verifies")]
        public void A_signature_in_a_transfer_encoding_verifies(String Encoding)
        {

            var part = $"Content-Type: application/pgp-signature; name=\"signature.asc\"\r\nContent-Transfer-Encoding: {Encoding}\r\n\r\n" + Encoded(Sign(Foreign, alice), Encoding);

            Assert.That(Parse(SignedMessage(ForeignSignedPart, part)).VerifyPgpSignature(alicePub).Status, Is.EqualTo(PgpVerificationStatus.Valid));

        }


        [TestCase("quoted-printable")]
        [TestCase("base64")]
        [Description(RFC2049_2 + " - a ciphertext part whose armor is in quoted-printable or in base64 is decrypted")]
        public void A_ciphertext_in_a_transfer_encoding_is_decrypted(String Encoding)
        {

            var message = EncryptedMessage(Encoded(Armor(EncryptToBob(InnerPart("Secret."))), Encoding)).
                              Replace("Content-Type: application/octet-stream\r\n", $"Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: {Encoding}\r\n");

            Assert.That(String.Join("\r\n", Parse(message).DecryptPgp(bob, Passphrase).ToText()), Does.Contain("Secret."));

        }

        #endregion

        #region G-8: signatures of keys that are not to be used, and signatures that expired

        /// <summary>
        /// Signatures that verify, mathematically, and are none to rely on.
        /// </summary>
        public static IEnumerable<TestCaseData> NotToBeRelied()
        {

            var day = TimeSpan.FromDays(1);

            yield return new TestCaseData(() => {
                             var (secret, key) = Ring(Certify | Signs);
                             return (SignatureOf(Foreign, Key(secret, 0), Today), Revoked(key, 0, secret, RevocationReasonTag.KeyCompromised, Today.AddDays(-10)));
                         }).SetArgDisplayNames("a revoked key");

            yield return new TestCaseData(() => {
                             var (secret, key) = Ring(Certify | Signs);
                             return (SignatureOf(Foreign, Key(secret, 0), Today.AddDays(-20)), Revoked(key, 0, secret, RevocationReasonTag.KeyCompromised, Today.AddDays(-10)));
                         }).SetArgDisplayNames("a key revoked later, for a compromise");

            yield return new TestCaseData(() => {
                             var (secret, key) = Ring(Certify | Signs);
                             return (SignatureOf(Foreign, Key(secret, 0), Today), Revoked(key, 0, secret, RevocationReasonTag.KeyRetired, Today.AddDays(-10)));
                         }).SetArgDisplayNames("a key retired before");

            yield return new TestCaseData(() => {
                             var (secret, key) = Ring(Certify, null, (Signs, null));
                             return (SignatureOf(Foreign, Key(secret, 1), Today), Revoked(key, 1, secret, RevocationReasonTag.KeyCompromised, Today.AddDays(-10)));
                         }).SetArgDisplayNames("a revoked subkey");

            yield return new TestCaseData(() => {
                             var (secret, key) = Ring(Certify, null, (Signs, null));
                             return (SignatureOf(Foreign, Key(secret, 1), Today), Revoked(key, 0, secret, RevocationReasonTag.KeyCompromised, Today.AddDays(-10)));
                         }).SetArgDisplayNames("a subkey of a revoked key");

            yield return new TestCaseData(() => {
                             var (secret, key) = Ring(Certify | Signs, 300 * day);
                             return (SignatureOf(Foreign, Key(secret, 0), Today), key);
                         }).SetArgDisplayNames("an expired key");

            yield return new TestCaseData(() => {
                             var (secret, key) = Ring(Certify, null, (Signs, 300 * day));
                             return (SignatureOf(Foreign, Key(secret, 1), Today), key);
                         }).SetArgDisplayNames("an expired subkey");

            yield return new TestCaseData(() => {
                             var (secret, key) = Ring(Certify | Signs);
                             return (SignatureOf(Foreign, Key(secret, 0), Today.AddDays(-20), 10 * day), key);
                         }).SetArgDisplayNames("a signature that expired");

            yield return new TestCaseData(() => {
                             var (secret, key) = Ring(Certify | Signs, null, (Encrypts, null));
                             return (SignatureOf(Foreign, Key(secret, 1), Today), key);
                         }).SetArgDisplayNames("a subkey for encryption");

        }

        [TestCaseSource(nameof(NotToBeRelied))]
        [Description("RFC 9580 §5.2.1.11: \"A revoked key is not to be used\", §5.2.1.12: \"A revoked subkey is not to be used\", §5.2.3.31: \"If a key has been revoked because of a compromise, all signatures created by that key are suspect\"; §5.2.3.13: \"The validity period of the key\", §5.2.3.18: \"The validity period of the signature\"; §5.2.3.29: the flag 0x02, \"This key may be used to sign data\", and \"the unstated flags are considered to be zero\" - a signature of such a key is not reported as valid")]
        public void A_signature_of_a_key_not_to_be_used_is_not_reported_as_valid(Func<(PgpSignature Signature, PgpPublicKeyRing Sender)> Case)
        {

            var (signature, sender) = Case();

            Assert.That(Verified(Packets(signature), sender), Is.Not.EqualTo(PgpVerificationStatus.Valid));

        }


        [Test(Description = "RFC 9580 §5.2.1.11, for the combined method of RFC 3156 §6.2: a signature inside the encryption, made with a revoked key, is not reported as valid")]
        public void A_signature_of_a_revoked_key_inside_the_encryption_is_not_reported_as_valid()
        {

            var (secret, key) = Ring(Certify | Signs);
            var message       = Parse(EncryptedMessage(Armor(EncryptToBob(InnerPart("Secret."), SignedBy: secret))));
            var revoked       = Revoked(key, 0, secret, RevocationReasonTag.KeyCompromised, Today.AddDays(-10));

            Assert.Multiple(() => {
                Assert.That(message.DecryptAndVerifyPgp(bob, Passphrase, key).    IsSignatureValid, Is.True);
                Assert.That(message.DecryptAndVerifyPgp(bob, Passphrase, revoked).IsSignatureValid, Is.False);
            });

        }


        /// <summary>
        /// Their neighbours, which hold.
        /// </summary>
        public static IEnumerable<TestCaseData> ToBeRelied()
        {

            var day = TimeSpan.FromDays(1);

            yield return new TestCaseData(() => {
                             var (secret, key) = Ring(Certify | Signs, 500 * day);
                             return (SignatureOf(Foreign, Key(secret, 0), Today), key);
                         }).SetArgDisplayNames("a key not yet expired");

            yield return new TestCaseData(() => {
                             var (secret, key) = Ring(Certify | Signs, 300 * day);
                             return (SignatureOf(Foreign, Key(secret, 0), Today.AddDays(-200)), key);
                         }).SetArgDisplayNames("a key that expired since");

            yield return new TestCaseData(() => {
                             var (secret, key) = Ring(Certify | Signs);
                             return (SignatureOf(Foreign, Key(secret, 0), Today.AddDays(-20)), Revoked(key, 0, secret, RevocationReasonTag.KeySuperseded, Today.AddDays(-10)));
                         }).SetArgDisplayNames("a key superseded since");

            yield return new TestCaseData(() => {
                             var (secret, key) = Ring(Certify, null, (Signs, null));
                             return (SignatureOf(Foreign, Key(secret, 1), Today), key);
                         }).SetArgDisplayNames("a subkey to sign");

            yield return new TestCaseData(() => {
                             var (secret, key) = Ring(Certify | Signs);
                             return (SignatureOf(Foreign, Key(secret, 0), Today.AddDays(-20), 30 * day), key);
                         }).SetArgDisplayNames("a signature not yet expired");

            yield return new TestCaseData(() => {
                             var (secret, key) = Ring(Certify | Signs);
                             var (other,  _)   = KeyRing("Mallory <mallory@example.net>");
                             return (SignatureOf(Foreign, Key(secret, 0), Today), Revoked(key, 0, other, RevocationReasonTag.KeyCompromised, Today.AddDays(-10)));
                         }).SetArgDisplayNames("a key revoked by somebody else");

        }

        [TestCaseSource(nameof(ToBeRelied))]
        [Description("RFC 9580 §5.2.3.31: \"if it was merely superseded or retired, old signatures are still valid\"; §5.2.1.11: \"Only Revocation Signatures by the key being revoked, or by a (deprecated) Revocation Key, should be considered valid Revocation Signatures\"; §5.2.3.13, §5.2.3.18 - and a key that expired was valid when it signed")]
        public void A_signature_made_while_its_key_was_to_be_used_is_valid(Func<(PgpSignature Signature, PgpPublicKeyRing Sender)> Case)
        {

            var (signature, sender) = Case();

            Assert.That(Verified(Packets(signature), sender), Is.EqualTo(PgpVerificationStatus.Valid));

        }

        #endregion

        #region G-9: several signatures, and marker packets

        [TestCase("the sender's first")]
        [TestCase("the sender's second")]
        [TestCase("a marker before it")]
        [Description("RFC 9580 §10.4: \"These detached signatures are simply one or more Signature packets stored separately from the data for which they are a signature. In addition, a Marker packet (Section 5.8) and a Padding packet (Section 5.14) can appear anywhere in the sequence\"; §5.8: a marker \"MUST be ignored when received\" - the sender's signature is found, whatever stands before it")]
        public void The_senders_signature_is_found_among_the_packets(String Order)
        {

            var senders = SignatureOf(Foreign, alice.  GetSecretKey(), Today);
            var another = SignatureOf(Foreign, mallory.GetSecretKey(), Today);

            Assert.That(Verified(Order switch {
                                     "the sender's first"   => Packets(senders, another),
                                     "the sender's second"  => Packets(another, senders),
                                     _                      => Packets(Marker10, senders)
                                 }, alicePub),
                        Is.EqualTo(PgpVerificationStatus.Valid));

        }


        [Test(Description = "RFC 9580 §10.4 (a guard): of several signatures none by the sender, the message is not reported as signed by the sender; nor is it with one of the sender's over something else")]
        public void Several_signatures_of_others_are_not_the_senders()
        {
            Assert.Multiple(() => {
                Assert.That(Verified(Packets(SignatureOf(Foreign, mallory.GetSecretKey(), Today), SignatureOf(Foreign, bob.GetSecretKey(), Today)), alicePub),
                            Is.Not.EqualTo(PgpVerificationStatus.Valid));
                Assert.That(Verified(Packets(SignatureOf(Foreign, mallory.GetSecretKey(), Today), SignatureOf(InnerPart(), alice.GetSecretKey(), Today)), alicePub),
                            Is.Not.EqualTo(PgpVerificationStatus.Valid));
            });
        }


        /// <summary>
        /// An OpenPGP message to Bob, its literal data signed by each of the given keys in turn,
        /// with a marker packet before or after the one-pass signatures - and, if asked, a
        /// passphrase that opens it, too.
        /// </summary>
        private Byte[] SealedToBob(Byte[] Plaintext, PgpSecretKeyRing[] Signers, Boolean MarkerInside = false, Boolean WithPassphrase = false)
        {

            using var output = new MemoryStream();

            var encryption = new PgpEncryptedDataGenerator(SymmetricKeyAlgorithmTag.Aes256, true, new SecureRandom());
            if (WithPassphrase)
                encryption.AddMethodUtf8("another way in".ToCharArray(), HashAlgorithmTag.Sha256);
            encryption.AddMethod(EncryptionKey(bobPub));

            using (var encrypted = encryption.Open(output, new Byte[1 << 12]))
            {

                if (MarkerInside)
                    encrypted.Write(Marker10);

                var generators = Signers.Select(ring => {
                                                    var key       = ring.GetSecretKey();
                                                    var generator = new PgpSignatureGenerator(key.PublicKey.Algorithm, HashAlgorithmTag.Sha256);
                                                    generator.InitSign(PgpSignature.BinaryDocument, key.ExtractPrivateKey(Passphrase.ToCharArray()));
                                                    return generator;
                                                }).ToList();

                for (var i = 0; i < generators.Count; i++)
                    generators[i].GenerateOnePassVersion(isNested: i < generators.Count - 1).Encode(encrypted);

                using (var literal = new PgpLiteralDataGenerator().Open(encrypted, PgpLiteralData.Binary, "", Plaintext.Length, DateTime.UtcNow))
                    literal.Write(Plaintext);

                foreach (var generator in Enumerable.Reverse(generators))
                {
                    generator.Update(Plaintext);
                    generator.Generate().Encode(encrypted);
                }

            }

            return output.ToArray();

        }

        [TestCase("alice")]
        [TestCase("alice mallory")]
        [TestCase("mallory alice")]
        [Description("RFC 9580 §5.4: \"if a message contains more than one one-pass signature, then the Signature packets bracket the message; that is, the first Signature packet after the message corresponds to the last One-Pass Signature packet and the final Signature packet corresponds to the first One-Pass Signature packet\" - a message two have signed is the sender's, whoever came first")]
        public void The_senders_signature_is_found_among_several_inside_the_encryption(String Signers)
        {

            var rings  = Signers.Split(' ').Select(name => name == "alice" ? alice : mallory).ToArray();
            var result = Parse(EncryptedMessage(Armor(SealedToBob(InnerPart("Secret."), rings)))).DecryptAndVerifyPgp(bob, Passphrase, alicePub);

            Assert.Multiple(() => {
                Assert.That(result.Signature.Status,                    Is.EqualTo(PgpVerificationStatus.Valid));
                Assert.That(String.Join("\r\n", result.Body.ToText()),  Does.Contain("Secret."));
            });

        }


        [TestCase(false, false)]
        [TestCase(true,  false)]
        [TestCase(false, true)]
        [Description("RFC 9580 §5.8: a Marker packet \"MUST be ignored when received\"; §5.1: \"Zero or more PKESK packets and/or SKESK packets (Section 5.3) precede an encryption container\" - a message with a marker inside, or one a passphrase opens as well as Bob's key, is decrypted with Bob's key")]
        public void A_message_with_other_packets_is_decrypted(Boolean MarkerInside, Boolean WithPassphrase)
        {

            var result = Parse(EncryptedMessage(Armor(SealedToBob(InnerPart("Secret."), [ alice ], MarkerInside, WithPassphrase)))).DecryptAndVerifyPgp(bob, Passphrase, alicePub);

            Assert.Multiple(() => {
                Assert.That(result.Signature.Status,                    Is.EqualTo(PgpVerificationStatus.Valid));
                Assert.That(String.Join("\r\n", result.Body.ToText()),  Does.Contain("Secret."));
            });

        }

        #endregion

        #region G-10: the keys Hermod signs with and encrypts to

        /// <summary>
        /// The IDs of the keys a message of Hermod's is encrypted to.
        /// </summary>
        private static List<Int64> EncryptedTo(String Message)
        {

            var armored     = Entity(Multipart(Message).Parts[1]).Body;
            using var input = PgpUtilities.GetDecoderStream(new MemoryStream(Encoding.ASCII.GetBytes(armored)));

            return [ .. ((PgpEncryptedDataList) new PgpObjectFactory(input).NextPgpObject()).GetEncryptedDataObjects().
                                                                                           Cast<PgpPublicKeyEncryptedData>().
                                                                                           Select(data => data.KeyId) ];

        }

        private static TextEMailBuilder Secured(EMailSecurity Security, PgpSecretKeyRing Sender, PgpPublicKeyRing? Recipient)

            => new() {
                   From           = new EMailAddress("Alice", SimpleEMailAddress.Parse("alice@example.com"), Sender, null),
                   To             = new EMailAddress("Bob",   SimpleEMailAddress.Parse("bob@example.org"),   null,   Recipient),
                   Subject        = "Secured",
                   Text           = "Hello Bob.",
                   SecurityLevel  = Security,
                   HashAlgorithm  = HashAlgorithmTag.Sha256,
                   Passphrase     = Passphrase
               };

        private static String Sent(TextEMailBuilder Builder)
        {
            EMail mail = Builder;
            return Wire(mail);
        }

        /// <summary>
        /// A recipient's ring and the index of the key to encrypt to.
        /// </summary>
        public static IEnumerable<TestCaseData> RecipientKeys()
        {

            var day = TimeSpan.FromDays(1);

            yield return new TestCaseData(() => Ring(Certify | Signs | Encrypts).Public, 0).
                             SetArgDisplayNames("one key for everything");

            yield return new TestCaseData(() => Ring(Certify | Signs, null, (Encrypts, null)).Public, 1).
                             SetArgDisplayNames("a subkey for encryption");

            yield return new TestCaseData(() => Ring(Certify | Signs, null, (Encrypts, 300 * day), (Encrypts, null)).Public, 2).
                             SetArgDisplayNames("a subkey that expired, and its successor");

            yield return new TestCaseData(() => {
                             var (secret, key) = Ring(Certify | Signs, null, (Encrypts, null), (Encrypts, null));
                             return Revoked(key, 1, secret, RevocationReasonTag.KeyCompromised, Today.AddDays(-10));
                         }, 2).SetArgDisplayNames("a revoked subkey, and its successor");

        }

        [TestCaseSource(nameof(RecipientKeys))]
        [Description("RFC 9580 §5.2.3.29: the flag 0x04, \"This key may be used to encrypt communications\", and \"the unstated flags are considered to be zero\"; §5.2.1.12: \"A revoked subkey is not to be used\"; §5.2.3.13 - the message goes to the recipient's key for encryption that is in use")]
        public void A_message_is_encrypted_to_the_key_for_encryption_in_use(Func<PgpPublicKeyRing> Recipient, Int32 Index)
        {
            var recipient = Recipient();
            Assert.That(EncryptedTo(Sent(Secured(EMailSecurity.encrypt, alice, recipient))), Is.EqualTo(new[] { Key(recipient, Index).KeyId }));
        }


        [Test(Description = "RFC 9580 §5.2.1.11: \"A revoked key is not to be used\" - a mail that is to be encrypted to a recipient without any other key is refused, and with EMailSecurity.auto sent signed only, as to one without a key")]
        public void No_message_is_encrypted_to_a_revoked_key()
        {

            var (secret, key) = Ring(Certify | Signs | Encrypts);
            var revoked       = Revoked(key, 0, secret, RevocationReasonTag.KeyCompromised, Today.AddDays(-10));

            Assert.Multiple(() => {
                Assert.That(() => Sent(Secured(EMailSecurity.encrypt, alice, revoked)),       Throws.Exception);
                Assert.That(Multipart(Sent(Secured(EMailSecurity.auto, alice, revoked))).Type, Is.EqualTo("multipart/signed"));
            });

        }


        [TestCase(Certify | Signs, Signs,    0)]
        [TestCase(Certify,         Signs,    1)]
        [Description("RFC 9580 §5.2.3.29: the flag 0x02, \"This key may be used to sign data\" - a sender whose primary key only certifies signs with the subkey that is for it, as OpenPGP.ReadSecretKey chooses it, detached and inside the encryption")]
        public void A_message_is_signed_with_the_key_for_signing(Int32 PrimaryFlags, Int32 SubkeyFlags, Int32 Index)
        {

            var (secret, key) = Ring(PrimaryFlags, null, (SubkeyFlags, null));
            var signed        = Multipart(Sent(Secured(EMailSecurity.sign, secret, null)));
            var result        = Parse(Sent(Secured(EMailSecurity.encrypt, secret, bobPub))).DecryptAndVerifyPgp(bob, Passphrase, key);

            Assert.Multiple(() => {
                Assert.That(ReadSignature(Entity(signed.Parts[1]).Body).KeyId,  Is.EqualTo(Key(key, Index).KeyId), "detached");
                Assert.That(result.Signature.SignerKeyId,                       Is.EqualTo(Key(key, Index).KeyId), "inside the encryption");
            });

        }

        #endregion

    }

}
