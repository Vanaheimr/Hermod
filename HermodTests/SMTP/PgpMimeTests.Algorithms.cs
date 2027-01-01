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
using Org.BouncyCastle.Crypto.Agreement;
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
    /// The algorithms OpenPGP no longer trusts (RFC 9580 §9.5, §12.4 to §12.6), those a recipient
    /// takes (§12.2, §12.3), and what a signature or a key must have to be believed: the back
    /// signature of a signing subkey (§5.2.1.8), no critical subpacket nobody knows (§5.2.3.7).
    /// </summary>
    public sealed partial class PgpMimeTests
    {

        #region Keys and signatures of other kinds

        private static readonly Lazy<AsymmetricCipherKeyPair> Rsa1024
            = new (() => {
                       var rsa = new RsaKeyPairGenerator();
                       rsa.Init(new RsaKeyGenerationParameters(BigInteger.ValueOf(0x10001), new SecureRandom(), 1024, 25));
                       return rsa.GenerateKeyPair();
                   });

        private static readonly Lazy<AsymmetricCipherKeyPair> Dsa
            = new (() => {
                       var parameters = new DsaParametersGenerator();
                       parameters.Init(1024, 40, new SecureRandom());
                       var dsa = new DsaKeyPairGenerator();
                       dsa.Init(new DsaKeyGenerationParameters(new SecureRandom(), parameters.GenerateParameters()));
                       return dsa.GenerateKeyPair();
                   });

        private static readonly Lazy<AsymmetricCipherKeyPair> Elgamal
            = new (() => {
                       var group   = DHStandardGroups.rfc3526_2048;
                       var elgamal = new ElGamalKeyPairGenerator();
                       elgamal.Init(new ElGamalKeyGenerationParameters(new SecureRandom(), new ElGamalParameters(group.P, group.G)));
                       return elgamal.GenerateKeyPair();
                   });

        /// <summary>
        /// A ring of a primary key and, if given, one subkey, each with the hashed subpackets given.
        /// </summary>
        private static (PgpSecretKeyRing Secret, PgpPublicKeyRing Public) RingOf(PgpKeyPair                       Primary,
                                                                                PgpSignatureSubpacketVector      PrimarySays,
                                                                                PgpKeyPair?                      Subkey       = null,
                                                                                PgpSignatureSubpacketVector?     SubkeySays   = null,
                                                                                Boolean                          BackSigned   = false)
        {

            var generator = new PgpKeyRingGenerator(PgpSignature.PositiveCertification, Primary, "Bob <bob@example.org>",
                                                    SymmetricKeyAlgorithmTag.Aes256, Passphrase.ToCharArray(), true, PrimarySays, null, new SecureRandom());

            if (Subkey is not null && BackSigned)
                generator.AddSubKey(Subkey, SubkeySays, null, HashAlgorithmTag.Sha256, HashAlgorithmTag.Sha256);
            else if (Subkey is not null)
                generator.AddSubKey(Subkey, SubkeySays, null, HashAlgorithmTag.Sha256);

            return (generator.GenerateSecretKeyRing(), generator.GeneratePublicKeyRing());

        }

        private static PgpKeyPair Pair(PublicKeyAlgorithmTag Algorithm, AsymmetricCipherKeyPair Keys)
            => new (Algorithm, Keys, Today.AddDays(-400));

        private static (PgpSecretKeyRing Secret, PgpPublicKeyRing Public) RingOf(PublicKeyAlgorithmTag Algorithm, AsymmetricCipherKeyPair Keys, Int32 Flags)
            => RingOf(Pair(Algorithm, Keys), Hashed(Flags, Today.AddDays(-400), null));

        /// <summary>
        /// A signature of today with the hash given, and with what else is hashed with it.
        /// </summary>
        private static PgpSignature SignatureWith(Byte[] Data, PgpSecretKey Key, HashAlgorithmTag Hash = HashAlgorithmTag.Sha256, Action<PgpSignatureSubpacketGenerator>? More = null)
        {

            var generator = new PgpSignatureGenerator(Key.PublicKey.Algorithm, Hash);
            var packets   = new PgpSignatureSubpacketGenerator();

            packets.SetSignatureCreationTime(false, Today);
            More?.Invoke(packets);

            generator.InitSign(PgpSignature.BinaryDocument, Key.ExtractPrivateKey(Passphrase.ToCharArray()));
            generator.SetHashedSubpackets(packets.Generate());
            generator.Update(Data);

            return generator.Generate();

        }

        /// <summary>
        /// A subpacket of a type for private or experimental use (RFC 9580 §5.2.3.7).
        /// </summary>
        private sealed class ExperimentalSubpacket(Boolean Critical)
            : SignatureSubpacket((SignatureSubpacketTag) 100, Critical, false, [ 1, 2, 3 ]);

        #endregion


        #region G-11: hash algorithms that are broken

        [TestCase(HashAlgorithmTag.MD5)]
        [TestCase(HashAlgorithmTag.Sha1)]
        [TestCase(HashAlgorithmTag.RipeMD160)]
        [Description("RFC 9580 §9.5: \"Implementations MUST NOT validate any recent signature that depends on MD5, SHA-1, or RIPEMD-160\" - a signature of today made with one is not reported as valid")]
        public void A_recent_signature_with_a_broken_hash_is_not_reported_as_valid(HashAlgorithmTag Hash)
        {

            var (secret, key) = Ring(Certify | Signs);

            Assert.That(Verified(Packets(SignatureWith(Foreign, Key(secret, 0), Hash)), key), Is.Not.EqualTo(PgpVerificationStatus.Valid));

        }

        [TestCase(HashAlgorithmTag.Sha256)]
        [TestCase(HashAlgorithmTag.Sha384)]
        [TestCase(HashAlgorithmTag.Sha512)]
        [Description("RFC 9580 §9.5: \"Implementations MUST implement SHA2-256. Implementations SHOULD implement SHA2-384 and SHA2-512\" - a guard for G-11")]
        public void A_signature_with_a_hash_that_holds_is_valid(HashAlgorithmTag Hash)
        {

            var (secret, key) = Ring(Certify | Signs);

            Assert.That(Verified(Packets(SignatureWith(Foreign, Key(secret, 0), Hash)), key), Is.EqualTo(PgpVerificationStatus.Valid));

        }

        [TestCase(HashAlgorithmTag.MD5)]
        [TestCase(HashAlgorithmTag.Sha1)]
        [TestCase(HashAlgorithmTag.RipeMD160)]
        [Description("RFC 9580 §9.5: \"Implementations MUST NOT generate signatures with MD5, SHA-1, or RIPEMD-160\" - a builder that is told to signs with another hash, or refuses")]
        public void No_signature_is_made_with_a_broken_hash(HashAlgorithmTag Hash)
        {

            var builder = Secured(EMailSecurity.sign, alice, null);
            builder.HashAlgorithm = Hash;

            HashAlgorithmTag? used = null;

            try
            {
                used = ReadSignature(Entity(Multipart(Sent(builder)).Parts[1]).Body).HashAlgorithm;
            }
            catch (Exception e) when (e is ArgumentException or ApplicationException or NotSupportedException)
            {
                // Refused.
            }

            Assert.That(used, Is.Not.EqualTo(Hash));

        }

        #endregion

        #region G-12: a signing subkey that does not say whose it is

        [TestCase("none")]
        [TestCase("another's")]
        [TestCase("its own")]
        [Description("RFC 9580 §5.2.1.8: \"A signature that binds a signing subkey MUST have an Embedded Signature subpacket in this binding signature that contains a 0x19 signature made by the signing subkey on the primary key and subkey\" - without one, whoever takes somebody's signing key for a subkey of their own passes that somebody's signatures off as theirs")]
        public void A_signature_of_a_subkey_needs_the_back_signature_of_that_subkey(String BackSignature)
        {

            var made    = Today.AddDays(-400);
            var primary = Pair(PublicKeyAlgorithmTag.RsaGeneral, Pairs[0].Value);
            var subkey  = Pair(PublicKeyAlgorithmTag.RsaGeneral, Pairs[1].Value);
            var says    = new PgpSignatureSubpacketGenerator();

            says.SetSignatureCreationTime(false, made);
            says.SetKeyFlags(true, Signs);

            if (BackSignature == "another's")
            {
                var another   = Pair(PublicKeyAlgorithmTag.RsaGeneral, Pairs[2].Value);
                var generator = new PgpSignatureGenerator(PublicKeyAlgorithmTag.RsaGeneral, HashAlgorithmTag.Sha256);
                generator.InitSign(PgpSignature.PrimaryKeyBinding, another.PrivateKey);
                says.AddEmbeddedSignature(true, generator.GenerateCertification(primary.PublicKey, subkey.PublicKey));
            }

            var (secret, key) = RingOf(primary, Hashed(Certify, made, null), subkey, says.Generate(), BackSigned: BackSignature == "its own");
            var status        = Verified(Packets(SignatureWith(Foreign, Key(secret, 1))), key);

            Assert.That(status, BackSignature == "its own"
                                    ? Is.EqualTo(PgpVerificationStatus.Valid)
                                    : Is.Not.EqualTo(PgpVerificationStatus.Valid));

        }

        #endregion

        #region G-13: keys that are too weak

        private const String RFC9580_12 = "RFC 9580 §12.4: \"An implementation MUST NOT encrypt, sign, or verify using RSA keys of a size less than 2048 bits\"; §12.5: \"An implementation MUST NOT sign or verify using DSA keys\"; §12.6: \"An implementation MUST NOT encrypt using Elgamal keys\"";

        private static (PgpSecretKeyRing Secret, PgpPublicKeyRing Public) WeakRing(String Kind)
            => Kind switch {
                   "RSA 1024"  => RingOf(PublicKeyAlgorithmTag.RsaGeneral, Rsa1024.Value, Certify | Signs | Encrypts),
                   "DSA"       => RingOf(PublicKeyAlgorithmTag.Dsa,        Dsa.    Value, Certify | Signs),
                   _           => RingOf(Pair(PublicKeyAlgorithmTag.RsaGeneral,     Pairs[0].Value), Hashed(Certify | Signs, Today.AddDays(-400), null),
                                         Pair(PublicKeyAlgorithmTag.ElGamalEncrypt, Elgamal. Value), Hashed(Encrypts,        Today.AddDays(-400), null))
               };

        [TestCase("RSA 1024")]
        [TestCase("DSA")]
        [Description(RFC9580_12 + " - a signature of such a key is not reported as valid")]
        public void A_signature_of_a_weak_key_is_not_reported_as_valid(String Kind)
        {
            var (secret, key) = WeakRing(Kind);
            Assert.That(Verified(Packets(SignatureWith(Foreign, Key(secret, 0))), key), Is.Not.EqualTo(PgpVerificationStatus.Valid));
        }

        [TestCase("RSA 1024")]
        [TestCase("DSA")]
        [Description(RFC9580_12 + " - a mail that is to be signed with such a key is refused")]
        public void No_message_is_signed_with_a_weak_key(String Kind)
        {
            var (secret, _) = WeakRing(Kind);
            Assert.That(() => Sent(Secured(EMailSecurity.sign, secret, null)), Throws.Exception);
        }

        [TestCase("RSA 1024")]
        [TestCase("Elgamal")]
        [Description(RFC9580_12 + " - a mail that is to be encrypted to such a key is refused, and with EMailSecurity.auto sent signed only, as to a recipient without a key")]
        public void No_message_is_encrypted_to_a_weak_key(String Kind)
        {

            var (_, key) = WeakRing(Kind);

            Assert.Multiple(() => {
                Assert.That(() => Sent(Secured(EMailSecurity.encrypt, alice, key)),        Throws.Exception);
                Assert.That(Multipart(Sent(Secured(EMailSecurity.auto, alice, key))).Type, Is.EqualTo("multipart/signed"));
            });

        }

        #endregion

        #region G-14: critical subpackets nobody knows

        [TestCase(true)]
        [TestCase(false)]
        [Description("RFC 9580 §5.2.3.7: \"If a subpacket is encountered that is marked critical but is unknown to the evaluating implementation, the evaluator SHOULD consider the signature to be in error\", \"An implementation SHOULD ignore any non-critical subpacket of a type that it does not recognize\" - both a SHOULD; type 100 is for private or experimental use")]
        public void A_critical_subpacket_nobody_knows_makes_a_signature_invalid(Boolean Critical)
        {

            var (secret, key) = Ring(Certify | Signs);
            var status        = Verified(Packets(SignatureWith(Foreign, Key(secret, 0), More: packets => packets.AddCustomSubpacket(new ExperimentalSubpacket(Critical)))), key);

            Assert.That(status, Critical
                                    ? Is.Not.EqualTo(PgpVerificationStatus.Valid)
                                    : Is.    EqualTo(PgpVerificationStatus.Valid));

        }

        [TestCase(true)]
        [TestCase(false)]
        [Description("RFC 9580 §5.2.3.7, §5.2.3.24: \"If there is a critical notation, the criticality applies to that specific notation and not to notations in general\" - a critical notation of a name nobody knows makes a signature one in error, one that is not critical does not")]
        public void A_critical_notation_nobody_knows_makes_a_signature_invalid(Boolean Critical)
        {

            var (secret, key) = Ring(Certify | Signs);
            var status        = Verified(Packets(SignatureWith(Foreign, Key(secret, 0), More: packets => packets.AddNotationData(Critical, true, "valid-only-with@example.com", "a countersignature"))), key);

            Assert.That(status, Critical
                                    ? Is.Not.EqualTo(PgpVerificationStatus.Valid)
                                    : Is.    EqualTo(PgpVerificationStatus.Valid));

        }

        #endregion

        #region G-15: the algorithms the recipients take

        private static (PgpSecretKeyRing Secret, PgpPublicKeyRing Public) RingThatPrefers(Int32 Pair, SymmetricKeyAlgorithmTag[]? Ciphers, CompressionAlgorithmTag[]? Compressions = null)
        {

            var packets = new PgpSignatureSubpacketGenerator();

            packets.SetSignatureCreationTime(false, Today.AddDays(-400));
            packets.SetKeyFlags(true, Certify | Signs | Encrypts);

            if (Ciphers is not null)
                packets.SetPreferredSymmetricAlgorithms  (false, [ .. Ciphers.     Select(algorithm => (Int32) algorithm) ]);

            if (Compressions is not null)
                packets.SetPreferredCompressionAlgorithms(false, [ .. Compressions.Select(algorithm => (Int32) algorithm) ]);

            return RingOf(PgpMimeTests.Pair(PublicKeyAlgorithmTag.RsaGeneral, Pairs[Pair].Value), packets.Generate());

        }

        /// <summary>
        /// The cipher of a message, and the algorithm of the Compressed Data packet in it, if any.
        /// </summary>
        private static (SymmetricKeyAlgorithmTag Cipher, CompressionAlgorithmTag? Compression) AlgorithmsOf(String Message, PgpSecretKeyRing Recipient)
        {

            using var input = PgpUtilities.GetDecoderStream(new MemoryStream(Encoding.ASCII.GetBytes(Entity(Multipart(Message).Parts[1]).Body)));

            var data        = ((PgpEncryptedDataList) new PgpObjectFactory(input).NextPgpObject()).GetEncryptedDataObjects().
                                                                                                    Cast<PgpPublicKeyEncryptedData>().
                                                                                                    First(data => Recipient.GetSecretKey(data.KeyId) is not null);
            var key         = Recipient.GetSecretKey(data.KeyId).ExtractPrivateKey(Passphrase.ToCharArray());
            var first       = new PgpObjectFactory(data.GetDataStream(key)).NextPgpObject();

            return (data.GetSymmetricAlgorithm(key), (first as PgpCompressedData)?.Algorithm);

        }

        private const String RFC9580_12_2 = "RFC 9580 §12.2: \"An implementation MUST NOT use a symmetric algorithm that is not in the recipient's preference list. When encrypting to more than one recipient, the implementation finds a suitable algorithm by taking the intersection of the preferences of the recipients\", \"Since AES-128 is the algorithm that MUST be implemented, if it is not explicitly in the list, it is tacitly at the end\"";

        [TestCase("Aes128",                 null,                "Aes128")]
        [TestCase("Aes192 Aes128",          null,                "Aes192 Aes128")]
        [TestCase("Twofish",                null,                "Twofish Aes128")]
        [TestCase("Aes256 Aes128",          "Aes192 Aes128",     "Aes128")]
        [TestCase("",                       null,                "Aes128")]
        [TestCase("Aes256 Aes192 Aes128",   null,                "Aes256 Aes192 Aes128")]
        [TestCase("Aes256 Aes128",          "Aes256",            "Aes256 Aes128")]
        [Description(RFC9580_12_2 + " - and without the preference, a key \"is implicitly an AES-128-only implementation\"")]
        public void A_message_is_encrypted_with_a_cipher_every_recipient_takes(String Bob, String? Carol, String Allowed)
        {

            static SymmetricKeyAlgorithmTag[]? Ciphers(String Names)
                => Names.Length == 0 ? null : [ .. Names.Split(' ').Select(Enum.Parse<SymmetricKeyAlgorithmTag>) ];

            var (secret, key) = RingThatPrefers(0, Ciphers(Bob));
            var builder       = Secured(EMailSecurity.encrypt, alice, key);

            if (Carol is not null)
                builder.Cc.Add(new EMailAddress("Carol", SimpleEMailAddress.Parse("carol@example.org"), null, RingThatPrefers(1, Ciphers(Carol)).Public));

            Assert.That(Ciphers(Allowed), Does.Contain(AlgorithmsOf(Sent(builder), secret).Cipher));

        }

        [TestCase(SymmetricKeyAlgorithmTag.Idea)]
        [TestCase(SymmetricKeyAlgorithmTag.TripleDes)]
        [TestCase(SymmetricKeyAlgorithmTag.Cast5)]
        [Description("RFC 9580 §9.3: \"Implementations MUST NOT encrypt data with IDEA, TripleDES, or CAST5\" - a builder that is told to, for a recipient that prefers it, uses another cipher, or refuses")]
        public void No_message_is_encrypted_with_an_old_cipher(SymmetricKeyAlgorithmTag Cipher)
        {

            var (secret, key) = RingThatPrefers(0, [ Cipher, SymmetricKeyAlgorithmTag.Aes128 ]);
            var builder       = Secured(EMailSecurity.encrypt, alice, key);
            builder.SymmetricKeyAlgorithm = Cipher;

            SymmetricKeyAlgorithmTag? used = null;

            try
            {
                used = AlgorithmsOf(Sent(builder), secret).Cipher;
            }
            catch (Exception e) when (e is ArgumentException or ApplicationException or NotSupportedException)
            {
                // Refused.
            }

            Assert.That(used, Is.Not.EqualTo(Cipher));

        }

        [TestCase("Uncompressed",       "")]
        [TestCase("ZLib BZip2",         "ZLib BZip2")]
        [TestCase("ZLib Zip",           "ZLib Zip")]
        [Description("RFC 9580 §12.3.1: \"Like the algorithm preferences, an implementation MUST NOT use an algorithm that is not in the preference vector. If Uncompressed (0) is not explicitly in the list, it is tacitly at the end\"")]
        public void A_message_is_compressed_as_the_recipient_takes_it(String Preferred, String Allowed)
        {

            var (secret, key) = RingThatPrefers(0,
                                                [ SymmetricKeyAlgorithmTag.Aes256, SymmetricKeyAlgorithmTag.Aes128 ],
                                                [ .. Preferred.Split(' ').Select(Enum.Parse<CompressionAlgorithmTag>) ]);

            var used          = AlgorithmsOf(Sent(Secured(EMailSecurity.encrypt, alice, key)), secret).Compression;

            Assert.That(used is null || Allowed.Split(' ').Contains(used.ToString()), Is.True, $"{used}");

        }

        [Test(Description = "RFC 9580 §12.3.1.1: \"An implementation MUST NOT use algorithm 0 as the indicated compression algorithm in a Compressed Data packet (Section 5.6); it can use a Literal Data packet (Section 5.9) to encode uncompressed literal data\" - a builder that is not to compress writes no Compressed Data packet, and its message is read")]
        public void An_uncompressed_message_has_no_Compressed_Data_packet()
        {

            var builder = Secured(EMailSecurity.encrypt, alice, bobPub);
            builder.CompressionAlgorithm = CompressionAlgorithmTag.Uncompressed;

            var sent    = Sent(builder);
            var opened  = Parse(sent).DecryptAndVerifyPgp(bob, Passphrase, alicePub);

            Assert.Multiple(() => {
                Assert.That(AlgorithmsOf(sent, bob).Compression,        Is.Null);
                Assert.That(opened.Signature.Status,                    Is.EqualTo(PgpVerificationStatus.Valid));
                Assert.That(String.Join("\r\n", opened.Body.ToText()),  Does.Contain("Hello Bob."));
            });

        }

        #endregion

        #region G-16: 8-bit text inside the encryption

        private static IEnumerable<TestCaseData> EightBitTexts()
        {

            static Byte[] Octets(String Text, String Charset)
                => Charset == "iso-8859-2"
                       ? [ .. Text.Select(character => character switch { '\u0141' => (Byte) 0xA3, '\u00F3' => (Byte) 0xF3, '\u017A' => (Byte) 0xBC, _ => (Byte) character }) ]
                       : Charset == "utf-8"
                             ? Encoding.UTF8.  GetBytes(Text)
                             : Encoding.Latin1.GetBytes(Text);

            static String Head(String Charset)
                => $"Content-Type: text/plain; charset={Charset}\r\nContent-Transfer-Encoding: 8bit\r\n\r\n";

            yield return new TestCaseData("Gr\u00FC\u00DFe", Octets(Head("utf-8")      + "Gr\u00FC\u00DFe\r\n", "utf-8")).     SetArgDisplayNames("UTF-8");
            yield return new TestCaseData("Gr\u00FC\u00DFe", Octets(Head("iso-8859-1") + "Gr\u00FC\u00DFe\r\n", "iso-8859-1")).SetArgDisplayNames("ISO-8859-1");
            yield return new TestCaseData("\u0141\u00F3d\u017A", Octets(Head("iso-8859-2") + "\u0141\u00F3d\u017A\r\n", "iso-8859-2")).SetArgDisplayNames("ISO-8859-2");

            yield return new TestCaseData("\u0141\u00F3d\u017A",
                                          (Byte[]) [ .. Encoding.ASCII.GetBytes("Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n" + Head("utf-8")),
                                                     .. Encoding.UTF8. GetBytes("Gr\u00FC\u00DFe\r\n--b\r\n"),
                                                     .. Octets(Head("iso-8859-2") + "\u0141\u00F3d\u017A\r\n--b--\r\n", "iso-8859-2") ]).
                             SetArgDisplayNames("ISO-8859-2, beside UTF-8");

        }

        [TestCaseSource(nameof(EightBitTexts))]
        [Description("RFC 3156 §3: \"Data that is ONLY to be encrypted is allowed to contain 8-bit characters and trailing whitespace and therefore need not undergo the conversion to a 7bit format\" - the text comes out of the encryption in the charset its part names, not as UTF-8 with U+FFFD in it")]
        public void An_8bit_text_inside_the_encryption_is_read_in_its_charset(String Expected, Byte[] Plaintext)
        {

            var body  = Parse(EncryptedMessage(Armor(EncryptToBob(Plaintext)))).DecryptPgp(bob, Passphrase);
            var lines = String.Join("\r\n", body.ToText());

            Assert.Multiple(() => {
                Assert.That(lines,  Does.Contain(Expected));
                Assert.That(lines,  Does.Not.Contain("\uFFFD"));
            });

        }

        #endregion

        #region G-17: an anonymous recipient

        /// <summary>
        /// The message with the key ID in its first packet, a version 3 PKESK, all zeros.
        /// </summary>
        private static Byte[] ToNobody(Byte[] Message)
        {

            var first = Message[0];

            // The OpenPGP format has the length in one octet or two, the legacy format says it in the
            // type ID octet (RFC 9580 §4.2).
            var body  = (first & 0x40) != 0
                            ? Message[1] < 192 ? 2 : 3
                            : 1 + (1 << (first & 0x03));

            Assert.That(Message[body], Is.EqualTo(3), "a PKESK packet of version 3");

            Message.AsSpan(body + 1, 8).Clear();

            return Message;

        }

        [TestCase(false)]
        [TestCase(true)]
        [Description("RFC 9580 §5.1.8: \"An implementation MAY accept or use a Key ID of all zeros, or an omitted key fingerprint, to hide the intended decryption key. In this case, the receiving implementation would try all available private keys, checking for a valid decrypted session key\" - a MAY: GnuPG writes one for who is a blind copy (--hidden-recipient), and whoever does not try has a message they cannot read")]
        public void A_message_to_an_anonymous_recipient_is_decrypted(Boolean Anonymous)
        {

            var message = EncryptToBob(InnerPart("Secret."), SignedBy: alice);
            var result  = Parse(EncryptedMessage(Armor(Anonymous ? ToNobody(message) : message))).DecryptAndVerifyPgp(bob, Passphrase, alicePub);

            Assert.Multiple(() => {
                Assert.That(result.Signature.Status,                    Is.EqualTo(PgpVerificationStatus.Valid));
                Assert.That(String.Join("\r\n", result.Body.ToText()),  Does.Contain("Secret."));
            });

        }

        [Test(Description = "RFC 9580 §5.1.8, a guard for G-17: a message to an anonymous recipient who is somebody else is refused, as one to somebody else is")]
        public void A_message_to_another_anonymous_recipient_is_refused()
        {
            var message = ToNobody(EncryptToBob(InnerPart("Secret.")));
            Assert.That(() => Parse(EncryptedMessage(Armor(message))).DecryptPgp(mallory, Passphrase), Throws.InstanceOf<PgpException>());
        }

        #endregion

    }

}
