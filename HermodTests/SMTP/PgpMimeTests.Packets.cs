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

using System.Text;

using Org.BouncyCastle.Bcpg;
using Org.BouncyCastle.Bcpg.OpenPgp;
using Org.BouncyCastle.Security;

using org.GraphDefined.Vanaheimr.BouncyCastle;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// What a later OpenPGP, or another one, puts around and between the packets this one knows:
    /// RFC 9580 says what is to be passed over, so that a message can still be read.
    /// </summary>
    public sealed partial class PgpMimeTests
    {

        #region Helpers

        /// <summary>
        /// A packet in the OpenPGP format (RFC 9580 §4.2.1), its body of less than 192 octets.
        /// </summary>
        private static Byte[] Packet(Int32 Type, params Byte[] Body)
            => [ (Byte) (0xC0 | Type), (Byte) Body.Length, .. Body ];

        private static Byte[] Dearmored(String Armored)
        {
            using var input  = PgpUtilities.GetDecoderStream(new MemoryStream(Encoding.ASCII.GetBytes(Armored)));
            using var output = new MemoryStream();
            input.CopyTo(output);
            return output.ToArray();
        }

        /// <summary>
        /// The packets, encrypted to Bob as they are.
        /// </summary>
        private Byte[] EncryptPackets(Byte[] Packets)
        {

            using var output = new MemoryStream();

            var encryption = new PgpEncryptedDataGenerator(SymmetricKeyAlgorithmTag.Aes256, true, new SecureRandom());
            encryption.AddMethod(EncryptionKey(bobPub));

            using (var encrypted = encryption.Open(output, new Byte[1 << 12]))
                encrypted.Write(Packets);

            return output.ToArray();

        }

        /// <summary>
        /// The packets of a message Alice signed: a One-Pass Signature, the literal data, and the
        /// signature - with others before, between and behind them.
        /// </summary>
        private Byte[] SignedPackets(Byte[] Plaintext, Byte[] Before, Byte[] Between, Byte[] BeforeSignature, Byte[] Behind)
        {

            using var output = new MemoryStream();

            var key    = alice.GetSecretKey();
            var signer = new PgpSignatureGenerator(key.PublicKey.Algorithm, HashAlgorithmTag.Sha256);
            signer.InitSign(PgpSignature.BinaryDocument, key.ExtractPrivateKey(Passphrase.ToCharArray()));

            output.Write(Before);
            signer.GenerateOnePassVersion(false).Encode(output);
            output.Write(Between);

            var literal = new PgpLiteralDataGenerator();
            using (var data = literal.Open(output, PgpLiteralData.Binary, "", Plaintext.Length, DateTime.UtcNow))
                data.Write(Plaintext);

            signer.Update(Plaintext);
            output.Write(BeforeSignature);
            signer.Generate().Encode(output);
            output.Write(Behind);

            return output.ToArray();

        }

        #endregion


        #region G-18: the checksum of the armor

        private const String RFC9580_6_1 = "RFC 9580 §6.1: \"An implementation MUST NOT reject an OpenPGP object when the CRC24 footer is present, missing, malformed, or disagrees with the computed CRC24 sum\"";

        /// <summary>
        /// The armor with another CRC24 footer: as it is for null, and none for "".
        /// </summary>
        private static String WithFooter(String Armored, String? Footer)
        {

            var lines = Armored.Replace("\r\n", "\n").TrimEnd('\n').Split('\n').ToList();

            Assert.That(lines[^2],  Does.Match("^=[A-Za-z0-9+/]{4}$"), "the armor of the test has a footer");

            if (Footer is not null)
                lines.RemoveAt(lines.Count - 2);

            if (Footer is { Length: > 0 })
                lines.Insert(lines.Count - 1, Footer);

            return String.Join("\r\n", lines) + "\r\n";

        }

        public static IEnumerable<TestCaseData> Footers(Boolean Open)
        {

            yield return new TestCaseData(null).SetArgDisplayNames("the right one");
            yield return new TestCaseData("").  SetArgDisplayNames("none");

            foreach (var (footer, name) in new[] { ("=AAAA", "another sum"), ("=AA", "too short"), ("=A!?A", "no base64") })
            {
                var wrong = new TestCaseData(footer).SetArgDisplayNames(name);
                yield return Open ? wrong : wrong;
            }

        }

        [TestCaseSource(nameof(Footers), new Object[] { true })]
        [Description(RFC9580_6_1 + " - of a detached signature")]
        public void A_signature_is_verified_whatever_the_checksum_of_its_armor_is(String? Footer)
        {

            var armored = WithFooter(Sign(Encoding.ASCII.GetBytes(ForeignSignedPart), alice), Footer);

            Assert.That(Parse(SignedMessage(ForeignSignedPart, SignaturePart(armored))).VerifyPgpSignature(alicePub).Status,
                        Is.EqualTo(PgpVerificationStatus.Valid));

        }

        [TestCaseSource(nameof(Footers), new Object[] { false })]
        [Description(RFC9580_6_1 + " - of an encrypted message, whose integrity its MDC protects (a guard: the footer is behind what is read of it)")]
        public void A_message_is_decrypted_whatever_the_checksum_of_its_armor_is(String? Footer)
        {

            var armored = WithFooter(Armor(EncryptToBob(InnerPart("Secret."), SignedBy: alice)), Footer);
            var result  = Parse(EncryptedMessage(armored)).DecryptAndVerifyPgp(bob, Passphrase, alicePub);

            Assert.Multiple(() => {
                Assert.That(result.Signature.Status,                    Is.EqualTo(PgpVerificationStatus.Valid));
                Assert.That(String.Join("\r\n", result.Body.ToText()),  Does.Contain("Secret."));
            });

        }

        [TestCaseSource(nameof(Footers), new Object[] { true })]
        [Description(RFC9580_6_1 + " - of a public key")]
        public void A_key_is_read_whatever_the_checksum_of_its_armor_is(String? Footer)
        {

            var armored = WithFooter(Armor(alicePub.GetEncoded()), Footer);

            Assert.Multiple(() => {
                Assert.That(() => OpenPGP.ReadPublicKeyRing(armored).GetPublicKey().KeyId,                             Is.EqualTo(alicePub.GetPublicKey().KeyId),  "ReadPublicKeyRing");
                Assert.That(() => OpenPGP.ReadPublicKeyRingBundle(armored).Contains(alicePub.GetPublicKey().KeyId),    Is.True,                                    "ReadPublicKeyRingBundle");
                Assert.That(OpenPGP.TryReadPublicKeyRing(armored, out _),                                              Is.True,                                    "TryReadPublicKeyRing");
            });

        }

        #endregion

        #region G-19: packets to pass over

        private const String RFC9580_4_3 = "RFC 9580 §4.3: \"an unknown non-critical packet MUST be ignored\", and with an unknown critical one the implementation \"MUST reject the whole packet sequence\"; §5.14, of a Padding packet: \"Such a packet MUST be ignored when received\"";

        private static readonly Byte[] padding  = Packet(21, 1, 2, 3, 4, 5, 6, 7);
        private static readonly Byte[] unknown  = Packet(45, 1, 2, 3, 4, 5, 6, 7);
        private static readonly Byte[] critical = Packet(30, 1, 2, 3, 4, 5, 6, 7);

        private static Byte[] PacketOf(String Kind)
            => Kind switch {
                   "padding"   => padding,
                   "unknown"   => unknown,
                   "critical"  => critical,
                   _           => []
               };

        [TestCase("padding",   true,   true)]
        [TestCase("unknown",   true,   true)]
        [TestCase("critical",  false,  false)]
        [TestCase("padding",   false,  true)]
        [TestCase("",          true,   true)]
        [TestCase("critical",  true,   false)]
        [Description(RFC9580_4_3 + " - before or behind the packet of a detached signature")]
        public void A_packet_beside_a_signature_is_passed_over(String Kind, Boolean Before, Boolean Valid)
        {

            var signature = Dearmored(Sign(Encoding.ASCII.GetBytes(ForeignSignedPart), alice));
            var armored   = Armor(Before ? [ .. PacketOf(Kind), .. signature ] : [ .. signature, .. PacketOf(Kind) ]);

            Assert.That(Parse(SignedMessage(ForeignSignedPart, SignaturePart(armored))).VerifyPgpSignature(alicePub).IsValid,
                        Is.EqualTo(Valid));

        }

        [TestCase("padding",  "before")]
        [TestCase("padding",  "between")]
        [TestCase("padding",  "signature")]
        [TestCase("unknown",  "before")]
        [TestCase("unknown",  "signature")]
        [TestCase("padding",  "behind")]
        [Description(RFC9580_4_3 + "; \"An implementation MUST be able to process Padding packets anywhere else in an OpenPGP stream\" - in the packets inside the encryption, which are decrypted and verified as they are without it")]
        public void A_packet_inside_the_encryption_is_passed_over(String Kind, String Where)
        {

            var packet  = PacketOf(Kind);
            var packets = SignedPackets(InnerPart("Secret."),
                                        Where == "before"     ? packet : [],
                                        Where == "between"    ? packet : [],
                                        Where == "signature"  ? packet : [],
                                        Where == "behind"     ? packet : []);

            var result  = Parse(EncryptedMessage(Armor(EncryptPackets(packets)))).DecryptAndVerifyPgp(bob, Passphrase, alicePub);

            Assert.Multiple(() => {
                Assert.That(result.Signature.Status,                    Is.EqualTo(PgpVerificationStatus.Valid));
                Assert.That(String.Join("\r\n", result.Body.ToText()),  Does.Contain("Secret."));
            });

        }

        [Test(Description = RFC9580_4_3 + " - a guard for G-19: an unknown critical packet is not passed over")]
        public void A_message_with_an_unknown_critical_packet_is_refused()
        {

            var packets = SignedPackets(InnerPart("Secret."), critical, [], [], []);

            Assert.That(() => Parse(EncryptedMessage(Armor(EncryptPackets(packets)))).DecryptAndVerifyPgp(bob, Passphrase, alicePub),
                        Throws.InstanceOf<PgpException>().Or.InstanceOf<IOException>());

        }

        #endregion

        #region G-20: a signature of an unknown version beside one that is known

        private const String RFC9580_5_2_5 = "RFC 9580 §5.2.5: \"When an implementation encounters such a malformed or unknown signature, it MUST ignore the signature for validation purposes\", \"At the same time, it MUST NOT halt processing on the packet stream or reject other signatures in the same packet stream just because an unknown or invalid signature exists\"";

        private static Byte[] UnknownSignature(String Kind)
            => Kind switch {
                   "version 9"        => Packet(2, 9, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10),
                   // Version 4, RSA, SHA-256, and a hashed subpacket area longer than the packet.
                   "area too long"    => Packet(2, 4, 0, 1, 8, 0xFF, 0xFF, 1, 2, 3),
                   "cut off"          => Packet(2, 4, 0),
                   _                  => throw new ArgumentException(Kind)
               };

        [TestCase("version 9",       true)]
        [TestCase("area too long",   true)]
        [TestCase("cut off",         true)]
        [TestCase("version 9",       false)]
        [Description(RFC9580_5_2_5 + " - before or behind the signature that holds")]
        public void A_signature_that_is_not_understood_does_not_hide_one_that_holds(String Kind, Boolean Before)
        {

            var signature = Dearmored(Sign(Encoding.ASCII.GetBytes(ForeignSignedPart), alice));
            var other     = UnknownSignature(Kind);
            var armored   = Armor(Before ? [ .. other, .. signature ] : [ .. signature, .. other ]);

            Assert.That(Parse(SignedMessage(ForeignSignedPart, SignaturePart(armored))).VerifyPgpSignature(alicePub).Status,
                        Is.EqualTo(PgpVerificationStatus.Valid));

        }

        [TestCase("version 9")]
        [TestCase("area too long")]
        [Description(RFC9580_5_2_5 + ", \"It MUST NOT indicate a successful signature validation for such a signature\" - a guard: alone it is no valid signature")]
        public void A_signature_that_is_not_understood_is_not_valid(String Kind)

            => Assert.That(Parse(SignedMessage(ForeignSignedPart, SignaturePart(Armor(UnknownSignature(Kind))))).VerifyPgpSignature(alicePub).IsValid,
                           Is.False);

        [TestCase("area too long")]
        [TestCase("version 9")]
        [TestCase("")]
        [Description(RFC9580_5_2_5 + " - inside the encryption: the message is read, and the signature that holds is found")]
        public void A_signature_that_is_not_understood_does_not_hide_an_encrypted_message(String Kind)
        {

            var packets = SignedPackets(InnerPart("Secret."), [], [], Kind.Length > 0 ? UnknownSignature(Kind) : [], []);
            var result  = Parse(EncryptedMessage(Armor(EncryptPackets(packets)))).DecryptAndVerifyPgp(bob, Passphrase, alicePub);

            Assert.Multiple(() => {
                Assert.That(result.Signature.Status,                    Is.EqualTo(PgpVerificationStatus.Valid));
                Assert.That(String.Join("\r\n", result.Body.ToText()),  Does.Contain("Secret."));
            });

        }

        #endregion

        #region G-21: a session key for somebody else, in a packet of another version

        /// <summary>
        /// A PKESK or SKESK packet no version 1 SEIPD packet goes with.
        /// </summary>
        private static Byte[] SessionKeyPacket(String Kind)
            => Kind switch {
                   "PKESK, version 6"  => Packet(1, [ 6, 21, 4, .. new Byte[20], 1, 0, 8, 0xFF ]),
                   "PKESK, version 9"  => Packet(1, 9, 1, 2, 3, 4, 5, 6, 7, 8, 1, 0, 8, 0xFF),
                   "SKESK, version 9"  => Packet(3, 9, 9, 3, 8, 1, 2, 3, 4, 5, 6, 7, 8, 96),
                   _                   => []
               };

        [TestCase("PKESK, version 6")]
        [TestCase("PKESK, version 9")]
        [TestCase("SKESK, version 9")]
        [TestCase("")]
        [Description("RFC 9580 §10.3.2.1: \"An implementation processing an Encrypted Message MUST discard any preceding ESK packet with a version that does not align with the version of the payload\" - a message for several recipients is read by the one whose session key is in a packet that is known")]
        public void A_session_key_packet_of_another_version_is_discarded(String Kind)
        {

            Byte[] message = [ .. SessionKeyPacket(Kind), .. EncryptToBob(InnerPart("Secret."), SignedBy: alice) ];

            var result = Parse(EncryptedMessage(Armor(message))).DecryptAndVerifyPgp(bob, Passphrase, alicePub);

            Assert.Multiple(() => {
                Assert.That(result.Signature.Status,                    Is.EqualTo(PgpVerificationStatus.Valid));
                Assert.That(String.Join("\r\n", result.Body.ToText()),  Does.Contain("Secret."));
            });

        }

        #endregion

        #region G-22: what is in a key, and not understood

        private static Byte[] KeyPart(String Kind)
            => Kind switch {
                   "padding"            => padding,
                   "unknown packet"     => unknown,
                   "unknown signature"  => UnknownSignature("version 9"),
                   "broken signature"   => UnknownSignature("area too long"),
                   _                    => []
               };

        [TestCase("padding")]
        [TestCase("unknown packet")]
        [TestCase("broken signature")]
        [TestCase("unknown signature")]
        [TestCase("")]
        [Description("RFC 9580 §4.3, §5.14: an unknown non-critical packet and a Padding packet \"MUST be ignored\"; §5.2.5: an implementation \"MUST NOT halt processing on the packet stream or reject other signatures in the same packet stream just because an unknown or invalid signature exists\" - a key with one of them behind it is read, and so is the key after it")]
        public void A_key_is_read_whatever_follows_it(String Kind)
        {

            var armored = Armor([ .. alicePub.GetEncoded(), .. KeyPart(Kind), .. bobPub.GetEncoded() ]);

            Assert.Multiple(() => {
                Assert.That(() => OpenPGP.ReadPublicKeyRing(armored).GetPublicKey().KeyId,                           Is.EqualTo(alicePub.GetPublicKey().KeyId),  "ReadPublicKeyRing");
                Assert.That(() => OpenPGP.ReadPublicKeyRingBundle(armored).Contains(bobPub.GetPublicKey().KeyId),    Is.True,                                    "ReadPublicKeyRingBundle");
            });

        }

        #endregion

        #region G-20: compressed in compressed in compressed ... (a guard)

        private static Byte[] Compressed(Byte[] Packets, Int32 Layers)
        {

            for (var layer = 0; layer < Layers; layer++)
            {

                using var output = new MemoryStream();

                var compression = new PgpCompressedDataGenerator(CompressionAlgorithmTag.Zip);
                using (var compressed = compression.Open(output))
                    compressed.Write(Packets);

                Packets = output.ToArray();

            }

            return Packets;

        }

        [TestCase(0,      true)]
        [TestCase(1,      true)]
        [TestCase(1_000,  false)]
        [Description("RFC 9580 §13.14: \"It is possible to form a compression quine that produces itself upon decompression, leading to infinite regress in any implementation willing to parse arbitrary numbers of layers of compression\", \"An OpenPGP implementation SHOULD limit the number of layers of compression it is willing to decompress in a single message\" - a SHOULD, and a guard for G-20: to look at every signature is not to unpack every layer")]
        public void The_layers_of_compression_around_a_signature_are_limited(Int32 Layers, Boolean IsValid)
        {

            var signature = Dearmored(Sign(Encoding.ASCII.GetBytes(ForeignSignedPart), alice));

            Assert.That(Parse(SignedMessage(ForeignSignedPart, SignaturePart(Armor(Compressed(signature, Layers))))).VerifyPgpSignature(alicePub).Status,
                        IsValid ? Is.EqualTo(PgpVerificationStatus.Valid) : Is.Not.EqualTo(PgpVerificationStatus.Valid));

        }

        #endregion

    }

}
