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

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// What a signature says is its type (RFC 9580 §5.2.1): of a document (0x00, 0x01) that "the signer owns it,
    /// created it, or certifies that it has not been modified" - of a key, a time or another signature
    /// something else. And whose it is, the Issuer Fingerprint says (§5.2.3.35).
    /// </summary>
    public sealed partial class PgpMimeTests
    {

        #region G-24: a signature that is none of a document

        private const String RFC9580_5_2_1 = "RFC 9580 §5.2.1: a Binary and a Text Signature of a document mean \"the signer owns it, created it, or certifies that it has not been modified\"";

        [TestCase(0x02,  TestName = "A signature of something else does not sign a message: a Standalone Signature (0x02)")]
        [TestCase(0x10,  TestName = "A signature of something else does not sign a message: a certification (0x10)")]
        [TestCase(0x13,  TestName = "A signature of something else does not sign a message: a positive certification (0x13)")]
        [TestCase(0x1F,  TestName = "A signature of something else does not sign a message: a Direct Key Signature (0x1F)")]
        [TestCase(0x40,  TestName = "A signature of something else does not sign a message: a Timestamp Signature (0x40)")]
        [TestCase(0xFF,  TestName = "A signature of something else does not sign a message: the reserved type (0xFF)")]
        [Description(RFC9580_5_2_1 + "; §5.2.1.14, of a Timestamp Signature: \"This signature is only meaningful for the timestamp contained in it\"; §5.2.1.16, of the type 0xFF: \"An implementation MUST NOT create any signature with this type and MUST NOT validate any signature made with this type\"")]
        public void A_signature_of_something_else_does_not_sign_a_message(Int32 Type)
        {

            var mail = Parse(SignedMessage(ForeignSignedPart, SignaturePart(Sign(Foreign, alice, Type: Type))));

            Assert.That(mail.VerifyPgpSignature(alicePub).Status, Is.Not.EqualTo(PgpVerificationStatus.Valid));

        }


        [TestCase(0x40,  TestName = "A signature of something else does not sign an encrypted message: a Timestamp Signature (0x40)")]
        [TestCase(0xFF,  TestName = "A signature of something else does not sign an encrypted message: the reserved type (0xFF)")]
        [Description(RFC9580_5_2_1 + " - inside an encryption as outside of one")]
        public void A_signature_of_something_else_does_not_sign_an_encrypted_message(Int32 Type)
            => Assert.That(SignedInside(Type), Is.Not.EqualTo(PgpVerificationStatus.Valid));


        [TestCase(0x00,  TestName = "A signature of a document signs a message: a Binary Signature (0x00)")]
        [TestCase(0x01,  TestName = "A signature of a document signs a message: a Text Signature (0x01)")]
        [Description(RFC9580_5_2_1 + "")]
        public void A_signature_of_a_document_signs_a_message(Int32 Type)
        {

            var mail = Parse(SignedMessage(ForeignSignedPart, SignaturePart(Sign(Foreign, alice, Type: Type))));

            Assert.Multiple(() => {
                Assert.That(mail.VerifyPgpSignature(alicePub).Status,  Is.EqualTo(PgpVerificationStatus.Valid));
                Assert.That(SignedInside(Type),                        Is.EqualTo(PgpVerificationStatus.Valid));
            });

        }


        /// <summary>
        /// The status of a signature of the given type before the literal data (RFC 9580 §10.3: "Signature
        /// Packet, OpenPGP Message"), both encrypted to Bob.
        /// </summary>
        private PgpVerificationStatus SignedInside(Int32 Type)
        {

            var inner   = Encoding.ASCII.GetBytes("Content-Type: text/plain\r\n\r\nSecret.\r\n");
            var literal = Packet(11, [ (Byte) 'b', 0, 0, 0, 0, 0, .. inner ]);

            return Parse(EncryptedMessage(Armor(EncryptPackets([ .. Dearmored(Sign(inner, alice, Type: Type)), .. literal ])))).
                       DecryptAndVerifyPgp(bob, Passphrase, alicePub).
                       Signature.Status;

        }

        #endregion

        #region G-25: whose a signature is

        private static PgpSignature SignatureHermodMade(EMail Mail)
            => ReadSignature(Entity(Multipart(Wire(Mail)).Parts[1]).Body);


        [Test(Description = "RFC 9580 §5.2.3.35: \"The OpenPGP Key fingerprint of the key issuing the signature. This subpacket SHOULD be included in all signatures\" - of version 4, here in the area that is signed or in the other")]
        public void A_signature_has_the_fingerprint_of_its_key()
        {

            EMail mail        = Secured(EMailSecurity.sign, alice, null);
            var   signature   = SignatureHermodMade(mail);
            var   fingerprint = signature.GetHashedSubPackets()?.  GetIssuerFingerprint() ??
                                signature.GetUnhashedSubPackets()?.GetIssuerFingerprint();

            Assert.That(fingerprint?.GetFingerprint(), Is.EqualTo(alicePub.GetPublicKey().GetFingerprint()));

        }


        [Test(Description = "RFC 9580 §5.2.3.12, §5.2.3.11: a signature of version 4 has the Key ID of its key, and the time it was made")]
        public void A_signature_has_the_Key_ID_of_its_key_and_its_time()
        {

            EMail mail      = Secured(EMailSecurity.sign, alice, null);
            var   signature = SignatureHermodMade(mail);

            Assert.Multiple(() => {
                Assert.That(signature.KeyId,                                                                       Is.EqualTo(alicePub.GetPublicKey().KeyId));
                Assert.That(signature.GetHashedSubPackets()?.HasSubpacket(SignatureSubpacketTag.CreationTime),     Is.True);
            });

        }


        [Test(Description = "RFC 9580 §5.2.3.35: \"If the version of the issuing key is 4 and an Issuer Key ID subpacket ... is also included\" - it need not be: a signature that names its key by the fingerprint alone is verified")]
        public void A_signature_that_names_its_key_by_the_fingerprint_alone_is_verified()
        {

            var key       = alice.GetSecretKey();
            var generator = new PgpSignatureGenerator(key.PublicKey.Algorithm, HashAlgorithmTag.Sha256);
            var packets   = new PgpSignatureSubpacketGenerator();

            packets.SetSignatureCreationTime(false, DateTime.UtcNow);
            packets.SetIssuerFingerprint(false, key);

            generator.InitSign(PgpSignature.BinaryDocument, key.ExtractPrivateKey(Passphrase.ToCharArray()));
            generator.SetHashedSubpackets(packets.Generate());
            generator.Update(Foreign);

            // The area that is not signed holds the Issuer Key ID alone: two octets of its length, ten of it.
            var packet = Packets(generator.Generate());
            var issuer = Enumerable.Range(0, packet.Length - 12).First(i => packet[i] == 0 && packet[i + 1] == 10 && packet[i + 2] == 9 && packet[i + 3] == (Byte) SignatureSubpacketTag.IssuerKeyId);
            var body   = packet[3..issuer].Concat(new Byte[2]).Concat(packet[(issuer + 12)..]).ToArray();

            Assert.That(packet[0], Is.EqualTo(0x89), "a signature packet with a length of two octets");
            Assert.That(Verified([ 0x89, (Byte) (body.Length >> 8), (Byte) body.Length, .. body ], alicePub), Is.EqualTo(PgpVerificationStatus.Valid));

        }

        #endregion

    }

}
