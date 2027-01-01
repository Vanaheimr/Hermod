/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using System;
using System.IO;
using System.Linq;
using System.Text;

using Org.BouncyCastle.Bcpg;
using Org.BouncyCastle.Bcpg.OpenPgp;
using Org.BouncyCastle.Bcpg.Sig;
using Org.BouncyCastle.Security;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod
{

    public static class OpenPGP
    {

        #region MaxCompressionLayers

        /// <summary>
        /// How many Compressed Data packets in each other are opened to find a signature: RFC 9580
        /// §13.14 wants a limit, and who compresses at all does it once.
        /// </summary>
        public const Int32 MaxCompressionLayers = 8;

        #endregion

        #region KeyManagement

        #region ToMemoryStream(this Text)

        public static MemoryStream ToMemoryStream(this String Text)
        {

            var OutputStream = new MemoryStream();
            var Bytes = Encoding.UTF8.GetBytes(Text);
            OutputStream.Write(Bytes, 0, Bytes.Length);
            OutputStream.Seek(0, SeekOrigin.Begin);

            return OutputStream;

        }

        #endregion


        #region ReadPublicKeyRingBundle(Text)

        public static PgpPublicKeyRingBundle ReadPublicKeyRingBundle(String Text)
            => new PgpPublicKeyRingBundle(PgpPackets.Decode(Text.ToMemoryStream()));

        #endregion

        #region ReadPublicKeyRingBundle(InputStream)

        public static PgpPublicKeyRingBundle ReadPublicKeyRingBundle(Stream InputStream)
            => new PgpPublicKeyRingBundle(PgpPackets.Decode(InputStream));

        #endregion

        #region ReadPublicKeyRing(Text)

        public static PgpPublicKeyRing ReadPublicKeyRing(String Text)
        {

            var InputStream = PgpPackets.Decode(Text.ToMemoryStream());
            if (InputStream is null)
                throw new ArgumentException("The given text input is not valid PGP/GPG data!");

            PgpPublicKeyRing? PublicKeyRing = null;

            var PublicKeyRingBundle  = new PgpPublicKeyRingBundle(InputStream);
            if (PublicKeyRingBundle is not null)
                PublicKeyRing = PublicKeyRingBundle.GetKeyRings().Cast<PgpPublicKeyRing>().First();

            else
                PublicKeyRing = new PgpPublicKeyRing(InputStream);

            if (PublicKeyRing is null)
                throw new ArgumentException("The given text input does not contain a valid PGP/GPG public key ring!");

            return PublicKeyRing;

        }

        #endregion

        #region TryReadPublicKeyRing(Text, out PublicKeyRing)

        public static Boolean TryReadPublicKeyRing(String Text, out PgpPublicKeyRing? PublicKeyRing)
        {

            PublicKeyRing = null;

            try
            {

                var InputStream = PgpPackets.Decode(Text.ToMemoryStream());
                if (InputStream is null)
                    return false;

                var PublicKeyRingBundle = new PgpPublicKeyRingBundle(InputStream);
                if (PublicKeyRingBundle is not null)
                    PublicKeyRing = PublicKeyRingBundle.GetKeyRings().Cast<PgpPublicKeyRing>().First();

                else
                    PublicKeyRing = new PgpPublicKeyRing(InputStream);

                return PublicKeyRing is not null;

            }
            catch
            {
                return false;
            }

        }

        #endregion

        #region ReadPublicKeyRing(ByteArray)

        public static PgpPublicKeyRing? ReadPublicKeyRing(Byte[] ByteArray)
            => ReadPublicKeyRing(new MemoryStream(ByteArray));

        #endregion

        #region ReadPublicKeyRing(InputStream)

        public static PgpPublicKeyRing? ReadPublicKeyRing(Stream InputStream)
            => new PgpPublicKeyRingBundle(PgpPackets.Decode(InputStream)).GetKeyRings().Cast<PgpPublicKeyRing>().FirstOrDefault();

        #endregion

        #region ReadPublicKey(Text)

        public static PgpPublicKey? ReadPublicKey(String Text)
            => ReadPublicKeyRing(Text.ToMemoryStream())?.GetPublicKeys().Cast<PgpPublicKey>().First();

        #endregion

        #region ReadPublicKey(InputStream)

        public static PgpPublicKey? ReadPublicKey(Stream InputStream)
            => ReadPublicKeyRing(InputStream)?.GetPublicKeys().Cast<PgpPublicKey>().First();

        #endregion


        #region ReadSecretKeyRingBundle(Text)

        public static PgpSecretKeyRingBundle ReadSecretKeyRingBundle(String Text)
            => new PgpSecretKeyRingBundle(PgpPackets.Decode(Text.ToMemoryStream()));

        #endregion

        #region ReadSecretKeyRingBundle(InputStream)

        public static PgpSecretKeyRingBundle ReadSecretKeyRingBundle(Stream InputStream)
            => new PgpSecretKeyRingBundle(PgpPackets.Decode(InputStream));

        #endregion

        #region ReadSecretKeyRing(Text)

        /// <summary>
        /// The secret key ring in the given text - armored, as GnuPG, OpenPGP.js and
        /// every key file have it, or binary - with a key that can sign.
        /// </summary>
        /// <remarks>
        /// Through the decoder stream like every other reader here: given to the
        /// key ring as it was, the armor's text was read as packets, and an armored
        /// secret key - the usual kind - failed with "doesn't start with secret key
        /// tag".
        /// </remarks>
        public static PgpSecretKeyRing ReadSecretKeyRing(String Text)
            => ReadSecretKeyRing(Text.ToMemoryStream())
                   ?? throw new ArgumentException("The given text holds no secret key ring.");

        #endregion

        #region ReadSecretKeyRing(ByteArray)

        public static PgpSecretKeyRing? ReadSecretKeyRing(Byte[] ByteArray)
            => ReadSecretKeyRing(new MemoryStream(ByteArray));

        #endregion

        #region ReadSecretKeyRing(InputStream)

        public static PgpSecretKeyRing? ReadSecretKeyRing(Stream InputStream)
        {

            var SecretKeyRingBundle = new PgpSecretKeyRingBundle(PgpPackets.Decode(InputStream));

            // we just loop through the collection till we find a key suitable for encryption, in the real
            // world you would probably want to be a bit smarter about this.
            foreach (var SecretKeyRing in SecretKeyRingBundle.GetKeyRings().Cast<PgpSecretKeyRing>())
            {
                foreach (var SecretKey in SecretKeyRing?.GetSecretKeys().Cast<PgpSecretKey>() ?? Array.Empty<PgpSecretKey>())
                {
                    if (SecretKey?.IsSigningKey == true)
                        return SecretKeyRing;
                }
            }

            throw new ArgumentException("Can't find signing key in key ring.");

        }

        #endregion

        #region ReadSecretKey(Text)

        /// <summary>
        /// The secret key in the given text that can sign: the primary key, or the
        /// signing subkey of a primary key that only certifies, as a key made for
        /// signing on a smartcard often has it.
        /// </summary>
        public static PgpSecretKey? ReadSecretKey(String Text)
            => ReadSecretKey(Text.ToMemoryStream());

        #endregion

        #region ReadSecretKey(InputStream)

        public static PgpSecretKey? ReadSecretKey(Stream InputStream)
            => ReadSecretKeyRing(InputStream)?.GetSecretKeys().Cast<PgpSecretKey>().FirstOrDefault(key => key.IsSigningKey && MaySign(key.PublicKey));

        #endregion

        #region MaySign(PublicKey)

        /// <summary>
        /// Whether a key is meant to sign: what the key flags of its self-signature
        /// say (RFC 4880 §5.2.3.21) - for the primary key its certification, for a
        /// subkey its binding signature. BouncyCastle's IsSigningKey asks only
        /// whether the algorithm could, and an Ed25519 primary key that only
        /// certifies could - the signing subkey beside it is the one to use.
        /// A key whose signatures say nothing about flags - an old one - may sign
        /// when its algorithm can.
        /// </summary>
        public static Boolean MaySign(PgpPublicKey PublicKey)
        {

            Int32? flags = null;

            foreach (var signature in PublicKey.GetSignatures().Cast<PgpSignature>())
            {

                if (!signature.HasSubpackets)
                    continue;

                var hashed = signature.GetHashedSubPackets();

                if (hashed is not null && hashed.HasSubpacket(SignatureSubpacketTag.KeyFlags))
                    flags = (flags ?? 0) | hashed.GetKeyFlags();

            }

            return flags is null
                       ? PublicKey.Algorithm is not (PublicKeyAlgorithmTag.ElGamalEncrypt or PublicKeyAlgorithmTag.ECDH or PublicKeyAlgorithmTag.RsaEncrypt)
                       : (flags.Value & PgpKeyFlags.CanSign) != 0;

        }

        #endregion

        #region KeyStatus(PublicKey, Primary, At, Flags)

        /// <summary>
        /// What is to be thought of a key of a ring at a point in time: whether it is revoked,
        /// has expired, and is meant for what it is asked for (RFC 9580 §5.2.1.11, §5.2.1.12,
        /// §5.2.3.13, §5.2.3.29). Of its self-signatures the most recent that verifies counts:
        /// "An implementation that encounters multiple self-signatures on the same object MUST
        /// select the most recent valid self-signature and ignore all other self-signatures"
        /// (§5.2.3.10) - what somebody else added to
        /// the ring says nothing.
        /// </summary>
        /// <param name="PublicKey">A key.</param>
        /// <param name="Primary">The primary key of its ring - the key itself, when it is that.</param>
        /// <param name="At">When the key was, or will be, used.</param>
        /// <param name="Flags">What for: one of these key flags has to be set, where the key has any.</param>
        /// <returns>Valid, KeyRevoked, KeyExpired, WeakAlgorithm - or Invalid, for a key that is not for this, or no key of this ring.</returns>
        public static PgpVerificationStatus KeyStatus(PgpPublicKey  PublicKey,
                                                      PgpPublicKey  Primary,
                                                      DateTime      At,
                                                      Int32         Flags)
        {

            // Nothing is verified with a weak key - not that a subkey is its own either.
            if (IsWeak(Primary) || IsWeak(PublicKey))
                return PgpVerificationStatus.WeakAlgorithm;

            // A subkey goes with its primary key.
            var status = SelfSigned(Primary, Primary, At, out var flags, out _);

            if (status == PgpVerificationStatus.Valid && PublicKey.KeyId != Primary.KeyId)
            {

                status = SelfSigned(PublicKey, Primary, At, out flags, out var binding);

                // The primary key says that the subkey is its own. Of one that signs, the subkey has
                // to say so, too - or anybody takes the key of somebody else for a subkey, and that
                // one's signatures for theirs.
                if (status == PgpVerificationStatus.Valid &&
                    (Flags & PgpKeyFlags.CanSign) != 0    &&
                    !IsBackSigned(binding, PublicKey, Primary))
                {
                    status = PgpVerificationStatus.Invalid;
                }

            }

            return status != PgpVerificationStatus.Valid
                       ? status
                       : flags is null || (flags.Value & Flags) != 0
                             ? PgpVerificationStatus.Valid
                             : PgpVerificationStatus.Invalid;

        }

        /// <summary>
        /// Whether the binding signature of a subkey holds one of the subkey itself: "A signature
        /// that binds a signing subkey MUST have an Embedded Signature subpacket in this binding
        /// signature that contains a 0x19 signature made by the signing subkey on the primary key
        /// and subkey" (RFC 9580 §5.2.1.8). It proves itself, and GnuPG leaves it unhashed.
        /// </summary>
        private static Boolean IsBackSigned(PgpSignature?  Binding,
                                            PgpPublicKey   Subkey,
                                            PgpPublicKey   Primary)
        {

            foreach (var packets in new[] { Binding?.GetHashedSubPackets(), Binding?.GetUnhashedSubPackets() })
            {

                if (packets?.HasSubpacket(SignatureSubpacketTag.EmbeddedSignature) != true)
                    continue;

                try
                {

                    foreach (var embedded in Of(packets.GetEmbeddedSignatures()))
                    {

                        if (embedded.SignatureType != PgpSignature.PrimaryKeyBinding)
                            continue;

                        embedded.InitVerify(Subkey);

                        if (embedded.VerifyCertification(Primary, Subkey))
                            return true;

                    }

                }
                catch (Exception e) when (e is IOException or PgpException or ArgumentException or InvalidOperationException)
                {
                    // None that holds.
                }

            }

            return false;

        }

        /// <summary>
        /// Whether a key is too weak to be used: "An implementation MUST NOT encrypt, sign, or verify
        /// using RSA keys of a size less than 2048 bits" (RFC 9580 §12.4), "MUST NOT sign or verify
        /// using DSA keys" (§12.5), "MUST NOT encrypt using Elgamal keys" (§12.6). To decrypt with
        /// one what was sent long ago is none of this.
        /// </summary>
        public static Boolean IsWeak(PgpPublicKey PublicKey)

            => PublicKey.Algorithm switch {

                   PublicKeyAlgorithmTag.RsaGeneral or
                   PublicKeyAlgorithmTag.RsaSign    or
                   PublicKeyAlgorithmTag.RsaEncrypt      => PublicKey.BitStrength < 2048,

                   PublicKeyAlgorithmTag.Dsa            or
                   PublicKeyAlgorithmTag.ElGamalEncrypt or
                   PublicKeyAlgorithmTag.ElGamalGeneral  => true,

                   _                                     => false

               };

        /// <summary>
        /// Whether a hash algorithm is broken: "Implementations MUST NOT generate signatures with
        /// MD5, SHA-1, or RIPEMD-160", and "MUST NOT validate any recent signature that depends on"
        /// one (RFC 9580 §9.5). Nor is an old one to be relied on, unless the message "has been in
        /// the secure custody of the user the whole time" - which nobody knows of a mail.
        /// </summary>
        public static Boolean IsWeak(HashAlgorithmTag HashAlgorithm)

            => HashAlgorithm is HashAlgorithmTag.MD2 or HashAlgorithmTag.MD5 or HashAlgorithmTag.Sha1 or HashAlgorithmTag.RipeMD160;

        /// <summary>
        /// Whether a signature asks for something nobody here knows: "If a subpacket is encountered
        /// that is marked critical but is unknown to the evaluating implementation, the evaluator
        /// SHOULD consider the signature to be in error" (RFC 9580 §5.2.3.7). Of notations, none is
        /// known, and "the criticality applies to that specific notation" (§5.2.3.24).
        /// </summary>
        private static Boolean AsksForTheUnknown(PgpSignature Signature)

            => Signature.GetHashedSubPackets()?.GetCriticalTags().Any(tag => tag == SignatureSubpacketTag.NotationData || !Enum.IsDefined(tag)) == true;

        /// <summary>
        /// What the primary key says of itself, or of a subkey: whether it is revoked or has
        /// expired, and the key flags of its most recent self-signature, null without any.
        /// </summary>
        private static PgpVerificationStatus SelfSigned(PgpPublicKey  PublicKey,
                                                        PgpPublicKey  Primary,
                                                        DateTime      At,
                                                        out Int32?    Flags,
                                                        out PgpSignature?  Latest)
        {

            var isPrimary       = PublicKey.KeyId == Primary.KeyId;
            var selfSignatures  = new List<PgpSignature>();

            Flags  = null;
            Latest = null;

            foreach (var signature in PublicKey.GetSignatures().Cast<PgpSignature>())
            {

                if (signature.KeyId != Primary.KeyId)
                    continue;

                switch (signature.SignatureType)
                {

                    case PgpSignature.KeyRevocation    when  isPrimary:
                    case PgpSignature.SubkeyRevocation when !isPrimary:

                        // "if it was merely superseded or retired, old signatures are still valid", and
                        // "If a key has been revoked because of a compromise, all signatures created by
                        // that key are suspect" (RFC 9580 §5.2.3.31) - as they are without a reason.
                        if (Verifies(signature, PublicKey, Primary, null) &&
                            (signature.CreationTime <= At ||
                             signature.GetHashedSubPackets()?.GetSubpackets(SignatureSubpacketTag.RevocationReason).OfType<RevocationReason>().FirstOrDefault()?.GetRevocationReason()
                                 is not (RevocationReasonTag.KeySuperseded or RevocationReasonTag.KeyRetired)))
                        {
                            return PgpVerificationStatus.KeyRevoked;
                        }

                        break;

                    case PgpSignature.DirectKey        when  isPrimary:
                    case PgpSignature.SubkeyBinding    when !isPrimary:

                        if (!AsksForTheUnknown(signature) && Verifies(signature, PublicKey, Primary, null))
                            selfSignatures.Add(signature);

                        break;

                }

            }

            // For a primary key its certifications, by user ID: what each says of the key.
            if (isPrimary)
                foreach (var userId in PublicKey.GetUserIds())
                    foreach (var signature in PublicKey.GetSignaturesForId(userId).Cast<PgpSignature>())
                        if (Certifies(signature, PublicKey, userId))
                            selfSignatures.Add(signature);

            // The most recent - before one without key flags, such as a direct key signature that
            // only names who else may revoke the key.
            var latest = selfSignatures.OrderByDescending(signature => signature.GetHashedSubPackets()?.HasSubpacket(SignatureSubpacketTag.KeyFlags) == true).
                                        ThenByDescending (signature => signature.CreationTime).
                                        FirstOrDefault();

            // "A subkey always has at least one Subkey Binding signature after it that is issued
            // using the primary key to tie the two keys together" (RFC 9580 §10.1.3). A primary key
            // without any self-signature says nothing against its use.
            if (latest is null)
                return isPrimary
                           ? PgpVerificationStatus.Valid
                           : PgpVerificationStatus.Invalid;

            Latest     = latest;
            var hashed = latest.GetHashedSubPackets();

            if (hashed?.HasSubpacket(SignatureSubpacketTag.KeyFlags) == true)
                Flags = hashed.GetKeyFlags();

            return hashed?.GetKeyExpirationTime() is > 0 and var seconds && PublicKey.CreationTime.AddSeconds(seconds) <= At
                       ? PgpVerificationStatus.KeyExpired
                       : PgpVerificationStatus.Valid;

        }

        /// <summary>
        /// Whether a signature is the primary key's own certification of one of its user IDs.
        /// </summary>
        private static Boolean Certifies(PgpSignature Signature, PgpPublicKey Primary, String UserId)

            => Signature.KeyId == Primary.KeyId &&
               Signature.SignatureType is PgpSignature.DefaultCertification or PgpSignature.NoCertification or PgpSignature.CasualCertification or PgpSignature.PositiveCertification &&
               !AsksForTheUnknown(Signature) &&
               Verifies(Signature, Primary, Primary, UserId);

        private static Boolean Verifies(PgpSignature Signature, PgpPublicKey PublicKey, PgpPublicKey Primary, String? UserId)
        {
            try
            {

                Signature.InitVerify(Primary);

                return UserId is not null
                           ? Signature.VerifyCertification(UserId, PublicKey)
                           : PublicKey.KeyId == Primary.KeyId
                                 ? Signature.VerifyCertification(PublicKey)
                                 : Signature.VerifyCertification(Primary, PublicKey);

            }
            catch (Exception e) when (e is IOException or PgpException or ArgumentException or InvalidOperationException)
            {
                return false;
            }
        }

        #endregion

        #region EncryptionKeyOf(KeyRing), SigningKeyOf(KeyRing)

        /// <summary>
        /// The key of a recipient's ring a message is to be encrypted to: the newest that is meant
        /// for communications, can, and is neither revoked nor expired - a subkey before the primary
        /// key. Null when the ring has none: then there is no message to be encrypted to it.
        /// </summary>
        public static PgpPublicKey? EncryptionKeyOf(PgpPublicKeyRing KeyRing)

            => KeyRing.GetPublicKeys().Cast<PgpPublicKey>().
                   Where            (key => key.IsEncryptionKey && KeyStatus(key, KeyRing.GetPublicKey(), DateTime.UtcNow, PgpKeyFlags.CanEncryptCommunications) == PgpVerificationStatus.Valid).
                   OrderBy          (key => key.KeyId == KeyRing.GetPublicKey().KeyId).
                   ThenByDescending (key => key.CreationTime).
                   FirstOrDefault();

        /// <summary>
        /// The key of a sender's ring to sign with: the primary key where it is for that, or else
        /// the newest subkey that is - neither revoked nor expired. Null when the ring has none.
        /// </summary>
        public static PgpSecretKey? SigningKeyOf(PgpSecretKeyRing KeyRing)

            => KeyRing.GetSecretKeys().Cast<PgpSecretKey>().
                   Where            (key => key.IsSigningKey && !key.IsPrivateKeyEmpty && KeyStatus(key.PublicKey, KeyRing.GetPublicKey(), DateTime.UtcNow, PgpKeyFlags.CanSign) == PgpVerificationStatus.Valid).
                   OrderByDescending(key => key.KeyId == KeyRing.GetPublicKey().KeyId).
                   ThenByDescending (key => key.PublicKey.CreationTime).
                   FirstOrDefault();

        #endregion

        #endregion


        #region CipherFor(Recipients, Wanted), CompressionFor(Recipients, Wanted)

        /// <summary>
        /// The ciphers a message is encrypted with, the strongest first - when its recipients take
        /// another than the one wanted.
        /// </summary>
        private static readonly SymmetricKeyAlgorithmTag[] Ciphers = [
            SymmetricKeyAlgorithmTag.Aes256,
            SymmetricKeyAlgorithmTag.Aes192,
            SymmetricKeyAlgorithmTag.Camellia256,
            SymmetricKeyAlgorithmTag.Camellia192,
            SymmetricKeyAlgorithmTag.Twofish,
            SymmetricKeyAlgorithmTag.Aes128,
            SymmetricKeyAlgorithmTag.Camellia128
        ];

        /// <summary>
        /// Whether nothing is to be encrypted with a cipher any more: "Implementations MUST NOT
        /// encrypt data with IDEA, TripleDES, or CAST5" (RFC 9580 §9.3), nor with none at all (§12.2.1).
        /// </summary>
        public static Boolean IsWeak(SymmetricKeyAlgorithmTag Cipher)

            => Cipher is SymmetricKeyAlgorithmTag.Null or
                         SymmetricKeyAlgorithmTag.Idea or
                         SymmetricKeyAlgorithmTag.TripleDes or
                         SymmetricKeyAlgorithmTag.Cast5 or
                         SymmetricKeyAlgorithmTag.Des;

        /// <summary>
        /// The cipher for a message to several recipients: "An implementation MUST NOT use a
        /// symmetric algorithm that is not in the recipient's preference list. When encrypting to
        /// more than one recipient, the implementation finds a suitable algorithm by taking the
        /// intersection of the preferences of the recipients" (RFC 9580 §12.2). AES-128 is in every
        /// list, said or not.
        /// </summary>
        /// <param name="Recipients">The rings of the recipients, each with the address it is used for.</param>
        /// <param name="Wanted">The cipher to use when all of them take it.</param>
        public static SymmetricKeyAlgorithmTag CipherFor(IEnumerable<(PgpPublicKeyRing KeyRing, String? Address)>  Recipients,
                                                         SymmetricKeyAlgorithmTag                                  Wanted)
        {

            var taken = Recipients.Select(recipient => PreferencesOf(recipient.KeyRing, recipient.Address)?.GetPreferredSymmetricAlgorithms() ?? []).
                                   ToList();

            return Ciphers.Prepend(Wanted).
                           Where  (cipher => !IsWeak(cipher)).
                           Append (SymmetricKeyAlgorithmTag.Aes128).
                           First  (cipher => cipher == SymmetricKeyAlgorithmTag.Aes128 || taken.All(list => list.Contains((Int32) cipher)));

        }

        /// <summary>
        /// The compression for a message to several recipients: the one wanted when all of them take
        /// it, or else none - "an implementation MUST NOT use an algorithm that is not in the
        /// preference vector", and "uncompressed messages may always be sent" (RFC 9580 §12.3.1). Of
        /// a key that says nothing, implementations assume ZIP.
        /// </summary>
        /// <param name="Recipients">The rings of the recipients, each with the address it is used for.</param>
        /// <param name="Wanted">The compression to use when all of them take it.</param>
        public static CompressionAlgorithmTag CompressionFor(IEnumerable<(PgpPublicKeyRing KeyRing, String? Address)>  Recipients,
                                                             CompressionAlgorithmTag                                   Wanted)

            => Recipients.All(recipient => (PreferencesOf(recipient.KeyRing, recipient.Address)?.GetPreferredCompressionAlgorithms() ?? [ (Int32) CompressionAlgorithmTag.Zip ]).
                                               Contains((Int32) Wanted))
                   ? Wanted
                   : CompressionAlgorithmTag.Uncompressed;

        /// <summary>
        /// What the keyholder prefers: the self-signature of the user ID with the address, or else
        /// of the primary one - "If the implementation locates this key via Alice's name, then the
        /// preferred AEAD ciphersuite is" the one of Alice's (RFC 9580 §5.2.3.10).
        /// </summary>
        private static PgpSignatureSubpacketVector? PreferencesOf(PgpPublicKeyRing KeyRing, String? Address)
        {

            var primary = KeyRing.GetPublicKey();

            return primary.GetUserIds().
                           Select           (userId => (UserId:   userId,
                                                        Says:     primary.GetSignaturesForId(userId).
                                                                          Where            (signature => Certifies(signature, primary, userId)).
                                                                          OrderByDescending(signature => signature.CreationTime).
                                                                          FirstOrDefault()?.
                                                                          GetHashedSubPackets())).
                           Where            (user => user.Says is not null).
                           OrderByDescending(user => Address is not null && user.UserId.Contains(Address, StringComparison.OrdinalIgnoreCase)).
                           ThenByDescending (user => user.Says!.IsPrimaryUserId()).
                           Select           (user => user.Says).
                           FirstOrDefault();

        }

        #endregion


        #region CreateSignature(InputStream, SecretKey, Passphrase, HashAlgorithm = HashAlgorithms.Sha512, BufferSize = 2 MByte)

        /// <summary>
        /// "Implementations MUST NOT generate signatures with MD5, SHA-1, or RIPEMD-160" (RFC 9580
        /// §9.5), nor with a weak key (§12.4, §12.5).
        /// </summary>
        /// <exception cref="ArgumentException">The signature would be none to rely on.</exception>
        private static void CheckSigning(PgpSecretKey SecretKey, HashAlgorithmTag HashAlgorithm)
        {

            if (IsWeak(HashAlgorithm))
                throw new ArgumentException($"Nothing is signed with {HashAlgorithm} any more!", nameof(HashAlgorithm));

            if (IsWeak(SecretKey.PublicKey))
                throw new ArgumentException($"Nothing is signed with a {SecretKey.PublicKey.BitStrength} bit key of {SecretKey.PublicKey.Algorithm} any more!", nameof(SecretKey));

        }

        public static PgpSignature CreateSignature(Stream            InputStream,
                                                   PgpSecretKey      SecretKey,
                                                   String            Passphrase,
                                                   HashAlgorithmTag  HashAlgorithm      = HashAlgorithmTag.Sha512,
                                                   UInt32            BufferSize         = 2*1024*1024) // Bytes
        {

            CheckSigning(SecretKey, HashAlgorithm);

            #region Init signature generator

            var SignatureGenerator  = new PgpSignatureGenerator(SecretKey.PublicKey.Algorithm,
                                                                HashAlgorithm);

            SignatureGenerator.InitSign(PgpSignature.BinaryDocument,
                                        SecretKey.ExtractPrivateKey(Passphrase.ToCharArray()));

            // RFC 9580 §5.2.3.35: "This subpacket SHOULD be included in all signatures."
            var subpackets = new PgpSignatureSubpacketGenerator();
            subpackets.SetIssuerFingerprint(isCritical: false, SecretKey.PublicKey);
            SignatureGenerator.SetHashedSubpackets(subpackets.Generate());

            #endregion

            #region Read input and update the signature generator

            var InputBuffer  = new Byte[BufferSize];
            var read         = 0;

            do
            {

                read = InputStream.Read(InputBuffer, 0, InputBuffer.Length);
                SignatureGenerator.Update(InputBuffer, 0, read);

            } while (read == BufferSize);

            InputStream.Close();

            #endregion

            return SignatureGenerator.Generate();

        }

        #endregion

        #region VerifyDetachedSignature(SignedData, ArmoredSignature, PublicKeys)

        /// <summary>
        /// Verify a detached OpenPGP signature (as used by multipart/signed, RFC 3156) over the given
        /// signed data, using the signer's public key looked up from <paramref name="PublicKeys"/>.
        /// </summary>
        /// <remarks>
        /// "These detached signatures are simply one or more Signature packets" (RFC 9580 §10.4): one
        /// by any of the keys given that holds is enough, whoever else signed before. It holds when
        /// it verifies, has not expired, and its key was to be used when it was made.
        /// </remarks>
        /// <param name="SignedData">The exact bytes that were signed.</param>
        /// <param name="ArmoredSignature">The armored (or binary) detached signature stream.</param>
        /// <param name="PublicKeys">A bundle of candidate signer public keys.</param>
        public static PgpSignatureVerification VerifyDetachedSignature(Byte[]                  SignedData,
                                                                       Stream                  ArmoredSignature,
                                                                       PgpPublicKeyRingBundle  PublicKeys)
        {

            PgpSignatureVerification? found = null;

            // The signature comes from whoever sent the message: armor around no base64 or around a
            // broken packet is a signature that does not verify - a result, not an exception for the
            // application that checks its incoming mail (RFC 3156 §5: "The second body MUST contain
            // the OpenPGP digital signature").
            try
            {

                // A signature that cannot be read is passed over, and is none that holds.
                using var decoder = PgpPackets.Decode(ArmoredSignature, out var malformed);

                var factory = new PgpObjectFactory(decoder);
                var layers  = 0;

                while (factory.NextPgpObject() is { } pgpObject)
                {

                    // Signatures may be wrapped in a compressed-data packet. What is in it may be one
                    // again, and one that unpacks to itself has no end: "An OpenPGP implementation
                    // SHOULD limit the number of layers of compression it is willing to decompress in a
                    // single message" (RFC 9580 §13.14).
                    if (pgpObject is PgpCompressedData compressed)
                    {

                        if (++layers > MaxCompressionLayers)
                        {
                            malformed = true;
                            break;
                        }

                        factory    = new PgpObjectFactory(PgpPackets.Decode(compressed.GetDataStream(), out var inside));
                        malformed |= inside;
                    }

                    else if (pgpObject is PgpSignatureList signatures)
                        foreach (var signature in Of(signatures))
                        {

                            var verification = Verify(signature, PublicKeys, () => {
                                                                                 signature.Update(SignedData);
                                                                                 return signature.Verify();
                                                                             });

                            if (verification.IsValid)
                                return verification;

                            found = Better(found, verification);

                        }

                }

                if (malformed)
                    found = Better(found, new PgpSignatureVerification(PgpVerificationStatus.Invalid));

            }
            catch (Exception e) when (e is IOException or PgpException)
            {
                found = Better(found, new PgpSignatureVerification(PgpVerificationStatus.Invalid));
            }

            return found ?? PgpSignatureVerification.NoSignature;

        }

        /// <summary>
        /// What one signature is worth: whether a key is given for it, it verifies, and both it and
        /// its key are to be relied on.
        /// </summary>
        /// <param name="Signature">The signature.</param>
        /// <param name="PublicKeys">The candidate signer public keys.</param>
        /// <param name="Holds">Whether it verifies. The signature is ready to be updated with the data by then.</param>
        private static PgpSignatureVerification Verify(PgpSignature            Signature,
                                                       PgpPublicKeyRingBundle  PublicKeys,
                                                       Func<Boolean>           Holds)
        {

            var publicKey = PublicKeys.GetPublicKey(Signature.KeyId);

            if (publicKey is null)
                return PgpSignatureVerification.NoMatchingKey(Signature.KeyId);

            // RFC 9580 §5.2.1: a Binary (0x00) and a Text (0x01) Signature of a document mean that
            // the signer "owns it, created it, or certifies that it has not been modified". The others
            // are of a key, of a user ID, of a point in time - a Timestamp Signature "is only
            // meaningful for the timestamp contained in it" - and say nothing of a document, though
            // the key made them: whoever has data signed as one of these has no signed message.
            if (Signature.SignatureType is not (PgpSignature.BinaryDocument or PgpSignature.CanonicalTextDocument))
                return new PgpSignatureVerification(PgpVerificationStatus.Invalid,
                                                    Signature.KeyId,
                                                    Signature.HashAlgorithm,
                                                    Signature.CreationTime);

            PgpVerificationStatus status;

            try
            {

                Signature.InitVerify(publicKey);

                status = Holds() && !AsksForTheUnknown(Signature)
                             ? KeyStatus(publicKey, PublicKeys.GetPublicKeyRing(Signature.KeyId).GetPublicKey(), Signature.CreationTime, PgpKeyFlags.CanSign)
                             : PgpVerificationStatus.Invalid;

                if (status == PgpVerificationStatus.Valid && IsWeak(Signature.HashAlgorithm))
                    status = PgpVerificationStatus.WeakAlgorithm;

                // RFC 9580 §5.2.3.18: "The validity period of the signature. This is the number of
                // seconds after the Signature Creation Time that the signature expires."
                if (status == PgpVerificationStatus.Valid &&
                    Signature.GetHashedSubPackets()?.GetSignatureExpirationTime() is > 0 and var seconds &&
                    Signature.CreationTime.AddSeconds(seconds) <= DateTime.UtcNow)
                {
                    status = PgpVerificationStatus.SignatureExpired;
                }

            }
            catch (Exception e) when (e is IOException or PgpException)
            {
                status = PgpVerificationStatus.Invalid;
            }

            return new PgpSignatureVerification(status,
                                                Signature.KeyId,
                                                Signature.HashAlgorithm,
                                                Signature.CreationTime);

        }

        /// <summary>
        /// Of two signatures that do not hold, the one to report: one by a key that was given before
        /// one by a key nobody gave.
        /// </summary>
        private static PgpSignatureVerification Better(PgpSignatureVerification?  Found,
                                                       PgpSignatureVerification   Another)

            => Found is null || Found.Status == PgpVerificationStatus.NoMatchingKey
                   ? Another.Status == PgpVerificationStatus.NoMatchingKey && Found is not null
                         ? Found
                         : Another
                   : Found;

        #endregion

        #region (private) AnonymousRecipient(EncryptedData, SecretKeys, Passphrase)

        /// <summary>
        /// The one of the keys that opens a session key which does not say whose it is, or null.
        /// </summary>
        private static PgpPrivateKey? AnonymousRecipient(PgpPublicKeyEncryptedData  EncryptedData,
                                                         PgpSecretKeyRingBundle     SecretKeys,
                                                         String                     Passphrase)
        {

            foreach (var secretKey in SecretKeys.GetKeyRings().SelectMany(ring => ring.GetSecretKeys()))
            {

                if (!secretKey.PublicKey.IsEncryptionKey || secretKey.IsPrivateKeyEmpty)
                    continue;

                try
                {

                    var privateKey = secretKey.ExtractPrivateKey(Passphrase.ToCharArray());

                    // Opens the session key, whose checksum is checked.
                    EncryptedData.GetSymmetricAlgorithm(privateKey);

                    return privateKey;

                }
                catch (Exception e) when (e is PgpException or IOException or ArgumentException or Org.BouncyCastle.Crypto.CryptoException or InvalidCastException or Org.BouncyCastle.Security.GeneralSecurityException)
                {
                    // Not this one - of another algorithm, or with another passphrase.
                }

            }

            return null;

        }

        #endregion

        #region Decrypt(ArmoredCiphertext, SecretKeys, Passphrase)

        /// <summary>
        /// Decrypt an OpenPGP message (as produced by <see cref="EncryptSignAndZip(Stream, UInt64, PgpSecretKey, String, IEnumerable{PgpPublicKey}, Stream, SymmetricKeyAlgorithmTag, HashAlgorithmTag, CompressionAlgorithmTag, Boolean, String, DateTimeOffset?)"/>)
        /// using whichever recipient secret key from <paramref name="SecretKeys"/> the message was
        /// encrypted to. Returns the recovered plaintext bytes.
        /// </summary>
        /// <param name="ArmoredCiphertext">The armored (or binary) OpenPGP message.</param>
        /// <param name="SecretKeys">The recipient's secret key ring bundle.</param>
        /// <param name="Passphrase">The passphrase protecting the matching secret key.</param>
        /// <exception cref="PgpException">No key fits, or the message is not integrity protected, or its integrity check fails - no plaintext is released then (RFC 9580 §5.7, §5.13.1).</exception>
        public static Byte[] Decrypt(Stream                  ArmoredCiphertext,
                                     PgpSecretKeyRingBundle  SecretKeys,
                                     String                  Passphrase)

            => DecryptAndVerify(ArmoredCiphertext, SecretKeys, Passphrase, null).Plaintext;

        #endregion

        #region DecryptAndVerify(ArmoredCiphertext, SecretKeys, Passphrase, SenderPublicKeys)

        /// <summary>
        /// Decrypt an OpenPGP message (as produced by <see cref="EncryptSignAndZip(Stream, UInt64, PgpSecretKey, String, IEnumerable{PgpPublicKey}, Stream, SymmetricKeyAlgorithmTag, HashAlgorithmTag, CompressionAlgorithmTag, Boolean, String, DateTimeOffset?)"/>,
        /// which signs as well as encrypts) and, in the same pass, verify the embedded one-pass signature
        /// against <paramref name="SenderPublicKeys"/>. Returns the recovered plaintext together with the
        /// signature verification result.
        /// </summary>
        /// <param name="ArmoredCiphertext">The armored (or binary) OpenPGP message.</param>
        /// <param name="SecretKeys">The recipient's secret key ring bundle.</param>
        /// <param name="Passphrase">The passphrase protecting the matching secret key.</param>
        /// <param name="SenderPublicKeys">Candidate signer public keys; null to skip signature verification.</param>
        /// <exception cref="PgpException">No key fits, or the message is not integrity protected, or its integrity check fails - no plaintext is released then (RFC 9580 §5.7, §5.13.1).</exception>
        public static (Byte[] Plaintext, PgpSignatureVerification Signature) DecryptAndVerify(Stream                   ArmoredCiphertext,
                                                                                              PgpSecretKeyRingBundle   SecretKeys,
                                                                                              String                   Passphrase,
                                                                                              PgpPublicKeyRingBundle?  SenderPublicKeys)
        {

            using var decoder = PgpPackets.Decode(ArmoredCiphertext);

            var factory       = new PgpObjectFactory(decoder);
            var encryptedList = factory.NextPgpObject() as PgpEncryptedDataList;

            if (encryptedList is null)
                throw new PgpException("The message does not begin with an encrypted-data list!");

            // Find the public-key encrypted session-key packet we hold a secret key for.
            PgpPublicKeyEncryptedData?  encrypted   = null;
            PgpPrivateKey?              privateKey  = null;

            // "Zero or more PKESK packets and/or SKESK packets" (RFC 9580 §5.1): a passphrase may open
            // the message as well.
            foreach (var candidate in encryptedList.GetEncryptedDataObjects().OfType<PgpPublicKeyEncryptedData>())
            {
                var secretKey = SecretKeys.GetSecretKey(candidate.KeyId);
                if (secretKey is not null)
                {
                    privateKey  = secretKey.ExtractPrivateKey(Passphrase.ToCharArray());
                    encrypted   = candidate;
                    break;
                }
            }

            // "An implementation MAY accept or use a Key ID of all zeros ... to hide the intended
            // decryption key. In this case, the receiving implementation would try all available
            // private keys, checking for a valid decrypted session key" (RFC 9580 §5.1.8).
            if (encrypted is null)
                foreach (var candidate in encryptedList.GetEncryptedDataObjects().OfType<PgpPublicKeyEncryptedData>().Where(candidate => candidate.KeyId == 0))
                {
                    if ((privateKey = AnonymousRecipient(candidate, SecretKeys, Passphrase)) is not null)
                    {
                        encrypted = candidate;
                        break;
                    }
                }

            if (encrypted is null || privateKey is null)
                throw new PgpException("No matching secret key for any of the message's recipients!");

            // The obsolete Symmetrically Encrypted Data packet has no MDC, so nothing tells a changed
            // ciphertext from the one that was sent: "An implementation SHOULD reject such a packet and
            // stop processing the message" (RFC 9580 §5.7) - there is no warning to return instead.
            if (!encrypted.IsIntegrityProtected())
                throw new PgpException("The message is not integrity protected (no MDC): it is not decrypted!");

            var clearFactory = new PgpObjectFactory(PgpPackets.Decode(encrypted.GetDataStream(privateKey), out var malformed));
            var message      = clearFactory.NextPgpObject();

            // The payload is compressed (EncryptSignAndZip zips it).
            if (message is PgpCompressedData compressed)
            {
                clearFactory = new PgpObjectFactory(PgpPackets.Decode(compressed.GetDataStream(), out var inside));
                message      = clearFactory.NextPgpObject();
                malformed   |= inside;
            }

            // One-pass signatures precede the literal data (the message is signed as well as encrypted),
            // and their signatures follow it: "the first Signature packet after the message corresponds
            // to the last One-Pass Signature packet and the final Signature packet corresponds to the
            // first One-Pass Signature packet" (RFC 9580 §5.4). Or the signatures precede it themselves
            // (§10.3: "Signature Packet, OpenPGP Message").
            var onePasses   = new List<PgpOnePassSignature>();
            var signatures  = new List<PgpSignature>();

            while (message is PgpOnePassSignatureList or PgpSignatureList)
            {

                if (message is PgpOnePassSignatureList onePassList)
                    for (var i = 0; i < onePassList.Count; i++)
                        onePasses.Add(onePassList[i]);

                if (message is PgpSignatureList signatureList)
                    signatures.AddRange(Of(signatureList));

                message = clearFactory.NextPgpObject();

            }

            if (message is not PgpLiteralData literal)
                throw new PgpException("The decrypted message did not contain literal data!");

            using var literalStream = literal.GetInputStream();
            using var output        = new MemoryStream();

            literalStream.CopyTo(output);

            var plaintext = output.ToArray();

            while (onePasses.Count > 0 && clearFactory.NextPgpObject() is PgpSignatureList trailer)
                signatures.AddRange(Of(trailer));

            // Determine the signature verification result: one by a key of the sender that holds is
            // enough, whoever else signed.
            PgpSignatureVerification? found = null;

            foreach (var candidate in signatures)
            {

                var verification = SenderPublicKeys is null
                                       ? PgpSignatureVerification.NoMatchingKey(candidate.KeyId)
                                       : Verify(candidate, SenderPublicKeys, () => {
                                                                                 candidate.Update(plaintext);
                                                                                 return candidate.Verify();
                                                                             });

                if (verification.IsValid)
                {
                    found = verification;
                    break;
                }

                found = Better(found, verification);

            }

            if (malformed && found?.IsValid != true)
                found = Better(found, new PgpSignatureVerification(PgpVerificationStatus.Invalid));

            var signature = found ?? PgpSignatureVerification.NoSignature;

            // The MDC, once all of the decrypted data has been read: "A mismatch of the hash indicates
            // that the message has been modified and MUST be treated as a security problem" (RFC 9580
            // §5.13.1), and the plaintext of such a message is not released (§13.7, EFAIL).
            if (!encrypted.Verify())
                throw new PgpException("The integrity check (MDC) of the message failed: it was modified, and it is not decrypted!");

            return (plaintext, signature);

        }

        #endregion

        #region (private) Of(Signatures)

        private static IEnumerable<PgpSignature> Of(PgpSignatureList Signatures)
            => Enumerable.Range(0, Signatures.Count).Select(i => Signatures[i]);


        #endregion

        #region WriteTo<T>(this Signature, OutputStream, ArmoredOutput = true, CloseOutputStream = true)

        public static T WriteTo<T>(this PgpSignature  Signature,
                                   T                  OutputStream,
                                   Boolean            ArmoredOutput      = true,
                                   Boolean            CloseOutputStream  = true)

            where T : Stream

        {

            #region Open/create output streams

            BcpgOutputStream? WrappedOutputStream = null;

            if (ArmoredOutput)
                WrappedOutputStream = new BcpgOutputStream(new ArmoredOutputStream(OutputStream));
            else
                WrappedOutputStream = new BcpgOutputStream(OutputStream);

            #endregion

            Signature.Encode(WrappedOutputStream);

            #region Close streams, if requested

            WrappedOutputStream.Flush();
            WrappedOutputStream.Close();

            // ArmoredOutputStream will not close the underlying stream!
            if (ArmoredOutput)
                OutputStream.Flush();

            if (CloseOutputStream)
                OutputStream.Close();

            #endregion

            return OutputStream;

        }

        #endregion


        #region (internal) CreateSignatureGenerator(SecretKey, Passphrase, HashAlgorithm)

        internal static PgpSignatureGenerator CreateSignatureGenerator(PgpSecretKey      SecretKey,
                                                                       String            Passphrase,
                                                                       HashAlgorithmTag  HashAlgorithm)
        {

            CheckSigning(SecretKey, HashAlgorithm);

            var SignatureGenerator = new PgpSignatureGenerator(SecretKey.PublicKey.Algorithm, HashAlgorithm);
            SignatureGenerator.InitSign(PgpSignature.CanonicalTextDocument, SecretKey.ExtractPrivateKey(Passphrase.ToCharArray()));

            // RFC 9580 §5.2.3.35: the fingerprint of the key "SHOULD be included in all signatures" -
            // a subkey as well, which has no user ID. And the first user ID of the key, if it has one.
            var subpackets = new PgpSignatureSubpacketGenerator();
            subpackets.SetIssuerFingerprint(isCritical: false, SecretKey.PublicKey);

            if (SecretKey.PublicKey.GetUserIds().Cast<String>().FirstOrDefault() is { } userId)
                subpackets.AddSignerUserId(isCritical: false, userId: userId);

            SignatureGenerator.SetHashedSubpackets(subpackets.Generate());

            return SignatureGenerator;

        }

        #endregion

        #region (internal) EncryptWith(this InputStream, PublicKey,  SymmetricKeyAlgorithm, BufferSize = 0x10000)

        internal static Stream EncryptWith(this Stream               InputStream,
                                           PgpPublicKey              PublicKey,
                                           SymmetricKeyAlgorithmTag  SymmetricKeyAlgorithm,
                                           UInt32                    BufferSize = 0x10000)

            => InputStream.EncryptWith([ PublicKey ], SymmetricKeyAlgorithm, BufferSize);

        #endregion

        #region (internal) EncryptWith(this InputStream, PublicKeys, SymmetricKeyAlgorithm, BufferSize = 0x10000)

        internal static Stream EncryptWith(this Stream                InputStream,
                                           IEnumerable<PgpPublicKey>  PublicKeys,
                                           SymmetricKeyAlgorithmTag   SymmetricKeyAlgorithm,
                                           UInt32                     BufferSize = 0x10000)
        {

            if (IsWeak(SymmetricKeyAlgorithm))
                throw new ArgumentException($"Nothing is encrypted with {SymmetricKeyAlgorithm} any more (RFC 9580 §9.3)!", nameof(SymmetricKeyAlgorithm));

            var EncryptedDataGenerator = new PgpEncryptedDataGenerator(SymmetricKeyAlgorithm, true, new SecureRandom());

            // Add one public-key encrypted session-key packet per recipient, so any single
            // recipient's private key can recover the (shared) symmetric session key.
            foreach (var publicKey in PublicKeys)
                EncryptedDataGenerator.AddMethod(!IsWeak(publicKey)
                                                     ? publicKey
                                                     : throw new ArgumentException($"Nothing is encrypted to a {publicKey.BitStrength} bit key of {publicKey.Algorithm} any more (RFC 9580 §12.4, §12.6)!", nameof(PublicKeys)));

            return EncryptedDataGenerator.Open(InputStream, new Byte[BufferSize]);

        }

        #endregion

        #region (internal) CompressWith(this InputStream, CompressionAlgorithm)

        internal static Stream CompressWith(this Stream InputStream, CompressionAlgorithmTag CompressionAlgorithm)
        {

            var CompressedDataGenerator = new PgpCompressedDataGenerator(CompressionAlgorithm);

            return CompressedDataGenerator.Open(InputStream);

        }

        #endregion

        #region (internal) LiteralOutputPipe(Name, Length, ModificationTime, OutputStream)

        /// <summary>
        /// Returns a stream to write your data into.
        /// </summary>
        internal static Stream LiteralOutputPipe(String          Name,
                                                 UInt64          Length,
                                                 DateTimeOffset  ModificationTime,
                                                 Stream          OutputStream)
        {

            var LiteralDataGenerator = new PgpLiteralDataGenerator();

            return LiteralDataGenerator.Open(OutputStream,
                                             PgpLiteralData.Binary,
                                             Name,
                                             (Int64) Length,
                                             ModificationTime.UtcDateTime);  // DateTime would be taken for local time

        }

        #endregion

        #region (internal) CopyAndHash(this InputStream, LiteralOutputStream, SignatureGenerator, OutputStream, BufferSize = 0x10000)

        /// <summary>
        /// Will read the input stream and copy it to the literal output stream and updates the signature generator.
        /// </summary>
        /// <param name="InputStream">A data source.</param>
        /// <param name="LiteralOutputStream">A literal output stream.</param>
        /// <param name="SignatureGenerator">A signature generator.</param>
        /// <param name="BufferSize">An optional buffer size.</param>
        internal static void CopyAndHash(this Stream            InputStream,
                                         Stream                 LiteralOutputStream,
                                         PgpSignatureGenerator  SignatureGenerator,
                                         UInt32                 BufferSize = 0x10000)
        {

            var Read    = 0;
            var Buffer  = new Byte[BufferSize];

            while ((Read = InputStream.Read(Buffer, 0, Buffer.Length)) > 0)
            {
                LiteralOutputStream.Write (Buffer, 0, Read);
                SignatureGenerator. Update(Buffer, 0, Read);
            }

        }

        #endregion

        #region EncryptSignAndZip(InputStream, Length, SecretKey, Passphrase, PublicKey,  OutputStream, ...)

        public static void EncryptSignAndZip(Stream                    InputStream,
                                             UInt64                    Length,
                                             PgpSecretKey              SecretKey,
                                             String                    Passphrase,
                                             PgpPublicKey              PublicKey,
                                             Stream                    OutputStream,
                                             SymmetricKeyAlgorithmTag  SymmetricKeyAlgorithm   = SymmetricKeyAlgorithmTag.Aes256,
                                             HashAlgorithmTag          HashAlgorithm           = HashAlgorithmTag.Sha512,
                                             CompressionAlgorithmTag   CompressionAlgorithm    = CompressionAlgorithmTag.Zip,
                                             Boolean                   ArmoredOutput           = true,
                                             String                    Filename                = "encrypted.asc",
                                             DateTimeOffset?           LastModificationTime    = null)

            => EncryptSignAndZip(InputStream,
                                 Length,
                                 SecretKey,
                                 Passphrase,
                                 [ PublicKey ],
                                 OutputStream,
                                 SymmetricKeyAlgorithm,
                                 HashAlgorithm,
                                 CompressionAlgorithm,
                                 ArmoredOutput,
                                 Filename,
                                 LastModificationTime);

        #endregion

        #region EncryptSignAndZip(InputStream, Length, SecretKey, Passphrase, PublicKeys, OutputStream, ...)

        /// <summary>
        /// Sign the input with <paramref name="SecretKey"/> and encrypt it to every recipient in
        /// <paramref name="PublicKeys"/> (one public-key encrypted session-key packet per recipient,
        /// so any of them can decrypt the same message).
        /// </summary>
        public static void EncryptSignAndZip(Stream                     InputStream,
                                             UInt64                     Length,
                                             PgpSecretKey               SecretKey,
                                             String                     Passphrase,
                                             IEnumerable<PgpPublicKey>  PublicKeys,
                                             Stream                     OutputStream,
                                             SymmetricKeyAlgorithmTag   SymmetricKeyAlgorithm   = SymmetricKeyAlgorithmTag.Aes256,
                                             HashAlgorithmTag           HashAlgorithm           = HashAlgorithmTag.Sha512,
                                             CompressionAlgorithmTag    CompressionAlgorithm    = CompressionAlgorithmTag.Zip,
                                             Boolean                    ArmoredOutput           = true,
                                             String                     Filename                = "encrypted.asc",
                                             DateTimeOffset?            LastModificationTime    = null)
        {

            #region Initial checks

            if (InputStream is null)
                throw new ArgumentNullException("The Input stream must not be null!");

            if (SecretKey is null)
                throw new ArgumentNullException("The secret key must not be null!");

            if (Passphrase is null)
                throw new ArgumentNullException("The pass phrase must not be null!");

            if (PublicKeys is null)
                throw new ArgumentNullException("The public keys must not be null!");

            var publicKeys = PublicKeys.ToList();

            if (publicKeys.Count == 0)
                throw new ArgumentException("At least one recipient public key is required!", nameof(PublicKeys));

            if (OutputStream is null)
                throw new ArgumentNullException("The output stream must not be null!");

            #endregion

            var InternalOutputStream = ArmoredOutput ? new ArmoredOutputStream(OutputStream) : OutputStream;

            using (var EncryptionPipe   = InternalOutputStream.EncryptWith(publicKeys, SymmetricKeyAlgorithm))
            using (var CompressionPipe  = CompressionAlgorithm != CompressionAlgorithmTag.Uncompressed
                                              ? EncryptionPipe.CompressWith(CompressionAlgorithm)
                                              : null)
            {

                // "An implementation MUST NOT use algorithm 0 as the indicated compression algorithm in
                // a Compressed Data packet" (RFC 9580 §12.3.1.1): what is not compressed is in no such
                // packet.
                var CompressAndEncryptPipe = CompressionPipe ?? EncryptionPipe;

                // Create signature generator...
                var SignatureGenerator = CreateSignatureGenerator(SecretKey,
                                                                  Passphrase,
                                                                  HashAlgorithm);

                // ...and write signature infos to the output stream
                SignatureGenerator.
                    GenerateOnePassVersion(isNested: false).
                    Encode(CompressAndEncryptPipe);


                using (var _LiteralOutputPipe = LiteralOutputPipe(Filename,
                                                                  Length,
                                                                  LastModificationTime ?? Illias.Timestamp.Now,
                                                                  CompressAndEncryptPipe))
                {

                    // Read plaintext and copy&hash it...
                    InputStream.CopyAndHash(_LiteralOutputPipe,
                                             SignatureGenerator);

                    // Write the generated signature to the output stream
                    SignatureGenerator.
                        Generate().
                        Encode(CompressAndEncryptPipe);

                }

            }

            InternalOutputStream.Flush();
            InternalOutputStream.Close();

        }

        #endregion

        #region EncryptSignAndZip(InputFile, SecretKey, Passphrase, PublicKey, OutputFile, ...)

        public static void EncryptSignAndZip(FileInfo                  InputFile,
                                             PgpSecretKey              SecretKey,
                                             String                    Passphrase,
                                             PgpPublicKey              PublicKey,
                                             FileInfo                  OutputFile,
                                             SymmetricKeyAlgorithmTag  SymmetricKeyAlgorithm   = SymmetricKeyAlgorithmTag.Aes256,
                                             HashAlgorithmTag          HashAlgorithm           = HashAlgorithmTag.Sha512,
                                             CompressionAlgorithmTag   CompressionAlgorithm    = CompressionAlgorithmTag.Zip,
                                             Boolean                   ArmoredOutput           = true)
        {

            EncryptSignAndZip(InputFile.OpenRead(),
                              (UInt64) InputFile.Length,
                              SecretKey,
                              Passphrase,
                              PublicKey,
                              OutputFile.OpenWrite(),
                              SymmetricKeyAlgorithm,
                              HashAlgorithm,
                              CompressionAlgorithm,
                              ArmoredOutput,
                              InputFile.Name,
                              InputFile.LastWriteTime);

        }

        #endregion

    }

}
