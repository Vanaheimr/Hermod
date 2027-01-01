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
    /// RFC 3156 (MIME Security with OpenPGP) on the framework of RFC 1847: what Hermod's
    /// e-mail builders write when they sign (multipart/signed, §5) and encrypt (multipart/encrypted,
    /// §4, signed in the combined form of §6.2), what <see cref="PgpMime"/> wraps around a signature
    /// or ciphertext made elsewhere, and what <see cref="EMail.VerifyPgpSignature(PgpPublicKeyRing)"/>
    /// and <see cref="EMail.DecryptAndVerifyPgp(PgpSecretKeyRing, String, PgpPublicKeyRing)"/> make of
    /// a message from someone else - with RFC 9580 (OpenPGP) where RFC 3156 hands over to it. The
    /// MIME is read by the suite's own reader below, the signatures checked and made, the
    /// ciphertexts opened and sealed with BouncyCastle directly, not through Hermod's OpenPGP class.
    /// </summary>
    [TestFixture]
    public sealed partial class PgpMimeTests
    {

        #region Keys

        private const String Passphrase = "conformance-passphrase";

        private PgpSecretKeyRing  alice      = null!;   // the sender
        private PgpPublicKeyRing  alicePub   = null!;
        private PgpSecretKeyRing  bob        = null!;   // the recipient
        private PgpPublicKeyRing  bobPub     = null!;
        private PgpSecretKeyRing  mallory    = null!;   // somebody else
        private PgpPublicKeyRing  malloryPub = null!;

        [OneTimeSetUp]
        public void GenerateKeys()
        {
            (alice,   alicePub)   = KeyRing("Alice <alice@example.com>");
            (bob,     bobPub)     = KeyRing("Bob <bob@example.org>");
            (mallory, malloryPub) = KeyRing("Mallory <mallory@example.net>");
        }

        private static (PgpSecretKeyRing, PgpPublicKeyRing) KeyRing(String Identity)
        {

            var rsa = new RsaKeyPairGenerator();
            rsa.Init(new RsaKeyGenerationParameters(BigInteger.ValueOf(0x10001), new SecureRandom(), 2048, 25));

            var generator = new PgpKeyRingGenerator(PgpSignature.PositiveCertification,
                                                    new PgpKeyPair(PublicKeyAlgorithmTag.RsaGeneral, rsa.GenerateKeyPair(), DateTime.UtcNow),
                                                    Identity, SymmetricKeyAlgorithmTag.Aes256, Passphrase.ToCharArray(),
                                                    true, null, null, new SecureRandom());

            return (generator.GenerateSecretKeyRing(), generator.GeneratePublicKeyRing());

        }

        private EMailAddress AliceWithKey  => new ("Alice", SimpleEMailAddress.Parse("alice@example.com"), alice, alicePub);
        private EMailAddress BobWithKey    => new ("Bob",   SimpleEMailAddress.Parse("bob@example.org"),   null,  bobPub);
        private static EMailAddress BobNoKey => (EMailAddress) SimpleEMailAddress.Parse("bob@example.org");

        #endregion

        #region What Hermod builds

        private static String Marker()
            => "pgp-" + Guid.NewGuid().ToString("N")[..12];

        /// <summary>
        /// The message as it goes out: its lines with CRLF, no Bcc.
        /// </summary>
        private static String Wire(EMail Mail)
            => String.Join("\r\n", Mail.ToText(false)) + "\r\n";

        private String SignedByHermod(String Text, HashAlgorithmTag Hash = HashAlgorithmTag.Sha256, Action<TextEMailBuilder>? More = null)
        {

            var builder = new TextEMailBuilder {
                              From           = AliceWithKey,
                              To             = BobNoKey,
                              Subject        = "Signed",
                              Text           = Text,
                              SecurityLevel  = EMailSecurity.sign,
                              HashAlgorithm  = Hash,
                              Passphrase     = Passphrase
                          };

            More?.Invoke(builder);

            EMail mail = builder;
            return Wire(mail);

        }

        private String EncryptedByHermod(String Text)
        {

            var builder = new TextEMailBuilder {
                              From           = AliceWithKey,
                              To             = BobWithKey,
                              Subject        = "Encrypted",
                              Text           = Text,
                              SecurityLevel  = EMailSecurity.encrypt,
                              HashAlgorithm  = HashAlgorithmTag.Sha256,
                              Passphrase     = Passphrase
                          };

            EMail mail = builder;
            return Wire(mail);

        }

        /// <summary>
        /// Texts a signed part has to carry through a relay unchanged: ASCII, not ASCII, white
        /// space at the end of a line, a line that begins with "From ", a line too long for 7bit.
        /// </summary>
        public static IEnumerable<TestCaseData> Texts()
        {
            yield return new TestCaseData("Hello Bob,\nall is well.\n").                                    SetArgDisplayNames("ASCII");
            yield return new TestCaseData("Grüße, Bob!\nÜbermorgen.\n").                                   SetArgDisplayNames("not ASCII");
            yield return new TestCaseData("Trailing space   \nand a tab\t\nand none\n").                    SetArgDisplayNames("trailing white space");
            yield return new TestCaseData("Hello\nFrom here on the line begins with From\n").              SetArgDisplayNames("From line");
            yield return new TestCaseData(new String('x', 120) + "\n").                                     SetArgDisplayNames("long line");
        }

        #endregion

        #region The tests' own MIME reader

        /// <summary>
        /// An entity split at its first empty line, the header fields unfolded (RFC 5322 §2.2.3).
        /// </summary>
        private static (List<(String Name, String Value)> Headers, String Body) Entity(String Text)
        {

            var end     = Text.StartsWith("\r\n", StringComparison.Ordinal) ? 0 : Text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            var header  = end <= 0 ? "" : Text[..end];
            var body    = end <  0 ? "" : Text[(end == 0 ? 2 : end + 4)..];
            var fields  = new List<(String, String)>();

            foreach (var line in header.Split("\r\n"))
            {
                if (line.Length == 0)
                    continue;
                if ((line[0] == ' ' || line[0] == '\t') && fields.Count > 0)
                    fields[^1] = (fields[^1].Item1, fields[^1].Item2 + line);
                else
                {
                    var colon = line.IndexOf(':');
                    fields.Add((line[..colon].Trim(), line[(colon + 1)..].Trim()));
                }
            }

            return (fields, body);

        }

        private static String? Field(List<(String Name, String Value)> Headers, String Name)
            => Headers.Where(h => h.Name.Equals(Name, StringComparison.OrdinalIgnoreCase)).Select(h => h.Value).FirstOrDefault();

        /// <summary>
        /// The media type of a Content-Type value, lower case.
        /// </summary>
        private static String MediaType(String? ContentType)
            => (ContentType ?? "text/plain").Split(';')[0].Trim().ToLowerInvariant();

        /// <summary>
        /// The parameters of a Content-Type value (RFC 2045 §5.1): name in lower case, the value
        /// unquoted, and whether it was a quoted-string.
        /// </summary>
        private static Dictionary<String, (String Value, Boolean Quoted)> Parameters(String? ContentType)
        {

            var result = new Dictionary<String, (String, Boolean)>();
            var text   = ContentType ?? "";
            var i      = text.IndexOf(';');

            while (i >= 0 && i < text.Length)
            {

                i++;
                while (i < text.Length && Char.IsWhiteSpace(text[i])) i++;
                var eq = text.IndexOf('=', i);
                if (eq < 0) break;
                var name = text[i..eq].Trim().ToLowerInvariant();
                i = eq + 1;

                if (i < text.Length && text[i] == '"')
                {
                    var value = new StringBuilder();
                    i++;
                    while (i < text.Length && text[i] != '"')
                    {
                        if (text[i] == '\\' && i + 1 < text.Length) i++;
                        value.Append(text[i++]);
                    }
                    result[name] = (value.ToString(), true);
                    i = text.IndexOf(';', i);
                }
                else
                {
                    var semi = text.IndexOf(';', i);
                    result[name] = ((semi < 0 ? text[i..] : text[i..semi]).Trim(), false);
                    i = semi;
                }

            }

            return result;

        }

        /// <summary>
        /// The body parts of a multipart body, each exactly as it stands between its delimiter
        /// line and the CRLF that belongs to the next delimiter (RFC 2046 §5.1.1).
        /// </summary>
        private static List<String> Parts(String Body, String Boundary)
        {

            var delimiter = "--" + Boundary;
            var parts     = new List<String>();
            var at        = Body.StartsWith(delimiter, StringComparison.Ordinal) ? 0 : Body.IndexOf("\r\n" + delimiter, StringComparison.Ordinal) + 2;

            if (at < 2 && !Body.StartsWith(delimiter, StringComparison.Ordinal))
                return parts;

            while (true)
            {

                var lineEnd = Body.IndexOf("\r\n", at, StringComparison.Ordinal);
                var line    = lineEnd < 0 ? Body[at..] : Body[at..lineEnd];

                if (line.StartsWith(delimiter + "--", StringComparison.Ordinal) || lineEnd < 0)
                    return parts;

                var start   = lineEnd + 2;
                var next    = Body.IndexOf("\r\n" + delimiter, start - 2, StringComparison.Ordinal);

                if (next < 0)
                    return parts;

                parts.Add(next < start ? "" : Body[start..next]);
                at = next + 2;

            }

        }

        /// <summary>
        /// A multipart message read: its Content-Type, its parameters and its parts.
        /// </summary>
        private static (String Type, Dictionary<String, (String Value, Boolean Quoted)> Parameters, List<String> Parts) Multipart(String Message)
        {
            var (headers, body) = Entity(Message);
            var contentType     = Field(headers, "Content-Type");
            var parameters      = Parameters(contentType);
            var parts           = parameters.TryGetValue("boundary", out var boundary) ? Parts(body, boundary.Value) : [];
            return (MediaType(contentType), parameters, parts);
        }

        #endregion

        #region The tests' own OpenPGP

        private static PgpPublicKey SigningKey(PgpPublicKeyRing Ring)
            => Ring.GetPublicKey();

        private static PgpPublicKey EncryptionKey(PgpPublicKeyRing Ring)
            => Ring.GetPublicKeys().Cast<PgpPublicKey>().FirstOrDefault(key => key.IsEncryptionKey) ?? Ring.GetPublicKey();

        private static PgpSignature ReadSignature(String Armored)
        {

            using var input = PgpUtilities.GetDecoderStream(new MemoryStream(Encoding.ASCII.GetBytes(Armored)));
            var found       = new PgpObjectFactory(input).NextPgpObject();

            if (found is PgpCompressedData compressed)
                found = new PgpObjectFactory(compressed.GetDataStream()).NextPgpObject();

            return found is PgpSignatureList list && list.Count > 0
                       ? list[0]
                       : throw new AssertionException("The signature part holds no OpenPGP signature.");

        }

        private static Boolean Holds(PgpSignature Signature, Byte[] Signed, PgpPublicKeyRing Signer)
        {
            Signature.InitVerify(SigningKey(Signer));
            Signature.Update(Signed);
            return Signature.Verify();
        }

        private static String Armor(Byte[] Binary)
        {
            using var output = new MemoryStream();
            using (var armor = new ArmoredOutputStream(output))
                armor.Write(Binary);
            return Encoding.ASCII.GetString(output.ToArray());
        }

        /// <summary>
        /// A detached signature over the octets, armored - binary document (0x00) or canonical
        /// text (0x01), RFC 9580 §5.2.1.
        /// </summary>
        private static String Sign(Byte[] Data, PgpSecretKeyRing Signer, HashAlgorithmTag Hash = HashAlgorithmTag.Sha256, Int32 Type = PgpSignature.BinaryDocument)
        {

            var key       = Signer.GetSecretKey();
            var generator = new PgpSignatureGenerator(key.PublicKey.Algorithm, Hash);
            generator.InitSign(Type, key.ExtractPrivateKey(Passphrase.ToCharArray()));
            generator.Update(Data);

            using var binary = new MemoryStream();
            generator.Generate().Encode(binary);
            return Armor(binary.ToArray());

        }

        /// <summary>
        /// An OpenPGP message to Bob: the literal data, signed by the given key or not, in a SEIPD
        /// packet with its MDC (RFC 9580 §5.13.1) or in the obsolete SED packet (§5.7). Binary.
        /// </summary>
        private Byte[] EncryptToBob(Byte[] Plaintext, Boolean IntegrityProtected = true, PgpSecretKeyRing? SignedBy = null)
        {

            using var output = new MemoryStream();

            var encryption = new PgpEncryptedDataGenerator(SymmetricKeyAlgorithmTag.Aes256, IntegrityProtected, new SecureRandom());
            encryption.AddMethod(EncryptionKey(bobPub));

            using (var encrypted = encryption.Open(output, new Byte[1 << 12]))
            {

                PgpSignatureGenerator? signer = null;

                if (SignedBy is not null)
                {
                    var key = SignedBy.GetSecretKey();
                    signer  = new PgpSignatureGenerator(key.PublicKey.Algorithm, HashAlgorithmTag.Sha256);
                    signer.InitSign(PgpSignature.BinaryDocument, key.ExtractPrivateKey(Passphrase.ToCharArray()));
                    signer.GenerateOnePassVersion(false).Encode(encrypted);
                }

                using (var literal = new PgpLiteralDataGenerator().Open(encrypted, PgpLiteralData.Binary, "", Plaintext.Length, DateTime.UtcNow))
                    literal.Write(Plaintext);

                if (signer is not null)
                {
                    signer.Update(Plaintext);
                    signer.Generate().Encode(encrypted);
                }

            }

            return output.ToArray();

        }

        /// <summary>
        /// A multipart/encrypted message to Bob around an armored OpenPGP message (RFC 3156 §4).
        /// </summary>
        private static String EncryptedMessage(String ArmoredCiphertext)

            => "From: Alice <alice@example.com>\r\n" +
               "To: Bob <bob@example.org>\r\n" +
               "Subject: Encrypted\r\n" +
               "MIME-Version: 1.0\r\n" +
               "Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"enc-boundary\"\r\n" +
               "\r\n" +
               "--enc-boundary\r\n" +
               "Content-Type: application/pgp-encrypted\r\n" +
               "\r\n" +
               "Version: 1\r\n" +
               "\r\n" +
               "--enc-boundary\r\n" +
               "Content-Type: application/octet-stream\r\n" +
               "\r\n" +
               ArmoredCiphertext.Replace("\r\n", "\n").Replace("\n", "\r\n").TrimEnd() + "\r\n" +
               "--enc-boundary--\r\n";

        /// <summary>
        /// A multipart/signed message with the given parts after the signed one (RFC 3156 §5).
        /// </summary>
        private static String SignedMessage(String SignedPart, String SignaturePart, String Protocol = "application/pgp-signature", params String[] More)
        {

            var message = new StringBuilder();

            message.Append("From: Alice <alice@example.com>\r\n");
            message.Append("To: Bob <bob@example.org>\r\n");
            message.Append("Subject: Signed\r\n");
            message.Append("MIME-Version: 1.0\r\n");
            message.Append($"Content-Type: multipart/signed; micalg=\"pgp-sha256\"; protocol=\"{Protocol}\"; boundary=\"sig-boundary\"\r\n");
            message.Append("\r\n");
            message.Append("--sig-boundary\r\n").Append(SignedPart).Append("\r\n");
            message.Append("--sig-boundary\r\n").Append(SignaturePart).Append("\r\n");

            foreach (var part in More)
                message.Append("--sig-boundary\r\n").Append(part).Append("\r\n");

            message.Append("--sig-boundary--\r\n");

            return message.ToString();

        }

        private static String SignaturePart(String Armored)
            => "Content-Type: application/pgp-signature; name=\"signature.asc\"\r\n\r\n" + Armored.Replace("\r\n", "\n").Replace("\n", "\r\n").TrimEnd();

        private const String ForeignSignedPart = "Content-Type: text/plain; charset=us-ascii\r\n" +
                                                 "Content-Transfer-Encoding: 7bit\r\n" +
                                                 "\r\n" +
                                                 "Bob, please pay the invoice 4711.\r\n" +
                                                 "Alice";

        private static EMail Parse(String Message)
            => EMail.Parse(Message.Split("\r\n"));

        #endregion

        private static Byte[] InnerPart(String Text = "Hello Bob.")
            => Encoding.ASCII.GetBytes("Content-Type: text/plain; charset=us-ascii\r\nContent-Transfer-Encoding: 7bit\r\n\r\n" + Text + "\r\n");

    }

}
