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

using System.Buffers.Text;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.ACME.Server
{

    /// <summary>
    /// What an ACME server answers instead of what was asked: a problem
    /// document of RFC 7807 with a type of RFC 8555, section 6.7.
    /// </summary>
    /// <param name="Status">The HTTP status.</param>
    /// <param name="Type">The last part of "urn:ietf:params:acme:error:...", "badNonce" say.</param>
    /// <param name="Detail">What went wrong, in a sentence.</param>
    public sealed class ACMEProblem(Int32   Status,
                                    String  Type,
                                    String  Detail) : Exception(Detail)
    {

        public Int32    Status       { get; } = Status;
        public String   Type         { get; } = Type;

        /// <summary>
        /// More of the answer: "algorithms" for badSignatureAlgorithm, say.
        /// </summary>
        public JObject? More         { get; init; }

        /// <summary>
        /// Where what conflicts is - the account that has the key already.
        /// </summary>
        public String?  Location     { get; init; }

        /// <summary>
        /// When the request may succeed again: the Retry-After of a problem
        /// "rateLimited" (RFC 8555, section 6.6).
        /// </summary>
        public TimeSpan? RetryAfter  { get; init; }

        public JObject ToJSON()
        {

            var json = new JObject(
                           new JProperty("type",    $"urn:ietf:params:acme:error:{Type}"),
                           new JProperty("detail",  Message),
                           new JProperty("status",  Status)
                       );

            if (More is not null)
                json.Merge(More);

            return json;

        }

    }


    /// <summary>
    /// A request of ACME as RFC 8555, section 6.2 has it: a JWS in its
    /// flattened JSON serialization - its protected header, read, its
    /// payload, and whether a signature holds by a key.
    /// </summary>
    /// <remarks>
    /// Read here, and checked here as far as the JWS alone says: one
    /// signature, no unprotected header, an algorithm of public keys, and
    /// either a "jwk" or a "kid". Whether the nonce is fresh, the URL the one
    /// it was sent to and the key the account's is for the server to say.
    /// </remarks>
    public sealed class ACMEJWS
    {

        #region Data

        /// <summary>
        /// The algorithms of a signature a request may have: of ECDSA on the
        /// three curves of NIST, RSA with PKCS#1 v1.5 or PSS, and EdDSA of
        /// Ed25519, which RFC 8555, section 6.2, says a server SHOULD take
        /// (RFC 8037). Never "none", never a MAC.
        /// </summary>
        public static readonly IReadOnlyList<String> Algorithms = [ "ES256", "ES384", "ES512", "RS256", "PS256", "EdDSA" ];

        /// <summary>
        /// The algorithms of the MAC of an external account binding.
        /// </summary>
        public static readonly IReadOnlyList<String> MACAlgorithms = [ "HS256", "HS384", "HS512" ];

        /// <summary>
        /// The fewest bits of an RSA key that signs a request.
        /// </summary>
        public const Int32 MinimumRSABits = 2048;

        #endregion

        #region Properties

        /// <summary>The protected header, base64url as sent: what is signed.</summary>
        public String    ProtectedText  { get; }

        /// <summary>The payload, base64url as sent: empty for a POST-as-GET.</summary>
        public String    PayloadText    { get; }

        public Byte[]    Signature      { get; }

        public JObject   Header         { get; }

        public String    Algorithm      { get; }

        /// <summary>The key of a new account, or of a certificate revoked with it.</summary>
        public JObject?  JWK            { get; }

        /// <summary>The URL of the account that signed, for everything else.</summary>
        public String?   KeyId          { get; }

        public String?   Nonce          { get; }

        public String?   URL            { get; }

        /// <summary>The payload, read; null for a POST-as-GET.</summary>
        public JObject?  Payload        { get; }

        /// <summary>Whether this is a POST-as-GET: an empty payload (RFC 8555, section 6.3).</summary>
        public Boolean   IsPostAsGet
            => PayloadText.Length == 0;

        #endregion

        #region Constructor(s)

        private ACMEJWS(String    ProtectedText,
                        String    PayloadText,
                        Byte[]    Signature,
                        JObject   Header,
                        JObject?  Payload)
        {

            this.ProtectedText  = ProtectedText;
            this.PayloadText    = PayloadText;
            this.Signature      = Signature;
            this.Header         = Header;
            this.Payload        = Payload;
            this.Algorithm      = StringOf(Header, "alg") ?? "";
            this.JWK            = Header["jwk"] as JObject;
            this.KeyId          = Header["kid"]?.Type == JTokenType.String ? Header.Value<String>("kid") : null;
            this.Nonce          = Header["nonce"]?.Type == JTokenType.String ? Header.Value<String>("nonce") : null;
            this.URL            = Header["url"]?.Type == JTokenType.String ? Header.Value<String>("url") : null;

        }

        #endregion


        #region (static) Parse(Body, MACAllowed = false)

        /// <summary>
        /// The JWS of a request's body, or the problem with it.
        /// </summary>
        /// <param name="Body">The body, as sent.</param>
        /// <param name="MACAllowed">Whether a MAC is the algorithm looked for - as in an external account binding - rather than a signature.</param>
        public static ACMEJWS Parse(String   Body,
                                    Boolean  MACAllowed = false)
        {

            JObject json;

            try
            {
                json = JSONOf(Body) as JObject
                           ?? throw new ACMEProblem(400, "malformed", "The body is no JWS.");
            }
            catch (JsonException)
            {
                throw new ACMEProblem(400, "malformed", "The body is no JSON, and so no JWS.");
            }

            return Parse(json, MACAllowed);

        }

        /// <summary>
        /// The JWS of a JSON object - the body of a request, or a JWS inside
        /// one - or the problem with it.
        /// </summary>
        public static ACMEJWS Parse(JObject  JSON,
                                    Boolean  MACAllowed = false)
        {

            if (JSON["signatures"] is not null)
                throw new ACMEProblem(400, "malformed", "A request of ACME is a flattened JWS of one signature, not a general one of several.");

            if (JSON["header"] is not null)
                throw new ACMEProblem(400, "malformed", "A request of ACME has no unprotected header (RFC 8555, section 6.2).");

            if (JSON["protected"]?.Type != JTokenType.String ||
                JSON["payload"]  ?.Type != JTokenType.String ||
                JSON["signature"]?.Type != JTokenType.String)
            {
                throw new ACMEProblem(400, "malformed", "A JWS has \"protected\", \"payload\" and \"signature\", each base64url.");
            }

            var protectedText  = JSON.Value<String>("protected")!;
            var payloadText    = JSON.Value<String>("payload")!;

            JObject header;
            JObject? payload   = null;
            Byte[]   signature;

            try
            {

                header    = JSONOf(Encoding.UTF8.GetString(Base64UrlDecode(protectedText))) as JObject
                                ?? throw new ACMEProblem(400, "malformed", "The protected header is no JSON object.");
                signature = Base64UrlDecode(JSON.Value<String>("signature")!);

                if (payloadText.Length > 0)
                {

                    var text = Encoding.UTF8.GetString(Base64UrlDecode(payloadText));

                    // A payload that is no object is one no resource of ACME
                    // reads - but for "{}", which is an object.
                    payload  = JSONOf(text) as JObject
                                   ?? throw new ACMEProblem(400, "malformed", "The payload is no JSON object.");

                }

            }
            catch (ACMEProblem)
            {
                throw;
            }
            catch (Exception e) when (e is FormatException or JsonException or ArgumentException)
            {
                throw new ACMEProblem(400, "malformed", "The protected header, the payload or the signature is not base64url of what it should be.");
            }

            // RFC 8555, section 6.2: no Unencoded Payload Option of RFC 7797.
            // And ACME has no extension a JWS would name as critical: one it
            // names is one not understood, and the JWS is invalid (RFC 7515,
            // section 4.1.11).
            if (header.ContainsKey("b64") || header.ContainsKey("crit"))
                throw new ACMEProblem(400, "malformed", "A request of ACME has no \"b64\" and no \"crit\" in its protected header.");

            // What is there counts, whatever it is: a "jwk" that is no key
            // beside a "kid" is a "jwk" beside a "kid" all the same.
            if (header.ContainsKey("jwk") && header["jwk"]!.Type != JTokenType.Object)
                throw new ACMEProblem(400, "malformed", "The \"jwk\" of a request is a JSON object.");

            if (header.ContainsKey("kid") && header["kid"]!.Type != JTokenType.String)
                throw new ACMEProblem(400, "malformed", "The \"kid\" of a request is a string, the URL of an account.");

            var jws = new ACMEJWS(protectedText, payloadText, signature, header, payload);

            if (MACAllowed)
            {
                if (!MACAlgorithms.Contains(jws.Algorithm))
                    throw new ACMEProblem(400, "malformed", $"An external account binding is signed with a MAC: {String.Join(", ", MACAlgorithms)}.");
            }

            else if (!Algorithms.Contains(jws.Algorithm))
                throw new ACMEProblem(400, "badSignatureAlgorithm", $"'{jws.Algorithm}' is no algorithm this server takes: {String.Join(", ", Algorithms)}.") {
                          More = new JObject(new JProperty("algorithms", new JArray(Algorithms)))
                      };

            if (!MACAllowed && (jws.JWK is null) == (jws.KeyId is null))
                throw new ACMEProblem(400, "malformed", "A request has either a \"jwk\" or a \"kid\" in its protected header, and never both.");

            return jws;

        }

        #endregion

        #region SignedBy(JWK)

        /// <summary>
        /// Whether the signature holds by the given public key - of the kind,
        /// and the size, the algorithm asks for.
        /// </summary>
        public Boolean SignedBy(JObject JWK)
        {

            var data = Encoding.ASCII.GetBytes($"{ProtectedText}.{PayloadText}");

            switch (Algorithm)
            {

                case "ES256":
                case "ES384":
                case "ES512":
                {

                    using var key = ECKeyOf(JWK, Algorithm);
                    var hash      = Algorithm switch { "ES384" => HashAlgorithmName.SHA384, "ES512" => HashAlgorithmName.SHA512, _ => HashAlgorithmName.SHA256 };

                    return key.VerifyData(data, Signature, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

                }

                case "RS256":
                case "PS256":
                {

                    using var key = RSAKeyOf(JWK);

                    return key.VerifyData(data, Signature, HashAlgorithmName.SHA256,
                                          Algorithm == "PS256" ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1);

                }

                // RFC 8037, section 3.1: PureEdDSA, the signing input signed as
                // it is, a signature of 64 bytes (RFC 8032, section 5.1.6).
                case "EdDSA":
                {

                    var key = Ed25519KeyOf(JWK);

                    if (Signature.Length != Ed25519PrivateKeyParameters.SignatureSize)
                        return false;

                    var verifier = new Ed25519Signer();
                    verifier.Init(false, key);
                    verifier.BlockUpdate(data, 0, data.Length);

                    return verifier.VerifySignature(Signature);

                }

                default:
                    return false;

            }

        }

        #endregion

        #region MACHolds(Key)

        /// <summary>
        /// Whether the MAC of an external account binding holds by its key.
        /// </summary>
        public Boolean MACHolds(Byte[] Key)
        {

            var data = Encoding.ASCII.GetBytes($"{ProtectedText}.{PayloadText}");

            var mac  = Algorithm switch {
                           "HS384" => HMACSHA384.HashData(Key, data),
                           "HS512" => HMACSHA512.HashData(Key, data),
                           _       => HMACSHA256.HashData(Key, data)
                       };

            return CryptographicOperations.FixedTimeEquals(mac, Signature);

        }

        #endregion


        #region (static) Thumbprint(JWK)

        /// <summary>
        /// The thumbprint of a public key, RFC 7638: SHA-256 of its members
        /// that matter, in the order of their names, base64url - what a key
        /// authorization ends with, and what tells accounts apart.
        /// </summary>
        public static String Thumbprint(JObject JWK)
        {

            var kty = StringOf(JWK, "kty");

            var canonical = kty switch {
                                "EC"  => $"{{\"crv\":{Quoted(JWK, "crv")},\"kty\":\"EC\",\"x\":{Quoted(JWK, "x")},\"y\":{Quoted(JWK, "y")}}}",
                                "RSA" => $"{{\"e\":{Quoted(JWK, "e")},\"kty\":\"RSA\",\"n\":{Quoted(JWK, "n")}}}",
                                // RFC 8037, section 2: "crv", "kty" and "x".
                                "OKP" => $"{{\"crv\":{Quoted(JWK, "crv")},\"kty\":\"OKP\",\"x\":{Quoted(JWK, "x")}}}",
                                _     => throw new ACMEProblem(400, "badPublicKey", $"A key of the type '{kty}' is none this server takes: EC, RSA and OKP.")
                            };

            return Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));

        }

        private static String Quoted(JObject JWK, String Member)

            => JWK[Member]?.Type == JTokenType.String
                   ? JsonConvert.ToString(JWK.Value<String>(Member)!)
                   : throw new ACMEProblem(400, "badPublicKey", $"The key has no \"{Member}\".");

        #endregion

        #region (static) Check(JWK)

        /// <summary>
        /// The key of a JWK, checked to be one this server takes - or the
        /// problem with it.
        /// </summary>
        public static void Check(JObject JWK)
        {
            switch (StringOf(JWK, "kty"))
            {

                case "EC":
                    using (ECKeyOf(JWK, null)) { }
                    break;

                case "RSA":
                    using (RSAKeyOf(JWK)) { }
                    break;

                case "OKP":
                    Ed25519KeyOf(JWK);
                    break;

                default:
                    throw new ACMEProblem(400, "badPublicKey", "A key of ACME is of EC, of RSA or of OKP (Ed25519).");

            }
        }

        #endregion

        #region (static) SameKey(JWK, Certificate)

        /// <summary>
        /// Whether a JWK is the public key of a certificate - what may revoke
        /// it without an account (RFC 8555, section 7.6).
        /// </summary>
        public static Boolean SameKey(JObject           JWK,
                                      X509Certificate2  Certificate)
        {

            try
            {

                Byte[] spki;

                switch (StringOf(JWK, "kty"))
                {

                    case "EC":
                        using (var key = ECKeyOf(JWK, null))
                            spki = key.ExportSubjectPublicKeyInfo();
                        break;

                    case "RSA":
                        using (var key = RSAKeyOf(JWK))
                            spki = key.ExportSubjectPublicKeyInfo();
                        break;

                    // RFC 8410, section 4: SEQUENCE { SEQUENCE { id-Ed25519 },
                    // BIT STRING of the 32 bytes of the key }.
                    case "OKP":
                        spki = [ .. Ed25519SPKIPrefix, .. Ed25519KeyOf(JWK).GetEncoded() ];
                        break;

                    default:
                        return false;

                }

                return spki.AsSpan().SequenceEqual(Certificate.PublicKey.ExportSubjectPublicKeyInfo());

            }
            catch (ACMEProblem)
            {
                return false;
            }

        }

        #endregion

        #region (static) JWKOf(PublicKey)

        /// <summary>
        /// The JWK of a public key of EC, RSA or Ed25519 - to tell whether the
        /// key of a CSR is the key of the account, which RFC 8555, section
        /// 11.1, forbids.
        /// </summary>
        public static JObject? JWKOf(PublicKey PublicKey)
        {

            // RFC 8410, section 3: id-Ed25519, the key the 32 bytes of the
            // BIT STRING.
            if (PublicKey.Oid.Value == Ed25519OID)
            {

                var x = PublicKey.EncodedKeyValue.RawData;

                return x.Length == Ed25519PublicKeyParameters.KeySize
                           ? new JObject(
                                 new JProperty("crv", "Ed25519"),
                                 new JProperty("kty", "OKP"),
                                 new JProperty("x",   Base64Url.EncodeToString(x))
                             )
                           : null;

            }

            if (PublicKey.GetECDsaPublicKey() is ECDsa ec)
            {
                using (ec)
                {

                    var parameters = ec.ExportParameters(false);

                    var curve      = parameters.Curve.Oid?.Value switch {
                                         "1.2.840.10045.3.1.7" => "P-256",
                                         "1.3.132.0.34"        => "P-384",
                                         "1.3.132.0.35"        => "P-521",
                                         _                     => null
                                     };

                    return curve is null
                               ? null
                               : new JObject(
                                     new JProperty("crv", curve),
                                     new JProperty("kty", "EC"),
                                     new JProperty("x",   Base64Url.EncodeToString(parameters.Q.X)),
                                     new JProperty("y",   Base64Url.EncodeToString(parameters.Q.Y))
                                 );

                }
            }

            if (PublicKey.GetRSAPublicKey() is RSA rsa)
            {
                using (rsa)
                {
                    var parameters = rsa.ExportParameters(false);
                    return new JObject(
                               new JProperty("e",   Base64Url.EncodeToString(parameters.Exponent)),
                               new JProperty("kty", "RSA"),
                               new JProperty("n",   Base64Url.EncodeToString(parameters.Modulus))
                           );
                }
            }

            return null;

        }

        #endregion


        #region (static) Base64UrlDecode(Text)

        /// <summary>
        /// The bytes of base64url as RFC 8555, section 5, and RFC 7515,
        /// section 2, have it: of its alphabet alone, without padding,
        /// whitespace or anything else - which Base64Url.DecodeFromChars
        /// would take or skip.
        /// </summary>
        /// <exception cref="FormatException">Where it is not.</exception>
        public static Byte[] Base64UrlDecode(String Text)
        {

            foreach (var c in Text)
            {
                if (!(c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_'))
                    throw new FormatException("base64url has no padding, no whitespace and nothing else but its alphabet.");
            }

            return Base64Url.DecodeFromChars(Text);

        }

        #endregion

        #region (private static) JSONOf(Text)

        /// <summary>
        /// The JSON value of a text that is one, completely: not cut short,
        /// nothing after it, and no NUL anywhere - which the serializer of
        /// Newtonsoft would read past (RFC 8259, section 2; RFC 7515,
        /// section 5.2, step 3).
        /// </summary>
        /// <exception cref="JsonException">Where it is no JSON text.</exception>
        private static JToken JSONOf(String Text)
        {

            if (Text.Contains('\0'))
                throw new JsonReaderException("A JSON text has no NUL.");

            using var reader = new JsonTextReader(new StringReader(Text)) {
                                   DateParseHandling   = DateParseHandling.None,
                                   FloatParseHandling  = FloatParseHandling.Decimal,
                                   MaxDepth            = 16
                               };

            var json = JToken.ReadFrom(reader);

            if (reader.Read())
                throw new JsonReaderException("A JSON text is one value, and nothing after it.");

            return json;

        }

        #endregion

        #region (private static) StringOf(JSON, Member)

        /// <summary>
        /// A member of a header or a JWK where it is a string, and null where
        /// it is missing or anything else - an array, an object, a number too
        /// large for Value&lt;String&gt;, which would throw and be a 500.
        /// </summary>
        private static String? StringOf(JObject  JSON,
                                        String   Member)

            => JSON[Member] is JValue { Type: JTokenType.String, Value: String text }
                   ? text
                   : null;

        #endregion

        #region (private static) Ed25519KeyOf(JWK)

        /// <summary>The object identifier of Ed25519 (RFC 8410, section 3).</summary>
        private const String Ed25519OID = "1.3.101.112";

        /// <summary>
        /// What a SubjectPublicKeyInfo of Ed25519 has before the 32 bytes of
        /// its key (RFC 8410, section 4).
        /// </summary>
        private static readonly Byte[] Ed25519SPKIPrefix = [ 0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00 ];

        /// <summary>
        /// The public key of a JWK of Ed25519 (RFC 8037, section 2): "kty"
        /// "OKP", "crv" "Ed25519" - Ed448 this server does not take, as RFC
        /// 8555 asks for Ed25519 alone - and "x" of 32 bytes, a point of the
        /// curve.
        /// </summary>
        private static Ed25519PublicKeyParameters Ed25519KeyOf(JObject JWK)
        {

            if (StringOf(JWK, "kty") != "OKP")
                throw new ACMEProblem(400, "badPublicKey", "EdDSA is signed with a key of OKP.");

            var crv = StringOf(JWK, "crv");

            if (crv != "Ed25519")
                throw new ACMEProblem(400, "badPublicKey", $"'{crv}' is no curve of EdDSA this server takes: Ed25519.");

            try
            {

                var x = Base64UrlDecode(StringOf(JWK, "x") ?? "");

                if (x.Length != Ed25519PublicKeyParameters.KeySize)
                    throw new ACMEProblem(400, "badPublicKey", $"A key of Ed25519 is {Ed25519PublicKeyParameters.KeySize} bytes, not {x.Length}.");

                return new Ed25519PublicKeyParameters(x, 0);

            }
            catch (Exception e) when (e is FormatException or ArgumentException)
            {
                throw new ACMEProblem(400, "badPublicKey", "The key is no point of Ed25519.");
            }

        }

        #endregion

        #region (private static) ECKeyOf(JWK, Algorithm) / RSAKeyOf(JWK)

        private static ECDsa ECKeyOf(JObject  JWK,
                                     String?  Algorithm)
        {

            if (StringOf(JWK, "kty") != "EC")
                throw new ACMEProblem(400, "badPublicKey", $"{Algorithm} is signed with a key of EC.");

            var crv = StringOf(JWK, "crv");

            var (curve, length, algorithm) = crv switch {
                                                 "P-256" => (ECCurve.NamedCurves.nistP256, 32, "ES256"),
                                                 "P-384" => (ECCurve.NamedCurves.nistP384, 48, "ES384"),
                                                 "P-521" => (ECCurve.NamedCurves.nistP521, 66, "ES512"),
                                                 _       => throw new ACMEProblem(400, "badPublicKey", $"'{crv}' is no curve this server takes: P-256, P-384 and P-521.")
                                             };

            // RFC 7518, section 3.4: ES256 on P-256, ES384 on P-384, ES512 on P-521.
            if (Algorithm is not null && Algorithm != algorithm)
                throw new ACMEProblem(400, "badSignatureAlgorithm", $"A key of {crv} signs with {algorithm}, not with {Algorithm}.") {
                          More = new JObject(new JProperty("algorithms", new JArray(Algorithms)))
                      };

            try
            {

                var x = Base64UrlDecode(StringOf(JWK, "x") ?? "");
                var y = Base64UrlDecode(StringOf(JWK, "y") ?? "");

                if (x.Length != length || y.Length != length)
                    throw new ACMEProblem(400, "badPublicKey", $"A point of {crv} has coordinates of {length} bytes.");

                // ECDsa.Create checks that the point is on the curve: OpenSSL
                // throws a CryptographicException, CNG a PlatformNotSupported-
                // Exception - or nothing yet, until the key is used. Exporting
                // it makes CNG look at it here, where a point off the curve is
                // badPublicKey rather than a 500 later.
                var key = ECDsa.Create(new ECParameters { Curve = curve, Q = new ECPoint { X = x, Y = y } });

                try
                {
                    key.ExportParameters(false);
                }
                catch
                {
                    key.Dispose();
                    throw;
                }

                return key;

            }
            catch (Exception e) when (e is FormatException or CryptographicException or PlatformNotSupportedException)
            {
                throw new ACMEProblem(400, "badPublicKey", $"The key is no point of {crv}.");
            }

        }

        private static RSA RSAKeyOf(JObject JWK)
        {

            if (StringOf(JWK, "kty") != "RSA")
                throw new ACMEProblem(400, "badPublicKey", "RS256 and PS256 are signed with a key of RSA.");

            try
            {

                var n = Base64UrlDecode(StringOf(JWK, "n") ?? "");
                var e = Base64UrlDecode(StringOf(JWK, "e") ?? "");

                var bits = (n.Length - (n.Length > 0 && n[0] == 0 ? 1 : 0)) * 8;

                if (bits < MinimumRSABits || bits > 8192)
                    throw new ACMEProblem(400, "badPublicKey", $"A key of RSA has {MinimumRSABits} to 8192 bits, not {bits}.");

                var rsa = RSA.Create();
                rsa.ImportParameters(new RSAParameters { Modulus = n, Exponent = e });
                return rsa;

            }
            catch (Exception e) when (e is FormatException or CryptographicException)
            {
                throw new ACMEProblem(400, "badPublicKey", "The key is no key of RSA.");
            }

        }

        #endregion

    }

}
