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
using System.Text;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.ACME
{

    /// <summary>
    /// The key of an ACME account, with which every request to the
    /// certificate authority is signed: ECDSA on P-256 (ES256) by default, or
    /// on P-384 (ES384) or P-521 (ES512), or RSA (RS256) - RFC 7518, section 3.1.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>The key is the account.</b> An ACME server knows an account by its
    /// public key, not by a name or a password: whoever has the key can order
    /// certificates for the account's names, revoke them, and deactivate it.
    /// So it is kept like a private key, and a server that runs for years keeps
    /// the same one - <see cref="LoadOrCreate"/> - instead of opening a new
    /// account at every start, which certificate authorities limit.
    /// </para>
    /// <para>
    /// <b>Why P-256 by default.</b> ES256 is the algorithm every ACME server
    /// accepts; RSA keys would do as well, and only make every request larger.
    /// The others are there for a server that takes something else only - the
    /// client turns to one of them by itself where a server refuses the key of
    /// an account still to be opened (RFC 8555, section 6.2, badSignatureAlgorithm).
    /// The account key has nothing to do with the key of the certificates
    /// ordered with it.
    /// </para>
    /// </remarks>
    public sealed class ACMEAccountKey : IDisposable
    {

        #region Data

        /// <summary>
        /// The JWS algorithms an account key signs with, by the kind of its key.
        /// </summary>
        public static IReadOnlyList<String> Algorithms { get; } = [ "ES256", "ES384", "ES512", "RS256" ];

        private readonly AsymmetricAlgorithm   key;
        private readonly Func<Byte[], Byte[]>  sign;
        private readonly JObject               jwk;

        #endregion

        #region Properties

        /// <summary>
        /// The JWS algorithm of every signature made with this key: "ES256",
        /// "ES384", "ES512" or "RS256", as the key is.
        /// </summary>
        public String   Algorithm     { get; }

        /// <summary>
        /// The public key as a JSON Web Key (RFC 7517), as the "jwk" of a
        /// request that has no account URL yet.
        /// </summary>
        public JObject  JWK
            => (JObject) jwk.DeepClone();

        /// <summary>
        /// The JWK thumbprint of the public key (RFC 7638): the second half of
        /// every key authorization, and so of every answer to a challenge.
        /// </summary>
        public String   Thumbprint    { get; }

        #endregion

        #region Constructor(s)

        private ACMEAccountKey(AsymmetricAlgorithm Key)
        {

            this.key  = Key;

            (Algorithm, jwk, sign) = JWSKey.Of(Key);

            // RFC 7638, section 3: the required members only, in lexicographic
            // order, without any whitespace - the one form two parties agree on
            // without having to talk about it. JWSKey.Of writes exactly those.
            this.Thumbprint  = Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(jwk.ToString(Formatting.None))));

        }

        #endregion


        #region (static) Generate(Algorithm = "ES256")

        /// <summary>
        /// A new account key, for the given JWS algorithm.
        /// </summary>
        /// <param name="Algorithm">"ES256" (P-256, the default), "ES384" (P-384), "ES512" (P-521) or "RS256" (RSA, 2048 bits).</param>
        public static ACMEAccountKey Generate(String Algorithm = "ES256")

            => new (Algorithm switch {
                        "ES256"  => ECDsa.Create(ECCurve.NamedCurves.nistP256),
                        "ES384"  => ECDsa.Create(ECCurve.NamedCurves.nistP384),
                        "ES512"  => ECDsa.Create(ECCurve.NamedCurves.nistP521),
                        "RS256"  => RSA.Create(2048),
                        _        => throw new ArgumentException($"An account key signs with {String.Join(", ", Algorithms)}, not with '{Algorithm}'.", nameof(Algorithm))
                    });

        #endregion

        #region (static) FromPem(Pem)

        /// <summary>
        /// An account key out of PEM: PKCS#8, SEC 1 or PKCS#1, as
        /// <see cref="ToPem"/> writes it and as certbot keeps its own - an ECDSA
        /// key on P-256, P-384 or P-521, or an RSA key of 2048 bits at least.
        /// </summary>
        public static ACMEAccountKey FromPem(String Pem)
        {

            // ECDSA first, the default; a PEM that is no ECDSA key - an RSA one,
            // or a label ECDSA does not read - is tried as RSA.
            var ecdsa = ECDsa.Create();

            try
            {
                ecdsa.ImportFromPem(Pem);
            }
            catch (Exception e) when (e is CryptographicException or ArgumentException)
            {

                ecdsa.Dispose();

                var rsa = RSA.Create();

                try
                {
                    rsa.ImportFromPem(Pem);
                    return new ACMEAccountKey(rsa);
                }
                catch
                {
                    rsa.Dispose();
                    throw;
                }

            }

            try
            {
                return new ACMEAccountKey(ecdsa);
            }
            catch
            {
                ecdsa.Dispose();
                throw;
            }

        }

        #endregion

        #region (static) LoadOrCreate(Path, Algorithm = "ES256")

        /// <summary>
        /// The account key kept in the given file - made and written there
        /// first, if there is none yet.
        /// </summary>
        /// <remarks>
        /// A file that is there and cannot be read is an error, not a reason to
        /// make a new key: overwriting it would lose the account.
        /// </remarks>
        /// <param name="Path">The file.</param>
        /// <param name="Algorithm">The JWS algorithm of a new key: "ES256" by default. A key that is there stays what it is.</param>
        public static ACMEAccountKey LoadOrCreate(String  Path,
                                                  String  Algorithm = "ES256")
        {

            if (File.Exists(Path))
                return FromPem(File.ReadAllText(Path));

            var accountKey = Generate(Algorithm);
            ACMEFiles.WritePrivate(Path, accountKey.ToPem());
            return accountKey;

        }

        #endregion

        #region ToPem()

        /// <summary>
        /// The private key as PKCS#8 PEM.
        /// </summary>
        public String ToPem()

            => key.ExportPkcs8PrivateKeyPem();

        #endregion

        #region Sign(Data)

        /// <summary>
        /// The JWS signature of the given octets (RFC 7518, section 3): for
        /// ECDSA R and S in the full length of the curve each, not DER; for RSA
        /// PKCS#1 v1.5 with SHA-256.
        /// </summary>
        public Byte[] Sign(Byte[] Data)

            => sign(Data);

        #endregion

        #region KeyAuthorization(Token)

        /// <summary>
        /// The key authorization of a challenge token (RFC 8555, section 8.1):
        /// what proves that whoever answers a challenge holds this account's key.
        /// </summary>
        public String KeyAuthorization(String Token)

            => $"{Token}.{Thumbprint}";

        #endregion

        #region Dispose()

        /// <summary>
        /// Forget the key.
        /// </summary>
        public void Dispose()
            => key.Dispose();

        #endregion

    }


    /// <summary>
    /// What a key signs a JWS with (RFC 7518, section 3.1): its algorithm, its
    /// public key as a JWK (RFC 7517) with exactly the members RFC 7638 hashes,
    /// in their order, and the signing itself.
    /// </summary>
    internal static class JWSKey
    {

        private const Int32 MinRSABits = 2048;

        public static (String Algorithm, JObject JWK, Func<Byte[], Byte[]> Sign) Of(AsymmetricAlgorithm Key)
        {

            switch (Key)
            {

                case ECDsa ecdsa:
                {

                    var parameters = ecdsa.ExportParameters(false);
                    var oid        = parameters.Curve.Oid;

                    var (curve, algorithm, hash) = (oid?.Value, oid?.FriendlyName) switch {
                                                       ("1.2.840.10045.3.1.7", _) or (_, "nistP256" or "ECDSA_P256" or "secp256r1" or "prime256v1")  => ("P-256", "ES256", HashAlgorithmName.SHA256),
                                                       ("1.3.132.0.34",        _) or (_, "nistP384" or "ECDSA_P384" or "secp384r1")                   => ("P-384", "ES384", HashAlgorithmName.SHA384),
                                                       ("1.3.132.0.35",        _) or (_, "nistP521" or "ECDSA_P521" or "secp521r1")                   => ("P-521", "ES512", HashAlgorithmName.SHA512),
                                                       _ => throw new ArgumentException($"An ECDSA key on {oid?.FriendlyName ?? oid?.Value ?? "this curve"} signs no JWS: P-256, P-384 and P-521 do.", nameof(Key))
                                                   };

                    // RFC 7518, section 6.2.1.2: x and y in the full length of the
                    // field, as ExportParameters gives them.
                    return (algorithm,
                            new JObject(
                                new JProperty("crv",  curve),
                                new JProperty("kty",  "EC"),
                                new JProperty("x",    Base64Url.EncodeToString(parameters.Q.X!)),
                                new JProperty("y",    Base64Url.EncodeToString(parameters.Q.Y!))
                            ),
                            data => ecdsa.SignData(data, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

                }

                case RSA rsa:
                {

                    if (rsa.KeySize < MinRSABits)
                        throw new ArgumentException($"An RSA key of {rsa.KeySize} bits is too small: {MinRSABits} at least (RFC 7518, section 3.3).", nameof(Key));

                    var parameters = rsa.ExportParameters(false);

                    return ("RS256",
                            new JObject(
                                new JProperty("e",    Base64Url.EncodeToString(parameters.Exponent!)),
                                new JProperty("kty",  "RSA"),
                                new JProperty("n",    Base64Url.EncodeToString(parameters.Modulus!))
                            ),
                            data => rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

                }

                default:
                    throw new ArgumentException($"A {Key.GetType().Name} signs no JWS: RSA and ECDSA keys do.", nameof(Key));

            }

        }

    }

}
