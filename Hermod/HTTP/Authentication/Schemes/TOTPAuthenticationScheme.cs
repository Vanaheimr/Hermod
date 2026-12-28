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

using System.Text;
using System.Security.Cryptography;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.TOTP;

using TOTPGenerator = org.GraphDefined.Vanaheimr.Hermod.TOTPGenerator;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP
{

    /// <summary>
    /// The <c>TOTP</c> HTTP authentication scheme (Section 5 of the Open Charging Technology
    /// TOTP HTTP Authentication specification): <c>Authorization: TOTP login="&lt;b64&gt;", totp="&lt;b64&gt;"</c>.
    /// </summary>
    /// <remarks>
    /// Wire credentials are parsed strictly via <see cref="TOTPAuthorization.TryParse"/>.
    /// When constructed with a <see cref="TOTPConfig"/> lookup, verification follows
    /// Sections 5.3 and 6.2 of the specification (previous/current/next validity slots,
    /// constant-time comparison, TLS channel binding enforcement, fail-closed on invalid
    /// server configuration, and dummy HMAC verification on unknown logins to mitigate
    /// timing-based login enumeration).
    /// </remarks>
    public sealed class TOTPAuthenticationScheme : IHTTPAuthenticationScheme
    {

        private readonly Func<string, string, CancellationToken, Task<HTTPAuthenticatedIdentity?>> validate;

        public string SchemeName => "TOTP";

        /// <summary>
        /// Create a <c>TOTP</c> scheme that delegates parsed <c>(login, totp)</c>
        /// credentials to a caller-supplied validator.
        /// </summary>
        /// <param name="Validate">
        /// Called with the parsed <c>(login, totp)</c> from <c>Authorization: TOTP login="&lt;b64&gt;", totp="&lt;b64&gt;"</c>.
        /// Return an identity on match, or null to reject.
        /// </param>
        public TOTPAuthenticationScheme(
            Func<string, string, CancellationToken, Task<HTTPAuthenticatedIdentity?>> Validate)
        {
            validate = Validate ?? throw new ArgumentNullException(nameof(Validate));
        }

        /// <summary>
        /// Create a <c>TOTP</c> scheme backed by a <see cref="TOTPConfig"/> lookup.
        /// Verifies the supplied token against the previous, current, and next slots
        /// according to Section 5.3 of the TOTP HTTP Authentication specification.
        /// </summary>
        /// <param name="ConfigLookup">Looks up the <see cref="TOTPConfig"/> for a login, or null if unknown.</param>
        /// <param name="TLSExporterMaterialProvider">
        /// Optional provider of RFC 5705/8446 TLS exporter keying material for the current
        /// connection (null on plain TCP or TLS stacks without exporter access).
        /// </param>
        /// <param name="TimestampProvider">
        /// Optional clock override; defaults to <see cref="Timestamp.Now"/>.
        /// </param>
        public TOTPAuthenticationScheme(
            Func<string, CancellationToken, Task<TOTPConfig?>>  ConfigLookup,
            Func<CancellationToken, byte[]?>?                   TLSExporterMaterialProvider   = null,
            Func<DateTimeOffset>?                               TimestampProvider             = null)
        {

            ArgumentNullException.ThrowIfNull(ConfigLookup);

            validate = async (login, totp, cancellationToken) =>
            {

                var config = await ConfigLookup(login, cancellationToken);
                var now    = TimestampProvider?.Invoke();

                if (config is null)
                {
                    PerformDummyVerification(totp, now);
                    return null;
                }

                var tlsMaterial = TLSExporterMaterialProvider?.Invoke(cancellationToken);

                return VerifyTOTP(config, totp, tlsMaterial, now)
                           ? new HTTPAuthenticatedIdentity { Name = login }
                           : null;

            };

        }

        public string BuildChallenge(string Realm) => $"TOTP realm=\"{Realm}\"";

        public async Task<HTTPAuthenticatedIdentity?> AuthenticateAsync(
            string            Credentials,
            HTTPMethod        Method,
            string            Target,
            CancellationToken CancellationToken)
        {

            if (string.IsNullOrEmpty(Credentials))
                return null;

            if (!TOTPAuthorization.TryParse("TOTP " + Credentials, out var totpAuthorization) ||
                totpAuthorization is null)
            {
                return null;
            }

            return await validate(totpAuthorization.Login, totpAuthorization.TOTP, CancellationToken);

        }


        #region (static) VerifyTOTP(Config, TOTP, TLSExporterMaterial = null, Timestamp = null)

        /// <summary>
        /// Verify a TOTP sent in <c>Authorization: TOTP</c> against <paramref name="Config"/>
        /// for the previous, current, and next validity slots (Section 5.3).
        /// </summary>
        /// <remarks>
        /// <c>Authorization: TOTP</c> carries no type flag: the login's configuration
        /// determines whether the token must be TLS-channel-bound or raw.
        /// </remarks>
        public static Boolean VerifyTOTP(TOTPConfig       Config,
                                         String           TOTP,
                                         Byte[]?          TLSExporterMaterial   = null,
                                         DateTimeOffset?  Timestamp             = null)

            => VerifyTOTP(
                   Config,
                   TOTP,
                   Config.TLSChannelBinding == true
                       ? TOTPHTTPHeaderType.TLSChannelBinding
                       : TOTPHTTPHeaderType.RAW,
                   TLSExporterMaterial,
                   Timestamp
               );

        #endregion

        #region (static) VerifyTOTP(Config, TOTP, Type, TLSExporterMaterial = null, Timestamp = null)

        /// <summary>
        /// Verify a TOTP against <paramref name="Config"/> for the previous, current, and next
        /// validity slots with an explicit raw or TLS-channel-bound type (Sections 4, 5.3, 6.2).
        /// </summary>
        public static Boolean VerifyTOTP(TOTPConfig          Config,
                                         String              TOTP,
                                         TOTPHTTPHeaderType  Type,
                                         Byte[]?             TLSExporterMaterial   = null,
                                         DateTimeOffset?     Timestamp             = null)
        {

            Byte[]? material;

            switch (Type)
            {

                case TOTPHTTPHeaderType.RAW:
                    if (Config.TLSChannelBinding == true)
                        return false;
                    material = null;
                    break;

                case TOTPHTTPHeaderType.TLSChannelBinding:
                    if (TLSExporterMaterial is not { Length: > 0 })
                        return false;
                    material = TLSExporterMaterial;
                    break;

                default:
                    return false;

            }

            try
            {

                var (previous, current, next, _, _) = TOTPGenerator.GenerateTOTPs(
                                                         Config.SharedSecret,
                                                         Config.ValidityTime,
                                                         Config.Length,
                                                         Config.Alphabet,
                                                         Timestamp ?? Illias.Timestamp.Now,
                                                         material,
                                                         Config.HashAlgorithm
                                                     );

                return MatchesToken(TOTP, previous) |
                       MatchesToken(TOTP, current)  |
                       MatchesToken(TOTP, next);

            }
            catch (ArgumentException)
            {
                // Invalid server-side TOTP configuration must fail closed.
                return false;
            }

        }

        #endregion

        #region (static) PerformDummyVerification(SuppliedTOTP, Timestamp = null)

        /// <summary>
        /// Perform dummy HMAC + constant-time comparisons for an unknown login to
        /// mitigate timing-based login enumeration.
        /// </summary>
        public static void PerformDummyVerification(String           SuppliedTOTP,
                                                    DateTimeOffset?  Timestamp   = null)
        {

            var (dummyPrev, dummyCurr, dummyNext, _, _) = TOTPGenerator.GenerateTOTPs(
                                                              "unknown-login-timing-pad",
                                                              TOTPTimestamp: Timestamp ?? Illias.Timestamp.Now
                                                          );

            _ = MatchesToken(SuppliedTOTP, dummyPrev) |
                MatchesToken(SuppliedTOTP, dummyCurr) |
                MatchesToken(SuppliedTOTP, dummyNext);

        }

        #endregion

        #region (private static) MatchesToken(Supplied, Expected)

        private static Boolean MatchesToken(String Supplied,
                                            String Expected)
        {

            var suppliedBytes = Encoding.UTF8.GetBytes(Supplied);
            var expectedBytes = Encoding.UTF8.GetBytes(Expected);

            return suppliedBytes.Length == expectedBytes.Length &&
                   CryptographicOperations.FixedTimeEquals(suppliedBytes, expectedBytes);

        }

        #endregion

    }

}
