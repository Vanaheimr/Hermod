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
using org.GraphDefined.Vanaheimr.MetrologicalCBOR;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod
{

    /// <summary>
    /// Generate Time-based One-Time Passwords (TOTPs) to harden TCP/TLS connections when
    /// mutual TLS (mTLS) is not available or not practical. This implementation supports
    /// custom alphabets and variable token lengths, and can optionally incorporate TLS
    /// v1.3 key exporter material to bind the token to a specific TLS session (TLS channel
    /// binding). With channel binding enabled, a captured or logged TOTP becomes effectively
    /// useless outside the original TLS session, which makes replay attacks impractical
    /// even if the token leaks.
    /// 
    /// Classic TOTP per RFC 6238 typically emits 6–8 decimal digits (0–9) because it is
    /// designed for human entry. Here, the token is used exclusively for machine-to-machine
    /// authentication, so we deliberately expand the design space: a larger alphabet
    /// (e.g., Base32/Base62/custom) and a longer default length increase brute-force cost
    /// without harming usability.
    /// 
    /// The token format is shared with the TypeScript implementation TOTP.ts
    /// (https://github.com/OpenChargingCloud/TOTP.TS), which derives its tokens with the
    /// very same formula and therefore produces byte-identical tokens for the same shared
    /// secret, time slot, token length and alphabet. Both implementations default to
    /// HMAC-SHA256 and both also accept HMAC-SHA384 and HMAC-SHA512. The format is thus
    /// frozen: neither of its two quirks - the modulo bias of the alphabet mapping, and
    /// the hash being read as a ring buffer (see CalcTOTPSlot below) - can be "fixed"
    /// without breaking every deployed verifier. TLS v1.3 channel binding is part of the
    /// shared format as well: TOTP.ts binds its tokens with the same second HMAC, and the
    /// conformance vectors hold both implementations to it.
    /// 
    /// Typical use cases include:
    ///  - OCPP QR-Code based payment/authorization flows, e.g. where a short-lived
    ///    token is embedded in a QR Code shown on a charging station display and validated
    ///    server-side to secure the server infrastructure against misuse and attacks.
    ///  - A drop-in replacement for legacy HTTP Basic Auth in constrained environments
    ///  - Strengthening e.g. OCPI token-style authentication by adding time-limiting and
    ///    optionally TLS session binding, rather than relying on long-lived static
    ///    identifiers.
    /// </summary>
    public static class TOTPGenerator
    {

        /// <summary>
        /// The default TLS exporter label for TOTP generation with TLS v1.3 channel binding.
        /// </summary>
        public const String TLSExporterLabel = "EXPORTER-Time-Based-One-Time-Password-v1";

        /// <summary>
        /// How many bytes of TLS exporter material a token is bound with, under
        /// <see cref="TLSExporterLabel"/> and an empty context: both ends of a
        /// connection have to ask for the same, or they bind to different things.
        /// </summary>
        public const Int32  TLSExporterLength = 32;


        #region (private)  Whitespace

        /// <summary>
        /// What the token format specification calls whitespace (section 3): trimmed
        /// from both ends of a shared secret, of an alphabet and of a login.
        /// </summary>
        /// <remarks>
        /// Not String.Trim() and Char.IsWhiteSpace(): those take U+0085 for whitespace
        /// and U+FEFF for a character like any other, JavaScript has it the other way
        /// round - and one shared secret yielded two different tokens.
        /// </remarks>
        private static readonly Char[] whitespace = [
            '\u0009', '\u000A', '\u000B', '\u000C', '\u000D', '\u0020', '\u00A0', '\u1680',
            '\u2000', '\u2001', '\u2002', '\u2003', '\u2004', '\u2005', '\u2006', '\u2007', '\u2008', '\u2009', '\u200A',
            '\u2028', '\u2029', '\u202F', '\u205F', '\u3000'
        ];

        /// <summary>
        /// Whitespace to some languages and an ordinary character to others: the next
        /// line character and the byte order mark. Never trimmed, but rejected wherever
        /// they stand.
        /// </summary>
        private static readonly Char[] ambiguousWhitespace = [ '\u0085', '\uFEFF' ];

        #endregion

        #region (internal) TrimWhitespace             (Text)

        /// <summary>
        /// The given text without the whitespace around it, as the token format
        /// specification lists it. The login of "Authorization: TOTP" is trimmed
        /// the same way.
        /// </summary>
        /// <param name="Text">A text.</param>
        internal static String TrimWhitespace(String Text)

            => Text.Trim(whitespace);

        #endregion

        #region (internal) ContainsAmbiguousWhitespace(Text)

        /// <summary>
        /// Whether the given text contains a character that is whitespace to some languages
        /// and an ordinary character to others (U+0085, U+FEFF). For whoever reads a shared
        /// secret and trims it before the generator sees it.
        /// </summary>
        /// <param name="Text">A text.</param>
        internal static Boolean ContainsAmbiguousWhitespace(String Text)

            => Text.IndexOfAny(ambiguousWhitespace) >= 0;

        #endregion

        #region (private)  ContainsWhitespace         (Text)

        private static Boolean ContainsWhitespace(String Text)

            => Text.IndexOfAny(whitespace) >= 0 ||
               ContainsAmbiguousWhitespace(Text);

        #endregion


        #region (private) CalcTOTPSlot(CurrentSlot, TOTPLength, Alphabet, HMAC, HashAlgorithm, TLSExporterMaterial = null)

        private static String CalcTOTPSlot(UInt64             CurrentSlot,
                                           UInt32             TOTPLength,
                                           String             Alphabet,
                                           HMAC               HMAC,
                                           TOTPHashAlgorithm  HashAlgorithm,
                                           Byte[]?            TLSExporterMaterial = null)
        {

            var slotBytes = BitConverter.GetBytes(CurrentSlot);

            // .NET uses little-endian byte order!
            if (BitConverter.IsLittleEndian)
                Array.Reverse(slotBytes);

            Byte[] currentHash;

            if (TLSExporterMaterial?.Length > 0)
            {
                // The second HMAC uses the same hash algorithm as the first one, keyed
                // with the exporter material - exactly as in TOTP.ts, so that a bound
                // token verifies on either side.
                using var channelBindingHMAC = HashAlgorithm.CreateHMAC(TLSExporterMaterial);
                currentHash = channelBindingHMAC.ComputeHash(HMAC.ComputeHash(slotBytes));
            }
            else
                currentHash = HMAC.ComputeHash(slotBytes);

            var stringBuilder  = new StringBuilder((Int32) TOTPLength);

            //ToDo: Dynamic truncation method like as described in RFC 4226?

            // For additional security start at a random offset
            // based on the last bit of the hash value (see RFCs)
            var offset         = currentHash[^1] & 0x0F;

            // Both modulo operations below are frozen parts of the shared token format:
            // TOTP.ts derives its tokens with the very same two operations, and deployed
            // verifiers on both sides depend on them.
            //
            //  * "% Alphabet.Length" has a modulo bias: with the default 62 character
            //    alphabet 256 = 4*62 + 8, so its first eight characters are 25% more
            //    likely than the remaining 54. Do not "fix" this by rejection sampling -
            //    an alphabet whose length divides 256 (e.g. the 64 character base64url
            //    set) has no bias at all.
            //
            //  * "% currentHash.Length" reads the hash as a ring buffer: position
            //    i + hash length repeats position i verbatim, so tokens longer than
            //    32/48/64 characters (SHA256/SHA384/SHA512) gain no further entropy.
            for (var i = 0; i < TOTPLength; i++)
                stringBuilder.Append(Alphabet[currentHash[(offset + i) % currentHash.Length] % Alphabet.Length]);

            return stringBuilder.ToString();

        }

        #endregion

        #region GenerateTOTP  (           SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null, Timestamp = null, TLSExporterMaterial = null, HashAlgorithm = null)

        /// <summary>
        /// Calculate the current TOTP and the remaining time until the TOTP will change.
        /// </summary>
        /// <param name="SharedSecret">The TOTP shared secret.</param>
        /// <param name="ValidityTime">The optional validity time of the TOTP.</param>
        /// <param name="TOTPLength">The optional expected length of the TOTP.</param>
        /// <param name="Alphabet">The optional alphabet of the TOTP being used.</param>
        /// <param name="TOTPTimestamp">The optional timestamp to calculate the TOTP for.</param>
        /// <param name="TLSExporterMaterial">Optional TLS exporter material for additional security.</param>
        /// <param name="HashAlgorithm">The optional HMAC hash algorithm of the TOTP (HMAC-SHA256 by default).</param>
        public static (String          Current,
                       TimeSpan        RemainingTime,
                       DateTimeOffset  EndTime)

            GenerateTOTP(String              SharedSecret,
                         TimeSpan?           ValidityTime          = null,
                         UInt32?             TOTPLength            = 12,
                         String?             Alphabet              = null,
                         DateTimeOffset?     TOTPTimestamp         = null,
                         Byte[]?             TLSExporterMaterial   = null,
                         TOTPHashAlgorithm?  HashAlgorithm         = null)

        {

            #region Initial Checks

            if (SharedSecret is null)
                throw new ArgumentNullException(nameof(SharedSecret),
                                                "The given shared secret must not be null or empty!");

            SharedSecret    = TrimWhitespace(SharedSecret);
            ValidityTime  ??= TimeSpan.FromSeconds(30);
            TOTPLength    ??= 12;
            Alphabet      ??= "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
            Alphabet        = TrimWhitespace(Alphabet);
            HashAlgorithm ??= TOTPHashAlgorithm.SHA256;

            if (String.IsNullOrEmpty(SharedSecret))
                throw new ArgumentNullException(nameof(SharedSecret),
                                                "The given shared secret must not be null or empty!");

            if (ContainsWhitespace(SharedSecret))
                throw new ArgumentException    ("The given shared secret must not contain any whitespace characters!",
                                                nameof(SharedSecret));

            if (SharedSecret.Length < 16)
                throw new ArgumentException    ("The length of the given shared secret must be at least 16 characters!",
                                                nameof(SharedSecret));

            if (ValidityTime.Value.Ticks <= 0 || ValidityTime.Value.Ticks % TimeSpan.TicksPerSecond != 0)
                throw new ArgumentException    ("The validity time must be a positive integer number of seconds!",
                                                nameof(ValidityTime));

            if (TOTPLength < 4 || TOTPLength > 255)
                throw new ArgumentException    ("The expected length of the TOTP must be between 4 and 255 characters!",
                                                nameof(TOTPLength));

            if (TOTPTimestamp.HasValue && TOTPTimestamp.Value.ToUnixTimeMilliseconds() < 0)
                throw new ArgumentException    ("The timestamp must be a non-negative Unix timestamp in milliseconds!",
                                                nameof(TOTPTimestamp));

            if (!Enum.IsDefined(HashAlgorithm.Value))
                throw new ArgumentException    ("The hash algorithm must be one of: sha256, sha384, sha512!",
                                                nameof(HashAlgorithm));

            if (String.IsNullOrEmpty(Alphabet))
                throw new ArgumentNullException(nameof(Alphabet),
                                                "The given alphabet must not be null or empty!");

            if (Alphabet.Length < 4)
                throw new ArgumentException    ("The given alphabet must contain at least 4 characters!",
                                                nameof(Alphabet));

            // A token is made of UTF-16 code units: it would contain halves of such a character.
            if (Alphabet.Any(Char.IsSurrogate))
                throw new ArgumentException    ("The given alphabet must not contain any characters outside the Basic Multilingual Plane!",
                                                nameof(Alphabet));

            if (Alphabet.Length != Alphabet.Distinct().Count())
                throw new ArgumentException    ("The given alphabet must not contain duplicate characters!",
                                                nameof(Alphabet));

            if (ContainsWhitespace(Alphabet))
                throw new ArgumentException    ("The given alphabet must not contain any whitespace characters!",
                                                nameof(Alphabet));

            #endregion

            using var hmac       = HashAlgorithm.Value.CreateHMAC(
                                       Encoding.UTF8.GetBytes(SharedSecret)
                                   );

            var timeReference    = TOTPTimestamp ?? Timestamp.Now;
            var validitySeconds  = (Int64) ValidityTime.Value.TotalSeconds;
            var currentUnixTime  = timeReference.ToUnixTimeSeconds();
            var currentSlot      = (UInt64) (currentUnixTime / validitySeconds);

            // Where this window ends is a fixed instant: the start of the next
            // slot, counted in whole seconds from the Unix epoch. Everybody who
            // asks during the window is told the same one.
            //
            // It used to be worked out as "now, plus what is left", where what
            // is left was counted from whole seconds and now was not - so two
            // callers a fraction of a second apart were given two different
            // ends of the same window, and the time left was over-stated by up
            // to a second. Over-stating it is the half that bites: a caller
            // deciding whether a password is still worth handing out was told
            // it had longer than it did.
            var endTime          = DateTimeOffset.FromUnixTimeSeconds(
                                       (Int64) (currentSlot + 1) * validitySeconds
                                   ).ToOffset(timeReference.Offset);

            var remainingTime    = endTime - timeReference;

            return (CalcTOTPSlot(
                        currentSlot,
                        TOTPLength.Value,
                        Alphabet,
                        hmac,
                        HashAlgorithm.Value,
                        TLSExporterMaterial
                    ),
                    remainingTime,
                    endTime);

        }

        #endregion

        #region GenerateTOTPs (           SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null, Timestamp = null, TLSExporterMaterial = null, HashAlgorithm = null)

        /// <summary>
        /// Calculate TOTPs and the remaining time until the TOTPs will change.
        /// </summary>
        /// <param name="SharedSecret">The TOTP shared secret.</param>
        /// <param name="ValidityTime">The optional validity time of the TOTP.</param>
        /// <param name="TOTPLength">The optional expected length of the TOTP.</param>
        /// <param name="Alphabet">The optional alphabet of the TOTP being used.</param>
        /// <param name="TOTPTimestamp">The optional timestamp to calculate the TOTP for.</param>
        /// <param name="TLSExporterMaterial">Optional TLS exporter material for additional security.</param>
        /// <param name="HashAlgorithm">The optional HMAC hash algorithm of the TOTP (HMAC-SHA256 by default).</param>
        public static (String          Previous,
                       String          Current,
                       String          Next,
                       TimeSpan        RemainingTime,
                       DateTimeOffset  EndTime)

            GenerateTOTPs(String              SharedSecret,
                          TimeSpan?           ValidityTime          = null,
                          UInt32?             TOTPLength            = 12,
                          String?             Alphabet              = null,
                          DateTimeOffset?     TOTPTimestamp         = null,
                          Byte[]?             TLSExporterMaterial   = null,
                          TOTPHashAlgorithm?  HashAlgorithm         = null)

        {

            #region Initial Checks

            if (SharedSecret is null)
                throw new ArgumentNullException(nameof(SharedSecret),
                                                "The given shared secret must not be null or empty!");

            SharedSecret    = TrimWhitespace(SharedSecret);
            ValidityTime  ??= TimeSpan.FromSeconds(30);
            TOTPLength    ??= 12;
            Alphabet      ??= "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
            Alphabet        = TrimWhitespace(Alphabet);
            HashAlgorithm ??= TOTPHashAlgorithm.SHA256;

            if (String.IsNullOrEmpty(SharedSecret))
                throw new ArgumentNullException(nameof(SharedSecret),
                                                "The given shared secret must not be null or empty!");

            if (ContainsWhitespace(SharedSecret))
                throw new ArgumentException    ("The given shared secret must not contain any whitespace characters!",
                                                nameof(SharedSecret));

            if (SharedSecret.Length < 16)
                throw new ArgumentException    ("The length of the given shared secret must be at least 16 characters!",
                                                nameof(SharedSecret));

            if (ValidityTime.Value.Ticks <= 0 || ValidityTime.Value.Ticks % TimeSpan.TicksPerSecond != 0)
                throw new ArgumentException    ("The validity time must be a positive integer number of seconds!",
                                                nameof(ValidityTime));

            if (TOTPLength < 4 || TOTPLength > 255)
                throw new ArgumentException    ("The expected length of the TOTP must be between 4 and 255 characters!",
                                                nameof(TOTPLength));

            if (TOTPTimestamp.HasValue && TOTPTimestamp.Value.ToUnixTimeMilliseconds() < 0)
                throw new ArgumentException    ("The timestamp must be a non-negative Unix timestamp in milliseconds!",
                                                nameof(TOTPTimestamp));

            if (!Enum.IsDefined(HashAlgorithm.Value))
                throw new ArgumentException    ("The hash algorithm must be one of: sha256, sha384, sha512!",
                                                nameof(HashAlgorithm));

            if (String.IsNullOrEmpty(Alphabet))
                throw new ArgumentNullException(nameof(Alphabet),
                                                "The given alphabet must not be null or empty!");

            if (Alphabet.Length < 4)
                throw new ArgumentException    ("The given alphabet must contain at least 4 characters!",
                                                nameof(Alphabet));

            // A token is made of UTF-16 code units: it would contain halves of such a character.
            if (Alphabet.Any(Char.IsSurrogate))
                throw new ArgumentException    ("The given alphabet must not contain any characters outside the Basic Multilingual Plane!",
                                                nameof(Alphabet));

            if (Alphabet.Length != Alphabet.Distinct().Count())
                throw new ArgumentException    ("The given alphabet must not contain duplicate characters!",
                                                nameof(Alphabet));

            if (ContainsWhitespace(Alphabet))
                throw new ArgumentException    ("The given alphabet must not contain any whitespace characters!",
                                                nameof(Alphabet));

            #endregion

            using var hmac       = HashAlgorithm.Value.CreateHMAC(
                                       Encoding.UTF8.GetBytes(SharedSecret)
                                   );

            var timeReference    = TOTPTimestamp ?? Timestamp.Now;
            var validitySeconds  = (Int64) ValidityTime.Value.TotalSeconds;
            var currentUnixTime  = timeReference.ToUnixTimeSeconds();
            var currentSlot      = (UInt64) (currentUnixTime / validitySeconds);

            // The same fixed instant as in GenerateTOTP: the start of the next
            // slot, the same for everybody who asks during the window. The
            // remaining time is exact to the tick, so its ceiling is the
            // whole-second remaining time of the specification (section 4.1).
            var endTime          = DateTimeOffset.FromUnixTimeSeconds(
                                       (Int64) (currentSlot + 1) * validitySeconds
                                   ).ToOffset(timeReference.Offset);

            var remainingTime    = endTime - timeReference;

            return (CalcTOTPSlot(currentSlot - 1, TOTPLength.Value, Alphabet, hmac, HashAlgorithm.Value, TLSExporterMaterial),
                    CalcTOTPSlot(currentSlot,     TOTPLength.Value, Alphabet, hmac, HashAlgorithm.Value, TLSExporterMaterial),
                    CalcTOTPSlot(currentSlot + 1, TOTPLength.Value, Alphabet, hmac, HashAlgorithm.Value, TLSExporterMaterial),
                    remainingTime,
                    endTime);

        }

        #endregion

        #region GenerateTOTP  (Timestamp, SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null,                   TLSExporterMaterial = null, HashAlgorithm = null)

        /// <summary>
        /// Calculate the current TOTP and the remaining time until the TOTP will change.
        /// </summary>
        /// <param name="Timestamp">The timestamp to calculate the TOTP for.</param>
        /// <param name="SharedSecret">The TOTP shared secret.</param>
        /// <param name="ValidityTime">The optional validity time of the TOTP.</param>
        /// <param name="TOTPLength">The optional expected length of the TOTP.</param>
        /// <param name="Alphabet">The optional alphabet of the TOTP being used.</param>
        /// <param name="TLSExporterMaterial">Optional TLS exporter material for additional security.</param>
        /// <param name="HashAlgorithm">The optional HMAC hash algorithm of the TOTP (HMAC-SHA256 by default).</param>
        public static (String          Current,
                       TimeSpan        RemainingTime,
                       DateTimeOffset  EndTime)

            GenerateTOTP (DateTimeOffset      Timestamp,
                          String              SharedSecret,
                          TimeSpan?           ValidityTime          = null,
                          UInt32?             TOTPLength            = 12,
                          String?             Alphabet              = null,
                          Byte[]?             TLSExporterMaterial   = null,
                          TOTPHashAlgorithm?  HashAlgorithm         = null)

                => GenerateTOTP(
                       SharedSecret,
                       ValidityTime,
                       TOTPLength,
                       Alphabet,
                       Timestamp,
                       TLSExporterMaterial,
                       HashAlgorithm
                   );

        #endregion

        #region GenerateTOTPs (Timestamp, SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null,                   TLSExporterMaterial = null, HashAlgorithm = null)

        /// <summary>
        /// Calculate TOTPs and the remaining time until the TOTPs will change.
        /// </summary>
        /// <param name="Timestamp">The timestamp to calculate the TOTP for.</param>
        /// <param name="SharedSecret">The TOTP shared secret.</param>
        /// <param name="ValidityTime">The optional validity time of the TOTP.</param>
        /// <param name="TOTPLength">The optional expected length of the TOTP.</param>
        /// <param name="Alphabet">The optional alphabet of the TOTP being used.</param>
        /// <param name="TLSExporterMaterial">Optional TLS exporter material for additional security.</param>
        /// <param name="HashAlgorithm">The optional HMAC hash algorithm of the TOTP (HMAC-SHA256 by default).</param>
        public static (String          Previous,
                       String          Current,
                       String          Next,
                       TimeSpan        RemainingTime,
                       DateTimeOffset  EndTime)

            GenerateTOTPs(DateTimeOffset      Timestamp,
                          String              SharedSecret,
                          TimeSpan?           ValidityTime          = null,
                          UInt32?             TOTPLength            = 12,
                          String?             Alphabet              = null,
                          Byte[]?             TLSExporterMaterial   = null,
                          TOTPHashAlgorithm?  HashAlgorithm         = null)

                => GenerateTOTPs(
                       SharedSecret,
                       ValidityTime,
                       TOTPLength,
                       Alphabet,
                       Timestamp,
                       TLSExporterMaterial,
                       HashAlgorithm
                   );

        #endregion


        #region (private) ProcessURLTemplate (URLTemplate, TOTP, Version = null, EVSEId = null, ...)

        /// <summary>
        /// Processes the URL template and replaces all template parameters with the given values.
        /// </summary>
        /// <param name="URLTemplate">The URL template.</param>
        /// <param name="TOTP">The time-based one-time password.</param>
        /// <param name="Version">The version of the URL template.</param>
        /// <param name="EVSEId">The OCPP EVSE identification (1, 2, ...).</param>
        /// <param name="ConnectorId">The OCPP Connector identification (1, 2, ...).</param>
        /// <param name="EVRoamingEVSEId">The EV Roaming EVSE Id (e.g. DE*GEF*E12345678*1)</param>
        /// <param name="MaxEnergy">The maximum energy to be charged.</param>
        /// <param name="MaxTime">The maximum time to be charged.</param>
        /// <param name="MaxSoC">The maximum state of charge to be charged.</param>
        /// <param name="TariffId">The tariff identification.</param>
        /// <param name="MaxCost">The maximum cost to be charged.</param>
        /// <param name="ChargingProfile">The charging profile.</param>
        /// <param name="EndTime">The end time of the charging process.</param>
        /// <param name="MaxPower">The charging speed.</param>
        /// <param name="UILanguage">The user interface language.</param>
        /// <param name="Currency">The currency.</param>
        /// <param name="Signature">The digital signature for the URL.</param>
        private static String ProcessURLTemplate(URL          URLTemplate,
                                                 String       TOTP,
                                                 String?      Version             = null,
                                                 String?      ChargingStationId   = null,
                                                 String?      EVSEId              = null,
                                                 String?      ConnectorId         = null,
                                                 String?      EVRoamingEVSEId     = null,
                                                 Watt?        MaxPower            = null,
                                                 WattHour?    MaxEnergy           = null,
                                                 TimeSpan?    MaxTime             = null,
                                                 Percentage?  MaxSoC              = null,
                                                 String?      MaxCost             = null,
                                                 String?      TariffId            = null,
                                                 String?      ChargingProfile     = null,
                                                 String?      EndTime             = null,
                                                 String?      UILanguage          = null,
                                                 String?      Currency            = null,
                                                 String?      Signature           = null)

            => URLTemplate.ToString().
                           Replace("{TOTP}",               TOTP,                                  StringComparison.OrdinalIgnoreCase).
                           Replace("{version}",            Version                            ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{chargingstationid}",  ChargingStationId                  ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{evseId}",             EVSEId                             ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{evse}",               EVSEId                             ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{connectorId}",        ConnectorId                        ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{evRoamingEVSEId}",    EVRoamingEVSEId                    ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{roamingevseid}",      EVRoamingEVSEId                    ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{maxPower}",           MaxPower?. kW.          ToString() ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{maxEnergy}",          MaxEnergy?.kWh.         ToString() ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{maxTime}",            MaxTime?.  TotalMinutes.ToString() ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{maxSoC}",             MaxSoC?.   Value.       ToString() ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{maxCost}",            MaxCost                            ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{tariffId}",           TariffId                           ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{chargingProfile}",    ChargingProfile                    ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{endTime}",            EndTime                            ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{uiLanguage}",         UILanguage                         ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{currency}",           Currency                           ?? "", StringComparison.OrdinalIgnoreCase).
                           Replace("{signature}",          Signature                          ?? "", StringComparison.OrdinalIgnoreCase);

        #endregion

        #region GenerateURL  (           URLTemplate, SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null, Timestamp = null, TLSExporterMaterial = null, HashAlgorithm = null)

        /// <summary>
        /// Calculate the current TOTP URL and the remaining time until the URL will change.
        /// </summary>
        /// <param name="URLTemplate">The TOTP URL template.</param>
        /// <param name="SharedSecret">The TOTP shared secret.</param>
        /// <param name="ValidityTime">The optional validity time of the TOTP.</param>
        /// <param name="TOTPLength">The optional expected length of the TOTP.</param>
        /// <param name="Alphabet">The optional alphabet of the TOTP being used.</param>
        /// <param name="Timestamp">The optional timestamp to calculate the TOTP for.</param>
        /// <param name="TLSExporterMaterial">Optional TLS exporter material for additional security.</param>
        /// <param name="HashAlgorithm">The optional HMAC hash algorithm of the TOTP (HMAC-SHA256 by default).</param>
        public static (String          Current,
                       TimeSpan        RemainingTime,
                       DateTimeOffset  EndTime)

            GenerateURL(URL                 URLTemplate,
                        String              SharedSecret,
                        TimeSpan?           ValidityTime          = null,
                        UInt32?             TOTPLength            = 12,
                        String?             Alphabet              = null,
                        DateTimeOffset?     Timestamp             = null,
                        Byte[]?             TLSExporterMaterial   = null,
                        TOTPHashAlgorithm?  HashAlgorithm         = null)

        {

            var (currentTOTP,
                 remainingTime,
                 endTime) = GenerateTOTP(
                                SharedSecret,
                                ValidityTime,
                                TOTPLength,
                                Alphabet,
                                Timestamp,
                                TLSExporterMaterial,
                                HashAlgorithm
                            );

            return (
                       ProcessURLTemplate(URLTemplate, currentTOTP),
                       remainingTime,
                       endTime
                   );

        }

        #endregion

        #region GenerateURLs (           URLTemplate, SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null, Timestamp = null, TLSExporterMaterial = null, HashAlgorithm = null)

        /// <summary>
        /// Calculate the TOTP URLs and the remaining time until the URLs will change.
        /// </summary>
        /// <param name="URLTemplate">The TOTP URL template.</param>
        /// <param name="SharedSecret">The TOTP shared secret.</param>
        /// <param name="ValidityTime">The optional validity time of the TOTP.</param>
        /// <param name="TOTPLength">The optional expected length of the TOTP.</param>
        /// <param name="Alphabet">The optional alphabet of the TOTP being used.</param>
        /// <param name="Timestamp">The optional timestamp to calculate the TOTP for.</param>
        /// <param name="TLSExporterMaterial">Optional TLS exporter material for additional security.</param>
        /// <param name="HashAlgorithm">The optional HMAC hash algorithm of the TOTP (HMAC-SHA256 by default).</param>
        public static (String          Previous,
                       String          Current,
                       String          Next,
                       TimeSpan        RemainingTime,
                       DateTimeOffset  EndTime)

            GenerateURLs(URL                 URLTemplate,
                         String              SharedSecret,
                         TimeSpan?           ValidityTime          = null,
                         UInt32?             TOTPLength            = 12,
                         String?             Alphabet              = null,
                         DateTimeOffset?     Timestamp             = null,
                         Byte[]?             TLSExporterMaterial   = null,
                         TOTPHashAlgorithm?  HashAlgorithm         = null)

        {

            var (previousTOTP,
                 currentTOTP,
                 nextTOTP,
                 remainingTime,
                 endTime) = GenerateTOTPs(
                                SharedSecret,
                                ValidityTime,
                                TOTPLength,
                                Alphabet,
                                Timestamp,
                                TLSExporterMaterial,
                                HashAlgorithm
                            );

            return (
                       ProcessURLTemplate(URLTemplate, previousTOTP),
                       ProcessURLTemplate(URLTemplate, currentTOTP),
                       ProcessURLTemplate(URLTemplate, nextTOTP),
                       remainingTime,
                       endTime
                   );

        }

        #endregion

        #region GenerateURL  (Timestamp, URLTemplate, SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null,                   TLSExporterMaterial = null, HashAlgorithm = null)

        /// <summary>
        /// Calculate the current TOTP URL and the remaining time until the URL will change.
        /// </summary>
        /// <param name="Timestamp">The timestamp to calculate the TOTP for.</param>
        /// <param name="URLTemplate">The TOTP URL template.</param>
        /// <param name="SharedSecret">The TOTP shared secret.</param>
        /// <param name="ValidityTime">The optional validity time of the TOTP.</param>
        /// <param name="TOTPLength">The optional expected length of the TOTP.</param>
        /// <param name="Alphabet">The optional alphabet of the TOTP being used.</param>
        /// <param name="TLSExporterMaterial">Optional TLS exporter material for additional security.</param>
        /// <param name="HashAlgorithm">The optional HMAC hash algorithm of the TOTP (HMAC-SHA256 by default).</param>
        public static (String          Current,
                       TimeSpan        RemainingTime,
                       DateTimeOffset  EndTime)

            GenerateURL(DateTimeOffset      Timestamp,
                        URL                 URLTemplate,
                        String              SharedSecret,
                        TimeSpan?           ValidityTime          = null,
                        UInt32?             TOTPLength            = 12,
                        String?             Alphabet              = null,
                        Byte[]?             TLSExporterMaterial   = null,
                        TOTPHashAlgorithm?  HashAlgorithm         = null)

        {

            var (currentTOTP,
                 remainingTime,
                 endTime) = GenerateTOTP(
                                SharedSecret,
                                ValidityTime,
                                TOTPLength,
                                Alphabet,
                                Timestamp,
                                TLSExporterMaterial,
                                HashAlgorithm
                            );

            return (
                       ProcessURLTemplate(URLTemplate, currentTOTP),
                       remainingTime,
                       endTime
                   );

        }

        #endregion

        #region GenerateURLs (Timestamp, URLTemplate, SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null,                   TLSExporterMaterial = null, HashAlgorithm = null)

        /// <summary>
        /// Calculate the TOTP URLs and the remaining time until the URLs will change.
        /// </summary>
        /// <param name="Timestamp">The timestamp to calculate the TOTP for.</param>
        /// <param name="URLTemplate">The TOTP URL template.</param>
        /// <param name="SharedSecret">The TOTP shared secret.</param>
        /// <param name="ValidityTime">The optional validity time of the TOTP.</param>
        /// <param name="TOTPLength">The optional expected length of the TOTP.</param>
        /// <param name="Alphabet">The optional alphabet of the TOTP being used.</param>
        /// <param name="TLSExporterMaterial">Optional TLS exporter material for additional security.</param>
        /// <param name="HashAlgorithm">The optional HMAC hash algorithm of the TOTP (HMAC-SHA256 by default).</param>
        public static (String          Previous,
                       String          Current,
                       String          Next,
                       TimeSpan        RemainingTime,
                       DateTimeOffset  EndTime)

            GenerateURLs(DateTimeOffset      Timestamp,
                         URL                 URLTemplate,
                         String              SharedSecret,
                         TimeSpan?           ValidityTime          = null,
                         UInt32?             TOTPLength            = 12,
                         String?             Alphabet              = null,
                         Byte[]?             TLSExporterMaterial   = null,
                         TOTPHashAlgorithm?  HashAlgorithm         = null)

        {

            var (previousTOTP,
                 currentTOTP,
                 nextTOTP,
                 remainingTime,
                 endTime) = GenerateTOTPs(
                                SharedSecret,
                                ValidityTime,
                                TOTPLength,
                                Alphabet,
                                Timestamp,
                                TLSExporterMaterial,
                                HashAlgorithm
                            );

            return (
                       ProcessURLTemplate(URLTemplate, previousTOTP),
                       ProcessURLTemplate(URLTemplate, currentTOTP),
                       ProcessURLTemplate(URLTemplate, nextTOTP),
                       remainingTime,
                       endTime
                   );

        }

        #endregion

    }

}
