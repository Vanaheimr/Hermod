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

using System.Diagnostics.CodeAnalysis;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.TOTP;
using TOTPGenerator = org.GraphDefined.Vanaheimr.Hermod.TOTPGenerator;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod
{

    /// <summary>
    /// A configuration for Time-based One-Time Passwords (TOTPs).
    /// </summary>
    /// 
    public class TOTPConfig : IEquatable<TOTPConfig>,
                              IComparable<TOTPConfig>,
                              IComparable
    {

        #region Data

        /// <summary>
        /// Why Hermod's HTTP and WebSocket clients send nothing for a
        /// configuration that asks for TLS channel binding - unless it is a
        /// WebSocket client told to open its WebSocket over HTTP/3.
        /// </summary>
        /// <remarks>
        /// Binding the token needs TLS exporter material (RFC 8446 §7.5), and
        /// SslStream, which these clients' TLS is over HTTP/1.1 and HTTP/2,
        /// exports none. Over HTTP/3 the TLS is that of Hermod's QUIC, which
        /// does export it: a WebSocket client whose WebSocket is to be opened
        /// over HTTP/3 and nothing else binds its token to that connection,
        /// and the WebSocket server verifies it with its side of the same. A
        /// token computed without the material and sent as bound is refused by
        /// any verifier that binds; sent as raw, it is weaker than what was
        /// configured. Neither is what somebody who asked for the binding
        /// wants, so nothing is sent wherever the connection is not known to
        /// be one over HTTP/3 before it is made - a client left the choice of
        /// the version refuses before it has chosen.
        /// </remarks>
        public const String TLSChannelBindingNotAvailable =
            "The TOTP configuration asks for TLS channel binding, and a token is bound only by a WebSocket client told to " +
            "open its WebSocket over HTTP/3 and nothing else: over HTTP/1.1 and HTTP/2 the TLS (SslStream) exports no " +
            "keying material to bind one with; nothing is sent rather than a token weaker than configured.";

        #endregion

        #region Properties

        /// <summary>
        /// The shared secret of the Time-Based One-Time Password.
        /// </summary>
        public String              SharedSecret         { get; }

        /// <summary>
        /// The optional validity time of the Time-Based One-Time Password.
        /// </summary>
        public TimeSpan?           ValidityTime         { get; }

        /// <summary>
        /// The optional length of the Time-Based One-Time Password.
        /// </summary>
        public UInt32?             Length               { get; }

        /// <summary>
        /// The optional alphabet of the Time-Based One-Time Password.
        /// </summary>
        public String?             Alphabet             { get; }

        /// <summary>
        /// The optional HMAC hash algorithm of the Time-Based One-Time Password.
        /// HMAC-SHA256 by default, which is also the default of TOTP.ts.
        /// </summary>
        public TOTPHashAlgorithm?  HashAlgorithm        { get; }

        /// <summary>
        /// Whether the password is bound to the TLS/SSH session it is sent over.
        /// </summary>
        public Boolean?            TLSChannelBinding    { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a new Time-based One-Time Password (TOTP) config.
        /// </summary>
        /// <param name="SharedSecret">The shared secret.</param>
        /// <param name="ValidityTime">The optional validity time of the TOTP.</param>
        /// <param name="Length">The optional length of the TOTP.</param>
        /// <param name="Alphabet">The optional alphabet of the TOTP.</param>
        /// <param name="HashAlgorithm">The optional HMAC hash algorithm of the TOTP (HMAC-SHA256 by default).</param>
        /// <param name="TLSChannelBinding">Whether the password is bound to the TLS/SSH session it is sent over.</param>
        public TOTPConfig(String              SharedSecret,
                          TimeSpan?           ValidityTime        = null,
                          UInt32?             Length              = null,
                          String?             Alphabet            = null,
                          TOTPHashAlgorithm?  HashAlgorithm       = null,
                          Boolean?            TLSChannelBinding   = null)
        {

            ArgumentNullException.ThrowIfNull(SharedSecret);

            this.SharedSecret       = SharedSecret;
            this.ValidityTime       = ValidityTime;
            this.Length             = Length;
            this.Alphabet           = Alphabet;
            this.TLSChannelBinding  = TLSChannelBinding;
            this.HashAlgorithm      = HashAlgorithm;

            unchecked
            {

                this.hashCode = this.SharedSecret.      GetHashCode()       * 13 ^
                               (this.ValidityTime?.     GetHashCode() ?? 0) * 11 ^
                               (this.Length?.           GetHashCode() ?? 0) *  7 ^
                               (this.Alphabet?.         GetHashCode() ?? 0) *  5 ^
                               (this.HashAlgorithm?.    GetHashCode() ?? 0) *  3 ^
                               (this.TLSChannelBinding?.GetHashCode() ?? 0);

            }

        }

        #endregion


        #region (static) Parse   (JSON, CustomTOTPConfigParser = null)

        /// <summary>
        /// Parse the given JSON representation of a TOTP config.
        /// </summary>
        /// <param name="JSON">The JSON to parse.</param>
        /// <param name="CustomTOTPConfigParser">A delegate to parse custom TOTP config JSON objects.</param>
        public static TOTPConfig Parse(JObject                                   JSON,
                                       CustomJObjectParserDelegate<TOTPConfig>?  CustomTOTPConfigParser   = null)
        {
            if (TryParse(JSON,
                         out var totpConfig,
                         out var errorResponse,
                         CustomTOTPConfigParser))
            {
                return totpConfig;
            }

            throw new ArgumentException("The given JSON representation of a TOTP config is invalid: " + errorResponse,
                                        nameof(JSON));

        }

        #endregion

        #region (static) TryParse(JSON, out TOTPConfig, out ErrorResponse, CustomTOTPConfigParser = null)

        // Note: The following is needed to satisfy pattern matching delegates! Do not refactor it!

        /// <summary>
        /// Try to parse the given JSON representation of a TOTP config.
        /// </summary>
        /// <param name="JSON">The JSON to parse.</param>
        /// <param name="TOTPConfig">The parsed TOTP config.</param>
        /// <param name="ErrorResponse">An optional error response.</param>
        public static Boolean TryParse(JObject                               JSON,
                                       [NotNullWhen(true)]  out TOTPConfig?  TOTPConfig,
                                       [NotNullWhen(false)] out String?      ErrorResponse)

            => TryParse(JSON,
                        out TOTPConfig,
                        out ErrorResponse,
                        null);


        /// <summary>
        /// Try to parse the given JSON representation of a TOTP config.
        /// </summary>
        /// <param name="JSON">The JSON to parse.</param>
        /// <param name="TOTPConfig">The parsed TOTP config.</param>
        /// <param name="ErrorResponse">An optional error response.</param>
        /// <param name="CustomTOTPConfigParser">A delegate to parse custom TOTP config JSON objects.</param>
        public static Boolean TryParse(JObject                                   JSON,
                                       [NotNullWhen(true)]  out TOTPConfig?      TOTPConfig,
                                       [NotNullWhen(false)] out String?          ErrorResponse,
                                       CustomJObjectParserDelegate<TOTPConfig>?  CustomTOTPConfigParser   = null)
        {

            try
            {

                TOTPConfig = default;

                if (JSON?.HasValues != true)
                {
                    ErrorResponse = "The given JSON object must not be null or empty!";
                    return false;
                }

                #region Parse SharedSecret         [mandatory]

                if (!JSON.ParseMandatoryText("sharedSecret",
                                             "shared secret time of the time-based one-time password",
                                             out String? sharedSecret,
                                             out ErrorResponse))
                {
                    return false;
                }

                // ParseMandatoryText() trims, and String.Trim() removes a U+0085 that
                // TOTP.ts keys its HMAC with: look at what the JSON really says.
                if (TOTPGenerator.ContainsAmbiguousWhitespace(JSON["sharedSecret"]?.Value<String>() ?? ""))
                {
                    ErrorResponse = "The given shared secret must not contain any whitespace characters!";
                    return false;
                }

                #endregion

                #region Parse Validity Time        [optional]

                if (JSON["validityTime"] is JToken seconds &&
                    (seconds.Type is not (JTokenType.Integer or JTokenType.Float) ||
                     seconds.Value<Decimal>() <= 0 ||
                     seconds.Value<Decimal>() % 1 != 0))
                {
                    ErrorResponse = "The validity time must be a positive integer number of seconds!";
                    return false;
                }

                if (JSON.ParseOptional("validityTime",
                                       "validity time of the time-based one-time password",
                                       TimeSpanExtensions.TryParseSeconds,
                                       out TimeSpan? validityTime,
                                       out ErrorResponse))
                {
                    if (ErrorResponse is not null)
                        return false;
                }

                #endregion

                #region Parse Length               [optional]

                // "length" is what ToJSON() writes and what the token format
                // specification names it (Appendix B). "totpLength" is what
                // earlier revisions read, still taken from configurations
                // stored for them - but not both at once: which one would win
                // is not obvious, so neither does.
                if (JSON.ContainsKey("length") && JSON.ContainsKey("totpLength"))
                {
                    ErrorResponse = "The given JSON object must not contain both 'length' and 'totpLength'!";
                    return false;
                }

                if (JSON.ParseOptional(JSON.ContainsKey("length") ? "length" : "totpLength",
                                       "length of the time-based one-time password",
                                       out Byte? totpLength,
                                       out ErrorResponse))
                {
                    if (ErrorResponse is not null)
                        return false;
                }

                #endregion

                if (totpLength < 4)
                {
                    ErrorResponse = "The expected length of the TOTP must be between 4 and 255 characters!";
                    return false;
                }

                #region Parse Alphabet             [optional]

                if (JSON.ParseOptional("alphabet",
                                       "alphabet of the time-based one-time password",
                                       out String? alphabet,
                                       out ErrorResponse))
                {
                    if (ErrorResponse is not null)
                        return false;
                }

                #endregion

                #region Parse HashAlgorithm        [optional]

                TOTPHashAlgorithm? hashAlgorithm = null;

                if (JSON.ParseOptional("hashAlgorithm",
                                       "hash algorithm of the time-based one-time password",
                                       out String? hashAlgorithmText,
                                       out ErrorResponse))
                {
                    if (ErrorResponse is not null)
                        return false;
                }

                if (hashAlgorithmText is not null)
                {
                    if (!TOTPHashAlgorithmExtensions.TryParse(hashAlgorithmText, out var parsedHashAlgorithm))
                    {
                        ErrorResponse = TOTPHashAlgorithmExtensions.UnknownHashAlgorithmErrorMessage;
                        return false;
                    }
                    hashAlgorithm = parsedHashAlgorithm;
                }

                #endregion

                #region Parse TLSChannelBinding    [optional]

                if (JSON.ParseOptional("tlsChannelBinding",
                                       "TLS/SSH channel binding",
                                       out Boolean? tlsChannelBinding,
                                       out ErrorResponse))
                {
                    if (ErrorResponse is not null)
                        return false;
                }

                #endregion


                TOTPConfig = new TOTPConfig(
                                 sharedSecret,
                                 validityTime,
                                 totpLength,
                                 alphabet,
                                 hashAlgorithm,
                                 tlsChannelBinding
                             );


                if (CustomTOTPConfigParser is not null)
                    TOTPConfig = CustomTOTPConfigParser(JSON,
                                                        TOTPConfig);

                return true;

            }
            catch (Exception e)
            {
                TOTPConfig     = default;
                ErrorResponse  = "The given JSON representation of a TOTP config is invalid: " + e.Message;
                return false;
            }

        }

        #endregion

        #region ToJSON(CustomTOTPConfigSerializerDelegate = null)

        public JObject ToJSON(CustomJObjectSerializerDelegate<TOTPConfig>? CustomTOTPConfigSerializerDelegate = null)
        {

            if (ValidityTime.HasValue &&
                (ValidityTime.Value.Ticks <= 0 || ValidityTime.Value.Ticks % TimeSpan.TicksPerSecond != 0))
            {
                throw new ArgumentOutOfRangeException(nameof(ValidityTime), "Expected positive whole seconds.");
            }

            var json = JSONObject.Create(

                                 new JProperty("sharedSecret",        SharedSecret),

                           ValidityTime.          HasValue
                               ? new JProperty("validityTime",        ValidityTime.Value.Ticks / TimeSpan.TicksPerSecond)
                               : null,

                           Length.                HasValue
                               ? new JProperty("length",              Length.Value)
                               : null,

                           Alphabet is not null
                               ? new JProperty("alphabet",            Alphabet)
                               : null,

                           TLSChannelBinding.HasValue
                               ? new JProperty("tlsChannelBinding",   TLSChannelBinding.Value)
                               : null,

                           HashAlgorithm.         HasValue
                               ? new JProperty("hashAlgorithm",       HashAlgorithm.Value.AsText())
                               : null

                       );

            return CustomTOTPConfigSerializerDelegate is not null
                       ? CustomTOTPConfigSerializerDelegate(this, json)
                       : json;

        }

        #endregion

        #region Clone()

        /// <summary>
        /// Clone this TOTP config.
        /// </summary>
        public TOTPConfig Clone()

            => new (
                   SharedSecret.CloneString(),
                   ValidityTime,
                   Length,
                   Alphabet?.   CloneString(),
                   HashAlgorithm,
                   TLSChannelBinding
               );

        #endregion


        #region Operator overloading

        #region Operator == (TOTPConfig1, TOTPConfig2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="TOTPConfig1">A TOTP config.</param>
        /// <param name="TOTPConfig2">Another TOTP config.</param>
        /// <returns>true|false</returns>
        public static Boolean operator == (TOTPConfig TOTPConfig1,
                                           TOTPConfig TOTPConfig2)
        {

            if (Object.ReferenceEquals(TOTPConfig1, TOTPConfig2))
                return true;

            if ((TOTPConfig1 is null) || (TOTPConfig2 is null))
                return false;

            return TOTPConfig1.Equals(TOTPConfig2);

        }

        #endregion

        #region Operator != (TOTPConfig1, TOTPConfig2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="TOTPConfig1">A TOTP config.</param>
        /// <param name="TOTPConfig2">Another TOTP config.</param>
        /// <returns>true|false</returns>
        public static Boolean operator != (TOTPConfig TOTPConfig1,
                                           TOTPConfig TOTPConfig2)

            => !(TOTPConfig1 == TOTPConfig2);

        #endregion

        #region Operator <  (TOTPConfig1, TOTPConfig2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="TOTPConfig1">A TOTP config.</param>
        /// <param name="TOTPConfig2">Another TOTP config.</param>
        /// <returns>true|false</returns>
        public static Boolean operator < (TOTPConfig TOTPConfig1,
                                          TOTPConfig TOTPConfig2)

            => TOTPConfig1 is null
                   ? throw new ArgumentNullException(nameof(TOTPConfig1), "The given TOTP config must not be null!")
                   : TOTPConfig1.CompareTo(TOTPConfig2) < 0;

        #endregion

        #region Operator <= (TOTPConfig1, TOTPConfig2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="TOTPConfig1">A TOTP config.</param>
        /// <param name="TOTPConfig2">Another TOTP config.</param>
        /// <returns>true|false</returns>
        public static Boolean operator <= (TOTPConfig TOTPConfig1,
                                           TOTPConfig TOTPConfig2)

            => !(TOTPConfig1 > TOTPConfig2);

        #endregion

        #region Operator >  (TOTPConfig1, TOTPConfig2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="TOTPConfig1">A TOTP config.</param>
        /// <param name="TOTPConfig2">Another TOTP config.</param>
        /// <returns>true|false</returns>
        public static Boolean operator > (TOTPConfig TOTPConfig1,
                                          TOTPConfig TOTPConfig2)

            => TOTPConfig1 is null
                   ? throw new ArgumentNullException(nameof(TOTPConfig1), "The given TOTP config must not be null!")
                   : TOTPConfig1.CompareTo(TOTPConfig2) > 0;

        #endregion

        #region Operator >= (TOTPConfig1, TOTPConfig2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="TOTPConfig1">A TOTP config.</param>
        /// <param name="TOTPConfig2">Another TOTP config.</param>
        /// <returns>true|false</returns>
        public static Boolean operator >= (TOTPConfig TOTPConfig1,
                                           TOTPConfig TOTPConfig2)

            => !(TOTPConfig1 < TOTPConfig2);

        #endregion

        #endregion

        #region IComparable<TOTPConfig> Members

        #region CompareTo(Object)

        /// <summary>
        /// Compares two TOTP config.
        /// </summary>
        /// <param name="Object">A TOTP config to compare with.</param>
        public Int32 CompareTo(Object? Object)

            => Object is TOTPConfig totpConfig
                   ? CompareTo(totpConfig)
                   : throw new ArgumentException("The given object is not a TOTP config!",
                                                 nameof(Object));

        #endregion

        #region CompareTo(TOTPConfig)

        /// <summary>
        /// Compares two TOTP config.
        /// </summary>
        /// <param name="TOTPConfig">A TOTP config to compare with.</param>
        public Int32 CompareTo(TOTPConfig? TOTPConfig)
        {

            if (TOTPConfig is null)
                throw new ArgumentNullException(nameof(TOTPConfig), "The given TOTP config must not be null!");

            var c = SharedSecret.CompareTo(TOTPConfig.SharedSecret);

            if (c == 0)
                c = Nullable.Compare(ValidityTime, TOTPConfig.ValidityTime);

            if (c == 0)
                c = Nullable.Compare(Length, TOTPConfig.Length);

            if (c == 0)
                c = String.Compare(Alphabet, TOTPConfig.Alphabet, StringComparison.Ordinal);

            if (c == 0)
                c = Nullable.Compare(TLSChannelBinding, TOTPConfig.TLSChannelBinding);

            if (c == 0)
                c = Nullable.Compare(HashAlgorithm, TOTPConfig.HashAlgorithm);

            return c;

        }

        #endregion

        #endregion

        #region IEquatable<TOTPConfig> Members

        #region Equals(Object)

        /// <summary>
        /// Compares two TOTP config for equality.
        /// </summary>
        /// <param name="Object">A TOTP config to compare with.</param>
        public override Boolean Equals(Object? Object)

            => Object is TOTPConfig totpConfig &&
                   Equals(totpConfig);

        #endregion

        #region Equals(TOTPConfig)

        /// <summary>
        /// Compares two TOTP config for equality.
        /// </summary>
        /// <param name="TOTPConfig">A TOTP config to compare with.</param>
        public Boolean Equals(TOTPConfig? TOTPConfig)

            => TOTPConfig is not null &&

               SharedSecret.Equals(TOTPConfig.SharedSecret) &&

            ((!ValidityTime.          HasValue && !TOTPConfig.ValidityTime.          HasValue) ||
              (ValidityTime.          HasValue &&  TOTPConfig.ValidityTime.          HasValue && ValidityTime.          Value.Equals(TOTPConfig.ValidityTime.          Value))) &&

            ((!Length.                HasValue && !TOTPConfig.Length.                HasValue) ||
              (Length.                HasValue &&  TOTPConfig.Length.                HasValue && Length.                Value.Equals(TOTPConfig.Length.                Value))) &&

             ((Alphabet is null                &&  TOTPConfig.Alphabet is null)      ||
              (Alphabet is not null            &&  TOTPConfig.Alphabet is not null            && Alphabet.                    Equals(TOTPConfig.Alphabet                    ))) &&

            ((!TLSChannelBinding.HasValue && !TOTPConfig.TLSChannelBinding.HasValue) ||
              (TLSChannelBinding.HasValue &&  TOTPConfig.TLSChannelBinding.HasValue && TLSChannelBinding.Value.Equals(TOTPConfig.TLSChannelBinding.Value))) &&

            ((!HashAlgorithm.         HasValue && !TOTPConfig.HashAlgorithm.         HasValue) ||
              (HashAlgorithm.         HasValue &&  TOTPConfig.HashAlgorithm.         HasValue && HashAlgorithm.         Value.Equals(TOTPConfig.HashAlgorithm.         Value)));

        #endregion

        #endregion

        #region (override) GetHashCode()

        private readonly Int32 hashCode;

        /// <summary>
        /// Return the hash code of this object.
        /// </summary>
        public override Int32 GetHashCode()
            => hashCode;

        #endregion

        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this object.
        /// </summary>
        public override String ToString()

            => $"<redacted>{(ValidityTime.HasValue ? $" {ValidityTime.Value.TotalSeconds} sec." : "")}{(Length.HasValue ? $" {Length.Value} characters" : "")} ({(Alphabet is not null ? Alphabet : "-")}){(TLSChannelBinding == true ? " uses TLS Exporter Material" : "")}{(HashAlgorithm.HasValue ? $" {HashAlgorithm.Value.AsText()}" : "")}";

        #endregion

    }

}
