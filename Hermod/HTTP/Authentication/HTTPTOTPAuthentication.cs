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
using System.Diagnostics.CodeAnalysis;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP
{

    /// <summary>
    /// An HTTP Time-based One-Time Password Authentication: the
    /// "Authorization: TOTP" scheme of the TOTP HTTP authentication
    /// specification, using RFC 9110 auth-params:
    ///
    ///     TOTP login="&lt;b64&gt;", totp="&lt;b64&gt;"
    ///
    /// login and totp are MANDATORY (Base64 of the UTF-8 text). Whether the
    /// password is bound to the TLS session is no part of the header: the
    /// TOTP configuration of the login says it (TOTPConfig.TLSChannelBinding),
    /// on both sides, so a client cannot talk a binding down. Unknown
    /// parameters are ignored (the standard auth-param extension point) -
    /// "tlscb", the binding flag of earlier drafts of the specification,
    /// among them - and duplicates are rejected. The login names a role - a charging station,
    /// a backend service - deliberately not a "user": nothing about it
    /// implies a natural person.
    /// </summary>
    public sealed class HTTPTOTPAuthentication : IHTTPAuthentication,
                                                 IEquatable<HTTPTOTPAuthentication>,
                                                 IComparable<HTTPTOTPAuthentication>,
                                                 IComparable
    {

        #region Properties

        /// <summary>
        /// The login: the name under which the verifier looks up the TOTP
        /// configuration - typically a role, not a natural person.
        /// </summary>
        public String       Login         { get; }

        /// <summary>
        /// The time-based one-time password.
        /// </summary>
        public String       TOTP          { get; private set; }

        /// <summary>
        /// The optional TOTP configuration.
        /// </summary>
        public TOTPConfig?  TOTPConfig    { get; }

        /// <summary>
        /// The HTTP request header representation. The canonical form sends
        /// login and totp as quoted strings (Base64 padding '=' is not a
        /// token character) - for a raw password and a bound one alike.
        /// </summary>
        public String       HTTPText

            => $"TOTP login=\"{Login.ToBase64()}\", totp=\"{TOTP.ToBase64()}\"";

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a new HTTP TOTP Authentication based on the given login and time-based one-time password.
        /// </summary>
        /// <param name="Login">A login (a role, not necessarily a natural person).</param>
        /// <param name="TOTP">A time-based one-time password.</param>
        /// <param name="TOTPConfig">An optional TOTP configuration.</param>
        private HTTPTOTPAuthentication(String       Login,
                                       String       TOTP,
                                       TOTPConfig?  TOTPConfig   = null)
        {

            this.Login       = Login;
            this.TOTP        = TOTP;
            this.TOTPConfig  = TOTPConfig;

        }

        #endregion


        #region (internal static) WhyNotALogin(Login)

        /// <summary>
        /// Why the given text cannot be the login of an "Authorization: TOTP"
        /// header, or null when it can (section 5.1 of the TOTP HTTP
        /// authentication specification).
        /// </summary>
        /// <remarks>
        /// U+0085 and U+FEFF are whitespace to some languages and ordinary
        /// characters to others: trimmed on one side only, they made two logins
        /// out of one. So they are not trimmed, but refused wherever they stand.
        /// </remarks>
        /// <param name="Login">A login, whitespace around it included.</param>
        internal static String? WhyNotALogin(String Login)
        {

            if (TOTPGenerator.TrimWhitespace(Login).Length == 0)
                return "it is empty";

            if (TOTPGenerator.ContainsAmbiguousWhitespace(Login))
                return "it contains a next line character (U+0085) or a byte order mark (U+FEFF)";

            return null;

        }

        #endregion


        #region (static) Create    (Login, TOTP)

        /// <summary>
        /// Create a HTTP TOTP Authentication based on the given login and time-based one-time password.
        /// </summary>
        /// <param name="Login">The login.</param>
        /// <param name="TOTP">A time-based one-time password.</param>
        public static HTTPTOTPAuthentication Create(String  Login,
                                                    String  TOTP)
        {

            if (TryCreate(Login,
                          TOTP,
                          out var httpTOTPAuthentication))
            {
                return httpTOTPAuthentication;
            }

            throw new ArgumentException($"The given login '{Login}' or time-based one-time password is invalid!");

        }

        #endregion

        #region (static) TryCreate (Login, TOTP)

        /// <summary>
        /// Try to create a HTTP TOTP Authentication based on the given login and time-based one-time password.
        /// </summary>
        /// <param name="Login">The login.</param>
        /// <param name="TOTP">A time-based one-time password.</param>
        public static HTTPTOTPAuthentication? TryCreate(String  Login,
                                                        String  TOTP)
        {

            if (TryCreate(Login,
                          TOTP,
                          out var httpTOTPAuthentication))
            {
                return httpTOTPAuthentication;
            }

            return null;

        }

        #endregion

        #region (static) TryCreate (Login, TOTP, out TOTPAuthentication)

        /// <summary>
        /// Try to create a HTTP TOTP Authentication based on the given login and time-based one-time password.
        /// </summary>
        /// <param name="Login">The login.</param>
        /// <param name="TOTP">A time-based one-time password.</param>
        /// <param name="TOTPAuthentication">The created HTTP TOTP Authentication.</param>
        public static Boolean TryCreate(String                                           Login,
                                        String                                           TOTP,
                                        [NotNullWhen(true)] out HTTPTOTPAuthentication?  TOTPAuthentication)
        {

            TOTPAuthentication = null;

            if (WhyNotALogin(Login) is not null)
                return false;

            if (TOTP.IsNullOrEmpty())
                return false;

            Login = TOTPGenerator.TrimWhitespace(Login);

            TOTPAuthentication = new HTTPTOTPAuthentication(
                                     Login,
                                     TOTP
                                 );

            return true;

        }

        #endregion


        #region (static) Create    (Login, TOTPConfig)

        /// <summary>
        /// Create a HTTP TOTP Authentication based on the given login and TOTP configuration.
        /// </summary>
        /// <param name="Login">The login.</param>
        /// <param name="TOTPConfig">The TOTP configuration.</param>
        public static HTTPTOTPAuthentication Create(String      Login,
                                                    TOTPConfig  TOTPConfig)
        {

            if (TryCreate(Login,
                          TOTPConfig,
                          out var httpTOTPAuthentication))

            {
                return httpTOTPAuthentication;
            }

            throw new ArgumentException($"The given login '{Login}' or time-based one-time password configuration is invalid!");

        }

        #endregion

        #region (static) TryCreate (Login, TOTPConfig)

        /// <summary>
        /// Try to create a HTTP TOTP Authentication based on the given login and TOTP configuration.
        /// </summary>
        /// <param name="Login">The login.</param>
        /// <param name="TOTPConfig">The TOTP configuration.</param>
        public static HTTPTOTPAuthentication? TryCreate(String      Login,
                                                        TOTPConfig  TOTPConfig)
        {

            if (TryCreate(Login,
                          TOTPConfig,
                          out var httpTOTPAuthentication))
            {
                return httpTOTPAuthentication;
            }

            return null;

        }

        #endregion

        #region (static) TryCreate (Login, TOTPConfig, out TOTPAuthentication)

        /// <summary>
        /// Try to create a HTTP TOTP Authentication based on the given login and TOTP configuration.
        /// </summary>
        /// <param name="Login">The login.</param>
        /// <param name="TOTPConfig">The TOTP configuration.</param>
        /// <param name="TOTPAuthentication">The created HTTP TOTP Authentication.</param>
        public static Boolean TryCreate(String                                           Login,
                                        TOTPConfig                                       TOTPConfig,
                                        [NotNullWhen(true)] out HTTPTOTPAuthentication?  TOTPAuthentication)
        {

            TOTPAuthentication = null;

            if (WhyNotALogin(Login) is not null)
                return false;

            if (TOTPConfig is null)
                return false;

            Login = TOTPGenerator.TrimWhitespace(Login);

            TOTPAuthentication = new HTTPTOTPAuthentication(
                                     Login,
                                     String.Empty,
                                     TOTPConfig
                                 );

            return true;

        }

        #endregion


        #region (private static) TryParseAuthParams(Text, out Parameters)

        /// <summary>
        /// Parse a comma-separated list of RFC 9110 auth-params. Parameter
        /// names are case-insensitive; values come as tokens or quoted
        /// strings (with quoted-pair unescaping); duplicates fail.
        /// </summary>
        /// <summary>
        /// RFC 9110 section 5.6.2 token character (tchar).
        /// </summary>
        private static Boolean IsTChar(Char Character)
            => (Character >= '0' && Character <= '9') ||
               (Character >= 'A' && Character <= 'Z') ||
               (Character >= 'a' && Character <= 'z') ||
               Character is '!' or '#' or '$' or '%' or '&' or '\'' or '*' or '+' or '-' or '.' or '^' or '_' or '`' or '|' or '~';

        private static Boolean TryParseAuthParams(String                          Text,
                                                  out Dictionary<String, String>  Parameters)
        {

            Parameters = new Dictionary<String, String>(StringComparer.OrdinalIgnoreCase);

            var i = 0;

            while (i < Text.Length && (Text[i] == ' ' || Text[i] == '\t'))
                i++;

            if (i >= Text.Length)
                return false;

            while (true)
            {

                #region Parameter name (1*tchar)

                var nameStart = i;

                while (i < Text.Length && IsTChar(Text[i]))
                    i++;

                var name = Text[nameStart..i];

                if (name.Length == 0)
                    return false;

                while (i < Text.Length && (Text[i] == ' ' || Text[i] == '\t'))
                    i++;

                if (i >= Text.Length || Text[i] != '=')
                    return false;

                i++;

                while (i < Text.Length && (Text[i] == ' ' || Text[i] == '\t'))
                    i++;

                #endregion

                #region Parameter value (1*tchar or quoted-string)

                String value;

                if (i < Text.Length && Text[i] == '"')
                {

                    i++;
                    var stringBuilder = new StringBuilder();
                    var closed        = false;

                    while (i < Text.Length)
                    {

                        var character = Text[i++];

                        if (character == '\\' && i < Text.Length)
                            stringBuilder.Append(Text[i++]);

                        else if (character == '"')
                        {
                            closed = true;
                            break;
                        }

                        else
                            stringBuilder.Append(character);

                    }

                    if (!closed)
                        return false;

                    value = stringBuilder.ToString();

                }
                else
                {

                    var valueStart = i;

                    while (i < Text.Length && IsTChar(Text[i]))
                        i++;

                    value = Text[valueStart..i];

                    if (value.Length == 0)
                        return false;

                }

                #endregion

                // Duplicate parameters are ambiguous - fail closed.
                if (!Parameters.TryAdd(name, value))
                    return false;

                while (i < Text.Length && (Text[i] == ' ' || Text[i] == '\t'))
                    i++;

                if (i >= Text.Length)
                    break;

                if (Text[i] != ',')
                    return false;

                i++;

                while (i < Text.Length && (Text[i] == ' ' || Text[i] == '\t'))
                    i++;

                // No trailing comma: another auth-param must follow.
                if (i >= Text.Length)
                    return false;

            }

            return true;

        }

        #endregion

        #region (private static) TryDecodeBase64UTF8(Base64, out Text)

        /// <summary>
        /// UTF-8 that throws on what is none, instead of putting U+FFFD in its place.
        /// </summary>
        private static readonly UTF8Encoding strictUTF8 = new (encoderShouldEmitUTF8Identifier:  false,
                                                               throwOnInvalidBytes:              true);

        /// <summary>
        /// Decode the Base64 of a non-empty UTF-8 text, with complete padding or
        /// none, and repair nothing (section 5.1 of the TOTP HTTP authentication
        /// specification).
        /// </summary>
        /// <remarks>
        /// Not TryParseBASE64_UTF8(): that trims, completes the padding, replaces
        /// invalid bytes and drops an incomplete character at the end - and so
        /// took a one-time password with a byte behind it for the password.
        /// </remarks>
        private static Boolean TryDecodeBase64UTF8(String                           Base64,
                                                   [NotNullWhen(true)] out String?  Text)
        {

            Text = null;

            // Convert.FromBase64String() skips whitespace.
            if (Base64.Length == 0 || Base64.Any(Char.IsWhiteSpace))
                return false;

            if (!Base64.EndsWith('='))
                Base64 = Base64.PadRight((Base64.Length + 3) / 4 * 4, '=');

            try
            {
                Text = strictUTF8.GetString(Convert.FromBase64String(Base64));
                return Text.Length > 0;
            }
            catch (Exception e) when (e is FormatException or DecoderFallbackException)
            {
                return false;
            }

        }

        #endregion

        #region (static) ParseHTTPHeader    (Text)

        /// <summary>
        /// Parse the given text as a HTTP TOTP Authentication header.
        /// </summary>
        /// <param name="Text">A text representation of a HTTP TOTP Authentication header.</param>
        public static HTTPTOTPAuthentication ParseHTTPHeader(String Text)
        {

            if (TryParseHTTPHeader(Text, out var httpTOTPAuthentication))
                return httpTOTPAuthentication!;

            throw new ArgumentException("The given text representation of a HTTP TOTP Authentication header is invalid!", nameof(Text));

        }

        #endregion

        #region (static) TryParseHTTPHeader (Text)

        /// <summary>
        /// Try to parse the given text as a HTTP TOTP Authentication header.
        /// </summary>
        /// <param name="Text">A text representation of a HTTP TOTP Authentication header.</param>
        public static HTTPTOTPAuthentication? TryParseHTTPHeader(String Text)
        {

            if (TryParseHTTPHeader(Text, out var httpTOTPAuthentication))
                return httpTOTPAuthentication;

            return null;

        }

        #endregion

        #region (static) TryParseHTTPHeader (Text, out TOTPAuthentication)

        /// <summary>
        /// Try to parse the given text as a HTTP TOTP Authentication header.
        /// </summary>
        /// <param name="Text">A text representation of a HTTP TOTP Authentication header.</param>
        /// <param name="TOTPAuthentication">The parsed HTTP TOTP Authentication header.</param>
        public static Boolean TryParseHTTPHeader(String                                           Text,
                                                 [NotNullWhen(true)] out HTTPTOTPAuthentication?  TOTPAuthentication)
        {

            TOTPAuthentication = null;

            if (Text is null)
                return false;

            // HTTP OWS (SP / HTAB) only around the field value (RFC 9110 §5.6.3 / spec §5.1).
            Text = Text.Trim(' ', '\t');

            if (Text.IsNullOrEmpty())
                return false;

            #region Scheme name

            var schemeEnd = Text.IndexOfAny([ ' ', '\t' ]);

            if (schemeEnd < 0)
                return false;

            if (!String.Equals(Text[..schemeEnd], "TOTP", StringComparison.OrdinalIgnoreCase))
                return false;

            #endregion

            if (!TryParseAuthParams(Text[schemeEnd..], out var parameters))
                return false;

            #region login       [mandatory]

            if (!parameters.TryGetValue("login", out var loginBase64) ||
                !TryDecodeBase64UTF8(loginBase64, out var login))
            {
                return false;
            }

            #endregion

            #region totp        [mandatory]

            if (!parameters.TryGetValue("totp", out var totpBase64) ||
                !TryDecodeBase64UTF8(totpBase64, out var totp))
            {
                return false;
            }

            #endregion

            // Unknown parameters are ignored by design - "tlscb" of earlier
            // drafts among them, whatever its value:
            // the standard auth-param extension point.

            return TryCreate(
                       login,
                       totp,
                       out TOTPAuthentication
                   );

        }

        #endregion


        public String GetCurrentTOTP(DateTimeOffset  Now,
                                     Byte[]?         TLSExporterMaterial   = null)
        {

            this.TOTP = TOTPConfig is not null

                            ? TOTPGenerator.GenerateTOTP(
                                  Now,
                                  TOTPConfig.SharedSecret,
                                  TOTPConfig.ValidityTime,
                                  TOTPConfig.Length,
                                  TOTPConfig.Alphabet,
                                  TLSExporterMaterial,
                                  TOTPConfig.HashAlgorithm
                              ).Current

                            : TOTP;

            return this.TOTP;

        }

        //public (String          Previous,
        //        String          Current,
        //        String          Next,
        //        TimeSpan        RemainingTime,
        //        DateTimeOffset  EndTime)

        //    GetCurrentTOTPs(DateTimeOffset  Now,
        //                    Byte[]?         TLSExporterMaterial   = null)

        //{

        //    this.TOTP = TOTPConfig is not null

        //                    ? TOTPGenerator.GenerateTOTPs(
        //                          Now,
        //                          TOTPConfig.SharedSecret,
        //                          TOTPConfig.ValidityTime,
        //                          TOTPConfig.Length,
        //                          TOTPConfig.Alphabet,
        //                          TLSExporterMaterial,
        //                          TOTPConfig.HashAlgorithm
        //                      )

        //                    : TOTP;

        //    return this.TOTP;

        //}


        #region Operator overloading

        #region Operator == (HTTPTOTPAuthentication1, HTTPTOTPAuthentication2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="HTTPTOTPAuthentication1">An HTTP TOTP Authentication.</param>
        /// <param name="HTTPTOTPAuthentication2">Another HTTP TOTP Authentication.</param>
        /// <returns>true|false</returns>
        public static Boolean operator == (HTTPTOTPAuthentication HTTPTOTPAuthentication1,
                                           HTTPTOTPAuthentication HTTPTOTPAuthentication2)
        {

            if (Object.ReferenceEquals(HTTPTOTPAuthentication1, HTTPTOTPAuthentication2))
                return true;

            if (HTTPTOTPAuthentication1 is null || HTTPTOTPAuthentication2 is null)
                return false;

            return HTTPTOTPAuthentication1.Equals(HTTPTOTPAuthentication2);

        }

        #endregion

        #region Operator != (HTTPTOTPAuthentication1, HTTPTOTPAuthentication2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="HTTPTOTPAuthentication1">An HTTP TOTP Authentication.</param>
        /// <param name="HTTPTOTPAuthentication2">Another HTTP TOTP Authentication.</param>
        /// <returns>true|false</returns>
        public static Boolean operator != (HTTPTOTPAuthentication HTTPTOTPAuthentication1,
                                           HTTPTOTPAuthentication HTTPTOTPAuthentication2)

            => !(HTTPTOTPAuthentication1 == HTTPTOTPAuthentication2);

        #endregion

        #region Operator <  (HTTPTOTPAuthentication1, HTTPTOTPAuthentication2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="HTTPTOTPAuthentication1">An HTTP TOTP Authentication.</param>
        /// <param name="HTTPTOTPAuthentication2">Another HTTP TOTP Authentication.</param>
        /// <returns>true|false</returns>
        public static Boolean operator < (HTTPTOTPAuthentication HTTPTOTPAuthentication1,
                                          HTTPTOTPAuthentication HTTPTOTPAuthentication2)

            => HTTPTOTPAuthentication1 is null
                   ? throw new ArgumentNullException(nameof(HTTPTOTPAuthentication1), "The given HTTP TOTP Authentication must not be null!")
                   : HTTPTOTPAuthentication1.CompareTo(HTTPTOTPAuthentication2) < 0;

        #endregion

        #region Operator <= (HTTPTOTPAuthentication1, HTTPTOTPAuthentication2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="HTTPTOTPAuthentication1">An HTTP TOTP Authentication.</param>
        /// <param name="HTTPTOTPAuthentication2">Another HTTP TOTP Authentication.</param>
        /// <returns>true|false</returns>
        public static Boolean operator <= (HTTPTOTPAuthentication HTTPTOTPAuthentication1,
                                           HTTPTOTPAuthentication HTTPTOTPAuthentication2)

            => !(HTTPTOTPAuthentication1 > HTTPTOTPAuthentication2);

        #endregion

        #region Operator >  (HTTPTOTPAuthentication1, HTTPTOTPAuthentication2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="HTTPTOTPAuthentication1">An HTTP TOTP Authentication.</param>
        /// <param name="HTTPTOTPAuthentication2">Another HTTP TOTP Authentication.</param>
        /// <returns>true|false</returns>
        public static Boolean operator > (HTTPTOTPAuthentication HTTPTOTPAuthentication1,
                                          HTTPTOTPAuthentication HTTPTOTPAuthentication2)

            => HTTPTOTPAuthentication1 is null
                   ? throw new ArgumentNullException(nameof(HTTPTOTPAuthentication1), "The given HTTP TOTP Authentication must not be null!")
                   : HTTPTOTPAuthentication1.CompareTo(HTTPTOTPAuthentication2) > 0;

        #endregion

        #region Operator >= (HTTPTOTPAuthentication1, HTTPTOTPAuthentication2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="HTTPTOTPAuthentication1">An HTTP TOTP Authentication.</param>
        /// <param name="HTTPTOTPAuthentication2">Another HTTP TOTP Authentication.</param>
        /// <returns>true|false</returns>
        public static Boolean operator >= (HTTPTOTPAuthentication HTTPTOTPAuthentication1,
                                           HTTPTOTPAuthentication HTTPTOTPAuthentication2)

            => !(HTTPTOTPAuthentication1 < HTTPTOTPAuthentication2);

        #endregion

        #endregion

        #region IComparable<HTTPTOTPAuthentication> Members

        #region CompareTo(Object)

        /// <summary>
        /// Compares two HTTP TOTP Authentications.
        /// </summary>
        /// <param name="Object">An HTTP TOTP Authentication to compare with.</param>
        public Int32 CompareTo(Object? Object)

            => Object is HTTPTOTPAuthentication httpTOTPAuthentication
                   ? CompareTo(httpTOTPAuthentication)
                   : throw new ArgumentException("The given object is not a HTTP TOTP Authentication!",
                                                 nameof(Object));

        #endregion

        #region CompareTo(HTTPTOTPAuthentication)

        /// <summary>
        /// Compares two HTTP TOTP Authentications.
        /// </summary>
        /// <param name="HTTPTOTPAuthentication">An HTTP TOTP Authentication to compare with.</param>
        public Int32 CompareTo(HTTPTOTPAuthentication? HTTPTOTPAuthentication)
        {

            if (HTTPTOTPAuthentication is null)
                throw new ArgumentNullException(nameof(HTTPTOTPAuthentication),
                                                "The given object HTTP TOTP Authentication must not be null!");

            var c = String.Compare(Login,
                                   HTTPTOTPAuthentication.Login,
                                   StringComparison.Ordinal);

            if (c == 0)
                c = String.Compare(TOTP,
                                   HTTPTOTPAuthentication.TOTP,
                                   StringComparison.Ordinal);

            return c;

        }

        #endregion

        #endregion

        #region IEquatable<HTTPTOTPAuthentication> Members

        #region Equals(Object)

        /// <summary>
        /// Compares two HTTP TOTP Authentications for equality.
        /// </summary>
        /// <param name="Object">An HTTP TOTP Authentication to compare with.</param>
        public override Boolean Equals(Object? Object)

            => Object is HTTPTOTPAuthentication httpTOTPAuthentication &&
                   Equals(httpTOTPAuthentication);

        #endregion

        #region Equals(HTTPTOTPAuthentication)

        /// <summary>
        /// Compares two HTTP TOTP Authentications for equality.
        /// </summary>
        /// <param name="HTTPTOTPAuthentication">An HTTP TOTP Authentication to compare with.</param>
        public Boolean Equals(HTTPTOTPAuthentication? HTTPTOTPAuthentication)

            => HTTPTOTPAuthentication is not null &&
               Login.      Equals(HTTPTOTPAuthentication.Login) &&
               TOTP.       Equals(HTTPTOTPAuthentication.TOTP)  &&
               Object.Equals(TOTPConfig, HTTPTOTPAuthentication.TOTPConfig);

        #endregion

        #endregion

        #region (override) GetHashCode()

        /// <summary>
        /// Return the hash code of this object.
        /// </summary>
        public override Int32 GetHashCode()
        {
            unchecked
            {

                return  Login.      GetHashCode()       * 5 ^
                        TOTP.       GetHashCode()       * 3 ^
                       (TOTPConfig?.GetHashCode() ?? 0);

            }
        }

        #endregion

        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this object.
        /// </summary>
        public override String ToString()

            => TOTPConfig?.TLSChannelBinding == true
                   ? $"TOTP '{Login}' (TLS channel binding)"
                   : $"TOTP '{Login}'";

        #endregion

    }

}
