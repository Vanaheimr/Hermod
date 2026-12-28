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

using System.Diagnostics.CodeAnalysis;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.TOTP;
using TOTPGenerator = org.GraphDefined.Vanaheimr.Hermod.TOTPGenerator;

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

            => TOTPAuthorization.Format(Login, TOTP);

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
            => TOTPAuthorization.WhyNotALogin(Login);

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

            if (!TOTPAuthorization.TryParse(Text, out var credentials))
                return false;

            return TryCreate(
                       credentials.Login,
                       credentials.TOTP,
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
