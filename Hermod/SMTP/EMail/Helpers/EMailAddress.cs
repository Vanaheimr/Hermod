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

using Org.BouncyCastle.Bcpg.OpenPgp;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Mail
{

    /// <summary>
    /// A e-mail address with owner name and optional cryptographic keys.
    /// </summary>
    public class EMailAddress
    {

        #region Data

        /// <summary>
        /// The JSON-LD context of this object.
        /// </summary>
        public const String JSONLDContext = "https://opendata.social/contexts/HTTPExtAPI+json/EMailAddress";

        #endregion

        #region Properties

        /// <summary>
        /// The e-mail address.
        /// </summary>
        public SimpleEMailAddress  Address          { get; }

        /// <summary>
        /// The name of the owner of the e-mail address.
        /// </summary>
        public String?             OwnerName        { get; }

        /// <summary>
        /// The optional secret key ring for the given e-mail address.
        /// </summary>
        public PgpSecretKeyRing?   SecretKeyRing    { get; }

        /// <summary>
        /// The optional public key ring for the given e-mail address.
        /// </summary>
        public PgpPublicKeyRing?   PublicKeyRing    { get; }


        #region (private) DebugView

        private String DebugView
        {
            get
            {

                return this +
                       (PublicKeyRing is not null ? " publickey: "  + PublicKeyRing.GetPublicKeys().Cast<PgpPublicKey>().ToList().First().KeyId + " (" + PublicKeyRing.GetPublicKeys().Cast<PgpPublicKey>().ToList().Count() + ")" : String.Empty) +
                       (SecretKeyRing is not null ? " privatekey: " + SecretKeyRing.GetSecretKeys().Cast<PgpSecretKey>().ToList().First().KeyId + " (" + SecretKeyRing.GetSecretKeys().Cast<PgpSecretKey>().ToList().Count() + ")" : String.Empty);

            }
        }

        #endregion

        #endregion

        #region Constructor(s)

        #region EMailAddress(OwnerName,          SimpleEMailAddress, SecretKeyRing = null, PublicKeyRing = null)

        /// <summary>
        /// Create a new e-mail address.
        /// </summary>
        /// <param name="OwnerName">The name of the owner of the e-mail address.</param>
        /// <param name="SimpleEMailAddress">A simple e-mail address.</param>
        /// <param name="SecretKeyRing">An optional public key ring for an e-mail address.</param>
        /// <param name="PublicKeyRing">An optional secret key ring for an e-mail address.</param>
        public EMailAddress(String              OwnerName,
                            SimpleEMailAddress  SimpleEMailAddress,
                            PgpSecretKeyRing?   SecretKeyRing   = null,
                            PgpPublicKeyRing?   PublicKeyRing   = null)
        {

            this.OwnerName      = OwnerName;
            this.Address        = SimpleEMailAddress;
            this.PublicKeyRing  = PublicKeyRing;
            this.SecretKeyRing  = SecretKeyRing;

        }

        #endregion

        #region EMailAddress(SimpleEMailAddress, OwnerName = null,   SecretKeyRing = null, PublicKeyRing = null)

        /// <summary>
        /// Create a new e-mail address.
        /// </summary>
        /// <param name="SimpleEMailAddress">A simple e-mail address.</param>
        /// <param name="OwnerName">An optional name of the owner of the e-mail address.</param>
        /// <param name="SecretKeyRing">An optional public key ring for an e-mail address.</param>
        /// <param name="PublicKeyRing">An optional secret key ring for an e-mail address.</param>
        public EMailAddress(SimpleEMailAddress  SimpleEMailAddress,
                            String?             OwnerName       = null,
                            PgpSecretKeyRing?   SecretKeyRing   = null,
                            PgpPublicKeyRing?   PublicKeyRing   = null)
        {

            this.Address        = SimpleEMailAddress;
            this.OwnerName      = OwnerName;
            this.PublicKeyRing  = PublicKeyRing;
            this.SecretKeyRing  = SecretKeyRing;

        }

        #endregion

        #endregion


        #region Implicitly convert SimpleEMailAddress -> EMailAddress

        /// <summary>
        /// Implicitly convert a SimpleEMailAddress into an EMailAddress.
        /// </summary>
        /// <param name="SimpleEMailAddress">A simple e-mail address.</param>
        public static implicit operator EMailAddress(SimpleEMailAddress SimpleEMailAddress)

            => new (SimpleEMailAddress:  SimpleEMailAddress,
                    SecretKeyRing:       null,
                    PublicKeyRing:       null);

        #endregion


        #region (static) Parse(EMailAddressString)

        /// <summary>
        /// Parse the given e-mail address.
        /// </summary>
        /// <remarks>
        /// A mailbox of RFC 5322 §3.4, read as in a header field: the quotation marks of a
        /// quoted-string are no part of the name ("Semantically, neither the optional CFWS outside of
        /// the quote characters nor the quote characters themselves are part of the quoted-string",
        /// §3.2.4), nor are comments, and an encoded word is the text it encodes (RFC 2047).
        /// </remarks>
        /// <param name="EMailAddressString">A text representation of an e-mail address.</param>
        public static EMailAddress? Parse(String EMailAddressString)
        {

            EMailAddressString = EMailAddressString.Trim();

            if (EMailAddressString.IsNullOrEmpty())
                return null;

            // What is no mailbox at all throws, and says what it was.
            return MailboxAddress.Parse(EMailAddressString) is { } mailbox
                       ? From(mailbox)
                       : new EMailAddress(SimpleEMailAddress.Parse(EMailAddressString));

        }

        #endregion

        #region (internal static) From(Mailbox), ParseList(EMailAddressListString)

        private static EMailAddress From(MailboxAddress Mailbox)
            => new (SimpleEMailAddress.Parse(Mailbox.Address),
                    Mailbox.Name);

        /// <summary>
        /// The mailboxes of an address-list (RFC 5322 §3.4), those of a group among them. A comma in a
        /// quoted-string or a comment separates nothing. Mail programs let a semicolon separate
        /// addresses as well, and so does this - where it ends no group.
        /// </summary>
        /// <param name="EMailAddressListString">A text representation of a list of e-mail addresses.</param>
        internal static EMailAddress[] ParseList(String EMailAddressListString)

            => [.. SMTP.MailAddressParser.SplitTopLevel(EMailAddressListString, ',').
                       SelectMany(element   => MailboxAddress.HasGroup(element)
                                                   ? [ element ]
                                                   : SMTP.MailAddressParser.SplitTopLevel(element, ';')).
                       Where     (element   => element.Trim().Trim(';').Length > 0).
                       SelectMany(element   => MailboxAddress.ParseList(element) is { Count: > 0 } mailboxes
                                                   ? mailboxes.Select(From)
                                                   : MailboxAddress.HasGroup(element)
                                                         ? []
                                                         : [ new EMailAddress(SimpleEMailAddress.Parse(element.Trim())) ]) ];

        #endregion

        #region (static) Parse(OwnerName, EMailAddress)

        /// <summary>
        /// Parse the given e-mail address.
        /// </summary>
        /// <param name="OwnerName">The name of the owner of the e-mail address.</param>
        /// <param name="EMailAddress">The text representation of an e-mail address.</param>
        public static EMailAddress? Parse(String OwnerName,
                                          String EMailAddress)
        {

            OwnerName    = OwnerName.Trim();
            EMailAddress = EMailAddress.Trim();

            if (OwnerName.IsNullOrEmpty() || EMailAddress.IsNullOrEmpty())
                return null;

            var email = SimpleEMailAddress.TryParse(EMailAddress);

            if (!email.HasValue)
                return null;

            return new EMailAddress(OwnerName,
                                    email.Value);

        }

        #endregion


        #region ToJSON(Embedded = true)

        /// <summary>
        /// Return a JSON representation of this object.
        /// </summary>
        public JObject ToJSON(Boolean Embedded = true)

            => JSONObject.Create(

                   !Embedded
                       ? new JProperty("@context", JSONLDContext.ToString())
                       : null,

                         new JProperty("address",           Address.ToString()),

                   OwnerName is not null
                       ? new JProperty("ownerName",         OwnerName)
                       : null,

                   SecretKeyRing is not null
                       ? new JProperty("secretKeyRing",     (Object?) null)
                       : null,

                   PublicKeyRing is not null
                       ? new JProperty("publicKeyRing",     (Object?) null)
                       : null

               );

        #endregion

        #region (static) TryParseJSON(JSONObject, ..., out EMailAddress, out ErrorResponse)

        public static Boolean TryParseJSON(JObject            JSONObject,
                                           out EMailAddress?  EMailAddress,
                                           out String?        ErrorResponse,
                                           Boolean            IgnoreContext = false)
        {

            try
            {

                EMailAddress = null;

                #region Parse Context      [mandatory]

                if (IgnoreContext)
                {

                    if (JSONObject.ParseOptional("@context",
                                                 "JSON-LinkedData context information",
                                                 out String? Context1,
                                                 out ErrorResponse))
                    {
                        if (Context1 != JSONLDContext)
                        {
                            ErrorResponse = @"The given JSON-LD ""@context"" information '" + Context1 + "' is not supported!";
                            return false;
                        }
                    }

                }

                else
                {
                    if (!JSONObject.ParseMandatoryText("@context",
                                                       "JSON-LinkedData context information",
                                                       out String? Context,
                                                       out ErrorResponse))
                    {
                        ErrorResponse = @"The JSON-LD ""@context"" information is missing!";
                        return false;
                    }

                    if (Context != JSONLDContext)
                    {
                        ErrorResponse = @"The given JSON-LD ""@context"" information '" + Context + "' is not supported!";
                        return false;
                    }
                }

                #endregion

                #region Parse OwnerName    [mandatory]

                if (!JSONObject.ParseMandatoryText("ownerName",
                                                   "owner name",
                                                   out String? OwnerName,
                                                   out ErrorResponse))
                {
                    return false;
                }

                #endregion

                #region Parse Address      [mandatory]

                if (!JSONObject.ParseMandatory("address",
                                               "e-mail address",
                                               SimpleEMailAddress.TryParse,
                                               out SimpleEMailAddress Address,
                                               out ErrorResponse))
                {
                    return false;
                }

                #endregion

                EMailAddress = new EMailAddress(Address,
                                                OwnerName);

                ErrorResponse = null;
                return true;

            }
            catch (Exception e)
            {
                ErrorResponse  = e.Message;
                EMailAddress   = null;
                return false;
            }

        }

        #endregion


        #region Operator overloading

        #region Operator == (EMailAddress1, EMailAddress2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="EMailAddress1">A EMailAddress.</param>
        /// <param name="EMailAddress2">Another EMailAddress.</param>
        /// <returns>true|false</returns>
        public static Boolean operator == (EMailAddress EMailAddress1, EMailAddress EMailAddress2)
        {

            // If both are null, or both are same instance, return true.
            if (Object.ReferenceEquals(EMailAddress1, EMailAddress2))
                return true;

            // If one is null, but not both, return false.
            if (((Object?) EMailAddress1 is null) || ((Object?) EMailAddress2 is null))
                return false;

            return EMailAddress1.Equals(EMailAddress2);

        }

        #endregion

        #region Operator != (EMailAddress1, EMailAddress2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="EMailAddress1">A EMailAddress.</param>
        /// <param name="EMailAddress2">Another EMailAddress.</param>
        /// <returns>true|false</returns>
        public static Boolean operator != (EMailAddress EMailAddress1, EMailAddress EMailAddress2)
            => !(EMailAddress1 == EMailAddress2);

        #endregion

        #region Operator <  (EMailAddress1, EMailAddress2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="EMailAddress1">A EMailAddress.</param>
        /// <param name="EMailAddress2">Another EMailAddress.</param>
        /// <returns>true|false</returns>
        public static Boolean operator < (EMailAddress EMailAddress1, EMailAddress EMailAddress2)
            => EMailAddress1.CompareTo(EMailAddress2) < 0;

        #endregion

        #region Operator <= (EMailAddress1, EMailAddress2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="EMailAddress1">A EMailAddress.</param>
        /// <param name="EMailAddress2">Another EMailAddress.</param>
        /// <returns>true|false</returns>
        public static Boolean operator <= (EMailAddress EMailAddress1, EMailAddress EMailAddress2)
            => !(EMailAddress1 > EMailAddress2);

        #endregion

        #region Operator >  (EMailAddress1, EMailAddress2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="EMailAddress1">A EMailAddress.</param>
        /// <param name="EMailAddress2">Another EMailAddress.</param>
        /// <returns>true|false</returns>
        public static Boolean operator >(EMailAddress EMailAddress1, EMailAddress EMailAddress2)
            => EMailAddress1.CompareTo(EMailAddress2) > 0;

        #endregion

        #region Operator >= (EMailAddress1, EMailAddress2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="EMailAddress1">A EMailAddress.</param>
        /// <param name="EMailAddress2">Another EMailAddress.</param>
        /// <returns>true|false</returns>
        public static Boolean operator >= (EMailAddress EMailAddress1, EMailAddress EMailAddress2)
            => !(EMailAddress1 < EMailAddress2);

        #endregion

        #endregion

        #region IComparable<EMailAddress> Member

        #region CompareTo(Object)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="Object">An object to compare with.</param>
        public Int32 CompareTo(Object Object)
        {

            if (Object is null)
                throw new ArgumentNullException(nameof(Object), "The given object must not be null!");

            if (!(Object is EMailAddress))
                throw new ArgumentException("The given object is not a EMailAddress!", nameof(Object));

            return CompareTo((EMailAddress) Object);

        }

        #endregion

        #region CompareTo(EMailAddress)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="EMailAddress">A EMailAddress to compare with.</param>
        public Int32 CompareTo(EMailAddress EMailAddress)
        {

            if ((Object?) EMailAddress is null)
                throw new ArgumentNullException();

            return String.Compare(ToString(), EMailAddress.ToString(), StringComparison.Ordinal);

        }

        #endregion

        #endregion

        #region IEquatable<EMailAddress> Members

        #region Equals(Object)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="Object">An object to compare with.</param>
        /// <returns>true|false</returns>
        public override Boolean Equals(Object? Object)
        {

            if (Object is null)
                return false;

            if (!(Object is EMailAddress))
                return false;

            return Equals((EMailAddress) Object);

        }

        #endregion

        #region Equals(EMailAddress)

        /// <summary>
        /// Compares two EMailAddresss for equality.
        /// </summary>
        /// <param name="EMailAddress">A EMailAddress to compare with.</param>
        /// <returns>True if both match; False otherwise.</returns>
        public Boolean Equals(EMailAddress EMailAddress)
        {

            if ((Object?) EMailAddress is null)
                return false;

            return ToString().Equals(EMailAddress.ToString());

        }

        #endregion

        #endregion

        #region (override) GetHashCode()

        /// <summary>
        /// Return the HashCode of this object.
        /// </summary>
        public override Int32 GetHashCode()
            => ToString().GetHashCode();

        #endregion

        #region (override) ToString()

        /// <summary>
        /// Returns a text representation of this object.
        /// </summary>
        public override String ToString()

            => OwnerName.IsNotNullOrEmpty()
                   ? (OwnerName + " <" + Address + ">").Trim()
                   : Address.ToString();

        #endregion

    }

}
