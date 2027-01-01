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

using org.GraphDefined.Vanaheimr.Illias;
using System.Diagnostics.CodeAnalysis;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Mail
{

    /// <summary>
    /// A e-mail content type with all of its sub-information.
    /// </summary>
    public class MailContentType
    {

        #region Data

 //       private readonly  AbstractEMail   AbstractEMail;

        #endregion

        #region Properties

        /// <summary>
        /// The content type.
        /// </summary>
        public MailContentTypes  ContentType     { get; set; }

        /// <summary>
        /// The character set.
        /// </summary>
        public String?           CharSet         { get; set; }

        /// <summary>
        /// The MIME boundary.
        /// </summary>
        public String?           MIMEBoundary    { get; set; }

        /// <summary>
        /// MicAlg part. Used e.g. for PGP/GPG.
        /// </summary>
        public String?           MicAlg          { get; set; }

        /// <summary>
        /// Protocol part. Used e.g. for PGP/GPG.
        /// </summary>
        public String?           Protocol        { get; set; }


        public String            Text            { get; set; }

        /// <summary>
        /// Whether this is a multipart - of any subtype, also one MailContentTypes does not list
        /// (RFC 2046 §5.1.7: "as being equivalent to "multipart/mixed"").
        /// </summary>
        public Boolean           IsMultipart
        {
            get => isMultipart ?? ContentType.ToString().StartsWith("multipart_", StringComparison.Ordinal);
            init => isMultipart = value;
        }

        private readonly Boolean? isMultipart;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a new e-mail content type.
        /// </summary>
        /// <param name="ContentType">The content type.</param>
        public MailContentType(MailContentTypes  ContentType,
                               String?           CharSet        = null,
                               String?           MIMEBoundary   = null,
                               String?           MicAlg         = null,
                               String?           Protocol       = null,
                               String?           Text           = null)
        {

            this.ContentType   = ContentType;
            this.CharSet       = CharSet;
            this.MIMEBoundary  = MIMEBoundary;
            this.MicAlg        = MicAlg;
            this.Protocol      = Protocol;
            this.Text          = Text ?? "";

        }

        #endregion


        #region Parse    (ContentTypeString)

        /// <summary>
        /// Parse the given string as a e-mail content type.
        /// </summary>
        /// <param name="ContentTypeString"></param>
        public static MailContentType? Parse(String ContentTypeString)
        {

            if (TryParse(ContentTypeString, out var mailContentType))
                return mailContentType;

            return null;

        }

        #endregion

        #region TryParse (ContentTypeString, out MailContentType)

        /// <summary>
        /// Try to parse the given string as a e-mail content type.
        /// </summary>
        /// <param name="ContentTypeString"></param>
        public static Boolean TryParse(String                                    ContentTypeString,
                                       [NotNullWhen(true)] out MailContentType?  MailContentType)
        {

            // RFC 2045 §5.1: "The type, subtype, and parameter names are not case sensitive"; §1:
            // the MIME header fields follow RFC 822's syntax and "can include RFC 822 comments,
            // which have no semantic content and should be ignored during MIME processing". The
            // MIME reader's parser does all that - white space around "=", quoted values, RFC 2231
            // sections - so the older model reads a Content-Type as the MIME reader does.
            var unreadable  = new MimeContentType("x-unreadable", "x-unreadable");
            var parsed      = String.IsNullOrWhiteSpace(ContentTypeString)
                                  ? MimeContentType.TextPlain
                                  : MimeContentType.Parse(ContentTypeString, unreadable);

            // Unrecognized media type: keep it as 'unknown' (retaining the original text) rather than
            // failing. Real inbound mail carries many leaf types we do not model; returning null here
            // made the MIME parser NRE. The verbatim string is preserved in Text.
            if (ReferenceEquals(parsed, unreadable))
            {

                MailContentType = new MailContentType(
                                      MailContentTypes.unknown,
                                      Text: ContentTypeString
                                  );

                return true;

            }

            // Map the MIME type - lower case - to the enum member name: '/' → '_', '-' → '__' (e.g.
            // "application/pgp-signature" → application_pgp__signature). This must mirror
            // MailContentType.ToString(), which does the inverse ('__' → '-', '_' → '/').
            var contentType = Enum.TryParse<MailContentTypes>(parsed.MimeType.Replace("/", "_").Replace("+", "__").Replace("-", "__"), out var known)
                                  ? known
                                  : MailContentTypes.unknown;

            // A boundary belongs to a multipart (RFC 2046 §5.1.1), whatever its subtype: one
            // that is not listed is multipart/mixed (§5.1.7). On any other type a parameter
            // named so is no boundary.
            MailContentType  = new MailContentType(
                                   contentType,
                                   CharSet:       contentType == MailContentTypes.unknown
                                                      ? parsed.Charset?.ToLowerInvariant()
                                                      : parsed.Charset?.ToLowerInvariant() ?? "",
                                   MIMEBoundary:  parsed.IsMultipart && !String.IsNullOrEmpty(parsed.Boundary)
                                                      ? parsed.Boundary
                                                      : null,
                                   // Required of a multipart/signed (RFC 1847 §2.1), and the protocol of a
                                   // multipart/encrypted as well (§2.2).
                                   MicAlg:        parsed.IsMultipart ? parsed.Parameters.GetValueOrDefault("micalg")   : null,
                                   Protocol:      parsed.IsMultipart ? parsed.Parameters.GetValueOrDefault("protocol") : null,
                                   Text:          ContentTypeString
                               ) {
                                   IsMultipart  = parsed.IsMultipart
                               };

            return true;

        }

        #endregion


        #region GenerateMIMEBoundary()

        /// <summary>
        /// Generate a valid MIME boundary, if it does not exist.
        /// </summary>
        /// <remarks>
        /// RFC 2046 §5.1.1: boundary := 0*69&lt;bchars&gt; bcharsnospace, of digits,
        /// letters and '()+_,-./:=? - "a set of characters known to be very robust
        /// through mail gateways"; the "-8&lt;--" scissors this used to write are
        /// none of them. The boundary is the MIME writer's: "=_", which neither
        /// base64 nor quoted-printable ever writes, and a random number - in no part
        /// by chance, and of one length, so that no boundary is the prefix of another
        /// (§5.1.2).
        /// </remarks>
        public MailContentType GenerateMIMEBoundary()
        {

            if (MIMEBoundary is null)
            {

                MIMEBoundary = MimeEncoding.NewBoundary();

                //// Update text-version within the e-mail header
                //if (AbstractEMail is not null)
                //    AbstractEMail.SetEMailHeader("Content-Type", this.ToString());

            }

            return this;

        }

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Returns a text representation of this object.
        /// </summary>
        /// <remarks>
        /// RFC 2045 §5.1: content := "Content-Type" ":" type "/" subtype - one that is not among the
        /// MailContentTypes is written as it was read, and one of which nothing is known is
        /// application/octet-stream, for "arbitrary binary data" (RFC 2046 §4.5.1).
        /// </remarks>
        public override String ToString()
        {

            if (ContentType == MailContentTypes.unknown)
            {

                var unreadable  = new MimeContentType("x-unreadable", "x-unreadable");
                var read        = String.IsNullOrWhiteSpace(Text)
                                      ? unreadable
                                      : MimeContentType.Parse(Text, unreadable);

                return ReferenceEquals(read, unreadable)
                           ? "application/octet-stream"
                           : Text + (MIMEBoundary.IsNotNullOrEmpty() && read.Boundary != MIMEBoundary
                                         ? ";\r\n    boundary=\"" + MIMEBoundary + "\""
                                         : String.Empty);

            }

            return ContentType.ToString().Replace("__", "-").Replace("_", "/") +
                   (CharSet.     IsNotNullOrEmpty() ?        "; charset=\""  + CharSet      + "\"" : String.Empty) +
                   (MIMEBoundary.IsNotNullOrEmpty() ? ";\r\n    boundary=\"" + MIMEBoundary + "\"" : String.Empty) +
                   (MicAlg.      IsNotNullOrEmpty() ? ";\r\n    micalg=\""   + MicAlg       + "\"" : String.Empty) +
                   (Protocol.    IsNotNullOrEmpty() ? ";\r\n    protocol=\"" + Protocol     + "\"" : String.Empty);

        }

        #endregion

    }

}
