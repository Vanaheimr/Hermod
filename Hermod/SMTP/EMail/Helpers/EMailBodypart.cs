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

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Mail
{

    /// <summary>
    /// A part of an e-mail body.
    /// </summary>
    /// <remarks>More or less an embedded e-mail for its own.</remarks>
    public class EMailBodypart : AbstractEMail
    {

        #region Properties

        /// <summary>
        /// The content of this e-mail body.
        /// </summary>
        public IEnumerable<String>         Content
            => MailBody;

        /// <summary>
        /// The nested e-mail body parts.
        /// </summary>
        public IEnumerable<EMailBodypart>  NestedBodyparts    { get; }


        private readonly IReadOnlyList<String>?  rawContent;

        // The header fields as they were read: written back as they were while they are the same.
        private readonly KeyValuePair<String, String>[]?  readHeaders;

        /// <summary>
        /// The verbatim lines of this body part exactly as they appeared on the wire (the raw content
        /// between the enclosing MIME boundaries), captured only when this part was parsed from text.
        /// This is the authoritative source for RFC 1847 / RFC 3156 signature verification, which MUST
        /// operate on the bytes as received — not on a re-serialization of the parsed object model,
        /// whose header order / whitespace / boundary formatting need not match the original byte-for-byte.
        /// Null for parts that were built (not parsed).
        /// </summary>
        public IEnumerable<String>?        RawContent
            => rawContent;


        /// <summary>
        /// Whether this body part is an OpenPGP/MIME signed message: multipart/signed "with a
        /// "protocol" parameter which MUST have a value of "application/pgp-signature"" (RFC 3156
        /// §5) - with another it is signed some other way, with S/MIME (RFC 8551 §3.5.3).
        /// This only reflects the MIME structure — use OpenPGP verification to check the signature itself.
        /// </summary>
        public Boolean IsPgpSigned
            => ContentType?.ContentType == MailContentTypes.multipart_signed &&
               HasProtocol("application/pgp-signature");

        /// <summary>
        /// Whether this body part is an OpenPGP/MIME encrypted message: multipart/encrypted with
        /// "a "protocol" parameter value of "application/pgp-encrypted"" (RFC 3156 §4).
        /// </summary>
        public Boolean IsPgpEncrypted
            => ContentType?.ContentType == MailContentTypes.multipart_encrypted &&
               HasProtocol("application/pgp-encrypted");

        private Boolean HasProtocol(String Protocol)
            => String.Equals(ContentType?.Protocol?.Trim(), Protocol, StringComparison.OrdinalIgnoreCase);

        #endregion

        #region Constructor(s)

        #region EMailBodypart(EMailBuilder, ...)

        /// <summary>
        /// Create a new e-mail bodypart.
        /// </summary>
        public EMailBodypart(Builder         EMailBuilder,
                             IEnumerable<String>?         Content           = null,
                             IEnumerable<EMailBodypart>?  NestedBodyparts   = null)

        {

            // Only copy all e-mail headers starting with "content"...
            foreach (var kvp in EMailBuilder.MailHeaders.Where(header => header.Key.StartsWith("content", StringComparison.OrdinalIgnoreCase)))
                base.MailHeaders.TryAdd(kvp.Key, kvp.Value);

            if (Content is not null && Content.Any())
                this.MailBody = Content;

            this.NestedBodyparts  = NestedBodyparts is not null
                                        ? new List<EMailBodypart>(NestedBodyparts)
                                        : Array.Empty<EMailBodypart>();

            // Assign back through the setter so the "Content-Type" header is rewritten WITH the
            // freshly generated boundary. GenerateMIMEBoundary only mutates the MailContentType
            // object; the setter is what (re)writes the header. Without this, a multipart whose
            // builder did not pre-generate the boundary (e.g. multipart/signed) serialized a
            // Content-Type header with no boundary=, so the message re-parsed to a flat body.
            if (this.NestedBodyparts.Any())
                this.ContentType = this.ContentType!.GenerateMIMEBoundary();

        }

        #endregion

        #region EMailBodypart(...)

        /// <summary>
        /// Create a new e-mail bodypart.
        /// </summary>
        public EMailBodypart(Func<AbstractEMail, MailContentType>  ContentTypeBuilder,
                             String?                               ContentTransferEncoding   = null,
                             String?                               ContentLanguage           = null,
                             String?                               ContentDescription        = null,
                             String?                               ContentDisposition        = null,
                             String?                               MIMEBoundary              = null,
                             IEnumerable<EMailBodypart>?           NestedBodyparts           = null,
                             IEnumerable<String>?                  Content                   = null)

        {

            this.ContentType              = ContentTypeBuilder(this);
            this.ContentTransferEncoding  = ContentTransferEncoding;
            this.ContentLanguage          = ContentLanguage;
            this.ContentDescription       = ContentDescription;
            this.ContentDisposition       = ContentDisposition;

            if (Content is not null)
                this.MailBody = Content;

            this.NestedBodyparts          = NestedBodyparts is not null
                                                ? [.. NestedBodyparts]
                                                : new List<EMailBodypart>();

            // Assign back through the setter so the "Content-Type" header is rewritten WITH the
            // freshly generated boundary. GenerateMIMEBoundary only mutates the MailContentType
            // object; the setter is what (re)writes the header. Without this, a multipart whose
            // builder did not pre-generate the boundary (e.g. multipart/signed) serialized a
            // Content-Type header with no boundary=, so the message re-parsed to a flat body.
            if (this.NestedBodyparts.Any())
                this.ContentType = this.ContentType!.GenerateMIMEBoundary();

        }

        #endregion

        #region EMailBodypart(MailText)

        /// <summary>
        /// Parse the e-mail from the given text lines.
        /// </summary>
        /// <param name="MailText">The E-Mail as an enumeration of strings.</param>
        public EMailBodypart(IEnumerable<String> MailText)

            : this(MailText, null, 0)

        { }

        /// <param name="MailText">The E-Mail as an enumeration of strings.</param>
        /// <param name="DefaultContentType">What the part is when it says nothing of it, where that is not text/plain.</param>
        /// <param name="Depth">How many multiparts the part is in. No deeper than MimeMessage reads: this constructor calls itself once per level, a stack that overflows ends the process and cannot be caught, and how deep the multiparts of a message are nested is up to whoever sent it. A multipart at that depth keeps its body in one piece.</param>
        private EMailBodypart(IEnumerable<String>  MailText,
                              String?              DefaultContentType,
                              Int32                Depth)

            : base(MailText,
                   header => header.StartsWith("content", StringComparison.OrdinalIgnoreCase))

        {

            // Preserve the exact incoming bytes (as lines) so signature verification can operate on
            // what was actually received, independent of how we would re-serialize this part.
            this.rawContent = MailText as IReadOnlyList<String> ?? MailText.ToList();

            if (DefaultContentType is not null && GetEMailHeader("Content-Type").IsNullOrEmpty())
                ContentType   = MailContentType.Parse(DefaultContentType);

            ContentType ??= MailContentType.Parse(GetEMailHeader("Content-Type"));

            // A body is split into parts when it is a multipart with a boundary - not when the
            // text of its Content-Type happens to hold "boundary=" (RFC 2045 §5.1: parameters
            // are "modifiers of the media subtype").
            if (ContentType!.IsMultipart && ContentType.MIMEBoundary is not null && Depth < MimeMessage.MaxDepth)
            {

                var mimeBoundaryCheck     = "--" + ContentType.MIMEBoundary;
                var mimeBoundaryCheckEnd  = "--" + ContentType.MIMEBoundary + "--";
                var listOfList            = new List<List<String>>();
                var list                  = new List<String>();
                var closed                = false;

                foreach (var line in MailBody)
                {

                    // RFC 2046 §5.1.1: the delimiter line with two more hyphens "indicates that no
                    // further body parts will follow", and what follows it is to be ignored.
                    if (closed)
                        break;

                    // RFC 2046 §5.1.1: transport-padding := *LWSP-char - "receivers MUST be
                    // able to handle padding added by message transports"; "If a boundary
                    // delimiter line appears to end with white space, the white space must be
                    // presumed to have been added by a gateway, and must be deleted."
                    var delimiter = line.TrimEnd(' ', '\t');

                    if (delimiter == mimeBoundaryCheck ||
                        delimiter == mimeBoundaryCheckEnd)
                    {
                        listOfList.Add(list);
                        list    = [];
                        closed  = delimiter == mimeBoundaryCheckEnd;
                    }

                    else
                        list.Add(line);

                }

                // RFC 2046 §5.1.2: a truncated multipart "may not have any terminating boundary
                // marker", and is to be "handled correctly" inside another one - what follows its
                // last delimiter line is its last part.
                if (!closed && listOfList.Count > 0)
                    listOfList.Add(list);

                // Without a single delimiter line there are no parts: the body is all
                // there is.
                if (listOfList.Count > 0)
                {

                    // RFC 2046 §5.1.5: "in a digest, the default Content-Type value for a body part
                    // is changed from "text/plain" to "message/rfc822"".
                    var defaultType       = MimeContentType.Parse(GetEMailHeader("Content-Type"), MimeContentType.TextPlain).Is("multipart/digest")
                                                ? "message/rfc822"
                                                : null;

                    this.MailBody         = listOfList[0];
                    this.NestedBodyparts  = [.. listOfList.Skip(1).Select(list => new EMailBodypart(list, defaultType, Depth + 1))];

                }

                else
                    this.NestedBodyparts  = [];

            }

            else
            {

                //this._MailBody.Clear();
                //this._MailBody.AddRange(MailBody);
                this.NestedBodyparts = [];

            }

            this.readHeaders = [.. MailHeaders];

        }

        #endregion

        #endregion


        #region (internal) IsAsItWasRead

        /// <summary>
        /// Whether the part was read, and none of its header fields was changed since - nor one of
        /// a part in it.
        /// </summary>
        internal Boolean IsAsItWasRead

            => rawContent  is not null &&
               readHeaders is not null &&
               readHeaders.Length == MailHeaders.Count &&
               readHeaders.All    (header => MailHeaders.TryGetValue(header.Key, out var value) && value == header.Value) &&
               NestedBodyparts.All(bodypart => bodypart.IsAsItWasRead);

        #endregion

        #region ToText(IncludeHeaders = true)

        /// <summary>
        /// Return a text-serialization of this e-mail body part.
        /// </summary>
        /// <remarks>
        /// A part that was read is written as it was: with the header fields that are no Content-
        /// fields, folded as they were, in their order, and with what follows the last part. RFC
        /// 1847 §2.1: "The entire contents of the multipart/signed container must be treated as
        /// opaque while it is in transit" - with a header field of the signed part on another line
        /// its signature is none any more.
        /// </remarks>
        /// <param name="IncludeHeaders">Whether to include the e-mail headers.</param>
        public IEnumerable<String> ToText(Boolean IncludeHeaders = true)

            => IsAsItWasRead
                   ? IncludeHeaders
                         ? rawContent!
                         : rawContent!.SkipWhile(line => line.IsNeitherNullNorEmpty()).Skip(1)
                   : Written(IncludeHeaders);

        private IEnumerable<String> Written(Boolean IncludeHeaders)

            => (IncludeHeaders
                    ? MailHeaders.
                          Select(kvp => kvp.Key + ": " + kvp.Value).
                          Concat([ "" ])
                    : []).

                Concat(MailBody).

                Concat(NestedBodyparts.
                           SelectMany(bodypart => new String[] { "--" + ContentType?.MIMEBoundary }.
                           Concat(bodypart.ToText(true)))).

                Concat(NestedBodyparts.Any() ? [ "--" + ContentType?.MIMEBoundary + "--" ] : Array.Empty<String>());

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this object.
        /// </summary>
        public override String ToString()

            => String.Concat(MailHeaders.    Count(), " header lines / ",
                             MailBody.       Count() + " body lines; Content-type: ",
                             ContentType, "; ",
                             NestedBodyparts.Count(), " nested mail bodies!");

        #endregion

    }

}
