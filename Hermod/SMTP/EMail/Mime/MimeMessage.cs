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

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Mail
{

    /// <summary>
    /// One entity of a MIME message (RFC 2045/2046): its header fields, its type,
    /// its octets as they arrived, and - for a multipart - its parts, or - for a
    /// message/rfc822 - the message it carries.
    /// </summary>
    public sealed class MimePart
    {

        #region Properties

        /// <summary>
        /// Where the part is in its message, numbered as IMAP numbers sections
        /// (RFC 3501 §6.4.5): "1", "2.1", "3.2.1". The top of a multipart message
        /// is "" - it is a container, not something to fetch; a message that is not
        /// a multipart is itself part "1".
        /// </summary>
        public String                   PartId                    { get; }

        /// <summary>
        /// The header fields of this part.
        /// </summary>
        public MimeHeaders              Headers                   { get; }

        /// <summary>
        /// Its Content-Type, or the default where it has none.
        /// </summary>
        public MimeContentType          ContentType               { get; }

        /// <summary>
        /// Its Content-Disposition, or null.
        /// </summary>
        public MimeContentDisposition?  ContentDisposition        { get; }

        /// <summary>
        /// Its Content-Transfer-Encoding, lower case; "7bit" where it has none.
        /// </summary>
        public String                   ContentTransferEncoding   { get; }

        /// <summary>
        /// Its Content-ID, without the angle brackets, or null: what a cid: URL in an
        /// HTML part refers to.
        /// </summary>
        public String?                  ContentId                 { get; }

        /// <summary>
        /// The whole entity as it arrived - header fields and body: what a
        /// multipart/signed signature is made over.
        /// </summary>
        public ReadOnlyMemory<Byte>     Raw                       { get; }

        /// <summary>
        /// The body as it arrived, still transfer-encoded.
        /// </summary>
        public ReadOnlyMemory<Byte>     RawBody                   { get; }

        /// <summary>
        /// The parts of a multipart, in their order; empty otherwise.
        /// </summary>
        public IReadOnlyList<MimePart>  Children                  { get; internal set; } = [];

        /// <summary>
        /// The message a message/rfc822 part carries, or null.
        /// </summary>
        public MimeMessage?             EmbeddedMessage           { get; internal set; }

        /// <summary>
        /// The multipart this part is in, or null at the top.
        /// </summary>
        public MimePart?                Parent                    { get; internal set; }

        /// <summary>
        /// The file name the sender gave it: Content-Disposition's filename, or
        /// Content-Type's name - decoded either way, and the name alone.
        /// </summary>
        /// <remarks>
        /// RFC 2183 §2.3: "The receiving MUA SHOULD NOT respect any directory path information
        /// that may seem to be present in the filename parameter. The filename should be treated
        /// as a terminal component only." "../../etc/passwd" is passwd, "C:\temp\a.exe" a.exe -
        /// on any system, whatever its separator - and a name of dots alone is none. Nor does a
        /// control character stand in one. What else a file system does not take, or a name that
        /// is there already, is for who stores it to look at (§5).
        /// </remarks>
        public String?                  FileName
            => TerminalComponent(ContentDisposition?.FileName ?? ContentType.Name);

        private static String? TerminalComponent(String? Name)
        {

            if (Name is null)
                return null;

            var name = String.Concat(Name[(Name.LastIndexOfAny([ '/', '\\' ]) + 1)..].Where(character => !Char.IsControl(character))).Trim();

            return name.Trim('.').Length > 0
                       ? name
                       : null;

        }

        /// <summary>
        /// Whether this is a resource an HTML part shows inline - an image of a
        /// multipart/related with a Content-ID - rather than something to list.
        /// </summary>
        public Boolean                  IsInlineResource
            => ContentId is not null &&
               Parent is not null    && Parent.ContentType.Is("multipart/related") &&
               !(ContentDisposition?.IsAttachment ?? false) &&
               !ContentType.Is("text/*");

        /// <summary>
        /// Whether this is part of the machinery of PGP/MIME (RFC 3156) - the
        /// signature of a multipart/signed, the version part of a multipart/encrypted -
        /// rather than something its sender attached.
        /// </summary>
        public Boolean                  IsPgpControl
            => ContentType.Is("application/pgp-signature") ||
               ContentType.Is("application/pgp-encrypted") ||
               Parent is not null && Parent.ContentType.Is("multipart/encrypted");

        /// <summary>
        /// Whether this is a text or an HTML part the sender marked inline and gave a
        /// file name.
        /// </summary>
        internal Boolean                IsNamedInlineText
            => (ContentType.Is("text/plain") || ContentType.Is("text/html")) &&
               (ContentDisposition?.IsInline ?? false) && FileName is not null;

        /// <summary>
        /// Whether this is a text or an HTML part of its own, with something in it: neither a
        /// version of another one, in a multipart/alternative, nor a resource of another one, in
        /// a multipart/related.
        /// </summary>
        /// <remarks>
        /// RFC 2046 §5.1.3: the parts of a multipart/mixed "are independent", and RFC 2049 §2 (6)
        /// has a mail program "display or offer to display each of the body parts individually" -
        /// the text a mailing list puts after the message, the one after a picture.
        /// </remarks>
        internal Boolean                IsIndependentText
        {
            get
            {

                if (!ContentType.Is("text/plain") && !ContentType.Is("text/html"))
                    return false;

                for (var container = Parent; container is not null; container = container.Parent)
                    if (container.ContentType.Is("multipart/alternative") || container.ContentType.Is("multipart/related"))
                        return false;

                return RawBody.Span.IndexOfAnyExcept(" \t\r\n"u8) >= 0;

            }
        }

        /// <summary>
        /// Whether this is a text of a subtype the reader does not know - text/markdown,
        /// text/x-log - in a charset it does know, which the sender did not mark as an
        /// attachment nor give a file name but inline.
        /// </summary>
        /// <remarks>
        /// RFC 2046 §4.1.4: "Unrecognized subtypes of "text" should be treated as subtype
        /// "plain" as long as the MIME implementation knows how to handle the charset.
        /// Unrecognized subtypes which also specify an unrecognized charset should be
        /// treated as "application/octet-stream"."
        /// </remarks>
        internal Boolean                IsTextOfAnotherSubtype
            => ContentType.Is("text/*") &&
              !ContentType.Is("text/plain") && !ContentType.Is("text/html") && !ContentType.Is("text/rfc822-headers") &&
               MimeCharsets.IsKnown(ContentType.Charset) &&
              !(ContentDisposition?.IsAttachment ?? false) &&
               (FileName is null || (ContentDisposition?.IsInline ?? false));

        /// <summary>
        /// Whether this is one of the parts a report is made of besides its text - the
        /// delivery status of a bounce (RFC 3464, RFC 6533), the disposition of a read
        /// receipt (RFC 8098), the feedback of an abuse report (RFC 5965), the tracking
        /// status of RFC 3886, the header of the message reported on (RFC 6522, RFC 6533).
        /// </summary>
        internal Boolean                IsReportPart
            => ContentType.Is("message/delivery-status")                ||
               ContentType.Is("message/global-delivery-status")         ||
               ContentType.Is("message/disposition-notification")       ||
               ContentType.Is("message/global-disposition-notification") ||
               ContentType.Is("message/feedback-report")                ||
               ContentType.Is("message/tracking-status")                ||
               ContentType.Is("message/global-headers")                 ||
               ContentType.Is("text/rfc822-headers");

        /// <summary>
        /// Whether this is something to list as an attachment: what the sender marked
        /// as one, a forwarded message, and anything that is neither text to show nor
        /// a container nor PGP machinery nor an inline resource.
        /// </summary>
        public Boolean                  IsAttachment
        {
            get
            {

                // Containers, PGP machinery and the images an HTML part shows inline.
                if (ContentType.IsMultipart || IsPgpControl || IsInlineResource)
                    return false;

                // What the sender marked as an attachment, and forwarded messages.
                if (ContentDisposition?.IsAttachment ?? false)
                    return true;

                if (ContentType.Is("message/rfc822") || ContentType.Is("message/global"))
                    return true;

                // Text and HTML are to be shown - unless they come with a file name,
                // which is how a .txt or .html is attached where the sender said nothing.
                // Where the sender said inline, inline decides (RFC 2183 §2.1, §2.3: the
                // filename parameter is one of either disposition).
                if (ContentType.Is("text/plain") || ContentType.Is("text/html"))
                    return FileName is not null && !(ContentDisposition?.IsInline ?? false);

                // The report parts of a bounce or a read receipt belong to its text.
                if (IsReportPart)
                    return false;

                // Everything else - images, PDFs, calendars, archives - is one, and so is a
                // message of a subtype the reader does not know: RFC 2046 §5.2.4, "MIME
                // implementations must in general treat unrecognized subtypes of "message"
                // as being equivalent to "application/octet-stream"".
                return true;

            }
        }

        #endregion

        #region Constructor(s)

        internal MimePart(String                PartId,
                          MimeHeaders           Headers,
                          MimeContentType       ContentType,
                          ReadOnlyMemory<Byte>  Raw,
                          ReadOnlyMemory<Byte>  RawBody)
        {

            this.PartId                   = PartId;
            this.Headers                  = Headers;
            this.ContentType              = ContentType;
            this.ContentDisposition       = MimeContentDisposition.Parse(Headers.Get("Content-Disposition"));
            this.ContentTransferEncoding  = TransferEncodingOf(Headers);
            this.ContentId                = MimeMessage.ContentIdOf(Headers.Get("Content-ID"));
            this.Raw                      = Raw;
            this.RawBody                  = RawBody;

        }

        #endregion


        #region (internal static) TransferEncodingOf(Headers)

        /// <summary>
        /// The Content-Transfer-Encoding of the given header fields, lower case and
        /// without comments (RFC 2045 §6.1); "7bit" where there is none (§6.1: "This
        /// is the default value").
        /// </summary>
        internal static String TransferEncodingOf(MimeHeaders Headers)

            => Headers.Get("Content-Transfer-Encoding") is { } value &&
               MailAddressParser.StripComments(value).Trim().ToLowerInvariant() is { Length: > 0 } encoding
                   ? encoding
                   : "7bit";

        #endregion


        #region GetContent() / GetText()

        /// <summary>
        /// The body with its transfer encoding undone: the octets of the image, the
        /// PDF, the text in its charset.
        /// </summary>
        public Byte[] GetContent()
            => TransferEncodings.Decode(RawBody.Span, ContentTransferEncoding);

        /// <summary>
        /// The body as text: its transfer encoding undone, decoded in its charset -
        /// see <see cref="MimeCharsets.Decode"/> for when that is missing or wrong.
        /// </summary>
        public String GetText()
            => MimeCharsets.Decode(GetContent(), ContentType.Charset);

        #endregion

        #region Descendants()

        /// <summary>
        /// This part and every part below it, depth first, in their order - not into
        /// the parts of an embedded message, which is one thing of its own.
        /// </summary>
        public IEnumerable<MimePart> Descendants()
        {

            yield return this;

            foreach (var child in Children)
                foreach (var part in child.Descendants())
                    yield return part;

        }

        #endregion

        #region (override) ToString()

        public override String ToString()
            => $"{(PartId.Length == 0 ? "(top)" : PartId)} {ContentType}{(FileName is not null ? $" \"{FileName}\"" : "")}";

        #endregion

    }


    /// <summary>
    /// A mail as a reader sees it: parsed from its octets into header fields - the
    /// ones a mail program shows decoded - and a tree of MIME parts, with the text
    /// and the HTML to show and the attachments to list.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The parser reads octets, not text: every part keeps the octets it arrived as
    /// (<see cref="MimePart.Raw"/>), which is what a PGP/MIME signature is made
    /// over, and text is decoded only where it is text - header fields as UTF-8 when
    /// they are and Windows-1252 when they are not, bodies in their charset.
    /// </para>
    /// <para>
    /// It is lenient where mail is broken in practice - a boundary that is never
    /// closed, a header without a colon, LF where CR LF belongs, a Content-Type it
    /// cannot read - and strict where leniency would be an attack: multiparts nest
    /// at most <see cref="MaxDepth"/> deep, and a message has at most
    /// <see cref="MaxParts"/> parts; beyond either, a part is kept as it is and not
    /// looked into.
    /// </para>
    /// <para>
    /// It is the reading half of Hermod's mail model; <see cref="EMail"/> and its
    /// builders are the writing half.
    /// </para>
    /// </remarks>
    public sealed class MimeMessage
    {

        #region Data

        /// <summary>
        /// How deep multiparts and embedded messages nest at most.
        /// </summary>
        public const Int32 MaxDepth  = 32;

        /// <summary>
        /// How many parts a message has at most.
        /// </summary>
        public const Int32 MaxParts  = 2000;

        private sealed class ParseState
        {
            public Int32 Parts;
        }

        #endregion

        #region Properties

        /// <summary>
        /// The message as an entity: its header fields are the message's, and it is the
        /// top of the tree of parts.
        /// </summary>
        public MimePart                       Root          { get; }

        /// <summary>
        /// The header fields of the message.
        /// </summary>
        public MimeHeaders                    Headers
            => Root.Headers;

        /// <summary>
        /// The subject, its encoded words decoded; "" when there is none.
        /// </summary>
        public String                         Subject       { get; }

        public IReadOnlyList<MailboxAddress>  From          { get; }
        public IReadOnlyList<MailboxAddress>  Sender        { get; }
        public IReadOnlyList<MailboxAddress>  ReplyTo       { get; }
        public IReadOnlyList<MailboxAddress>  To            { get; }
        public IReadOnlyList<MailboxAddress>  Cc            { get; }
        public IReadOnlyList<MailboxAddress>  Bcc           { get; }

        /// <summary>
        /// The Date: of the message, or null when it has none that can be read.
        /// </summary>
        public DateTimeOffset?                Date          { get; }

        /// <summary>
        /// The Message-ID, without its angle brackets, or null.
        /// </summary>
        public String?                        MessageId     { get; }

        /// <summary>
        /// The In-Reply-To message ids, without their angle brackets.
        /// </summary>
        public IReadOnlyList<String>          InReplyTo     { get; }

        /// <summary>
        /// The References message ids, oldest first, without their angle brackets.
        /// </summary>
        public IReadOnlyList<String>          References    { get; }

        /// <summary>
        /// The List-Id of a mailing list message (RFC 2919), or null.
        /// </summary>
        public ListId?                        ListId        { get; }

        /// <summary>
        /// The plain text to show, or null.
        /// </summary>
        public MimePart?                      TextBody      { get; }

        /// <summary>
        /// The HTML to show, or null.
        /// </summary>
        public MimePart?                      HtmlBody      { get; }

        /// <summary>
        /// The attachments, in their order.
        /// </summary>
        public IReadOnlyList<MimePart>        Attachments   { get; }

        /// <summary>
        /// "encrypted" or "signed" for a PGP/MIME message (RFC 3156), null otherwise.
        /// </summary>
        public String?                        Pgp           { get; }

        #endregion

        #region Constructor(s)

        private MimeMessage(MimePart Root)
        {

            this.Root        = Root;

            var headers      = Root.Headers;

            this.Subject     = headers.GetText("Subject")?.Trim() ?? "";
            this.From        = MailboxAddress.ParseList(headers.Get("From"));
            this.Sender      = MailboxAddress.ParseList(headers.Get("Sender"));
            this.ReplyTo     = MailboxAddress.ParseList(headers.Get("Reply-To"));
            this.To          = MailboxAddress.ParseList(String.Join(", ", headers.GetAll("To")));
            this.Cc          = MailboxAddress.ParseList(String.Join(", ", headers.GetAll("Cc")));
            this.Bcc         = MailboxAddress.ParseList(String.Join(", ", headers.GetAll("Bcc")));
            this.Date        = MimeDate.TryParse(headers.Get("Date"), out var date) ? date : null;
            this.MessageId   = MessageIdOf(headers.Get("Message-ID"));
            this.InReplyTo   = MessageIds(headers.Get("In-Reply-To"));
            this.References  = MessageIds(headers.Get("References"));
            this.ListId      = headers.Get("List-Id") is { } listId && Mail.ListId.TryParse(listId, out var parsed) ? parsed : null;

            MimePart? text = null, html = null;
            FindBodies(Root, ref text, ref html);

            // RFC 2046 §4.1.4: a text of a subtype the reader does not know is read as
            // text/plain - the body of a message that has no text/plain. Beside one it stays
            // what it was, an attachment: the text/calendar of an invitation, say.
            text ??= Root.Descendants().FirstOrDefault(part => part.IsTextOfAnotherSubtype);

            this.TextBody    = text;
            this.HtmlBody    = html;
            // A text that is not the body - a second one of a multipart/mixed, with a file name
            // or without - is listed beside it: it is shown nowhere else.
            this.Attachments = [.. Root.Descendants().Where(part => part.IsAttachment && part != text ||
                                                                    (part.IsNamedInlineText || part.IsIndependentText) && part != text && part != html)];

            this.Pgp         = PgpOf(Root) ?? Root.Children.Select(PgpOf).FirstOrDefault(pgp => pgp is not null);

        }

        #endregion


        #region (static) Parse(Raw)

        /// <summary>
        /// Parse a mail from its octets.
        /// </summary>
        public static MimeMessage Parse(ReadOnlyMemory<Byte> Raw)
            => Parse(Raw, "", 0, new ParseState());

        private static MimeMessage Parse(ReadOnlyMemory<Byte>  Raw,
                                         String                Prefix,
                                         Int32                 Depth,
                                         ParseState            State)
        {

            // The top of a message is part "1" (or Prefix.1) when it is not a multipart,
            // and the container Prefix when it is - what IMAP calls its sections.
            var (headers, body) = SplitEntity(Raw);
            var contentType     = ContentTypeOf(headers, MimeContentType.TextPlain);

            var partId          = contentType.IsMultipart
                                      ? Prefix
                                      : Prefix.Length == 0 ? "1" : $"{Prefix}.1";

            var root            = ParseEntity(Raw, headers, body, contentType, partId, Depth, State);

            return new MimeMessage(root);

        }

        #endregion

        #region (internal static) TextOf(Raw)

        /// <summary>
        /// An entity as text: each part that is not transfer-encoded in the charset it names.
        /// </summary>
        /// <remarks>
        /// RFC 3156 §3: "Data that is ONLY to be encrypted is allowed to contain 8-bit characters" -
        /// in ISO-8859-1 as well as in UTF-8, and in both, when there are two parts.
        /// </remarks>
        /// <param name="Raw">The entity: header fields, an empty line, the body.</param>
        internal static String TextOf(Byte[] Raw)
        {

            var text      = new System.Text.StringBuilder(Raw.Length);
            var position  = 0;

            foreach (var part in Parse(Raw).Root.Descendants())
            {

                // Where the part is: what Parse gives is a piece of Raw, not a copy.
                if (part.Children.Count == 0 &&
                    part.ContentTransferEncoding is "7bit" or "8bit" or "binary" &&
                    System.Runtime.InteropServices.MemoryMarshal.TryGetArray(part.RawBody, out var body) &&
                    ReferenceEquals(body.Array, Raw) &&
                    body.Offset >= position)
                {
                    text.Append(MimeCharsets.DecodeUnknown(Raw.AsSpan(position, body.Offset - position)));
                    text.Append(MimeCharsets.Decode       (body, part.ContentType.Charset));
                    position = body.Offset + body.Count;
                }

            }

            return text.Append(MimeCharsets.DecodeUnknown(Raw.AsSpan(position))).ToString();

        }

        #endregion

        #region (internal static) HasUtf8InHeader(Raw)

        /// <summary>
        /// Whether the message has 8-bit UTF-8 in its own header: the first kind of
        /// internationalized message of RFC 6532 §3.7, "it contains 8-bit UTF-8 header values".
        /// UTF-8, not any octet above 127.
        /// </summary>
        /// <param name="Raw">The message as it is sent.</param>
        internal static Boolean HasUtf8InHeader(ReadOnlyMemory<Byte> Raw)
        {

            if (!MessageOctets.Has8Bit(Raw.Span))
                return false;

            var (headers, body) = SplitEntity(Raw);

            return headers.Any(header => header.Name.Any(c => c > 127) || header.Value.Any(c => c > 127)) &&
                   System.Text.Unicode.Utf8.IsValid(Raw.Span[..^body.Length]);

        }

        #endregion

        #region (internal static) HasUtf8InPartHeaders(Raw)

        /// <summary>
        /// Whether a part of the message has 8-bit UTF-8 in its header. RFC 6532 §3.7 has two
        /// kinds of internationalized message: "it contains 8-bit UTF-8 header values", and "it
        /// contains 8-bit UTF-8 values in the header fields of body parts" - this is the second;
        /// the header of the message itself is not looked at.
        /// </summary>
        /// <remarks>
        /// UTF-8, not any octet above 127: a file name written in ISO-8859-1 is wrong, but no
        /// UTF-8. Not into the parts of an embedded message, which is one thing of its own, and
        /// no deeper and no further than <see cref="Parse(ReadOnlyMemory{Byte})"/> reads. Nothing
        /// is decoded or copied but the header blocks.
        /// </remarks>
        /// <param name="Raw">The message as it is sent.</param>
        internal static Boolean HasUtf8InPartHeaders(ReadOnlyMemory<Byte> Raw)
        {

            if (!MessageOctets.Has8Bit(Raw.Span))
                return false;

            var (headers, body) = SplitEntity(Raw);

            return HasUtf8InPartHeaders(body, ContentTypeOf(headers, MimeContentType.TextPlain), 0, new ParseState());

        }

        private static Boolean HasUtf8InPartHeaders(ReadOnlyMemory<Byte>  Body,
                                                    MimeContentType       ContentType,
                                                    Int32                 Depth,
                                                    ParseState            State)
        {

            if (Depth >= MaxDepth || !ContentType.IsMultipart || ContentType.Boundary is not { Length: > 0 } boundary)
                return false;

            foreach (var part in SplitMultipart(Body, boundary))
            {

                if (++State.Parts >= MaxParts)
                    return false;

                // Nothing above 127 in it: nothing in its header, nor in a part of it.
                if (!MessageOctets.Has8Bit(part.Span))
                    continue;

                var (headers, body) = SplitEntity(part);

                // A line that is no field - the text of a part whose empty line is missing - is no
                // header field with UTF-8 in it.
                if ((headers.Any(header => header.Name.Any(c => c > 127) || header.Value.Any(c => c > 127)) && System.Text.Unicode.Utf8.IsValid(part.Span[..^body.Length])) ||
                    HasUtf8InPartHeaders(body, ContentTypeOf(headers, MimeContentType.TextPlain), Depth + 1, State))
                {
                    return true;
                }

            }

            return false;

        }

        #endregion

        #region (private static) ParseEntity(...)

        private static MimePart ParseEntity(ReadOnlyMemory<Byte>  Raw,
                                            MimeHeaders           Headers,
                                            ReadOnlyMemory<Byte>  Body,
                                            MimeContentType       ContentType,
                                            String                PartId,
                                            Int32                 Depth,
                                            ParseState            State)
        {

            State.Parts++;

            var part = new MimePart(PartId, Headers, ContentType, Raw, Body);

            if (Depth >= MaxDepth || State.Parts > MaxParts)
                return part;

            if (ContentType.IsMultipart && ContentType.Boundary is { Length: > 0 } boundary)
            {

                var childDefault = ContentType.SubType == "digest"
                                       ? MimeContentType.MessageRFC822
                                       : MimeContentType.TextPlain;

                var children     = new List<MimePart>();
                var index        = 0;

                foreach (var slice in SplitMultipart(Body, boundary))
                {

                    if (State.Parts >= MaxParts)
                        break;

                    var (childHeaders, childBody) = SplitEntity(slice);
                    var childType                 = ContentTypeOf(childHeaders, childDefault);
                    var childId                   = PartId.Length == 0 ? $"{++index}" : $"{PartId}.{++index}";

                    var child                     = ParseEntity(slice, childHeaders, childBody, childType, childId, Depth + 1, State);
                    child.Parent                  = part;

                    children.Add(child);

                }

                part.Children = children;

            }

            else if (ContentType.Is("message/rfc822") || ContentType.Is("message/global"))
                part.EmbeddedMessage = Parse(part.GetContent(), PartId, Depth + 1, State);

            return part;

        }

        #endregion

        #region (private static) ContentTypeOf(Headers, Default)

        /// <summary>
        /// The Content-Type of an entity, or the default where it has none - and
        /// application/octet-stream, its parameters kept, where its
        /// Content-Transfer-Encoding is none the reader knows. RFC 2045 §6.4: "Any
        /// entity with an unrecognized Content-Transfer-Encoding must be treated as if
        /// it has a Content-Type of "application/octet-stream", regardless of what the
        /// Content-Type header field actually says."
        /// </summary>
        private static MimeContentType ContentTypeOf(MimeHeaders      Headers,
                                                     MimeContentType  Default)
        {

            var contentType = MimeContentType.Parse(Headers.Get("Content-Type"), Default);

            return MimePart.TransferEncodingOf(Headers) is not ("7bit" or "8bit" or "binary" or "base64" or "quoted-printable")
                       ? new MimeContentType("application", "octet-stream", contentType.Parameters)
                       : contentType;

        }

        #endregion

        #region (private static) SplitEntity(Raw)

        /// <summary>
        /// Header block and body: they are separated by the first empty line - CR LF
        /// CR LF, or LF LF where line ends were lost on the way.
        /// </summary>
        private static (MimeHeaders Headers, ReadOnlyMemory<Byte> Body) SplitEntity(ReadOnlyMemory<Byte> Raw)
        {

            var span = Raw.Span;

            // No header fields at all: the entity starts with its empty line.
            if (span.StartsWith("\r\n"u8))
                return (MimeHeaders.Empty, Raw[2..]);

            if (span.StartsWith("\n"u8))
                return (MimeHeaders.Empty, Raw[1..]);

            var crlf  = span.IndexOf("\r\n\r\n"u8);
            var lf    = span.IndexOf("\n\n"u8);

            Int32 headerEnd, bodyStart;

            if (crlf >= 0 && (lf < 0 || crlf <= lf))
            {
                headerEnd = crlf;
                bodyStart = crlf + 4;
            }
            else if (lf >= 0)
            {
                headerEnd = lf;
                bodyStart = lf + 2;
            }
            else
            {
                headerEnd = span.Length;
                bodyStart = span.Length;
            }

            return (MimeHeaders.Parse(MimeCharsets.DecodeUnknown(span[..headerEnd])), Raw[bodyStart..]);

        }

        #endregion

        #region (private static) SplitMultipart(Body, Boundary)

        /// <summary>
        /// The parts of a multipart body (RFC 2046 §5.1.1): what lies between the
        /// delimiter lines "--boundary", up to "--boundary--". The line break before a
        /// delimiter belongs to the delimiter, not to the part. Preamble and epilogue
        /// are no parts; a multipart whose closing delimiter is missing ends at the end.
        /// </summary>
        private static List<ReadOnlyMemory<Byte>> SplitMultipart(ReadOnlyMemory<Byte> Body, String Boundary)
        {

            var parts      = new List<ReadOnlyMemory<Byte>>();
            var span       = Body.Span;
            var delimiter  = System.Text.Encoding.ASCII.GetBytes("--" + Boundary);
            var position   = 0;
            Int32? start   = null;

            while (position <= span.Length)
            {

                var lineBreak  = position < span.Length ? span[position..].IndexOf((Byte) '\n') : -1;
                var lineEnd    = lineBreak < 0 ? span.Length : position + lineBreak;
                var line       = span[position..lineEnd];

                if (line.Length > 0 && line[^1] == '\r')
                    line = line[..^1];

                if (line.StartsWith(delimiter))
                {

                    var rest     = line[delimiter.Length..];
                    var closing  = rest.StartsWith("--"u8);

                    if (closing)
                        rest = rest[2..];

                    if (IsWhiteSpace(rest))
                    {

                        if (start is { } partStart)
                        {

                            var partEnd = position;

                            if (partEnd > partStart && span[partEnd - 1] == '\n')
                                partEnd--;

                            if (partEnd > partStart && span[partEnd - 1] == '\r')
                                partEnd--;

                            parts.Add(Body[partStart..partEnd]);

                        }

                        if (closing)
                            return parts;

                        start = Math.Min(lineEnd + 1, span.Length);

                    }

                }

                if (lineBreak < 0)
                    break;

                position = lineEnd + 1;

            }

            if (start is { } lastStart && lastStart < span.Length)
                parts.Add(Body[lastStart..]);

            return parts;

        }

        private static Boolean IsWhiteSpace(ReadOnlySpan<Byte> Octets)
        {

            foreach (var octet in Octets)
                if (octet is not ((Byte) ' ' or (Byte) '\t'))
                    return false;

            return true;

        }

        #endregion

        #region (private static) FindBodies(Part, ref Text, ref Html)

        /// <summary>
        /// The text and the HTML a mail program would show: of an alternative the last
        /// one of each kind - the sender's preference - of a related its root, of a
        /// signed its content, of anything else the first that is not an attachment.
        /// An encrypted message has none: its content is the ciphertext.
        /// </summary>
        private static void FindBodies(MimePart       Part,
                                       ref MimePart?  Text,
                                       ref MimePart?  Html)
        {

            var type = Part.ContentType;

            if (type.Is("multipart/encrypted"))
                return;

            if (type.Is("multipart/alternative"))
            {

                MimePart? text = null, html = null;

                foreach (var child in Part.Children.Reverse())
                {
                    if (text is not null && html is not null)
                        break;
                    FindBodies(child, ref text, ref html);
                }

                Text ??= text;
                Html ??= html;
                return;

            }

            if (type.Is("multipart/related"))
            {

                // RFC 2387 §3.2: start = msg-id, the Content-ID of the root - read as one.
                var start = ContentIdOf(type.Parameters.GetValueOrDefault("start"));
                var root  = (start is not null ? Part.Children.FirstOrDefault(child => child.ContentId == start) : null)
                                ?? Part.Children.FirstOrDefault();

                if (root is not null)
                    FindBodies(root, ref Text, ref Html);

                return;

            }

            if (type.Is("multipart/signed"))
            {
                if (Part.Children.Count > 0)
                    FindBodies(Part.Children[0], ref Text, ref Html);
                return;
            }

            if (type.IsMultipart)
            {
                foreach (var child in Part.Children)
                {
                    if (Text is not null && Html is not null)
                        break;
                    FindBodies(child, ref Text, ref Html);
                }
                return;
            }

            if (Part.IsAttachment)
                return;

            if (type.Is("text/plain"))
                Text ??= Part;

            else if (type.Is("text/html"))
                Html ??= Part;

        }

        #endregion

        #region (private static) PgpOf(Part)

        private static String? PgpOf(MimePart Part)
        {

            var protocol = Part.ContentType.Parameters.GetValueOrDefault("protocol")?.Trim().ToLowerInvariant();

            if (Part.ContentType.Is("multipart/encrypted") && protocol == "application/pgp-encrypted")
                return "encrypted";

            if (Part.ContentType.Is("multipart/signed")    && protocol == "application/pgp-signature")
                return "signed";

            return null;

        }

        #endregion


        #region FindPart(PartId) / FindByContentId(ContentId)

        /// <summary>
        /// The part with the given id, looking into embedded messages too, or null.
        /// </summary>
        public MimePart? FindPart(String PartId)
        {

            foreach (var part in Root.Descendants())
            {

                if (part.PartId == PartId)
                    return part;

                if (part.EmbeddedMessage is { } embedded &&
                    PartId.StartsWith(part.PartId + ".", StringComparison.Ordinal) &&
                    embedded.FindPart(PartId) is { } inner)
                {
                    return inner;
                }

            }

            return null;

        }

        /// <summary>
        /// The part with the given Content-ID - what cid: refers to - or null.
        /// </summary>
        public MimePart? FindByContentId(String ContentId)
        {
            var id = ContentIdOf(ContentId) ?? ContentId;
            return Root.Descendants().FirstOrDefault(part => part.ContentId is not null && part.ContentId.Equals(id, StringComparison.Ordinal));
        }

        #endregion

        #region (private static) MessageIds(Value) / NullIfEmpty(Text)

        /// <summary>
        /// The msg-ids of a Message-ID, In-Reply-To or References value, without their
        /// angle brackets, in their order. The phrases and comments between them are
        /// none (§4.5.4, obs-references); inside the brackets the obsolete form
        /// obs-id-left = local-part, obs-id-right = domain has CFWS around its words and
        /// dots, which is no part of the id: Appendix A.6.3's
        /// "&lt;1234   @   local(blah)  .machine .example&gt;" is
        /// 1234@local.machine.example (RFC 5322 §4: "MUST be accepted and parsed").
        /// </summary>
        private static IReadOnlyList<String> MessageIds(String? Value)
        {

            if (Value is null)
                return [];

            var ids     = new List<String>();
            var inQuote = false;
            var paren   = 0;
            var start   = -1;

            for (var i = 0; i < Value.Length; i++)
            {

                var c = Value[i];

                if (inQuote)
                {
                    if (c == '\\') { i++; continue; }
                    if (c == '"')  inQuote = false;
                    continue;
                }

                if (paren > 0)
                {
                    if      (c == '\\') i++;
                    else if (c == '(')  paren++;
                    else if (c == ')')  paren--;
                    continue;
                }

                switch (c)
                {

                    case '"': inQuote = true;  break;
                    case '(': paren++;         break;
                    case '<': start = i + 1;   break;

                    case '>':
                        if (start >= 0 && MailAddressParser.NormalizeAddrSpec(Value[start..i]) is { Length: > 0 } id && !id.Contains(' '))
                            ids.Add(id);
                        start = -1;
                        break;

                }

            }

            return ids;

        }

        /// <summary>
        /// The id of a Message-ID, without its angle brackets and the comments around it
        /// (RFC 5322 §3.6.4) - or, when it is none, the text there, or null for none.
        /// </summary>
        internal static String? MessageIdOf(String? Value)
            => MessageIds(Value).FirstOrDefault() ?? NullIfEmpty(Value?.Trim());

        /// <summary>
        /// The id of a Content-ID, without its angle brackets, or null for none. RFC 2045 §7:
        /// id := "Content-ID" ":" msg-id, and RFC 5322 §3.6.4: msg-id = [CFWS] "&lt;" id-left
        /// "@" id-right "&gt;" [CFWS] - a comment before or after it is no part of it. One
        /// that is no msg-id is what is between its angle brackets, as it was read before.
        /// </summary>
        internal static String? ContentIdOf(String? Value)
            => MessageIds(Value).FirstOrDefault() ?? NullIfEmpty(Value?.Trim().Trim('<', '>').Trim());

        private static String? NullIfEmpty(String? Text)
            => String.IsNullOrEmpty(Text) ? null : Text;

        #endregion

    }

}
