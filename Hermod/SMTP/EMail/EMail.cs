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


using Org.BouncyCastle.Bcpg.OpenPgp;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Mail
{

    /// <summary>
    /// A e-mail.
    /// </summary>
    public class EMail
    {

        #region Well-known e-mail headers

        /// <summary>
        /// The sender of the e-mail - none where a mail read in has no valid From header.
        /// </summary>
        public EMailAddress?       From         { get; }

        /// <summary>
        /// The receivers of the e-mail.
        /// </summary>
        public EMailAddressList    To           { get; }

        /// <summary>
        /// Additional receivers of the e-mail.
        /// </summary>
        public EMailAddressList    Cc           { get; }

        /// <summary>
        /// Hidden receivers of the e-mail.
        /// </summary>
        public EMailAddressList    Bcc          { get; }

        /// <summary>
        /// The receivers of any reply on this e-mail.
        /// </summary>
        public EMailAddressList    ReplyTo      { get; }

        /// <summary>
        /// The subject of the e-mail.
        /// </summary>
        public String              Subject      { get; }

        /// <summary>
        /// The sending timestamp of the e-mail.
        /// </summary>
        public DateTimeOffset      Date         { get; }

        /// <summary>
        /// The unique message identification of the e-mail.
        /// </summary>
        public Message_Id?         MessageId    { get; }

        #endregion

        #region Properties

        // The header fields in the order they were read or built - every one, a field of a name
        // that is there already too: RFC 5322 §3.6 lets trace, comments, keywords and optional
        // fields occur "unlimited" times, and "header fields SHOULD NOT be reordered when a
        // message is transported or transformed". A field asked for by name is the first of it.
        private readonly List<KeyValuePair<String, String>> headers = [];

        // The header section of a parsed e-mail as it was written - every field, repeated ones
        // too, folded as they were - which the dictionary above does not keep; null when built.
        private readonly String[]? headerLines;

        /// <summary>
        /// The E-Mail header as enumeration of strings.
        /// </summary>
        public IEnumerable<KeyValuePair<String, String>>  Headers
            => headers;

        /// <summary>
        /// The e-mail body.
        /// </summary>
        public EMailBodypart                              Body      { get; }

        #endregion

        #region Constructor(s)

        #region (private)  EMail(MailHeaders, Body)

        /// <param name="MailHeaders">The header fields.</param>
        /// <param name="Body">The e-mail body.</param>
        /// <param name="ParseHeaders">Whether From, To, Subject... are to be read from them - not when a builder wrote them, and has them.</param>
        private EMail(IEnumerable<KeyValuePair<String, String>> MailHeaders,
                      EMailBodypart                             Body,
                      Boolean                                   ParseHeaders   = true)
        {

            this.Body     = Body;
            this.To       = EMailAddressList.Empty;
            this.Cc       = EMailAddressList.Empty;
            this.Bcc      = EMailAddressList.Empty;
            this.ReplyTo  = EMailAddressList.Empty;
            this.Subject  = "";

            foreach (var kvp in MailHeaders)
            {

                headers.Add(kvp);

                if (!ParseHeaders)
                    continue;

                // A field name is US-ASCII and the same name in any case (RFC 5234 §2.3, RFC 5322
                // §3.6.8) - lowered invariantly, as "MESSAGE-ID" is "message-id" under tr-TR too.
                switch (kvp.Key.ToLowerInvariant())
                {

                    case "from":       this.From       = Mailboxes(kvp.Value).FirstOrDefault() ?? EMailAddress.Parse(kvp.Value); break;
                    case "to":         this.To         = EMailAddressList.Create(Mailboxes(kvp.Value)); break;
                    case "cc":         this.Cc         = EMailAddressList.Create(Mailboxes(kvp.Value)); break;
                    case "bcc":        this.Bcc        = EMailAddressList.Create(Mailboxes(kvp.Value)); break;
                    // The field is "Reply-To" (RFC 5322 §3.6.2); "replyto" matched nothing.
                    case "reply-to":   this.ReplyTo    = EMailAddressList.Create(Mailboxes(kvp.Value)); break;
                    case "subject":    this.Subject    = EncodedWords.Decode(kvp.Value); break;
                    case "date":       this.Date       = ParseDate(kvp.Value) ?? default; break;
                    case "message-id": this.MessageId  = Message_Id.TryParse(kvp.Value.Trim()); break;

                }

            }

        }

        /// <summary>
        /// The mailboxes of an address header - display names decoded, a name with a
        /// comma in quotes one name - as the MIME reader reads them.
        /// </summary>
        private static IEnumerable<EMailAddress> Mailboxes(String HeaderValue)

            => MailboxAddress.ParseList(HeaderValue).
                              Select(mailbox => SimpleEMailAddress.TryParse(mailbox.Address) is SimpleEMailAddress address
                                                    ? new EMailAddress(address, mailbox.Name)
                                                    : null).
                              Where (address => address is not null).
                              Cast<EMailAddress>().
                              ToArray();

        /// <summary>
        /// A date as RFC 5322 §3.3 has it - "Fri, 16 Oct 2026 09:30:00 +0200" - or as
        /// anything else .NET reads; none, when it is neither.
        /// </summary>
        /// <remarks>
        /// The obsolete forms of §4.3 - "EST", "UT", comments and white space inside
        /// the time - "MUST be accepted and parsed by a conformant receiver" (§4); the
        /// MIME reader's <see cref="MimeDate"/> reads them, and reads them here too.
        /// </remarks>
        private static DateTimeOffset? ParseDate(String Text)
        {

            if (MimeDate.TryParse(Text, out var mimeDate))
                return mimeDate;

            // A comment after the zone - "(CEST)" - goes, and "+0200" becomes the "+02:00" .NET reads.
            var text = System.Text.RegularExpressions.Regex.Replace(Text, @"\s*\([^)]*\)\s*$", "").Trim();
                text = System.Text.RegularExpressions.Regex.Replace(text, @"([+-])(\d\d)(\d\d)$", "$1$2:$3");

            if (DateTimeOffset.TryParseExact(text,
                                             [ "ddd, d MMM yyyy HH:mm:ss zzz", "d MMM yyyy HH:mm:ss zzz", "ddd, d MMM yyyy HH:mm zzz" ],
                                             System.Globalization.CultureInfo.InvariantCulture,
                                             System.Globalization.DateTimeStyles.AllowWhiteSpaces,
                                             out var date) ||
                DateTimeOffset.TryParse(text, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AllowWhiteSpaces, out date))
            {
                return date;
            }

            return null;

        }

        #endregion

        #region (private)  EMail(MailText)

        /// <summary>
        /// Parse an e-mail from the given enumeration of strings.
        /// </summary>
        /// <param name="MailText">An enumeration of strings.</param>
        private EMail(IEnumerable<String> MailText)

            : this(MailText.TakeWhile(line => line.IsNotNullOrEmpty()).ToArray(),
                   MailText)

        { }

        /// <param name="HeaderLines">The lines of the header section, as they were written.</param>
        /// <param name="MailText">An enumeration of strings.</param>
        private EMail(String[]             HeaderLines,
                      IEnumerable<String>  MailText)

            : this(Unfold(HeaderLines),
                   new EMailBodypart(MailText))

        {

            this.headerLines  = HeaderLines;

        }

        #endregion

        #region (private static) Unfold(HeaderLines)

        /// <summary>
        /// The header fields of the given lines of a header section, each unfolded as RFC 5322
        /// §2.2.3 has it: "Unfolding is accomplished by simply removing any CRLF that is
        /// immediately followed by WSP" - the WSP stays, or "Read" and " receipt" become
        /// "Readreceipt". A field may be folded onto any number of lines, so each line is
        /// appended once: the time grows with the length of the field, not with its square.
        /// </summary>
        /// <param name="HeaderLines">The lines of a header section, without their CRLF.</param>
        private static IEnumerable<KeyValuePair<String, String>> Unfold(IEnumerable<String> HeaderLines)
        {

            var field = new System.Text.StringBuilder();

            foreach (var line in HeaderLines)
            {

                if (field.Length > 0 && line.Length > 0 && (line[0] == ' ' || line[0] == '\t'))
                    field.Append(line);

                else
                {

                    if (NameAndValue(field) is { } previous)
                        yield return previous;

                    field.Clear().Append(line);

                }

            }

            if (NameAndValue(field) is { } last)
                yield return last;

        }

        /// <summary>
        /// The name and the value of an unfolded field - "name: value" - or null when it has no colon.
        /// </summary>
        private static KeyValuePair<String, String>? NameAndValue(System.Text.StringBuilder Field)
        {

            var text   = Field.ToString();
            var colon  = text.IndexOf(':');

            return colon >= 0
                       ? new KeyValuePair<String, String>(text[..colon].Trim(), text[(colon + 1)..].Trim())
                       : null;

        }

        #endregion

        #region (internal) EMail(MailBuilder)

        /// <summary>
        /// Create a new e-mail based on the given e-mail builder.
        /// </summary>
        /// <param name="MailBuilder">An e-mail builder.</param>
        internal EMail(AbstractEMail.Builder MailBuilder)

            : this(MailBuilder.
                       EncodeBodyparts().
                       // Copy only everything which is not related to the e-mail body!
                       MailHeaders.Where(header => !header.Key.StartsWith("content", StringComparison.OrdinalIgnoreCase)).
                       Concat(MailBuilder.Body?.MailHeaders ?? []),
                   //ToDo: Do a real deep-copy here!
                   MailBuilder.Body ?? throw new ArgumentException("The e-mail body must not be null!", nameof(MailBuilder)),
                   ParseHeaders: false)

        {

            if (MailBuilder.From is null)
#pragma warning disable CA2208 // Instantiate argument exceptions correctly
                throw new ArgumentNullException(nameof(MailBuilder.From), "The 'From' e-mail address must not be null!");
#pragma warning restore CA2208 // Instantiate argument exceptions correctly

            //ToDo: Work-around for PGP/GPG!
            this.From       = MailBuilder.From;
            this.To         = MailBuilder.To;
            this.Cc         = MailBuilder.Cc;
            this.Bcc        = MailBuilder.Bcc;
            this.ReplyTo    = MailBuilder.ReplyTo;
            this.Subject    = MailBuilder.Subject ?? "";
            this.Date       = MailBuilder.Date    ?? Timestamp.Now;
            this.MessageId  = MailBuilder.MessageId;

        }

        #endregion

        #endregion


        #region (static) Parse(MailText)

        /// <summary>
        /// Parse an e-mail from the given enumeration of strings.
        /// </summary>
        /// <param name="MailText">An enumeration of strings.</param>
        public static EMail Parse(IEnumerable<String> MailText)

            => new (MailText);

        #endregion


        #region GetEMailHeader(Key)

        /// <summary>
        /// Get the e-mail header value for the given key.
        /// </summary>
        /// <param name="Key">An e-mail header key.</param>
        /// <remarks>
        /// A field name is US-ASCII and the same name in any case (RFC 5234 §2.3), under every
        /// culture - "DISPOSITION-NOTIFICATION-TO" is "Disposition-Notification-To" under the
        /// Turkish culture as well, where the lower case of "I" is "ı".
        /// </remarks>
        public String GetEMailHeader(String Key)
        {

            var Property = headers.
                               Where(kvp => kvp.Key.Equals(Key, StringComparison.OrdinalIgnoreCase)).
                               FirstOrDefault();

            if (Property.Key.IsNotNullOrEmpty())
                return Property.Value;

            return String.Empty;

        }

        #endregion


        #region OpenPGP (RFC 3156)

        /// <summary>
        /// Whether this e-mail is an OpenPGP/MIME signed message (multipart/signed).
        /// Reflects the MIME structure only — call <see cref="VerifyPgpSignature(PgpPublicKeyRing)"/>
        /// to check whether the signature is actually valid.
        /// </summary>
        public Boolean IsPgpSigned
            => Body?.IsPgpSigned == true;

        /// <summary>
        /// Whether this e-mail is an OpenPGP/MIME encrypted message (multipart/encrypted).
        /// </summary>
        public Boolean IsPgpEncrypted
            => Body?.IsPgpEncrypted == true;


        #region VerifyPgpSignature(SenderPublicKey/s)

        /// <summary>
        /// Verify the OpenPGP/MIME signature of this (multipart/signed) e-mail against the given
        /// sender public key.
        /// </summary>
        /// <param name="SenderPublicKey">The purported sender's public key ring.</param>
        public PgpSignatureVerification VerifyPgpSignature(PgpPublicKeyRing SenderPublicKey)
            => VerifyPgpSignature(new PgpPublicKeyRingBundle(SenderPublicKey.GetEncoded()));

        /// <summary>
        /// Verify the OpenPGP/MIME signature of this (multipart/signed) e-mail against the given
        /// bundle of candidate sender public keys.
        /// </summary>
        /// <param name="SenderPublicKeys">Candidate sender public keys.</param>
        public PgpSignatureVerification VerifyPgpSignature(PgpPublicKeyRingBundle SenderPublicKeys)
        {

            if (Body is null || !Body.IsPgpSigned)
                return PgpSignatureVerification.NoSignature;

            var parts = Body.NestedBodyparts.ToList();

            if (parts.Count < 2)
                return PgpSignatureVerification.NoSignature;

            // "The multipart/signed body MUST consist of exactly two parts" (RFC 3156 §5, RFC 1847
            // §2.1): a third one is covered by no signature, and must not ride along as signed.
            if (parts.Count > 2)
                return new PgpSignatureVerification(PgpVerificationStatus.Invalid);

            var signedPart     = parts[0];
            var signaturePart  = parts[1];

            // The signature covers the first MIME part exactly as it appeared on the wire (RFC 1847 /
            // RFC 3156). Prefer the preserved raw bytes: joining the verbatim lines with CRLF (and no
            // trailing CRLF — the CRLF before the boundary belongs to the boundary) reproduces the
            // signed octets byte-for-byte, regardless of header order/whitespace, which a re-serialization
            // might not. Fall back to reconstruction only for a part that was built rather than parsed.
            var signedData = (signedPart.RawContent is not null
                                  ? String.Join("\r\n", signedPart.RawContent)
                                  : signedPart.ToText().
                                        Select(line => line.TrimEnd()).
                                        Aggregate((a, b) => a + "\r\n" + b)
                             ).ToUTF8Bytes();

            var armoredSignature = String.Join("\r\n", signaturePart.MailBody);

            using var signatureStream = new MemoryStream(armoredSignature.ToUTF8Bytes());

            return OpenPGP.VerifyDetachedSignature(signedData, signatureStream, SenderPublicKeys);

        }

        #endregion

        #region DecryptPgp(RecipientKey/s, Passphrase)

        /// <summary>
        /// Decrypt this (multipart/encrypted) e-mail with the given recipient secret key and return
        /// the recovered inner MIME body part.
        /// </summary>
        /// <param name="RecipientKey">The recipient's secret key ring.</param>
        /// <param name="Passphrase">The passphrase protecting the secret key.</param>
        public EMailBodypart DecryptPgp(PgpSecretKeyRing RecipientKey, String Passphrase)
            => DecryptPgp(new PgpSecretKeyRingBundle(RecipientKey.GetEncoded()), Passphrase);

        /// <summary>
        /// Decrypt this (multipart/encrypted) e-mail with whichever of the given recipient secret keys
        /// the message was encrypted to, and return the recovered inner MIME body part.
        /// </summary>
        /// <param name="RecipientKeys">The recipient's secret key ring bundle.</param>
        /// <param name="Passphrase">The passphrase protecting the matching secret key.</param>
        public EMailBodypart DecryptPgp(PgpSecretKeyRingBundle RecipientKeys, String Passphrase)
        {

            using var input      = new MemoryStream(ExtractPgpCiphertext().ToUTF8Bytes());
            var       plaintext  = OpenPGP.Decrypt(input, RecipientKeys, Passphrase);

            // The decrypted payload is itself a MIME body part — parse it back.
            return new EMailBodypart(plaintext.ToUTF8String().Split(["\r\n"], StringSplitOptions.None));

        }

        #endregion

        #region DecryptAndVerifyPgp(RecipientKey/s, Passphrase, SenderPublicKey/s)

        /// <summary>
        /// Decrypt this (multipart/encrypted) e-mail with the given recipient secret key AND verify the
        /// embedded signature over the plaintext against the given sender public key. Since Hermod always
        /// signs when encrypting, this recovers both the content and its authenticity in one step.
        /// </summary>
        /// <param name="RecipientKey">The recipient's secret key ring.</param>
        /// <param name="Passphrase">The passphrase protecting the secret key.</param>
        /// <param name="SenderPublicKey">The purported sender's public key ring.</param>
        public PgpDecryptionResult DecryptAndVerifyPgp(PgpSecretKeyRing  RecipientKey,
                                                       String            Passphrase,
                                                       PgpPublicKeyRing  SenderPublicKey)

            => DecryptAndVerifyPgp(new PgpSecretKeyRingBundle(RecipientKey.   GetEncoded()),
                                   Passphrase,
                                   new PgpPublicKeyRingBundle(SenderPublicKey.GetEncoded()));

        /// <summary>
        /// Decrypt this (multipart/encrypted) e-mail with whichever recipient secret key it was encrypted
        /// to, AND verify the embedded signature over the plaintext against the given candidate sender keys.
        /// </summary>
        /// <param name="RecipientKeys">The recipient's secret key ring bundle.</param>
        /// <param name="Passphrase">The passphrase protecting the matching secret key.</param>
        /// <param name="SenderPublicKeys">Candidate sender public keys.</param>
        public PgpDecryptionResult DecryptAndVerifyPgp(PgpSecretKeyRingBundle  RecipientKeys,
                                                       String                  Passphrase,
                                                       PgpPublicKeyRingBundle  SenderPublicKeys)
        {

            using var input               = new MemoryStream(ExtractPgpCiphertext().ToUTF8Bytes());
            var (plaintext, signature)    = OpenPGP.DecryptAndVerify(input, RecipientKeys, Passphrase, SenderPublicKeys);

            return new PgpDecryptionResult(
                       new EMailBodypart(plaintext.ToUTF8String().Split(["\r\n"], StringSplitOptions.None)),
                       signature
                   );

        }

        #endregion

        #region (private) ExtractPgpCiphertext()

        /// <summary>
        /// Return the armored OpenPGP message from this (multipart/encrypted) e-mail.
        /// </summary>
        private String ExtractPgpCiphertext()
        {

            if (Body is null || !Body.IsPgpEncrypted)
                throw new InvalidOperationException("This e-mail is not an OpenPGP/MIME encrypted message!");

            // The ciphertext lives in the application/octet-stream part (RFC 3156 §4).
            var ciphertextPart = Body.NestedBodyparts.
                                     FirstOrDefault(part => part.MailBody.Any(line => line.Contains("BEGIN PGP MESSAGE")))
                                 ?? throw new InvalidOperationException("No OpenPGP message part found in the encrypted e-mail!");

            return String.Join("\r\n", ciphertextPart.MailBody);

        }

        #endregion

        #endregion

        #region Importance (RFC 2156)

        /// <summary>
        /// The importance of this e-mail, read from its headers with the precedence
        /// Importance → X-Priority → X-MSMail-Priority. Defaults to <see cref="MailImportance.Normal"/>.
        /// </summary>
        public MailImportance Importance
        {
            get
            {

                var importance = GetEMailHeader("Importance");
                if (importance.IsNotNullOrEmpty())
                {
                    if (importance.Trim().Equals("high", StringComparison.OrdinalIgnoreCase)) return MailImportance.High;
                    if (importance.Trim().Equals("low",  StringComparison.OrdinalIgnoreCase)) return MailImportance.Low;
                    return MailImportance.Normal;
                }

                // X-Priority: "1 (Highest)" … "5 (Lowest)" — the leading digit is what matters.
                var xPriority = GetEMailHeader("X-Priority").TrimStart();
                if (xPriority.Length > 0 && Char.IsDigit(xPriority[0]))
                {
                    if (xPriority[0] is '1' or '2') return MailImportance.High;
                    if (xPriority[0] is '4' or '5') return MailImportance.Low;
                    return MailImportance.Normal;
                }

                var msPriority = GetEMailHeader("X-MSMail-Priority");
                if (msPriority.IsNotNullOrEmpty())
                {
                    if (msPriority.Trim().Equals("high", StringComparison.OrdinalIgnoreCase)) return MailImportance.High;
                    if (msPriority.Trim().Equals("low",  StringComparison.OrdinalIgnoreCase)) return MailImportance.Low;
                }

                return MailImportance.Normal;

            }
        }

        #endregion

        #region Message Disposition Notifications (read receipts, RFC 8098)

        /// <summary>
        /// The address that requested a read receipt via the "Disposition-Notification-To" header,
        /// or null if none was requested.
        /// </summary>
        public String? DispositionNotificationTo
        {
            get
            {
                var value = GetEMailHeader("Disposition-Notification-To");
                return value.IsNotNullOrEmpty() ? value : null;
            }
        }

        /// <summary>
        /// Whether this e-mail requested a read receipt (RFC 8098).
        /// </summary>
        public Boolean IsReadReceiptRequested
            => DispositionNotificationTo is not null;

        /// <summary>
        /// Create a Message Disposition Notification (read receipt, RFC 8098) for this e-mail, addressed
        /// to its "Disposition-Notification-To" header. Returns null if no read receipt was requested,
        /// and for an e-mail that is itself an MDN.
        /// A mail client calls this when the user displays (or otherwise disposes of) the message and
        /// then sends the result like any other e-mail.
        /// </summary>
        /// <param name="ReportingAgent">The recipient generating the receipt (becomes the MDN's From).</param>
        /// <param name="Disposition">What happened to the message; defaults to manual-action/MDN-sent-manually; displayed.</param>
        /// <param name="ReportingUAProduct">The product name for the Reporting-UA field.</param>
        /// <param name="IncludeOriginalHeaders">Whether to append the original message headers.</param>
        /// <param name="OriginalRecipient">The original recipient as known some other way than from the message's Original-Recipient header field - address-type ";" address, e.g. the xtext-decoded ORCPT of RFC 3461: "rfc822;alias@example.org".</param>
        public EMail? CreateReadReceipt(EMailAddress         ReportingAgent,
                                        MessageDisposition?  Disposition             = null,
                                        String?              ReportingUAProduct      = null,
                                        Boolean              IncludeOriginalHeaders  = true,
                                        String?              OriginalRecipient       = null)
        {

            var notifyTo = DispositionNotificationTo;
            if (notifyTo is null)
                return null;

            // RFC 8098 §2.1: "An MDN MUST NOT itself have a Disposition-Notification-To header
            // field. An MDN MUST NOT be generated in response to an MDN." - the first binds its
            // sender, the second binds us: an MDN that asks for one anyway is not answered, or
            // two agents that answer automatically send MDNs to each other for ever.
            var contentType = MimeContentType.Parse(GetEMailHeader("Content-Type"), MimeContentType.TextPlain);
            if (contentType.Is("multipart/report") &&
                String.Equals(contentType.Parameters.GetValueOrDefault("report-type")?.Trim(), "disposition-notification", StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            // RFC 8098 §3.2.6.1: manual-action - "Unless prescribed otherwise in a particular mail
            // environment, in order to preserve the user's privacy, this MUST be the default for
            // MUAs", and MDN-sent-manually alike. A delivery agent says otherwise, explicitly.
            var disposition     = Disposition ?? MessageDisposition.DisplayedManually;
            var reporter        = ReportingAgent.Address.ToString();
            // The domain of the Message-ID and of the Reporting-UA: what follows the local-part
            // of the reporter, which in quotes may hold an "@" of its own (RFC 5321 §4.1.2) - not
            // what follows its first "@", which for "a@b"@example.org made the Message-ID
            // <mdn.…@b"@example.org>, no msg-id (RFC 5322 §3.6.4: msg-id = [CFWS] "<" id-left
            // "@" id-right ">" [CFWS]).
            var reporterDomain  = ReportingAgent.Address.Domain.IsNotNullOrEmpty() ? ReportingAgent.Address.Domain : "localhost";
            var product         = ReportingUAProduct.IsNotNullOrEmpty() ? ReportingUAProduct! : "Hermod";
            var boundary        = "=_mdn_" + UUIDv7.Generate().ToString("N");

            // The Subject is the decoded text of the message's, and an encoded word may hold any
            // text - a CR LF, which written as it is would end the field and begin one the sender
            // chose (RFC 5322 §2.2: "A field body MUST NOT include CR and LF except when used in
            // "folding" and "unfolding""). A line break in it is a space here, and the text goes
            // back into encoded words where it is not ASCII (RFC 2047 §5 (1)): the header of the
            // receipt is US-ASCII, as RFC 5322 §2.2 has a field body.
            var subject         = MimeEncoding.UnstructuredHeader("Subject",
                                                                  ("Read receipt: " + System.Text.RegularExpressions.Regex.Replace(Subject, @"[ \t]*[\r\n\0]+[ \t]*", " ")).Trim());

            // RFC 8098 §3: "The MDN MUST be addressed (in both the message header field and the
            // transport envelope) to the address(es) from the Disposition-Notification-To header
            // field" - written on the lines the request was folded onto. Unfolded it is one line,
            // which a display name folded onto 30 lines makes one of 1500 characters, where RFC
            // 5322 §2.1.1 has "Each line of characters MUST be no more than 998 characters". A
            // CR, LF or NUL left inside a line is a space.
            var requestLines    = FieldLines("Disposition-Notification-To");
            var to              = requestLines.Length > 0
                                      ? requestLines.Select((line, index) => index == 0 ? "To:" + line[(line.IndexOf(':') + 1)..] : line).
                                                     Select(line => System.Text.RegularExpressions.Regex.Replace(line, "[\r\n\0]", " "))
                                      : [ $"To: {notifyTo}" ];

            var lines = new List<String>
            {
                $"From: {ReportingAgent}",
                subject,
                // RFC 5322 §3.3: zone = (FWS ( "+" / "-" ) 4DIGIT) / obs-zone - not the "GMT" of
                // the RFC 1123 pattern, an obs-zone (§4.3), which §4 says "MUST NOT be generated".
                $"Date: {MimeEncoding.Date(Timestamp.Now)}",
                $"Message-ID: <mdn.{UUIDv7.Generate():N}@{reporterDomain}>",
                "MIME-Version: 1.0",
                "Auto-Submitted: auto-replied",   // RFC 3834 — this is an automatic reply; do not reply to it
                "Content-Type: multipart/report; report-type=disposition-notification;",
                $"    boundary=\"{boundary}\"",
                "",

                // Part 1 — human-readable
                "--" + boundary,
                "Content-Type: text/plain; charset=utf-8",
                "",
                $"This is a return receipt for the mail you sent to {reporter}.",
                $"It was {disposition.Type.ToString().ToLowerInvariant()}.",
                "",

                // Part 2 — machine-readable disposition-notification (RFC 8098 §3.1.2)
                "--" + boundary,
                "Content-Type: message/disposition-notification",
                "",
                $"Reporting-UA: {reporterDomain}; {product}"
            };

            // RFC 8098 §3.2.3: "If there is an Original-Recipient header field in the message, or
            // if information about the original recipient is reliably available some other way,
            // then the Original-Recipient field MUST be included. Otherwise, the
            // Original-Recipient field MUST NOT be included." Of several such header fields the
            // first - the one the delivering server wrote at the top (§2.3).
            var originalRecipient = (OriginalRecipient ?? GetEMailHeader("Original-Recipient")).
                                        Replace("\r", " ").Replace("\n", " ").Trim();

            if (originalRecipient.Length > 0)
                lines.Add($"Original-Recipient: {originalRecipient}");

            lines.Add($"Final-Recipient: rfc822; {reporter}");

            var originalMessageId = GetEMailHeader("Message-ID");
            if (originalMessageId.IsNotNullOrEmpty())
                lines.Add($"Original-Message-ID: {originalMessageId}");

            lines.Add($"Disposition: {disposition}");
            lines.Add("");

            lines.InsertRange(1, to);

            // Part 3 — original headers (optional). RFC 6522 §4: "The text/rfc822-headers body part
            // SHOULD contain all the mail header fields from the message that caused the report" -
            // the header section as it was written, every Received field and each folded field
            // with its white space; the parsed fields keep only the first of a name. A built
            // e-mail has no such section, and returns what it writes.
            if (IncludeOriginalHeaders)
            {
                lines.Add("--" + boundary);
                lines.Add("Content-Type: text/rfc822-headers");
                lines.Add("");
                lines.AddRange(headerLines ?? ToText().TakeWhile(line => line.IsNotNullOrEmpty()));
                lines.Add("");
            }

            lines.Add("--" + boundary + "--");

            return Parse(lines);

        }

        #endregion


        /// <summary>
        /// Return a string representation of this e-mail.
        /// </summary>
        /// <param name="IncludeBcc">Whether a Bcc: header is written: for the copy the sender keeps, not for what is sent - the blind copies are recipients of the envelope.</param>
        public IEnumerable<String> ToText(Boolean IncludeBcc = true)

            => (headerLines is not null
                    ? WrittenLines(headerLines, IncludeBcc)
                    : headers.Where (kvp => IncludeBcc || !IsBcc(kvp.Key)).
                              Select(kvp => kvp.Key + ": " + kvp.Value)).
                   Concat([ "" ]).
                   Concat(Body.ToText(false));

        /// <summary>
        /// The header section of a parsed e-mail as it was written: every field, in its order,
        /// on the lines it was folded onto - without the lines of a Bcc field, where it is not
        /// to be written. Unfolding (RFC 5322 §2.2.3) is for reading the fields; written back
        /// unfolded, a field read on short lines would be one line of any length, where §2.1.1
        /// has "Each line of characters MUST be no more than 998 characters".
        /// </summary>
        private static IEnumerable<String> WrittenLines(IEnumerable<String> HeaderLines, Boolean IncludeBcc)
        {

            var inBcc = false;

            foreach (var line in HeaderLines)
            {

                // A line that begins with white space continues the field before it.
                if (line.Length == 0 || line[0] is not (' ' or '\t'))
                    inBcc = !IncludeBcc && line.IndexOf(':') is var colon and > 0 && IsBcc(line[..colon].Trim());

                if (!inBcc)
                    yield return line;

            }

        }

        private static Boolean IsBcc(String Name)
            => Name.Equals("Bcc", StringComparison.OrdinalIgnoreCase);

        /// <summary>
        /// The lines of the first field of the given name, as it was written - for a parsed
        /// e-mail the lines it was folded onto, for a built one its value split at its folds.
        /// None when there is no such field.
        /// </summary>
        private String[] FieldLines(String Name)
        {

            if (headerLines is null)
                return headers.Where (kvp => kvp.Key.Equals(Name, StringComparison.OrdinalIgnoreCase)).
                               Select(kvp => (kvp.Key + ": " + kvp.Value).Split("\r\n")).
                               FirstOrDefault() ?? [];

            var start = Array.FindIndex(headerLines, line => line.Length > 0 &&
                                                             line[0] is not (' ' or '\t') &&
                                                             line.IndexOf(':') is var colon and > 0 &&
                                                             line[..colon].Trim().Equals(Name, StringComparison.OrdinalIgnoreCase));

            if (start < 0)
                return [];

            var end = start + 1;

            while (end < headerLines.Length && headerLines[end].Length > 0 && headerLines[end][0] is ' ' or '\t')
                end++;

            return headerLines[start..end];

        }


        public override String ToString()

            => String.Join(Environment.NewLine, ToText());

    }

}
