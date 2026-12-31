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
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using System.Text;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// Builds a DMARC forensic (failure) report as an Abuse Reporting Format message
    /// (RFC 6591 / RFC 5965) — a multipart/report with a machine-readable
    /// message/feedback-report part and the reported message's headers. Only the headers of
    /// the offending message are included (text/rfc822-headers), not the body, to limit the
    /// exposure of private content (RFC 7489 §7.3). The report is 7-bit data in lines of 998
    /// octets at most, whatever the offending message is: every server takes it.
    /// </summary>
    public static class ArfReport
    {

        /// <summary>
        /// The most characters of a word - what is between two spaces - in a value of the feedback
        /// part: with each of them a quoted-pair, a word still fits into a line of 998 octets.
        /// </summary>
        private const Int32 MaxWordLength = 450;

        /// <summary>
        /// The report on a message whose header fields are given as text.
        /// </summary>
        public static String Build(DmarcEvaluation      eval,
                                   System.Net.IPAddress sourceIp,
                                   String          reportedHeaders,
                                   String          envelopeFrom,
                                   String          fromDisplayAddress,
                                   String          toAddress,
                                   String          reportingDomain,
                                   String          authenticationResults,
                                   String          authFailure = "dmarc")

            => Build(eval, sourceIp, Encoding.UTF8.GetBytes(reportedHeaders), envelopeFrom, fromDisplayAddress,
                     toAddress, reportingDomain, authenticationResults, authFailure);

        /// <summary>
        /// The report on a message whose header fields are given as the octets that arrived - in
        /// UTF-8, or in whatever charset they are.
        /// </summary>
        /// <param name="authFailure">The Auth-Failure type (RFC 7489 §7.3.1, RFC 6591 §3.3) - what fo= asked for
        /// (RFC 7489 §6.3): "dmarc" for a DMARC failure report, "signature" for a DKIM one, "spf" for an SPF one. A DKIM
        /// failure report says how its signature failed, where the signature knows: "bodyhash", "revoked" or "signature".</param>
        public static String Build(DmarcEvaluation      eval,
                                   System.Net.IPAddress sourceIp,
                                   Byte[]          reportedHeaders,
                                   String          envelopeFrom,
                                   String          fromDisplayAddress,
                                   String          toAddress,
                                   String          reportingDomain,
                                   String          authenticationResults,
                                   String          authFailure = "dmarc")
        {

            var boundary  = "arf-" + UUIDv7.Generate().ToString("N");
            var messageId = $"<{UUIDv7.Generate():N}@{reportingDomain}>";
            var date      = DateTimeOffset.UtcNow.ToString("ddd, dd MMM yyyy HH:mm:ss +0000",
                                                           System.Globalization.CultureInfo.InvariantCulture);
            var kind      = authFailure switch {
                                "signature" => "DKIM",
                                "spf"       => "SPF",
                                _           => "DMARC"
                            };
            var reported  = SevenBit(Idna.ToAscii(eval.HeaderFromDomain));

            var sb = new StringBuilder();

            // Outer message headers
            sb.Append("From: ").Append(fromDisplayAddress).Append("\r\n");
            sb.Append("To: ").Append(toAddress).Append("\r\n");
            sb.Append(HeaderField.Of("Subject", $"{kind} failure report for {reported}"));
            sb.Append("Date: ").Append(date).Append("\r\n");
            sb.Append("Message-ID: ").Append(messageId).Append("\r\n");
            // RFC 3834 §5.2: auto-generated "MUST NOT be used on a message issued in direct
            // response to another message"; auto-replied "SHOULD be used on messages sent in
            // direct response to another message by an automatic process". A failure report is
            // about one message, sent as it arrives (RFC 7489 §7.3) - unlike the aggregate report.
            sb.Append("Auto-Submitted: auto-replied\r\n");
            sb.Append("MIME-Version: 1.0\r\n");
            sb.Append("Content-Type: multipart/report; report-type=feedback-report;\r\n");
            sb.Append("\tboundary=\"").Append(boundary).Append("\"\r\n");
            sb.Append("\r\n");

            // Part 1: human-readable
            sb.Append("--").Append(boundary).Append("\r\n");
            sb.Append("Content-Type: text/plain; charset=utf-8\r\n\r\n");
            sb.Append("This is a ").Append(kind).Append(" failure report for a message received from ")
              .Append(sourceIp).Append("\r\n")
              .Append("claiming to be from the domain ").Append(reported).Append(".\r\n\r\n");

            // Part 2: machine-readable feedback report (RFC 6591 §3.2). RFC 5965 §7.1: ""7bit"
            // encoding is sufficient and MUST be used" - a domain in its A-labels, and whatever else
            // is not US-ASCII as "\x{HEXPOINT}".
            sb.Append("--").Append(boundary).Append("\r\n");
            sb.Append("Content-Type: message/feedback-report\r\n\r\n");
            sb.Append("Feedback-Type: auth-failure\r\n");
            sb.Append("User-Agent: AchimSMTP-DMARC/1.0\r\n");
            sb.Append("Version: 1\r\n");
            // RFC 5965 §3.5: original-mail-from = "Original-Mail-From:" [CFWS] reverse-path [CFWS]
            // CRLF - RFC 5321 §4.1.2: Reverse-path = Path / "<>", the mailbox in angle brackets.
            sb.Append(HeaderField.Of("Original-Mail-From", SevenBit(ReversePath(AsciiMailbox(envelopeFrom)))));
            sb.Append("Arrival-Date: ").Append(date).Append("\r\n");
            // RFC 5965 §3.5: source-ip = "Source-IP:" [CFWS] ( IPv4-address-literal /
            // IPv6-address-literal ) [CFWS] CRLF - RFC 5321 §4.1.3: "IPv6:" before an IPv6 one.
            sb.Append("Source-IP: ").Append(AddressLiteral(sourceIp)).Append("\r\n");
            sb.Append(HeaderField.Of("Reported-Domain", reported));
            // RFC 6591 §3.3 tells the ways a DKIM signature fails apart: "bodyhash", "revoked",
            // and "signature" for one that "did not successfully verify against the header hash
            // and public key" - the way the signature this report is about failed.
            sb.Append("Auth-Failure: ").
               Append(authFailure == "signature" ? FailedSignature(eval)?.AuthFailure ?? authFailure : authFailure).
               Append("\r\n");

            switch (authFailure)
            {

                // RFC 6591 §3.2.3: "Required for DKIM Reports" - DKIM-Domain, DKIM-Identity and
                // DKIM-Selector of "the signature that failed verification".
                case "signature":
                    if (FailedSignature(eval) is { } failed)
                        AppendDkimFields(sb, failed);
                    break;

                // RFC 6591 §3.2.6: "Required for SPF Reports" - SPF-DNS.
                case "spf":
                    if (!String.IsNullOrEmpty(eval.SpfDomain))
                        AppendSpfDns(sb, eval);
                    break;

                // A DMARC failure report.
                default:

                    // RFC 7489 §7.3.1: "Identity-Alignment (REQUIRED ...)" - "a comma-separated list of
                    // authentication mechanism names that produced an aligned identity, or the keyword
                    // "none" if none did".
                    var aligned = new List<String>();
                    if (eval.DkimAligned) aligned.Add("dkim");
                    if (eval.SpfAligned)  aligned.Add("spf");
                    sb.Append("Identity-Alignment: ").Append(aligned.Count > 0 ? String.Join(", ", aligned) : "none").Append("\r\n");

                    // "DKIM-Domain, DKIM-Identity, DKIM-Selector (REQUIRED if the message was signed by
                    // DKIM)" - of the signature DMARC evaluated: the one that holds, else the first tried.
                    var signature = eval.DkimSignatures?.FirstOrDefault(signature => signature.Result == DkimResult.Pass &&
                                                                                     signature.Domain.Equals(eval.DkimDomain, StringComparison.OrdinalIgnoreCase)) ??
                                    eval.DkimSignatures?.FirstOrDefault();
                    if (signature is not null)
                        AppendDkimFields(sb, signature);

                    // "SPF-DNS (REQUIRED)"; RFC 6591 §4: "SPF-DNS:" ( "txt" / "spf" ) ":" domain ":"
                    // quoted-string - the record SPF evaluated for the domain it checked, or "" where
                    // that domain has none.
                    if (!String.IsNullOrEmpty(eval.SpfDomain))
                        AppendSpfDns(sb, eval);
                    break;

            }

            // RFC 5965 defines no Delivered-To: field - and the report's own recipient, written
            // there, is no fact about the reported message.
            if (!string.IsNullOrEmpty(authenticationResults))
                sb.Append(HeaderField.Of("Authentication-Results", SevenBit(authenticationResults)));
            sb.Append("\r\n");

            // Part 3: the reported message's headers only (privacy-preserving). RFC 6591 §3.1: "a
            // copy of the entire header block from the original message" - its octets. Where they
            // are no 7-bit data - 8-bit text, a line of more than 998 octets (RFC 2045 §2.7) -, RFC
            // 6522 §4 has them "encoded with quoted-printable": unlabelled 8-bit data "is not
            // allowed" (RFC 2045 §6.2), a server without 8BITMIME or BINARYMIME would not get the
            // report, and the relay converts no message on its way.
            var headers = NormalizeHeaders(reportedHeaders);

            sb.Append("--").Append(boundary).Append("\r\n");
            sb.Append("Content-Type: text/rfc822-headers\r\n");

            if (MessageOctets.Has8Bit(headers) || MessageOctets.IsBinary(headers))
            {
                sb.Append("Content-Transfer-Encoding: quoted-printable\r\n");
                headers = MimeEncoding.QuotedPrintable(headers);
            }

            sb.Append("\r\n");
            sb.Append(Encoding.ASCII.GetString(headers));
            sb.Append("\r\n");

            sb.Append("--").Append(boundary).Append("--\r\n");

            return sb.ToString();

        }

        /// <summary>
        /// The first DKIM signature of the message that failed evaluation - "fail" or
        /// "permerror" - if the evaluation knows its signatures (RFC 7489 §6.3, fo=d).
        /// </summary>
        public static DkimSignatureOutcome? FailedSignature(DmarcEvaluation eval)
            => eval.DkimSignatures?.FirstOrDefault(signature => signature.Result is DkimResult.Fail or DkimResult.PermError);

        /// <summary>
        /// Whether a message is an ARF message (RFC 5965 §2): a multipart/report whose report-type
        /// is "feedback-report" - read from its header fields. The media type and the names of its
        /// parameters are case-insensitive (RFC 2045 §5.1), and so is the value of report-type, a
        /// subtype too (RFC 6522 §3: "the MIME subtype of the second body part").
        /// </summary>
        /// <param name="HeaderBlock">The header fields of the message, as they arrived.</param>
        public static Boolean IsArfMessage(String HeaderBlock)
        {

            var contentType = EMailMessage.Parse(HeaderBlock).Headers.
                                  FirstOrDefault(field => field.Key.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)).
                                  Value;

            var type        = MimeContentType.Parse(contentType, MimeContentType.TextPlain);

            return type.Is("multipart/report") &&
                   String.Equals(type.Parameters.GetValueOrDefault("report-type")?.Trim(), "feedback-report", StringComparison.OrdinalIgnoreCase);

        }

        // RFC 6591 §3.2.3, §4: the d=, i= and s= of a signature. DKIM-Identity is
        // [ local-part ] "@" domain-name: the i= tag, or "@" d= by default (RFC 6376 §3.5).
        private static void AppendDkimFields(StringBuilder sb, DkimSignatureOutcome signature)
        {
            sb.Append(HeaderField.Of("DKIM-Domain",   SevenBit(Idna.ToAscii(signature.Domain))));
            sb.Append(HeaderField.Of("DKIM-Identity", SevenBit(AsciiMailbox(signature.AgentOrUserIdentifier))));
            if (!String.IsNullOrEmpty(signature.Selector))
                sb.Append(HeaderField.Of("DKIM-Selector", SevenBit(Idna.ToAscii(signature.Selector))));
        }

        // RFC 6591 §4: spf-dns = "SPF-DNS:" [CFWS] ( "txt" / "spf" ) [CFWS] ":" [CFWS] domain
        // [CFWS] ":" [CFWS] quoted-string [CFWS] CRLF. The record is the sender's to publish, and
        // may have line breaks in it: a quoted-string has no CR and no LF but in folding (RFC
        // 5322 §3.2.4), and a line break made a field of the report of its own.
        // RFC 6591 §3.2.6: "SPF-DNS: This field MUST appear once for every SPF record [SPF] used
        // to obtain the SPF result. It MUST include the DNS RRTYPE used, the DNS domain from which
        // the record was retrieved, and the content of that record." - the domain's own record, ""
        // where it has none, then those its include: and redirect= led to.
        private static void AppendSpfDns(StringBuilder sb, DmarcEvaluation eval)
        {

            AppendSpfDns(sb, eval.SpfDomain!, eval.SpfRecord);

            foreach (var ledTo in eval.SpfRecordsLedTo ?? [])
                AppendSpfDns(sb, ledTo.Domain, ledTo.Record);

        }

        private static void AppendSpfDns(StringBuilder sb, String Domain, String? Record)
        {
            var record = SevenBit(Record ?? "").Replace("\\", "\\\\").Replace("\"", "\\\"");
            sb.Append(HeaderField.Of("SPF-DNS", $"txt : {SevenBit(Idna.ToAscii(Domain))} : \"{record}\""));
        }

        /// <summary>
        /// A reverse-path (RFC 5321 §4.1.2): the mailbox of MAIL FROM in angle brackets, "&lt;&gt;"
        /// for the null one.
        /// </summary>
        internal static String ReversePath(String EnvelopeFrom)
            => String.IsNullOrEmpty(EnvelopeFrom) ? "<>"
             : EnvelopeFrom.StartsWith('<')        ? EnvelopeFrom
             : $"<{EnvelopeFrom}>";

        /// <summary>
        /// An address literal without its brackets (RFC 5321 §4.1.3): IPv4-address-literal =
        /// Snum 3("." Snum), IPv6-address-literal = "IPv6:" IPv6-addr. An IPv4 address mapped
        /// into IPv6 is the IPv4 address it is; a scope is no part of IPv6-addr.
        /// </summary>
        internal static String AddressLiteral(System.Net.IPAddress Address)
        {

            if (Address.IsIPv4MappedToIPv6)
                Address = Address.MapToIPv4();

            return Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                       ? "IPv6:" + new System.Net.IPAddress(Address.GetAddressBytes())
                       : Address.ToString();

        }

        /// <summary>
        /// A mailbox with its domain in A-labels: "jörg@bücher.test" is "jörg@xn--bcher-kva.test".
        /// It may be without a local-part, as the i= of a signature, and in angle brackets.
        /// </summary>
        internal static String AsciiMailbox(String Mailbox)
        {

            var mailbox = Mailbox.StartsWith('<') && Mailbox.EndsWith('>') ? Mailbox[1..^1] : Mailbox;
            var at      = mailbox.LastIndexOf('@');

            return at < 0
                       ? mailbox
                       : mailbox[..(at + 1)] + Idna.ToAscii(mailbox[(at + 1)..]);

        }

        /// <summary>
        /// A value of the feedback part in US-ASCII: "\x{HEXPOINT}" for every other character, as
        /// RFC 6533 §3 writes an address with UTF-8 in it where only ASCII goes. RFC 5965 and RFC
        /// 6591 are older than such values and name no form for them. Each run of control
        /// characters is a space, as in <see cref="HeaderField.Of"/>. A word that no line has room
        /// for - a d= of a thousand letters, which is no domain name - is cut, and ends in "...".
        /// </summary>
        internal static String SevenBit(String Value)
        {

            var text    = new StringBuilder(Value.Length);
            var word    = 0;
            var isCut   = false;
            var inBreak = false;

            foreach (var rune in Value.EnumerateRunes())
            {

                var isBreak = Rune.IsControl(rune) && rune.Value != '\t' || rune.Value is 0x2028 or 0x2029;

                if (isBreak || rune.Value == ' ')
                {
                    if (!isBreak || !inBreak)
                        text.Append(' ');
                    word    = 0;
                    isCut   = false;
                    inBreak = isBreak;
                    continue;
                }

                inBreak = false;

                if (isCut)
                    continue;

                var character = rune.IsAscii
                                    ? rune.ToString()
                                    : DsnCommands.EmbeddedUnicodeChar(rune.Value);

                if (word + character.Length > MaxWordLength)
                {
                    text.Append("...");
                    isCut = true;
                    continue;
                }

                text.Append(character);
                word += character.Length;

            }

            return text.ToString();

        }

        // The header block with CRLF line endings, after its last line too.
        private static Byte[] NormalizeHeaders(Byte[] headers)
        {

            // One character per octet, and back the same way.
            var text = MessageOctets.ToText(headers).Replace("\r\n", "\n").Replace("\n", "\r\n");

            return MessageOctets.ToOctets(text.EndsWith("\r\n", StringComparison.Ordinal) ? text : text + "\r\n");

        }

    }

}
