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

using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// One recipient's part of a DSN: its per-recipient fields (RFC 3464 §2.3).
    /// </summary>
    /// <param name="Recipient">The recipient address from the envelope (Final-Recipient).</param>
    /// <param name="Action">What became of the message for this recipient.</param>
    /// <param name="Status">The status code (RFC 3463), e.g. "5.1.1".</param>
    /// <param name="OriginalRecipient">The ORCPT parameter as received, or null when there was none.</param>
    /// <param name="RemoteMta">The next hop that answered, when there was one.</param>
    /// <param name="DiagnosticCode">The diagnostic, type and all: "smtp; 550 5.1.1 No such user".</param>
    /// <param name="LastAttemptDate">When delivery was last attempted.</param>
    /// <param name="WillRetryUntil">For a delay: until when delivery will be attempted.</param>
    public sealed record DsnRecipient(String           Recipient,
                                      DsnAction        Action,
                                      String           Status,
                                      String?          OriginalRecipient   = null,
                                      String?          RemoteMta           = null,
                                      String?          DiagnosticCode      = null,
                                      DateTimeOffset?  LastAttemptDate     = null,
                                      DateTimeOffset?  WillRetryUntil      = null);


    /// <summary>
    /// Generates DSN messages per RFC 3464: a multipart/report (RFC 6522) with a human-readable
    /// part, a message/delivery-status part, and the returned message or its header.
    /// </summary>
    public sealed partial class DsnGenerator
    {

        /// <summary>
        /// The name of this host in a report: its A-labels. A header field in UTF-8 makes the report
        /// an internationalized message, and "the SMTPUTF8-aware SMTP client MUST NOT transmit" such a
        /// one to a server without SMTPUTF8 (RFC 6531 §3.2) - the sender of a message in ASCII would
        /// not learn that it did not arrive.
        /// </summary>
        private readonly String _hostname;

        /// <summary>
        /// A message above this size is returned with its header only, even for a failure with RET=FULL
        /// (RFC 3461 §6.2).
        /// </summary>
        public const Int32 MaxReturnedMessageSize = 1024 * 1024;

        public DsnGenerator(SMTPServerConfig config)
        {
            _hostname = Idna.ToAscii(config.Hostname);
        }

        /// <summary>
        /// Generate a DSN for delivered mail
        /// </summary>
        public string? GenerateDeliveryDsn(
            string          originalFrom,
            RecipientDsn    recipient,
            string?         envId,
            DsnRet?         ret,
            string          originalMessage)

            => recipient.ReportsSuccess
                   ? Generate(originalFrom, envId, ret, Timestamp.Now, originalMessage,
                              [ new DsnRecipient(recipient.Recipient, DsnAction.Delivered, "2.0.0", recipient.OriginalRecipient, LastAttemptDate: Timestamp.Now) ])
                   : null;

        /// <summary>
        /// Generate a DSN for failed delivery
        /// </summary>
        public string? GenerateFailureDsn(
            string          originalFrom,
            RecipientDsn    recipient,
            string?         envId,
            DsnRet?         ret,
            string          originalMessage,
            string          statusCode,
            string          diagnosticCode)

            => recipient.ReportsFailure
                   ? Generate(originalFrom, envId, ret, Timestamp.Now, originalMessage,
                              [ new DsnRecipient(recipient.Recipient, DsnAction.Failed, statusCode, recipient.OriginalRecipient,
                                                 DiagnosticCode: $"smtp; {diagnosticCode}", LastAttemptDate: Timestamp.Now) ])
                   : null;

        /// <summary>
        /// Generate a DSN for delayed delivery
        /// </summary>
        public string? GenerateDelayDsn(
            string          originalFrom,
            RecipientDsn    recipient,
            string?         envId,
            DsnRet?         ret,
            string          originalMessage,
            TimeSpan        delayDuration,
            string          reason)

            => recipient.ReportsDelay
                   ? Generate(originalFrom, envId, ret, Timestamp.Now - delayDuration, originalMessage,
                              [ new DsnRecipient(recipient.Recipient, DsnAction.Delayed, "4.0.0", recipient.OriginalRecipient,
                                                 DiagnosticCode: $"X-Hermod; {reason}", LastAttemptDate: Timestamp.Now) ])
                   : null;

        /// <summary>
        /// Generate a DSN for relayed mail
        /// </summary>
        public string? GenerateRelayDsn(
            string          originalFrom,
            RecipientDsn    recipient,
            string?         envId,
            DsnRet?         ret,
            string          originalMessage,
            string          relayedTo)

            => recipient.ReportsSuccess
                   ? Generate(originalFrom, envId, ret, Timestamp.Now, originalMessage,
                              [ new DsnRecipient(recipient.Recipient, DsnAction.Relayed, "2.0.0", recipient.OriginalRecipient,
                                                 RemoteMta: relayedTo, LastAttemptDate: Timestamp.Now) ])
                   : null;


        /// <summary>
        /// A DSN on one message for one or more of its recipients (RFC 3461 §6, RFC 3464).
        /// </summary>
        /// <param name="OriginalFrom">The reverse-path of the message: who the report goes to.</param>
        /// <param name="EnvId">The ENVID the message was received with, as xtext; null when there was none.</param>
        /// <param name="Ret">The RET the message was received with; null when there was none.</param>
        /// <param name="ArrivalDate">When the message arrived here.</param>
        /// <param name="OriginalMessage">The message, CR LF line ends.</param>
        /// <param name="Recipients">The recipients the report is about.</param>
        public String Generate(String                       OriginalFrom,
                               String?                      EnvId,
                               DsnRet?                      Ret,
                               DateTimeOffset               ArrivalDate,
                               String                       OriginalMessage,
                               IReadOnlyList<DsnRecipient>  Recipients)
        {
            var (before, original, after) = Parts(OriginalFrom, EnvId, Ret, ArrivalDate, OriginalMessage, Encoding.UTF8.GetBytes, Recipients);
            return before + original + after;
        }

        /// <summary>
        /// The same report as octets, for a message given as the octets it is: what is
        /// returned of it - the whole message, or its header - is exactly those octets,
        /// whatever charset an 8-bit body is in. The rest of the report is UTF-8.
        /// </summary>
        public Byte[] GenerateOctets(String                       OriginalFrom,
                                     String?                      EnvId,
                                     DsnRet?                      Ret,
                                     DateTimeOffset               ArrivalDate,
                                     Byte[]                       OriginalOctets,
                                     IReadOnlyList<DsnRecipient>  Recipients)
        {
            var (before, original, after) = Parts(OriginalFrom, EnvId, Ret, ArrivalDate, MessageOctets.ToText(OriginalOctets), MessageOctets.ToOctets, Recipients);
            return [ .. Encoding.UTF8.GetBytes(before), .. MessageOctets.ToOctets(original), .. Encoding.UTF8.GetBytes(after) ];
        }

        /// <summary>
        /// The report in three: what comes before what is returned of the message, that,
        /// and what comes after. The message is text here; OctetsOf makes it the octets it is.
        /// </summary>
        private (String Before, String Original, String After) Parts(String                       OriginalFrom,
                                                                     String?                      EnvId,
                                                                     DsnRet?                      Ret,
                                                                     DateTimeOffset               ArrivalDate,
                                                                     String                       OriginalMessage,
                                                                     Func<String, Byte[]>         OctetsOf,
                                                                     IReadOnlyList<DsnRecipient>  Recipients)
        {

            if (Recipients.Count == 0)
                throw new ArgumentException("A DSN reports on at least one recipient.", nameof(Recipients));

            // RFC 5322 §3.6.4: every message its own Message-ID; RFC 2046 §5.1.1: a boundary of bchars.
            var unique    = UUIDv7.Generate().ToString("N");
            var boundary  = $"=_dsn_{unique}";
            var now       = Timestamp.Now;
            var failed    = Recipients.Any(recipient => recipient.Action == DsnAction.Failed);
            var action    = failed ? DsnAction.Failed : Recipients[0].Action;
            var dsn       = new StringBuilder();

            void Line(String text = "")
                => dsn.Append(text).Append("\r\n");

            // Header
            Line($"From: Mail Delivery System <MAILER-DAEMON@{_hostname}>");
            Line($"To: <{OriginalFrom}>");
            Line($"Subject: {GetDsnSubject(action)}");
            Line($"Date: {Rfc5322Date(now)}");
            Line($"Message-ID: <dsn.{unique}@{_hostname}>");
            Line( "MIME-Version: 1.0");
            Line( "Auto-Submitted: auto-replied");
            // RFC 6533 §4: "the second part is a 7-bit-only message/delivery-status" (RFC 3464
            // §2.1: ""7bit" encoding is sufficient and MUST be used"), and "the present standard DSN
            // format does not permit the return of undeliverable SMTPUTF8 messages": a status that
            // needs UTF-8 - an address, an ORCPT, a diagnostic in it - is message/global-delivery-status
            // (§4.1); RFC 6522 §3: report-type "is the MIME subtype of the second body part".
            var status       = Status(EnvId, ArrivalDate, Recipients);
            var global       = status.Any(c => c > '\x7F');

            // §4.1: "These systems SHOULD up-convert the utf-8-addr-xtext or the utf-8-addr-unitext
            // form of a UTF-8 address type in the ORCPT parameter to the utf-8-address form" - in a
            // message/global-delivery-status, and in that alone: in a message/delivery-status the
            // 7-bit form "MUST be used instead" (§3).
            if (global)
                status       = Status(EnvId, ArrivalDate, Recipients, Global: true);

            Line($"Content-Type: multipart/report; report-type={(global ? "global-delivery-status" : "delivery-status")}; boundary=\"{boundary}\"");
            Line();

            // Part 1: for people
            var explanation = Explanation(Recipients);
            Line($"--{boundary}");
            Line( "Content-Type: text/plain; charset=utf-8");
            if (explanation.Any(c => c > '\x7F'))
                Line("Content-Transfer-Encoding: 8bit");
            Line();
            dsn.Append(explanation);
            Line();

            // Part 2: for programs (RFC 3464 §2.2, §2.3)
            Line($"--{boundary}");
            Line(global ? "Content-Type: message/global-delivery-status" : "Content-Type: message/delivery-status");
            if (global)
                Line("Content-Transfer-Encoding: 8bit");
            Line();
            dsn.Append(status);
            Line();

            // Part 3: the message, or its header (RFC 3461 §4.3, §6.2; RFC 6522 §4): the whole message
            // for a failure unless RET=HDRS asked otherwise, or it is too large; else the header.
            // RFC 6532 §3.7: a message with "8-bit UTF-8 header values" is a message/global message -
            // returned as message/global, its header as message/global-headers (RFC 6533 §4) - and so is
            // one with "8-bit UTF-8 values in the header fields of body parts", when it is returned with
            // its parts: its own header alone is ASCII.
            var message      = CrLf(OriginalMessage);
            var headerEnd    = message.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            var header       = headerEnd >= 0 ? message[..(headerEnd + 2)] : message.EndsWith("\r\n", StringComparison.Ordinal) ? message : message + "\r\n";
            var wholeMessage = failed && Ret != DsnRet.Hdrs && message.Length <= MaxReturnedMessageSize;
            var utf8Header   = header.Any(c => c > '\x7F') ||
                               wholeMessage && message.Any(c => c > '\x7F') && MimeMessage.HasUtf8InPartHeaders(OctetsOf(message));

            Line($"--{boundary}");
            Line((wholeMessage, utf8Header) switch {
                     (true,  false) => "Content-Type: message/rfc822",
                     (true,  true)  => "Content-Type: message/global",
                     (false, false) => "Content-Type: text/rfc822-headers",
                     (false, true)  => "Content-Type: message/global-headers"
                 });
            if ((wholeMessage ? message : header).Any(c => c > '\x7F'))
                Line("Content-Transfer-Encoding: 8bit");
            Line();

            var before   = dsn.ToString();
            var returned = wholeMessage ? message : header;

            dsn.Clear();

            // RFC 2046 §5.1.1: "The boundary delimiter MUST occur at the beginning of a line, i.e.,
            // following a CRLF" - looked for ordinally: under a culture a control character, a ZERO
            // WIDTH SPACE or a SOFT HYPHEN on the last line has no weight, and "...\r\n\x1A" would
            // seem to end in CR LF.
            if (wholeMessage && !message.EndsWith("\r\n", StringComparison.Ordinal))
                Line();

            Line($"--{boundary}--");

            return (before, returned, dsn.ToString());

        }


        /// <summary>
        /// The fields of the status part (RFC 3464 §2.2, §2.3): the per-message fields, then a block
        /// for each recipient, with CR LF line ends; a recipient in UTF-8 is of the UTF-8 address
        /// type (RFC 6533 §4.1: "systems generating a message/global-delivery-status body part SHOULD
        /// use the utf-8-address form of the UTF-8 address type for all addresses containing
        /// characters outside the ASCII repertoire").
        /// </summary>
        /// <param name="Global">Whether the addresses of the UTF-8 address type are written in UTF-8,
        /// whichever form their ORCPT had.</param>
        private String Status(String? EnvId, DateTimeOffset ArrivalDate, IReadOnlyList<DsnRecipient> Recipients, Boolean Global = false)
        {

            var dsn = new StringBuilder();

            void Line(String text = "")
                => dsn.Append(text).Append("\r\n");

            Line($"Reporting-MTA: dns; {_hostname}");
            if (EnvId is not null)
                Line($"Original-Envelope-Id: {OneLine(DsnParser.DecodeXtext(EnvId))}");     // RFC 3461 §6.3 (a)
            Line($"Arrival-Date: {Rfc5322Date(ArrivalDate)}");

            foreach (var recipient in Recipients)
            {

                Line();

                // RFC 3461 §6.3 (d): from ORCPT, and only from ORCPT.
                if (recipient.OriginalRecipient is { } orcpt)
                {
                    var semicolon = orcpt.IndexOf(';');
                    Line(semicolon > 0
                             ? $"Original-Recipient: {orcpt[..semicolon].Trim()}; {OneLine(DsnParser.OriginalAddressOf(orcpt, Global))}"
                             : $"Original-Recipient: unknown; {OneLine(DsnParser.DecodeXtext(orcpt))}");
                }

                Line(recipient.Recipient.Any(c => c > '\x7F')
                         ? $"Final-Recipient: utf-8; {OneLine(recipient.Recipient)}"
                         : $"Final-Recipient: rfc822; {OneLine(recipient.Recipient)}");
                Line($"Action: {recipient.Action.ToString().ToLowerInvariant()}");
                Line($"Status: {recipient.Status}");

                if (recipient.RemoteMta is not null)
                    Line($"Remote-MTA: dns; {MtaName(recipient.RemoteMta)}");

                // RFC 3461 §9.2: "For multi-line SMTP replies, it is necessary to insert a SPACE
                // before each line after the first" - every line of the reply, on a line of its own.
                if (recipient.DiagnosticCode is not null)
                    Line($"Diagnostic-Code: {String.Join("\r\n ", LinesOf(recipient.DiagnosticCode).Select(Folded))}");

                if (recipient.LastAttemptDate is { } lastAttempt)
                    Line($"Last-Attempt-Date: {Rfc5322Date(lastAttempt)}");

                if (recipient.WillRetryUntil is { } retryUntil)
                    Line($"Will-Retry-Until: {Rfc5322Date(retryUntil)}");

            }

            return dsn.ToString();

        }


        /// <summary>
        /// The status code of a recipient the message was not delivered to, failed or delayed (RFC
        /// 3463, RFC 2034): the enhanced status code of the reply when it has one of the reply's class,
        /// else X.0.0 of that class (RFC 3461 §6.3 (g)). A reply of the wrong kind - a 250 to DATA,
        /// where RFC 5321 §4.3.2 has a 354 - is a failure as well, and its class is none of one: RFC
        /// 3463 §3.1, 2.XXX.XXX, "Success specifies that the DSN is reporting a positive delivery
        /// action". What became of the message says it then.
        /// </summary>
        /// <param name="Code">The reply code, or 0 when there was no reply.</param>
        /// <param name="Text">The reply text, with or without the code in front.</param>
        /// <param name="Permanent">For no reply at all, or one that is none of a failure: whether the failure is permanent.</param>
        public static String StatusOf(Int32 Code, String? Text, Boolean Permanent)
        {

            var match = EnhancedStatusCode().Match(Text ?? "");

            if (match.Success && match.Groups[1].Value[0] != '2' && (Code == 0 || match.Groups[1].Value[0] - '0' == Code / 100))
                return match.Groups[1].Value;

            return Code switch {
                       >= 500 => "5.0.0",
                       >= 400 => "4.0.0",
                       _      => Permanent ? "5.0.0" : "4.0.0"
                   };

        }

        /// <summary>
        /// A reply as it was received - "550 5.1.1 No such user" - from its code and text, whether
        /// the text starts with the code or not; null when there was no reply.
        /// </summary>
        public static String? Reply(Int32 Code, String? Text)
        {

            if (Code < 200 || Code > 599)
                return null;

            var text = Text ?? "";
            var code = Code.ToString(CultureInfo.InvariantCulture);

            // Ordinal: by the culture a zero width space or a soft hyphen weighs nothing, and
            // "5\u200B50 ..." would begin with "550 " (RFC 3461 §9.2: 3*DIGIT SPACE *text).
            return text.StartsWith(code + " ", StringComparison.Ordinal) || text.StartsWith(code + "-", StringComparison.Ordinal) || text == code
                       ? text
                       : $"{code} {text}".TrimEnd();

        }


        // RFC 3463 §2: subject and detail are 1*3digit, and "Each numeric sub-code within the
        // status-code MUST be expressed without leading zero digits"; RFC 3464 §2.3.4: status-code =
        // DIGIT "." 1*3DIGIT "." 1*3DIGIT, and DIGIT = %x30-39 (RFC 5234 Appendix B.1) - "[0-9]",
        // for "\d" is every decimal digit of Unicode, and a DSN is 7bit (RFC 3464 §2.1).
        [GeneratedRegex(@"^(?:[0-9]{3}[ -])?([245]\.(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2}))(?:\s|$)")]
        private static partial Regex EnhancedStatusCode();

        // RFC 5322 §3.3 date-time, with a numeric zone (the obsolete "GMT" is not to be generated).
        private static String Rfc5322Date(DateTimeOffset timestamp)
            => timestamp.ToUniversalTime().ToString("ddd, dd MMM yyyy HH:mm:ss '+0000'", CultureInfo.InvariantCulture);

        /// <summary>
        /// The name of an MTA, of the "dns" type (RFC 3461 §9.3): "MTA names of type "dns" SHOULD be
        /// valid Internet domain names. If such domain names are not available, a domain-literal
        /// containing the internet protocol address is acceptable" - a next hop known by its address
        /// alone, a smart host given as one, is "[192.0.2.1]", or "[IPv6:2001:db8::1]" (RFC 5321
        /// §4.1.3); a literal already as it is, and a name in its A-labels, as the DNS has it.
        /// </summary>
        internal static String MtaName(String Host)

            => Host.StartsWith('[')
                   ? Host
                   : Uri.CheckHostName(Host) switch {
                         UriHostNameType.IPv4  => $"[{Host}]",
                         UriHostNameType.IPv6  => $"[IPv6:{Host}]",
                         _                     => Idna.ToAscii(Host)
                     };

        // The longest a line of a reply may take in a report, after the name of its field or the
        // indent: RFC 5322 §2.1.1, "Each line of characters MUST be no more than 998 characters".
        private const Int32 RoomOnALine = 960;

        /// <summary>
        /// The lines of a reply of the next hop - "550-5.1.1 mailbox unavailable", "550 5.1.1 user
        /// has moved" - as it was received: none empty, each without the white space around it.
        /// </summary>
        private static IEnumerable<String> LinesOf(String Text)

            => Regex.Split(Text.Trim(), @"[ \t]*(?:\r\n|\r|\n)\s*").
                     Where(line => line.Length > 0);

        /// <summary>
        /// One line of a reply, folded where it is too long for a line of its own at a space within
        /// it (RFC 5322 §2.2.3) - unfolding takes it back: "Unfolding is accomplished by simply
        /// removing any CRLF that is immediately followed by WSP". A line without a space to fold
        /// at stays as it is.
        /// </summary>
        private static String Folded(String Line)
        {

            var folded = new StringBuilder();

            while (Line.Length > RoomOnALine)
            {

                var cut = Line.LastIndexOfAny([ ' ', '\t' ], RoomOnALine);

                if (cut <= 0 || Line[..cut].Trim().Length == 0)
                    break;

                folded.Append(Line[..cut]).Append("\r\n");
                Line = Line[cut..];

            }

            return folded.Append(Line).ToString();

        }

        // A field value on one line: CR and LF of a multi-line reply become spaces.
        private static String OneLine(String text)
            => Regex.Replace(text, @"\s*[\r\n]+\s*", " ").Trim();

        // CR LF line ends throughout: lone CRs and LFs become CR LF, CR LF stays as it is.
        private static String CrLf(String text)
            => Regex.Replace(text, "\r\n|\r|\n", "\r\n");

        private static string GetDsnSubject(DsnAction action)
        {
            return action switch
            {
                DsnAction.Delivered => "Successful Mail Delivery Report",
                DsnAction.Failed => "Undelivered Mail Returned to Sender",
                DsnAction.Delayed => "Warning: Mail Delivery Delayed",
                DsnAction.Relayed => "Mail Successfully Relayed",
                DsnAction.Expanded => "Mail Delivered to Mailing List",
                _ => "Delivery Status Notification"
            };
        }

        private string Explanation(IReadOnlyList<DsnRecipient> recipients)
        {

            var text = new StringBuilder();

            void Line(String line = "")
                => text.Append(line).Append("\r\n");

            Line($"This is the mail system at host {_hostname}.");
            Line();

            foreach (var group in recipients.GroupBy(recipient => recipient.Action))
            {

                Line(group.Key switch {
                         DsnAction.Failed    => "Your message could not be delivered to the following recipients:",
                         DsnAction.Delayed   => "Your message has not yet been delivered to the following recipients. The mail system will keep trying; you do not need to send it again:",
                         DsnAction.Delivered => "Your message was delivered to:",
                         DsnAction.Relayed   => "Your message was relayed to a system that does not report delivery, for:",
                         DsnAction.Expanded  => "Your message was delivered to a mailing list:",
                         _                   => "Delivery status:"
                     });
                Line();

                foreach (var recipient in group)
                {
                    Line($"    <{OneLine(recipient.Recipient)}>");
                    if (recipient.RemoteMta is not null)
                        Line($"        Remote server: {MtaName(recipient.RemoteMta)}");
                    if (recipient.DiagnosticCode is not null)
                        foreach (var line in LinesOf(recipient.DiagnosticCode).SelectMany(line => Folded(line).Split("\r\n")))
                            Line($"        {line.TrimStart()}");
                    if (recipient.WillRetryUntil is { } until)
                        Line($"        Delivery will be attempted until {Rfc5322Date(until)}.");
                }

                Line();

            }

            if (recipients.Any(recipient => recipient.Action == DsnAction.Failed))
                Line("For further assistance, please send mail to postmaster, and include this report.");

            return text.ToString();

        }

    }

}
