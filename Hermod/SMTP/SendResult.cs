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

using System.Text;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// The next hop's answer to one recipient.
    /// </summary>
    /// <param name="Recipient">The recipient address.</param>
    /// <param name="Code">The reply code to its RCPT.</param>
    /// <param name="Text">The reply text.</param>
    /// <param name="Reply">The reply as it was received - every line, its reply code and all - for a report to transcribe (RFC 3461 §9.2).</param>
    public sealed record RecipientOutcome(String   Recipient,
                                          Int32    Code,
                                          String   Text,
                                          String?  Reply   = null)
    {

        /// <summary>
        /// Accepted (2xx), refused for now (4xx, and anything unparseable), or refused (5xx) -
        /// except a 552: RFC 5321 §4.5.3.1.10, "RFC 821 [1] incorrectly listed the error where an
        /// SMTP server exhausts its implementation limit on the number of RCPT commands ("too many
        /// recipients") as having reply code 552. The correct reply code for this condition is 452.
        /// Clients SHOULD treat a 552 code in this case as a temporary, rather than permanent,
        /// failure so the logic below works." The recipient is tried again, in a transaction of
        /// its own. A 552 that says what else it is - "552 5.2.2 Mailbox full" (RFC 3463) - is
        /// that; one that says "5.5.3 Too many recipients", or nothing, is the limit. A code that is
        /// none, its first digit another than 2 to 5, is a fatal error (§4.2).
        /// </summary>
        public SendStatus Status
            => StatusOfTheMessage ?? Code switch {
                   >= 200 and < 300                 => SendStatus.Success,
                   552 when IsTooManyRecipients()   => SendStatus.TempFail,
                   >= 500 or > 0 and < 200          => SendStatus.PermFail,
                   _                                => SendStatus.TempFail
               };

        /// <summary>
        /// For a recipient that was accepted, when the next hop refused the message afterwards: what
        /// became of the message, whose reply this is - and none to RCPT, where a 552 is a limit
        /// and a 250 an acceptance.
        /// </summary>
        public SendStatus? StatusOfTheMessage { get; init; }

        /// <summary>
        /// Whether the next hop did not refuse the recipient, but one more recipient in this
        /// transaction: "452 4.5.3 Too many recipients", 452 or 552 without an enhanced status code
        /// (RFC 5321 §4.5.3.1.10), any 4yz with X.5.3 (RFC 3463 §3.6). The next transaction has room
        /// again.
        /// </summary>
        public Boolean IsOverTheLimit
            => Status == SendStatus.TempFail &&
               StatusOfTheMessage is null &&
               (Code is 452 or 552
                    ? IsTooManyRecipients()
                    : Code is >= 400 and < 500 && EnhancedStatus() is [ _, "5", "3" ]);

        // The enhanced status code of the text, if it has one: "X.5.3", too many recipients
        // (RFC 3463 §3.6), or none at all.
        private Boolean IsTooManyRecipients()
            => EnhancedStatus() is null or [ _, "5", "3" ];

        private String[]? EnhancedStatus()
        {

            var parts = Text.TrimStart().Split(' ', 2)[0].Split('.');

            return parts.Length == 3 && parts.All(part => part.Length > 0 && part.All(Char.IsAsciiDigit))
                       ? parts
                       : null;

        }

    }


    public sealed record SendResult(SendStatus  Status,
                                    Int32       ResponseCode,
                                    String      ResponseText,
                                    String?     RemoteMx = null,
                                    TimeSpan?   Duration = null)
    {

        /// <summary>
        /// Whether the receiving server advertised the DSN extension. When true, any requested
        /// success notification is that server's responsibility, so we must not also issue a
        /// "relayed" DSN (RFC 3461 §5.3.1) — avoiding a duplicate.
        /// </summary>
        public Boolean RemoteSupportsDsn { get; init; }

        /// <summary>
        /// The next hop's answer to each recipient's RCPT, when the transaction got that far. A
        /// delivery can succeed for some recipients and fail for others (RFC 5321 §3.3): those
        /// refused are bounced, those refused for now tried again - each on its own.
        /// </summary>
        public IReadOnlyList<RecipientOutcome> Recipients { get; init; } = [];

        /// <summary>
        /// Whether recipients were accepted, and what was refused is the message - the reply to DATA
        /// or to the end of the data - and the session may have ended with it (421).
        /// </summary>
        public Boolean MessageRefused { get; init; }

        /// <summary>
        /// This refusal of the message, with what the next hop had said to the recipients before.
        /// RFC 5321 §3.3: every RCPT has a reply of its own - one that was refused for good is not
        /// asked for again because the others failed for now, nor is one that was refused for now
        /// given up on because the message was refused. Where all of them were accepted the refusal
        /// is that of every recipient, and says all there is to say.
        /// </summary>
        /// <param name="Outcomes">The replies to RCPT.</param>
        internal SendResult After(IReadOnlyList<RecipientOutcome> Outcomes)

            => Outcomes.All(outcome => outcome.Status == SendStatus.Success)
                   ? this
                   : this with {
                         MessageRefused  = true,
                         Recipients      = [ .. Outcomes.Select(outcome => outcome.Status == SendStatus.Success
                                                                                ? new RecipientOutcome(outcome.Recipient, ResponseCode, ResponseText, ResponseText) { StatusOfTheMessage = Status }
                                                                                : outcome) ]
                     };

        /// <summary>
        /// Whether the next hop refused the session itself: its greeting was no 2yz - a 554 that
        /// will "formally reject a mail session" (RFC 5321 §3.1), a 521 of a host that "does not
        /// accept mail under any circumstances" (RFC 7504 §3), a 421 - and said nothing of the
        /// message. Another address of the host, or another MX host, may take it (RFC 5321 §5.1).
        /// </summary>
        public Boolean SessionRefused { get; init; }

        /// <summary>
        /// Whether this host cannot take the message the way it has to go - a message that requires
        /// TLS (RFC 8689 §4.2.1) to a host that offers no REQUIRETLS, or no TLS the relay can
        /// authenticate - and said nothing of the message itself. Another MX host may: "repeat
        /// steps 2-5 with each host on the recipient domain's list of MX hosts".
        /// </summary>
        public Boolean UnsuitableHost { get; init; }

        /// <summary>
        /// Whether the code and the text are this host's own: it asked nobody, or found that the
        /// next hop does not offer what the message needs, or did not trust its certificate. No SMTP
        /// reply of the next hop - and so none in a report: RFC 3464 §2.3.6, "the presence of a
        /// Remote-MTA field indicates that the Diagnostic Code was issued by the Remote MTA".
        /// </summary>
        public Boolean OwnFinding { get; init; }

        public static SendResult Success(String response, String mx, TimeSpan duration) =>
            new (SendStatus.Success, 250, response, mx, duration);

        public static SendResult TempFail(Int32 code, String response, String? mx = null) =>
            new (SendStatus.TempFail, code, response, mx);

        public static SendResult PermFail(Int32 code, String response, String? mx = null) =>
            new (SendStatus.PermFail, code, response, mx);

        public static SendResult TempFail(String error) =>
            new (SendStatus.TempFail, 0, error) { OwnFinding = true };

        public static SendResult PermFail(String error) =>
            new (SendStatus.PermFail, 0, error) { OwnFinding = true };

        /// <summary>
        /// A failure for now that this host found out itself (OwnFinding).
        /// </summary>
        /// <param name="code">The reply code that says it best - no next hop sent it.</param>
        /// <param name="finding">What was found out.</param>
        /// <param name="mx">The host it was found out about.</param>
        public static SendResult OwnTempFail(Int32 code, String finding, String? mx = null) =>
            new (SendStatus.TempFail, code, finding, mx) { OwnFinding = true };

        /// <summary>
        /// A permanent failure that this host found out itself (OwnFinding).
        /// </summary>
        /// <param name="code">The reply code that says it best - no next hop sent it.</param>
        /// <param name="finding">What was found out.</param>
        /// <param name="mx">The host it was found out about.</param>
        public static SendResult OwnPermFail(Int32 code, String finding, String? mx = null) =>
            new (SendStatus.PermFail, code, finding, mx) { OwnFinding = true };

    }

}
