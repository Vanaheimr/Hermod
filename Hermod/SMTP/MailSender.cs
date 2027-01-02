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

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// The ergonomic entry point for sending mail. Accepts a fully-composed, typed
    /// <see cref="EMail"/> / <see cref="EMailEnvelop"/> (built with the rich
    /// <c>Hermod.Mail</c> builders — HTML, multipart, attachments, OpenPGP signing/encryption),
    /// serializes it to the RFC 5322 wire format, splits the recipients by domain, and hands each
    /// group to the outbound mail queue for delivery (MX resolution, STARTTLS/DANE/MTA-STS, retries,
    /// DKIM signing and DSN bounces are handled downstream by the <see cref="QueueProcessor"/>).
    ///
    /// This is the *only* public way to submit a message: the raw-string paths
    /// (<see cref="SMTPOutboundClient"/>.SendAsync and hand-crafting a <see cref="QueuedMail"/>) are
    /// internal, so callers cannot accidentally enqueue an unchecked message string.
    /// </summary>
    public sealed class MailSender
    {

        private readonly IMailQueue           mailQueue;
        private readonly SMTPOutboundClient?  directClient;
        private readonly ILogger              logger;

        /// <summary>
        /// Create a new mail sender over the given outbound queue. A <see cref="QueueProcessor"/>
        /// must be draining that same queue for the mail to actually be delivered.
        /// </summary>
        /// <param name="MailQueue">The outbound queue for asynchronous "letter" delivery (<see cref="SendAsync(EMailEnvelop, CancellationToken)"/>).</param>
        /// <param name="Logger">A logger.</param>
        /// <param name="DirectDeliveryClient">
        /// Optional outbound client used by <see cref="SendDirectAsync(EMailEnvelop, CancellationToken)"/> for
        /// synchronous direct-to-MX delivery. Pass the same <see cref="SMTPOutboundClient"/> the
        /// <see cref="QueueProcessor"/> uses (it is stateless per send, so sharing is safe). When null,
        /// only the queued path is available.
        /// </param>
        public MailSender(IMailQueue           MailQueue,
                          ILogger              Logger,
                          SMTPOutboundClient?  DirectDeliveryClient   = null)
        {
            this.mailQueue     = MailQueue;
            this.logger        = Logger;
            this.directClient  = DirectDeliveryClient;
        }


        // What a message whose envelope has an address with a control character in it - a CR, an LF,
        // an HT - is refused with: it would end the MAIL or RCPT command it is put into.
        private const String ControlCharacterInTheEnvelope = "An envelope address has an ASCII control character in it, which RFC 5321 §4.1.2 keeps out of MAIL and RCPT.";


        // The message of an envelope in the RFC 5322 wire format. CRLF is forced here (never
        // Environment.NewLine); dot-stuffing is applied later by the outbound client, not now. RFC 5321
        // §4.4: "A message-originating SMTP system SHOULD NOT send a message that already contains a
        // Return-path header field" - one that was received has it, of the sender before. Also for the
        // submission client.
        internal static String MessageOf(EMailEnvelop EMailEnvelop)
            => WithDestination(SMTPSession.WithoutReturnPath(String.Join("\r\n", EMailEnvelop.Mail.ToText(IncludeBcc: false))));


        /// <summary>
        /// A message with a destination field in its header section, and the message itself when it has
        /// one. RFC 5321 Appendix B, once the Bcc fields are removed: "the remaining header fields
        /// SHOULD be checked to verify that at least one TO, CC, or BCC header field remains. If none
        /// do, then a BCC header field with no additional information SHOULD be inserted" - a host that
        /// finds none might put the recipients of the envelope into one, and name the blind copies.
        /// </summary>
        internal static String WithDestination(String Message)
        {

            var headerEnd = Message.StartsWith("\r\n", StringComparison.Ordinal)
                                ? 0
                                : Message.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 2;

            // No header section, or one that is all there is: nothing to put a field into.
            if (headerEnd < 2)
                return Message;

            foreach (var line in Message[..headerEnd].Split("\r\n"))
            {
                // RFC 5322 §4.5: white space before the colon is the obsolete syntax.
                if (line.Split(':', 2) is [ var name, _ ] && name.TrimEnd(' ', '\t').ToLowerInvariant() is "to" or "cc" or "bcc")
                    return Message;
            }

            return Message.Insert(headerEnd, "Bcc: \r\n");

        }


        #region SendAsync(EMailEnvelop, ...)

        /// <summary>
        /// Queue the given e-mail envelope for delivery. Recipients are grouped by domain and one
        /// queue item is created per domain (each targets a single MX set). Returns the queue IDs.
        /// The envelope carries the transaction parameters — <see cref="EMailEnvelop.Dsn"/>,
        /// <see cref="EMailEnvelop.Priority"/> and <see cref="EMailEnvelop.RequireTls"/>.
        /// </summary>
        /// <param name="EMailEnvelop">A composed e-mail envelope (sender, recipients, message, transaction parameters).</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        public async Task<IReadOnlyList<String>> SendAsync(EMailEnvelop       EMailEnvelop,
                                                           CancellationToken  CancellationToken   = default)
        {

            var from = EMailEnvelop.MailFrom.FirstOrDefault()?.Address.ToString();
            if (String.IsNullOrEmpty(from))
                throw new ArgumentException("The e-mail envelope has no sender (MAIL FROM).", nameof(EMailEnvelop));

            var recipients = EMailEnvelop.RcptTo.ToList();
            if (recipients.Count == 0)
                throw new ArgumentException("The e-mail envelope has no recipients (RCPT TO).", nameof(EMailEnvelop));

            if (EMailEnvelop.Dsn.EnvIdError is { } envIdError)
                throw new ArgumentException(envIdError, nameof(EMailEnvelop));

            // RFC 5321 §4.1.2: ASCII control characters "MUST NOT be used in MAIL or RCPT commands".
            if (recipients.Select(rcpt => rcpt.Address.ToString()).Prepend(from).Any(SmtpPath.HasControlCharacter))
                throw new ArgumentException(ControlCharacterInTheEnvelope, nameof(EMailEnvelop));

            var messageContent = MessageOf(EMailEnvelop);
            var smtpUtf8       = SMTPOutboundClient.NeedsSmtpUtf8(from, [ .. recipients.Select(rcpt => rcpt.Address.ToString()) ], messageContent, null);

            var ids = new List<String>();

            // A QueuedMail targets exactly one recipient domain, so fan the recipients out per domain -
            // one domain however its name is written (RFC 5321 §2.4, RFC 5890 §2.3.2.1).
            foreach (var byDomain in recipients.GroupBy(rcpt => Idna.Key(rcpt.Address.Domain.ToString())))
            {

                var domain = byDomain.Key;
                var to     = byDomain.Select(rcpt => rcpt.Address.ToString()).ToArray();
                var id     = UUIDv7.Generate().ToString("N");

                await mailQueue.EnqueueAsync(new QueuedMail {
                    Id              = id,
                    EnvelopeFrom    = from,
                    EnvelopeTo      = to,
                    MessageContent  = messageContent,
                    TargetDomain    = domain,
                    RequireTls      = EMailEnvelop.RequireTls,
                    SmtpUtf8        = smtpUtf8,
                    Notify          = EMailEnvelop.Dsn.Notify ?? DsnNotify.Never,
                    Ret             = EMailEnvelop.Dsn.Ret,
                    EnvId           = EMailEnvelop.Dsn.EnvIdXText,
                    RecipientDsns   = NotifyNever(EMailEnvelop.Dsn, to),
                    Priority        = EMailEnvelop.Priority
                }, CancellationToken).ConfigureAwait(false);

                ids.Add(id);
                logger.Log(LogLevel.Info, $"MailSender: queued {id} to {domain} ({to.Length} recipient(s))");

            }

            return ids;

        }

        #endregion

        #region SendAsync(EnvelopeFrom, Recipients, Message, ...)

        /// <summary>
        /// Queue a message given as it is to be sent - written by MimeMessageBuilder, signed by
        /// DKIM, PGP/MIME made in a browser - for the given envelope: one queue item per
        /// recipient domain. What is queued is what was given, but for a Return-Path in the header
        /// section: that is a field of the message as it was received, and "A message-originating SMTP
        /// system SHOULD NOT send a message that already contains" one (RFC 5321 §4.4).
        /// </summary>
        /// <param name="EnvelopeFrom">The reverse path (MAIL FROM).</param>
        /// <param name="Recipients">The forward paths (RCPT TO).</param>
        /// <param name="Message">The message, CRLF and all - 7-bit, or the next hop has to offer 8BITMIME.</param>
        /// <param name="Dsn">What delivery status notifications to ask for, or none.</param>
        /// <param name="RequireTls">Whether every hop has to use TLS (RFC 8689).</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        public Task<IReadOnlyList<String>> SendAsync(String               EnvelopeFrom,
                                                     IEnumerable<String>  Recipients,
                                                     String               Message,
                                                     DsnParameters?       Dsn                 = null,
                                                     Boolean              RequireTls          = false,
                                                     CancellationToken    CancellationToken   = default)

            => Queue(EnvelopeFrom, Recipients, SMTPSession.WithoutReturnPath(Message), null, Dsn, RequireTls, CancellationToken);

        /// <summary>
        /// Queue a message given as octets - an 8-bit body in whatever charset it is in -
        /// for the given envelope: signed and sent as exactly these octets, without a Return-Path.
        /// </summary>
        public Task<IReadOnlyList<String>> SendAsync(String               EnvelopeFrom,
                                                     IEnumerable<String>  Recipients,
                                                     Byte[]               Message,
                                                     DsnParameters?       Dsn                 = null,
                                                     Boolean              RequireTls          = false,
                                                     CancellationToken    CancellationToken   = default)

        {
            var octets = SMTPSession.WithoutReturnPath(Message);
            return Queue(EnvelopeFrom, Recipients, Encoding.UTF8.GetString(octets), octets, Dsn, RequireTls, CancellationToken);
        }

        private async Task<IReadOnlyList<String>> Queue(String               EnvelopeFrom,
                                                        IEnumerable<String>  Recipients,
                                                        String               Message,
                                                        Byte[]?              Octets,
                                                        DsnParameters?       Dsn,
                                                        Boolean              RequireTls,
                                                        CancellationToken    CancellationToken)
        {

            var recipients = Recipients.ToList();

            if (recipients.Count == 0)
                throw new ArgumentException("A message without recipients (RCPT TO) goes nowhere.", nameof(Recipients));

            // One without a domain has no server it could go to - and whoever sends the message hears
            // of it now, not when nobody answers.
            if (recipients.FirstOrDefault(recipient => recipient.LastIndexOf('@') is var at && (at < 1 || at == recipient.Length - 1)) is { } nowhere)
                throw new ArgumentException($"The recipient \"{nowhere}\" has no domain it could be sent to.", nameof(Recipients));

            if (Dsn?.EnvIdError is { } envIdError)
                throw new ArgumentException(envIdError, nameof(Dsn));

            // RFC 5321 §4.1.2: ASCII control characters "MUST NOT be used in MAIL or RCPT commands".
            if (SmtpPath.HasControlCharacter(EnvelopeFrom))
                throw new ArgumentException(ControlCharacterInTheEnvelope, nameof(EnvelopeFrom));

            if (recipients.Any(SmtpPath.HasControlCharacter))
                throw new ArgumentException(ControlCharacterInTheEnvelope, nameof(Recipients));

            var ids      = new List<String>();
            var smtpUtf8 = SMTPOutboundClient.NeedsSmtpUtf8(EnvelopeFrom, recipients, Message, Octets);

            foreach (var byDomain in recipients.GroupBy(recipient => Idna.Key(recipient[(recipient.LastIndexOf('@') + 1)..])))
            {

                var id = UUIDv7.Generate().ToString("N");

                await mailQueue.EnqueueAsync(new QueuedMail {
                    Id              = id,
                    EnvelopeFrom    = EnvelopeFrom,
                    EnvelopeTo      = [ .. byDomain ],
                    MessageContent  = Message,
                    MessageOctets   = Octets,
                    TargetDomain    = byDomain.Key,
                    RequireTls      = RequireTls,
                    SmtpUtf8        = smtpUtf8,
                    Notify          = Dsn?.Notify ?? DsnNotify.Never,
                    Ret             = Dsn?.Ret,
                    EnvId           = Dsn?.EnvIdXText,
                    RecipientDsns   = NotifyNever(Dsn, [ .. byDomain ])
                }, CancellationToken).ConfigureAwait(false);

                ids.Add(id);
                logger.Log(LogLevel.Info, $"MailSender: queued {id} to {byDomain.Key} ({byDomain.Count()} recipient(s))");

            }

            return ids;

        }

        #endregion

        #region SendAsync(EMail, ...)

        /// <summary>
        /// Queue the given e-mail for delivery, deriving the SMTP envelope from its <c>From</c>/<c>To</c>
        /// headers. The rich <c>Hermod.Mail</c> builders (e.g. <see cref="HTMLEMailBuilder"/>) convert
        /// implicitly to <see cref="EMail"/>, so a builder can be passed directly. To set transaction
        /// parameters (DSN, priority, REQUIRETLS), construct an <see cref="EMailEnvelop"/> instead:
        /// <c>new EMailEnvelop(mail) { Priority = 4, Dsn = … }</c>.
        /// </summary>
        public Task<IReadOnlyList<String>> SendAsync(EMail              EMail,
                                                     CancellationToken  CancellationToken   = default)

            => SendAsync(
                   new EMailEnvelop(EMail),
                   CancellationToken
               );

        #endregion


        #region SendDirectAsync(EMailEnvelop, ...)  — synchronous direct-to-MX

        /// <summary>
        /// Deliver the given e-mail envelope **directly to each recipient domain's MX now**, waiting
        /// for the receiving server's verdict — no queue, no retries. Use this when you must know
        /// immediately whether the recipient's mail server accepted the message (e.g. a password-reset
        /// or contract e-mail), and accept that a transient failure is the caller's to handle.
        /// One delivery is attempted per recipient domain; the per-domain results are returned.
        /// The envelope carries the transaction parameters (DSN, priority, REQUIRETLS).
        /// </summary>
        /// <param name="EMailEnvelop">A composed e-mail envelope (sender, recipients, message, transaction parameters).</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        /// <exception cref="InvalidOperationException">This sender was created without a direct-delivery client.</exception>
        public async Task<IReadOnlyList<DirectSendResult>> SendDirectAsync(EMailEnvelop       EMailEnvelop,
                                                                           CancellationToken  CancellationToken   = default)
        {

            if (directClient is null)
                throw new InvalidOperationException(
                    "This MailSender has no direct-delivery client. Construct it with an SMTPOutboundClient " +
                    "(the DirectDeliveryClient parameter) to use SendDirectAsync.");

            var from = EMailEnvelop.MailFrom.FirstOrDefault()?.Address.ToString();
            if (String.IsNullOrEmpty(from))
                throw new ArgumentException("The e-mail envelope has no sender (MAIL FROM).", nameof(EMailEnvelop));

            var recipients = EMailEnvelop.RcptTo.ToList();
            if (recipients.Count == 0)
                throw new ArgumentException("The e-mail envelope has no recipients (RCPT TO).", nameof(EMailEnvelop));

            var messageContent = MessageOf(EMailEnvelop);

            var results = new List<DirectSendResult>();

            // RFC 3461 §4.4: an ENVID that cannot be one goes to no next hop - a permanent failure
            // for every recipient domain, before anything is sent.
            if (EMailEnvelop.Dsn.EnvIdError is { } envIdError)
            {

                foreach (var byDomain in recipients.GroupBy(rcpt => Idna.Key(rcpt.Address.Domain.ToString())))
                    results.Add(new DirectSendResult(byDomain.Key,
                                                     [ .. byDomain.Select(rcpt => rcpt.Address.ToString()) ],
                                                     SendResult.OwnPermFail(501, "5.5.4 " + envIdError)));

                logger.Log(LogLevel.Warning, $"MailSender: not sent - {envIdError}");
                return results;

            }

            // Direct-to-MX delivery is per recipient domain (each has its own MX set) - one domain
            // however its name is written (RFC 5321 §2.4, RFC 5890 §2.3.2.1).
            foreach (var byDomain in recipients.GroupBy(rcpt => Idna.Key(rcpt.Address.Domain.ToString())))
            {

                var domain = byDomain.Key;
                var to     = byDomain.Select(rcpt => rcpt.Address.ToString()).ToArray();

                var result = await directClient.SendAsync(domain, from, to, messageContent,
                                                          EMailEnvelop.RequireTls, EMailEnvelop.Dsn, EMailEnvelop.Priority,
                                                          CancellationToken,
                                                          smtpUtf8: SMTPOutboundClient.NeedsSmtpUtf8(from, to, messageContent, null))
                                               .ConfigureAwait(false);

                results.Add(new DirectSendResult(domain, to, result));
                logger.Log(result.Status == SendStatus.Success ? LogLevel.Info : LogLevel.Warning,
                           $"MailSender: direct delivery to {domain} → {result.Status} ({result.ResponseCode} {result.ResponseText})");

            }

            return results;

        }

        #endregion

        #region SendDirectAsync(EMail, RequireTls = false, ...)

        /// <summary>
        /// Deliver the given e-mail directly to its recipients' MX now (envelope derived from the
        /// <c>From</c>/<c>To</c> headers). See <see cref="SendDirectAsync(EMailEnvelop, CancellationToken)"/>.
        /// </summary>
        public Task<IReadOnlyList<DirectSendResult>> SendDirectAsync(EMail              EMail,
                                                                     CancellationToken  CancellationToken   = default)

            => SendDirectAsync(new EMailEnvelop(EMail), CancellationToken);

        #endregion


        #region (private static) NotifyNever(Dsn, Recipients)

        /// <summary>
        /// The DSN of each recipient when the sender asked for NOTIFY=NEVER: a queued message keeps
        /// one message-wide Notify, where Never stands for none given - so an explicit NEVER goes
        /// with each recipient (RFC 3461 §4.1), as a relayed one does. Otherwise none.
        /// </summary>
        private static RecipientDsn[] NotifyNever(DsnParameters? Dsn, IEnumerable<String> Recipients)

            => Dsn?.Notify == DsnNotify.Never
                   ? [ .. Recipients.Select(recipient => new RecipientDsn { Recipient = recipient, Notify = DsnNotify.Never }) ]
                   : [];

        #endregion

    }

}
