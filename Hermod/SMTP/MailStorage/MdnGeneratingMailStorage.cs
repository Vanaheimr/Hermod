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

using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.Server
{

    /// <summary>
    /// An <see cref="IMailStorage"/> decorator that turns the local-delivery step into a minimal
    /// delivery agent: after a message is stored in a local mailbox, it automatically generates a
    /// Message Disposition Notification (read receipt, RFC 8098) for a message that requested one
    /// (via <c>Disposition-Notification-To</c>) and queues it back to the requester - only when the
    /// requester is the message's reverse-path, and nobody else (§2.1: anything else needs the
    /// user's consent, which a delivery agent cannot get).
    ///
    /// The reported disposition is <c>processed</c> with <c>automatic-action</c>: the message was
    /// handled automatically by the delivery agent, NOT displayed by a human — claiming "displayed"
    /// would be false.
    ///
    /// <para>
    /// This is deliberately opt-in and privacy-sensitive: RFC 8098 §2.1 warns that automatically
    /// generated MDNs confirm a live recipient address (a spam/abuse signal) and can create mail loops.
    /// The generated MDN carries <c>Auto-Submitted: auto-replied</c> to guard against reply loops, and
    /// MDN generation is best-effort — it never fails or delays the actual local delivery.
    /// </para>
    /// </summary>
    public sealed class MdnGeneratingMailStorage : IMailStorage
    {

        private readonly IMailStorage        inner;
        private readonly MailSender          sender;
        private readonly ILogger             logger;
        private readonly MessageDisposition  disposition;
        private readonly String?             reportingUAProduct;

        /// <summary>
        /// Wrap <paramref name="Inner"/> so that stored messages requesting a read receipt trigger an
        /// automatic MDN, queued for delivery through <paramref name="Queue"/>.
        /// </summary>
        /// <param name="Inner">The underlying storage that actually persists the message.</param>
        /// <param name="Queue">The outbound queue used to send the generated MDN back to the requester.</param>
        /// <param name="Logger">A logger.</param>
        /// <param name="Disposition">The disposition to report; defaults to processed / automatic.</param>
        /// <param name="ReportingUAProduct">The product name for the MDN's Reporting-UA field.</param>
        public MdnGeneratingMailStorage(IMailStorage         Inner,
                                        IMailQueue           Queue,
                                        ILogger              Logger,
                                        MessageDisposition?  Disposition          = null,
                                        String?              ReportingUAProduct   = null)
        {
            this.inner               = Inner;
            this.sender              = new MailSender(Queue, Logger);
            this.logger              = Logger;
            this.disposition         = Disposition ?? new MessageDisposition(
                                           DispositionActionMode.AutomaticAction,
                                           DispositionSendingMode.SentAutomatically,
                                           MessageDispositionType.Processed);
            this.reportingUAProduct  = ReportingUAProduct;
        }


        public async Task<String> StoreAsync(EMailMessage         message,
                                             String               envelopeFrom,
                                             IEnumerable<String>  envelopeTo,
                                             CancellationToken    ct = default)
        {

            // The actual delivery must always happen and own the return value.
            var path = await inner.StoreAsync(message, envelopeFrom, envelopeTo, ct);

            // MDN generation is a best-effort side effect — never fail or delay local delivery for it.
            try
            {
                await GenerateReadReceiptsAsync(message, envelopeFrom, envelopeTo, ct);
            }
            catch (Exception e)
            {
                logger.Log(LogLevel.Warning, $"Automatic MDN generation failed: {e.Message}");
            }

            return path;

        }


        #region (private static) AsksForReceipt(RawMessage)

        /// <summary>
        /// Whether the header section of the message has a Disposition-Notification-To field:
        /// one look at the start of each header line, before anything is parsed. Most messages
        /// ask for no receipt, and their header - which the sender writes as long as it likes -
        /// need not be read any further.
        /// </summary>
        private static Boolean AsksForReceipt(String RawMessage)
        {

            const String name = "Disposition-Notification-To";

            var position = 0;

            while (position < RawMessage.Length)
            {

                var end  = RawMessage.IndexOf('\n', position);
                if (end < 0)
                    end  = RawMessage.Length;

                var line = RawMessage.AsSpan(position, end - position).TrimEnd('\r');

                // The empty line ends the header section.
                if (line.IsEmpty)
                    return false;

                if (line.StartsWith(name, StringComparison.OrdinalIgnoreCase) &&
                    line[name.Length..].TrimStart(" \t") is [ ':', .. ])
                {
                    return true;
                }

                position = end + 1;

            }

            return false;

        }

        #endregion


        private async Task GenerateReadReceiptsAsync(EMailMessage         message,
                                                     String               envelopeFrom,
                                                     IEnumerable<String>  envelopeTo,
                                                     CancellationToken    ct)
        {

            if (!AsksForReceipt(message.RawMessage))
                return;

            var mail = EMail.Parse(message.RawMessage.Split(["\r\n", "\n"], StringSplitOptions.None));

            if (!mail.IsReadReceiptRequested)
                return;

            // RFC 8098 §2.1: "MDNs MUST NOT be sent automatically if the address in the
            // Disposition-Notification-To header field differs from the address in the
            // Return-Path header field", and "Confirmation from the user MUST be obtained (or no
            // MDN sent) if there is no Return-Path header field in the message or if there is
            // more than one distinct address in the Disposition-Notification-To header field".
            // Nobody can be asked here, so no MDN: an address the reverse-path does not vouch
            // for may be a third party to be flooded with receipts (§6.4).
            var reversePath = DispositionNotification.ReversePath(envelopeFrom);
            var requesters  = DispositionNotification.Requesters(mail.DispositionNotificationTo);

            if (reversePath is null || requesters.Count != 1 || !DispositionNotification.SameAddress(requesters[0].Address, reversePath))
            {
                logger.Log(LogLevel.Info, $"No automatic MDN: {requesters.Count} requester(s), and the reverse-path <{envelopeFrom}> must be the only one (RFC 8098 §2.1)");
                return;
            }

            // One MDN per local recipient — each mailbox reports its own disposition (RFC 8098).
            // RFC 8098 §2.1: "A user agent MUST NOT issue more than one MDN on behalf of each
            // particular recipient" - a recipient the client named in two RCPT commands is one,
            // compared as §2.1 compares addresses.
            var reported = new List<String>();

            foreach (var recipient in envelopeTo)
            {

                if (reported.Any(address => DispositionNotification.SameAddress(address, recipient)))
                    continue;

                reported.Add(recipient);

                // RFC 8098 §3: "Multiple MDNs may be generated as a result of one message
                // submission, one per recipient" - a recipient that cannot report goes without its
                // MDN, and the recipients after it do not.
                if (!SimpleEMailAddress.TryParse(recipient, out var reporterAddress))
                {
                    logger.Log(LogLevel.Info, $"No automatic MDN for <{recipient}>: not an address an MDN can be sent from");
                    continue;
                }

                var reporter = (EMailAddress) reporterAddress;
                var mdn      = mail.CreateReadReceipt(reporter, disposition, reportingUAProduct);

                if (mdn is null)
                    continue;

                // RFC 8098 §3: "The envelope sender address (i.e., SMTP "MAIL FROM") of the MDN
                // MUST be null (<>), specifying that no Delivery Status Notification messages nor
                // other messages indicating successful or unsuccessful delivery are to be sent in
                // response to an MDN" - not the recipient's address, which the From: of the MDN is.
                await sender.SendAsync(EnvelopeFrom:       "",
                                       Recipients:         [ requesters[0].Address ],
                                       Message:            String.Join("\r\n", mdn.ToText(IncludeBcc: false)),
                                       CancellationToken:  ct);

                logger.Log(LogLevel.Info, $"Queued automatic MDN from {recipient} to {requesters[0].Address}");

            }

        }

    }

}
