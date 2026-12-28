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

using System.Text;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// The reports a relay owes the sender of a message (RFC 3461 §5.2, RFC 5321 §6.1): a "failed"
    /// DSN when it cannot deliver, a "delayed" one while it keeps trying, a "relayed" one when the
    /// next hop will not report delivery. Each is a DSN (RFC 3464), sent to the reverse-path with
    /// a null reverse-path of its own (RFC 3461 §6.1), for the recipients that asked for it.
    /// </summary>
    public sealed class BounceHandler(SMTPServerConfig config, IMailQueue queue, ILogger logger)
    {

        /// <summary>
        /// Generate and queue a "failed" DSN for a message that cannot be delivered - refused, or
        /// given up on after its retries. One report covers the recipients of the message that
        /// did not leave FAILURE out of their NOTIFY (RFC 3461 §5.2.6).
        /// </summary>
        public async Task SendBounceAsync(
            QueuedMail          originalMail,
            SendResult          failureResult,
            CancellationToken   ct = default)
        {

            // RFC 3461 §6 NOTE: "A DSN MUST NOT be returned to the sender for any message for which the
            // return address from the SMTP MAIL command was NULL" - which is also what keeps reports
            // from looping, since every report goes out with a null reverse-path. What the message
            // says about itself does not count: a message that mentions "multipart/report" or quotes
            // a bounce is owed its report like any other (RFC 5321 §6.1).
            if (IsNullReversePath(originalMail.EnvelopeFrom))
            {
                logger.Log(LogLevel.Debug, $"No bounce for {originalMail.Id}: its reverse-path is null");
                return;
            }

            var recipients = originalMail.EnvelopeTo.
                                 Select(recipient => DsnOf(originalMail, recipient)).
                                 Where (recipient => recipient.ReportsFailure).
                                 Select(recipient => Outcome(recipient, failureResult, DsnAction.Failed)).
                                 ToList();

            if (recipients.Count == 0)
            {
                logger.Log(LogLevel.Debug, $"No bounce for {originalMail.Id}: NOTIFY did not ask for one");
                return;
            }

            await EnqueueReportAsync(originalMail, originalMail.QueuedAt, recipients, "bounce", ct);

            logger.Log(LogLevel.Info, $"Queued bounce message for {originalMail.EnvelopeFrom}");

        }

        /// <summary>
        /// Generate and queue a "relayed" status notification (RFC 3461) after handing a message to the
        /// next hop, but only when the sender requested NOTIFY=SUCCESS AND the next hop did not advertise
        /// DSN. If it did, that server takes over the delivered-DSN responsibility (RFC 3461 §5.3.1) and
        /// we must not also notify, to avoid a duplicate. Only the recipients that asked are reported
        /// on (§5.2.2 (b), (e)). No-op otherwise.
        /// </summary>
        public async Task SendRelayNotificationAsync(
            QueuedMail          mail,
            Boolean             remoteSupportsDsn,
            CancellationToken   ct = default)
        {

            if (remoteSupportsDsn || IsNullReversePath(mail.EnvelopeFrom))
                return;

            var reply      = mail.RemoteResponse is { } response ? DsnGenerator.Reply(250, response) : null;
            var recipients = mail.EnvelopeTo.
                                 Select(recipient => DsnOf(mail, recipient)).
                                 Where (recipient => recipient.ReportsSuccess).
                                 Select(recipient => new DsnRecipient(recipient.Recipient,
                                                                      DsnAction.Relayed,
                                                                      "2.0.0",
                                                                      recipient.OriginalRecipient,
                                                                      mail.RemoteMx,
                                                                      reply is not null ? $"smtp; {reply}" : null,
                                                                      Timestamp.Now)).
                                 ToList();

            if (recipients.Count == 0)
                return;

            await EnqueueReportAsync(mail, mail.QueuedAt, recipients, "dsn", ct);

            logger.Log(LogLevel.Info, $"Queued relayed DSN for {mail.EnvelopeFrom}");

        }

        /// <summary>
        /// Generate and queue a "delivered" status notification (RFC 3461 §5.2.2) for a queued
        /// message this server delivered itself - into its own mail store (LocalDelivery) - for the
        /// recipients that requested NOTIFY=SUCCESS. No Remote-MTA and no Diagnostic-Code (RFC 3464
        /// §2.3.5, §2.3.6): no MTA took the message, and none answered. No-op otherwise.
        /// </summary>
        /// <param name="mail">The message, stored here.</param>
        /// <param name="ct">A cancellation token.</param>
        public async Task SendDeliveredNotificationAsync(
            QueuedMail          mail,
            CancellationToken   ct = default)
        {

            if (IsNullReversePath(mail.EnvelopeFrom))
                return;

            var recipients = mail.EnvelopeTo.
                                 Select(recipient => DsnOf(mail, recipient)).
                                 Where (recipient => recipient.ReportsSuccess).
                                 Select(recipient => new DsnRecipient(recipient.Recipient, DsnAction.Delivered, "2.0.0",
                                                                      recipient.OriginalRecipient, LastAttemptDate: Timestamp.Now)).
                                 ToList();

            if (recipients.Count == 0)
                return;

            await EnqueueReportAsync(mail, mail.QueuedAt, recipients, "dsn", ct);

            logger.Log(LogLevel.Info, $"Queued delivered DSN for {mail.EnvelopeFrom} ({String.Join(", ", recipients.Select(recipient => recipient.Recipient))})");

        }

        /// <summary>
        /// Generate and queue positive "delivered" status notifications (RFC 3461) after a message was
        /// finally delivered to one or more local mailboxes, for each recipient that requested
        /// NOTIFY=SUCCESS. No-op otherwise.
        /// </summary>
        /// <param name="priority">The MT-PRIORITY of the message (RFC 6710), which its report is sent with.</param>
        public Task SendLocalDeliveryNotificationAsync(
            String                     envelopeFrom,
            IEnumerable<RecipientDsn>  localRecipients,
            String                     originalMessage,
            String?                    envId,
            DsnRet?                    ret,
            CancellationToken          ct        = default,
            SByte                      priority  = MtPriority.Default)

            => SendLocalDeliveryNotificationAsync(envelopeFrom, localRecipients, originalMessage, null, envId, ret, ct, priority);

        /// <summary>
        /// The same for a message given as the octets that arrived.
        /// </summary>
        /// <param name="priority">The MT-PRIORITY of the message (RFC 6710), which its report is sent with.</param>
        public Task SendLocalDeliveryNotificationAsync(
            String                     envelopeFrom,
            IEnumerable<RecipientDsn>  localRecipients,
            Byte[]                     originalOctets,
            String?                    envId,
            DsnRet?                    ret,
            CancellationToken          ct        = default,
            SByte                      priority  = MtPriority.Default)

            => SendLocalDeliveryNotificationAsync(envelopeFrom, localRecipients, Encoding.UTF8.GetString(originalOctets), originalOctets, envId, ret, ct, priority);

        private async Task SendLocalDeliveryNotificationAsync(
            String                     envelopeFrom,
            IEnumerable<RecipientDsn>  localRecipients,
            String                     originalMessage,
            Byte[]?                    originalOctets,
            String?                    envId,
            DsnRet?                    ret,
            CancellationToken          ct,
            SByte                      priority)
        {

            if (IsNullReversePath(envelopeFrom))
                return;

            var recipients = localRecipients.
                                 Where (recipient => recipient.ReportsSuccess).
                                 Select(recipient => new DsnRecipient(recipient.Recipient, DsnAction.Delivered, "2.0.0",
                                                                      recipient.OriginalRecipient, LastAttemptDate: Timestamp.Now)).
                                 ToList();

            if (recipients.Count == 0)
                return;

            var generator = new DsnGenerator(config);

            if (originalOctets is not null)
                await EnqueueReportAsync(generator.GenerateOctets(envelopeFrom, envId, ret, Timestamp.Now, originalOctets, recipients), envelopeFrom, "dsn", ct, priority: priority);
            else
                await EnqueueReportAsync(generator.Generate(envelopeFrom, envId, ret, Timestamp.Now, originalMessage, recipients), envelopeFrom, "dsn", ct, priority: priority);

            logger.Log(LogLevel.Info, $"Queued delivered DSN for {envelopeFrom} ({String.Join(", ", recipients.Select(recipient => recipient.Recipient))})");

        }

        /// <summary>
        /// Generate and queue a "delayed" DSN (RFC 3461 §5.2.5) for a message still in the queue, for
        /// the recipients that did not leave DELAY out of their NOTIFY. When to send one is the
        /// caller's decision (QueueProcessorConfig.DelayNotificationAfter).
        /// </summary>
        /// <param name="mail">The message still being tried.</param>
        /// <param name="lastResult">The answer to the last attempt, when there was one.</param>
        /// <param name="ct">A cancellation token.</param>
        /// <param name="giveUpAfter">The time in the queue after which the message is given up on
        /// (QueueProcessorConfig.GiveUpAfter); by default RetryCalculator.MaxQueueTime.</param>
        public async Task SendDelayNotificationAsync(
            QueuedMail          mail,
            SendResult?         lastResult   = null,
            CancellationToken   ct           = default,
            TimeSpan?           giveUpAfter  = null)
        {

            if (IsNullReversePath(mail.EnvelopeFrom))
                return;

            var result     = lastResult ?? SendResult.TempFail(mail.LastError ?? "not yet delivered");
            var retryUntil = mail.QueuedAt + (giveUpAfter ?? RetryCalculator.MaxQueueTime);
            var recipients = mail.EnvelopeTo.
                                 Select(recipient => DsnOf(mail, recipient)).
                                 Where (recipient => recipient.ReportsDelay).
                                 Select(recipient => Outcome(recipient, result, DsnAction.Delayed) with { WillRetryUntil = retryUntil }).
                                 ToList();

            if (recipients.Count == 0)
                return;

            await EnqueueReportAsync(mail, mail.QueuedAt, recipients, "delay", ct);

            logger.Log(LogLevel.Info, $"Queued delay notification for {mail.EnvelopeFrom}");

        }


        #region Helpers

        /// <summary>
        /// A report on a queued message - with the octets of the message, when it has them:
        /// an 8-bit message in another charset than UTF-8 is returned as it was sent.
        /// </summary>
        /// <remarks>
        /// RFC 8689 §5: the report on a message that requires TLS "MUST be protected in the same
        /// manner as the original message. All non-delivery messages resulting from messages with
        /// the REQUIRETLS SMTP option, whether resulting from a REQUIRETLS error or some other
        /// issue, MUST also specify the REQUIRETLS SMTP option" - and "If a REQUIRETLS message is
        /// bounced, the server MUST behave as if RET=HDRS was present ... If both RET=FULL and
        /// REQUIRETLS are present, the RET=FULL MUST be disregarded".
        /// RFC 6710 §4.6: an MTA that generates a delivery report "SHOULD use the priority value
        /// of the message as the priority of the generated delivery report".
        /// </remarks>
        private Task EnqueueReportAsync(QueuedMail mail, DateTimeOffset arrival, IReadOnlyList<DsnRecipient> recipients, String kind, CancellationToken ct)
        {

            var ret = mail.RequireTls ? DsnRet.Hdrs : mail.Ret;

            return mail.MessageOctets is { } octets
                       ? EnqueueReportAsync(new DsnGenerator(config).GenerateOctets(mail.EnvelopeFrom, mail.EnvId, ret, arrival, octets, recipients), mail.EnvelopeFrom, kind, ct, mail.RequireTls, mail.Priority)
                       : EnqueueReportAsync(new DsnGenerator(config).Generate(mail.EnvelopeFrom, mail.EnvId, ret, arrival, mail.MessageContent, recipients), mail.EnvelopeFrom, kind, ct, mail.RequireTls, mail.Priority);

        }

        private Task EnqueueReportAsync(Byte[] dsnOctets, String originalSender, String kind, CancellationToken ct, Boolean requireTls = false, SByte priority = MtPriority.Default)
            => queue.EnqueueAsync(new QueuedMail
               {
                   Id              = $"{kind}-{UUIDv7.Generate():N}",
                   EnvelopeFrom    = "",
                   EnvelopeTo      = [originalSender],
                   MessageContent  = Encoding.UTF8.GetString(dsnOctets),
                   MessageOctets   = dsnOctets,
                   TargetDomain    = ExtractDomain(originalSender),
                   QueuedAt        = Timestamp.Now,
                   NextRetry       = Timestamp.Now,
                   RequireTls      = requireTls,
                   Priority        = priority,
                   IsReport        = true
               }, ct);

        // RFC 3461 §6.1: a report has a null reverse-path, and goes to the reverse-path of the
        // message it reports on. No RET, and no NOTIFY but NEVER - none here. RFC 6710 §4.6: it
        // goes with the priority of that message.
        private Task EnqueueReportAsync(String dsnMessage, String originalSender, String kind, CancellationToken ct, Boolean requireTls = false, SByte priority = MtPriority.Default)
            => queue.EnqueueAsync(new QueuedMail
               {
                   Id              = $"{kind}-{UUIDv7.Generate():N}",
                   EnvelopeFrom    = "",
                   EnvelopeTo      = [originalSender],
                   MessageContent  = dsnMessage,
                   TargetDomain    = ExtractDomain(originalSender),
                   QueuedAt        = Timestamp.Now,
                   NextRetry       = Timestamp.Now,
                   RequireTls      = requireTls,
                   Priority        = priority,
                   IsReport        = true
               }, ct);

        /// <summary>
        /// The DSN request of one recipient: as it was received with the message, or - for a message
        /// of our own (MailSender) - the message-wide NOTIFY, where Never means none was given.
        /// </summary>
        private static RecipientDsn DsnOf(QueuedMail mail, String recipient)

            => mail.RecipientDsns.FirstOrDefault(recipientDsn => recipientDsn.Recipient == recipient)
                   ?? new RecipientDsn {
                          Recipient  = recipient,
                          Notify     = mail.Notify == DsnNotify.Never ? null : mail.Notify
                      };

        /// <summary>
        /// One recipient's entry for a report on a failed or delayed attempt: the next hop's answer
        /// to its RCPT when there was one, else the answer to the attempt - its status code
        /// (RFC 3461 §6.3 (g)), and the reply as it was (§6.3 (i)).
        /// </summary>
        /// <remarks>
        /// What this host found out itself is no reply: the "smtp" diagnostic-type "is to be used
        /// when reporting SMTP reply-codes" (RFC 3461 §9.2), and "the presence of a Remote-MTA field
        /// indicates that the Diagnostic Code was issued by the Remote MTA. The absence of a
        /// Remote-MTA indicates that the Diagnostic Code was issued by the Reporting MTA" (RFC 3464
        /// §2.3.6). It is reported with a type of this host's own, and without a Remote-MTA.
        /// </remarks>
        private static DsnRecipient Outcome(RecipientDsn recipient, SendResult result, DsnAction action)
        {

            var outcome = result.Recipients.FirstOrDefault(outcome => outcome.Recipient == recipient.Recipient);
            var code    = outcome?.Code ?? result.ResponseCode;
            var text    = outcome is not null ? outcome.Reply ?? outcome.Text : result.ResponseText;
            var reply   = outcome is null && result.OwnFinding
                              ? null
                              : DsnGenerator.Reply(code, text);

            return new DsnRecipient(recipient.Recipient,
                                    action,
                                    DsnGenerator.StatusOf(code, text, Permanent: result.Status == SendStatus.PermFail),
                                    recipient.OriginalRecipient,
                                    reply is not null ? result.RemoteMx : null,
                                    reply is not null ? $"smtp; {reply}" : $"X-Hermod; {text}",
                                    Timestamp.Now);

        }

        private static Boolean IsNullReversePath(String? reversePath)
            => String.IsNullOrEmpty(reversePath) || reversePath == "<>";

        private static string ExtractDomain(string email)
        {
            var atIndex = email.LastIndexOf('@');
            if (atIndex > 0 && atIndex < email.Length - 1)
            {
                var domain = email[(atIndex + 1)..];
                // Remove any trailing >
                return domain.TrimEnd('>');
            }
            return email;
        }

        #endregion

    }

}
