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
using System.Text.RegularExpressions;
using System.Threading.Channels;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// Event-based queue processor using Channel&lt;T&gt; for zero-latency delivery.
    /// No polling - reacts immediately when new mail is queued.
    /// </summary>
    public sealed partial class QueueProcessor : IAsyncDisposable
    {

        private readonly IMailQueue                                    mailQueue;
        private readonly SMTPOutboundClient                            smtpOutboundClient;
        private readonly BounceHandler                                 bounceHandler;
        private readonly QueueProcessorConfig                          queueProcessorConfig;
        private readonly ILogger                                       logger;

        private readonly SemaphoreSlim                                 _deliverySemaphore;
        private readonly ConcurrentDictionary<String, DateTimeOffset>  _domainLastSend           = new();
        private readonly ConcurrentDictionary<String, Int32>           _domainSendCount          = new();
        private readonly ConcurrentDictionary<String, Boolean>         _processingIds            = new();

        // The deliveries under way: StopAsync waits for them.
        private readonly ConcurrentDictionary<Task, Boolean>           _deliveries               = new();

        // The destinations that failed at their last attempt, by Idna.Key of the target domain.
        private readonly Dictionary<String, FailedDestination>         _failedDestinations       = [];

        /// <summary>
        /// A destination that failed: not tried again before Until - unless a message is trying
        /// it right now (Probing).
        /// </summary>
        /// <param name="Until">When the destination is tried again: when the message that failed there is due.</param>
        /// <param name="Result">How it failed.</param>
        /// <param name="Probing">Whether a message is trying it right now.</param>
        private sealed record FailedDestination(DateTimeOffset  Until,
                                                SendResult      Result,
                                                Boolean         Probing);

        // What the queue does not know yet, since it could not be written: by the id of the message,
        // which stays in _processingIds until it is.
        private readonly ConcurrentDictionary<String, Unwritten>       _unwritten                = new();

        /// <summary>
        /// What is to be written of a message, in this order: the reports its sender is owed, the
        /// copies for some of its recipients, and what became of it. What is written is taken off,
        /// so that none of it is written twice when a later one fails.
        /// </summary>
        /// <param name="mail">The message.</param>
        /// <param name="steps">What is to be written.</param>
        private sealed class Unwritten(QueuedMail mail, params IEnumerable<Func<Task>> steps)
        {
            public QueuedMail         Mail   { get; } = mail;
            public Queue<Func<Task>>  Steps  { get; } = new (steps);
        }

        /// <summary>
        /// How long a message waits while another one tries its destination.
        /// </summary>
        private static readonly TimeSpan ProbeWait = TimeSpan.FromMinutes(1);

        private CancellationTokenSource? _cts;
        private Task?                    _newMailTask;
        private Task?                    _retryCheckTask;

        public Boolean  IsRunning { get; private set; }

        /// <summary>
        /// A queued message changed: it is being delivered, deferred, delivered or failed - or
        /// a copy was queued for the recipients that refused it for now. Called after the queue
        /// knows; what a handler throws is logged and changes nothing.
        /// </summary>
        public event Action<QueuedMail>? OnStatusChanged;

        /// <summary>
        /// Where a queued message for one of this server's own domains goes: into its own mail
        /// store, not out through the SMTP client. A bounce, a DSN, a delay notice or a report
        /// made here for one of its own senders is queued like any other message - and the MX of
        /// its domain is this server, which refuses it as a routing loop, or a smart host carries
        /// it away. Null: every message goes out, as before.
        /// </summary>
        public LocalDelivery?  LocalDelivery  { get; set; }

        public UInt32   ActiveDeliveries
            => queueProcessorConfig.MaxConcurrentDeliveries - (UInt32) _deliverySemaphore.CurrentCount;

        public QueueProcessor(IMailQueue             MailQueue,
                              SMTPOutboundClient     SMTPOutboundClient,
                              BounceHandler          BounceHandler,
                              QueueProcessorConfig?  QueueProcessorConfig,
                              ILogger                Logger)
        {

            this.mailQueue             = MailQueue;
            this.smtpOutboundClient    = SMTPOutboundClient;
            this.bounceHandler         = BounceHandler;
            this.queueProcessorConfig  = QueueProcessorConfig ?? new QueueProcessorConfig();
            this.logger                = Logger;
            this._deliverySemaphore    = new SemaphoreSlim((Int32) queueProcessorConfig.MaxConcurrentDeliveries);

        }

        public Task StartAsync(CancellationToken ct = default)
        {

            if (IsRunning)
                return Task.CompletedTask;

            _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);

            // Start two parallel consumers:
            // 1. New mail consumer - reacts immediately to new mails
            // 2. Retry check consumer - handles deferred mails ready for retry
            _newMailTask    = ConsumeNewMailsAsync(_cts.Token);
            _retryCheckTask = ConsumeRetryChecksAsync(_cts.Token);

            IsRunning = true;

            logger.Log(LogLevel.Info, $"Queue processor started (event-based, max {queueProcessorConfig.MaxConcurrentDeliveries} concurrent)");

            return Task.CompletedTask;

        }

        /// <summary>
        /// Take no more messages, cut short the attempts under way, and return when what follows
        /// them is written: a message whose attempt was cut short waits for the next start, and one
        /// the next hop has answered is noted as delivered, deferred or failed, with its reports and
        /// retries in the queue. What the queue cannot take now either is said in the log. Do not
        /// wait for it in a handler of OnStatusChanged: it waits for that handler.
        /// </summary>
        public async Task StopAsync()
        {

            if (!IsRunning)
                return;

            logger.Log(LogLevel.Info, "Stopping queue processor...");

            _cts?.Cancel();

            // Wait for both consumers to complete
            var tasks = new List<Task>();
            if (_newMailTask is not null) tasks.Add(_newMailTask);
            if (_retryCheckTask is not null) tasks.Add(_retryCheckTask);

            try
            {
                await Task.WhenAll(tasks);
            }
            catch (OperationCanceledException)
            {
                // Expected
            }

            // The consumers start no more of them.
            await Task.WhenAll(_deliveries.Keys);

            // The last chance for what could not be written so far.
            await WriteUnwrittenAsync();

            foreach (var unwritten in _unwritten.Values)
                logger.Log(LogLevel.Error, $"What became of {unwritten.Mail.Id} is not in the queue: when the queue is opened again, the message is tried again");

            IsRunning = false;
            logger.Log(LogLevel.Info, "Queue processor stopped");

        }

        /// <summary>
        /// Consumes new mails from the channel - zero latency delivery
        /// </summary>
        private async Task ConsumeNewMailsAsync(CancellationToken ct)
        {

            logger.Log(LogLevel.Debug, "New mail consumer started");

            try
            {
                await foreach (var mail in mailQueue.NewMailReader.ReadAllAsync(ct))
                {

                    // New in the queue, but not to be tried yet: a retry for some recipients of
                    // another message (MixedOutcomeOf). The retry check finds it when it
                    // is due.
                    if (mail.Status == QueueItemStatus.Deferred && mail.NextRetry > Timestamp.Now)
                        continue;

                    await TakeAsync(mail, IsNew: true, ct);

                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                logger.Log(LogLevel.Debug, "New mail consumer stopped");
            }
            catch (ChannelClosedException)
            {
                logger.Log(LogLevel.Debug, "New mail channel closed");
            }

        }

        /// <summary>
        /// Consumes retry check signals - handles deferred mails
        /// </summary>
        private async Task ConsumeRetryChecksAsync(CancellationToken ct)
        {

            logger.Log(LogLevel.Debug, "Retry check consumer started");

            try
            {
                await foreach (var _ in mailQueue.RetryCheckReader.ReadAllAsync(ct))
                {
                    try
                    {
                        await ProcessDeferredMailsAsync(ct);
                    }
                    catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested)
                    {
                        // The queue could not be read this time. The next check comes, for every message.
                        logger.Log(LogLevel.Error, $"The queue could not be looked through for messages that are due: {e.Message}");
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                logger.Log(LogLevel.Debug, "Retry check consumer stopped");
            }
            catch (ChannelClosedException)
            {
                logger.Log(LogLevel.Debug, "Retry check channel closed");
            }

        }

        /// <summary>
        /// How many messages that are due are taken at one look at the queue.
        /// </summary>
        private const Int32 MaxRetriesPerCheck = 50;

        /// <summary>
        /// Take the messages that are due. RFC 5321 §4.5.4.1: "mail that cannot be transmitted
        /// immediately MUST be queued and periodically retried by the sender" - so the limit is one
        /// of those that are taken. A message whose domain has to wait stays due, and is among the
        /// first at the next look again: counted, the backlog of one domain would keep the mail for
        /// every other one from its retry.
        /// </summary>
        private async Task ProcessDeferredMailsAsync(CancellationToken ct)
        {

            ResetDomainCounters();

            await WriteUnwrittenAsync(ct);

            var deferredMails = await mailQueue.GetDueAsync(ct);

            if (deferredMails.Count == 0)
                return;

            logger.Log(LogLevel.Debug, $"Processing {deferredMails.Count} deferred mails");

            var taken = 0;

            foreach (var due in deferredMails)
            {

                if (ct.IsCancellationRequested || taken >= MaxRetriesPerCheck)
                    break;

                if (!CanSendToDomain(due.TargetDomain) || _processingIds.ContainsKey(due.Id))
                    continue;

                // Read only now that it is taken - and it may have been delivered since.
                var mail = due.Mail ?? await mailQueue.GetByIdAsync(due.Id, ct);

                if (mail is not { Status: QueueItemStatus.Pending or QueueItemStatus.Deferred } ||
                    mail.NextRetry > Timestamp.Now)
                    continue;

                await TakeAsync(mail, IsNew: false, ct);
                taken++;

            }

        }

        /// <summary>
        /// Deliver a message that is due - unless that is under way, or its domain or its
        /// destination has to wait. Never throws: the consumers go on with the next message,
        /// whatever becomes of this one.
        /// </summary>
        /// <param name="mail">The message.</param>
        /// <param name="IsNew">Whether it is new, or was found when the queue was looked through.</param>
        /// <param name="ct">The token of StopAsync.</param>
        private async Task TakeAsync(QueuedMail mail, Boolean IsNew, CancellationToken ct)
        {

            // Skip if already being processed (deduplication)
            if (!_processingIds.TryAdd(mail.Id, true))
            {
                if (IsNew)
                    logger.Log(LogLevel.Debug, $"Skipping duplicate: {mail.Id}");
                return;
            }

            try
            {

                // Check domain rate limiting
                if (!CanSendToDomain(mail.TargetDomain))
                {

                    // One that was found is found again at the next check; a new one is deferred.
                    if (!IsNew)
                    {
                        Release(mail);
                        return;
                    }

                    logger.Log(LogLevel.Debug, $"Rate limited, deferring: {mail.Id} to {mail.TargetDomain}");

                    mail.Status     = QueueItemStatus.Deferred;
                    mail.NextRetry  = Timestamp.Now.AddSeconds(queueProcessorConfig.DomainCooldownSeconds);

                    if (await WriteAsync(new Unwritten(mail, () => UpdateAsync(mail))))
                        Release(mail);

                    return;

                }

                // A destination that failed at its last attempt is not tried again at once.
                if (await HeldBackAsync(mail))
                    return;

            }
            catch (Exception e)
            {
                logger.Log(LogLevel.Error, $"{mail.Id} could not be taken from the queue: {e.Message}");
                Release(mail);
                return;
            }

            // Start delivery in background, with semaphore control
            StartDelivery(mail, ct);

        }

        /// <summary>
        /// Nothing is under way for the message any more: it may be taken from the queue again.
        /// </summary>
        private void Release(QueuedMail mail)
            => _processingIds.TryRemove(mail.Id, out _);

        private void StartDelivery(QueuedMail mail, CancellationToken ct)
        {

            var delivery = DeliverWithSemaphoreAsync(mail, ct);

            _deliveries.TryAdd(delivery, true);
            delivery.ContinueWith(done => _deliveries.TryRemove(done, out _),
                                  CancellationToken.None,
                                  TaskContinuationOptions.ExecuteSynchronously,
                                  TaskScheduler.Default);

        }

        /// <summary>
        /// Deliver the message when one of the concurrent deliveries is free. Never throws: nobody
        /// but StopAsync waits for it.
        /// </summary>
        private async Task DeliverWithSemaphoreAsync(QueuedMail mail, CancellationToken ct)
        {

            // Whether the queue knows what became of the message.
            var written = true;

            try
            {

                await _deliverySemaphore.WaitAsync(ct);

                try
                {
                    written = await DeliverMailAsync(mail, ct);
                }
                finally
                {
                    _deliverySemaphore.Release();
                }

            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                // Stopped before its turn came: the message waits as it is.
            }
            catch (Exception e)
            {
                logger.Log(LogLevel.Error, $"Delivery of {mail.Id} failed: {e.Message}");
            }
            finally
            {
                if (written)
                    Release(mail);
            }

        }

        /// <summary>
        /// Try the message once, and write what became of it.
        /// </summary>
        /// <returns>Whether that is in the queue: false when it is still to be written (_unwritten).</returns>
        private async Task<Boolean> DeliverMailAsync(QueuedMail mail, CancellationToken ct)
        {

            RecordDomainSend(mail.TargetDomain);

            // Mark as processing. No attempt when that cannot be written: it is the message's
            // state in the queue that says it may have been sent. Not to be able to is no failure
            // of the message, which waits as it did.
            var waiting = mail.Status;

            try
            {
                mail.Status = QueueItemStatus.Processing;
                await UpdateAsync(mail);
            }
            catch (Exception e)
            {

                logger.Log(LogLevel.Warning, $"{mail.Id} is not tried now, since that could not be written to the queue: {e.Message}");

                mail.Status = waiting;
                LeaveDestination(mail);

                return await WriteAsync(new Unwritten(mail, () => UpdateAsync(mail)));

            }

            SendResult result;
            Unwritten  outcome;

            try
            {

                logger.Log(LogLevel.Info, $"→ Delivering {mail.Id} to {mail.TargetDomain} (attempt {mail.RetryCount + 1})");

                var local  = LocalDelivery is { } localDelivery && localDelivery.IsLocalDomain(mail.TargetDomain)
                                 ? localDelivery
                                 : null;

                result     = local is not null

                    ? await local.DeliverAsync(mail, ct)

                    : await smtpOutboundClient.SendAsync(
                    mail.TargetDomain,
                    mail.EnvelopeFrom,
                    mail.EnvelopeTo,
                    mail.MessageContent,
                    mail.RequireTls,
                    // A queued Notify of Never is none given; a NOTIFY=NEVER is in RecipientDsns.
                    // The ENVID is the xtext as it was received or queued, and goes as it is.
                    new DsnParameters(mail.Notify == DsnNotify.Never ? null : mail.Notify, mail.Ret) { ReceivedEnvId = mail.EnvId },
                    mail.Priority,
                    ct,
                    mail.RecipientDsns,
                    mail.MessageOctets,
                    mail.SmtpUtf8,
                    mail.IsReport,
                    mail.IsTlsReport
                );

                // The SMTP client reports an attempt that was cut short as one that failed. It said
                // nothing of the message, and does not count.
                if (ct.IsCancellationRequested && result.OwnFinding && result.Status != SendStatus.Success)
                    throw new OperationCanceledException(ct);

                outcome = OutcomeOf(mail, result, DeliveredHere: local is not null);

            }
            catch (Exception ex)
            {

                // What the attempt said of its destination is not known: the next message may try it.
                lock (_failedDestinations)
                {
                    if (_failedDestinations.TryGetValue(Idna.Key(mail.TargetDomain), out var failed) && failed.Probing)
                        _failedDestinations.Remove(Idna.Key(mail.TargetDomain));
                }

                // The queue is being stopped, and the attempt was cut short: no failure of the
                // message, which waits for the next start.
                if (ct.IsCancellationRequested)
                {

                    logger.Log(LogLevel.Info, $"Delivery of {mail.Id} was cut short ({ex.Message}): it is tried again at the next start");

                    mail.Status    = QueueItemStatus.Pending;
                    mail.NextRetry = Timestamp.Now;

                    return await WriteAsync(new Unwritten(mail, () => UpdateAsync(mail)));

                }

                logger.Log(LogLevel.Error, $"Delivery exception for {mail.Id}: {ex.Message}");

                mail.LastError = ex.Message;
                mail.RetryCount++;

                // An attempt that failed with an error - a mail store that cannot take the message,
                // a disk that is full - failed for now, as one a 4yz reply refused, and is given up
                // on as that one is: RFC 5321 §4.5.4.1, "Retries continue until the message is
                // transmitted or the sender gives up", and §6.1, "If there is a delivery failure
                // after acceptance of a message, the receiver-SMTP MUST formulate and mail a
                // notification message".
                if (RetryCalculator.ShouldGiveUp(mail, queueProcessorConfig.MaxRetries, queueProcessorConfig.GiveUpAfter))
                {

                    logger.Log(LogLevel.Warning,
                        $"✗ Giving up on {mail.Id} after {mail.RetryCount} attempts: {mail.LastError}");

                    mail.Status = QueueItemStatus.Failed;

                    return await WriteAsync(new Unwritten(mail,
                                                          () => bounceHandler.SendBounceAsync(mail, SendResult.TempFail(ex.Message)),
                                                          () => UpdateAsync(mail)));

                }

                mail.NextRetry = RetryCalculator.GetNextRetryTime(mail.RetryCount, queueProcessorConfig.RetryIntervals);
                mail.Status = QueueItemStatus.Deferred;

                return await WriteAsync(new Unwritten(mail, () => UpdateAsync(mail)));

            }

            var written = await WriteAsync(outcome);

            NoteDestination(mail, result);

            return written;

        }

        /// <summary>
        /// Write what is to be written of a message. What cannot be - the disk is full, somebody
        /// has the file open - is kept, and written at a later retry check. Never throws.
        /// </summary>
        /// <remarks>
        /// RFC 5321 §6.1: a server that accepted a message "MUST NOT lose the message for frivolous
        /// reasons, such as because the host later crashes or because of a predictable resource
        /// shortage". In the queue, a message whose outcome was not written is still being
        /// delivered, and no retry check looks at one of those; and to try it again would send
        /// one that has arrived a second time.
        /// </remarks>
        /// <returns>Whether all of it is written.</returns>
        private async Task<Boolean> WriteAsync(Unwritten Unwritten)
        {

            try
            {
                while (Unwritten.Steps.TryPeek(out var step))
                {
                    await step();
                    Unwritten.Steps.Dequeue();
                }
            }
            catch (Exception e)
            {

                logger.Log(_unwritten.TryAdd(Unwritten.Mail.Id, Unwritten) ? LogLevel.Error : LogLevel.Warning,
                           $"What became of {Unwritten.Mail.Id} could not be written to the queue, and is written at the next retry check: {e.Message}");

                return false;

            }

            if (_unwritten.TryRemove(Unwritten.Mail.Id, out _))
                logger.Log(LogLevel.Info, $"What became of {Unwritten.Mail.Id} is in the queue now");

            return true;

        }

        /// <summary>
        /// Try again to write what could not be written.
        /// </summary>
        private async Task WriteUnwrittenAsync(CancellationToken ct = default)
        {
            foreach (var unwritten in _unwritten.Values)
            {

                if (ct.IsCancellationRequested)
                    break;

                if (await WriteAsync(unwritten))
                    Release(unwritten.Mail);

            }
        }

        /// <summary>
        /// What is to be written after an attempt: the reports its sender is owed, and the message
        /// delivered, deferred or failed.
        /// </summary>
        /// <remarks>
        /// The message is noted as delivered or failed last. RFC 5321 §6.1: a server that accepted a
        /// message "MUST NOT lose the message for frivolous reasons, such as because the host later
        /// crashes" - and one that is done is not looked at again when the queue opens. Its bounce,
        /// its DSN, the retry for some of its recipients are in the queue by then; a crash before
        /// that leaves the message being delivered, and it is tried again: twice is better than
        /// never. None of this takes the token of StopAsync, which waits for it.
        /// </remarks>
        /// <param name="mail">The message.</param>
        /// <param name="result">The answer to the attempt.</param>
        /// <param name="DeliveredHere">Whether the message was stored here (LocalDelivery), not handed to a next hop.</param>
        private Unwritten OutcomeOf(QueuedMail mail, SendResult result, Boolean DeliveredHere = false)
        {

            // Accepted for some recipients, refused for others - or refused for good for some, and for
            // now for others: each gets what it needs.
            if (result.Recipients.Select(outcome => outcome.Status).Distinct().Count() > 1)
                return MixedOutcomeOf(mail, result);

            switch (result.Status)
            {

                case SendStatus.Success:
                    logger.Log(LogLevel.Info, 
                        $"✓ Delivered {mail.Id} via {result.RemoteMx} in {result.Duration?.TotalMilliseconds:F0}ms");

                    mail.RemoteMx        = result.RemoteMx;
                    mail.RemoteResponse  = result.ResponseText;

                    // A message stored here was delivered to the recipient's mailbox: a "delivered"
                    // DSN (RFC 3461 §5.2.2), of no remote MTA. One handed to a next hop: a relayed
                    // status notification - only if NOTIFY=SUCCESS was requested and the next hop
                    // did not advertise DSN (else it owns the delivered notification).
                    mail.DeliveredAt     = Timestamp.Now;
                    mail.Status          = QueueItemStatus.Delivered;

                    return new Unwritten(mail,
                                         () => DeliveredHere
                                                   ? bounceHandler.SendDeliveredNotificationAsync(mail)
                                                   : bounceHandler.SendRelayNotificationAsync(mail, result.RemoteSupportsDsn),
                                         () => UpdateAsync(mail));

                case SendStatus.TempFail:
                    mail.RetryCount++;
                    mail.LastError = $"{result.ResponseCode} {result.ResponseText}";
                    mail.RemoteMx = result.RemoteMx;

                    if (RetryCalculator.ShouldGiveUp(mail, queueProcessorConfig.MaxRetries, queueProcessorConfig.GiveUpAfter))
                    {
                        logger.Log(LogLevel.Warning, 
                            $"✗ Giving up on {mail.Id} after {mail.RetryCount} attempts: {mail.LastError}");
                    
                        mail.Status = QueueItemStatus.Failed;

                        return new Unwritten(mail,
                                             () => bounceHandler.SendBounceAsync(mail, result),
                                             () => UpdateAsync(mail));
                    }
                    else
                    {
                        mail.NextRetry = RetryCalculator.GetNextRetryTime(mail.RetryCount, queueProcessorConfig.RetryIntervals);
                        mail.Status = QueueItemStatus.Deferred;

                        logger.Log(LogLevel.Warning, 
                            $"↻ Deferred {mail.Id}: {mail.LastError} (retry #{mail.RetryCount} at {mail.NextRetry:HH:mm:ss})");

                        var deferred = new Unwritten(mail, () => UpdateAsync(mail));

                        // Send delay notification if applicable
                        if (queueProcessorConfig.SendDelayNotifications && 
                            mail.DelayReportedAt is null &&
                            Timestamp.Now - mail.QueuedAt > queueProcessorConfig.DelayNotificationAfter)
                        {
                            deferred.Steps.Enqueue(async () => {
                                await bounceHandler.SendDelayNotificationAsync(mail, result, giveUpAfter: queueProcessorConfig.GiveUpAfter);

                                // Kept with the message: it is told once, and not once again after
                                // every restart, or for the copy its other recipients left behind.
                                mail.DelayReportedAt = Timestamp.Now;
                                await mailQueue.UpdateAsync(mail);

                            });
                        }

                        return deferred;
                    }

                default:
                    logger.Log(LogLevel.Warning, 
                        $"✗ Permanent failure {mail.Id}: {result.ResponseCode} {result.ResponseText}");

                    mail.LastError = $"{result.ResponseCode} {result.ResponseText}";
                    mail.RemoteMx = result.RemoteMx;

                    mail.Status = QueueItemStatus.Failed;

                    return new Unwritten(mail,
                                         () => bounceHandler.SendBounceAsync(mail, result),
                                         () => UpdateAsync(mail));

            }
        }

        /// <summary>
        /// The next hop answered the recipients differently. RFC 5321 §6.1: a server that accepted a
        /// message "MUST NOT lose" it - those accepted have it, each recipient refused gets a
        /// bounce to the sender, and those refused for now go back into the queue on their own,
        /// with the retry count and schedule the message had - or are given up on, and bounced, as
        /// a message refused for now is. The message is done when all of that is in the queue, not
        /// before (OutcomeOf).
        /// </summary>
        /// <remarks>
        /// Recipients over the number the next hop takes in a transaction were not refused: RFC 5321
        /// §4.5.3.1.8 has a client "be prepared to transmit in 100-recipient "chunks"". They go at
        /// once, in a transaction of their own, and it does not count as a retry. That ends: only
        /// after a transaction that took some of them, and when none is taken they are refused for
        /// now like any other.
        /// </remarks>
        private Unwritten MixedOutcomeOf(QueuedMail mail, SendResult result)
        {

            var accepted   = result.Recipients.Where(outcome => outcome.Status == SendStatus.Success). Select(outcome => outcome.Recipient).ToArray();
            var refused    = result.Recipients.Where(outcome => outcome.Status == SendStatus.PermFail).ToArray();
            var refusedNow = result.Recipients.Where(outcome => outcome.Status == SendStatus.TempFail).ToArray();
            var overLimit  = accepted.Length > 0 ? refusedNow.Where(outcome =>  outcome.IsOverTheLimit).ToArray() : [];
            var waiting    = accepted.Length > 0 ? refusedNow.Where(outcome => !outcome.IsOverTheLimit).ToArray() : refusedNow;

            logger.Log(LogLevel.Info,
                $"Partly delivered {mail.Id} via {result.RemoteMx}: {accepted.Length} accepted, {refused.Length} refused, {waiting.Length} to retry, {overLimit.Length} for the next transaction");

            mail.RemoteMx        = result.RemoteMx;
            mail.RemoteResponse  = result.ResponseText;

            var unwritten        = new Unwritten(mail);

            if (accepted.Length > 0)
                unwritten.Steps.Enqueue(() => bounceHandler.SendRelayNotificationAsync(CopyFor(mail, accepted, "delivered"), result.RemoteSupportsDsn));

            foreach (var outcome in refused)
                unwritten.Steps.Enqueue(() => bounceHandler.SendBounceAsync(CopyFor(mail, [ outcome.Recipient ], "refused"),
                                                                            SendResult.PermFail(outcome.Code, outcome.Reply ?? outcome.Text, result.RemoteMx)));

            if (overLimit.Length > 0)
            {

                var next         = CopyFor(mail, [.. overLimit.Select(outcome => outcome.Recipient)], $"next-{mail.RetryCount + 1}");
                next.RetryCount  = mail.RetryCount;
                next.LastError   = $"{overLimit[0].Code} {overLimit[0].Text}";

                unwritten.Steps.Enqueue(() => EnqueueAsync(next));

            }

            if (waiting.Length > 0)
            {

                var retry        = CopyFor(mail, [.. waiting.Select(outcome => outcome.Recipient)], $"retry-{mail.RetryCount + 1}");
                retry.RetryCount = (UInt16) (mail.RetryCount + 1);
                retry.LastError  = $"{waiting[0].Code} {waiting[0].Text}";

                if (RetryCalculator.ShouldGiveUp(retry, queueProcessorConfig.MaxRetries, queueProcessorConfig.GiveUpAfter))
                {

                    logger.Log(LogLevel.Warning,
                        $"✗ Giving up on {String.Join(", ", retry.EnvelopeTo)} of {mail.Id} after {retry.RetryCount} attempts: {retry.LastError}");

                    foreach (var outcome in waiting)
                        unwritten.Steps.Enqueue(() => bounceHandler.SendBounceAsync(CopyFor(mail, [ outcome.Recipient ], "given-up"),
                                                                                    SendResult.TempFail(outcome.Code, outcome.Reply ?? outcome.Text, result.RemoteMx)));

                }

                else
                {

                    // Deferred: ConsumeNewMailsAsync leaves it until it is due.
                    retry.NextRetry  = RetryCalculator.GetNextRetryTime(retry.RetryCount, queueProcessorConfig.RetryIntervals);
                    retry.Status     = QueueItemStatus.Deferred;

                    unwritten.Steps.Enqueue(() => EnqueueAsync(retry));

                }

            }

            if (accepted.Length > 0)
            {
                mail.DeliveredAt  = Timestamp.Now;
                mail.Status       = QueueItemStatus.Delivered;
            }
            else
            {
                mail.LastError    = $"{result.ResponseCode} {result.ResponseText}";
                mail.Status       = QueueItemStatus.Failed;
            }

            unwritten.Steps.Enqueue(() => UpdateAsync(mail));

            return unwritten;

        }

        /// <summary>
        /// The queue learns of the change first, then whoever listens. Without a token: what became
        /// of a message is written, also while the queue is being stopped.
        /// </summary>
        private async Task UpdateAsync(QueuedMail mail)
        {
            await mailQueue.UpdateAsync(mail);
            Changed(mail);
        }

        private async Task EnqueueAsync(QueuedMail mail)
        {
            await mailQueue.EnqueueAsync(mail);
            Changed(mail);
        }

        private void Changed(QueuedMail mail)
        {
            try
            {
                OnStatusChanged?.Invoke(mail);
            }
            catch (Exception e)
            {
                logger.Log(LogLevel.Warning, $"QueueProcessor: a listener failed for {mail.Id}: {e.Message}");
            }
        }

        /// <summary>
        /// The same message for some of its recipients: the envelope, the transaction parameters
        /// and the per-recipient DSN data of those recipients; the time it was queued stays.
        /// </summary>
        private static QueuedMail CopyFor(QueuedMail mail, String[] recipients, String suffix)

            => new () {
                   Id              = CopyId(mail.Id, suffix),
                   EnvelopeFrom    = mail.EnvelopeFrom,
                   EnvelopeTo      = recipients,
                   MessageContent  = mail.MessageContent,
                   MessageOctets   = mail.MessageOctets,
                   TargetDomain    = mail.TargetDomain,
                   QueuedAt        = mail.QueuedAt,
                   RequireTls      = mail.RequireTls,
                   SmtpUtf8        = mail.SmtpUtf8,
                   IsReport        = mail.IsReport,
                   IsTlsReport     = mail.IsTlsReport,
                   Notify          = mail.Notify,
                   Ret             = mail.Ret,
                   EnvId           = mail.EnvId,
                   Priority        = mail.Priority,
                   RecipientDsns   = [.. mail.RecipientDsns.Where(recipientDsn => recipients.Contains(recipientDsn.Recipient))],
                   RemoteMx        = mail.RemoteMx,
                   RemoteResponse  = mail.RemoteResponse,
                   DelayReportedAt = mail.DelayReportedAt
               };

        [GeneratedRegex(@"\.(retry|next)-[0-9]+(-[0-9a-f]{16})?$", RegexOptions.CultureInvariant)]
        private static partial Regex CopySuffix();

        /// <summary>
        /// The id of a copy: that of the message and the suffix. A copy of a copy has a hash of the
        /// id it was made from instead of that id's own suffix. The id is a file name in the queue
        /// (FileMailQueue), and must not grow with every transaction; and it is the same when the
        /// copy is made again after a crash, so that it replaces the first one.
        /// </summary>
        private static String CopyId(String id, String suffix)
        {

            var copyOf = CopySuffix().Match(id);

            return copyOf.Success
                       ? $"{id[..copyOf.Index]}.{suffix}-{Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(id)))[..16]}"
                       : $"{id}.{suffix}";

        }

        #region Failed destinations

        /// <summary>
        /// Whether the attempt failed at its destination itself: no session came about - no
        /// connection, a connection closed unasked, a 421 - or the session was refused for now,
        /// before any recipient was answered. A refusal of a recipient, or of the message, is not
        /// the destination's failure.
        /// </summary>
        private static Boolean DestinationFailed(SendResult Result)

            => Result.Status == SendStatus.TempFail &&
               (Result.Recipients.Count == 0 || Result.MessageRefused) &&
               (Result.SessionRefused || Result.ResponseCode is 0 or 421);

        /// <summary>
        /// What an attempt said of its destination. RFC 5321 §4.5.4.1: "The sender MUST delay
        /// retrying a particular destination after one attempt has failed"; "A client SHOULD keep
        /// a list of hosts it cannot reach and corresponding connection timeouts, rather than just
        /// retrying queued mail items." One that failed is not tried again before the message that
        /// failed there is due; one that answered is tried at once again.
        /// </summary>
        private void NoteDestination(QueuedMail Mail, SendResult Result)
        {

            var destination = Idna.Key(Mail.TargetDomain);

            lock (_failedDestinations)
            {

                if (DestinationFailed(Result))
                    _failedDestinations[destination] = new FailedDestination(Mail.Status == QueueItemStatus.Deferred
                                                                                 ? Mail.NextRetry
                                                                                 : RetryCalculator.GetNextRetryTime(1, queueProcessorConfig.RetryIntervals),
                                                                             Result,
                                                                             false);

                else
                    _failedDestinations.Remove(destination);

            }

        }

        /// <summary>
        /// The message that was to try its destination does not: the next one that is due may.
        /// </summary>
        private void LeaveDestination(QueuedMail Mail)
        {

            var destination = Idna.Key(Mail.TargetDomain);

            lock (_failedDestinations)
            {
                if (_failedDestinations.TryGetValue(destination, out var failed) && failed.Probing)
                    _failedDestinations[destination] = failed with { Probing = false };
            }

        }

        /// <summary>
        /// Whether the message waits for its destination, which failed at its last attempt: until
        /// the message that failed there is due - and while the first message that is due tries
        /// it. A message that has waited as long as it may has failed, and its sender learns why.
        /// One that waits or has failed is released once that is written.
        /// </summary>
        private async Task<Boolean> HeldBackAsync(QueuedMail Mail)
        {

            DateTimeOffset? until  = null;
            SendResult?     failed = null;
            var             now    = Timestamp.Now;

            lock (_failedDestinations)
            {

                var destination = Idna.Key(Mail.TargetDomain);

                if (_failedDestinations.TryGetValue(destination, out var state))
                {

                    failed = state.Result;

                    if (state.Probing)
                        until = now + ProbeWait;

                    else if (state.Until > now)
                        until = state.Until;

                    // Its time has come: this message tries it, the others wait for what it says.
                    else
                        _failedDestinations[destination] = state with { Probing = true };

                }

            }

            if (until is null || failed is null)
                return false;

            if (now - Mail.QueuedAt >= RetryCalculator.GiveUpTimeOf(Mail, queueProcessorConfig.GiveUpAfter))
            {

                logger.Log(LogLevel.Warning, $"✗ Giving up on {Mail.Id}: {Mail.TargetDomain} could not be reached ({failed.ResponseCode} {failed.ResponseText})");

                Mail.LastError = $"{failed.ResponseCode} {failed.ResponseText}";

                Mail.Status    = QueueItemStatus.Failed;

                if (await WriteAsync(new Unwritten(Mail,
                                                   () => bounceHandler.SendBounceAsync(Mail, failed),
                                                   () => UpdateAsync(Mail))))
                    Release(Mail);

                return true;

            }

            logger.Log(LogLevel.Debug, $"Held back {Mail.Id}: {Mail.TargetDomain} failed at its last attempt, tried again at {until:HH:mm:ss}");

            Mail.Status    = QueueItemStatus.Deferred;
            Mail.NextRetry = until.Value;
            Mail.LastError ??= $"{failed.ResponseCode} {failed.ResponseText}";

            if (await WriteAsync(new Unwritten(Mail, () => UpdateAsync(Mail))))
                Release(Mail);

            return true;

        }

        #endregion

        #region Domain Rate Limiting

        private bool CanSendToDomain(string domain)
        {
            // Check cooldown
            if (_domainLastSend.TryGetValue(domain, out var lastSend))
            {
                var elapsed = Timestamp.Now - lastSend;
                if (elapsed < TimeSpan.FromSeconds(queueProcessorConfig.DomainCooldownSeconds))
                {
                    return false;
                }
            }

            // Check per-domain limit
            if (_domainSendCount.TryGetValue(domain, out var count))
            {
                if (count >= queueProcessorConfig.MaxDeliveriesPerDomain)
                {
                    return false;
                }
            }

            return true;
        }

        private void RecordDomainSend(String domain)
        {
            _domainLastSend[domain] = Timestamp.Now;
            _domainSendCount.AddOrUpdate(domain, 1, (_, c) => c + 1);
        }

        private void ResetDomainCounters()
        {
            var threshold = Timestamp.Now.AddSeconds(-queueProcessorConfig.DomainCooldownSeconds * 2);
        
            foreach (var kvp in _domainLastSend)
            {
                if (kvp.Value < threshold)
                {
                    _domainSendCount.TryRemove(kvp.Key, out _);
                }
            }
        }

        #endregion

        public async ValueTask DisposeAsync()
        {
            await StopAsync();
            _cts?.Dispose();
            _deliverySemaphore.Dispose();
        }
    }

}
