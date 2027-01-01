/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Hermod <https://www.github.com/Vanaheimr/Hermod>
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

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.RegularExpressions;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// A queued message the queue stores here (LocalDelivery) is a final delivery: one Return-Path,
    /// the envelope's (RFC 5321 §4.4); a "delivered" DSN of no remote MTA (RFC 3461 §5.2.2); and a
    /// mail store that cannot take it is a failure for now, given up on at the give-up time
    /// (RFC 5321 §4.5.4.1, §6.1).
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        /// <summary>
        /// A mail store in memory, which can refuse every message.
        /// </summary>
        private sealed class MemoryStore : IMailStorage
        {

            public readonly ConcurrentQueue<String> Stored = new();

            public Boolean Fails { get; init; }

            public Task<String> StoreAsync(EMailMessage message, String envelopeFrom, IEnumerable<String> envelopeTo, CancellationToken ct = default)
            {

                if (Fails)
                    throw new IOException("There is not enough space on the disk.");

                Stored.Enqueue(message.RawMessage);

                return Task.FromResult($"memory-{Stored.Count}");

            }

        }

        /// <summary>
        /// Queue the given message for user@hermod.test, a local domain, and return it afterwards,
        /// and the reports queued for its sender.
        /// </summary>
        private static async Task<(QueuedMail Mail, QueuedMail[] Reports)> DeliverHere(MemoryStore           Store,
                                                                                         String                Message,
                                                                                         DsnNotify             Notify  = DsnNotify.Never,
                                                                                         QueueProcessorConfig? Config  = null)
        {

            using var nextHop   = new NextHop(_ => null);

            var queue     = new MemoryQueue();
            var logger    = new QuietLogger();
            var processor = new QueueProcessor(queue,
                                               ClientFor(nextHop),
                                               new BounceHandler(new SMTPServerConfig { Hostname = "mail.hermod.test" }, queue, logger),
                                               Config ?? new QueueProcessorConfig { DomainCooldownSeconds = 0 },
                                               logger) {
                                LocalDelivery = new LocalDelivery(domain => domain == "hermod.test", Store)
                            };

            var mail      = new QueuedMail {
                                Id              = $"local-{Guid.NewGuid():N}",
                                EnvelopeFrom    = "app@client.example",
                                EnvelopeTo      = [ "user@hermod.test" ],
                                MessageContent  = Message,
                                TargetDomain    = "hermod.test",
                                Notify          = Notify
                            };

            await processor.StartAsync();
            await queue.EnqueueAsync(mail);

            var stopwatch = Stopwatch.StartNew();
            while (stopwatch.Elapsed < TimeSpan.FromSeconds(10) &&
                   mail.Status is QueueItemStatus.Pending or QueueItemStatus.Processing)
                await Task.Delay(50);

            await Task.Delay(200);

            await processor.StopAsync();
            await processor.DisposeAsync();

            return (mail, [ .. queue.Mails.Values.Where(report => report.EnvelopeFrom.Length == 0 && report.EnvelopeTo.Contains("app@client.example")) ]);

        }

        private static String[] FieldsOf(String Text, String Name)
            => [ .. Regex.Matches(Text, $@"(?im)^{Regex.Escape(Name)}:[ \t]*(.*?)\r?$").Select(match => match.Groups[1].Value.Trim()) ];

        private const String PlainMessage = "From: app@client.example\r\nTo: user@hermod.test\r\nSubject: for here\r\n\r\nhello\r\n";


        #region One Return-Path

        [Test]
        public async Task A_queued_message_stored_here_has_the_Return_Path_of_its_envelope_only()
        {

            var store    = new MemoryStore();
            var (mail, _) = await DeliverHere(store, "Return-Path: <someone@elsewhere.example>\r\n" +
                                                     "From: app@client.example\r\n" +
                                                     "return-path:\r\n <another@elsewhere.example>\r\n" +
                                                     "Subject: for here\r\n\r\n" +
                                                     "Return-Path: <in the body>\r\n");

            Assert.That(mail.Status,   Is.EqualTo(QueueItemStatus.Delivered));
            Assert.That(store.Stored,  Has.Count.EqualTo(1));

            var stored = store.Stored.Single();
            var header = stored[..stored.IndexOf("\r\n\r\n", StringComparison.Ordinal)];

            Assert.That(FieldsOf(header, "Return-Path"), Is.EqualTo(new[] { "<app@client.example>" }));
            Assert.That(header,                          Does.Not.Contain("another@elsewhere.example"), "the folded field is gone, all of it");
            Assert.That(stored,                          Does.StartWith("Return-Path: <app@client.example>\r\nFrom: app@client.example\r\nSubject: for here\r\n\r\n"));
            Assert.That(stored,                          Does.EndWith("\r\n\r\nReturn-Path: <in the body>\r\n"), "the body is as it was");

        }


        [Test]
        public async Task A_queued_message_without_a_Return_Path_is_stored_with_that_of_its_envelope()
        {

            var store     = new MemoryStore();
            var (mail, _) = await DeliverHere(store, PlainMessage);

            Assert.That(mail.Status,           Is.EqualTo(QueueItemStatus.Delivered));
            Assert.That(store.Stored.Single(), Is.EqualTo("Return-Path: <app@client.example>\r\n" + PlainMessage));

        }

        #endregion

        #region A "delivered" DSN

        [Test]
        public async Task The_DSN_of_a_queued_message_stored_here_says_delivered_and_names_no_remote_MTA()
        {

            var (mail, reports) = await DeliverHere(new MemoryStore(), PlainMessage, DsnNotify.Success);

            Assert.That(mail.Status, Is.EqualTo(QueueItemStatus.Delivered));
            Assert.That(reports,     Has.Length.EqualTo(1));

            var report = reports[0].MessageContent;

            Assert.That(FieldsOf(report, "Action"),          Is.EqualTo(new[] { "delivered" }));
            Assert.That(FieldsOf(report, "Status"),          Is.EqualTo(new[] { "2.0.0" }));
            Assert.That(FieldsOf(report, "Final-Recipient"), Is.EqualTo(new[] { "rfc822; user@hermod.test" }));
            Assert.That(FieldsOf(report, "Remote-MTA"),      Is.Empty);
            Assert.That(FieldsOf(report, "Diagnostic-Code"), Is.Empty);

        }


        [Test]
        public async Task A_queued_message_stored_here_without_NOTIFY_SUCCESS_gets_no_DSN()
        {

            var (mail, reports) = await DeliverHere(new MemoryStore(), PlainMessage, DsnNotify.Failure);

            Assert.That(mail.Status, Is.EqualTo(QueueItemStatus.Delivered));
            Assert.That(reports,     Is.Empty);

        }

        #endregion

        #region A mail store that cannot take the message

        [Test]
        public async Task A_message_the_mail_store_cannot_take_is_given_up_on_at_the_give_up_time_and_bounced()
        {

            var (mail, reports) = await DeliverHere(new MemoryStore { Fails = true }, PlainMessage,
                                                    Config: new QueueProcessorConfig { DomainCooldownSeconds = 0, GiveUpAfter = TimeSpan.Zero });

            Assert.That(mail.Status,    Is.EqualTo(QueueItemStatus.Failed));
            Assert.That(mail.LastError, Does.Contain("not enough space"));
            Assert.That(reports,        Has.Length.EqualTo(1));
            Assert.That(FieldsOf(reports[0].MessageContent, "Action"), Is.EqualTo(new[] { "failed" }));

        }


        [Test]
        public async Task A_message_the_mail_store_cannot_take_is_given_up_on_after_its_retries_and_bounced()
        {

            var (mail, reports) = await DeliverHere(new MemoryStore { Fails = true }, PlainMessage,
                                                    Config: new QueueProcessorConfig { DomainCooldownSeconds = 0, MaxRetries = 1 });

            Assert.That(mail.Status, Is.EqualTo(QueueItemStatus.Failed));
            Assert.That(reports,     Has.Length.EqualTo(1));

        }


        [Test]
        public async Task A_message_the_mail_store_cannot_take_is_kept_before_the_give_up_time()
        {

            var (mail, reports) = await DeliverHere(new MemoryStore { Fails = true }, PlainMessage);

            Assert.That(mail.Status,     Is.EqualTo(QueueItemStatus.Deferred));
            Assert.That(mail.RetryCount, Is.EqualTo(1));
            Assert.That(reports,         Is.Empty);

        }

        #endregion


        [TestCase( 5)]
        [TestCase(60)]
        [Test(Description = "RFC 5321 §4.5.4.1: \"mail that cannot be transmitted immediately MUST be queued and periodically retried by the sender\" - also when there are more messages due for a domain that is sent one a minute than one look at the queue takes")]
        public async Task O53_A_backlog_for_one_domain_does_not_keep_another_from_its_retry(Int32 Backlog)
        {

            using var nextHop = new NextHop(_ => null);
            var directory     = Directory.CreateTempSubdirectory("hermod-backlog-").FullName;
            var logger        = new QuietLogger();
            var store         = new MemoryStore();

            try
            {

                using (var before = new FileMailQueue(directory, logger))
                    for (var i = 0; i <= Backlog; i++)
                    {
                        var domain = i < Backlog ? "busy.test" : "other.test";
                        await before.EnqueueAsync(new QueuedMail {
                            Id              = $"backlog-{i}",
                            EnvelopeFrom    = "app@client.example",
                            EnvelopeTo      = [ $"user{i}@{domain}" ],
                            MessageContent  = $"From: app@client.example\r\nSubject: to {domain}\r\n\r\nhello\r\n",
                            TargetDomain    = domain,
                            Status          = QueueItemStatus.Deferred,
                            RetryCount      = 1,
                            NextRetry       = Timestamp.Now.AddHours(-1).AddSeconds(i)
                        });
                    }

                // One that is due when the queue is opened is told to the processor at once: these
                // are read away here, as the retries they are would be if they came due later.
                using var queue = new FileMailQueue(directory, logger);
                while (queue.NewMailReader.TryRead(out _));

                await using var processor = new QueueProcessor(queue,
                                                               ClientFor(nextHop),
                                                               new BounceHandler(new SMTPServerConfig { Hostname = "mail.hermod.test" }, queue, logger),
                                                               new QueueProcessorConfig(),
                                                               logger) {
                                                LocalDelivery = new LocalDelivery(_ => true, store)
                                            };

                await processor.StartAsync();
                queue.SignalRetryCheck();

                var stopwatch = Stopwatch.StartNew();
                while (stopwatch.Elapsed < TimeSpan.FromSeconds(10) && !store.Stored.Any(message => message.Contains("to other.test")))
                    await Task.Delay(50);

                await processor.StopAsync();

                Assert.Multiple(() => {
                    Assert.That(store.Stored.Count(message => message.Contains("to other.test")),  Is.EqualTo(1));
                    Assert.That(store.Stored.Count(message => message.Contains("to busy.test")),   Is.EqualTo(1));
                });

            }
            finally
            {
                Directory.Delete(directory, true);
            }

        }


        [TestCase(true)]
        [TestCase(false)]
        [Test(Description = "RFC 3461 §5.2.5: an MTA that cannot deliver a message \"for an extended length of time (to be determined by the MTA)\" \"MAY issue a \"delayed\" DSN\" - once, also when it was started anew in between")]
        public async Task O55_A_delay_is_reported_once(Boolean StartedAnew)
        {

            using var nextHop = new NextHop(_ => "450 4.2.1 Mailbox busy, try again later");
            var directory     = Directory.CreateTempSubdirectory("hermod-delay-").FullName;
            var logger        = new QuietLogger();
            var store         = new MemoryStore();

            FileMailQueue?   queue      = null;
            QueueProcessor?  processor  = null;

            async Task Stop()
            {
                if (processor is not null)
                {
                    await processor.StopAsync();
                    await processor.DisposeAsync();
                }
                queue?.Dispose();
            }

            try
            {

                for (var attempt = 1; attempt <= 3; attempt++)
                {

                    if (queue is null || StartedAnew)
                    {

                        await Stop();

                        queue      = new FileMailQueue(directory, logger);
                        processor  = new QueueProcessor(queue,
                                                        ClientFor(nextHop),
                                                        new BounceHandler(new SMTPServerConfig { Hostname = "mail.hermod.test" }, queue, logger),
                                                        new QueueProcessorConfig {
                                                            DomainCooldownSeconds   = 0,
                                                            SendDelayNotifications  = true,
                                                            DelayNotificationAfter  = TimeSpan.Zero,
                                                            RetryIntervals          = [ TimeSpan.FromMilliseconds(1) ]
                                                        },
                                                        logger) {
                                         LocalDelivery = new LocalDelivery(domain => domain == "client.example", store)
                                     };

                        await processor.StartAsync();

                    }

                    if (attempt == 1)
                        await queue.EnqueueAsync(new QueuedMail {
                                                     Id              = "late",
                                                     EnvelopeFrom    = "app@client.example",
                                                     EnvelopeTo      = [ "busy@next.example" ],
                                                     MessageContent  = "From: app@client.example\r\nSubject: late\r\n\r\nhello\r\n",
                                                     TargetDomain    = "next.example"
                                                 });
                    else
                        queue.SignalRetryCheck();

                    var stopwatch = Stopwatch.StartNew();
                    while (stopwatch.Elapsed < TimeSpan.FromSeconds(10) && ((await queue.GetByIdAsync("late"))?.RetryCount ?? 0) < attempt)
                        await Task.Delay(25);

                    // The report follows the message that is put back.
                    await Task.Delay(500);

                }

                var late = await queue!.GetByIdAsync("late");

                Assert.Multiple(() => {
                    Assert.That(late?.RetryCount,       Is.GreaterThanOrEqualTo(3));
                    Assert.That(late?.DelayReportedAt,  Is.Not.Null);
                    Assert.That(store.Stored.Count(message => message.Contains("Action: delayed")),  Is.EqualTo(1));
                });

            }
            finally
            {
                await Stop();
                Directory.Delete(directory, true);
            }

        }

    }

}
