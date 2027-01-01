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

using System.Diagnostics;
using System.Threading.Channels;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The relay ends right after an attempt - a crash, or StopAsync. RFC 5321 §6.1: a server that
    /// accepted a message "MUST NOT lose the message for frivolous reasons, such as because the host
    /// later crashes", and of a failure after that it "MUST formulate and mail a notification
    /// message". What follows an attempt is several writes to the queue; whichever of them is the
    /// last, every recipient still has the message or a report coming.
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        #region Setup

        /// <summary>
        /// A queue that keeps what it held after each write - what a crash leaves -, tells of each
        /// write, and like the one on the disk writes nothing for a token that is cancelled. Only
        /// the messages offered are delivered: a report or a retry stays where it is.
        /// </summary>
        private sealed class WrittenQueue : IMailQueue
        {

            /// <summary>
            /// An entry as it was written: a QueuedMail changes afterwards.
            /// </summary>
            public sealed record Entry(String Id, String From, String[] To, QueueItemStatus Status, UInt16 RetryCount, DateTimeOffset NextRetry, String Content)
            {

                public Boolean Waits
                    => Status is QueueItemStatus.Pending or QueueItemStatus.Processing or QueueItemStatus.Deferred;

            }

            private readonly Object                         sync     = new();
            private readonly Dictionary<String, Entry>      entries  = [];
            private readonly List<Entry[]>                  states   = [];
            private readonly Channel<QueuedMail>            offered  = Channel.CreateUnbounded<QueuedMail>();
            private readonly Channel<Boolean>               retries  = Channel.CreateUnbounded<Boolean>();

            /// <summary>
            /// Called after each write, with its number: 1 for the first.
            /// </summary>
            public Action<Int32>?  OnWrite  { get; set; }

            /// <summary>
            /// Whether this write fails, as one to a full disk does: the entry stays as it was.
            /// </summary>
            public volatile Func<QueuedMail, Boolean>?  FailWhen;

            /// <summary>
            /// How many of the next looks for messages that are due fail.
            /// </summary>
            public Int32  LooksThatFail;

            /// <summary>
            /// How often somebody looked for messages that are due.
            /// </summary>
            public volatile Int32  Looks;

            /// <summary>
            /// What the queue held after each write.
            /// </summary>
            public Entry[][] States
            {
                get { lock (sync) return [.. states]; }
            }

            public Entry this[String Id]
            {
                get { lock (sync) return entries[Id]; }
            }

            public void Offer(QueuedMail Mail)
                => offered.Writer.TryWrite(Mail);

            private Task Write(QueuedMail Mail, CancellationToken ct)
            {

                ct.ThrowIfCancellationRequested();

                if (FailWhen?.Invoke(Mail) == true)
                    throw new IOException("The test's disk is full");

                Int32 number;

                lock (sync)
                {
                    entries[Mail.Id] = new Entry(Mail.Id, Mail.EnvelopeFrom, Mail.EnvelopeTo, Mail.Status, Mail.RetryCount, Mail.NextRetry, Mail.MessageContent);
                    states.Add([.. entries.Values]);
                    number = states.Count;
                }

                OnWrite?.Invoke(number);
                return Task.CompletedTask;

            }

            private Task<IReadOnlyList<QueuedMail>> Look()
                => ++Looks <= LooksThatFail
                       ? Task.FromException<IReadOnlyList<QueuedMail>>(new IOException("The test's disk cannot be read"))
                       : Task.FromResult<IReadOnlyList<QueuedMail>>([]);

            public Task EnqueueAsync(QueuedMail mail, CancellationToken ct = default)                                   => Write(mail, ct);
            public Task UpdateAsync (QueuedMail mail, CancellationToken ct = default)                                   => Write(mail, ct);
            public Task<IReadOnlyList<QueuedMail>> GetPendingAsync(Int32 maxItems = 50, CancellationToken ct = default) => Look();
            public Task<QueuedMail?> GetByIdAsync(String id, CancellationToken ct = default)                            => Task.FromResult<QueuedMail?>(null);
            public Task RemoveAsync(String id, CancellationToken ct = default)                                          => Task.CompletedTask;
            public Task<Int32> GetQueueLengthAsync(CancellationToken ct = default)                                      => Task.FromResult(0);
            public Task<IReadOnlyList<QueuedMail>> GetFailedAsync(Int32 maxItems = 100, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<QueuedMail>>([]);
            public ChannelReader<QueuedMail> NewMailReader    => offered.Reader;
            public void SignalRetryCheck()                    => retries.Writer.TryWrite(true);
            public ChannelReader<Boolean>    RetryCheckReader => retries.Reader;

        }

        /// <summary>
        /// What a message is, how its attempt ends, and who is owed something afterwards.
        /// </summary>
        private sealed record Interruption(String[]   To,
                                           String[]   Owed,
                                           DsnNotify  Notify      = DsnNotify.Never,
                                           Boolean    LastTry     = false,
                                           Boolean    StoreFails  = false,
                                           Boolean    HeldBack    = false);

        private static readonly Dictionary<String, Interruption> attempts = new() {
            [ "one refused for now beside one accepted"     ] = new ([ "here@next.example", "later@next.example" ],                     [ "later@next.example" ]),
            [ "one refused for now beside one refused"      ] = new ([ "gone@next.example", "later@next.example" ],                     [ "gone@next.example", "later@next.example" ]),
            [ "one of each"                                 ] = new ([ "here@next.example", "gone@next.example", "later@next.example" ], [ "gone@next.example", "later@next.example" ]),
            [ "refused"                                     ] = new ([ "gone@next.example" ],                                           [ "gone@next.example" ]),
            [ "two refused beside one accepted"             ] = new ([ "here@next.example", "gone@next.example", "gone2@next.example" ], [ "gone@next.example", "gone2@next.example" ]),
            [ "refused for now"                             ] = new ([ "later@next.example" ],                                          [ "later@next.example" ]),
            [ "refused for now for the last time"           ] = new ([ "later@next.example" ],                                          [ "later@next.example" ], LastTry: true),
            [ "relayed, with a DSN asked for"               ] = new ([ "here@next.example" ],                                           [ "here@next.example" ],  Notify: DsnNotify.Success),
            [ "stored here, with a DSN asked for"           ] = new ([ "user@hermod.test" ],                                            [ "user@hermod.test" ],   Notify: DsnNotify.Success),
            [ "the store failed for the last time"          ] = new ([ "user@hermod.test" ],                                            [ "user@hermod.test" ],   LastTry: true, StoreFails: true),
            [ "held back until its time was up"             ] = new ([ "here@next.example" ],                                           [ "here@next.example" ],  HeldBack: true)
        };

        private static String[] AttemptNames
            => [.. attempts.Keys];

        private static NextHop NextHopFor(Interruption Interruption)

            => new (line => !line.StartsWith("RCPT")    ? null
                          : line.Contains("<gone")      ? "550 5.1.1 No such user"
                          : line.Contains("<later@")    ? "450 4.2.1 Mailbox busy"
                          :                               null,
                    Greeting:    Interruption.HeldBack ? "421 4.3.2 Service not available" : "220 next.hop ESMTP",
                    Extensions:  [ "PIPELINING", "8BITMIME", "SIZE 10485760", "ENHANCEDSTATUSCODES" ]);

        private static QueueProcessor ProcessorFor(WrittenQueue Queue, SMTPOutboundClient Client, QueueProcessorConfig Config, Boolean StoreFails = false)
        {

            var logger = new QuietLogger();

            return new (Queue,
                        Client,
                        new BounceHandler(new SMTPServerConfig { Hostname = "relay.hermod.test" }, Queue, logger),
                        Config,
                        logger) {
                       LocalDelivery = new LocalDelivery(domain => domain == "hermod.test", new MemoryStore { Fails = StoreFails })
                   };

        }

        private static QueuedMail MailTo(String[] To, DsnNotify Notify = DsnNotify.Never, DateTimeOffset? QueuedAt = null)

            => new () {
                   Id              = $"interrupted-{Guid.NewGuid():N}",
                   EnvelopeFrom    = "sender@client.example",
                   EnvelopeTo      = To,
                   MessageContent  = "From: sender@client.example\r\nSubject: interrupted\r\n\r\nhello\r\n",
                   TargetDomain    = To[0].Split('@')[1],
                   Notify          = Notify,
                   QueuedAt        = QueuedAt ?? Timestamp.Now
               };

        private static async Task<Boolean> Within10Seconds(Func<Boolean> Condition)
        {

            var stopwatch = Stopwatch.StartNew();

            while (!Condition())
            {
                if (stopwatch.Elapsed > TimeSpan.FromSeconds(10))
                    return false;
                await Task.Delay(10);
            }

            return true;

        }

        /// <summary>
        /// Have the message tried once, the relay stopped after its write of the given number - if
        /// there is one -, and return the queue, the message, and its first write.
        /// </summary>
        private static async Task<(WrittenQueue Queue, QueuedMail Mail, Int32 First, Boolean Stopped)> Try(Interruption Interruption, Int32? StopAfter = null)
        {

            using var nextHop         = NextHopFor(Interruption);
            var       queue           = new WrittenQueue();
            var       config          = Relaying.Quick() with { MaxRetries = (UInt16) (Interruption.LastTry ? 1 : 12) };
            await using var processor = ProcessorFor(queue, ClientFor(nextHop), config, Interruption.StoreFails);

            await processor.StartAsync();

            // Its destination has failed at another message.
            if (Interruption.HeldBack)
            {
                var first = MailTo([ "first@next.example" ]);
                queue.Offer(first);
                Assert.That(await Within10Seconds(() => first.Status == QueueItemStatus.Deferred), "the first message is deferred");
                await Task.Delay(100);
            }

            var mail     = MailTo(Interruption.To, Interruption.Notify, Interruption.HeldBack ? Timestamp.Now - TimeSpan.FromDays(6) : null);
            var before   = queue.States.Length;
            var stopping = (Task?) null;

            await queue.EnqueueAsync(mail);

            queue.OnWrite = number => {
                if (number == before + 1 + StopAfter)
                    stopping = processor.StopAsync();
            };

            queue.Offer(mail);

            Assert.That(await Within10Seconds(() => stopping is not null || !queue[mail.Id].Waits || queue[mail.Id].Status == QueueItemStatus.Deferred), "the attempt is over");

            await (stopping ?? processor.StopAsync());

            return (queue, mail, before, stopping is not null);

        }

        /// <summary>
        /// Those owed something for whom nothing waits: neither the message nor a report on them.
        /// </summary>
        private static String[] Forgotten(WrittenQueue.Entry[] State, Interruption Interruption)

            => [.. Interruption.Owed.Where(recipient => !State.Any(entry => entry.Waits &&
                                                                       (entry.From.Length > 0
                                                                            ? entry.To.Contains(recipient)
                                                                            : entry.Content.Contains($"Final-Recipient: rfc822; {recipient}\r\n")))) ];

        #endregion


        [Test]
        public async Task A_crash_after_any_write_that_follows_an_attempt_forgets_nobody([ValueSource(nameof(AttemptNames))] String Name)
        {

            var attempt                = attempts[Name];
            var (queue, mail, first, _) = await Try(attempt);
            var states                 = queue.States[first..];

            Assert.That(states, Has.Length.GreaterThan(1));

            for (var i = 0; i < states.Length; i++)
                Assert.That(Forgotten(states[i], attempt), Is.Empty,
                            $"after write {i + 1} of {states.Length}: {String.Join(", ", states[i].Select(entry => $"{entry.Id} {entry.Status}"))}");

            Assert.That(mail.Status, Is.EqualTo(attempt.To.Any(recipient => recipient.StartsWith("here@") || recipient.StartsWith("user@")) && !attempt.StoreFails && !attempt.HeldBack
                                                    ? QueueItemStatus.Delivered
                                                    : Name == "refused for now" ? QueueItemStatus.Deferred : QueueItemStatus.Failed));

        }


        [Test]
        public async Task Stopped_after_any_write_that_follows_an_attempt_the_relay_forgets_nobody([ValueSource(nameof(AttemptNames))] String Name)
        {

            var attempt = attempts[Name];
            var stops   = 0;

            for (var number = 1; number < 10; number++)
            {

                var (queue, _, _, stopped) = await Try(attempt, StopAfter: number);
                if (!stopped)
                    break;

                stops++;
                var states = queue.States;

                Assert.That(Forgotten(states[^1], attempt), Is.Empty,
                            $"stopped after write {number}: {String.Join(", ", states[^1].Select(entry => $"{entry.Id} {entry.Status}"))}");

                Assert.That(states[^1].Any(entry => entry.Status == QueueItemStatus.Processing), Is.False, "nothing is left half done");

                await Task.Delay(50);
                Assert.That(queue.States, Has.Length.EqualTo(states.Length), "StopAsync returned when everything was written");

            }

            Assert.That(stops, Is.GreaterThan(0));

        }


        [TestCase(false, TestName = "An attempt cut short by StopAsync does not count: the next hop said nothing yet")]
        [TestCase(true,  TestName = "An attempt cut short by StopAsync does not count: the next hop has not answered the recipient")]
        public async Task An_attempt_cut_short_by_StopAsync_does_not_count(Boolean AtTheRecipient)
        {

            using var release         = new ManualResetEventSlim();
            using var nextHop         = AtTheRecipient
                                            ? new NextHop(line => { if (line.StartsWith("RCPT")) release.Wait(TimeSpan.FromSeconds(10)); return null; })
                                            : new NextHop(Silent: true);
            var       queue           = new WrittenQueue();
            await using var processor = ProcessorFor(queue, ClientFor(nextHop), Relaying.Quick() with { MaxRetries = 1 });
            var       mail            = MailTo([ "here@next.example" ]);

            await queue.EnqueueAsync(mail);
            await processor.StartAsync();
            queue.Offer(mail);

            Assert.That(await Within10Seconds(() => queue[mail.Id].Status == QueueItemStatus.Processing &&
                                                    (!AtTheRecipient || nextHop.Commands.Any(command => command.StartsWith("RCPT")))), "the attempt is under way");
            await Task.Delay(100);

            await processor.StopAsync();
            release.Set();

            Assert.That(queue[mail.Id].Status,      Is.EqualTo(QueueItemStatus.Pending));
            Assert.That(queue[mail.Id].RetryCount,  Is.Zero);
            Assert.That(queue[mail.Id].NextRetry,   Is.LessThanOrEqualTo(Timestamp.Now), "it is due at the next start");
            Assert.That(queue.States[^1],           Has.Length.EqualTo(1),              "no report is made of it, at its last attempt either");

        }


        [Test]
        public async Task A_message_that_waited_for_its_turn_when_the_relay_was_stopped_is_delivered_after_the_next_start()
        {

            using var release         = new ManualResetEventSlim();
            using var nextHop         = new NextHop(line => { if (line.StartsWith("RCPT") && line.Contains("<first@")) release.Wait(TimeSpan.FromSeconds(10)); return null; });
            var       queue           = new WrittenQueue();
            await using var processor = ProcessorFor(queue, ClientFor(nextHop), Relaying.Quick() with { MaxConcurrentDeliveries = 1 });
            var       first           = MailTo([ "first@next.example"  ]);
            var       second          = MailTo([ "second@next.example" ]);

            await queue.EnqueueAsync(first);
            await queue.EnqueueAsync(second);
            await processor.StartAsync();
            queue.Offer(first);
            Assert.That(await Within10Seconds(() => nextHop.Commands.Any(command => command.StartsWith("RCPT"))), "the first is being delivered");
            queue.Offer(second);
            await Task.Delay(200);

            await processor.StopAsync();
            release.Set();

            Assert.That(queue[second.Id].Status, Is.EqualTo(QueueItemStatus.Pending));

            await processor.StartAsync();
            queue.Offer(second);
            queue.Offer(first);

            Assert.That(await Within10Seconds(() => queue[first.Id].Status == QueueItemStatus.Delivered && queue[second.Id].Status == QueueItemStatus.Delivered),
                        $"both are delivered: {queue[first.Id].Status}, {queue[second.Id].Status}");

        }

    }

}
