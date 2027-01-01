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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The queue cannot be written for a while - the disk is full, somebody has the file open -
    /// while the relay goes on. RFC 5321 §6.1: a server that accepted a message "MUST NOT lose the
    /// message for frivolous reasons, such as because the host later crashes or because of a
    /// predictable resource shortage"; §4.5.4.1: "Retries continue until the message is
    /// transmitted or the sender gives up". What could not be written is written later: once, and
    /// without another attempt.
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        #region Setup

        /// <summary>
        /// Have the message tried once, on a queue whose writes fail from the given one after the
        /// attempt has begun until the next retry check - or that one only -, and return what the
        /// queue holds in the end, and how often the next hop was asked to take a recipient.
        /// </summary>
        private static async Task<(String[] Entries, Int32 Rcpts, Int32 Failures)> TryOnAFullDisk(Interruption Interruption, Int32? FailFrom = null, Boolean Once = false)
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
                await queue.EnqueueAsync(first);
                queue.Offer(first);
                Assert.That(await Within10Seconds(() => queue[first.Id].Status == QueueItemStatus.Deferred), "the first message is deferred");
                await Task.Delay(100);
            }

            var mail     = MailTo(Interruption.To, Interruption.Notify, Interruption.HeldBack ? Timestamp.Now - TimeSpan.FromDays(6) : null);
            var writes   = 0;
            var failures = 0;

            await queue.EnqueueAsync(mail);

            queue.FailWhen = written => {

                if (written.Status == QueueItemStatus.Processing || FailFrom is null)
                    return false;

                var number = Interlocked.Increment(ref writes);
                if (number < FailFrom || (Once && number > FailFrom))
                    return false;

                Interlocked.Increment(ref failures);
                return true;

            };

            queue.Offer(mail);

            Boolean IsOver()
                => queue[mail.Id].Status is QueueItemStatus.Delivered or QueueItemStatus.Failed or QueueItemStatus.Deferred;

            Assert.That(await Within10Seconds(() => Volatile.Read(ref failures) > 0 || IsOver()), "the attempt is over");

            // The disk has room again.
            queue.FailWhen = null;

            Assert.That(await Within10Seconds(() => { queue.SignalRetryCheck(); return IsOver(); }), Is.True,
                        $"what became of the message is written: {queue[mail.Id].Status}");

            await processor.StopAsync();

            return ([.. queue.States[^1].
                            Select(entry => $"{(entry.From.Length == 0 ? entry.Id.Split('-')[0] : entry.Id.Replace(mail.Id, "mail").Split("interrupted-")[0])} " +
                                            $"to {String.Join(", ", entry.To)}: {entry.Status}, {entry.RetryCount} retries").
                            Order(StringComparer.Ordinal)],
                    nextHop.Commands.Count(command => command.StartsWith("RCPT")),
                    failures);

        }

        #endregion


        [Test]
        public async Task What_a_full_disk_did_not_take_is_written_once_when_it_has_room([ValueSource(nameof(AttemptNames))] String Name,
                                                                                         [Values] Boolean Once)
        {

            var attempt  = attempts[Name];
            var expected = await TryOnAFullDisk(attempt);
            var failed   = 0;

            for (var number = 1; number < 10; number++)
            {

                var actual = await TryOnAFullDisk(attempt, number, Once);
                if (actual.Failures == 0)
                    break;

                failed++;

                Assert.That(actual.Entries,  Is.EqualTo(expected.Entries),  $"write {number} failed: the queue holds what it holds when none fails");
                Assert.That(actual.Rcpts,    Is.EqualTo(expected.Rcpts),    $"write {number} failed: the next hop is not asked again");

            }

            Assert.That(failed, Is.GreaterThan(0));

        }


        [Test]
        public async Task A_message_whose_attempt_cannot_be_noted_as_begun_is_not_tried_and_waits_as_it_did()
        {

            using var nextHop         = new NextHop();
            var       queue           = new WrittenQueue();
            await using var processor = ProcessorFor(queue, ClientFor(nextHop), Relaying.Quick() with { MaxRetries = 1 });
            var       mail            = MailTo([ "here@next.example" ]);
            var       failures        = 0;

            await queue.EnqueueAsync(mail);
            await processor.StartAsync();

            queue.FailWhen = _ => { Interlocked.Increment(ref failures); return true; };
            queue.Offer(mail);

            Assert.That(await Within10Seconds(() => Volatile.Read(ref failures) >= 2), "it could not be noted, and not be put back");

            queue.FailWhen = null;
            var written    = queue.States.Length;
            queue.SignalRetryCheck();

            Assert.That(await Within10Seconds(() => queue.States.Length > written), "it is put back when there is room");

            Assert.That(queue[mail.Id].Status,      Is.EqualTo(QueueItemStatus.Pending));
            Assert.That(queue[mail.Id].RetryCount,  Is.Zero,   "a full disk is no failed attempt");
            Assert.That(queue.States[^1],           Has.Length.EqualTo(1), "no report is made of it, at its last attempt either");
            Assert.That(nextHop.Commands,           Is.Empty,  "the next hop was not asked");

            await Task.Delay(100);
            queue.Offer(mail);

            Assert.That(await Within10Seconds(() => queue[mail.Id].Status == QueueItemStatus.Delivered), $"it is tried like any other: {queue[mail.Id].Status}");

        }


        [Test]
        public async Task A_message_that_could_not_be_noted_as_waiting_does_not_end_the_deliveries_of_the_others()
        {

            using var nextHop         = new NextHop();
            var       queue           = new WrittenQueue();
            await using var processor = ProcessorFor(queue, ClientFor(nextHop), Relaying.Quick() with { DomainCooldownSeconds = 60 });
            var       first           = MailTo([ "first@next.example"  ]);
            var       second          = MailTo([ "second@next.example" ]);
            var       other           = MailTo([ "other@other.example" ]);
            var       failures        = 0;

            foreach (var mail in new[] { first, second, other })
                await queue.EnqueueAsync(mail);

            queue.FailWhen = mail => mail.Status == QueueItemStatus.Deferred && Interlocked.Increment(ref failures) > 0;

            await processor.StartAsync();

            // The second is for a domain that had a message just now, and has to wait.
            foreach (var mail in new[] { first, second, other })
                queue.Offer(mail);

            Assert.That(await Within10Seconds(() => queue[other.Id].Status == QueueItemStatus.Delivered), $"the message for the other domain: {queue[other.Id].Status}");
            Assert.That(failures,                  Is.GreaterThan(0));
            Assert.That(queue[second.Id].Status,   Is.EqualTo(QueueItemStatus.Pending));

            queue.FailWhen = null;
            queue.SignalRetryCheck();

            Assert.That(await Within10Seconds(() => queue[second.Id].Status == QueueItemStatus.Deferred), $"it is noted when there is room: {queue[second.Id].Status}");

        }


        [Test]
        public async Task A_queue_that_could_not_be_looked_through_is_looked_through_at_the_next_check()
        {

            var       queue           = new WrittenQueue { LooksThatFail = 2 };
            using var nextHop         = new NextHop();
            await using var processor = ProcessorFor(queue, ClientFor(nextHop), Relaying.Quick());

            await processor.StartAsync();

            for (var i = 0; i < 3; i++)
                queue.SignalRetryCheck();

            Assert.That(await Within10Seconds(() => queue.Looks == 3), $"{queue.Looks} looks for messages that are due, two of which failed");

        }


        [Test]
        public async Task StopAsync_writes_what_could_not_be_written_before()
        {

            using var nextHop         = new NextHop();
            var       queue           = new WrittenQueue();
            await using var processor = ProcessorFor(queue, ClientFor(nextHop), Relaying.Quick());
            var       mail            = MailTo([ "here@next.example" ]);
            var       failures        = 0;

            queue.FailWhen = written => written.Status == QueueItemStatus.Delivered && Interlocked.Exchange(ref failures, 1) == 0;

            await queue.EnqueueAsync(mail);
            await processor.StartAsync();
            queue.Offer(mail);

            Assert.That(await Within10Seconds(() => Volatile.Read(ref failures) == 1), "the write failed");
            await processor.StopAsync();

            Assert.That(queue[mail.Id].Status, Is.EqualTo(QueueItemStatus.Delivered));

        }


        [Test]
        public async Task A_relay_whose_queue_cannot_be_written_stops_all_the_same_and_goes_on_when_started_again()
        {

            using var nextHop         = new NextHop();
            var       queue           = new WrittenQueue();
            await using var processor = ProcessorFor(queue, ClientFor(nextHop), Relaying.Quick());
            var       mail            = MailTo([ "here@next.example" ]);
            var       failures        = 0;

            queue.FailWhen = written => written.Status != QueueItemStatus.Processing && written.Status != QueueItemStatus.Pending && Interlocked.Increment(ref failures) > 0;

            await queue.EnqueueAsync(mail);
            await processor.StartAsync();
            queue.Offer(mail);

            Assert.That(await Within10Seconds(() => Volatile.Read(ref failures) > 0), "the write failed");

            await processor.StopAsync();
            Assert.That(processor.IsRunning,    Is.False);
            Assert.That(queue[mail.Id].Status,  Is.EqualTo(QueueItemStatus.Processing));

            queue.FailWhen = null;
            await processor.StartAsync();
            queue.SignalRetryCheck();

            Assert.That(await Within10Seconds(() => queue[mail.Id].Status == QueueItemStatus.Delivered), $"noted after the next start: {queue[mail.Id].Status}");
            Assert.That(nextHop.Commands.Count(command => command.StartsWith("RCPT")), Is.EqualTo(1), "it is sent once");

        }

    }

}
