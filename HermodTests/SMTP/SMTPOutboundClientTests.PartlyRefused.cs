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

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// RFC 5321 §4.5.4.1 for some recipients of a message: one refused for now, while the next hop
    /// takes others or refuses them for good, is tried again and given up on as a message refused as
    /// a whole is. And §4.5.3.1.8: those over the number of recipients the next hop takes in a
    /// transaction go in the next one.
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        #region Setup

        private static String? Recipient(String Line)
            => Line.StartsWith("RCPT TO:<") ? Line[9..Line.IndexOf('>')] : null;

        private static Int32 AttemptsFor(NextHop NextHop, String Address)
            => NextHop.Commands.Count(line => Recipient(line) == Address);

        private static NextHop PartlyRefusing(String Reply = "450 4.2.1 Mailbox busy")

            => new (line => Recipient(line) is not { } recipient ? null
                          : recipient.StartsWith("gone")         ? "550 5.1.1 No such user"
                          : recipient.StartsWith("later")        ? Reply
                          :                                        null);

        /// <summary>
        /// A next hop that takes so many recipients in a transaction and answers the others with the
        /// given reply, and those it took, once for each time.
        /// </summary>
        private static (NextHop NextHop, ConcurrentQueue<String> Taken) Limited(Int32 Limit, String Reply, Func<String, String?>? First = null)
        {

            var taken = new ConcurrentQueue<String>();
            var room  = 0;

            return (new NextHop(line => {

                        if (line.StartsWith("MAIL"))
                            room = Limit;

                        if (Recipient(line) is not { } recipient)
                            return null;

                        if (First?.Invoke(recipient) is { } refusal)
                            return refusal;

                        if (room == 0)
                            return Reply;

                        room--;
                        taken.Enqueue(recipient);
                        return null;

                    }),
                    taken);

        }

        /// <summary>
        /// Queue one message for the given recipients at next.example.
        /// </summary>
        private static async Task<QueuedMail> QueueFor(IMailQueue Queue, params String[] To)
        {

            var mail = new QueuedMail {
                           Id              = $"{Guid.NewGuid():N}-next.example",
                           EnvelopeFrom    = "sender@client.example",
                           EnvelopeTo      = To,
                           MessageContent  = "From: sender@client.example\r\nSubject: partly refused\r\n\r\nhello\r\n",
                           TargetDomain    = "next.example"
                       };

            await Queue.EnqueueAsync(mail);
            return mail;

        }

        private static async Task Done(QueuedMail Mail)
        {
            Assert.That(await Within10Seconds(() => Mail.Status is QueueItemStatus.Delivered or QueueItemStatus.Failed or QueueItemStatus.Deferred), "the first attempt is over");
            await Task.Delay(500);      // one that comes at once has come by then
        }

        private static QueuedMail[] WaitingFor(Relaying Relay, String Address)
            => [.. Relay.Queue.Mails.Values.Where(mail => mail.EnvelopeFrom.Length > 0 &&
                                                          mail.EnvelopeTo.Contains(Address) &&
                                                          mail.Status is not (QueueItemStatus.Delivered or QueueItemStatus.Failed))];

        #endregion


        #region Refused for now

        [TestCase("here@next.example", "450 4.2.1 Mailbox busy")]
        [TestCase("gone@next.example", "450 4.2.1 Mailbox busy")]
        [TestCase("here@next.example", "451 4.7.1 Greylisted")]
        [TestCase("here@next.example", "452 4.2.2 Mailbox full")]
        [TestCase("here@next.example", "452 4.3.1 Insufficient system storage")]
        public async Task A_recipient_refused_for_now_beside_another_waits_for_the_interval(String Other, String Reply)
        {

            using var       nextHop = PartlyRefusing(Reply);
            await using var relay   = new Relaying(ClientFor(nextHop), Relaying.Quick() with { RetryIntervals = [ TimeSpan.FromHours(3) ] });

            var start = Timestamp.Now;
            await Done(await QueueFor(relay.Queue, Other, "later@next.example"));

            var retry = WaitingFor(relay, "later@next.example").Single();

            Assert.Multiple(() => {
                Assert.That(AttemptsFor(nextHop, "later@next.example"), Is.EqualTo(1), "not tried again at once");
                Assert.That(retry.EnvelopeTo,                           Is.EqualTo(new[] { "later@next.example" }));
                Assert.That(retry.Status,                               Is.EqualTo(QueueItemStatus.Deferred));
                Assert.That(retry.RetryCount,                           Is.EqualTo(1));
                Assert.That(retry.NextRetry,                            Is.InRange(start + TimeSpan.FromHours(3), Timestamp.Now + TimeSpan.FromHours(3.3)));
            });

        }


        [Test]
        public async Task The_cooldown_of_its_domain_does_not_shorten_the_interval()
        {

            using var       nextHop = PartlyRefusing();
            await using var relay   = new Relaying(ClientFor(nextHop), new QueueProcessorConfig());

            var start = Timestamp.Now;
            await Done(await QueueFor(relay.Queue, "here@next.example", "later@next.example"));

            Assert.That(WaitingFor(relay, "later@next.example").Single().NextRetry, Is.GreaterThanOrEqualTo(start + TimeSpan.FromMinutes(30)));

        }


        [Test]
        public async Task When_it_is_due_the_recipient_is_tried_again_and_only_that_one()
        {

            var directory = Path.Combine(Path.GetTempPath(), $"hermod-smtp-{Guid.NewGuid():N}");

            try
            {

                var             busy      = true;
                using var       nextHop   = new NextHop(line => busy && Recipient(line) == "later@next.example" ? "450 4.2.1 Mailbox busy" : null);
                using var       queue     = new FileMailQueue(directory, new QuietLogger());
                await using var processor = new QueueProcessor(queue,
                                                               ClientFor(nextHop),
                                                               new BounceHandler(new SMTPServerConfig { Hostname = "relay.hermod.test" }, queue, new QuietLogger()),
                                                               Relaying.Quick() with { RetryIntervals = [ TimeSpan.FromSeconds(3) ] },
                                                               new QuietLogger());

                await processor.StartAsync();
                await QueueFor(queue, "here@next.example", "later@next.example");

                Assert.That(await Within10Seconds(() => AttemptsFor(nextHop, "later@next.example") == 1), "the first attempt");
                busy = false;

                // Not due: asked, the queue does not have it.
                await Task.Delay(500);
                queue.SignalRetryCheck();
                await Task.Delay(500);
                Assert.That(AttemptsFor(nextHop, "later@next.example"), Is.EqualTo(1), "not yet");

                Assert.That(await Within10Seconds(() => {
                                queue.SignalRetryCheck();
                                return AttemptsFor(nextHop, "later@next.example") == 2;
                            }), "tried again when it is due");

                Assert.That(await Within10Seconds(() => queue.GetQueueLengthAsync().Result == 0), "nothing waits any more");
                Assert.That(AttemptsFor(nextHop, "here@next.example"), Is.EqualTo(1), "the one that has it does not get it again");

            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }

        }

        #endregion

        #region Given up on

        [TestCase("here@next.example", true)]
        [TestCase("here@next.example", false)]
        [TestCase("gone@next.example", true)]
        public async Task A_recipient_refused_for_now_for_the_last_time_is_bounced_and_not_tried_again(String Other, Boolean LastAttempt)
        {

            using var       nextHop = PartlyRefusing();
            await using var relay   = new Relaying(ClientFor(nextHop), LastAttempt
                                                                           ? Relaying.Quick() with { MaxRetries  = 1 }
                                                                           : Relaying.Quick() with { GiveUpAfter = TimeSpan.Zero });

            await Done(await QueueFor(relay.Queue, Other, "later@next.example"));

            var bounces = relay.Bounces.Where(bounce => bounce.MessageContent.Contains("Final-Recipient: rfc822; later@next.example")).ToArray();

            Assert.Multiple(() => {
                Assert.That(AttemptsFor(nextHop, "later@next.example"), Is.EqualTo(1));
                Assert.That(WaitingFor(relay, "later@next.example"),    Is.Empty);
                Assert.That(bounces,                                    Has.Length.EqualTo(1));
                Assert.That(bounces.FirstOrDefault()?.MessageContent,   Does.Contain("Action: failed").And.Contain("Status: 4.2.1").And.Contain("450 4.2.1 Mailbox busy"));
            });

        }

        #endregion

        #region Over the limit

        [TestCase("452 4.5.3 Too many recipients")]
        [TestCase("452 Too many recipients")]
        [TestCase("552 5.5.3 Too many recipients")]
        [TestCase("451 4.5.3 Too many recipients")]
        public async Task Recipients_over_the_limit_go_in_the_next_transactions_which_are_no_retries(String Reply)
        {

            var recipients       = Enumerable.Range(1, 250).Select(i => $"r{i}@next.example").ToArray();
            var (nextHop, taken) = Limited(100, Reply);

            using (nextHop)
            {

                // One attempt is all there is: a transaction that is no retry does not use it up.
                await using var relay = new Relaying(ClientFor(nextHop), Relaying.Quick() with { MaxRetries = 1 });

                await QueueFor(relay.Queue, recipients);

                Assert.That(await Within10Seconds(() => taken.Count >= recipients.Length), $"{taken.Count} of {recipients.Length} taken");
                await Task.Delay(300);

                Assert.Multiple(() => {
                    Assert.That(taken,                                                     Is.EquivalentTo(recipients), "each once");
                    Assert.That(nextHop.Commands.Count(line => line.StartsWith("MAIL")),   Is.EqualTo(3));
                    Assert.That(relay.Bounces,                                             Is.Empty);
                });

            }

        }


        [Test]
        public async Task One_that_is_busy_waits_while_those_over_the_limit_go_on()
        {

            var (nextHop, taken) = Limited(1, "452 4.5.3 Too many recipients", recipient => recipient == "later@next.example" ? "450 4.2.1 Mailbox busy" : null);

            using (nextHop)
            {

                await using var relay = new Relaying(ClientFor(nextHop));

                await Done(await QueueFor(relay.Queue, "a@next.example", "later@next.example", "b@next.example"));

                Assert.Multiple(() => {
                    Assert.That(taken,                                                             Is.EqualTo(new[] { "a@next.example", "b@next.example" }));
                    Assert.That(AttemptsFor(nextHop, "later@next.example"),                        Is.EqualTo(1));
                    Assert.That(WaitingFor(relay, "later@next.example").Single().NextRetry,        Is.GreaterThan(Timestamp.Now + TimeSpan.FromMinutes(29)));
                });

            }

        }


        [Test]
        public async Task When_the_next_hop_takes_nobody_the_message_waits()
        {

            var (nextHop, taken) = Limited(0, "452 4.5.3 Too many recipients", recipient => recipient == "gone@next.example" ? "550 5.1.1 No such user" : null);

            using (nextHop)
            {

                await using var relay = new Relaying(ClientFor(nextHop));

                await Done(await QueueFor(relay.Queue, "gone@next.example", "a@next.example"));

                Assert.Multiple(() => {
                    Assert.That(taken,                                                  Is.Empty);
                    Assert.That(AttemptsFor(nextHop, "a@next.example"),                 Is.EqualTo(1), "no transaction after one that took nobody");
                    Assert.That(WaitingFor(relay, "a@next.example").Single().NextRetry, Is.GreaterThan(Timestamp.Now + TimeSpan.FromMinutes(29)));
                });

            }

        }


        [Test]
        public async Task However_many_transactions_it_takes_each_recipient_gets_the_message_once()
        {

            // The id of a copy is its file name in the queue: it does not grow with every one of them.
            var directory        = Path.Combine(Path.GetTempPath(), $"hermod-smtp-{Guid.NewGuid():N}");
            var recipients       = Enumerable.Range(1, 40).Select(i => $"r{i}@next.example").ToArray();
            var (nextHop, taken) = Limited(1, "452 4.5.3 Too many recipients");

            try
            {

                using var       host      = nextHop;
                using var       queue     = new FileMailQueue(directory, new QuietLogger());
                await using var processor = new QueueProcessor(queue,
                                                               ClientFor(nextHop),
                                                               new BounceHandler(new SMTPServerConfig { Hostname = "relay.hermod.test" }, queue, new QuietLogger()),
                                                               Relaying.Quick(),
                                                               new QuietLogger());

                await processor.StartAsync();
                await QueueFor(queue, recipients);

                var clock = System.Diagnostics.Stopwatch.StartNew();
                while (clock.Elapsed < TimeSpan.FromSeconds(30) && (taken.Count < recipients.Length || await queue.GetQueueLengthAsync() > 0))
                    await Task.Delay(50);

                var longest = Directory.GetFiles(Path.Combine(directory, "queue", "delivered")).Max(file => Path.GetFileName(file).Length);

                Assert.Multiple(() => {
                    Assert.That(taken,   Is.EquivalentTo(recipients));
                    Assert.That(longest, Is.LessThan(100));
                });

            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }

        }


        [TestCase(452, "4.5.3 Too many recipients",            true)]
        [TestCase(452, "Too many recipients",                  true)]
        [TestCase(552, "5.5.3 Too many recipients",            true)]
        [TestCase(552, "Too many recipients",                  true)]
        [TestCase(451, "4.5.3 Too many recipients",            true)]
        [TestCase(451, "Try again later",                      false)]
        [TestCase(450, "4.2.1 Mailbox busy",                   false)]
        [TestCase(452, "4.2.2 Mailbox full",                   false)]
        [TestCase(552, "5.2.2 Mailbox full",                   false)]
        [TestCase(550, "5.5.3 Too many recipients",            false)]
        [TestCase(250, "2.1.5 ok",                             false)]
        public void Which_replies_are_the_limit_of_the_next_hop(Int32 Code, String Text, Boolean OverTheLimit)
        {
            Assert.That(new RecipientOutcome("a@next.example", Code, Text).IsOverTheLimit, Is.EqualTo(OverTheLimit));
        }

        #endregion

    }

}
