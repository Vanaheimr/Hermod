/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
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
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// A message whose UTF-8 is in the header fields of its body parts only (RFC 6532 §3.7), on
    /// its way out. One of this host's own, or one that came with SMTPUTF8, goes with SMTPUTF8
    /// or not at all (RFC 6531 §3.4, §3.5); of one that came without it nobody said that it needs
    /// it, and it goes on as it came where the next hop does not offer it (§3.6). The finding O-40
    /// of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        private static readonly String[] withSmtpUtf8     = [ "8BITMIME", "SMTPUTF8" ];
        private static readonly String[] withoutSmtpUtf8  = [ "8BITMIME" ];

        private static Byte[] WithUtf8FileName(Encoding? Charset = null)
            => (Charset ?? Encoding.UTF8).GetBytes(String.Join("\r\n", Utf8PartHeadersTests.FileName) + "\r\n");


        /// <summary>
        /// The MAIL of the message itself - not that of the report on it, which goes the same way.
        /// </summary>
        private static String AppMail(NextHop NextHop)
            => NextHop.Commands.FirstOrDefault(command => command.StartsWith("MAIL FROM:<app@")) ?? "";


        /// <summary>
        /// Let a QueueProcessor deliver what Enqueue puts into its queue, and return that.
        /// </summary>
        private static async Task<QueuedMail> Deliver(NextHop NextHop, Func<MemoryQueue, Task> Enqueue)
        {

            var queue     = new MemoryQueue();
            var logger    = new QuietLogger();
            var processor = new QueueProcessor(queue,
                                               ClientFor(NextHop),
                                               new BounceHandler(new SMTPServerConfig { Hostname = "relay.hermod.test" }, queue, logger),
                                               new QueueProcessorConfig { DomainCooldownSeconds = 0 },
                                               logger);

            await processor.StartAsync();
            await Enqueue(queue);

            var mail      = queue.Mails.Values.First(queued => queued.EnvelopeFrom.Length > 0);
            var stopwatch = Stopwatch.StartNew();

            while (stopwatch.Elapsed < TimeSpan.FromSeconds(10) && mail.Status is QueueItemStatus.Pending or QueueItemStatus.Processing)
                await Task.Delay(50);

            await Task.Delay(100);
            await processor.StopAsync();
            await processor.DisposeAsync();

            return mail;

        }


        [TestCase(true,  true,   TestName = "A message of our own with a UTF-8 file name goes with SMTPUTF8: octets")]
        [TestCase(true,  false,  TestName = "A message of our own with a UTF-8 file name goes with SMTPUTF8: text")]
        [TestCase(false, true,   TestName = "A message of our own with a UTF-8 file name does not go to a server without SMTPUTF8: octets")]
        [TestCase(false, false,  TestName = "A message of our own with a UTF-8 file name does not go to a server without SMTPUTF8: text")]
        public async Task A_message_of_our_own_with_a_UTF_8_file_name(Boolean Offered, Boolean AsOctets)
        {

            using var nextHop = new NextHop(Extensions: Offered ? withSmtpUtf8 : withoutSmtpUtf8);

            var mail = await Deliver(nextHop, queue => {
                                                  var sender = new MailSender(queue, new QuietLogger());
                                                  return AsOctets
                                                             ? sender.SendAsync("app@client.example", [ "you@next.example" ], WithUtf8FileName())
                                                             : sender.SendAsync("app@client.example", [ "you@next.example" ], Encoding.UTF8.GetString(WithUtf8FileName()));
                                              });

            Assert.Multiple(() => {
                Assert.That(mail.Status,      Is.EqualTo(Offered ? QueueItemStatus.Delivered : QueueItemStatus.Failed), mail.LastError);
                Assert.That(AppMail(nextHop), Is.EqualTo(Offered ? "MAIL FROM:<app@client.example> BODY=8BITMIME SMTPUTF8" : ""));
            });

        }


        [TestCase(true,  true,   "MAIL FROM:<app@client.example> BODY=8BITMIME SMTPUTF8",  TestName = "A relayed message with a UTF-8 file name that came with SMTPUTF8 goes on with it")]
        [TestCase(true,  false,  "",                                                       TestName = "A relayed message with a UTF-8 file name that came with SMTPUTF8 does not go to a server without it")]
        [TestCase(false, true,   "MAIL FROM:<app@client.example> BODY=8BITMIME SMTPUTF8",  TestName = "A relayed message with a UTF-8 file name that came without SMTPUTF8 goes on with it where it is offered")]
        [TestCase(false, false,  "MAIL FROM:<app@client.example> BODY=8BITMIME",           TestName = "A relayed message with a UTF-8 file name that came without SMTPUTF8 goes on as it came where it is not offered")]
        public async Task A_relayed_message_with_a_UTF_8_file_name(Boolean CameWithSmtpUtf8, Boolean Offered, String Command)
        {

            using var nextHop = new NextHop(Extensions: Offered ? withSmtpUtf8 : withoutSmtpUtf8);

            var mail = await Deliver(nextHop, queue => queue.EnqueueAsync(Relayed(WithUtf8FileName(), CameWithSmtpUtf8, "you@next.example")));

            Assert.Multiple(() => {
                Assert.That(mail.Status,      Is.EqualTo(Command.Length > 0 ? QueueItemStatus.Delivered : QueueItemStatus.Failed), mail.LastError);
                Assert.That(AppMail(nextHop), Is.EqualTo(Command));
            });

        }


        [TestCase(true,   TestName = "A file name in ISO-8859-1 needs no SMTPUTF8, though the message came with it")]
        [TestCase(false,  TestName = "A file name in ISO-8859-1 needs no SMTPUTF8")]
        public async Task A_file_name_in_ISO_8859_1_needs_no_SMTPUTF8(Boolean CameWithSmtpUtf8)
        {

            using var nextHop = new NextHop(Extensions: withSmtpUtf8);

            var mail = await Deliver(nextHop, queue => queue.EnqueueAsync(Relayed(WithUtf8FileName(Encoding.Latin1), CameWithSmtpUtf8, "you@next.example")));

            Assert.Multiple(() => {
                Assert.That(mail.Status,      Is.EqualTo(QueueItemStatus.Delivered), mail.LastError);
                Assert.That(AppMail(nextHop), Is.EqualTo("MAIL FROM:<app@client.example> BODY=8BITMIME"));
            });

        }


        [Test]
        public async Task The_copy_for_a_recipient_refused_for_now_keeps_SMTPUTF8()
        {

            using var nextHop = new NextHop(Refusing("later", "450 4.2.1 Mailbox busy"), Extensions: withSmtpUtf8);

            MemoryQueue? queue = null;

            var mail = await Deliver(nextHop, memory => {
                                                  queue = memory;
                                                  return memory.EnqueueAsync(Relayed(WithUtf8FileName(), true, "now@next.example", "later@next.example"));
                                              });

            var retry = queue!.Mails.Values.Single(copy => copy.Id != mail.Id);

            Assert.Multiple(() => {
                Assert.That(retry.EnvelopeTo, Is.EqualTo(new[] { "later@next.example" }));
                Assert.That(retry.SmtpUtf8,   Is.True);
            });

        }


        private static QueuedMail Relayed(Byte[] Octets, Boolean SmtpUtf8, params String[] To)

            => new () {
                   Id              = $"utf8-{Guid.NewGuid():N}",
                   EnvelopeFrom    = "app@client.example",
                   EnvelopeTo      = To,
                   MessageContent  = Encoding.UTF8.GetString(Octets),
                   MessageOctets   = Octets,
                   TargetDomain    = "next.example",
                   SmtpUtf8        = SmtpUtf8
               };

    }

}
