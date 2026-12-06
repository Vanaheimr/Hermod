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

using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// A bounce, a DSN or a report the server makes for one of its own domains - to its own
    /// postmaster, say - is delivered into its own mail store by the queue, not sent out through
    /// the SMTP client: to a smarthost, or to an MX that is this server again, a routing loop.
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        /// <summary>
        /// Queue one message for the given recipients, at the given domain, with the given local
        /// delivery, and return the message afterwards and what the mail store holds.
        /// </summary>
        private static async Task<(QueuedMail Mail, String[] Stored)> Deliver(NextHop         NextHop,
                                                                             LocalDelivery?  Local,
                                                                             String          Store,
                                                                             String          From,
                                                                             params String[] To)
        {

            var queue     = new MemoryQueue();
            var logger    = new QuietLogger();
            var processor = new QueueProcessor(queue,
                                               ClientFor(NextHop),
                                               new BounceHandler(new SMTPServerConfig { Hostname = "mail.hermod.test" }, queue, logger),
                                               new QueueProcessorConfig { DomainCooldownSeconds = 0 },
                                               logger) {
                                LocalDelivery = Local
                            };

            var mail      = new QueuedMail {
                                Id              = $"local-{Guid.NewGuid():N}",
                                EnvelopeFrom    = From,
                                EnvelopeTo      = To,
                                MessageContent  = "From: MAILER-DAEMON@hermod.test\r\nSubject: report\r\n\r\nhello\r\n",
                                TargetDomain    = To[0].Split('@')[1]
                            };

            await processor.StartAsync();
            await queue.EnqueueAsync(mail);

            var stopwatch = Stopwatch.StartNew();
            while (stopwatch.Elapsed < TimeSpan.FromSeconds(10) &&
                   mail.Status is QueueItemStatus.Pending or QueueItemStatus.Processing)
                await Task.Delay(50);

            await processor.StopAsync();
            await processor.DisposeAsync();

            return (mail, Directory.Exists(Store)
                              ? [ .. Directory.GetFiles(Store, "*.eml").Select(File.ReadAllText) ]
                              : []);

        }

        /// <summary>
        /// A store of its own, straight in the temp directory. Under a fixed folder of the tests'
        /// own, one left behind by a run as another user (root, say) made every delivery fail.
        /// </summary>
        private static String NewStore()
            => Path.Combine(Path.GetTempPath(), $"hermod-store-{Guid.NewGuid():N}");


        [Test]
        public async Task A_report_for_a_local_domain_is_stored_here_and_not_sent_out()
        {

            using var nextHop = new NextHop(_ => null);
            var       store   = NewStore();

            try
            {

                var local          = new LocalDelivery(domain => domain == "hermod.test", new FileMailStorage(store, new QuietLogger()));
                var (mail, stored) = await Deliver(nextHop, local, store, "", "postmaster@hermod.test");

                Assert.That(mail.Status,       Is.EqualTo(QueueItemStatus.Delivered));
                Assert.That(stored,            Has.Length.EqualTo(1));
                Assert.That(stored[0],         Does.Contain("Return-Path: <>\r\n").And.Contain("Subject: report"));
                Assert.That(stored[0],         Does.Contain("X-Envelope-To: postmaster@hermod.test"));
                Assert.That(nextHop.Commands,  Is.Empty, "the message went out");

            }
            finally
            {
                try { Directory.Delete(store, true); } catch { }
            }

        }


        [Test]
        public async Task A_message_for_another_domain_still_goes_out()
        {

            using var nextHop = new NextHop(_ => null);
            var       store   = NewStore();

            try
            {

                var local          = new LocalDelivery(domain => domain == "hermod.test", new FileMailStorage(store, new QuietLogger()));
                var (mail, stored) = await Deliver(nextHop, local, store, "postmaster@hermod.test", "you@next.example");

                Assert.That(mail.Status,       Is.EqualTo(QueueItemStatus.Delivered));
                Assert.That(stored,            Is.Empty);
                Assert.That(nextHop.DataLines, Does.Contain("hello"));

            }
            finally
            {
                try { Directory.Delete(store, true); } catch { }
            }

        }


        [Test]
        public async Task Without_a_local_delivery_every_message_goes_out()
        {

            using var nextHop = new NextHop(_ => null);
            var       store   = NewStore();

            var (mail, stored) = await Deliver(nextHop, null, store, "", "postmaster@hermod.test");

            Assert.That(mail.Status,       Is.EqualTo(QueueItemStatus.Delivered));
            Assert.That(stored,            Is.Empty);
            Assert.That(nextHop.DataLines, Does.Contain("hello"));

        }

    }

}
