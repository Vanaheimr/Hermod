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
using System.Text.RegularExpressions;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The MT-PRIORITY of a relayed message on the MAIL command (RFC 6710 §4.2, §4.3): to a next
    /// hop that supports the extension the priority of the message goes, 0 included; to one that
    /// does not, none.
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        #region The priority on the MAIL command of a relayed message (RFC 6710 §4.2)

        /// <summary>
        /// Relay one queued message of the given priority to a next hop, and give its MAIL command.
        /// </summary>
        private static async Task<String> MailCommandOfARelayed(SByte Priority, Boolean NextHopSupportsMtPriority)
        {

            using var nextHop = new NextHop(Extensions: NextHopSupportsMtPriority
                                                            ? [ "PIPELINING", "8BITMIME", "SIZE 10485760", "ENHANCEDSTATUSCODES", "MT-PRIORITY" ]
                                                            : [ "PIPELINING", "8BITMIME", "SIZE 10485760", "ENHANCEDSTATUSCODES" ]);

            var queue     = new MemoryQueue();
            var logger    = new QuietLogger();
            var client    = new SMTPOutboundClient(new SmtpOutboundConfig {
                                                       LocalHostname     = "relay.hermod.test",
                                                       SmartHost         = "127.0.0.1",
                                                       SmartHostPort     = nextHop.Port,
                                                       ConnectTimeoutMs  = 3_000,
                                                       ReadTimeoutMs     = 5_000,
                                                       WriteTimeoutMs    = 3_000
                                                   },
                                                   null,
                                                   new NoDNS(),
                                                   logger);

            var processor = new QueueProcessor(queue,
                                               client,
                                               new BounceHandler(new SMTPServerConfig { Hostname = "relay.hermod.test" }, queue, logger),
                                               new QueueProcessorConfig { DomainCooldownSeconds = 0 },
                                               logger);

            var queued    = new QueuedMail {
                                Id              = "relayed-priority",
                                EnvelopeFrom    = "anna@example.org",
                                EnvelopeTo      = [ "you@next.example" ],
                                MessageContent  = "From: anna@example.org\r\nTo: you@next.example\r\nSubject: relayed\r\n\r\nbody\r\n",
                                TargetDomain    = "next.example",
                                Priority        = Priority
                            };

            await queue.EnqueueAsync(queued);
            await processor.StartAsync();

            var stopwatch = Stopwatch.StartNew();
            while (stopwatch.Elapsed < TimeSpan.FromSeconds(10) && queued.Status is QueueItemStatus.Pending or QueueItemStatus.Processing)
                await Task.Delay(50);

            await Task.Delay(100);
            await processor.StopAsync();
            await processor.DisposeAsync();

            return nextHop.Commands.Single(command => command.StartsWith("MAIL", StringComparison.OrdinalIgnoreCase));

        }

        /// <summary>
        /// The values of the MT-PRIORITY parameters of a MAIL command.
        /// </summary>
        private static String[] MtPrioritiesOf(String MailCommand)
            => [.. Regex.Matches(MailCommand[(MailCommand.LastIndexOf('>') + 1)..], @"(?:^|\s)MT-PRIORITY=(\S*)", RegexOptions.IgnoreCase).
                         Select(match => match.Groups[1].Value)];


        [TestCase(  0, "0")]
        [TestCase( -3, "-3")]
        [TestCase(  4, "4")]
        [TestCase( -9, "-9")]
        [TestCase(  9, "9")]
        public async Task A_relayed_message_goes_with_its_priority_to_a_next_hop_that_supports_MT_PRIORITY(Int32 Priority, String Expected)

            => Assert.That(MtPrioritiesOf(await MailCommandOfARelayed((SByte) Priority, NextHopSupportsMtPriority: true)),
                           Is.EqualTo(new[] { Expected }));


        [TestCase( 0)]
        [TestCase(-3)]
        public async Task A_relayed_message_goes_without_MT_PRIORITY_to_a_next_hop_that_does_not_support_it(Int32 Priority)

            => Assert.That(MtPrioritiesOf(await MailCommandOfARelayed((SByte) Priority, NextHopSupportsMtPriority: false)),
                           Is.Empty);

        #endregion

    }

}
