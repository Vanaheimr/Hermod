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

using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// What MailSender queues of what it is given: a message that was received before without the
    /// Return-Path of that, and no message for a recipient nobody could send to. The findings C-35
    /// and C-36 of SMTPConformanceTests.
    /// </summary>
    [TestFixture]
    public class MailSenderTests
    {

        #region Setup

        private sealed class QuietLogger : ILogger
        {
            public void Log(LogLevel level, String message) { }
        }

        private static readonly String[] Lines = [
            "From: <app@client.example>",
            "To: <you@example.org>",
            "Subject: Gr\u00FC\u00DFe",
            "",
            "Return-Path: <body@client.example>",
            "Gr\u00FC\u00DFe"
        ];

        private static async Task<QueuedMail[]> Send(Func<MailSender, Task> How)
        {

            var directory = Directory.CreateTempSubdirectory("hermod-mailsender-").FullName;

            try
            {

                using var queue = new FileMailQueue(directory, new QuietLogger());

                await How(new MailSender(queue, new QuietLogger()));

                return [ .. await queue.GetPendingAsync() ];

            }
            finally
            {
                try { Directory.Delete(directory, recursive: true); } catch { }
            }

        }

        #endregion


        #region C-35: a Return-Path in a message that is sent

        [TestCase("envelope", TestName = "C-35: a message is sent without the Return-Path it was received with: an envelope")]
        [TestCase("text",     TestName = "C-35: a message is sent without the Return-Path it was received with: its text")]
        [TestCase("octets",   TestName = "C-35: a message is sent without the Return-Path it was received with: its octets")]
        [Description("C-35 - RFC 5321 §4.4: \"A message-originating SMTP system SHOULD NOT send a message that already contains a Return-path header field\"; the rest of it goes as it is")]
        public async Task A_message_is_sent_without_the_Return_Path_it_was_received_with(String How)
        {

            async Task<String> Sent(String[] Message)
            {

                var text   = String.Join("\r\n", Message) + "\r\n";

                var queued = await Send(sender => How switch {
                                                      "envelope"  => sender.SendAsync(new EMailEnvelop(EMail.Parse(Message))),
                                                      "text"      => sender.SendAsync("app@client.example", [ "you@example.org" ], text),
                                                      _           => sender.SendAsync("app@client.example", [ "you@example.org" ], Encoding.Latin1.GetBytes(text))
                                                  });

                return queued.Single().MessageOctets is { } octets
                           ? Encoding.Latin1.GetString(octets)
                           : queued.Single().MessageContent;

            }

            var asItIs = await Sent(Lines);

            Assert.Multiple(async () => {
                Assert.That(asItIs,                                                                                  Does.Contain("\r\n\r\nReturn-Path: <body@client.example>\r\nGr\u00FC\u00DFe"));
                Assert.That(await Sent([ "Return-Path: <bounces@list.example>",       .. Lines ]),                   Is.EqualTo(asItIs));
                Assert.That(await Sent([ "return-path:", " <bounces@list.example>",   .. Lines ]),                   Is.EqualTo(asItIs));
            });

        }

        #endregion

        #region C-36: a recipient without a domain

        [TestCase("you@example.org", "alice",           TestName = "C-36: a recipient without a domain is refused, and not passed over")]
        [TestCase("you@example.org", "alice@",          TestName = "C-36: a recipient with an empty domain is refused")]
        [TestCase("you@example.org", "@example.org",    TestName = "C-36: a recipient without a local-part is refused")]
        [TestCase("you@example.org", "",                TestName = "C-36: an empty recipient is refused")]
        public async Task A_recipient_without_a_domain_is_refused(String First, String Second)
        {

            var queued = await Send(sender => {
                                        Assert.That(async () => await sender.SendAsync("app@client.example", [ First, Second ], String.Join("\r\n", Lines)),
                                                    Throws.InstanceOf<ArgumentException>().With.Message.Contains($"\"{Second}\""));
                                        return Task.CompletedTask;
                                    });

            Assert.That(queued, Is.Empty, "nor is the message sent to the other one");

        }

        [Test(Description = "Two recipients of two domains are two messages in the queue (a guard for C-36)")]
        public async Task Each_domain_has_a_message_of_its_own()

            => Assert.That((await Send(sender => sender.SendAsync("app@client.example", [ "you@example.org", "me@example.net" ], String.Join("\r\n", Lines)))).
                               SelectMany(mail => mail.EnvelopeTo),
                           Is.EquivalentTo(new[] { "you@example.org", "me@example.net" }));

        #endregion

    }

}
