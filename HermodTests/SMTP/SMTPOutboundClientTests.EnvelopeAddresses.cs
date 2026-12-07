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

using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// RFC 5321 §4.1.2: ASCII "control characters" (decimal value 0-31 and 127) "MUST NOT be used
    /// in MAIL or RCPT commands"; §2.3.8: CR and LF only as the CRLF that ends a line. The relay
    /// takes an envelope address with one in it to no host - a CR LF would end the command and
    /// name the next hop a recipient, or a command, of its own -, and MailSender queues no such
    /// message. The finding O-39 of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        [TestCase("sender@client.example",                        "you\r\nRCPT TO:<postmaster>\r\nNOOP <x@next.example",  "5.1.3", TestName = "The relay sends no recipient with CR LF and a command in it")]
        [TestCase("sender@client.example",                        "you\nRCPT TO:<postmaster@next.example",                "5.1.3", TestName = "The relay sends no recipient with a bare LF in it")]
        [TestCase("sender@client.example",                        "you\there@next.example",                               "5.1.3", TestName = "The relay sends no recipient with an HT in it")]
        [TestCase("sender@client.example\r\nRCPT TO:<postmaster", "you@next.example",                                     "5.1.7", TestName = "The relay sends no reverse-path with CR LF and a command in it")]
        [TestCase("sender\x7F@client.example",                    "you@next.example",                                     "5.1.7", TestName = "The relay sends no reverse-path with a DEL in it")]
        public async Task The_relay_sends_no_envelope_address_with_a_control_character(String From, String To, String Status)
        {

            using var nextHop = new NextHop();

            var result = await Send(nextHop, [ To ], From: From);

            Assert.That(result.Status,       Is.EqualTo(SendStatus.PermFail));
            Assert.That(result.ResponseCode, Is.EqualTo(553));
            Assert.That(result.ResponseText, Does.StartWith(Status));
            Assert.That(nextHop.Commands,    Is.Empty, "no host is even greeted");

        }


        [Test]
        public async Task SendDirectAsync_relays_no_envelope_address_with_a_control_character()
        {

            using var nextHop = new NextHop();

            var sender  = new MailSender(new MemoryQueue(), new QuietLogger(), ClientFor(nextHop));
            var mail    = EMail.Parse([ "From: sender@client.example", "To: you@next.example", "Subject: relay", "", "hello" ]);

            var results = await sender.SendDirectAsync(new EMailEnvelop(EMailAddressList.Create(SimpleEMailAddress.Parse("sender@client.example")),
                                                                        EMailAddressList.Create(SimpleEMailAddress.Parse("you@next.example\r\nRCPT TO:<postmaster")),
                                                                        mail));

            await Task.Delay(100);

            Assert.That(results.Select(result => result.Result.Status), Is.EqualTo(new[] { SendStatus.PermFail }));
            Assert.That(nextHop.Commands,                               Has.None.StartsWith("MAIL").And.None.StartsWith("RCPT"));

        }


        [Test]
        public async Task SendDirectAsync_relays_an_envelope_without_control_characters_as_it_is()
        {

            using var nextHop = new NextHop();

            var sender  = new MailSender(new MemoryQueue(), new QuietLogger(), ClientFor(nextHop));
            var mail    = EMail.Parse([ "From: sender@client.example", "To: you@next.example", "Subject: relay", "", "hello" ]);

            var results = await sender.SendDirectAsync(new EMailEnvelop(EMailAddressList.Create(SimpleEMailAddress.Parse("a-b+c@client.example")),
                                                                        EMailAddressList.Create(SimpleEMailAddress.Parse("first.last@next.example")),
                                                                        mail));

            await Task.Delay(100);

            Assert.That(results.Select(result => result.Result.Status), Is.EqualTo(new[] { SendStatus.Success }));
            Assert.That(nextHop.Commands.Where(command => command.StartsWith("MAIL")), Has.One.StartsWith("MAIL FROM:<a-b+c@client.example>"));
            Assert.That(nextHop.Commands.Where(command => command.StartsWith("RCPT")), Has.One.StartsWith("RCPT TO:<first.last@next.example>"));

        }


        [TestCase("sender@client.example",              "you@next.example\r\nRCPT TO:<postmaster@next.example", TestName = "MailSender queues no message for a recipient with CR LF in it")]
        [TestCase("sender@client.example\r\nNOOP <x",   "you@next.example",                                     TestName = "MailSender queues no message from a reverse-path with CR LF in it")]
        public void MailSender_queues_no_envelope_address_with_a_control_character(String From, String To)
        {

            var queue  = new MemoryQueue();
            var sender = new MailSender(queue, new QuietLogger());

            Assert.That(async () => await sender.SendAsync(From, [ To ], "Subject: relay\r\n\r\nhello\r\n"), Throws.ArgumentException);

            var mail   = EMail.Parse([ "From: sender@client.example", "To: you@next.example", "Subject: relay", "", "hello" ]);

            Assert.That(async () => await sender.SendAsync(new EMailEnvelop(EMailAddressList.Create(SimpleEMailAddress.Parse(From)),
                                                                            EMailAddressList.Create(SimpleEMailAddress.Parse(To)),
                                                                            mail)),
                        Throws.ArgumentException);

            Assert.That(queue.Mails, Is.Empty);

        }

    }

}
