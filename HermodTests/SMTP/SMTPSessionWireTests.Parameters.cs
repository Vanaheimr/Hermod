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

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// MAIL/RCPT parameters on the wire (RFC 5321 §4.1.1.11): a refused parameter refuses
    /// the command, and nothing about the transaction changes.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        [Test]
        public async Task An_unknown_MAIL_parameter_is_555_and_opens_no_transaction()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),                                 Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example> X-NO-SUCH-PARAM=1"),  Is.EqualTo(555));

            // No transaction was opened by the refused MAIL.
            Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test>"),                         Is.EqualTo(503));

            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example> SIZE=100"),           Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test> NOTIFY=NEVER,SUCCESS"),     Is.EqualTo(501));
            Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test> NOTIFY=SUCCESS"),           Is.EqualTo(250));

        }


        [Test]
        public async Task After_HELO_a_MAIL_parameter_is_555()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("HELO client.example"),                         Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example> SIZE=100"),   Is.EqualTo(555));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"),            Is.EqualTo(250));

        }


        #region An AUTH parameter that stands for no mailbox (RFC 4954 §5, §8, S-78)

        [TestCase("nobody",                    TestName = "AUTH=nobody is 501 and opens no transaction")]
        [TestCase("alice+40",                  TestName = "AUTH=alice+40 is 501 and opens no transaction")]
        [TestCase("+40hermod.test",            TestName = "AUTH=+40hermod.test is 501 and opens no transaction")]
        [TestCase("alice+0D+0A+40hermod.test", TestName = "AUTH=alice+0D+0A+40hermod.test is 501 and opens no transaction")]
        [Description("RFC 4954 §8: \"The decoded form of the xtext MUST be either a <mailbox> or the two characters \"<>\"\" - an AUTH parameter that stands for neither is a parameter with an invalid value, and RFC 5321 §4.2.2 has 501 for it. The finding S-78 of SMTPConformanceTests")]
        public async Task An_AUTH_parameter_that_stands_for_no_mailbox_is_501(String Value)
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"), Is.EqualTo(250));

            await wire.SendAsync($"MAIL FROM:<sender@client.example> AUTH={Value}\r\n");
            var reply = await wire.ReplyAsync();

            Assert.That(reply.Code, Is.EqualTo(501));
            Assert.That(reply.Text, Does.StartWith("5.5.4 "), $"reply text was \"{reply.Text}\"");

            // No transaction was opened by the refused MAIL.
            Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test>"), Is.EqualTo(503));

        }


        [TestCase("sender+40client.example",   TestName = "AUTH=sender+40client.example is taken")]
        [TestCase("+22a+20b+22+40hermod.test", TestName = "AUTH with a quoted local part is taken")]
        [TestCase("<>",                        TestName = "AUTH=<> is taken")]
        [TestCase("+3C+3E",                    TestName = "AUTH=+3C+3E is taken")]
        [Description("RFC 4954 §5: a <mailbox> \"or the two character sequence \"<>\"\", encoded inside an xtext - in whatever way the xtext encodes it")]
        public async Task An_AUTH_parameter_that_stands_for_a_mailbox_or_none_is_taken(String Value)
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),                               Is.EqualTo(250));
            Assert.That(await wire.CommandAsync($"MAIL FROM:<sender@client.example> AUTH={Value}"),    Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test>"),                       Is.EqualTo(250));

        }

        #endregion

    }

}
