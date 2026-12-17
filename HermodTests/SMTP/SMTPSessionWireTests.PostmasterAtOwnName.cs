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
    /// RFC 5321 §4.5.1: "Any system that includes an SMTP server supporting mail relaying or
    /// delivery MUST support the reserved mailbox "postmaster" as a case-insensitive local name".
    /// The server takes "RCPT TO:&lt;Postmaster&gt;" for postmaster@ its own name, mx.hermod.test,
    /// which is none of its local domains: written out, that address is the same postmaster. The
    /// finding S-87 of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        [TestCase("postmaster@mx.hermod.test")]
        [TestCase("PostMaster@MX.Hermod.Test")]
        [TestCase("\"postmaster\"@mx.hermod.test")]
        public async Task The_postmaster_at_the_servers_own_name_is_its_postmaster(String Recipient)
        {

            await using var server = new Server(WithQueue: true);
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),               Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));
            Assert.That(await wire.CommandAsync($"RCPT TO:<{Recipient}>"),            Is.EqualTo(250), "not refused as a relay recipient");
            Assert.That(await wire.CommandAsync("DATA"),                              Is.EqualTo(354));

            await wire.SendAsync("Subject: test\r\n\r\nbody\r\n.\r\n");
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250));

            Assert.That(server.Storage.Envelopes.Single().To,  Is.EqualTo(new[] { Recipient }), "stored here");
            Assert.That(await server.Queue!.GetWaitingAsync(), Is.Empty,                        "not queued to be relayed to this server");

        }


        [Test]
        public async Task A_server_that_relays_stores_mail_for_the_postmaster_at_its_own_name()
        {

            await using var server = new Server(WithQueue: true, Configure: config => config with { RequireAuthForRelay = false });
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),               Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<postmaster@mx.hermod.test>"), Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("DATA"),                              Is.EqualTo(354));

            await wire.SendAsync("Subject: test\r\n\r\nbody\r\n.\r\n");
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250));

            Assert.That(server.Storage.Envelopes.Single().To,  Is.EqualTo(new[] { "postmaster@mx.hermod.test" }), "stored here");
            Assert.That(await server.Queue!.GetWaitingAsync(), Is.Empty,                                            "not relayed to itself");

        }


        /// <summary>
        /// The server's name in U-labels, the postmaster at it in A-labels: one name (RFC 5890 §2.3.2.1).
        /// </summary>
        [Test]
        public async Task The_postmaster_at_the_servers_own_name_in_A_labels_is_its_postmaster()
        {

            await using var server = new Server(Configure: config => config with { Hostname = "mx.bücher.test" });
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),                       Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"),         Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<postmaster@mx.xn--bcher-kva.test>"), Is.EqualTo(250));

        }


        /// <summary>
        /// The postmaster is not asked about (RFC 5321 §4.5.1) - at the server's own name neither.
        /// </summary>
        [Test]
        public async Task The_postmaster_at_the_servers_own_name_is_not_asked_about()
        {

            var mailboxes          = new Mailboxes();

            await using var server = new Server(RecipientValidator: mailboxes);
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),                 Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"),   Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<postmaster@mx.hermod.test>"), Is.EqualTo(250));
            Assert.That(mailboxes.Asked, Is.Empty);

        }


        /// <summary>
        /// Guards: another mailbox at the server's own name, which is none of its local domains,
        /// and the postmaster at a name that only ends in it, are relay recipients as before.
        /// </summary>
        [TestCase("alice@mx.hermod.test")]
        [TestCase("postmaster@mx.hermod.test.example")]
        [TestCase("postmaster@x.mx.hermod.test")]
        public async Task Other_recipients_at_or_near_the_servers_own_name_are_relay_recipients(String Recipient)
        {

            await using var server = new Server(WithQueue: true);
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),               Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));

            await wire.SendAsync($"RCPT TO:<{Recipient}>\r\n");
            var refused = await wire.ReplyAsync();
            Assert.That(refused.Code, Is.EqualTo(550));
            Assert.That(refused.Text, Does.Contain("5.7.1"));

        }

    }

}
