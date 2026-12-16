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

using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// RFC 1123 §5.2.17: "An SMTP MUST accept and recognize a domain literal for any of its own
    /// IP addresses" - and RFC 5321 §4.1.3 keeps the literal for a host the domain name system
    /// does not reach. Mail to "postmaster@[127.0.0.1]", sent to this server on 127.0.0.1, is
    /// this server's: not a relay recipient. The finding S-86 of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        [TestCase("postmaster@[127.0.0.1]")]
        [TestCase("alice@[127.0.0.1]")]
        [TestCase("alice@[IPv6:::ffff:127.0.0.1]")]
        public async Task A_domain_literal_of_the_servers_own_address_is_its_own(String Recipient)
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
            Assert.That(await server.Queue!.GetWaitingAsync(), Is.Empty,                        "not queued to be sent back to this server");

        }


        [Test]
        public async Task A_server_that_relays_stores_mail_for_its_own_address_literal()
        {

            await using var server = new Server(WithQueue: true, Configure: config => config with { RequireAuthForRelay = false });
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),               Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<bob@[127.0.0.1]>"),         Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("DATA"),                              Is.EqualTo(354));

            await wire.SendAsync("Subject: test\r\n\r\nbody\r\n.\r\n");
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250));

            Assert.That(server.Storage.Envelopes.Single().To,  Is.EqualTo(new[] { "bob@[127.0.0.1]" }), "stored here");
            Assert.That(await server.Queue!.GetWaitingAsync(), Is.Empty,                                 "not relayed to itself");

        }


        /// <summary>
        /// A local recipient like any other: one at the server's own address is asked about,
        /// the postmaster is not (RFC 5321 §4.5.1).
        /// </summary>
        [Test]
        public async Task A_recipient_at_the_servers_own_address_literal_is_asked_about()
        {

            var mailboxes          = new Mailboxes("alice@[127.0.0.1]");

            await using var server = new Server(RecipientValidator: mailboxes);
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),               Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<alice@[127.0.0.1]>"),       Is.EqualTo(250));

            await wire.SendAsync("RCPT TO:<carol@[127.0.0.1]>\r\n");
            var unknown = await wire.ReplyAsync();
            Assert.That(unknown.Code, Is.EqualTo(550));
            Assert.That(unknown.Text, Does.Contain("5.1.1"), "no such mailbox - not a relay refusal");

            Assert.That(await wire.CommandAsync("RCPT TO:<postmaster@[127.0.0.1]>"),  Is.EqualTo(250));
            Assert.That(mailboxes.Asked, Is.EqualTo(new[] { "alice@[127.0.0.1]", "carol@[127.0.0.1]" }));

        }


        /// <summary>
        /// Guards: a domain literal of another host - and of the wildcard address, which names
        /// none - is a relay recipient as before.
        /// </summary>
        [TestCase("postmaster@[192.0.2.1]")]
        [TestCase("alice@[IPv6:2001:db8::1]")]
        [TestCase("alice@[0.0.0.0]")]
        public async Task A_domain_literal_of_another_host_is_refused_as_a_relay_recipient(String Recipient)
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


        [Test]
        public async Task A_server_that_relays_queues_mail_for_another_hosts_address_literal()
        {

            await using var server = new Server(WithQueue: true, Configure: config => config with { RequireAuthForRelay = false });
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),               Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<bob@[192.0.2.1]>"),         Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("DATA"),                              Is.EqualTo(354));

            await wire.SendAsync("Subject: test\r\n\r\nbody\r\n.\r\n");
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250));

            Assert.That((await server.Queue!.GetWaitingAsync()).Single().EnvelopeTo, Is.EqualTo(new[] { "bob@[192.0.2.1]" }), "queued");
            Assert.That(server.Storage.Envelopes, Is.Empty, "not stored here");

        }

    }

}
