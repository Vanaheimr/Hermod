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

using System.Text.Json;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// RFC 5321 §4.5.1: "SMTP systems are expected to make every reasonable effort to accept mail
    /// directed to Postmaster from any other system on the Internet." Mail for the postmaster alone
    /// is taken though SPF or DMARC would have it refused, and says what they found; the reply
    /// that refuses other mail names the domain whose policy it is. The finding S-94 of
    /// SMTPConformanceTests.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        /// <summary>
        /// One message to the given recipients, all of them taken at RCPT; the reply to its end of data.
        /// </summary>
        private static async Task<(Int32 Code, String Text)> SendToAll(Server           Server,
                                                                       String           MailFrom,
                                                                       String           From,
                                                                       params String[]  Recipients)
        {

            using var wire = await Server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),       Is.EqualTo(250));
            Assert.That(await wire.CommandAsync($"MAIL FROM:<{MailFrom}>"),   Is.EqualTo(250));

            foreach (var recipient in Recipients)
                Assert.That(await wire.CommandAsync($"RCPT TO:<{recipient}>"), Is.EqualTo(250), recipient);

            Assert.That(await wire.CommandAsync("DATA"),                      Is.EqualTo(354));
            await wire.SendAsync($"From: {From}\r\nSubject: Your server refuses our mail\r\n\r\nbody\r\n.\r\n");

            return await wire.ReplyAsync();

        }


        [TestCase("sender@client.example", "postmaster@hermod.test",         TestName = "The postmaster gets mail that fails SPF: postmaster@ a local domain")]
        [TestCase("sender@client.example", "Postmaster",                     TestName = "The postmaster gets mail that fails SPF: Postmaster without a domain")]
        [TestCase("sender@client.example", "postmaster@mx.hermod.test",      TestName = "The postmaster gets mail that fails SPF: postmaster@ the server's own name")]
        [TestCase("sender@client.example", "\"post\\master\"@hermod.test",  TestName = "The postmaster gets mail that fails SPF: in a quoted form")]
        [TestCase("",                      "postmaster@hermod.test",         TestName = "The postmaster gets mail that fails SPF: a null reverse-path, by its HELO")]
        [Description("RFC 5321 §4.5.1: \"SMTP systems are expected to make every reasonable effort to accept mail directed to Postmaster from any other system on the Internet.\"")]
        public async Task The_postmaster_gets_mail_that_fails_SPF(String MailFrom, String Recipient)
        {

            await using var server = new Server(DNS: new TxtDNS(SpfHardFail));

            var reply = await SendToAll(server, MailFrom, "sender@client.example", Recipient);

            Assert.That(reply.Code, Is.EqualTo(250), reply.Text);

            Assert.Multiple(() => {
                Assert.That(AuthenticationResults(server),     Does.Contain("spf=fail"), "taken, and what SPF found is said");
                Assert.That(server.Storage.Messages.Single(),  Does.Not.Contain("X-DMARC-Quarantine"), "no DMARC policy, nothing to mark");
            });

        }


        [Test(Description = "RFC 5321 §4.5.1, RFC 7489 §6.7: \"Mail Receivers MAY choose to accept email that fails the DMARC mechanism check even if the Domain Owner has published a \"reject\" policy.\"")]
        public async Task The_postmaster_gets_mail_that_fails_DMARC_marked_as_suspicious()
        {

            await using var server = new Server(DNS: new TxtDNS(SpfHardFail, DmarcReject));

            var reply = await SendToAll(server, "sender@client.example", "sender@client.example", "postmaster@hermod.test", "postmaster@mx.hermod.test");

            Assert.That(reply.Code, Is.EqualTo(250), reply.Text);

            Assert.Multiple(() => {
                Assert.That(server.Storage.Messages,           Has.All.Contain("spf=fail").And.All.Contain("dmarc=fail header.from=client.example policy.dmarc=reject (p=reject)"));
                Assert.That(server.Storage.Messages,           Has.All.Contain("X-DMARC-Quarantine: true\r\n"), "as a message under p=quarantine is");
            });

        }


        [TestCase(true,  false, "5.7.23 ", TestName = "Mail to the postmaster and another mailbox is refused: SPF")]
        [TestCase(false, true,  "5.7.1 ",  TestName = "Mail to the postmaster and another mailbox is refused: DMARC")]
        public async Task Mail_to_the_postmaster_and_another_mailbox_is_refused(Boolean Spf, Boolean Dmarc, String Status)
        {

            // Else the postmaster in a second RCPT would be the way round both checks to everybody.
            await using var server = new Server(DNS: new TxtDNS([ .. Spf   ? [ SpfHardFail ] : Array.Empty<(String, String)>(),
                                                                  .. Dmarc ? [ DmarcReject ] : Array.Empty<(String, String)>() ]),
                                                Configure: Refusing);

            var first  = await SendToAll(server, "sender@client.example", "sender@client.example", "postmaster@hermod.test", "alice@hermod.test");
            var last   = await SendToAll(server, "sender@client.example", "sender@client.example", "alice@hermod.test", "postmaster@hermod.test");

            Assert.Multiple(() => {
                Assert.That(first.Code,               Is.EqualTo(550));
                Assert.That(first.Text,               Does.StartWith(Status));
                Assert.That(last.Code,                Is.EqualTo(550));
                Assert.That(server.Storage.Messages,  Is.Empty);
            });

        }


        [Test(Description = "Another server's postmaster is a relay recipient as any other: what fails SPF is not relayed to it")]
        public async Task Mail_relayed_to_the_postmaster_of_another_server_is_refused()
        {

            await using var server = new Server(DNS:        new TxtDNS(SpfHardFail),
                                                WithQueue:  true,
                                                Configure:  config => config with { RequireAuthForRelay = false });

            var alone  = await SendToAll(server, "sender@client.example", "sender@client.example", "postmaster@next.example");
            var both   = await SendToAll(server, "sender@client.example", "sender@client.example", "postmaster@hermod.test", "postmaster@next.example");

            Assert.Multiple(async () => {
                Assert.That(alone.Code,                             Is.EqualTo(550));
                Assert.That(both.Code,                              Is.EqualTo(550));
                Assert.That(server.Storage.Messages,                Is.Empty);
                Assert.That(await server.Queue!.GetQueueLengthAsync(), Is.Zero);
            });

        }


        [TestCase("sender@client.example",      "client.example",       TestName = "The refusal names the domain whose DMARC policy it is: the author's")]
        [TestCase("sender@sub.client.example",  "client.example",       TestName = "The refusal names the domain whose DMARC policy it is: the organizational domain's, for a subdomain")]
        [Description("RFC 7489 §6.6.1, §6.6.3: the policy is that of the domain of From:, or of its Organizational Domain - the reverse-path may be of another domain")]
        public async Task The_refusal_names_the_domain_whose_DMARC_policy_it_is(String From, String PolicyDomain)
        {

            await using var server = new Server(DNS: new TxtDNS(("bulk.example", "v=spf1 +all"), DmarcReject), Configure: Refusing);

            var reply = await SendToAll(server, "news@bulk.example", From, "alice@hermod.test");

            Assert.Multiple(() => {
                Assert.That(reply.Code, Is.EqualTo(550));
                Assert.That(reply.Text, Is.EqualTo($"5.7.1 DMARC policy violation: the policy of {PolicyDomain} is reject"));
            });

        }


        [Test(Description = "RFC 7489 Appendix C: \"local_policy: The Mail Receiver's local policy exempted the message from being subjected to the Domain Owner's requested policy action.\"")]
        public async Task The_aggregate_report_says_what_was_done_with_the_postmasters_mail()
        {

            var directory          = "";
            await using var server = new Server(DNS:        new TxtDNS(("_dmarc.client.example", "v=DMARC1; p=reject; rua=mailto:dmarc@client.example")),
                                                WithQueue:  true,
                                                Configure:  config => {
                                                                directory = config.MailStoragePath;
                                                                return Refusing(config) with { EnableDmarcReporting = true };
                                                            });

            var postmaster  = await SendToAll(server, "sender@client.example", "sender@client.example", "postmaster@hermod.test");
            var alice       = await SendToAll(server, "sender@client.example", "sender@client.example", "alice@hermod.test");

            Assert.That(postmaster.Code, Is.EqualTo(250), postmaster.Text);
            Assert.That(alice.Code,      Is.EqualTo(550));

            // What the reports are made of is written once the server has stopped.
            await server.StopAsync();

            var state = Path.Combine(directory, "dmarc-reports", "aggregate-state.json");

            using var windows  = JsonDocument.Parse(await File.ReadAllTextAsync(state));
            var rows           = windows.RootElement.EnumerateObject().Single().Value.GetProperty("Rows").EnumerateObject().
                                         Select(row => row.Value.GetProperty("Disposition").GetString() + " " + row.Value.GetProperty("Reason").GetString()).
                                         ToArray();

            Assert.That(rows, Is.EquivalentTo(new[] { "quarantine local_policy", "reject " }));

        }

    }

}