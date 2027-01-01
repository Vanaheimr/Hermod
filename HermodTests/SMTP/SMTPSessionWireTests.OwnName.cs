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

using System.Net.Sockets;
using System.Text.RegularExpressions;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// What a server named in U-labels ("mx.bücher.test") writes of its name into a message, beside
    /// the trace fields: its A-labels, where the message is not one of an SMTPUTF8 transaction. The
    /// findings S-98 and R-25 of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        private static SMTPServerConfig NamedInULabels(SMTPServerConfig Config)
            => Config with { Hostname = "mx.bücher.test" };


        [Test(Description = "S-98 - RFC 5322 §3.6.4: \"it is RECOMMENDED that the right-hand side contain some domain identifier\" - \"mx.b?cher.test\" is none")]
        public async Task The_Message_ID_a_server_named_in_U_labels_adds_has_its_A_labels()
        {

            await using var server = new Server(Configure: config => NamedInULabels(SubmissionOnly(config)), UserStore: new Passwords(("alice", "secret")));

            Assert.That((await SubmitAsync(server, "From: <alice@hermod.test>\r\n")).Code,       Is.EqualTo(250));
            Assert.That(FieldsOf(server.Storage.Messages.Single(), "Message-ID"),                Has.Length.EqualTo(1).And.All.Match(@"^<[0-9a-f]{32}@mx\.xn--bcher-kva\.test>$"));

        }


        [Test(Description = "R-25 - the authserv-id in a failure report is the name of the server, not \"mx.b\\x{FC}cher.test\" (RFC 5965 §7.1: 7-bit)")]
        public async Task The_failure_report_of_a_server_named_in_U_labels_has_its_A_labels()
        {

            await using var server = new Server(DNS:       new TxtDNS(("_dmarc.client.example", "v=DMARC1; p=none; ruf=mailto:ruf@client.example")),
                                                WithQueue: true,
                                                Configure: config => NamedInULabels(config) with { EnableDmarcReporting = true, EnableDmarcForensic = true });

            using (var wire = await server.ConnectAsync())
            {
                Assert.That(await wire.CommandAsync("EHLO client.example"),                Is.EqualTo(250));
                Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"),  Is.EqualTo(250));
                Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test>"),        Is.EqualTo(250));
                Assert.That(await wire.CommandAsync("DATA"),                               Is.EqualTo(354));
                await wire.SendAsync("From: <sender@client.example>\r\nSubject: Hello\r\n\r\nbody\r\n.\r\n");
                Assert.That((await wire.ReplyAsync()).Code,                                Is.EqualTo(250));
            }

            // The report is queued in the background.
            IReadOnlyList<QueuedMail> queued = [];
            for (var attempt = 0; attempt < 100 && queued.Count == 0; attempt++)
            {
                await Task.Delay(100);
                queued = await server.Queue!.GetWaitingAsync();
            }

            Assert.That(queued, Has.Count.EqualTo(1), "one failure report");

            var report = queued[0].MessageContent;

            Assert.Multiple(() => {
                Assert.That(queued[0].EnvelopeFrom, Is.EqualTo("dmarc-reports@mx.xn--bcher-kva.test"));
                Assert.That(report,                 Does.StartWith("From: DMARC Reports <dmarc-reports@mx.xn--bcher-kva.test>\r\n"));
                Assert.That(report,                 Does.Match(@"\nMessage-ID: <[^@\s]+@mx\.xn--bcher-kva\.test>\r\n"));
                Assert.That(report,                 Does.Contain("\r\nAuthentication-Results: mx.xn--bcher-kva.test; dmarc=fail"));
                Assert.That(report.All(c => c < '\x80'), Is.True, report);
            });

        }


        [TestCase(false,  "postmaster@mx.xn--bcher-kva.test",  TestName = "Received for the postmaster of a server named in U-labels has its A-labels without SMTPUTF8")]
        [TestCase(true,   "postmaster@mx.bücher.test",         TestName = "Received for the postmaster of a server named in U-labels has them with SMTPUTF8 (a guard)")]
        [Description("RFC 6531 §3.7.3: without SMTPUTF8 \"trace field values must conform to RFC 5321\" - \"RCPT TO:<postmaster>\" (RFC 5321 §4.5.1) gets the server's name")]
        public async Task Received_for_the_postmaster(Boolean SmtpUtf8, String For)
        {

            await using var server = new Server(Configure: NamedInULabels);
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),                                                   Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>" + (SmtpUtf8 ? " SMTPUTF8" : "")),     Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<postmaster>"),                                                  Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("DATA"),                                                                  Is.EqualTo(354));
            await wire.SendAsync("Subject: test\r\n\r\nbody\r\n.\r\n");
            Assert.That((await wire.ReplyAsync()).Code,                                                                   Is.EqualTo(250));

            var received = Regex.Match(server.Storage.Messages.Single(), @"^Received:[^\r\n]*(?:\r\n[ \t][^\r\n]*)*", RegexOptions.Multiline).Value;

            Assert.That(received, Does.Contain($"\tfor <{For}>"));

        }


        [Test(Description = "The reply to QUIT of a client refused with 554 has the server's A-labels, as every other reply (RFC 6531 §3.7.1)")]
        public async Task A_refused_client_is_told_the_servers_A_labels()
        {

            await using var server = new Server(Configure:  NamedInULabels,
                                                RateLimits: new RateLimitConfig { AuthFailDelayMs = 0, WhitelistedIps = [], BlacklistedIps = [ "127.0.0.1" ] });
            using var wire         = new Wire(new TcpClient("127.0.0.1", server.Port.ToInt32()));

            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(554));

            await wire.SendAsync("QUIT\r\n");

            Assert.That((await wire.ReplyAsync()).Text, Is.EqualTo("2.0.0 mx.xn--bcher-kva.test closing connection"));

        }

    }

}
