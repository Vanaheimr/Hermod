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
    /// The submission port (RFC 6409) delivers only for an authenticated client: it refuses the
    /// MAIL of one that has not (§4.3), and so neither DATA nor BDAT (RFC 3030) take a message.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        [Test(Description = "RFC 6409 §4.3: \"The MSA MUST, by default, issue an error response to the MAIL command if the session has not been authenticated using [SMTP-AUTH]\" - \"Reply code 530 [SMTP-AUTH] is used for this purpose\". The finding S-76 of SMTPConformanceTests")]
        public async Task MAIL_on_the_submission_port_needs_AUTH()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync(server.SubmissionPort);

            Assert.That(await wire.CommandAsync("EHLO client.example"),  Is.EqualTo(250));

            await wire.SendAsync("MAIL FROM:<sender@client.example>\r\n");
            var mail = await wire.ReplyAsync();

            Assert.That(mail.Code,  Is.EqualTo(530));
            Assert.That(mail.Text,  Does.StartWith("5.7.0 "), $"reply text was \"{mail.Text}\"");

            // No transaction: a RCPT - of a local recipient, which needs no relay permission - and
            // DATA are out of sequence, and nothing is delivered.
            Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test>"),  Is.EqualTo(503));
            Assert.That(await wire.CommandAsync("DATA"),                         Is.EqualTo(503));
            Assert.That(server.Storage.Messages,                                 Is.Empty, "nothing is delivered without AUTH");

        }


        [Test]
        public async Task BDAT_on_the_submission_port_needs_AUTH_and_still_consumes_its_chunk()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync(server.SubmissionPort);

            Assert.That(await wire.CommandAsync("EHLO client.example"),                Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"),  Is.EqualTo(530));

            // The chunk is two valid commands: refused, it must still be read as data (RFC 3030 §2).
            await wire.SendAsync(Bdat("NOOP\r\nNOOP\r\n", Last: true));

            Assert.That(await wire.DrainAsync(TimeSpan.FromSeconds(1)), Is.EqualTo(new[] { 503 }));
            Assert.That(server.Storage.Messages,                        Is.Empty, "nothing is delivered without AUTH");
            Assert.That(await wire.CommandAsync("NOOP"),               Is.EqualTo(250), "the session is still in step");

        }


        [Test(Description = "The MTA port asks for no AUTH: another server's MAIL is taken - a guard for S-76")]
        public async Task MAIL_on_the_MTA_port_needs_no_AUTH()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            await OpenTransaction(wire);

        }

    }

}
