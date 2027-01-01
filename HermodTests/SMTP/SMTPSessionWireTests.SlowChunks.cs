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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    // BDAT on a slow link, RSET before EHLO, and the cipher suite in the Received field.
    public partial class SMTPSessionWireTests
    {

        [Test(Description = "RFC 5321 §3.8: a server closes the connection after a timeout that \"occurs waiting for the client to send a command or data\" - a chunk that arrives, each part within the timeout and all of them in twice of it, is taken")]
        public Task A_chunk_that_keeps_arriving_is_not_timed_out()
            => InTime(async (timeout, pace) => {

                   await using var server = new Server(Configure: config => config with { SessionTimeout = timeout });
                   using var wire = await pace.Step(() => server.ConnectAsync());
                   Assert.That(await pace.Step(() => wire.CommandAsync("EHLO client.example")),                   Is.EqualTo(250));
                   Assert.That(await pace.Step(() => wire.CommandAsync("MAIL FROM:<sender@client.example>")),      Is.EqualTo(250));
                   Assert.That(await pace.Step(() => wire.CommandAsync("RCPT TO:<alice@hermod.test>")),            Is.EqualTo(250));

                   const String head = "Subject: slow\r\n\r\n";
                   const String line = "A line on a slow link.\r\n";

                   await pace.Step(async () => { await wire.SendAsync($"BDAT {head.Length + 4 * line.Length} LAST\r\n{head}"); return true; });

                   for (var i = 0; i < 4; i++)
                   {
                       await Task.Delay(timeout * 0.5);
                       await pace.Step(async () => { await wire.SendAsync(line); return true; });
                   }

                   Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250));
                   Assert.That(server.Storage.Messages.Single(), Does.EndWith(String.Concat(Enumerable.Repeat(line, 4))));

               });


        [TestCase(false)]
        [TestCase(true)]
        [Description("RFC 5321 §4.1.1.5: RSET \"has no effect\" when it is issued \"before EHLO is issued in the session\"; §4.1.1.1: \"a client MUST issue HELO or EHLO before starting a mail transaction\"; RFC 3207 §4.2: after the TLS handshake \"the SMTP protocol is reset to the initial state\"")]
        public async Task RSET_does_not_stand_in_for_EHLO(Boolean AfterStartTls)
        {

            await using var server = new Server(Configure: WithServerCertificate);
            using var wire = await server.ConnectAsync();

            if (AfterStartTls)
            {
                Assert.That(await wire.CommandAsync("EHLO client.example"), Is.EqualTo(250));
                Assert.That(await wire.CommandAsync("STARTTLS"),            Is.EqualTo(220));
                (await wire.StartTlsAsync())?.Dispose();
            }

            Assert.That(await wire.CommandAsync("RSET"),                               Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"),  Is.EqualTo(503));
            Assert.That(await wire.CommandAsync("EHLO client.example"),                Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RSET"),                               Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"),  Is.EqualTo(250), "after EHLO, RSET has no effect either");

        }


        [TestCase(false)]
        [TestCase(true)]
        [Description("RFC 8314 §4.3: tls-cipher-clause = CFWS \"tls\" FWS tls-cipher [ CFWS tls-group-clause ], the \"registered ciphersuite name\" - of a message received over TLS, and of no other")]
        public async Task The_Received_field_names_the_cipher_suite_of_TLS(Boolean OverTls)
        {

            await using var server = new Server(Configure: WithServerCertificate);
            using var wire = await server.ConnectAsync();

            if (OverTls)
            {
                Assert.That(await wire.CommandAsync("EHLO client.example"), Is.EqualTo(250));
                Assert.That(await wire.CommandAsync("STARTTLS"),            Is.EqualTo(220));
                (await wire.StartTlsAsync())?.Dispose();
            }

            await OpenTransaction(wire);
            Assert.That(await wire.CommandAsync("DATA"), Is.EqualTo(354));
            await wire.SendAsync("Subject: cipher\r\n\r\nbody\r\n.\r\n");
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250));

            var message = server.Storage.Messages.Single();

            Assert.That(message, OverTls
                                     ? Does.Match(@"\r\n\ttls TLS_[A-Z0-9_]+;\r\n")
                                     : Does.Not.Match(@"\stls\s"));

        }

    }

}
