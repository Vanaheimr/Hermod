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

using System.Globalization;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// MT-PRIORITY on a server that runs under a culture whose minus sign is not the ASCII
    /// hyphen-minus: a lowered priority is the priority (RFC 6710 §4.1), and the Received field
    /// says so in US-ASCII (§7, RFC 5322 §2.2). The finding Q-5 of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        [TestCaseSource(typeof(MtPriorityCultureTests), nameof(MtPriorityCultureTests.Cultures))]
        [Test(Description = "RFC 6710 §4.1: \"The server MAY, however, allow an untrusted source to lower its own message's priorities\"; §7: Pri = CFWS \"PRIORITY\" FWS priority-value - MT-PRIORITY=-3 is relayed at -3 and named \"PRIORITY -3\" in the Received field, under every culture the server runs in")]
        public async Task A_lowered_priority_is_relayed_and_received_under_every_culture(String Culture)
        {

            var current = CultureInfo.CurrentCulture;

            try
            {

                CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(Culture);

                await using var server = RelayingServer();
                using var wire         = await server.ConnectAsync();

                Assert.That(await wire.CommandAsync("EHLO mx.client.example"), Is.EqualTo(250));

                var (mail, queued) = await RelayAsync(server, wire, "sender@client.example", "MT-PRIORITY=-3");

                Assert.Multiple(() => {
                    Assert.That(mail.Text,       Is.EqualTo("2.1.0 OK"));
                    Assert.That(queued.Priority, Is.EqualTo((SByte) (-3)));
                });

            }
            finally
            {
                CultureInfo.CurrentCulture = current;
            }

        }


        [TestCaseSource(typeof(MtPriorityCultureTests), nameof(MtPriorityCultureTests.Cultures))]
        [Test(Description = "RFC 6710 §4.1, §7: Pri = CFWS \"PRIORITY\" FWS priority-value; RFC 5322 §2.2: \"A field body may be composed of printable US-ASCII characters\" - the Received field says \"PRIORITY -3\" under every culture the server runs in")]
        public async Task The_Received_field_names_a_lowered_priority_in_ASCII_under_every_culture(String Culture)
        {

            var current = CultureInfo.CurrentCulture;

            try
            {

                CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(Culture);

                await using var server = new Server();
                using var wire         = await server.ConnectAsync();

                Assert.That(await wire.CommandAsync("EHLO mx.client.example"),                          Is.EqualTo(250));
                Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example> MT-PRIORITY=-3"), Is.EqualTo(250));
                Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test>"),                     Is.EqualTo(250));
                Assert.That(await wire.CommandAsync("DATA"),                                            Is.EqualTo(354));
                await wire.SendAsync("Subject: no hurry\r\n\r\nbody\r\n.\r\n");
                Assert.That((await wire.ReplyAsync()).Code,                                             Is.EqualTo(250));

                var received = ReceivedField(server);

                Assert.Multiple(() => {
                    Assert.That(received,                                   Does.Contain("\r\n\tPRIORITY -3;"));
                    Assert.That(received.All(c => c is >= ' ' and <= '~' or '\t' or '\r' or '\n'), Is.True, "US-ASCII only");
                });

            }
            finally
            {
                CultureInfo.CurrentCulture = current;
            }

        }

    }

}
