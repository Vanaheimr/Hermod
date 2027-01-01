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

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The author DMARC checks (RFC 7489 §6.6.1): the domain of the address in From:, read as
    /// RFC 5322 §3.4 has it - a "<" or a ">" in a quoted local-part included. The finding V-41
    /// of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        [Test(Description = "RFC 7489 §6.6.1: \"The domain in the RFC5322.From field is extracted as the domain to be evaluated by DMARC\" - also of \"a<b\"@ a domain (RFC 5322 §3.2.4)")]
        public async Task An_author_with_an_angle_bracket_in_a_quoted_local_part_is_checked_by_DMARC()
        {

            await using var server = new Server(DNS: new TxtDNS(DmarcReject), Configure: Refusing);

            var reply = await Send(server, "sender@elsewhere.example", "From: \"ceo<x\"@client.example\r\n");

            Assert.That(reply.Code, Is.EqualTo(550));
            Assert.That(reply.Text, Does.Contain("DMARC"));

        }


        [Test(Description = "RFC 7489 §6.6.1: a multi-valued From: field - one author whose quoted local-part holds a \"<\", and a second one")]
        public async Task An_author_with_an_angle_bracket_in_a_quoted_local_part_is_one_of_two()
        {

            await using var server = new Server(DNS: new TxtDNS());

            var reply = await Send(server, "sender@client.example", "From: \"ceo<x\"@victim.example, <sender@client.example>\r\n");

            Assert.That(reply.Code, Is.EqualTo(550));
            Assert.That(reply.Text, Does.StartWith("5.7.1 ").And.Contain("one From: address"));

        }


        [Test(Description = "RFC 8601 §2.7.2, RFC 7489 §6.6.1: header.from names the author's domain - none where From: names no address, not the envelope's domain in its place")]
        public async Task Without_an_author_header_from_names_no_domain()
        {

            await using var server = new Server(DNS: new TxtDNS());

            var reply   = await Send(server, "sender@client.example", "");
            var results = AuthenticationResults(server);

            Assert.Multiple(() => {
                Assert.That(reply.Code, Is.EqualTo(250));
                Assert.That(results,    Does.Contain("dmarc=none"));
                Assert.That(results,    Does.Not.Contain("header.from="), results);
            });

        }


        [Test]
        public async Task With_an_author_header_from_names_its_domain()
        {

            await using var server = new Server(DNS: new TxtDNS());

            await Send(server, "sender@elsewhere.example", "From: \"The CEO, <ceo@board.example>\" <ceo@client.example>\r\n");

            Assert.That(AuthenticationResults(server), Does.Contain("dmarc=none header.from=client.example"));

        }

    }

}
