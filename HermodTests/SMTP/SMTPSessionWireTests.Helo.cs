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
    /// The reply to HELO (RFC 5321 §4.1.1.1): "The SMTP server identifies itself to the SMTP
    /// client in the connection greeting reply and in the response to this command" - and, by
    /// §3.2, "Servers MUST NOT return the extended EHLO-style response to a HELO command".
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        [Test]
        public async Task The_reply_to_HELO_names_the_server_first()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            var (code, lines) = await wire.CommandLinesAsync("HELO client.example");

            Assert.That(code,                  Is.EqualTo(250));
            Assert.That(lines,                 Has.Count.EqualTo(1), "one line, no list of extensions");
            Assert.That(lines[0].Split(' ')[0], Is.EqualTo("mx.hermod.test"));
            Assert.That(lines[0],              Does.Contain("client.example"));

        }


        [Test]
        public async Task The_replies_to_HELO_and_EHLO_name_the_server_alike()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            var (_, helo) = await wire.CommandLinesAsync("HELO client.example");
            var (_, ehlo) = await wire.CommandLinesAsync("EHLO client.example");

            Assert.That(helo[0], Is.EqualTo(ehlo[0]));

        }


        [Test]
        public async Task HELO_ends_the_open_transaction()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("HELO client.example"),               Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("HELO client.example"),               Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test>"),       Is.EqualTo(503));

        }

    }

}
