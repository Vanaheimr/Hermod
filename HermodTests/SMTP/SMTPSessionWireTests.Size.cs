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
    /// RFC 1870 §6.1: a declared SIZE above the server's fixed maximum is refused with 552
    /// at MAIL, before any data is sent.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        [TestCase("1025",                  552, TestName = "SIZE one octet above the limit is 552 at MAIL")]
        [TestCase("99999999999999999999",  552, TestName = "SIZE beyond UInt64 is 552, not an overflow")]
        [TestCase("1024",                  250, TestName = "SIZE exactly at the limit is accepted")]
        [TestCase("0",                     250, TestName = "SIZE=0 is accepted")]
        public async Task A_declared_SIZE_is_checked_at_MAIL(String Size, Int32 Expected)
        {

            await using var server = new Server(MaxMessageSize: 1024);
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),                            Is.EqualTo(250));
            Assert.That(await wire.CommandAsync($"MAIL FROM:<sender@client.example> SIZE={Size}"),  Is.EqualTo(Expected));

            // A refused MAIL opens no transaction; an accepted one does.
            Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test>"), Is.EqualTo(Expected == 250 ? 250 : 503));

        }


        #region SIZE 0: no fixed maximum (RFC 1870 §3)

        /// <summary>
        /// A message of about 100 KB: more than any small limit, and nothing for a server that has none.
        /// </summary>
        private static String HundredKilobytes(String Subject)
            => $"Subject: {Subject}\r\n\r\n" + String.Concat(Enumerable.Repeat(new String('w', 76) + "\r\n", 1350));


        [TestCase(0)]
        [TestCase(-1)]
        [Description("S-79 - RFC 1870 §3: \"A parameter value of 0 (zero) indicates that no fixed maximum message size is in force\" - a MaxMessageSize of 0 or less is announced as \"SIZE 0\", the only way size-param ::= [1*DIGIT] has to say so")]
        public async Task No_fixed_maximum_is_announced_as_SIZE_0(Int32 MaxMessageSize)
        {

            await using var server = new Server(MaxMessageSize: MaxMessageSize);
            using var wire         = await server.ConnectAsync();

            var (code, lines)      = await wire.CommandLinesAsync("EHLO client.example");

            Assert.That(code,  Is.EqualTo(250));
            Assert.That(lines, Has.Member("SIZE 0"));

        }


        [TestCase("10240",                 250)]
        [TestCase("104857600",             250)]
        [TestCase("1073741791",            250)]
        [TestCase("1073741792",            552)]
        [TestCase("99999999999999999999",  552)]
        [Description("S-79 - RFC 1870 §6.1: 552 is for a declared size \"larger than the server's fixed maximum message size\" - after \"SIZE 0\" there is none, and a size is refused only beyond what one session can hold at all (RFC 3463 X.3.4, \"Message too big for system\")")]
        public async Task After_SIZE_0_a_declared_size_is_taken(String Size, Int32 Expected)
        {

            await using var server = new Server(MaxMessageSize: 0);
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"), Is.EqualTo(250));

            var (code, lines)      = await wire.CommandLinesAsync($"MAIL FROM:<sender@client.example> SIZE={Size}");

            Assert.That(code, Is.EqualTo(Expected), String.Join(" / ", lines));

            if (Expected == 552)
                Assert.That(lines[^1], Does.StartWith("5.3.4 Message too big for system"));

            Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test>"), Is.EqualTo(Expected == 250 ? 250 : 503));

        }


        [Test(Description = "S-79 - RFC 1870 §3, §4: after \"SIZE 0\" no message is larger than a limit - one of 100 KB by DATA is taken and delivered")]
        public async Task After_SIZE_0_a_message_by_DATA_is_taken()
        {

            await using var server = new Server(MaxMessageSize: 0);
            using var wire         = await server.ConnectAsync();

            await OpenTransaction(wire);
            Assert.That(await wire.CommandAsync("DATA"), Is.EqualTo(354));

            await wire.SendAsync(HundredKilobytes("by DATA") + ".\r\n");

            Assert.That((await wire.ReplyAsync()).Code,      Is.EqualTo(250));
            Assert.That(server.Storage.Messages.Single(),    Does.Contain("Subject: by DATA").And.EndWith(new String('w', 76) + "\r\n"));

        }


        [Test(Description = "S-79 - RFC 1870 §3, §4: after \"SIZE 0\" no message is larger than a limit - one of 100 KB by BDAT, in two chunks, is taken and delivered")]
        public async Task After_SIZE_0_a_message_by_BDAT_is_taken()
        {

            await using var server = new Server(MaxMessageSize: 0);
            using var wire         = await server.ConnectAsync();

            await OpenTransaction(wire);

            var message = HundredKilobytes("by BDAT");

            await wire.SendAsync(Bdat(message[..50000], Last: false));
            Assert.That((await wire.ReplyAsync()).Code,      Is.EqualTo(250));

            await wire.SendAsync(Bdat(message[50000..], Last: true));
            Assert.That((await wire.ReplyAsync()).Code,      Is.EqualTo(250));

            Assert.That(server.Storage.Messages.Single(),    Does.Contain("Subject: by BDAT").And.EndWith(new String('w', 76) + "\r\n"));

        }


        [Test(Description = "S-79 - RFC 1870 §4: with a fixed maximum, a message larger than it is still refused with 552, by DATA and by BDAT, and the session goes on")]
        public async Task With_a_fixed_maximum_a_larger_message_is_still_552()
        {

            await using var server = new Server(MaxMessageSize: 64 * 1024);
            using var wire         = await server.ConnectAsync();

            var (_, lines)         = await wire.CommandLinesAsync("EHLO client.example");
            Assert.That(lines, Has.Member("SIZE 65536"));

            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example> SIZE=65537"), Is.EqualTo(552));

            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test>"),       Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("DATA"),                              Is.EqualTo(354));
            await wire.SendAsync(HundredKilobytes("by DATA") + ".\r\n");
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(552));

            await OpenTransaction(wire);
            await wire.SendAsync(Bdat(HundredKilobytes("by BDAT"), Last: true));
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(552));

            Assert.That(server.Storage.Messages,         Is.Empty);
            Assert.That(await wire.CommandAsync("NOOP"), Is.EqualTo(250));

        }

        #endregion

    }

}
