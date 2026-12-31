/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr Hermod <https://www.github.com/Vanaheimr/Hermod>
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

using System.Text;
using System.Text.RegularExpressions;

using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The header block in a DMARC failure report is that of the message (RFC 6591 §3.1): the
    /// octets that arrived, in whatever charset they are. The finding R-24 of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        [TestCase("iso-8859-1",  TestName = "The header block in a failure report has the octets of the message: a Subject in ISO 8859-1")]
        [TestCase("utf-8",       TestName = "The header block in a failure report has the octets of the message: a Subject in UTF-8 (a guard)")]
        [Description("R-24 - RFC 6591 §3.1: the third part \"contains a copy of the entire header block from the original message\"")]
        public async Task The_header_block_in_a_failure_report_has_the_octets_of_the_message(String Charset)
        {

            // client.example has no SPF record, and the message no signature: DMARC fails.
            await using var server = new Server(DNS:       new TxtDNS(("_dmarc.client.example", "v=DMARC1; p=none; ruf=mailto:ruf@client.example")),
                                                WithQueue: true,
                                                Configure: config => config with { EnableDmarcReporting = true, EnableDmarcForensic = true });

            var header = Encoding.GetEncoding(Charset).GetBytes("From: Sender <sender@client.example>\r\n" +
                                                                "To: alice@hermod.test\r\n" +
                                                                "Subject: Gr\u00FC\u00DFe\r\n" +
                                                                "Date: Sat, 17 Oct 2026 20:00:00 +0200\r\n" +
                                                                "Message-ID: <1@client.example>\r\n");

            using var wire = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),                Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"),  Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test>"),        Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("DATA"),                               Is.EqualTo(354));
            await wire.SendAsync([ .. header, .. "\r\nbody\r\n.\r\n"u8 ]);
            Assert.That((await wire.ReplyAsync()).Code,                                Is.EqualTo(250));

            // The report is queued in the background.
            IReadOnlyList<QueuedMail> queued = [];
            for (var attempt = 0; attempt < 100 && queued.Count == 0; attempt++)
            {
                await Task.Delay(100);
                queued = await server.Queue!.GetWaitingAsync();
            }

            Assert.That(queued, Has.Count.EqualTo(1), "one failure report");

            var report   = MessageOctets.ToText(queued[0].MessageOctets ?? Encoding.UTF8.GetBytes(queued[0].MessageContent));
            var part     = report[report.IndexOf("Content-Type: text/rfc822-headers\r\n", StringComparison.Ordinal)..];
            var content  = part[(part.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4)..part.IndexOf("\r\n--", StringComparison.Ordinal)];

            if (part.Contains("\r\nContent-Transfer-Encoding: quoted-printable\r\n"))
                content  = Regex.Replace(content.Replace("=\r\n", ""), "=([0-9A-F]{2})", match => ((Char) Convert.ToByte(match.Groups[1].Value, 16)).ToString());

            Assert.That(Convert.ToHexString(MessageOctets.ToOctets(content)), Is.EqualTo(Convert.ToHexString(header)));

        }

    }

}
