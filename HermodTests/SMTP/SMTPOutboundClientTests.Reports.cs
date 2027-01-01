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

using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// A report on its way back to a server that offers less than the report needs (RFC 6533 §4.5,
    /// RFC 6522 §3): it is converted, signed as it is sent, and arrives; a message of somebody else
    /// is not converted. The findings D-22 and D-23 of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        private const String withUtf8Subject = "From: app@client.example\r\nSubject: Schöne Grüße\r\n\r\nHello.\r\n";
        private const String withUtf8Text    = "From: app@client.example\r\nSubject: Hello\r\n\r\nSchöne Grüße.\r\n";

        /// <summary>
        /// Let a relay report a message as failed, and deliver the report to the given server; the
        /// message is queued as text or as the octets it is.
        /// </summary>
        private static async Task<(QueuedMail Report, String Arrived)> SendReport(NextHop NextHop, String Message, Boolean AsOctets, DkimSigner? Signer = null, String Hostname = "relay.hermod.test")
        {

            var queue     = new MemoryQueue();
            var logger    = new QuietLogger();
            var bounces   = new BounceHandler(new SMTPServerConfig { Hostname = Hostname }, queue, logger);
            var processor = new QueueProcessor(queue,
                                               new SMTPOutboundClient(new SmtpOutboundConfig {
                                                                          LocalHostname     = Hostname,
                                                                          SmartHost         = "127.0.0.1",
                                                                          SmartHostPort     = NextHop.Port,
                                                                          ConnectTimeoutMs  = 3_000,
                                                                          ReadTimeoutMs     = 5_000,
                                                                          WriteTimeoutMs    = 3_000
                                                                      },
                                                                      Signer,
                                                                      new NoDNS(),
                                                                      logger),
                                               bounces,
                                               new QueueProcessorConfig { DomainCooldownSeconds = 0 },
                                               logger);

            await processor.StartAsync();

            await bounces.SendBounceAsync(new QueuedMail {
                                              Id              = $"failed-{Guid.NewGuid():N}",
                                              EnvelopeFrom    = "app@client.example",
                                              EnvelopeTo      = [ "gone@next.example" ],
                                              MessageContent  = Message,
                                              MessageOctets   = AsOctets ? Encoding.UTF8.GetBytes(Message) : null,
                                              TargetDomain    = "next.example"
                                          },
                                          SendResult.PermFail(550, "5.1.1 No such user", "next.example"));

            var report    = queue.Mails.Values.Single();
            var stopwatch = Stopwatch.StartNew();

            while (stopwatch.Elapsed < TimeSpan.FromSeconds(10) && report.Status is QueueItemStatus.Pending or QueueItemStatus.Processing)
                await Task.Delay(50);

            await Task.Delay(100);
            await processor.StopAsync();
            await processor.DisposeAsync();

            return (report, String.Concat(NextHop.DataLines.Select(line => (line.StartsWith('.') ? line[1..] : line) + "\r\n")));

        }


        [TestCase(true,   TestName = "The report on a message with UTF-8 in its header goes encoded to a server without SMTPUTF8: octets")]
        [TestCase(false,  TestName = "The report on a message with UTF-8 in its header goes encoded to a server without SMTPUTF8: text")]
        public async Task A_report_to_a_server_without_SMTPUTF8(Boolean AsOctets)
        {

            using var server = new NextHop(Extensions: [ "8BITMIME" ]);

            var (report, arrived) = await SendReport(server, withUtf8Subject, AsOctets);

            Assert.Multiple(() => {
                Assert.That(report.Status,    Is.EqualTo(QueueItemStatus.Delivered), report.LastError);
                Assert.That(server.Commands,  Has.Member("MAIL FROM:<>"), "nothing in it is 8-bit any more");
                Assert.That(arrived,          Does.Contain("\r\nContent-Type: message/global\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" +
                                                           "From: app@client.example\r\nSubject: Sch=C3=B6ne Gr=C3=BC=C3=9Fe\r\n\r\nHello.\r\n"));
            });

        }


        [TestCase(true,   TestName = "The report on a message with 8-bit text reaches a server without 8BITMIME: octets")]
        [TestCase(false,  TestName = "The report on a message with 8-bit text reaches a server without 8BITMIME: text")]
        public async Task A_report_to_a_server_without_8BITMIME(Boolean AsOctets)
        {

            using var server = new NextHop(Extensions: [ "PIPELINING" ]);

            var (report, arrived) = await SendReport(server, withUtf8Text, AsOctets);

            Assert.Multiple(() => {
                Assert.That(report.Status,    Is.EqualTo(QueueItemStatus.Delivered), report.LastError);
                Assert.That(server.Commands,  Has.Member("MAIL FROM:<>"));
                Assert.That(arrived,          Does.Contain("\r\nContent-Type: text/rfc822-headers\r\n\r\nFrom: app@client.example\r\nSubject: Hello\r\n--=_dsn_"));
                Assert.That(arrived,          Does.Contain("\r\nFinal-Recipient: rfc822; gone@next.example\r\nAction: failed\r\nStatus: 5.1.1\r\n"));
            });

        }


        [TestCase(true,   TestName = "A report that is converted is signed as it is sent")]
        [TestCase(false,  TestName = "A report that is not converted is signed as it is sent (a guard)")]
        public async Task The_signature_of_a_report_is_over_what_is_sent(Boolean Converted)
        {

            using var rsa    = RSA.Create(2048);
            using var server = new NextHop(Extensions: Converted ? [ "PIPELINING" ] : [ "8BITMIME" ], Octets: true);

            var (report, arrived) = await SendReport(server,
                                                     withUtf8Text,
                                                     true,
                                                     new DkimSigner(new DkimConfig {
                                                                        Domain            = "relay.hermod.test",
                                                                        Selector          = "test",
                                                                        PrivateKeyPem     = rsa.ExportPkcs8PrivateKeyPem(),
                                                                        Canonicalization  = "simple/simple"
                                                                    },
                                                                    new QuietLogger()));

            var headerEnd = arrived.IndexOf("\r\n\r\n", StringComparison.Ordinal);

            Assert.That(report.Status, Is.EqualTo(QueueItemStatus.Delivered), report.LastError);

            var hash = Regex.Match(Regex.Replace(arrived[..headerEnd], @"\r\n[ \t]+", ""), @"bh=\s*([A-Za-z0-9+/=]+)").Groups[1].Value;

            Assert.Multiple(() => {
                Assert.That(Regex.Count(arrived[..headerEnd], "^DKIM-Signature:", RegexOptions.Multiline), Is.EqualTo(1), arrived);
                Assert.That(hash, Is.EqualTo(Convert.ToBase64String(SHA256.HashData(Encoding.Latin1.GetBytes(arrived[(headerEnd + 4)..])))), arrived);
            });

        }


        [Test(Description = "RFC 6152 §3: a message of somebody else that a next hop without 8BITMIME cannot take is not converted, null reverse-path or not - a report of another host may be signed (a guard)")]
        public async Task A_report_of_another_host_is_not_converted()
        {

            using var server = new NextHop(Extensions: [ "PIPELINING" ]);

            var octets = new DsnGenerator(new SMTPServerConfig { Hostname = "other.example" }).
                             GenerateOctets("you@next.example", null, null, DateTimeOffset.UtcNow, Encoding.UTF8.GetBytes(withUtf8Text),
                                            [ new DsnRecipient("gone@third.example", DsnAction.Failed, "5.1.1") ]);

            var result = await ClientFor(server).SendAsync("next.example", "", [ "you@next.example" ], Encoding.UTF8.GetString(octets), messageOctets: octets);

            Assert.Multiple(() => {
                Assert.That(result.Status,       Is.EqualTo(SendStatus.PermFail));
                Assert.That(result.ResponseText, Does.StartWith("5.6.3 "));
                Assert.That(server.DataLines,    Is.Empty);
            });

        }

    }

}
