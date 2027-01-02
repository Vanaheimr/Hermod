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

using System.Text.RegularExpressions;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// Whose words a report has in its Diagnostic-Code. RFC 3464 §2.3.6: "the presence of a
    /// Remote-MTA field indicates that the Diagnostic Code was issued by the Remote MTA. The absence
    /// of a Remote-MTA indicates that the Diagnostic Code was issued by the Reporting MTA." What the
    /// relay found out itself is no reply of the next hop; what the next hop replied is reported as
    /// it was, every line of it (RFC 3461 §9.2). Findings D-24 and D-25 of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        #region Setup

        private static async Task<SendResult> Attempt(NextHop   NextHop,
                                                      String    Subject           = "relay",
                                                      String    Body              = "hello",
                                                      Boolean   RequireStartTls   = false,
                                                      Boolean   SignIn            = false)
        {

            var client = new SMTPOutboundClient(new SmtpOutboundConfig {
                                                    LocalHostname            = "relay.hermod.test",
                                                    SmartHost                = "127.0.0.1",
                                                    SmartHostPort            = NextHop.Port,
                                                    SmartHostUsername        = SignIn ? "relay-user"   : null,
                                                    SmartHostPassword        = SignIn ? "relay-secret" : null,
                                                    SmartHostAuthWithoutTls  = true,            // the loopback
                                                    RequireStartTls          = RequireStartTls,
                                                    ConnectTimeoutMs         = 3_000,
                                                    ReadTimeoutMs            = 5_000,
                                                    WriteTimeoutMs           = 3_000
                                                },
                                                null,
                                                new NoDNS(),
                                                new QuietLogger());

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));

            return await client.SendAsync("next.example", "sender@client.example", [ "you@next.example" ],
                                          $"Subject: {Subject}\r\n\r\n{Body}\r\n", ct: cts.Token);

        }

        /// <summary>
        /// The bounce about a failed attempt, its fields unfolded.
        /// </summary>
        private static async Task<String> BounceAbout(SendResult Result)
        {

            var queue = new MemoryQueue();

            await new BounceHandler(new SMTPServerConfig { Hostname = "relay.hermod.test" }, queue, new QuietLogger()).
                      SendBounceAsync(new QueuedMail {
                                          Id              = $"failed-{Guid.NewGuid():N}",
                                          EnvelopeFrom    = "sender@client.example",
                                          EnvelopeTo      = [ "you@next.example" ],
                                          MessageContent  = "Subject: relay\r\n\r\nhello\r\n",
                                          TargetDomain    = "next.example"
                                      },
                                      Result);

            return Regex.Replace(queue.Mails.Values.Single().MessageContent, "\r\n[ \t]+", " ");

        }

        #endregion


        #region What the relay found out itself (D-24)

        private static async Task IsReportedAsOwn(SendResult Result, String Status, String Finding)
        {

            var bounce = await BounceAbout(Result);

            Assert.Multiple(() => {
                Assert.That(Result.Status,  Is.Not.EqualTo(SendStatus.Success));
                Assert.That(bounce,         Does.Contain($"\r\nStatus: {Status}\r\n"));
                Assert.That(bounce,         Does.Contain($"\r\nDiagnostic-Code: X-Hermod; {Finding}"));
                Assert.That(bounce,         Does.Not.Contain("\r\nRemote-MTA:"), "it is no reply of the next hop");
            });

        }


        [TestCase("PIPELINING", "relay", "Grüße", "5.6.3", "5.6.3 127.0.0.1 does not offer 8BITMIME, and the message has 8-bit content\r\n",  TestName = "Reported as the relay's own finding: no 8BITMIME")]
        [TestCase("8BITMIME",   "Grüße", "hello", "5.6.7", "5.6.7 127.0.0.1 does not offer SMTPUTF8, which the message needs\r\n",            TestName = "Reported as the relay's own finding: no SMTPUTF8")]
        public async Task A_next_hop_that_offers_less_than_the_message_needs(String Extension, String Subject, String Body, String Status, String Finding)
        {

            using var nextHop = new NextHop(Extensions: [ Extension ]);

            await IsReportedAsOwn(await Attempt(nextHop, Subject, Body), Status, Finding);

        }


        [Test(Description = "A line of more than 998 octets is binary data (RFC 2045 §2.8)")]
        public async Task A_next_hop_without_BINARYMIME_did_not_reply_to_binary_content()
        {

            using var nextHop = new NextHop(Extensions: [ "8BITMIME" ]);

            await IsReportedAsOwn(await Attempt(nextHop, Body: new String('x', 1200)),
                                  "5.6.3",
                                  "5.6.3 127.0.0.1 does not offer BINARYMIME with CHUNKING, and the message has binary content\r\n");

        }


        [TestCase("8BITMIME", "STARTTLS required but not supported\r\n",                        TestName = "Reported as the relay's own finding: no STARTTLS")]
        [TestCase("STARTTLS", "STARTTLS required but failed: 454 4.7.0 TLS not available\r\n",  TestName = "Reported as the relay's own finding: STARTTLS refused")]
        public async Task A_next_hop_without_TLS(String Extension, String Finding)
        {

            using var nextHop = new NextHop(line => line == "STARTTLS" ? "454 4.7.0 TLS not available" : null,
                                            Extensions: [ Extension ]);

            await IsReportedAsOwn(await Attempt(nextHop, RequireStartTls: true), "4.0.0", Finding);

        }


        [TestCase("8BITMIME",         "127.0.0.1 does not offer AUTH, ",                         TestName = "Reported as the relay's own finding: no AUTH")]
        [TestCase("AUTH GSSAPI NTLM", "127.0.0.1 offers neither AUTH PLAIN nor AUTH LOGIN, ",    TestName = "Reported as the relay's own finding: no AUTH mechanism it has")]
        public async Task A_smart_host_the_relay_cannot_sign_in_to(String Extension, String Finding)
        {

            using var smartHost = new NextHop(Extensions: [ Extension ]);

            var result = await Attempt(smartHost, SignIn: true);

            Assert.That(smartHost.Commands, Has.None.StartsWith("AUTH"), "it was not asked");

            await IsReportedAsOwn(result, "4.0.0", Finding);

        }


        [Test(Description = "What it says goes on in a sentence of the relay's: on one line")]
        public async Task A_session_refused_at_one_address_with_the_other_not_reached_is_a_finding_of_the_relay()
        {

            using var first = new NextHop(Greeting: "554-5.7.1 no SMTP service\r\n554 5.7.1 for you");

            // 127.0.0.2 does not answer at that port.
            var dns    = new HostsDns([], new Dictionary<String, System.Net.IPAddress[]> {
                                              ["smart.next.example"] = [ System.Net.IPAddress.Loopback, SecondLoopback ]
                                          });

            var result = await SendThrough(dns, first.Port, SmartHost: "smart.next.example");

            Assert.That(result.ResponseText, Does.StartWith("554 5.7.1 no SMTP service 5.7.1 for you; and not reached: "));

            await IsReportedAsOwn(result, "4.0.0", "554 5.7.1 no SMTP service 5.7.1 for you; and not reached: ");

        }


        [Test(Description = "Nobody was asked: RFC 3461 §9.2, the smtp type is for \"reporting SMTP reply-codes\"")]
        public async Task An_address_that_cannot_be_one_is_a_finding_of_the_relay()
        {

            using var nextHop = new NextHop();

            var result = await ClientFor(nextHop).SendAsync("next.example", "sender@client.example", [ "you\n@next.example" ], "Subject: relay\r\n\r\nhello\r\n");

            Assert.That(nextHop.Commands, Is.Empty);

            await IsReportedAsOwn(result, "5.1.3", "5.1.3 A forward-path has a control character in it\r\n");

        }

        #endregion

        #region What the next hop replied (D-25)

        /// <param name="At">The greeting, or the command that is answered so.</param>
        [TestCase("greeting", "554-5.7.1 no SMTP service for you\r\n554 5.7.1 see https://next.example/why",  TestName = "A session refused in several lines is kept line by line: the greeting")]
        [TestCase("greeting", "421-4.3.2 busy\r\n421 4.3.2 try again later",                                  TestName = "A session refused in several lines is kept line by line: the greeting, for now")]
        [TestCase("EHLO",     "554-5.7.1 not you\r\n554 5.7.1 see https://next.example/why",                  TestName = "A session refused in several lines is kept line by line: EHLO")]
        [TestCase("AUTH",     "535-5.7.8 wrong credentials\r\n535 5.7.8 see https://next.example/why",        TestName = "A session refused in several lines is kept line by line: AUTH")]
        [TestCase("greeting", "554 5.7.1 no SMTP service for you",                                            TestName = "A session refused in one line is kept as it was: the greeting (a guard)")]
        [TestCase("AUTH",     "535 5.7.8 wrong credentials",                                                  TestName = "A session refused in one line is kept as it was: AUTH (a guard)")]
        public async Task A_reply_that_refuses_the_session_is_reported_as_it_was(String At, String Reply)
        {

            using var nextHop = new NextHop(line => line.StartsWith(At, StringComparison.Ordinal) ? Reply : null,
                                            Greeting:   At == "greeting" ? Reply : "220 next.hop ESMTP",
                                            Extensions: [ "AUTH PLAIN" ]);

            var result = await Attempt(nextHop, SignIn: At == "AUTH");
            var bounce = await BounceAbout(result);

            Assert.Multiple(() => {
                Assert.That(result.Status,        Is.EqualTo(Reply[0] == '4' ? SendStatus.TempFail : At == "AUTH" ? SendStatus.TempFail : SendStatus.PermFail));
                Assert.That(result.ResponseCode,  Is.EqualTo(Int32.Parse(Reply[..3])));
                Assert.That(result.ResponseText,  Is.EqualTo(Reply));
                Assert.That(bounce,               Does.Contain($"\r\nDiagnostic-Code: smtp; {Reply.Replace("\r\n", " ")}\r\n"));
                Assert.That(bounce,               Does.Contain("\r\nRemote-MTA: dns; [127.0.0.1]\r\n"));
            });

        }


        [TestCase("greeting", TestName = "A reply whose last line refuses is no success: the greeting")]
        [TestCase(".",        TestName = "A reply whose last line refuses is no success: the end of data")]
        [Description("RFC 5321 §4.2.1: \"the reply code on each of the lines MUST be the same\" - where it is not, the last line, which ends the reply, counts, and no message is taken for delivered")]
        public async Task The_last_line_of_a_reply_counts(String At)
        {

            using var nextHop = new NextHop(line => line == At ? "250-2.0.0 checking\r\n554 5.7.1 refused" : null,
                                            Greeting: At == "greeting" ? "220-next.hop ESMTP\r\n554 5.7.1 refused" : "220 next.hop ESMTP");

            var result = await Attempt(nextHop);

            Assert.That((result.Status, result.ResponseCode), Is.EqualTo((SendStatus.PermFail, 554)), result.ResponseText);

        }

        #endregion

    }

}
