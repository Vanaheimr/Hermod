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

using System.Collections.Concurrent;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// What a relay writes into a message of the domains it was configured with, in U-labels
    /// ("bücher.test"): its own name into a bounce, the domain and the selector of its key into a
    /// DKIM signature. A header field in UTF-8 makes an internationalized message, which "the
    /// SMTPUTF8-aware SMTP client MUST NOT transmit" to a server without SMTPUTF8 (RFC 6531 §3.2).
    /// The findings D-27 and O-51 of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        #region D-27: a bounce

        [TestCase("relais.bücher.test",         TestName = "The bounce of a relay named in U-labels reaches a server without SMTPUTF8")]
        [TestCase("relais.xn--bcher-kva.test",  TestName = "The bounce of a relay named in A-labels reaches a server without SMTPUTF8 (a guard)")]
        [Description("D-27 - RFC 5321 §6.1: \"the receiver-SMTP MUST formulate and mail a notification message\"; RFC 3464 §2.1: \"\"7bit\" encoding is sufficient and MUST be used\"")]
        public async Task The_bounce_of_a_relay_reaches_a_server_without_SMTPUTF8(String Hostname)
        {

            using var server = new NextHop(Extensions: [ "PIPELINING" ]);

            var (report, arrived) = await SendReport(server, "From: app@client.example\r\nSubject: Hello\r\n\r\nHello.\r\n", AsOctets: true, Hostname: Hostname);

            Assert.Multiple(() => {
                Assert.That(report.Status,   Is.EqualTo(QueueItemStatus.Delivered), report.LastError);
                Assert.That(server.Commands, Has.Member("MAIL FROM:<>"));
                Assert.That(arrived,         Does.StartWith("From: Mail Delivery System <MAILER-DAEMON@relais.xn--bcher-kva.test>\r\n"));
                Assert.That(arrived,         Does.Match(@"\nMessage-ID: <[^@\s]+@relais\.xn--bcher-kva\.test>\r\n"));
                Assert.That(arrived,         Does.Contain("\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; relais.xn--bcher-kva.test\r\n"));
                Assert.That(arrived.All(c => c < '\x80'), Is.True, arrived);
            });

        }


        [TestCase("smart.bücher.test",         "smart.xn--bcher-kva.test")]
        [TestCase("smart.xn--bcher-kva.test",  "smart.xn--bcher-kva.test")]
        [TestCase("[192.0.2.1]",               "[192.0.2.1]")]
        [Description("RFC 3461 §9.3: \"MTA names of type \"dns\" SHOULD be valid Internet domain names\"")]
        public void The_next_hop_in_a_bounce_is_named_in_A_labels(String RemoteMta, String Name)
        {

            var report = new DsnGenerator(new SMTPServerConfig { Hostname = "relay.hermod.test" }).
                             Generate("app@client.example", null, null, DateTimeOffset.UtcNow, "Subject: Hello\r\n\r\nHello.\r\n",
                                      [ new DsnRecipient("gone@next.example", DsnAction.Failed, "5.1.1", null, RemoteMta: RemoteMta) ]);

            Assert.That(report, Does.Contain($"\r\nRemote-MTA: dns; {Name}\r\n"));

        }

        #endregion


        #region O-51: a DKIM signature

        [TestCase("bücher.test",       "test",       "test",             false,  TestName = "A DKIM signature has its domain in A-labels: signed as text")]
        [TestCase("bücher.test",       "test",       "test",             true,   TestName = "A DKIM signature has its domain in A-labels: signed as octets")]
        [TestCase("xn--bcher-kva.test", "schlüssel", "xn--schlssel-95a", false,  TestName = "A DKIM signature has its selector in A-labels: signed as text")]
        [TestCase("xn--bcher-kva.test", "schlüssel", "xn--schlssel-95a", true,   TestName = "A DKIM signature has its selector in A-labels: signed as octets")]
        [TestCase("xn--bcher-kva.test", "test",      "test",             true,   TestName = "A DKIM signature of a domain in A-labels has it as it is (a guard)")]
        [Description("O-51 - RFC 6376 §3.5, of d=: \"Internationalized domain names MUST be encoded as A-labels\", and of s=: \"Internationalized selector names MUST be encoded as A-labels\"")]
        public async Task A_DKIM_signature_has_its_domain_and_its_selector_in_A_labels(String Domain, String Selector, String SelectorInDNS, Boolean AsOctets)
        {

            var key      = Key.Make(Domain) with { Selector = Selector };
            var message  = Message("news@xn--bcher-kva.test");
            var signed   = AsOctets
                               ? key.Signer.SignOctets(Encoding.ASCII.GetBytes(message))
                               : Encoding.UTF8.GetBytes(key.Signer.SignMessage(message));

            // In the DNS the key is under the A-labels of its name.
            var verifier = new DNSVerifier(new DkimDNS(key with { Domain = "xn--bcher-kva.test", Selector = SelectorInDNS }), new QuietLogger());
            var result   = await verifier.VerifyDkimAsync(signed);
            var text     = Encoding.UTF8.GetString(signed);

            Assert.Multiple(() => {
                Assert.That(text,           Does.Contain($"; d=xn--bcher-kva.test; s={SelectorInDNS}; "));
                Assert.That(text.All(c => c < '\x80'), Is.True, text);
                Assert.That(result.Result,  Is.EqualTo(DkimResult.Pass), result.Details);
            });

        }


        [TestCase("bücher.test",         TestName = "A message in ASCII, signed for a domain configured in U-labels, reaches a server without SMTPUTF8")]
        [TestCase("xn--bcher-kva.test",  TestName = "A message in ASCII, signed for a domain configured in A-labels, reaches a server without SMTPUTF8 (a guard)")]
        [Description("O-51 - RFC 6531 §3.2: the signature of the relay is no reason to refuse a message in ASCII")]
        public async Task A_signed_message_in_ASCII_reaches_a_server_without_SMTPUTF8(String Domain)
        {

            using var server = new NextHop(Extensions: [ "PIPELINING" ]);

            var result = await Relay(server, Key.Make(Domain).Signer).
                                   SendAsync("next.example", "news@xn--bcher-kva.test", [ "you@next.example" ], Message("news@xn--bcher-kva.test"));

            Assert.That(result.Status,    Is.EqualTo(SendStatus.Success), result.ResponseText);

            await Task.Delay(100);

            Assert.That(server.DataLines, Has.Some.Contains("d=xn--bcher-kva.test"));

        }


        [TestCase("news@bücher.test",         false,  TestName = "A message its sender signed is not signed again: From in U-labels, queued as text")]
        [TestCase("news@bücher.test",         true,   TestName = "A message its sender signed is not signed again: From in U-labels, queued as octets")]
        [TestCase("news@xn--bcher-kva.test",  false,  TestName = "A message its sender signed is not signed again: From in A-labels, queued as text")]
        [TestCase("news@xn--bcher-kva.test",  true,   TestName = "A message its sender signed is not signed again: From in A-labels, queued as octets")]
        [Description("A domain in U-labels and the same domain in A-labels are one (RFC 5890 §2.3.2.1): the d= of the signature is that of the From field, whichever has which")]
        public async Task A_message_its_sender_signed_is_not_signed_again(String From, Boolean AsOctets)
        {

            using var server = new NextHop(Extensions: [ "8BITMIME", "SMTPUTF8" ], Octets: true);

            var asked   = new ConcurrentQueue<String>();
            var signer  = Key.Make("bücher.test").Signer;
            var message = signer.SignMessage(Message(From));

            var result  = await Relay(server, null, domain => { asked.Enqueue(domain); return signer; }).
                                    SendAsync("next.example", From, [ "you@next.example" ], message,
                                              messageOctets: AsOctets ? Encoding.UTF8.GetBytes(message) : null);

            Assert.That(result.Status,    Is.EqualTo(SendStatus.Success), result.ResponseText);

            await Task.Delay(100);

            Assert.Multiple(() => {
                Assert.That(server.DataLines.Count(line => line.StartsWith("DKIM-Signature:", StringComparison.Ordinal)), Is.EqualTo(1));
                Assert.That(asked,        Is.EqualTo(new[] { From[(From.IndexOf('@') + 1)..] }), "the signer is asked for the domain of the From field");
            });

        }


        private static SMTPOutboundClient Relay(NextHop NextHop, DkimSigner? Signer, Func<String, DkimSigner?>? SignerFor = null)

            => new (new SmtpOutboundConfig {
                        LocalHostname     = "relay.hermod.test",
                        SmartHost         = "127.0.0.1",
                        SmartHostPort     = NextHop.Port,
                        ConnectTimeoutMs  = 3_000,
                        ReadTimeoutMs     = 5_000,
                        WriteTimeoutMs    = 3_000
                    },
                    Signer, new NoDNS(), new QuietLogger(), dkimSignerFor: SignerFor);

        #endregion

    }

}
