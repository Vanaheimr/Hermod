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
using System.Diagnostics;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// A next hop that answers STARTTLS with 220 and does not do the TLS handshake: how long the
    /// relay waits for it (RFC 5321 §4.5.3.2), which message goes without TLS then (RFC 8689 §4.2.2,
    /// RFC 7435 §4, RFC 8461 §5) and which never does, and what the TLS report says of it (RFC 8460
    /// §4.3). The findings O-45 to O-47 and T-13 of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        #region Setup

        /// <summary>
        /// How the handshake fails: with a fatal alert, an answer that is no TLS, the connection
        /// closed, no answer at all, or an octet of one now and then.
        /// </summary>
        public enum Handshake
        {
            Alert,
            NoTls,
            Closed,
            Silent,
            Trickle
        }

        private static NextHop Breaking(Handshake How)
            => new (Certificate: SelfSignedLocalhost()) {
                   InsteadOfHandshake = async stream => {

                       switch (How)
                       {

                           case Handshake.Alert:
                               await stream.WriteAsync(new Byte[] { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 });
                               break;

                           case Handshake.NoTls:
                               await stream.WriteAsync(Encoding.ASCII.GetBytes("454 4.7.0 TLS not available due to temporary reason\r\n"));
                               break;

                           case Handshake.Silent:
                               await stream.ReadAtLeastAsync(new Byte[1], 1, throwOnEndOfStream: false).AsTask().WaitAsync(TimeSpan.FromSeconds(30));
                               break;

                           // A ServerHello of 1020 octets, by its header, one every 200 ms.
                           case Handshake.Trickle:
                               await stream.WriteAsync(new Byte[] { 0x16, 0x03, 0x03, 0x04, 0x00, 0x02, 0x00, 0x03, 0xFC, 0x03, 0x03 });
                               for (var i = 0; i < 100; i++)
                               {
                                   await Task.Delay(200);
                                   await stream.WriteAsync(new Byte[] { 0x42 });
                               }
                               break;

                       }

                   }
               };

        /// <summary>
        /// Send through the smart host "localhost", the policy domain (RFC 8461 §3.4), with an
        /// MTA-STS policy of the mode given, or none.
        /// </summary>
        private static async Task<(SendResult Result, TlsRptEvent[] Events)> SendPast(NextHop                                         NextHop,
                                                                                      String?                                         Mode        = null,
                                                                                      Boolean                                         RequireTls  = false,
                                                                                      String                                          Header      = "",
                                                                                      Func<SmtpOutboundConfig, SmtpOutboundConfig>?   Configure   = null,
                                                                                      CancellationToken                               StopToken   = default)
        {

            var events = new ConcurrentQueue<TlsRptEvent>();
            var config = new SmtpOutboundConfig {
                             LocalHostname      = "relay.hermod.test",
                             SmartHost          = "localhost",
                             SmartHostPort      = NextHop.Port,
                             ConnectTimeoutMs   = 3_000,
                             ReadTimeoutMs      = 1_000,
                             WriteTimeoutMs     = 3_000,
                             MtaStsHttpHandler  = new PolicyHost { Domain = "localhost", Policy = StsPolicyText(Mode ?? "none") }
                         };

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(StopToken);
            cts.CancelAfter(TimeSpan.FromSeconds(20));

            var client = new SMTPOutboundClient(Configure?.Invoke(config) ?? config,
                                                null,
                                                new PolicyDns { Domain = "localhost", Txt = Mode is null ? [] : [ "v=STSv1; id=20261229;" ] },
                                                new QuietLogger(),
                                                events.Enqueue);

            var result = await client.SendAsync(PolicyDomain, "sender@client.example", [ "you@next.example" ],
                                                $"{Header}Subject: handshake\r\n\r\nhello\r\n",
                                                requireTls:  RequireTls,
                                                ct:          cts.Token);

            return (result, [ .. events ]);

        }

        private static String Explain(SendResult Result, TlsRptEvent[] Events, NextHop NextHop)
            => $"{Explain(Result, Events)}; commands: {String.Join(" | ", NextHop.Commands)}";

        #endregion


        #region Nothing requires TLS: the message goes without it

        [TestCase(Handshake.Alert,    null,       "")]
        [TestCase(Handshake.NoTls,    null,       "")]
        [TestCase(Handshake.Closed,   null,       "")]
        [TestCase(Handshake.Silent,   null,       "")]
        [TestCase(Handshake.Trickle,  null,       "")]
        [TestCase(Handshake.Alert,    "testing",  "")]
        [TestCase(Handshake.Closed,   "testing",  "")]
        [TestCase(Handshake.Alert,    null,       "TLS-Required: No\r\n")]
        [TestCase(Handshake.NoTls,    null,       "TLS-Required: No\r\n")]
        [TestCase(Handshake.Closed,   "enforce",  "TLS-Required: No\r\n")]
        [TestCase(Handshake.Silent,   "enforce",  "TLS-Required: No\r\n")]
        [Description("RFC 8689 §4.2.2: \"Attempt to negotiate STARTTLS if possible, and follow any policy published by the recipient domain, but do not fail if this is unsuccessful\"; RFC 7435 §4: \"it is common for a client MTA to fall back to cleartext when the TLS handshake fails\"; RFC 8460 §4.3.3: the report has it as a \"validation-failure\", once")]
        public async Task A_failed_handshake_does_not_keep_a_message_that_does_not_need_TLS(Handshake How, String? Mode, String Header)
        {

            using var nextHop    = Breaking(How);
            var (result, events) = await SendPast(nextHop, Mode, Header: Header);

            Assert.Multiple(() => {
                Assert.That(result.Status,                                   Is.EqualTo(SendStatus.Success),              Explain(result, events, nextHop));
                Assert.That(nextHop.Commands.Count(line => line == "STARTTLS"),  Is.EqualTo(1),                           "TLS is tried once: " + Explain(result, events, nextHop));
                Assert.That(nextHop.DataLines.Count(line => line == "hello"),    Is.EqualTo(1),                           Explain(result, events, nextHop));
                Assert.That(events.Select(e => (e.Success, e.FailureType)),  Is.EqualTo(new[] { (false, (String?) "validation-failure") }),  Explain(result, events, nextHop));
                Assert.That(events.Select(e => e.FailureReasonCode),         Has.All.StartsWith("TLS handshake failed: "));
            });

        }

        #endregion

        #region TLS is required: the message never goes without it

        [TestCase(Handshake.Alert,    "enforce",          SendStatus.TempFail)]
        [TestCase(Handshake.Closed,   "enforce",          SendStatus.TempFail)]
        [TestCase(Handshake.Silent,   "enforce",          SendStatus.TempFail)]
        [TestCase(Handshake.Trickle,  "enforce",          SendStatus.TempFail)]
        [TestCase(Handshake.Alert,    "RequireStartTls",  SendStatus.TempFail)]
        [TestCase(Handshake.Closed,   "RequireStartTls",  SendStatus.TempFail)]
        [TestCase(Handshake.Alert,    "credentials",      SendStatus.TempFail)]
        [TestCase(Handshake.Closed,   "credentials",      SendStatus.TempFail)]
        [TestCase(Handshake.Alert,    "REQUIRETLS",       SendStatus.PermFail)]
        [TestCase(Handshake.Closed,   "REQUIRETLS",       SendStatus.TempFail)]
        [TestCase(Handshake.Silent,   "REQUIRETLS",       SendStatus.TempFail)]
        [Description("RFC 8461 §5, RFC 8689 §4.2.1, RFC 4954 §4: however the handshake fails, and in the time of a reply, a message that has to go over TLS is not sent in cleartext, nor are credentials")]
        public async Task A_failed_handshake_keeps_a_message_that_needs_TLS(Handshake How, String Because, SendStatus Expected)
        {

            using var nextHop    = Breaking(How);
            var clock            = Stopwatch.StartNew();

            var (result, events) = await SendPast(nextHop,
                                                  Mode:        Because == "enforce" ? "enforce" : null,
                                                  RequireTls:  Because == "REQUIRETLS",
                                                  Configure:   config => Because switch {
                                                                             "RequireStartTls"  => config with { RequireStartTls = true },
                                                                             "credentials"      => config with { SmartHostUsername = "relay", SmartHostPassword = "secret" },
                                                                             _                  => config
                                                                         });

            Assert.Multiple(() => {
                Assert.That(result.Status,                                   Is.EqualTo(Expected),                                   Explain(result, events, nextHop));
                Assert.That(nextHop.Commands.Select(line => line.Split(' ')[0]),  Is.EqualTo(new[] { "EHLO", "STARTTLS" }),           Explain(result, events, nextHop));
                Assert.That(events.Select(e => (e.Success, e.FailureType)),  Is.EqualTo(new[] { (false, (String?) "validation-failure") }),  Explain(result, events, nextHop));
                Assert.That(clock.Elapsed,                                   Is.LessThan(TimeSpan.FromSeconds(10)),                  "a timer of one second");
            });

        }


        [TestCase(false, "certificate-not-trusted")]
        [TestCase(true,  null)]
        [Description("A certificate the relay itself turns down is no failed handshake: with RequireValidCertificate the operator wants a valid one, and gets neither a bad one nor cleartext - RFC 7435 §4 has a fall back to cleartext for that as \"NOT consistent with OS principles\". A validator that throws has accepted nothing.")]
        public async Task A_certificate_turned_down_here_does_not_lead_to_cleartext(Boolean ValidatorThrows, String? FailureType)
        {

            using var nextHop    = new NextHop(Certificate: SelfSignedLocalhost());

            var (result, events) = await SendPast(nextHop,
                                                  Configure: config => ValidatorThrows
                                                                           ? config with { RemoteCertificateValidator = (_, _, _, _) => throw new InvalidOperationException("broken validator") }
                                                                           : config with { RequireValidCertificate    = true });

            Assert.Multiple(() => {
                Assert.That(result.Status,                                   Is.EqualTo(SendStatus.TempFail),                        Explain(result, events, nextHop));
                Assert.That(nextHop.DataLines,                               Is.Empty,                                               Explain(result, events, nextHop));
                Assert.That(nextHop.Commands.Count(line => line == "STARTTLS"),  Is.EqualTo(1),                                      Explain(result, events, nextHop));
                Assert.That(events.Select(e => e.Success),                   Is.EqualTo(new[] { false }),                            Explain(result, events, nextHop));
                if (FailureType is not null)
                    Assert.That(events.Select(e => e.FailureType),           Is.EqualTo(new[] { FailureType }),                      Explain(result, events, nextHop));
            });

        }

        #endregion

        #region The relay is stopped in the handshake

        [Test(Description = "A relay that is stopped while it waits for the handshake ends the attempt: it does not take that for a failed handshake, and does not send in cleartext")]
        public async Task A_relay_stopped_in_the_handshake_does_not_go_on_in_cleartext()
        {

            using var nextHop  = Breaking(Handshake.Silent);
            using var stop     = new CancellationTokenSource(TimeSpan.FromSeconds(1));
            var events         = Array.Empty<TlsRptEvent>();
            var clock          = Stopwatch.StartNew();

            try
            {
                (_, events) = await SendPast(nextHop, Configure: config => config with { ReadTimeoutMs = 15_000 }, StopToken: stop.Token);
            }
            catch (OperationCanceledException)
            { }

            Assert.Multiple(() => {
                Assert.That(clock.Elapsed,                                        Is.LessThan(TimeSpan.FromSeconds(8)));
                Assert.That(nextHop.Commands.Select(line => line.Split(' ')[0]),  Is.EqualTo(new[] { "EHLO", "STARTTLS" }));
                Assert.That(events,                                               Is.Empty);
            });

        }

        #endregion

    }

}
