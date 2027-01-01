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

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// Which sessions of the relay are in its TLS reports (RFC 8460): not the one a report itself goes
    /// by (§3), but the one with a next hop without STARTTLS (§4.3.1), with a policy or without, and
    /// an attempt the MTA-STS policy leaves no MX host for. The findings T-14, T-17 and T-18 of
    /// SMTPConformanceTests.
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        #region Setup

        /// <summary>
        /// Queue a TLS report as <see cref="TlsRptReportService"/> does, open the queue again as after
        /// a restart, and deliver it to the smart host "localhost", which has an MTA-STS policy in
        /// enforce mode and a certificate nobody vouches for.
        /// </summary>
        private static async Task<TlsRptEvent[]> DeliverTlsReport(NextHop NextHop, Boolean Signed = true)
        {

            var directory = Directory.CreateTempSubdirectory("hermod-tlsrpt-session-").FullName;

            try
            {

                var logger = new QuietLogger();
                var events = new ConcurrentQueue<TlsRptEvent>();

                using (var queue = new FileMailQueue(directory, logger))
                {

                    var service = new TlsRptReportService(new TlsRptAggregator(Path.Combine(directory, "tlsrpt-state.json"), logger),
                                                          new TlsRptResolver(new TlsRptTests.TxtDNS(("_smtp._tls.policy.test", "v=TLSRPTv1; rua=mailto:tlsrpt@policy.test")), logger),
                                                          queue,
                                                          new TlsRptReportingOptions("Hermod tests", "TLS Reports <tls-reports@relay.hermod.test>",
                                                                                     "tls-reports@relay.hermod.test", "relay.hermod.test",
                                                                                     "mailto:postmaster@relay.hermod.test", TimeSpan.FromDays(1)),
                                                          logger);

                    service.Record(new TlsRptEvent("policy.test", TlsRptPolicyType.Sts, "mx.policy.test", null, null, false, "certificate-expired"));
                    await service.GenerateAndSendAsync(CancellationToken.None);

                }

                using var reopened = new FileMailQueue(directory, logger);

                var client = new SMTPOutboundClient(new SmtpOutboundConfig {
                                                        LocalHostname      = "relay.hermod.test",
                                                        SmartHost          = "localhost",
                                                        SmartHostPort      = NextHop.Port,
                                                        ConnectTimeoutMs   = 3_000,
                                                        ReadTimeoutMs      = 5_000,
                                                        WriteTimeoutMs     = 3_000,
                                                        MtaStsHttpHandler  = new PolicyHost { Domain = "localhost", Policy = StsPolicyText("enforce") }
                                                    },
                                                    // Unsigned it would not go out (RFC 8460 §3).
                                                    Signed ? Key.Make("relay.hermod.test").Signer : null,
                                                    new PolicyDns { Domain = "localhost", Txt = [ "v=STSv1; id=20261231;" ] },
                                                    logger,
                                                    events.Enqueue);

                await using var processor = new QueueProcessor(reopened,
                                                               client,
                                                               new BounceHandler(new SMTPServerConfig { Hostname = "relay.hermod.test" }, reopened, logger),
                                                               new QueueProcessorConfig { DomainCooldownSeconds = 0 },
                                                               logger);

                var delivered = new TaskCompletionSource<QueuedMail>(TaskCreationOptions.RunContinuationsAsynchronously);

                processor.OnStatusChanged += mail => {
                    if (mail.Status is not (QueueItemStatus.Pending or QueueItemStatus.Processing))
                        delivered.TrySetResult(mail);
                };

                await processor.StartAsync();

                var report = await delivered.Task.WaitAsync(TimeSpan.FromSeconds(30));

                await processor.StopAsync();

                Assert.That(report.Status,      Is.EqualTo(QueueItemStatus.Delivered), report.LastError);
                Assert.That(NextHop.DataLines,  Has.Some.EqualTo("TLS-Report-Domain: policy.test"));

                return [ .. events ];

            }
            finally
            {
                try { Directory.Delete(directory, recursive: true); } catch { }
            }

        }

        /// <summary>
        /// Send to the MX hosts of next.example, which has the MTA-STS policy given.
        /// </summary>
        private static async Task<(SendResult Result, TlsRptEvent[] Events)> SendToMxHosts(NextHop                              NextHop,
                                                                                          IReadOnlyList<(String, UInt16)>      Mx,
                                                                                          String                               Policy,
                                                                                          Boolean                              RequireTls  = false,
                                                                                          String                               Header      = "")
        {

            var events = new ConcurrentQueue<TlsRptEvent>();
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));

            var client = new SMTPOutboundClient(new SmtpOutboundConfig {
                                                    LocalHostname               = "relay.hermod.test",
                                                    MxPort                      = NextHop.Port,
                                                    ConnectTimeoutMs            = 3_000,
                                                    ReadTimeoutMs               = 5_000,
                                                    WriteTimeoutMs              = 3_000,
                                                    RemoteCertificateValidator  = (_, _, _, _) => true,
                                                    MtaStsHttpHandler           = new PolicyHost { Policy = Policy }
                                                },
                                                null,
                                                new RouteDns(Mx, Mx.ToDictionary(mx => mx.Item1, _ => "127.0.0.1"), MtaSts: true),
                                                new TestOutputLogger(),
                                                events.Enqueue);

            var result = await client.SendAsync(PolicyDomain, "sender@client.example", [ "you@next.example" ],
                                                $"{Header}Subject: tlsrpt\r\n\r\nhello\r\n",
                                                requireTls:  RequireTls,
                                                ct:          cts.Token);

            return (result, [ .. events ]);

        }

        private static readonly (String, UInt16)[] TwoForgedMx = [ ("mx1.forged.example", 10), ("mx2.forged.example", 20) ];

        /// <summary>
        /// A next hop that offers STARTTLS and refuses it.
        /// </summary>
        private static NextHop RefusingStartTls()
            => new (Reply:       line => line == "STARTTLS" ? "454 4.7.0 TLS not available due to temporary reason" : null,
                    Extensions:  [ "8BITMIME", "STARTTLS" ]);

        #endregion


        #region T-14: the session a TLS report goes by

        [TestCase("TLS",        TestName = "The session of a TLS report is in no report: over TLS that fails the policy")]
        [TestCase("cleartext",  TestName = "The session of a TLS report is in no report: STARTTLS not offered")]
        [TestCase("refused",    TestName = "The session of a TLS report is in no report: STARTTLS refused")]
        [TestCase("handshake",  TestName = "The session of a TLS report is in no report: the TLS handshake fails")]
        [Description("T-14 - RFC 8460 §3: \"Sending MTAs MUST deliver reports despite any TLS-related failures and SHOULD NOT include this SMTP session in the next report\" - nor after a restart of the queue")]
        public async Task The_session_of_a_TLS_report_is_in_no_report(String Session)
        {

            using var nextHop = Session switch {
                                    "TLS"        => new NextHop(Certificate: SelfSignedLocalhost()),
                                    "refused"    => RefusingStartTls(),
                                    "handshake"  => Breaking(Handshake.Alert),
                                    _            => new NextHop()
                                };

            Assert.That(await DeliverTlsReport(nextHop), Is.Empty);

        }

        #endregion

        #region T-17: an MTA-STS policy that names no MX host

        [TestCase("enforce", false, SendStatus.TempFail, TestName = "MX hosts the MTA-STS policy does not name are reported: enforce")]
        [TestCase("testing", true,  SendStatus.PermFail, TestName = "MX hosts the MTA-STS policy does not name are reported: testing, and the message requires TLS")]
        [Description("T-17 - RFC 8461 §6: \"to ensure that failures that indicate an active attack are discoverable\"; its Appendix B reports each host the policy does not match. There is no session with one, and the domain is told all the same")]
        public async Task MX_hosts_the_MTA_STS_policy_does_not_name_are_reported(String Mode, Boolean RequireTls, SendStatus Expected)
        {

            using var nextHop     = new NextHop(Certificate: SelfSigned(), RequireTls: true);
            var (result, events)  = await SendToMxHosts(nextHop, TwoForgedMx, StsPolicyText(Mode, "mail.next.example"), RequireTls);

            Assert.Multiple(() => {
                Assert.That(result.Status,         Is.EqualTo(Expected),  Explain(result, events));
                Assert.That(nextHop.Commands,      Is.Empty,              "no session");
                Assert.That(events.Select(e => (e.PolicyDomain, e.PolicyType, e.MxHost, e.Success, e.FailureType, e.FailureReasonCode)),
                            Is.EqualTo(new[] {
                                (PolicyDomain, TlsRptPolicyType.Sts, (String?) "mx1.forged.example", false, (String?) "validation-failure", (String?) "MX host mx1.forged.example not named by the policy"),
                                (PolicyDomain, TlsRptPolicyType.Sts, (String?) "mx2.forged.example", false, (String?) "validation-failure", (String?) "MX host mx2.forged.example not named by the policy")
                            }),
                            Explain(result, events));
                Assert.That(events.Select(e => e.PolicyString),  Has.All.Contains("mx: mail.next.example"));
            });

        }


        [Test(Description = "A guard for T-17: an MX host the enforce policy names beside one it does not - the message goes there, one session and one success")]
        public async Task An_MX_host_the_policy_names_is_a_success()
        {

            using var nextHop     = new NextHop(Certificate: SelfSigned());
            var (result, events)  = await SendToMxHosts(nextHop, [ ("mx1.forged.example", 10), ("mail.next.example", 20) ], StsPolicyText("enforce", "mail.next.example"));

            Assert.Multiple(() => {
                Assert.That(result.Status,                              Is.EqualTo(SendStatus.Success),                             Explain(result, events));
                Assert.That(events.Select(e => (e.MxHost, e.Success)),  Is.EqualTo(new[] { ((String?) "mail.next.example", true) }), Explain(result, events));
            });

        }


        [Test(Description = "A guard for T-17 - RFC 8689 §3: a message with \"TLS-Required: No\" sets the MTA-STS policy aside, and no failure of it is reported")]
        public async Task A_policy_that_is_set_aside_does_not_fail()
        {

            using var nextHop     = new NextHop(Certificate: SelfSigned());
            var (result, events)  = await SendToMxHosts(nextHop, TwoForgedMx, StsPolicyText("enforce", "mail.next.example"), Header: "TLS-Required: No\r\n");

            Assert.Multiple(() => {
                Assert.That(result.Status,                    Is.EqualTo(SendStatus.Success),  Explain(result, events));
                Assert.That(events.Select(e => e.Success),    Is.EqualTo(new[] { true }),      Explain(result, events));
            });

        }

        #endregion

        #region T-18: a next hop without STARTTLS

        [TestCase("not offered",  TestName = "Without a policy a next hop without STARTTLS is reported: not offered")]
        [TestCase("refused",      TestName = "Without a policy a next hop without STARTTLS is reported: refused")]
        [TestCase("HELO",         TestName = "Without a policy a next hop without STARTTLS is reported: a server that knows no EHLO")]
        [Description("T-18 - RFC 8460 §4.3.1: \"starttls-not-supported: This indicates that the recipient MX did not support STARTTLS\" - without a policy the message goes in cleartext, and the domain is told")]
        public async Task Without_a_policy_a_next_hop_without_STARTTLS_is_reported(String StartTls)
        {

            using var nextHop = StartTls switch {
                                    "refused"  => RefusingStartTls(),
                                    "HELO"     => new NextHop(Reply: line => line.StartsWith("EHLO") ? "502 5.5.1 what?" : null),
                                    _          => new NextHop()
                                };

            var (result, events) = await SendPast(nextHop);

            Assert.Multiple(() => {
                Assert.That(result.Status,      Is.EqualTo(SendStatus.Success),  Explain(result, events, nextHop));
                Assert.That(nextHop.DataLines,  Has.Some.EqualTo("hello"),       Explain(result, events, nextHop));
                Assert.That(events.Select(e => (e.PolicyType, e.Success, e.FailureType)),
                            Is.EqualTo(new[] { (TlsRptPolicyType.NoPolicyFound, false, (String?) "starttls-not-supported") }),
                            Explain(result, events, nextHop));
            });

        }


        [TestCase(true,   TestName = "A relay that wants no TLS reports none: STARTTLS offered")]
        [TestCase(false,  TestName = "A relay that wants no TLS reports none: STARTTLS not offered")]
        [Description("A guard for T-18: with PreferStartTls off nobody tried TLS, and the next hop did not fail to support it")]
        public async Task A_relay_that_wants_no_TLS_reports_none(Boolean Offered)
        {

            using var nextHop     = new NextHop(Certificate: Offered ? SelfSignedLocalhost() : null);
            var (result, events)  = await SendPast(nextHop, Configure: config => config with { PreferStartTls = false });

            Assert.Multiple(() => {
                Assert.That(result.Status,     Is.EqualTo(SendStatus.Success),  Explain(result, events, nextHop));
                Assert.That(nextHop.Commands,  Has.None.EqualTo("STARTTLS"),    Explain(result, events, nextHop));
                Assert.That(events,            Is.Empty,                        Explain(result, events, nextHop));
            });

        }


        [Test(Description = "T-18 - RFC 8460 §4.3.2.2: where the policy could not be had, that is the failure - once - of a session without STARTTLS as of one with it")]
        public async Task A_policy_that_could_not_be_had_is_the_failure_of_a_session_without_STARTTLS()
        {

            var (result, events) = await SendUnderPolicy("enforce", Certificate: null, PolicyStatus: HttpStatusCode.InternalServerError);

            Assert.Multiple(() => {
                Assert.That(result.Status,  Is.EqualTo(SendStatus.Success),  Explain(result, events));
                Assert.That(events.Select(e => (e.PolicyType, e.Success, e.FailureType)),
                            Is.EqualTo(new[] { (TlsRptPolicyType.Sts, false, (String?) "sts-policy-fetch-error") }),
                            Explain(result, events));
            });

        }

        #endregion

    }

}
