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

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The TLS report of a relay named in U-labels has its A-labels (RFC 8460 §5.1). The finding
    /// T-19 of SMTPConformanceTests.
    /// </summary>
    public partial class TlsRptTests
    {

        [TestCase("relais.bücher.test",         TestName = "The TLS report of a relay named in U-labels has its A-labels")]
        [TestCase("relais.xn--bcher-kva.test",  TestName = "The TLS report of a relay named in A-labels has them (a guard)")]
        [Description("T-19 - RFC 8460 §5.1: \"In the case of Internationalized Domain Names [RFC5891], the domain MUST consist of the Punycode-encoded A-labels [RFC3492] and not the U-labels\"")]
        public async Task A_TLS_report_names_its_sender_in_A_labels(String Hostname)
        {

            var queue   = new CapturingQueue();
            var service = new TlsRptReportService(new TlsRptAggregator(StatePath, new QuietLogger()),
                                                  new TlsRptResolver(new TxtDNS(("_smtp._tls.policy.test", "v=TLSRPTv1; rua=mailto:tlsrpt@policy.test")), new QuietLogger()),
                                                  queue,
                                                  new TlsRptReportingOptions("Hermod tests", $"TLS Reports <tls-reports@{Hostname}>",
                                                                             $"tls-reports@{Hostname}", Hostname,
                                                                             $"mailto:postmaster@{Hostname}", TimeSpan.FromDays(1)),
                                                  new QuietLogger());

            service.Record(Session(true));
            await service.GenerateAndSendAsync(CancellationToken.None);

            var report = queue.Enqueued.Single();
            var text   = report.MessageContent;

            Assert.Multiple(() => {
                Assert.That(report.EnvelopeFrom,  Is.EqualTo("tls-reports@relais.xn--bcher-kva.test"));
                Assert.That(text,                 Does.StartWith("From: TLS Reports <tls-reports@relais.xn--bcher-kva.test>\r\n"));
                Assert.That(text,                 Does.Contain("\r\nTLS-Report-Submitter: relais.xn--bcher-kva.test\r\n"));
                Assert.That(text,                 Does.Contain("\r\nSubject: Report Domain: policy.test Submitter: relais.xn--bcher-kva.test Report-ID: <"));
                Assert.That(text,                 Does.Match(@"\nMessage-ID: <[^@\s]+@relais\.xn--bcher-kva\.test>\r\n"));
                Assert.That(text,                 Does.Contain("; filename=\"relais.xn--bcher-kva.test!policy.test!"));
                Assert.That(text.All(c => c < '\x80'), Is.True, text);
            });

        }

        [TestCase("mailto:tls-admin@hermod.test",         "hermod.test",         TestName = "T-23: the submitter of a TLS report is the domain of its contact-info")]
        [TestCase("tls-admin@bücher.test",                "xn--bcher-kva.test",  TestName = "T-23: the submitter of a TLS report is the domain of its contact-info in A-labels")]
        [TestCase("mailto:postmaster@relay.hermod.test",  "relay.hermod.test",   TestName = "T-23: the submitter of a TLS report is the relay, whose postmaster is its contact")]
        [Description("T-23 - RFC 8460 §5.3: \"The \"TLS-Report-Submitter\" value MUST match the value found in the domain [RFC5321] of the \"contact-info\" from the report body\"")]
        public async Task The_submitter_of_a_TLS_report_is_the_domain_of_its_contact_info(String ContactInfo, String Submitter)
        {

            var queue   = new CapturingQueue();
            var service = new TlsRptReportService(new TlsRptAggregator(StatePath, new QuietLogger()),
                                                  new TlsRptResolver(new TxtDNS(("_smtp._tls.policy.test", "v=TLSRPTv1; rua=mailto:tlsrpt@policy.test")), new QuietLogger()),
                                                  queue,
                                                  new TlsRptReportingOptions("Hermod tests", "TLS Reports <tls-reports@relay.hermod.test>",
                                                                             "tls-reports@relay.hermod.test", "relay.hermod.test",
                                                                             ContactInfo, TimeSpan.FromDays(1)),
                                                  new QuietLogger());

            service.Record(Session(true));
            await service.GenerateAndSendAsync(CancellationToken.None);

            var text = queue.Enqueued.Single().MessageContent;

            Assert.Multiple(() => {
                Assert.That(text, Does.Contain($"\r\nTLS-Report-Submitter: {Submitter}\r\n"));
                Assert.That(text, Does.Contain($"; filename=\"{Submitter}!policy.test!"));
            });

        }

    }

}
