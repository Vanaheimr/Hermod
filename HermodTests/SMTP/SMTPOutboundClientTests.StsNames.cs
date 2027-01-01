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

using System.Collections.Concurrent;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// Whose certificate it is, under an MTA-STS policy (RFC 8461 §4.2): what its subjectAltName
    /// says, not its subject. The finding M-12 of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        #region (private) helpers

        private static X509Certificate2 CertificateNamed(String CommonName, String AlternativeName)
        {

            using var rsa = RSA.Create(2048);
            var request   = new CertificateRequest($"CN={CommonName}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            if (AlternativeName.Length > 0)
            {
                var names = new SubjectAlternativeNameBuilder();
                if (System.Net.IPAddress.TryParse(AlternativeName, out var address))
                    names.AddIpAddress(address);
                else
                    names.AddDnsName(AlternativeName);
                request.CertificateExtensions.Add(names.Build());
            }

            using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));

            return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null);

        }

        /// <summary>
        /// Send through "localhost", whose policy is in the mode given - its certificate one of the
        /// operator's own CA: the chain is set aside, the name is not.
        /// </summary>
        private static async Task<(SendResult Result, TlsRptEvent[] Events)> SendWithPolicy(String Mode, X509Certificate2 Certificate)
        {

            using var nextHop = new NextHop(Certificate: Certificate);
            var events        = new ConcurrentQueue<TlsRptEvent>();
            using var cts     = new CancellationTokenSource(TimeSpan.FromSeconds(30));

            var client = new SMTPOutboundClient(new SmtpOutboundConfig {
                                                    LocalHostname               = "relay.hermod.test",
                                                    SmartHost                   = "localhost",
                                                    SmartHostPort               = nextHop.Port,
                                                    ConnectTimeoutMs            = 3_000,
                                                    ReadTimeoutMs               = 5_000,
                                                    WriteTimeoutMs              = 3_000,
                                                    MtaStsHttpHandler           = new PolicyHost { Domain = "localhost", Policy = StsPolicyText(Mode) },
                                                    RemoteCertificateValidator  = (_, _, _, errors) => !errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch)
                                                },
                                                null,
                                                new PolicyDns { Domain = "localhost", Txt = [ "v=STSv1; id=20270101;" ] },
                                                new QuietLogger(),
                                                events.Enqueue);

            var result = await client.SendAsync(PolicyDomain, "sender@client.example", [ "you@next.example" ], "Subject: names\r\n\r\nhello\r\n", ct: cts.Token);

            return (result, [ .. events ]);

        }

        #endregion


        #region M-12: a certificate that names its host in the common name only

        [TestCase("localhost",  "",           false, TestName = "M-12: under an enforced policy a certificate without subjectAltName is not enough")]
        [TestCase("localhost",  "127.0.0.1",  false, TestName = "M-12: under an enforced policy a certificate with an address alone in its subjectAltName is not enough")]
        [TestCase("localhost",  "mx.test",    false, TestName = "M-12: under an enforced policy a certificate for another name is not enough")]
        [TestCase("localhost",  "localhost",  true,  TestName = "M-12: under an enforced policy a certificate with the name in its subjectAltName is taken")]
        [TestCase("mx.test",    "localhost",  true,  TestName = "M-12: under an enforced policy the subject of a certificate does not matter")]
        [Description("M-12 - RFC 8461 §4.2: \"The certificate MUST have a subject alternative name (SAN) [RFC5280] with a DNS-ID [RFC6125] matching the hostname\"")]
        public async Task Under_an_enforced_policy_the_subjectAltName_names_the_host(String CommonName, String AlternativeName, Boolean Taken)
        {

            var (result, events) = await SendWithPolicy("enforce", CertificateNamed(CommonName, AlternativeName));

            Assert.That(result.Status, Is.EqualTo(Taken ? SendStatus.Success : SendStatus.TempFail), Explain(result, events));

        }


        [TestCase("",           "certificate-host-mismatch", TestName = "M-12: in testing mode a certificate without subjectAltName is reported")]
        [TestCase("localhost",  null,                        TestName = "M-12: in testing mode a certificate with the name in its subjectAltName is not reported")]
        [Description("M-12 - RFC 8460 §4.3.1: \"certificate-host-mismatch\" is for a name the subjectAltName does not have; in testing mode the mail is delivered all the same")]
        public async Task In_testing_mode_a_certificate_without_subjectAltName_is_reported(String AlternativeName, String? FailureType)
        {

            var (result, events) = await SendWithPolicy("testing", CertificateNamed("localhost", AlternativeName));

            Assert.Multiple(() => {
                Assert.That(result.Status,                          Is.EqualTo(SendStatus.Success),     Explain(result, events));
                Assert.That(events.Select(one => one.FailureType),  Is.EqualTo(new[] { FailureType }),  Explain(result, events));
            });

        }

        #endregion

        #region T-21: a TLS report without a signature of the reporting domain

        [TestCase(null,                 true,   false, TestName = "T-21: no TLS report goes out without a DKIM signature")]
        [TestCase("other.test",         true,   false, TestName = "T-21: no TLS report goes out with the DKIM signature of another domain alone")]
        [TestCase("relay.hermod.test",  true,   true,  TestName = "T-21: a TLS report with the signature of its domain goes out")]
        [TestCase("hermod.test",        true,   true,  TestName = "T-21: a TLS report with the signature of its organization goes out")]
        [TestCase("other.test",         false,  true,  TestName = "T-21: other mail goes out with any signature")]
        [TestCase(null,                 false,  true,  TestName = "T-21: other mail goes out without a signature")]
        [Description("T-21 - RFC 8460 §3: \"Reports sent via SMTP MUST contain a valid DomainKeys Identified Mail (DKIM) [RFC6376] signature by the reporting domain. Reports lacking such a signature MUST be ignored by the recipient\"")]
        public async Task A_TLS_report_goes_out_with_a_signature_of_its_domain_or_not_at_all(String? SigningDomain, Boolean IsTlsReport, Boolean Sent)
        {

            using var nextHop = new NextHop();
            using var cts     = new CancellationTokenSource(TimeSpan.FromSeconds(30));

            var client = new SMTPOutboundClient(new SmtpOutboundConfig {
                                                    LocalHostname     = "relay.hermod.test",
                                                    SmartHost         = "localhost",
                                                    SmartHostPort     = nextHop.Port,
                                                    ConnectTimeoutMs  = 3_000,
                                                    ReadTimeoutMs     = 5_000,
                                                    WriteTimeoutMs    = 3_000
                                                },
                                                SigningDomain is not null ? Key.Make(SigningDomain).Signer : null,
                                                new PolicyDns { Domain = "localhost", Txt = [] },
                                                new QuietLogger());

            var result = await client.SendAsync("policy.test", "tls-reports@relay.hermod.test", [ "tlsrpt@policy.test" ],
                                                "From: TLS Reports <tls-reports@relay.hermod.test>\r\nTo: tlsrpt@policy.test\r\nSubject: report\r\nDate: Fri, 1 Jan 2027 12:00:00 +0000\r\nMessage-ID: <1@relay.hermod.test>\r\n\r\nreport\r\n",
                                                isTlsReport: IsTlsReport, ct: cts.Token);

            Assert.Multiple(() => {
                Assert.That(result.Status,             Is.EqualTo(Sent ? SendStatus.Success : SendStatus.PermFail), result.ResponseText);
                Assert.That(nextHop.DataLines.IsEmpty,  Is.EqualTo(!Sent));
            });

        }

        #endregion

        #region T-22: how long a TLS report is tried

        [TestCase(25,  true,   true,  TestName = "T-22: a TLS report is given up on after a day")]
        [TestCase(23,  true,   false, TestName = "T-22: a TLS report is tried for a day")]
        [TestCase(25,  false,  false, TestName = "T-22: other mail is tried for longer")]
        [Description("T-22 - RFC 8460 §5.5: \"a sender SHOULD attempt redelivery for up to 24 hours after the initial attempt\"")]
        public void A_TLS_report_is_tried_for_a_day(Int32 Hours, Boolean IsTlsReport, Boolean GivenUp)

            => Assert.That(RetryCalculator.ShouldGiveUp(new QueuedMail {
                                                            Id              = "1",
                                                            EnvelopeFrom    = "tls-reports@relay.hermod.test",
                                                            EnvelopeTo      = [ "tlsrpt@policy.test" ],
                                                            MessageContent  = "",
                                                            TargetDomain    = "policy.test",
                                                            QueuedAt        = DateTimeOffset.UtcNow - TimeSpan.FromHours(Hours),
                                                            IsTlsReport     = IsTlsReport
                                                        }, RetryCalculator.MaxRetries, RetryCalculator.MaxQueueTime),
                           Is.EqualTo(GivenUp));

        #endregion

    }

}
