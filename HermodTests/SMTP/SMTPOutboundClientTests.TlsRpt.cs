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

using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// What the relay records for TLS-RPT (RFC 8460) about a session: through the smart host
    /// "localhost", whose MTA-STS policy (RFC 8461 §3.4) the test serves, to the recipient
    /// domain next.example. The findings T-2 to T-4 and T-8 to T-10 of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        #region Setup

        private static String StsPolicyText(String Mode, String Mx = "localhost")
            => $"version: STSv1\r\nmode: {Mode}\r\nmx: {Mx}\r\nmax_age: 604800\r\n";

        /// <summary>
        /// A self-signed certificate for "localhost": trusted by nobody, and expired when so asked.
        /// </summary>
        private static X509Certificate2 SelfSignedLocalhost(Boolean Expired = false)
        {

            using var rsa  = RSA.Create(2048);
            var request    = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var names      = new SubjectAlternativeNameBuilder();
            names.AddDnsName("localhost");
            request.CertificateExtensions.Add(names.Build());

            using var cert = Expired
                                 ? request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-10), DateTimeOffset.UtcNow.AddDays(-1))
                                 : request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));

            return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), null);

        }

        /// <param name="Mode">The mode of the smart host's MTA-STS policy, or null for none.</param>
        /// <param name="Certificate">The certificate of the smart host; null: it offers no STARTTLS.</param>
        /// <param name="Mx">The mx of the policy.</param>
        /// <param name="TrustCertificate">Trust any certificate, through a validator of the operator's own.</param>
        /// <param name="PolicyStatus">What the policy host answers.</param>
        /// <param name="Policy">The policy it serves, when not the one of the mode and mx above.</param>
        private static async Task<(SendResult Result, TlsRptEvent[] Events)> SendUnderPolicy(String?            Mode,
                                                                                            X509Certificate2?  Certificate,
                                                                                            String             Mx                = "localhost",
                                                                                            Boolean            TrustCertificate  = false,
                                                                                            HttpStatusCode     PolicyStatus      = HttpStatusCode.OK,
                                                                                            String?            Policy            = null)
        {

            using var nextHop = new NextHop(Certificate: Certificate);
            using var cts     = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var events        = new ConcurrentQueue<TlsRptEvent>();

            var client = new SMTPOutboundClient(new SmtpOutboundConfig {
                                                    LocalHostname               = "relay.hermod.test",
                                                    SmartHost                   = "localhost",
                                                    SmartHostPort               = nextHop.Port,
                                                    ConnectTimeoutMs            = 3_000,
                                                    ReadTimeoutMs               = 5_000,
                                                    WriteTimeoutMs              = 3_000,
                                                    MtaStsHttpHandler           = new PolicyHost { Domain = "localhost", Policy = Policy ?? StsPolicyText(Mode ?? "none", Mx), Status = PolicyStatus },
                                                    RemoteCertificateValidator  = TrustCertificate ? (_, _, _, _) => true : null
                                                },
                                                null,
                                                new PolicyDns { Domain = "localhost", Txt = Mode is null ? [] : [ "v=STSv1; id=20261119;" ] },
                                                new QuietLogger(),
                                                events.Enqueue);

            var result = await client.SendAsync(PolicyDomain, "sender@client.example", [ "you@next.example" ], "Subject: tlsrpt\r\n\r\nhello\r\n", ct: cts.Token);

            await Task.Delay(100);
            return (result, [ .. events ]);

        }

        private static String Explain(SendResult Result, TlsRptEvent[] Events)
            => $"{Result.Status} {Result.ResponseCode} {Result.ResponseText}; events: {String.Join(", ", Events.Select(e => e.ToString()))}";

        #endregion


        #region T-3: testing mode reports what the policy would have refused

        [TestCase(false, "certificate-not-trusted",   TestName = "T-3: in testing mode an untrusted certificate is reported as certificate-not-trusted")]
        [TestCase(true,  "certificate-expired",       TestName = "T-3: in testing mode an expired certificate is reported as certificate-expired")]
        [Description("RFC 8461 §5: in testing mode \"Sending MTAs that also implement the TLSRPT specification [RFC8460] send a report indicating policy application failures ...; in any case, messages may be delivered as though there were no MTA-STS validation failure\"; RFC 8460 §4.3.1")]
        public async Task In_testing_mode_a_certificate_the_policy_refuses_is_reported_as_a_failure(Boolean Expired, String ResultType)
        {

            var (result, events) = await SendUnderPolicy("testing", SelfSignedLocalhost(Expired));

            Assert.Multiple(() => {
                Assert.That(result.Status,                         Is.EqualTo(SendStatus.Success),      "testing mode does not hold the mail back: " + Explain(result, events));
                Assert.That(events.Select(e => e.Success),         Is.EqualTo(new[] { false }),         Explain(result, events));
                Assert.That(events.Select(e => e.FailureType),     Is.EqualTo(new[] { ResultType }),    Explain(result, events));
                Assert.That(events.Select(e => e.PolicyType),      Is.EqualTo(new[] { TlsRptPolicyType.Sts }));
            });

        }


        [Test(Description = "RFC 8461 §5, RFC 8460 §4.3.1: \"certificate-host-mismatch\" - \"the MX hostname does not match any identities listed in the subject alternative name\"; in testing mode the mail goes out all the same")]
        public async Task In_testing_mode_a_certificate_for_another_host_is_reported_as_a_host_mismatch()
        {

            var (result, events) = await SendUnderPolicy("testing", SelfSigned());     // CN=127.0.0.1, not localhost

            Assert.Multiple(() => {
                Assert.That(result.Status,                         Is.EqualTo(SendStatus.Success),                          Explain(result, events));
                Assert.That(events.Select(e => e.FailureType),     Is.EqualTo(new[] { "certificate-host-mismatch" }),       Explain(result, events));
            });

        }


        [Test(Description = "RFC 8461 §5, RFC 8460 §4.3.1: \"starttls-not-supported\" - in testing mode the mail goes out in cleartext all the same, and the report says so")]
        public async Task In_testing_mode_a_next_hop_without_STARTTLS_is_reported_as_a_failure()
        {

            var (result, events) = await SendUnderPolicy("testing", Certificate: null);

            Assert.Multiple(() => {
                Assert.That(result.Status,                         Is.EqualTo(SendStatus.Success),                          Explain(result, events));
                Assert.That(events.Select(e => e.FailureType),     Is.EqualTo(new[] { "starttls-not-supported" }),          Explain(result, events));
            });

        }


        [Test(Description = "RFC 8461 §4.1, §5: in testing mode an MX host the policy does not name is a policy application failure - delivered, and reported")]
        public async Task In_testing_mode_an_mx_host_the_policy_does_not_name_is_reported_as_a_failure()
        {

            var (result, events) = await SendUnderPolicy("testing", SelfSignedLocalhost(), Mx: "mail.next.example", TrustCertificate: true);

            Assert.Multiple(() => {
                Assert.That(result.Status,                         Is.EqualTo(SendStatus.Success),                          Explain(result, events));
                Assert.That(events.Select(e => e.FailureType),     Is.EqualTo(new[] { "validation-failure" }),              Explain(result, events));
            });

        }


        [Test(Description = "RFC 8461 §5: in testing mode a session the policy is content with is a success - a guard")]
        public async Task In_testing_mode_a_valid_session_is_reported_as_a_success()
        {

            var (result, events) = await SendUnderPolicy("testing", SelfSignedLocalhost(), TrustCertificate: true);

            Assert.Multiple(() => {
                Assert.That(result.Status,                         Is.EqualTo(SendStatus.Success),  Explain(result, events));
                Assert.That(events.Select(e => e.Success),         Is.EqualTo(new[] { true }),      Explain(result, events));
            });

        }


        [Test(Description = "RFC 8461 §5: under enforce an expired certificate fails the policy - the delivery waits, and the report says why: \"certificate-expired\" (RFC 8460 §4.3.1)")]
        public async Task Under_enforce_an_expired_certificate_is_reported_as_expired()
        {

            var (result, events) = await SendUnderPolicy("enforce", SelfSignedLocalhost(Expired: true));

            Assert.Multiple(() => {
                Assert.That(result.Status,                         Is.EqualTo(SendStatus.TempFail),                 Explain(result, events));
                Assert.That(events.Select(e => e.FailureType),     Is.EqualTo(new[] { "certificate-expired" }),     Explain(result, events));
            });

        }


        [Test(Description = "RFC 8461 §5: under enforce an untrusted certificate fails the policy - the delivery waits, and the report has a failure - a guard")]
        public async Task Under_enforce_an_untrusted_certificate_is_a_reported_failure()
        {

            var (result, events) = await SendUnderPolicy("enforce", SelfSignedLocalhost());

            Assert.Multiple(() => {
                Assert.That(result.Status,                         Is.EqualTo(SendStatus.TempFail),                 Explain(result, events));
                Assert.That(events.Select(e => e.FailureType),     Is.EqualTo(new[] { "certificate-not-trusted" }), Explain(result, events));
            });

        }


        [Test(Description = "RFC 7435: without a policy, TLS is opportunistic - an untrusted certificate is taken, and the session is a success of no-policy-found - a guard")]
        public async Task Without_a_policy_an_untrusted_certificate_is_still_a_success()
        {

            var (result, events) = await SendUnderPolicy(null, SelfSignedLocalhost());

            Assert.Multiple(() => {
                Assert.That(result.Status,                         Is.EqualTo(SendStatus.Success),                          Explain(result, events));
                Assert.That(events.Select(e => (e.PolicyType, e.Success)), Is.EqualTo(new[] { (TlsRptPolicyType.NoPolicyFound, true) }), Explain(result, events));
            });

        }

        #endregion

        #region T-4: through a smart host

        [Test(Description = "RFC 8460 §4.4: \"policy-domain\" is \"The Policy Domain against which the MTA-STS or DANE policy is defined\" - through a smart host its own (RFC 8461 §3.4), not the recipient's")]
        public async Task Through_a_smart_host_the_session_is_reported_to_the_smart_hosts_domain()
        {

            var (result, events) = await SendUnderPolicy("enforce", SelfSignedLocalhost());

            Assert.That(events.Select(e => e.PolicyDomain), Is.EqualTo(new[] { "localhost" }), Explain(result, events));

        }

        #endregion

        #region T-2: the policy applied

        [Test(Description = "RFC 8460 §4.4, §4.5: \"policy-string\" - for MTA-STS the policy \"declared by the receiving site\", one string per line")]
        public async Task Under_MTA_STS_the_policy_lines_are_the_policy_string()
        {

            var (result, events) = await SendUnderPolicy("testing", SelfSignedLocalhost(), TrustCertificate: true);

            Assert.That(events.Single().PolicyString,
                        Is.EqualTo(new[] { "version: STSv1", "mode: testing", "mx: localhost", "max_age: 604800" }),
                        Explain(result, events));

        }


        [Test(Description = "RFC 8460 §4.5: for DANE \"a JSON array of strings each representing the RDATA of a single TLSA resource record as a space-separated list of its four TLSA fields\"")]
        public async Task Under_DANE_the_TLSA_records_are_the_policy_string()
        {

            var (_, server) = IssuedBy("whatever.example");
            using var nextHop = new NextHop(Certificate: server);
            using var dns     = new SignedDns();
            var tlsa          = Tlsa(nextHop.Port, TLSA_CertificateUsage.DANE_EE, server);
            dns.Answer($"_{nextHop.Port}._tcp.localhost", DNSResourceRecordTypes.TLSA, true, tlsa);

            var events = new ConcurrentQueue<TlsRptEvent>();
            var result = await SendWithDane(nextHop, dns, events.Enqueue);

            Assert.Multiple(() => {
                Assert.That(result.Status,                          Is.EqualTo(SendStatus.Success), result.ResponseText);
                Assert.That(events.Select(e => e.PolicyType),       Is.EqualTo(new[] { TlsRptPolicyType.Tlsa }));
                Assert.That(events.Single().PolicyString,           Is.EqualTo(new[] { $"3 1 1 {Convert.ToHexString(tlsa.CertificateAssociationData)}" }));
            });

        }

        #endregion

        #region T-8: an MTA-STS policy that could not be had

        [TestCase(HttpStatusCode.InternalServerError, null,                                                  "sts-policy-fetch-error", "HTTP 500",                 TestName = "T-8: a policy host that answers 500 is reported as sts-policy-fetch-error")]
        [TestCase(HttpStatusCode.NotFound,            null,                                                  "sts-policy-fetch-error", "HTTP 404",                 TestName = "T-8: a policy host that answers 404 is reported as sts-policy-fetch-error")]
        [TestCase(HttpStatusCode.OK,                  "version: STSv1\r\nmode: enforce\r\nmx: localhost\r\n", "sts-policy-invalid",     "not a valid STSv1 policy", TestName = "T-8: a policy without max_age is reported as sts-policy-invalid")]
        [Description("RFC 8460 §4.3.2.2: \"sts-policy-fetch-error: This indicates a failure to retrieve an MTA-STS policy\"; \"sts-policy-invalid: This indicates a validation error for the overall MTA-STS Policy\" - the TXT record announces a policy that cannot be had; the mail goes as without a policy")]
        public async Task An_MTA_STS_policy_that_could_not_be_had_is_reported(HttpStatusCode Status, String? Policy, String ResultType, String Reason)
        {

            var (result, events) = await SendUnderPolicy("enforce", SelfSignedLocalhost(), TrustCertificate: true, PolicyStatus: Status, Policy: Policy);

            Assert.Multiple(() => {
                Assert.That(result.Status,                                                                     Is.EqualTo(SendStatus.Success),                                  Explain(result, events));
                Assert.That(events.Select(e => (e.PolicyType, e.Success, e.FailureType, e.FailureReasonCode)), Is.EqualTo(new[] { (TlsRptPolicyType.Sts, false, (String?) ResultType, (String?) Reason) }), Explain(result, events));
                Assert.That(events.Single().PolicyString,                                                      Is.Empty,                                                        "no policy was applied");
            });

        }

        #endregion

        #region T-10: a policy fetch that fails while a cached policy applies

        [TestCase("enforce", true,  TestName = "T-10: a policy fetch that fails while a cached enforce policy applies is reported")]
        [TestCase("testing", true,  TestName = "T-10: a policy fetch that fails while a cached testing policy applies is reported")]
        [TestCase("none",    false, TestName = "T-10: a policy fetch that fails while a cached policy of mode none applies is not reported")]
        [Description("RFC 8461 §6: \"senders that also implement TLSRPT SHOULD treat the following events as reportable failures: ... Policy fetch failures of any kind when a valid policy exists in the policy cache, except if that policy's mode is \"none\"\" - a new id whose policy host answers 500; the cached policy applies")]
        public async Task A_policy_fetch_that_fails_while_a_cached_policy_applies_is_reported(String Mode, Boolean Reported)
        {

            // A next hop for each message: one that has spoken TLS offers no STARTTLS again.
            var nextHop       = new NextHop(Certificate: SelfSignedLocalhost());
            var port          = nextHop.Port;
            using var cts     = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var events        = new ConcurrentQueue<TlsRptEvent>();
            var dns           = new PolicyDns { Domain = "localhost", Txt = [ "v=STSv1; id=20261119;" ] };
            var host          = new PolicyHost { Domain = "localhost", Policy = StsPolicyText(Mode) };

            var client = new SMTPOutboundClient(new SmtpOutboundConfig {
                                                    LocalHostname               = "relay.hermod.test",
                                                    SmartHost                   = "localhost",
                                                    SmartHostPort               = port,
                                                    ConnectTimeoutMs            = 3_000,
                                                    ReadTimeoutMs               = 5_000,
                                                    WriteTimeoutMs              = 3_000,
                                                    MtaStsHttpHandler           = host,
                                                    RemoteCertificateValidator  = (_, _, _, _) => true
                                                },
                                                null, dns, new QuietLogger(), events.Enqueue);

            var first  = await client.SendAsync(PolicyDomain, "sender@client.example", [ "you@next.example" ], "Subject: tlsrpt\r\n\r\nhello\r\n", ct: cts.Token);

            dns.Txt     = [ "v=STSv1; id=20261120;" ];
            host.Status = HttpStatusCode.InternalServerError;
            await Task.Delay(100);
            nextHop.Dispose();
            events.Clear();

            using var secondHop = new NextHop(Certificate: SelfSignedLocalhost(), Port: port);

            var second =await client.SendAsync(PolicyDomain, "sender@client.example", [ "you@next.example" ], "Subject: tlsrpt\r\n\r\nhello\r\n", ct: cts.Token);
            await Task.Delay(100);
            var report = events.ToArray();

            Assert.Multiple(() => {
                Assert.That(first.Status,   Is.EqualTo(SendStatus.Success), Explain(first,  report));
                Assert.That(second.Status,  Is.EqualTo(SendStatus.Success), Explain(second, report));
                Assert.That(report.Select(e => (e.PolicyType, e.Success, e.FailureType, e.FailureReasonCode)),
                            Is.EqualTo(Reported
                                           ? new[] { (TlsRptPolicyType.Sts,           false, (String?) "sts-policy-fetch-error", (String?) "HTTP 500") }
                                           : new[] { (TlsRptPolicyType.NoPolicyFound, true,  (String?) null,                     (String?) null) }),
                            Explain(second, report));
                if (Reported)
                    Assert.That(report.Single().PolicyString, Is.EqualTo(StsPolicyText(Mode).TrimEnd().Split("\r\n")), "the cached policy, which applied");
            });

        }

        #endregion

        #region T-9: the failure-reason-code

        [Test(Description = "T-9 - RFC 8460 §4.3.1: certificate-not-trusted - \"When using this declaration, the reporting MTA SHOULD utilize the \"failure-reason-code\" to provide more information\" - the status of the chain")]
        public async Task Under_enforce_an_untrusted_certificate_has_a_failure_reason_code()
        {

            var (result, events) = await SendUnderPolicy("enforce", SelfSignedLocalhost());

            Assert.Multiple(() => {
                Assert.That(events.Select(e => e.FailureType),      Is.EqualTo(new[] { "certificate-not-trusted" }), Explain(result, events));
                Assert.That(events.Single().FailureReasonCode,      Is.Not.Null.And.Not.Empty,                       Explain(result, events));
            });

        }


        [Test(Description = "T-9 - RFC 8460 §4.4: \"failure-reason-code\": \"A text field to include a TLS-related error code or error message\" - for an expired certificate the status of its chain")]
        public async Task In_testing_mode_an_expired_certificate_has_its_chain_status_as_failure_reason_code()
        {

            var (result, events) = await SendUnderPolicy("testing", SelfSignedLocalhost(Expired: true));

            Assert.Multiple(() => {
                Assert.That(events.Select(e => e.FailureType),      Is.EqualTo(new[] { "certificate-expired" }),     Explain(result, events));
                Assert.That(events.Single().FailureReasonCode,      Does.Contain("NotTimeValid"),                    Explain(result, events));
            });

        }


        [Test(Description = "T-9 - RFC 8460 §4.3.1: validation-failure - the reporting MTA SHOULD utilize the \"failure-reason-code\" - an MX host the testing policy does not name")]
        public async Task In_testing_mode_an_mx_host_the_policy_does_not_name_has_a_failure_reason_code()
        {

            var (result, events) = await SendUnderPolicy("testing", SelfSignedLocalhost(), Mx: "mail.next.example", TrustCertificate: true);

            Assert.Multiple(() => {
                Assert.That(events.Select(e => e.FailureType),      Is.EqualTo(new[] { "validation-failure" }),                  Explain(result, events));
                Assert.That(events.Single().FailureReasonCode,      Is.EqualTo("MX host localhost not named by the policy"),     Explain(result, events));
            });

        }


        [Test(Description = "T-9 - RFC 8460 §4.3.1: validation-failure under DANE - the certificate matches none of the TLSA records, and the failure-reason-code says so")]
        public async Task Under_DANE_a_certificate_no_TLSA_record_matches_has_a_failure_reason_code()
        {

            var (_, server)   = IssuedBy("whatever.example");
            var (_, another)  = IssuedBy("another.example");
            using var nextHop = new NextHop(Certificate: server);
            using var dns     = new SignedDns();
            dns.Answer($"_{nextHop.Port}._tcp.localhost", DNSResourceRecordTypes.TLSA, true, Tlsa(nextHop.Port, TLSA_CertificateUsage.DANE_EE, another));

            var events = new ConcurrentQueue<TlsRptEvent>();
            var result = await SendWithDane(nextHop, dns, events.Enqueue);

            Assert.Multiple(() => {
                Assert.That(result.Status,                                          Is.EqualTo(SendStatus.TempFail),                                                    result.ResponseText);
                Assert.That(events.Select(e => (e.FailureType, e.FailureReasonCode)), Is.EqualTo(new[] { ("validation-failure", "the certificate matches none of the 1 usable TLSA record(s)") }));
            });

        }


        [Test(Description = "RFC 8460 §4.4: the failure-reason-code belongs to a failure - a session that succeeds has none; a guard for T-9")]
        public async Task A_successful_session_has_no_failure_reason_code()
        {

            var (result, events) = await SendUnderPolicy("testing", SelfSignedLocalhost(), TrustCertificate: true);

            Assert.That(events.Select(e => (e.Success, e.FailureReasonCode)), Is.EqualTo(new[] { (true, (String?) null) }), Explain(result, events));

        }

        #endregion

    }

}
