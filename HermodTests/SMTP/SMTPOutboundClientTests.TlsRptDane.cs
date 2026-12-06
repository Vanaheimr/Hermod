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
using System.Threading.Tasks;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// What the relay records for TLS-RPT (RFC 8460 §4.3.2.1) of a session under a secure TLSA
    /// RRset none of whose records is usable (RFC 7672 §3.1.3: PKIX-TA(0) and PKIX-EE(1) are not
    /// for SMTP). The finding T-11 of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        [TestCase(TLSA_CertificateUsage.PKIX_TA, TestName = "T-11: a secure TLSA RRset with no usable record is reported as tlsa-invalid: PKIX-TA(0)")]
        [TestCase(TLSA_CertificateUsage.PKIX_EE, TestName = "T-11: a secure TLSA RRset with no usable record is reported as tlsa-invalid: PKIX-EE(1)")]
        [Description("RFC 8460 §4.3.2.1: \"tlsa-invalid: This indicates a validation error in the TLSA record associated with a DANE policy. None of the records in the RRset were found to be valid.\" - the mail goes over TLS, not authenticated (RFC 7672 §2.2); the session is a failure under policy-type tlsa, its policy-string the RRset")]
        public async Task A_secure_TLSA_RRset_with_no_usable_record_is_reported_as_tlsa_invalid(TLSA_CertificateUsage Usage)
        {

            var (_, server)   = IssuedBy("whatever.example");
            using var nextHop = new NextHop(Certificate: server);
            using var dns     = new SignedDns();
            var tlsa          = Tlsa(nextHop.Port, Usage, server);
            dns.Answer($"_{nextHop.Port}._tcp.localhost", DNSResourceRecordTypes.TLSA, true, tlsa);

            var events = new ConcurrentQueue<TlsRptEvent>();
            var result = await SendWithDane(nextHop, dns, events.Enqueue);
            var all    = String.Join(", ", events);

            Assert.Multiple(() => {
                Assert.That(result.Status,                                                                     Is.EqualTo(SendStatus.Success),  result.ResponseText);
                Assert.That(nextHop.TlsUsed,                                                                   Is.True);
                Assert.That(events.Select(e => (e.PolicyType, e.Success, e.FailureType, e.FailureReasonCode)), Is.EqualTo(new[] { (TlsRptPolicyType.Tlsa, false, (String?) "tlsa-invalid", (String?) "none of the 1 TLSA record(s) is usable for SMTP") }), all);
                Assert.That(events.Single().PolicyString,                                                      Is.EqualTo(new[] { $"{(Byte) Usage} 1 1 {Convert.ToHexString(tlsa.CertificateAssociationData)}" }), all);
            });

        }


        [Test(Description = "T-11 - RFC 8460 §4.3.1 (a guard): under a secure TLSA RRset with no usable record, what failed in the session itself comes first - a next hop that offers no STARTTLS is starttls-not-supported, under policy-type tlsa")]
        public async Task Under_unusable_TLSA_records_a_failed_session_is_reported_for_what_failed()
        {

            var (_, server)   = IssuedBy("whatever.example");
            using var nextHop = new NextHop();
            using var dns     = new SignedDns();
            dns.Answer($"_{nextHop.Port}._tcp.localhost", DNSResourceRecordTypes.TLSA, true, Tlsa(nextHop.Port, TLSA_CertificateUsage.PKIX_EE, server));

            var events = new ConcurrentQueue<TlsRptEvent>();
            var result = await SendWithDane(nextHop, dns, events.Enqueue);

            Assert.Multiple(() => {
                Assert.That(result.Status,                                                 Is.EqualTo(SendStatus.TempFail),  result.ResponseText);
                Assert.That(events.Select(e => (e.PolicyType, e.Success, e.FailureType)),  Is.EqualTo(new[] { (TlsRptPolicyType.Tlsa, false, (String?) "starttls-not-supported") }), String.Join(", ", events));
            });

        }


        [Test(Description = "T-11 - RFC 8460 §4.3 (a guard): a usable DANE-EE(3) record that holds is a success under policy-type tlsa")]
        public async Task A_usable_TLSA_record_that_holds_is_a_success_under_tlsa()
        {

            var (_, server)   = IssuedBy("whatever.example");
            using var nextHop = new NextHop(Certificate: server);
            using var dns     = new SignedDns();
            dns.Answer($"_{nextHop.Port}._tcp.localhost", DNSResourceRecordTypes.TLSA, true, Tlsa(nextHop.Port, TLSA_CertificateUsage.DANE_EE, server));

            var events = new ConcurrentQueue<TlsRptEvent>();
            var result = await SendWithDane(nextHop, dns, events.Enqueue);

            Assert.Multiple(() => {
                Assert.That(result.Status,                                                 Is.EqualTo(SendStatus.Success),  result.ResponseText);
                Assert.That(events.Select(e => (e.PolicyType, e.Success, e.FailureType)),  Is.EqualTo(new[] { (TlsRptPolicyType.Tlsa, true, (String?) null) }), String.Join(", ", events));
            });

        }

    }

}
