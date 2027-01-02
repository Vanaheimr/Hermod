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
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The names DANE (RFC 7672) authenticates a next hop by: the TLSA base domain of a smart host
    /// that is a CNAME (§2.2.2), the name sent in SNI (§8.1), and the reference identifiers of a
    /// DANE-TA(2) name check after an MX lookup that was not secure (§3.2.2). The findings N-6 and
    /// N-7 of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        private const String DaneAlias    = "relay.localhost";
        private const String DaneExpanded = "smtp.localhost";

        /// <summary>
        /// A message to <paramref name="Domain"/>, through its MX host mx.localhost of the signed zone,
        /// on the next hop's port: its MX record signed when the domain is in the zone, unsigned when not
        /// - or the records of <paramref name="MxAnswer"/> as they are. <paramref name="Header"/> goes
        /// before the subject.
        /// </summary>
        private static async Task<SendResult> SendToMxWithDane(NextHop NextHop, SignedDns Dns, String Domain, IDNSResourceRecord[]? MxAnswer = null, String Header = "")
        {

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));

            var mx = new MX(DomainName.Parse(Domain), DNSQueryClasses.IN, TimeSpan.FromHours(1), 10, DomainName.Parse("mx.localhost"));
            if (MxAnswer is not null)
                Dns.Answer(Domain, DNSResourceRecordTypes.MX, false, MxAnswer);
            else
                Dns.Answer(Domain, DNSResourceRecordTypes.MX, Domain.EndsWith(".localhost", StringComparison.Ordinal), mx);

            var client = new SMTPOutboundClient(new SmtpOutboundConfig {
                                                    LocalHostname       = "relay.hermod.test",
                                                    MxPort              = NextHop.Port,
                                                    ConnectTimeoutMs    = 3_000,
                                                    ReadTimeoutMs       = 30_000,
                                                    WriteTimeoutMs      = 3_000,
                                                    EnableDane          = true,
                                                    DnssecTrustAnchors  = [ Dns.TrustAnchor ]
                                                },
                                                null,
                                                Dns,
                                                new QuietLogger());

            var result = await client.SendAsync(Domain, "sender@client.example", [ $"you@{Domain}" ], Header + "Subject: dane\r\n\r\nhello\r\n", ct: cts.Token);

            await Task.Delay(100);
            return result;

        }


        #region N-7: the TLSA base domain of a smart host that is a CNAME (§2.2.2, §8.1)

        [Test(Description = "RFC 7672 §2.2.2: \"Secure CNAME ... Two candidate TLSA base domains are tried: the fully CNAME-expanded initial name and, failing that, the initial name itself\" - a DANE-EE record of another certificate at the expanded name of the smart host refuses it, though its own name proves it has none")]
        public async Task N7_A_TLSA_record_at_the_expanded_name_of_a_smart_host_that_is_a_CNAME_is_not_passed_over()
        {

            var (_, server)   = IssuedBy(DaneExpanded);
            var (_, another)  = IssuedBy("another.example");
            using var nextHop = new NextHop(Certificate: server);
            using var dns     = new SignedDns();
            dns.Alias (DaneAlias, DaneExpanded);
            dns.Answer($"_{nextHop.Port}._tcp.{DaneExpanded}", DNSResourceRecordTypes.TLSA, true, Tlsa(nextHop.Port, TLSA_CertificateUsage.DANE_EE, another, DaneExpanded));
            dns.NoSuchName($"_{nextHop.Port}._tcp.{DaneAlias}", DNSResourceRecordTypes.TLSA);

            var result = await SendWithDane(nextHop, dns, SmartHost: DaneAlias);

            Assert.Multiple(() => {
                Assert.That(result.Status,       Is.EqualTo(SendStatus.TempFail), result.ResponseText);
                Assert.That(Delivered(nextHop),  Is.False);
            });

        }


        [TestCase(TLSA_CertificateUsage.DANE_EE, TestName = "N-7: a DANE-EE record at the expanded name of a smart host that is a CNAME authenticates it")]
        [TestCase(TLSA_CertificateUsage.DANE_TA, TestName = "N-7: a DANE-TA record at the expanded name of a smart host that is a CNAME authenticates a certificate for the expanded name")]
        [Description("RFC 7672 §2.2.2: \"if it is possible to securely obtain the full, CNAME-expanded, DNSSEC-validated address records for the input domain, then that name is the preferred TLSA base domain\"; §3.2.2: \"the SMTP client MUST employ the TLSA base domain as the primary reference identifier\" - the unexpanded name need not be asked")]
        public async Task N7_A_smart_host_that_is_a_CNAME_is_authenticated_by_the_TLSA_records_of_its_expanded_name(TLSA_CertificateUsage Usage)
        {

            var (anchor, server) = IssuedBy(Usage == TLSA_CertificateUsage.DANE_TA ? DaneExpanded : "whatever.example");
            using var nextHop    = Usage == TLSA_CertificateUsage.DANE_TA
                                       ? new NextHop(Certificate: server, Chain: [ anchor ])
                                       : new NextHop(Certificate: server);
            using var dns        = new SignedDns();
            dns.Alias (DaneAlias, DaneExpanded);
            dns.Answer($"_{nextHop.Port}._tcp.{DaneExpanded}", DNSResourceRecordTypes.TLSA, true,
                       Tlsa(nextHop.Port, Usage, Usage == TLSA_CertificateUsage.DANE_TA ? anchor : server, DaneExpanded));

            var result = await SendWithDane(nextHop, dns, SmartHost: DaneAlias);

            Assert.Multiple(() => {
                Assert.That(result.Status,    Is.EqualTo(SendStatus.Success), result.ResponseText);
                Assert.That(nextHop.TlsUsed,  Is.True);
            });

        }


        [Test(Description = "RFC 7672 §3.2.2: \"If MX records were not used (e.g., if none exist) and the TLSA base domain is the CNAME-expanded original next-hop domain, then the original next-hop domain MUST be included as a second reference identifier\" - a certificate for the smart host's own name is accepted by the DANE-TA record of its expanded name")]
        public async Task N7_DANE_TA_at_the_expanded_name_accepts_a_certificate_for_the_smart_hosts_own_name()
        {

            var (anchor, server) = IssuedBy(DaneAlias);
            using var nextHop    = new NextHop(Certificate: server, Chain: [ anchor ]);
            using var dns        = new SignedDns();
            dns.Alias (DaneAlias, DaneExpanded);
            dns.Answer($"_{nextHop.Port}._tcp.{DaneExpanded}", DNSResourceRecordTypes.TLSA, true, Tlsa(nextHop.Port, TLSA_CertificateUsage.DANE_TA, anchor, DaneExpanded));

            var result = await SendWithDane(nextHop, dns, SmartHost: DaneAlias);

            Assert.That(result.Status, Is.EqualTo(SendStatus.Success), result.ResponseText);

        }


        [Test(Description = "RFC 7672 §2.2.2: \"errors, \"bogus\" results, or \"indeterminate\" results for any query in the process MUST result in delaying or abandoning delivery\" - a failed TLSA lookup at the expanded name is not failed over to the smart host's own name")]
        public async Task N7_A_failed_TLSA_lookup_at_the_expanded_name_defers_delivery()
        {

            var (_, server)   = IssuedBy(DaneExpanded);
            using var nextHop = new NextHop(Certificate: server);
            using var dns     = new SignedDns();
            dns.Alias (DaneAlias, DaneExpanded);
            dns.Fail  ($"_{nextHop.Port}._tcp.{DaneExpanded}", DNSResourceRecordTypes.TLSA);
            dns.Answer($"_{nextHop.Port}._tcp.{DaneAlias}",    DNSResourceRecordTypes.TLSA, true, Tlsa(nextHop.Port, TLSA_CertificateUsage.DANE_EE, server, DaneAlias));

            var result = await SendWithDane(nextHop, dns, SmartHost: DaneAlias);

            Assert.Multiple(() => {
                Assert.That(result.Status,       Is.EqualTo(SendStatus.TempFail), result.ResponseText);
                Assert.That(Delivered(nextHop),  Is.False);
            });

        }


        [Test(Description = "RFC 7672 §2.2.2: \"and, failing that, the initial name itself\" - with no TLSA records at the expanded name, those of the smart host's own name apply (a guard for N-7)")]
        public async Task N7_Without_TLSA_records_at_the_expanded_name_those_of_the_smart_hosts_own_name_apply()
        {

            var (_, server)   = IssuedBy(DaneExpanded);
            var (_, another)  = IssuedBy("another.example");
            using var nextHop = new NextHop(Certificate: server);
            using var dns     = new SignedDns();
            dns.Alias (DaneAlias, DaneExpanded);
            dns.Answer($"_{nextHop.Port}._tcp.{DaneAlias}", DNSResourceRecordTypes.TLSA, true, Tlsa(nextHop.Port, TLSA_CertificateUsage.DANE_EE, another, DaneAlias));
            dns.NoSuchName($"_{nextHop.Port}._tcp.{DaneExpanded}", DNSResourceRecordTypes.TLSA);

            var result = await SendWithDane(nextHop, dns, SmartHost: DaneAlias);

            Assert.Multiple(() => {
                Assert.That(result.Status,       Is.EqualTo(SendStatus.TempFail), result.ResponseText);
                Assert.That(Delivered(nextHop),  Is.False);
            });

        }


        [Test(Description = "RFC 7672 §8.1: \"the SMTP client MUST send the TLS SNI extension containing the TLSA base domain\" - for a smart host that is a secure CNAME with TLSA records at its expanded name, the expanded name")]
        public async Task N7_The_SNI_of_a_smart_host_that_is_a_CNAME_is_its_TLSA_base_domain()
        {

            var (_, server)   = IssuedBy("whatever.example");
            using var nextHop = new NextHop(Certificate: server);
            using var dns     = new SignedDns();
            dns.Alias (DaneAlias, DaneExpanded);
            dns.Answer($"_{nextHop.Port}._tcp.{DaneExpanded}", DNSResourceRecordTypes.TLSA, true, Tlsa(nextHop.Port, TLSA_CertificateUsage.DANE_EE, server, DaneExpanded));

            var result = await SendWithDane(nextHop, dns, SmartHost: DaneAlias);

            Assert.That(nextHop.ServerNames, Is.EqualTo(new[] { DaneExpanded }), $"{result.Status} {result.ResponseText}");

        }


        [Test(Description = "RFC 7672 §8.1: the SNI is the TLSA base domain - for a smart host that is no alias, its name (a guard for N-7)")]
        public async Task N7_The_SNI_of_a_smart_host_is_its_name()
        {

            var (_, server)   = IssuedBy("whatever.example");
            using var nextHop = new NextHop(Certificate: server);
            using var dns     = new SignedDns();
            dns.Answer($"_{nextHop.Port}._tcp.localhost", DNSResourceRecordTypes.TLSA, true, Tlsa(nextHop.Port, TLSA_CertificateUsage.DANE_EE, server));

            var result = await SendWithDane(nextHop, dns);

            Assert.Multiple(() => {
                Assert.That(result.Status,        Is.EqualTo(SendStatus.Success),    result.ResponseText);
                Assert.That(nextHop.ServerNames,  Is.EqualTo(new[] { "localhost" }));
            });

        }

        #endregion

        #region N-6: the reference identifiers after an MX lookup that was not secure (§3.2.2)

        [Test(Description = "RFC 7672 §3.2.2: \"When the client MTA is employing DANE TLS security despite \"insecure\" MX redirection, the MX hostname is the only reference identifier\" - an unsigned MX record of next.example, and a certificate of the DANE-TA authority for next.example, not for the MX host")]
        public async Task N6_After_an_insecure_MX_lookup_the_next_hop_domain_is_no_reference_identifier()
        {

            var (anchor, server) = IssuedBy("next.example");
            using var nextHop    = new NextHop(Certificate: server, Chain: [ anchor ]);
            using var dns        = new SignedDns();
            dns.Answer("mx.localhost", DNSResourceRecordTypes.A, true, new A(DomainName.Parse("mx.localhost"), DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Parse("127.0.0.1")));
            dns.Answer($"_{nextHop.Port}._tcp.mx.localhost", DNSResourceRecordTypes.TLSA, true, Tlsa(nextHop.Port, TLSA_CertificateUsage.DANE_TA, anchor, "mx.localhost"));

            var result = await SendToMxWithDane(nextHop, dns, "next.example");

            Assert.Multiple(() => {
                Assert.That(result.Status,       Is.EqualTo(SendStatus.TempFail), result.ResponseText);
                Assert.That(Delivered(nextHop),  Is.False);
            });

        }


        [TestCase("next.example",   "mx.localhost",   TestName = "N-6: after an insecure MX lookup a certificate for the MX host is accepted")]
        [TestCase("next.localhost", "next.localhost", TestName = "N-6: after a secure MX lookup a certificate for the next-hop domain is accepted")]
        [TestCase("next.localhost", "mx.localhost",   TestName = "N-6: after a secure MX lookup a certificate for the MX host is accepted")]
        [Description("RFC 7672 §3.2.2: \"If the TLSA base domain was obtained indirectly via a \"secure\" MX lookup ... then the original next-hop domain used in the MX lookup MUST be included as a second reference identifier\" (guards for N-6)")]
        public async Task N6_The_reference_identifiers_of_an_MX_host(String Domain, String CertificateFor)
        {

            var (anchor, server) = IssuedBy(CertificateFor);
            using var nextHop    = new NextHop(Certificate: server, Chain: [ anchor ]);
            using var dns        = new SignedDns();
            dns.Answer("mx.localhost", DNSResourceRecordTypes.A, true, new A(DomainName.Parse("mx.localhost"), DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Parse("127.0.0.1")));
            dns.Answer($"_{nextHop.Port}._tcp.mx.localhost", DNSResourceRecordTypes.TLSA, true, Tlsa(nextHop.Port, TLSA_CertificateUsage.DANE_TA, anchor, "mx.localhost"));

            var result = await SendToMxWithDane(nextHop, dns, Domain);

            Assert.Multiple(() => {
                Assert.That(result.Status,    Is.EqualTo(SendStatus.Success), result.ResponseText);
                Assert.That(nextHop.TlsUsed,  Is.True);
            });

        }

        #endregion


        /// <summary>
        /// The address lookup of a name: its CNAME, signed or not, to a host of a zone that is not signed -
        /// an "Insecure CNAME" (RFC 7672 §2.2.2).
        /// </summary>
        private static void AliasOfUnsigned(SignedDns Dns, String Alias, String Target, Boolean Signed)
        {

            var cname   = new CNAME(DomainName.Parse(Alias),  DNSQueryClasses.IN, TimeSpan.FromHours(1), DomainName.Parse(Target));
            var address = new A    (DomainName.Parse(Target), DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Parse("127.0.0.1"));

            Dns.Answer(Target, DNSResourceRecordTypes.A,     false,  address);
            Dns.Answer(Alias,  DNSResourceRecordTypes.CNAME, Signed, cname);
            Dns.Answer(Alias,  DNSResourceRecordTypes.A,     false,  Signed
                                                                         ? [ cname, DNSSECZoneSigner.SignRRSet([ cname ], Dns.Key, DateTime.UtcNow.AddHours(-1), DateTime.UtcNow.AddDays(1)), address ]
                                                                         : [ cname, address ]);

        }


        [TestCase(DaneAlias,               "another.example",     false, TestName = "N-15: a TLSA record of another certificate at an alias of an unsigned host refuses it")]
        [TestCase(DaneAlias,               "smtp.provider.test",  true,  TestName = "N-15: a TLSA record of its certificate at an alias of an unsigned host admits it")]
        [TestCase("relay.provider.test",   "another.example",     true,  TestName = "N-15: an alias that is in no signed zone has no DANE")]
        [Description("N-15 - RFC 7672 §2.2.2: \"If the initial CNAME response is also \"insecure\", DANE TLS does not apply. Otherwise, this case is treated just like the non-CNAME case above, where a search is performed for a TLSA record with the original input domain as the candidate TLSA base domain\"")]
        public async Task N15_The_TLSA_record_at_an_alias_of_an_unsigned_host(String SmartHost, String CertificateOf, Boolean Expected)
        {

            var (_, server)   = IssuedBy("smtp.provider.test");
            var (_, another)  = IssuedBy("another.example");
            using var nextHop = new NextHop(Certificate: server);
            using var dns     = new SignedDns();

            AliasOfUnsigned(dns, SmartHost, "smtp.provider.test", Signed: SmartHost == DaneAlias);
            dns.Answer($"_{nextHop.Port}._tcp.{SmartHost}", DNSResourceRecordTypes.TLSA, SmartHost == DaneAlias,
                       Tlsa(nextHop.Port, TLSA_CertificateUsage.DANE_EE, CertificateOf == "smtp.provider.test" ? server : another, SmartHost));

            var result = await SendWithDane(nextHop, dns, SmartHost: SmartHost);

            Assert.Multiple(() => {
                Assert.That(result.Status,       Is.EqualTo(Expected ? SendStatus.Success : SendStatus.TempFail), result.ResponseText);
                Assert.That(Delivered(nextHop),  Is.EqualTo(Expected));
            });

        }


        [Test(Description = "N-15 - RFC 7672 §2.1.1, §2.1.2: a lookup that failed says nothing of a name; the message waits")]
        public async Task N15_A_CNAME_lookup_that_fails_defers_delivery()
        {

            var (_, server)   = IssuedBy("smtp.provider.test");
            using var nextHop = new NextHop(Certificate: server);
            using var dns     = new SignedDns();

            AliasOfUnsigned(dns, DaneAlias, "smtp.provider.test", Signed: true);
            dns.Fail(DaneAlias, DNSResourceRecordTypes.CNAME);

            var result = await SendWithDane(nextHop, dns, SmartHost: DaneAlias);

            Assert.Multiple(() => {
                Assert.That(result.Status,       Is.EqualTo(SendStatus.TempFail), result.ResponseText);
                Assert.That(Delivered(nextHop),  Is.False);
            });

        }

    }

}
