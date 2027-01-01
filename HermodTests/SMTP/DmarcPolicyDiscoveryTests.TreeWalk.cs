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

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The DNS Tree Walk of RFC 9989 §4.10: whose record is the policy of a message, when two
    /// domains are aligned, and the tags np= and t=. The findings V-45 to V-48 of
    /// SMTPConformanceTests.
    /// </summary>
    public partial class DmarcPolicyDiscoveryTests
    {

        /// <summary>
        /// The DNS of the given records, each "name: text" of a _dmarc name.
        /// </summary>
        private static ZoneDNS Zone(params String[] Records)
        {

            var dns = new ZoneDNS();

            foreach (var record in Records)
                dns.Txt("_dmarc." + record[..record.IndexOf(':')], "v=DMARC1; " + record[(record.IndexOf(':') + 1)..].Trim());

            return dns;

        }


        #region Whose record

        [TestCase("a.b.shop.example",  "a.b.shop.example",  new[] { "a.b.shop.example: p=reject", "shop.example: p=none" },                 Description = "the author's own")]
        [TestCase("a.b.shop.example",  "b.shop.example",    new[] { "b.shop.example: p=reject; psd=n", "shop.example: p=none" },            Description = "psd=n ends the walk")]
        [TestCase("a.b.shop.example",  "shop.example",      new[] { "b.shop.example: p=none", "shop.example: p=reject" },                   Description = "the record with the fewest labels is the organization's")]
        [TestCase("shop.registry",     "registry",          new[] { "registry: p=reject; psd=y" },                                          Description = "the record of a public suffix, for a name without one")]
        [TestCase("a.shop.registry",   "shop.registry",     new[] { "shop.registry: p=reject", "registry: p=none; psd=y" },                 Description = "one label below a public suffix")]
        [Description("RFC 9989 §4.10.1: \"If no valid DMARC Policy Record is found by the first query, then perform a DNS Tree Walk to find the Author Domain's Organizational Domain or its Public Suffix Domain\"")]
        public async Task The_policy_is_the_one_the_walk_finds(String FromDomain, String PolicyDomain, String[] Records)
        {

            var result = await Verify(Zone(Records), Message(FromDomain: FromDomain));

            Assert.Multiple(() => {
                Assert.That(result.DmarcDetail?.PolicyDomain,  Is.EqualTo(PolicyDomain));
                Assert.That(result.DmarcDetail?.Disposition,   Is.EqualTo(DmarcDisposition.Reject));
            });

        }


        [Test(Description = "RFC 9989 §4.10: two records of one name \"are all discarded\" - and the walk goes on")]
        public async Task Two_records_on_the_way_are_passed_over()
        {

            var result = await Verify(Zone("b.shop.example: p=none", "b.shop.example: p=quarantine", "shop.example: p=reject"), Message(FromDomain: "a.b.shop.example"));

            Assert.That(result.DmarcDetail?.PolicyDomain, Is.EqualTo("shop.example"));

        }


        [Test(Description = "RFC 9989 §5.3.6: a DNS query of the walk that does not complete - \"the Domain Owner Assessment Policy cannot be applied to the message\"")]
        public async Task A_DNS_error_on_the_way_applies_no_policy()
        {

            var dns    = Zone("shop.example: p=reject").Error("_dmarc.b.shop.example", DNSResourceRecordTypes.TXT);
            var result = await Verify(dns, Message(FromDomain: "a.b.shop.example"));

            Assert.That(result.Dmarc, Is.EqualTo(DmarcResult.TempError));

        }

        #endregion

        #region Alignment

        [TestCase("one.registry",        "two.registry",        false, new[] { "registry: p=none; psd=y" },                                    Description = "two customers of a registry")]
        [TestCase("one.registry",        "mail.one.registry",   true,  new[] { "one.registry: p=none", "registry: p=none; psd=y" },            Description = "one customer of it")]
        [TestCase("shop.example",        "mail.shop.example",   true,  new[] { "shop.example: p=none" },                                       Description = "a name and its subdomain")]
        [TestCase("a.shop.example",      "b.shop.example",      true,  new[] { "shop.example: p=none" },                                       Description = "two subdomains")]
        [TestCase("a.shop.example",      "b.shop.example",      false, new[] { "a.shop.example: p=none; psd=n", "shop.example: p=none" },      Description = "a department of its own, by psd=n")]
        [TestCase("shop.example",        "other.example",       false, new[] { "shop.example: p=none", "other.example: p=none" },              Description = "strangers")]
        [Description("RFC 9989 §4.10.2: two domains are in relaxed alignment when they have \"the same Organizational Domain\", and the walk finds it")]
        public async Task Names_are_aligned_by_the_Organizational_Domains_the_walk_finds(String Author, String Sender, Boolean Aligned, String[] Records)
        {

            var dns    = Zone(Records).Txt(Sender, "v=spf1 ip4:192.0.2.25 -all");
            var result = await Verify(dns, Message(FromDomain: Author), MailFrom: "news@" + Sender);

            Assert.Multiple(() => {
                Assert.That(result.Spf,    Is.EqualTo(SPFResult.Pass));
                Assert.That(result.Dmarc,  Is.EqualTo(Aligned ? DmarcResult.Pass : DmarcResult.Fail));
            });

        }

        #endregion

        #region np=, t=

        [TestCase("p=none; sp=none; np=reject",        true,  DmarcDisposition.Reject,      Description = "np=, of a name that does not exist")]
        [TestCase("p=none; sp=quarantine; np=reject",  false, DmarcDisposition.Quarantine,  Description = "sp=, of one that does")]
        [TestCase("p=none; sp=quarantine",             true,  DmarcDisposition.Quarantine,  Description = "sp=, without np=")]
        [TestCase("p=reject",                          true,  DmarcDisposition.Reject,      Description = "p=, without both")]
        [Description("RFC 9989 §4.10.1: the policy is taken \"from the \"sp\" tag (if any) if the Author Domain exists or the \"np\" tag (if any) if the Author Domain does not exist\"; §3.2.13: NXDOMAIN")]
        public async Task Np_is_the_policy_of_a_subdomain_that_does_not_exist(String Record, Boolean Missing, DmarcDisposition Disposition)
        {

            var dns = Zone($"{Author}: {Record}");

            if (Missing)
                dns.Error("made-up." + Author, DNSResourceRecordTypes.A, DNSResponseCodes.NameError);

            var result = await Verify(dns, Message(FromDomain: "made-up." + Author));

            Assert.That(result.DmarcDetail?.Disposition, Is.EqualTo(Disposition));

        }


        [TestCase("p=reject; t=y",       DmarcDisposition.Quarantine)]
        [TestCase("p=quarantine; t=y",   DmarcDisposition.None)]
        [TestCase("p=none; t=y",         DmarcDisposition.None)]
        [TestCase("p=reject; t=n",       DmarcDisposition.Reject)]
        [TestCase("p=reject; t=maybe",   DmarcDisposition.Reject)]
        [Description("RFC 9989 §4.7: under t=y \"a policy of \"quarantine\" will be applied to failing messages\" for reject, and \"none\" for quarantine")]
        public async Task T_y_asks_for_the_policy_one_level_below(String Record, DmarcDisposition Disposition)
        {

            var result = await Verify(Zone($"{Author}: {Record}"), Message());

            Assert.That(result.DmarcDetail?.Disposition, Is.EqualTo(Disposition));

        }

        #endregion

    }

}
