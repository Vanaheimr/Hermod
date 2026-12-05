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

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The domains check_host() looks up a record for (RFC 7208 §4.3): "If the &lt;domain&gt; is
    /// malformed (e.g., label longer than 63 characters, zero-length label not at the end, etc.)
    /// or is not a multi-label domain name, or if the DNS lookup returns "Name Error" (RCODE 3,
    /// also known as "NXDOMAIN" [RFC2308]), check_host() immediately returns the result "none"."
    /// The finding V-39 of SMTPConformanceTests.
    /// </summary>
    public partial class SpfEvaluationTests
    {

        #region A single label (V-39)

        [TestCase("localhost")]
        [TestCase("workstation")]
        [TestCase("workstation.")]
        public async Task A_domain_of_a_single_label_is_none_without_a_lookup(String Domain)
        {

            // The record a resolver may find for a bare name through its search list: the
            // record of a name in the receiver's own domain, not the sender's.
            var dns = new ZoneDNS().Txt(Domain.TrimEnd('.'), "v=spf1 -all");

            await Assert.MultipleAsync(async () => {
                Assert.That(await CheckHost(dns, Domain), Is.EqualTo(SPFResult.None));
                Assert.That(dns.Queried,                  Is.Empty, "looked up");
            });

        }

        [Test(Description = "RFC 7208 §5.2: an include: whose check_host() is \"none\" is a \"permerror\"; §6.1: \"if no SPF record is found, or if the <target-name> is malformed, the result is a \"permerror\" rather than \"none\"\"")]
        public async Task A_target_of_a_single_label_by_a_macro_is_a_permerror()
        {

            // %{l} of postmaster@x.example: "postmaster". The syntax check cannot know the
            // name a macro expands to; check_host() of it can.
            var include  = new ZoneDNS().Txt("x.example",  "v=spf1 include:%{l} -all").
                                         Txt("postmaster", "v=spf1 +all");
            var redirect = new ZoneDNS().Txt("x.example",  "v=spf1 redirect=%{l}").
                                         Txt("postmaster", "v=spf1 +all");

            await Assert.MultipleAsync(async () => {
                Assert.That(await CheckHost(include,  "x.example"), Is.EqualTo(SPFResult.PermError), "include:");
                Assert.That(await CheckHost(redirect, "x.example"), Is.EqualTo(SPFResult.PermError), "redirect=");
                Assert.That(include. Queried,                       Does.Not.Contain("postmaster"));
                Assert.That(redirect.Queried,                       Does.Not.Contain("postmaster"));
            });

        }

        [Test]
        public async Task A_domain_of_two_labels_is_looked_up()
        {

            var dns = new ZoneDNS().Txt("x.example", "v=spf1 -all");

            Assert.That(await CheckHost(dns, "x.example"), Is.EqualTo(SPFResult.Fail));
            Assert.That(dns.Queried,                       Does.Contain("x.example"));

        }

        #endregion

    }

}
