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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    // Author domains that are no host names, and records with a tag twice.
    public partial class DmarcPolicyDiscoveryTests
    {

        [TestCase("x_y")]
        [TestCase("_x")]
        [TestCase("-x")]
        [TestCase("x!y")]
        [TestCase("x#y.z")]
        [TestCase("xy")]
        [Description("RFC 5322 §3.4.1: domain = dot-atom / domain-literal / obs-domain, and atext holds \"_\", \"-\", \"!\" - the author domain is below author.test, whose p=reject is for it (RFC 9989 §4.10.1)")]
        public async Task An_author_domain_of_any_dot_atom_is_under_the_policy_above_it(String Label)
        {

            var result = await Verify(Zone(Author + ": p=reject"), Message(FromDomain: $"{Label}.{Author}"));

            Assert.Multiple(() => {
                Assert.That(result.Dmarc,                     Is.EqualTo(DmarcResult.Fail));
                Assert.That(result.DmarcDetail?.Disposition,  Is.EqualTo(DmarcDisposition.Reject));
            });

        }


        [Test(Description = "RFC 9989 §3.2.13, §4.10.1: a name the DNS cannot hold does not exist in it - np= is for it")]
        public async Task An_author_domain_the_DNS_cannot_name_does_not_exist()
        {

            var result = await Verify(Zone(Author + ": p=none; sp=none; np=reject"), Message(FromDomain: $"{new String('x', 64)}.{Author}"));

            Assert.That(result.DmarcDetail?.Disposition, Is.EqualTo(DmarcDisposition.Reject));

        }


        [TestCase("p=none; p=reject")]
        [TestCase("p=quarantine; p=reject")]
        [TestCase("p=reject; p=reject")]
        [Description("RFC 6376 §3.2: \"Tags with duplicate names MUST NOT occur within a single tag-list\"; RFC 9989 §4.8: \"Syntax errors in the remainder of the record MUST be discarded in favor of default values (if any) or ignored outright\" - a p= that is there twice is none")]
        public async Task A_policy_that_is_there_twice_is_none(String Record)
        {

            var result = await Verify(Zone($"{Author}: {Record}"), Message());

            Assert.That(result.DmarcDetail?.Disposition ?? DmarcDisposition.None, Is.EqualTo(DmarcDisposition.None));

        }


        [Test(Description = "RFC 9989 §4.7: a record with every tag once is the policy")]
        public async Task A_record_with_every_tag_once_is_the_policy()
        {

            var result = await Verify(Zone(Author + ": p=reject; sp=none; adkim=s"), Message());

            Assert.That(result.DmarcDetail?.Disposition, Is.EqualTo(DmarcDisposition.Reject));

        }

    }

}
