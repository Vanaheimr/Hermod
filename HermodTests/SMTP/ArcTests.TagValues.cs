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

using System.Text;
using System.Text.RegularExpressions;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// More of ARC as DKIM: d= and s= in U-labels (RFC 8617 §4.1.4, RFC 8616 §3), and the values
    /// of the tags t=, x=, l= and q= (RFC 6376 §3.5, §6.1.1). The findings A-10 and A-11 of
    /// SMTPConformanceTests.
    /// </summary>
    public partial class ArcTests
    {

        #region A-10: d= and s= in U-labels

        /// <summary>
        /// One ARC set sealed under d= and s= as given, validated as the server validates a
        /// message that arrived - its octets, the key looked up in DNS at the name given.
        /// </summary>
        private async Task<(ArcResult Result, String Queried)> ValidateOctets(String Domain, String Selector, String RecordName)
        {

            var dns    = new KeyDNS("v=DKIM1; k=rsa; p=" + spki, RecordName);
            var sealed_ = HandSeal(Message(), 1, "none", Domain: Domain, Selector: Selector);

            var result = await new DNSVerifier(dns, new QuietLogger()).
                                   VerifyArcAsync(EMailMessage.Parse(Encoding.UTF8.GetBytes(sealed_)));

            return (result, String.Join(", ", dns.Queried));

        }

        [TestCase("forwarder.bücher.example", "arc",        "arc._domainkey.forwarder.xn--bcher-kva.example",   TestName = "An ARC set sealed under d= in U-labels is checked with the key at its A-labels")]
        [TestCase("forwarder.example",        "schlüssel",  "xn--schlssel-95a._domainkey.forwarder.example",    TestName = "An ARC set sealed under s= in U-labels is checked with the key at its A-labels")]
        [TestCase("forwarder.xn--bcher-kva.example", "arc", "arc._domainkey.forwarder.xn--bcher-kva.example",   TestName = "An ARC set sealed under d= in A-labels is checked with the key at them")]
        public async Task A_key_named_in_U_labels_is_looked_up_at_its_A_labels(String Domain, String Selector, String RecordName)
        {

            var (result, queried) = await ValidateOctets(Domain, Selector, RecordName);

            Assert.That(result, Is.EqualTo(ArcResult.Pass), queried);

        }

        #endregion

        #region A-11: the values of the tags of the AMS and the AS

        private static String WithTimestamp(String Tags, String Value)
            => Regex.Replace(Tags, @"(^|;\s*)t=\d+", "${1}t=" + Value);

        // The canonicalized body of Message(): "Hello through a list." and CRLF, 23 octets;
        // the timestamp of HandSeal: 1763546400.
        [TestCase("t=yesterday",            TestName = "An AMS with t=yesterday fails")]
        [TestCase("t=-5",                   TestName = "An AMS with t=-5 fails")]
        [TestCase("x=tomorrow",             TestName = "An AMS with x=tomorrow fails")]
        [TestCase("x=1763546400",           TestName = "An AMS with x= the same as t= fails")]
        [TestCase("x=1763542800",           TestName = "An AMS with x= before t= fails")]
        [TestCase("l=abc",                  TestName = "An AMS with l=abc fails")]
        [TestCase("l=1000",                 TestName = "An AMS with l= longer than the body fails")]
        [TestCase("l=5",                    TestName = "An AMS with l= shorter than the body fails")]
        [TestCase("q=",                     TestName = "An AMS with q= without a value fails")]
        [TestCase("q=dns",                  TestName = "An AMS with q=dns, without txt, fails")]
        [TestCase("q=foo/bar",              TestName = "An AMS with q=foo/bar fails")]
        public async Task An_AMS_with_a_tag_of_an_unexpected_value_fails(String Tag)
        {

            var sealed_ = HandSeal(Message(), 1, "none",
                                   AmsTags: Tag.StartsWith("t=") ? tags => WithTimestamp(tags, Tag[2..]) : tags => tags + "; " + Tag);

            Assert.That(await Validate(sealed_), Is.EqualTo(ArcResult.Fail), sealed_);

        }

        [TestCase("x=1763632800",           TestName = "An AMS with x= a day after t= passes")]
        [TestCase("l=23",                   TestName = "An AMS with l= the length of the body passes")]
        [TestCase("q=dns/txt",              TestName = "An AMS with q=dns/txt passes")]
        [TestCase("q=foo/bar:dns/txt",      TestName = "An AMS with q=foo/bar:dns/txt passes")]
        public async Task An_AMS_with_a_tag_as_RFC_6376_has_it_passes(String Tag)
        {

            var sealed_ = HandSeal(Message(), 1, "none", AmsTags: tags => tags + "; " + Tag);

            Assert.That(await Validate(sealed_), Is.EqualTo(ArcResult.Pass), sealed_);

        }

        [TestCase("yesterday",              TestName = "An AS with t=yesterday fails")]
        [TestCase("",                       TestName = "An AS with t= without a value fails")]
        public async Task An_AS_with_a_t_of_an_unexpected_value_fails(String Value)
        {

            var sealed_ = HandSeal(Message(), 1, "none", SealTags: tags => WithTimestamp(tags, Value));

            Assert.That(await Validate(sealed_), Is.EqualTo(ArcResult.Fail), sealed_);

        }

        [Test(Description = "RFC 8617 §4.1.3: of the tags of RFC 6376 the AS takes i=, a=, b=, d=, s= and t= - an x= in it is not one of its tags, and is ignored as RFC 6376 §3.2 ignores a tag it does not know")]
        public async Task An_AS_with_an_x_before_its_t_passes()
            => Assert.That(await Validate(HandSeal(Message(), 1, "none", SealTags: tags => tags + "; x=1")), Is.EqualTo(ArcResult.Pass));

        #endregion

    }

}
