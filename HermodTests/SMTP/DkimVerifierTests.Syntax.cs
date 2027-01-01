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

using System.Security.Cryptography;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    // The grammar of a tag-list, and the dkim-quoted-printable of i=.
    public partial class DkimVerifierTests
    {

        [TestCase("; ",     TestName = "A DKIM tag-list with an empty tag is none")]
        [TestCase("x; ",    TestName = "A DKIM tag-list with a tag without \"=\" is none")]
        [TestCase("_=1; ",  TestName = "A DKIM tag-list with a name that begins with \"_\" is none")]
        [TestCase("=1; ",   TestName = "A DKIM tag-list with a tag without a name is none")]
        [Description("RFC 6376 §3.2: tag-list = tag-spec *( \";\" tag-spec ) [ \";\" ], tag-spec = [FWS] tag-name [FWS] \"=\" [FWS] tag-value [FWS], tag-name = ALPHA *ALNUMPUNC; §6.1.1: \"Implementers MUST meticulously validate the format and values in the DKIM-Signature header field\"; §6.1.2, step 5, of a key record that \"does not adhere to the format defined in this specification\": PERMFAIL")]
        public async Task What_is_no_tag_list_is_not_used(String Tag)
        {

            using var key = RSA.Create(2048);

            var (signature, whyNotIt)   = await Verify(Sign(key, Usual.Replace("v=1; ", "v=1; " + Tag)), Record(key));
            var (record,    whyNotKey)  = await Verify(Sign(key, Usual),                                 Record(key, "v=DKIM1; k=rsa; " + Tag));

            Assert.Multiple(() => {
                Assert.That(signature,  Is.EqualTo(DkimResult.PermError),  $"the signature: {whyNotIt}");
                Assert.That(record,     Is.EqualTo(DkimResult.PermError),  $"the key record: {whyNotKey}");
            });

        }


        [TestCase("y=; ",       "",    TestName = "A DKIM tag-list with an empty value is one")]
        [TestCase("y_1=a=b; ",  "",    TestName = "A DKIM tag-list with \"=\" in a value is one")]
        [TestCase("",           ";",   TestName = "A DKIM tag-list that ends in a semicolon is one")]
        [TestCase("",           "; ",  TestName = "A DKIM tag-list that ends in a semicolon and a space is one")]
        [Description("RFC 6376 §3.2: \"Tags that have an empty value are not the same as omitted tags\"; \"Unrecognized tags MUST be ignored\"; a semicolon may end the list")]
        public async Task What_is_a_tag_list_is_used(String Tag, String End)
        {

            using var key = RSA.Create(2048);

            var (result, details) = await Verify(Sign(key, Usual.Replace("v=1; ", "v=1; " + Tag)), Record(key, "v=DKIM1; k=rsa; " + Tag) + End);

            Assert.That(result, Is.EqualTo(DkimResult.Pass), details);

        }


        [TestCase("news@client=2Eexample",              true,   TestName = "i= with an encoded dot in its domain is within d=")]
        [TestCase("news=40client.example",              true,   TestName = "i= with an encoded at sign is within d=")]
        [TestCase("news=2Bletter@client.example",       true,   TestName = "i= with an encoded character in its local part is within d=")]
        [TestCase("news@client.example=2Eelsewhere.test",  false,  TestName = "i= that goes on behind d= is not within it")]
        [TestCase("news@elsewhere=2Etest",              false,  TestName = "i= of another domain is not within d=")]
        [Description("RFC 6376 §3.5: i= is dkim-quoted-printable, §2.11: \"=\" 2HEXDIG; §6.1.1: \"Verifiers MUST confirm that the domain specified in the \"d=\" tag is the same as or a parent domain of the domain part of the \"i=\" tag\"")]
        public async Task The_identity_is_compared_as_it_reads(String Identity, Boolean Within)
        {

            using var key = RSA.Create(2048);

            var (result, details) = await Verify(Sign(key, Usual + $"; i={Identity}"), Record(key));

            Assert.That(result == DkimResult.Pass, Is.EqualTo(Within), $"{result}: {details}");

        }

    }

}
