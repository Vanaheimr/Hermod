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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    // The tag-lists of an ARC set, and what its AMS covers.
    public partial class ArcTests
    {

        [TestCase("; ",   TestName = "An ARC set whose tag-list has an empty tag fails")]
        [TestCase("; x",  TestName = "An ARC set whose tag-list has a tag without \"=\" fails")]
        [TestCase("; _=1", TestName = "An ARC set whose tag-list has a tag with no name fails")]
        [Description("RFC 8617 §4.1.3: arc-as-info = instance [CFWS] \";\" tag-list - the tag-list of RFC 6376 §3.2: tag-spec *( \";\" tag-spec ) [ \";\" ], tag-spec = [FWS] tag-name [FWS] \"=\" [FWS] tag-value [FWS], tag-name = ALPHA *ALNUMPUNC")]
        public async Task An_ARC_set_whose_tag_list_is_none_fails(String Tag)
        {

            var seal = await Validate(HandSeal(Message(), 1, "none", SealTags: tags => tags.Replace("; s=", Tag + "; s=")));
            var ams  = await Validate(HandSeal(Message(), 1, "none", AmsTags:  tags => tags.Replace("; s=", Tag + "; s=")));

            Assert.Multiple(() => {
                Assert.That(seal,  Is.EqualTo(ArcResult.Fail),  "the AS");
                Assert.That(ams,   Is.EqualTo(ArcResult.Fail),  "the AMS");
            });

        }


        [TestCase("; y_1=a=b",  TestName = "An ARC set with an unknown tag passes")]
        [TestCase("; y=",       TestName = "An ARC set with an unknown tag without a value passes")]
        [Description("RFC 6376 §3.2: \"Unrecognized tags MUST be ignored\", and a tag-value may be empty")]
        public async Task An_ARC_set_with_an_unknown_tag_passes(String Tag)
        {

            var seal = await Validate(HandSeal(Message(), 1, "none", SealTags: tags => tags.Replace("; s=", Tag + "; s=")));
            var ams  = await Validate(HandSeal(Message(), 1, "none", AmsTags:  tags => tags.Replace("; s=", Tag + "; s=")));

            Assert.Multiple(() => {
                Assert.That(seal,  Is.EqualTo(ArcResult.Pass),  "the AS");
                Assert.That(ams,   Is.EqualTo(ArcResult.Pass),  "the AMS");
            });

        }


        [TestCase("arc-seal",                    ArcResult.Fail,  TestName = "An AMS that covers an ARC-Seal fails")]
        [TestCase("arc-authentication-results",  ArcResult.Pass,  TestName = "An AMS that covers an ARC-Authentication-Results passes")]
        [Description("RFC 8617 §4.1.2: the ARC header fields \"MUST NOT be included in the list of header fields covered by the signature of the AMS header field\" - a rule for the sealer. The ARC test suite has a validator refuse the one, and its sets that pass do the other")]
        public async Task What_an_AMS_covers(String Field, ArcResult Expected)
        {

            var first  = HandSeal(Message(), 1, "none");
            var second = HandSeal(first,     2, "pass", SignedFields: [ "from", "to", Field, "subject" ]);

            Assert.That(await Validate(second), Is.EqualTo(Expected));

        }

    }

}
