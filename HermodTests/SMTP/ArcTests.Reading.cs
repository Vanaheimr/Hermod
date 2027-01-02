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

using System.Security.Cryptography;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// What a validator reads in the three header fields of an ARC set, and what a sealer names and
    /// signs in them (RFC 8617 §3.9, §4.1). The findings A-15 to A-21 of SMTPConformanceTests.
    /// </summary>
    public partial class ArcTests
    {

        #region A-15: the AAR is no tag-list

        [TestCase("dkim=pass header.d=origin.example; dkim=pass header.d=esp.example; spf=pass smtp.mailfrom=origin.example", TestName = "A-15: an AAR with the results of two DKIM signatures is read")]
        [TestCase("dkim=pass (good signature) header.i=@origin.example; dkim=fail (bad signature) header.i=@esp.example",     TestName = "A-15: an AAR with one DKIM signature that passed and one that failed is read")]
        [TestCase("spf=pass (a comment; i=2) smtp.mailfrom=origin.example",                                                 TestName = "A-15: an AAR with a semicolon and i=2 in a comment is read")]
        [TestCase("none",                                                                                                   TestName = "A-15: an AAR without a result is read (a guard)")]
        [Description("A-15 - RFC 8617 §4.1.1: arc-info = instance [CFWS] \";\" authres-payload, which has as many results of a method as there are; the rule of RFC 6376 §3.2 against a tag twice is one of tag-lists")]
        public async Task An_AAR_has_any_number_of_results_of_a_method(String AuthResults)
            => Assert.That(await Validate(HandSeal(HandSeal(Message(), 1, "none", AuthResults: AuthResults), 2, "pass", AuthResults: AuthResults)), Is.EqualTo(ArcResult.Pass));

        [Test(Description = "A-15 - RFC 8617 §5.2 step 6: the AS covers the AAR - a result changed after sealing makes the chain fail (a guard)")]
        public async Task An_AAR_changed_after_sealing_fails()
            => Assert.That(await Validate(HandSeal(Message(), 1, "none", AuthResults: "dkim=pass header.d=origin.example; dkim=fail header.d=esp.example").Replace("dkim=fail", "dkim=pass")), Is.EqualTo(ArcResult.Fail));

        #endregion

        #region A-16: comments around the instance

        [TestCase("1 (the first hop)",  ArcResult.Pass, TestName = "A-16: a comment after the instance")]
        [TestCase("(hop) 1",            ArcResult.Pass, TestName = "A-16: a comment before the number of the instance")]
        [TestCase("1\r\n\t",            ArcResult.Pass, TestName = "A-16: a fold after the instance (a guard)")]
        [TestCase("(1)",                ArcResult.Fail, TestName = "A-16: an instance in a comment alone is none (a guard)")]
        [Description("A-16 - RFC 8617 §3.9: instance = [CFWS] %s\"i\" [CFWS] \"=\" [CFWS] position")]
        public async Task An_instance_may_have_comments_around_it(String Instance, ArcResult Expected)
            => Assert.That(await Validate(HandSeal(Message(), 1, "none", InstanceText: Instance)), Is.EqualTo(Expected));

        #endregion

        #region A-17: the names of tags are case-sensitive

        [TestCase("; H=x; D=y",         "; D=x; CV=fail",   TestName = "A-17: tags that differ from known ones in case are ignored")]
        [TestCase("; v=7; unknown=x",   "; unknown=x",      TestName = "A-17: unknown tags and a version are ignored (a guard)")]
        [Description("A-17 - RFC 6376 §3.2: \"Tags MUST be interpreted in a case-sensitive manner\", \"Unrecognized tags MUST be ignored\"")]
        public async Task Unknown_tags_are_ignored(String InAms, String InSeal)
            => Assert.That(await Validate(HandSeal(Message(), 1, "none", AmsTags: tags => tags + InAms, SealTags: tags => tags + InSeal)), Is.EqualTo(ArcResult.Pass));

        [TestCase("cv=none", "CV=none", TestName = "A-17: an AS with CV= has no cv=")]
        [TestCase("i=1;",    "I=1;",    TestName = "A-17: an AS with I= has no instance")]
        [Description("A-17 - RFC 8617 §3.9: %s\"cv\" and %s\"i\" are case-sensitive strings")]
        public async Task A_known_tag_in_capitals_is_none(String Written, String InCapitals)
            => Assert.That(await Validate(HandSeal(Message(), 1, "none", SealTags: tags => tags.Replace(Written, InCapitals))), Is.EqualTo(ArcResult.Fail));

        #endregion


        #region (private) a sealer, and what it wrote

        private static ArcSealer SealerOf(RSA Key, String Domain = "forwarder.example", String Selector = "arc", String? SignedHeaders = null)
        {

            var config = new ArcConfig { Domain = Domain, Selector = Selector, PrivateKeyPem = Key.ExportPkcs8PrivateKeyPem() };

            return new (SignedHeaders is null ? config : config with { SignedHeaders = SignedHeaders }, new QuietLogger());

        }

        private static IReadOnlyDictionary<String, String> TagsOf(String Message, String Name)
            => ArcChain.ParseTags(Fields(Message, Name).First().RawValue);

        private static String[] SignedNames(String Message)
            => [ .. TagsOf(Message, AMS)["h"].Split(':').Select(name => name.Trim().ToLowerInvariant()) ];

        #endregion

        #region A-18: the domain and the selector in A-labels

        [TestCase("bücher.example",       "schlüssel",  "xn--bcher-kva.example", "xn--schlssel-95a", TestName = "A-18: a sealer configured in U-labels names its key in A-labels")]
        [TestCase("xn--bcher-kva.example", "arc",       "xn--bcher-kva.example", "arc",              TestName = "A-18: a sealer configured in A-labels names its key as it is (a guard)")]
        [Description("A-18 - RFC 6376 §3.5, whose d= and s= the AMS and the AS have: \"Internationalized domain names MUST be encoded as A-labels\"")]
        public void A_sealer_names_its_key_in_A_labels(String Domain, String Selector, String d, String s)
        {

            var written = SealerOf(key, Domain, Selector).Seal(Message(), "forwarder.example", "none", ArcResult.None);

            Assert.Multiple(() => {
                foreach (var name in new[] { AMS, AS })
                    Assert.That((TagsOf(written, name)["d"], TagsOf(written, name)["s"]), Is.EqualTo((d, s)), name);
            });

        }

        #endregion

        #region A-19: a key too short

        [TestCase( 512, false, TestName = "A-19: a sealer takes no key of 512 bits")]
        [TestCase(1024, true,  TestName = "A-19: a sealer takes a key of 1024 bits (a guard)")]
        [Description("A-19 - RFC 8301 §3.2: \"Signers MUST use RSA keys of at least 1024 bits for all keys\"")]
        public void A_sealer_takes_no_short_key(Int32 Bits, Boolean Taken)
        {

            using var small = RSAKeys.CreateOrIgnore(Bits);

            Assert.That(() => SealerOf(small), Taken ? Throws.Nothing : Throws.InstanceOf<ArgumentException>());

        }

        #endregion

        #region A-20, A-21: what the AMS signs

        [Test(Description = "A-20 - RFC 8617 §4.1.2: \"Authentication-Results header fields MUST NOT be included in AMS signatures\" - not even when the configuration names them")]
        public void The_AMS_signs_no_Authentication_Results()
            => Assert.That(SignedNames(SealerOf(key, SignedHeaders: "from:to:subject:Authentication-Results").
                                           Seal("Authentication-Results: forwarder.example; spf=pass\r\n" + Message(), "forwarder.example", "none", ArcResult.None)),
                           Is.EquivalentTo(new[] { "from", "to", "subject" }));

        [TestCase(0)]
        [TestCase(1)]
        [TestCase(2)]
        [Description("A-21 - RFC 8617 §4.1.2: \"the signature of the AMS header field SHOULD include any DKIM-Signature header fields already present in the message\", each of them named (RFC 6376 §5.4.2)")]
        public async Task The_AMS_signs_the_DKIM_signatures_of_the_message(Int32 Signatures)
        {

            var message = String.Concat(Enumerable.Range(1, Signatures).Select(i => $"DKIM-Signature: v=1; a=rsa-sha256; d=origin.example; s=s{i}; h=from; bh=AAAA; b=AAAA\r\n")) + Message();
            var written = SealerOf(key).Seal(message, "forwarder.example", "none", ArcResult.None);

            Assert.That(SignedNames(written).Count(name => name == "dkim-signature"),  Is.EqualTo(Signatures));
            Assert.That(await Validate(written),                                       Is.EqualTo(ArcResult.Pass));

        }

        #endregion


        #region A-24: a key that is an RSAPublicKey

        [Test(Description = "A-24 - RFC 6376 §3.6.1: \"an ASN.1 DER-encoded [ITU-X660-1997] RSAPublicKey (see [RFC3447], Sections 3.1 and A.1.1) is being used in the \"p=\" tag\"; RFC 8617 §4.1.2 has the keys of DKIM")]
        public async Task A_chain_under_a_key_that_is_an_RSAPublicKey_passes()
            => Assert.That(await Validate(Sealed(1), Convert.ToBase64String(key.ExportRSAPublicKey())), Is.EqualTo(ArcResult.Pass));

        [Test(Description = "A-24 - what is neither form of a key is none (a guard)")]
        public async Task A_chain_under_a_key_that_is_none_fails()
            => Assert.That(await Validate(Sealed(1), Convert.ToBase64String(key.ExportRSAPublicKey()[1..])), Is.EqualTo(ArcResult.Fail));

        #endregion

        #region A-25: the length of a line

        [TestCase(70,  1)]
        [TestCase( 1, 20)]
        [TestCase( 2,  2)]
        [Description("A-25 - RFC 5322 §2.1.1: \"Each line of characters MUST be no more than 998 characters, and SHOULD be no more than 78 characters, excluding the CRLF\" - a message with many signatures, sealed with many results, and it validates")]
        public async Task The_lines_of_an_ARC_set_are_no_longer_than_they_should_be(Int32 Signatures, Int32 Results)
        {

            var written = SealerOf(key).Seal(String.Concat(Enumerable.Range(1, Signatures).Select(i => $"DKIM-Signature: v=1; a=rsa-sha256; d=origin.example; s=s{i}; h=from; bh=AAAA; b=AAAA\r\n")) + Message(),
                                             "forwarder.example",
                                             "spf=pass smtp.mailfrom=origin.example" + String.Concat(Enumerable.Range(1, Results).Select(i => $"; dkim=pass header.d=list{i}.example header.s=s1 header.b=AAAA")),
                                             ArcResult.None);

            // The set alone: what was there before is as it was.
            var lines   = written[..written.IndexOf("DKIM-Signature: v=1", StringComparison.Ordinal)].Split("\r\n");

            Assert.Multiple(async () => {
                Assert.That(lines.Max(line => line.Length),                                     Is.LessThanOrEqualTo(78));
                Assert.That(lines.Where(line => line.Length > 0),                               Has.None.Matches<String>(String.IsNullOrWhiteSpace), "RFC 5322 §3.2.2: no line of white space alone");
                Assert.That(SignedNames(written).Count(name => name == "dkim-signature"),       Is.EqualTo(Signatures));
                Assert.That(await Validate(written),                                            Is.EqualTo(ArcResult.Pass));
            });

        }

        #endregion

    }

}
