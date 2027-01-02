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

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// Domain names in U-labels and A-labels (RFC 5890), and the local domains of the server.
    /// </summary>
    [TestFixture]
    public class IdnaTests
    {

        [TestCase("bücher.test",            "xn--bcher-kva.test")]
        [TestCase("mx.bücher.test.",        "mx.xn--bcher-kva.test.")]
        [TestCase("München.example",        "xn--mnchen-3ya.example")]
        [TestCase("xn--bcher-kva.test",     "xn--bcher-kva.test")]
        [TestCase("Mixed.Case.example",     "Mixed.Case.example")]
        [TestCase("[192.0.2.1]",            "[192.0.2.1]")]
        [TestCase("",                       "")]
        public void ToAscii(String Domain, String Ascii)
            => Assert.That(Idna.ToAscii(Domain), Is.EqualTo(Ascii));


        [TestCase("xn--bcher-kva.test",     "bücher.test")]
        [TestCase("mx.xn--bcher-kva.test.", "mx.bücher.test.")]
        [TestCase("bücher.test",            "bücher.test")]
        [TestCase("hermod.test",            "hermod.test")]
        public void ToUnicode(String Domain, String Unicode)
            => Assert.That(Idna.ToUnicode(Domain), Is.EqualTo(Unicode));


        [TestCase("b\u00FCcher",                          true)]
        [TestCase("M\u00FCnchen",                         true)]
        [TestCase("stra\u00DFe",                          true)]
        [TestCase("bucher",                               false)]
        [TestCase("xn--bcher-kva",                        false)]
        [TestCase("\uFF48\uFF45\uFF52\uFF4D\uFF4F\uFF44",  false)]
        [TestCase("hermod\u3002test",                     false)]
        [TestCase("hermod\uFF0Etest",                     false)]
        [TestCase("her\u00ADmod",                         false)]
        [TestCase("B\u00DCCHER",                          false)]
        [TestCase("bu\u0308cher",                         false)]
        [TestCase("i\u2665",                              false)]
        [TestCase("\U0001F600",                           false)]
        [TestCase("client\u2014mail",                     false)]
        [TestCase("client\u2019s",                        false)]
        [TestCase("10\u20AC",                             false)]
        [TestCase("\u0645\u0640\u062B\u0627\u0644",       false)]
        [TestCase("\u1100\u1161\uD55C",                   false)]
        [TestCase("\u4F8B\u5B50",                         true)]
        [TestCase("\u0939\u093F\u0928\u094D\u0926\u0940", true)]
        [TestCase("\uD55C\uAD6D",                         true)]
        [TestCase("l\u00B7l",                             true)]
        [TestCase("\u30A2\u30FB\u30D5",                   true)]
        [TestCase("\u3007\u4E00",                         true)]
        [TestCase("\u03B2\u03CC\u03BB\u03BF\u03C2",       true)]
        // RFC 5891 §5.4: unassigned in the version of Unicode being used, which is 15.1. The first is a
        // capital of Unicode 16 that is folded to another letter.
        [TestCase("client\uA7CB",                         false)]
        [TestCase("client\uA7CD",                         false)]
        // RFC 5892 §2.3, IgnorableProperties: marks nobody sees.
        [TestCase("client\uFE0F",                         false)]
        [TestCase("cli\u034Fent",                         false)]
        [TestCase("\u4F8B\U000E0100",                     false)]
        [TestCase("\u1820\u180B",                         false)]
        // RFC 5892 §2.4, IgnorableBlocks.
        [TestCase("client\u20D0",                         false)]
        [TestCase("client\U0001D165",                     false)]
        [TestCase("client\U0001D242",                     false)]
        // RFC 5893 §2, rules 1 to 4, and 5.
        [TestCase("1\u05D0\u05D1",                        false)]
        [TestCase("\u05D0mail\u05D1",                     false)]
        [TestCase("\u05D0\u00B7\u05D1",                   false)]
        [TestCase("\u06271\u0662",                        false)]
        [TestCase("mail\u05D0",                           false)]
        [TestCase("\u05D0\u05D1",                         true)]
        [TestCase("\u05D0\u05D11",                        true)]
        [TestCase("\u05D0\u05B7",                         true)]
        [TestCase("\u0627\u0662",                         true)]
        // RFC 5892 Appendix A, the contextual rules.
        [TestCase("\u0646\u0627\u0645\u0647\u200C\u0627\u06CC", true)]
        [TestCase("\u0915\u094D\u200D\u0937",             true)]
        [TestCase("cli\u200Dent",                         false)]
        [TestCase("cli\u200Cent",                         false)]
        [TestCase("a\u00B7l",                             false)]
        [TestCase("\u0375\u03B1",                         true)]
        [TestCase("\u0375a",                              false)]
        [TestCase("\u05D0\u05F3",                         true)]
        [TestCase("a\u30FBb",                             false)]
        [TestCase("\u0627\u0661\u06F1",                   false)]
        // RFC 5891 §4.2.3, hyphens and a combining mark in front.
        [TestCase("ab--\u00FC",                           false)]
        [TestCase("-\u00FC",                              false)]
        [TestCase("\u00FC-",                              false)]
        [TestCase("\u0301client",                         false)]
        // RFC 5892 §2.2: small letters that case folding changes, and capitals that it does not.
        [TestCase("\u1F80",                               false)]
        [TestCase("\uAB70",                               false)]
        [TestCase("\u13A0",                               true)]
        [TestCase("",                                     false)]
        [Description("RFC 5890 §2.3.2.1: a U-label is in NFC, has a non-ASCII character, and is what its A-label converts back to; RFC 5891 §5.4: a label not in NFC or with a DISALLOWED code point - fullwidth, U+3002, U+FF0E, U+00AD, a capital beyond ASCII; symbols, emoji and punctuation, which UTS #46 lets in, the exceptions of RFC 5892 §2.6 and the conjoining Jamo of §2.9 - is none; letters, digits and marks of any script, and what has a contextual rule, are")]
        public void IsULabel(String Label, Boolean ULabel)
            => Assert.That(Idna.IsULabel(Label), Is.EqualTo(ULabel));


        [Test]
        [Description("RFC 1035 §2.3.4: 63 octets or less, in the A-label")]
        public void A_U_label_fits_a_label_of_the_DNS()
        {
            Assert.Multiple(() => {
                Assert.That(Idna.IsULabel("\u00FC" + new String('a', 52)), Is.True);
                Assert.That(Idna.IsULabel("\u00FC" + new String('a', 60)), Is.False);
            });
        }


        [TestCase("\u05D0\u05D11.example",       "xn--1-zhcd.example")]
        [TestCase("\u0627\u0662.example",        "xn--mgb2j.example")]
        [Description("Right-to-left labels that end in a digit: RFC 5893 §2 has them, RFC 3490, which IdnMapping follows without ICU, had not")]
        public void Right_to_left_labels_are_converted(String Domain, String Ascii)
        {
            Assert.Multiple(() => {
                Assert.That(Idna.ToAscii(Domain),   Is.EqualTo(Ascii));
                Assert.That(Idna.ToUnicode(Ascii),  Is.EqualTo(Domain));
            });
        }


        [TestCase("bücher.test",        "xn--bcher-kva.test",   true)]
        [TestCase("BÜCHER.test",        "XN--BCHER-KVA.TEST.",  true)]
        [TestCase("bücher.test",        "bucher.test",          false)]
        [TestCase("hermod.test",        "HERMOD.test",          true)]
        public void SameDomain(String A, String B, Boolean Same)
            => Assert.That(Idna.SameDomain(A, B), Is.EqualTo(Same));


        [TestCase("xn--bcher-kva.test", "bücher.test",          true)]
        [TestCase("bücher.test",        "xn--bcher-kva.test",   true)]
        [TestCase("bücher.test",        "XN--BCHER-KVA.test",   true)]
        [TestCase("hermod.test",        "Hermod.TEST",          true)]
        [TestCase("bücher.test",        "bucher.test",          false)]
        public void A_local_domain_is_local_in_either_form(String Configured, String Domain, Boolean Local)
            => Assert.That(new SMTPServerConfig { Hostname = "mx.hermod.test", LocalDomains = [ Configured ] }.IsLocalDomain(Domain), Is.EqualTo(Local));


        [TestCase("bücher.test")]
        [TestCase("xn--bcher-kva.test")]
        public void A_local_domain_check_is_asked_about_each_form(String Domain)
        {

            var asked  = new List<String>();
            var config = new SMTPServerConfig { Hostname = "mx.hermod.test", LocalDomainCheck = domain => { asked.Add(domain); return domain == "bücher.test"; } };

            Assert.That(config.IsLocalDomain(Domain), Is.True, String.Join(", ", asked));

        }

    }

}
