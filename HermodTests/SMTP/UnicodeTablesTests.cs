/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr Hermod <https://www.github.com/Vanaheimr/Hermod>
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

using System.Globalization;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The Unicode tables of the SMTP stack, which do without ICU: held against ICU, or Windows,
    /// where there is one.
    /// </summary>
    [TestFixture]
    public class UnicodeTablesTests
    {

        // What String.Normalize makes of "ﬁ": nothing, where .NET runs without ICU.
        private static Boolean PlatformNormalizes
            => "\uFB01".Normalize(NormalizationForm.FormKC) == "fi";

        private static String Name(String Text)
            => String.Join(' ', Text.EnumerateRunes().Select(rune => $"U+{rune.Value:X4}"));


        [TestCase(false, NormalizationForm.FormC)]
        [TestCase(true,  NormalizationForm.FormKC)]
        [Description("UAX #15: every code point of Unicode is normalized as the platform does it")]
        public void Every_code_point_is_normalized_as_by_the_platform(Boolean Compatibility, NormalizationForm Form)
        {

            if (!PlatformNormalizes)
                Assert.Ignore("This .NET runs without ICU, there is nothing to compare with.");

            var others = new List<String>();

            // The tables are of Unicode 15.1, and the platform may have a later version: letters, digits
            // and marks that are new to it, and the "outlined" capitals of Unicode 16.0, which are symbols.
            static Boolean IsLater(Rune rune)
                => rune.Value is >= 0x1CCD6 and <= 0x1CCEF ||
                   (Rune.GetUnicodeCategory(rune) is UnicodeCategory.UppercaseLetter or UnicodeCategory.LowercaseLetter    or
                                                     UnicodeCategory.ModifierLetter  or UnicodeCategory.OtherLetter        or
                                                     UnicodeCategory.NonSpacingMark  or UnicodeCategory.DecimalDigitNumber or
                                                     UnicodeCategory.SpacingCombiningMark &&
                    !UnicodeTables.Instance.IsLetterDigit(rune.Value));

            for (var codePoint = 0; codePoint <= 0x10FFFF; codePoint++)
            {

                if (!Rune.TryCreate(codePoint, out var rune) || Rune.GetUnicodeCategory(rune) == UnicodeCategory.OtherNotAssigned || IsLater(rune))
                    continue;

                var text      = rune.ToString();
                var ours      = UnicodeTables.Instance.Normalize(text, Compatibility);
                var platform  = text.Normalize(Form);

                if (ours != platform)
                    others.Add($"{Name(text)}: {Name(ours)} and not {Name(platform)}");

            }

            Assert.That(others, Is.Empty);

        }


        [TestCase(false, NormalizationForm.FormC)]
        [TestCase(true,  NormalizationForm.FormKC)]
        [Description("UAX #15: letters and marks in any order are put in order and composed as the platform does it")]
        public void Letters_and_marks_are_composed_as_by_the_platform(Boolean Compatibility, NormalizationForm Form)
        {

            if (!PlatformNormalizes)
                Assert.Ignore("This .NET runs without ICU, there is nothing to compare with.");

            // Letters that compose with something, marks of several classes, Hangul in parts.
            var alphabet = "aeouAsSz\u00E4\u01D6\u1EA5\u0391\u03B9\u1F00\u0627\u0648\u05D0\u0915\u09C7\u0B47\u1100\u1112\uAC00\uD788\u1161\u1175\u11A8\u11C2" +
                           "\u0300\u0301\u0304\u0307\u0308\u0315\u0323\u0327\u0328\u0338\u0345\u0654\u0655\u05B7\u05BC\u093C\u09BE\u0B3E\u0B56\uFB01\u2168\u1E9B\uFF21";
            var random   = new Random(20270102);
            var others   = new List<String>();

            for (var i = 0; i < 50_000; i++)
            {

                var text      = String.Concat(Enumerable.Range(0, random.Next(1, 8)).Select(_ => alphabet[random.Next(alphabet.Length)]));
                var ours      = UnicodeTables.Instance.Normalize(text, Compatibility);
                var platform  = text.Normalize(Form);

                if (ours != platform)
                    others.Add($"{Name(text)}: {Name(ours)} and not {Name(platform)}");

            }

            Assert.That(others, Is.Empty);

        }


        [TestCase("bu\u0308cher",   false, "b\u00FCcher")]
        [TestCase("\u2168",         false, "\u2168")]
        [TestCase("\u2168",         true,  "IX")]
        [TestCase("\uFF48\uFF49",  true,  "hi")]
        [TestCase("\u1100\u1161",  false, "\uAC00")]
        [TestCase("\u212B",         false, "\u00C5")]
        [TestCase("a\u0323\u0307", false, "\u1EA1\u0307")]
        [TestCase("a\u0307\u0323", false, "\u1EA1\u0307")]
        [Description("UAX #15, without a platform to compare with")]
        public void Normalize(String Text, Boolean Compatibility, String Normalized)
            => Assert.That(Name(UnicodeTables.Instance.Normalize(Text, Compatibility)), Is.EqualTo(Name(Normalized)));


        // RFC 3492 §7.1, (A) to (S): some of them.
        [TestCase("\u0644\u064A\u0647\u0645\u0627\u0628\u062A\u0643\u0644\u0645\u0648\u0634\u0639\u0631\u0628\u064A\u061F",  "egbpdaj6bu4bxfgehfvwxn",  TestName = "Punycode of RFC 3492 §7.1 (A), Arabic")]
        [TestCase("\u4ED6\u4EEC\u4E3A\u4EC0\u4E48\u4E0D\u8BF4\u4E2D\u6587",                                                      "ihqwcrb4cv8a8dqg056pqjye", TestName = "Punycode of RFC 3492 §7.1 (B), Chinese")]
        [TestCase("3\u5E74B\u7D44\u91D1\u516B\u5148\u751F",                                                                         "3B-ww4c5e180e575a65lsy2b", TestName = "Punycode of RFC 3492 §7.1 (L), digits and capitals")]
        [TestCase("-> $1.00 <-",                                                                                                      "-> $1.00 <--",             TestName = "Punycode of RFC 3492 §7.1 (S), ASCII")]
        [TestCase("\U0001F600a",                                                                                                     "a-iv3s",                   TestName = "Punycode beyond the BMP")]
        public void Punycode_is_encoded_and_decoded(String Text, String Encoded)
        {
            Assert.Multiple(() => {
                Assert.That(Punycode.Encode(Text),     Is.EqualTo(Encoded));
                Assert.That(Punycode.Decode(Encoded),  Is.EqualTo(Text));
            });
        }


        [TestCase("a-\u00FC")]
        [TestCase("a-!")]
        [TestCase("99999999999999999999")]
        [TestCase("b")]
        [Description("RFC 3492 §6.2: a digit that is none, an integer that ends too early, and one that is no code point end the decoding")]
        public void What_is_no_Punycode_is_not_decoded(String Encoded)
            => Assert.That(Punycode.Decode(Encoded), Is.Null);

    }

}
