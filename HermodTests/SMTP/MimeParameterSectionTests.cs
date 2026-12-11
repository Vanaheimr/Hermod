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

using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The section numbers of RFC 2231 §3 continuations: initial-section := "*0",
    /// other-sections := "*" ("1" / ... / "9") *DIGIT - "Decimal values are used and neither
    /// leading zeroes nor gaps in the sequence are allowed". The finding E-38 of
    /// SMTPConformanceTests.
    /// </summary>
    [TestFixture]
    public class MimeParameterSectionTests
    {

        private static String? ParameterOf(String Value, String Name)
            => MimeContentType.Parse(Value, MimeContentType.TextPlain).Parameters.TryGetValue(Name, out var value) ? value : null;


        [TestCase("application/octet-stream; filename*0=\"report.pdf\"; filename*00=\"evil.exe\"",  "filename", "report.pdf")]
        [TestCase("application/octet-stream; filename*0=\"report.pdf\"; filename*-0=\"evil.exe\"",  "filename", "report.pdf")]
        [TestCase("application/octet-stream; filename*0=\"report.pdf\"; filename*+0=\"evil.exe\"",  "filename", "report.pdf")]
        [TestCase("application/x-stuff; title*0=\"a\"; title*01=\"b\"",                             "title",    "a")]
        [TestCase("application/x-stuff; title*0=\"a\"; title*+1=\"b\"",                             "title",    "a")]
        [TestCase("application/x-stuff; title*0=\"a\"; title* 1=\"b\"",                             "title",    "a")]
        [TestCase("application/x-stuff; title*0=\"a\"; title*1x=\"b\"",                             "title",    "a")]
        [TestCase("application/x-stuff; title*0*=utf-8''a; title*01*=%62",                          "title",    "a")]
        [Test(Description = "RFC 2231 §3: a section number with a leading zero, a sign, white space or another character names no section, and neither adds to the value nor takes the place of *0")]
        public void A_section_number_outside_the_grammar_names_no_section(String Value, String Name, String Expected)
        {

            Assert.That(ParameterOf(Value, Name), Is.EqualTo(Expected));

        }


        [TestCase("application/x-stuff; title*0=\"a\"; title*1=\"b\"",                             "title",    "ab")]
        [TestCase("application/x-stuff; title*1=\"b\"; title*0=\"a\"",                             "title",    "ab")]
        [TestCase("application/x-stuff; title*0=\"a\"; title*1=\"b\"; title*2=\"c\"; title*3=\"d\"; title*4=\"e\"; title*5=\"f\"; title*6=\"g\"; title*7=\"h\"; title*8=\"i\"; title*9=\"j\"; title*10=\"k\"",
                                                                                                    "title",    "abcdefghijk")]
        [TestCase("application/x-stuff; title*0*=utf-8''a; title*1*=%62",                           "title",    "ab")]
        [Test(Description = "RFC 2231 §3: \"The original parameter value is recovered by concatenating the various sections of the parameter, in order\" - *0, *1, ..., *10")]
        public void Sections_numbered_as_the_grammar_has_them_are_joined(String Value, String Name, String Expected)
        {

            Assert.That(ParameterOf(Value, Name), Is.EqualTo(Expected));

        }

    }

}
