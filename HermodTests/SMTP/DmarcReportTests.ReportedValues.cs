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

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// How a value of the reported message is written into a report: into the XML of the aggregate
    /// report (<see cref="DmarcReportXml.Text"/>), and into the feedback part of the failure report
    /// (<see cref="ArfReport.SevenBit"/>). The findings R-21 to R-23 of SMTPConformanceTests.
    /// </summary>
    public partial class DmarcReportTests
    {

        [TestCase("",                     "",                      TestName = "A value in XML: empty")]
        [TestCase("client.example",       "client.example",        TestName = "A value in XML: letters")]
        [TestCase("a\tb\r\nc",            "a\tb\r\nc",             TestName = "A value in XML: the three control characters it has")]
        [TestCase("\0a\u0001",            "\uFFFDa\uFFFD",         TestName = "A value in XML: control characters at either end")]
        [TestCase("\uFFFE\uFFFF",         "\uFFFD\uFFFD",          TestName = "A value in XML: U+FFFE and U+FFFF")]
        [TestCase("a\U0001F600\u0002b",   "a\U0001F600\uFFFDb",    TestName = "A value in XML: a surrogate pair")]
        public void A_value_in_XML(String Value, String Text)
            => Assert.That(DmarcReportXml.Text(Value), Is.EqualTo(Text));


        // Half a surrogate pair is no text an attribute of .NET can hold.
        [Test]
        public void Half_a_surrogate_pair_in_XML()
        {

            Assert.Multiple(() => {
                Assert.That(DmarcReportXml.Text("a" + (Char) 0xD83D),        Is.EqualTo("a\uFFFD"));
                Assert.That(DmarcReportXml.Text((Char) 0xDE00 + "a"),        Is.EqualTo("\uFFFDa"));
                Assert.That(DmarcReportXml.Text((Char) 0xD83D + "a"),        Is.EqualTo("\uFFFDa"));
            });

        }


        [TestCase("",                          "",                              TestName = "A value in the feedback part: empty")]
        [TestCase("v=spf1  mx\t-all",          "v=spf1  mx\t-all",              TestName = "A value in the feedback part: US-ASCII, white space and all")]
        [TestCase("a\r\nb\u0085\u2028c",       "a b c",                         TestName = "A value in the feedback part: a run of line breaks is a space")]
        [TestCase("\u00FC \u20AC \U0001F600",  @"\x{FC} \x{20AC} \x{1F600}",    TestName = "A value in the feedback part: other characters by their code points")]
        public void A_value_in_the_feedback_part(String Value, String Text)
            => Assert.That(ArfReport.SevenBit(Value), Is.EqualTo(Text));


        [Test]
        public void A_word_of_450_characters_is_not_cut_in_the_feedback_part()
        {

            var fits    = new String('x', 450);
            var tooLong = new String('x', 451);

            Assert.Multiple(() => {
                Assert.That(ArfReport.SevenBit($"{fits} {fits}"),    Is.EqualTo($"{fits} {fits}"));
                Assert.That(ArfReport.SevenBit($"{tooLong} next"),   Is.EqualTo($"{fits}... next"));
            });

        }


        [TestCase("",                              "",                                    TestName = "A mailbox with its domain in A-labels: the null reverse-path")]
        [TestCase("sender@client.example",         "sender@client.example",               TestName = "A mailbox with its domain in A-labels: US-ASCII")]
        [TestCase("j\u00F6rg@b\u00FCcher.test",    "j\u00F6rg@xn--bcher-kva.test",        TestName = "A mailbox with its domain in A-labels: a U-label")]
        [TestCase("<j\u00F6rg@b\u00FCcher.test>",  "j\u00F6rg@xn--bcher-kva.test",        TestName = "A mailbox with its domain in A-labels: in angle brackets")]
        [TestCase("\"a@b\"@b\u00FCcher.test",      "\"a@b\"@xn--bcher-kva.test",          TestName = "A mailbox with its domain in A-labels: an at sign in the local-part")]
        [TestCase("@b\u00FCcher.test",             "@xn--bcher-kva.test",                 TestName = "A mailbox with its domain in A-labels: without a local-part")]
        public void A_mailbox_with_its_domain_in_A_labels(String Mailbox, String InALabels)
            => Assert.That(ArfReport.AsciiMailbox(Mailbox), Is.EqualTo(InALabels));

    }

}
