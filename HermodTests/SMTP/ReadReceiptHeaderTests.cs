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

using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The header of the read receipt EMail.CreateReadReceipt writes - which the server's
    /// automatic MDNs are, too: what it takes from the Subject of the message, and its Date.
    /// </summary>
    [TestFixture]
    public class ReadReceiptHeaderTests
    {

        #region Setup

        /// <summary>
        /// A message asking for a receipt, with the given Subject line.
        /// </summary>
        private static EMail Incoming(String Subject)

            => EMail.Parse([
                   "From: Alice <alice@example.com>",
                   "To: Bob <bob@example.org>",
                   $"Subject: {Subject}",
                   "Date: Fri, 20 Nov 2026 09:00:00 +0100",
                   "Message-ID: <orig-123@example.com>",
                   "Disposition-Notification-To: alice@example.com",
                   "",
                   "Hello Bob."
               ]);

        /// <summary>
        /// The text of the receipt for a message with the given Subject line.
        /// </summary>
        private static String Receipt(String Subject)
        {

            var mdn = Incoming(Subject).CreateReadReceipt(new EMailAddress("Bob", SimpleEMailAddress.Parse("bob@example.org")));

            Assert.That(mdn, Is.Not.Null, "a receipt was asked for");

            return String.Join("\r\n", mdn!.ToText());

        }

        /// <summary>
        /// The header section of a message, up to the first empty line.
        /// </summary>
        private static String Header(String Message)
        {
            var end = Message.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            return end >= 0 ? Message[..(end + 2)] : Message;
        }

        /// <summary>
        /// The lines of a header section, broken at CR LF and at a bare CR or LF alike.
        /// </summary>
        private static String[] HeaderLines(String Message)
            => Regex.Split(Header(Message), "\r\n|\r|\n");

        /// <summary>
        /// A text as one encoded word of RFC 2047, UTF-8 in base64.
        /// </summary>
        private static String EncodedWord(String Text)
            => "=?utf-8?B?" + Convert.ToBase64String(Encoding.UTF8.GetBytes(Text)) + "?=";

        #endregion


        #region The Subject

        public static IEnumerable<TestCaseData> SubjectsWithALineBreak()
        {

            static TestCaseData Case(String Text, String Field, String What)
                => new TestCaseData(EncodedWord(Text), Field).SetName($"An encoded subject with {What} makes no field of its own in the receipt");

            yield return Case("Termin\r\nBcc: spy@collect.example",               "Bcc",                          "CR LF and a Bcc");
            yield return Case("Termin\r\nDisposition-Notification-To: x@y.example", "Disposition-Notification-To",  "CR LF and a request for an MDN");
            yield return Case("Termin\nX-Injected: yes",                            "X-Injected",                   "a bare LF");
            yield return Case("Termin\rX-Injected: yes",                            "X-Injected",                   "a bare CR");
            yield return Case("Termin\0\r\n\r\nX-Injected: yes",                    "X-Injected",                   "a NUL and an empty line");

        }


        [TestCaseSource(nameof(SubjectsWithALineBreak))]
        [Description("RFC 5322 §2.2: \"A field body MUST NOT include CR and LF except when used in \"folding\" and \"unfolding\"\"; RFC 2047 §5 (1): an encoded word stands for text of the Subject - a line break in that text is text, a space in the receipt, and makes no field of its own; RFC 8098 §2.1: \"An MDN MUST NOT itself have a Disposition-Notification-To header field\"")]
        public void An_encoded_subject_with_a_line_break_makes_no_field_of_its_own(String Subject, String Field)
        {

            var receipt = Receipt(Subject);
            var subject = EMail.Parse(receipt.Split("\r\n")).Subject;

            Assert.Multiple(() => {
                Assert.That(HeaderLines(receipt),                                   Has.None.StartsWith(Field + ":").IgnoreCase, "a field the subject made");
                Assert.That(Regex.IsMatch(Header(receipt), "\r(?!\n)|(?<!\r)\n|\0"), Is.False,                                   "a bare CR or LF, or a NUL, in the header");
                Assert.That(subject,                                                Does.StartWith("Read receipt: Termin "),     "the subject, its line break a space");
                Assert.That(subject,                                                Does.Not.Contain("\r").And.Not.Contain("\n"));
            });

        }


        [TestCase("=?utf-8?Q?Gr=C3=BC=C3=9Fe_aus_K=C3=B6ln?=",  "Read receipt: Grüße aus Köln")]
        [TestCase("=?utf-8?B?R3LDvMOfZSBhdXMgS8O2bG4=?=",       "Read receipt: Grüße aus Köln")]
        [TestCase("Grüße aus Köln",                             "Read receipt: Grüße aus Köln")]
        [TestCase("Please confirm",                             "Read receipt: Please confirm")]
        [TestCase("",                                           "Read receipt:")]
        [Test(Description = "RFC 5322 §2.2: \"A field body may be composed of printable US-ASCII characters as well as the space (SP, ASCII value 32) and horizontal tab (HTAB, ASCII value 9) characters\"; RFC 2047 §1: \"This memo specifies a protocol for the representation of non-ASCII text in message headers\" - the receipt's header is US-ASCII, its subject in encoded words where it is not, and reads as it was")]
        public void The_subject_of_the_receipt_is_US_ASCII_and_reads_as_it_was(String Subject, String Expected)
        {

            var receipt = Receipt(Subject);

            Assert.Multiple(() => {
                Assert.That(Header(receipt).Where(c => c >= 0x80),          Is.Empty, "non-ASCII in the header");
                Assert.That(EMail.Parse(receipt.Split("\r\n")).Subject,     Is.EqualTo(Expected));
            });

        }


        [Test(Description = "An ASCII subject is in the receipt as it was, not in encoded words")]
        public void An_ASCII_subject_is_written_as_it_is()
        {

            Assert.That(HeaderLines(Receipt("Please confirm")), Does.Contain("Subject: Read receipt: Please confirm"));

        }

        #endregion


        #region The Date

        [Test(Description = "RFC 5322 §3.3: zone = (FWS ( \"+\" / \"-\" ) 4DIGIT) / obs-zone; §4: \"Though these syntactic forms MUST NOT be generated according to the grammar in section 3, they MUST be accepted and parsed by a conformant receiver\" - not the \"GMT\" of §4.3")]
        public void The_receipt_is_dated_with_a_numeric_zone()
        {

            var date = HeaderLines(Receipt("Please confirm")).Single(line => line.StartsWith("Date:", StringComparison.OrdinalIgnoreCase))[5..].Trim();

            Assert.That(date, Does.Match(@"^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{1,2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d{2}:\d{2}:\d{2} [+-]\d{4}$"));

        }

        #endregion

    }

}
