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

using System.Text;
using System.Text.RegularExpressions;

using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// What the reported message writes into the reports on it (RFC 7489 §7.2.1, §7.3, RFC 6591
    /// §3.1): a character XML has no place for, 8-bit header fields, lines of more than 998 octets.
    /// The findings R-21 to R-23 of SMTPConformanceTests; R-24, the octets of the header, is
    /// tested over the wire (SMTPSessionWireTests.FailureReportHeaders).
    /// </summary>
    public partial class DmarcReportTests
    {

        #region Setup

        /// <summary>
        /// The letter with a DKIM signature of the d= and s= given on top, that no key was made for.
        /// </summary>
        private static String SignedByNobody(String Domain, String Selector)

            => $"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d={Domain}; s={Selector};\r\n" +
               "\th=from:subject; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=bm9uZQ==\r\n" +
               Letter();

        /// <summary>
        /// The message as it goes on the wire.
        /// </summary>
        private static Byte[] Octets(QueuedMail Mail)
            => Mail.MessageOctets ?? Encoding.UTF8.GetBytes(Mail.MessageContent);

        /// <summary>
        /// The octets the third part of a failure report stands for, its transfer encoding undone.
        /// </summary>
        private static Byte[] ReportedHeader(QueuedMail Mail)
        {

            var part     = MessageOctets.ToText(Octets(Mail)).Split("\r\n--").Single(part => part.Contains("\r\nContent-Type: text/rfc822-headers\r\n"));
            var headers  = Headers(part.TrimStart('-')[(part.TrimStart('-').IndexOf("\r\n", StringComparison.Ordinal) + 2)..]);
            var content  = part[(part.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4)..];

            return headers.GetValueOrDefault("Content-Transfer-Encoding") == "quoted-printable"
                       ? MessageOctets.ToOctets(Regex.Replace(content.Replace("=\r\n", ""), "=([0-9A-F]{2})", match => ((Char) Convert.ToByte(match.Groups[1].Value, 16)).ToString()))
                       : MessageOctets.ToOctets(content);

        }

        #endregion


        #region R-21: a character XML has no place for

        [TestCase("a\u0001b.example",  "s1",        "a\uFFFDb.example", "s1",         TestName = "One message does not take the aggregate report with it: U+0001 in the d= of its signature")]
        [TestCase("signer.example",    "s\u001B1",  "signer.example",   "s\uFFFD1",   TestName = "One message does not take the aggregate report with it: ESC in the s= of its signature")]
        [TestCase("signer.example",    "s\uFFFF1",  "signer.example",   "s\uFFFD1",   TestName = "One message does not take the aggregate report with it: U+FFFF in the s= of its signature")]
        [TestCase("signer.example",    "a<b>&\"c",  "signer.example",   "a<b>&\"c",   TestName = "One message does not take the aggregate report with it: the markup of XML in the s= of its signature (a guard)")]
        [TestCase("b\u00FCcher.example", "\U0001F600", "b\u00FCcher.example", "\U0001F600", TestName = "One message does not take the aggregate report with it: a U-label and a character outside the BMP (a guard)")]
        [Description("R-21 - RFC 7489 §7.2.1: \"An attempt MUST be made to deliver an aggregate report to every remaining URI\" - of two messages one has a signature with a character no XML document has (XML 1.0 §2.2): both are reported, the character as U+FFFD")]
        public async Task One_message_does_not_take_the_aggregate_report_with_it(String Domain, String Selector, String ReportedDomain, String ReportedSelector)
        {

            using var reporter = new Reporter("v=DMARC1; p=reject; rua=mailto:dmarc@client.example");

            var queued = await reporter.Aggregate(await reporter.Evaluate(Letter()),
                                                  await reporter.Evaluate(SignedByNobody(Domain, Selector)));

            Assert.That(queued, Has.Count.EqualTo(1), "one aggregate report");

            var report = Xml(queued[0]);

            Assert.Multiple(() => {
                Assert.That(report.Descendants("count").   Sum   (count    => Int32.Parse(count.Value)),  Is.EqualTo(2));
                Assert.That(report.Descendants("dkim").    Select(dkim     => dkim.Element("domain")?.  Value).OfType<String>(),  Is.EqualTo(new[] { ReportedDomain }));
                Assert.That(report.Descendants("selector").Select(selector => selector.Value),                                    Is.EqualTo(new[] { ReportedSelector }));
            });

        }

        #endregion

        #region R-22, R-23: a failure report is 7-bit data

        [TestCase("Subject: Gr\u00FC\u00DFe",  TestName = "A failure report is 7-bit data: a UTF-8 Subject")]
        [TestCase("X-Padding: long",           TestName = "A failure report is 7-bit data: a header line of more than 998 octets")]
        [TestCase("X-Nul: a\0b",               TestName = "A failure report is 7-bit data: a NUL")]
        [TestCase("Subject: Greetings",        TestName = "A failure report is 7-bit data: a header in US-ASCII (a guard)")]
        [Description("R-22, R-23 - RFC 2045 §2.7: 7-bit data has \"998 octets or less between CRLF line separation sequences\", no octet above 127 and no NUL; RFC 6522 §4: headers that \"require encoding to make them legal 7-bit content ... MAY be encoded with quoted-printable\"; RFC 6591 §3.1: \"a copy of the entire header block from the original message\"")]
        public async Task A_failure_report_is_7_bit_data(String Field)
        {

            if (Field.EndsWith("long", StringComparison.Ordinal))
                Field += new String('x', 1200);

            using var reporter = new Reporter("v=DMARC1; p=reject; ruf=mailto:ruf@client.example");

            var message = Field + "\r\n" + Letter();
            var mail    = (await reporter.FailureReport(await reporter.Evaluate(message, Client: elsewhere), message)).Single();
            var header  = Encoding.UTF8.GetBytes(message[..(message.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 2)]);

            Assert.Multiple(() => {
                Assert.That(MessageOctets.Has8Bit (Octets(mail)),  Is.False, "an octet above 127");
                Assert.That(MessageOctets.IsBinary(Octets(mail)),  Is.False, "a line of more than 998 octets, or a NUL");
                Assert.That(ReportedHeader(mail),                  Is.EqualTo(header), "the header block of the message");
            });

        }


        [Test(Description = "R-22 (a guard) - a header that is 7-bit data is in the report as it was, readable without a decoder")]
        public async Task A_header_in_US_ASCII_is_not_encoded()
        {

            using var reporter = new Reporter("v=DMARC1; p=reject; ruf=mailto:ruf@client.example");

            var message = $"X-Padding: {new String('x', 987)}\r\n" + Letter();
            var mail    = (await reporter.FailureReport(await reporter.Evaluate(message, Client: elsewhere), message)).Single();

            Assert.Multiple(() => {
                Assert.That(mail.MessageContent,  Does.Not.Contain("Content-Transfer-Encoding"));
                Assert.That(mail.MessageContent,  Does.Contain("Content-Type: text/rfc822-headers\r\n\r\n" + message[..message.IndexOf("\r\n\r\n", StringComparison.Ordinal)]));
            });

        }


        [Test(Description = "R-22 - RFC 5965 §7.1, of message/feedback-report: \"\"7bit\" encoding is sufficient and MUST be used\" - the domains of the signature and of the reverse-path in A-labels, the local-part with \"\\x{HEXPOINT}\" (RFC 6533 §3)")]
        public async Task The_feedback_part_has_A_labels_and_US_ASCII()
        {

            using var reporter = new Reporter("v=DMARC1; p=reject; ruf=mailto:ruf@client.example; fo=0:d:s");

            var message    = SignedByNobody("b\u00FCcher.example", "s1");
            var evaluation = await reporter.Evaluate(message, MailFrom: "j\u00F6rg@b\u00FCcher.example") with { SpfResult = SPFResult.SoftFail, SpfRecord = "v=spf1 exists:\u00FC.example ~all" };
            var reports    = await reporter.FailureReport(evaluation, message, "j\u00F6rg@b\u00FCcher.example");

            var signature  = Feedback(reports.Single(mail => mail.MessageContent.Contains("Auth-Failure: signature")));
            var spf        = Feedback(reports.Single(mail => mail.MessageContent.Contains("Auth-Failure: spf")));

            Assert.Multiple(() => {
                Assert.That(reports,                                              Has.Count.EqualTo(3));
                Assert.That(reports.Any(mail => MessageOctets.Has8Bit(Octets(mail))),  Is.False);
                Assert.That(signature.GetValueOrDefault("DKIM-Domain"),             Is.EqualTo("xn--bcher-kva.example"));
                Assert.That(signature.GetValueOrDefault("DKIM-Identity"),           Is.EqualTo("@xn--bcher-kva.example"));
                Assert.That(signature.GetValueOrDefault("Authentication-Results"),  Does.EndWith(" header.d=xn--bcher-kva.example"));
                Assert.That(signature.GetValueOrDefault("Original-Mail-From"),      Is.EqualTo(@"<j\x{F6}rg@xn--bcher-kva.example>"));
                Assert.That(spf.      GetValueOrDefault("Authentication-Results"),  Does.EndWith(@" smtp.mailfrom=j\x{F6}rg@xn--bcher-kva.example"));
                Assert.That(spf.      GetValueOrDefault("SPF-DNS"),                 Is.EqualTo("txt : xn--bcher-kva.example : \"v=spf1 exists:\\\\x{FC}.example ~all\""));
            });

        }


        [TestCase('x',      TestName = "A word no line has room for is cut in the feedback part: letters")]
        [TestCase('"',      TestName = "A word no line has room for is cut in the feedback part: characters that become quoted-pairs")]
        [TestCase('\u00FC', TestName = "A word no line has room for is cut in the feedback part: characters outside US-ASCII")]
        [Description("R-23 - RFC 5322 §2.1.1: \"Each line of characters MUST be no more than 998 characters\" - a s= and an SPF record with a word of 1200 characters, where there is no white space to fold at")]
        public async Task A_word_no_line_has_room_for_is_cut_in_the_feedback_part(Char Character)
        {

            using var reporter = new Reporter("v=DMARC1; p=reject; ruf=mailto:ruf@client.example");

            var message    = SignedByNobody("signer.example", new String(Character, 1200));
            var evaluation = await reporter.Evaluate(message, Client: elsewhere) with { SpfRecord = $"v=spf1 {new String(Character, 1200)} -all" };
            var mail       = (await reporter.FailureReport(evaluation, message)).Single();
            var feedback   = Feedback(mail);

            Assert.Multiple(() => {
                Assert.That(MessageOctets.IsBinary(Octets(mail)),              Is.False);
                Assert.That(feedback.GetValueOrDefault("DKIM-Domain"),    Is.EqualTo("signer.example"));
                Assert.That(feedback.GetValueOrDefault("DKIM-Selector"),  Does.EndWith("..."));
                Assert.That(feedback.GetValueOrDefault("SPF-DNS"),        Does.StartWith("txt : client.example : \"v=spf1 ").And.EndWith("... -all\""));
            });

        }

        #endregion

    }

}
