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

using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// Comments between the tokens of a Content-Type or Content-Disposition (RFC 2045 §5.1): "comments
    /// are allowed in accordance with RFC 822 rules for structured header fields" - before, inside and
    /// after a parameter, with a quoted-pair in them or a quotation mark (RFC 5322 §3.2.2).
    /// </summary>
    [TestFixture]
    public sealed class ParameterCommentTests
    {

        #region E-73: comments around the name of a parameter, and what is in them

        private const String RFC2045 = "RFC 2045 §5.1: \"comments are allowed in accordance with RFC 822 rules for structured header fields\", and §1: they \"have no semantic content and should be ignored during MIME processing\"; RFC 5322 §3.2.2: ccontent = ctext / quoted-pair / comment, ctext has a quotation mark and a semicolon";

        [TestCase("; charset=iso-8859-2 (Polish)")]
        [TestCase(" (text) ; charset=iso-8859-2")]
        [TestCase("; charset= (Polish) iso-8859-2")]
        [TestCase("; (Polish) charset=iso-8859-2")]
        [TestCase("; charset (Polish) =iso-8859-2")]
        [TestCase("; (x=y) charset=iso-8859-2")]
        [TestCase(" (a 21\" screen); charset=iso-8859-2")]
        [TestCase("; charset= (:-\\) Polish) iso-8859-2")]
        [Description(RFC2045 + " - the charset is the one the field names")]
        public void A_comment_does_not_take_the_charset(String Parameters)
        {

            var head    = Encoding.ASCII. GetBytes($"From: jane@example.org\r\nMIME-Version: 1.0\r\nContent-Type: text/plain{Parameters}\r\nContent-Transfer-Encoding: 8bit\r\n\r\n");
            var body    = (Byte[]) [ 0xA3, 0xF3, (Byte) 'd', 0xBC, 13, 10 ];
            var message = MimeMessage.Parse((Byte[]) [ .. head, .. body ]);

            Assert.That(message.TextBody?.GetText().TrimEnd(), Is.EqualTo("\u0141\u00F3d\u017A"));

        }


        [TestCase("; boundary=b (the boundary)")]
        [TestCase("; (made by a mailer) boundary=b")]
        [TestCase("; boundary (the boundary) = \"b\"")]
        [Description(RFC2045 + " - a multipart is read in its parts, by MimeMessage and by EMail")]
        public void A_comment_does_not_take_the_boundary(String Parameters)
        {

            String[] lines = [ "From: jane@example.org", "MIME-Version: 1.0", $"Content-Type: multipart/mixed{Parameters}", "",
                               "--b", "Content-Type: text/plain", "", "Text.",
                               "--b", "Content-Type: application/pdf", "Content-Disposition: attachment; filename=\"a.pdf\"", "", "%PDF",
                               "--b--", "" ];

            Assert.Multiple(() => {
                Assert.That(MimeMessage.Parse(Encoding.ASCII.GetBytes(String.Join("\r\n", lines))).Attachments,  Has.Count.EqualTo(1), "MimeMessage");
                Assert.That(EMail.      Parse(lines).Body?.NestedBodyparts.Count(),                             Is.EqualTo(2),        "EMail");
            });

        }


        [TestCase("attachment; filename=report.pdf (the report)")]
        [TestCase("(a file) attachment; filename=report.pdf")]
        [TestCase("attachment; filename=\"report.pdf\"; (octets) size=4")]
        [TestCase("attachment; (the report) filename=report.pdf")]
        [TestCase("attachment; filename (the report) = \"report.pdf\"")]
        [Description("RFC 2183 §2: Content-Disposition is a structured field, and RFC 822 comments may stand between its tokens (RFC 5322 §2.2.2, §3.2.2) - the file name is the one the field names")]
        public void A_comment_does_not_take_the_file_name(String Disposition)
        {

            var message = MimeMessage.Parse(Encoding.ASCII.GetBytes("From: jane@example.org\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n" +
                                                                    "--b\r\nContent-Type: text/plain\r\n\r\nText.\r\n" +
                                                                    $"--b\r\nContent-Type: application/pdf\r\nContent-Disposition: {Disposition}\r\n\r\n%PDF\r\n--b--\r\n"));

            Assert.That(message.Attachments.Select(attachment => attachment.FileName), Is.EqualTo(new[] { "report.pdf" }));

        }

        #endregion


        #region E-96: what looks like an encoded word in a boundary

        [TestCase("=?us-ascii?Q?=41?=")]
        [TestCase("=?utf-8?B?QUJD?=")]
        [TestCase("=_?=41?_=")]
        [TestCase("b")]
        [Description("E-96 - RFC 2047 §5 (3): \"An 'encoded-word' MUST NOT be used in parameter of a MIME Content-Type or Content-Disposition field\"; RFC 2046 §5.1.1 has \"=\" and \"?\" among the characters of a boundary - it is read as it stands")]
        public void A_boundary_is_not_decoded(String Boundary)
        {

            var message = Encoding.ASCII.GetBytes(String.Join("\r\n",
                              "From: jane@example.org", "MIME-Version: 1.0", $"Content-Type: multipart/mixed; boundary=\"{Boundary}\"", "",
                              $"--{Boundary}", "Content-Type: text/plain", "", "Text.",
                              $"--{Boundary}", "Content-Type: application/pdf", "Content-Disposition: attachment; filename=\"=?utf-8?Q?=C3=BC.pdf?=\"", "", "%PDF",
                              $"--{Boundary}--", ""));

            Assert.That(MimeMessage.Parse(message).Attachments.Select(attachment => attachment.FileName), Is.EqualTo(new[] { "\u00FC.pdf" }),
                        "one attachment, and its file name decoded all the same");

        }

        #endregion

    }

}
