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

using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// What <see cref="EMail.ToText"/> writes of the body of a message that <see cref="EMail.Parse"/> read - a
    /// message that is sent on, or stored, is written so: the parts as they were, a signed one above all
    /// (RFC 1847 §2.1), and a body whatever a line of the header section is like; and the blind copies of a
    /// message that is resent (RFC 5322 §3.6.6).
    /// </summary>
    [TestFixture]
    public sealed class EMailPartsWrittenBackTests
    {

        private static String[] Lines(String Message)
            => Message.Split("\r\n");

        private static IEnumerable<String> Body(IEnumerable<String> Message)
            => Message.SkipWhile(line => line.Length > 0).Skip(1);


        #region E-62: the parts of a message that is written back

        private const String Header     = "From: mary@example.net\r\nTo: john@example.org\r\nSubject: Hi\r\nMIME-Version: 1.0\r\n";
        private const String Signed     = Header + "Content-Type: multipart/signed; micalg=pgp-sha256;\r\n protocol=\"application/pgp-signature\"; boundary=s\r\n\r\n";
        private const String Signature  = "--s\r\nContent-Type: application/pgp-signature\r\n\r\nThe signature.\r\n";

        [TestCase(Signed + "--s\r\nX-Note: one\r\nContent-Type: text/plain\r\n\r\nSigned.\r\n"                 + Signature + "--s--", TestName = "The parts of a message are written back as they were read: a signed one with a field that is no Content- field")]
        [TestCase(Signed + "--s\r\nContent-Type: text/plain;\r\n charset=us-ascii\r\n\r\nSigned.\r\n"          + Signature + "--s--", TestName = "The parts of a message are written back as they were read: a signed one with a folded field")]
        [TestCase(Signed + "--s\r\ncontent-type:text/plain\r\n\r\nSigned.\r\n"                                 + Signature + "--s--", TestName = "The parts of a message are written back as they were read: a signed one without a space after the colon")]
        [TestCase(Signed + "--s\r\nContent-Type: text/plain\r\n\r\nSigned.\r\n"                                + Signature + "--s--\r\nAn epilogue.", TestName = "The parts of a message are written back as they were read: an epilogue")]
        [TestCase(Signed + "--s\r\nContent-Type: text/plain\r\n\r\nSigned.\r\n"                                + Signature + "--s--",                                                                         TestName = "The parts of a message are written back as they were read: a signed one with one field")]
        [TestCase(Header + "Content-Type: multipart/mixed; boundary=m\r\n\r\nA preamble.\r\n--m\r\n\r\nOne.\r\n--m\r\n\r\nTwo.\r\n--m--",                                                                   TestName = "The parts of a message are written back as they were read: two without a header, and a preamble")]
        [TestCase(Header + "Content-Type: text/plain\r\n\r\nText.\r\n\r\n  More.\r\n",                                                                                                                       TestName = "The parts of a message are written back as they were read: a text")]
        [Description("RFC 1847 §2.1: \"The entire contents of the multipart/signed container must be treated as opaque while it is in transit from an originator to a recipient. Intermediate message transfer agents must not alter the content of a multipart/signed in any way\", and the signature is over the body part \"including its MIME headers\": a header field less, or one on another line, and it is no signature of the part any more. MailSender and SMTPSubmissionClient send what EMail.ToText writes")]
        public void The_parts_of_a_message_are_written_back_as_they_were_read(String Message)

            => Assert.That(Body(EMail.Parse(Lines(Message)).ToText()),
                           Is.EqualTo(Body(Lines(Message))));

        #endregion

        #region E-63: a line in the header section that is no field

        [TestCase("From: mary@example.net\r\nA line that is none.\r\nContent-Type: text/html\r\n\r\nThe text.", TestName = "A line that is no header field does not take the body away: in the header section of the message")]
        [TestCase("From: mary@example.net\r\nContent-Type: multipart/mixed; boundary=m\r\n\r\n--m\r\nA line that is none.\r\nContent-Type: text/html\r\n\r\nThe text.\r\n--m--", TestName = "A line that is no header field does not take the body away: in the header section of a part")]
        [TestCase("From: mary@example.net\r\nX-A-Field:\r\nContent-Type: text/html\r\n\r\nThe text.",                                                                                                                           TestName = "A line that is no header field does not take the body away: a field with nothing in it")]
        [Description("RFC 5322 §2.1: \"The body is simply a sequence of characters that follows the header section and is separated from the header section by an empty line\" - whatever the lines before it are. How a line that is no field is read is no requirement: MimeMessage passes over it, and has the fields beside it and the body")]
        public void A_line_that_is_no_header_field_does_not_take_the_body_away(String Message)
        {

            var body = EMail.Parse(Lines(Message)).Body;
            var part = body.NestedBodyparts.FirstOrDefault() ?? body;

            Assert.Multiple(() => {
                Assert.That(part.Content,                   Is.EqualTo(new[] { "The text." }));
                Assert.That(part.ContentType?.ContentType,  Is.EqualTo(MailContentTypes.text_html));
            });

        }

        #endregion

        #region E-64: the blind copies of a message that is resent

        [TestCase("Resent-Bcc: secret@example.com",                            "secret")]
        [TestCase("resent-bcc: one@example.com,\r\n secret@example.com",       "secret")]
        [TestCase("Bcc: secret@example.com",                                   "secret")]
        [TestCase("Bcc: one@example.com,\r\n secret@example.com",              "secret")]
        [Description("RFC 5322 §3.6.6: \"The \"Resent-To:\", \"Resent-Cc:\", and \"Resent-Bcc:\" fields function identically to the \"To:\", \"Cc:\", and \"Bcc:\" fields, respectively, except that they indicate the recipients of the resent message\"; §3.6.3: Bcc \"contains addresses of recipients of the message whose addresses are not to be revealed to other recipients of the message\" - ToText(IncludeBcc: false) is what MailSender and SMTPSubmissionClient send to all of them")]
        public void The_blind_copies_are_not_in_what_is_sent(String Field, String Address)

            => Assert.That(String.Join("\r\n", EMail.Parse(Lines($"{Field}\r\nResent-To: open@example.com\r\nFrom: mary@example.net\r\nSubject: Hi\r\n\r\nText.")).ToText(IncludeBcc: false)),
                           Does.Not.Contain(Address).And.Contains("Resent-To: open@example.com").And.Contains("From: mary@example.net"));

        #endregion

    }

}
