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
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// RFC 6532 §3.7: a message is an internationalized one if "it contains 8-bit UTF-8 header
    /// values", or if "it contains 8-bit UTF-8 values in the header fields of body parts" - an
    /// attachment whose file name is written in UTF-8, as it is. What the submission client and
    /// the bounce make of the second kind. The findings C-32 and D-21 of SMTPConformanceTests.
    /// </summary>
    [TestFixture]
    public class Utf8PartHeadersTests
    {

        #region Messages

        internal static String[] Multipart(params String[] Part)

            => [ "From: app@client.example",
                 "To: you@next.example",
                 "Subject: parts",
                 "MIME-Version: 1.0",
                 "Content-Type: multipart/mixed; boundary=outer",
                 "",
                 "--outer",
                 "Content-Type: text/plain; charset=utf-8",
                 "Content-Transfer-Encoding: 8bit",
                 "",
                 "Grüße aus Köln",
                 "--outer",
                 .. Part,
                 "--outer--" ];

        internal static readonly String[] FileName       = Multipart("Content-Type: text/plain",
                                                                     "Content-Disposition: attachment; filename=\"Übung.txt\"",
                                                                     "",
                                                                     "text");

        private  static readonly String[] Folded         = Multipart("Content-Type: text/plain",
                                                                     "Content-Disposition: attachment;",
                                                                     " filename=\"Übung.txt\"",
                                                                     "",
                                                                     "text");

        private  static readonly String[] PartOfAPart    = Multipart("Content-Type: multipart/related; boundary=inner",
                                                                     "",
                                                                     "--inner",
                                                                     "Content-Description: Größe",
                                                                     "",
                                                                     "text",
                                                                     "--inner--");

        private  static readonly String[] TextOfAPart    = Multipart("Content-Type: text/plain; charset=utf-8",
                                                                     "Content-Transfer-Encoding: 8bit",
                                                                     "",
                                                                     "Content-Description: Größe");

        private  static readonly String[] NoHeader       = Multipart("",
                                                                     "Content-Description: Größe");

        private  static readonly String[] Encoded        = Multipart("Content-Type: text/plain",
                                                                     "Content-Disposition: attachment; filename*=UTF-8''%C3%9Cbung.txt",
                                                                     "",
                                                                     "Übung");

        private  static readonly String[] EmbeddedOnly   = Multipart("Content-Type: message/global",
                                                                     "Content-Transfer-Encoding: 8bit",
                                                                     "",
                                                                     "Subject: Grüße",
                                                                     "",
                                                                     "text");

        private  static readonly String[] AfterTheEnd    = [ .. Multipart("", "text"), "--outer", "Content-Description: Größe", "", "text" ];

        public static IEnumerable<TestCaseData> Messages(String Test)
        {

            TestCaseData Case(String Name, String[] Lines, Boolean Internationalized)
                => new TestCaseData(Lines, Internationalized).SetName($"{Test}: {Name}");

            yield return Case("the file name of an attachment",          FileName,      true);
            yield return Case("a file name on a continuation line",      Folded,        true);
            yield return Case("the description of a part of a part",     PartOfAPart,   true);
            yield return Case("not the text of a part",                  TextOfAPart,   false);
            yield return Case("not the text of a part without a header", NoHeader,      false);
            yield return Case("not a file name that is encoded",         Encoded,       false);
            yield return Case("not the header of an attached message",   EmbeddedOnly,  false);
            yield return Case("not what follows the last part",          AfterTheEnd,   false);

        }

        #endregion


        #region Submission

        [TestCaseSource(nameof(Messages), new Object[] { "UTF-8 in the header of a part needs SMTPUTF8" })]
        [Description("RFC 6531 §3.4: \"If the envelope or message being sent requires the capabilities of the SMTPUTF8 extension, the SMTPUTF8-aware SMTP client MUST supply the SMTPUTF8 parameter with the MAIL command\" (C-32)")]
        public void UTF_8_in_the_header_of_a_part_needs_SMTPUTF8(String[] Lines, Boolean Internationalized)

            => Assert.That(SMTPSubmissionClient.NeedsSmtpUtf8(new EMailEnvelop(EMail.Parse([ "From: app@client.example", "To: you@next.example", "Subject: x", "", "body" ])), Lines),
                           Is.EqualTo(Internationalized));

        #endregion

        #region Reports

        private static Encoding Octets(Boolean Latin1)
            => Latin1 ? Encoding.Latin1 : Encoding.UTF8;

        private static String Report(String[] Lines, DsnRet? Ret = null, Boolean AsText = false, Boolean Latin1 = false)
        {

            var generator   = new DsnGenerator(new SMTPServerConfig { Hostname = "relay.hermod.test" });
            var message     = String.Join("\r\n", Lines) + "\r\n";
            var recipients  = new[] { new DsnRecipient("bob@outbound.test", DsnAction.Failed, "5.1.1", DiagnosticCode: "smtp; 550 5.1.1 No such user") };

            return AsText
                       ? generator.Generate("sender@client.example", null, Ret, DateTimeOffset.UtcNow, message, recipients)
                       : Octets(Latin1).GetString(generator.GenerateOctets("sender@client.example", null, Ret, DateTimeOffset.UtcNow, Octets(Latin1).GetBytes(message), recipients));

        }


        [TestCaseSource(nameof(Messages), new Object[] { "A message with UTF-8 in the header of a part is returned as message/global" })]
        [Description("RFC 6532 §3.7 and RFC 6533 §4.2: a message with \"8-bit UTF-8 values in the header fields of body parts\" is a message/global message (D-21)")]
        public void A_message_with_UTF_8_in_the_header_of_a_part_is_returned_as_message_global(String[] Lines, Boolean Internationalized)
        {

            var type = $"\r\nContent-Type: {(Internationalized ? "message/global" : "message/rfc822")}\r\nContent-Transfer-Encoding: 8bit\r\n\r\nFrom: app@client.example\r\n";

            Assert.Multiple(() => {
                Assert.That(Report(Lines),                Does.Contain(type), "given as octets");
                Assert.That(Report(Lines, AsText: true),  Does.Contain(type), "given as text");
            });

        }


        [Test(Description = "The header section alone (RET=HDRS) is ASCII, whatever the parts have: text/rfc822-headers")]
        public void The_ASCII_header_of_such_a_message_is_returned_as_text_rfc822_headers()

            => Assert.That(Report(FileName, DsnRet.Hdrs), Does.Contain("\r\nContent-Type: text/rfc822-headers\r\n\r\nFrom: app@client.example\r\n").
                                                               And.Not.Contain("message/global"));


        [Test(Description = "RFC 6532 §3.7 is about UTF-8: a file name in ISO-8859-1 makes no message/global")]
        public void A_file_name_in_ISO_8859_1_makes_no_message_global()

            => Assert.That(Report(FileName, Latin1: true), Does.Contain("\r\nContent-Type: message/rfc822\r\n").
                                                                And.Contain("filename=\"Übung.txt\""));

        #endregion

        #region Limits

        /// <summary>
        /// The search goes no deeper than MimeMessage reads: a message nested without end is not
        /// followed without end.
        /// </summary>
        [TestCase( 10, true)]
        [TestCase(500, false)]
        public void Multiparts_are_looked_into_as_deep_as_MimeMessage_reads(Int32 Depth, Boolean Found)
        {

            var text = new StringBuilder("MIME-Version: 1.0\r\n");

            for (var i = 0; i < Depth; i++)
                text.Append($"Content-Type: multipart/mixed; boundary=b{i}x\r\n\r\n--b{i}x\r\n");

            text.Append("Content-Description: Größe\r\n\r\ntext\r\n");

            Assert.That(MimeMessage.HasUtf8InPartHeaders(Encoding.UTF8.GetBytes(text.ToString())), Is.EqualTo(Found));

        }

        #endregion

    }

}
