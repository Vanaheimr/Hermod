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

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// What an attached file says it is: AddAttachment, and the media type of a part that is
    /// attached again.
    /// </summary>
    [TestFixture]
    public sealed class AttachmentTypeTests
    {

        private static MimePart Attached(Func<TextEMailBuilder, TextEMailBuilder> Attach)
        {

            EMail mail = Attach(new TextEMailBuilder {
                                    From     = EMailAddress.Parse("mary@example.net"),
                                    To       = EMailAddress.Parse("john@example.org")!,
                                    Subject  = "See attached",
                                    Text     = "See attached."
                                });

            return MimeMessage.Parse(Encoding.UTF8.GetBytes(String.Join("\r\n", mail.ToText()))).Root.Children[1];

        }

        private static readonly Byte[] Pdf = [ .. "%PDF-1.7\n%"u8, 0xE2, 0xE3, 0xCF, 0xD3, .. "\n1 0 obj\r<<>>\nendobj\n"u8 ];


        #region E-81: a file that is no text

        private static IEnumerable<TestCaseData> Files()
        {
            yield return new TestCaseData(Pdf,                                                         false).SetName("A file that is no text is not attached as one: a PDF");
            yield return new TestCaseData(new Byte[] { 0x89, 0x50, 0x4E, 0x47, 13, 10, 26, 10, 0, 0 }, false).SetName("A file that is no text is not attached as one: a PNG");
            yield return new TestCaseData(Encoding.Latin1.GetBytes("Gr\u00FC\u00DFe\r\n"),             false).SetName("A file that is no text is not attached as one: a text that is not UTF-8, as it would say");
            yield return new TestCaseData(Encoding.UTF8.GetBytes("Gr\u00FC\u00DFe\r\n"),               true). SetName("A file that is no text is not attached as one: a text in UTF-8 (a guard)");
        }

        [TestCaseSource(nameof(Files))]
        [Description("RFC 2046 §4.1.1: \"any occurrence of CRLF in MIME \"text\" MUST represent a line break. Use of CR and LF outside of line break sequences is also forbidden\"; §4.5.1: \"The \"octet-stream\" subtype is used to indicate that a body contains arbitrary binary data\" - AddAttachment with the file and its name alone calls it text/plain; charset=\"utf-8\", and a reader that takes it at its word converts its line breaks and its characters")]
        public void A_file_that_is_no_text_is_not_attached_as_one(Byte[] File, Boolean IsText)
        {

            var part = Attached(builder => builder.AddAttachment(File, "attached"));

            Assert.Multiple(() => {
                Assert.That(part.ContentType.MimeType,  IsText ? Is.EqualTo("text/plain") : (NUnit.Framework.Constraints.IResolveConstraint) Does.Not.StartWith("text/"));
                Assert.That(part.GetContent(),          Is.EqualTo(File));
            });

        }

        #endregion

        #region E-82: a media type that is none

        [Test]
        [Description("RFC 2045 §5.1: content := \"Content-Type\" \":\" type \"/\" subtype - \"unknown\" alone is no media type, and §5.2 has a part with a Content-Type that is syntactically invalid taken for text/plain")]
        public void A_file_of_an_unknown_type_has_a_media_type()

            => Assert.That(Attached(builder => builder.AddAttachment(Pdf, "a.pdf", MailContentTypes.unknown)).Headers.Get("Content-Type"),
                           Does.Match("^application/octet-stream(;|$)"));


        [TestCase("application/pdf")]
        [TestCase("application/pdf; name=\"a.pdf\"")]
        [TestCase("application/vnd.ms-excel")]
        [TestCase("application/pgp-signature")]
        [Description("RFC 2045 §5.1 - the Content-Type of a part that was read, and is put into another message: MailContentType has the types it knows, and writes \"unknown\" for any other, though it kept what was there")]
        public void A_media_type_that_was_read_is_written_as_one(String ContentType)

            => Assert.That(MailContentType.Parse(ContentType)?.ToString().Split(';')[0], Is.EqualTo(ContentType.Split(';')[0]));

        #endregion

    }

}
