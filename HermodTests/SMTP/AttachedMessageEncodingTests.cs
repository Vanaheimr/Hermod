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
using System.Text.RegularExpressions;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// A file whose media type is message/rfc822 - a saved .eml - attached as it is. RFC 2046 §5.2.1: "No
    /// encoding other than "7bit", "8bit", or "binary" is permitted for the body of a "message/rfc822" entity."
    /// E-70 is the same of the older builder's AddAttachment.
    /// </summary>
    [TestFixture]
    public sealed class AttachedMessageEncodingTests
    {

        #region E-91: a message attached as a file

        private static String Written(String ContentType)

            => Encoding.Latin1.GetString(
                   new MimeMessageBuilder {
                       From     = new MailboxAddress(null, "a@example.org"),
                       Subject  = "attached",
                       Body     = new MimeMultipart("mixed", [
                                      new MimeTextPart("See the message."),
                                      new MimeAttachment(Encoding.ASCII.GetBytes("From: <b@example.org>\r\nSubject: inner\r\n\r\nInner text.\r\n"), ContentType, "saved.eml")
                                  ])
                   }.ToBytes());


        [Test(Description = "RFC 2046 §5.2.1: \"No encoding other than \"7bit\", \"8bit\", or \"binary\" is permitted for the body of a \"message/rfc822\" entity\"; RFC 2045 §6.4: it is \"EXPRESSLY FORBIDDEN to use any encodings other than \"7bit\", \"8bit\", or \"binary\" with any composite media type\" - whether it goes out as a message, or as a file of another type, is the builder's choice")]
        public void A_message_attached_as_a_file_is_not_encoded_as_one()
        {

            var part = Regex.Match(Written("message/rfc822"), @"Content-Type: [^\r\n]*(\r\n[ \t][^\r\n]*)*\r\nContent-Transfer-Encoding: base64", RegexOptions.IgnoreCase).Value;

            Assert.That(part, Does.Not.Contain("message/rfc822"), part);

        }


        [TestCase("application/octet-stream",  TestName = "A file of any other type is base64: application/octet-stream")]
        [TestCase("application/pdf",           TestName = "A file of any other type is base64: application/pdf")]
        [Description("RFC 2045 §6.8: base64 is for arbitrary octets - of a discrete media type")]
        public void A_file_of_any_other_type_is_base64(String ContentType)
        {

            Assert.That(Written(ContentType), Does.Match($@"(?i)Content-Type: {Regex.Escape(ContentType)}[^\r\n]*(\r\n[ \t][^\r\n]*)*\r\nContent-Transfer-Encoding: base64"));

        }

        #endregion

    }

}
