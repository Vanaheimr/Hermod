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
    /// What the builders of an <see cref="EMail"/> - <see cref="TextEMailBuilder"/> here - write: the fields an
    /// application sets by their name, the date, message ids of other messages (RFC 5322 §2.2, §3.6), the
    /// transfer encoding of a multipart and of an attached message (RFC 2045 §6.2, RFC 2046 §5.2.1); and the
    /// name of the program in a read receipt (RFC 8098 §3.2.1).
    /// </summary>
    [TestFixture]
    public sealed class EMailBuilderHeaderTests
    {

        private static String[] Written(Action<TextEMailBuilder> Fill)
        {

            var builder = new TextEMailBuilder {
                              From           = new EMailAddress(SimpleEMailAddress.Parse("mary@example.net")),
                              Subject        = "Hi",
                              Text           = "Text.",
                              SecurityLevel  = EMailSecurity.none
                          };

            builder.To.Add(new EMailAddress(SimpleEMailAddress.Parse("john@example.org")));
            Fill(builder);

            return [.. String.Join("\r\n", builder.AsImmutable.ToText()).Split("\r\n")];

        }

        private static String[] HeaderSection(String[] Message)
            => [.. Message.TakeWhile(line => line.Length > 0)];

        private static String[] Named(String[] Message, String Name)
            => [.. HeaderSection(Message).Where(line => line.StartsWith(Name + ":", StringComparison.OrdinalIgnoreCase))];

        /// <summary>What is written - or null where it was refused.</summary>
        private static String[]? WrittenOrRefused(Action<TextEMailBuilder> Fill)
        {
            try                       { return Written(Fill); }
            catch (ArgumentException) { return null; }
        }


        #region E-65: a field that is set by its name

        [TestCase("Message-Id",   "<1@example.net>")]
        [TestCase("subject",      "Another one")]
        [TestCase("DATE",         "Fri, 1 Jan 2027 06:00:00 +0000")]
        [TestCase("from",         "other@example.net")]
        [TestCase("Subject",      "Another one")]
        [TestCase("Message-ID",   "<1@example.net>")]
        [Description("RFC 5322 §3.6: the maximum number of From, Date, Message-ID and Subject in a message is 1; a field name is the same one in any case (RFC 5234 §2.3: \"ABNF strings are case insensitive\") - which of the two values is written is no matter of this test")]
        public void A_field_set_by_its_name_is_written_once(String Name, String Value)

            => Assert.That(Named(Written(builder => builder.SetEMailHeader(Name, Value)), Name), Has.Length.EqualTo(1));


        [TestCase("bcc")]
        [TestCase("Bcc")]
        [Description("RFC 5322 §3.6.3: Bcc \"contains addresses of recipients of the message whose addresses are not to be revealed to other recipients of the message\" - the builder takes the field out, so that the message names none of them")]
        public void A_Bcc_set_by_its_name_is_taken_out(String Name)

            => Assert.That(Named(Written(builder => builder.SetEMailHeader(Name, "secret@example.com")), Name), Is.Empty);

        #endregion

        #region E-66: a message without a date

        [TestCase(true)]
        [TestCase(false)]
        [Description("RFC 5322 §3.6: \"The only required header fields are the origination date field and the originator address field(s)\" - Date may be null in the builder, and EMail.Date is the current time then")]
        public void A_message_has_a_date(Boolean SetToNull)

            => Assert.That(Named(Written(builder => { if (SetToNull) builder.Date = null; }), "Date"), Has.Length.EqualTo(1));

        #endregion

        #region E-67: the value of a field

        [TestCase("X-Note",            "one\r\nX-Evil: two")]
        [TestCase("X-Note",            "one\nX-Evil: two")]
        [TestCase("X-Note",            "gr\u00FCn")]
        [TestCase("Content-Language",  "de\r\nX-Evil: two")]
        [TestCase("X-Note",            "one")]
        [TestCase("X-Note",            "one\r\n two")]
        [TestCase("Content-Language",  "de, en")]
        [Description("RFC 5322 §2.2: \"A field body may be composed of printable US-ASCII characters as well as the space (SP, ASCII value 32) and horizontal tab (HTAB, ASCII value 9) characters (together known as the white space characters, WSP). A field body MUST NOT include CR and LF except when used in \"folding\" and \"unfolding\"\" - to refuse such a value is right as well")]
        public void The_value_of_a_field_is_written_in_US_ASCII_and_in_its_field(String Name, String Value)
        {

            var message = WrittenOrRefused(builder => {
                              if (Name == "Content-Language")
                                  builder.ContentLanguage = Value;
                              else
                                  builder.SetEMailHeader(Name, Value);
                          });

            if (message is null)
            {
                Assert.That(Value, Does.Contain("\nX-Evil"));
                return;
            }

            Assert.Multiple(() => {
                Assert.That(Named(message, Name),                                                        Has.Length.EqualTo(1));
                Assert.That(HeaderSection(message).SelectMany(line => line.Split('\n')).
                                                   Any(line => line.StartsWith("X-Evil")),               Is.False);
                Assert.That(String.Join("\r\n", HeaderSection(message)).All(Char.IsAscii),               Is.True);
            });

        }


        [TestCase(true)]
        [TestCase(false)]
        [Description("RFC 5322 §2.1.1: \"Each line of characters MUST be no more than 998 characters, and SHOULD be no more than 78 characters, excluding the CRLF\" - a value with spaces can be folded (§2.2.3)")]
        public void A_long_value_of_a_field_is_folded(Boolean Long)

            => Assert.That(Written(builder => builder.SetEMailHeader("X-Note", String.Join(' ', Enumerable.Repeat("word", Long ? 300 : 3)))).
                               Max(line => line.Length),
                           Is.LessThanOrEqualTo(998));

        #endregion

        #region E-68: the message ids of other messages

        [TestCase("<a b@example.net>")]
        [TestCase("<J\u00F6rg@example.net>")]
        [TestCase("<1@example.net>")]
        [TestCase("<1@[192.0.2.1]>")]
        [Description("RFC 5322 §3.6.4: in-reply-to = \"In-Reply-To:\" 1*msg-id CRLF, references = \"References:\" 1*msg-id CRLF, msg-id = [CFWS] \"<\" id-left \"@\" id-right \">\" [CFWS], id-left = dot-atom-text / obs-id-left - Message_Id reads the one of the message answered, whatever is in it")]
        public void An_answer_names_msg_ids_only(String MessageId)
        {

            var id       = EMail.Parse([ "From: john@example.org", $"Message-ID: {MessageId}", "", "Text." ]).MessageId;
            var message  = Written(builder => {
                               builder.Reference = id;
                               if (id.HasValue)
                                   builder.References.Add(id.Value);
                           });

            foreach (var line in Named(message, "In-Reply-To").Concat(Named(message, "References")))
                Assert.That(line[(line.IndexOf(':') + 1)..].Trim(), Does.Match(@"^<[!-;=?-~]+@[!-;=?-~]+>$"));

            if (MessageId.StartsWith("<1@"))
                Assert.That(Named(message, "In-Reply-To"), Has.Length.EqualTo(1));

        }

        #endregion

        #region E-69: the transfer encoding of a multipart

        [TestCase("8bit",    "gr\u00FCn",   "8bit")]
        [TestCase("binary",  "gr\u00FCn",   "binary")]
        [TestCase("7bit",    "green",       "7bit")]
        [TestCase("base64",  "Z3LDvG4=",    "7bit")]
        [Description("RFC 2045 §6.2: \"The proper Content-Transfer-Encoding label must always be used. Labelling unencoded data containing 8bit characters as \"7bit\" is not allowed, nor is labelling unencoded non-line-oriented data as anything other than \"binary\" allowed\" - of a multipart, what it says holds for its parts")]
        public void A_multipart_has_the_transfer_encoding_of_its_parts(String TransferEncoding, String Content, String Expected)
        {

            var message = Written(builder => builder.Attachments.Add(new EMailBodypart(_ => new MailContentType(MailContentTypes.text_plain) { CharSet = "utf-8" },
                                                                                        TransferEncoding,
                                                                                        Content: [ Content ])));

            Assert.That(MimeMessage.Parse(Encoding.UTF8.GetBytes(String.Join("\r\n", message))).Root.ContentTransferEncoding, Is.EqualTo(Expected));

        }

        #endregion

        #region E-70: a message that is attached

        [TestCase("Subject: Attached\r\n\r\nText.\r\n")]
        [TestCase("Subject: Attached\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\ngr\u00FCn\r\n")]
        [Description("RFC 2046 §5.2.1: \"No encoding other than \"7bit\", \"8bit\", or \"binary\" is permitted for the body of a \"message/rfc822\" entity\"")]
        public void An_attached_message_is_not_encoded(String Attached)
        {

            var message  = Written(builder => builder.AddAttachment(Encoding.UTF8.GetBytes(Attached), "attached.eml", MailContentTypes.message_rfc822));
            var part     = MimeMessage.Parse(Encoding.UTF8.GetBytes(String.Join("\r\n", message))).Root.Children[1];

            Assert.Multiple(() => {
                Assert.That(part.ContentType.MimeType,       Is.EqualTo("message/rfc822"));
                Assert.That(part.ContentTransferEncoding,    Is.AnyOf("7bit", "8bit", "binary"));
                Assert.That(part.EmbeddedMessage?.Subject,   Is.EqualTo("Attached"));
            });

        }


        [Test]
        [Description("RFC 2045 §6.8: what is no message goes in base64, as before")]
        public void An_attached_file_is_in_base64()
        {

            var message  = Written(builder => builder.AddAttachment([ 0, 13, 10, 255 ], "data.bin", MailContentTypes.application_octet__stream));
            var part     = MimeMessage.Parse(Encoding.UTF8.GetBytes(String.Join("\r\n", message))).Root.Children[1];

            Assert.Multiple(() => {
                Assert.That(part.ContentTransferEncoding,    Is.EqualTo("base64"));
                Assert.That(part.GetContent(),               Is.EqualTo(new Byte[] { 0, 13, 10, 255 }));
            });

        }

        #endregion

        #region K-24: the program a read receipt names

        private const String Request = "From: mary@example.net\r\nMessage-ID: <1@example.net>\r\nDisposition-Notification-To: mary@example.net\r\nSubject: Hi\r\n\r\nText.\r\n";

        private static String? Receipt(Boolean OfEMail, String Product)
        {
            try
            {
                return OfEMail
                           ? String.Join("\r\n", EMail.Parse(Request.Split("\r\n")).CreateReadReceipt(new EMailAddress(SimpleEMailAddress.Parse("john@example.org")), ReportingUAProduct: Product)!.ToText())
                           : Encoding.Latin1.GetString(DispositionNotification.Build(MimeMessage.Parse(Encoding.ASCII.GetBytes(Request)), new MailboxAddress(null, "john@example.org"), Product, DateTimeOffset.UtcNow).ToBytes());
            }
            catch (ArgumentException)
            {
                return null;
            }
        }

        [TestCase(true,  "Mailer\r\nX-Evil: two")]
        [TestCase(true,  "B\u00FCrofix 1")]
        [TestCase(false, "Mailer\r\nX-Evil: two")]
        [TestCase(false, "B\u00FCrofix 1")]
        [TestCase(true,  "Mailer 1.0")]
        [TestCase(false, "Mailer 1.0")]
        [Description("RFC 8098 §3.2.1: reporting-ua-field = \"Reporting-UA\" \":\" OWS ua-name OWS [ \";\" OWS ua-product OWS ], ua-product = *([FWS] text) - text is US-ASCII without CR and LF (RFC 5322 §3.5); to refuse such a name is right as well")]
        public void The_Reporting_UA_of_a_read_receipt_is_one_field_in_US_ASCII(Boolean OfEMail, String Product)
        {

            var receipt = Receipt(OfEMail, Product);

            if (receipt is null)
            {
                Assert.That(Product, Is.Not.EqualTo("Mailer 1.0"));
                return;
            }

            var lines = receipt.Split("\r\n");

            Assert.Multiple(() => {
                Assert.That(lines.Count(line => line.StartsWith("Reporting-UA: example.org; ")),  Is.EqualTo(1));
                Assert.That(lines.Any  (line => line.StartsWith("X-Evil")),                       Is.False);
                Assert.That(lines.First(line => line.StartsWith("Reporting-UA:")).All(Char.IsAscii), Is.True);
            });

        }

        #endregion

        #region E-83: a message without a To, or without a Subject

        [TestCase("no To, blind copies alone")]
        [TestCase("no To, a Cc")]
        [TestCase("no Subject")]
        [TestCase("all of them")]
        [Description("RFC 5322 §3.6: \"The only required header fields are the origination date field and the originator address field(s). All other header fields are syntactically optional\" - a letter to many, none of whom is to know of the others, has no To")]
        public void A_message_needs_a_From_and_a_Date_alone(String Case)
        {

            var bcc      = new EMailAddress(SimpleEMailAddress.Parse("blind@example.org"));
            var builder  = new TextEMailBuilder {
                               From           = new EMailAddress(SimpleEMailAddress.Parse("mary@example.net")),
                               Text           = "Text.",
                               SecurityLevel  = EMailSecurity.none
                           };

            if (Case != "no Subject")      builder.Subject = "Hi";
            if (!Case.StartsWith("no To")) builder.To. Add(new EMailAddress(SimpleEMailAddress.Parse("john@example.org")));
            if (Case == "no To, a Cc")     builder.Cc. Add(new EMailAddress(SimpleEMailAddress.Parse("john@example.org")));
            builder.Bcc.Add(bcc);

            EMail? mail  = null;
            Assert.That(() => { mail = builder.AsImmutable; }, Throws.Nothing);

            var lines    = String.Join("\r\n", mail!.ToText(IncludeBcc: false)).Split("\r\n");

            Assert.Multiple(() => {
                Assert.That(Named(lines, "To"),                      Has.Length.EqualTo(Case.StartsWith("no To") ? 0 : 1));
                Assert.That(Named(lines, "From"),                    Has.Length.EqualTo(1));
                Assert.That(Named(lines, "Date"),                    Has.Length.EqualTo(1));
                Assert.That(Named(lines, "Subject").Where(line => line.Trim() == "Subject:"), Is.Empty);
                Assert.That(String.Join(' ', lines),                 Does.Not.Contain("blind@"));
                Assert.That(new EMailEnvelop((AbstractEMail.Builder) builder).RcptTo.Select(recipient => recipient.Address.ToString()), Does.Contain("blind@example.org"));
            });

        }

        #endregion

    }

}
