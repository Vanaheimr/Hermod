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

using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// Messages that are not quite what one expects, and what is made of them: comments with
    /// quotation marks in an address list, a Message-ID that is no msg-id, a zone .NET has no
    /// offset for, 8-bit data in a multipart, a From without a mailbox, a multipart without its
    /// end.
    /// </summary>
    [TestFixture]
    public class UnusualMessageTests
    {

        #region Setup

        private static readonly String[] JoeAndBob = [ "joe@example.org", "bob@example.org" ];

        private static MimeMessage Received(String Header)
            => MimeMessage.Parse(Encoding.UTF8.GetBytes($"From: Mary <mary@example.net>\r\n{Header}Subject: A question\r\n\r\nText.\r\n"));

        private static EMail Parsed(String Message)
            => EMail.Parse(Message.Split("\r\n"));

        private static String[] Texts(EMailBodypart Part)
            => [ .. Part.NestedBodyparts.Select(part => String.Join("|", part.MailBody)) ];

        #endregion


        #region Comments in an address list

        // RFC 5322 §3.2.2: in a comment a quotation mark is ctext, and "\(" one character.
        [TestCase("joe@example.org (6'2\" tall), bob@example.org")]
        [TestCase("Joe (the \"man) <joe@example.org>, bob@example.org")]
        [TestCase("joe@example.org (a \\( b), bob@example.org")]
        [TestCase("joe@example.org (smile :-\\)), bob@example.org")]
        [TestCase("joe@example.org (\"Joe, the man\"), bob@example.org")]
        [TestCase("joe@example.org (Joe (the man), Jr.), bob@example.org")]
        [TestCase("\"Joe, (the \\\" man\" <joe@example.org>, bob@example.org")]
        public void A_comment_swallows_no_mailbox(String To)

            => Assert.Multiple(() => {
                   Assert.That(MailboxAddress.ParseList(To).Select(mailbox => mailbox.Address),  Is.EqualTo(JoeAndBob));
                   Assert.That(MailAddressParser.ParseAddressList(To),                                Is.EqualTo(JoeAndBob));
               });

        [TestCase("joe@example.org (Joe \\(JM\\) Doe)",      "Joe (JM) Doe")]
        [TestCase("joe@example.org (Joe (JM) Doe)",          "Joe (JM) Doe")]
        [TestCase("joe@example.org (:-\\))",                 ":-)")]
        [TestCase("joe@example.org (6'2\" tall)",            "6'2\" tall")]
        [TestCase("joe@example.org (=?UTF-8?Q?J=C3=B6rg?=)", "Jörg")]
        [TestCase("\"a(b)c\"@example.org",                   null)]
        public void A_name_in_a_comment_is_what_the_parentheses_enclose(String Mailbox, String? Name)

            => Assert.That(MailboxAddress.Parse(Mailbox)?.Name, Is.EqualTo(Name));

        #endregion

        #region A Message-ID that is no msg-id

        [TestCase("Message-ID: <20261230.12345>\r\n",                                       null)]
        [TestCase("Message-ID: 20261230.12345\r\n",                                         null)]
        [TestCase("Message-ID: <a b@example.net>\r\n",                                      null)]
        [TestCase("Message-ID: <Jörg@example.net>\r\n",                                     null)]
        [TestCase("References: <1@example.net> <12345>\r\nMessage-ID: <2@example.net>\r\n", "<1@example.net> <2@example.net>")]
        public void An_answer_names_the_message_ids_that_are_some(String Header, String? References)
        {

            var original = Received(Header);
            var builder  = new MimeMessageBuilder {
                               From     = new MailboxAddress(null, "john@example.org"),
                               Subject  = "Re: A question",
                               Body     = new MimeTextPart("An answer.\r\n")
                           };

            builder.InReplyTo. AddRange(MailReplies.InReplyTo (original));
            builder.References.AddRange(MailReplies.References(original));

            Assert.That(MimeMessage.Parse(builder.ToBytes()).Headers.Get("References"), Is.EqualTo(References));

        }

        [Test]
        public void A_Message_ID_of_ones_own_that_is_none_is_refused()
        {

            var builder = new MimeMessageBuilder {
                              From       = new MailboxAddress(null, "john@example.org"),
                              Body       = new MimeTextPart("Hello.\r\n"),
                              MessageId  = "12345"
                          };

            Assert.That(() => builder.ToBytes(), Throws.ArgumentException);

        }

        #endregion

        #region A zone of more than 14 hours

        [TestCase("Thu, 31 Dec 2026 10:00:00 +1500",  "2026-12-30T19:00:00", true)]
        [TestCase("Thu, 31 Dec 2026 10:00:00 -2330",  "2027-01-01T09:30:00", true)]
        [TestCase("Thu, 31 Dec 2026 10:00:00 +1400",  "2026-12-30T20:00:00", false)]
        public void A_date_with_a_zone_NET_has_no_offset_for_is_read_as_UTC(String Date, String Utc, Boolean AsUtc)
        {

            Assert.That(MimeDate.TryParse(Date, out var date), Is.True);

            Assert.Multiple(() => {
                Assert.That(date.UtcDateTime.ToString("s", System.Globalization.CultureInfo.InvariantCulture),  Is.EqualTo(Utc));
                Assert.That(date.Offset == TimeSpan.Zero,                                                       Is.EqualTo(AsUtc));
            });

        }

        #endregion

        #region A multipart, and what is in it

        private static readonly Byte[] EightBit  = Encoding.UTF8. GetBytes("From: mary@example.net\r\nSubject: Hi\r\nContent-Transfer-Encoding: 8bit\r\n\r\nGrüße\r\n");
        private static readonly Byte[] SevenBit  = Encoding.ASCII.GetBytes("From: mary@example.net\r\nSubject: Hi\r\n\r\nHello\r\n");
        private static readonly Byte[] Binary    = Encoding.ASCII.GetBytes("From: mary@example.net\r\nSubject: Hi\r\n\r\n" + new String('x', 1200) + "\r\n");

        // RFC 2045 §6.2: "Labelling unencoded data containing 8bit characters as "7bit" is not allowed".
        [Test]
        public void A_multipart_says_what_its_parts_are()
        {

            static String Encoding(params MimeEntity[] Parts)
                => MimeMessage.Parse(new MimeMultipart("mixed", Parts).ToBytes()).Root.ContentTransferEncoding;

            var eightBit = new MimeAttachedMessage(EightBit);

            Assert.Multiple(() => {
                Assert.That(Encoding(new MimeTextPart("Grüße"), new MimeAttachedMessage(SevenBit)),            Is.EqualTo("7bit"));
                Assert.That(Encoding(new MimeTextPart("Hello"), eightBit),                                     Is.EqualTo("8bit"));
                Assert.That(Encoding(new MimeMultipart("mixed", [ eightBit ]), new MimeTextPart("Hello")),     Is.EqualTo("8bit"));
                Assert.That(Encoding(new MimeRawEntity(EightBit)),                                             Is.EqualTo("8bit"));
                Assert.That(Encoding(eightBit, new MimeAttachedMessage(Binary)),                               Is.EqualTo("binary"));
            });

        }

        [Test]
        public void An_attached_message_with_ISO_8859_1_in_its_header_is_no_message_global()
        {

            const String message = "From: mary@example.net\r\nSubject: Grüße\r\n\r\nHello\r\n";

            Assert.Multiple(() => {
                Assert.That(new MimeAttachedMessage(Encoding.Latin1.GetBytes(message)).IsGlobal,            Is.False);
                Assert.That(new MimeAttachedMessage(Encoding.Latin1.GetBytes(message)).TransferEncoding,    Is.EqualTo("8bit"));
                Assert.That(new MimeAttachedMessage(Encoding.UTF8.  GetBytes(message)).IsGlobal,            Is.True);
            });

        }

        #endregion

        #region EMail.Parse: a From without a mailbox

        [TestCase("From: The automatic system:;",        null)]
        [TestCase("From: undisclosed",                   null)]
        [TestCase("From:",                               null)]
        [TestCase("From: The team: mary@example.net;",   "mary@example.net")]
        public void A_mail_whose_From_names_no_mailbox_is_read(String From, String? Address)
        {

            var mail = Parsed($"{From}\r\nSubject: Hi\r\n\r\nText.");

            Assert.Multiple(() => {
                Assert.That(mail.Subject,                    Is.EqualTo("Hi"));
                Assert.That(mail.From?.Address.ToString(),   Is.EqualTo(Address));
            });

        }

        #endregion

        #region EMail.Parse: a multipart without its end, and after it

        [TestCase("--b\r\n\r\none\r\n--b\r\n\r\ntwo",                                                     "one,two")]
        [TestCase("--b\r\n\r\none\r\n--b\r\n\r\ntwo\r\n--b--",                                            "one,two")]
        [TestCase("--b\r\n\r\none\r\n--b--\r\nThe epilogue.\r\n--b\r\n\r\nafter the end\r\n--b--\r\n",    "one")]
        [TestCase("--b--\r\nThe epilogue.",                                                               "")]
        [TestCase("No delimiter at all.",                                                                 "")]
        public void The_parts_of_a_multipart_are_those_before_its_end(String Body, String Parts)

            => Assert.That(String.Join(",", Texts(Parsed($"From: mary@example.net\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n{Body}").Body)),
                           Is.EqualTo(Parts));

        [Test]
        public void The_delimiter_of_the_outer_multipart_ends_an_inner_one_that_is_not_closed()
        {

            var mail = Parsed("From: mary@example.net\r\nContent-Type: multipart/mixed; boundary=outer\r\n\r\n" +
                              "--outer\r\nContent-Type: multipart/mixed; boundary=inner\r\n\r\n--inner\r\n\r\none\r\n--inner\r\n\r\ntwo\r\n" +
                              "--outer\r\n\r\nthree\r\n--outer--\r\n");

            Assert.Multiple(() => {
                Assert.That(mail.Body.NestedBodyparts.Count(),           Is.EqualTo(2));
                Assert.That(Texts(mail.Body.NestedBodyparts.First()),    Is.EqualTo(new[] { "one", "two" }));
            });

        }

        [TestCase("",                              "message/rfc822")]
        [TestCase("Content-Type: text/plain\r\n",  "text/plain")]
        public void A_part_of_a_digest_is_a_message_by_default(String PartHeader, String MediaType)

            => Assert.That(Parsed($"From: mary@example.net\r\nContent-Type: multipart/digest; boundary=b\r\n\r\n--b\r\n{PartHeader}\r\nSubject: One\r\n\r\nText.\r\n--b--").
                               Body.NestedBodyparts.Single().ContentType!.ToString(),
                           Does.StartWith(MediaType));

        #endregion

    }

}
