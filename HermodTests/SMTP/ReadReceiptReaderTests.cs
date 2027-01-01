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

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// Read receipts where the reader, or the message read, is unusual: when none may be sent
    /// (RFC 8098 §2.1, §2.2), a Message-ID that is no msg-id (§3.2.5), a reader whose name needs
    /// quotes or encoded words, and one whose address is internationalized (RFC 6533 §5).
    /// </summary>
    [TestFixture]
    public class ReadReceiptReaderTests
    {

        #region Setup

        private static MimeMessage Received(params String[] Fields)
            => MimeMessage.Parse(Encoding.UTF8.GetBytes(String.Join("\r\n", [ "From: mary@example.net", "Disposition-Notification-To: mary@example.net", .. Fields, "", "Text." ])));

        private static EMail Mail(params String[] Fields)
            => EMail.Parse([ "From: mary@example.net", "Disposition-Notification-To: mary@example.net", .. Fields, "", "Text." ]);

        private static EMailAddress Reader(String Address, String? Name = null)
            => new (SimpleEMailAddress.Parse(Address), Name);

        private static String Text(EMail? Mail)
            => String.Join("\r\n", Mail!.ToText());

        private static MimePart Root(EMail? Mail)
            => MimeMessage.Parse(Encoding.UTF8.GetBytes(Text(Mail))).Root;

        #endregion


        #region When none may be sent

        [TestCase("Content-Type: multipart/report; report-type=disposition-notification; boundary=b",                false)]
        [TestCase("Content-Type: multipart/report; report-type=delivery-status; boundary=b",                         true)]
        [TestCase("Disposition-Notification-Options: signed-receipt=required,pkcs7-signature",                       false)]
        [TestCase("Disposition-Notification-Options: a=optional,x; signed-receipt = REQUIRED , pkcs7-signature",     false)]
        [TestCase("Disposition-Notification-Options: signed-receipt=optional,pkcs7-signature",                       true)]
        [TestCase("Disposition-Notification-Options: a=optional,required; b=optional,\"x; c=required,y\"",           true)]
        public void A_receipt_that_must_not_be_sent_is_not_asked_for(String Field, Boolean Asks)
        {

            var message = Received(Field);

            Assert.Multiple(() => {

                Assert.That(DispositionNotification.RequestedBy(message) is not null,                 Is.EqualTo(Asks));
                Assert.That(Mail(Field).CreateReadReceipt(Reader("john@example.org")) is not null,    Is.EqualTo(Asks));

                Assert.That(() => DispositionNotification.Build(message, new MailboxAddress(null, "john@example.org"), "Test", DateTimeOffset.UnixEpoch),
                            Asks ? Throws.Nothing : Throws.ArgumentException);

            });

        }

        #endregion

        #region A Message-ID that is no msg-id

        [TestCase("Message-ID: <1@example.net>",         "<1@example.net>")]
        [TestCase("Message-ID: <20261230.12345>",        "<20261230.12345>")]
        [TestCase("Message-ID: 20261230.12345",          "20261230.12345")]
        [TestCase("Message-ID: <a b@example.net>",       "<a b@example.net>")]
        [TestCase("Message-ID: <Jörg@example.net>",      null)]
        [TestCase("Subject: Hi",                         null)]
        public void The_Original_Message_ID_is_the_one_the_message_has(String Field, String? OriginalMessageId)
        {

            var text = Encoding.ASCII.GetString(DispositionNotification.Build(Received(Field), new MailboxAddress(null, "john@example.org"), "Test", DateTimeOffset.UnixEpoch).ToBytes());

            Assert.That(text.Split("\r\n").FirstOrDefault(line => line.StartsWith("Original-Message-ID:", StringComparison.Ordinal)),
                        Is.EqualTo(OriginalMessageId is null ? null : $"Original-Message-ID: {OriginalMessageId}"));

        }

        #endregion

        #region The name of the reader

        [TestCase("Doe, John")]
        [TestCase("Jörg Müller")]
        [TestCase("John (Sales)")]
        [TestCase("John Doe")]
        public void The_From_names_the_reader(String Name)
        {

            var text = Text(Mail("Subject: Hi").CreateReadReceipt(Reader("john@example.org", Name)));

            Assert.Multiple(() => {
                Assert.That(text.All(Char.IsAscii),                                  Is.True);
                Assert.That(MimeMessage.Parse(Encoding.ASCII.GetBytes(text)).From,   Is.EqualTo(new[] { new MailboxAddress(Name, "john@example.org") }));
            });

        }

        [Test]
        public void A_line_break_in_the_name_of_the_reader_begins_no_field()

            => Assert.That(MimeMessage.Parse(Encoding.ASCII.GetBytes(Text(Mail("Subject: Hi").CreateReadReceipt(Reader("john@example.org", "John\r\nBcc: eve@example.net"))))).Headers.Get("Bcc"),
                           Is.Null);

        #endregion

        #region An internationalized reader, and message

        [Test]
        public void An_internationalized_reader_is_reported_in_a_global_notification()
        {

            var root          = Root(Mail("Subject: Hi").CreateReadReceipt(Reader("jörg@bücher.test", "Jörg")));
            var notification  = root.Children[1];

            Assert.Multiple(() => {
                Assert.That(root.ContentTransferEncoding,                      Is.EqualTo("8bit"));
                Assert.That(root.Children[0].ContentTransferEncoding,          Is.EqualTo("8bit"));
                Assert.That(notification.ContentType.MimeType,                 Is.EqualTo("message/global-disposition-notification"));
                Assert.That(notification.ContentTransferEncoding,              Is.EqualTo("8bit"));
                Assert.That(notification.GetText(),                            Does.Contain("Final-Recipient: utf-8; jörg@bücher.test"));
                Assert.That(root.Children[2].ContentType.MimeType,             Is.EqualTo("text/rfc822-headers"));
                Assert.That(root.Children[2].ContentTransferEncoding,          Is.EqualTo("7bit"));
            });

        }

        [Test]
        public void The_header_of_an_internationalized_message_is_returned_as_global_headers()
        {

            var root = Root(Mail("Subject: Grüße").CreateReadReceipt(Reader("john@example.org")));

            Assert.Multiple(() => {
                Assert.That(root.ContentTransferEncoding,                      Is.EqualTo("8bit"));
                Assert.That(root.Children[1].ContentType.MimeType,             Is.EqualTo("message/disposition-notification"));
                Assert.That(root.Children[1].ContentTransferEncoding,          Is.EqualTo("7bit"));
                Assert.That(root.Children[2].ContentType.MimeType,             Is.EqualTo("message/global-headers"));
                Assert.That(root.Children[2].ContentTransferEncoding,          Is.EqualTo("8bit"));
            });

        }

        [Test]
        public void A_receipt_in_ASCII_is_what_it_was()
        {

            var text = Text(Mail("Subject: Hi").CreateReadReceipt(Reader("john@example.org")));

            Assert.Multiple(() => {
                Assert.That(text,  Does.Not.Contain("Content-Transfer-Encoding"));
                Assert.That(text,  Does.Not.Contain("message/global"));
                Assert.That(text,  Does.Contain("\r\nFinal-Recipient: rfc822; john@example.org\r\n"));
            });

        }

        #endregion

    }

}
