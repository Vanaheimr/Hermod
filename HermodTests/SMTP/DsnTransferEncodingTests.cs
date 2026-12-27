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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// A report in the form a server takes that offers less than the report needs: RFC 6533 §4.5
    /// without SMTPUTF8, RFC 6522 §3 without 8BITMIME or BINARYMIME. The findings D-22 and D-23 of
    /// SMTPConformanceTests.
    /// </summary>
    [TestFixture]
    public class DsnTransferEncodingTests
    {

        #region (private) helpers

        private const String Ascii         = "From: app@client.example\r\nSubject: Hello\r\n\r\nHello.\r\n";
        private const String EightBitText  = "From: app@client.example\r\nSubject: Hello\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSchöne Grüße.\r\n";
        private const String Utf8Header    = "From: app@client.example\r\nSubject: Schöne Grüße\r\n\r\nHello.\r\n";

        private static readonly String LongLine = "From: app@client.example\r\nSubject: Hello\r\n\r\n" + new String('x', 1200) + "\r\n";

        private static Byte[] Report(String     Message,
                                     DsnRet?    Ret        = null,
                                     String     Recipient  = "gone@next.example",
                                     String     Reply      = "550 5.1.1 No such user",
                                     Encoding?  Charset    = null)

            => new DsnGenerator(new SMTPServerConfig { Hostname = "relay.hermod.test" }).
                   GenerateOctets("app@client.example", null, Ret, DateTimeOffset.UtcNow, (Charset ?? Encoding.UTF8).GetBytes(Message),
                                  [ new DsnRecipient(Recipient, DsnAction.Failed, "5.1.1", DiagnosticCode: "smtp; " + Reply) ]);

        /// <summary>
        /// The parts of a report: media type, transfer encoding, and what is in it, decoded.
        /// </summary>
        private static (String Type, String Encoding, Byte[] Content)[] Parts(Byte[] Report)

            => [ .. MimeMessage.Parse(Report).Root.Children.Select(part => (part.ContentType.MimeType, part.ContentTransferEncoding, part.GetContent())) ];

        // The CR LF before a delimiter is the delimiter's, not the part's (RFC 2046 §5.1.1).
        private static Byte[] Octets(String Text, Encoding? Charset = null)
            => (Charset ?? Encoding.UTF8).GetBytes(Text.EndsWith("\r\n") ? Text[..^2] : Text);

        #endregion


        #region Nothing to change

        [TestCase(Ascii,         false, false, TestName = "A report in US-ASCII goes as it is to a server that offers nothing")]
        [TestCase(EightBitText,  false, true,  TestName = "A report with 8-bit text goes as it is to a server with 8BITMIME")]
        [TestCase(Utf8Header,    true,  true,  TestName = "A report with UTF-8 in a header goes as it is to a server with SMTPUTF8")]
        public void What_the_server_takes_is_not_changed(String Message, Boolean SmtpUtf8, Boolean EightBitMime)
        {

            var report = Report(Message);

            Assert.That(DsnTransferEncoding.For(report, SmtpUtf8, EightBitMime, BinaryMime: false), Is.SameAs(report));

        }

        [Test]
        public void A_long_line_goes_as_it_is_to_a_server_with_BINARYMIME()
        {

            var report = Report(LongLine);

            Assert.That(DsnTransferEncoding.For(report, SmtpUtf8: true, EightBitMime: true, BinaryMime: true), Is.SameAs(report));

        }

        [Test(Description = "A message that is no report of DsnGenerator is not touched")]
        public void Another_message_is_not_changed()
        {

            var message = Encoding.UTF8.GetBytes(EightBitText);

            Assert.That(DsnTransferEncoding.For(message, false, false, false), Is.SameAs(message));

        }

        #endregion

        #region D-22: without SMTPUTF8

        [TestCase(null,         "message/global",          TestName = "Without SMTPUTF8 a returned message/global is quoted-printable")]
        [TestCase(DsnRet.Hdrs,  "message/global-headers",  TestName = "Without SMTPUTF8 a returned message/global-headers is quoted-printable")]
        [Description("RFC 6533 §4.5: \"the undeliverable body part and headers MUST be encoded using a 7-bit Content-Transfer-Encoding\"; what is in it stays what it was")]
        public void A_returned_UTF_8_header_is_encoded(DsnRet? Ret, String Type)
        {

            var parts = Parts(DsnTransferEncoding.For(Report(Utf8Header, Ret), SmtpUtf8: false, EightBitMime: true, BinaryMime: false));

            Assert.Multiple(() => {
                Assert.That(parts[2].Type,      Is.EqualTo(Type));
                Assert.That(parts[2].Encoding,  Is.EqualTo("quoted-printable"));
                Assert.That(parts[2].Content,   Is.EqualTo(Octets(Ret == DsnRet.Hdrs ? "From: app@client.example\r\nSubject: Schöne Grüße" : Utf8Header)));
            });

        }

        [Test(Description = "RFC 6533 §6.4: for message/global-delivery-status \"The 8-bit content transfer encoding MUST be used ..., unless it is sent over a 7-bit transport environment\" - which a server with 8BITMIME is not")]
        public void The_status_stays_8bit_for_a_server_with_8BITMIME()
        {

            var parts = Parts(DsnTransferEncoding.For(Report(Utf8Header, Recipient: "jörg@next.example"), SmtpUtf8: false, EightBitMime: true, BinaryMime: false));

            Assert.That(parts.Select(part => (part.Type, part.Encoding)),
                        Is.EqualTo(new[] { ("text/plain", "8bit"), ("message/global-delivery-status", "8bit"), ("message/global", "quoted-printable") }));

        }

        #endregion

        #region D-23: without 8BITMIME, without BINARYMIME

        [TestCase(false, TestName = "Without 8BITMIME only the header of a message with 8-bit text is returned")]
        [TestCase(true,  TestName = "Without BINARYMIME only the header of a message with a long line is returned")]
        [Description("RFC 6522 §3: \"the text/rfc822-headers media type MAY be used to return only the original message headers\" - message/rfc822 takes neither base64 nor quoted-printable (RFC 2046 §5.2.1)")]
        public void Of_a_message_rfc822_the_header_is_returned(Boolean LongLines)
        {

            var message  = LongLines ? LongLine : EightBitText;
            var original = Report(message);
            var report   = DsnTransferEncoding.For(original, SmtpUtf8: LongLines, EightBitMime: LongLines, BinaryMime: false);
            var parts    = Parts(report);

            Assert.Multiple(() => {
                Assert.That(Parts(original)[2].Type,          Is.EqualTo("message/rfc822"));
                Assert.That(parts[2].Type,                    Is.EqualTo("text/rfc822-headers"));
                Assert.That(parts[2].Encoding,                Is.EqualTo("7bit"));
                Assert.That(parts[2].Content,                 Is.EqualTo(Octets(message[..message.IndexOf("\r\n\r\n")])));
                Assert.That(parts[..2],                       Is.EqualTo(Parts(original)[..2]), "the other parts are as they were");
                Assert.That(MessageOctets.Has8Bit(report),    Is.False);
                Assert.That(MessageOctets.IsBinary(report),   Is.False);
            });

        }

        [Test(Description = "RFC 6522 §4: \"if the headers are broken or extended and require encoding to make them legal 7-bit content, they MAY be encoded with quoted-printable\"")]
        public void A_header_with_a_long_line_is_encoded()
        {

            var header = "From: app@client.example\r\nX-Long: " + new String('y', 1100);
            var report = DsnTransferEncoding.For(Report(header + "\r\n\r\nHello.\r\n"), SmtpUtf8: true, EightBitMime: true, BinaryMime: false);
            var parts  = Parts(report);

            Assert.Multiple(() => {
                Assert.That(parts[2].Type,                    Is.EqualTo("text/rfc822-headers"));
                Assert.That(parts[2].Encoding,                Is.EqualTo("quoted-printable"));
                Assert.That(parts[2].Content,                 Is.EqualTo(Octets(header)));
                Assert.That(MessageOctets.IsBinary(report),   Is.False);
            });

        }

        [TestCase("utf-8",       TestName = "Without 8BITMIME a message with UTF-8 in its header is quoted-printable")]
        [TestCase("iso-8859-1",  TestName = "Without 8BITMIME a message with ISO-8859-1 in its header is quoted-printable, its octets as they were")]
        public void A_message_with_an_8_bit_header_is_encoded(String Charset)
        {

            var charset = Encoding.GetEncoding(Charset);
            var report  = DsnTransferEncoding.For(Report(Utf8Header, Charset: charset), SmtpUtf8: false, EightBitMime: false, BinaryMime: false);
            var parts   = Parts(report);

            Assert.Multiple(() => {
                Assert.That(parts[2].Encoding,                Is.EqualTo("quoted-printable"));
                Assert.That(parts[2].Content,                 Is.EqualTo(Octets(Utf8Header, charset)));
                Assert.That(MessageOctets.Has8Bit(report),    Is.False);
            });

        }

        [TestCase("jörg@next.example",  "550 5.1.1 No such user",        TestName = "Without 8BITMIME the status of a UTF-8 recipient is quoted-printable")]
        [TestCase("gone@next.example",  "550 5.1.1 Empfänger gelöscht",  TestName = "Without 8BITMIME the status with a UTF-8 reply is quoted-printable")]
        public void A_status_in_UTF_8_is_encoded(String Recipient, String Reply)
        {

            var original = Report(Ascii, Recipient: Recipient, Reply: Reply);
            var report   = DsnTransferEncoding.For(original, SmtpUtf8: false, EightBitMime: false, BinaryMime: false);
            var parts    = Parts(report);

            Assert.Multiple(() => {
                Assert.That(parts.Select(part => (part.Type, part.Encoding)),
                            Is.EqualTo(new[] { ("text/plain", "quoted-printable"), ("message/global-delivery-status", "quoted-printable"), ("message/rfc822", "7bit") }));
                Assert.That(parts.Select(part => part.Content),  Is.EqualTo(Parts(original).Select(part => part.Content)), "what the parts say is what they said");
                Assert.That(MessageOctets.Has8Bit(report),       Is.False);
            });

        }

        #endregion

    }

}
