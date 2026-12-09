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

using System.Text.RegularExpressions;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// What EMail.ToText writes back of a message EMail.Parse read: every field, in its order,
    /// on the lines it was folded onto (RFC 5322 §2.1.1, §2.2.3, §3.6) - and the To: of a read
    /// receipt, on the lines its request was folded onto (RFC 8098 §3).
    /// </summary>
    [TestFixture]
    public class EMailWrittenBackTests
    {

        #region Setup

        private static String[] Header(String Text)
            => Text.Split("\r\n");

        private static EMail Parsed(String[] Header)
            => EMail.Parse([ .. Header, "", "Hello." ]);

        private static String[] WrittenHeader(EMail Mail, Boolean IncludeBcc = true)
            => [ .. Mail.ToText(IncludeBcc).TakeWhile(line => line.Length > 0) ];

        private static readonly String[] Folded = Header(
            "Received: from b.example by c.example; Fri, 20 Nov 2026 09:00:02 +0100\r\n" +
            "Received: from a.example\r\n" +
            "\tby b.example; Fri, 20 Nov 2026 09:00:01 +0100\r\n" +
            "From: Alice <alice@example.com>\r\n" +
            "To: bob@example.org\r\n" +
            "Comments: first\r\n" +
            "References: " + String.Join("\r\n ", Enumerable.Range(1, 40).Select(i => $"<reference-number-{i}@mail.example.net>")) + "\r\n" +
            "Comments: second\r\n" +
            "Subject: Please\r\n" +
            " confirm\r\n" +
            "Message-ID: <orig-123@example.com>");

        #endregion


        [Test(Description = "RFC 5322 §2.1.1: \"Each line of characters MUST be no more than 998 characters\"; §3.6: \"header fields SHOULD NOT be reordered when a message is transported or transformed\", \"the trace header fields and resent header fields MUST NOT be reordered\"; RFC 5321 §4.4: \"An Internet mail program MUST NOT change or delete a Received: line\" - the header section of a parsed e-mail is written back as it was written")]
        public void A_parsed_header_is_written_back_as_it_was_written()
        {

            Assert.That(WrittenHeader(Parsed(Folded)), Is.EqualTo(Folded));

        }


        [Test(Description = "What EMail.Parse read is still read: the first field of a name, unfolded (RFC 5322 §2.2.3)")]
        public void A_field_is_read_as_before()
        {

            var mail = Parsed(Folded);

            Assert.Multiple(() => {
                Assert.That(mail.GetEMailHeader("Comments"),  Is.EqualTo("first"));
                Assert.That(mail.GetEMailHeader("Received"),  Is.EqualTo("from b.example by c.example; Fri, 20 Nov 2026 09:00:02 +0100"));
                Assert.That(mail.Subject,                     Is.EqualTo("Please confirm"));
                Assert.That(mail.Headers.Count(field => field.Key == "Received"), Is.EqualTo(2), "every field, in Headers too");
            });

        }


        [TestCase(false, TestName = "A folded Bcc field is left out of what is sent, all its lines")]
        [TestCase(true,  TestName = "A folded Bcc field is written for the copy the sender keeps")]
        [Test(Description = "ToText(IncludeBcc: false) writes no Bcc field - nor a line of one - and every other field as it was written")]
        public void A_folded_Bcc_field_is_written_or_left_out_whole(Boolean IncludeBcc)
        {

            var header = Header("From: alice@example.com\r\nBcc: carol@example.org,\r\n dave@example.org\r\nTo: bob@example.org\r\nSubject: Hi");

            Assert.That(WrittenHeader(Parsed(header), IncludeBcc),
                        Is.EqualTo(IncludeBcc ? header : [ header[0], header[3], header[4] ]));

        }


        [Test(Description = "RFC 8098 §3: the MDN is addressed to the address(es) from the Disposition-Notification-To header field; RFC 5322 §2.1.1: \"Each line of characters MUST be no more than 998 characters\" - a request folded onto 30 lines gives a To: on those lines")]
        public void The_To_of_a_receipt_is_folded_as_the_request_was()
        {

            var name    = "\"" + String.Join("\r\n ", Enumerable.Repeat("Alice Alice Alice Alice Alice Alice Alice Alice", 30)) + "\"";
            var mail    = Parsed(Header($"From: Alice <alice@example.com>\r\nTo: bob@example.org\r\nSubject: Please confirm\r\nDisposition-Notification-To: {name}\r\n <alice@example.com>"));
            var receipt = mail.CreateReadReceipt(new EMailAddress("Bob", SimpleEMailAddress.Parse("bob@example.org")))!;
            var lines   = String.Join("\r\n", receipt.ToText()).Split("\r\n");
            var parsed  = EMail.Parse(lines);

            Assert.Multiple(() => {
                Assert.That(lines.Max(line => line.Length),                       Is.LessThanOrEqualTo(998));
                Assert.That(lines.TakeWhile(line => line.Length > 0).Count(line => line.StartsWith("To:")), Is.EqualTo(1), "one To: in the header of the receipt");
                Assert.That(parsed.To.Select(address => address.Address.ToString()), Is.EqualTo(new[] { "alice@example.com" }));
            });

        }


        [Test(Description = "RFC 5322 §2.2: \"A field body MUST NOT include CR and LF except when used in \"folding\" and \"unfolding\"\" - a bare CR in a line of the request is a space in the To: of the receipt")]
        public void A_bare_CR_in_the_request_is_a_space_in_the_To_of_the_receipt()
        {

            var mail    = Parsed([ "From: alice@example.com", "Subject: Please confirm", "Disposition-Notification-To: \"Alice\rX-Injected: yes\" <alice@example.com>" ]);
            var receipt = String.Join("\r\n", mail.CreateReadReceipt(new EMailAddress("Bob", SimpleEMailAddress.Parse("bob@example.org")))!.ToText());
            var header  = receipt[..receipt.IndexOf("\r\n\r\n", StringComparison.Ordinal)];

            Assert.Multiple(() => {
                Assert.That(Regex.Split(header, "\r\n|\r|\n"), Has.None.StartsWith("X-Injected"));
                Assert.That(header,                            Does.Contain("To: \"Alice X-Injected: yes\" <alice@example.com>"));
            });

        }

    }

}
