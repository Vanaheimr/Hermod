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
    /// <see cref="EMail.Parse"/>, which the server's mail storages read a message with, and
    /// <see cref="EMailBodypart"/>: a From that names no mailbox (RFC 6854 §2.1), a multipart that is not
    /// closed, or that goes on after it was (RFC 2046 §5.1.1, §5.1.2), a digest (§5.1.5) - and a
    /// Content-Description that is not US-ASCII, as it is written (RFC 2045 §8).
    /// </summary>
    [TestFixture]
    public sealed class EMailParseTests
    {

        private static EMail Parsed(String Message)
            => EMail.Parse(Message.Split("\r\n"));

        private static String[] Texts(EMailBodypart Part)
            => [.. Part.NestedBodyparts.Select(part => String.Join("|", part.MailBody))];


        #region E-55: a From without a mailbox

        [TestCase("From: The automatic system:;")]
        [TestCase("From: undisclosed")]
        [TestCase("From:")]
        [TestCase("From: Mary <mary@example.net>")]
        [TestCase("From: The team: mary@example.net;")]
        [Description("RFC 6854 §2.1: \"The from field consists of the field name \"From\" and a comma-separated list of one or more addresses (either mailbox or group syntax)\" - a group may be empty, \"The automatic system:;\" is a From of no mailbox; and one that is none at all, as spam has it, is no reason not to read the rest of the message")]
        public void A_message_is_read_when_its_From_names_no_mailbox(String From)
        {

            EMail? mail = null;

            Assert.That(() => mail = Parsed($"{From}\r\nSubject: Hi\r\n\r\nText."),  Throws.Nothing);
            Assert.That(mail!.Subject,                                               Is.EqualTo("Hi"));
            Assert.That(mail.From?.Address.ToString(),                               Is.EqualTo(From.Contains('@') ? "mary@example.net" : null));

        }

        #endregion

        #region E-56, E-57, E-58: the parts of a multipart

        private const String Inner = "Content-Type: multipart/mixed; boundary=inner\r\n\r\n--inner\r\n\r\none\r\n--inner\r\n\r\ntwo\r\n";

        [Test]
        [Description("RFC 2046 §5.1.2: \"an improperly truncated \"multipart\" entity may not have any terminating boundary marker\", and \"It is essential that such entities be handled correctly when they are themselves imbedded inside of another \"multipart\" structure. MIME implementations are therefore required to recognize outer level boundary markers at ANY level of inner nesting\" - the outer delimiter ends the last part of the inner multipart, and the part is one")]
        public void The_last_part_of_an_inner_multipart_that_is_not_closed_is_read()
        {

            var mail = Parsed($"From: mary@example.net\r\nContent-Type: multipart/mixed; boundary=outer\r\n\r\n--outer\r\n{Inner}--outer\r\n\r\nthree\r\n--outer--\r\n");

            Assert.Multiple(() => {
                Assert.That(mail.Body!.NestedBodyparts.Count(),           Is.EqualTo(2));
                Assert.That(Texts(mail.Body.NestedBodyparts.First()),     Is.EqualTo(new[] { "one", "two" }));
            });

        }


        [TestCase("--inner\r\n\r\none\r\n--inner\r\n\r\ntwo")]
        [TestCase("--inner\r\n\r\none\r\n--inner\r\n\r\ntwo\r\n--inner--")]
        [Description("RFC 2046 §5.1.2: an improperly truncated multipart \"can turn up operationally due to mail system malfunctions\" - no requirement of its own for the outermost one; MimeMessage reads its last part")]
        public void The_last_part_of_a_truncated_message_is_read(String Body)

            => Assert.That(Texts(Parsed($"From: mary@example.net\r\nContent-Type: multipart/mixed; boundary=inner\r\n\r\n{Body}").Body!),
                           Is.EqualTo(new[] { "one", "two" }));


        [TestCase("--b--\r\nThe epilogue.\r\n--b\r\n\r\nafter the end\r\n--b--\r\n")]
        [TestCase("--b--\r\nThe epilogue.\r\n")]
        [TestCase("--b--")]
        [Description("RFC 2046 §5.1.1: \"The boundary delimiter line following the last body part is a distinguished delimiter that indicates that no further body parts will follow\", and of what comes after it: \"implementations must ignore anything that appears before the first boundary delimiter line or after the last one\" - MimeMessage reads one part; what EMail reads as a second and a third is shown by no other reader")]
        public void Nothing_after_the_closing_delimiter_is_a_part(String End)
        {

            var message = $"From: mary@example.net\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\none\r\n{End}";

            Assert.Multiple(() => {
                Assert.That(MimeMessage.Parse(Encoding.ASCII.GetBytes(message)).Root.Children, Has.Count.EqualTo(1), "MimeMessage");
                Assert.That(Texts(Parsed(message).Body!),                                      Is.EqualTo(new[] { "one" }), "EMail");
            });

        }


        [TestCase("",                            "message/rfc822")]
        [TestCase("Content-Type: text/plain\r\n", "text/plain")]
        [Description("RFC 2046 §5.1.5: \"in a digest, the default Content-Type value for a body part is changed from \"text/plain\" to \"message/rfc822\"\"")]
        public void A_part_of_a_digest_is_a_message_by_default(String PartHeader, String MediaType)

            => Assert.That(Parsed($"From: mary@example.net\r\nContent-Type: multipart/digest; boundary=b\r\n\r\n--b\r\n{PartHeader}\r\nFrom: john@example.org\r\nSubject: One\r\n\r\nText.\r\n--b--\r\n").
                               Body!.NestedBodyparts.Single().ContentType!.ToString().Split(';')[0].Trim(),
                           Is.EqualTo(MediaType));

        #endregion

        #region E-59: a Content-Description

        [TestCase("Gr\u00FC\u00DFe aus K\u00F6ln")]
        [TestCase("The signature\r\nX-Injected: yes")]
        [TestCase("A picture of the Space Shuttle")]
        [Description("RFC 2045 §8: \"The description is presumed to be given in the US-ASCII character set, although the mechanism specified in RFC 2047 may be used for non-US-ASCII Content-Description values\"; RFC 5322 §2.2: \"A field body MUST NOT include CR and LF except when used in \"folding\" and \"unfolding\"\" - a part is written with a description in US-ASCII in its field, or refused")]
        public void A_Content_Description_is_written_in_US_ASCII_and_in_its_field(String Description)
        {

            String text;

            try
            {

                var builder = new TextEMailBuilder {
                                  From     = EMailAddress.Parse("mary@example.net"),
                                  Subject  = "Hi",
                                  Text     = "See below."
                              };

                builder.To.Add(EMailAddress.Parse("john@example.org")!);
                builder.Attachments.Add(new EMailBodypart(ContentTypeBuilder:       _ => new MailContentType(MailContentTypes.text_plain),
                                                          ContentTransferEncoding:  "7bit",
                                                          ContentDescription:       Description,
                                                          Content:                  [ "An attachment." ]));

                text = String.Join("\r\n", builder.AsImmutable.ToText());

            }
            catch (ArgumentException)
            {
                Assert.That(Description, Does.Contain("\r\n"), "only a line break is refused");
                return;
            }

            var part = MimeMessage.Parse(Encoding.UTF8.GetBytes(text)).Root.Children[1];

            Assert.Multiple(() => {
                Assert.That(text.All(Char.IsAscii),                               Is.True, "US-ASCII");
                Assert.That(part.Headers.Get("X-Injected"),                       Is.Null);
                if (!Description.Contains('\r'))
                    Assert.That(part.Headers.GetText("Content-Description"),      Is.EqualTo(Description));
            });

        }

        #endregion

        #region E-84: how deep multiparts are nested

        /// <summary>
        /// A text in so many multiparts.
        /// </summary>
        private static String[] Nested(Int32 Depth)

            => [ "From: mary@example.net",
                 .. Enumerable.Range(0, Depth).          SelectMany(i => new[] { $"Content-Type: multipart/mixed; boundary=\"b{i}\"", "", $"--b{i}" }),
                 "Content-Type: text/plain", "", "Hello.",
                 .. Enumerable.Range(0, Depth).Reverse().Select    (i => $"--b{i}--") ];

        private static Int32 DepthOf(EMail Mail)
        {

            var depth = 0;

            for (var part = Mail.Body; part.NestedBodyparts.FirstOrDefault() is { } nested; part = nested)
                depth++;

            return depth;

        }

        [TestCase(5,                         5)]
        [TestCase(MimeMessage.MaxDepth,      MimeMessage.MaxDepth)]
        [TestCase(MimeMessage.MaxDepth + 1,  MimeMessage.MaxDepth)]
        [TestCase(20_000,                    MimeMessage.MaxDepth)]
        [Description("A message of 20000 multiparts in each other ended the process with a stack overflow: EMail reads as many levels as MimeMessage does, and keeps the rest as it is")]
        public void Nested_multiparts_are_read_as_deep_as_MimeMessage_reads_them(Int32 Depth, Int32 Read)
        {

            var mail = EMail.Parse(Nested(Depth));

            Assert.Multiple(() => {
                Assert.That(DepthOf(mail),   Is.EqualTo(Read));
                Assert.That(mail.ToText(),   Is.EqualTo(Nested(Depth)));
            });

        }

        #endregion

        #region E-85: a date with comments

        [TestCase("Fri, 01 Jan 2027 10:00:00 +0100 (CET)")]
        [TestCase("Fri, 01 Jan 2027 10:00:00 +0100 (CET (winter))")]
        [TestCase("Fri, 01 Jan 2027 10:00:00 +0100")]
        [Description("RFC 5322 §3.3: date-time = [ day-of-week \",\" ] date time [CFWS] - comments behind the zone, and in them (§3.2.2: ccontent = ctext / quoted-pair / comment)")]
        public void A_date_is_read_whatever_comment_is_behind_it(String Date)

            => Assert.That(EMail.Parse([ "From: mary@example.net", $"Date: {Date}", "", "Text." ]).Date,
                           Is.EqualTo(new DateTimeOffset(2027, 1, 1, 10, 0, 0, TimeSpan.FromHours(1))));


        [Test]
        [Description("E-85 - RFC 5322 §3.2.2: a comment begins with \"(\" and ends with \")\" - a field of opening ones alone is no date. What a stranger writes there is refused in a time that grows with its length, not with the square of it: 600000 of them took seconds, and a server with EnableAutoMdn reads the date of every message that asks for a read receipt")]
        public void A_date_of_opening_parentheses_is_refused_in_time()
        {

            var mail  = new[] { "From: mary@example.net", "Date: " + new String('(', 600_000), "", "Text." };
            var clock = System.Diagnostics.Stopwatch.StartNew();

            EMail.Parse(mail);

            Assert.That(clock.Elapsed, Is.LessThan(TimeSpan.FromSeconds(2)));

        }

        #endregion

        #region E-86: a folded field with a line of white space alone

        private const String RFC5322_4 = "RFC 5322 §4.2: \"a line which makes up a folded header field could be composed entirely of white space\" - one of the forms that \"MUST be accepted and parsed by a conformant receiver\" (§4)";

        private static readonly String[] AppendixA63 = [
            "From  : John Doe <jdoe@machine(comment).  example>",
            "To    : Mary Smith",
            "  ",
            "          <mary@example.net>",
            "Subject     : Saying Hello",
            "Date  : Fri, 21 Nov 1997 09(comment):   55  :  06 -0600",
            "Message-ID  : <1234   @   local(blah)  .machine .example>",
            "",
            "This is a message just to say hello.",
            "So, \"Hello\"."
        ];

        [Test]
        [Description("E-86 - " + RFC5322_4 + ": the message of its Appendix A.6.3. The line ended the header section, and the fields behind it were the text of the message")]
        public void The_message_of_Appendix_A_6_3_is_read()
        {

            var mail = EMail.Parse(AppendixA63);

            Assert.Multiple(() => {
                Assert.That(mail.From?.Address.ToString(),                          Is.EqualTo("jdoe@machine.example"));
                Assert.That(mail.To.Select(mailbox => mailbox.Address.ToString()),  Is.EqualTo(new[] { "mary@example.net" }));
                Assert.That(mail.Subject,                                           Is.EqualTo("Saying Hello"));
                Assert.That(mail.Date,                                              Is.EqualTo(new DateTimeOffset(1997, 11, 21, 9, 55, 6, TimeSpan.FromHours(-6))));
                Assert.That(mail.Body.ToText(false),                                Is.EqualTo(AppendixA63[8..]));
                Assert.That(mail.ToText(),                                          Is.EqualTo(AppendixA63));
            });

        }


        [Test]
        [Description("E-86 - " + RFC5322_4 + ": in the header of a part")]
        public void A_part_with_a_line_of_white_space_in_its_header_is_read()
        {

            var part = EMail.Parse([ "From: mary@example.net",
                                     "Content-Type: multipart/mixed; boundary=b",
                                     "",
                                     "--b",
                                     "Content-Type: text/plain;",
                                     " ",
                                     " charset=utf-8",
                                     "Content-Transfer-Encoding: base64",
                                     "",
                                     "SGVsbG8u",
                                     "--b--" ]).Body.NestedBodyparts.Single();

            Assert.Multiple(() => {
                Assert.That(part.ContentTransferEncoding,  Is.EqualTo("base64"));
                Assert.That(part.Content,                  Is.EqualTo(new[] { "SGVsbG8u" }));
            });

        }


        [Test]
        [Description("E-86 - RFC 5322 §2.1: the body follows \"an empty line (i.e., a line with nothing preceding the CRLF)\" - white space at the beginning of the body is body")]
        public void A_line_of_white_space_behind_the_header_is_body()

            => Assert.That(EMail.Parse([ "From: mary@example.net", "", "  ", "Text." ]).Body.ToText(false), Is.EqualTo(new[] { "  ", "Text." }));

        #endregion

    }

}
