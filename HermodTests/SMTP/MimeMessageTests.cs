/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr Hermod <https://www.github.com/Vanaheimr/Hermod>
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
    /// The reading half of the mail model: MimeMessage as mail programs actually
    /// send mail - encoded words, parameters in RFC 2231, quoted-printable and
    /// base64, charsets declared, missing and wrong, multiparts nested, related,
    /// signed and never closed - and the old model's List-Id and Reply-To.
    /// </summary>
    [TestFixture]
    public class MimeMessageTests
    {

        #region Helpers

        private static MimeMessage Parse(String Text)
            => MimeMessage.Parse(Encoding.UTF8.GetBytes(Text.Replace("\r\n", "\n").Replace("\n", "\r\n")));

        private static MimeMessage ParseLatin1(String Text)
            => MimeMessage.Parse(Encoding.Latin1.GetBytes(Text.Replace("\r\n", "\n").Replace("\n", "\r\n")));

        #endregion


        #region RFC 2047 encoded words

        [TestCase("=?UTF-8?B?R3LDvMOfZQ==?=",                          "Grüße")]
        [TestCase("=?iso-8859-1?Q?Gr=FC=DFe?=",                         "Grüße")]
        [TestCase("=?UTF-8?Q?Sch=C3=B6ne_Gr=C3=BC=C3=9Fe?=",            "Schöne Grüße")]
        [TestCase("Re: =?UTF-8?Q?Gr=C3=BC=C3=9Fe?= aus Berlin",         "Re: Grüße aus Berlin")]
        [TestCase("=?UTF-8?Q?a?= =?UTF-8?Q?b?=",                        "ab")]
        [TestCase("=?UTF-8?Q?a?=\t  =?UTF-8?Q?_b?=",                    "a b")]
        [TestCase("=?UTF-8?Q?a?= x =?UTF-8?Q?b?=",                      "a x b")]
        [TestCase("=?UTF-8*de?Q?Gr=C3=BC=C3=9Fe?=",                     "Grüße")]
        [TestCase("=?windows-1252?Q?=93quoted=94?=",                    "“quoted”")]
        [TestCase("=?x-unknown?B?SGFsbG8=?=",                           "Hallo")]
        [TestCase("plain ASCII",                                        "plain ASCII")]
        [TestCase("=?UTF-8?X?broken?=",                                 "=?UTF-8?X?broken?=")]
        public void Encoded_words_are_decoded(String Encoded, String Decoded)
        {
            Assert.That(EncodedWords.Decode(Encoded), Is.EqualTo(Decoded));
        }

        [Test]
        public void A_character_split_across_two_encoded_words_is_whole_again()
        {
            // "ü" is C3 BC in UTF-8; here its two octets are in two words.
            Assert.That(EncodedWords.Decode("=?UTF-8?B?R3LD?= =?UTF-8?B?vMOfZQ==?="), Is.EqualTo("Grüße"));
        }

        #endregion

        #region Header fields

        [Test]
        public void Folded_header_fields_are_unfolded_and_repeated_ones_kept_in_order()
        {

            var message = Parse("Received: from a by b\n" +
                                "Received: from c by d\n" +
                                "Subject: a very\n" +
                                "  long subject\n" +
                                "X-Garbage-Without-Colon\n" +
                                "\n" +
                                "body\n");

            Assert.Multiple(() =>
            {
                Assert.That(message.Headers.GetAll("received"), Is.EqualTo(new[] { "from a by b", "from c by d" }));
                Assert.That(message.Subject,                    Is.EqualTo("a very  long subject"));
                Assert.That(message.Headers.Count,              Is.EqualTo(3), "a line without a colon is no field");
            });

        }

        [Test]
        public void Header_fields_in_8bit_are_UTF8_when_they_are_and_Windows1252_otherwise()
        {
            Assert.That(Parse      ("Subject: Grüße\n\nx\n").Subject, Is.EqualTo("Grüße"), "RFC 6532");
            Assert.That(ParseLatin1("Subject: Grüße\n\nx\n").Subject, Is.EqualTo("Grüße"), "8-bit Latin-1, as old mail programs send it");
        }

        #endregion

        #region Addresses

        [Test]
        public void Addresses_keep_their_names_decoded_and_commas_inside_quotes_separate_nothing()
        {

            var message = Parse("From: =?UTF-8?Q?J=C3=B6rg_M=C3=BCller?= <joerg@example.org>\n" +
                                "To: \"Müller, Anna\" <anna@example.org>, ben@example.org,\n" +
                                "    Team: carl@example.org, \"Dora \\\"D\\\"\" <dora@example.org>;\n" +
                                "Cc: old@example.org (Old Style), undisclosed-recipients:;\n" +
                                "Reply-To: <reply@example.org>\n" +
                                "\n" +
                                "x\n");

            Assert.Multiple(() =>
            {
                Assert.That(message.From.Single(),    Is.EqualTo(new MailboxAddress("Jörg Müller", "joerg@example.org")));
                Assert.That(message.To,               Is.EqualTo(new[] {
                                                                     new MailboxAddress("Müller, Anna", "anna@example.org"),
                                                                     new MailboxAddress(null,           "ben@example.org"),
                                                                     new MailboxAddress(null,           "carl@example.org"),
                                                                     new MailboxAddress("Dora \"D\"",   "dora@example.org")
                                                                 }));
                Assert.That(message.Cc,               Is.EqualTo(new[] { new MailboxAddress("Old Style", "old@example.org") }), "an empty group is nobody");
                Assert.That(message.ReplyTo.Single(), Is.EqualTo(new MailboxAddress(null, "reply@example.org")));
            });

        }

        [TestCase("Pete(A nice \\) chap) <pete(his account)@silly.test(his host)>",  "Pete",        "pete@silly.test",        TestName = "RFC 5322 A.5: comments inside the angle-addr")]
        [TestCase("John Doe <jdoe@machine(comment).  example>",                     "John Doe",    "jdoe@machine.example",   TestName = "RFC 5322 A.6.3: a comment and white space in the domain")]
        [TestCase("jdoe@test  . example",                                           null,          "jdoe@test.example",      TestName = "RFC 5322 A.6.1: white space around the dot of a bare addr-spec")]
        [TestCase("Alice <alice@example.org> (sent via <mallory@evil.example>)",    "Alice",       "alice@example.org",      TestName = "An angle-addr in a comment after the address is no mailbox")]
        [TestCase("mallory@evil.example (<ceo@company.example>)",                   null,          "mallory@evil.example",   TestName = "An angle-addr in a comment after a bare address is no mailbox and no name")]
        [TestCase("Mary Smith <@node.test:mary@example.net>",                       "Mary Smith",  "mary@example.net",       TestName = "RFC 5322 A.6.1: a source route is no part of the address (guard)")]
        [Test(Description = "RFC 5322 §3.4: angle-addr = [CFWS] \"<\" addr-spec \">\" [CFWS]; §4.4: obs-local-part = word *(\".\" word), obs-domain = atom *(\".\" atom), with CFWS around them; §4: obsolete forms \"MUST be accepted and parsed by a conformant receiver\"")]
        public void Comments_and_obsolete_white_space_are_no_part_of_the_address(String Header, String? Name, String Address)
        {
            Assert.That(Parse("To: " + Header + "\n\nx\n").To, Is.EqualTo(new[] { new MailboxAddress(Name, Address) }));
        }

        [Test(Description = "RFC 5322 Appendix A.5: a group with comments in its name, in an addr-spec and after its semicolon")]
        public void A_group_with_comments_is_read_as_its_three_mailboxes()
        {

            var message = Parse("To: A Group(Some people)\n" +
                                "     :Chris Jones <c@(Chris's host.)public.example>,\n" +
                                "         joe@example.org,\n" +
                                "  John <jdoe@one.test> (my dear friend); (the end of the group)\n" +
                                "\n" +
                                "x\n");

            Assert.That(message.To, Is.EqualTo(new[] {
                                        new MailboxAddress("Chris Jones",  "c@public.example"),
                                        new MailboxAddress(null,           "joe@example.org"),
                                        new MailboxAddress("John",         "jdoe@one.test")
                                    }));

        }

        [Test(Description = "RFC 5322 §3.4: a comment after the addr-spec names no mailbox - the From domain Hermod signs for (DKIM), shows (EMail, MimeMessage) and sends a read receipt to is the one RFC 5322 and its own DMARC check (MailAddressParser) read")]
        public void The_From_domain_is_the_one_RFC_5322_and_the_DMARC_check_read()
        {

            const String from = "mallory@evil.example (<ceo@company.example>)";

            Assert.Multiple(() => {

                Assert.That(MailAddressParser.ParseAddressList(from),                                                          Is.EqualTo(new[] { "mallory@evil.example" }), "the address parser the DMARC check uses");
                Assert.That(DkimSigning.FromDomain($"From: {from}\r\nTo: <a@example.net>\r\nSubject: Hi\r\n\r\nBody.\r\n"),  Is.EqualTo("evil.example"),                     "the domain whose DKIM key signs the message");
                Assert.That(EMail.Parse([ $"From: {from}", "Subject: Hi", "", "x" ]).From?.Address.ToString(),                 Is.EqualTo("mallory@evil.example"),             "EMail.From");
                Assert.That(Parse($"From: {from}\n\nx\n").From.Single(),                                                       Is.EqualTo(new MailboxAddress(null, "mallory@evil.example")), "MimeMessage.From");
                Assert.That(DispositionNotification.RequestedBy(Parse($"Disposition-Notification-To: {from}\n\nx\n"))?.Address, Is.EqualTo("mallory@evil.example"),             "where a read receipt goes");

            });

        }

        [TestCase("John Doe <jdoe@machine(comment).  example>",  "jdoe@machine.example",  TestName = "MailAddressParser: RFC 5322 A.6.3")]
        [TestCase("jdoe@test  . example",                        "jdoe@test.example",     TestName = "MailAddressParser: RFC 5322 A.6.1, white space around a dot")]
        [TestCase("Mary Smith <@node.test:mary@example.net>",    "mary@example.net",      TestName = "MailAddressParser: RFC 5322 A.6.1, a source route")]
        [Test(Description = "RFC 5322 §4.4: the obsolete addr-spec and route-addr, read by the address parser the DMARC check uses as MailboxAddress reads them; §4: \"MUST be accepted and parsed\"")]
        public void The_DMARC_address_parser_reads_obsolete_addresses_as_MailboxAddress_does(String Header, String Address)
        {
            Assert.Multiple(() => {
                Assert.That(MailAddressParser.ParseAddressList(Header),            Is.EqualTo(new[] { Address }));
                Assert.That(MailboxAddress.ParseList(Header).Single().Address,     Is.EqualTo(Address));
            });
        }

        [TestCase("\"a<b\"@victim.example",              new[] { "\"a<b\"@victim.example" })]
        [TestCase("Name <\"a>b\"@victim.example>",       new[] { "\"a>b\"@victim.example" })]
        [TestCase("Name <\"a<b\"@victim.example>",       new[] { "\"a<b\"@victim.example" })]
        [TestCase("a.\"b<c\".d@victim.example",          new[] { "a.\"b<c\".d@victim.example" })]
        [TestCase("Group: \"a<b\"@victim.example;",      new[] { "\"a<b\"@victim.example" })]
        [TestCase("\"a<b\"@victim.example, me@evil.example", new[] { "\"a<b\"@victim.example", "me@evil.example" })]
        [TestCase("\"The CEO, <ceo@board.example>\" <ceo@victim.example>", new[] { "ceo@victim.example" })]
        [TestCase("jdoe@[192.0.2.1]",                    new[] { "jdoe@[192.0.2.1]" })]
        [Test(Description = "RFC 5322 §3.2.4: qtext = %d33 / %d35-91 / %d93-126 - \"<\" and \">\" are text in a quoted-string, of a local-part (§3.4.1), of a word of an obsolete one (§4.4) and of a display-name; the angle-addr is the one outside them. The finding E-31 of SMTPConformanceTests")]
        public void An_angle_bracket_in_a_quoted_string_is_text(String Header, String[] Addresses)
        {
            Assert.That(MailAddressParser.ParseAddressList(Header), Is.EqualTo(Addresses));
        }

        [TestCase("\"Smith (Sales)\" <smith@example.org>",              "Smith (Sales)",      TestName = "Parentheses in quotes: \"Smith (Sales)\"")]
        [TestCase("\"(none)\" <smith@example.org>",                     "(none)",             TestName = "Parentheses in quotes: \"(none)\" is a name")]
        [TestCase("\"Smith, John (Jr.)\" <smith@example.org>",          "Smith, John (Jr.)",  TestName = "Parentheses in quotes: \"Smith, John (Jr.)\"")]
        [TestCase("\"Smith (Sales)\" (a comment) <smith@example.org>",  "Smith (Sales)",      TestName = "Parentheses in quotes and a comment after them")]
        [TestCase("\"Smith \\\"(Sales)\\\"\" <smith@example.org>",        "Smith \"(Sales)\"",  TestName = "Parentheses in quotes after a quoted quote (guard)")]
        [TestCase("Smith (Sales) <smith@example.org>",                  "Smith",              TestName = "A comment after an unquoted name is no part of it (guard)")]
        [TestCase("\"Smith\" (Sales) <smith@example.org>",              "Smith",              TestName = "A comment after a quoted name is no part of it (guard)")]
        [TestCase("Pete(A nice \\) chap) <pete@silly.test>",           "Pete",               TestName = "RFC 5322 A.5: a comment with a quoted parenthesis after the name (guard)")]
        [TestCase("smith@example.org (Smith)",                          "Smith",              TestName = "The old form names its mailbox in the comment (guard)")]
        [Test(Description = "RFC 5322 §3.2.2: \"Strings of characters enclosed in parentheses are considered comments so long as they do not appear within a \"quoted-string\"\"; §3.2.4: qtext = %d33 / %d35-91 / %d93-126, \"(\" and \")\" among it. The finding E-42 of SMTPConformanceTests")]
        public void Parentheses_inside_a_quoted_display_name_are_part_of_the_name(String Header, String Name)
        {

            var message = Parse("From: " + Header + "\nTo: me@example.net\n\nx\n");

            Assert.Multiple(() => {
                Assert.That(message.From.Select(from => from.Name),                                                          Is.EqualTo(new[] { Name }), "MimeMessage.From");
                Assert.That(EMail.Parse(("From: " + Header + "\r\nSubject: Hi\r\n\r\nx").Split("\r\n")).From?.OwnerName,      Is.EqualTo(Name),           "EMail.From");
                Assert.That(MailReplies.Addressing(message, ReplyKind.Sender, [ "me@example.net" ]).To.Select(to => to.Name), Is.EqualTo(new[] { Name }), "the To of a reply");
            });

        }

        #endregion

        #region Dates

        [TestCase("Tue, 14 Oct 2026 09:30:00 +0200",          "2026-10-14T07:30:00Z")]
        [TestCase("Tue, 14 Oct 2026 09:30:00 +0200 (CEST)",   "2026-10-14T07:30:00Z")]
        [TestCase("14 Oct 2026 09:30 GMT",                    "2026-10-14T09:30:00Z")]
        [TestCase("Wed, 14 Oct 26 09:30:00 EDT",              "2026-10-14T13:30:00Z")]
        [TestCase("Sun, 4 Oct 99 23:59:59 -0800",             "1999-10-05T07:59:59Z")]
        [TestCase("Wed Oct 14 09:30:00 2026",                 "2026-10-14T09:30:00Z")]
        [TestCase("Mon,  4 Oct 2026  9:05:00 +01:00",         "2026-10-04T08:05:00Z")]
        [TestCase("Thursday, 15 October 2026 17:12:03 Z",     "2026-10-15T17:12:03Z")]
        public void Dates_as_mail_programs_write_them(String Text, String Expected)
        {

            Assert.That(MimeDate.TryParse(Text, out var date), Is.True);
            Assert.That(date.UtcDateTime, Is.EqualTo(DateTime.Parse(Expected, null, System.Globalization.DateTimeStyles.AdjustToUniversal)));

        }

        [TestCase("")]
        [TestCase("yesterday")]
        [TestCase("31 Feb 2026 10:00:00 +0000")]
        public void Dates_that_are_none_are_none(String Text)
        {
            Assert.That(MimeDate.TryParse(Text, out _), Is.False);
        }

        [TestCase("Thu, 10 Dec 2026 ١٠:٣٠:٠٠ +0000", TestName = "E-39: the time in Arabic-Indic digits")]
        [TestCase("Thu, 10 Dec 2026 ۱۰:۳۰ +0000",               TestName = "E-39: the time in Extended Arabic-Indic digits")]
        [TestCase("Thu, 10 Dec 2026 १०:३०:०० +0000", TestName = "E-39: the time in Devanagari digits")]
        [TestCase("Thu, 10 Dec 2026 １０:３０:００ +0000", TestName = "E-39: the time in fullwidth digits")]
        [TestCase("Thu, 10 Dec 2026 1٠:30:00 +0000",                          TestName = "E-39: one Arabic-Indic digit in the hour")]
        [TestCase("Thu, 10 Dec 2026 10:30:00 +٠١٠٠",            TestName = "E-39: the zone in Arabic-Indic digits")]
        [TestCase("Thu, 10 Dec 2026 10:30:00 -01００",                      TestName = "E-39: the zone in fullwidth digits")]
        [Test(Description = "E-39 - RFC 5322 §3.3: hour = 2DIGIT / obs-hour, zone = (FWS ( \"+\" / \"-\" ) 4DIGIT) / obs-zone; RFC 5234 Appendix B.1: DIGIT = %x30-39 - a Date in the digits of another script is no date-time, and TryParse says so; the message is read, with no date")]
        public void A_date_in_digits_other_than_ASCII_is_none_and_the_message_is_read(String Text)
        {

            Assert.Multiple(() => {
                Assert.That(MimeDate.TryParse(Text, out _), Is.False);
                Assert.That(Parse($"From: alice@example.org\nDate: {Text}\nSubject: digits\n\nBody.\n").Date, Is.Null);
                Assert.That(EMail.Parse([ "From: alice@example.org", $"Date: {Text}", "Subject: digits", "", "Body." ]).Subject, Is.EqualTo("digits"));
            });

        }

        [TestCase("Fri, 21 Nov 1997 09(comment):   55  :  06 -0600",  TestName = "RFC 5322 A.6.3: a comment and white space inside the time")]
        [TestCase("Fri, 21 Nov 1997 09 : 55 : 06 -0600",             TestName = "RFC 5322 §4.3: white space around the colons")]
        [TestCase("Fri, 21 Nov 1997 09:55:06 -0600 (a (nested) one)", TestName = "A nested comment after the zone (guard)")]
        [Test(Description = "RFC 5322 §4.3: obs-hour = [CFWS] 2DIGIT [CFWS], obs-minute and obs-second alike; §4: obsolete forms \"MUST be accepted and parsed by a conformant receiver\"")]
        public void White_space_and_comments_inside_the_time_are_read(String Text)
        {

            Assert.That(MimeDate.TryParse(Text, out var date), Is.True);
            Assert.That(date, Is.EqualTo(new DateTimeOffset(1997, 11, 21, 9, 55, 6, TimeSpan.FromHours(-6))));

        }

        [Test(Description = "RFC 5322 §3.2.2: comment = \"(\" *([FWS] ccontent) [FWS] \")\", ccontent = ctext / quoted-pair / comment - nesting is legal at any depth; a Date with a comment 10 000 deep is read in time")]
        public async Task A_date_with_deeply_nested_comments_is_read_in_time()
        {

            var header   = "From: someone@example.org\nDate: Fri, 21 Nov 1997 09:55:06 -0600 " + new String('(', 10_000) + new String(')', 10_000) + "\n\nx\n";

            MimeMessage? message = null;

            try
            {
                message = await Task.Run(() => Parse(header)).WaitAsync(TimeSpan.FromSeconds(2));
            }
            catch (TimeoutException)
            { }

            Assert.That(message?.Date, Is.EqualTo(new DateTimeOffset(1997, 11, 21, 9, 55, 6, TimeSpan.FromHours(-6))), "no result within 2 s");

        }

        [TestCase("Fri, 21 Nov 1997 09:55:06 EST",                    "1997-11-21T09:55:06-05:00",  TestName = "EMail: RFC 5322 §4.3 obs-zone EST")]
        [TestCase("Fri, 21 Nov 1997 09:55:06 PDT",                    "1997-11-21T09:55:06-07:00",  TestName = "EMail: RFC 5322 §4.3 obs-zone PDT")]
        [TestCase("Fri, 21 Nov 1997 09:55:06 UT",                     "1997-11-21T09:55:06+00:00",  TestName = "EMail: RFC 5322 §4.3 obs-zone UT")]
        [TestCase("Fri, 21 Nov 1997 09(comment):   55  :  06 -0600",  "1997-11-21T09:55:06-06:00",  TestName = "EMail: RFC 5322 A.6.3, a comment in the time")]
        [TestCase("Wed, 14 Oct 2026 09:30:00 +0200 (CEST)",           "2026-10-14T09:30:00+02:00",  TestName = "EMail: RFC 5322 §3.3 with a comment after the zone (guard)")]
        [Test(Description = "RFC 5322 §4.3 obs-zone and obs-hour/-minute/-second, read by the older EMail.Parse; §4: obsolete forms \"MUST be accepted and parsed by a conformant receiver\"")]
        public void Obsolete_dates_are_read_by_the_old_model(String Text, String Expected)
        {

            var email = EMail.Parse([ "From: someone@example.org", "Date: " + Text, "", "x" ]);

            Assert.That(email.Date,         Is.EqualTo(DateTimeOffset.Parse(Expected)));
            Assert.That(email.Date.Offset,  Is.EqualTo(DateTimeOffset.Parse(Expected).Offset));

        }

        #endregion

        #region Content-Type and RFC 2231

        [Test]
        public void RFC2231_continuations_and_charsets_make_one_file_name()
        {

            var type = MimeContentType.Parse("application/pdf; name*0*=UTF-8''Gr%C3%BC%C3%9Fe; name*1=\" aus \"; name*2*=Berlin.pdf", MimeContentType.TextPlain);

            Assert.That(type.MimeType, Is.EqualTo("application/pdf"));
            Assert.That(type.Name,     Is.EqualTo("Grüße aus Berlin.pdf"));

        }

        [TestCase("attachment; filename*=UTF-8''Gr%C3%BC%C3%9Fe.pdf",                      "Grüße.pdf")]
        [TestCase("attachment; filename*=iso-8859-1'de'Gr%FC%DFe.pdf",                     "Grüße.pdf")]
        [TestCase("attachment; filename=\"=?UTF-8?B?R3LDvMOfZS5wZGY=?=\"",                  "Grüße.pdf")]
        [TestCase("attachment; filename=plain.pdf; filename*=UTF-8''better.pdf",            "better.pdf")]
        [TestCase("attachment; filename=\"semi;colon.pdf\" (a comment; here)",              "semi;colon.pdf")]
        [TestCase("ATTACHMENT; FILENAME=\"a\\\"quote.pdf\"",                                "a\"quote.pdf")]
        public void File_names_as_mail_programs_write_them(String Disposition, String FileName)
        {

            var disposition = MimeContentDisposition.Parse(Disposition)!;

            Assert.That(disposition.IsAttachment, Is.True);
            Assert.That(disposition.FileName,     Is.EqualTo(FileName));

        }

        [Test]
        public void A_content_type_that_cannot_be_read_is_text_plain()
        {
            Assert.That(MimeContentType.Parse("garbage", MimeContentType.TextPlain).MimeType, Is.EqualTo("text/plain"));
            Assert.That(MimeContentType.Parse("Text/HTML; Charset=UTF-8", MimeContentType.TextPlain).MimeType, Is.EqualTo("text/html"), "type and subtype do not care about case");
        }

        #endregion

        #region Transfer encodings and charsets

        [Test]
        public void Quoted_printable_with_soft_line_breaks_in_iso_8859_1()
        {

            var message = Parse("Content-Type: text/plain; charset=iso-8859-1\n" +
                                "Content-Transfer-Encoding: quoted-printable\n" +
                                "\n" +
                                "Sch=F6ne Gr=FC=DFe, das ist eine sehr lange Zeile, die umbrochen=\n" +
                                " wurde. 1+1=3D2 und ein loses = bleibt.\n");

            Assert.That(message.TextBody!.GetText(), Is.EqualTo("Schöne Grüße, das ist eine sehr lange Zeile, die umbrochen wurde. 1+1=2 und ein loses = bleibt.\r\n"));

        }

        [Test]
        public void Base64_with_line_breaks_and_stray_characters()
        {

            var message = Parse("Content-Type: text/plain; charset=utf-8\n" +
                                "Content-Transfer-Encoding: BASE64\n" +
                                "\n" +
                                "U2Now7Zu\n" +
                                "ZSBH\r\n" +
                                "csO8w5*9l\n" +
                                "\n");

            Assert.That(message.TextBody!.GetText(), Is.EqualTo("Schöne Grüße"));

        }

        [TestCase("padded by a relay  \r\nand a tab\t\r\nlast",  "padded by a relay\r\nand a tab\r\nlast",  TestName = "Trailing spaces and tabs before CR LF go")]
        [TestCase("bare LF \nlast \t",                          "bare LF\nlast",                          TestName = "Trailing white space before a bare LF and at the end goes")]
        [TestCase("encoded=20\r\nand=09\r\nnext",               "encoded \r\nand\t\r\nnext",              TestName = "Encoded white space at the end of a line stays (guard)")]
        [TestCase("inner  space stays =\r\nsoft",              "inner  space stays soft",                TestName = "White space before a soft line break and inside a line stays (guard)")]
        [Test(Description = "RFC 2045 §6.7 (3): \"when decoding a Quoted-Printable body, any trailing white space on a line must be deleted, as it will necessarily have been added by intermediate transport agents\"")]
        public void Quoted_printable_decoding_deletes_trailing_white_space(String Encoded, String Decoded)
        {
            Assert.That(Encoding.ASCII.GetString(TransferEncodings.DecodeQuotedPrintable(Encoding.ASCII.GetBytes(Encoded))), Is.EqualTo(Decoded));
        }

        [TestCase("x-private-scheme",  TestName = "An unknown Content-Transfer-Encoding makes the part application/octet-stream")]
        [TestCase("x-uuencode",        TestName = "x-uuencode, which Hermod does not decode, makes the part application/octet-stream")]
        [Test(Description = "RFC 2045 §6.4: \"Any entity with an unrecognized Content-Transfer-Encoding must be treated as if it has a Content-Type of \"application/octet-stream\", regardless of what the Content-Type header field actually says\"")]
        public void A_part_with_an_unknown_transfer_encoding_is_no_text(String TransferEncoding)
        {

            var message = Parse("From: someone@example.org\n" +
                                "MIME-Version: 1.0\n" +
                                "Content-Type: multipart/mixed; boundary=b\n" +
                                "\n" +
                                "--b\n" +
                                "Content-Type: text/plain; charset=us-ascii\n" +
                                "\n" +
                                "The text.\n" +
                                "--b\n" +
                                "Content-Type: text/plain; charset=us-ascii; name=data.txt\n" +
                                "Content-Transfer-Encoding: " + TransferEncoding + "\n" +
                                "\n" +
                                "QmluYXJ5IGRhdGE=\n" +
                                "--b--\n");

            Assert.Multiple(() => {
                Assert.That(message.TextBody?.GetText(),                       Is.EqualTo("The text."));
                Assert.That(message.Attachments.Single().ContentType.MimeType, Is.EqualTo("application/octet-stream"));
                Assert.That(message.Attachments.Single().FileName,             Is.EqualTo("data.txt"));
                Assert.That(message.Attachments.Single().GetContent(),         Is.EqualTo(Encoding.ASCII.GetBytes("QmluYXJ5IGRhdGE=")), "the octets as they are");
            });

        }

        [Test(Description = "RFC 2045 §6.4: a single-part message with an unrecognized Content-Transfer-Encoding is application/octet-stream - no text to show")]
        public void A_message_with_an_unknown_transfer_encoding_has_no_text()
        {

            var message = Parse("From: someone@example.org\nMIME-Version: 1.0\nContent-Type: text/plain; charset=us-ascii\nContent-Transfer-Encoding: x-private-scheme\n\nQmluYXJ5IGRhdGE=\n");

            Assert.Multiple(() => {
                Assert.That(message.TextBody,     Is.Null);
                Assert.That(message.Attachments,  Has.Count.EqualTo(1));
            });

        }

        [TestCase("7BIT",                  TestName = "7BIT in upper case is known (guard)")]
        [TestCase("8bit (a comment)",      TestName = "8bit with a comment is known (guard)")]
        [TestCase("binary",                TestName = "binary is known (guard)")]
        [Test(Description = "RFC 2045 §6.1: \"These values are not case sensitive\"; §1: the MIME header fields \"can include RFC 822 comments, which have no semantic content\" - the known encodings stay text")]
        public void A_part_with_a_known_transfer_encoding_stays_text(String TransferEncoding)
        {
            Assert.That(Parse("Content-Type: text/plain\nContent-Transfer-Encoding: " + TransferEncoding + "\n\nThe text.\n").TextBody?.GetText(), Is.EqualTo("The text.\r\n"));
        }

        [Test]
        public void Text_that_says_UTF8_and_is_not_is_read_as_Windows1252()
        {

            var message = ParseLatin1("Content-Type: text/plain; charset=utf-8\n" +
                                      "Content-Transfer-Encoding: 8bit\n" +
                                      "\n" +
                                      "Grüße\n");

            Assert.That(message.TextBody!.GetText(), Is.EqualTo("Grüße\r\n"));

        }

        #endregion

        #region Multiparts

        private const String Newsletter =
            "From: Shop <news@shop.example>\n" +
            "To: anna@example.org\n" +
            "Subject: Angebote\n" +
            "MIME-Version: 1.0\n" +
            "Content-Type: multipart/mixed; boundary=\"outer\"\n" +
            "\n" +
            "This is a preamble.\n" +
            "--outer\n" +
            "Content-Type: multipart/alternative; boundary=inner\n" +
            "\n" +
            "--inner\n" +
            "Content-Type: text/plain; charset=utf-8\n" +
            "\n" +
            "Nur Text\n" +
            "--inner\n" +
            "Content-Type: multipart/related; boundary=\"rel\"; type=\"text/html\"\n" +
            "\n" +
            "--rel\n" +
            "Content-Type: text/html; charset=utf-8\n" +
            "\n" +
            "<p>HTML mit <img src=\"cid:logo@shop\"></p>\n" +
            "--rel\n" +
            "Content-Type: image/png\n" +
            "Content-ID: <logo@shop>\n" +
            "Content-Transfer-Encoding: base64\n" +
            "\n" +
            "iVBORw0KGgo=\n" +
            "--rel--\n" +
            "--inner--\n" +
            "--outer\n" +
            "Content-Type: application/pdf; name=\"preise.pdf\"\n" +
            "Content-Disposition: attachment; filename=\"preise.pdf\"\n" +
            "Content-Transfer-Encoding: base64\n" +
            "\n" +
            "JVBERi0=\n" +
            "--outer--\n" +
            "This is an epilogue.\n";

        [Test]
        public void A_newsletter_with_alternative_related_and_an_attachment()
        {

            var message = Parse(Newsletter);

            Assert.Multiple(() =>
            {

                Assert.That(message.Root.PartId,                    Is.EqualTo(""), "the top of a multipart is a container");
                Assert.That(message.Root.Children.Count,            Is.EqualTo(2),  "preamble and epilogue are no parts");

                Assert.That(message.TextBody?.PartId,                Is.EqualTo("1.1"));
                Assert.That(message.TextBody?.GetText(),             Is.EqualTo("Nur Text"));
                Assert.That(message.HtmlBody?.PartId,                Is.EqualTo("1.2.1"), "the root of the related");
                Assert.That(message.HtmlBody?.GetText(),             Does.Contain("cid:logo@shop"));

                var logo = message.FindByContentId("<logo@shop>");
                Assert.That(logo?.PartId,                             Is.EqualTo("1.2.2"));
                Assert.That(logo?.IsInlineResource,                   Is.True);
                Assert.That(logo?.GetContent().Take(4),               Is.EqualTo(new Byte[] { 0x89, 0x50, 0x4E, 0x47 }));

                Assert.That(message.Attachments.Select(part => part.FileName), Is.EqualTo(new[] { "preise.pdf" }), "the logo is shown, not listed");
                Assert.That(message.FindPart("2")?.GetContent(),     Is.EqualTo(Encoding.ASCII.GetBytes("%PDF-")));

            });

        }

        [Test]
        public void Every_part_keeps_the_octets_it_arrived_as()
        {

            var raw     = Encoding.UTF8.GetBytes(Newsletter.Replace("\n", "\r\n"));
            var message = MimeMessage.Parse(raw);
            var text    = message.FindPart("1.1")!;

            // What a multipart/signed signature is made over: the part from its first
            // header line to the end of its body, without the line break before the
            // next delimiter (RFC 3156 §5).
            Assert.That(Encoding.UTF8.GetString(text.Raw.Span), Is.EqualTo("Content-Type: text/plain; charset=utf-8\r\n\r\nNur Text"));
            Assert.That(message.Root.Raw.Length,                 Is.EqualTo(raw.Length));

        }

        [Test]
        public void A_multipart_whose_end_never_comes_ends_at_the_end()
        {

            var message = Parse("Content-Type: multipart/mixed; boundary=b\n" +
                                "\n" +
                                "--b\n" +
                                "Content-Type: text/plain\n" +
                                "\n" +
                                "first\n" +
                                "--b\n" +
                                "Content-Type: text/plain; name=second.txt\n" +
                                "\n" +
                                "second\n");

            Assert.That(message.Root.Children.Count,        Is.EqualTo(2));
            Assert.That(message.TextBody?.GetText(),         Is.EqualTo("first"));
            Assert.That(message.Attachments.Single().GetText(), Is.EqualTo("second\r\n"));

        }

        [Test]
        public void A_line_that_only_begins_like_the_boundary_is_content()
        {

            var message = Parse("Content-Type: multipart/mixed; boundary=b\n" +
                                "\n" +
                                "--b\n" +
                                "\n" +
                                "--bx is not the boundary\n" +
                                "--b--\n");

            Assert.That(message.TextBody?.GetText(), Is.EqualTo("--bx is not the boundary"));

        }

        [Test(Description = "RFC 2046 §5.1.1: transport-padding := *LWSP-char - \"receivers MUST be able to handle padding added by message transports\"; \"If a boundary delimiter line appears to end with white space, the white space must be presumed to have been added by a gateway, and must be deleted\" - in the old model's EMail.Parse")]
        public void Delimiter_lines_with_transport_padding_are_read_by_the_old_model()
        {

            EMail? email = null;

            Assert.That(() => email = EMail.Parse([
                                          "From: someone@example.org",
                                          "MIME-Version: 1.0",
                                          "Content-Type: multipart/mixed; boundary=\"xyz\"",
                                          "",
                                          "--xyz  ",
                                          "Content-Type: text/plain",
                                          "",
                                          "one",
                                          "--xyz\t",
                                          "Content-Type: text/plain",
                                          "",
                                          "two",
                                          "--xyz-- ",
                                          ""
                                      ]),
                        Throws.Nothing);

            Assert.That(email!.Body.NestedBodyparts.Select(part => String.Join("\r\n", part.MailBody)), Is.EqualTo(new[] { "one", "two" }));

        }

        /// <summary>
        /// A multipart of two text parts, "one" and "two", under the given Content-Type, whose
        /// boundary is "xyz", read by the old model.
        /// </summary>
        private static IEnumerable<String> PartsInTheOldModel(String ContentType)

            => EMail.Parse([
                   "From: someone@example.org",
                   "MIME-Version: 1.0",
                   "Content-Type: " + ContentType,
                   "",
                   "--xyz",
                   "Content-Type: Text/Plain",
                   "",
                   "one",
                   "--xyz",
                   "Content-Type: text/plain",
                   "",
                   "two",
                   "--xyz--",
                   ""
               ]).Body.NestedBodyparts.Select(part => String.Join("\r\n", part.MailBody));

        [TestCase("multipart/mixed; boundary=xyz",                                         TestName = "The old model reads multipart/mixed")]
        [TestCase("Multipart/Mixed; boundary=xyz",                                         TestName = "The old model reads Multipart/Mixed")]
        [TestCase("MULTIPART/MIXED; boundary=xyz",                                         TestName = "The old model reads MULTIPART/MIXED")]
        [TestCase("multipart/mixed; Boundary=xyz",                                         TestName = "The old model reads Boundary=")]
        [TestCase("multipart/mixed; BOUNDARY=\"xyz\"",                                     TestName = "The old model reads BOUNDARY= quoted")]
        [TestCase("Multipart/Report; report-type=disposition-notification; boundary=xyz",  TestName = "The old model reads Multipart/Report")]
        [TestCase("multipart/mixed; boundary = xyz",                                       TestName = "The old model reads white space around =")]
        [TestCase("multipart/mixed; boundary=xyz (a comment)",                             TestName = "The old model reads a comment after the boundary")]
        [TestCase("multipart/mixed (a comment); boundary=xyz",                             TestName = "The old model reads a comment after the subtype")]
        [TestCase("multipart/related; boundary=xyz",                                       TestName = "The old model reads an unlisted multipart subtype as mixed")]
        [Test(Description = "RFC 2045 §5.1: \"The type, subtype, and parameter names are not case sensitive\"; §1: the MIME header fields follow RFC 822's syntax and \"can include RFC 822 comments, which have no semantic content\"; RFC 2046 §5.1.7: unrecognized subtypes of multipart \"as being equivalent to \"multipart/mixed\"\" - in the old model's EMail.Parse, as in MimeMessage")]
        public void A_Content_Type_is_read_by_the_old_model_as_by_the_MIME_reader(String ContentType)
        {
            Assert.That(PartsInTheOldModel(ContentType), Is.EqualTo(new[] { "one", "two" }));
        }

        [Test(Description = "RFC 2045 §5.1: parameters are \"modifiers of the media subtype\", and RFC 2046 §5.1.1 defines boundary for multipart - a text/plain with a parameter ending in \"boundary\" is not split in the old model, a line \"--\" in it is text")]
        public void A_text_with_a_parameter_ending_in_boundary_is_not_split_by_the_old_model()
        {

            var email = EMail.Parse([ "From: someone@example.org", "Content-Type: text/plain; x-boundary=xyz", "", "above", "--", "below" ]);

            Assert.Multiple(() => {
                Assert.That(email.Body.NestedBodyparts,  Is.Empty);
                Assert.That(email.Body.MailBody,         Is.EqualTo(new[] { "above", "--", "below" }));
            });

        }

        [Test(Description = "Hostile input: a multipart without a single delimiter line is read by the old model's EMail.Parse - which MdnGeneratingMailStorage runs on every message it stores - as a body without parts, not with an exception")]
        public void A_multipart_without_delimiters_is_read_by_the_old_model()
        {

            EMail? email = null;

            Assert.That(() => email = EMail.Parse([
                                          "From: someone@example.org",
                                          "Content-Type: multipart/mixed; boundary=xyz",
                                          "",
                                          "No delimiter anywhere."
                                      ]),
                        Throws.Nothing);

            Assert.That(email!.Body.NestedBodyparts, Is.Empty);
            Assert.That(email.Body.MailBody,         Is.EqualTo(new[] { "No delimiter anywhere." }));

        }

        [Test]
        public void A_signed_message_shows_its_content_and_lists_no_signature()
        {

            var message = Parse("Content-Type: multipart/signed; micalg=pgp-sha512; protocol=\"application/pgp-signature\"; boundary=s\n" +
                                "\n" +
                                "--s\n" +
                                "Content-Type: text/plain; charset=utf-8\n" +
                                "\n" +
                                "signed text\n" +
                                "--s\n" +
                                "Content-Type: application/pgp-signature; name=signature.asc\n" +
                                "\n" +
                                "-----BEGIN PGP SIGNATURE-----\n" +
                                "-----END PGP SIGNATURE-----\n" +
                                "--s--\n");

            Assert.That(message.Pgp,                  Is.EqualTo("signed"));
            Assert.That(message.TextBody?.GetText(),  Is.EqualTo("signed text"));
            Assert.That(message.Attachments,          Is.Empty);

        }

        [Test]
        public void An_encrypted_message_has_no_body_to_show()
        {

            var message = Parse("Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=e\n" +
                                "\n" +
                                "--e\n" +
                                "Content-Type: application/pgp-encrypted\n" +
                                "\n" +
                                "Version: 1\n" +
                                "--e\n" +
                                "Content-Type: application/octet-stream; name=encrypted.asc\n" +
                                "\n" +
                                "-----BEGIN PGP MESSAGE-----\n" +
                                "--e--\n");

            Assert.That(message.Pgp,          Is.EqualTo("encrypted"));
            Assert.That(message.TextBody,     Is.Null);
            Assert.That(message.HtmlBody,     Is.Null);
            Assert.That(message.Attachments,  Is.Empty, "the ciphertext is the message, not an attachment of it");

        }

        [Test]
        public void A_forwarded_message_is_an_attachment_and_a_message_of_its_own()
        {

            var message = Parse("Content-Type: multipart/mixed; boundary=f\n" +
                                "\n" +
                                "--f\n" +
                                "\n" +
                                "see below\n" +
                                "--f\n" +
                                "Content-Type: message/rfc822\n" +
                                "\n" +
                                "Subject: =?UTF-8?Q?Urspr=C3=BCnglich?=\n" +
                                "Content-Type: multipart/mixed; boundary=g\n" +
                                "\n" +
                                "--g\n" +
                                "\n" +
                                "inner text\n" +
                                "--g\n" +
                                "Content-Type: image/jpeg\n" +
                                "\n" +
                                "xyz\n" +
                                "--g--\n" +
                                "--f--\n");

            var forwarded = message.Attachments.Single();

            Assert.Multiple(() =>
            {
                Assert.That(forwarded.PartId,                             Is.EqualTo("2"));
                Assert.That(forwarded.EmbeddedMessage?.Subject,          Is.EqualTo("Ursprünglich"));
                Assert.That(forwarded.EmbeddedMessage?.TextBody?.PartId, Is.EqualTo("2.1"));
                Assert.That(message.FindPart("2.2")?.ContentType.MimeType, Is.EqualTo("image/jpeg"), "IMAP numbering into the forwarded message");
            });

        }

        [Test]
        public void A_message_that_is_not_a_multipart_is_part_1()
        {

            var message = Parse("Subject: x\n\nhello\n");

            Assert.That(message.Root.PartId,       Is.EqualTo("1"));
            Assert.That(message.TextBody,          Is.SameAs(message.Root));
            Assert.That(message.FindPart("1"),     Is.SameAs(message.Root));

        }

        [Test]
        public void Nesting_beyond_the_limit_is_kept_but_not_looked_into()
        {

            var text = new StringBuilder();

            for (var i = 0; i < MimeMessage.MaxDepth + 10; i++)
                text.Append($"Content-Type: multipart/mixed; boundary=b{i}\n\n--b{i}\n");

            text.Append("\nbottom\n");

            Assert.DoesNotThrow(() => Parse(text.ToString()));

        }

        [Test]
        public void Bare_LF_line_ends_are_read_like_CRLF()
        {

            var message = MimeMessage.Parse(Encoding.ASCII.GetBytes("Subject: lf\nContent-Type: multipart/alternative; boundary=x\n\n--x\nContent-Type: text/plain\n\nlf only\n--x--\n"));

            Assert.That(message.Subject,              Is.EqualTo("lf"));
            Assert.That(message.TextBody?.GetText(),  Is.EqualTo("lf only"));

        }

        #endregion

        #region Message ids and List-Id

        [Test]
        public void Message_ids_without_their_brackets()
        {

            var message = Parse("Message-ID: <a@x>\n" +
                                "In-Reply-To: <b@x>\n" +
                                "References: <c@x>\n <b@x>\n" +
                                "\n" +
                                "x\n");

            Assert.That(message.MessageId,   Is.EqualTo("a@x"));
            Assert.That(message.InReplyTo,   Is.EqualTo(new[] { "b@x" }));
            Assert.That(message.References,  Is.EqualTo(new[] { "c@x", "b@x" }));

        }

        [Test(Description = "RFC 5322 Appendix A.6.3 and §4.5.4: obs-id-left = local-part, obs-id-right = domain - with their CFWS: \"<1234   @   local(blah)  .machine .example>\" is 1234@local.machine.example; §4: \"MUST be accepted and parsed\"")]
        public void An_obsolete_message_id_is_read_as_id_left_at_id_right()
        {

            var message = Parse("Message-ID  : <1234   @   local(blah)  .machine .example>\n" +
                                "In-Reply-To: <a (one) @ x> \"a phrase\" <b@ y .example>\n" +
                                "References: (a comment <not@an.id>) <c@x>\n" +
                                "\n" +
                                "x\n");

            Assert.Multiple(() => {
                Assert.That(message.MessageId,   Is.EqualTo("1234@local.machine.example"));
                Assert.That(message.InReplyTo,   Is.EqualTo(new[] { "a@x", "b@y.example" }));
                Assert.That(message.References,  Is.EqualTo(new[] { "c@x" }), "a msg-id in a comment is none");
            });

        }

        [TestCase("<id@[192.0.2.1]>",                         "id@[192.0.2.1]",                 TestName = "RFC 5322 §3.6.4: id-right as a no-fold-literal (guard)")]
        [TestCase("<abcd.1234@local.machine.test> (a comment)", "abcd.1234@local.machine.test", TestName = "RFC 5322 §3.6.4: msg-id with CFWS after it (guard)")]
        [Test(Description = "RFC 5322 §3.6.4: msg-id = [CFWS] \"<\" id-left \"@\" id-right \">\" [CFWS]")]
        public void A_message_id_is_read(String Header, String Expected)
        {
            Assert.That(Parse("Message-ID: " + Header + "\n\nx\n").MessageId, Is.EqualTo(Expected));
        }

        [TestCase("Hermod developers <hermod-dev.lists.example.org>",  "Hermod developers",  "hermod-dev.lists.example.org")]
        [TestCase("\"Hermod, dev\" <hermod-dev.lists.example.org>",    "Hermod, dev",        "hermod-dev.lists.example.org")]
        [TestCase("<announce.example.org>",                             "",                   "announce.example.org")]
        [TestCase("=?UTF-8?Q?Gr=C3=BC=C3=9Fe?= <gruesse.example.org>",  "Grüße",              "gruesse.example.org")]
        [TestCase("bare.list.example.org",                              "",                   "bare.list.example.org")]
        public void List_ids_as_RFC2919_writes_them(String Header, String Name, String Id)
        {

            Assert.That(ListId.TryParse(Header, out var listId), Is.True);
            Assert.That(listId!.Name,            Is.EqualTo(Name));
            Assert.That(listId.Identification,   Is.EqualTo(Id));

        }

        [TestCase("anna@example.org")]
        [TestCase("<anna@example.org>")]
        [TestCase("")]
        public void A_mailbox_is_no_list_id(String Header)
        {
            Assert.That(ListId.TryParse(Header, out _), Is.False);
        }

        #region The description of a List-Id, a phrase of several words (E-43)

        [TestCase("Sales \"EU\" <sales.eu.example.org>",              "Sales EU",               TestName = "A quoted word after an atom loses its quotes")]
        [TestCase("\"Sales\" EU <sales.eu.example.org>",              "Sales EU",               TestName = "A quoted word before an atom loses its quotes")]
        [TestCase("\"Sales\" \"EU\" <sales.eu.example.org>",          "Sales EU",               TestName = "Two quoted words lose all four quotes")]
        [TestCase("\"Sales, EU\" \"(Team)\" <sales.eu.example.org>",  "Sales, EU (Team)",       TestName = "Two quoted words with a comma and parentheses in them")]
        [TestCase("Hermod \"dev\" team <dev.lists.example.org>",      "Hermod dev team",        TestName = "A quoted word between two atoms")]
        [TestCase("\"Sales \\\"EU\\\"\" \"x\" <sales.eu.example.org>", "Sales \"EU\" x",        TestName = "A quoted-pair in the first of two quoted words is its character")]
        [TestCase("=?UTF-8?Q?=22Sales=22?= <sales.eu.example.org>",   "\"Sales\"",              TestName = "A quote an encoded word stands for is text and stays")]
        [TestCase("List Header Mailing List <list-header.nisto.com>", "List Header Mailing List", TestName = "RFC 2919 §3: a phrase of atoms (guard)")]
        [TestCase("\"Sales \\\"EU\\\"\" <sales.eu.example.org>",      "Sales \"EU\"",           TestName = "One quoted word with a quoted-pair in it (guard)")]
        [TestCase("\"Sales \\\\ EU\" <sales.eu.example.org>",         "Sales \\ EU",            TestName = "One quoted word with a quoted backslash in it (guard)")]
        [TestCase("\"Sales (EU)\" <sales.eu.example.org>",            "Sales (EU)",             TestName = "Parentheses in a quoted word are text (guard)")]
        [TestCase("Sales (team) <sales.eu.example.org>",              "Sales (team)",           TestName = "RFC 2919 §3 allows no comments around tokens: parentheses stay (guard)")]
        [Test(Description = "RFC 2919 §3: list-id-header = \"List-ID:\" [phrase] \"<\" list-id \">\" CRLF, and \"any MUA that intends to make use of the description should be prepared to properly parse and decode any encoded strings or other legal phrase components\"; RFC 5322 §3.2.5: phrase = 1*word, word = atom / quoted-string, and §3.2.4: \"nor the quote characters themselves are part of the quoted-string\". The finding E-43 of SMTPConformanceTests")]
        public void The_description_of_a_list_is_its_phrase_as_a_person_reads_it(String Header, String Name)
        {

            var message = Parse("From: a@example.org\nTo: me@example.net\nList-Id: " + Header + "\nSubject: Hi\n\nx\n");

            Assert.Multiple(() => {
                Assert.That(ListId.Parse(Header)?.Name,  Is.EqualTo(Name), "ListId.Parse");
                Assert.That(message.ListId?.Name,        Is.EqualTo(Name), "MimeMessage.ListId");
            });

        }

        [TestCase("\"Sales\" \"EU\"",   "Sales EU",     TestName = "Two quoted words read as a mailbox's display name the same")]
        [TestCase("Sales \"EU\"",       "Sales EU",     TestName = "An atom and a quoted word read as a mailbox's display name the same")]
        [Test(Description = "The description of a List-Id and the display name of a mailbox are both RFC 5322 phrases: one phrase, one reading")]
        public void A_list_description_reads_as_the_same_phrase_in_a_mailbox(String Phrase, String Name)
        {

            Assert.Multiple(() => {
                Assert.That(ListId.Parse(Phrase + " <sales.eu.example.org>")?.Name,     Is.EqualTo(Name), "List-Id");
                Assert.That(MailboxAddress.Parse(Phrase + " <sales@example.org>")?.Name, Is.EqualTo(Name), "mailbox");
            });

        }

        #endregion

        [Test]
        public void The_old_model_reads_Reply_To()
        {

            var email = EMail.Parse([
                            "From: Alice <alice@example.com>",
                            "To: Bob <bob@example.org>",
                            "Reply-To: replies@example.com",
                            "Subject: hi",
                            "",
                            "x"
                        ]);

            Assert.That(email.ReplyTo, Is.Not.Null);
            Assert.That(email.ReplyTo.ToString(), Does.Contain("replies@example.com"));

        }

        #endregion

    }

}
