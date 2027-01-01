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
    /// Comments in an address list (RFC 5322 §3.2.2): what is in one is text. A quotation mark opens no
    /// quoted-string there, and a quoted-pair is the character alone - the mailboxes before and after the
    /// comment are the same with it and without it.
    /// </summary>
    [TestFixture]
    public sealed class AddressCommentTests
    {

        private static readonly String[] JoeAndBob = [ "joe@example.org", "bob@example.org" ];

        private static String[] InMimeMessage(String To)
            => [.. MimeMessage.Parse(Encoding.ASCII.GetBytes($"From: mary@example.net\r\nTo: {To}\r\nSubject: Hi\r\n\r\nText.\r\n")).To.Select(mailbox => mailbox.Address)];

        private static String[] InEMail(String To)
            => [.. EMail.Parse([ "From: mary@example.net", $"To: {To}", "Subject: Hi", "", "Text." ]).To.Select(address => address.Address.ToString())];


        #region E-49: a comment that swallows the next recipient

        public static IEnumerable<TestCaseData> ListsWithComments()
        {

            static TestCaseData Case(String To, String What, Boolean Open)
            {
                var testCase = new TestCaseData(To).SetName($"Two recipients are two, whatever a comment holds: {What}");
                return Open ? testCase : testCase;
            }

            yield return Case("joe@example.org (6'2\" tall), bob@example.org",        "a quotation mark",                              true);
            yield return Case("Joe (the \"man) <joe@example.org>, bob@example.org",   "a quotation mark before the address",           true);
            yield return Case("joe@example.org (a \\( b), bob@example.org",           "an opening parenthesis as a quoted-pair",       true);
            yield return Case("joe@example.org (smile :-\\)), bob@example.org",       "a closing parenthesis as a quoted-pair",        false);
            yield return Case("joe@example.org (\"Joe, the man\"), bob@example.org",  "two quotation marks with a comma between them", false);
            yield return Case("joe@example.org (Joe (the man), Jr.), bob@example.org", "a comment in the comment, and a comma",        false);
            yield return Case("joe@example.org (<eve@example.net>), bob@example.org",  "an address in angle brackets",                 false);

        }

        [TestCaseSource(nameof(ListsWithComments))]
        [Description("RFC 5322 §3.2.2: ctext = %d33-39 / %d42-91 / %d93-126, the quotation mark %d34 among it, ccontent = ctext / quoted-pair / comment - a quotation mark in a comment opens no quoted-string, and \"\\(\" no comment; the comma after the comment separates two mailboxes (§3.4). MailAddressParser, which DMARC and the relay read addresses with, has both")]
        public void Two_recipients_are_two_whatever_a_comment_holds(String To)

            => Assert.Multiple(() => {
                   Assert.That(InMimeMessage(To),                       Is.EqualTo(JoeAndBob), "MimeMessage");
                   Assert.That(InEMail(To),                             Is.EqualTo(JoeAndBob), "EMail");
                   Assert.That(MailAddressParser.ParseAddressList(To),  Is.EqualTo(JoeAndBob), "MailAddressParser");
               });


        [Test]
        [Description("RFC 5322 §3.2.2, as above, for who wrote the message: the From of two mailboxes is one for a reader and two for the DMARC check when a comment in it holds a quotation mark")]
        public void A_From_of_two_mailboxes_is_two_for_the_reader_too()

            => Assert.That(MimeMessage.Parse(Encoding.ASCII.GetBytes("From: joe@example.org (6'2\" tall), bob@example.org\r\nSender: joe@example.org\r\nSubject: Hi\r\n\r\nText.\r\n")).From.Select(mailbox => mailbox.Address),
                           Is.EqualTo(JoeAndBob));

        #endregion

        #region E-50: the name in a comment

        [TestCase("joe@example.org (Joe \\(JM\\) Doe)",  "Joe (JM) Doe")]
        [TestCase("joe@example.org (:-\\))",             ":-)")]
        [TestCase("joe@example.org (6'2\" tall)",        "6'2\" tall")]
        [TestCase("joe@example.org (Joe Doe)",           "Joe Doe")]
        [TestCase("joe@example.org (=?UTF-8?Q?J=C3=B6rg?=)", "J\u00F6rg")]
        [TestCase("\"a(b)c\"@example.org",               null)]
        [Description("RFC 5322 §3.2.2: \"the comment is what is contained between the two parentheses\", and \"the \"\\\" in any quoted-pair\" is \"not part of the comment\"; a quotation mark in it is ctext. In a quoted-string - the local-part \"a(b)c\" - parentheses are no comment")]
        public void The_name_in_a_comment_is_what_the_parentheses_enclose(String Mailbox, String? Name)

            => Assert.That(MailboxAddress.ParseList(Mailbox).Single().Name, Is.EqualTo(Name));

        #endregion

    }

}
