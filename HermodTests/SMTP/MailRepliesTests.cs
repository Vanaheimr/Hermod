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
    /// What an answer takes from the message it answers, and the list it came through: the
    /// subject of a reply (RFC 5322 §3.6.5), List-Post as MailReplies reads it and the older
    /// builder writes it (RFC 2369 §2, §3.4), and its mailto URL (RFC 6068 §2). The findings
    /// E-22 to E-25 of SMTPConformanceTests.
    /// </summary>
    [TestFixture]
    public class MailRepliesTests
    {

        #region Helpers

        private static MimeMessage WithListPost(String ListPost)
            => MimeMessage.Parse(Encoding.UTF8.GetBytes($"From: author@example.org\r\nTo: list@example.org\r\nList-Post: {ListPost}\r\nSubject: A post\r\n\r\nText.\r\n"));

        private static IReadOnlyList<String> Written(String ListPost)
        {

            var builder = new TextEMailBuilder {
                              From     = EMailAddress.Parse("Mary Smith <mary@example.net>"),
                              Subject  = "A post",
                              Text     = "Hello.\r\n"
                          };

            builder.To       = EMailAddressListBuilder.Create(EMailAddress.Parse("John Doe <john@example.org>")!);
            builder.ListPost = SimpleEMailAddress.Parse(ListPost);

            return [ .. ((EMail) builder).ToText(false) ];

        }

        #endregion


        #region E-22: one "Re: " in the subject of a reply

        [TestCase("[dev] Re: Hello",              "Re: [dev] Hello",       TestName = "Reply subject: a list's tag before Re:")]
        [TestCase("Re: [dev] Re: Hello",          "Re: [dev] Hello",       TestName = "Reply subject: Re: before and after a list's tag")]
        [TestCase("AW: [dev] WG: Hello",          "Re: [dev] Hello",       TestName = "Reply subject: other languages' prefixes around a list's tag")]
        [TestCase("[dev] Re: [DEV] Re: Hello",    "Re: [dev] Hello",       TestName = "Reply subject: a list's tag twice is kept once")]
        [TestCase("[dev] [announce] Re: Hello",   "Re: [dev] [announce] Hello", TestName = "Reply subject: two lists' tags are kept")]
        [TestCase("[dev] Hello",                  "Re: [dev] Hello",       TestName = "Reply subject: a list's tag, no Re:")]
        [TestCase("[PATCH 1/3] Fix the queue",    "Re: [PATCH 1/3] Fix the queue", TestName = "Reply subject: brackets that are no prefix stay")]
        [TestCase("Re: Re: Hello",                "Re: Hello",             TestName = "Reply subject: Re: twice")]
        [TestCase("Hello [dev] Re: x",            "Re: Hello [dev] Re: x", TestName = "Reply subject: what is inside the subject stays")]
        public void The_subject_of_a_reply_has_one_Re(String Subject, String Reply)

            => Assert.That(MailReplies.ReplySubject(Subject), Is.EqualTo(Reply));

        [Test]
        public void The_subject_of_a_forward_keeps_a_lists_tag_once()

            => Assert.That(MailReplies.ForwardSubject("[dev] Re: Hello"), Is.EqualTo("Fwd: [dev] Hello"));

        #endregion

        #region E-23 and E-24: List-Post as RFC 2369 has it

        [TestCase("<mailto:list@example.org>",                                         "list@example.org",     TestName = "List-Post: a mailto URL")]
        [TestCase("<mailto:list@\r\n example.org>",                                    "list@example.org",     TestName = "List-Post: folded inside the URL")]
        [TestCase("< mailto:list@example.org >",                                       "list@example.org",     TestName = "List-Post: white space around the URL")]
        [TestCase("<mailto:list@exam ple.org>",                                        "list@example.org",     TestName = "List-Post: white space inside the URL")]
        [TestCase("(not <mailto:wrong@example.org>) <mailto:list@example.org>",        "list@example.org",     TestName = "List-Post: a URL in a comment before is none")]
        [TestCase("(a (nested \\) one)) <mailto:list@example.org>",                    "list@example.org",     TestName = "List-Post: a nested comment with a quoted-pair before")]
        [TestCase("<https://example.org/post> (moderated) <mailto:other@example.org>", null,                   TestName = "List-Post: a URL after another and no comma is ignored")]
        [TestCase("<https://example.org/post>, by mail: <mailto:other@example.org>",   null,                   TestName = "List-Post: a URL after a sub-item that is no URL is ignored")]
        [TestCase("<https://example.org/post>,\r\n <mailto:list@example.org>",         "list@example.org",     TestName = "List-Post: a mailto URL after another, a comma between")]
        [TestCase("<https://example.org/post> (web) , <mailto:list@example.org>",      "list@example.org",     TestName = "List-Post: a comment before the comma")]
        [TestCase("<mailto:list@example.org> (moderated)",                             "list@example.org",     TestName = "List-Post: a comment after the URL")]
        [TestCase("<MAILTO:list@example.org>",                                         "list@example.org",     TestName = "List-Post: the scheme in upper case")]
        [TestCase("<mailto:list@example.org?subject=post>",                            "list@example.org",     TestName = "List-Post: header fields of the URL")]
        [TestCase("<mailto:dev%2Fannounce@example.org>",                               "dev/announce@example.org", TestName = "List-Post: a percent-encoded address")]
        [TestCase("<https://example.org/post>",                                        null,                   TestName = "List-Post: no mailto URL")]
        [TestCase("NO (posting not allowed on this list)",                             null,                   TestName = "List-Post: NO")]
        [TestCase("mailto:list@example.org",                                           null,                   TestName = "List-Post: a URL without angle brackets is none")]
        [TestCase("<mailto:list@example.org",                                          null,                   TestName = "List-Post: no closing angle bracket")]
        public void List_Post_names_the_list(String ListPost, String? Address)

            => Assert.That(MailReplies.ListPost(WithListPost(ListPost)), Is.EqualTo(Address));

        [Test]
        public void A_reply_to_the_list_goes_to_the_address_List_Post_names()
        {

            var addressing = MailReplies.Addressing(WithListPost("(post here) <mailto:list@\r\n example.org>"), ReplyKind.List, [ "me@example.net" ]);

            Assert.That(addressing.To.Select(mailbox => mailbox.Address), Is.EqualTo(new[] { "list@example.org" }));

        }

        #endregion

        #region E-25: the List-Post the older builder writes

        [TestCase("dev-announce@lists.example.org", "<mailto:dev-announce@lists.example.org>",     TestName = "List-Post written: nothing to encode")]
        [TestCase("dev/announce@lists.example.org", "<mailto:dev%2Fannounce@lists.example.org>",   TestName = "List-Post written: a slash")]
        [TestCase("dev?announce@lists.example.org", "<mailto:dev%3Fannounce@lists.example.org>",   TestName = "List-Post written: a question mark")]
        [TestCase("list#1@lists.example.org",       "<mailto:list%231@lists.example.org>",         TestName = "List-Post written: a number sign")]
        [TestCase("list%1@lists.example.org",       "<mailto:list%251@lists.example.org>",         TestName = "List-Post written: a percent sign")]
        public void List_Post_is_written_as_a_mailto_URL_of_the_address(String Address, String ListPost)
        {

            var lines   = Written(Address);
            var message = MimeMessage.Parse(Encoding.UTF8.GetBytes(String.Join("\r\n", lines) + "\r\n"));

            Assert.Multiple(() => {
                Assert.That(lines,                         Has.Member("List-Post: " + ListPost));
                Assert.That(MailReplies.ListPost(message), Is.EqualTo(Address));
            });

        }

        #endregion


        #region Whom an answer goes to: local-parts that differ in case (RFC 5321 §2.4)

        private static MimeMessage Original(String Header)
            => MimeMessage.Parse(Encoding.UTF8.GetBytes($"{Header}Subject: A question\r\n\r\nText.\r\n"));

        private static String[] Addresses(IEnumerable<MailboxAddress> Mailboxes)
            => [.. Mailboxes.Select(mailbox => mailbox.Address)];


        [Test]
        public void A_reply_to_all_goes_to_both_of_two_mailboxes_whose_local_parts_differ_in_case()
        {

            var inTo = MailReplies.Addressing(Original("From: carol@example.org\r\nTo: Smith@example.org, smith@example.org\r\n"),
                                              ReplyKind.All, [ "me@example.net" ]);

            var inCc = MailReplies.Addressing(Original("From: carol@example.org\r\nTo: me@example.net\r\nCc: Smith@example.org, smith@example.org\r\n"),
                                              ReplyKind.All, [ "me@example.net" ]);

            Assert.Multiple(() => {
                Assert.That(Addresses(inTo.To), Is.EqualTo(new[] { "carol@example.org", "Smith@example.org", "smith@example.org" }));
                Assert.That(Addresses(inTo.Cc), Is.Empty);
                Assert.That(Addresses(inCc.To), Is.EqualTo(new[] { "carol@example.org" }));
                Assert.That(Addresses(inCc.Cc), Is.EqualTo(new[] { "Smith@example.org", "smith@example.org" }));
            });

        }


        [Test]
        public void A_message_from_a_mailbox_whose_local_part_differs_in_case_from_ones_own_is_not_ones_own()
        {

            var sender = MailReplies.Addressing(Original("From: Alice@example.org\r\nTo: bob@example.org\r\n"),
                                                ReplyKind.Sender, [ "alice@example.org" ]);

            var all    = MailReplies.Addressing(Original("From: carol@example.org\r\nTo: Alice@example.org, bob@example.org\r\n"),
                                                ReplyKind.All, [ "alice@example.org" ]);

            Assert.Multiple(() => {
                Assert.That(Addresses(sender.To), Is.EqualTo(new[] { "Alice@example.org" }), "the reply goes to the author");
                Assert.That(Addresses(all.To),    Is.EqualTo(new[] { "carol@example.org", "Alice@example.org", "bob@example.org" }));
            });

        }


        [Test]
        public void Domains_that_differ_in_case_alone_are_one()
        {

            var twice = MailReplies.Addressing(Original("From: carol@example.org\r\nTo: smith@EXAMPLE.org, smith@example.org\r\n"),
                                               ReplyKind.All, [ "me@example.net" ]);

            var own   = MailReplies.Addressing(Original("From: carol@example.org\r\nTo: me@example.net, bob@example.org\r\n"),
                                               ReplyKind.All, [ "me@EXAMPLE.net" ]);

            var mine  = MailReplies.Addressing(Original("From: me@EXAMPLE.net\r\nTo: bob@example.org\r\n"),
                                               ReplyKind.Sender, [ "me@example.net" ]);

            Assert.Multiple(() => {
                Assert.That(Addresses(twice.To), Is.EqualTo(new[] { "carol@example.org", "smith@EXAMPLE.org" }));
                Assert.That(Addresses(own.To),   Is.EqualTo(new[] { "carol@example.org", "bob@example.org" }));
                Assert.That(Addresses(mine.To),  Is.EqualTo(new[] { "bob@example.org" }), "one's own message is answered where it went");
            });

        }

        #endregion


        #region E-44, E-45: an internationalized domain, in U-labels and in A-labels (RFC 5890 §2.3.2.4)

        [TestCase("<mailto:list@b%C3%BCcher.test>",    TestName = "An answer to a list goes to its domain in A-labels: percent-encoded in List-Post")]
        [TestCase("<mailto:list@xn--bcher-kva.test>",  TestName = "An answer to a list goes to its domain in A-labels: written so in List-Post (a guard)")]
        public void An_answer_to_a_list_goes_to_its_domain_in_A_labels(String ListPost)
            => Assert.That(Addresses(MailReplies.Addressing(WithListPost(ListPost), ReplyKind.List, [ "me@example.net" ]).To),
                           Is.EqualTo(new[] { "list@xn--bcher-kva.test" }));


        [Test]
        public void List_Post_is_written_with_its_domain_in_A_labels()
            => Assert.That(Written("list@b\u00FCcher.test"), Has.Member("List-Post: <mailto:list@xn--bcher-kva.test>"));


        [Test]
        public void Domains_in_U_labels_and_in_A_labels_are_one()
        {

            var twice = MailReplies.Addressing(Original("From: carol@example.org\r\nTo: bob@xn--bcher-kva.test, bob@b\u00FCcher.test\r\n"),
                                               ReplyKind.All, [ "me@example.net" ]);

            var own   = MailReplies.Addressing(Original("From: carol@example.org\r\nTo: me@xn--bcher-kva.test, bob@example.org\r\n"),
                                               ReplyKind.All, [ "me@b\u00FCcher.test" ]);

            var mine  = MailReplies.Addressing(Original("From: me@b\u00FCcher.test\r\nTo: bob@example.org\r\n"),
                                               ReplyKind.Sender, [ "me@xn--bcher-kva.test" ]);

            Assert.Multiple(() => {
                Assert.That(Addresses(twice.To), Is.EqualTo(new[] { "carol@example.org", "bob@xn--bcher-kva.test" }));
                Assert.That(Addresses(own.To),   Is.EqualTo(new[] { "carol@example.org", "bob@example.org" }));
                Assert.That(Addresses(mine.To),  Is.EqualTo(new[] { "bob@example.org" }), "one's own message is answered where it went");
            });

        }

        #endregion


        #region E-97: a subject of many "Re: "

        [TestCase("Re: ",     300_000,  "Re: Hello")]
        [TestCase("[dev] ",   300_000,  "Re: [dev] Hello")]
        [TestCase("Re: ",         300,  "Re: Hello")]
        [TestCase("[dev] ",       300,  "Re: [dev] Hello")]
        [Description("E-97 - whoever wrote the message wrote its subject: each \"Re: \" is taken off in the time of one, not with the square of their number")]
        public void The_subject_of_a_reply_to_many_Re_is_made_in_time(String Prefix, Int32 Characters, String Expected)
        {

            var subject  = String.Concat(Enumerable.Repeat(Prefix, Characters / Prefix.Length)) + "Hello";
            var clock    = System.Diagnostics.Stopwatch.StartNew();
            var reply    = MailReplies.ReplySubject(subject);

            Assert.Multiple(() => {
                Assert.That(reply,          Is.EqualTo(Expected));
                Assert.That(clock.Elapsed,  Is.LessThan(TimeSpan.FromSeconds(1)));
            });

        }


        [Test(Description = "E-97 - a subject of many list tags, no two alike")]
        public void The_subject_of_a_reply_to_many_tags_is_made_in_time()
        {

            var tags     = String.Join(' ', Enumerable.Range(1, 40_000).Select(number => $"[{number}]"));
            var clock    = System.Diagnostics.Stopwatch.StartNew();
            var reply    = MailReplies.ReplySubject($"Re: {tags} Hello");

            Assert.Multiple(() => {
                Assert.That(reply == $"Re: {tags} Hello",  Is.True);
                Assert.That(clock.Elapsed,                 Is.LessThan(TimeSpan.FromSeconds(1)));
            });

        }

        #endregion

    }

}
