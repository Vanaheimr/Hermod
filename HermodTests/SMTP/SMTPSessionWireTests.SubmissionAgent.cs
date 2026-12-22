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

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The server as the Message Submission Agent (RFC 6409) - a client signed in, no application
    /// to hand its message to: §4.2, "The MSA MUST ensure that all domains in the SMTP envelope
    /// are fully qualified"; §8, "Any message forwarded or delivered by the MSA MUST conform to
    /// the requirements of [SMTP-MTA] and [MESSAGE-FORMAT]"; §8.3, a Message-ID for the message
    /// that lacks one. And RFC 5321 §6.4: none of it for mail from other servers.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        private const String SubmittedDate = "Date: Thu, 26 Nov 2026 10:00:00 +0000";

        private static String[] FieldsOf(String Message, String Name)
            => [ .. Message[..Message.IndexOf("\r\n\r\n", StringComparison.Ordinal)].
                    Split("\r\n").
                    Where (line => line.StartsWith(Name + ":", StringComparison.OrdinalIgnoreCase)).
                    Select(line => line[(Name.Length + 1)..].Trim()) ];

        /// <summary>
        /// Signed in as alice on the submission port, no application: the server stores what is
        /// for its own domain. The reply to the end of data of one message with this header.
        /// </summary>
        private static async Task<(Int32 Code, String Text)> SubmitAsync(Server Server, String Header, String RcptTo = "bob@hermod.test")
        {

            var (wire, _) = await SecureAsync(Server, Server.SubmissionPort);

            using (wire)
            {
                Assert.That(await wire.CommandAsync("AUTH PLAIN " + Plain("", "alice", "secret")), Is.EqualTo(235));
                Assert.That(await wire.CommandAsync("MAIL FROM:<alice@hermod.test>"),             Is.EqualTo(250));
                Assert.That(await wire.CommandAsync($"RCPT TO:<{RcptTo}>"),                       Is.EqualTo(250));
                Assert.That(await wire.CommandAsync("DATA"),                                      Is.EqualTo(354));
                await wire.SendAsync(Header + "Subject: submitted\r\n\r\nbody\r\n.\r\n");
                return await wire.ReplyAsync();
            }

        }

        private static Server SubmissionAgent()
            => new (Configure: SubmissionOnly, UserStore: new Passwords(("alice", "secret")));


        [Test]
        public async Task A_submitted_message_without_Date_and_Message_ID_gets_both()
        {

            await using var server = SubmissionAgent();

            Assert.That((await SubmitAsync(server, "From: <alice@hermod.test>\r\n")).Code, Is.EqualTo(250));

            var stored = server.Storage.Messages.Single();

            Assert.That(FieldsOf(stored, "Date"),        Has.Length.EqualTo(1).And.All.Match(@"^\w{3}, \d{2} \w{3} \d{4} \d{2}:\d{2}:\d{2} \+0000$"));
            Assert.That(FieldsOf(stored, "Message-ID"),  Has.Length.EqualTo(1).And.All.Match(@"^<[0-9a-f]{32}@mx\.hermod\.test>$"));

            // The trace fields stay on top (RFC 5321 §4.4), the two added below them.
            Assert.That(stored.IndexOf("\r\nReceived:", StringComparison.Ordinal), Is.LessThan(stored.IndexOf("\r\nDate:",       StringComparison.Ordinal)));
            Assert.That(stored.IndexOf("\r\nReceived:", StringComparison.Ordinal), Is.LessThan(stored.IndexOf("\r\nMessage-ID:", StringComparison.Ordinal)));

        }


        [Test]
        public async Task The_Date_and_Message_ID_a_client_gave_are_kept()
        {

            await using var server = SubmissionAgent();

            Assert.That((await SubmitAsync(server, $"From: <alice@hermod.test>\r\n{SubmittedDate}\r\nMessage-ID: <given@client.example>\r\n")).Code, Is.EqualTo(250));

            var stored = server.Storage.Messages.Single();

            Assert.That(FieldsOf(stored, "Date"),        Is.EqualTo(new[] { SubmittedDate[6..] }));
            Assert.That(FieldsOf(stored, "Message-ID"),  Is.EqualTo(new[] { "<given@client.example>" }));

        }


        [TestCase("",                                    TestName = "A submitted message without From is 554")]
        [TestCase("From: alice\r\n",                     TestName = "A submitted message with a From without a domain is 554")]
        [TestCase("From: <alice@intranet>\r\n",          TestName = "A submitted message with a From at a single-label domain is 554")]
        [TestCase("From: <a@hermod.test>, <b@x>\r\n",    TestName = "A submitted message with one From address at a single-label domain is 554")]
        public async Task A_submitted_message_without_a_fully_qualified_author_is_554(String From)
        {

            await using var server = SubmissionAgent();

            Assert.That((await SubmitAsync(server, From + SubmittedDate + "\r\n")).Code, Is.EqualTo(554));
            Assert.That(server.Storage.Messages, Is.Empty);

        }


        [TestCase("MAIL FROM:<alice@intranet>",  "",                                 TestName = "A submission from a single-label domain is 554")]
        [TestCase("MAIL FROM:<alice@hermod.test>", "RCPT TO:<bob@intranet>",          TestName = "A submission to a single-label domain is 554")]
        public async Task A_single_label_domain_in_the_envelope_of_a_submission_is_554(String Mail, String Rcpt)
        {

            await using var server = SubmissionAgent();

            var (wire, _) = await SecureAsync(server, server.SubmissionPort);

            using (wire)
            {

                Assert.That(await wire.CommandAsync("AUTH PLAIN " + Plain("", "alice", "secret")), Is.EqualTo(235));

                if (Rcpt.Length == 0)
                    Assert.That(await wire.CommandAsync(Mail), Is.EqualTo(554));

                else
                {
                    Assert.That(await wire.CommandAsync(Mail), Is.EqualTo(250));
                    Assert.That(await wire.CommandAsync(Rcpt), Is.EqualTo(554));
                }

            }

        }


        /// <summary>
        /// RFC 5321 §4.1.2: Domain = sub-domain *("." sub-domain) - a domain with a final dot is
        /// no Domain, and the path no path: 501 before RFC 6409 §4.2 asks whether it is fully
        /// qualified.
        /// </summary>
        [Test]
        public async Task A_submission_to_a_single_label_domain_with_a_final_dot_is_501()
        {

            await using var server = SubmissionAgent();

            var (wire, _) = await SecureAsync(server, server.SubmissionPort);

            using (wire)
            {
                Assert.That(await wire.CommandAsync("AUTH PLAIN " + Plain("", "alice", "secret")), Is.EqualTo(235));
                Assert.That(await wire.CommandAsync("MAIL FROM:<alice@hermod.test>"),               Is.EqualTo(250));
                Assert.That(await wire.CommandAsync("RCPT TO:<bob@intranet.>"),                     Is.EqualTo(501));
            }

        }


        [Test]
        public async Task The_postmaster_without_a_domain_is_still_a_recipient_of_a_submission()
        {

            await using var server = SubmissionAgent();

            Assert.That((await SubmitAsync(server, $"From: <alice@hermod.test>\r\n{SubmittedDate}\r\n", RcptTo: "postmaster")).Code, Is.EqualTo(250));
            Assert.That(server.Storage.Envelopes.Single().To, Is.EqualTo(new[] { "postmaster@mx.hermod.test" }));

        }


        [Test]
        public async Task A_message_from_another_server_gets_no_Date_and_no_Message_ID()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            await OpenTransaction(wire);
            Assert.That(await wire.CommandAsync("DATA"), Is.EqualTo(354));
            await wire.SendAsync("From: <sender@client.example>\r\nSubject: relayed\r\n\r\nbody\r\n.\r\n");
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250));

            var stored = server.Storage.Messages.Single();

            Assert.That(FieldsOf(stored, "Date"),        Is.Empty, "RFC 5321 §6.4: not for mail from other servers");
            Assert.That(FieldsOf(stored, "Message-ID"),  Is.Empty, "RFC 5321 §6.4: not for mail from other servers");

        }


        [Test]
        public async Task A_message_for_the_application_is_handed_over_as_it_came()
        {

            var application        = new Application();
            await using var server = new Server(Configure: SubmissionOnly, UserStore: new Passwords(("alice", "secret")), Submission: application);

            Assert.That((await SubmitAsync(server, "From: <alice@hermod.test>\r\n")).Code, Is.EqualTo(250));

            var handed = application.Submitted.Single().Message;

            Assert.That(FieldsOf(handed, "Date"),        Is.Empty, "the application's to complete");
            Assert.That(FieldsOf(handed, "Message-ID"),  Is.Empty, "the application's to complete");

        }


        private const String ServerDate       = @"^\w{3}, \d{2} \w{3} \d{4} \d{2}:\d{2}:\d{2} \+0000$";
        private const String ServerMessageId  = @"^<[0-9a-f]{32}@mx\.hermod\.test>$";

        /// <summary>
        /// RFC 6409 §8.2: "The MSA MAY add a 'Date' field to the submitted message, if it lacks
        /// it, or correct the 'Date' field if it does not conform to [MESSAGE-FORMAT] syntax" -
        /// one Date (RFC 5322 §3.6), a date-time of §3.3.
        /// </summary>
        [TestCase("Date: 2026-11-26T10:00:00Z\r\n",                                          TestName = "A submitted Date in ISO 8601 is replaced")]
        [TestCase("Date:\r\n",                                                               TestName = "An empty submitted Date is replaced")]
        [TestCase("Date: Mon, 26 Nov 2026 10:00:00 +0000\r\n",                               TestName = "A submitted Date of a day of the week the date does not fall on is replaced")]
        [TestCase("Date: Tue, 31 Nov 2026 10:00:00 +0000\r\n",                               TestName = "A submitted Date of the 31st of November is replaced")]
        [TestCase("Date: 2026-11-26\r\n T10:00:00Z\r\n",                                     TestName = "A folded submitted Date of no RFC 5322 syntax is replaced with its folded line")]
        [TestCase(SubmittedDate + "\r\n" + SubmittedDate + "\r\n",                            TestName = "Two submitted Dates are replaced by one")]
        public async Task A_submitted_Date_of_no_RFC_5322_syntax_or_a_second_one_is_replaced(String Date)
        {

            await using var server = SubmissionAgent();

            Assert.That((await SubmitAsync(server, "From: <alice@hermod.test>\r\n" + Date + "Message-ID: <given@client.example>\r\n")).Code, Is.EqualTo(250));

            var stored = server.Storage.Messages.Single();

            Assert.That(FieldsOf(stored, "Date"),        Has.Length.EqualTo(1).And.All.Match(ServerDate));
            Assert.That(stored,                          Does.Not.Contain("2026-11-26").And.Not.Contain("T10:00:00Z").And.Not.Contain("Nov 2026 10:00:00"));
            Assert.That(FieldsOf(stored, "Message-ID"),  Is.EqualTo(new[] { "<given@client.example>" }), "a valid Message-ID kept");

        }


        /// <summary>
        /// RFC 6409 §8.3: "The MSA SHOULD add or replace the 'Message-ID' field, if it lacks it,
        /// or it is not valid syntax (as defined by [MESSAGE-FORMAT])" - one Message-ID (RFC 5322
        /// §3.6), a msg-id of §3.6.4.
        /// </summary>
        [TestCase("Message-ID: client-id@client.example\r\n",                                 TestName = "A submitted Message-ID without angle brackets is replaced")]
        [TestCase("Message-ID: <client-id>\r\n",                                              TestName = "A submitted Message-ID without an at is replaced")]
        [TestCase("Message-ID:\r\n",                                                          TestName = "An empty submitted Message-ID is replaced")]
        [TestCase("Message-Id: <client-id@client.example>\r\nMessage-ID: <another-id@client.example>\r\n", TestName = "Two submitted Message-IDs are replaced by one")]
        public async Task A_submitted_Message_ID_of_no_RFC_5322_syntax_or_a_second_one_is_replaced(String MessageId)
        {

            await using var server = SubmissionAgent();

            Assert.That((await SubmitAsync(server, $"From: <alice@hermod.test>\r\n{SubmittedDate}\r\n" + MessageId)).Code, Is.EqualTo(250));

            var stored = server.Storage.Messages.Single();

            Assert.That(FieldsOf(stored, "Message-ID"),  Has.Length.EqualTo(1).And.All.Match(ServerMessageId));
            Assert.That(stored,                          Does.Not.Contain("client-id").And.Not.Contain("another-id"));
            Assert.That(FieldsOf(stored, "Date"),        Is.EqualTo(new[] { SubmittedDate[6..] }), "a valid Date kept");

        }


        [TestCase("Thu, 26 Nov 2026 11:00:00 +0100 (CET)",  "<0f3c2a@client.example>",   TestName = "A submitted Date with a comment and a Message-ID are kept")]
        [TestCase("26 Nov 2026 10:00 -0500",                "<0f3c2a.1@client.example>", TestName = "A submitted Date without day of the week and seconds is kept")]
        [TestCase("Thu, 26 Nov 2026 10:00:00 GMT",          "<0f3c2a@[192.0.2.1]>",      TestName = "A submitted Date of an obsolete zone and a Message-ID of a literal are kept")]
        [TestCase("Thu, 26 Nov 2026 10:00:00 +0000",        "<\"a b\"@client.example>",  TestName = "A submitted Message-ID with a quoted id-left is kept")]
        public async Task A_submitted_Date_and_Message_ID_of_RFC_5322_are_kept_as_they_are(String Date, String MessageId)
        {

            await using var server = SubmissionAgent();

            Assert.That((await SubmitAsync(server, $"From: <alice@hermod.test>\r\nDate: {Date}\r\nMessage-ID: {MessageId}\r\n")).Code, Is.EqualTo(250));

            var stored = server.Storage.Messages.Single();

            Assert.That(FieldsOf(stored, "Date"),        Is.EqualTo(new[] { Date }));
            Assert.That(FieldsOf(stored, "Message-ID"),  Is.EqualTo(new[] { MessageId }));

        }


        [Test]
        public async Task The_body_of_a_submitted_message_is_not_touched_when_its_fields_are_replaced()
        {

            await using var server = SubmissionAgent();

            var (wire, _) = await SecureAsync(server, server.SubmissionPort);

            using (wire)
            {
                Assert.That(await wire.CommandAsync("AUTH PLAIN " + Plain("", "alice", "secret")), Is.EqualTo(235));
                Assert.That(await wire.CommandAsync("MAIL FROM:<alice@hermod.test>"),             Is.EqualTo(250));
                Assert.That(await wire.CommandAsync("RCPT TO:<bob@hermod.test>"),                 Is.EqualTo(250));
                Assert.That(await wire.CommandAsync("DATA"),                                      Is.EqualTo(354));
                await wire.SendAsync("From: <alice@hermod.test>\r\nDate: soon\r\nMessage-ID: none\r\n\r\nDate: soon\r\nMessage-ID: none\r\n.\r\n");
                Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250));
            }

            var stored = server.Storage.Messages.Single();

            Assert.That(FieldsOf(stored, "Date"),        Has.Length.EqualTo(1).And.All.Match(ServerDate));
            Assert.That(FieldsOf(stored, "Message-ID"),  Has.Length.EqualTo(1).And.All.Match(ServerMessageId));
            Assert.That(stored,                          Does.EndWith("\r\n\r\nDate: soon\r\nMessage-ID: none\r\n"));

        }


        [Test]
        public async Task A_message_from_another_server_keeps_a_Date_and_a_Message_ID_of_no_RFC_5322_syntax()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            await OpenTransaction(wire);
            Assert.That(await wire.CommandAsync("DATA"), Is.EqualTo(354));
            await wire.SendAsync("From: <sender@client.example>\r\nDate: 2026-11-26T10:00:00Z\r\nMessage-ID: 0f3c2a\r\nSubject: relayed\r\n\r\nbody\r\n.\r\n");
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250));

            var stored = server.Storage.Messages.Single();

            Assert.That(FieldsOf(stored, "Date"),        Is.EqualTo(new[] { "2026-11-26T10:00:00Z" }), "RFC 5321 §6.4: not for mail from other servers");
            Assert.That(FieldsOf(stored, "Message-ID"),  Is.EqualTo(new[] { "0f3c2a" }),               "RFC 5321 §6.4: not for mail from other servers");

        }


        /// <summary>
        /// RFC 6409 §4.2: "If the MSA examines or alters the message text in any way, except to add
        /// trace header fields [SMTP-MTA], it MUST ensure that all domains in address header fields
        /// are fully qualified"; §5.1: "it SHOULD reject messages with illegal address syntax in
        /// address header fields" - with "reply code 554 [...] after end-of-data".
        /// </summary>
        [TestCase("To: <bob@intranet>\r\n",                                  TestName = "A submitted To at a single-label domain is 554")]
        [TestCase("Cc: carol@intranet\r\n",                                  TestName = "A submitted Cc at a single-label domain is 554")]
        [TestCase("To: <bob@remote.example>, <carol@intranet>\r\n",          TestName = "A submitted To with a second address at a single-label domain is 554")]
        [TestCase("Reply-To: <alice@intranet>\r\n",                          TestName = "A submitted Reply-To at a single-label domain is 554")]
        [TestCase("Sender: <alice@intranet>\r\n",                            TestName = "A submitted Sender at a single-label domain is 554")]
        [TestCase("Bcc: dave@intranet\r\n",                                  TestName = "A submitted Bcc at a single-label domain is 554")]
        [TestCase("Resent-To: erin@intranet\r\n",                            TestName = "A submitted Resent-To at a single-label domain is 554")]
        [TestCase("To: bob@\r\n",                                            TestName = "A submitted To without a domain is 554")]
        [TestCase("To: <bob@remote.example\r\n",                             TestName = "A submitted To without its closing angle bracket is 554")]
        [TestCase("Cc: carol@remote.example@other.example\r\n",              TestName = "A submitted Cc with two at signs is 554")]
        [TestCase("Reply-To: alice at hermod.test\r\n",                      TestName = "A submitted Reply-To without an at sign is 554")]
        [TestCase("To:\r\n",                                                 TestName = "A submitted empty To is 554")]
        [TestCase("From: <alice@hermod.test\r\n",                            TestName = "A submitted second From without its closing angle bracket is 554")]
        public async Task A_submitted_address_field_at_a_single_label_domain_or_of_no_RFC_5322_syntax_is_554(String Field)
        {

            await using var server = SubmissionAgent();

            Assert.That((await SubmitAsync(server, $"From: <alice@hermod.test>\r\n{SubmittedDate}\r\n" + Field)).Code, Is.EqualTo(554));
            Assert.That(server.Storage.Messages, Is.Empty);

        }


        [TestCase("To: \"Bob, the Builder\" <bob@remote.example>",          TestName = "A submitted To with a comma in a quoted display name goes on")]
        [TestCase("To: undisclosed-recipients:;",                            TestName = "A submitted To of an empty group goes on")]
        [TestCase("Cc: Team: bob@remote.example, carol@remote.example;",     TestName = "A submitted Cc of a group goes on")]
        [TestCase("Cc: carol@[192.0.2.1]",                                   TestName = "A submitted Cc at a domain literal goes on")]
        [TestCase("Reply-To: alice@hermod.test (Alice)",                     TestName = "A submitted Reply-To with a comment goes on")]
        [TestCase("Bcc:",                                                    TestName = "A submitted empty Bcc goes on")]
        [TestCase("To: =?UTF-8?Q?B=C3=B6b?= <bob@remote.example>",           TestName = "A submitted To with an encoded word goes on")]
        public async Task A_submitted_address_field_of_RFC_5322_goes_on_as_it_is(String Field)
        {

            await using var server = SubmissionAgent();

            Assert.That((await SubmitAsync(server, $"From: <alice@hermod.test>\r\n{SubmittedDate}\r\n{Field}\r\n")).Code, Is.EqualTo(250));

            var name = Field[..Field.IndexOf(':')];

            Assert.That(FieldsOf(server.Storage.Messages.Single(), name), Is.EqualTo(new[] { Field[(name.Length + 1)..].Trim() }));

        }


        [Test]
        public async Task A_message_from_another_server_is_not_refused_for_its_address_fields()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            await OpenTransaction(wire);
            Assert.That(await wire.CommandAsync("DATA"), Is.EqualTo(354));
            await wire.SendAsync("From: <sender@client.example>\r\nTo: <bob@intranet>\r\nCc: carol@\r\nSubject: relayed\r\n\r\nbody\r\n.\r\n");
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250), "RFC 5321 §3.3: \"Server SMTP systems SHOULD NOT reject messages based on perceived defects in the RFC 822 or MIME (RFC 2045 [21]) message header section\"");

            var stored = server.Storage.Messages.Single();

            Assert.That(FieldsOf(stored, "To"),  Is.EqualTo(new[] { "<bob@intranet>" }));
            Assert.That(FieldsOf(stored, "Cc"),  Is.EqualTo(new[] { "carol@" }));

        }


        /// <summary>
        /// RFC 5322 §3.6: from, sender, reply-to, to, cc, bcc, in-reply-to, references and subject -
        /// Max number 1; RFC 6409 §8: "Any message forwarded or delivered by the MSA MUST conform to
        /// the requirements of [SMTP-MTA] and [MESSAGE-FORMAT]", §6.3: "Reply code 554 is used for
        /// syntactic problems in the data".
        /// </summary>
        [TestCase("From: <alice@hermod.test>\r\n",                                                TestName = "A submission with two From fields is 554")]
        [TestCase("Sender: <alice@hermod.test>\r\nSender: <carol@hermod.test>\r\n",               TestName = "A submission with two Sender fields is 554")]
        [TestCase("Reply-To: <alice@hermod.test>\r\nReply-To: <carol@hermod.test>\r\n",           TestName = "A submission with two Reply-To fields is 554")]
        [TestCase("To: <bob@hermod.test>\r\nto: <dave@hermod.test>\r\n",                          TestName = "A submission with two To fields, one in lower case, is 554")]
        [TestCase("Cc: <bob@hermod.test>\r\nCc: <dave@hermod.test>\r\n",                          TestName = "A submission with two Cc fields is 554")]
        [TestCase("Bcc: <bob@hermod.test>\r\nBcc:\r\n",                                           TestName = "A submission with two Bcc fields is 554")]
        [TestCase("In-Reply-To: <1@client.example>\r\nIn-Reply-To: <2@client.example>\r\n",       TestName = "A submission with two In-Reply-To fields is 554")]
        [TestCase("References: <1@client.example>\r\nReferences: <2@client.example>\r\n",         TestName = "A submission with two References fields is 554")]
        [TestCase("Subject: another\r\n",                                                         TestName = "A submission with two Subject fields is 554")]
        public async Task A_submission_with_two_of_a_field_RFC_5322_has_once_is_554(String Fields)
        {

            await using var server = SubmissionAgent();

            Assert.That((await SubmitAsync(server, $"From: <alice@hermod.test>\r\n{SubmittedDate}\r\n" + Fields)).Code, Is.EqualTo(554));
            Assert.That(server.Storage.Messages, Is.Empty);

        }


        /// <summary>
        /// RFC 5322 §3.6.2: "If the from field contains more than one mailbox specification in the
        /// mailbox-list, then the sender field, containing the field name "Sender" and a single
        /// mailbox specification, MUST appear in the message."
        /// </summary>
        [TestCase("<alice@hermod.test>, <carol@hermod.test>",    "",                                 554,  TestName = "A submitted From of two mailboxes without a Sender is 554")]
        [TestCase("Us: alice@hermod.test, carol@hermod.test;",   "",                                 554,  TestName = "A submitted From of a group of two without a Sender is 554")]
        [TestCase("<alice@hermod.test>, <carol@hermod.test>",    "Sender: <alice@hermod.test>\r\n",  250,  TestName = "A submitted From of two mailboxes with a Sender goes on")]
        [TestCase("\"Alice, and Carol\" <alice@hermod.test>",    "",                                 250,  TestName = "A submitted From of one mailbox with a comma in its name goes on without a Sender")]
        public async Task A_submitted_From_of_more_than_one_mailbox_needs_a_Sender(String From, String Sender, Int32 Code)
        {

            await using var server = SubmissionAgent();

            Assert.That((await SubmitAsync(server, $"From: {From}\r\n{Sender}{SubmittedDate}\r\n")).Code, Is.EqualTo(Code));

            if (Code == 250)
                Assert.That(FieldsOf(server.Storage.Messages.Single(), "From"), Is.EqualTo(new[] { From }));
            else
                Assert.That(server.Storage.Messages, Is.Empty);

        }


        [Test]
        public async Task A_submission_with_two_of_a_field_RFC_5322_has_any_number_of_goes_on_as_it_is()
        {

            await using var server = SubmissionAgent();

            Assert.That((await SubmitAsync(server, $"From: <alice@hermod.test>\r\n{SubmittedDate}\r\nComments: one\r\nComments: two\r\nKeywords: a\r\nKeywords: b\r\n" +
                                                   "Resent-To: <bob@hermod.test>\r\nResent-To: <dave@hermod.test>\r\n")).Code, Is.EqualTo(250));

            var stored = server.Storage.Messages.Single();

            Assert.That(FieldsOf(stored, "Comments"),   Is.EqualTo(new[] { "one", "two" }));
            Assert.That(FieldsOf(stored, "Keywords"),   Is.EqualTo(new[] { "a", "b" }));
            Assert.That(FieldsOf(stored, "Resent-To"),  Is.EqualTo(new[] { "<bob@hermod.test>", "<dave@hermod.test>" }));

        }


        [Test]
        public async Task A_message_from_another_server_is_not_refused_for_fields_given_twice()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            await OpenTransaction(wire);
            Assert.That(await wire.CommandAsync("DATA"), Is.EqualTo(354));
            await wire.SendAsync("From: <sender@client.example>\r\nTo: <alice@hermod.test>\r\nTo: <bob@hermod.test>\r\nSubject: one\r\nSubject: two\r\n\r\nbody\r\n.\r\n");
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250), "RFC 5321 §3.3: \"Server SMTP systems SHOULD NOT reject messages based on perceived defects in the RFC 822 or MIME (RFC 2045 [21]) message header section\"");

            var stored = server.Storage.Messages.Single();

            Assert.That(FieldsOf(stored, "To"),       Has.Length.EqualTo(2));
            Assert.That(FieldsOf(stored, "Subject"),  Has.Length.EqualTo(2));

        }


        /// <summary>
        /// RFC 5322 §2.2: "Header fields are lines beginning with a field name"; RFC 6409 §8: "Any
        /// message forwarded or delivered by the MSA MUST conform to the requirements of [SMTP-MTA]
        /// and [MESSAGE-FORMAT]" - with or without a Message-ID the server puts above it.
        /// </summary>
        [TestCase(" and more\r\n",   "",                                         TestName = "A submission that begins with a space is 554")]
        [TestCase("\tand more\r\n",  "",                                         TestName = "A submission that begins with a tab is 554")]
        [TestCase(" and more\r\n",   "Message-ID: <1@client.example>\r\n",       TestName = "A submission that begins with a space, with a Message-ID of its own, is 554")]
        public async Task A_submission_that_begins_with_white_space_is_554(String First, String Fields)
        {

            await using var server = SubmissionAgent();

            Assert.That((await SubmitAsync(server, $"{First}From: <alice@hermod.test>\r\n{SubmittedDate}\r\n{Fields}")).Code, Is.EqualTo(554));
            Assert.That(server.Storage.Messages, Is.Empty);

        }

    }

}
