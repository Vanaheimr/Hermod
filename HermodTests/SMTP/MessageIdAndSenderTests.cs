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
    /// The message id as the older reader has it, with comments around and inside (RFC 5322 §3.6.4,
    /// §4.5.4), and a Sender who is the author (§3.6.2).
    /// </summary>
    [TestFixture]
    public sealed class MessageIdAndSenderTests
    {

        #region E-71: a message id with comments and white space

        private static readonly Object?[][] MessageIds = [
            [ "<1@example.org>",                                                 "1@example.org",              false ],
            [ "  <1@example.org>  ",                                             "1@example.org",              false ],
            [ "<1@[192.0.2.1]>",                                                 "1@[192.0.2.1]",              false ],
            [ "<1@example.org> (added by postmaster@example.net)",               "1@example.org",              true  ],
            [ "(the first) <1@example.org>",                                     "1@example.org",              true  ],
            [ "<1 @ example.org>",                                               "1@example.org",              true  ],
            [ "<1234   @   local(blah)  .machine .example>",                     "1234@local.machine.example", true  ]
        ];

        private static IEnumerable<TestCaseData> Ids()
            => MessageIds.Select(row => {
                                     var data = new TestCaseData(row[0], row[1]);
                                     return (Boolean) row[2]! ? data : data;
                                 });

        private static IEnumerable<TestCaseData> IdsOfTheGuard()
            => MessageIds.Select(row => new TestCaseData(row[0], row[1]));

        [TestCaseSource(nameof(Ids))]
        [Description("RFC 5322 §3.6.4: msg-id = [CFWS] \"<\" id-left \"@\" id-right \">\" [CFWS], and \"the msg-id is what is contained between the two angle bracket characters\"; §4: the obsolete forms \"MUST be accepted and parsed by a conformant receiver\" - the last is the one of Appendix A.6.3")]
        public void A_message_id_is_read_without_what_is_around_it(String Field, String Expected)
            => Assert.That(EMail.Parse([ "From: john@example.org", $"Message-ID: {Field}", "", "Text." ]).MessageId?.ToString(), Is.EqualTo(Expected));


        [TestCaseSource(nameof(Ids))]
        [Description("RFC 5322 §3.6.4: \"The \"In-Reply-To:\" field will contain the contents of the \"Message-ID:\" field of the message to which this one is a reply\" - the id EMail reads is the one an answer names, whatever is around it")]
        public void An_answer_names_the_message_id_it_answers(String Field, String Expected)
        {

            var id      = EMail.Parse([ "From: john@example.org", $"Message-ID: {Field}", "", "Text." ]).MessageId;
            var builder = new TextEMailBuilder {
                              From       = EMailAddress.Parse("jane@example.net")!,
                              To         = EMailAddress.Parse("john@example.org")!,
                              Subject    = "Re: Hi",
                              Text       = "Text.",
                              Reference  = id
                          };
            EMail mail  = builder;

            Assert.That(mail.ToText().Where(line => line.StartsWith("In-Reply-To:")), Is.EqualTo(new[] { $"In-Reply-To: <{Expected}>" }));

        }


        [TestCaseSource(nameof(IdsOfTheGuard))]
        [Description("RFC 5322 §3.6.4 - a guard for E-71: the MIME reader reads the same ids")]
        public void The_MIME_reader_reads_the_same_message_id(String Field, String Expected)
            => Assert.That(MimeMessage.Parse(Encoding.ASCII.GetBytes($"From: john@example.org\r\nMessage-ID: {Field}\r\n\r\nText.\r\n")).MessageId, Is.EqualTo(Expected));

        #endregion

        #region E-72: a Sender who is the author

        [TestCase("Jane",       "jane@example.org",   false)]
        [TestCase(null,         "jane@EXAMPLE.org",   false)]
        [TestCase("Secretary",  "office@example.org", true)]
        [TestCase("Jane",       "Jane@example.org",   true)]
        [Description("RFC 5322 §3.6.2: \"If the originator of the message can be indicated by a single mailbox and the author and transmitter are identical, the \"Sender:\" field SHOULD NOT be used. Otherwise, both fields SHOULD appear\" - a SHOULD; the local-part is the one of another mailbox in another case (RFC 5321 §2.4)")]
        public void The_author_is_not_named_again_as_the_sender(String? Name, String Address, Boolean Written)
        {

            var lines = Encoding.ASCII.GetString(new MimeMessageBuilder {
                                                     From     = new MailboxAddress("Jane", "jane@example.org"),
                                                     Sender   = new MailboxAddress(Name,   Address),
                                                     To       = { new MailboxAddress("John", "john@example.net") },
                                                     Subject  = "Hi",
                                                     Body     = new MimeTextPart("Text.\r\n")
                                                 }.ToBytes()).Split("\r\n");

            Assert.That(lines.Any(line => line.StartsWith("Sender:")), Is.EqualTo(Written));

        }

        #endregion


        [TestCase("CAF0aBcD@mail.example",  "CAF0aBcD@mail.example",  true)]
        [TestCase("CAF0aBcD@mail.example",  "CAF0AbCd@mail.example",  false)]
        [TestCase("1.2@mail.example",       "1.2@MAIL.example",       false)]
        [TestCase("1.2@mail.example",       "1.3@mail.example",       false)]
        [Test(Description = "RFC 5322 §3.6.4: \"A message identifier pertains to exactly one version of a particular message\" - two that differ in a capital are two, and equal ones have one hash code")]
        public void Message_ids_are_equal_as_they_are(String One, String Other, Boolean Same)
        {

            var one    = Message_Id.Parse(One);
            var other  = Message_Id.Parse(Other);

            Assert.Multiple(() => {
                Assert.That(one == other,                                     Is.EqualTo(Same));
                Assert.That(one.CompareTo(other) == 0,                        Is.EqualTo(Same));
                Assert.That(new HashSet<Message_Id> { one }.Contains(other),  Is.EqualTo(Same));
            });

        }

    }

}
