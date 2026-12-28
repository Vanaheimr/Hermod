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

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// <see cref="MessageFields"/>: the Date (RFC 5322 §3.3) and the Message-ID (§3.6.4) the
    /// server keeps of a submitted message, and the header fields it takes out to put its own in
    /// their place (RFC 6409 §8.2, §8.3).
    /// </summary>
    [TestFixture]
    public class MessageFieldsTests
    {

        [TestCase("Thu, 26 Nov 2026 10:00:00 +0000")]
        [TestCase("Thu, 26 Nov 2026 11:00:00 +0100 (CET)")]
        [TestCase("26 Nov 2026 10:00 -0500")]
        [TestCase("thu, 26 nov 2026 10:00:00 +0000")]
        [TestCase("Thu,26 Nov 2026 10:00:00 +0000")]
        [TestCase("Thu, 6 Nov 2025 10:00:00 +0000")]
        [TestCase("Thu, 26 Nov 2026 10:00:00 -0000")]
        [TestCase("Wed, 31 Dec 2025 23:59:60 +0000",                    TestName = "A leap second")]
        [TestCase("Sat, 29 Feb 2020 10:00:00 +0000",                    TestName = "The 29th of February of a leap year")]
        [TestCase("Thu, 26 Nov 2026 10:00:00 GMT",                      TestName = "An obsolete zone (RFC 5322 4.3)")]
        [TestCase("Thu, 26 Nov 2026 05:00:00 EST")]
        [TestCase("Thu, 26 Nov 26 10:00:00 +0000",                      TestName = "An obsolete two-digit year (RFC 5322 4.3)")]
        [TestCase("Thu, 26 Nov 126 10:00:00 +0000",                     TestName = "An obsolete three-digit year (RFC 5322 4.3)")]
        [TestCase("(written) Thu, 26 Nov 2026 (a (nested) note) 10:00:00 +0000")]
        public void A_date_time_of_RFC_5322(String Value)
            => Assert.That(MessageFields.IsDateTime(Value), Is.True);


        [TestCase("",                                                   TestName = "An empty Date")]
        [TestCase("2026-11-26T10:00:00Z",                               TestName = "ISO 8601")]
        [TestCase("Thu Nov 26 10:00:00 2026",                           TestName = "The form of asctime")]
        [TestCase("Thu, 26 Nov 2026",                                   TestName = "A date without a time")]
        [TestCase("Thu, 26 Nov 2026 10:00:00",                          TestName = "A time without a zone")]
        [TestCase("Mon, 26 Nov 2026 10:00:00 +0000",                    TestName = "A day of the week the date does not fall on")]
        [TestCase("Tue, 31 Nov 2026 10:00:00 +0000",                    TestName = "The 31st of November")]
        [TestCase("Sun, 29 Feb 2026 10:00:00 +0000",                    TestName = "The 29th of February of a common year")]
        [TestCase("Fri, 27 Nov 2026 24:00:00 +0000",                    TestName = "The hour 24")]
        [TestCase("Thu, 26 Nov 2026 10:60:00 +0000",                    TestName = "The minute 60")]
        [TestCase("Thu, 26 Nov 2026 10:00:61 +0000",                    TestName = "The second 61")]
        [TestCase("Thu, 26 Nov 2026 10:00:00 +0160",                    TestName = "A zone of 60 minutes")]
        [TestCase("Thu, 26 Nov 2026 10:00:00 +01",                      TestName = "A zone of two digits")]
        [TestCase("Thu, 26 Nov 2026 10:00:00 CET",                      TestName = "A zone of no RFC")]
        [TestCase("Thu, 26 November 2026 10:00:00 +0000",               TestName = "The month in full")]
        [TestCase("Sat, 26 Nov 1898 10:00:00 +0000",                    TestName = "A year before 1900")]
        [TestCase("Thu, 26 Nov 2026 10:00:00 +0000 extra",              TestName = "Words after the zone")]
        [TestCase("Thu, ٢٦ Nov 2026 10:00:00 +0000",                    TestName = "Digits of another script")]
        public void No_date_time_of_RFC_5322(String Value)
            => Assert.That(MessageFields.IsDateTime(Value), Is.False);


        [TestCase("<0f3c2a@client.example>")]
        [TestCase("<0f3c2a.1@client.example>")]
        [TestCase("<a!b#c$d%e&f'g*h+i-j/k=l?m^n_o`p{q|r}s~t@client.example>")]
        [TestCase("<0f3c2a@[192.0.2.1]>")]
        [TestCase("<0f3c2a@[]>",                                        TestName = "An empty no-fold-literal")]
        [TestCase("<\"a b\"@client.example>",                           TestName = "A quoted id-left (obs-id-left)")]
        [TestCase("(note) <0f3c2a@client.example> (another)")]
        [TestCase("<grüße@bücher.example>",                             TestName = "UTF-8 (RFC 6532 3.2)")]
        public void A_msg_id_of_RFC_5322(String Value)
            => Assert.That(MessageFields.IsMessageId(Value), Is.True);


        [TestCase("",                                                   TestName = "An empty Message-ID")]
        [TestCase("0f3c2a@client.example",                              TestName = "A Message-ID without angle brackets")]
        [TestCase("<0f3c2a>",                                           TestName = "A Message-ID without an at")]
        [TestCase("<@client.example>",                                  TestName = "A Message-ID without an id-left")]
        [TestCase("<0f3c2a@>",                                          TestName = "A Message-ID without an id-right")]
        [TestCase("<0f3c2a@client..example>",                           TestName = "An id-right with two dots")]
        [TestCase("<.0f3c2a@client.example>",                           TestName = "An id-left with a leading dot")]
        [TestCase("<0f 3c2a@client.example>",                           TestName = "An id-left with a space")]
        [TestCase("<0f3c2a@client.example> <1@client.example>",         TestName = "Two msg-ids")]
        [TestCase("<0f3c2a@[192.0.2[1]>",                               TestName = "A bracket in a no-fold-literal")]
        [TestCase("<0f3c2a@client.example",                             TestName = "A Message-ID without its closing bracket")]
        public void No_msg_id_of_RFC_5322(String Value)
            => Assert.That(MessageFields.IsMessageId(Value), Is.False);


        [TestCase("To",        "bob@remote.example",                                       "remote.example")]
        [TestCase("To",        "<bob@remote.example>",                                     "remote.example")]
        [TestCase("To",        "Bob <bob@remote.example>",                                 "remote.example")]
        [TestCase("To",        "\"Bob, the Builder\" <bob@remote.example>",                "remote.example")]
        [TestCase("To",        "John Q. Public <jqp@remote.example>",                      "remote.example")]
        [TestCase("To",        "=?UTF-8?Q?B=C3=B6b?= <bob@remote.example>",                "remote.example")]
        [TestCase("To",        "bob@remote.example (Bob)",                                 "remote.example")]
        [TestCase("To",        "(a (nested) note) bob@remote.example",                     "remote.example")]
        [TestCase("To",        "\"a b\"@remote.example",                                   "remote.example")]
        [TestCase("To",        "\"a<b\"@remote.example",                                   "remote.example")]
        [TestCase("To",        "bob@[192.0.2.1]",                                          "[192.0.2.1]")]
        [TestCase("To",        "<@relay.example,@other.example:bob@remote.example>",       "remote.example")]
        [TestCase("To",        "grüße@bücher.example",                                     "bücher.example")]
        [TestCase("To",        "bob @ remote . example",                                   "remote.example")]
        [TestCase("To",        "a@one.example, b@two.example",                             "one.example two.example")]
        [TestCase("To",        "a@one.example,, ,b@two.example,",                          "one.example two.example")]
        [TestCase("To",        "undisclosed-recipients:;",                                 "")]
        [TestCase("Cc",        "Team: a@one.example, b@two.example;, c@three.example",     "one.example two.example three.example")]
        [TestCase("Bcc",       "",                                                         "")]
        [TestCase("Bcc",       "(none)",                                                   "")]
        [TestCase("Sender",    "Alice <alice@hermod.test>",                                "hermod.test")]
        [TestCase("Reply-To",  "bob@intranet",                                             "intranet")]
        public void The_domains_of_an_address_field_of_RFC_5322(String Name, String Value, String Domains)
            => Assert.That(MessageFields.DomainsOfAddressField(Name, Value), Is.EqualTo(Domains.Split(' ', StringSplitOptions.RemoveEmptyEntries)));


        [TestCase("From",      "alice@hermod.test",                                        "alice@hermod.test")]
        [TestCase("From",      "\"boss@hermod.test\" <alice@hermod.test>",                  "alice@hermod.test",             TestName = "The mailbox, not the address in its display name")]
        [TestCase("From",      "alice@hermod.test (boss@hermod.test)",                     "alice@hermod.test",             TestName = "The mailbox, not the address in the comment")]
        [TestCase("From",      "alice (x) . b @ hermod . test",                            "alice.b@hermod.test",           TestName = "The mailbox without the white space in it")]
        [TestCase("From",      "<@relay.example:alice@hermod.test>",                       "alice@hermod.test",             TestName = "The mailbox without its source route")]
        [TestCase("From",      "\"a@b\"@hermod.test",                                      "\"a@b\"@hermod.test",           TestName = "A quoted local part stays quoted")]
        [TestCase("From",      "Team: a@one.example, B <b@two.example>;, c@[192.0.2.1]",   "a@one.example b@two.example c@[192.0.2.1]", TestName = "The mailboxes of a group and beside it")]
        public void The_mailboxes_of_an_address_field_of_RFC_5322(String Name, String Value, String Mailboxes)
            => Assert.That(MessageFields.MailboxesOfAddressField(Name, Value), Is.EqualTo(Mailboxes.Split(' ')));


        [TestCase("To",        "",                                                         TestName = "An empty To")]
        [TestCase("To",        "bob@",                                                     TestName = "An address without a domain")]
        [TestCase("To",        "@remote.example",                                          TestName = "An address without a local part")]
        [TestCase("To",        "bob",                                                      TestName = "A word without an at")]
        [TestCase("To",        "alice at hermod.test",                                     TestName = "A phrase without an address")]
        [TestCase("To",        "<bob@remote.example",                                      TestName = "An angle-addr without its closing bracket")]
        [TestCase("To",        "bob@remote.example>",                                      TestName = "A closing bracket without an opening one")]
        [TestCase("To",        "<bob@remote.example> <carol@remote.example>",              TestName = "Two angle-addrs without a comma")]
        [TestCase("To",        "carol@remote.example@other.example",                       TestName = "Two at signs")]
        [TestCase("To",        "bob@remote..example",                                      TestName = "A domain with two dots in a row")]
        [TestCase("To",        "bob@remote.example.",                                      TestName = "A domain with a final dot")]
        [TestCase("To",        ".bob@remote.example",                                      TestName = "A local part with a leading dot")]
        [TestCase("To",        "bob smith@remote.example",                                 TestName = "A local part of two words")]
        [TestCase("To",        "\"bob@remote.example",                                     TestName = "A quoted string that is not closed")]
        [TestCase("To",        "bob@remote.example (note",                                 TestName = "A comment that is not closed")]
        [TestCase("To",        "bob@[192.0.2.1",                                           TestName = "A domain literal that is not closed")]
        [TestCase("To",        "bob@remote.example)",                                      TestName = "A closing parenthesis without an opening one")]
        [TestCase("To",        "Team: a@one.example",                                      TestName = "A group without its semicolon")]
        [TestCase("To",        "Outer: Inner: a@one.example;;",                            TestName = "A group in a group")]
        [TestCase("To",        "Bob <bob@remote.example> extra",                           TestName = "Words after the angle-addr")]
        [TestCase("To",        "bob@remote.example\u0001",                                 TestName = "A control character")]
        [TestCase("Sender",    "a@one.example, b@two.example",                             TestName = "A Sender of two mailboxes")]
        public void No_address_field_of_RFC_5322(String Name, String Value)
            => Assert.That(MessageFields.DomainsOfAddressField(Name, Value), Is.Null);

        [Test]
        public void Without_takes_out_every_field_of_the_names_with_its_folded_lines_and_nothing_else()
        {

            var message = "Date: 2026-11-26\r\n" +
                          "  T10:00:00Z\r\n" +
                          "From: <alice@hermod.test>\r\n" +
                          "message-id : 0f3c2a\r\n" +
                          "Subject: Date: and Message-ID:\r\n" +
                          "\tfolded\r\n" +
                          "DATE: again\r\n" +
                          "\r\n" +
                          "Date: in the body\r\n";

            var kept    = Encoding.UTF8.GetString(MessageFields.Without(Encoding.UTF8.GetBytes(message), [ "Date", "Message-ID" ]));

            Assert.That(kept, Is.EqualTo("From: <alice@hermod.test>\r\n" +
                                         "Subject: Date: and Message-ID:\r\n" +
                                         "\tfolded\r\n" +
                                         "\r\n" +
                                         "Date: in the body\r\n"));

        }


        [Test]
        public void Without_keeps_the_octets_of_the_other_fields_and_of_the_body_as_they_came()
        {

            Byte[] message = [ .. Encoding.ASCII.GetBytes("Date: x\nSubject: "), 0xE9, 0xFF, .. Encoding.ASCII.GetBytes("\n\nbody "), 0x80, (Byte) '\n' ];

            Assert.That(MessageFields.Without(message, [ "Date" ]),
                        Is.EqualTo((Byte[]) [ .. Encoding.ASCII.GetBytes("Subject: "), 0xE9, 0xFF, .. Encoding.ASCII.GetBytes("\n\nbody "), 0x80, (Byte) '\n' ]));

        }


        [Test]
        public void Without_no_names_is_the_message_as_it_came()
        {

            var message = Encoding.ASCII.GetBytes("Date: x\r\nSubject: s\r\n\r\nbody\r\n");

            Assert.That(MessageFields.Without(message, [ ]), Is.EqualTo(message));

        }

    }

}
