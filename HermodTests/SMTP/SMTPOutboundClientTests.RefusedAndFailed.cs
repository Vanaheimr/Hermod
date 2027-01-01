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

using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    // Recipients refused, and the message refused for the others.
    public partial class SMTPOutboundClientTests
    {

        private static String? StatusOfReport(Relaying Relay, String Address)
            => Relay.Bounces.SelectMany(bounce => bounce.MessageContent.Split("\r\n\r\n")).
                             Where     (group  => group.Contains($"Final-Recipient: rfc822; {Address}")).
                             Select    (group  => Regex.Match(group, @"Status: (\S+)").Groups[1].Value).
                             SingleOrDefault();


        [TestCase("gone@next.example",   "451 4.3.0 Try again later",        "5.1.1",  null,     TestName = "Refused for good, the message for now: one is reported, the other tried again")]
        [TestCase("gone@next.example",   "421 4.3.2 Shutting down",          "5.1.1",  null,     TestName = "Refused for good, the connection closed: one is reported, the other tried again")]
        [TestCase("gone@next.example",   "554 5.6.0 Content not accepted",   "5.1.1",  "5.6.0",  TestName = "Refused for good, the message as well: each is reported with its own status")]
        [TestCase("later@next.example",  "554 5.6.0 Content not accepted",   null,     "5.6.0",  TestName = "Refused for now, the message for good: one is tried again, the other reported")]
        [TestCase("later@next.example",  "451 4.3.0 Try again later",        null,     null,     TestName = "Refused for now, the message as well: both are tried again")]
        [TestCase("gone@next.example",   "552 Message too big",              "5.1.1",  "5.0.0",  TestName = "A 552 to the message is no limit of recipients")]
        [TestCase("other@next.example",  "554 5.6.0 Content not accepted",   "5.6.0",  "5.6.0",  TestName = "Both accepted, the message refused: both are reported with it")]
        [Description("RFC 5321 §3.3: every RCPT has its own reply, and the one after the message is for those accepted; §4.2.1: a 5yz is not asked for again, a 4yz is; RFC 3464 §2.3.4: the Status is \"of the message to that recipient\"")]
        public async Task Each_recipient_has_the_answer_that_is_its_own(String Other, String ToTheMessage, String? OfTheOther, String? OfTheAccepted)
        {

            using var nextHop = new NextHop(line => line == "."                                  ? ToTheMessage
                                                  : Recipient(line) is not { } recipient         ? null
                                                  : recipient.StartsWith("gone")                 ? "550 5.1.1 No such user"
                                                  : recipient.StartsWith("later")                ? "450 4.2.1 Mailbox busy"
                                                  :                                                null);

            await using var relay = new Relaying(ClientFor(nextHop));

            await Done(await QueueFor(relay.Queue, Other, "here@next.example"));

            Assert.Multiple(() => {
                Assert.That(StatusOfReport(relay, Other),                          Is.EqualTo(OfTheOther),                    "the report of the one");
                Assert.That(StatusOfReport(relay, "here@next.example"),            Is.EqualTo(OfTheAccepted),                 "the report of the other");
                Assert.That(WaitingFor(relay, Other).Length,                       Is.EqualTo(OfTheOther    is null ? 1 : 0), "the retry of the one");
                Assert.That(WaitingFor(relay, "here@next.example").Length,         Is.EqualTo(OfTheAccepted is null ? 1 : 0), "the retry of the other");
            });

        }


        [TestCase("gone@next.example",   ".",     "5.1.1",  TestName = "Refused for good, the connection lost after the message: one is reported, the other tried again")]
        [TestCase("gone@next.example",   "DATA",  "5.1.1",  TestName = "Refused for good, the connection lost at DATA: one is reported, the other tried again")]
        [TestCase("gone@next.example",   "here",  "5.1.1",  TestName = "Refused for good, the connection lost at the next RCPT: one is reported, the other tried again")]
        [TestCase("later@next.example",  ".",     null,     TestName = "Refused for now, the connection lost after the message: both are tried again")]
        [TestCase("other@next.example",  ".",     null,     TestName = "Both accepted, the connection lost after the message: both are tried again")]
        [Description("RFC 5321 §4.2.1, 5yz: \"The SMTP client SHOULD NOT repeat the exact request (in the same sequence)\" - O-57: a connection that is lost takes no reply back")]
        public async Task O57_The_reply_to_RCPT_outlives_the_connection(String Other, String LostAt, String? OfTheOther)
        {

            using var nextHop = new NextHop(line => line == LostAt ||
                                                    Recipient(line)?.StartsWith(LostAt) == true  ? throw new IOException("the connection is lost")
                                                  : Recipient(line) is not { } recipient         ? null
                                                  : recipient.StartsWith("gone")                 ? "550 5.1.1 No such user"
                                                  : recipient.StartsWith("later")                ? "450 4.2.1 Mailbox busy"
                                                  :                                                null);

            await using var relay = new Relaying(ClientFor(nextHop));

            await Done(await QueueFor(relay.Queue, Other, "here@next.example"));

            Assert.Multiple(() => {
                Assert.That(StatusOfReport(relay, Other),                   Is.EqualTo(OfTheOther),                 "the report of the one");
                Assert.That(StatusOfReport(relay, "here@next.example"),     Is.Null,                                "the report of the other");
                Assert.That(WaitingFor(relay, Other).Length,                Is.EqualTo(OfTheOther is null ? 1 : 0), "the retry of the one");
                Assert.That(WaitingFor(relay, "here@next.example").Length,  Is.EqualTo(1),                          "the retry of the other");
            });

        }


        [TestCase("250 2.0.0 Ok")]
        [TestCase("250 Ok")]
        [Description("RFC 3463 §3.1, 2.XXX.XXX: \"Success specifies that the DSN is reporting a positive delivery action\" - a next hop that answers DATA with 250, where RFC 5321 §4.3.2 has 354, took no message, and the report of that failure has no status of a success")]
        public async Task A_failure_has_no_status_of_a_success(String ToData)
        {

            using var nextHop = new NextHop(line => line == "DATA"                       ? ToData
                                                  : Recipient(line) == "gone@next.example" ? "550 5.1.1 No such user"
                                                  :                                          null);

            await using var relay = new Relaying(ClientFor(nextHop), Relaying.Quick() with { MaxRetries = 1 });

            await Done(await QueueFor(relay.Queue, "here@next.example"));
            await Done(await QueueFor(relay.Queue, "gone@next.example", "there@next.example"));

            Assert.Multiple(() => {
                Assert.That(StatusOfReport(relay, "here@next.example"),   Is.EqualTo("4.0.0"));
                Assert.That(StatusOfReport(relay, "gone@next.example"),   Is.EqualTo("5.1.1"));
                Assert.That(StatusOfReport(relay, "there@next.example"),  Is.EqualTo("4.0.0"), "not taken for delivered, either");
            });

        }


        [TestCase(250,  "2.0.0 Ok",         false,  "4.0.0")]
        [TestCase(250,  "2.0.0 Ok",         true,   "5.0.0")]
        [TestCase(354,  "go ahead",         false,  "4.0.0")]
        [TestCase(0,    "2.0.0 delivered",  true,   "5.0.0")]
        [TestCase(0,    "4.4.1 no answer",  false,  "4.4.1")]
        [TestCase(554,  "5.6.0 No",         true,   "5.6.0")]
        [TestCase(451,  "Later",            false,  "4.0.0")]
        public void The_status_of_a_failure(Int32 Code, String Text, Boolean Permanent, String Status)
            => Assert.That(DsnGenerator.StatusOf(Code, Text, Permanent), Is.EqualTo(Status));

    }

}
