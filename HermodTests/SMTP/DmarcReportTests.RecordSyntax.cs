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

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// A tag of the DMARC record whose value is outside the syntax of RFC 7489 §6.4: "Syntax
    /// errors in the remainder of the record SHOULD be discarded in favor of default values (if
    /// any) or ignored outright" (§6.3) - pct= is 100, fo= is "0". The findings V-42 and R-19 of
    /// SMTPConformanceTests.
    /// </summary>
    public partial class DmarcReportTests
    {

        #region V-49: pct= is no tag any more

        [TestCase("0",    TestName = "A pct takes no message out of the policy: pct=0")]
        [TestCase("50",   TestName = "A pct takes no message out of the policy: pct=50")]
        [TestCase("100",  TestName = "A pct takes no message out of the policy: pct=100")]
        [TestCase("-1",   TestName = "A pct takes no message out of the policy: pct=-1")]
        [TestCase("abc",  TestName = "A pct takes no message out of the policy: pct=abc")]
        [Description("RFC 9989 §9.3 has pct among the tags that are \"historic\", and §4.7: \"unknown tags MUST be ignored\" - a failing message under p=reject is one for p=reject, and the report has no pct")]
        public async Task A_pct_takes_no_message_out_of_the_policy(String Pct)
        {

            using var reporter = new Reporter($"v=DMARC1; p=reject; pct={Pct}; rua=mailto:dmarc@client.example");

            for (var i = 0; i < 10; i++)
                Assert.That((await reporter.Evaluate(Letter(), Client: elsewhere)).Disposition, Is.EqualTo(DmarcDisposition.Reject));

            var report = Xml((await reporter.Aggregate(await reporter.Evaluate(Letter(), Client: elsewhere))).Single());

            Assert.That(Value(report, "policy_published/pct"), Is.Null, report.ToString());

        }

        #endregion

        #region R-19: a fo= outside its syntax is "0"

        [TestCase("ds", TestName = "A fo outside its syntax is 0: a DMARC failure is reported (fo=ds)")]
        [TestCase("2",  TestName = "A fo outside its syntax is 0: a DMARC failure is reported (fo=2)")]
        [TestCase("x",  TestName = "A fo outside its syntax is 0: a DMARC failure is reported (fo=x)")]
        [TestCase("d:", TestName = "A fo outside its syntax is 0: a DMARC failure is reported (fo=d:, a colon with nothing after it)")]
        [Description("RFC 7489 §6.4: dmarc-fo is \"0\", \"1\", \"d\" or \"s\", separated by \":\"; §6.3: fo= is \"0\" by default, and \"Syntax errors in the remainder of the record SHOULD be discarded in favor of default values (if any)\" - a DMARC failure report")]
        public async Task A_fo_outside_its_syntax_is_0(String Fo)
        {

            using var reporter = new Reporter($"v=DMARC1; p=none; ruf=mailto:ruf@client.example; fo={Fo}");

            var evaluation = await reporter.Evaluate(Letter(), MailFrom: "sender@unrelated.example", Client: elsewhere);
            var queued     = await reporter.FailureReport(evaluation, Letter(), MailFrom: "sender@unrelated.example");

            Assert.That(queued.Select(mail => Feedback(mail).GetValueOrDefault("Auth-Failure")), Is.EqualTo(new[] { "dmarc" }));

        }


        [TestCase("0",       new[] { "dmarc" }, TestName = "A fo is read as RFC 7489 writes it: fo=0")]
        [TestCase("1",       new[] { "dmarc" }, TestName = "A fo is read as RFC 7489 writes it: fo=1")]
        [TestCase("d",       new String[0],     TestName = "A fo is read as RFC 7489 writes it: fo=d, nothing of an unsigned message")]
        [TestCase("s",       new[] { "spf" },   TestName = "A fo is read as RFC 7489 writes it: fo=s")]
        [TestCase("d : S",   new[] { "spf" },   TestName = "A fo is read as RFC 7489 writes it: fo=d : S, white space around the colon, an upper-case S")]
        [TestCase("0:1:d:s", new[] { "dmarc", "spf" }, TestName = "A fo is read as RFC 7489 writes it: fo=0:1:d:s")]
        [Description("RFC 7489 §6.3, §6.4 (a guard): fo= in its syntax asks for what it says - the message fails SPF and DMARC, and is not signed")]
        public async Task A_fo_is_read_as_RFC_7489_writes_it(String Fo, String[] Expected)
        {

            using var reporter = new Reporter($"v=DMARC1; p=none; ruf=mailto:ruf@client.example; fo={Fo}");

            var evaluation = await reporter.Evaluate(Letter(), Client: elsewhere);
            var queued     = await reporter.FailureReport(evaluation, Letter());

            Assert.That(queued.Select(mail => Feedback(mail).GetValueOrDefault("Auth-Failure")), Is.EquivalentTo(Expected));

        }


        [TestCase("ds")]
        [TestCase("2")]
        [TestCase("")]
        [Description("RFC 7489 §6.3: the failure reports of an evaluation whose fo= is outside its syntax - however it came to be - are those of fo=0")]
        public async Task The_failure_reports_of_a_fo_outside_its_syntax_are_those_of_fo_0(String Fo)
        {

            using var reporter = new Reporter("v=DMARC1; p=none; ruf=mailto:ruf@client.example");

            var evaluation = await reporter.Evaluate(Letter(), Client: elsewhere);

            Assert.That(DmarcReportService.RequestedFailureReports(evaluation with { FailureOptions = Fo }), Is.EqualTo(new[] { "dmarc" }));

        }

        #endregion

    }

}
