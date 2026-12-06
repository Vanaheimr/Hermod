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

        #region V-42: a pct= outside its syntax is 100

        [TestCase("-1",   TestName = "A pct outside its syntax is 100: p=reject rejects (pct=-1)")]
        [TestCase("-100", TestName = "A pct outside its syntax is 100: p=reject rejects (pct=-100)")]
        [TestCase("+0",   TestName = "A pct outside its syntax is 100: p=reject rejects (pct=+0)")]
        [TestCase("0050", TestName = "A pct outside its syntax is 100: p=reject rejects (pct=0050, four digits)")]
        [TestCase("150",  TestName = "A pct outside its syntax is 100: p=reject rejects (pct=150, over 100)")]
        [TestCase("abc",  TestName = "A pct outside its syntax is 100: p=reject rejects (pct=abc)")]
        [Description("RFC 7489 §6.4: dmarc-percent = \"pct\" *WSP \"=\" *WSP 1*3DIGIT; §6.3: \"plain-text integer between 0 and 100, inclusive; OPTIONAL; default is 100\" - a failing message under p=reject is rejected")]
        public async Task A_pct_outside_its_syntax_is_100(String Pct)
        {

            using var reporter = new Reporter($"v=DMARC1; p=reject; pct={Pct}; rua=mailto:dmarc@client.example");

            var evaluation = await reporter.Evaluate(Letter(), Client: elsewhere);

            Assert.Multiple(() => {
                Assert.That(evaluation.Failed,       Is.True);
                Assert.That(evaluation.Percent,      Is.EqualTo(100));
                Assert.That(evaluation.Disposition,  Is.EqualTo(DmarcDisposition.Reject));
            });

        }


        [TestCase("0",   0,   TestName = "A pct of one to three digits is read: pct=0")]
        [TestCase("000", 0,   TestName = "A pct of one to three digits is read: pct=000")]
        [TestCase("50",  50,  TestName = "A pct of one to three digits is read: pct=50")]
        [TestCase("100", 100, TestName = "A pct of one to three digits is read: pct=100")]
        [Description("RFC 7489 §6.3, §6.4 (a guard): pct= of 1*3DIGIT, 0 to 100, is the percentage")]
        public async Task A_pct_of_one_to_three_digits_is_read(String Pct, Int32 Expected)
        {

            using var reporter = new Reporter($"v=DMARC1; p=reject; pct={Pct}; rua=mailto:dmarc@client.example");

            Assert.That((await reporter.Evaluate(Letter(), Client: elsewhere)).Percent, Is.EqualTo(Expected));

        }


        [Test(Description = "RFC 7489 §6.6.4 (a guard): pct=0 samples no message - under p=reject the failing one is quarantined")]
        public async Task Under_pct_0_a_failing_message_is_quarantined()
        {

            using var reporter = new Reporter("v=DMARC1; p=reject; pct=0; rua=mailto:dmarc@client.example");

            Assert.That((await reporter.Evaluate(Letter(), Client: elsewhere)).Disposition, Is.EqualTo(DmarcDisposition.Quarantine));

        }


        [Test(Description = "RFC 7489 Appendix C: policy_published says the pct in effect - of pct=-1, the default, 100")]
        public async Task The_published_policy_of_a_pct_outside_its_syntax_says_100()
        {

            using var reporter = new Reporter("v=DMARC1; p=reject; pct=-1; rua=mailto:dmarc@client.example");

            var report = Xml((await reporter.Aggregate(await reporter.Evaluate(Letter(), Client: elsewhere))).Single());

            Assert.That(Value(report, "policy_published/pct"), Is.EqualTo("100"), report.ToString());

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
