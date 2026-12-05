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

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// What a failure report says about the failure (RFC 7489 §7.3, RFC 6591): the
    /// Auth-Failure type of a DKIM failure report - "bodyhash", "revoked" or "signature" (RFC
    /// 6591 §3.3) - and an SPF-DNS field for every SPF record used to obtain the SPF result
    /// (§3.2.6). The findings R-15 and R-16 of SMTPConformanceTests.
    /// </summary>
    public partial class DmarcReportTests
    {

        #region R-15: the Auth-Failure type of a DKIM failure report (RFC 6591 §3.3)

        /// <summary>
        /// The Auth-Failure of the one DKIM failure report (fo=d) on the message, signed by the
        /// key, under the records given beside client.example's - SPF passes, DMARC with it.
        /// </summary>
        private static async Task<String?> DkimAuthFailure(DkimKey Key, String Message, params (String Name, String Text)[] Records)
        {

            using var reporter = new Reporter("v=DMARC1; p=reject; ruf=mailto:ruf@client.example; fo=d", Records);

            var evaluation = await reporter.Evaluate(Message);
            var queued     = await reporter.FailureReport(evaluation, Message);

            Assert.That(queued, Has.Count.EqualTo(1), "one DKIM failure report");

            return Feedback(queued[0]).GetValueOrDefault("Auth-Failure");

        }


        [Test(Description = "R-15 - RFC 6591 §3.3: \"bodyhash: The body hash in the signature and the body hash computed by the verifier did not match\" - the body changed after signing")]
        public async Task A_DKIM_failure_report_on_a_body_changed_after_signing_says_bodyhash()
        {

            var key = DkimKey.Make();

            Assert.That(await DkimAuthFailure(key, key.Sign(Letter(), Broken: true), key.Record), Is.EqualTo("bodyhash"));

        }


        [Test(Description = "R-15 - RFC 6591 §3.3: \"revoked: The DKIM key referenced by the signature on the message has been revoked\" - RFC 6376 §3.6.1: \"An empty value means that this public key has been revoked\"")]
        public async Task A_DKIM_failure_report_on_a_revoked_key_says_revoked()
        {

            var key = DkimKey.Make();

            Assert.That(await DkimAuthFailure(key, key.Sign(Letter()), (key.Record.Name, "v=DKIM1; k=rsa; p=")), Is.EqualTo("revoked"));

        }


        [Test(Description = "R-15 - RFC 6591 §3.3: \"signature: The DKIM signature on the message did not successfully verify against the header hash and public key\" - a signed Subject changed after signing, the body as signed")]
        public async Task A_DKIM_failure_report_on_a_header_changed_after_signing_says_signature()
        {

            var key = DkimKey.Make();

            Assert.That(await DkimAuthFailure(key, key.Sign(Letter()).Replace("Subject: reported", "Subject: changed"), key.Record), Is.EqualTo("signature"));

        }


        [Test(Description = "R-15 - RFC 6591 §3.3: \"signature\" for a signature that fails in no way the other types name - a key record of k=ed25519 for an rsa-sha256 signature (RFC 6376 §6.1.2)")]
        public async Task A_DKIM_failure_report_on_a_key_of_another_type_says_signature()
        {

            var key = DkimKey.Make();

            Assert.That(await DkimAuthFailure(key, key.Sign(Letter()), (key.Record.Name, key.Record.Text.Replace("k=rsa", "k=ed25519"))), Is.EqualTo("signature"));

        }


        [Test(Description = "R-15 - a signature that holds has no failure type; one that fails has one, as the verifier found it")]
        public async Task The_DKIM_signatures_of_an_evaluation_say_how_they_failed()
        {

            var key            = DkimKey.Make();
            using var reporter = new Reporter("v=DMARC1; p=reject", key.Record);

            var holds  = (await reporter.Evaluate(key.Sign(Letter()))).DkimSignatures?.Single();
            var broken = (await reporter.Evaluate(key.Sign(Letter(), Broken: true))).DkimSignatures?.Single();

            Assert.Multiple(() => {
                Assert.That(holds?.Result,       Is.EqualTo(DkimResult.Pass));
                Assert.That(holds?.AuthFailure,  Is.Null);
                Assert.That(broken?.Result,      Is.EqualTo(DkimResult.Fail));
                Assert.That(broken?.AuthFailure, Is.EqualTo("bodyhash"));
            });

        }

        #endregion

        #region R-16: an SPF-DNS field for every SPF record used (RFC 6591 §3.2.6)

        /// <summary>
        /// The SPF-DNS fields of the one failure report on a letter from client.example, sent by
        /// sender@other.example from an address no record names, under the fo= given - each
        /// "domain : record", unfolded.
        /// </summary>
        private async Task<IReadOnlyList<String>> SpfDnsFields(String Fo, params (String Name, String Text)[] Records)
        {

            using var reporter = new Reporter($"v=DMARC1; p=reject; ruf=mailto:ruf@client.example; fo={Fo}", Records);

            var evaluation = await reporter.Evaluate(Letter(), MailFrom: "sender@other.example", Client: elsewhere);
            var queued     = await reporter.FailureReport(evaluation, Letter(), "sender@other.example");

            Assert.That(queued, Has.Count.EqualTo(1), "one failure report");

            var feedback   = Regex.Replace(Part(queued[0].MessageContent, "message/feedback-report"), @"\r\n[ \t]+", " ");

            return [ .. Regex.Matches(feedback, @"^SPF-DNS:\s*txt\s*:\s*(?<field>[^\r\n]*)", RegexOptions.Multiline).
                              Select(match => Regex.Replace(match.Groups["field"].Value.Trim(), @"\s*:\s*""", " : \"")) ];

        }


        [TestCase("s", TestName = "R-16: an SPF failure report names the record a redirect= led to (fo=s)")]
        [TestCase("0", TestName = "R-16: a DMARC failure report names the record a redirect= led to (fo=0)")]
        [Description("RFC 6591 §3.2.6: \"SPF-DNS: This field MUST appear once for every SPF record [SPF] used to obtain the SPF result\" - RFC 7208 §6.1: the record redirect= names gives the result")]
        public async Task A_failure_report_names_the_record_a_redirect_led_to(String Fo)
        {

            var fields = await SpfDnsFields(Fo, ("other.example",      "v=spf1 redirect=_spf.other.example"),
                                                ("_spf.other.example", "v=spf1 ip4:192.0.2.25 -all"));

            Assert.That(fields, Is.EqualTo(new[] { "other.example : \"v=spf1 redirect=_spf.other.example\"",
                                                   "_spf.other.example : \"v=spf1 ip4:192.0.2.25 -all\"" }));

        }


        [Test(Description = "R-16 - RFC 6591 §3.2.6: \"SPF-DNS: This field MUST appear once for every SPF record [SPF] used to obtain the SPF result\" - RFC 7208 §5.2: include: evaluates the record of the domain it names, here without a match, before the -all of the first")]
        public async Task An_SPF_failure_report_names_the_record_an_include_led_to()
        {

            var fields = await SpfDnsFields("s", ("other.example",      "v=spf1 include:_spf.other.example -all"),
                                                 ("_spf.other.example", "v=spf1 ip4:192.0.2.25 -all"));

            Assert.That(fields, Is.EqualTo(new[] { "other.example : \"v=spf1 include:_spf.other.example -all\"",
                                                   "_spf.other.example : \"v=spf1 ip4:192.0.2.25 -all\"" }));

        }


        [Test(Description = "R-16 - RFC 6591 §3.2.6: once for every record used - a record of neither include: nor redirect=, one field")]
        public async Task An_SPF_failure_report_on_one_record_has_one_SPF_DNS_field()
        {

            var fields = await SpfDnsFields("s", ("other.example", "v=spf1 ip4:192.0.2.25 -all"));

            Assert.That(fields, Is.EqualTo(new[] { "other.example : \"v=spf1 ip4:192.0.2.25 -all\"" }));

        }

        #endregion

    }

}
