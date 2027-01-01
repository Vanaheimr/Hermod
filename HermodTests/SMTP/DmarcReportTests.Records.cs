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

using System.Xml.Linq;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// What a record of the aggregate report says of its messages (RFC 7489 §7.2, Appendix C):
    /// a dkim result for every DKIM signature evaluated, and the reason of a disposition that is
    /// not the policy's: policy_test_mode under t=y, local_policy for what the receiver decided.
    /// The findings R-17, R-18 and R-31 of SMTPConformanceTests.
    /// </summary>
    public partial class DmarcReportTests
    {

        #region Setup

        /// <summary>
        /// A DKIM key of the given domain and selector - its signer and its record in DNS.
        /// </summary>
        private static DkimKey KeyOf(String Domain, String Selector)
        {

            using var rsa = System.Security.Cryptography.RSA.Create(2048);

            var config = new DkimConfig {
                             Domain         = Domain,
                             Selector       = Selector,
                             PrivateKeyPem  = rsa.ExportPkcs8PrivateKeyPem(),
                             SignedHeaders  = "from:to:subject:date:message-id"
                         };

            return new DkimKey(new DkimSigner(config, new QuietLogger()),
                               ($"{Selector}._domainkey.{Domain}", $"v=DKIM1; k=rsa; p={Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo())}"));

        }

        private static XDocument Parsed(String Xml)
            => WithoutNamespace(XDocument.Parse(Xml));

        /// <summary>
        /// The domain, the selector and the result of each dkim element of a record's auth_results.
        /// </summary>
        private static String[] DkimResults(XElement? Record)

            => [ .. Record?.Element("auth_results")?.Elements("dkim").
                            Select(dkim => $"{Value(dkim, "domain")} {Value(dkim, "selector")} {Value(dkim, "result")}") ?? [] ];

        /// <summary>
        /// The type of each reason of a record's policy_evaluated.
        /// </summary>
        private static String[] ReasonTypes(XElement? Record)

            => [ .. Record?.Element("row")?.Element("policy_evaluated")?.Elements("reason").
                            Select(reason => Value(reason, "type") ?? "") ?? [] ];

        #endregion


        #region R-17: a dkim result for every signature evaluated

        [Test(Description = "RFC 7489 §7.2: the report SHOULD include \"The identifier evaluated by DKIM and the DKIM result, if any\" - a signature that failed has its dkim element, its d=, its s= and fail")]
        public async Task A_record_has_the_dkim_result_of_a_signature_that_failed()
        {

            var key            = DkimKey.Make();
            using var reporter = new Reporter("v=DMARC1; p=none; rua=mailto:dmarc@client.example", key.Record);

            var record = Xml((await reporter.Aggregate(await reporter.Evaluate(key.Sign(Letter(), Broken: true)))).Single()).Root?.Element("record");

            Assert.That(DkimResults(record), Is.EqualTo(new[] { "client.example test fail" }), record?.ToString());

        }


        [Test(Description = "RFC 7489 Appendix C: dkim maxOccurs=\"unbounded\" - \"There may be no DKIM signatures, or multiple DKIM signatures\": two that pass, two dkim elements")]
        public async Task A_record_has_a_dkim_result_for_every_signature_that_passed()
        {

            var author         = DkimKey.Make();
            var esp            = KeyOf("esp.example", "esp");
            using var reporter = new Reporter("v=DMARC1; p=none; rua=mailto:dmarc@client.example", author.Record, esp.Record);

            var record = Xml((await reporter.Aggregate(await reporter.Evaluate(author.Sign(esp.Sign(Letter()))))).Single()).Root?.Element("record");

            Assert.That(DkimResults(record), Is.EquivalentTo(new[] { "client.example test pass", "esp.example esp pass" }), record?.ToString());

        }


        [Test(Description = "RFC 7489 §7.2, Appendix C: a signature whose key is not published has its dkim element beside the one that passed - permerror, RFC 6376 §6.1.2")]
        public async Task A_record_has_the_dkim_result_of_a_signature_beside_one_that_passed()
        {

            var author         = DkimKey.Make();
            var esp            = KeyOf("esp.example", "gone");
            using var reporter = new Reporter("v=DMARC1; p=none; rua=mailto:dmarc@client.example", author.Record);

            var record = Xml((await reporter.Aggregate(await reporter.Evaluate(author.Sign(esp.Sign(Letter()))))).Single()).Root?.Element("record");

            Assert.That(DkimResults(record), Is.EquivalentTo(new[] { "client.example test pass", "esp.example gone permerror" }), record?.ToString());

        }


        [Test(Description = "RFC 7489 Appendix C: dkim minOccurs=\"0\" - an unsigned message has no dkim element")]
        public async Task A_record_of_an_unsigned_message_has_no_dkim_result()
        {

            using var reporter = new Reporter("v=DMARC1; p=none; rua=mailto:dmarc@client.example");

            var record = Xml((await reporter.Aggregate(await reporter.Evaluate(Letter()))).Single()).Root?.Element("record");

            Assert.That(DkimResults(record), Is.Empty, record?.ToString());

        }


        [Test(Description = "RFC 7489 Appendix C: a record is the messages alike in its auth_results - a message signed by its author alone and one signed by an ESP as well are two")]
        public async Task Messages_signed_by_other_signatures_are_two_records()
        {

            var author         = DkimKey.Make();
            var esp            = KeyOf("esp.example", "esp");
            using var reporter = new Reporter("v=DMARC1; p=none; rua=mailto:dmarc@client.example", author.Record, esp.Record);

            var report = Xml((await reporter.Aggregate(await reporter.Evaluate(author.Sign(Letter())),
                                                       await reporter.Evaluate(author.Sign(esp.Sign(Letter()))))).Single());

            Assert.That(report.Root!.Elements("record").Select(record => DkimResults(record).Length + " " + Value(record, "row/count")),
                        Is.EquivalentTo(new[] { "1 1", "2 1" }), report.ToString());

        }

        #endregion

        #region R-31: the reason policy_test_mode

        [TestCase("reject",     "quarantine", TestName = "A failing message under t=y has the reason policy_test_mode: p=reject, quarantined")]
        [TestCase("quarantine", "none",       TestName = "A failing message under t=y has the reason policy_test_mode: p=quarantine, delivered")]
        [Description("RFC 9990 §3.1.1.9: \"If alignment fails and the policy applied does not match the DMARC Policy Domain's configured policy, the \"reason\" element MUST be included\"; RFC 9989 §4.7: t=y has the policy one level below applied")]
        public async Task A_failing_message_under_t_y_has_the_reason_policy_test_mode(String Policy, String Disposition)
        {

            using var reporter = new Reporter($"v=DMARC1; p={Policy}; t=y; rua=mailto:dmarc@client.example");

            var record = Xml((await reporter.Aggregate(await reporter.Evaluate(Letter(), Client: elsewhere))).Single()).Root?.Element("record");

            Assert.Multiple(() => {
                Assert.That(Value(record, "row/policy_evaluated/disposition"), Is.EqualTo(Disposition), record?.ToString());
                Assert.That(ReasonTypes(record),                               Is.EqualTo(new[] { "policy_test_mode" }), record?.ToString());
            });

        }


        [Test(Description = "RFC 9989 §4.7: sp= is the policy of the subdomains - p=reject; sp=quarantine; t=y: a failing message of a subdomain is delivered, in test mode of quarantine")]
        public async Task A_failing_message_of_a_subdomain_under_t_y_has_the_reason_policy_test_mode()
        {

            using var reporter = new Reporter("v=DMARC1; p=reject; sp=quarantine; t=y; rua=mailto:dmarc@client.example");

            var record = Xml((await reporter.Aggregate(await reporter.Evaluate(Letter(From: "sender@sub.client.example"), Client: elsewhere))).Single()).Root?.Element("record");

            Assert.Multiple(() => {
                Assert.That(Value(record, "row/policy_evaluated/disposition"), Is.EqualTo("none"), record?.ToString());
                Assert.That(ReasonTypes(record),                               Is.EqualTo(new[] { "policy_test_mode" }), record?.ToString());
            });

        }


        [Test(Description = "RFC 9989 §4.7: under p=quarantine; sp=none a failing message of a subdomain is delivered as sp= asks - t=y has nothing below it")]
        public async Task A_failing_message_of_a_subdomain_delivered_as_sp_asks_has_no_reason()
        {

            using var reporter = new Reporter("v=DMARC1; p=quarantine; sp=none; t=y; rua=mailto:dmarc@client.example");

            var record = Xml((await reporter.Aggregate(await reporter.Evaluate(Letter(From: "sender@sub.client.example"), Client: elsewhere))).Single()).Root?.Element("record");

            Assert.Multiple(() => {
                Assert.That(Value(record, "row/policy_evaluated/disposition"), Is.EqualTo("none"), record?.ToString());
                Assert.That(ReasonTypes(record),                               Is.Empty,            record?.ToString());
            });

        }


        [TestCase("v=DMARC1; p=reject; rua=mailto:dmarc@client.example",         "reject", "elsewhere", TestName = "A disposition with no reason: a failing message rejected as p=reject asks")]
        [TestCase("v=DMARC1; p=none; t=y; rua=mailto:dmarc@client.example",     "none",   "elsewhere", TestName = "A disposition with no reason: a failing message delivered as p=none asks")]
        [TestCase("v=DMARC1; p=reject; t=y; rua=mailto:dmarc@client.example",   "pass",   "client",    TestName = "A disposition with no reason: a message that passed DMARC")]
        [Description("RFC 7489 Appendix C: reason minOccurs=\"0\" - a disposition as the policy asks has none")]
        public async Task A_disposition_as_the_policy_asks_has_no_reason(String Dmarc, String Disposition, String From)
        {

            using var reporter = new Reporter(Dmarc);

            var record = Xml((await reporter.Aggregate(await reporter.Evaluate(Letter(), Client: From == "client" ? client : elsewhere))).Single()).Root?.Element("record");

            Assert.Multiple(() => {
                Assert.That(Value(record, "row/policy_evaluated/disposition"), Is.EqualTo(Disposition), record?.ToString());
                Assert.That(ReasonTypes(record),                               Is.Empty,                record?.ToString());
            });

        }


        [Test]
        [Description("RFC 7489 Appendix C: \"local_policy: The Mail Receiver's local policy exempted the message from being subjected to the Domain Owner's requested policy action.\"")]
        public async Task A_message_the_receiver_exempted_has_the_reason_local_policy()
        {

            using var reporter = new Reporter("v=DMARC1; p=reject; rua=mailto:dmarc@client.example");

            var failing        = await reporter.Evaluate(Letter(), Client: elsewhere);

            var record = Xml((await reporter.Aggregate(failing with { Disposition = DmarcDisposition.Quarantine, ExemptedByLocalPolicy = true })).Single()).Root?.Element("record");

            Assert.Multiple(() => {
                Assert.That(Value(record, "row/policy_evaluated/disposition"), Is.EqualTo("quarantine"), record?.ToString());
                Assert.That(ReasonTypes(record),                               Is.EqualTo(new[] { "local_policy" }), record?.ToString());
            });

        }

        #endregion

        #region The aggregator's state

        [Test(Description = "The running window is kept in a file: the dkim results and the reason of a record outlive a restart")]
        public async Task The_dkim_results_and_the_reason_of_a_record_outlive_a_restart()
        {

            var key            = DkimKey.Make();
            using var reporter = new Reporter("v=DMARC1; p=reject; t=y; rua=mailto:dmarc@client.example", key.Record);
            var directory      = Directory.CreateTempSubdirectory("hermod-dmarc-state-").FullName;

            try
            {

                var state      = Path.Combine(directory, "state.json");
                var evaluation = await reporter.Evaluate(key.Sign(Letter(), Broken: true), Client: elsewhere);

                var before = new DmarcAggregator(state, new QuietLogger());
                before.Record(evaluation, elsewhere);
                before.Flush();

                var report = Parsed(DmarcReportXml.Build(new DmarcAggregator(state, new QuietLogger()).Drain().Single(),
                                                                  "Hermod", "dmarc-reports@mx.hermod.test", "1"));
                var record = report.Root?.Element("record");

                Assert.Multiple(() => {
                    Assert.That(DkimResults(record),                               Is.EqualTo(new[] { "client.example test fail" }), report.ToString());
                    Assert.That(Value(record, "row/policy_evaluated/disposition"), Is.EqualTo("quarantine"),                         report.ToString());
                    Assert.That(ReasonTypes(record),                               Is.EqualTo(new[] { "policy_test_mode" }),         report.ToString());
                });

            }
            finally
            {
                try { Directory.Delete(directory, recursive: true); } catch { }
            }

        }


        [Test(Description = "A state kept before the signatures were knows the passing one alone: its record has that dkim result")]
        public void A_record_of_a_state_kept_before_has_the_dkim_result_it_knows()
        {

            var directory = Directory.CreateTempSubdirectory("hermod-dmarc-state-").FullName;

            try
            {

                var state = Path.Combine(directory, "state.json");

                File.WriteAllText(state, """
                    {"client.example":{"PolicyDomain":"client.example","Rua":"mailto:dmarc@client.example","P":"reject","Sp":null,"Pct":100,
                     "Adkim":"r","Aspf":"r","Fo":"0","WindowBegin":"2026-12-06T00:00:00+00:00",
                     "Rows":{"192.0.2.25|none|pass|pass|client.example|client.example|pass|client.example|pass|client.example|mfrom":
                             {"SourceIp":"192.0.2.25","Disposition":"none","DkimAligned":"pass","SpfAligned":"pass","HeaderFrom":"client.example",
                              "DkimAuthDomain":"client.example","DkimAuthResult":"pass","SpfAuthDomain":"client.example","SpfAuthResult":"pass",
                              "EnvelopeFrom":"client.example","SpfAuthScope":"mfrom","Count":3}}}}
                    """);

                var report = Parsed(DmarcReportXml.Build(new DmarcAggregator(state, new QuietLogger()).Drain().Single(),
                                                                  "Hermod", "dmarc-reports@mx.hermod.test", "1"));
                var record = report.Root?.Element("record");

                Assert.Multiple(() => {
                    Assert.That(DkimResults(record),          Is.EqualTo(new[] { "client.example  pass" }), report.ToString());
                    Assert.That(ReasonTypes(record),          Is.Empty,                                     report.ToString());
                    Assert.That(Value(record, "row/count"),   Is.EqualTo("3"),                              report.ToString());
                });

            }
            finally
            {
                try { Directory.Delete(directory, recursive: true); } catch { }
            }

        }

        #endregion


        #region R-36: the address of the client, without a zone

        [TestCase("fe80::1%3",           "fe80::1")]
        [TestCase("2001:db8::25",        "2001:db8::25")]
        [TestCase("::ffff:192.0.2.25",   "192.0.2.25")]
        [TestCase("192.0.2.25",          "192.0.2.25")]
        [Test(Description = "RFC 9990 §3.1.1.8: source_ip is \"The connecting IP address. IPv4address or IPv6address as defined in Section 3.2.2 of [RFC3986]\" - which has no zone: the number of an interface of this host means nothing to anybody else")]
        public async Task The_source_ip_has_no_zone(String Client, String SourceIp)
        {

            using var reporter = new Reporter("v=DMARC1; p=none; rua=mailto:dmarc@client.example");

            var record = Xml((await reporter.Aggregate((await reporter.Evaluate(Letter()), System.Net.IPAddress.Parse(Client)))).Single()).Root?.Element("record");

            Assert.That(record?.Element("row")?.Element("source_ip")?.Value, Is.EqualTo(SourceIp), record?.ToString());

        }

        #endregion

    }

}
