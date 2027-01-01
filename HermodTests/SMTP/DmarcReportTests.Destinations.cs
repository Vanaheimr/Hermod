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
    /// Where the DMARC reports of client.example go when its record names an internationalized
    /// domain, or several mailboxes. The findings R-26 to R-29 of SMTPConformanceTests.
    /// </summary>
    public partial class DmarcReportTests
    {

        // "bücher.test", percent-encoded as a mailto URI has it (RFC 6068 §2), and in A-labels.
        private const String PercentEncoded = "b%C3%BCcher.test";
        private const String InALabels      = "xn--bcher-kva.test";

        private static readonly (String Name, String Text) IdnConsent = ($"client.example._report._dmarc.{InALabels}", "v=DMARC1");

        private static async Task<String[]> DestinationsOfTheAggregate(String Rua, params (String Name, String Text)[] Records)
        {

            using var reporter = new Reporter($"v=DMARC1; p=none; rua={Rua}", Records);

            return [.. (await reporter.Aggregate((await reporter.Evaluate(Letter()), client))).SelectMany(report => report.EnvelopeTo).Order(StringComparer.Ordinal)];

        }


        [TestCase("rua", PercentEncoded, TestName = "An aggregate report goes to an internationalized domain, percent-encoded in rua, in A-labels")]
        [TestCase("ruf", PercentEncoded, TestName = "A failure report goes to an internationalized domain, percent-encoded in ruf, in A-labels")]
        [TestCase("rua", InALabels,      TestName = "An aggregate report goes to an internationalized domain, in A-labels in rua (a guard)")]
        [TestCase("ruf", InALabels,      TestName = "A failure report goes to an internationalized domain, in A-labels in ruf (a guard)")]
        [Description("R-26, R-27 - RFC 6068 §2: \"When the internationalized domain name is used to compose a message, the name MUST be transformed to the Internationalizing Domain Names in Applications (IDNA) encoding [RFC5891] where appropriate\"; RFC 8616 §6: the consent of RFC 7489 §7.1 is looked up under A-labels")]
        public async Task A_report_goes_to_an_internationalized_domain_in_A_labels(String Tag, String Domain)
        {

            using var reporter = new Reporter($"v=DMARC1; p=none; {Tag}=mailto:dmarc@{Domain}", IdnConsent);

            var message = Letter();

            if (Tag == "rua")
                await reporter.Aggregate((await reporter.Evaluate(message), client));

            else
                await reporter.Service.SendForensicAsync(await reporter.Evaluate(message, "sender@elsewhere.example"), client,
                                                         message[..(message.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 2)], "sender@elsewhere.example",
                                                         "mx.hermod.test; dmarc=fail header.from=client.example");

            var report = reporter.Queue.Enqueued.Single();

            InAscii(report);

            Assert.Multiple(() => {
                Assert.That(report.EnvelopeTo,                         Is.EqualTo(new[] { $"dmarc@{InALabels}" }));
                Assert.That(report.TargetDomain,                       Is.EqualTo(InALabels));
                Assert.That(Headers(report.MessageContent)["To"],      Is.EqualTo($"dmarc@{InALabels}"));
            });

        }


        [TestCase("mailto:policy@" + PercentEncoded,  new[] { "policy@" + InALabels }, TestName = "The rua of a destination's consent names its own host percent-encoded")]
        [TestCase("mailto:policy@" + InALabels,       new[] { "policy@" + InALabels }, TestName = "The rua of a destination's consent names its own host in A-labels (a guard)")]
        [TestCase("mailto:policy@elsewhere.test",     new String[0],                   TestName = "The rua of a destination's consent names another host: no report (a guard)")]
        [Description("R-27 - RFC 7489 §7.1: \"the overriding URI MUST use the same destination host from the first step\"; RFC 5890 §2.3.2.4: labels are equivalent when their A-labels are")]
        public async Task A_destination_replaces_its_address_on_the_same_host(String Rua, String[] Addresses)
            => Assert.That(await DestinationsOfTheAggregate($"mailto:dmarc@{InALabels}", (IdnConsent.Name, $"v=DMARC1; rua={Rua}")), Is.EqualTo(Addresses));


        [Test(Description = "R-27 - RFC 7489 §7.1: without consent \"the URI MUST be ignored\", an internationalized one as any other (a guard)")]
        public async Task An_internationalized_destination_without_consent_gets_no_report()
            => Assert.That(await DestinationsOfTheAggregate($"mailto:dmarc@{PercentEncoded}"), Is.Empty);


        [TestCase("client.example",  "b\u00FCcher.test",    true)]
        [TestCase("client.example",  InALabels,             true)]
        [TestCase("other.example",   "b\u00FCcher.test",    false)]
        [TestCase("m\u00FCnchen.test", "b\u00FCcher.test",  true)]
        [Description("R-27 - RFC 8616 §6: \"Section 7.1 of [RFC7489] is similarly updated to say that all U-labels in domains being handled are converted to A-labels before further processing\"")]
        public async Task The_consent_of_a_destination_is_found_under_A_labels(String PolicyDomain, String Destination, Boolean Authorized)
        {

            using var reporter = new Reporter("v=DMARC1; p=none", IdnConsent, ($"xn--mnchen-3ya.test._report._dmarc.{InALabels}", "v=DMARC1"));

            Assert.That(await reporter.Verifier.IsExternalReportingAuthorizedAsync(PolicyDomain, Destination), Is.EqualTo(Authorized));

        }


        [TestCase("mailto:DMARC@client.example,mailto:dmarc@client.example",                new[] { "DMARC@client.example", "dmarc@client.example" },  TestName = "rua: two local-parts that differ in case are two mailboxes")]
        [TestCase($"mailto:dmarc@{PercentEncoded},mailto:dmarc@{InALabels}",                new[] { "dmarc@" + InALabels },                            TestName = "rua: one mailbox, its domain in both forms")]
        [TestCase("mailto:dmarc@client.example,mailto:dmarc@CLIENT.example",                new[] { "dmarc@client.example" },                          TestName = "rua: one mailbox, its domain in another case (a guard)")]
        [Description("R-28 - RFC 7489 §7.2.1: \"An attempt MUST be made to deliver an aggregate report to every remaining URI\"; RFC 5321 §2.4: \"The local-part of a mailbox MUST BE treated as case sensitive\"")]
        public async Task An_aggregate_report_goes_to_each_mailbox_once(String Rua, String[] Addresses)
            => Assert.That(await DestinationsOfTheAggregate(Rua, IdnConsent), Is.EqualTo(Addresses));


        [TestCase(2)]
        [TestCase(20)]
        [Description("R-29 - RFC 5322 §2.1.1: \"Each line of characters MUST be no more than 998 characters\" - the report on an aggregate report that is too large for each of its destinations names them all, in lines every server takes")]
        public async Task The_report_on_a_report_that_is_too_large_has_short_lines(Int32 Destinations)
        {

            var uris = Enumerable.Range(10, Destinations).Select(i => $"mailto:aggregate-reports-{i}@mail-{i}.reports.client.example").ToArray();

            using var reporter = new Reporter($"v=DMARC1; p=none; rua={String.Join(",", uris.Select(uri => uri + "!3k"))}");

            var evaluation = await reporter.Evaluate(Letter());

            var queued = await reporter.Aggregate([ .. Enumerable.Range(0, 1000).
                                                           Select(i => (evaluation, new System.Net.IPAddress([ 198, (Byte) (18 + i % 2), (Byte) (i * 197 % 251), (Byte) (i * 89 % 241) ]))) ]);

            Assert.That(queued, Has.Count.EqualTo(Destinations));

            var text   = queued[0].MessageContent;
            var fields = text[(text.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4)..];

            Assert.Multiple(() => {
                Assert.That(text.Split("\r\n").Max(line => line.Length),                    Is.LessThanOrEqualTo(998), text);
                Assert.That(fields.Replace("\r\n ", " ").Split("\r\n"),                     Has.Member("Submitting-URI: " + String.Join(", ", uris)));
            });

        }

    }

}
