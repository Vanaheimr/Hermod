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

using System.Globalization;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// What the counts of a report add up to - a TLS report (RFC 8460 §4.4) and a DMARC aggregate report (RFC
    /// 9990 Appendix A) somebody else sends, who may write any integer.
    /// </summary>
    [TestFixture]
    public sealed class ReceivedReportFiguresTests
    {

        #region I-13: counts that do not add up to an Int64

        private static TlsRptReceivedReport? TlsReport(params Int64[] Counts)

            => TlsRptIngestor.ParseJson(
                   "{\"organization-name\":\"Company-X\"," +
                   "\"date-range\":{\"start-datetime\":\"2016-04-01T00:00:00Z\",\"end-datetime\":\"2016-04-01T23:59:59Z\"}," +
                   "\"contact-info\":\"sts-reporting@company-x.example\",\"report-id\":\"1\",\"policies\":[" +
                   String.Join(",", Counts.Select(count => "{\"policy\":{\"policy-type\":\"no-policy-found\",\"policy-domain\":\"company-y.example\"}," +
                                                           $"\"summary\":{{\"total-successful-session-count\":{count.ToString(CultureInfo.InvariantCulture)},\"total-failure-session-count\":0}}}}")) +
                   "]}"
               );

        private static DmarcReceivedReport? DmarcReport(params Int64[] Counts)

            => DmarcReportReader.Parse(
                   "<?xml version=\"1.0\"?><feedback><report_metadata><org_name>receiver.example</org_name><email>dmarc@receiver.example</email><report_id>1</report_id>" +
                   "<date_range><begin>1700006400</begin><end>1700092799</end></date_range></report_metadata>" +
                   "<policy_published><domain>hermod.test</domain><p>none</p></policy_published>" +
                   String.Concat(Counts.Select(count => $"<record><row><source_ip>192.0.2.25</source_ip><count>{count.ToString(CultureInfo.InvariantCulture)}</count>" +
                                                        "<policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row>" +
                                                        "<identifiers><header_from>hermod.test</header_from></identifiers><auth_results/></record>")) +
                   "</feedback>"
               );


        [Test(Description = "RFC 8460 §4.4: \"total-successful-session-count\" is \"The aggregate count (an integer, encoded as a JSON number)\" - of any size, and there may be several policies. No limit is a requirement: that the report is lost with it, after it was read, is what is pinned here")]
        public void Huge_counts_of_a_TLS_report_have_a_total()
        {

            var report = TlsReport(Int64.MaxValue, 1);

            Assert.That(report, Is.Not.Null);
            Assert.That(() => report!.TotalSuccess, Throws.Nothing);

        }


        [Test(Description = "RFC 9990 Appendix A: the count of a row is an xs:integer, and there may be any number of records - as above, for a DMARC aggregate report")]
        public void Huge_counts_of_a_DMARC_report_have_a_total()
        {

            var report = DmarcReport(Int64.MaxValue, 1);

            Assert.That(report, Is.Not.Null);

            Assert.Multiple(() => {
                Assert.That(() => report!.Total,   Throws.Nothing);
                Assert.That(() => report!.Passed,  Throws.Nothing);
            });

        }


        [Test(Description = "RFC 8460 §4.4, RFC 9990 Appendix A: the counts of the policies and of the records are added")]
        public void Counts_are_added()
        {
            Assert.Multiple(() => {
                Assert.That(TlsReport  (5326, 303)?.TotalSuccess,  Is.EqualTo(5629));
                Assert.That(DmarcReport(5326, 303)?.Total,         Is.EqualTo(5629));
                Assert.That(DmarcReport(5326, 303)?.Passed,        Is.EqualTo(5629));
            });
        }

        #endregion

    }

}
