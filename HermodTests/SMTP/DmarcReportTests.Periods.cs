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
    /// The reporting period of an aggregate report (RFC 7489 §7.2): "Report generators SHOULD,
    /// wherever possible, adhere to hour boundaries for the reporting period they are using." -
    /// "For example, starting a per-day report at 00:00; starting per-hour reports at 00:00,
    /// 01:00, 02:00; etc." The messages are recorded, and the reports drained, at the times the
    /// tests give. The finding R-20 of SMTPConformanceTests.
    /// </summary>
    public partial class DmarcReportTests
    {

        private static readonly DateTimeOffset Today = new (2026, 12, 6, 0, 0, 0, TimeSpan.Zero);

        private static DmarcEvaluation Passed(String? Rua = "mailto:dmarc@client.example")

            => new ("client.example", "client.example", "reject", null, "reject", 100, false, false, Rua, null, null,
                    SPFResult.Pass, "client.example", true, DkimResult.Pass, "client.example", true,
                    DmarcResult.Pass, DmarcDisposition.None);

        private static String Span(DmarcDomainReport Report)
            => $"{Report.WindowBegin:u} .. {Report.WindowEnd:u}";

        private static IEnumerable<(DateTimeOffset, DateTimeOffset, Int64)> Periods(IEnumerable<DmarcDomainReport> Reports)
            => Reports.Select(report => (report.WindowBegin, report.WindowEnd, report.Rows.Sum(row => row.Count)));

        private String NewStatePath()
        {
            var directory = Directory.CreateTempSubdirectory("hermod-dmarc-periods-").FullName;
            statePaths.Add(directory);
            return Path.Combine(directory, "state.json");
        }

        private readonly List<String> statePaths = [];

        [TearDown]
        public void DeleteStatePaths()
        {
            foreach (var directory in statePaths)
                try { Directory.Delete(directory, recursive: true); } catch { }
            statePaths.Clear();
        }


        [Test(Description = "R-20 - RFC 7489 §7.2: \"For example, starting a per-day report at 00:00\" - by default the period is a day, and the messages of a day that is over are reported for that day, 00:00 to 24:00 UTC")]
        public void The_messages_of_a_day_that_is_over_are_reported_for_that_day()
        {

            var aggregator = new DmarcAggregator(NewStatePath(), new QuietLogger());
            aggregator.Record(Passed(), client, Today.AddHours(-11));
            aggregator.Record(Passed(), client, Today.AddMinutes(-1));

            var reports = aggregator.Drain(Today.AddHours(10), completedOnly: true);

            Assert.Multiple(() => {
                Assert.That(aggregator.Period,  Is.EqualTo(TimeSpan.FromDays(1)));
                Assert.That(Periods(reports),   Is.EqualTo(new[] { (Today.AddDays(-1), Today, 2L) }), String.Join(", ", reports.Select(Span)));
            });

        }


        [Test(Description = "R-20 - RFC 7489 §7.2: \"starting per-hour reports at 00:00, 01:00, 02:00; etc.\" - with an hourly period, the messages of 13:25 are reported for 13:00 to 14:00")]
        public void With_an_hourly_period_the_report_is_for_the_hour()
        {

            var aggregator = new DmarcAggregator(NewStatePath(), new QuietLogger(), TimeSpan.FromHours(1));
            aggregator.Record(Passed(), client, Today.AddHours(13).AddMinutes(25));
            aggregator.Record(Passed(), client, Today.AddHours(14).AddMinutes(5));

            var reports = aggregator.Drain(Today.AddHours(14).AddMinutes(10), completedOnly: true);

            Assert.That(Periods(reports), Is.EqualTo(new[] { (Today.AddHours(13), Today.AddHours(14), 1L) }), String.Join(", ", reports.Select(Span)));

        }


        [TestCase(  20,   1, TestName = "R-20: a reporting period of 20 minutes is an hour")]
        [TestCase( 384,   6, TestName = "R-20: a reporting period of 6.4 hours is 6 hours")]
        [TestCase(1440,  24, TestName = "R-20: a reporting period of a day is 24 hours")]
        [Description("R-20 - RFC 7489 §7.2: \"Report generators SHOULD, wherever possible, adhere to hour boundaries for the reporting period they are using.\" - the period is whole hours, an hour at least")]
        public void The_reporting_period_is_whole_hours(Int32 Minutes, Int32 Hours)
        {

            var aggregator = new DmarcAggregator(NewStatePath(), new QuietLogger(), TimeSpan.FromMinutes(Minutes));

            Assert.That(aggregator.Period, Is.EqualTo(TimeSpan.FromHours(Hours)));

        }


        [Test(Description = "R-20 - RFC 7489 §7.2 (a guard): a report asked for before the period is over ends when it is asked for, and the rest of the period is the next report - no time reported twice, none to come")]
        public void A_report_of_the_period_that_is_not_over_ends_now_and_the_period_goes_on()
        {

            var aggregator = new DmarcAggregator(NewStatePath(), new QuietLogger());
            aggregator.Record(Passed(), client, Today.AddHours(9));
            var first  = aggregator.Drain(Today.AddHours(10), completedOnly: false);

            aggregator.Record(Passed(), client, Today.AddHours(11));
            var early  = aggregator.Drain(Today.AddHours(12), completedOnly: true);
            var second = aggregator.Drain(Today.AddDays(1).AddHours(1), completedOnly: true);

            Assert.Multiple(() => {
                Assert.That(Periods(first),   Is.EqualTo(new[] { (Today,              Today.AddHours(10), 1L) }));
                Assert.That(early,            Is.Empty);
                Assert.That(Periods(second),  Is.EqualTo(new[] { (Today.AddHours(10), Today.AddDays(1),   1L) }));
            });

        }


        [Test(Description = "R-20 - RFC 7489 §7.2: the messages of a domain without an rua are reported to nobody; at the end of their period they are dropped, not carried into the next")]
        public void Messages_without_an_rua_are_dropped_at_the_end_of_their_period()
        {

            var aggregator = new DmarcAggregator(NewStatePath(), new QuietLogger());
            aggregator.Record(Passed(Rua: null), client, Today.AddHours(-3));
            var unreported = aggregator.Drain(Today.AddHours(1), completedOnly: true);

            aggregator.Record(Passed(), client, Today.AddHours(2));
            var reports    = aggregator.Drain(Today.AddDays(1), completedOnly: true);

            Assert.Multiple(() => {
                Assert.That(unreported,        Is.Empty);
                Assert.That(Periods(reports),  Is.EqualTo(new[] { (Today, Today.AddDays(1), 1L) }));
            });

        }


        [Test(Description = "R-20 - a state file kept before the windows were periods - one window per domain, keyed by the domain - goes on: its window is reported for the period it began in")]
        public void A_state_kept_before_the_windows_were_periods_is_reported_for_the_period_it_began_in()
        {

            var state = NewStatePath();
            File.WriteAllText(state, $$"""
                                       {"client.example":{"PolicyDomain":"client.example","Rua":"mailto:dmarc@client.example","P":"reject","Pct":100,
                                        "Adkim":"r","Aspf":"r","Fo":"0","WindowBegin":"{{Today.AddHours(-24):O}}",
                                        "Rows":{"r":{"SourceIp":"192.0.2.25","Disposition":"none","DkimAligned":"pass","SpfAligned":"pass",
                                                     "HeaderFrom":"client.example","DkimAuthResult":"pass","SpfAuthResult":"pass","Count":2} } } }
                                       """);

            var reports = new DmarcAggregator(state, new QuietLogger()).Drain(Today.AddHours(10), completedOnly: false);

            Assert.That(Periods(reports), Is.EqualTo(new[] { (Today.AddDays(-1), Today, 2L) }), String.Join(", ", reports.Select(Span)));

        }

    }

}
