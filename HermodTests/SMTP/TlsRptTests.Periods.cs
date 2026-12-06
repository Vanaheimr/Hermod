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

using System;
using System.IO;
using System.Linq;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The time frame of a TLS report (RFC 8460 §4.1): "The report SHOULD cover a full day, from
    /// 00:00-24:00 UTC." The sessions are recorded, and the reports drained, at the times the
    /// tests give. The finding T-12 of SMTPConformanceTests.
    /// </summary>
    public partial class TlsRptTests
    {

        private static readonly DateTimeOffset Today = new (2026, 12, 6, 0, 0, 0, TimeSpan.Zero);

        private static String Span(TlsRptDomainReport Report)
            => $"{Report.WindowBegin:u} .. {Report.WindowEnd:u}";


        [Test(Description = "T-12 - RFC 8460 §4.1: \"The report SHOULD cover a full day, from 00:00-24:00 UTC.\" - the sessions of a day that is over are reported for that day, 00:00 to 24:00 UTC")]
        public void The_sessions_of_a_day_that_is_over_are_reported_for_that_full_UTC_day()
        {

            var aggregator = new TlsRptAggregator(StatePath, new QuietLogger());
            aggregator.Record(Session(true),  Today.AddHours(-11));
            aggregator.Record(Session(false), Today.AddHours(-1));

            var report = aggregator.Drain(Today.AddHours(10), CompletedOnly: true).Single();

            Assert.Multiple(() => {
                Assert.That(report.WindowBegin,                                             Is.EqualTo(Today.AddDays(-1)),  Span(report));
                Assert.That(report.WindowEnd,                                               Is.EqualTo(Today),              Span(report));
                Assert.That(report.Policies.Single().SuccessCount,                          Is.EqualTo(1));
                Assert.That(report.Policies.Single().Failures.Single().FailedSessionCount,  Is.EqualTo(1));
            });

        }


        [Test(Description = "T-12 - RFC 8460 §4.1: the scheduled run reports the days that are over; the day that is not goes on until it is")]
        public void The_scheduled_run_reports_no_day_that_is_not_over()
        {

            var aggregator = new TlsRptAggregator(StatePath, new QuietLogger());
            aggregator.Record(Session(true), Today.AddHours(9));

            var early  = aggregator.Drain(Today.AddHours(10),              CompletedOnly: true);
            var report = aggregator.Drain(Today.AddDays(1).AddMinutes(30), CompletedOnly: true).Single();

            Assert.Multiple(() => {
                Assert.That(early,                                  Is.Empty);
                Assert.That(report.WindowBegin,                     Is.EqualTo(Today),             Span(report));
                Assert.That(report.WindowEnd,                       Is.EqualTo(Today.AddDays(1)),  Span(report));
                Assert.That(report.Policies.Single().SuccessCount,  Is.EqualTo(1));
            });

        }


        [Test(Description = "T-12 - RFC 8460 §4.1: sessions on either side of 00:00 UTC are the reports of two days")]
        public void Sessions_of_two_days_are_two_reports()
        {

            var aggregator = new TlsRptAggregator(StatePath, new QuietLogger());
            aggregator.Record(Session(true), Today.AddMinutes(-1));
            aggregator.Record(Session(true), Today.AddMinutes(1));

            var reports = aggregator.Drain(Today.AddHours(10), CompletedOnly: false);

            Assert.That(reports.Select(report => (report.WindowBegin, report.WindowEnd, report.Policies.Single().SuccessCount)),
                        Is.EqualTo(new[] { (Today.AddDays(-1), Today,               1L),
                                           (Today,             Today.AddHours(10),  1L) }));

        }


        [Test(Description = "T-12 - RFC 8460 §4.4 (a guard): a report asked for before the day is over ends when it is asked for, and the rest of the day is the next report - no time reported twice, none to come")]
        public void A_report_of_the_day_that_is_not_over_ends_now_and_the_day_goes_on()
        {

            var aggregator = new TlsRptAggregator(StatePath, new QuietLogger());
            aggregator.Record(Session(true), Today.AddHours(9));
            var first  = aggregator.Drain(Today.AddHours(10), CompletedOnly: false).Single();

            aggregator.Record(Session(true), Today.AddHours(11));
            var second = aggregator.Drain(Today.AddDays(1).AddHours(1), CompletedOnly: true).Single();

            Assert.Multiple(() => {
                Assert.That((first.WindowBegin,  first.WindowEnd),   Is.EqualTo((Today,              Today.AddHours(10))),  Span(first));
                Assert.That((second.WindowBegin, second.WindowEnd),  Is.EqualTo((Today.AddHours(10), Today.AddDays(1))),    Span(second));
                Assert.That(second.Policies.Single().SuccessCount,   Is.EqualTo(1));
            });

        }


        [Test(Description = "T-12 - the days are kept in the state file: the sessions of yesterday outlive a restart, and are reported for yesterday")]
        public void The_days_outlive_a_restart()
        {

            var before = new TlsRptAggregator(StatePath, new QuietLogger());
            before.Record(Session(true), Today.AddHours(-3));
            before.Record(Session(true), Today.AddHours(3));
            before.Flush();

            var reports = new TlsRptAggregator(StatePath, new QuietLogger()).Drain(Today.AddHours(10), CompletedOnly: true);

            Assert.That(reports.Select(report => (report.WindowBegin, report.WindowEnd, report.Policies.Single().SuccessCount)),
                        Is.EqualTo(new[] { (Today.AddDays(-1), Today, 1L) }));

        }


        [Test(Description = "T-12 - a state file kept before the windows were days - one window per domain, keyed by the domain - goes on: its window is reported for the day it began on")]
        public void A_state_kept_before_the_windows_were_days_is_reported_for_the_day_it_began_on()
        {

            File.WriteAllText(StatePath, $$"""
                                           {"policy.test":{"PolicyDomain":"policy.test","WindowBegin":"{{Today.AddDays(-1):O}}",
                                            "Policies":{"sts":{"PolicyType":"sts","PolicyString":[],"MxHosts":["mx.policy.test"],"Success":2,"Failures":{} } } } }
                                           """);

            var report = new TlsRptAggregator(StatePath, new QuietLogger()).Drain(Today.AddHours(10), CompletedOnly: false).Single();

            Assert.Multiple(() => {
                Assert.That((report.WindowBegin, report.WindowEnd),  Is.EqualTo((Today.AddDays(-1), Today)),  Span(report));
                Assert.That(report.Policies.Single().SuccessCount,   Is.EqualTo(2));
            });

        }

    }

}
