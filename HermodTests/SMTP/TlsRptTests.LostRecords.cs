/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr Hermod <https://www.github.com/Vanaheimr/Hermod>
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

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// A report whose destination cannot be looked up when it is due waits for it (RFC 8460 §3, §5.5).
    /// The finding T-26 of SMTPConformanceTests.
    /// </summary>
    public partial class TlsRptTests
    {

        /// <summary>
        /// A DNS that fails until it is told to answer.
        /// </summary>
        private sealed class FailingDNS(IDNSClient Answers, String Failure) : IDNSClient
        {

            private static readonly DNSServerConfig origin = new (IPv4Address.Localhost, IPPort.Parse(53));

            public Boolean Fails { get; set; } = true;

            public Int32 Queries { get; private set; }

            private Task<DNSInfo> Answer(Func<Task<DNSInfo>> Query)
            {

                Queries++;

                if (!Fails)
                    return Query();

                if (Failure == "throws")
                    throw new TimeoutException("No DNS server answers.");

                return Task.FromResult(new DNSInfo(origin, 0, true, false, true, false, DNSResponseCodes.ServerFailure,
                                                   [], [], [], true, false, TimeSpan.FromSeconds(1), TimeSpan.Zero));

            }

            public Task<DNSInfo> Query(DomainName DomainName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                       Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
                => Answer(() => Answers.Query(DomainName, ResourceRecordTypes, Timeout, RecursionDesired, ForceUpdate, CancellationToken));

            public Task<DNSInfo> Query(DNSServiceName DNSServiceName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                       Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
                => Answer(() => Answers.Query(DNSServiceName, ResourceRecordTypes, Timeout, RecursionDesired, ForceUpdate, CancellationToken));

            public override String ToString()
                => nameof(FailingDNS);

            public void Dispose() { }

            public ValueTask DisposeAsync()
                => ValueTask.CompletedTask;

        }


        [TestCase("SERVFAIL")]
        [TestCase("throws")]
        [Description("T-26 - RFC 8460 §3: \"If the number of resulting records is not one, senders MUST assume the recipient domain does not implement TLSRPT\" - of a lookup that failed there is no number of records, and its answer is not kept: the report is sent when the record can be read")]
        public async Task A_record_that_could_not_be_looked_up_loses_no_report(String Failure)
        {

            var dns      = new FailingDNS(new TxtDNS(("_smtp._tls.policy.test", "v=TLSRPTv1; rua=mailto:tlsrpt@policy.test")), Failure);
            var queue    = new CapturingQueue();
            var service  = new TlsRptReportService(new TlsRptAggregator(StatePath, new QuietLogger()),
                                                   new TlsRptResolver(dns, new QuietLogger()),
                                                   queue,
                                                   new TlsRptReportingOptions("Hermod tests", "TLS Reports <tls-reports@relay.hermod.test>",
                                                                              "tls-reports@relay.hermod.test", "relay.hermod.test",
                                                                              "mailto:postmaster@relay.hermod.test", TimeSpan.FromDays(1)),
                                                   new QuietLogger());

            service.Record(Session(true));
            service.Record(Session(false, "certificate-expired", StsPolicy));
            await service.GenerateAndSendAsync(CancellationToken.None);

            Assert.That(dns.Queries,      Is.EqualTo(1));
            Assert.That(queue.Enqueued,   Is.Empty, "nowhere to send it yet");

            dns.Fails = false;
            service.Record(Session(false, "certificate-expired", StsPolicy));
            await service.GenerateAndSendAsync(CancellationToken.None);

            var report = Json(queue.Enqueued.Single());

            Assert.That(report.GetProperty("policies").EnumerateArray().Sum(policy => policy.GetProperty("summary").GetProperty("total-successful-session-count").GetInt32()), Is.EqualTo(1));
            Assert.That(report.GetProperty("policies").EnumerateArray().Sum(policy => policy.GetProperty("summary").GetProperty("total-failure-session-count").   GetInt32()), Is.EqualTo(2));

            await service.GenerateAndSendAsync(CancellationToken.None);
            Assert.That(queue.Enqueued, Has.Count.EqualTo(1), "what was reported is not reported again");

        }


        [Test(Description = "T-26 - RFC 8460 §5.5: \"a sender SHOULD attempt redelivery for up to 24 hours after the initial attempt\" - a report put back is the report it was, with what came since, also after a new start")]
        public void A_report_put_back_is_drained_again()
        {

            var aggregator = new TlsRptAggregator(StatePath, new QuietLogger());
            aggregator.Record(Session(true),                                     Today.AddHours(-11));
            aggregator.Record(Session(false, "certificate-expired", StsPolicy),  Today.AddHours(-10));

            var first = aggregator.Drain(Today.AddHours(1), CompletedOnly: true).Single();
            Assert.That(aggregator.Drain(Today.AddHours(1), CompletedOnly: true), Is.Empty);

            aggregator.PutBack(first);

            var again = new TlsRptAggregator(StatePath, new QuietLogger()).Drain(Today.AddHours(2), CompletedOnly: true).Single();

            String Said(TlsRptDomainReport Report)
                => $"{Report.PolicyDomain} {Span(Report)}: " +
                   String.Join("; ", Report.Policies.OrderBy(policy => policy.PolicyString?.Count ?? 0).
                                                     Select (policy => $"{policy.PolicyType} [{String.Join(',', policy.PolicyString ?? [])}] [{String.Join(',', policy.MxHosts)}] {policy.SuccessCount} " +
                                                                       String.Join(", ", policy.Failures.Select(failure => $"{failure.ResultType} {failure.SendingMtaIp} {failure.ReceivingMxHostname} {failure.ReceivingIp} {failure.FailedSessionCount}"))));

            Assert.That(Said(again), Is.EqualTo(Said(first)));

        }

    }

}
