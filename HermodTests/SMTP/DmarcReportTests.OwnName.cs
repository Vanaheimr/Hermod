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
    /// The DMARC reports of a server named in U-labels ("mx.bücher.test"): it is in them by its
    /// A-labels, and they go to a server without SMTPUTF8 as those of any other do (RFC 6531 §3.2).
    /// The finding R-25 of SMTPConformanceTests.
    /// </summary>
    public partial class DmarcReportTests
    {

        /// <summary>
        /// The reporter of a server of this name, its options as the server makes them.
        /// </summary>
        private static (DmarcReportService Service, ReportQueue Queue) ReporterNamed(String Hostname, Reporter DNS, String State, String DisplayName = "DMARC Reports")
        {

            var queue = new ReportQueue();

            return (new DmarcReportService(new DmarcAggregator(State, new QuietLogger()),
                                           queue,
                                           DNS.Verifier,
                                           new DmarcReportingOptions(Hostname, $"{DisplayName} <dmarc-reports@{Hostname}>",
                                                                     $"dmarc-reports@{Hostname}", Hostname,
                                                                     TimeSpan.FromDays(1), EnableForensic: true),
                                           new QuietLogger()),
                    queue);

        }

        private static void InAscii(QueuedMail Report)
            => Assert.That((Report.EnvelopeFrom + "\r\n" + Report.MessageContent).Where(c => c > '\x7F'), Is.Empty, $"MAIL FROM:<{Report.EnvelopeFrom}>\r\n{Report.MessageContent}");


        [TestCase("mx.bücher.test",         "",      "Report Domain: client.example Submitter: mx.xn--bcher-kva.test Report-ID: <",                                    TestName = "The aggregate report of a server named in U-labels has its A-labels")]
        [TestCase("mx.xn--bcher-kva.test",  "",      "Report Domain: client.example Submitter: mx.xn--bcher-kva.test Report-ID: <",                                    TestName = "The aggregate report of a server named in A-labels has them (a guard)")]
        [TestCase("mx.bücher.test",         "!2k",   "DMARC aggregate report not sent: Report Domain: client.example Submitter: mx.xn--bcher-kva.test Report-ID: <",   TestName = "The report of a server named in U-labels that an aggregate report is too large has its A-labels")]
        [Description("R-25 - RFC 5322 §2.2: \"A field body may be composed of printable US-ASCII characters\"; RFC 6531 §3.2: without SMTPUTF8 a client \"MUST NOT transmit an internationalized email address\"")]
        public async Task An_aggregate_report_names_its_server_in_A_labels(String Hostname, String Limit, String Subject)
        {

            var state = Path.Combine(Directory.CreateTempSubdirectory("hermod-dmarc-own-name-").FullName, "state.json");

            try
            {

                using var dns         = new Reporter("v=DMARC1; p=none; rua=mailto:rua@client.example" + Limit);
                var (service, queue)  = ReporterNamed(Hostname, dns, state);

                var evaluation        = await dns.Evaluate(Letter());

                service.RecordInbound(evaluation, client);

                // A row for each of 500 clients: more than 2 kB, which the report on the report is not.
                if (Limit.Length > 0)
                    for (var i = 0; i < 500; i++)
                        service.RecordInbound(evaluation, new System.Net.IPAddress([ 198, 51, (Byte) (i / 250), (Byte) (1 + i % 250) ]));

                await service.GenerateAndSendAggregatesAsync(CancellationToken.None);

                var report  = queue.Enqueued.Single();
                var headers = Headers(report.MessageContent);

                InAscii(report);

                Assert.Multiple(() => {
                    Assert.That(report.EnvelopeFrom,    Is.EqualTo("dmarc-reports@mx.xn--bcher-kva.test"));
                    Assert.That(headers["From"],        Is.EqualTo("DMARC Reports <dmarc-reports@mx.xn--bcher-kva.test>"));
                    Assert.That(headers["Subject"],     Does.StartWith(Subject));
                    Assert.That(headers["Message-ID"],  Does.EndWith("@mx.xn--bcher-kva.test>"));
                    if (Limit.Length == 0)
                        Assert.That(report.MessageContent, Does.Contain("; filename=\"mx.xn--bcher-kva.test!client.example!"));
                });

            }
            finally
            {
                Directory.Delete(Path.GetDirectoryName(state)!, recursive: true);
            }

        }


        [TestCase("mx.bücher.test",         TestName = "The failure report of a server named in U-labels has its A-labels")]
        [TestCase("mx.xn--bcher-kva.test",  TestName = "The failure report of a server named in A-labels has them (a guard)")]
        [Description("R-25 - RFC 5965 §7.1: \"\"7bit\" encoding is sufficient and MUST be used\"")]
        public async Task A_failure_report_names_its_server_in_A_labels(String Hostname)
        {

            using var dns         = new Reporter("v=DMARC1; p=none; ruf=mailto:ruf@client.example");
            var (service, queue)  = ReporterNamed(Hostname, dns, Path.Combine(Path.GetTempPath(), $"never-written-{Guid.NewGuid():N}.json"));
            var message           = Letter();

            // Without Authentication-Results the authserv-id is the reporting domain.
            await service.SendForensicAsync(await dns.Evaluate(message, "sender@elsewhere.example"), client,
                                            message[..(message.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 2)], "sender@elsewhere.example", "");

            var report  = queue.Enqueued.Single();
            var headers = Headers(report.MessageContent);

            InAscii(report);

            Assert.Multiple(() => {
                Assert.That(report.EnvelopeFrom,    Is.EqualTo("dmarc-reports@mx.xn--bcher-kva.test"));
                Assert.That(headers["From"],        Is.EqualTo("DMARC Reports <dmarc-reports@mx.xn--bcher-kva.test>"));
                Assert.That(headers["Message-ID"],  Does.EndWith("@mx.xn--bcher-kva.test>"));
            });

        }


        [TestCase("DMARC Reports <reports@mx.hermod.test>",       "DMARC Reports <reports@mx.hermod.test>")]
        [TestCase("\"Reports, DMARC\" <reports@mx.hermod.test>",  "\"Reports, DMARC\" <reports@mx.hermod.test>")]
        [TestCase("reports@mx.bücher.test",                       "reports@mx.xn--bcher-kva.test")]
        [TestCase("DMARC Reports <reports@mx.bücher.test>",       "DMARC Reports <reports@mx.xn--bcher-kva.test>")]
        [TestCase("Bücher <reports@mx.hermod.test>",              "=?utf-8?Q?B=C3=BCcher?= <reports@mx.hermod.test>")]
        [TestCase("\"Reports, DMARC\" <reports@mx.bücher.test>",  "\"Reports, DMARC\" <reports@mx.xn--bcher-kva.test>")]
        [TestCase("Jörg <jörg@mx.bücher.test>",                   "=?utf-8?Q?J=C3=B6rg?= <jörg@mx.xn--bcher-kva.test>")]
        [Description("The From field of a report: an ASCII one as it is; the domain in A-labels, a display name in encoded words (RFC 2047 §5 (3)); a local-part in UTF-8 cannot be written in another way")]
        public void The_sender_of_a_report(String Configured, String Written)
            => Assert.That(ReportSender.From(Configured), Is.EqualTo(Written).IgnoreCase);

    }

}
