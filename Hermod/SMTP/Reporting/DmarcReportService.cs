/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using org.GraphDefined.Vanaheimr.Illias;
using System.IO.Compression;
using System.Text;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// Generates and sends DMARC aggregate (RUA) and forensic (RUF) reports (RFC 9990, RFC 9991).
    /// Inbound evaluations are fed in via <see cref="RecordInbound"/>; a background loop
    /// (<see cref="RunAsync"/>) drains the reporting periods that are over, builds the RFC 9990
    /// Appendix-A XML, gzips it into a MIME message, verifies external-destination consent
    /// (§7.1), and enqueues it through the normal outbound mail queue (which DKIM-signs it).
    /// </summary>
    public sealed class DmarcReportService(
        DmarcAggregator        aggregator,
        IMailQueue             mailQueue,
        DNSVerifier            dnsVerifier,
        DmarcReportingOptions  options,
        ILogger                logger)
    {

        // The sender of the reports, as every server on their way takes it.
        private readonly DmarcReportingOptions _options = ReportSender.InSevenBit(options);

        // Simple per-domain hourly cap on forensic reports (they are per-message and noisy).
        private readonly Dictionary<String, (long Hour, int Count)> _forensicBudget = new (StringComparer.OrdinalIgnoreCase);
        private const int MaxForensicPerDomainPerHour = 10;

        #region RecordInbound(eval, sourceIp)

        /// <summary>
        /// Record one evaluated inbound message for the aggregate report.
        /// </summary>
        public void RecordInbound(DmarcEvaluation eval, System.Net.IPAddress sourceIp)
        {
            try { aggregator.Record(eval, sourceIp); }
            catch (Exception ex) { logger.Log(LogLevel.Warning, $"DMARC report: record failed: {ex.Message}"); }
        }

        #endregion

        #region Flush()

        /// <summary>
        /// Keep on disk what was recorded since the last time.
        /// </summary>
        internal void Flush()
            => aggregator.Flush();

        #endregion

        #region RunAsync — periodic aggregate generation

        public async Task RunAsync(CancellationToken ct)
        {

            logger.Log(LogLevel.Info, $"DMARC aggregate reporting active (reporting period {aggregator.Period.TotalHours:0} h, from the hour)");

            // Tick more often than the reporting period so counts get persisted regularly and
            // the period's end is honoured without a 24 h sleep.
            var tick     = TimeSpan.FromMinutes(Math.Clamp(_options.Interval.TotalMinutes / 12, 1, 15));

            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(tick, ct);
                    aggregator.Flush();

                    // RFC 7489 §7.2: the reporting periods that are over, on hour boundaries, a tick
                    // after they are; the period that is not goes on.
                    await SendAggregatesAsync(aggregator.Drain(DateTimeOffset.UtcNow, completedOnly: true), ct);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { logger.Log(LogLevel.Warning, $"DMARC report loop error: {ex.Message}"); }
            }

            aggregator.Flush();

        }

        /// <summary>
        /// Drain the aggregator and send one report per reportable domain - of each period that
        /// is over, and of the period that is not, up to now.
        /// </summary>
        public Task GenerateAndSendAggregatesAsync(CancellationToken ct)
            => SendAggregatesAsync(aggregator.Drain(), ct);

        private async Task SendAggregatesAsync(IReadOnlyList<DmarcDomainReport> reports, CancellationToken ct)
        {
            foreach (var report in reports)
            {
                try { await SendAggregateAsync(report, ct); }
                catch (Exception ex) { logger.Log(LogLevel.Warning, $"DMARC report: send failed for {report.PolicyDomain}: {ex.Message}"); }
            }
        }

        #endregion

        #region SendAggregateAsync(report)

        private async Task SendAggregateAsync(DmarcDomainReport report, CancellationToken ct)
        {

            // RFC 7489 §7.2.1.1: the Report-ID of the subject is a msg-id (RFC 5322 §3.6.4),
            // "<" id-left "@" id-right ">"; the report_id of the XML is the same, without its brackets.
            var reportId = $"{report.PolicyDomain}!{report.WindowBegin.ToUnixTimeSeconds()}!{Guid.NewGuid():N}@{_options.ReportingDomain}";
            var xml      = DmarcReportXml.Build(report, _options.OrgName, _options.ReportFromAddress, reportId);

            var b64          = WrapBase64(Convert.ToBase64String(Gzip(xml)));

            // RFC 9990 §3.5: "An attempt MUST be made to deliver an aggregate report to every remaining
            // URI". A size behind a URI, which RFC 7489 had, is obsolete, and to be ignored (RFC 9989 §4.8).
            foreach (var uri in await DestinationsAsync(report.PolicyDomain, report.Rua, Aggregate: true, ct))
            {

                await EnqueueAsync(uri, BuildAggregateMime(report, uri, reportId, b64), ct);

                logger.Log(LogLevel.Info, $"DMARC aggregate report for {report.PolicyDomain} ({report.Rows.Count} rows) queued to {uri}");

            }

        }

        private Task EnqueueAsync(String To, String Message, CancellationToken ct)

            => mailQueue.EnqueueAsync(new QueuedMail {
                                          Id              = UUIDv7.Generate().ToString("N"),
                                          EnvelopeFrom    = _options.ReportFromAddress,
                                          EnvelopeTo      = [To],
                                          MessageContent  = Message,
                                          TargetDomain    = AddressDomain(To)
                                      },
                                      ct);

        private String BuildAggregateMime(DmarcDomainReport report, String toAddress, String reportId, String b64)
        {

            var filename  =$"{_options.ReportingDomain}!{report.PolicyDomain}!{report.WindowBegin.ToUnixTimeSeconds()}!{report.WindowEnd.ToUnixTimeSeconds()}.xml.gz";
            var boundary  = "dmarc-" + UUIDv7.Generate().ToString("N");
            var date      = DateTimeOffset.UtcNow.ToString("ddd, dd MMM yyyy HH:mm:ss +0000",
                                                           System.Globalization.CultureInfo.InvariantCulture);

            var sb = new StringBuilder();
            sb.Append("From: ").Append(_options.ReportFromDisplay).Append("\r\n");
            sb.Append("To: ").Append(toAddress).Append("\r\n");
            // RFC 7489 §7.2.1.1 subject format.
            sb.Append("Subject: Report Domain: ").Append(report.PolicyDomain)
              .Append(" Submitter: ").Append(_options.ReportingDomain)
              .Append(" Report-ID: <").Append(reportId).Append(">\r\n");
            sb.Append("Date: ").Append(date).Append("\r\n");
            sb.Append("Message-ID: <").Append(UUIDv7.Generate().ToString("N")).Append('@').Append(_options.ReportingDomain).Append(">\r\n");
            sb.Append("Auto-Submitted: auto-generated\r\n");
            sb.Append("MIME-Version: 1.0\r\n");
            sb.Append("Content-Type: multipart/mixed; boundary=\"").Append(boundary).Append("\"\r\n");
            sb.Append("\r\n");

            sb.Append("--").Append(boundary).Append("\r\n");
            sb.Append("Content-Type: text/plain; charset=utf-8\r\n\r\n");
            sb.Append("This is a DMARC aggregate report for ").Append(report.PolicyDomain)
              .Append(" covering ").Append(report.WindowBegin.UtcDateTime.ToString("u"))
              .Append(" .. ").Append(report.WindowEnd.UtcDateTime.ToString("u")).Append(".\r\n\r\n");

            sb.Append("--").Append(boundary).Append("\r\n");
            sb.Append("Content-Type: application/gzip; name=\"").Append(filename).Append("\"\r\n");
            sb.Append("Content-Disposition: attachment; filename=\"").Append(filename).Append("\"\r\n");
            sb.Append("Content-Transfer-Encoding: base64\r\n\r\n");
            sb.Append(b64).Append("\r\n");

            sb.Append("--").Append(boundary).Append("--\r\n");

            return sb.ToString();

        }

        #endregion

        #region SendForensicAsync(eval, ...)  — RUF

        /// <summary>
        /// Emit the failure reports the policy's <c>fo</c> asks for one evaluated message - passed
        /// or failed - if forensic reporting is enabled, the policy requests <c>ruf</c>, the
        /// message is no ARF report, the destination consents, and the per-domain hourly budget
        /// is not exhausted.
        /// </summary>
        /// <param name="authenticationResults">The Authentication-Results of the DMARC result;
        /// its authserv-id is that of a DKIM or SPF failure report too.</param>
        public Task SendForensicAsync(DmarcEvaluation      eval,
                                      System.Net.IPAddress sourceIp,
                                      String               reportedHeaders,
                                      String               envelopeFrom,
                                      String               authenticationResults,
                                      CancellationToken    ct = default)

            => SendForensicAsync(eval, sourceIp, Encoding.UTF8.GetBytes(reportedHeaders), envelopeFrom, authenticationResults, ct);

        /// <summary>
        /// As above, the header fields of the message given as the octets that arrived - which
        /// are UTF-8, or are not: the report has a copy of them (RFC 6591 §3.1).
        /// </summary>
        public async Task SendForensicAsync(DmarcEvaluation      eval,
                                            System.Net.IPAddress sourceIp,
                                            Byte[]            reportedHeaders,
                                            String            envelopeFrom,
                                            String            authenticationResults,
                                            CancellationToken ct = default)
        {

            if (!_options.EnableForensic || string.IsNullOrEmpty(eval.Ruf))
                return;

            // RFC 6650 §6: "If the message under evaluation by the Verifier is an ARF [RFC5965]
            // message, a report MUST NOT be automatically generated" - a failure report from
            // another receiver, or an abuse report, answered with a failure report is answered in
            // turn: two receivers that both report send each other reports for ever.
            if (ArfReport.IsArfMessage(Encoding.UTF8.GetString(reportedHeaders)))
            {
                logger.Log(LogLevel.Debug, $"No DMARC failure report for {eval.HeaderFromDomain}: the message is an ARF report (RFC 6650 §6)");
                return;
            }

            // RFC 9991 §2: "Report generators MUST NOT consider "ruf" tags in DMARC Policy Records that
            // have a "psd=y" tag, unless there are specific agreements between the interested parties."
            if (eval.OfPublicSuffix)
            {
                logger.Log(LogLevel.Debug, $"No DMARC failure report for {eval.HeaderFromDomain}: {eval.PolicyDomain} is a public suffix (RFC 9991 §2)");
                return;
            }

            var failures = RequestedFailureReports(eval);
            if (failures.Count == 0)
                return;

            if (!ClaimForensicBudget(eval.PolicyDomain))
            {
                logger.Log(LogLevel.Debug, $"DMARC forensic report for {eval.HeaderFromDomain} suppressed (hourly budget)");
                return;
            }

            var authservId = authenticationResults.Split(';')[0].Trim();
            if (authservId.Length == 0)
                authservId = _options.ReportingDomain;

            foreach (var uri in await DestinationsAsync(eval.PolicyDomain, eval.Ruf!, Aggregate: false, ct))
            {
                foreach (var failure in failures)
                {

                    // RFC 6591 §3.1: the Authentication-Results "MUST reflect only a single
                    // authentication method's result" - the one the report is about.
                    var results = failure switch {
                                      "signature" => $"{authservId}; dkim={DkimResultText(eval)}" +
                                                         (AuthenticationResultsFields.DomainPvalue(Idna.ToAscii(ArfReport.FailedSignature(eval)?.Domain ?? "")) is { } d ? $" header.d={d}" : ""),
                                      "spf"       => $"{authservId}; spf={SpfResultText(eval.SpfResult)} smtp.{(eval.SpfOnHelo ? "helo" : "mailfrom")}={(eval.SpfOnHelo ? eval.SpfDomain : ArfReport.AsciiMailbox(envelopeFrom))}",
                                      _           => authenticationResults
                                  };

                    var message = ArfReport.Build(eval, sourceIp, reportedHeaders, envelopeFrom,
                                                  _options.ReportFromDisplay, uri, _options.ReportingDomain,
                                                  results, failure);

                    await EnqueueAsync(uri, message, ct);

                    logger.Log(LogLevel.Info, $"DMARC forensic report ({failure}) for {eval.HeaderFromDomain} queued to {uri}");

                }
            }

        }

        /// <summary>
        /// The failure reports fo= asks for (RFC 7489 §6.3), a colon-separated list, "0" by
        /// default - each an Auth-Failure type (RFC 7489 §7.3.1, RFC 6591 §3.3):
        /// "0: Generate a DMARC failure report if all underlying authentication mechanisms fail
        /// to produce an aligned "pass" result"; "1: ... if any underlying authentication
        /// mechanism produced something other than an aligned "pass" result"; "d: Generate a DKIM
        /// failure report if the message had a signature that failed evaluation, regardless of
        /// its alignment"; "s: Generate an SPF failure report if the message failed SPF
        /// evaluation, regardless of its alignment".
        /// </summary>
        public static IReadOnlyList<String> RequestedFailureReports(DmarcEvaluation eval)
        {

            // RFC 7489 §6.3: fo= is "0" by default, and "Syntax errors in the remainder of the record
            // SHOULD be discarded in favor of default values (if any)" - a fo= outside dmarc-fo
            // (§6.4), "ds" or "2", asks for what "0" asks for.
            var fo = !String.IsNullOrWhiteSpace(eval.FailureOptions) && DNSVerifier.IsFailureOptions(eval.FailureOptions.Trim())
                         ? eval.FailureOptions.Split(':', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).
                                               Select(option => option.ToLowerInvariant()).
                                               ToHashSet()
                         : [ "0" ];

            var reports = new List<String>();

            if ((fo.Contains("0") && !eval.SpfAligned && !eval.DkimAligned) ||
                (fo.Contains("1") && (!eval.SpfAligned || !eval.DkimAligned)))
                reports.Add("dmarc");

            if (fo.Contains("d") && (ArfReport.FailedSignature(eval) is not null ||
                                     (eval.DkimSignatures is null && eval.DkimResult is DkimResult.Fail or DkimResult.PermError)))
                reports.Add("signature");

            if (fo.Contains("s") && eval.SpfResult is SPFResult.Fail or SPFResult.SoftFail or SPFResult.PermError)
                reports.Add("spf");

            return reports;

        }

        private static String DkimResultText(DmarcEvaluation eval)
            => (ArfReport.FailedSignature(eval)?.Result ?? eval.DkimResult) == DkimResult.PermError ? "permerror" : "fail";

        private static String SpfResultText(SPFResult result) => result switch {
            SPFResult.Fail      => "fail",
            SPFResult.SoftFail  => "softfail",
            SPFResult.PermError => "permerror",
            SPFResult.TempError => "temperror",
            SPFResult.Neutral   => "neutral",
            SPFResult.Pass      => "pass",
            _                   => "none"
        };

        private bool ClaimForensicBudget(string domain)
        {
            var hour = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 3600;
            lock (_forensicBudget)
            {
                var cur = _forensicBudget.GetValueOrDefault(domain);
                if (cur.Hour != hour) cur = (hour, 0);
                if (cur.Count >= MaxForensicPerDomainPerHour) return false;
                _forensicBudget[domain] = (hour, cur.Count + 1);
                return true;
            }
        }

        #endregion

        #region (private) helpers

        /// <summary>
        /// The mailto addresses of a rua or ruf value, in the order given: a comma-separated list of
        /// URIs (RFC 9989 §4.7). Only mailto (RFC 6068) is supported here, "URIs involving schemes not
        /// supported by Mail Receivers MUST be ignored".
        /// </summary>
        public static IEnumerable<String> ParseReportUris(String value)
        {
            foreach (var raw in value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {

                // RFC 9989 §4.8: obs-dmarc-uri = dmarc-uri "!" 1*DIGIT [ "k" / "m" / "g" / "t" ] -
                // "Obsolete syntax, reporters should ignore the obs-dmarc-report-size if it is found in a
                // DMARC Policy Record." An exclamation point of the address itself is encoded.
                var uri = ObsoleteSize.Replace(raw, "");

                // RFC 6068: its addresses are percent-encoded, a comma or an exclamation point of its
                // own too. A URI with a line break in it is none (RFC 3986 §2), and names no recipient -
                // nor a header field of the report its address goes into.
                foreach (var address in MailtoUri.Addresses(uri))
                    yield return address;

            }
        }

        private static readonly System.Text.RegularExpressions.Regex ObsoleteSize = new (@"![0-9]+[kmgtKMGT]?$");

        /// <summary>
        /// The destinations of a report for a policy domain - of its rua or its ruf - in the
        /// order given. RFC 9990 §4, and RFC 9991 §5 for ruf: a destination
        /// outside the policy domain's organizational domain only with its consent; and where
        /// its own record has a rua or ruf, that replaces the policy domain's: "However, to
        /// prevent loops or indirect abuse, the overriding URI MUST use the same destination
        /// host", and "if the confirming record includes a URI whose host is again different
        /// than the domain publishing that override, the Mail Receiver generating the report
        /// MUST NOT generate a report to either the original or the override URI".
        /// </summary>
        private async Task<IReadOnlyList<String>> DestinationsAsync(String             PolicyDomain,
                                                                    String             Uris,
                                                                    Boolean            Aggregate,
                                                                    CancellationToken  ct)
        {

            var destinations = new List<String>();

            foreach (var destination in ParseReportUris(Uris))
            {

                var host = AddressDomain(destination);
                if (host.Length == 0)
                    continue;

                var (authorized, rua, ruf) = await dnsVerifier.CheckExternalReportingAsync(PolicyDomain, host, ct);

                if (!authorized)
                {
                    logger.Log(LogLevel.Info, $"DMARC report for {PolicyDomain} to {destination} not authorized (no _report._dmarc consent) — skipped");
                    continue;
                }

                var replacement = Aggregate ? rua : ruf;

                if (replacement is null)
                    destinations.Add(destination);

                else
                {

                    var overrides = ParseReportUris(replacement).ToList();

                    if (overrides.Any(@override => !AddressDomain(@override).Equals(host, StringComparison.OrdinalIgnoreCase)))
                    {
                        logger.Log(LogLevel.Info, $"DMARC report for {PolicyDomain}: {host} replaces {destination} with a destination on another host — none used");
                        continue;
                    }

                    destinations.AddRange(overrides);

                }

            }

            // RFC 5321 §2.4: "The local-part of a mailbox MUST BE treated as case sensitive" - two
            // that differ in case are two mailboxes, and each gets the report (RFC 9990 §3.5).
            return [.. destinations.DistinctBy(Idna.MailboxKey)];

        }

        public static String AddressDomain(String address)
        {
            var at = address.LastIndexOf('@');
            return at >= 0 && at < address.Length - 1 ? address[(at + 1)..].Trim().TrimEnd('.').ToLowerInvariant() : "";
        }

        private static byte[] Gzip(String text)
        {
            using var ms = new MemoryStream();
            using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
            {
                var bytes = Encoding.UTF8.GetBytes(text);
                gz.Write(bytes, 0, bytes.Length);
            }
            return ms.ToArray();
        }

        // Wrap base64 to 76-character CRLF lines (RFC 2045).
        private static String WrapBase64(String b64)
        {
            var sb = new StringBuilder(b64.Length + b64.Length / 76 * 2);
            for (var i = 0; i < b64.Length; i += 76)
                sb.Append(b64, i, Math.Min(76, b64.Length - i)).Append("\r\n");
            return sb.ToString().TrimEnd('\r', '\n');
        }

        #endregion

    }

}
