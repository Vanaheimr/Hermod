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

using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// Accumulates per-message DMARC evaluation results into aggregate counts, grouped by the
    /// policy (From/organizational) domain and, within a domain, by source IP + authentication
    /// results (RFC 9990 §3.1). A window is one reporting period of one domain, on hour
    /// boundaries - RFC 7489 §7.2: "Report generators SHOULD, wherever possible, adhere to hour
    /// boundaries for the reporting period they are using." The windows are persisted to a JSON
    /// file so counts survive a restart. <see cref="Drain()"/> atomically snapshots the reportable
    /// windows: a period that is over is reported whole, the period that is not over up to now,
    /// and goes on from there.
    /// </summary>
    public sealed class DmarcAggregator
    {

        #region (internal, mutable, serialized) state

        private sealed class DomainWindow
        {
            public String                       PolicyDomain { get; set; } = "";
            public String?                      Rua          { get; set; }
            public String                       P            { get; set; } = "none";
            public String?                      Sp           { get; set; }
            public String?                      Np           { get; set; }
            public Boolean                      Testing      { get; set; }
            public Int32                        Pct          { get; set; } = 100;
            public String                       Adkim        { get; set; } = "r";
            public String                       Aspf         { get; set; } = "r";
            public String                       Fo           { get; set; } = "0";
            public DateTimeOffset               WindowBegin  { get; set; } = DateTimeOffset.UtcNow;
            public Dictionary<String, RowState> Rows         { get; set; } = [];
        }

        private sealed class RowState
        {
            public String   SourceIp       { get; set; } = "";
            public String   Disposition    { get; set; } = "none";
            public String   DkimAligned    { get; set; } = "fail";
            public String   SpfAligned     { get; set; } = "fail";
            public String   HeaderFrom     { get; set; } = "";
            public String?  DkimAuthDomain { get; set; }
            public String   DkimAuthResult { get; set; } = "none";
            public String?  SpfAuthDomain  { get; set; }
            public String   SpfAuthResult  { get; set; } = "none";
            public String   EnvelopeFrom   { get; set; } = "";
            public String   SpfAuthScope   { get; set; } = "mfrom";
            public List<DkimAuthState>?  Dkim  { get; set; }   // every signature evaluated; null in a state kept before they were
            public String?  Reason         { get; set; }       // policy_evaluated/reason/type, if any
            public Int64    Count          { get; set; }
        }

        private sealed class DkimAuthState
        {
            public String   Domain         { get; set; } = "";
            public String?  Selector       { get; set; }
            public String   Result         { get; set; } = "none";
        }

        #endregion

        // key = policy domain + the start of the window's period
        private readonly Dictionary<String, DomainWindow> _windows = new (StringComparer.OrdinalIgnoreCase);
        private readonly Object   _lock = new ();
        private readonly String   _statePath;
        private readonly ILogger  _logger;
        private Boolean           _dirty;

        private static readonly JsonSerializerOptions JsonOptions = new ()
        {
            WriteIndented = false,
            Converters    = { new JsonStringEnumConverter() }
        };

        /// <summary>
        /// The reporting period: whole hours, an hour at least, its periods counted from
        /// 1970-01-01T00:00:00Z - a day by default, from 00:00 UTC.
        /// </summary>
        public TimeSpan Period { get; }

        /// <param name="statePath">The file the windows are kept in.</param>
        /// <param name="logger">A logger.</param>
        /// <param name="reportingPeriod">The reporting period, rounded to whole hours; a day by default.
        /// RFC 7489 §7.2: "For example, starting a per-day report at 00:00; starting per-hour reports
        /// at 00:00, 01:00, 02:00; etc."</param>
        public DmarcAggregator(String statePath, ILogger logger, TimeSpan? reportingPeriod = null)
        {
            _statePath = statePath;
            _logger    = logger;
            Period     = TimeSpan.FromHours(Math.Max(1, Math.Round((reportingPeriod ?? TimeSpan.FromDays(1)).TotalHours)));
            Load();
        }

        #region Record(evaluation, sourceIp)

        /// <summary>
        /// Add one evaluated message to the window of the current period for its policy domain.
        /// </summary>
        public void Record(DmarcEvaluation eval, System.Net.IPAddress sourceIp)
            => Record(eval, sourceIp, DateTimeOffset.UtcNow);

        /// <summary>
        /// Add one evaluated message, of the given time, to the window of its period.
        /// </summary>
        internal void Record(DmarcEvaluation eval, System.Net.IPAddress sourceIp, DateTimeOffset now)
        {

            lock (_lock)
            {

                var period = PeriodStart(now);
                var windowKey = WindowKey(eval.PolicyDomain, period);

                if (!_windows.TryGetValue(windowKey, out var window))
                {
                    window = new DomainWindow
                    {
                        PolicyDomain = eval.PolicyDomain,
                        WindowBegin  = period
                    };
                    _windows[windowKey] = window;
                }

                // Keep the published-policy fields fresh from the latest observation.
                window.Rua   = eval.Rua;
                window.P     = eval.RequestedPolicy;
                window.Sp    = eval.SubdomainPolicy;
                window.Np    = eval.NonExistentPolicy;
                window.Testing = eval.TestMode;
                window.Pct   = eval.Percent;
                window.Adkim = eval.StrictDkim ? "s" : "r";
                window.Aspf  = eval.StrictSpf  ? "s" : "r";
                window.Fo    = String.IsNullOrWhiteSpace(eval.FailureOptions) ? "0" : eval.FailureOptions.Trim();

                var row = new RowState
                {
                    // RFC 9990 §3.1.1.8: "IPv4address or IPv6address as defined in Section 3.2.2 of
                    // [RFC3986]", which has no zone in it.
                    SourceIp       = Server.SMTPSession.Plain(sourceIp).ToString(),
                    Disposition    = Disp(eval),
                    DkimAligned    = eval.DkimAligned ? "pass" : "fail",
                    SpfAligned     = eval.SpfAligned  ? "pass" : "fail",
                    HeaderFrom     = eval.HeaderFromDomain,
                    DkimAuthDomain = eval.DkimDomain,
                    DkimAuthResult = DkimStr(eval.DkimResult),
                    SpfAuthDomain  = eval.SpfDomain,
                    SpfAuthResult  = SpfStr(eval.SpfResult),
                    // RFC 9990 §3.1.1.10: <envelope_from> is the RFC5321.MailFrom domain, empty for a
                    // null reverse-path - whose SPF identity is made of the HELO name, and still the
                    // "MAIL FROM" one (RFC 7208 §2.4): §3.1.1.13 has no other <scope> than "mfrom".
                    EnvelopeFrom   = eval.EnvelopeFromDomain ?? (eval.SpfOnHelo ? "" : eval.SpfDomain ?? ""),
                    SpfAuthScope   = "mfrom",
                    // RFC 7489 §7.2: the report SHOULD include "The identifier evaluated by DKIM and
                    // the DKIM result, if any" - Appendix C: "There may be no DKIM signatures, or
                    // multiple DKIM signatures". Every signature evaluated, with its d=, its s= and
                    // its result, the failing ones as well; the passing one alone, if no more is known.
                    Dkim           = eval.DkimSignatures is { } signatures
                                         ? [ .. signatures.Select(signature => new DkimAuthState {
                                                                                   Domain   = signature.Domain,
                                                                                   Selector = signature.Selector,
                                                                                   Result   = DkimStr(signature.Result)
                                                                               }) ]
                                         : String.IsNullOrEmpty(eval.DkimDomain)
                                               ? []
                                               : [ new DkimAuthState { Domain = eval.DkimDomain, Result = DkimStr(eval.DkimResult) } ],
                    // RFC 9990 §3.1.1.9: "If alignment fails and the policy applied does not match the
                    // DMARC Policy Domain's configured policy, the "reason" element MUST be included" -
                    // §3.1.6: "local_policy", the Mail Receiver's own exempted the message, or
                    // "policy_test_mode", the t= tag of the record did.
                    Reason         = eval.ExemptedByLocalPolicy ? "local_policy"
                                   : eval.ExemptedByTestMode    ? "policy_test_mode"
                                                                : null,
                    Count          = 1
                };

                // Messages alike in all a record reports are one record; another envelope sender,
                // another SPF scope, other DKIM signatures or another reason is another one.
                var key = string.Join('|', row.SourceIp, row.Disposition, row.DkimAligned, row.SpfAligned,
                                            row.HeaderFrom, row.DkimAuthDomain, row.DkimAuthResult,
                                            row.SpfAuthDomain, row.SpfAuthResult,
                                            row.EnvelopeFrom, row.SpfAuthScope,
                                            string.Join(',', (row.Dkim ?? []).Select(dkim => $"{dkim.Domain}/{dkim.Selector}/{dkim.Result}")),
                                            row.Reason);

                if (window.Rows.TryGetValue(key, out var existing))
                    existing.Count++;
                else
                    window.Rows[key] = row;

                _dirty = true;

            }

        }

        #endregion

        #region Drain()

        /// <summary>
        /// Snapshot every window that has an <c>rua</c> destination and at least one row: a
        /// period that is over whole, and dropped; the period that is not over up to now, and
        /// reset to go on from now. The rows of a domain without an rua are left accumulating
        /// to the end of their period, then dropped. The returned reports carry the window's
        /// begin/end times.
        /// </summary>
        public IReadOnlyList<DmarcDomainReport> Drain()
            => Drain(DateTimeOffset.UtcNow, completedOnly: false);

        /// <summary>
        /// Snapshot the windows of the periods that are over by the given time - or every
        /// window - as <see cref="Drain()"/> does.
        /// </summary>
        /// <param name="now">The time of the snapshot.</param>
        /// <param name="completedOnly">Only the periods that are over; the period that is not goes on.</param>
        internal IReadOnlyList<DmarcDomainReport> Drain(DateTimeOffset now, Boolean completedOnly)
        {

            var reports = new List<DmarcDomainReport>();

            lock (_lock)
            {

                foreach (var (key, window) in _windows.OrderBy(window => window.Value.WindowBegin).ToList())
                {

                    // RFC 7489 §7.2: "Report generators SHOULD, wherever possible, adhere to hour
                    // boundaries for the reporting period they are using."
                    var end        = PeriodStart(window.WindowBegin) + Period;
                    var completed  = end <= now;

                    if (!completed && completedOnly)
                        continue;

                    var reportable = !string.IsNullOrEmpty(window.Rua) && window.Rows.Count > 0;

                    if (reportable)
                        reports.Add(new DmarcDomainReport(
                            PolicyDomain:    window.PolicyDomain,
                            Rua:             window.Rua!,
                            RequestedPolicy: window.P,
                            SubdomainPolicy: window.Sp,
                            Percent:         window.Pct,
                            Adkim:           window.Adkim,
                            Aspf:            window.Aspf,
                            WindowBegin:     window.WindowBegin,
                            WindowEnd:       completed ? end : now,
                            Rows:            window.Rows.Values.Select(r => new DmarcReportRow(
                                                 r.SourceIp, r.Count, r.Disposition, r.DkimAligned, r.SpfAligned,
                                                 r.HeaderFrom, r.DkimAuthDomain, r.DkimAuthResult,
                                                 r.SpfAuthDomain, r.SpfAuthResult,
                                                 r.EnvelopeFrom, r.SpfAuthScope,
                                                 r.Dkim?.Select(dkim => new DmarcDkimAuthResult(dkim.Domain, dkim.Selector, dkim.Result)).ToList(),
                                                 r.Reason)).ToList(),
                            FailureOptions:  window.Fo,
                            NonExistentPolicy: window.Np,
                            TestMode:        window.Testing
                        ));

                    if (completed)
                    {
                        _windows.Remove(key);
                        _dirty = true;
                    }

                    // The period goes on: what comes after this report, in a window of its own.
                    else if (reportable)
                    {
                        window.Rows.Clear();
                        window.WindowBegin = now;
                        _dirty = true;
                    }

                }

                Save_NoLock();

            }

            return reports;

        }

        #endregion

        #region Persistence

        public void Flush()
        {
            lock (_lock)
                Save_NoLock();
        }

        private void Save_NoLock()
        {
            if (!_dirty)
                return;
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(_statePath)!);
                var tmp = _statePath + ".tmp";
                File.WriteAllText(tmp, JsonSerializer.Serialize(_windows, JsonOptions));
                File.Move(tmp, _statePath, overwrite: true);   // atomic-ish replace
                _dirty = false;
            }
            catch (Exception ex)
            {
                _logger.Log(LogLevel.Warning, $"DMARC aggregator: failed to persist state: {ex.Message}");
            }
        }

        private void Load()
        {
            try
            {
                if (!File.Exists(_statePath))
                    return;
                var loaded = JsonSerializer.Deserialize<Dictionary<String, DomainWindow>>(
                                 File.ReadAllText(_statePath), JsonOptions);
                if (loaded is null)
                    return;
                // A state kept before the windows were periods has one window per domain, keyed
                // by the domain alone: it goes to the period it began in.
                foreach (var window in loaded.Values)
                    _windows[WindowKey(window.PolicyDomain, PeriodStart(window.WindowBegin))] = window;
                _logger.Log(LogLevel.Info, $"DMARC aggregator: restored {_windows.Count} domain window(s)");
            }
            catch (Exception ex)
            {
                _logger.Log(LogLevel.Warning, $"DMARC aggregator: failed to load state: {ex.Message}");
            }
        }

        #endregion

        #region (private) periods

        /// <summary>
        /// The start of the period of the given time, the periods counted from 1970-01-01T00:00:00Z.
        /// </summary>
        private DateTimeOffset PeriodStart(DateTimeOffset time)
        {
            var sinceEpoch = time.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks;
            return DateTimeOffset.UnixEpoch.AddTicks(sinceEpoch - (sinceEpoch % Period.Ticks + Period.Ticks) % Period.Ticks);
        }

        private static String WindowKey(String policyDomain, DateTimeOffset periodStart)
            => $"{policyDomain} {periodStart.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)}";

        #endregion

        #region (private) result-to-string helpers

        // RFC 9990 Appendix A, ActionDispositionType: "none": "No action taken"; "pass": "No action,
        // passing DMARC w/enforcing policy".
        private static String Disp(DmarcEvaluation eval) => eval.Disposition switch {
            DmarcDisposition.Reject     => "reject",
            DmarcDisposition.Quarantine => "quarantine",
            _                           => eval.Result == DmarcResult.Pass && eval.PolicyRequestedForMessage is "quarantine" or "reject"
                                               ? "pass"
                                               : "none"
        };

        private static String SpfStr(SPFResult r) => r switch {
            SPFResult.Pass      => "pass",
            SPFResult.Fail      => "fail",
            SPFResult.SoftFail  => "softfail",
            SPFResult.Neutral   => "neutral",
            SPFResult.TempError => "temperror",
            SPFResult.PermError => "permerror",
            _                   => "none"
        };

        private static String DkimStr(DkimResult r) => r switch {
            DkimResult.Pass      => "pass",
            DkimResult.Fail      => "fail",
            DkimResult.TempError => "temperror",
            DkimResult.PermError => "permerror",
            _                    => "none"
        };

        #endregion

    }

}
