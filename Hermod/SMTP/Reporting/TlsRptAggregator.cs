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

using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Globalization;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// Accumulates outbound TLS session outcomes into aggregate counts, grouped by recipient
    /// (policy) domain and, within a domain, by the policy applied - its type and policy-string -
    /// and failure signature (RFC 8460 §4).
    /// A window is one UTC day of one domain - RFC 8460 §4.1: "The report SHOULD cover a full day,
    /// from 00:00-24:00 UTC." The windows are persisted to a JSON file so counts survive a restart.
    /// <see cref="Drain()"/> snapshots every window with recorded sessions; a day that is over is
    /// reported whole, the day that is not over up to now, and goes on from there.
    /// </summary>
    public sealed class TlsRptAggregator
    {

        #region (internal, mutable, serialized) state

        private sealed class DomainWindow
        {
            public String                            PolicyDomain { get; set; } = "";
            public DateTimeOffset                    WindowBegin  { get; set; } = DateTimeOffset.UtcNow;
            public Dictionary<String, PolicyBucket>  Policies     { get; set; } = [];   // key = policy type [+ policy-string]
        }

        private sealed class PolicyBucket
        {
            public String                            PolicyType   { get; set; } = "no-policy-found";
            public List<String>                      PolicyString { get; set; } = [];   // missing in older state files
            public HashSet<String>                   MxHosts    { get; set; } = [];
            public Int64                             Success    { get; set; }
            public Dictionary<String, FailureBucket> Failures   { get; set; } = [];
        }

        private sealed class FailureBucket
        {
            public String   ResultType          { get; set; } = "";
            public String?  SendingMtaIp        { get; set; }
            public String?  ReceivingMxHostname { get; set; }
            public String?  ReceivingIp         { get; set; }
            public String?  FailureReasonCode   { get; set; }   // missing in older state files
            public Int64    Count               { get; set; }
        }

        #endregion

        /// <summary>
        /// The period a report covers: a UTC day (RFC 8460 §4.1).
        /// </summary>
        public static readonly TimeSpan Period = TimeSpan.FromDays(1);

        // key = policy domain + the start of the window's day
        private readonly Dictionary<String, DomainWindow> windows = new (StringComparer.OrdinalIgnoreCase);
        private readonly Object   stateLock = new ();
        private readonly String   statePath;
        private readonly ILogger  logger;
        private Boolean           dirty;

        private static readonly JsonSerializerOptions JsonOptions = new () { WriteIndented = false };

        public TlsRptAggregator(String StatePath, ILogger Logger)
        {
            statePath = StatePath;
            logger    = Logger;
            Load();
        }

        #region Record(ev)

        /// <summary>
        /// Add one outbound TLS session outcome to the window of today for its policy domain.
        /// </summary>
        public void Record(TlsRptEvent ev)
            => Record(ev, DateTimeOffset.UtcNow);

        /// <summary>
        /// Add one outbound TLS session outcome, of the given time, to the window of its day.
        /// </summary>
        internal void Record(TlsRptEvent ev, DateTimeOffset Now)
        {

            if (String.IsNullOrEmpty(ev.PolicyDomain))
                return;

            var policyType   = PolicyTypeString(ev.PolicyType);
            var policyString = ev.PolicyString ?? [];

            // RFC 8460 §4.4: each policy block names the policy applied, so a policy that changed
            // within the window - a new MTA-STS policy, another MX host's TLSA records - is a block
            // of its own. Without a policy-string the key is the policy type, as it always was.
            var policyKey    = PolicyKey(policyType, policyString);

            lock (stateLock)
            {

                var day = PeriodStart(Now);
                var windowKey = WindowKey(ev.PolicyDomain, day);

                if (!windows.TryGetValue(windowKey, out var window))
                {
                    window = new DomainWindow { PolicyDomain = ev.PolicyDomain, WindowBegin = day };
                    windows[windowKey] = window;
                }

                if (!window.Policies.TryGetValue(policyKey, out var bucket))
                {
                    bucket = new PolicyBucket { PolicyType = policyType, PolicyString = [ .. policyString ] };
                    window.Policies[policyKey] = bucket;
                }

                if (ev.MxHost is not null)
                    bucket.MxHosts.Add(ev.MxHost.TrimEnd('.'));

                if (ev.Success)
                    bucket.Success++;
                else
                {
                    var resultType = String.IsNullOrEmpty(ev.FailureType) ? "validation-failure" : ev.FailureType!;
                    // RFC 8460 §4.4: one failure-details entry per result type, IPs, MX host and
                    // failure-reason-code.
                    var key        = String.Join('|', resultType, ev.SendingIp, ev.MxHost?.TrimEnd('.'), ev.ReceivingIp, ev.FailureReasonCode);

                    if (bucket.Failures.TryGetValue(key, out var fail))
                        fail.Count++;
                    else
                        bucket.Failures[key] = new FailureBucket
                        {
                            ResultType          = resultType,
                            SendingMtaIp        = ev.SendingIp,
                            ReceivingMxHostname = ev.MxHost?.TrimEnd('.'),
                            ReceivingIp         = ev.ReceivingIp,
                            FailureReasonCode   = ev.FailureReasonCode,
                            Count               = 1
                        };
                }

                dirty = true;

            }

        }

        #endregion

        #region Drain()

        /// <summary>
        /// Snapshot every window that has recorded sessions: a day that is over 00:00 to 24:00 UTC,
        /// and dropped; the day that is not over up to now, and reset to go on from now. The caller
        /// decides (via the domain's TLS-RPT policy) whether an actual report is sent.
        /// </summary>
        public IReadOnlyList<TlsRptDomainReport> Drain()
            => Drain(DateTimeOffset.UtcNow, CompletedOnly: false);

        /// <summary>
        /// Snapshot the windows of the days that are over by the given time - or every window - as
        /// <see cref="Drain()"/> does.
        /// </summary>
        /// <param name="Now">The time of the snapshot.</param>
        /// <param name="CompletedOnly">Only the days that are over; the day that is not over goes on.</param>
        internal IReadOnlyList<TlsRptDomainReport> Drain(DateTimeOffset Now, Boolean CompletedOnly)
        {

            var reports = new List<TlsRptDomainReport>();

            lock (stateLock)
            {

                foreach (var (key, window) in windows.OrderBy(window => window.Value.WindowBegin).ToList())
                {

                    // RFC 8460 §4.1: "The report SHOULD cover a full day, from 00:00-24:00 UTC."
                    var end       = PeriodStart(window.WindowBegin) + Period;
                    var completed = end <= Now;

                    if (!completed && CompletedOnly)
                        continue;

                    var policies = window.Policies.Values
                        .Where(p => p.Success > 0 || p.Failures.Count > 0)
                        .Select(p => new TlsRptPolicyReport(
                            PolicyType:   p.PolicyType,
                            // RFC 8460 §4.4: "In the case where "policy-type" is "sts", it's the pattern
                            // of MX hostnames from the applied policy" - none when there was no policy to
                            // apply, or a state file does not say which. The RFC does not say what it is
                            // for the other types: the hosts the sessions were with.
                            MxHosts:      p.PolicyType == PolicyTypeString(TlsRptPolicyType.Sts)
                                              ? MtaStsResolver.MxPatternsOf(p.PolicyString ?? [])
                                              : p.MxHosts.OrderBy(h => h, StringComparer.Ordinal).ToList(),
                            SuccessCount: p.Success,
                            Failures:     p.Failures.Values.Select(f => new TlsRptFailureRow(
                                              f.ResultType, f.SendingMtaIp, f.ReceivingMxHostname, f.ReceivingIp, f.Count, f.FailureReasonCode)).ToList(),
                            PolicyString: p.PolicyString ?? []))
                        .ToList();

                    if (policies.Count > 0)
                        reports.Add(new TlsRptDomainReport(window.PolicyDomain, window.WindowBegin, completed ? end : Now, policies));

                    if (completed)
                    {
                        windows.Remove(key);
                        dirty = true;
                    }

                    // The day goes on: what comes after this report, in a window of its own.
                    else if (policies.Count > 0)
                    {
                        window.Policies.Clear();
                        window.WindowBegin = Now;
                        dirty = true;
                    }

                }

                Save_NoLock();

            }

            return reports;

        }

        #endregion

        #region PutBack(Report)

        /// <summary>
        /// Count the sessions of a report again that could not be sent: they are in the next
        /// snapshot, with those that came since.
        /// </summary>
        /// <param name="Report">A report <see cref="Drain()"/> gave.</param>
        public void PutBack(TlsRptDomainReport Report)
        {
            lock (stateLock)
            {

                var day       = PeriodStart(Report.WindowBegin);
                var windowKey = WindowKey(Report.PolicyDomain, day);

                if (!windows.TryGetValue(windowKey, out var window))
                    windows[windowKey] = window = new DomainWindow { PolicyDomain = Report.PolicyDomain, WindowBegin = Report.WindowBegin };

                if (window.WindowBegin > Report.WindowBegin)
                    window.WindowBegin = Report.WindowBegin;

                foreach (var policy in Report.Policies)
                {

                    var policyKey = PolicyKey(policy.PolicyType, policy.PolicyString ?? []);

                    if (!window.Policies.TryGetValue(policyKey, out var bucket))
                        window.Policies[policyKey] = bucket = new PolicyBucket { PolicyType = policy.PolicyType, PolicyString = [ .. policy.PolicyString ?? [] ] };

                    // Those of an MTA-STS policy are its patterns, and made of its text again.
                    if (policy.PolicyType != PolicyTypeString(TlsRptPolicyType.Sts))
                        bucket.MxHosts.UnionWith(policy.MxHosts);

                    bucket.Success += policy.SuccessCount;

                    foreach (var failure in policy.Failures)
                    {

                        var key = String.Join('|', failure.ResultType, failure.SendingMtaIp, failure.ReceivingMxHostname, failure.ReceivingIp, failure.FailureReasonCode);

                        if (bucket.Failures.TryGetValue(key, out var known))
                            known.Count += failure.FailedSessionCount;
                        else
                            bucket.Failures[key] = new FailureBucket {
                                                       ResultType           = failure.ResultType,
                                                       SendingMtaIp         = failure.SendingMtaIp,
                                                       ReceivingMxHostname  = failure.ReceivingMxHostname,
                                                       ReceivingIp          = failure.ReceivingIp,
                                                       FailureReasonCode    = failure.FailureReasonCode,
                                                       Count                = failure.FailedSessionCount
                                                   };

                    }

                }

                dirty = true;
                Save_NoLock();

            }
        }

        #endregion

        #region Persistence

        public void Flush()
        {
            lock (stateLock)
                Save_NoLock();
        }

        private void Save_NoLock()
        {
            if (!dirty)
                return;
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(statePath)!);
                var tmp = statePath + ".tmp";
                File.WriteAllText(tmp, JsonSerializer.Serialize(windows, JsonOptions));
                File.Move(tmp, statePath, overwrite: true);
                dirty = false;
            }
            catch (Exception ex)
            {
                logger.Log(LogLevel.Warning, $"TLS-RPT aggregator: failed to persist state: {ex.Message}");
            }
        }

        private void Load()
        {
            try
            {
                if (!File.Exists(statePath))
                    return;
                var loaded = JsonSerializer.Deserialize<Dictionary<String, DomainWindow>>(File.ReadAllText(statePath), JsonOptions);
                if (loaded is null)
                    return;
                // A state kept before the windows were days has one window per domain, keyed by
                // the domain alone: it goes to the day it began on.
                foreach (var window in loaded.Values)
                    windows[WindowKey(window.PolicyDomain, PeriodStart(window.WindowBegin))] = window;
                logger.Log(LogLevel.Info, $"TLS-RPT aggregator: restored {windows.Count} domain window(s)");
            }
            catch (Exception ex)
            {
                logger.Log(LogLevel.Warning, $"TLS-RPT aggregator: failed to load state: {ex.Message}");
            }
        }

        #endregion

        /// <summary>
        /// The start of the UTC day of the given time.
        /// </summary>
        private static DateTimeOffset PeriodStart(DateTimeOffset Time)
            => new (Time.UtcTicks - Time.UtcTicks % Period.Ticks, TimeSpan.Zero);

        private static String PolicyKey(String PolicyType, IReadOnlyCollection<String> PolicyString)
            => PolicyString.Count == 0
                   ? PolicyType
                   : PolicyType + "\n" + String.Join('\n', PolicyString);

        private static String WindowKey(String PolicyDomain, DateTimeOffset PeriodStart)
            => $"{PolicyDomain} {PeriodStart.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)}";

        private static String PolicyTypeString(TlsRptPolicyType t) => t switch {
            TlsRptPolicyType.Sts   => "sts",
            TlsRptPolicyType.Tlsa  => "tlsa",
            _                      => "no-policy-found"
        };

    }

}
