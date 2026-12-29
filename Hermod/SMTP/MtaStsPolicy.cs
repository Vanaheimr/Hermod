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

using System.Collections.Concurrent;
using System.Text.RegularExpressions;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    public sealed partial record MtaStsPolicy
    {
        public MtaStsMode      Mode        { get; init; } = MtaStsMode.None;
        public List<String>    MxPatterns  { get; init; } = [];
        public TimeSpan        MaxAge      { get; init; } = TimeSpan.Zero;
        public DateTimeOffset  FetchedAt   { get; init; } = Timestamp.Now;
        public String?         PolicyId    { get; init; }

        /// <summary>
        /// The policy as its Policy Host served it, one entry per non-empty line: the
        /// "policy-string" of a TLS-RPT report (RFC 8460 §4.5).
        /// </summary>
        public IReadOnlyList<String> Lines { get; init; } = [];

        /// <summary>
        /// Why the policy a TXT record announced could not be had, as a result type of RFC 8460
        /// §4.3.2.2 - "sts-policy-fetch-error", "sts-policy-invalid", "sts-webpki-invalid" - or null
        /// for a policy that was had, and for none announced. A policy that could not be had applies
        /// as none (RFC 8461 §3.3) - or the cached one applies, which then says why its successor, or
        /// its refresh, could not be had (§6).
        /// </summary>
        public String?         FailureType    { get; init; }

        /// <summary>
        /// What went wrong, in a few words: the "failure-reason-code" of a TLS report (RFC 8460 §4.4).
        /// </summary>
        public String?         FailureReason  { get; init; }

        public Boolean         IsValid
            => Mode != MtaStsMode.None && IsFresh;

        /// <summary>
        /// Whether the policy is younger than its max_age (RFC 8461 §3.2): it may be used from the cache.
        /// </summary>
        public Boolean         IsFresh
            => Timestamp.Now - FetchedAt < MaxAge;

        /// <summary>
        /// Whether an MX host is one the policy allows (RFC 8461 §4.1): a pattern names it exactly, or
        /// "*." stands for exactly its left-most label - "*.example.com" matches "mail.example.com",
        /// but not "example.com" nor "foo.bar.example.com". Case does not matter, nor a trailing dot.
        /// </summary>
        public bool MatchesMx(string mxHost)
        {

            var host = mxHost.TrimEnd('.');

            foreach (var rawPattern in MxPatterns)
            {

                var pattern = rawPattern.TrimEnd('.');

                if (pattern.StartsWith("*.", StringComparison.Ordinal))
                {
                    var suffix = pattern[1..];          // ".example.com"
                    if (host.Length > suffix.Length &&
                        host.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) &&
                        !host[..^suffix.Length].Contains('.'))
                        return true;
                }

                else if (host.Equals(pattern, StringComparison.OrdinalIgnoreCase))
                    return true;

            }

            return false;

        }

        public static MtaStsPolicy None => new() { Mode = MtaStsMode.None };

        /// <summary>
        /// The policy of the given id that could not be had: none, and why.
        /// </summary>
        public static MtaStsPolicy Unavailable(String PolicyId, String FailureType, String FailureReason)
            => new() { Mode = MtaStsMode.None, PolicyId = PolicyId, FailureType = FailureType, FailureReason = FailureReason };
    }

}
