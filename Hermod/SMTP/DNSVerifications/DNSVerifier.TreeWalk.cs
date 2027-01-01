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

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// The DNS Tree Walk of DMARC (RFC 9989 §4.10): the DMARC records of a domain and of the
    /// domains above it, and the Organizational Domain they make of it - what RFC 7489 took from a
    /// Public Suffix List.
    /// </summary>
    public sealed partial class DNSVerifier
    {

        /// <summary>
        /// The DMARC records found on the way up from a domain, the longest name first.
        /// </summary>
        /// <param name="Start">The domain the walk started at.</param>
        /// <param name="Records">The domains with a record of their own, and the record.</param>
        /// <param name="Failed">Whether a lookup on the way failed: what is above it is not known.</param>
        private sealed record DmarcWalk(String                                                   Start,
                                        IReadOnlyList<(String Domain, DmarcRecord Record)>  Records,
                                        Boolean                                                  Failed)
        {

            /// <summary>
            /// The Organizational Domain of the domain the walk started at, RFC 9989 §4.10.2, "from
            /// the longest to the shortest": with "psd=n", "this is the Organizational Domain"; with
            /// "psd=y", unless the walk started there, "the Organizational Domain is the domain one
            /// label below this one in the DNS hierarchy"; "Otherwise, select the DMARC Policy Record
            /// found at the name with the fewest number of labels"; and without any record "the
            /// initial target domain is the Organizational Domain".
            /// </summary>
            public String OrganizationalDomain
            {
                get
                {

                    foreach (var (domain, record) in Records)
                    {

                        if (record.Psd == "n")
                            return domain;

                        if (record.Psd == "y" && !domain.Equals(Start, StringComparison.OrdinalIgnoreCase))
                            return LastLabels(Start, domain.Split('.').Length + 1);

                    }

                    return Records.Count > 0
                               ? Records[^1].Domain
                               : Start;

                }
            }

        }

        /// <summary>
        /// The DMARC lookups of one message: the walks of its identifiers meet on their way up, and
        /// each name is asked about once.
        /// </summary>
        private sealed class DmarcLookups(DNSVerifier Verifier, ILogger Logger, CancellationToken CancellationToken)
        {

            private readonly Dictionary<String, (Boolean Failed, String[] Records)>  records  = new (StringComparer.OrdinalIgnoreCase);
            private readonly Dictionary<String, DmarcWalk>                           walks    = new (StringComparer.OrdinalIgnoreCase);

            /// <summary>
            /// The record of a domain, if it has one. RFC 9989 §4.10: "Records that do not start with
            /// a "v" tag that identifies the current version of DMARC are discarded. If multiple DMARC
            /// Policy Records are returned for a single target, they are all discarded."
            /// </summary>
            public async Task<(Boolean Failed, DmarcRecord? Record)> RecordOfAsync(String Domain)
            {

                if (!records.TryGetValue(Domain, out var lookup))
                    records[Domain] = lookup = await Verifier.LookupDmarcRecordsAsync($"_dmarc.{Domain}", CancellationToken);

                if (lookup.Records.Length > 1)
                    Logger.Log(LogLevel.Info, $"DMARC: {lookup.Records.Length} records at {Domain} - none of them counts");

                return (lookup.Failed, lookup.Records.Length == 1 ? ParseDmarcRecord(lookup.Records[0]) : null);

            }

            /// <summary>
            /// Walk up from a domain: its own record, and that of each domain above it, up to one with
            /// "psd=n" or "psd=y". From a name of eight labels or more the walk goes on at the last
            /// seven, "so that Author Domains with more than eight labels do not result in more than
            /// eight DNS queries".
            /// </summary>
            public async Task<DmarcWalk> WalkAsync(String Domain)
            {

                if (walks.TryGetValue(Domain, out var known))
                    return known;

                var found   = new List<(String Domain, DmarcRecord Record)>();
                var failed  = false;
                var labels  = Domain.Split('.').Length;

                for (var target = Domain; target.Length > 0; )
                {

                    var (lookupFailed, record) = await RecordOfAsync(target);

                    if (lookupFailed)
                    {
                        failed = true;
                        break;
                    }

                    if (record is { } policy)
                    {

                        found.Add((target, policy));

                        if (policy.Psd is "n" or "y")
                            break;

                    }

                    labels = Math.Min(labels - 1, 7);
                    target = labels > 0 ? LastLabels(Domain, labels) : "";

                }

                return walks[Domain] = new DmarcWalk(Domain, found, failed);

            }

            /// <summary>
            /// Whether an authenticated domain is aligned with the author's (RFC 9989 §4.10.2): "they
            /// have either the same Organizational Domain (relaxed alignment) or that they're identical
            /// (strict alignment)" - null when a DNS error left that open.
            /// </summary>
            public async Task<Boolean?> AreAlignedAsync(String? AuthenticatedDomain, String AuthorDomain, Boolean Strict)
            {

                if (String.IsNullOrEmpty(AuthenticatedDomain) || String.IsNullOrEmpty(AuthorDomain))
                    return false;

                // A domain in U-labels and the same domain in A-labels are aligned (RFC 8616 §6).
                var authenticated = Idna.ToAscii(AuthenticatedDomain.TrimEnd('.'));

                if (authenticated.Equals(AuthorDomain, StringComparison.OrdinalIgnoreCase))
                    return true;   // identical satisfies both strict and relaxed

                if (Strict)
                    return false;

                var author = await WalkAsync(AuthorDomain);
                var other  = await WalkAsync(authenticated);

                return author.Failed || other.Failed
                           ? null
                           : author.OrganizationalDomain.Equals(other.OrganizationalDomain, StringComparison.OrdinalIgnoreCase);

            }

        }

        /// <summary>
        /// The last labels of a domain name: two of "a.mail.example.com" are "example.com".
        /// </summary>
        private static String LastLabels(String Domain, Int32 Count)
        {
            var labels = Domain.Split('.');
            return String.Join('.', labels[Math.Max(0, labels.Length - Count)..]);
        }

        /// <summary>
        /// Whether a domain exists. RFC 9989 §3.2.13: "if the response code received for a query for a
        /// domain name is NXDOMAIN, then the domain name and any possible subdomains do not exist" -
        /// null when the DNS did not say.
        /// </summary>
        private async Task<Boolean?> DomainExistsAsync(String Domain, CancellationToken ct)
        {

            // A name the DNS has no room for - a label of 64 octets, 256 in all (RFC 1035 §2.3.4) - is the
            // name of nothing. It is an author domain all the same (RFC 5322 §3.4.1).
            if (DNSServiceName.TryParse(Domain) is not { } name)
                return false;

            try
            {

                var response = await DNSClient.Query(name, [ DNSResourceRecordTypes.A ], CancellationToken: ct);

                return response.IsTimeout
                           ? null
                           : response.ResponseCode switch {
                                 DNSResponseCodes.NoError    => true,
                                 DNSResponseCodes.NameError  => false,
                                 _                           => null
                             };

            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                Logger.Log(LogLevel.Debug, $"A lookup failed for {Domain}: {ex.Message}");
                return null;
            }

        }

    }

}
