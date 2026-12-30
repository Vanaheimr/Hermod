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

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// What a client gets whose address a DNS blocklist names.
    /// </summary>
    public enum DnsBlocklistAction
    {

        /// <summary>
        /// Its recipients are refused at RCPT, 554 - all but the postmaster, who must
        /// be reachable even for it (RFC 5321 §4.5.1). What it sends the postmaster
        /// is marked.
        /// </summary>
        Reject,

        /// <summary>
        /// Its mail is accepted and marked: <see cref="DnsVerificationResult.Blocklists"/>
        /// and an X-DNSBL header. What becomes of it is the storage's to decide.
        /// </summary>
        Mark

    }


    /// <summary>
    /// The DNS blocklists (RFC 5782) asked about the address of every client that
    /// is not signed in and brings mail for the local domains - once a connection.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Any A record a list answers names the address (RFC 5782 §6: "A client MUST
    /// interpret any returned A record as meaning that an address or domain is listed
    /// in a DNSxL") - whatever its value. A list that does not answer in time names
    /// nobody.
    /// </para>
    /// <para>
    /// Before a list is believed, its test entries are asked (§5): an IPv4 list "MUST
    /// NOT contain an entry for 127.0.0.1", an IPv6 list none for ::FFFF:7F00:1. A list
    /// that names one answers every name - a list given up and "listing the world", a
    /// wildcard put in by mistake, a parked domain, a resolver that makes up answers,
    /// Spamhaus refusing a question that came through a public resolver - and is not
    /// used until it no longer does; that is logged. A list without its test address
    /// 127.0.0.2 (::FFFF:7F00:2) may hold no data any more: that is logged too.
    /// </para>
    /// </remarks>
    public sealed record DnsBlocklistConfig
    {

        /// <summary>
        /// The zones asked, e.g. zen.spamhaus.org. One that holds the key of a customer is
        /// asked as it is, and named without it (<see cref="NameOf(String)"/>).
        /// </summary>
        public required IReadOnlyList<String>  Zones                   { get; init; }

        /// <summary>
        /// What a client gets that one of them names.
        /// </summary>
        public DnsBlocklistAction               Action                  { get; init; } = DnsBlocklistAction.Mark;

        /// <summary>
        /// How long a list is waited for.
        /// </summary>
        public TimeSpan                         Timeout                 { get; init; } = TimeSpan.FromSeconds(5);

        /// <summary>
        /// How long what the test entries of a list said holds (RFC 5782 §5: "DNSxL clients
        /// SHOULD periodically check appropriate test entries to ensure that the DNSxLs they
        /// are using are still operating"). Zero: they are asked with every client.
        /// </summary>
        public TimeSpan                         TestEntriesInterval     { get; init; } = TimeSpan.FromMinutes(5);

        /// <summary>
        /// Whether loopback, private, link-local and shared addresses are asked about
        /// too - no list names them, so not by default.
        /// </summary>
        public Boolean                          CheckPrivateAddresses   { get; init; } = false;


        #region (static) NameOf(Zone)

        /// <summary>
        /// The length from which on a label of letters and digits alone is taken for a key.
        /// </summary>
        private const Int32 KeyLength = 16;

        /// <summary>
        /// A zone as others may read it: without the key some lists give each customer as a
        /// label of it, &lt;key&gt;.zen.dq.spamhaus.net.
        /// </summary>
        /// <remarks>
        /// Whoever knows the key asks the list in the customer's name and at their expense.
        /// The refusal is read by the very client the list names, the X-DNSBL header by
        /// whoever the message is forwarded to, and a log is no place for a key either.
        /// No list says which label is its key, so a long one of letters and digits alone is
        /// taken for one, wherever it stands before the registered domain of the list. A list
        /// that has such a label for another reason is named without it, which still says
        /// whose it is.
        /// </remarks>
        /// <param name="Zone">The zone of a DNS blocklist.</param>
        public static String NameOf(String Zone)
        {

            var labels  = Zone.Split('.');
            var domain  = labels.Length - (PublicSuffixList.GetRegistrableDomain(Zone)?.Split('.').Length ?? 2);

            return String.Join('.', labels.Where((label, index) => index >= domain          ||
                                                                   label.Length < KeyLength ||
                                                                  !label.All(Char.IsAsciiLetterOrDigit)));

        }

        #endregion

    }

}
