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

using System.Collections.Concurrent;
using System.Net.Sockets;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// A DNS blocklist that names an address, and what it answered - 127.0.0.4, say,
    /// which tells its own reason.
    /// </summary>
    /// <param name="Zone">The zone that was asked, which may hold the key of a customer.</param>
    /// <param name="Answer">What it answered.</param>
    public sealed record DnsBlocklisting(String  Zone,
                                         String  Answer)
    {

        /// <summary>
        /// The name of the list for others to read: the zone without a key in it
        /// (<see cref="DnsBlocklistConfig.NameOf(String)"/>).
        /// </summary>
        public String Name
            => DnsBlocklistConfig.NameOf(Zone);

    }


    public sealed partial class DNSVerifier
    {

        #region CheckBlocklistsAsync(ClientIp, Config, ...)

        /// <summary>
        /// The DNS blocklists (RFC 5782) that name the given address - all asked at
        /// once, each waited for as long as the configuration says. A list whose test
        /// entries say that it answers every name (§5) names nobody.
        /// </summary>
        /// <param name="ClientIp">The address of the client.</param>
        /// <param name="Config">The lists, and how long to wait for them.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        public async Task<IReadOnlyList<DnsBlocklisting>> CheckBlocklistsAsync(System.Net.IPAddress  ClientIp,
                                                                               DnsBlocklistConfig    Config,
                                                                               CancellationToken     CancellationToken = default)
        {

            var ip = ClientIp.IsIPv4MappedToIPv6 ? ClientIp.MapToIPv4() : ClientIp;

            if (!Config.CheckPrivateAddresses && IsPrivate(ip))
                return [];

            var reversed = ReversedName(ip);
            var answers  = await Task.WhenAll(Config.Zones.
                                                     Select (zone => zone.Trim().TrimEnd('.')).
                                                     Where  (zone => zone.Length > 0).
                                                     Distinct(StringComparer.OrdinalIgnoreCase).
                                                     Select (zone => AskOperatingBlocklistAsync(reversed, zone, ip.AddressFamily, Config, CancellationToken)));

            return [.. answers.OfType<DnsBlocklisting>()];

        }

        #endregion

        #region (private) AskOperatingBlocklistAsync(Reversed, Zone, Family, Config, ...)

        /// <summary>
        /// Ask a list about an address - and its test entries, whether it is still a list:
        /// what it says of the address counts only when it does not name the test entry that
        /// must not exist.
        /// </summary>
        private async Task<DnsBlocklisting?> AskOperatingBlocklistAsync(String             Reversed,
                                                                        String             Zone,
                                                                        AddressFamily      Family,
                                                                        DnsBlocklistConfig  Config,
                                                                        CancellationToken  CancellationToken)
        {

            var operating = TestEntriesAsync(Zone, Family, Config, CancellationToken);
            var listing   = AskBlocklistAsync(Reversed, Zone, Config.Timeout, CancellationToken);

            await Task.WhenAll(operating, listing);

            return operating.Result == BlocklistState.Operating
                       ? listing.Result
                       : null;

        }

        #endregion

        #region (private) TestEntriesAsync(Zone, Family, Config, ...)

        private enum BlocklistState
        {
            Operating,
            NamesEverybody,
            Unknown
        }

        /// <summary>
        /// What the test entries of the lists said, by zone and address family, and until when
        /// it holds. A check under way is shared by the sessions that need it.
        /// </summary>
        private readonly ConcurrentDictionary<(String Zone, AddressFamily Family), (DateTimeOffset Until, Task<BlocklistState> State)> blocklistStates = new();

        /// <summary>
        /// RFC 5782 §5: "IPv4-based DNSxLs MUST contain an entry for 127.0.0.2 for testing
        /// purposes. IPv4-based DNSxLs MUST NOT contain an entry for 127.0.0.1"; "IPv6-based
        /// DNSxLs MUST contain an entry for ::FFFF:7F00:2 (::FFFF:127.0.0.2), and MUST NOT contain
        /// an entry for ::FFFF:7F00:1"; "DNSxL clients SHOULD periodically check appropriate test
        /// entries to ensure that the DNSxLs they are using are still operating." A list that
        /// names the entry that must not exist names every address: it is not used. One that
        /// lacks the entry that must exist may hold no data any more, which is logged; what it
        /// names, it still names. A check that cannot be made - the list did not answer - is no
        /// verdict, and is not kept.
        /// </summary>
        private async Task<BlocklistState> TestEntriesAsync(String             Zone,
                                                            AddressFamily      Family,
                                                            DnsBlocklistConfig  Config,
                                                            CancellationToken  CancellationToken)
        {

            var key = (Zone.ToLowerInvariant(), Family);
            var now = Timestamp.Now;

            if (blocklistStates.TryGetValue(key, out var known) && known.Until > now)
                return await known.State;

            var check = CheckTestEntriesAsync(Zone, Family, Config.Timeout, CancellationToken);
            blocklistStates[key] = (now + Config.TestEntriesInterval, check);

            var state = await check;

            if (state == BlocklistState.Unknown)
                blocklistStates.TryRemove(new KeyValuePair<(String, AddressFamily), (DateTimeOffset, Task<BlocklistState>)>(key, (now + Config.TestEntriesInterval, check)));

            return state;

        }

        private async Task<BlocklistState> CheckTestEntriesAsync(String             Zone,
                                                                 AddressFamily      Family,
                                                                 TimeSpan           Timeout,
                                                                 CancellationToken  CancellationToken)
        {

            var (mustNot, must) = Family == AddressFamily.InterNetwork
                                      ? (System.Net.IPAddress.Parse("127.0.0.1"),        System.Net.IPAddress.Parse("127.0.0.2"))
                                      : (System.Net.IPAddress.Parse("::ffff:127.0.0.1"), System.Net.IPAddress.Parse("::ffff:127.0.0.2"));

            var mustNotTask = TestEntryAsync(ReversedName(mustNot), Zone, Timeout, CancellationToken);
            var mustTask    = TestEntryAsync(ReversedName(must),    Zone, Timeout, CancellationToken);

            await Task.WhenAll(mustNotTask, mustTask);

            if (mustNotTask.Result is null)
                return BlocklistState.Unknown;

            if (mustNotTask.Result == true)
            {
                Logger.Log(LogLevel.Warning, $"DNS blocklist {DnsBlocklistConfig.NameOf(Zone)} names {mustNot}, which no list may (RFC 5782 §5): it answers every name, and is not used");
                return BlocklistState.NamesEverybody;
            }

            if (mustTask.Result == false)
                Logger.Log(LogLevel.Warning, $"DNS blocklist {DnsBlocklistConfig.NameOf(Zone)} does not name its test address {must} (RFC 5782 §5): it may hold no data any more");

            return BlocklistState.Operating;

        }

        /// <summary>
        /// Whether a list has an A record for a test entry; null when it did not answer.
        /// </summary>
        private async Task<Boolean?> TestEntryAsync(String             Reversed,
                                                    String             Zone,
                                                    TimeSpan           Timeout,
                                                    CancellationToken  CancellationToken)
        {

            try
            {

                var response = await DNSClient.Query(
                                         DNSServiceName.Parse($"{Reversed}.{Zone}"),
                                         [ DNSResourceRecordTypes.A ],
                                         Timeout:            Timeout,
                                         CancellationToken:  CancellationToken
                                     );

                if (response.IsTimeout || response.ResponseCode is not (DNSResponseCodes.NoError or DNSResponseCodes.NameError))
                    return null;

                return response.Answers.OfType<A>().Any();

            }
            catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception e)
            {
                Logger.Log(LogLevel.Info, $"DNS blocklist {DnsBlocklistConfig.NameOf(Zone)}: its test entry not asked: {WithoutKey(e.Message, Zone)}");
                return null;
            }

        }

        #endregion

        #region (private) AskBlocklistAsync(Reversed, Zone, Timeout, ...)

        private async Task<DnsBlocklisting?> AskBlocklistAsync(String             Reversed,
                                                               String             Zone,
                                                               TimeSpan           Timeout,
                                                               CancellationToken  CancellationToken)
        {

            try
            {

                var response = await DNSClient.Query(
                                         DNSServiceName.Parse($"{Reversed}.{Zone}"),
                                         [ DNSResourceRecordTypes.A ],
                                         Timeout:            Timeout,
                                         CancellationToken:  CancellationToken
                                     );

                // RFC 5782 §6: "A client MUST interpret any returned A record as meaning that an
                // address or domain is listed in a DNSxL" - whatever its value: that it lies in
                // 127.0.0.0/8 is what the list SHOULD do (§2.3). A list that answers every name
                // is told by its test entries (§5), not by the value it answers.
                if (response.Answers.OfType<A>().FirstOrDefault() is { } a)
                    return new DnsBlocklisting(Zone, String.Join('.', a.IPv4Address.GetBytes()));

                return null;

            }
            catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception e)
            {
                Logger.Log(LogLevel.Info, $"DNS blocklist {DnsBlocklistConfig.NameOf(Zone)} not asked: {WithoutKey(e.Message, Zone)}");
                return null;
            }

        }

        #endregion

        #region (private static) WithoutKey(Text, Zone)

        // What went wrong may quote the name that was asked, and with it the key.
        private static String WithoutKey(String Text, String Zone)
            => Text.Replace(Zone, DnsBlocklistConfig.NameOf(Zone), StringComparison.OrdinalIgnoreCase);

        #endregion

        #region (private static) IsPrivate(IP)

        // No list names these: loopback, RFC 1918, link-local, shared (RFC 6598), unique local.
        private static Boolean IsPrivate(System.Net.IPAddress IP)
        {

            if (System.Net.IPAddress.IsLoopback(IP))
                return true;

            if (IP.AddressFamily == AddressFamily.InterNetwork)
            {
                var o = IP.GetAddressBytes();
                return o[0] == 10 ||
                      (o[0] == 172 && o[1] >= 16 && o[1] <= 31) ||
                      (o[0] == 192 && o[1] == 168) ||
                      (o[0] == 169 && o[1] == 254) ||
                      (o[0] == 100 && o[1] >= 64 && o[1] <= 127) ||
                       o[0] == 0;
            }

            return IP.IsIPv6LinkLocal || IP.IsIPv6UniqueLocal || IP.IsIPv6SiteLocal;

        }

        #endregion

    }

}
