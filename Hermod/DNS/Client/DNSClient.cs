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

using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Net.NetworkInformation;
using System.Collections.Concurrent;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// A DNS client.
    /// </summary>
    public partial class DNSClient : IDNSClientWithDNSSEC
    {

        #region Data

        /// <summary>
        /// The default DNS query timeout.
        /// </summary>
        public static readonly  TimeSpan  DefaultQueryTimeout    = TimeSpan.FromSeconds(10);

        /// <summary>
        /// The default maximum number of CNAME redirects to follow
        /// before giving up and returning the last response.
        /// RFC 1034 does not mandate a limit, but common practice
        /// is 8-16 to prevent infinite loops.
        /// </summary>
        public const            Byte                DefaultMaxCNAMEFollows = 8;

        /// <summary>
        /// Per-server EDNS COOKIE store (RFC 7873).
        /// After each response the server cookie is extracted and stored,
        /// then sent back in subsequent queries to that server.
        /// </summary>
        private readonly        ConcurrentDictionary<String, Byte[]>            cookieStore = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// Where the client half of every DNS Cookie comes from (RFC 7873 §4.1).
        /// </summary>
        /// <remarks>
        /// The store above holds only the *server* half now. The client half is
        /// derived per server rather than remembered, which is what §4.1 asks for
        /// and what keeps it from becoming a value that follows this client
        /// across changes of address.
        /// </remarks>
        private readonly        DNSClientCookies                                clientCookies = new();

        /// <summary>
        /// Pooled transport clients for connection-oriented transports (TCP, TLS, HTTPS).
        /// UDP clients are stateless and created per-query, so they are not pooled here.
        /// </summary>
        private readonly        ConcurrentDictionary<DNSServerConfig, IDNSClientWithEDNS>       transportClients = new();

        /// <summary>
        /// The DNS servers this client asks, exchanged as a whole by
        /// <see cref="SetDNSServers"/> and never modified in place.
        /// </summary>
        private volatile        HashSet<DNSServerConfig>                        currentDNSServers = [];

        /// <summary>
        /// Held while the servers are exchanged along with the connections pooled to them, and
        /// while a connection is taken from the pool or made for it: what is made is made for
        /// the servers as they are now.
        /// </summary>
        private readonly        Lock                                            transportClientsLock = new();

        /// <summary>
        /// The last good answer for a name and a type, and when its time to live ran out: kept for
        /// <see cref="ServeStale"/> beyond that, for when no name server answers (RFC 8767). Keyed
        /// by "name|type".
        /// </summary>
        private readonly        ConcurrentDictionary<String, (DNSInfo Response, DateTimeOffset Expired)>  staleAnswers = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// The most answers kept for serving stale.
        /// </summary>
        private const           Int32                                           MaxStaleAnswers = 10000;

        /// <summary>
        /// The <see cref="DNSPushWatcher"/> on this client, which answers the names it has
        /// subscriptions for.
        /// </summary>
        private volatile        IDNSPushAnswers?                                pushAnswers;

        private                 Boolean disposedValue;


        private readonly        ILogger<IDNSClient>  logger;
        private readonly        ILoggerFactory       loggerFactory;

        #endregion

        #region Properties

        /// <summary>
        /// The DNS servers used by this DNS client.
        /// </summary>
        /// <remarks>
        /// Replaceable through <see cref="SetDNSServers"/> while this client is
        /// in use, so that a host which is told to resolve names somewhere else
        /// does not have to be restarted - and so that everything which was
        /// handed this client keeps resolving through the same object instead
        /// of half of them still asking the old servers.
        ///
        /// The set behind it is never modified, only exchanged, so a query that
        /// is already under way finishes against the servers it started with.
        /// </remarks>
        public IReadOnlySet<DNSServerConfig>  DNSServers
            => currentDNSServers;

        /// <summary>
        /// The DNS query timeout: what a server is given that has no timeout
        /// of its own, when a query brings none either.
        /// </summary>
        public TimeSpan                       QueryTimeout        { get; set; }

        /// <summary>
        /// Whether DNS recursion is desired as a default.
        /// </summary>
        public Boolean?                       RecursionDesired    { get; set; }

        /// <summary>
        /// Whether to use the DNS cache.
        /// </summary>
        public Boolean                        UseCache            { get; set; }

        /// <summary>
        /// How long an answer may still be handed out after its time to live has run out, when no
        /// name server answers - all of them down, unreachable, refusing or failing: serving stale
        /// data, RFC 8767. Zero, the default, never does.
        /// </summary>
        /// <remarks>
        /// A stale answer comes with a time to live of <see cref="StaleTimeToLive"/> and
        /// <see cref="DNSInfo.IsStale"/> set, and the name is asked again at the next query, as
        /// every name whose time to live ran out is. It never outlives the name server it came
        /// from: <see cref="SetDNSServers"/> drops the answers of the servers that are gone.
        /// What helps a node whose only name server is reached over one connection - DNS over
        /// OCPP, section 7.4 - while that connection is down.
        /// </remarks>
        public TimeSpan                       ServeStale          { get; set; } = TimeSpan.Zero;

        /// <summary>
        /// The time to live of a stale answer: 30 seconds, as RFC 8767 §4 recommends.
        /// </summary>
        public static readonly TimeSpan       StaleTimeToLive     = TimeSpan.FromSeconds(30);

        /// <summary>
        /// How many answers are kept for serving stale.
        /// </summary>
        public Int32                          StaleAnswers
            => staleAnswers.Count;

        /// <summary>
        /// The DNS cache used by this DNS client.
        /// </summary>
        public DNSCache                       DNSCache            { get; }

        /// <summary>
        /// The default EDNS0 UDP payload size to advertise in DNS queries.
        /// </summary>
        public UInt16                         UDPPayloadSize      { get; } = DNSPacket.DefaultUDPPayloadSize;

        /// <summary>
        /// Optional EDNS0 options to include in every DNS query
        /// (e.g. Cookie, Client Subnet, Padding, Keepalive, Extended DNS Error).
        /// </summary>
        public List<EDNSOption>               EDNSOptions         { get; } = [];

        /// <summary>
        /// Whether to set the EDNS0 "DNSSEC OK" (DO) bit on every query, so the
        /// resolver returns the RRSIG/DNSKEY/DS records needed for DNSSEC validation
        /// (RFC 4035 §3.2.1, RFC 6891 §6.1.3). Required for DANE (RFC 7672) and any
        /// use of <see cref="DNSSECValidator"/>. Default false.
        /// </summary>
        public Boolean                        DnssecOK            { get; set; }

        /// <summary>
        /// Optional EDNS Client Subnet option (RFC 7871).
        /// When set, the truncated client IP address is automatically included
        /// in every DNS query to enable geo-aware / CDN-optimized responses.
        /// Set to null to disable (default).
        /// </summary>
        public EDNSClientSubnetOption?        ClientSubnet        { get; set; }

        /// <summary>
        /// Whether to automatically follow CNAME redirects.
        /// When enabled, the DNSClient will chase CNAME chains until
        /// it receives a response containing the originally requested
        /// record type(s), or until MaxCNAMEFollows is reached.
        /// Default: true.
        /// </summary>
        public Boolean                        FollowCNAMEs        { get; set; } = true;

        /// <summary>
        /// The maximum number of CNAME redirects to follow before
        /// giving up and returning the last response as-is.
        /// Default: 8.
        /// </summary>
        public Byte                           MaxCNAMEFollows     { get; set; } = DefaultMaxCNAMEFollows;

        /// <summary>
        /// The maximum number of retries when a DNS server responds with SERVFAIL.
        /// Default: 1 (1 initial attempt + 1 retry = 2 total attempts per server).
        /// </summary>
        public Byte                           MaxRetries          { get; set; } = 1;

        /// <summary>
        /// Whether the link-local names of Multicast DNS - "local." and the link-local reverse domains
        /// "254.169.in-addr.arpa." and "8.e.f.ip6.arpa." to "b.e.f.ip6.arpa.", with every name below them -
        /// are sent to the DNS servers of this client. Default: false. RFC 6762 §22.1, item 3: libraries "SHOULD
        /// NOT send queries for these names to their configured (unicast) caching DNS server(s)", so what the
        /// cache does not hold for them - records an application put there with CacheA, CacheSRV and the like
        /// - is NXDOMAIN here; HybridDNSClient resolves them with Multicast DNS. Set it for a network that serves
        /// ".local" by unicast DNS, as Active Directory domains named so do - which RFC 6762 Appendix G
        /// recommends against.
        /// </summary>
        public Boolean                        SendLinkLocalNamesToServers { get; set; }

        /// <summary>
        /// What a name server reached over TLS or HTTPS is asked about its
        /// certificate at every handshake, with the server it is about - or
        /// null for the machine's own judgement: a certificate is believed
        /// where its chain ends at a root this machine trusts and it is issued
        /// for the address the server is reached at, and refused otherwise.
        /// </summary>
        /// <remarks>
        /// Asked when a handshake happens rather than when a transport client is
        /// made, so that one set after the first query is the one the next
        /// handshake goes by; a connection kept open from before is not asked
        /// again until it is made again. Unencrypted transports have nothing to
        /// ask.
        /// </remarks>
        public DNSServerCertificateValidationHandler?  RemoteCertificateValidator    { get; set; }

        #endregion

        #region Constructor(s)

        #region DNSClient(DNSServer,  Port = null, QueryTimeout = null, UseQueryCache = true, ...)

        /// <summary>
        /// Create a new DNS resolver client.
        /// </summary>
        /// <param name="DNSServer">The DNS server to query.</param>
        /// <param name="Port">The optional IP port of the DNS server.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout.</param>
        /// <param name="UseQueryCache">Whether to use the DNS query cache.</param>
        public DNSClient(IPAddress            DNSServer,
                         IPPort?               Port            = null,
                         TimeSpan?             QueryTimeout    = null,
                         Boolean?              UseQueryCache   = true,
                         ILogger<IDNSClient>?  Logger          = null,
                         ILoggerFactory?       LoggerFactory   = null)

            : this (
                  [
                      new DNSServerConfig(
                          DNSServer,
                          Port
                      )
                  ],
                  QueryTimeout:   QueryTimeout,
                  UseQueryCache:  UseQueryCache,
                  Logger:         Logger,
                  LoggerFactory:  LoggerFactory
              )

        { }

        #endregion

        #region DNSClient(DNSServers, Port = null, QueryTimeout = null, UseQueryCache = true, ...)

        /// <summary>
        /// Create a new DNS resolver client.
        /// </summary>
        /// <param name="DNSServers">A list of DNS servers to query.</param>
        /// <param name="Port">The optional common IP port of the DNS servers.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout.</param>
        /// <param name="UseQueryCache">Whether to use the DNS query cache.</param>
        public DNSClient(IEnumerable<IPAddress>  DNSServers,
                         IPPort?                  Port            = null,
                         TimeSpan?                QueryTimeout    = null,
                         Boolean?                 UseQueryCache   = true,
                         ILogger<IDNSClient>?     Logger          = null,
                         ILoggerFactory?          LoggerFactory   = null)

            : this(
                  DNSServers.Select(ipAddress => new DNSServerConfig(
                                                     ipAddress,
                                                     Port
                                                 )),
                  QueryTimeout:   QueryTimeout,
                  UseQueryCache:  UseQueryCache,
                  Logger:         Logger,
                  LoggerFactory:  LoggerFactory
              )

        { }

        #endregion


        #region DNSClient(                  QueryTimeout = null, SearchForIPv4DNSServers = true, SearchForIPv6DNSServers = true, UseQueryCache = true, ...)

        /// <summary>
        /// Create a new DNS resolver client.
        /// </summary>
        /// <param name="QueryTimeout">The optional DNS query timeout.</param>
        /// <param name="SearchForIPv4DNSServers">Whether the DNS client will query a list of DNS servers from the IPv4 network configuration.</param>
        /// <param name="SearchForIPv6DNSServers">Whether the DNS client will query a list of DNS servers from the IPv6 network configuration.</param>
        /// <param name="UseQueryCache">Whether to use the DNS query cache.</param>
        public DNSClient(TimeSpan?             QueryTimeout              = null,
                         Boolean?              SearchForIPv4DNSServers   = true,
                         Boolean?              SearchForIPv6DNSServers   = true,
                         Boolean?              UseQueryCache             = true,
                         ILogger<IDNSClient>?  Logger                    = null,
                         ILoggerFactory?       LoggerFactory             = null)

            // Resolved here rather than below, because the two overloads do not
            // declare the same default and the one that applies is the one the
            // caller read. Without manual servers a client that does not search
            // has no servers at all, so here an unstated wish is a search.
            : this([],
                   QueryTimeout,
                   SearchForIPv4DNSServers ?? true,
                   SearchForIPv6DNSServers ?? true,
                   UseQueryCache,
                   Logger,
                   LoggerFactory)

        { }

        #endregion

        #region DNSClient(ManualDNSServers, QueryTimeout = null, SearchForIPv4DNSServers = true, SearchForIPv6DNSServers = true, UseQueryCache = true, ...)

        /// <summary>
        /// Create a new DNS resolver client.
        /// </summary>
        /// <param name="ManualDNSServers">A list of manually configured DNS servers to query.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout.</param>
        /// <param name="SearchForIPv4DNSServers">Whether the DNS client will query a list of DNS servers from the IPv4 network configuration.</param>
        /// <param name="SearchForIPv6DNSServers">Whether the DNS client will query a list of DNS servers from the IPv6 network configuration.</param>
        /// <param name="UseQueryCache">Whether to use the DNS query cache.</param>
        public DNSClient(IEnumerable<DNSServerConfig>  ManualDNSServers,
                         TimeSpan?                     QueryTimeout              = null,
                         Boolean?                      SearchForIPv4DNSServers   = false,
                         Boolean?                      SearchForIPv6DNSServers   = false,
                         Boolean?                      UseQueryCache             = true,
                         ILogger<IDNSClient>?          Logger                    = null,
                         ILoggerFactory?               LoggerFactory             = null)

        {

            this.loggerFactory     = LoggerFactory ?? NullLoggerFactory.Instance;
            this.logger            = Logger        ?? loggerFactory.CreateLogger<IDNSClient>();
            this.QueryTimeout      = QueryTimeout  ?? DefaultQueryTimeout;
            this.UseCache          = UseQueryCache ?? true;
            this.DNSCache          = new DNSCache(LoggerFactory: this.loggerFactory);
            this.RecursionDesired  = true;

            var dnsServers         = new HashSet<DNSServerConfig>(WithTheirSSH(ManualDNSServers));

            #region Search for IPv4/IPv6 DNS Servers...

            // Both of these read `?? true`, which is not the default either
            // constructor declares: an explicitly passed null searched the
            // machine's network configuration although this one's signature
            // says it does not - and a caller forwarding an optional setting
            // passes exactly that. The parameterless overload coalesces its
            // own `true` above, so what arrives here unstated is unstated by
            // a caller who named manual servers.
            if (SearchForIPv4DNSServers ?? false)
                dnsServers.UnionWith(DNSServersOfTheMachine(AddressFamily.InterNetwork,   NetworkInterface.GetAllNetworkInterfaces, logger));

            if (SearchForIPv6DNSServers ?? false)
                dnsServers.UnionWith(DNSServersOfTheMachine(AddressFamily.InterNetworkV6, NetworkInterface.GetAllNetworkInterfaces, logger));

            #endregion

            this.currentDNSServers = dnsServers;

        }

        #endregion

        #endregion


        #region (internal static) DNSServersOfTheMachine(AddressFamily, NetworkInterfaces, Logger)

        /// <summary>
        /// The DNS servers the machine's network configuration names for the given address family
        /// - none, where it cannot be read.
        /// </summary>
        /// <remarks>
        /// On Linux, .NET reads the network interfaces over a netlink socket, and a process that may
        /// not open one - under a systemd unit whose RestrictAddressFamilies= leaves out AF_NETLINK,
        /// say - gets a NetworkInformationException ("Address family not supported by protocol").
        /// Thrown out of the constructor, it took every program down that made a DNS client at its
        /// start, before that program could say anything about it. The client is made without them
        /// now, says why, and asks the servers it was given, or none: a query then fails, and says
        /// so - and <see cref="SetDNSServers"/> can still name some.
        /// <para>
        /// And on Linux, an interface that goes away while .NET reads them - a container's veth, say -
        /// makes the read throw an ArgumentException ("An invalid IP address was specified."): the
        /// native side counts the addresses of every interface getifaddrs() listed, skips those of an
        /// interface that is gone by the time it asks for its index, and still reports the count, so
        /// that .NET makes an IPAddress of an empty entry. A new read sees the interfaces as they are
        /// then, so the read is tried again, <see cref="ReadsOfTheInterfaces"/> times in all, before
        /// the configuration counts as unreadable.
        /// </para>
        /// </remarks>
        /// <param name="AddressFamily">IPv4 or IPv6.</param>
        /// <param name="NetworkInterfaces">The machine's network interfaces.</param>
        /// <param name="Logger">Where a configuration that cannot be read is told about.</param>
        internal static IReadOnlyList<DNSServerConfig> DNSServersOfTheMachine(AddressFamily               AddressFamily,
                                                                              Func<NetworkInterface[]>    NetworkInterfaces,
                                                                              Microsoft.Extensions.Logging.ILogger  Logger)
        {

            System.Net.IPAddress[] dnsAddresses;

            for (var read = 1; ; read++)
            {

                // .NET's part only: what Hermod makes of the addresses below is not caught.
                try
                {

                    dnsAddresses = [ .. NetworkInterfaces().
                                            Where     (networkInterface => networkInterface.OperationalStatus == OperationalStatus.Up).
                                            SelectMany(networkInterface => networkInterface.GetIPProperties().DnsAddresses).
                                            Where     (ipAddress        => ipAddress.AddressFamily == AddressFamily) ];

                    break;

                }
                // An interface gone while it was read: the next read does not see it.
                catch (ArgumentException) when (read < ReadsOfTheInterfaces)
                { }
                catch (Exception e) when (e is NetworkInformationException or PlatformNotSupportedException or UnauthorizedAccessException or IOException or ArgumentException)
                {

                    Logger.LogWarning(
                        "The DNS servers of this machine's network configuration could not be read ({ExceptionType}: {Message}); " +
                        "this DNS client asks only those it was given.",
                        e.GetType().Name,
                        e.Message
                    );

                    return [];

                }

            }

            return [ .. dnsAddresses.Select(ipAddress => new DNSServerConfig(
                                                             AddressFamily == AddressFamily.InterNetworkV6
                                                                 ? IPv6Address.From(ipAddress)
                                                                 : IPv4Address.From(ipAddress),
                                                             IPPort.DNS
                                                         )) ];

        }

        /// <summary>
        /// How often the machine's network interfaces are read before a read that keeps failing
        /// with an ArgumentException - interfaces that keep coming and going - counts as a
        /// configuration that cannot be read.
        /// </summary>
        internal const Int32 ReadsOfTheInterfaces = 3;

        #endregion


        #region SetDNSServers(DNSServers)

        /// <summary>
        /// Ask different DNS servers from now on.
        /// </summary>
        /// <remarks>
        /// The set is exchanged rather than edited, so a query that is already
        /// on its way finishes against the servers it was sent to.
        ///
        /// Two things are let go of along with the old servers: the connections
        /// pooled to the ones that are gone, which would otherwise stay open to
        /// a host this client no longer talks to, and the cache, whose answers
        /// were given by servers that are no longer the ones being asked. The
        /// point of naming other servers is usually that the old ones were
        /// answering wrongly, and keeping their answers would hide exactly the
        /// change that was wanted.
        /// </remarks>
        /// <param name="DNSServers">The DNS servers to query from now on.</param>
        public void SetDNSServers(IEnumerable<DNSServerConfig> DNSServers)
        {

            var newServers  = new HashSet<DNSServerConfig>(WithTheirSSH(DNSServers));
            var letGo       = new List<(DNSServerConfig Server, IDNSClientWithEDNS Client)>();

            lock (transportClientsLock)
            {

                var oldServers = currentDNSServers;

                currentDNSServers = newServers;

                // Kept is the connection to a server asked before and still, and shown the same
                // client certificate. One shown another from now on - or none - is asked on a
                // new connection, and so is one that was not asked: what is pooled for it was
                // made by a query still under way when it was let go of.
                foreach (var server in oldServers.Union(newServers))
                {
                    if (!(oldServers.TryGetValue(server, out var before) &&
                          newServers.TryGetValue(server, out var now)    &&
                          SameTLSClientCertificate(before, now)) &&
                        transportClients.TryRemove(server, out var transportClient))
                    {
                        letGo.Add((server, transportClient));
                    }
                }

            }

            foreach (var (server, transportClient) in letGo)
                DisposeOf(server, transportClient);

            // What was answered under the servers as they were is kept for later
            // no more than it is cached: RFC 8767 keeps an answer for when its
            // server does not answer, not for when it is no longer asked, nor for
            // when it is asked under other terms - a server held to another
            // certificate from now on must not go on answering from before.
            staleAnswers.Clear();

            DNSCache.RemoveAll();

        }


        /// <summary>
        /// Close the pooled connection to the given DNS server, where there is
        /// one, so that the next query to it makes a new connection - and a new
        /// handshake, judged by whatever <see cref="RemoteCertificateValidator"/>
        /// says by then.
        /// </summary>
        /// <remarks>
        /// For whoever changed what a server is held to: a connection kept open
        /// from before was judged by what it was held to before, and would go on
        /// being used on the strength of that until it closed by itself.
        /// </remarks>
        /// <param name="DNSServer">The DNS server.</param>
        /// <returns>Whether there was a connection to close.</returns>
        public Boolean CloseConnection(DNSServerConfig DNSServer)
        {

            if (!transportClients.TryRemove(DNSServer, out var transportClient))
                return false;

            DisposeOf(DNSServer, transportClient);

            return true;

        }

        private void DisposeOf(DNSServerConfig     DNSServer,
                               IDNSClientWithEDNS  TransportClient)
        {

            try
            {
                (TransportClient as IDisposable)?.Dispose();
            }
            catch (Exception e)
            {
                logger.LogDebug(
                    "Closing the pooled connection to the DNS server '{DNSServer}' failed: {Message}",
                    DNSServer,
                    e.Message
                );
            }

        }

        #endregion


        #region (private) AddToCache(DomainName, DNSInformation)

        /// <summary>
        /// Add a DNS cache entry.
        /// </summary>
        /// <param name="DomainName">The domain name.</param>
        /// <param name="DNSInformation">The DNS information</param>
        private void AddToCache(DNSServiceName  DomainName,
                                DNSInfo         DNSInformation)
        {

            if (DomainName.IsNullOrEmpty() || DNSInformation is null)
                return;

            DNSCache.Add(
                DomainName,
                DNSInformation
            );

        }

        #endregion

        #region (internal) AttachPush(Answers) / DetachPush(Answers)

        /// <summary>
        /// Let a <see cref="DNSPushWatcher"/> answer the names it has subscriptions for;
        /// false where another one already does.
        /// </summary>
        internal Boolean AttachPush(IDNSPushAnswers Answers)

            => Interlocked.CompareExchange(ref pushAnswers, Answers, null) is null;

        /// <summary>
        /// The <see cref="DNSPushWatcher"/> no longer answers.
        /// </summary>
        internal void DetachPush(IDNSPushAnswers Answers)

            => Interlocked.CompareExchange(ref pushAnswers, null, Answers);

        #endregion

        #region (internal) PushTransportFor(DNSServer) / IsPooled(DNSServer, Transport)

        /// <summary>
        /// The connection this client asks one of its name servers on, for a DNS Push
        /// session to share with the queries (DNS Push for OCPP, decision Q3): over TLS or
        /// SSH, or through a delegate whose protocol carries a DSO session as well (OCPP);
        /// null for another transport, or a server this client does not ask (any more).
        /// </summary>
        internal IDNSClientWithEDNS? PushTransportFor(DNSServerConfig DNSServer)

            => !disposedValue                                              &&
               CarriesDSO(DNSServer)                                       &&
               DNSServers.Contains(DNSServer)
                   ? GetOrCreateTransportClient(DNSServer, DNSServer.QueryTimeout ?? QueryTimeout)
                   : null;

        /// <summary>
        /// A connection of its own to the port of DNS Push of one of this client's name
        /// servers over TLS, whose certificate is checked as on the connection for queries;
        /// null for another transport, or a server this client does not ask (any more). It
        /// shows the client certificate of the configuration given: <see cref="AsAskedNow"/>
        /// says which that is now.
        /// </summary>
        internal DNSTLSClient? PushTransportOnPort(DNSServerConfig  DNSServer,
                                                   IPPort           Port)

            => !disposedValue                              &&
               DNSServer.Transport == DNSTransport.TLS     &&
               DNSServers.Contains(DNSServer)
                   ? new DNSTLSClient(
                         AddressOf(DNSServer),
                         Port,
                         QueryTimeout:                DNSServer.QueryTimeout ?? QueryTimeout,
                         RemoteCertificateValidator:  (sender, certificate, chain, client, policyErrors) => ValidateServerCertificate(DNSServer, certificate, chain, policyErrors),
                         ClientCertificateChain:      DNSServer.TLSClientCertificateChain,
                         LoggerFactory:               loggerFactory
                     )
                   : null;

        /// <summary>
        /// The given server as it is asked now. Which server it is says nothing of the client
        /// certificate it is shown, nor of how its SSH connection is had: whoever took the
        /// server from <see cref="DNSServers"/> before those were exchanged still has the ones
        /// from before.
        /// </summary>
        internal DNSServerConfig AsAskedNow(DNSServerConfig DNSServer)

            => currentDNSServers.TryGetValue(DNSServer, out var now)
                   ? now
                   : DNSServer;

        /// <summary>
        /// Whether the given server is shown the client certificate it says, now: false once it
        /// is shown another, or none.
        /// </summary>
        internal Boolean IsShownTheCertificateOf(DNSServerConfig DNSServer)

            => SameTLSClientCertificate(DNSServer, AsAskedNow(DNSServer));

        /// <summary>
        /// Whether a DNS Push session can be had with the given name server: over TLS or SSH, or
        /// through a delegate that carries DSO.
        /// </summary>
        internal static Boolean CarriesDSO(DNSServerConfig DNSServer)

            => DNSServer.Transport is DNSTransport.TLS or DNSTransport.SSH ||
               (DNSServer.Transport == DNSTransport.Delegated && DNSServer.Delegate?.DSO is not null);

        /// <summary>
        /// Whether the given connection is still the one this client asks the name server
        /// on: not let go of by <see cref="SetDNSServers"/> or <see cref="CloseConnection"/>.
        /// </summary>
        internal Boolean IsPooled(DNSServerConfig  DNSServer,
                                  Object           Transport)

            => !disposedValue                                              &&
               DNSServers.Contains(DNSServer)                              &&
               transportClients.TryGetValue(DNSServer, out var pooled)     &&
               ReferenceEquals(pooled, Transport);

        #endregion

        #region RemoveFromCache(DomainName)

        /// <summary>
        /// Remove a cached DNS entry by its domain name.
        /// Useful when HTTP clients encounter errors indicating
        /// stale DNS entries (e.g. AWS endpoint changes).
        /// </summary>
        /// <param name="DomainName">The domain name to remove from cache.</param>
        public Boolean RemoveFromCache(DomainName DomainName)

            => DNSCache.Remove(DomainName);

        /// <summary>
        /// Remove a cached DNS entry by its DNS service name.
        /// Useful when HTTP clients encounter errors indicating
        /// stale DNS entries (e.g. AWS endpoint changes).
        /// </summary>
        /// <param name="DNSServiceName">The DNS service name to remove from cache.</param>
        public Boolean RemoveFromCache(DNSServiceName DNSServiceName)

            => DNSCache.Remove(DNSServiceName);

        #endregion



        [LoggerMessage(Level   = LogLevel.Debug,
                       Message = "Querying DNS for '{DNSServiceName}' with record types '{RecordTypes}' and a timeout of {Timeout}ms")]
        public partial void LogDNSResolution(String DNSServiceName, String RecordTypes, Double Timeout);

        [LoggerMessage(Level   = LogLevel.Debug,
                       Message = "Querying DNS for '{DNSServiceName}' with record types '{RecordTypes}' => '{Answers}', runtime: {Runtime}ms")]
        public partial void LogDNSResponse(String DNSServiceName, String RecordTypes, String Answers, Double Runtime);


        #region Query (DomainName,     ResourceRecordTypes, Timeout = null, RecursionDesired = null, ForceUpdate = false, ...)

        /// <summary>
        /// Query the configured DNS server(s) for the specified domain name and resource record types.
        /// </summary>
        /// <param name="DomainName">The domain name to query.</param>
        /// <param name="ResourceRecordTypes">An enumeration of DNS resource record types to query for (e.g. A, AAAA, CNAME). Use 'Any' to query for all types.</param>
        /// <param name="Timeout">An optional timeout for this query. If not specified, the client's default QueryTimeout will be used.</param>
        /// <param name="RecursionDesired">Whether to set the Recursion Desired flag in the DNS query. If not specified, the client's default RecursionDesired setting will be used (default: true).</param>
        /// <param name="ForceUpdate">Whether to force an upstream DNS query and update the DNS cache with the response. Default: false.</param>
        /// <param name="CancellationToken">An optional cancellation token to cancel the query.</param>
        public Task<DNSInfo> Query(DomainName                           DomainName,
                                   IEnumerable<DNSResourceRecordTypes>  ResourceRecordTypes,
                                   TimeSpan?                            Timeout             = null,
                                   Boolean?                             RecursionDesired    = null,
                                   Boolean?                             ForceUpdate         = false,
                                   CancellationToken                    CancellationToken   = default)

            => Query(
                   DNSServiceName.Parse(DomainName.FullName),
                   ResourceRecordTypes,
                   Timeout,
                   RecursionDesired,
                   ForceUpdate,
                   CancellationToken
               );

        #endregion

        #region Query (DNSServiceName, ResourceRecordTypes, Timeout = null, RecursionDesired = null, ForceUpdate = false, ...)

        /// <summary>
        /// Query the configured DNS server(s) for the specified DNS service name and resource record types.
        /// </summary>
        /// <param name="DNSServiceName">The DNS service name to query.</param>
        /// <param name="ResourceRecordTypes">An enumeration of DNS resource record types to query for (e.g. SRV, SVCB, HTTPS). Use 'Any' to query for all types.</param>
        /// <param name="Timeout">An optional timeout for this query, for every server it asks. If not specified, each server is given its own QueryTimeout, and one without the client's QueryTimeout.</param>
        /// <param name="RecursionDesired">Whether to set the Recursion Desired flag in the DNS query. If not specified, the client's default RecursionDesired setting will be used (default: true).</param>
        /// <param name="ForceUpdate">Whether to force an upstream DNS query and update the DNS cache with the response. Default: false.</param>
        /// <param name="CancellationToken">An optional cancellation token to cancel the query.</param>
        public Task<DNSInfo> Query(DNSServiceName                       DNSServiceName,
                                   IEnumerable<DNSResourceRecordTypes>  ResourceRecordTypes,
                                   TimeSpan?                            Timeout             = null,
                                   Boolean?                             RecursionDesired    = null,
                                   Boolean?                             ForceUpdate         = false,
                                   CancellationToken                    CancellationToken   = default)

            => Query(DNSServiceName,
                     ResourceRecordTypes,
                     Timeout,
                     RecursionDesired,
                     ForceUpdate,
                     Chase:  null,
                     CancellationToken);

        #endregion

        #region (private) Query (DNSServiceName, ResourceRecordTypes, ..., ChainVisited, HopsLeft, ...)

        /// <summary>
        /// The body of <see cref="Query(DNSServiceName, IEnumerable{DNSResourceRecordTypes}, TimeSpan?, Boolean?, Boolean?, CancellationToken)"/>,
        /// carrying the state of an alias chain being followed.
        /// </summary>
        /// <param name="Chase">
        /// The alias chase this call is part of, or null to begin one. Following an alias
        /// is a fresh call of this method, so neither the set of names already asked
        /// about nor what is left of the budget can live in a local: a set created here
        /// is created again at every hop and could never hold more than the two names one
        /// hop knows about, which is why a self-referential alias was caught and two
        /// aliases pointing at each other were not.
        /// </param>
        private async Task<DNSInfo> Query(DNSServiceName                       DNSServiceName,
                                          IEnumerable<DNSResourceRecordTypes>  ResourceRecordTypes,
                                          TimeSpan?                            Timeout,
                                          Boolean?                             RecursionDesired,
                                          Boolean?                             ForceUpdate,
                                          AliasChase?                          Chase,
                                          CancellationToken                    CancellationToken)
        {

            var effectiveTimeout = Timeout ?? QueryTimeout;

            // Resolved once, and used both for the query that goes out and for the
            // answers this method builds itself. RFC 1035 §4.1.1 makes RD a request the
            // querier makes and the responder copies back, so the field records what
            // the caller asked for - the one thing about the exchange this code knows
            // for certain, being the thing that was asked. Three sites below wrote a
            // literal instead, so a caller that switched recursion off was told it had
            // asked for it.
            var recursionAsked   = RecursionDesired ?? this.RecursionDesired ?? true;

            // Taken once, because SetDNSServers may exchange them while this
            // query runs: one list for the whole query is what makes "the
            // servers it started with" a true statement rather than a hope.
            var dnsServers       = DNSServers;

            #region Initial checks

            var stopWatch = Stopwatch.StartNew();

            // RFC 6761 §6.3 and §6.4: a localhost name and an "invalid" name are answered here and sent
            // to no server - before the cache, whose entry for "localhost." covers neither the names below
            // it nor a type other than A and AAAA, and which a client may have none of, look past, or have
            // emptied with SetDNSServers. Before the list of servers, too, because none is needed. So is a
            // .onion name (RFC 7686 §2).
            if (DNSServiceName.IsNotNullOrEmpty() &&
                SpecialUseNames.TryAnswer(DNSServiceName,
                                          ResourceRecordTypes,
                                          recursionAsked,
                                          effectiveTimeout,
                                          stopWatch.Elapsed,
                                          false,
                                          out var specialUseAnswer))
            {
                return specialUseAnswer;
            }

            // RFC 6762 §22.1, item 3: a link-local name is not sent to the servers - but what the cache
            // holds for one, an application put there, as it would into a hosts file, and the cache
            // answers it below. Only what the cache does not answer is NXDOMAIN, and that needs no server.
            var keepsLinkLocalName = DNSServiceName.IsNotNullOrEmpty() &&
                                     !SendLinkLocalNamesToServers   &&
                                     SpecialUseNames.IsLinkLocal(DNSServiceName);

            if (DNSServiceName.IsNullOrEmpty() || (dnsServers.Count == 0 && !keepsLinkLocalName))
                return new DNSInfo(

                           Origin:                 new DNSServerConfig(
                                                       IPv4Address.Localhost,
                                                       IPPort.DNS
                                                   ),
                           QueryId:                0,
                           IsAuthoritativeAnswer:  false,
                           IsTruncated:            false,
                           RecursionDesired:       recursionAsked,
                           RecursionAvailable:     false,
                           ResponseCode:           DNSResponseCodes.ServerFailure,
                           Answers:                [],
                           Authorities:            [],
                           AdditionalRecords:      [],
                           IsValid:                false,
                           IsTimeout:              false,
                           Timeout:                effectiveTimeout,

                           Runtime:                TimeSpan.Zero

                       );

            // Distinct, because asking the same server twice for the same
            // type in the same breath cannot produce a second answer.
            var resourceRecordTypes = ResourceRecordTypes.Distinct().ToList();

            if (resourceRecordTypes.Count == 0)
                resourceRecordTypes = [ DNSResourceRecordTypes.Any ];

            #endregion

            #region More than one record type is more than one query

            // RFC 9619 §4, updating RFC 1035: "A DNS message with OPCODE = 0
            // MUST NOT include a QDCOUNT parameter whose value is greater than
            // 1." Before it, RFC 1035 §4.1.2 seemed to allow several questions,
            // and in practice none were answered: a responder has one RCODE and
            // one authority section to give and no way to say "yes to this
            // question, no to that one", so the query was dropped and the caller
            // waited out the whole timeout to be handed nothing. Now the server
            // answers FORMERR, which is quicker and the same nothing.
            //
            // That is what asking for A and AAAA together did here - the most
            // ordinary pair there is, and the one this client picks by itself
            // when a caller says "resolve this". One question per query, then,
            // run together and put back together below.
            //
            // The timeout goes on as it was given, and not as it is used here:
            // one that none was given for gives every server its own below.
            if (resourceRecordTypes.Count > 1)
                return await QueryEachTypeAsync(
                                 DNSServiceName,
                                 resourceRecordTypes,
                                 Timeout,
                                 RecursionDesired,
                                 ForceUpdate,
                                 stopWatch,
                                 CancellationToken
                             ).ConfigureAwait(false);

            #endregion

            logger.LogDebug(
                "Querying DNS for '{DNSServiceName}' with record types '{RecordTypes}' and a timeout of {Timeout}ms",
                DNSServiceName,
                resourceRecordTypes.AggregateWith(", "),
                effectiveTimeout.TotalMilliseconds
            );

            //LogDNSResolution(
            //    DNSServiceName.     ToString(),
            //    resourceRecordTypes.AggregateWith(", "),
            //    Math.Round(effectiveTimeout.TotalMilliseconds, 2)
            //);

            #region Try to get answers from a DNS Push subscription

            // A name a push server keeps this client up to date about (RFC 8765 §6.3.1:
            // its records do not age while subscribed) is answered with what was pushed,
            // ahead of the cache. Not to a client that wants DNSSEC records: a PUSH
            // carries no signatures, and is only an invalidation to a validating client.
            if (UseCache && !(ForceUpdate ?? false) && !DnssecOK &&
                pushAnswers is IDNSPushAnswers push &&
                push.TryAnswer(DNSServiceName, resourceRecordTypes[0], recursionAsked, effectiveTimeout, stopWatch.Elapsed, out var pushedAnswer))
            {

                logger.LogDebug(
                    "DNS Push subscription answers '{DNSServiceName}' with {AnswerCount} record(s)",
                    DNSServiceName,
                    pushedAnswer.Answers.Count()
                );

                return pushedAnswer;

            }

            #endregion

            #region Try to get answers from the DNS cache

            if (UseCache && !(ForceUpdate ?? false) &&
                DNSCache.TryGetDNSInfo(DNSServiceName, out var cachedResults))
            {

                // Return cached negative responses (NXDOMAIN, Refused)
                if (cachedResults.ResponseCode is DNSResponseCodes.NameError or
                                                    DNSResponseCodes.Refused)
                {
                    logger.LogDebug(
                        "DNS cache hit for '{DNSServiceName}' with negative response {ResponseCode}",
                        DNSServiceName,
                        cachedResults.ResponseCode
                    );

                    return cachedResults;
                }

                // Check per-type NODATA cache: if all requested types are cached as NODATA,
                // return the cached result without hitting the network.
                //
                // The NODATA response itself, where it was kept: the entry for the
                // name is whatever response for it was cached last, and that is
                // often a positive answer for another type. Handed out for a NODATA
                // hit, it lost the authority section, and with it the signed NSEC
                // proof — the DS query of an unsigned delegation, which a validator
                // reads the proof from, came back without one from the second
                // lookup on, and a proven insecure zone turned Bogus.
                if (resourceRecordTypes.All(type => DNSCache.IsNoData(DNSServiceName, type)))
                {
                    logger.LogDebug(
                        "DNS cache hit for '{DNSServiceName}' with NODATA for record types '{RecordTypes}'",
                        DNSServiceName,
                        resourceRecordTypes.AggregateWith(", ")
                    );

                    return resourceRecordTypes.Count == 1 &&
                           DNSCache.TryGetNoData(DNSServiceName, resourceRecordTypes[0], out var noDataResponse) &&
                           noDataResponse is not null
                               ? noDataResponse
                               : cachedResults;
                }

                // The RRset asked for, with its signatures and the aliases leading
                // to it - and not the entry for the name, which holds every RRset
                // cached under it. Handed out whole, it answered a question for an
                // address with the zone's DNSKEY and DS as well, once a validator
                // had fetched those: an answer section of A, RRSIG(A), DNSKEY,
                // RRSIG(DNSKEY), DS and RRSIG(DS) for "ietf.org A".
                //
                // Some load balancers have shorter timeouts for CNAME records than
                // for A/AAAA records, yet the CNAME must be alive for the address
                // behind it to be used: an expired link of the chain is a miss.
                if (DNSCache.TryGetAnswer(DNSServiceName, resourceRecordTypes[0], out var cachedAnswer))
                {
                    logger.LogDebug(
                        "DNS cache hit for '{DNSServiceName}' with {AnswerCount} matching answer(s)",
                        DNSServiceName,
                        cachedAnswer.Answers.Count()
                    );

                    return cachedAnswer;
                }

                logger.LogDebug(
                    "DNS cache entry for '{DNSServiceName}' did not contain fresh answers for record types '{RecordTypes}'",
                    DNSServiceName,
                    resourceRecordTypes.AggregateWith(", ")
                );

            }

            // A NODATA kept for every type asked, and nothing else for the name:
            // the NODATA cache is keyed by name and type, and an entry for the
            // name is not what makes it true. It was only looked at above, where
            // the cache held an entry for the name as well - which a NODATA this
            // client was answered with brings along, and one put into the cache
            // by an application does not. The servers were asked instead, and a
            // name whose addresses the cache said there were none of waited for
            // them - 20 s for one with none to answer.
            else if (UseCache && !(ForceUpdate ?? false) &&
                     resourceRecordTypes.All(type => DNSCache.IsNoData(DNSServiceName, type)))
            {

                logger.LogDebug(
                    "DNS cache hit for '{DNSServiceName}' with NODATA for record types '{RecordTypes}', and no entry for the name",
                    DNSServiceName,
                    resourceRecordTypes.AggregateWith(", ")
                );

                if (resourceRecordTypes.Count == 1 &&
                    DNSCache.TryGetNoData(DNSServiceName, resourceRecordTypes[0], out var keptNoData) &&
                    keptNoData is not null)
                {
                    return keptNoData;
                }

                return new DNSInfo(

                           Origin:                 dnsServers.Count > 0
                                                       ? dnsServers.First()
                                                       : new DNSServerConfig(
                                                             IPv4Address.Localhost,
                                                             IPPort.DNS
                                                         ),
                           QueryId:                0,
                           IsAuthoritativeAnswer:  false,
                           IsTruncated:            false,
                           RecursionDesired:       recursionAsked,
                           RecursionAvailable:     false,
                           ResponseCode:           DNSResponseCodes.NoError,
                           Answers:                [],
                           Authorities:            [],
                           AdditionalRecords:      [],
                           IsValid:                true,
                           IsTimeout:              false,
                           Timeout:                effectiveTimeout,

                           Runtime:                stopWatch.Elapsed

                       );

            }

            #endregion

            // RFC 6762 §22.1, item 3: what the cache did not answer for a link-local name is not sent to a
            // unicast server, but answered NXDOMAIN, as item 4 has a caching server answer it.
            if (keepsLinkLocalName &&
                SpecialUseNames.TryAnswer(DNSServiceName,
                                          resourceRecordTypes,
                                          recursionAsked,
                                          effectiveTimeout,
                                          stopWatch.Elapsed,
                                          true,
                                          out var linkLocalAnswer))
            {
                return linkLocalAnswer;
            }

            // RFC 8198: Aggressive NSEC caching — check if the queried name
            // falls within a known NSEC range, proving non-existence.
            //
            // The zone is not guessed from the shape of the name. It used to be
            // taken as "the last three labels", which is right for a.example.com
            // and wrong for everything under a longer or shorter zone cut; the
            // cache then answered from the wrong zone's ranges, or missed. The
            // lookup now tries every ancestor of the name as a zone, which is
            // what "which zone holds this name" actually means when you do not
            // yet know the answer.
            if (DNSCache.IsNameNegativelyCachedByNSEC(DNSServiceName.ToString()))
            {
                logger.LogDebug(
                    "DNS NSEC cache proves non-existence for '{DNSServiceName}'",
                    DNSServiceName
                );

                return new DNSInfo(

                           Origin:                 dnsServers.First(),
                           QueryId:                0,
                           IsAuthoritativeAnswer:  false,
                           IsTruncated:            false,
                           RecursionDesired:       recursionAsked,
                           RecursionAvailable:     false,
                           ResponseCode:           DNSResponseCodes.NameError,
                           Answers:                [],
                           Authorities:            [],
                           AdditionalRecords:      [],
                           IsValid:                true,
                           IsTimeout:              false,
                           Timeout:                effectiveTimeout,

                            Runtime:                stopWatch.Elapsed

                        );
            }


            // Build the EDNS options list.
            // Per-server cookies are injected in QueryDNSServerAsync()
            // because they differ per server endpoint.
            var dnsQuery = DNSPacket.Query(
                               DNSServiceName,
                               UDPPayloadSize,
                               recursionAsked,
                               EDNSOptions.Count > 0 ? EDNSOptions : null,
                               [.. resourceRecordTypes]
                           );

            #region Query all DNS server(s) in parallel...

            using var raceCTS = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);

            logger.LogTrace(
                "Dispatching DNS query for '{DNSServiceName}' to {ServerCount} server(s)",
                DNSServiceName,
                dnsServers.Count
            );

            // Each server for as long as it may take: what this query was
            // given, or else the server's own timeout, or else the client's.
            // Every server used to be raced for the client's - measured on a
            // WWCP node, two name servers that never answer, configured at
            // three seconds each, kept a lookup waiting ten, and the timeout a
            // DNSServerConfig carries was read by nobody.
            var allDNSServerRequests = dnsServers.Select(dnsServer =>

                QueryDNSServerAsync(dnsServer, dnsQuery, Timeout ?? dnsServer.QueryTimeout ?? QueryTimeout, raceCTS.Token)

            ).ToList();

            #endregion


            DNSInfo? firstResponse = null;

            if (allDNSServerRequests.Count != 0)
            {

                do
                {

                    try
                    {

                        var firstResponseTask = await Task.WhenAny(allDNSServerRequests).
                                                          ConfigureAwait(false);

                        allDNSServerRequests.Remove(firstResponseTask);

                        firstResponse = await firstResponseTask.
                                                ConfigureAwait(false);

                        if (CancellationToken.IsCancellationRequested)
                            throw new OperationCanceledException(CancellationToken);

                        // RFC 8198: cache the NSEC records from the authority
                        // section, so one proven gap can answer for every name
                        // inside it.
                        //
                        // §3 permits this only for records that have been
                        // DNSSEC-validated, and that condition is the whole
                        // safety argument. An NSEC taken on trust is a licence
                        // to deny a range of names: an off-path attacker who
                        // lands a single forged response suppresses everything
                        // in that range for the TTL, without having to win a
                        // race against any particular query. Caching first and
                        // validating never is strictly worse than not caching.
                        //
                        // Hermod's client does not validate inline — that is the
                        // caller's job, via DNSSECValidator — so DNSSECStatus is
                        // normally null here and this path stays dormant. It is
                        // meant to: dormant is the correct state for a feature
                        // whose precondition is not met, and the alternative was
                        // an unauthenticated denial cache.
                        if (firstResponse?.DNSSECStatus == DNSSECValidationResult.Secure)
                        {

                            var nsecRecords = firstResponse.Authorities.OfType<NSEC>().ToList();

                            if (nsecRecords.Count > 0)
                            {

                                // The zone comes from the SOA the responder put
                                // in the authority section — it is the zone that
                                // answered — rather than from counting labels of
                                // the query name, which cannot find a zone cut.
                                var soa      = firstResponse.Authorities.OfType<SOA>().FirstOrDefault();
                                var respZone = soa?.DomainName.ToString();

                                if (respZone is not null)
                                {

                                    var nsecTTL = soa?.TimeToLive ?? DNSCache.DefaultNegativeCacheTTL;

                                    foreach (var nsec in nsecRecords)
                                        DNSCache.AddNSECRange(respZone, nsec, nsecTTL);

                                }

                            }

                        }

                        if (firstResponse?.ResponseCode == DNSResponseCodes.NoError)
                        {

                            if (firstResponse.Answers.Any())
                            {

                                foreach (var domainNameGroup in firstResponse.Answers.GroupBy(group => group.DomainName))
                                {
                                    AddToCache(
                                        domainNameGroup.Key,
                                        firstResponse
                                    );
                                }

                            }
                            // NODATA: NoError but zero answers, and an SOA in the authority
                            // section. RFC 2308 §2.2: "It is possible to distinguish between
                            // a NODATA and a referral response by the presence of a SOA record
                            // in the authority section", and §5: "Negative responses without
                            // SOA records SHOULD NOT be cached". A referral is NoError with
                            // zero answers too, and kept as NODATA it would answer for a name
                            // whose data is merely served elsewhere - since the NODATA cache
                            // answers on its own, without the entry for the name the cache
                            // never made of a response without an SOA. And one that was
                            // truncated does not say that there was no answer.
                            else if (!firstResponse.IsTruncated &&
                                     firstResponse.Authorities.OfType<SOA>().Any())
                            {

                                // Cached per (domain, type), so that a NODATA for AAAA does not
                                // suppress valid A records. RFC 2308 §4 sets the lifetime from
                                // min(SOA MINIMUM, SOA TTL); reading only the record's TTL
                                // ignores the MINIMUM field that RFC 2308 repurposed for
                                // precisely this.
                                var noDataTTL = DNSCache.ComputeNegativeCacheTTL(firstResponse);

                                foreach (var recordType in resourceRecordTypes)
                                {
                                    DNSCache.AddNoData(
                                        DNSServiceName,
                                        recordType,
                                        noDataTTL,
                                        firstResponse
                                    );
                                }

                                // Also cache the response itself so the cache lookup
                                // has something to return for NODATA hits.
                                AddToCache(
                                    DNSServiceName,
                                    firstResponse
                                );

                            }

                            break;

                        }

                        if (firstResponse?.ResponseCode is DNSResponseCodes.NameError or
                                                            DNSResponseCodes.Refused)
                        {

                            AddToCache(
                                DNSServiceName,
                                firstResponse
                            );

                            break;

                        }

                    }
                    catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (OperationCanceledException)
                    {
                        // Race-cancel from the linked raceCTS — expected when
                        // another DNS server already returned a valid response.
                        // Silently ignore; nobody is awaiting this task anymore.
                    }
                    catch (Exception e)
                    {
                        logger.LogWarning(
                            e,
                            "DNS query for '{DNSServiceName}' failed while awaiting a DNS server response",
                            DNSServiceName
                        );
                    }

                }
                while (allDNSServerRequests.Count > 0);

                // Cancel remaining in-flight requests
                await raceCTS.CancelAsync().ConfigureAwait(false);

            }

            #region Follow CNAME / DNAME chains

            // Many authoritative DNS servers return only a CNAME record when
            // the queried name is an alias, without including the final A/AAAA
            // records in the answer section.  When FollowCNAMEs is enabled,
            // we iteratively resolve the CNAME target until we either receive
            // the originally requested record types or hit the depth limit.
            //
            // RFC 6672 (DNAME): A DNAME record provides redirection for an
            // entire subtree.  When the answer contains a DNAME but no CNAME,
            // we synthesize the rewritten name and continue the chase.

            if (FollowCNAMEs && firstResponse is not null &&
                firstResponse.ResponseCode == DNSResponseCodes.NoError &&
                firstResponse.Answers.Any())
            {

                // Only chase if:
                //  1) The answer section contains CNAME(s) or DNAME(s)
                //  2) But does NOT contain any record of the originally requested type(s)
                //     (i.e. the resolver didn't already inline the final answer)
                var requestedTypesSet  = new HashSet<DNSResourceRecordTypes>(resourceRecordTypes);

                // "Any" matches everything — no chase needed
                if (!requestedTypesSet.Contains(DNSResourceRecordTypes.Any) &&
                    !requestedTypesSet.Contains(DNSResourceRecordTypes.CNAME))
                {

                    var hasRequestedType  = firstResponse.Answers.Any(rr => requestedTypesSet.Contains(rr.Type));

                    if (!hasRequestedType)
                    {

                        var allAnswers        = new List<IDNSResourceRecord>(firstResponse.Answers);
                        var currentResponse   = firstResponse;
                        var currentName       = DNSServiceName.ToString();

                        // The chain's, not this call's. Anything made here is made again
                        // at every hop, and a chain is what has to be remembered.
                        var chase             = Chase ?? new AliasChase(MaxCNAMEFollows);

                        chase.Visited.Add(currentName);

                        // One counter for the descent, spent by whichever call takes the
                        // hop. Handing a budget down by value bounds the recursion without
                        // bounding the work: each call would get its own allowance, and a
                        // chain of eight names would cost 2^8 queries rather than eight.
                        while (chase.HopsLeft > 0)
                        {

                            // First check for CNAME
                            var cnameTarget = currentResponse.Answers.
                                                  OfType<CNAME>().
                                                  Select(cname => cname.CName.FullName).
                                                  LastOrDefault();

                            // RFC 6672: If no CNAME, check for DNAME and synthesize the rewritten name.
                            //
                            // The substitution is the same one the authoritative
                            // side performs, and it is shared rather than repeated:
                            // it is defined on *labels* (§2.2, "the suffix labels
                            // of the name being sought"), and a second
                            // implementation of it here is a second chance to
                            // compare the two names as strings instead.
                            //
                            // Which is what this did. A string suffix match finds
                            // boundaries inside a label, so a DNAME at
                            // "old.example." matched "notold.example." — a
                            // different name, quite possibly somebody else's — and
                            // rewrote it to "notnew.example."; and it matched the
                            // owner name itself with an empty prefix, redirecting
                            // the one name §2.3 exempts. Neither had any length
                            // check behind it, so an over-long result left the
                            // resolver throwing out of the chase rather than
                            // answering.
                            if (cnameTarget is null)
                            {

                                var dname = currentResponse.Answers.
                                                OfType<DNAME>().
                                                LastOrDefault();

                                if (dname is not null &&
                                    DNSServiceName.TryParse(currentName, out var currentServiceName, out _) &&
                                    DNAME.TrySubstitute(
                                        currentServiceName,
                                        dname.DomainName,
                                        dname.Target,
                                        out var rewritten
                                    ) == DNAMESubstitution.Redirected &&
                                    rewritten is not null)
                                {
                                    cnameTarget = rewritten.FullName;
                                }

                            }

                            if (cnameTarget is null || !chase.Visited.Add(cnameTarget))
                                break;   // No CNAME/DNAME or loop detected

                            chase.HopsLeft--;
                            currentName = cnameTarget;

                            // The chase travels with the hop. Without it this call is where
                            // the bound stopped applying: RFC 1034 §5.2.2 asks for "alias
                            // loops ... caught and an error condition passed back to the
                            // client", and a two-name cycle was followed for as long as the
                            // peer was willing to answer.
                            var followUpResponse = await Query(
                                                             DNSServiceName.Parse(cnameTarget),
                                                             resourceRecordTypes,
                                                             Timeout,
                                                             RecursionDesired,
                                                             ForceUpdate,
                                                             Chase:  chase,
                                                             CancellationToken
                                                         ).ConfigureAwait(false);

                            if (followUpResponse.ResponseCode != DNSResponseCodes.NoError ||
                                !followUpResponse.Answers.Any())
                            {
                                // NXDOMAIN / error on the target — stop chasing
                                currentResponse = followUpResponse;
                                break;
                            }

                            allAnswers.AddRange(followUpResponse.Answers);
                            currentResponse = followUpResponse;

                            // Check whether we now have the requested record type(s)
                            if (followUpResponse.Answers.Any(rr => requestedTypesSet.Contains(rr.Type)))
                                break;

                        }

                        // Build a merged response with the full CNAME/DNAME chain + final records
                        firstResponse = new DNSInfo(

                                            Origin:                 currentResponse.Origin,
                                            QueryId:                currentResponse.QueryId,
                                            IsAuthoritativeAnswer:  currentResponse.AuthoritativeAnswer,
                                            IsTruncated:            currentResponse.IsTruncated,
                                            RecursionDesired:       currentResponse.RecursionRequested,
                                            RecursionAvailable:     currentResponse.RecursionAvailable,
                                            ResponseCode:           currentResponse.ResponseCode,
                                            Answers:                allAnswers,
                                            Authorities:            currentResponse.Authorities,
                                            AdditionalRecords:      currentResponse.AdditionalRecords,
                                            IsValid:                currentResponse.IsValid,
                                            IsTimeout:              currentResponse.IsTimeout,
                                            Timeout:                currentResponse.Timeout,

                                            Runtime:                stopWatch.Elapsed

                                        );

                        // Cache the merged response under the original name
                        AddToCache(
                            DNSServiceName,
                            firstResponse
                        );

                    }

                }

            }

            #endregion


            #region Serve stale (RFC 8767)

            if (firstResponse is { IsValid: true, IsTimeout: false, IsStale: false, ResponseCode: DNSResponseCodes.NoError } &&
                firstResponse.Answers.Any())
            {
                KeepForStale(DNSServiceName, resourceRecordTypes[0], firstResponse);
            }

            // RFC 8767 §4: a NoError and an NXDomain both "MUST be considered to have
            // refreshed the data", and what they took back is not served again. An
            // NXDomain is for the name, whatever type was asked for (RFC 2308 §5).
            else if (firstResponse is { IsValid: true, IsTimeout: false, ResponseCode: DNSResponseCodes.NameError })
                ForgetStale(DNSServiceName);

            // A NODATA, told from a referral by its AA bit or its SOA (RFC 2308 §2.2).
            else if (firstResponse is { IsValid: true, IsTimeout: false, IsTruncated: false, ResponseCode: DNSResponseCodes.NoError } &&
                     (firstResponse.AuthoritativeAnswer || firstResponse.Authorities.OfType<SOA>().Any()))
            {
                ForgetStale(DNSServiceName, resourceRecordTypes[0]);
            }

            else if (NoServerAnswered(firstResponse) &&
                     TryStale(DNSServiceName, resourceRecordTypes[0], stopWatch.Elapsed, out var stale))
            {

                logger.LogDebug(
                    "No DNS server answered for '{DNSServiceName}' ({RecordType}): a stale answer is served",
                    DNSServiceName,
                    resourceRecordTypes[0]
                );

                return stale;

            }

            #endregion

            var response = firstResponse ?? new DNSInfo(

                                                Origin:                 new DNSServerConfig(
                                                                             IPv4Address.Localhost,
                                                                             IPPort.DNS
                                                                        ),
                                                QueryId:                0,
                                                IsAuthoritativeAnswer:  false,
                                                IsTruncated:            false,
                                                RecursionDesired:       recursionAsked,
                                                RecursionAvailable:     false,
                                                ResponseCode:           DNSResponseCodes.ServerFailure,
                                                Answers:                [],
                                                Authorities:            [],
                                                AdditionalRecords:      [],
                                                IsValid:                false,
                                                IsTimeout:              false,
                                                Timeout:                effectiveTimeout,

                                                Runtime:                stopWatch.Elapsed

                                            );

            //LogDNSResponse(
            //    DNSServiceName.     ToString(),
            //    resourceRecordTypes.AggregateWith(", "),
            //    response.Answers.   AggregateWith(", "),
            //    Math.Round(effectiveTimeout.TotalMilliseconds, 2)
            //);

            logger.LogDebug(
                "Querying DNS for '{DNSServiceName}' with record types '{RecordTypes}' => '{Answers}', runtime: {Runtime}ms",
                DNSServiceName,
                resourceRecordTypes.AggregateWith(", "),
                response.Answers.   AggregateWith(", "),
                stopWatch.Elapsed.TotalMilliseconds
            );

            return response;

        }

        #endregion



        #region (private) KeepForStale(DNSServiceName, Type, Response) / ForgetStale(...) / TryStale(...) / NoServerAnswered(Response)

        private static String StaleKeyOf(DNSServiceName          DNSServiceName,
                                         DNSResourceRecordTypes  Type)

            => $"{DNSServiceName}|{(UInt16) Type}";

        /// <summary>
        /// Keep a good answer for serving stale, where this client serves stale at all - and
        /// caches at all: serving stale is a cache's (RFC 8767), and a client told to use no
        /// cache keeps nothing for later, not even for when no name server answers.
        /// </summary>
        private void KeepForStale(DNSServiceName          DNSServiceName,
                                  DNSResourceRecordTypes  Type,
                                  DNSInfo                 Response)
        {

            if (ServeStale <= TimeSpan.Zero || !UseCache)
                return;

            // A part of a set is not cached (RFC 1035 §7.4), and so not kept either.
            // It takes nothing back: what was kept before it stays.
            if (Response.IsTruncated)
                return;

            var timeToLive = Response.Answers.Min(record => record.TimeToLive);

            // "Zero values are interpreted to mean that the RR can only be used for the
            // transaction in progress, and should not be cached" (RFC 8767 §4). It is
            // an answer all the same, and what it replaced is not served again.
            if (timeToLive <= TimeSpan.Zero)
            {
                ForgetStale(DNSServiceName, Type);
                return;
            }

            var now = Timestamp.Now;

            if (staleAnswers.Count >= MaxStaleAnswers)
            {

                foreach (var old in staleAnswers.Where(stale => stale.Value.Expired + ServeStale < now).ToArray())
                    staleAnswers.TryRemove(old.Key, out _);

                if (staleAnswers.Count >= MaxStaleAnswers)
                    return;

            }

            staleAnswers[StaleKeyOf(DNSServiceName, Type)] = (Response,
                                                              now + timeToLive);

        }

        /// <summary>
        /// Forget the answer kept for the given name and type, or those for every type of the
        /// name: a name server said that there is none any more.
        /// </summary>
        internal void ForgetStale(DNSServiceName           DNSServiceName,
                                  DNSResourceRecordTypes?  Type   = null)
        {

            if (Type.HasValue)
            {
                staleAnswers.TryRemove(StaleKeyOf(DNSServiceName, Type.Value), out _);
                return;
            }

            if (staleAnswers.IsEmpty)
                return;

            var everyType = $"{DNSServiceName}|";

            foreach (var kept in staleAnswers)
                if (kept.Key.StartsWith(everyType, StringComparison.OrdinalIgnoreCase))
                    staleAnswers.TryRemove(kept.Key, out _);

        }

        /// <summary>
        /// Keep the records a DNS Push subscription brought, which begin to age as the session
        /// that pushed them ended, for serving stale once their TTL ran out (RFC 8767; DNS Push
        /// for OCPP, criterion T8): they never came as an answer this client kept.
        /// </summary>
        internal void KeepPushedForStale(DNSServiceName          DNSServiceName,
                                         DNSResourceRecordTypes  Type,
                                         DNSInfo                 Pushed)
        {
            if (Pushed.Answers.Any())
                KeepForStale(DNSServiceName, Type, Pushed);
        }

        /// <summary>
        /// The answer kept for the given name and type, as a stale one, where it is not older than
        /// <see cref="ServeStale"/> allows.
        /// </summary>
        private Boolean TryStale(DNSServiceName                     DNSServiceName,
                                 DNSResourceRecordTypes             Type,
                                 TimeSpan                           Runtime,
                                 [NotNullWhen(true)] out DNSInfo?   Stale)
        {

            Stale = null;

            if (ServeStale <= TimeSpan.Zero || !UseCache ||
                !staleAnswers.TryGetValue(StaleKeyOf(DNSServiceName, Type), out var kept))
            {
                return false;
            }

            if (kept.Expired + ServeStale < Timestamp.Now)
            {
                staleAnswers.TryRemove(StaleKeyOf(DNSServiceName, Type), out _);
                return false;
            }

            Stale = kept.Response.AsStale(StaleTimeToLive, Runtime);

            return true;

        }

        /// <summary>
        /// Whether the given response says that no name server answered: none was asked, none
        /// answered in time, or every one failed or refused.
        /// </summary>
        private static Boolean NoServerAnswered(DNSInfo? Response)

            => Response is null       ||
              !Response.IsValid       ||
               Response.IsTimeout     ||
               Response.ResponseCode is DNSResponseCodes.ServerFailure or
                                        DNSResponseCodes.Refused;

        #endregion

        #region (private static) SameTLSClientCertificate(Before, Now)

        /// <summary>
        /// Whether a server is shown the same client certificate chain as before: the
        /// same certificates, in the same order.
        /// </summary>
        private static Boolean SameTLSClientCertificate(DNSServerConfig  Before,
                                                        DNSServerConfig  Now)

            => (Before.TLSClientCertificateChain ?? []).Select(certificate => certificate.Thumbprint).
                   SequenceEqual((Now.TLSClientCertificateChain ?? []).Select(certificate => certificate.Thumbprint), StringComparer.OrdinalIgnoreCase);

        #endregion

        #region (private static) WithTheirSSH(DNSServers)

        /// <summary>
        /// The given DNS servers, or a refusal naming the first one that is to be
        /// asked over SSH without saying how its SSH connection is had.
        /// </summary>
        /// <remarks>
        /// An address and a port do not make an SSH connection: it takes a login,
        /// credentials and a rule for the server's host key, or a connection that
        /// exists already - what <see cref="DNSServerConfig.OverSSH(IPAddress, SSH.Client.SSHClientOptions, IPPort?, TimeSpan?, String?)"/>
        /// and its siblings put into a configuration. Said when the servers are
        /// named, not when the first query finds out: there a failure of one
        /// server is a line in the log and the others are asked, so a server
        /// meant to be asked over an authenticated channel would silently be no
        /// server at all.
        /// </remarks>
        /// <exception cref="NotSupportedException">One of the servers has the transport <see cref="DNSTransport.SSH"/> and no <see cref="DNSServerConfig.SSH"/>.</exception>
        private static IEnumerable<DNSServerConfig> WithTheirSSH(IEnumerable<DNSServerConfig> DNSServers)
        {

            var dnsServers = DNSServers.ToArray();

            if (dnsServers.FirstOrDefault(dnsServer => dnsServer.Transport == DNSTransport.SSH && !HasSSH(dnsServer)) is DNSServerConfig overSSH)
                throw new NotSupportedException(NoSSH(overSSH));

            // A server asked through a delegate is nothing without it, and would
            // otherwise be asked over UDP, at no address.
            if (dnsServers.FirstOrDefault(dnsServer => dnsServer.Transport == DNSTransport.Delegated && dnsServer.Delegate is null) is DNSServerConfig withoutDelegate)
                throw new NotSupportedException($"The DNS server '{withoutDelegate}' is to be asked through a delegate, but has none: make it with {nameof(DNSServerConfig)}.{nameof(DNSServerConfig.Delegated)}(...)!");

            return dnsServers;

        }

        private static Boolean HasSSH(DNSServerConfig DNSServer)

            => DNSServer.SSH is { Options: not null } or { Connection: not null };

        private static String NoSSH(DNSServerConfig DNSServer)

            => $"The DNS server '{DNSServer}' is to be asked over SSH, but does not say how its SSH connection is had: make it with {nameof(DNSServerConfig)}.{nameof(DNSServerConfig.OverSSH)}(...)!";

        #endregion

        #region (private static) AddressOf(DNSServer)

        /// <summary>
        /// The address to connect to for the given DNS server, or a refusal naming the
        /// configuration that has none.
        /// </summary>
        /// <remarks>
        /// DNSServerConfig serves two purposes: a server to query, and the origin
        /// of an answer. Only the first needs an address. A DNS-over-HTTPS or
        /// DNS-over-TLS client created from a URL produces the second without
        /// one, so this says which configuration was unusable rather than leaving
        /// a null reference to surface inside whichever client was about to be
        /// built - or, before the field admitted it could be null, inside
        /// DNSServerConfig.ToString().
        /// </remarks>
        private static IPAddress AddressOf(DNSServerConfig DNSServer)

            => DNSServer.IPAddress
                   ?? throw new ArgumentException(
                          $"The DNS server configuration '{DNSServer}' has no IP address to connect to!",
                          nameof(DNSServer)
                      );

        #endregion

        #region (private) ValidateServerCertificate(DNSServer, Certificate, Chain, PolicyErrors)

        /// <summary>
        /// What the given name server's certificate comes to: what
        /// <see cref="RemoteCertificateValidator"/> says, where somebody set
        /// one, and otherwise what the machine says.
        /// </summary>
        /// <remarks>
        /// The machine's answer is the one TLS gives where nobody asks - see
        /// <see cref="TLSValidationExtensions.AskTheOS"/>: a certificate with no
        /// policy error is believed, and one with any is not - so a client
        /// nobody gave a check behaves as it did before there was one to give.
        /// </remarks>
        private TLSValidationResult ValidateServerCertificate(DNSServerConfig    DNSServer,
                                                              X509Certificate2?  Certificate,
                                                              X509Chain?         Chain,
                                                              SslPolicyErrors    PolicyErrors)

            => RemoteCertificateValidator is DNSServerCertificateValidationHandler validator
                   ? validator(DNSServer, Certificate, Chain, PolicyErrors)
                   : TLSValidationExtensions.AskTheOS(this, Certificate, Chain, DNSServer, PolicyErrors);

        #endregion

        #region (private class) AliasChase

        /// <summary>
        /// What one client request's alias chase has spent, shared by every call in the
        /// descent.
        /// </summary>
        /// <remarks>
        /// RFC 1035 §7.1: "The amount of work which a resolver will do in response to a
        /// client request must be limited to guard against errors in the database, such
        /// as circular CNAME references, and operational problems", by a counter that is
        /// "decremented whenever the resolver performs any action ... If the counter
        /// passes zero, the request is terminated with a temporary error."
        /// <para>
        /// One counter, decremented by whoever acts — which is why this is an object and
        /// not two parameters. A budget passed down by value gives every call in the
        /// descent its own allowance instead, so the recursion terminates while the work
        /// grows as 2^n in the length of the chain.
        /// </para>
        /// </remarks>
        private sealed class AliasChase(Int32 Budget)
        {

            /// <summary>The names this request has already asked about.</summary>
            public HashSet<String>  Visited    { get; } = new (StringComparer.OrdinalIgnoreCase);

            /// <summary>How many more hops the whole descent may take.</summary>
            public Int32            HopsLeft   { get; set; } = Budget;

        }

        #endregion

        #region (private static) CookieIdentityOf(DNSServer)

        /// <summary>
        /// What a DNS server is to the cookies of RFC 7873: the key its server
        /// cookie is kept under, and the address the client cookie for it is
        /// derived from (§4.1) - its IP address.
        /// </summary>
        /// <remarks>
        /// A server asked over SSH on a connection somebody else keeps may be
        /// known by the name of its host alone: nothing is connected to, so nothing
        /// was resolved. It has an address made of its name then, which is all
        /// §4.1 needs - the same for every query to that server, and another
        /// for another server.
        /// </remarks>
        private static (String Key, System.Net.IPAddress CookieAddress) CookieIdentityOf(DNSServerConfig DNSServer)
        {

            if (DNSServer.IPAddress is { } ipAddress)
                return (ipAddress.ToString()!, System.Net.IPAddress.Parse(ipAddress.ToString()!));

            if ((DNSServer.Transport == DNSTransport.SSH       && DNSServer.DomainName is not null) ||
                (DNSServer.Transport == DNSTransport.Delegated && DNSServer.Delegate   is not null))
            {

                var name = (DNSServer.Delegate?.Name ?? DNSServer.DomainName!.ToString()).ToLowerInvariant();

                return (name,
                        new System.Net.IPAddress(
                            System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(name)).AsSpan(0, 16)
                        ));

            }

            return (AddressOf(DNSServer).ToString()!, System.Net.IPAddress.None);

        }

        #endregion

        #region (private) SSHClientFor(DNSServer, Timeout)

        /// <summary>
        /// The client of a DNS server asked over SSH: on the connection it is
        /// handed, or on one of its own, made to the server's IP address
        /// where the configuration has one and at its name otherwise.
        /// </summary>
        private DNSSSHClient SSHClientFor(DNSServerConfig  DNSServer,
                                          TimeSpan         Timeout)
        {

            if (DNSServer.SSH?.Connection is { } connection)
                return new DNSSSHClient(
                           connection,
                           DNSServer.SSH.Subsystem,
                           QueryTimeout:   Timeout,
                           LoggerFactory:  loggerFactory
                       );

            if (DNSServer.SSH?.Options is { } options)
                return new DNSSSHClient(
                           DNSServer.IPAddress?.ToString()
                               ?? DNSServer.DomainName?.ToString()
                               ?? throw new ArgumentException($"The DNS server configuration '{DNSServer}' has neither an IP address nor a name to connect to!", nameof(DNSServer)),
                           options,
                           DNSServer.Port,
                           DNSServer.SSH.Subsystem,
                           QueryTimeout:   Timeout,
                           LoggerFactory:  loggerFactory
                       );

            throw new NotSupportedException(NoSSH(DNSServer));

        }

        #endregion

        #region (private) GetOrCreateTransportClient(DNSServer, Timeout)

        /// <summary>
        /// Get or create the appropriate transport client for the given DNS server configuration.
        /// UDP clients are stateless and created per-query (caller is responsible for disposal).
        /// TCP, TLS, and HTTPS clients are connection-oriented and pooled for reuse.
        /// </summary>
        /// <remarks>
        /// A pooled one is made for the server as it is asked now, not as the caller knows it: a
        /// query, or a subscription, that began before <see cref="SetDNSServers"/> would
        /// otherwise put a connection with the client certificate from before into the pool,
        /// just after the last one was let go of - and every later query would be asked on it.
        /// </remarks>
        private IDNSClientWithEDNS GetOrCreateTransportClient(DNSServerConfig  DNSServer,
                                                              TimeSpan         Timeout)
        {

            if (DNSServer.Transport == DNSTransport.UDP)
                return TransportClientFor(DNSServer, Timeout);

            lock (transportClientsLock)
                return TransportClientFor(AsAskedNow(DNSServer), Timeout);

        }

        private IDNSClientWithEDNS TransportClientFor(DNSServerConfig  DNSServer,
                                                      TimeSpan         Timeout)
        {

            // Over SSH a server on somebody else's connection may be known by its
            // name alone: there is nothing to connect to.
            if (DNSServer.Transport == DNSTransport.SSH)
                return transportClients.GetOrAdd(DNSServer, _ => SSHClientFor(DNSServer, Timeout));

            // Through a delegate there is no address at all. One client per server,
            // kept: it is what collects the queries into batches.
            if (DNSServer.Transport == DNSTransport.Delegated)
                return transportClients.GetOrAdd(DNSServer, _ => new DNSDelegatedClient(
                                                                     DNSServer.Delegate ?? throw new NotSupportedException($"The DNS server '{DNSServer}' is to be asked through a delegate, but has none!"),
                                                                     QueryTimeout:   Timeout,
                                                                     LoggerFactory:  loggerFactory
                                                                 ));

            var ipAddress = AddressOf(DNSServer);

            return DNSServer.Transport switch {

                DNSTransport.UDP =>
                    new DNSUDPClient(
                        ipAddress,
                        DNSServer.Port,
                        QueryTimeout:   Timeout,
                        LoggerFactory:  loggerFactory
                    ),

                DNSTransport.TCP =>
                    transportClients.GetOrAdd(DNSServer, _ =>
                        new DNSTCPClient(
                            ipAddress,
                            DNSServer.Port,
                            QueryTimeout:   Timeout,
                            LoggerFactory:  loggerFactory
                        )
                    ),

                DNSTransport.TLS =>
                    transportClients.GetOrAdd(DNSServer, _ =>
                        new DNSTLSClient(
                            ipAddress,
                            DNSServer.Port,
                            QueryTimeout:                Timeout,
                            RemoteCertificateValidator:  (sender, certificate, chain, client, policyErrors) => ValidateServerCertificate(DNSServer, certificate, chain, policyErrors),
                            ClientCertificateChain:      DNSServer.TLSClientCertificateChain,
                            LoggerFactory:               loggerFactory
                        )
                    ),

                DNSTransport.HTTPS or DNSTransport.HTTPS_Binary =>
                    transportClients.GetOrAdd(DNSServer, _ =>
                        new DNSHTTPSClient(
                            ipAddress,
                            DNSServer.Port,
                            Mode:                        DNSHTTPSMode.POST,
                            QueryTimeout:                Timeout,
                            RemoteCertificateValidator:  (sender, certificate, chain, client, policyErrors) => ValidateServerCertificate(DNSServer, certificate, chain, policyErrors),
                            LoggerFactory:               loggerFactory
                        )
                    ),

                DNSTransport.HTTPS_JSON =>
                    transportClients.GetOrAdd(DNSServer, _ =>
                        new DNSHTTPSClient(
                            ipAddress,
                            DNSServer.Port,
                            Mode:                        DNSHTTPSMode.JSON,
                            QueryTimeout:                Timeout,
                            RemoteCertificateValidator:  (sender, certificate, chain, client, policyErrors) => ValidateServerCertificate(DNSServer, certificate, chain, policyErrors),
                            LoggerFactory:               loggerFactory
                        )
                    ),

                DNSTransport.HTTPS_GET =>
                    transportClients.GetOrAdd(DNSServer, _ =>
                        new DNSHTTPSClient(
                            ipAddress,
                            DNSServer.Port,
                            Mode:                        DNSHTTPSMode.GET,
                            QueryTimeout:                Timeout,
                            RemoteCertificateValidator:  (sender, certificate, chain, client, policyErrors) => ValidateServerCertificate(DNSServer, certificate, chain, policyErrors),
                            LoggerFactory:               loggerFactory
                        )
                    ),

                // HTTP variants (unencrypted) — treat like HTTPS for now
                DNSTransport.HTTP or DNSTransport.HTTP_Binary =>
                    transportClients.GetOrAdd(DNSServer, _ =>
                        new DNSHTTPSClient(
                            ipAddress,
                            DNSServer.Port,
                            Mode:           DNSHTTPSMode.POST,
                            QueryTimeout:   Timeout,
                            LoggerFactory:  loggerFactory
                        )
                    ),

                DNSTransport.HTTP_JSON =>
                    transportClients.GetOrAdd(DNSServer, _ =>
                        new DNSHTTPSClient(
                            ipAddress,
                            DNSServer.Port,
                            Mode:           DNSHTTPSMode.JSON,
                            QueryTimeout:   Timeout,
                            LoggerFactory:  loggerFactory
                        )
                    ),

                // One client per server, kept: its channel stays open for the next
                // query, as a connection over TCP or TLS does.
                DNSTransport.SSH =>
                    transportClients.GetOrAdd(DNSServer, _ => SSHClientFor(DNSServer, Timeout)),

                _ => new DNSUDPClient(
                          ipAddress,
                          DNSServer.Port,
                          QueryTimeout:     Timeout,
                          LoggerFactory:    loggerFactory
                      )

            };

        }

        #endregion

        #region (private) QueryEachTypeAsync(DNSServiceName, ResourceRecordTypes, ...)

        /// <summary>
        /// Ask for each resource record type with a query of its own, and put
        /// the answers back together as one.
        /// </summary>
        /// <remarks>
        /// See the caller for why a query carries one question. The queries run
        /// together rather than one after another, so asking for two types
        /// costs what asking for one costs; each of them goes through the whole
        /// of <see cref="Query(DNSServiceName, IEnumerable{DNSResourceRecordTypes}, TimeSpan?, Boolean?, Boolean?, CancellationToken)"/>,
        /// so each of them reads and fills the cache and races the servers the
        /// same way a single-type query does.
        /// </remarks>
        private async Task<DNSInfo> QueryEachTypeAsync(DNSServiceName                         DNSServiceName,
                                                       IReadOnlyList<DNSResourceRecordTypes>  ResourceRecordTypes,
                                                       TimeSpan?                              Timeout,
                                                       Boolean?                               RecursionDesired,
                                                       Boolean?                               ForceUpdate,
                                                       Stopwatch                              StopWatch,
                                                       CancellationToken                      CancellationToken)
        {

            var responses = await Task.WhenAll(
                                      ResourceRecordTypes.Select(resourceRecordType =>
                                          Query(
                                              DNSServiceName,
                                              [ resourceRecordType ],
                                              Timeout,
                                              RecursionDesired,
                                              ForceUpdate,
                                              CancellationToken
                                          )
                                      )
                                  ).ConfigureAwait(false);

            StopWatch.Stop();

            var merged = OneQuestionPerQuery.Merge(responses, Timeout, StopWatch.Elapsed);

            logger.LogDebug(
                "DNS query for '{DNSServiceName}' asked {TypeCount} type(s) separately: {ResponseCode} with {AnswerCount} answer(s) in {Runtime}ms",
                DNSServiceName,
                ResourceRecordTypes.Count,
                merged.ResponseCode,
                merged.Answers.Count(),
                StopWatch.ElapsedMilliseconds
            );

            return merged;

        }

        #endregion

        #region (private) QueryDNSServerAsync(DNSServer, DNSQuery, Timeout, CancellationToken)

        private async Task<DNSInfo> QueryDNSServerAsync(DNSServerConfig    DNSServer,
                                                        DNSPacket          DNSQuery,
                                                        TimeSpan           Timeout,
                                                        CancellationToken  CancellationToken)
        {

            // RFC 7873: Inject stored per-server COOKIE into the query.
            var (serverKey, cookieAddress) = CookieIdentityOf(DNSServer);
            var effectiveQuery  = DNSQuery;

            // RFC 7873 §5.1: always offer a cookie. The client half is derived
            // from this server's address (§4.1), so it is the same on every query
            // to it — which is what makes a server cookie worth keeping, since a
            // server cookie is bound to the client cookie it was issued for. The
            // server half is included once there is one.
            cookieStore.TryGetValue(serverKey, out var storedServerCookie);

            var storedCookie = clientCookies.OptionFor(
                                   cookieAddress,
                                   storedServerCookie
                               );

            var optionsWithCookie = EDNSOptions
                                        .Where (o => o.Code != (UInt16) EDNSOptionCode.Cookie)
                                        .Append(storedCookie)
                                        .ToList();

            // RFC 7871: Include Client Subnet if configured
            if (ClientSubnet is not null)
            {
                optionsWithCookie.RemoveAll(o => o.Code == (UInt16) EDNSOptionCode.ClientSubnet);
                optionsWithCookie.Add(ClientSubnet);
            }

            effectiveQuery = DNSPacket.Query(
                                 DNSQuery.Questions.First().DomainName,
                                 UDPPayloadSize,
                                 DNSQuery.RecursionDesired,
                                 optionsWithCookie,
                                 DNSQuery.Questions.Select(q => q.QueryType).ToArray()
                             );

            // Get or create the appropriate transport client based on the server's Transport setting.
            var transportClient = GetOrCreateTransportClient(DNSServer, Timeout);
            var isUDP           = DNSServer.Transport == DNSTransport.UDP;

            // Propagate the DNSSEC OK (DO) bit so the transport requests RRSIG/DNSKEY/DS records.
            transportClient.DnssecOK = this.DnssecOK;

            try
            {

                // Transfer EDNS options (including cookie) to the transport client.
                var optionsToSet = optionsWithCookie;

                if (isUDP)
                {
                    transportClient.EDNSOptions.AddRange(optionsToSet);
                }
                else
                {
                    foreach (var option in optionsToSet)
                    {
                        var idx = transportClient.EDNSOptions.FindIndex(o => o.Code == option.Code);
                        if (idx >= 0)
                            transportClient.EDNSOptions[idx] = option;
                        else
                            transportClient.EDNSOptions.Add(option);
                    }
                }

                DNSInfo response;

                // Retry logic for SERVFAIL responses
                var attempts      = 0;

                // RFC 7873 §5.3 allows exactly one more try after a BADCOOKIE,
                // and one is enough: the response that carried it also carried a
                // valid server cookie, so a second BADCOOKIE means something is
                // wrong that asking again will not fix.
                var cookieRetried = false;

                do
                {

                    logger.LogTrace(
                        "Querying DNS server {DNSServer} via {Transport} for '{DNSServiceName}' ({RecordTypes}), attempt {Attempt}",
                        DNSServer,
                        DNSServer.Transport,
                        DNSQuery.Questions.First().DomainName,
                        DNSQuery.Questions.Select(q => q.QueryType).AggregateWith(", "),
                        attempts + 1
                    );

                    response = await transportClient.Query(
                                         DNSQuery.Questions.First().DomainName,
                                         DNSQuery.Questions.Select(q => q.QueryType),
                                         Timeout,
                                         DNSQuery.RecursionDesired,
                                         false,
                                         CancellationToken
                                     ).ConfigureAwait(false);

                    logger.LogTrace(
                        "DNS server {DNSServer} via {Transport} returned {ResponseCode} with {AnswerCount} answer(s) in {Runtime}ms",
                        DNSServer,
                        DNSServer.Transport,
                        response.ResponseCode,
                        response.Answers.Count(),
                        response.Runtime.TotalMilliseconds
                    );

                    // RFC 7873 §5.3: the COOKIE decides whether this response may
                    // be used at all, so it is checked before the RCODE is read.
                    if (!AcceptCookie(serverKey, storedCookie, response))
                    {

                        response = DNSInfo.Invalid(DNSServer, response.QueryId, response.Timeout, response.Runtime);

                        attempts++;

                        if (attempts <= MaxRetries)
                            continue;

                        break;

                    }

                    // §5.3: BADCOOKIE is not a refusal to answer, it is a request
                    // to ask again — the response that carried it also carried a
                    // valid server cookie, which AcceptCookie has just stored.
                    if (response.ResponseCode == DNSResponseCodes.BadCookie &&
                        !cookieRetried &&
                        cookieStore.TryGetValue(serverKey, out var refreshedCookie))
                    {

                        cookieRetried  = true;

                        // The client half is derived again rather than carried
                        // over, which changes nothing — it is the same eight
                        // octets — and keeps one rule about where it comes from.
                        storedCookie   = clientCookies.OptionFor(
                                             cookieAddress,
                                             refreshedCookie
                                         );

                        var cookieIndex = transportClient.EDNSOptions.FindIndex(option => option.Code == (UInt16) EDNSOptionCode.Cookie);

                        if (cookieIndex >= 0)
                            transportClient.EDNSOptions[cookieIndex] = storedCookie;
                        else
                            transportClient.EDNSOptions.Add(storedCookie);

                        logger.LogTrace(
                            "DNS server {DNSServer} returned BADCOOKIE; retrying with the server cookie it supplied",
                            DNSServer
                        );

                        continue;

                    }

                    if (response.ResponseCode != DNSResponseCodes.ServerFailure)
                        break;

                    attempts++;

                    if (attempts <= MaxRetries)
                    {
                        logger.LogWarning(
                            "DNS server {DNSServer} via {Transport} returned SERVFAIL; retry {Attempt} of {MaxRetries}",
                            DNSServer,
                            DNSServer.Transport,
                            attempts,
                            MaxRetries
                        );

                        await Task.Delay(TimeSpan.FromMilliseconds(200), CancellationToken).ConfigureAwait(false);
                    }

                }
                while (attempts <= MaxRetries);

                return response;

            }
            finally
            {
                // Only dispose UDP clients (they are created per-query and stateless).
                // Pooled connection-oriented clients (TCP/TLS/HTTPS) are reused.
                if (isUDP && transportClient is IDisposable disposableClient)
                    disposableClient.Dispose();
            }

        }

        #endregion

        #region (private) AcceptCookie(ServerKey, Sent, Response)

        /// <summary>
        /// Check the COOKIE option of a response and, if it is the answer to the
        /// cookie that was sent, remember its server half (RFC 7873 §5.3).
        /// </summary>
        /// <param name="ServerKey">The server the query went to.</param>
        /// <param name="Sent">The COOKIE option that was sent with the query.</param>
        /// <param name="Response">The response.</param>
        /// <returns>False when §5.3 requires the response to be discarded.</returns>
        /// <remarks>
        /// <para>
        /// §5.3: a client "MUST discard the response if it contains an illegal
        /// COOKIE option length or an incorrect Client Cookie value". The client
        /// cookie is the whole mechanism — an unpredictable value that comes back
        /// only from someone who saw the query — so a response echoing a
        /// different one is, by construction, from someone who did not.
        /// </para>
        /// <para>
        /// The other half of the fix is what gets stored. This used to keep the
        /// entire option from the response, client cookie included, and use it
        /// for the next query. One spoofed response was therefore enough to
        /// *replace* the client's own cookie with the attacker's for as long as
        /// the entry lived: every later query carried a value the attacker had
        /// chosen, so every later spoof was trivially able to echo it. The
        /// mechanism defeated itself, permanently, from a single packet. Only the
        /// server half is a value the server gets to choose.
        /// </para>
        /// </remarks>
        private Boolean AcceptCookie(String            ServerKey,
                                     EDNSCookieOption  Sent,
                                     DNSInfo           Response)
        {

            var responseCookie = Response.EDNSOptions.
                                          OfType<EDNSCookieOption>().
                                          FirstOrDefault();

            // No cookie coming back is not an error: §5.2.1 lets a server that
            // does not implement cookies answer normally, and there is nothing
            // to check or store.
            if (responseCookie is null)
                return true;

            if (!responseCookie.ClientCookie.SequenceEqual(Sent.ClientCookie))
            {

                logger.LogWarning(
                    "DNS server {ServerKey} returned a COOKIE echoing a client cookie that was never sent; discarding the response (RFC 7873 §5.3)",
                    ServerKey
                );

                return false;

            }

            // Only the server half is kept. The client half is derived from the
            // server's address and this client's secret every time it is needed,
            // so there is nothing here to store and nothing to go stale.
            if (responseCookie.HasServerCookie)
                cookieStore[ServerKey] = responseCookie.ServerCookie!;

            return true;

        }

        #endregion


        #region Google DNS

        public static DNSClient Google()

            => new ([
                   IPv4Address.Parse("8.8.8.8"),
                   IPv4Address.Parse("8.8.4.4"),
                   IPv6Address.Parse("2001:4860:4860::8888"),
                   IPv6Address.Parse("2001:4860:4860::8844")
               ]);

        #endregion

        #region Google DNS IPv4

        public static DNSClient GoogleIPV4()

            => new ([
                   IPv4Address.Parse("8.8.8.8"),
                   IPv4Address.Parse("8.8.4.4")
               ]);

        #endregion

        #region Google DNS IPv6

        public static DNSClient GoogleIPv6()

            => new ([
                   IPv6Address.Parse("2001:4860:4860::8888"),
                   IPv6Address.Parse("2001:4860:4860::8844")
               ]);

        #endregion


        #region Cloudflare DNS

        public static DNSClient Cloudflare()

            => new ([
                   IPv4Address.Parse("1.1.1.1"),
                   IPv4Address.Parse("1.0.0.1"),
                   IPv6Address.Parse("2606:4700:4700::1111"),
                   IPv6Address.Parse("2606:4700:4700::1001")
               ]);

        #endregion

        #region Cloudflare DNS IPv4

        public static DNSClient CloudflareIPV4()

            => new ([
                   IPv4Address.Parse("1.1.1.1"),
                   IPv4Address.Parse("1.0.0.1")
               ]);

        #endregion

        #region Cloudflare DNS IPv6

        public static DNSClient CloudflareIPv6()

            => new ([
                   IPv6Address.Parse("2606:4700:4700::1111"),
                   IPv6Address.Parse("2606:4700:4700::1001")
               ]);

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this object.
        /// </summary>
        public override String ToString()

            => "Using DNS servers: " +
               DNSServers.SafeSelect(socket => socket.ToString()).AggregateCSV();

        #endregion


        protected virtual void Dispose(Boolean Disposing)
        {
            if (!disposedValue)
            {
                if (Disposing)
                {

                    DNSCache.Dispose();

                    // Dispose all pooled transport clients (TCP, TLS, HTTPS)
                    foreach (var kvp in transportClients)
                    {
                        if (kvp.Value is IDisposable disposableClient)
                            disposableClient.Dispose();
                    }

                    transportClients.Clear();

                }

                disposedValue = true;
            }
        }

        public void Dispose()
        {
            Dispose(Disposing: true);
            GC.SuppressFinalize(this);
        }

        public ValueTask DisposeAsync()
        {
            Dispose(Disposing: true);
            GC.SuppressFinalize(this);
            return default;
        }


    }

}
