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

using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// Runtime configuration for a DNS server instance.
    /// </summary>
    public sealed class DNSServerOptions
    {

        public Boolean   EnableUDPUnicast       { get; init; } = true;

        public Boolean   EnableUDPMulticast     { get; init; } = true;

        public Boolean   EnableTCPUnicast       { get; init; } = true;

        public Boolean   EnableTLSUnicast       { get; init; } = false;

        /// <summary>
        /// Serve DNS-over-HTTPS as well (RFC 8484).
        /// </summary>
        /// <remarks>
        /// Requires a <see cref="TLSServerCertificate"/>, exactly as the DoT
        /// listener does, and for the same reason: RFC 8484 §5 says "This protocol
        /// MUST be used with the https URI scheme". A cleartext DoH endpoint —
        /// behind a TLS-terminating proxy, or in a test that wants the HTTP layer
        /// visible — is a <see cref="DNSOverHTTPSServer"/> started on its own,
        /// where nothing about the name promises otherwise.
        /// </remarks>
        public Boolean   EnableHTTPSUnicast     { get; init; } = false;

        /// <summary>
        /// Serve DNS-over-HTTPS over HTTP/2 as well (RFC 8484 §5.2).
        /// </summary>
        /// <remarks>
        /// "HTTP/2 […] is the minimum RECOMMENDED version of HTTP for use with
        /// DoH", so this is the listener a deployment wants — and on its own it
        /// is usually the only one it needs: over TLS it advertises both
        /// <c>h2</c> and <c>http/1.1</c> and lets ALPN choose, serving each
        /// client whichever it brought.
        /// <see cref="EnableHTTPSUnicast"/> is for the case where HTTP/1.1 wants
        /// a port of its own, and then it has to be a different one — two
        /// listeners cannot share a port, and <see cref="DNSServer.Start"/> says
        /// so rather than letting the second bind fail out of sight.
        /// </remarks>
        public Boolean   EnableHTTP2Unicast     { get; init; } = false;

        public IPSocket  UDPUnicastSocket       { get; init; } = new(IPvXAddress.Any, IPPort.Parse(63));

        public IPSocket  TCPUnicastSocket       { get; init; } = new(IPvXAddress.Any, IPPort.Parse(63));

        /// <summary>
        /// UDP sockets somebody else has bound already - a service manager, as
        /// systemd does with a .socket unit -, answered on instead of binding
        /// <see cref="UDPUnicastSocket"/>.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The point of being handed a socket is not having to bind it: port 53
        /// is below 1024, and a process that is given the socket needs neither
        /// root nor CAP_NET_BIND_SERVICE. Where it is bound is then the
        /// handing side's to say, and <see cref="UDPUnicastSocket"/> is not
        /// looked at.
        /// </para>
        /// <para>
        /// They stay the caller's: <see cref="DNSServer.Stop"/> stops reading
        /// them and does not close them, so that a later
        /// <see cref="DNSServer.Start"/> answers on them again - a closed one
        /// could not be had back, since binding it is what the server was spared.
        /// </para>
        /// </remarks>
        public IReadOnlyList<Socket>  InheritedUDPUnicastSockets  { get; init; } = [];

        /// <summary>
        /// Listening TCP sockets somebody else has bound already, accepted on
        /// instead of binding <see cref="TCPUnicastSocket"/>; as
        /// <see cref="InheritedUDPUnicastSockets"/>, and the caller's as well.
        /// </summary>
        public IReadOnlyList<Socket>  InheritedTCPUnicastSockets  { get; init; } = [];

        public IPSocket  TLSUnicastSocket       { get; init; } = new(IPvXAddress.Any, IPPort.DNS_TLS);

        public IPSocket  HTTPSUnicastSocket     { get; init; } = new(IPvXAddress.Any, IPPort.HTTPS);

        public IPSocket  HTTP2UnicastSocket     { get; init; } = new(IPvXAddress.Any, IPPort.HTTPS);

        /// <summary>
        /// The path the DoH listener answers on. RFC 8484 defines no well-known
        /// path — §3 leaves the URI to a template the server publishes — so this
        /// is a convention, and <c>/dns-query</c> is the one everybody kept.
        /// </summary>
        public HTTPPath  HTTPSPath              { get; init; } = DNSOverHTTPSServer.DefaultDNSQueryPath;

        public IPSocket  UDPMulticastSocket     { get; init; } = new(IPvXAddress.Any, IPPort.Parse(6363));

        public String    MulticastGroupAddress  { get; init; } = "224.0.0.251";

        public Int32     TCPBacklog             { get; init; } = 100;

        /// <summary>
        /// Maximum number of concurrent incoming TCP and DoT stream connections;
        /// 0 leaves concurrency unbounded. Excess connections are closed at once.
        /// </summary>
        public Int32     MaxConcurrentStreams   { get; set; } = 0;

        /// <summary>
        /// How long the server waits for a client that connected over TCP or TLS: for
        /// its TLS handshake, for its next message, and for the rest of one that has
        /// begun. Zero waits for ever.
        /// </summary>
        public TimeSpan  TCPReadTimeout         { get; init; } = TimeSpan.FromSeconds(30);

        /// <summary>
        /// How long one message may take to leave the server over TCP or TLS. It takes
        /// long only when the client does not read, and the buffers between the two are
        /// full: then the connection is aborted, and does not keep its place among the
        /// <see cref="MaxConcurrentStreams"/>. Zero waits for ever.
        /// </summary>
        public TimeSpan  TCPWriteTimeout        { get; init; } = TimeSpan.FromSeconds(30);

        /// <summary>
        /// Whether a client may establish a DNS Stateful Operations session (RFC
        /// 8490) on a TCP or TLS connection or a DNS-over-SSH channel. Without it
        /// a DSO message (OPCODE 6) is answered NOTIMP, as any unknown opcode.
        /// </summary>
        public Boolean   EnableDSO              { get; init; } = true;

        /// <summary>
        /// The inactivity timeout this server grants a DSO session (RFC 8490
        /// §6.4): how long a client keeps an idle session open. The server aborts
        /// one that stays idle for twice as long, and for five seconds at least.
        /// <see cref="Timeout.InfiniteTimeSpan"/> for none. Fifteen seconds is
        /// the default a session has before any Keepalive (§6.2).
        /// </summary>
        public TimeSpan  DSOInactivityTimeout   { get; init; } = TimeSpan.FromSeconds(15);

        /// <summary>
        /// The keepalive interval this server grants a DSO session (RFC 8490
        /// §6.5): the longest a client stays silent. Ten seconds at least
        /// (§6.5.2); the hour is what §6.5.2 recommends for a server to grant.
        /// <see cref="Timeout.InfiniteTimeSpan"/> for none.
        /// </summary>
        public TimeSpan  DSOKeepaliveInterval   { get; init; } = TimeSpan.FromHours(1);

        /// <summary>
        /// The Retry Delay <see cref="DNSServer.Stop"/> sends to every established
        /// DSO session (RFC 8490 §6.6.1, RCODE NOERROR: "a routine shutdown or
        /// restart"): how long its client waits before it reconnects.
        /// </summary>
        public TimeSpan  DSORetryDelayOnStop    { get; init; } = TimeSpan.FromSeconds(5);

        /// <summary>
        /// How long a client has to close its connection after a Retry Delay
        /// before the server aborts it - and how long <see cref="DNSServer.Stop"/>
        /// waits for that at most. RFC 8490 §6.6.1: "five seconds".
        /// </summary>
        public TimeSpan  DSOStopGracePeriod     { get; init; } = TimeSpan.FromSeconds(5);

        /// <summary>
        /// The floor of the inactivity rule: the server aborts after "five
        /// seconds or twice the current inactivity timeout value, whichever is
        /// greater" (RFC 8490 §6.4.1). Settable for tests only.
        /// </summary>
        internal TimeSpan DSOMinimumAbortDelay  { get; init; } = TimeSpan.FromSeconds(5);

        /// <summary>
        /// Whether a client on a DSO session may subscribe to DNS Push
        /// Notifications (RFC 8765). Without it, or without <see cref="EnableDSO"/>,
        /// a SUBSCRIBE is answered DSOTYPENI, as any DSO type the server does not
        /// know. The zone must say what changes in it - an
        /// <see cref="AuthoritativeDNSRequestHandler"/>, or the local handler of a
        /// <see cref="ForwardingDNSRequestHandler"/>, whose store is an
        /// <see cref="IDNSZoneChangeNotifier"/> -, or a SUBSCRIBE of one of its
        /// names is answered REFUSED. Names outside it are the
        /// <see cref="DNSPushProxy"/>'s.
        /// </summary>
        public Boolean   EnableDNSPush          { get; init; } = true;

        /// <summary>
        /// Whether DNS Push Notifications are served on plain TCP as well, not only
        /// on TLS and on DNS-over-SSH channels. RFC 8765 §5 requires TLS; this is
        /// for tests and internal networks. Without it a SUBSCRIBE over plain TCP
        /// is answered REFUSED.
        /// </summary>
        public Boolean   DNSPushOverTCP         { get; init; } = false;

        /// <summary>
        /// How many record changes may wait for one client to read them. A client
        /// that falls further behind is forcibly aborted: it would only fall
        /// further, and the server would hold its backlog.
        /// </summary>
        public Int32     DNSPushMaxQueuedChanges { get; init; } = 10_000;

        /// <summary>
        /// How many DNS Push subscriptions one client may hold at once (DNS Push
        /// for OCPP, section 5.2): a client its transport knows - the login of a
        /// DNS-over-SSH channel - over all its sessions, one it does not per
        /// session. A SUBSCRIBE beyond it is answered REFUSED with a Retry Delay,
        /// and the subscriptions the client has stay. Null, by default: no limit.
        /// </summary>
        public Int32?    DNSPushMaxSubscriptionsPerClient { get; init; }

        /// <summary>
        /// Keeps the subscribers of names outside the server's own zone up to date,
        /// by one subscription or one cache entry upstream per name and type for all
        /// of them (DNS Push for OCPP, section 5.3). Null: such a SUBSCRIBE is
        /// answered NOTAUTH, as RFC 8765 §6.2.2 has it. The proxy is the caller's
        /// to dispose of, after the server is stopped.
        /// </summary>
        public DNSPushProxy?  DNSPushProxy      { get; init; }

        /// <summary>
        /// Explicit authoritative zone store (and <see cref="IDNSZoneChangeNotifier"/>
        /// when implemented) used for DNS Push Notifications when the server's
        /// <see cref="IDNSRequestHandler"/> is wrapped by custom decorators (such as
        /// rate limiters or zone-transfer handlers). When null, the server extracts
        /// the store from <see cref="AuthoritativeDNSRequestHandler"/> or
        /// <see cref="ForwardingDNSRequestHandler"/> automatically.
        /// </summary>
        public IDNSZoneStore? DNSPushZoneStore  { get; init; }

        public X509Certificate2?  TLSServerCertificate  { get; init; }

        /// <summary>
        /// An optional certificate for the DNS-over-HTTPS listeners when DoT
        /// and DoH present distinct server identities; falls back to
        /// <see cref="TLSServerCertificate"/> when unset.
        /// </summary>
        public X509Certificate2?  DoHServerCertificate  { get; init; }

        public SslProtocols      TLSProtocols           { get; init; } = SslProtocols.Tls13 | SslProtocols.Tls12;

        public Boolean           TLSClientCertificateRequired { get; init; } = false;

        public RemoteCertificateValidationCallback? TLSClientCertificateValidator { get; init; }

        public X509RevocationMode TLSCertificateRevocationCheckMode { get; init; } = X509RevocationMode.NoCheck;

        /// <summary>
        /// The TSIG keys this server accepts (RFC 8945).
        /// </summary>
        /// <remarks>
        /// Empty by default, which leaves TSIG entirely inactive: a request
        /// carrying a TSIG record is answered as though it did not, exactly as
        /// before. Configuring keys turns verification on, and from then on a
        /// signed request that fails to verify is answered NOTAUTH rather than
        /// served — an unsigned request is still served, because refusing those
        /// is a policy decision and not something RFC 8945 requires.
        /// </remarks>
        public IEnumerable<TSIGKey>  TSIGKeys      { get; init; } = [];

        /// <summary>
        /// The KEY records whose SIG(0) signatures this server accepts (RFC 2931).
        /// </summary>
        /// <remarks>
        /// Empty by default, and the default is conformant rather than lazy:
        /// §3.2 says a server that does not implement request SIGs "MUST ignore
        /// them without error where they are optional", and §3.1 adds that
        /// "servers are not required to check a request SIG(0)" outside the
        /// privileged operations — an update, a TKEY — that Hermod does not have.
        /// So an unconfigured server answers a signed query exactly as it answers
        /// an unsigned one.
        ///
        /// Configuring keys turns verification on, and from then on a request
        /// signed by a key that does not verify is refused. An *unsigned* request
        /// is still served: refusing those is a policy decision, and RFC 2931
        /// does not make it here.
        /// </remarks>
        public IEnumerable<KEY>      SIG0Keys      { get; init; } = [];

        /// <summary>
        /// The key this server signs its replies with when the request carried a
        /// SIG(0). Null leaves replies unsigned.
        /// </summary>
        /// <remarks>
        /// Off by default because RFC 2931 §2.1 has servers sign by "optionally adding" a
        /// SIG(0) "at the end of the response", where RFC 8945 §5.2 makes
        /// TSIG's mandatory. The asymmetry is not an oversight in either
        /// specification: a public-key signature per reply is the expensive
        /// operation §2.4 warns about spending freely, and a client that cannot
        /// check it gains nothing from it.
        /// </remarks>
        public SIG0Key?              SIG0ResponseKey  { get; init; }

        public Boolean   UseCompression         { get; init; } = false;

        /// <summary>
        /// The largest UDP response this server will emit, even when a requestor
        /// advertises a bigger EDNS0 buffer. The default of 1232 bytes follows the
        /// DNS Flag Day 2020 recommendation and keeps responses below common path
        /// MTUs, so they do not fragment. Larger answers are truncated with TC=1,
        /// which tells the client to retry over TCP (RFC 1035 §4.2.1).
        /// </summary>
        public UInt16    MaxUDPResponseSize     { get; init; } = 1232;

    }

}
