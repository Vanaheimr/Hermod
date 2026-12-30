# Vanaheimr Hermod — DNS Subsystem

A fully asynchronous DNS client framework for .NET 10 supporting all common
transport protocols, EDNS0 extensions, caching, DNSSEC validation, and
automatic CNAME resolution.


## Transport Protocols

| Client             | Protocol                   | RFC         |
|--------------------|----------------------------|-------------|
| `DNSUDPClient`     | DNS over UDP               | RFC 1035    |
| `DNSTCPClient`     | DNS over TCP               | RFC 7766    |
| `DNSTLSClient`     | DNS over TLS (DoT)         | RFC 7858    |
| `DNSHTTPSClient`   | DNS over HTTPS (DoH)       | RFC 8484    |
| `DNSDelegatedClient` | Batches handed to a delegate (DNS over OCPP) | RFC 8467 padding |
| `DNSClient`        | Orchestrator / Multi-Server| —           |

### DNSDelegatedClient — queries as messages of another protocol

`DNSTransport.Delegated` asks a name server through a `DNSBatchSender`: a
delegate that carries a batch of wire-format queries - as DNS over OCPP's
`ResolveDNS` does - and hands back one answer per query, in order. The server
is made with `DNSServerConfig.Delegated(name, send)` and has neither an address
nor a port. One batch is outstanding at a time; the queries asked meanwhile go
together in the next (at most 16 by default), and only queries asked under the
same `DNSDelegatedClient.BatchContext` share a batch. Queries carry DNS ID 0 and
are padded to 128 octets. The server side is `DNSBatchResponder` (below).

### Serving stale data

`DNSClient.ServeStale` (RFC 8767, off by default) keeps what the name
servers last said of a name that long beyond its time to live, and hands it out -
with a time to live of 30 seconds and `DNSInfo.IsStale` set - when no name
server answers. It keeps RRsets, not answers (`DNSStaleRRsets`): an answer through
an alias refreshes the alias and the name it leads to, and an NXDOMAIN or a NODATA
takes back what is kept of the name it is about, whichever name was asked for. A
truncated answer or one with a time to live of zero is not kept. `SetDNSServers` drops the stale
answers of a server that is gone. `ForwardingDNSRequestHandler` passes a stale
answer on with the extended error Stale Answer (3), and a failure as SERVFAIL
with No Reachable Authority (22) or Network Error (23).

### DNSHTTPSClient — Modes

- **GET**  — Base64url-encoded DNS query in the URL parameter (RFC 8484 §4.1)
- **POST** — Binary DNS message in the request body (`application/dns-message`)
- **JSON** — Google/Cloudflare JSON API (`application/dns-json`)

For JSON queries requesting multiple record types, the client automatically
fans out into individual per-type queries, since the JSON APIs only support
a single type per request.

The `DNSTransport` enum exposes these as `UDP`, `TCP`, `TLS`, `HTTPS`,
`HTTPS_Binary`, `HTTPS_JSON`, `HTTPS_GET` (plus unencrypted `HTTP`/`HTTP_Binary`/
`HTTP_JSON` variants for testing).

### Server side

| Server               | Protocol                          | RFC                  |
|----------------------|-----------------------------------|----------------------|
| `DNSServer`          | UDP unicast + multicast, TCP, DoT | RFC 1035, 7766, 7858 |
| `DNSOverHTTPSServer` | DNS over HTTPS (DoH), HTTP/1.1    | RFC 8484             |
| `DNSOverHTTP2Server` | DNS over HTTPS (DoH), HTTP/2      | RFC 8484 §5.2        |
| `DNSBatchResponder`  | Batches of queries as messages (DNS over OCPP) | RFC 8914, 8467 |

Every transport shares one `DNSMessagePipeline`: the same zone, the same TSIG
(RFC 8945) and SIG(0) (RFC 2931) verification, the same RFC 7830 / RFC 8467
padding. A transport decides how a message arrives, never what a valid signature
is.

The two DoH listeners go one layer further and share a `DNSOverHTTPSResource` as
well — every requirement of RFC 8484 §4 lives there, in RFC 9110 terms, and each
listener only renders the result. §5.2 recommends HTTP/2 ("the minimum
RECOMMENDED version of HTTP for use with DoH") for performance, not for meaning,
so the two answer identically and differ in parallelism.

Over TLS, `DNSOverHTTP2Server` serves **both versions on one port**: it
advertises `h2` and `http/1.1`, ALPN picks (RFC 9113 §3.2), and an `http/1.1`
connection is handed to an HTTP/1.1 renderer over the same resource through
`AHTTPServer.HandleHTTPStreamAsync`. So it is normally the only DoH listener a
deployment needs. `ServeHTTP11ViaALPN: false` makes it h2-only, and then it stops
*advertising* http/1.1 rather than advertising what it will not serve.

Either runs standalone, or as a listener on `DNSServer` via
`DNSServerOptions.EnableHTTPSUnicast` / `EnableHTTP2Unicast` — both requiring a
`TLSServerCertificate`, since RFC 8484 §5 requires the https scheme.
`EnableHTTPSUnicast` is for giving HTTP/1.1 a port of its own; two listeners
cannot share one, and `Start()` says so instead of letting the second bind fail
out of sight.

Standalone and without a certificate either serves the same resource in
cleartext — HTTP/1.1, or h2c with prior knowledge (RFC 9113 §3.3) — for a
TLS-terminating proxy in front, or a test that wants the HTTP layer visible.

Two places where DoH is deliberately *not* like DoT:

- A DNS error is not an HTTP error. NXDOMAIN and SERVFAIL travel with 200;
  4xx/5xx are reserved for requests that never became a DNS question
  (RFC 8484 §4.2.1).
- The requestor's EDNS(0) payload size is ignored, as RFC 8484 §6 requires — so
  it neither truncates the answer nor shortens its padding.

Both versions RFC 8484 §5.2 talks about are served. HTTP/3 is not. Hermod has
QUIC and HTTP/3 (`Hermod/QUIC`, `Hermod/HTTP3`), but no DoH listener runs on
them, and `DNSHTTPSClient` asks over HTTP/1.1. RFC 9250 (DNS over QUIC) is a
different transport rather than a third rendering of this one, and Hermod has no
client or listener for it either.

`AuthoritativeDNSRequestHandler` refuses a name outside every zone it serves
(RFC 1034 §4.3.2), with the **special-use names** of RFC 6761 and RFC 7686 as
the exception (`SpecialUseZones`):

- `localhost.` and every name below it are the loopback addresses for A and
  AAAA and NODATA for any other type, and `invalid.` and every name below it
  NXDOMAIN — whatever the zone holds at them, since §6.3 and §6.4, item 6, say
  these answers "cannot be modified by local configuration".
- `onion.` and every name below it are NXDOMAIN, whatever the zone holds:
  RFC 7686 §2, item 5, "Authoritative servers MUST respond to queries for
  .onion with NXDOMAIN".
- The link-local names of Multicast DNS — `local.`, `254.169.in-addr.arpa.`
  and `8.e.f.ip6.arpa.` to `b.e.f.ip6.arpa.`, each with every name below it —
  are NXDOMAIN when asked by unicast, whatever the zone holds (RFC 6762 §22.1,
  item 5). `ServeLinkLocalNames: true` answers them from the zone, for a
  network that serves ".local" by unicast DNS; a query that arrives on the
  multicast listener is answered from the zone either way.
- `test.` and the private-address reverse domains (`10.in-addr.arpa.`,
  `16.172.in-addr.arpa.` to `31.172.in-addr.arpa.`, `168.192.in-addr.arpa.`)
  are answered from the zone where it serves them, and negatively where it does
  not (§6.1, §6.2, item 5): NXDOMAIN, or NODATA above a name the zone holds,
  which NXDOMAIN would deny (RFC 8020 §2).

Each negative answer cites the SOA RFC 6303 §3 gives such a domain, so that it
may be cached: `@ 10800 IN SOA @ nobody.invalid. 1 3600 1200 604800 10800`.
Example names (§6.5) and `.alt` names (RFC 9476 §3.2) are not special to a
server and are refused like any other.


### Zone changes — `IDNSZoneChangeNotifier`

A zone store that can say what changes in it implements
`IDNSZoneChangeNotifier` beside `IDNSZoneStore`; this is what DNS Push
(RFC 8765) notifies from. It is optional: a store without it is served all
the same, just not pushed from. `InMemoryDNSZone` implements it.

```csharp
var zone = new InMemoryDNSZone().AddZoneFile(zoneFile);

using var subscription = zone.Subscribe(
                             changeSet => queue.Enqueue(changeSet),
                             record    => record.DomainName.FullName == "printer._ipp._tcp.example.com.");

// subscription.Records:  the matching records as they are now
// subscription.Revision: the revision they are a snapshot of
// every change set after it: Revision, Added, Removed - only the matching records
```

- **Snapshot and subscription are one step.** `Subscribe` takes the records and
  registers the handler under the zone's change lock, so no change falls
  between the two: the handler gets exactly the change sets with a revision
  above `subscription.Revision`.
- **In order, one at a time.** The handler runs on the thread that changes the
  zone, while it changes it, so change sets arrive in the order of their
  revisions. It must therefore hand the change set on rather than act on it at
  length, and it must not change the zone: that throws, and ends its
  subscription.
- **A handler that throws ends its subscription** (`Fault`, `IsEnded`): its
  picture of the zone may be wrong from then on, and only a new subscription
  sets it right. The other subscribers are not affected.
- **What a record is.** Owner name (case-insensitive), type, class and RDATA in
  canonical form (RFC 4034 §6.2), not its TTL (`DNSZoneRecordIdentity`). Adding
  a record that is already there is no change; a record whose TTL changes is in
  `Added` with its new TTL and not in `Removed`.
- **One call, one change set.** `Add`, `Set` and `Remove` each give one change
  set, or none if they changed nothing; `Sign` gives one from the unsigned zone to the signed one, not a removal
  of everything followed by an addition of everything.
- **Free without subscribers.** The zone only compares its records before and
  after a change while somebody is subscribed. The revision grows with every
  change either way, so change sets may skip revisions.

## DNSClient — The Orchestrator

`DNSClient` wraps the individual transport clients and adds cross-cutting
concerns:

- **Multi-server queries** with configurable timeout and race semantics
  (fastest valid response wins)
- **Where those servers come from** — the ones named to the constructor, and
  the machine's network configuration when the search is asked for:
  `SearchForIPv4DNSServers` / `SearchForIPv6DNSServers`, defaulting to `true`
  for the constructor taking no manual servers (which would otherwise have
  none at all) and to `false` for the one taking them. Which it is matters
  beyond cost, because the fastest valid response wins: a resolver that joins
  the set unasked can answer before the one the caller named
- **SERVFAIL retry logic** via `MaxRetries` (default: 1) — if a DNS server
  returns SERVFAIL, the query is automatically retried up to N times before
  failing over to the next server
- **Transport client pooling** via `ConcurrentDictionary<DNSServerConfig,
  IDNSClientWithTransport>` — TCP / TLS / HTTPS clients are kept alive and
  reused across queries; only UDP clients are stateless per query
- **DNS cache** with timer-based TTL eviction
- **NODATA negative cache** (RFC 2308) — Empty responses are cached per
  `(DomainName, RecordType)` to avoid redundant queries for missing record
  types
- **Aggressive NSEC Caching** (RFC 8198) — NSEC records from authority
  sections are stored as ranges and used to synthesize NXDOMAIN / NODATA
  responses *before* sending a wire query
- **DNSSEC validation** (RFC 4033 / 4034 / 4035) with the validation result
  exposed via `DNSInfo.DNSSECStatus`
- **Trust Anchor Rollover** (RFC 5011) — automated tracking of root
  KSK rotation
- **Automatic CNAME / DNAME following** (see below)
- **EDNS0 options** are forwarded to all transport clients
- **DNS Cookies** (RFC 7873) — automatically included in every query for
  spoofing protection
- **EDNS Client Subnet auto-injection** — set `DNSClient.ClientSubnet` once,
  and the truncated client subnet is added to every outgoing query
  (RFC 7871)
- **Special-use names** (RFC 6761 §6.3, §6.4, RFC 7686 §2) — `localhost.` and
  every name below it are the loopback addresses for A and AAAA and NODATA for
  any other type, and `invalid.` and `onion.`, each with every name below it,
  NXDOMAIN, answered by `SpecialUseNames` without a name server, with the cache
  or without it
- **The reverse names of ipv4only.arpa** (RFC 8880 §7.2) —
  `170.0.0.192.in-addr.arpa.` and `171.0.0.192.in-addr.arpa.` are answered
  without a name server: a PTR to `ipv4only.arpa.`, NODATA for any other type,
  NXDOMAIN below them
- **Link-local names** (RFC 6762 §22.1) — `local.` and the link-local reverse
  domains are not sent to the configured unicast servers: what the cache holds
  for them (`CacheA`, `CacheSRV`, …) is the answer, and anything else NXDOMAIN;
  `HybridDNSClient` resolves them with Multicast DNS.
  `SendLinkLocalNamesToServers = true` sends them, for a network that serves
  ".local" by unicast DNS, as Active Directory domains named so do


## NameResolution — Never the Operating System's Resolver

Every client in Hermod that is given a host to connect to turns it into addresses in one place,
`NameResolution.ResolveAsync(Host, DNSClient)`: an IP address is itself (an IPv6 address in
brackets, or with its zone — `fe80::1%14` — too), `localhost` and every name below it the loopback
addresses (RFC 6761 §6.3), and a host name what the given DNS client finds for it, IPv6 first
(`Query_IPAddressesToConnect`, RFC 8305). A name below `invalid.` is refused without asking the
DNS client (RFC 6761 §6.4), and so are a name below `onion.`, which only Tor resolves (RFC 7686 §2),
and a host name without a DNS client, each with a
`NameResolutionException`; the resolver of the
operating system is **never** asked. An application that resolves its names securely — its own
name servers, DNS over TLS or HTTPS, DNSSEC — must not be connected around them.

`NameResolution.ConnectAsync` connects a `Socket` or `TcpClient` that way, and
`NameResolution.HTTPHandler` is a `SocketsHttpHandler` whose `ConnectCallback` does it (and which
uses no proxy, whose name the system would look up). The clients take their DNS client as follows:

| Client                                   | DNS client                                     |
|------------------------------------------|------------------------------------------------|
| `ATCPClient` (HTTP/1.1, WebSocket, TCP) | `DNSClient` — without one, a `DNSClient` of its own, which asks the name servers of the network configuration itself |
| `SshClient`, `SshServer` (forwarding)    | `SshClientOptions.DNSClient`, `SshServerOptions.DNSClient` |
| `HTTP2Client`, `HTTP2ClientPool`         | `HTTP2ClientOptions.DNSClient`                 |
| `Http3Client`                            | constructor parameter `dnsClient`              |
| `SMTPOutboundClient`, `MtaStsResolver`   | the DNS client they already take for MX and TXT |
| `PublicAddresses.ResolveAsync`           | parameter `DNSClient`                          |
| SunSpec `ModbusTCPClient`                | `ConnectAsync`/`ConnectTLSAsync` parameter `dnsClient` |
| `TLS_Warden`                             | parameter `DNSClient` of every check           |
| Argus `HTTPSMonitor`                     | constructor parameter `DNSClient`              |
| `UDPSender`                              | `UDPSender.ResolveAsync(Hostname, Port, DNSClient)`; its `Hostname` takes IPv4 addresses only |


## CNAME / DNAME Chasing

When a DNS response contains CNAME or DNAME records but not the originally
requested record type, `DNSClient` automatically follows the alias chain:

- Configurable via `FollowCNAMEs` (default: `true`) and `MaxCNAMEFollows` (default: `8`)
- **CNAME following**: Classic single-name alias resolution
- **DNAME following** (RFC 6672): Entire subtree delegation — the client
  synthesizes the rewritten name by replacing the DNAME owner suffix with
  the target domain
- **Loop detection** via a case-insensitive `HashSet<String>` of all visited names
- Follow-up queries go through `Query()`, so they automatically benefit from
  caching, EDNS0 options, and further CNAME/DNAME chasing
- The final response contains the full alias chain plus the resolved records
- `Any` and `CNAME` queries are never followed
- This logic exists **exclusively** in `DNSClient`, not in the individual
  transport clients


## EDNS0 — Extension Mechanisms for DNS (RFC 6891)

### OPT Pseudo-Record

The `OPT` record is a pseudo-resource record (Type 41) that carries EDNS0
metadata. It is correctly handled both when sending (in `DNSPacket`) and
when receiving (in `DNSInfo.ReadResourceRecord`).

Because `OPT` intentionally does **not** extend `ADNSResourceRecord` (its wire
format differs fundamentally: Class = UDP payload size, TTL = ExtRCODE/Version/Flags),
it is handled explicitly before the reflection-based record type lookup.

### Implemented EDNS0 Options

| Option                  | Code | RFC      | Class                      | Purpose                         |
|-------------------------|------|----------|----------------------------|---------------------------------|
| **Client Subnet**       | 8    | RFC 7871 | `EDNSClientSubnetOption`   | Geo/CDN optimization            |
| **COOKIE**              | 10   | RFC 7873 | `EDNSCookieOption`         | Transaction authentication      |
| **TCP Keepalive**       | 11   | RFC 7828 | `EDNSKeepaliveOption`      | Idle timeout for TCP/TLS        |
| **Padding**             | 12   | RFC 7830 | `EDNSPaddingOption`        | Traffic analysis protection     |
| **Extended DNS Error**  | 15   | RFC 8914 | `EDNSExtendedDNSError`     | Detailed error codes            |

All options are automatically deserialized from the wire format into typed
objects via `EDNSOption.Parse()`. Unknown option codes are preserved as
generic `EDNSOption` instances.

#### Usage

```csharp
var client = new DNSClient("8.8.8.8");

// Cookies are sent automatically by DNSClient on every query.
// To customize the client secret, add an EDNSCookieOption manually:
client.EDNSOptions.Add(EDNSCookieOption.CreateInitial());

// Client Subnet for geo-aware routing — set once, auto-injected per query
client.ClientSubnet = new EDNSClientSubnetOption(
    IPAddress.Parse("203.0.113.0"),
    SourcePrefixLength: 24
);

// Padding for DNS-over-TLS privacy
client.EDNSOptions.Add(EDNSPaddingOption.Create(currentMessageLength));

// Signal TCP keepalive support
client.EDNSOptions.Add(EDNSKeepaliveOption.CreateQuery());

var result = await client.Query<A>("example.com");

// Read Extended DNS Errors from the response
foreach (var ede in result.EDNSOptions.OfType<EDNSExtendedDNSError>())
    Console.WriteLine($"EDE {ede.InfoCode}: {ede.ExtraText}");
```

### Response Access

`DNSInfo` provides direct access to EDNS0 data from the response:

```csharp
DNSInfo response = ...;

OPT? opt = response.OPTRecord;           // The OPT pseudo-record (or null)
var options = response.EDNSOptions;       // All EDNS options (empty if no OPT)
DNSSECValidationResult? sec = response.DNSSECStatus;  // DNSSEC chain result
```


## DNS Stateful Operations (RFC 8490)

DSO messages (OPCODE 6) travel only on a connection. Their header has all four
counts zero and is followed by TLVs instead of questions and records. They are
the base of DNS Push Notifications (RFC 8765).

The **server** establishes DSO sessions on its TCP and TLS listeners and on
DNS-over-SSH channels (`DNSServerOptions.EnableDSO`, on by default):

- A Keepalive request establishes the session. The server answers with the
  values it grants (`DSOInactivityTimeout`, default 15 s;
  `DSOKeepaliveInterval`, default 1 h, at least 10 s). Ordinary queries go on
  over the same connection.
- A SUBSCRIBE starts a DNS Push subscription (below). Any other request is
  answered DSOTYPENI, which does not establish a session.
  A request with non-zero counts gets FORMERR. A padded request gets a padded
  response.
- Anything a compliant client never sends is answered with a TCP RST (on SSH:
  exit status 1). That covers a unidirectional Keepalive, a Retry Delay from the
  client, a response to nothing, an unreadable message, and edns-tcp-keepalive
  on a session.
- Once a session is established, its timers replace `TCPReadTimeout`. A client
  that is idle for twice the inactivity timeout (and five seconds at least),
  or silent for twice the keepalive interval, is aborted. A request being
  processed counts as busy, not idle; a Keepalive does not count as activity.
- `Stop()` sends every session a Retry Delay (`DSORetryDelayOnStop`, RCODE
  NOERROR) and waits up to `DSOStopGracePeriod` for its client to close. Then
  it aborts what is left. A server without DSO sessions stops as fast as before.

### DNS Push Notifications (RFC 8765) — server

On a DSO session a client subscribes to the records of one name, type and
class, and the server pushes every change to them until the client
unsubscribes or the connection ends (`DNSServerOptions.EnableDNSPush`, on by
default). The zone is the store of the `AuthoritativeDNSRequestHandler`, or
of the local handler of a `ForwardingDNSRequestHandler`; it must implement
`IDNSZoneChangeNotifier`, as `InMemoryDNSZone` does. Names outside it are the
push proxy's, if the server has one (below).

- **Where.** On TLS and on DNS-over-SSH channels. On plain TCP only with
  `DNSPushOverTCP` (RFC 8765 §5 requires TLS; the option is for tests and
  internal networks).
- **SUBSCRIBE** is answered NOERROR, followed at once by a PUSH with the records
  there are, if any. A SUBSCRIBE that succeeds establishes the session, with
  the 15-second timeouts of RFC 8490 §6.2 unless a Keepalive set others. A name
  in the zone without records is no error. TYPE and CLASS 255 mean all types and
  all classes; a CNAME of the name belongs to every single-type subscription;
  an asterisk is no wildcard.
- **Errors** come with the Retry Delay that §6.2.2 recommends: FORMERR for an
  unreadable SUBSCRIBE (5 min), REFUSED on plain TCP without the option or for
  a zone that cannot say what changes (5 min), NOTAUTH for a name outside the
  zone or below a delegation without a push proxy (5 min), SERVFAIL when the
  zone fails (1 min).
  None of them establishes a session or ends the connection. With
  `EnableDNSPush` off, a SUBSCRIBE is DSOTYPENI.
- **PUSH** messages carry every change of a zone call (`Add`, `Set`, `Remove`,
  `Sign`) as additions (with the TTL; a new TTL is an addition) and individual
  removals (TTL 0xFFFFFFFF), at most 16 382 octets each, owner names
  compressed. A change two subscriptions match is pushed once.
- **UNSUBSCRIBE** ends a subscription; one that is not active is ignored.
  **RECONFIRM** is logged and has no other effect, since the zone is no
  Discovery Proxy.
- **Timers.** A subscription is an operation in progress: no inactivity
  timeout while one is active, but the keepalive interval still applies. Every
  PUSH the server sends counts as a message for both timers.
- **Backlog.** A client that falls more than `DNSPushMaxQueuedChanges` changes
  (default 10 000) behind is aborted. The zone never waits for a client.
- **Fatal** (TCP RST): a second SUBSCRIBE of the same name, type and class, a
  SUBSCRIBE without a MESSAGE ID, an UNSUBSCRIBE or RECONFIRM with one, either
  of them before a session was established or unreadable, a RECONFIRM of type
  or class ANY, a PUSH from the client, and any request that reuses the MESSAGE
  ID of an active subscription.

```csharp
var zone   = new InMemoryDNSZone().AddZoneFile(zoneFile);

var server = new DNSServer(new AuthoritativeDNSRequestHandler(zone),
                           new DNSServerOptions {
                               EnableTLSUnicast      = true,
                               TLSServerCertificate  = certificate
                           });

await server.Start();

zone.Add(newRecord);    // pushed to every client subscribed to its name
```

The **TCP, TLS and SSH clients** (`DNSTCPClient`, `DNSTLSClient`,
`DNSSSHClient`) establish a session with
`EstablishDSOAsync(InactivityTimeout, KeepaliveInterval)`. On DNS-over-SSH the
session is the DNS channel; an abort closes that channel, never the shared SSH
connection. It
connects if needed, sends a Keepalive, and returns a `DSOEstablishment`:

- `Established` comes with the values the server granted. Ordinary queries
  keep going over the same connection. The session's connection is now read
  all the time, because the server may write whenever it likes.
- `NotSupported` (NOTIMP, DSOTYPENI or any other RCODE), `NoResponse` (30 s,
  then the connection is aborted) and `ConnectionDropped` mark the server as not
  supporting DSO for an hour. During that hour the result is
  `KnownNotToSupport`, and nothing is sent. Plain DNS is unaffected.
- `RetryDelay` means an earlier session ended with a Retry Delay that has not
  passed yet.

While a session is established, the client keeps it:

- It sends a Keepalive when the keepalive interval passes without a message.
- It closes the connection gracefully (TLS close_notify, TCP FIN) when the
  inactivity timeout passes with no query outstanding.
- It takes new timeouts from a server Keepalive. If the session has already
  been idle longer than the new inactivity timeout, it closes at once.
- It answers an unknown server request with DSOTYPENI.

A Retry Delay fails every outstanding query and closes the connection
gracefully. Until the delay has passed, the client connects to nothing:
queries fail at once (`DSORetryNotBefore`). Anything a compliant server never
sends is answered with a TCP RST, and the server is marked: a response to
nothing, a Keepalive request, an unknown unidirectional message, a keepalive
interval below 10 s, an unreadable message, or edns-tcp-keepalive on a session.
Once the Keepalive has gone out, queries on that connection carry no
edns-tcp-keepalive option. A session lasts as long as its connection, and the
client does not re-establish it by itself. `DSOSessionState`,
`DSOInactivityTimeout`, `DSOKeepaliveInterval` and `DSONotSupportedUntil` show
where it stands.

```csharp
await using var client = new DNSTLSClient(IPv4Address.Parse("192.0.2.53"));

var session = await client.EstablishDSOAsync(InactivityTimeout: TimeSpan.FromMinutes(5),
                                             KeepaliveInterval: TimeSpan.FromMinutes(1));

if (session.IsEstablished)
    Console.WriteLine($"granted: {session.InactivityTimeout} / {session.KeepaliveInterval}");
```

### DNS Push proxy — a Local Controller for its stations

`DNSPushProxy` (`DNSServerOptions.DNSPushProxy`) serves subscriptions to names
outside the server's own zone (DNS Push for OCPP, section 5.3; beyond RFC
8765, which has a client subscribe at the zone's own push server). It watches
each name and type once upstream with a `DNSPushWatcher`, for all subscribers
together, and pushes every change on:

- **Upstream** is the watcher's: subscribed at a push server of the name's
  zone where one takes it (discovery, TLS or SSH), asked for again at the end
  of the TTL where none does. Many stations are one watch and one query per
  TTL.
- **A SUBSCRIBE** is answered at once with what the proxy has; a name it does
  not watch yet gets its records in a PUSH as soon as upstream answers.
  Type ANY and classes other than IN are REFUSED outside the zone: they would
  follow every type upstream.
- **TTLs.** Records the proxy asked for reach a later subscriber with their
  TTL counted down from when the proxy got them; pushed records keep theirs
  (RFC 8765 §6.3.1).
- **Upstream silent.** Nothing is pushed: no news is no change. The watch
  keeps its records instead of letting them age.
- **The last subscriber** of a name ends its watch upstream once `Linger`
  (30 s by default, zero for at once) has passed without a new one: a
  station that lost its session and subscribes again gets the records at
  once, and the proxy does not subscribe upstream anew.

```csharp
await using var watcher = new DNSPushWatcher(upstreamResolver) { Services = [ DNSPushServices.TLS ] };
await using var proxy   = new DNSPushProxy(watcher);

var server = new DNSServer(
                 new ForwardingDNSRequestHandler(upstreamResolver, new AuthoritativeDNSRequestHandler(ownZone)),
                 new DNSServerOptions { EnableTLSUnicast = true, TLSServerCertificate = certificate, DNSPushProxy = proxy }
             );
```

Not yet: limits per subscriber identity (DNS Push for OCPP, section 5.2).

### DNS Push Notifications (RFC 8765) — client

`DNSPushClient` subscribes on the DSO session of a DNS client's connection:
`DNSTLSClient`, `DNSSSHClient`, or `DNSTCPClient` for a server that allows push
on plain TCP. It does not own the DNS client, which keeps answering queries on
the same connection. A DNS client has one push client at a time.

- **SubscribeAsync(Name, Type, Class, OnChanges)** establishes the session if
  needed (Keepalive first, with `InactivityTimeout` and `KeepaliveInterval` of
  the push client), sends the SUBSCRIBE, and returns a `DNSPushSubscription`
  once the first attempt has an outcome. A refusal is no exception: the
  subscription is then `Waiting`, with `ResponseCode` and `RetryAt`. The same
  name, type and class twice is an `InvalidOperationException`.
- **Changes** come as `DNSPushChanges(Added, Removed)` through the
  subscription's `OnChanges` event, one PUSH at a time and in order, off the
  connection's reader. The records PUSHed right after NOERROR are the first
  change. A record that comes again with the same TTL is no change; one with a
  new TTL is added again. `Records` is what the client knows now.
- **Retries.** The client keeps every subscription until it is disposed. After
  a refusal or a lost session it tries again at the latest of: the backoff (1 s,
  doubling up to 5 min, reset on success), the server's Retry Delay, the DSO
  session's Retry Delay or not-supported period, and a default per RCODE when
  the server sent no delay (SERVFAIL 1 min, FORMERR, REFUSED and NOTAUTH
  5 min, DSOTYPENI and NOTIMP 1 h). An error holds back every SUBSCRIBE to
  that server for its delay, those for other names and those of other push
  clients on the same connection client too, as RFC 8765 §6.2.2 has it: "the
  time delay applies to all subsequent requests to this server". Two RCODEs
  hold back the refused subscription alone. NOTAUTH's delay is the zone's,
  which the client does not know. REFUSED is one name's: DNS Push for OCPP
  refuses a name the login may not resolve, or one beyond `maxSubscriptions`
  (section 5.2), and the station's other names are subscribed all the same.
- **A lost session** ends TTL-0 records at once. The others age by their TTLs
  and are reported removed when they run out, unless the server confirms them
  after the new SUBSCRIBE (RFC 8765 §6.3.1).
- **DisposeAsync** of a subscription sends an UNSUBSCRIBE; that of the push
  client unsubscribes everything. A SUBSCRIBE given up on before its answer is
  unsubscribed when the server accepts it after all.
- **ReconfirmAsync(record)** sends a RECONFIRM (§6.5).
- A subscription keeps its session from being idle (RFC 8490 §6.3); after the
  last UNSUBSCRIBE the inactivity timeout runs again.
- **Fatal** (the connection is aborted, subscriptions wait for their retry): a
  PUSH without changes, an added or individually removed record of type or
  class ANY, a collective removal with RDATA, a change that runs past its TLV or
  whose record does not fill its RDLENGTH, a PUSH as a request, and any other
  unidirectional message the client does not know. TTLs from 0x80000000 on,
  other than the two removal markers, are ignored; so are changes of names
  nobody subscribed to.

```csharp
await using var dns  = new DNSTLSClient(IPv4Address.Parse("192.0.2.53"));
await using var push = new DNSPushClient(dns);

var subscription = await push.SubscribeAsync(
                       DNSServiceName.Parse("printer._ipp._tcp.example.org."),
                       DNSResourceRecordTypes.Any,
                       OnChanges: (subscription, changes) => {
                           foreach (var added   in changes.Added)   Console.WriteLine($"+ {added}");
                           foreach (var removed in changes.Removed) Console.WriteLine($"- {removed}");
                           return Task.CompletedTask;
                       });

// later
await subscription.DisposeAsync();      // UNSUBSCRIBE
```

### DNS Push Notifications — discovery, polling and the cache

`DNSPushWatcher` keeps records up to date the way RFC 8765 has a client do
it, on a `DNSClient`: pushed where one of its name servers or a push server
of their zone takes the subscription, asked for again at the end of their
TTL where none does. A DNS client has one watcher at a time.

- **The DNS client's own name servers first** (DNS Push for OCPP, decision
  Q3). Those it asks over TLS or SSH are tried in its order, on the very
  connection it asks them on: RFC 8490 lets DSO share a DNS-over-TLS
  connection with queries, and DNS over SSH carries DSO in its channel. One
  connection fewer, and no discovery. A name server that does not do DNS
  Push answers NOTIMP or DSOTYPENI (or NOTAUTH, a Local Controller without a
  push proxy) and is not asked again before its Retry Delay; queries go on as
  before. When the `DNSClient` lets go of the connection (`SetDNSServers`,
  `CloseConnection`), the subscription moves to its new one.
  `SubscribeAtNameServers = false` turns this off; plain TCP and UDP name
  servers are never subscribed at.
- **A station** subscribes at its name servers only (DNS Push for OCPP,
  §3.3): `Services = []` looks for no push servers.
- **Discovery** (`DNSPushDiscovery`, §6.1). The zone apex is the owner of an
  SOA record of the name, in the answer or with a negative answer in the
  authority section; without one, the parent is asked, down to two labels.
  Only an SOA of the name or an ancestor counts: a resolver that followed a
  CNAME answers with the SOA of another zone. The push servers are the SRV
  records of `_dns-push-tls._tcp.<zone>` and `_dns-push-ssh._tcp.<zone>`, in
  RFC 2782 order (priority, then weight); a target of `.` means none.
- **Services** gives the order: TLS only by default. TLS or SSH is the
  client's choice, never the SRV priorities' (DNS Push for OCPP, §4.4).
- **TLS** servers must show a certificate valid for the SRV target, judged by
  `CertificateValidator`, else the `DNSClient`'s `RemoteCertificateValidator`,
  else the machine.
- **SSH** servers are only used where `SSHOptions` gives a login and a host
  key check for the target: an SRV record names no account.
- **DANE** (RFC 8765 §7.2, RFC 7673), with `DANE` set to a `DaneResolver`
  on a DNS client of its own (it asks with the DNSSEC OK bit, and a client
  that does is not answered from pushes). Where the SRV RRset of
  `_dns-push-tls._tcp` is DNSSEC-secure, a target that is in it and whose
  address and TLSA records (`_port._tcp.target`) are secure must show a
  certificate one of its DANE-EE or DANE-TA records names - DANE-TA with a
  name of the target or the zone - and `CertificateValidator` is not asked.
  A target whose address or TLSA records do not validate, or that the secure
  SRV RRset does not name, is skipped; an SRV RRset that does not validate
  leaves the service unused. Unsigned zones and targets without (usable)
  TLSA records are judged by `CertificateValidator`, as without DANE.
  PKIX-TA and PKIX-EE records count as unusable, as for SMTP (RFC 7672
  §3.1.3).
- A server that turns the subscription down, cannot be reached or fails its
  authentication is not tried again for that watch before its Retry Delay or
  `RetryDelay` (1 min). Nor is one that ends the session with a Retry Delay
  (RFC 8490 §6.6.1): its watches go on to the next server at once, instead of
  waiting for the delay (DNS Push for OCPP, section 6.1). Watches on one
  server share one session.
- **Polling** (§6.8). Without a push server, the records are asked for at the
  end of their TTL plus 2 s, at most every `MaximumPollInterval` (1 h), and
  the push servers are tried again before every query. While a lost session
  is mended by its push client, the records are asked for; where nobody
  answers, they age from when they stopped being pushed - or, for a watch
  with `AgesWhenUnanswered: false`, stay as they are.
- **The first PUSH** comes after the server's NOERROR (§6.2), maybe after
  `WatchAsync` returned: the records then come as the watch's first change.
  When a push server takes over from polling, the polled records stay until
  it; a server that pushes nothing within a query's time holds none.
- **The cache.** While a watch is pushed, the `DNSClient` answers queries for
  its name and type from the pushed records, ahead of its cache, and drops
  the cached answers of the name whenever a push changes it. Not for a client
  with `DnssecOK` (a PUSH carries no signatures), not for a name that is a
  CNAME (the resolver follows it), not for a name without records, and not
  with `AnswerQueries = false`.
- **Changes** come per watch as `DNSPushChanges`, from push or from polling
  alike; records are compared without their TTL.
- **A slow push server** is waited for as long as `ConnectTimeout` says, five
  seconds by default, for the connection and again for the TLS handshake. After
  that the records are polled, and the server is tried again before the next
  query, that is at the end of their TTL.

```csharp
var resolver = new DNSClient(...);

await using var watcher = new DNSPushWatcher(resolver) {
                              Services    = [ DNSPushServices.SSH, DNSPushServices.TLS ],
                              SSHOptions  = server => new SSHClientOptions {
                                                Username       = User_Id.Parse("lc-0815"),
                                                VerifyHostKey  = hostKeyPolicy.ForHost(server.Target.FullName, server.Port),
                                                Credentials    = [ key ]
                                            }
                          };

var watch = await watcher.WatchAsync(DNSServiceName.Parse("csms.example.org."),
                                     DNSResourceRecordTypes.HTTPS,
                                     OnChanges: (watch, changes) => ...);

// watch.Mode: Pushed or Polling; watch.NameServer or watch.Server: where it is subscribed
```

A station behind a Local Controller:

```csharp
var resolver = new DNSClient(ManualDNSServers: [ new DNSServerConfig(lcAddress, IPPort.Parse(853), DNSTransport.TLS) ]) {
                   RemoteCertificateValidator = ...
               };

await using var watcher = new DNSPushWatcher(resolver) { Services = [] };
```

```csharp
var daneClient = new DNSClient(...);       // the same servers, its own client
watcher.DANE   = new DaneResolver(daneClient, smtpLogger);   // IANA root anchor
```

| TLV                   | DSO-TYPE | Class                     |
|-----------------------|----------|---------------------------|
| Keepalive             | 0x0001   | `DSOKeepaliveTLV`         |
| Retry Delay           | 0x0002   | `DSORetryDelayTLV`        |
| Encryption Padding    | 0x0003   | `DSOEncryptionPaddingTLV` |
| SUBSCRIBE             | 0x0040   | `DSOSubscribeTLV`         |
| PUSH                  | 0x0041   | `DSOTLV`, read by `DNSPushClient` |
| UNSUBSCRIBE           | 0x0042   | `DSOUnsubscribeTLV`       |
| RECONFIRM             | 0x0043   | `DSOReconfirmTLV`         |
| any other             |          | `DSOTLV` (data kept)      |

A SUBSCRIBE, UNSUBSCRIBE or RECONFIRM whose data cannot be read stays a plain
`DSOTLV`; what that means depends on the type (FORMERR for a SUBSCRIBE, an
abort for the others). A PUSH (0x0041) stays a plain `DSOTLV`: its owner names
are compressed against the whole message, so `DNSPushClient` reads its changes
from the wire.

```csharp
// A client opens a DSO session with a Keepalive request...
var request = DSOMessage.Request(
                  0x1234,
                  new DSOKeepaliveTLV(InactivityTimeout: TimeSpan.FromSeconds(60),
                                      KeepaliveInterval: TimeSpan.FromHours(1))
              ).WithPadding(DNSPadding.QueryBlockSize);   // on TLS only

Byte[] wire = request.ToByteArray();                   // without the 2-octet stream length

// ...and the receiver tells DSO from ordinary DNS by the OPCODE.
if (DSOMessage.IsDSO(wire))
{
    if (DSOMessage.TryParse(wire, out var message, out var failure))
        Console.WriteLine(message);                    // DSO request 4660: Keepalive ...
    else if (failure.AnswerWithFormatError)
    {
        // a request with non-zero counts: answer FORMERR (§5.4)
    }
    else
    {
        // anything else a compliant peer never sends: abort the connection (§5.3.1)
    }
}
```


## DNS Cache

- **Positive entries**: `ConcurrentDictionary<DNSServiceName, DNSCacheEntry>`
  with TTL-based eviction via a `Timer`
- **Per-record TTL filtering**: On cache reads, individual records whose
  `EndOfLife` has passed are filtered out — only still-valid records are
  returned. A cache entry is fully removed only when *all* its records
  have expired.
- **Atomic updates**: Cache insertions use `AddOrUpdate()` to safely merge
  new records into existing entries under concurrent access
- **NODATA negative cache** (RFC 2308): `ConcurrentDictionary<String, DateTimeOffset>`
  stores `"domain|TYPE"` → expiry time. Default TTL: 5 minutes
- **NSEC range cache** (RFC 8198 — Aggressive NSEC Caching):
  `nsecRangeCache` stores NSEC records harvested from authority sections.
  Before any wire query, `IsNameNegativelyCachedByNSEC()` checks whether
  the queried name falls into a known NSEC gap and synthesizes an
  authoritative negative response without network round-trip
- Cache cleanup runs periodically (default: every 10 seconds)


## Resource Records — Common Patterns

All concrete resource record classes inherit from `ADNSResourceRecord` and
share three serialization patterns:

### Wire Format (binary)

```csharp
record.SerializeRRData(stream, useCompression: true, compressionOffsets);
```

Each record overrides `SerializeRRData()` to encode its RDATA according to
its RFC. Name compression (RFC 1035 §4.1.4) is handled via the optional
`CompressionOffsets` dictionary.

### Zone File Presentation Format (RFC 1035 §5)

```csharp
String zoneLine = record.ToZoneFileString();
// e.g.: "charging.cloud.          3600    IN   A          23.88.66.160"
```

`ADNSResourceRecord.ToZoneFileString()` formats the owner name, TTL, class
and type uniformly, then delegates to an abstract `ZoneFileRData()` for the
record-specific RDATA portion. This means every record type can be rendered
as a standard zone file line.

### JSON Parsing (Google / Cloudflare DoH JSON)

```csharp
A? record = A.TryParseFromJSON(name, ttl, data);
```

Every record class exposes a static `TryParseFromJSON(DomainName, TimeSpan,
String)` factory. Parsing logic is *co-located* with the record type — the
`DNSHTTPSClient` simply dispatches based on the record type code, keeping
the JSON layer thin and the per-type logic discoverable.


## Exception Handling

All transport clients use typed exception handling instead of bare `catch` blocks:

| Exception                     | Result             | Meaning                       |
|-------------------------------|--------------------|-------------------------------|
| `OperationCanceledException`  | `DNSInfo.TimedOut` | Query timeout exceeded        |
| `SocketException`             | `DNSInfo.Failed`   | Network error                 |
| `Exception`                   | `DNSInfo.Failed`   | Parse or other error          |

Every error is logged via `DebugX.LogT()`, so no error information is
silently swallowed.


## Supported Resource Record Types

### Standard Records

| Type     | RFC       | Description                                    |
|----------|-----------|------------------------------------------------|
| A        | RFC 1035  | IPv4 address                                   |
| AAAA     | RFC 3596  | IPv6 address                                   |
| CNAME    | RFC 1035  | Canonical name (alias)                         |
| DNAME    | RFC 6672  | Delegation name (subtree redirection)          |
| MX       | RFC 1035  | Mail exchange                                  |
| NS       | RFC 1035  | Name server                                    |
| PTR      | RFC 1035  | Pointer (reverse DNS)                          |
| SOA      | RFC 1035  | Start of authority                             |
| SRV      | RFC 2782  | Service locator                                |
| TXT      | RFC 1035  | Arbitrary text                                 |
| NAPTR    | RFC 3403  | Naming authority pointer                       |
| HINFO    | RFC 1035  | Host information (CPU / OS)                    |
| RP       | RFC 1183  | Responsible person                             |
| AFSDB    | RFC 1183  | AFS database server                            |
| LOC      | RFC 1876  | Geographic location                            |
| SPF      | RFC 7208  | Sender policy framework                        |
| URI      | RFC 7553  | Uniform resource identifier                    |
| CAA      | RFC 8659  | Certification authority authorization          |
| EUI48    | RFC 7043  | 48-bit MAC address                             |
| EUI64    | RFC 7043  | 64-bit MAC address                             |
| KX       | RFC 2230  | Key exchanger, never compressed                |
| HIP      | RFC 8005  | Host Identity Protocol: HIT, key, rendezvous   |
| NID      | RFC 6742  | ILNP node identifier                           |
| L32      | RFC 6742  | ILNPv4 locator                                 |
| L64      | RFC 6742  | ILNPv6 locator                                 |
| LP       | RFC 6742  | ILNP locator pointer                           |

KX, HIP and LP read their names out of the RDATA alone and never follow a
compression pointer there, which their RFCs forbid. RDATA that is not the
type it claims — a NID of nine octets, a HIP whose key runs past the end —
is kept as the octets that arrived (`UnparsedRData`), written back
unchanged and shown in RFC 3597 §5's generic form.

The authoritative server answers a KX query with the A and AAAA records of
each exchanger in the additional section, from its own zones (RFC 2230 §3.1),
and with their RRSIGs when the query has the DO bit (RFC 4035 §3.1.1). What
does not fit a datagram is left out RRset by RRset, and TC stays clear
(RFC 2181 §9); a referral's glue is not trimmed that way.

### DNSSEC Records

| Type       | RFC       | Description                                  |
|------------|-----------|----------------------------------------------|
| DS         | RFC 4034  | Delegation signer                            |
| RRSIG      | RFC 4034  | Resource record signature                    |
| NSEC       | RFC 4034  | Next secure (authenticated denial)           |
| DNSKEY     | RFC 4034  | DNS public key                               |
| NSEC3      | RFC 5155  | Hashed authenticated denial                  |
| NSEC3PARAM | RFC 5155  | NSEC3 hash parameters                        |
| CDS        | RFC 7344  | Child DS (automated key rotation)            |
| CDNSKEY    | RFC 7344  | Child DNSKEY (automated key rotation)        |
| CSYNC      | RFC 7477  | Child-to-parent synchronization              |
| ZONEMD     | RFC 8976  | Zone message digest                          |

A signature is taken over the canonical form of RFC 4034 §6.2
(`DNSSECCanonical`), for the validator and the signer alike. Its item 3
lowercases the names inside the RDATA of the types RFC 3597 §7 lists — NS,
CNAME, SOA, PTR, MX, RP, AFSDB, SRV, NAPTR, KX, DNAME, RRSIG and the rest of
that closed list, without NSEC and HINFO (RFC 6840 §5.1) — and only of those:
an LP's or a HIP's names keep the case they were written in.

### Security / Certificate Records

| Type       | RFC       | Description                                  |
|------------|-----------|----------------------------------------------|
| TLSA       | RFC 6698  | TLS certificate association (DANE)           |
| SMIMEA     | RFC 8162  | S/MIME certificate association                |
| CERT       | RFC 4398  | Certificate storage (PKIX, SPKI, PGP)        |
| SSHFP      | RFC 4255  | SSH public key fingerprint                   |
| OPENPGPKEY | RFC 7929  | OpenPGP public key                           |

### Service Binding Records (RFC 9460)

| Type   | RFC       | Description                                    |
|--------|-----------|------------------------------------------------|
| SVCB   | RFC 9460  | Generic service binding                        |
| HTTPS  | RFC 9460  | HTTPS service binding                          |

### Pseudo-Records

| Type   | RFC       | Description                                    |
|--------|-----------|------------------------------------------------|
| OPT    | RFC 6891  | EDNS0 options carrier                          |
| TSIG   | RFC 8945  | Transaction signature                          |
| TKEY   | RFC 2930  | Transaction key exchange                       |

All record types are fully supported in:
- **Binary wire format** (UDP / TCP / TLS / DoH binary)
- **JSON API** (DNS-over-HTTPS, Google + Cloudflare) — except TSIG / TKEY,
  which are transport-level pseudo-records not applicable to DoH JSON
- **Zone file presentation format** via `ToZoneFileString()`


## Architecture Overview

```
DNSClient (Orchestrator)
├── Cache
│   ├── Positive (DNSCache, TTL-based eviction)
│   ├── NODATA negative cache (RFC 2308)
│   └── NSEC range cache (RFC 8198, aggressive)
├── DNSSEC validation (RFC 4033/4034/4035 + RFC 5011 trust anchor rollover)
├── CNAME / DNAME chasing (loop detection, max depth)
├── EDNS0 options (forwarded; Cookies + Client Subnet auto-injected)
├── SERVFAIL retry (MaxRetries) + multi-server race semantics
└── Transport client pool (ConcurrentDictionary)
    ├── DNSUDPClient   (UDP, port 53)         — stateless per query
    ├── DNSTCPClient   (TCP, port 53)         — pooled
    ├── DNSTLSClient   (TLS, port 853)        — pooled
    └── DNSHTTPSClient (HTTPS, port 443)      — pooled
         ├── GET mode  (RFC 8484 §4.1)
         ├── POST mode (RFC 8484 §4.1)
         └── JSON mode (per-record TryParseFromJSON, multi-type fan-out)
```


## Concurrency

- `DNSHTTPSClient` uses `SemaphoreSlim` to serialize HTTP/1.1 connections
  (one request at a time per client instance)
- `DNSCache` is built on `ConcurrentDictionary` for thread-safe access
- `DNSClient.Query()` uses `Task.WhenAny()` with race semantics across
  multiple DNS servers
- Pooled transport clients are stored in a `ConcurrentDictionary` and
  disposed by `DNSClient.Dispose()`


## Multicast DNS and DNS-SD (RFC 6762 / RFC 6763)

`DNS/Multicast/` adds link-local name resolution and service discovery:

- `MulticastDNSMessage` — a tolerant parser/serializer for mDNS packets: the unicast-response (QU) bit of
  questions, the cache-flush bit of records and TTL overrides (goodbye packets, legacy unicast) are carried
  beside the standard `DNSQuestion`/`IDNSResourceRecord` types; a record the library cannot represent is
  skipped and reported in `Warnings` instead of failing the packet.
- `IMulticastDNSTransport` — `UDPMulticastDNSTransport` (one socket per address family on port 5353 with
  address reuse, group membership on every multicast-capable interface, multicast loopback, IP TTL 255,
  per-interface sends) and `InMemoryMulticastDNSNetwork`/`InMemoryMulticastDNSTransport` for deterministic
  tests without sockets. Responder and client of a process share one transport.
- `MulticastDNSResponder` — publishes record sets (`PublishAsync`): probing of unique names (§8.1, with
  simultaneous-probe tie-breaking §8.2), announcing with the cache-flush bit (§8.3), answering queries
  (multicast, unicast for QU questions, legacy unicast with copied id and TTL ≤ 10 s §6.7), known-answer
  suppression (§7.1), additional records for PTR/SRV/A/AAAA answers (RFC 6763 §12), the one-multicast-per-
  record-and-second limit (§6), NSEC negative answers (§6.1), goodbye packets on withdrawal (§10.1) and
  conflict detection (§9) reported through `OnNameConflict`/state `Conflict` (choosing a new name is left to
  the publisher).
- `MulticastDNSClient : IDNSClient` — one-shot queries (§5.1) with cache, retransmission, QU bit and NSEC,
  a cache honouring cache-flush (§10.2) and goodbye (§10.1) records, and `MulticastDNSBrowser` for continuous
  DNS-SD browsing (§5.2 query back-off, resolution of SRV/TXT/A/AAAA, refresh at 80 % of the TTL, appeared/
  updated/removed events).
- `HybridDNSClient` — routes `.local` and the link-local reverse zones to the multicast client and everything
  else to a unicast `IDNSClient`; hand it to HTTP, WebSocket and TCP clients that must reach `hostname.local`.
- `TXT` records are multi-string now (`Strings`, `KeyValues`, `TryGetValue`, `FromKeyValues`, UTF-8 on the
  wire; the concatenated `Text` view stays for SPF), and `PTR`/`TXT` accept `DNSServiceName` owners with
  underscore labels.

Tests: `HermodTests/DNS/Multicast/` (in-memory network; the `Multicast` category uses real sockets on a private port).


## License

Apache License, Version 2.0 — see [LICENSE](../../LICENSE)
