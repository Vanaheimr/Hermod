# ACME client (RFC 8555)

A client of the Automatic Certificate Management Environment, with which a
Hermod server gets its own certificates from Let's Encrypt or any other ACME
certificate authority, and renews them before they run out. It does not need
certbot or a restart.

| Class | What it does |
|---|---|
| `ACMEAccountKey` | The account key, which signs every request: ECDSA P-256 (ES256) by default, or P-384 (ES384), P-521 (ES512) or RSA (RS256). `LoadOrCreate(path)` keeps it in a file, because the key *is* the account. |
| `ACMEClient` | The protocol itself. It handles the directory, nonces (and retries a `badNonce`), opening or finding an account (with an external account binding where the CA asks for one), changing its contacts, rolling it over to another key, deactivating it, listing its orders, orders, authorizations (and deactivating them), challenges, finalizing with a new key and CSR, downloading the chain and its alternates, revocation (by the account or by the certificate's own key), and renewal information (ARI, RFC 9773). `ObtainCertificateAsync` does all of RFC 8555 section 7.4 in one call. |
| `HTTP01ChallengeResponder` | Answers http-01 on `/.well-known/acme-challenge/{token}` of a Hermod `HTTPServer`. It cannot answer for a wildcard. |
| `TLSALPN01ChallengeResponder` | Answers tls-alpn-01 (RFC 8737) with a validation certificate to a TLS handshake that offers `acme-tls/1`. It listens on port 443 only while a challenge is open, or hands the certificate to a TLS server of the caller's. It cannot answer for a wildcard. |
| `DNS01ChallengeResponder` | Answers dns-01 through two delegates that put a TXT record into a zone and take it out again. An optional check says when the record is visible, and a propagation delay is waited once per order. |
| `ACMECertificateManager` | Keeps a certificate. On a schedule it fetches the certificate, renews it, and writes `fullchain.pem` and `privkey.pem` (certbot's names). It hands the certificate to a TLS server through `Current` / `Selector` and the `OnRenewed` event. |

The client proves names by http-01, dns-01 and tls-alpn-01, for wildcards
(dns-01 only) and IP addresses (RFC 8738) too. Certificate keys can be ECDSA P-256 (the default) or
P-384, or RSA with 2048 or 4096 bits. The client also supports certificate
profiles, such as Let's Encrypt's `shortlived`, where the CA offers them. It
refuses a profile the directory does not advertise, unless the client was
made with `AllowUnadvertisedProfiles` for one agreed with the CA out of band.

The name of the ACME server is resolved with Hermod's own DNS client, never
with the resolver of the operating system (see `DNS/NameResolution`): with the
`IDNSClient` given as `DNSClient`, or by default with a `DNSClient` of its own
that asks the machine's name servers. No proxy is used. An IP address or
`localhost` asks no DNS client. A caller that gives its own `HTTPHandler`
connects as that handler does; it cannot give a `DNSClient` as well, and
`NameResolution.HTTPHandler(dnsClient)` makes a handler that resolves the same
way.

```csharp
using var client = new ACMEClient(ACMEClient.LetsEncrypt,
                                  ACMEAccountKey.LoadOrCreate("account.key"),
                                  DNSClient: new DNSClient(IPv4Address.Parse("9.9.9.9")));
```

What the client holds to, beyond the happy path:

- the `url` and `kid` of every request are the exact strings the server
  handed out, not re-encoded (RFC 8555, sections 6.2 and 6.4);
- the retry after a `badNonce` carries the nonce of that answer, and a
  `Replay-Nonce` that is no base64url is ignored (section 6.5);
- a downloaded chain with anything but certificates in it, such as a private
  key of the server's choosing, is rejected (section 11.4);
- a `mailto:` contact with header fields or more than one address is refused
  before it is sent (section 7.3);
- an authorization is polled only after the http-01 responder has served the
  CA's validation request, or after `ValidationRequestTimeout` (ten seconds by
  default) (section 7.5.1);
- every request names `Hermod-ACME/<version> .NET/<version>` as its
  User-Agent and sends `Accept-Language: en` by default (section 6.1);
- a `Retry-After` date is read by the client's `TimeProvider`;
- a busy server (a 503, or `rateLimited`) whose `Retry-After` is at most
  `MaxRetryAfterWait` (ten seconds by default) is waited out, and the request
  sent again, three times at most; a longer one fails the request with
  `ACMEException.RetryAfter` (section 6.6);
- a `userActionRequired` says the new terms of service (its
  `Link: rel="terms-of-service"`, in `ACMEException.TermsOfService`) and where
  to agree (the problem's `instance`, in `ACMEProblem.Instance`), in its
  message as well (section 7.3.3);
- a `badSignatureAlgorithm` names the algorithms the server takes
  (`ACMEProblem.Algorithms`). Where the account is still to be opened, the
  client makes a key of the first one it can sign with and opens the account
  with that (section 6.2); see below.

## A server reachable on port 80

```csharp
using var accountKey = ACMEAccountKey.LoadOrCreate("/var/lib/myserver/acme/account.pem");
using var client     = new ACMEClient(ACMEClient.LetsEncrypt, accountKey);

await client.CreateAccountAsync(["admin@example.org"], TermsOfServiceAgreed: true);

var http01 = new HTTP01ChallengeResponder();
http01.RegisterAt(port80);                    // a Hermod HTTPServer on port 80

await using var certificates = new ACMECertificateManager(
                                   client,
                                   ["www.example.org"],
                                   [ http01 ],
                                   Directory: "/var/lib/myserver/acme");

certificates.OnRenewed += certificate => Console.WriteLine($"New certificate: {certificate}");

await certificates.StartAsync();             // fetches now if needed, then keeps looking

// A TLS server asks at every handshake, and so presents a renewed certificate
// from the next handshake on:
var chain = certificates.Selector(serverName);
```

Let's Encrypt asks on port 80 of the name being proven, from the internet. It
follows redirects to HTTPS, so a port 80 that redirects everything still works,
as long as the HTTPS side serves the path as well.

## A server nobody can reach: dns-01

A time server in a local network has no public port 80. The certificate
authority then asks the public DNS instead of the server:

```csharp
var dns01 = new DNS01ChallengeResponder(
                Publish:           (name, value, ct) => myDnsProvider.AddTxtAsync   (name, value, ct),
                Withdraw:          (name, value, ct) => myDnsProvider.DeleteTxtAsync(name, value, ct),
                PropagationDelay:  TimeSpan.FromSeconds(30));
```

How the zone is changed is up to the caller: a provider's API, an RFC 2136
update, or a zone file. A zone that should not be handed to the server at all
can stay as it is, with a CNAME from `_acme-challenge.time.example.org` to a
name in a zone kept only for this purpose. Wildcard certificates are always
proven this way.

## A server reachable on port 443: tls-alpn-01

The certificate authority opens a TLS connection to port 443 of the name,
offers the application protocol `acme-tls/1` alone, and expects a self-signed
certificate for that name, with the digest of the key authorization in a
critical `acmeIdentifier` extension (RFC 8737). An IP address is asked for by
its reverse name, such as `7.2.0.192.in-addr.arpa`, because SNI takes no
addresses (RFC 8738, section 6).

```csharp
await using var tlsALPN01 = new TLSALPN01ChallengeResponder();   // port 443, IPv4 and IPv6

var certificate = await client.ObtainCertificateAsync(["www.example.org"], [ tlsALPN01 ]);
```

The responder listens from the first challenge prepared to the last one
cleaned up, and closes every connection that does not offer `acme-tls/1` or
asks for a name without an open challenge. On Linux, port 443 needs
`CAP_NET_BIND_SERVICE` or a lower `net.ipv4.ip_unprivileged_port_start`.

Where an HTTPS server holds port 443 already, it answers the challenge
itself. Hermod's own are given a responder made by
`TLSALPN01ChallengeResponder.WithoutListener()` as their `TLSALPN01Responder`:
`HTTPServer` and every other TCP server (`ATCPServer`), `HTTP2Server`, and the
WebSocket servers (`AWebSocketServer`: `WebSocketServer`, `SshWebSocketServer`
and the others). Such a server reads the ClientHello first. A handshake that
offers `acme-tls/1` is the responder's, and the connection is closed after it;
every other client is served as before. A WebSocket server routed to by
another (`RouteBySubprotocol`) has the other's port, and so the other's
responder.

```csharp
var tlsALPN01 = TLSALPN01ChallengeResponder.WithoutListener();

httpsServer.TLSALPN01Responder = tlsALPN01;

var certificate = await client.ObtainCertificateAsync(["www.example.org"], [ tlsALPN01 ]);
```

The server has to speak TLS already, with a certificate of some kind. A
connection without one is plain HTTP, and has no handshake to answer in.

Any other TLS server does the same by hand:
1. Make the responder with `TLSALPN01ChallengeResponder.WithoutListener()`.
2. Read the ClientHello first with `TLSClientHelloPeek`, which gives
   `ServerName` and `ApplicationProtocols`.
3. Hand a ClientHello for which `TLSALPN01ChallengeResponder.IsValidation`
   is true to `AnswerAsync(clientHello, connection)`, and close the
   connection after it. Or present the certificate from
   `TryGetCertificate(serverName, out var certificate)` itself and negotiate
   `acme-tls/1`.

## When a certificate is renewed

- **When the CA suggests**: where the CA offers renewal information (ARI), the
  manager picks a random time inside the suggested window. It looks again
  when the answer's `Retry-After` says (kept between a minute and a day), or
  every `CheckInterval` (six hours by default) where there is none, so a
  window the CA moves, ahead of a revocation for instance, is noticed. The
  window of a renewed certificate is asked for right after its issuance. A
  window that ends when it starts is no window (RFC 9773, section 4.2). The
  page that explains a window (`explanationURL`) is logged and kept in
  `RenewalInfo`.
- **Otherwise by lifetime**: when a third of the certificate's lifetime is
  left. That is 30 days of a 90-day certificate, and two days of a six-day one.
- **At once** when there is no certificate, or it is for other names than
  configured.

A failed renewal keeps the old certificate. `LastError` and `OnRenewalFailed`
say why, and the renewal is tried again after `RetryInterval` (one hour by
default). A renewal order names the certificate it replaces (ARI `replaces`).

The files are written atomically, key first, and each ends with a newline as
certbot's do, so `cat privkey.pem fullchain.pem` gives a usable combined file. A `ServerCertificateFile` in
another process therefore reads them exactly as it reads certbot's files. On
the next start the manager finds them and asks the CA for nothing until they
are due.

## The account after it is opened

```csharp
await client.UpdateAccountAsync(["ops@example.org"]);   // all its contacts, from now on
var orders = await client.GetOrdersAsync();             // every page of the list (section 7.1.2.1)

using var newKey = ACMEAccountKey.Generate();
await client.ChangeKeyAsync(newKey);                    // section 7.3.5: both keys sign
File.WriteAllText("/var/lib/myserver/acme/account.pem", newKey.ToPem());

await client.DeactivateAccountAsync();                  // for good (section 7.3.6)
```

After `ChangeKeyAsync` the new key *is* the account: whoever keeps the key in a
file writes the new one there, or the next start opens a new account. The same
holds where `CreateAccountAsync` had to open the account with a key of another
algorithm, because the server refused the one it was given. Both say so through
`OnAccountKeyChanged`:

```csharp
client.OnAccountKeyChanged += key => File.WriteAllText("/var/lib/myserver/acme/account.pem", key.ToPem());
```

Some servers list only some orders (Let's Encrypt lists the pending ones), so
`GetOrdersAsync` returns what the server lists.

## Chains, revocation, authorizations

Where the CA offers other chains of the same certificate (RFC 8555, section
7.4.2, `Link: rel="alternate"`), `ObtainCertificateAsync` fetches them, and
`PreferredChain` picks one by the common name of the issuer of its topmost
certificate, as certbot's `--preferred-chain` does. The manager takes the same
`PreferredChain`. Without a match the default chain stays; the others are in
`ACMECertificate.AlternateChains`. An alternate that cannot be fetched, or that
begins with another certificate, is left out: the certificate is issued
already, and its key exists only in the client.

```csharp
var certificate = await client.ObtainCertificateAsync(["www.example.org"], [ http01 ],
                                                      PreferredChain: "ISRG Root X1");

await client.RevokeCertificateAsync(certificate.Certificate, Reason: 4);   // by the account

using var anyClient = new ACMEClient(ACMEClient.LetsEncrypt, ACMEAccountKey.Generate());
await anyClient.RevokeCertificateByItsKeyAsync(certificate.Certificate, Reason: 1);   // by its key, no account

await client.DeactivateAuthorizationAsync(authorizationURL);              // section 7.5.2: one no longer needed
```

`RevokeCertificateByItsKeyAsync` signs with the certificate's private key
(ES256, ES384, ES512 or RS256, as the key is) and needs no account. It takes
the key apart from the certificate as well, the one from `privkey.pem`, and
refuses a key that is not the certificate's before anything is sent.

## Tests

`HermodTests/ACME` runs against `TestACMEServer`, a small ACME CA running in the
test process on a Hermod HTTP server. It is strict about:

- the signature of every request against the account key, in the algorithms
  of `AccountAlgorithms` (all four by default; others refused with
  `badSignatureAlgorithm` and the list), and for a revocation by the
  certificate's key, against that key;
- nonces that were handed out and not used before;
- the `url` in the protected header;
- `jwk` versus `kid`;
- the external account binding's MAC;
- a CSR that names exactly the order's identifiers.

It checks http-01 by really requesting the token from a second Hermod HTTP
server, with the name as Host; dns-01 in a zone the test's delegates write
to; and tls-alpn-01 by a TLS handshake of its own that offers `acme-tls/1`
alone and names the identifier, or the reverse name of an address, as SNI. It issues certificates from its own intermediate CA, and offers alternate
chains through cross-signed copies of the intermediate where a test asks.

The tests cover:

- accounts: keys of all four algorithms, a refused algorithm taken up for a
  new account (and not for one there is), new contacts, a key rollover (also
  between algorithms, and a conflict with another account's key),
  deactivation, and a list of orders in pages;
- changed terms of service (`userActionRequired`), and a busy server: a short
  `Retry-After` waited out (503 and 429), a long one, none, and one that never
  ends;
- http-01, dns-01 and wildcard orders, and IP addresses;
- tls-alpn-01 for names and for IPv4 and IPv6 addresses: the validation
  certificate, a listener only while a challenge is open (shared by the names
  of an order, and refused cleanly where the port is taken), handshakes
  without `acme-tls/1` or for other names left unanswered, a responder without
  a listener, and the server name and protocols read from a real ClientHello;
- tls-alpn-01 on the port of an `HTTPServer`, of an `HTTP2Server` and of a
  `WebSocketServer`: names and addresses proven there, and every other client
  served as before (HTTPS, HTTP/2, no ALPN, WebSockets over HTTP/1.1 and over
  HTTP/2), an `acme-tls/1` for another name closed, and a server without a
  responder that knows no `acme-tls/1`;
- deactivated authorizations, revocation by the account and by the
  certificate's key (ECDSA P-256, P-384 and RSA), and alternate chains: the
  preferred one, none matching, one refused, one of another certificate;
- `badNonce` retries, refused answers, and responders that are cleaned up;
- the RFC 9773 example identifier;
- the server's name resolved by the DNS client given, a name it does not know
  left unresolved rather than asked of the operating system, addresses and
  `localhost` without a DNS client, the machine's name servers by default, and
  a caller's HTTP handler;
- the manager's files, ARI windows, the one-third rule, failures, and the
  background loop;
- the RFC points listed above: exact nonces after a `badNonce`, base64url
  nonces, chains of certificates only, `mailto:` contacts, advertised
  profiles, windows of no length, `Retry-After` and `explanationURL` of
  renewal information, and the window of a renewed certificate.

The PKI conformance suite (Vanaheimr/PKIConformanceTests) tests the client
from outside as well: against its own scripted ACME server and against real
ones.

One `External` test fetches Let's Encrypt staging's directory and asks it
whether a new key has an account. That needs a correctly signed request.
