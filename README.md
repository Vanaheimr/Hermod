# Hermod

[![CI](https://github.com/Vanaheimr/Hermod/actions/workflows/ci.yml/badge.svg?branch=master&event=push)](https://github.com/Vanaheimr/Hermod/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/Hermod/actions/workflows/nightly.yml/badge.svg?branch=master&event=schedule)](https://github.com/Vanaheimr/Hermod/actions/workflows/nightly.yml)

Hermod is a .NET library for simplified advanced networking tasks...


## Generic Networking Protocols

- Ethernet frames
- IPv4 and IPv6 packets
- [Generic UDP clients / servers](Hermod/UDP/README.md)
- [Generic TCP clients / servers](Hermod/TCP/README.md)
- [QUIC clients / servers (RFC 9000/9001/9002)](Hermod/QUIC/README.md) incl. the
  TLS 1.3 handshake it carries


## Common Application Protocols

- [DNS (UDP/TCP/TLS/HTTPS) Clients / Servers](Hermod/DNS/README.md)
- [HTTP/1.0 and HTTP/1.1 Client / Server](Hermod/HTTP1/README.md)
- [Static content and single-page applications](Hermod/HTTP/StaticContent/README.md)
  over the HTTP/1.1 server: embedded or on-disk bundles with entity tags,
  conditional requests, Brotli/gzip, caching policy and security headers
- [HTTP/1.1 WebSocket Client / Server](Hermod/HTTP1/WebSocket/README.md), on a
  port of its own or mounted on an HTTP path beside ordinary handlers
- [HTTP/2.0 Client / Server](Hermod/HTTP2/README.md)
- [HTTP/3 Client / Server (RFC 9114) + QPACK (RFC 9204)](Hermod/HTTP3/README.md)
  incl. WebSockets (RFC 9220), HTTP datagrams (RFC 9297) and WebTransport
- [SMTP Submission/Outbound Clients / Server](Hermod/SMTP/README.md) with OpenPGP/MIME
- [SSH2 Client / Server + SFTP (RFC 4251-4254)](Hermod/SSH/README.md) with post-quantum
  hybrid key exchange, OpenSSH certificates and port forwarding


## Specialized Application Protocols or Extensions

- [ACME client (RFC 8555)](Hermod/ACME/README.md) for Let's Encrypt and other
  ACME certificate authorities: http-01 from Hermod's HTTP server, dns-01
  through delegates, and renewal before expiry as the CA suggests (ARI,
  RFC 9773). The renewed certificate goes into certbot-style files and is
  presented from the next handshake on, without a restart
- [ModbusTCP/TLS client / server](Hermod/Modbus/README.md)
- TCP Rendezvous relay service (`Rendezvous`): dynamically pairs TCP data ports
  for pipe or broadcast relaying, controlled over a signed, replay-protected
  control protocol (`ControlServer` / `RendezvousControlClient`)
- HTTP SOAP client / server
- HTTP user and organization management (`HTTPExtAPI`): accounts with
  PBKDF2 passwords, sign-in sessions, passkeys and a hash-chained event log
  as database, JSON account routes below `auth/` for single-page
  applications (sign-in and sign-out with the session cookies, the signed-in
  account, its password and passkeys) and self sign-up as an opt-in through
  `SelfSignUpAPI`
- HTTP Passkeys
- [HTTP TOTP Authentication](Hermod/TOTP/README.md)
- SSH TOTP Authentication: Hermod's one-time password over keyboard-interactive,
  also for an unmodified OpenSSH through
  [SSHTOTPTool](https://github.com/Vanaheimr/SSHTOTPTool) (`hermod-ssh-totp`:
  `pam_exec` on the server, `SSH_ASKPASS` on the client)
- Argus
- Warden


## Shared Infrastructure

- `EventInvocation.InvokeAllAsync` — one way to raise an event, so that a
  handler which throws is a handler which throws and not a connection which
  dies. It awaits every subscriber, in the order subscribed, wraps each of them
  on its own, and lets nothing back out to whoever raised the event. A failing
  handler is reported either to an `ILogger` or to a sink of the caller's own,
  for whoever already reports somewhere — an overridable `HandleErrors`, a
  `DebugX` — and would lose that by handing over a logger.

  Everything in this library that raises an event goes through it, the private
  `LogEvent` helpers included. Three places deliberately
  do not, and say so where they stand: `OnValidateWebSocketConnection`,
  `OnValidateTCPConnection` and `HTTPTestServer.ProcessHTTP` read what their
  handlers return, and an invoker that returns `Task` and swallows exceptions
  cannot carry a refusal.

- [Benchmarks (`HermodBenchmarks`)](HermodBenchmarks/README.md) — BenchmarkDotNet
  suite with allocation tracking (`[MemoryDiagnoser]`) for HTTP/1.1 parsing,
  WebSocket framing, QPACK, and IP/Domain/URL parsing.
