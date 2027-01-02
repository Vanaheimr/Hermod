# Hermod SMTP support

This document describes the SMTP capabilities of the Hermod mail stack: the
inbound **MTA/MSA server**, the MTA→MTA **relay client**, the app→server
**submission client**, and the typed **message model** (MIME/OpenPGP). It
distinguishes wire-protocol and cryptographic-protocol support from operational
policy: Hermod implements and validates the SMTP, TLS, and email-authentication
protocols, while site policy such as anti-spam scoring, mailbox provisioning,
and reputation management is out of scope (see
[Deliberate exclusions](#deliberate-exclusions-and-qualification)).

The stack lives in the [Vanaheimr Hermod](https://github.com/Vanaheimr/Hermod)
library under namespace `org.GraphDefined.Vanaheimr.Hermod.SMTP` (folder
`Hermod/SMTP/`). Inbound-server-only pieces (listener, per-connection session,
SASL auth, rate-limiting, user/mailbox storage, inbound report ingestion) live
in the child namespace `…SMTP.Server`; everything reusable (message model,
SPF/DKIM/DMARC/ARC/DANE/TLS-RPT engines, the outbound client and queue) stays in
`…SMTP`. A companion operational guide — configuration, DNS records, deployment,
and worked API examples — lives in a separate repository, the deployable server
instance: [**Vanaheimr/SMTPServerCLI** → `README.md`](https://github.com/Vanaheimr/SMTPServerCLI/blob/master/README.md).

Last verified: **2026-10-15**

## Support levels

| Level | Meaning |
|---|---|
| **Implemented and regression-tested** | Hermod implements the behavior and the repository contains focused automated tests. |
| **Implemented and cross-validated** | Implemented and checked against an independent reference implementation (`dkimpy`, GnuPG), the RFC example vectors, and/or live signed/published domains. |
| **Model/API support** | Hermod exposes the commands, parameters, or data types, but enforcement or downstream policy is the application's responsibility. |
| **Opt-in** | Implemented but disabled by default; enabled by configuration (privacy-sensitive or deployment-specific behavior). |
| **Out of scope** | Intentionally not implemented by this stack. |

## Standards and specifications

### Core SMTP / ESMTP transport

| Specification | Hermod support |
|---|---|
| [RFC 5321](https://www.rfc-editor.org/rfc/rfc5321.html), SMTP | Implemented and regression-tested: `HELO`/`EHLO`/`MAIL`/`RCPT`/`DATA`/`RSET`/`NOOP`/`QUIT`/`VRFY`, the transaction state machine (`RSET` aborts the mail transaction and nothing else, §4.1.1.5), `Received:` trace fields (§4.4), dot-stuffing (§4.5.2), line-length limits (§4.5.3.1) enforced while reading, and null-sender (`<>`) handling. Lines end at CR LF and nowhere else (§2.3.8): a bare CR or LF never ends a command or `DATA`, which closes SMTP smuggling; content containing one is rejected by default (`RejectBareLineEndings`). Correct `MAIL FROM:<…>`/`RCPT TO:<…>` syntax on both server and client. |
| [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322.html), Internet Message Format | Implemented: RFC 5322 address parsing (display names, angle addresses, quoted local-parts, domain-literals, comments, groups, comma-aware lists) and the typed header/body message model. |
| [RFC 1870](https://www.rfc-editor.org/rfc/rfc1870.html), SMTP SIZE | Implemented: advertised with the configured maximum; a declared `SIZE=` above it is refused with `552` at `MAIL` (§6.1); the submission/relay client declares `SIZE=` on `MAIL FROM` and pre-checks the server's limit. |
| [RFC 6152](https://www.rfc-editor.org/rfc/rfc6152.html), 8BITMIME | Implemented: 8-bit content accepted; `BODY=8BITMIME` emitted when advertised. The submission client does not send 8-bit content to a server without 8BITMIME: there is no 7-bit conversion, so it ends with `MailSentStatus.EightBitNotSupported` before `MAIL` (RFC 6152 §3, second option). |
| [RFC 6531](https://www.rfc-editor.org/rfc/rfc6531.html), SMTPUTF8 | Implemented and regression-tested: UTF-8 preserved end-to-end on `DATA` and `BDAT` and in `MAIL`/`RCPT` addresses (§3.3); the client emits `SMTPUTF8` only when an address or the message actually needs it - UTF-8 in the header of the message or of one of its parts (RFC 6532 §3.7). A relayed message whose UTF-8 is in part headers only, and that came without `SMTPUTF8`, still goes to a next hop that does not offer it. |
| [RFC 6532](https://www.rfc-editor.org/rfc/rfc6532.html), Internationalized headers | Partial: UTF-8 header content is carried transparently, and `MimeMessage` reads 8-bit header fields as UTF-8 when they are and as Windows-1252 when they are not. Writing: `MimeMessageBuilder` and the older `EMail` builders encode non-ASCII headers as RFC 2047 words. |
| [RFC 2034](https://www.rfc-editor.org/rfc/rfc2034.html), Enhanced status codes | Implemented: `ENHANCEDSTATUSCODES` advertised; `x.y.z` codes on responses. |
| [RFC 3463](https://www.rfc-editor.org/rfc/rfc3463.html), Enhanced status code structure | Implemented: enhanced codes are parsed from replies and surfaced per-recipient and per-transaction in the submission client's `SMTPSendResult`. |
| [RFC 3030](https://www.rfc-editor.org/rfc/rfc3030.html), CHUNKING / BDAT (+ BINARYMIME) | Implemented and regression-tested: binary-safe `BDAT` chunking, no dot-stuffing; a refused `BDAT` still consumes its chunk (§2), so the chunk is never read as commands. `DATA` after `BDAT` in the same transaction is `503` (§2). On a submission port `BDAT` needs authentication exactly as `DATA` does. `BINARYMIME` is modeled on the client. |
| [RFC 2920](https://www.rfc-editor.org/rfc/rfc2920.html), PIPELINING | Implemented and regression-tested: command groups are read from a buffered, pipeline-safe reader and answered in wire order; buffered plaintext is discarded across `STARTTLS` (RFC 3207 §4.2 injection defense). |
| [RFC 6409](https://www.rfc-editor.org/rfc/rfc6409.html), Message submission | Implemented and regression-tested: submission ports require authentication before a message is accepted, by `DATA` or `BDAT` (`530 5.7.0`); the submission client is a first-class MSA client. With an `IMailSubmission`, the message of a signed-in client goes to the application whole - every recipient, here and elsewhere, the account - instead of being stored or queued by the server, and the application is asked about the sender at `MAIL` already (§6.1). A relayed recipient with nowhere to go - no queue, no application - is `550 5.7.1` at `RCPT`, not taken and dropped. |
| [RFC 3848](https://www.rfc-editor.org/rfc/rfc3848.html), ESMTP transmission types | Implemented: `with` protocol names `ESMTP`/`ESMTPS`/`ESMTPA`/`ESMTPSA` in the `Received:` header reflect TLS and auth state. |
| [RFC 3461](https://www.rfc-editor.org/rfc/rfc3461.html), Delivery Status Notifications (extension) | Implemented and regression-tested: `ENVID`/`RET`/`NOTIFY`/`ORCPT` parsed inbound and emitted outbound only when the peer advertises `DSN`. A relayed message keeps `ENVID` and `RET`, and each recipient its own `NOTIFY` and its received `ORCPT` (§5.2.1). |
| [RFC 3464](https://www.rfc-editor.org/rfc/rfc3464.html), DSN message format | Implemented: failure / delay / **success** `multipart/report; report-type=delivery-status` reports, with the RFC 3461-correct `delivered` vs `relayed` action. A server of the reverse-path without SMTPUTF8, 8BITMIME or BINARYMIME gets what it cannot take as quoted-printable, and of a `message/rfc822` it cannot take the header (RFC 6533 §4.5, RFC 6522 §3). This server, and the next hop, are named by their A-labels, so that the report on a message in ASCII is ASCII too. |
| [RFC 8098](https://www.rfc-editor.org/rfc/rfc8098.html), Message Disposition Notifications | Implemented and regression-tested (client-side): detect a request and generate a `multipart/report; report-type=disposition-notification`, loop-safe via `Auto-Submitted: auto-replied`. `DispositionNotification` does it with the MIME writer, for a reader who was asked: who asks (`RequestedBy`), whether the receipt would go elsewhere than the mail came from (`GoesElsewhere`, §2.1), and the receipt itself - `manual-action/MDN-sent-manually`, 7-bit, to be sent from `MAIL FROM:<>` (`DispositionNotificationTests`). |
| [RFC 6710](https://www.rfc-editor.org/rfc/rfc6710.html), MT-PRIORITY | Implemented and regression-tested: advertised in EHLO, parsed from `MAIL FROM`, carried onto the relay, and used to order the outbound queue. |
| [RFC 2156](https://www.rfc-editor.org/rfc/rfc2156.html), MIXER (`Importance` header) | Implemented: header-level message importance build + parse (`Importance`/`Priority`/`X-Priority`/`X-MSMail-Priority`). |
| [RFC 8689](https://www.rfc-editor.org/rfc/rfc8689.html), REQUIRETLS | Implemented and regression-tested: honored on `MAIL FROM`, advertised only after TLS, kept on a relayed message, and propagated to enforced outbound delivery. |
| [RFC 7505](https://www.rfc-editor.org/rfc/rfc7505.html), Null MX | Implemented and regression-tested (relay client): a domain whose only MX is `0 .` gets no delivery attempt; the message bounces at once with `556 5.1.10` instead of being retried. |

### Authentication (SASL)

| Specification | Hermod support |
|---|---|
| [RFC 4954](https://www.rfc-editor.org/rfc/rfc4954.html), SMTP AUTH | Implemented and regression-tested: mechanism set depends on TLS state; the AUTH result is checked; submission requires authentication. A client response that is not base64 is `501 5.5.2`; `=` is the empty response (§4). A completed AUTH lasts for the session: `RSET` keeps it, and a second `AUTH` is `503`. `STARTTLS` ends it (RFC 3207 §4.2): an `AUTH` from before the upgrade does not carry into TLS. `SMTPServerConfig.AuthMechanisms` limits what is offered and taken (a user store without SCRAM keys leaves SCRAM out), and `AuthOnMtaPort = false` offers AUTH on the submission ports only - on 25 it is `502`. |
| [RFC 4616](https://www.rfc-editor.org/rfc/rfc4616.html), PLAIN | Implemented; refused in cleartext (`538`). The password is the authentication identity's; an authorization identity of somebody else is refused. |
| draft-murchison-sasl-login, LOGIN | Implemented; refused in cleartext. |
| [RFC 7677](https://www.rfc-editor.org/rfc/rfc7677.html) / [RFC 5802](https://www.rfc-editor.org/rfc/rfc5802.html), SCRAM-SHA-256 | Implemented and cross-validated: server and client halves interoperate; the password is never transmitted; server signature verified (mutual auth). Live STARTTLS+SCRAM end-to-end test. |
| [RFC 2195](https://www.rfc-editor.org/rfc/rfc2195.html), CRAM-MD5 | Model/API support on the submission client (offered as a fallback mechanism). |
| [RFC 4422](https://www.rfc-editor.org/rfc/rfc4422.html), SASL / EXTERNAL | Implemented and regression-tested (server): `EXTERNAL` uses the TLS client certificate, which opens an account only when its SHA-1 or SHA-256 thumbprint is listed for it; never by its subject name and never by a wildcard, since the handshake checks no CA. The server does not request a client certificate, so `EXTERNAL` is offered only when a client sends one unasked. |
| [RFC 8314](https://www.rfc-editor.org/rfc/rfc8314.html), TLS for submission/access | Implemented and regression-tested: implicit-TLS submission port; credentials are never sent over an unencrypted connection (server and client both refuse). |

### Transport security and TLS reporting

| Specification | Hermod support |
|---|---|
| [RFC 3207](https://www.rfc-editor.org/rfc/rfc3207.html), STARTTLS | Implemented and regression-tested on the MTA and submission ports; pipelined-plaintext discarded on upgrade. After the upgrade the server discards what it learned from the client in cleartext (§4.2): the mail transaction and a completed `AUTH`, so the client sends `EHLO` and authenticates again inside TLS; the client certificate, which comes from the negotiation, stays for `EXTERNAL`. The submission client in `STARTTLS` mode never falls back to cleartext: STARTTLS not offered, refused (`454`), data behind the `220` (where only the handshake may follow) or a failed handshake ends the attempt with `MailSentStatus.TLSUnavailable`, without retry. A server that refuses `EHLO` (500/501/502/504/550) gets `HELO` instead (RFC 5321 §3.2), with no ESMTP parameter on `MAIL`. |
| [RFC 7435](https://www.rfc-editor.org/rfc/rfc7435.html), Opportunistic security | Implemented: default MTA→MTA policy accepts an imperfect certificate (encryption beats cleartext) but logs it, and goes on in cleartext, on a new connection, when the next hop offers STARTTLS and fails the handshake (§4), as when it offers none; the failure is logged and in the TLS report. A message with `TLS-Required: No` (RFC 8689 §4.2.2) goes the same way. Enforced modes never downgrade, and a certificate that `RequireValidCertificate` refuses keeps the message back. |
| [RFC 8461](https://www.rfc-editor.org/rfc/rfc8461.html), MTA-STS | Implemented: policy fetched via `_mta-sts` TXT + `https://mta-sts.<domain>/.well-known/mta-sts.txt`; MX filtered and TLS enforced in `enforce` mode. |
| [RFC 8460](https://www.rfc-editor.org/rfc/rfc8460.html), SMTP TLS Reporting (TLS-RPT) | Implemented and regression-tested, **opt-in**: outbound per-domain success/typed-failure aggregate reports (gzipped `application/tlsrpt+gzip`, DKIM-signed) **and** inbound ingestion of received reports. A next hop that offers no STARTTLS, or refuses it, is reported as `starttls-not-supported`, with a policy or without one, and an MTA-STS policy that names none of the MX hosts as `validation-failure`. The session a report itself goes by is not (§3). `mx-host` has the patterns of the MTA-STS policy (§4.4), and the DKIM signature covers `TLS-Report-Domain` and `TLS-Report-Submitter` (§5.3). The sender is named by its A-labels, however it is configured (§5.1), and the submitter by the domain of the contact-info (§5.3). The report goes to the domain of a `mailto:` URI in A-labels (RFC 6068 §2). It is tried for a day (§5.5), and is sent and taken in only with a valid DKIM signature of the reporting domain that covers the whole body (§3): without a signer for that domain no report goes out. |
| [RFC 7672](https://www.rfc-editor.org/rfc/rfc7672.html) / [RFC 6698](https://www.rfc-editor.org/rfc/rfc6698.html), DANE / TLSA for SMTP | Implemented and cross-validated, **opt-in**: `_25._tcp.<mx>` TLSA lookup, DNSSEC-validated, certificate matched (usages DANE-EE(3)/DANE-TA(2); selectors cert/SPKI; matching exact/SHA-256/SHA-512). Fail-closed on bogus DNSSEC; verified against live signed zones. |
| [RFC 4033](https://www.rfc-editor.org/rfc/rfc4033.html)–[4035](https://www.rfc-editor.org/rfc/rfc4035.html), DNSSEC | Implemented and cross-validated (via Hermod `DNSSECValidator`): RRSIG signature verification (RSA-SHA1/256/512, ECDSA P-256/P-384, Ed25519/Ed448) and DS-based delegation walking to the IANA root. |

### Email authentication and reporting

| Specification | Hermod support |
|---|---|
| [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208.html), SPF | Implemented and cross-validated: `all`/`ip4`/`ip6`/`a`/`mx`/`ptr`/`exists`/`include` + `redirect`; the 10-lookup limit, and one of 20 seconds (§4.6.4), after which the result is `temperror`; full macro expansion (§7), validated against the §7.4 vectors. `ptr` is evaluated though deprecated (§5.5: "SHOULD NOT be published"); the explanation of `exp=` is not fetched. Hard `-all` rejected at the end of `DATA` / `BDAT` - unless a DKIM signature of the From: domain holds (`DnsVerificationResult.DkimAligned`): forwarded mail fails SPF and passes DMARC on that signature, and is not turned away before DMARC is asked (RFC 7489 §10.1). Switched off by `VerifySpf = false`. `DNSVerifier.CheckSpfAsync` evaluates a domain's record for a given address - the question its owner asks before anybody else does. |
| [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376.html), DKIM | Implemented and cross-validated (both directions with `dkimpy`): one shared canonicalizer over raw bytes (`simple`/`relaxed` exact), hashing over the octets of the message - an 8-bit body in ISO-8859-1 as well as UTF-8 (`MessageOctets`, `DkimSigner.SignOctets`) -, bottom-up `h=`, empty-body handling. Signing (`rsa-sha256`) - per From: domain in the outbound client - and verification, also of a message on its own (`DNSVerifier.VerifyDkimAsync(Byte[])`, signed and verified in `SMTPOutboundClientTests.Dkim`); a broken signature is advisory (§6.1), left to DMARC. `d=` and `s=` are written in A-labels, however they are configured (§3.5), in an internationalized message as well, where RFC 8616 §5 has U-labels as a SHOULD: a verifier that knows RFC 6376 alone finds no key under those. Signatures never carry the `l=` body-length tag (§8.2). Verification is reported unless `VerifyDkim = false`. |
| [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html), [9990](https://www.rfc-editor.org/rfc/rfc9990.html), [9991](https://www.rfc-editor.org/rfc/rfc9991.html), DMARC (they obsolete RFC 7489) | Implemented and regression-tested: the policy and the Organizational Domain are found by the DNS Tree Walk (§4.10, `psd=`), identifier alignment (relaxed/strict, SPF and DKIM - any DKIM signature that holds, not only the first), `p`/`sp`/`np` and the test mode `t=y`, all switched off by `VerifyDmarc = false`. `pct` is gone. **A message that fails under `p=reject` is not refused for that alone** (§7.4): it is taken and marked as under `p=quarantine`, unless `SMTPServerConfig.RejectOnDmarcPolicy` says that the server knows better. Aggregate (RUA) + failure (RUF) report generation is **opt-in**: the XML of RFC 9990 in its namespace, with external-destination consent (RFC 9990 §4); this server is named by its A-labels in them, however it is configured. The domain of a report address is taken in A-labels, percent-encoded in the record or not (RFC 6068 §2), when its consent is looked up as well (RFC 8616 §6). Received aggregate reports are read by `DmarcReportReader`: the XML of RFC 7489 or of RFC 9990, plain, gzipped or zipped, at most 20 MiB unpacked and without a DTD (`DmarcReportReaderTests`). |
| [RFC 8617](https://www.rfc-editor.org/rfc/rfc8617.html), ARC | Implemented and cross-validated (both directions with `dkimpy`): chain validation (`arc=pass\|fail\|none`) on every inbound message - reported, never a reason to deliver what DMARC rejects, as there is no list of trusted sealers - and sealing (AAR+AMS+AS) provided as a forwarder component. The seal names its domain in A-labels, its AMS covers the DKIM signatures of the message and never `Authentication-Results`, and a key of less than 1024 bits is refused (RFC 8301 §3.2). |
| [RFC 5782](https://www.rfc-editor.org/rfc/rfc5782.html), DNS blocklists | Implemented and regression-tested, **opt-in** (`SMTPServerConfig.DnsBlocklists`): the address of a client that is not signed in is asked about once a connection, IPv4 backwards and IPv6 by its nibbles, all zones at once; `Reject` refuses its recipients at `RCPT` with 554 - all but the postmaster -, `Mark` accepts and marks (`DnsVerificationResult.Blocklists`, `X-DNSBL`). Any `A` record names the client, whatever its value (§6). A list that names its test entry 127.0.0.1 (IPv6: ::FFFF:7F00:1) answers every name - given up, parked, or refusing a question that came through a public resolver -; it is logged and not used until it no longer does (§5). A key a list gives each customer as a label of its zone (`<key>.zen.dq.spamhaus.net`) is left out of the reply, the header, the result and the log (`DnsBlocklistConfig.NameOf`). Private addresses are not asked about. |
| [RFC 8601](https://www.rfc-editor.org/rfc/rfc8601.html), Authentication-Results | Implemented and regression-tested: accurate `spf=… smtp.mailfrom=`, `dkim=… header.d=`, `dmarc=… header.from=`, and `arc=` results written above the trace header; a method switched off in the configuration is left out rather than reported as `none`. |
| [RFC 6591](https://www.rfc-editor.org/rfc/rfc6591.html), ARF (feedback report) | Implemented, **opt-in**: DMARC failure (RUF, RFC 9991) reports carry the offending message's headers, octet by octet, rate-limited per domain. A report is 7-bit data in lines of 998 octets at most, whatever the message is: its headers are quoted-printable where they are not, domains are in A-labels, and any other character outside US-ASCII is `\x{HEXPOINT}`. |
| [Public Suffix List](https://publicsuffix.org/) (not an RFC) | Implemented and cross-validated: embedded Mozilla PSL snapshot, validated against all official `test_psl.txt` vectors. DMARC finds the Organizational Domain by the walk up the DNS since RFC 9989, and asks the list only where there is no DMARC record. |

### Message model (MIME / OpenPGP)

| Specification | Hermod support |
|---|---|
| [RFC 2045](https://www.rfc-editor.org/rfc/rfc2045.html)–[2049](https://www.rfc-editor.org/rfc/rfc2049.html), MIME | Implemented and regression-tested. Composing with `MimeMessageBuilder` and `MimeEntity` (text, attachments of any media type, multiparts, attached messages, entities given as octets): 7-bit output with CRLF, quoted-printable that really encodes - white space at the end of a line and a leading `From ` included - base64 in lines of 76, headers in a fixed order and folded, a message id in angle brackets made when none is given, the date as RFC 5322 writes it, and no `Bcc:` header (the blind copies are envelope recipients only); a header value with a line break is refused. `MailReplies` gives an answer its subject, its thread (In-Reply-To, References) and its recipients - to the sender, to all, to the list (List-Post) - and quotes the text (`MimeWriterTests`). The older `EMail` builders (text, HTML, `multipart/report`) remain for compatibility, and write through the same encoders: names and subjects as encoded words, folded, ids in angle brackets, the date with its numeric zone, text 7-bit or really quoted-printable, an HTML part with its Content-Type, attachments in base64 lines with RFC 2231 file names, `micalg` of the hash that signed; no `Bcc:` header - an `EMailEnvelop` has To, Cc and Bcc as its recipients, and `MailSender` and the submission client send no `Bcc:` line of a message read with one. Every builder has lists of its own (`EMailAddressListBuilder.Empty` was one list for all). `auto` encrypts only for recipients who all have a key and never with blind copies; `encrypt` refuses blind copies (`EMailBuilderTests.Wire`). Reading: `MimeMessage` parses the octets of any message into a tree of `MimePart`s, numbered as IMAP numbers sections (RFC 3501 §6.4.5). It handles every multipart (mixed, alternative, related with `start`, digest, signed, encrypted, report), embedded `message/rfc822`, base64 and quoted-printable, charsets via the code pages (WHATWG fallbacks for missing, `us-ascii` and wrong charsets), and the text and HTML to show. Attachments, inline resources (`cid:`) and PGP/MIME control parts are told apart. Every part keeps its octets as they arrived (`MimePart.Raw`). Lenient where mail is broken (unclosed multiparts, bare LF, unreadable Content-Types), bounded where leniency would be an attack (`MaxDepth` 32, `MaxParts` 2000). `EMail.Parse` has the same depth, writes a message back as it came, has the recipients of every To, Cc and Bcc, and of a field that should be there once the first. A builder needs a From alone (RFC 5322 §3.6), refuses a line break in a field, and gives a file attached without a type `application/octet-stream` unless it is text. |
| [RFC 1847](https://www.rfc-editor.org/rfc/rfc1847.html), Security multiparts | Implemented and regression-tested: `multipart/signed` and `multipart/encrypted`; signature verification runs against the **raw on-the-wire bytes** preserved at parse time, not a re-serialization. |
| [RFC 3156](https://www.rfc-editor.org/rfc/rfc3156.html), MIME Security with OpenPGP | Implemented and cross-validated (GnuPG): compose (sign / sign+encrypt, all `To`+`Cc` recipients) and inbound verify / decrypt / decrypt-and-verify. There is deliberately no encrypt-without-sign mode. `PgpMime` packs what was signed or encrypted elsewhere - in a browser, with keys Hermod never sees: `multipart/signed` from the signed part, written octet for octet, and its detached signature, with the `micalg` the signature names; `multipart/encrypted` from an armored ciphertext. A signed part that is not 7-bit with CRLF, which no relay would leave as it is, is refused. |
| [RFC 4880](https://www.rfc-editor.org/rfc/rfc4880.html), OpenPGP message format | Implemented via Bouncy Castle: detached signatures, PKESK-per-recipient encryption, one-pass signature verification. Secret keys are read armored or binary; the key that signs is chosen by its key flags (§5.2.3.21), so that a primary key that only certifies signs with its subkey. Version 4 keys with Ed25519 and Curve25519, as GnuPG 2.4 and OpenPGP.js make them, are read, signed with, encrypted to and checked (`HermodTests/BouncyCastle/OpenPGPTests`), and cross-checked against both in EMailWebApp. By [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580.html), its successor: revoked and expired keys and signatures do not count, nor a signing subkey without its back signature; MD5, SHA-1 and RIPEMD-160 signatures, RSA keys of less than 2048 bits, DSA and Elgamal are neither made nor valid (`PgpVerificationStatus.WeakAlgorithm`); cipher and compression are what the recipients' keys prefer; packets nobody knows are passed over, and at most `OpenPGP.MaxCompressionLayers` layers of compression are opened. |
| [RFC 2047](https://www.rfc-editor.org/rfc/rfc2047.html), Encoded-word headers | Decoding implemented and regression-tested (`EncodedWords.Decode`, used by `MimeMessage` for unstructured fields, display names and parameter values): B and Q, white space between encoded words dropped (§6.2), adjacent words in one charset decoded together, the RFC 2231 §5 language suffix accepted, undecodable words kept as they are. Encoding when composing: `MimeEncoding.EncodedWords` (UTF-8, Q, at most 75 characters, never a character split), used by `MimeMessageBuilder` for the Subject and display names, in lines of at most 76 characters (§2). |
| [RFC 2231](https://www.rfc-editor.org/rfc/rfc2231.html), MIME parameter values | Implemented and regression-tested (`MimeParameters`; written by `MimeEncoding.Parameter` as `name*=utf-8''…` for a value that is not ASCII): continuations (`name*0`, `name*1*`), charset and language with percent-encoded octets, the extended value winning over the plain one; RFC 2047 words in plain parameter values (how most mail programs name attachments) are decoded too. |
| [RFC 2919](https://www.rfc-editor.org/rfc/rfc2919.html), List-Id | Implemented and regression-tested: `ListId.TryParse` reads an optional (encoded, quoted) name and the id in angle brackets, or a bare id. |
| [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322.html) §3.3/§4.3, Date and time | Implemented and regression-tested (`MimeDate`): comments, missing or wrong day names, two- and three-digit years, missing seconds, the obsolete zone names, `+hh:mm`, asctime order. |

## Transport and ports

- Three listeners: MTA (`25`), submission with STARTTLS (`587`), and implicit-TLS
  submission (`465`, bound only when a certificate is configured). Ports are
  configurable; port 0 binds a free one, and `MtaEndPoints`, `SubmissionEndPoints`
  and `ImplicitTlsEndPoints` say which.
- `Start()` binds every port before it returns. A port it cannot bind - one in
  use, say - throws from `Start()` itself, not from the task it returns; the ports
  bound before it are let go again, and nothing is served.
- STARTTLS (RFC 3207) and implicit TLS (RFC 8314) share one handshake path;
  TLS 1.2 / 1.3.
- The server certificate is asked for at every handshake
  (`SMTPServerConfig.ServerCertificateSelector`, with the SNI name), so a
  certificate renewed while the server runs is presented from the next
  connection on, and one server can present different certificates for
  different names. While the selector has none, `STARTTLS` is not offered (and
  is `454`). `ServerCertificateFile` is such a selector over files - certbot's
  `fullchain.pem` and `privkey.pem` (RSA or ECDSA) or PKCS#12 - read again when
  their content changes; half of a renewal (the certificate replaced, the key
  not yet) keeps the certificate before. `CertificatePath` (with
  `CertificateKeyPath` for PEM) reads one certificate once. Either way the
  intermediates are sent along: an MTA does not fetch a missing one the way a
  browser does.
- Outbound relay uses opportunistic TLS by default and enforced TLS under
  MTA-STS `enforce`, REQUIRETLS, DANE, or an explicit flag — enforced modes defer
  delivery rather than downgrade.
- With `SmtpOutboundConfig.PublicAddressesOnly`, the relay connects to the
  internet's addresses only (`PublicAddresses.IsPublic`: no loopback, private,
  link-local, shared or reserved address, nor one of them inside NAT64, 6to4 or
  Teredo): an MX host - or the domain or address literal itself - is resolved
  first and connected to at its public addresses alone; a domain none of whose
  MX hosts has one bounces with `550 5.4.4`. MTA-STS policies are then fetched
  from public addresses only, without a proxy. A smart host is exempt.
- The file queue (`FileMailQueue`) writes every entry atomically (temporary
  file, flushed to the disk, renamed over the old one), tidies what a crash left
  when it opens (temporary files; a mail that was being delivered is tried
  again; one that reached delivered or failed is not delivered twice), sets an
  unreadable entry aside into `queue/corrupt` with an error in the log
  (`GetSetAside`), keeps delivered mail without its content for
  `DeliveredRetention` (7 days) and failed mail for `FailedRetention` (30 days).
  An id too long for a file name names its file by its beginning and a hash.
  Asking after an entry does not keep it from being changed, and one that
  somebody else has open is tried again for half a second (Windows does not
  replace a file that is open).
- The timeouts of both clients are per command and per block of the message (RFC
  5321 §4.5.3.2): the whole reply has to be there in time, in however many
  pieces it comes, and a message may take as long as its size needs.
- The `QueueProcessor` notes a message as delivered or failed last, once its
  bounce, its DSN and the retry for the recipients refused for now are in the
  queue: a crash before that has it tried again (RFC 5321 §6.1). `StopAsync`
  cuts short the attempts under way - they do not count - and returns when what
  became of every message is written
  (`SMTPOutboundClientTests.Interrupted`). What the queue cannot take - the disk
  is full - is kept in memory and written at the next retry check, each part of
  it once and without another attempt; a message whose attempt cannot be noted
  as begun is not tried, and that is no failed attempt
  (`SMTPOutboundClientTests.FullDisk`). A process that ends before the disk has
  room leaves the message to be tried again.
- When the next hop takes some recipients of a message and refuses others for
  now, those wait for `RetryIntervals`, `MaxRetries` and `GiveUpAfter` as a
  message refused as a whole does (RFC 5321 §4.5.4.1). Recipients over the
  number it takes in a transaction (`452 4.5.3`) were not refused: they go in
  the next transaction, which does not count as a retry (§4.5.3.1.8)
  (`SMTPOutboundClientTests.PartlyRefused`).
- All DNS (TXT, MX, A/AAAA, PTR, MTA-STS, TLSA, and DNSSEC RRSIG/DNSKEY/DS) goes
  through the injected Hermod `DNSClient`; there are no `nslookup`/`dig`
  subprocesses or `System.Net.Dns` calls in the active code.

## Roles

The stack separates three sending roles and one receiving role. A method value
or advertised extension applies to the roles noted here, not automatically to all.

| Role | Type | Responsibility |
|---|---|---|
| Inbound server | `SMTPServer` + `SMTPSession` | Accept connections on 25/587/465, run the transaction state machine, authenticate (SASL), evaluate SPF/DKIM/DMARC/ARC, write trace + `Authentication-Results`, store or relay. |
| Relay client (MTA→MTA) | `SMTPOutboundClient` | MX lookup, opportunistic/enforced TLS, DANE/MTA-STS, DKIM signing with the key of each From: domain (`dkimSignerFor`; a message signed by that domain before it was queued is not signed again), delivery; driven by `MailSender` - a typed message, or one given as it is to be sent, as text or as octets - and the persistent queue, whose `QueueProcessor` tells every change of a queued message (`OnStatusChanged`). Credentials go to a smart host only under TLS, unless `SmartHostAuthWithoutTls` says a relay on the loopback may have them in cleartext. A domain can leave its own way (`smartHostFor`: a `SmartHostRoute` per From: domain - directly, or a relay with its own login), the others as the configuration says (`SMTPOutboundClientTests.Routes`). |
| Submission client (app→MSA) | `ISMTPSubmissionClient` / `SMTPSubmissionClient` | Hand a typed message to one configured submission server over TLS with SASL AUTH (SCRAM-SHA-256 preferred, never cleartext); fully-async transport with fast-fail connection detection, bounded retries, and a detailed `SMTPSendResult`. |
| Message model | `MimeMessageBuilder`, `MimeEntity`, `MimeEncoding`, `MailReplies`, `PgpMime`; `EMail` + builders + `OpenPGP`; `MimeMessage` | Compose MIME, answers and PGP/MIME around external cryptography; the older builders and Hermod's own OpenPGP; read any message (`MimeMessage`, `MailboxAddress`, `MimeDate`); DSN/MDN request and generation; importance/priority. |

## Commands and EHLO extensions

**Commands:** `HELO`, `EHLO`, `STARTTLS`, `AUTH`, `MAIL FROM`, `RCPT TO`, `DATA`,
`BDAT`, `RSET`, `NOOP`, `QUIT`, `VRFY` (returns `252`; does not verify a mailbox).

**EHLO extensions advertised:** `SIZE`, `8BITMIME`, `PIPELINING`, `SMTPUTF8`,
`ENHANCEDSTATUSCODES`, `CHUNKING`, `DSN`, `MT-PRIORITY`, `STARTTLS` (until TLS is
active), `REQUIRETLS` (only after STARTTLS), and `AUTH` (mechanism set depends on
TLS state). See the [core transport](#core-smtp--esmtp-transport) and
[authentication](#authentication-sasl) tables for the governing RFCs.

## Transaction correctness

- Dot-stuffing / de-stuffing on `DATA` (RFC 5321 §4.5.2); a bare `.` body line is
  stuffed to `..` so it cannot terminate `DATA` early. `BDAT` is binary-safe and
  needs no stuffing.
- Configurable command (default 1024) and text-line (default 2048) length limits
  (RFC 5321 §4.5.3.1), enforced while the line is read; an over-long `DATA` line
  is rejected only after the terminating `.` so the connection stays in sync.
- Lines end at CR LF only (RFC 5321 §2.3.8). `<LF>.<LF>`, `<CR>.<CR>` and the
  mixed forms do not end `DATA`, so a message cannot carry a second, smuggled
  transaction (CVE-2023-51764 class). A bare CR or LF in a command makes it an
  invalid command (`500 5.5.2`); in content it rejects the message with
  `550 5.5.2` after the end of data, or — with `RejectBareLineEndings = false` —
  is normalized to CR LF inside the one message.
- A connection lost before the end of `DATA` delivers nothing.
- What the mail store receives is the message as the octets that arrived
  (`EMailMessage.RawBytes`), after dot-unstuffing and with this hop's trace headers
  in front - on `DATA` as on `BDAT`. An 8-bit body that is not UTF-8 is stored as
  it was sent; `RawMessage` is its UTF-8 decoding, for parsing only. The default
  `FileMailStorage` writes the octets - to another name, moved to its place when it is
  complete - and one file for the recipients the message names in To and Cc, and one of its
  own for each blind one: no reader learns of the others (RFC 5321 §7.2).
- So do DKIM and ARC verification, the relay queue and the reports: a relayed
  message is queued as its octets (`QueuedMail.MessageOctets`, signed with
  `DkimSigner.SignOctets` and sent as them), and a DSN or bounce returns the
  message - or its header - octet for octet (`DsnGenerator.GenerateOctets`). An
  8-bit body in ISO-8859-1 leaves as it came, and its DKIM signature verifies
  (`SMTPOutboundClientTests.EightBit`). Where the code works on text, the octets
  are read one character per octet (Latin-1), which every ASCII operation of
  canonicalization leaves byte-exact.
- A recipient on a local domain can be checked at `RCPT` by an
  `IRecipientValidator`: a mailbox that does not exist is `550 5.1.1`, one that
  cannot be checked right now (or a validator that throws) `451 4.3.0`, one
  that is full `452 4.2.2` - the sender tries again later.
  `postmaster` is never asked about (RFC 5321 §4.5.1), relayed recipients are the
  relay rules' business. Without a validator every local address is accepted.
- Which addresses a signed-in account may send as is for an `ISenderValidator` to
  say (RFC 6409 §6.1): the reverse-path at `MAIL`, every mailbox of `From:` and
  `Sender:` at the end of data. Another's address is `550 5.7.1`, a validator that
  throws or cannot say right now `451 4.3.0`. A null reverse-path is not asked
  about, the `From:` of its message is. Without a validator an account may send as
  anybody; an `IMailSubmission` decides for itself.
- Which domains are local is `LocalDomains`, or - for domains that change while
  the server runs - `LocalDomainCheck`, asked at every `RCPT`.
- A mail store that throws is `451 4.3.0` for the message, and the session goes
  on; nothing has been relayed at that point, so the client's retry duplicates
  nothing.
- A refused `BDAT` (out of sequence, unauthenticated on a submission port, too
  large, rate-limited) reads and discards its announced octets before answering
  (RFC 3030 §2).
- `MAIL`/`RCPT` parameters are checked (RFC 5321 §4.1.1.11): an unknown one, or
  any after `HELO`, is `555`; a known one with an invalid value (`SIZE=huge`,
  `BODY=9BITMIME`, `RET=BODY`, `NOTIFY=NEVER,SUCCESS`, …) is `501`. A parameter
  repeated with the same value is tolerated; with a different value it is `501`.
- UTF-8 preserved on both `DATA` and `BDAT`; CRLF forced independent of host OS.
- The submission/relay client sends the canonical serialized message
  (`EMail.ToText()`), never a header-dictionary reconstruction, so DKIM signatures
  survive.

## Session limits

`RateLimitConfig` bounds what one session and one address may do:

- `MaxRcptPerSession` (default 1000) counts recipients over all transactions of
  a session; once it is reached, the next `MAIL` is answered `421 4.7.0` and the
  connection closed. A message is never cut short by it: every message takes its
  `SMTPServerConfig.MaxRecipients` (default 100, RFC 5321 §4.5.3.1.8), the next
  one `452 4.5.3`.
- `MaxMessagesPerSession`: the next `MAIL` is answered `421 4.7.0` and the
  connection closed, so the client reconnects and meets the per-address limits.
- A failed `AUTH` is answered only after `AuthFailDelayMs` and counts towards
  `MaxAuthAttemptsPerIpPerHour`; past that, `AUTH` is answered `421 4.7.0` and
  the connection closed - a `421` always closes it (RFC 5321 §4.2.2).
- `MaxConnectionsPerIp`, `MaxConnectionsPerIpPerMinute`, `MaxTotalConnections`
  and `MaxMessagesPerIpPerHour` (unauthenticated only) apply per address.
  A connection over the first three is answered `421 4.7.0` and closed.
- A client in `BlacklistedIps` is answered `554 5.7.1` instead of the greeting
  and, as RFC 5321 §3.1 wants, the connection is held for its `QUIT` (`221`);
  every other command is `503 5.5.1`. Bounded: 30 s and 10 commands, then the
  connection is closed; past `MaxTotalConnections` refusals held at once, the
  next is closed right after its `554`.

`WhitelistedIps` (default: the loopback addresses) skips the per-address limits;
the per-session limits and the `AUTH` delay apply to every client. An address is
one of IPv4, or the /64 of one of IPv6: a host has all the addresses of it, and
may take another for each connection.

## Testing and reference implementations

Correctness is validated against **independent** implementations, the RFC example
vectors, and live domains — not only self-consistency.

| Area | Reference / method |
|---|---|
| **DKIM / ARC** | Cross-validated both directions with Python [`dkimpy`](https://launchpad.net/dkimpy) (verifies our signatures/seals; our verifier accepts theirs), plus RFC 6376 §3.4.5 canonicalization vectors and tamper detection. |
| **SPF macros** | All RFC 7208 §7.4 example vectors. |
| **DMARC / PSL** | All 78 official `test_psl.txt` vectors; alignment building-block checks; live-DNS end-to-end against real published policies (`google.com`, `github.com`). |
| **OpenPGP / dot-stuffing** | Messages signed with GnuPG delivered over `DATA` and `BDAT`; signatures re-verified after the server round-trip to prove byte-exact preservation. |
| **DANE / DNSSEC** | Live TLSA + full DNSSEC chain validation against real signed zones (`posteo.de`, `mailbox.org`); deterministic certificate-matcher tests. |
| **TLS-RPT** | Aggregation + RFC 8460 §4 JSON round-trip (outbound); closed-loop gzip/JSON ingestion (inbound); live `_smtp._tls` lookup. |
| **Submission client** | SCRAM-SHA-256 crypto cross-validated against the server credential generator; a scriptable in-process fake server (Autobahn-style "mean" connection drops/stalls detected in < 10 s, never a 60 s hang; a TLS handshake the server never answers, after STARTTLS or on an implicit TLS port, ends after the command timeout); a live STARTTLS+SCRAM end-to-end send; a hanging server aborted promptly on caller cancellation. |
| **DNS** | Live queries via the Hermod `DNSClient` against real domains. |
| **Inbound session** | Raw-socket wire tests (`SMTPSessionWireTests`) for line endings, smuggling variants, BDAT chunk consumption, submission-port authentication, the session state `STARTTLS` discards, session limits, the verification switches, the octets handed to the store, recipient checks at `RCPT` and a failing store,
the certificate chosen per handshake (renewal without restart, SNI, none yet, implicit TLS, PEM as certbot writes it); the whole server is additionally run against the external [SMTPConformanceTests](https://github.com/Vanaheimr/SMTPConformanceTests) suite (RFC-by-RFC, plus swaks, smtplib, openssl and Postfix smtp-sink). |

The committed SMTP regression suite (`HermodTests/SMTP/`) contains **604 passing
tests, 0 failed, 0 skipped** as of the verification date, covering the message
builders and OpenPGP (`EMailBuilderTests`), reading messages (`MimeMessageTests`),
MDN (`MdnTests`, `MdnStorageTests`),
DSN (`DsnTests`), priority (`PriorityTests`), `MAIL`/`RCPT` parameters
(`ESMTPParametersTests`), the inbound session on the wire
(`SMTPSessionWireTests`), relayed parameters (`SMTPRelayParameterTests`), null MX
(`SMTPOutboundNullMxTests`), delivery to public addresses only
(`SMTPOutboundClientTests.PublicAddresses`), the file queue
(`FileMailQueueTests`), the user store (`FileUserStoreTests`), and the
submission client (`SMTPSubmissionClientTests`, `SMTPSubmissionClientWireTests`,
`SMTPSubmissionClientStartTlsTests`, `SMTPSubmissionClientTlsScramTests`,
`SMTPSubmissionClientHeloFallbackTests`, `SMTPSubmissionClient8BitTests`). The
SPF/DKIM/DMARC/ARC/DANE/TLS-RPT engines were validated with the dedicated
harnesses listed above.

Run the committed suite with:

```powershell
dotnet test HermodTests\HermodTests.csproj --filter "FullyQualifiedName~Tests.SMTP"
```

## Deliberate exclusions and qualification

Hermod's SMTP stack is **protocol- and standards-complete for its intended
scope** — a correct, tested reference implementation of the modern SMTP,
transport-security, and email-authentication standards. These boundaries are
explicit:

- **Not a hardened production MX.** Against spam there are DNS blocklists, opt-in,
  and nothing else (no greylisting, content scoring or reputation); without an
  `IRecipientValidator`, recipients are accepted catch-all with no
  mailbox-existence check (backscatter risk). The parsers of untrusted input
  are fuzzed with every test run - briefly, with a fixed seed, on changed but
  once valid input (`MailParserFuzzTests`, `SMTPSessionWireTests.Fuzz`);
  `HERMOD_FUZZ_ITERATIONS` searches for longer. They have had no coverage-guided
  fuzzing and no independent security audit.
- **No mailbox access protocol.** Inbound mail is stored as flat `.eml` files;
  IMAP/POP/Maildir and quota are out of scope.
- **SPF `exp=`** is not implemented: a refusal does not carry the explanation
  the domain publishes.
- **Operational gaps:** no metrics/alerting; queue entries are written
  atomically, but queue durability is not battle-tested.
- **A demonstration user store** (`FileUserStore`, a flat file): passwords are
  checked against salted PBKDF2 SCRAM keys, with an unsalted SHA-256 column only
  as a fallback for accounts without them; a missing file is created with no
  accounts. Replace it with a real database/LDAP.
- Modeling a command, parameter, or extension does not imply a policy engine:
  DSN/MDN/MT-PRIORITY/REQUIRETLS are honored per their RFCs, but site delivery
  policy is the operator's.

A claim of exhaustive RFC conformance would additionally require a maintained
requirement-by-requirement matrix, external compliance tooling, and continuous,
coverage-guided parser fuzzing.

## Maintenance rule

When SMTP behavior changes:

1. Add a focused protocol/unit regression test under `HermodTests/SMTP/`.
2. Where an independent oracle exists (`dkimpy`, GnuPG, PSL vectors, a live signed
   domain), cross-validate against it rather than only self-consistency.
3. Use a raw/scriptable peer for wire-specific or "mean" behavior a high-level
   client cannot produce (abrupt drops, stalls, malformed replies).
4. Update this document's support statements, the standards tables, the exclusions,
   and the last verification date. If the change is user-visible, also update the
   operational guide, the `README.md` of the separate
   [**Vanaheimr/SMTPServerCLI**](https://github.com/Vanaheimr/SMTPServerCLI/blob/master/README.md)
   repository.
