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

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    public sealed record SMTPServerConfig
    {
        public required String    Hostname                  { get; init; }

        /// <summary>
        /// The addresses to listen on; every port below is bound on each of them. Default: every
        /// IPv4 address. <see cref="System.Net.IPAddress.IPv6Any"/> is every IPv6 address and IPv6
        /// only - list it beside <see cref="System.Net.IPAddress.Any"/> for both;
        /// <see cref="System.Net.IPAddress.Loopback"/> keeps the server to this host.
        /// </summary>
        public IReadOnlyList<System.Net.IPAddress> ListenAddresses { get; init; } = [ System.Net.IPAddress.Any ];

        /// <summary>
        /// Listening sockets handed over for the MTA port - by systemd's socket activation, say,
        /// which binds port 25 so that the server needs no privilege for it. With any, the server
        /// accepts on them instead of binding <see cref="Port"/> on <see cref="ListenAddresses"/>.
        /// They stay the caller's: <see cref="Server.SMTPServer.Stop"/> stops accepting on them
        /// and leaves them open.
        /// </summary>
        public IReadOnlyList<System.Net.Sockets.Socket> InheritedMtaSockets          { get; init; } = [];

        /// <summary>
        /// Listening sockets handed over for the submission port, as <see cref="InheritedMtaSockets"/>.
        /// </summary>
        public IReadOnlyList<System.Net.Sockets.Socket> InheritedSubmissionSockets   { get; init; } = [];

        /// <summary>
        /// Listening sockets handed over for the implicit-TLS port, as <see cref="InheritedMtaSockets"/>.
        /// Accepted on only where the port would be bound: with a certificate and
        /// <see cref="EnableImplicitTls"/>.
        /// </summary>
        public IReadOnlyList<System.Net.Sockets.Socket> InheritedImplicitTlsSockets  { get; init; } = [];

        /// <summary>
        /// The MTA port. 0 lets the system choose one; <see cref="Server.SMTPServer.MtaEndPoints"/>
        /// tells which (likewise for the other ports).
        /// </summary>
        public          IPPort    Port                      { get; init; } = IPPort.SMTP;
        public          IPPort    SubmissionPort            { get; init; } = IPPort.Parse(587);

        /// <summary>
        /// Implicit-TLS submission port (RFC 8314 "SMTPS"): the whole connection is TLS from
        /// the first byte, no plaintext STARTTLS upgrade. Only bound when a certificate is
        /// configured and <see cref="EnableImplicitTls"/> is true.
        /// </summary>
        public          IPPort    ImplicitTlsPort           { get; init; } = IPPort.Parse(465);

        /// <summary>
        /// Whether to bind the implicit-TLS submission port (requires a certificate).
        /// </summary>
        public          Boolean   EnableImplicitTls         { get; init; } = true;
        public          String    MailStoragePath           { get; init; } = "./mailstore";

        /// <summary>
        /// The server certificate, read once at start: a PKCS#12 file, or a PEM file with
        /// the certificate and its intermediates (certbot's fullchain.pem) - the key then in
        /// <see cref="CertificateKeyPath"/> or in the same file. For a certificate that is
        /// renewed while the server runs, see <see cref="ServerCertificateSelector"/>.
        /// </summary>
        public          String?   CertificatePath           { get; init; }

        /// <summary>
        /// For a PEM <see cref="CertificatePath"/>: the file with the private key (certbot's
        /// privkey.pem); null when it is in the certificate file.
        /// </summary>
        public          String?   CertificateKeyPath        { get; init; }

        /// <summary>
        /// For a PKCS#12 <see cref="CertificatePath"/>: its password.
        /// </summary>
        public          String?   CertificatePassword       { get; init; }

        /// <summary>
        /// Asked at every TLS handshake - STARTTLS and implicit TLS - for the certificate to
        /// present and its intermediates, with the name the client asked for (SNI; null when
        /// it named none). So a certificate renewed while the server runs is presented from
        /// the next handshake on, and one server can present different certificates for
        /// different names. An answer of null means no TLS for now: STARTTLS is not offered,
        /// and an implicit-TLS connection is closed. Takes precedence over
        /// <see cref="CertificatePath"/>. <see cref="ServerCertificateFile.Selector"/> is one.
        /// </summary>
        public Func<String?, ServerCertificateChain?>?  ServerCertificateSelector  { get; init; }
        public          TimeSpan  SessionTimeout            { get; init; } = TimeSpan.FromMinutes(5);

        /// <summary>
        /// The fixed maximum message size in octets (RFC 1870 §5), 25 MB by default: announced
        /// in the reply to EHLO ("SIZE 26214400"), and a declared size, a message by DATA or one
        /// by BDAT that is larger is refused with 552. 0 (or less) means none: RFC 1870
        /// §3, "A parameter value of 0 (zero) indicates that no fixed maximum message size is in
        /// force" - announced as "SIZE 0", and no message is refused for its size, short of what
        /// one session can hold in memory at all (about 1 GiB).
        /// </summary>
        public          Int32     MaxMessageSize            { get; init; } = 25 * 1024 * 1024; // 25 MB
        public          Int32     MaxRecipients             { get; init; } = 100;

        /// <summary>
        /// The most Received fields a message may arrive with. RFC 5321 §6.3: "Simple counting
        /// of the number of "Received:" header fields in a message has proven to be an
        /// effective, although rarely optimal, method of detecting loops in mail systems. SMTP
        /// servers using this technique SHOULD use a large rejection threshold, normally at
        /// least 100 Received entries." A message with more has gone round in a loop, and is
        /// refused with 554 5.4.6.
        /// </summary>
        public          Int32     MaxReceivedFields         { get; init; } = 100;

        /// <summary>
        /// Maximum length of a command line incl. CRLF. RFC 5321 §4.5.3.1.4 requires 512 at least;
        /// RFC 3461 §5.4, of a server that offers DSN: "A conforming MTA MUST be able to accept
        /// SMTP command-lines which are at least 1036 characters long", and "a command-line large
        /// enough for each SMTP command and any combination of ESMTP parameters which may be used
        /// with that command" - SIZE, BODY, AUTH, ENVID, RET, SMTPUTF8, MT-PRIORITY and REQUIRETLS
        /// on MAIL, NOTIFY and ORCPT on RCPT, each at the most its RFC allows. 2048 by default;
        /// not less than 1036 while DSN is offered.
        /// </summary>
        public          Int32     MaxCommandLineLength      { get; init; } = 2048;

        /// <summary>
        /// Maximum length of an AUTH command and of each line of its exchange, CR LF included.
        /// RFC 4954 §4: "Clients and servers MUST be able to handle the maximum encoded size of
        /// challenges and responses generated by their supported authentication mechanisms. This
        /// requirement is independent of any line length limitations the client or server may
        /// have in other parts of its protocol implementation. (At the time of writing of this
        /// document, 12288 octets is considered to be a sufficient line length limit for handling
        /// of deployed authentication mechanisms.)" PLAIN alone needs 1024 octets of base64 for
        /// what RFC 4616 §2 has a server take.
        /// </summary>
        public          Int32     MaxAuthLineLength         { get; init; } = 12288;

        /// <summary>
        /// Maximum length of a DATA text line incl. CRLF (RFC 5321 §4.5.3.1.6 recommends 1000;
        /// defaulted higher to tolerate real-world long-line mail while still bounding memory).
        /// </summary>
        public          Int32     MaxTextLineLength         { get; init; } = 2048;
        /// <summary>
        /// What to do with a bare CR or LF inside DATA content. Neither is ever a line end
        /// (RFC 5321 §2.3.8) — that is what keeps "&lt;LF&gt;.&lt;LF&gt;" from ending a message
        /// (SMTP smuggling). True (default): reject the message with 550 after the end of data.
        /// False: accept it, turning each bare CR or LF into a CR LF of its own, for peers that
        /// send bare LFs and cannot be fixed.
        /// </summary>
        public          Boolean   RejectBareLineEndings     { get; init; } = true;
        public          Boolean   RequireStartTls           { get; init; } = false;

        /// <summary>
        /// Verify DKIM signatures of inbound mail and report them in Authentication-Results.
        /// DKIM is advisory either way (RFC 6376 §6.1); DMARC still evaluates it for alignment.
        /// </summary>
        public          Boolean   VerifyDkim                { get; init; } = true;

        /// <summary>
        /// Check SPF for inbound mail: a hard fail (-all) is rejected with 550 5.7.23, and the
        /// result is reported in Authentication-Results. False skips both; DMARC still
        /// evaluates SPF for alignment.
        /// </summary>
        public          Boolean   VerifySpf                 { get; init; } = true;

        /// <summary>
        /// Evaluate DMARC for inbound mail: mark what fails under p=quarantine or p=reject, report
        /// the result in Authentication-Results and feed DMARC reporting. False skips all of it.
        /// Whether p=reject refuses a message is <see cref="RejectOnDmarcPolicy"/>'s to say.
        /// </summary>
        public          Boolean   VerifyDmarc               { get; init; } = true;

        /// <summary>
        /// Whether a message that fails DMARC under p=reject is refused - what else the receiver knows
        /// about it: of the sending domain, of the client, of its own users' mailing lists. None, the
        /// default, knows nothing else, and the message is taken and marked as under p=quarantine.
        /// </summary>
        /// <remarks>
        /// RFC 9989 §7.4: "Mail Receivers MUST NOT reject incoming messages solely on the basis of a
        /// "p=reject" policy by the sending domain", and "In the absence of other knowledge and
        /// analysis, Mail Receivers MUST treat such failing mail as if the policy were "p=quarantine"
        /// rather than "p=reject"" - a mailing list breaks the signature of its members' mail, and is
        /// no forger. A server that returns true for every message refuses as RFC 7489 had it. An SPF
        /// record that says "-all" of the client refuses the message in any case
        /// (<see cref="VerifySpf"/>). Called for each such message, with the result of its
        /// verification and the client's address; it must be thread-safe.
        /// </remarks>
        public Func<DnsVerificationResult, System.Net.IPAddress, Boolean>?  RejectOnDmarcPolicy  { get; init; }

        /// <summary>
        /// Domains considered "local" - mail to these is stored locally.
        /// Mail to other domains requires authentication (relay). A domain literal of one of the
        /// server's own addresses - the one a client reached it on, or one of
        /// <see cref="ListenAddresses"/> but the wildcards - is local too (RFC 1123 §5.2.17), and so
        /// is the postmaster at <see cref="Hostname"/>, the address "RCPT TO:&lt;Postmaster&gt;" is
        /// taken for (RFC 5321 §4.5.1).
        /// </summary>
        public HashSet<String>   LocalDomains               { get; init; } = ["localhost", "localhost.localdomain"];

        /// <summary>
        /// Decides whether a domain is local, instead of <see cref="LocalDomains"/>: for a server
        /// whose domains change while it runs - managed in a web interface, say - and which
        /// should not have to restart, and drop the sessions in flight, for a new one.
        /// Called for every RCPT, with the domain as the client sent it; it must be thread-safe
        /// and answer without regard to case.
        /// </summary>
        public Func<String, Boolean>?  LocalDomainCheck      { get; init; }

        /// <summary>
        /// Require authentication for relaying to external domains.
        /// MUST be true in production to prevent becoming an open relay!
        /// </summary>
        public          Boolean  RequireAuthForRelay        { get; init; } = true;

        /// <summary>
        /// The DNS blocklists asked about clients that are not signed in, and what a
        /// client gets that one names - none: no list is asked.
        /// </summary>
        public DnsBlocklistConfig?  DnsBlocklists           { get; init; }

        /// <summary>
        /// The SASL mechanisms offered and taken - PLAIN, LOGIN, SCRAM-SHA-256, EXTERNAL -
        /// or null for all of them. A user store that keeps no SCRAM keys leaves SCRAM out:
        /// a mail program that chose it could never sign in.
        /// </summary>
        public IReadOnlyList<String>?  AuthMechanisms        { get; init; }

        /// <summary>
        /// Whether AUTH is offered on the MTA port (25) too, where other servers deliver
        /// - or on the submission ports only, where mail programs send.
        /// </summary>
        public Boolean              AuthOnMtaPort           { get; init; } = true;

        /// <summary>
        /// Require authentication on submission port (587) even for local delivery.
        /// RFC 6409 recommends this.
        /// </summary>
        public          Boolean  RequireAuthOnSubmission    { get; init; } = true;


        #region DMARC reporting (RFC 7489 §7)

        /// <summary>
        /// Emit DMARC aggregate (RUA) reports for domains that request them. Off by default:
        /// a receiver is not required to send reports, and doing so needs a working outbound
        /// path and a domain identity the reports can be DKIM-aligned with.
        /// </summary>
        public          Boolean   EnableDmarcReporting       { get; init; } = false;

        /// <summary>
        /// Also emit DMARC forensic (RUF/failure) reports. Separate opt-in because forensic
        /// reports contain message content and are privacy-sensitive (RFC 7489 §7.3).
        /// </summary>
        public          Boolean   EnableDmarcForensic        { get; init; } = false;

        /// <summary>
        /// Automatically generate a Message Disposition Notification (read receipt, RFC 8098) when a
        /// locally-delivered message requested one. Opt-in and privacy-sensitive: automatic MDNs confirm
        /// a live address and can be abused (RFC 8098 §2.1). Only effective when an outbound queue exists
        /// to send the MDN through.
        /// </summary>
        public          Boolean   EnableAutoMdn              { get; init; } = false;

        /// <summary>
        /// How often aggregate reports are generated (RFC 7489 default 86400 s).
        /// </summary>
        public          TimeSpan  DmarcReportInterval        { get; init; } = TimeSpan.FromHours(24);

        /// <summary>
        /// org_name reported in aggregate reports. Defaults to <see cref="Hostname"/>.
        /// </summary>
        public          String?   DmarcReportOrgName         { get; init; }

        /// <summary>
        /// From/contact address for outgoing reports. Defaults to postmaster@&lt;hostname&gt;.
        /// </summary>
        public          String?   DmarcReportEmail           { get; init; }

        #endregion

        #region TLS-RPT ingestion (RFC 8460)

        /// <summary>
        /// Ingest inbound SMTP TLS Reporting (TLS-RPT) reports delivered to our <c>_smtp._tls</c>
        /// <c>rua</c> mailbox: detect them, decompress + parse the RFC 8460 JSON, persist and log
        /// a summary. Off by default.
        /// </summary>
        public          Boolean   EnableTlsRptIngestion      { get; init; } = false;

        /// <summary>
        /// How large the JSON of a received TLS-RPT report may be, unpacked (10 MiB by
        /// default): a report that unpacks to more is no report - neither unpacked further,
        /// nor kept (RFC 8460 §6.5, RFC 6713 §4).
        /// </summary>
        public          Int32     MaxTlsRptReportSize        { get; init; } = 10 * 1024 * 1024;

        #endregion



        /// <summary>
        /// Check if a domain is local (case-insensitive): <see cref="LocalDomainCheck"/> when
        /// there is one, otherwise <see cref="LocalDomains"/>. A domain in U-labels and the same
        /// domain in A-labels are one domain: RFC 6531 §3.7 has a client write "bücher.test" in an
        /// SMTPUTF8 transaction and "xn--bcher-kva.test" outside one - either is local when the
        /// domain is, however it was configured. The check is asked about each form.
        /// </summary>
        public          Boolean  IsLocalDomain(String domain)

             => LocalDomainCheck is not null
                    ? LocalDomainCheck(domain) ||
                      (Idna.ToAscii  (domain) is var ascii   && ascii   != domain && LocalDomainCheck(ascii)) ||
                      (Idna.ToUnicode(domain) is var unicode && unicode != domain && LocalDomainCheck(unicode))
                    : LocalDomains.Any(local => Idna.SameDomain(local, domain));

    }

}
