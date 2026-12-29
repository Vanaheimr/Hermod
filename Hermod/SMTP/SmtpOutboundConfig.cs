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

using System.Text;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    public sealed record SmtpOutboundConfig
    {
        public required String   LocalHostname        { get; init; }
        public          UInt32   ConnectTimeoutMs     { get; init; } = 30_000;
        /// <summary>
        /// How long the next hop may take to answer, to the end of its reply, in however many
        /// pieces it comes: the greeting, EHLO, MAIL, RCPT, DATA, and the TLS handshake after the
        /// 220 to STARTTLS. RFC 5321
        /// §4.5.3.2: "the minimum per-command timeout values SHOULD be as follows" - 5 minutes for
        /// the initial 220 message (§4.5.3.2.1: "Many SMTP servers accept a TCP connection but
        /// delay delivery of the 220 message until their system load permits"), MAIL and RCPT.
        /// </summary>
        public          UInt32   ReadTimeoutMs        { get; init; } = 300_000;

        /// <summary>
        /// How long one block of the message may take to be sent - §4.5.3.2.5, Data Block: 3
        /// minutes, "while awaiting the completion of each TCP SEND call transmitting a chunk of
        /// data". Per block, not for the whole message.
        /// </summary>
        public          UInt32   WriteTimeoutMs       { get; init; } = 180_000;

        /// <summary>
        /// How long the next hop may take to answer the end of the message. §4.5.3.2.6, DATA
        /// Termination: 10 minutes - "A spurious timeout at this point would be very wasteful and
        /// would typically result in delivery of multiple copies of the message, since it has
        /// been successfully sent and the server has accepted responsibility for delivery."
        /// </summary>
        public          UInt32   DataTerminationTimeoutMs  { get; init; } = 600_000;
        public          Boolean  RequireStartTls      { get; init; } = false;

        /// <summary>
        /// Use STARTTLS where the next hop offers it. Where nothing requires TLS - no MTA-STS policy
        /// in enforce mode, no DANE, no REQUIRETLS, no credentials for a smart host, no
        /// RequireStartTls -, a next hop that does not offer it, refuses it, or fails the handshake
        /// gets the message in cleartext (RFC 7435 §4).
        /// </summary>
        public          Boolean  PreferStartTls       { get; init; } = true;

        /// <summary>
        /// Require a valid server certificate for EVERY TLS delivery (not just enforced ones).
        /// Default false = opportunistic TLS (RFC 7435): encrypt even with a bad certificate.
        /// A certificate that is not valid keeps the message back then: it does not go in cleartext.
        /// Certificates are always validated strictly when TLS is enforced (MTA-STS enforce,
        /// REQUIRETLS, or RequireStartTls), regardless of this flag.
        /// </summary>
        public          Boolean  RequireValidCertificate { get; init; } = false;

        /// <summary>
        /// Decide on a next hop's certificate yourself - for a private CA, or a pinned certificate:
        /// (MX host, certificate, chain, policy errors) -> accept. When set, it replaces the PKIX
        /// check, strict or opportunistic; DANE (RFC 7672) still authenticates against TLSA alone.
        /// </summary>
        public          Func<String, System.Security.Cryptography.X509Certificates.X509Certificate2?, System.Security.Cryptography.X509Certificates.X509Chain?, System.Net.Security.SslPolicyErrors, Boolean>?  RemoteCertificateValidator { get; init; }

        /// <summary>
        /// Enable DANE (RFC 7672): look up DNSSEC-validated TLSA records for the target MX and,
        /// when present, enforce STARTTLS and authenticate the server certificate against them.
        /// Requires a DNSSEC-aware resolver path (the DNS client's DO bit is enabled automatically).
        /// Default false.
        /// </summary>
        public          Boolean  EnableDane           { get; init; } = false;

        /// <summary>
        /// The HTTP handler that fetches MTA-STS policies (RFC 8461 §3.3) - for a proxy, or a policy
        /// host whose certificate the system does not trust. By default one that follows no
        /// redirects; with any handler, a policy reached through a redirect is not taken.
        /// </summary>
        public          HttpMessageHandler?  MtaStsHttpHandler  { get; init; }

        /// <summary>
        /// Deliver to the internet's addresses only (<see cref="PublicAddresses.IsPublic"/>): an MX
        /// host - or the domain itself, when it has no MX, or an address literal - whose addresses
        /// are this host's, its network's or otherwise reserved (127.0.0.1, 10.x, fd00::/8, and such
        /// an IPv4 address inside NAT64, 6to4 or Teredo) is not connected to, and MTA-STS policies
        /// are fetched from public addresses only, without a proxy. Otherwise whoever owns a domain
        /// could lead this server into its own network - by sending it mail to answer, or to bounce.
        /// When no MX host of a domain has a public address, the message bounces (5.4.4).
        /// A smart host is exempt: it is configured, not named by a stranger, and may well be on
        /// this machine. Default false.
        /// </summary>
        public          Boolean  PublicAddressesOnly  { get; init; }

        /// <summary>
        /// Which addresses count as public under <see cref="PublicAddressesOnly"/> - for tests,
        /// which have no other address than the loopback.
        /// </summary>
        internal        Func<System.Net.IPAddress, Boolean>  IsPublicAddress  { get; init; } = PublicAddresses.IsPublic;

        /// <summary>
        /// The port of an MX host - 25 (RFC 5321 §4.5.4.2); another only for tests, which cannot listen there.
        /// </summary>
        internal        IPPort   MxPort               { get; init; } = IPPort.SMTP;

        public          String?  SmartHost            { get; init; }  // Optional relay host
        public          IPPort   SmartHostPort        { get; init; } = IPPort.SMTP;
        public          String?  SmartHostUsername    { get; init; }
        public          String?  SmartHostPassword    { get; init; }

        /// <summary>
        /// Whether the smart host credentials may be sent without TLS - for a relay on the
        /// loopback, never one across a network. Without it, a smart host that offers no
        /// STARTTLS gets no password, and the message waits.
        /// </summary>
        public          Boolean  SmartHostAuthWithoutTls  { get; init; }

        /// <summary>
        /// The DNSSEC trust anchors DANE validates against - for a private signed zone, or a test.
        /// By default the IANA root key.
        /// </summary>
        public          IReadOnlyList<DS>?  DnssecTrustAnchors  { get; init; }
    }

}
