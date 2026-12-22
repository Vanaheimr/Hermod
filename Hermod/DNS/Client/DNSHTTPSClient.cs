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
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

using Newtonsoft.Json.Linq;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.TCP;
using System.Diagnostics.CodeAnalysis;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    public enum DNSHTTPSMode
    {
        GET,
        POST,
        JSON
    }


    /// <summary>
    /// A DNS HTTPS client for a single DNS server.
    /// 
    /// Can be A GET request with a base64url-encoded DNS query in the URL,
    /// or a POST request with the DNS query in the body.
    /// 
    /// DNS JSON requests/responses are also supported by Google and Cloudflare.
    /// </summary>
    public class DNSHTTPSClient : AHTTPClient,
                                  IDNSClientWithTransport
    {

        #region Data

        /// <summary>
        /// The default DNS query timeout.
        /// </summary>
        public static readonly TimeSpan DefaultQueryTimeout = TimeSpan.FromSeconds(23.5);

        private readonly SemaphoreSlim httpStreamLock = new(1, 1);
        private readonly ILogger<DNSHTTPSClient> logger;

        /// <summary>
        /// Set by DisposeAsync, so that a query asked afterwards is refused rather
        /// than let in to reconnect a client that is going away.
        /// </summary>
        private volatile Boolean disposed;

        public new const  String DefaultHTTPUserAgent    = "Hermod DNS HTTP Test Client";

        #endregion

        #region Properties

        /// <summary>
        /// The DNS request mode.
        /// </summary>
        public DNSHTTPSMode  Mode                { get; set; }

        /// <summary>
        /// Whether DNS recursion is desired.
        /// </summary>
        public Boolean?      RecursionDesired    { get; set; }

        /// <summary>
        /// The DNS query timeout.
        /// </summary>
        public TimeSpan      QueryTimeout        { get; set; }

        /// <summary>
        /// Optional EDNS0 options to include in every DNS query.
        /// </summary>
        public List<EDNSOption>  EDNSOptions      { get; } = [];

        /// <inheritdoc />
        public Boolean           DnssecOK         { get; set; }

        /// <summary>
        /// The EDNS(0) payload size this client advertises (RFC 6891 §6.2.3).
        /// Set to 0 to send no OPT record at all, which announces no EDNS(0)
        /// support and rules out padding.
        /// </summary>
        /// <remarks>
        /// The number itself is inert here, and deliberately so. RFC 8484 §6:
        /// "DoH servers using this media type MUST ignore the value given for
        /// the EDNS UDP payload size in DNS requests" — there is no datagram to
        /// size, so nothing on the far side may act on it. What the field is for
        /// on this transport is the OPT record it forces into existence, since
        /// that is where the Padding option lives. Note the contrast with DoT,
        /// where the same value is also the ceiling RFC 7830 §4 puts on the
        /// reply; over DoH a responder is required to disregard it.
        /// </remarks>
        public UInt16            UDPPayloadSize   { get; set; } = DNSPacket.DefaultUDPPayloadSize;

        /// <summary>
        /// Whether every query goes out under a DNS ID of 0 (RFC 8484 §4.1).
        /// </summary>
        /// <remarks>
        /// <para>
        /// RFC 8484 §4.1: "In order to maximize HTTP cache friendliness, DoH
        /// clients using media formats that include the ID field from the DNS
        /// message header, such as 'application/dns-message', SHOULD use a DNS ID
        /// of 0 in every DNS request. HTTP correlates the request and response,
        /// thus eliminating the need for the ID in a media type such as
        /// 'application/dns-message'. The use of a varying DNS ID can cause
        /// semantically equivalent DNS queries to be cached separately."
        /// </para>
        /// <para>
        /// The last sentence is the whole point, and it is about caches rather
        /// than about the ID: two requests asking the same question have to be
        /// byte-identical for an HTTP cache to recognise them as the same
        /// request. A random ID makes every query unique and every cache entry a
        /// miss.
        /// </para>
        /// <para>
        /// This gives up nothing on this transport. A random ID is what RFC 5452
        /// §9.2 asks of a datagram transport, where it is one of the few things
        /// making an off-path spoof hard; here the HTTP response arrives on the
        /// connection its request went out on, and there is no second answer to
        /// tell apart from the first. The client still checks that the response
        /// carries the ID the query did — now a check that zero came back as
        /// zero, which is redundant rather than wrong, and costs nothing to keep.
        /// </para>
        /// </remarks>
        public Boolean           ZeroTransactionId { get; set; } = true;

        /// <summary>
        /// The block length queries are padded to, or 0 to send them unpadded.
        /// </summary>
        /// <remarks>
        /// <para>
        /// RFC 8467 §4.1: "Clients SHOULD pad queries to the closest multiple of
        /// 128 octets", qualified by "the recommendation above only applies if
        /// the DNS transport is encrypted". §1 says which transports that means:
        /// "Padding DNS messages is useful only when transport is encrypted
        /// using protocols such as DNS over Transport Layer Security [RFC7858],
        /// DNS over Datagram Transport Layer Security [RFC8094], or other
        /// encrypted DNS transports specified in the future." DoH is one of
        /// those — published the same month, and named nowhere in RFC 8467 —
        /// so the same block length applies and padding is on by default.
        /// </para>
        /// <para>
        /// RFC 8484 §9 says the same thing from the other side: "DoH servers can
        /// also add DNS padding [RFC7830] if the DoH client requests it in the
        /// DNS query." Requesting it is this client's part.
        /// </para>
        /// <para>
        /// This is DNS padding, inside the DNS message. HTTP/2 has padding of
        /// its own, at a different layer and under nobody's control here —
        /// RFC 8484 §4.1: "DoH clients can use HTTP/2 padding and compression
        /// [RFC7540] in the same way that other HTTP/2 clients use (or don't
        /// use) them."
        /// </para>
        /// </remarks>
        public UInt16            PaddingBlockSize { get; set; } = DNSPadding.QueryBlockSize;

        /// <summary>
        /// How this client signs its queries and checks the replies — TSIG
        /// (RFC 8945) or SIG(0) (RFC 2931). Unsigned by default.
        /// </summary>
        /// <remarks>
        /// Wire mode only. RFC 8484 §4.1 carries a DNS message, and a signature
        /// over that message survives base64url encoding untouched. The JSON APIs
        /// this client also speaks are a different thing entirely: Google's and
        /// Cloudflare's <c>application/dns-json</c> carries a *rendering* of an
        /// answer rather than the answer, so there are no octets to authenticate
        /// and neither mechanism applies. <c>TryParseJSONResponse</c> accordingly
        /// never consults this.
        /// </remarks>
        public DNSTransactionSecurity  TransactionSecurity { get; set; } = DNSTransactionSecurity.None;


        /// <summary>
        /// How to name this resolver in a log line.
        /// </summary>
        /// <remarks>
        /// RemoteIPAddress is only ever set by the constructors which are given
        /// one. A client created from a URL — the ordinary way to reach a public
        /// resolver — learns the address when the socket connects and knows none
        /// at all when it never did, so logging that field directly is where
        /// "(null):443" came from. The URL is what such a client was asked to
        /// reach, and it is known from the start.
        /// </remarks>
        private String DNSServerLabel
        {
            get
            {

                var ipAddress = CurrentRemoteIPAddress ?? RemoteIPAddress;

                if (ipAddress is null)
                    return RemoteURL.ToString();

                // Brackets, or "2001:...:8844:443" is anyone's guess as to where
                // the address stops and the port starts - RFC 3986 §3.2.2.
                return $"{ipAddress.Value.ToIPLiteral()}:{RemotePort ?? IPPort.HTTPS}";

            }
        }


        /// <summary>
        /// Where an answer from this client came from.
        /// </summary>
        /// <remarks>
        /// The address when there is one - the one actually connected, or the one
        /// this client was given - and the resolver's name when there is not. A
        /// client created from a URL has no address until its socket connects and
        /// none at all if it never does, and it still has to say where an answer
        /// came from. Every one of these used to be written as RemoteIPAddress!,
        /// putting a null into a field which did not admit one.
        /// </remarks>
        private DNSServerConfig OriginOf(TimeSpan? QueryTimeout = null)
        {

            var ipAddress   = CurrentRemoteIPAddress ?? RemoteIPAddress ?? RemoteURL.Host.IPAddress;
            var domainName  = RemoteURL.Host.DomainName;

            // A URL host is one or the other, so this is the name whenever there
            // is no address at all.
            return ipAddress is not null

                       ? new DNSServerConfig(
                             ipAddress.Value,
                             RemotePort ?? IPPort.HTTPS,
                             DNSTransport.HTTPS,
                             QueryTimeout
                         )

                       : new DNSServerConfig(
                             domainName!,
                             RemotePort ?? IPPort.HTTPS,
                             DNSTransport.HTTPS,
                             QueryTimeout
                         );

        }

        #endregion

        #region Constructor(s)

        #region DNSHTTPSClient(TCPPort, ...)

        /// <summary>
        /// Create a new DNS HTTPS client for the given TCP port on the loopback address:
        /// [::1] by default and under PreferIPv6 or IPv6Only, 127.0.0.1 under PreferIPv4 or IPv4Only.
        /// </summary>
        /// <param name="TCPPort">The TCP port to connect to.</param>
        /// <param name="Description">An optional description of this DNS HTTPS client.</param>
        /// <param name="Mode">The optional DNS request mode. Default is GET.</param>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        /// <param name="HTTPUserAgent">An optional HTTP user agent.</param>
        /// <param name="HTTPAuthentication">An optional HTTP authentication.</param>
        /// <param name="TLSHostname">An optional hostname for TLS SNI (Server Name Indication) and remote certificate validation.</param>
        /// <param name="RemoteCertificateValidator">An optional remote TLS server certificate validator.</param>
        /// <param name="TLSProtocols">The TLS protocols to use. Defaults to TLS 1.3 if not specified, and on macOS to TLS 1.2 and 1.3.</param>
        /// <param name="CipherSuitesPolicy">The TLS cipher suites policy to use. If null, the system defaults will be used.</param>
        /// <param name="CertificateChainPolicy">An optional TLS certificate chain policy to use for validating the server's certificate chain.</param>
        /// <param name="CertificateRevocationCheckMode">An optional TLS certificate revocation check mode to use for validating the server's certificate.</param>
        /// <param name="AllowRenegotiation">Whether to allow TLS renegotiation. Defaults to true if not specified.</param>
        /// <param name="AllowTLSResume">Whether to allow TLS session resumption. Defaults to false if not specified.</param>
        /// <param name="PreferIPv4">An optional IP version preference.</param>
        /// <param name="ConnectTimeout">An optional timeout for the connection attempt.</param>
        /// <param name="ReceiveTimeout">An optional timeout for receiving data.</param>
        /// <param name="SendTimeout">An optional timeout for sending data.</param>
        /// <param name="TransmissionRetryDelay">An optional delegate to calculate the delay between transmission retries.</param>
        /// <param name="MaxNumberOfRetries">An optional maximum number of transmission retries.</param>
        /// <param name="BufferSize">An optional buffer size for sending and receiving data.</param>
        /// <param name="DisableLogging">Disable logging of connection events and errors.</param>
        /// <param name="Logger">An optional logger.</param>
        /// <param name="LoggerFactory">An optional logger factory.</param>
        public DNSHTTPSClient(IPPort                                                     TCPPort,
                              I18NString?                                                Description                          = null,
                              DNSHTTPSMode?                                              Mode                                 = null,
                              Boolean?                                                   RecursionDesired                     = null,
                              TimeSpan?                                                  QueryTimeout                         = null,

                              String?                                                    HTTPUserAgent                        = null,
                              IHTTPAuthentication?                                       HTTPAuthentication                   = null,

                              String?                                                    TLSHostname                          = null,
                              RemoteTLSServerCertificateValidationHandler<IHTTPClient>?  RemoteCertificateValidator           = null,
                              SslProtocols?                                              TLSProtocols                         = null,
                              CipherSuitesPolicy?                                        CipherSuitesPolicy                   = null,
                              X509ChainPolicy?                                           CertificateChainPolicy               = null,
                              X509RevocationMode?                                        CertificateRevocationCheckMode       = null,
                              Boolean?                                                   AllowRenegotiation                   = null,
                              Boolean?                                                   AllowTLSResume                       = null,

                              IPVersionPreference?                                       PreferIPv4                           = null,
                              TimeSpan?                                                  ConnectTimeout                       = null,
                              TimeSpan?                                                  ReceiveTimeout                       = null,
                              TimeSpan?                                                  SendTimeout                          = null,
                              TransmissionRetryDelayDelegate?                            TransmissionRetryDelay               = null,
                              UInt16?                                                    MaxNumberOfRetries                   = null,
                              UInt32?                                                    BufferSize                           = null,

                              Boolean?                                                   DisableLogging                       = null,
                              ILogger<DNSHTTPSClient>?                                   Logger                               = null,
                              ILoggerFactory?                                            LoggerFactory                        = null)

            : base(IPvXAddress.Localhost,
                   TCPPort,
                   Description,
                   HTTPUserAgent ?? DefaultHTTPUserAgent,
                   HTTPAuthentication,
                   null,
                   null,
                   null,
                   null,

                   TLSHostname,
                   RemoteCertificateValidator is not null
                       ? (sender,
                          certificate,
                          certificateChain,
                          tlsClient,
                          policyErrors) => RemoteCertificateValidator.Invoke(
                                               sender,
                                               certificate,
                                               certificateChain,
                                               tlsClient as IHTTPClient,
                                               policyErrors
                                           )
                       : null,
                   null,
                   null,
                   null,
                   null,
                   TLSProtocols,
                   CipherSuitesPolicy,
                   CertificateChainPolicy,
                   CertificateRevocationCheckMode,
                   true,
                   null,
                   AllowRenegotiation,
                   AllowTLSResume,
                   null,

                   PreferIPv4,
                   ConnectTimeout,
                   ReceiveTimeout,
                   SendTimeout,
                   TransmissionRetryDelay,
                   MaxNumberOfRetries,
                   BufferSize ?? 4096,

                   true,
                   true,

                   DisableLogging,
                   LoggerFactory: LoggerFactory)

        {

            this.Mode              = Mode             ?? DNSHTTPSMode.GET;
            this.RecursionDesired  = RecursionDesired ?? true;
            this.QueryTimeout      = QueryTimeout     ?? TimeSpan.FromSeconds(23.5);
            this.logger            = Logger           ?? (LoggerFactory ?? NullLoggerFactory.Instance).CreateLogger<DNSHTTPSClient>();

        }

        #endregion

        #region DNSHTTPSClient(IPAddress, ...)

        /// <summary>
        /// Create a new DNS HTTPS client for the given DNS server.
        /// </summary>
        /// <param name="IPAddress">The DNS server to query.</param>
        /// <param name="TCPPort">The optional TCP port to connect to. Default is 443.</param>
        /// <param name="Description">An optional description of this DNS HTTPS client.</param>
        /// <param name="Mode">The optional DNS request mode. Default is GET.</param>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        /// <param name="HTTPUserAgent">An optional HTTP user agent.</param>
        /// <param name="HTTPAuthentication">An optional HTTP authentication.</param>
        /// <param name="TLSHostname">An optional hostname for TLS SNI (Server Name Indication) and remote certificate validation.</param>
        /// <param name="RemoteCertificateValidator">An optional remote TLS server certificate validator.</param>
        /// <param name="TLSProtocols">The TLS protocols to use. Defaults to TLS 1.3 if not specified, and on macOS to TLS 1.2 and 1.3.</param>
        /// <param name="CipherSuitesPolicy">The TLS cipher suites policy to use. If null, the system defaults will be used.</param>
        /// <param name="CertificateChainPolicy">An optional TLS certificate chain policy to use for validating the server's certificate chain.</param>
        /// <param name="CertificateRevocationCheckMode">An optional TLS certificate revocation check mode to use for validating the server's certificate.</param>
        /// <param name="AllowRenegotiation">Whether to allow TLS renegotiation. Defaults to true if not specified.</param>
        /// <param name="AllowTLSResume">Whether to allow TLS session resumption. Defaults to false if not specified.</param>
        /// <param name="PreferIPv4">An optional IP version preference.</param>
        /// <param name="ConnectTimeout">An optional timeout for the connection attempt.</param>
        /// <param name="ReceiveTimeout">An optional timeout for receiving data.</param>
        /// <param name="SendTimeout">An optional timeout for sending data.</param>
        /// <param name="TransmissionRetryDelay">An optional delegate to calculate the delay between transmission retries.</param>
        /// <param name="MaxNumberOfRetries">An optional maximum number of transmission retries.</param>
        /// <param name="BufferSize">An optional buffer size for sending and receiving data.</param>
        /// <param name="DisableLogging">Disable logging of connection events and errors.</param>
        /// <param name="Logger">An optional logger.</param>
        /// <param name="LoggerFactory">An optional logger factory.</param>
        public DNSHTTPSClient(IPAddress                                                 IPAddress,
                              IPPort?                                                    TCPPort                              = null,
                              I18NString?                                                Description                          = null,
                              DNSHTTPSMode?                                              Mode                                 = null,
                              Boolean?                                                   RecursionDesired                     = null,
                              TimeSpan?                                                  QueryTimeout                         = null,

                              String?                                                    HTTPUserAgent                        = null,
                              IHTTPAuthentication?                                       HTTPAuthentication                   = null,

                              String?                                                    TLSHostname                          = null,
                              RemoteTLSServerCertificateValidationHandler<IHTTPClient>?  RemoteCertificateValidator           = null,
                              SslProtocols?                                              TLSProtocols                         = null,
                              CipherSuitesPolicy?                                        CipherSuitesPolicy                   = null,
                              X509ChainPolicy?                                           CertificateChainPolicy               = null,
                              X509RevocationMode?                                        CertificateRevocationCheckMode       = null,
                              Boolean?                                                   AllowRenegotiation                   = null,
                              Boolean?                                                   AllowTLSResume                       = null,

                              IPVersionPreference?                                       PreferIPv4                           = null,
                              TimeSpan?                                                  ConnectTimeout                       = null,
                              TimeSpan?                                                  ReceiveTimeout                       = null,
                              TimeSpan?                                                  SendTimeout                          = null,
                              TransmissionRetryDelayDelegate?                            TransmissionRetryDelay               = null,
                              UInt16?                                                    MaxNumberOfRetries                   = null,
                              UInt32?                                                    BufferSize                           = null,

                              Boolean?                                                   DisableLogging                       = null,
                              ILogger<DNSHTTPSClient>?                                   Logger                               = null,
                              ILoggerFactory?                                            LoggerFactory                        = null)

            : base(IPAddress,
                   TCPPort       ?? IPPort.HTTPS,
                   Description,
                   HTTPUserAgent ?? DefaultHTTPUserAgent,
                   HTTPAuthentication,
                   null,
                   null,
                   null,
                   null,

                   TLSHostname,
                   RemoteCertificateValidator is not null
                       ? (sender,
                          certificate,
                          certificateChain,
                          tlsClient,
                          policyErrors) => RemoteCertificateValidator.Invoke(
                                               sender,
                                               certificate,
                                               certificateChain,
                                               tlsClient as IHTTPClient,
                                               policyErrors
                                           )
                       : null,
                   null,
                   null,
                   null,
                   null,
                   TLSProtocols,
                   CipherSuitesPolicy,
                   CertificateChainPolicy,
                   CertificateRevocationCheckMode,
                   true,
                   null,
                   AllowRenegotiation,
                   AllowTLSResume,
                   null,

                   PreferIPv4,
                   ConnectTimeout,
                   ReceiveTimeout,
                   SendTimeout,
                   TransmissionRetryDelay,
                   MaxNumberOfRetries,
                   BufferSize ?? 4096,

                   true,
                   true,

                   DisableLogging,
                   LoggerFactory: LoggerFactory)

        {

            this.Mode              = Mode             ?? DNSHTTPSMode.GET;
            this.RecursionDesired  = RecursionDesired ?? true;
            this.QueryTimeout      = QueryTimeout     ?? TimeSpan.FromSeconds(23.5);
            this.logger            = Logger           ?? (LoggerFactory ?? NullLoggerFactory.Instance).CreateLogger<DNSHTTPSClient>();

        }

        #endregion

        #region DNSHTTPSClient(URL, ...)

        /// <summary>
        /// Create a new DNS HTTPS client for the given DNS server.
        /// </summary>
        /// <param name="URL">The DNS server to query.</param>
        /// <param name="Description">An optional description of this DNS HTTPS client.</param>
        /// <param name="Mode">The optional DNS request mode. Default is GET.</param>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        /// <param name="HTTPUserAgent">An optional HTTP user agent.</param>
        /// <param name="HTTPAuthentication">An optional HTTP authentication.</param>
        /// <param name="TLSHostname">An optional hostname for TLS SNI (Server Name Indication) and remote certificate validation.</param>
        /// <param name="RemoteCertificateValidator">An optional remote TLS server certificate validator.</param>
        /// <param name="TLSProtocols">The TLS protocols to use. Defaults to TLS 1.3 if not specified, and on macOS to TLS 1.2 and 1.3.</param>
        /// <param name="CipherSuitesPolicy">The TLS cipher suites policy to use. If null, the system defaults will be used.</param>
        /// <param name="CertificateChainPolicy">An optional TLS certificate chain policy to use for validating the server's certificate chain.</param>
        /// <param name="CertificateRevocationCheckMode">An optional TLS certificate revocation check mode to use for validating the server's certificate.</param>
        /// <param name="AllowRenegotiation">Whether to allow TLS renegotiation. Defaults to true if not specified.</param>
        /// <param name="AllowTLSResume">Whether to allow TLS session resumption. Defaults to false if not specified.</param>
        /// <param name="PreferIPv4">An optional IP version preference.</param>
        /// <param name="ConnectTimeout">An optional timeout for the connection attempt.</param>
        /// <param name="ReceiveTimeout">An optional timeout for receiving data.</param>
        /// <param name="SendTimeout">An optional timeout for sending data.</param>
        /// <param name="TransmissionRetryDelay">An optional delegate to calculate the delay between transmission retries.</param>
        /// <param name="MaxNumberOfRetries">An optional maximum number of transmission retries.</param>
        /// <param name="BufferSize">An optional buffer size for sending and receiving data.</param>
        /// <param name="DisableLogging">Disable logging of connection events and errors.</param>
        /// <param name="DNSClient">An optional DNS client to use.</param>
        /// <param name="Logger">An optional logger.</param>
        /// <param name="LoggerFactory">An optional logger factory.</param>
        public DNSHTTPSClient(URL                                                        URL,
                              I18NString?                                                Description                          = null,
                              DNSHTTPSMode?                                              Mode                                 = null,
                              Boolean?                                                   RecursionDesired                     = null,
                              TimeSpan?                                                  QueryTimeout                         = null,

                              String?                                                    HTTPUserAgent                        = null,
                              IHTTPAuthentication?                                       HTTPAuthentication                   = null,

                              String?                                                    TLSHostname                          = null,
                              RemoteTLSServerCertificateValidationHandler<IHTTPClient>?  RemoteCertificateValidator           = null,
                              SslProtocols?                                              TLSProtocols                         = null,
                              CipherSuitesPolicy?                                        CipherSuitesPolicy                   = null,
                              X509ChainPolicy?                                           CertificateChainPolicy               = null,
                              X509RevocationMode?                                        CertificateRevocationCheckMode       = null,
                              Boolean?                                                   AllowRenegotiation                   = null,
                              Boolean?                                                   AllowTLSResume                       = null,

                              IPVersionPreference?                                       PreferIPv4                           = null,
                              TimeSpan?                                                  ConnectTimeout                       = null,
                              TimeSpan?                                                  ReceiveTimeout                       = null,
                              TimeSpan?                                                  SendTimeout                          = null,
                              TransmissionRetryDelayDelegate?                            TransmissionRetryDelay               = null,
                              UInt16?                                                    MaxNumberOfRetries                   = null,
                              UInt32?                                                    BufferSize                           = null,

                              Boolean?                                                   DisableLogging                       = null,
                              IDNSClient?                                                 DNSClient                            = null,
                              ILogger<DNSHTTPSClient>?                                   Logger                               = null,
                              ILoggerFactory?                                            LoggerFactory                        = null)

            : base(URL,
                   Description,
                   HTTPUserAgent ?? DefaultHTTPUserAgent,
                   HTTPAuthentication,
                   null,  // Accept
                   null,  // ContentType
                   null,  // Connection
                   null,  // DefaultRequestBuilder

                   TLSHostname,
                   RemoteCertificateValidator is not null
                       ? (sender,
                          certificate,
                          certificateChain,
                          aHTTPTestClient,
                          policyErrors) => RemoteCertificateValidator.Invoke(
                                               sender,
                                               certificate,
                                               certificateChain,
                                               aHTTPTestClient as IHTTPClient,
                                               policyErrors
                                           )
                       : null,
                   null,  // LocalCertificateSelector
                   null,  // ClientCertificates
                   null,  // ClientCertificateContext
                   null,  // ClientCertificateChain
                   TLSProtocols,
                   CipherSuitesPolicy,
                   CertificateChainPolicy,
                   CertificateRevocationCheckMode,
                   null,  // ApplicationProtocols
                   AllowRenegotiation,
                   AllowTLSResume,
                   null,  // TOTPConfig

                   PreferIPv4,
                   ConnectTimeout,
                   ReceiveTimeout,
                   SendTimeout,
                   TransmissionRetryDelay,
                   MaxNumberOfRetries,
                   BufferSize  ?? 4096,

                   true,  // ConsumeRequestChunkedTEImmediately
                   true,  // ConsumeResponseChunkedTEImmediately

                   DisableLogging,
                   DNSClient,
                   LoggerFactory: LoggerFactory)

        {

            this.Mode              = Mode             ?? DNSHTTPSMode.GET;
            this.RecursionDesired  = RecursionDesired ?? true;
            this.QueryTimeout      = QueryTimeout     ?? TimeSpan.FromSeconds(23.5);
            this.logger            = Logger           ?? (LoggerFactory ?? NullLoggerFactory.Instance).CreateLogger<DNSHTTPSClient>();

            RemotePort ??= URL.Port ?? IPPort.HTTPS;

        }

        #endregion

        #endregion


        #region ConnectNew (IPAddress, ...)

        /// <summary>
        /// Create a new DNS HTTPS client and connect it to the given IP address and TCP port.
        /// </summary>
        /// <param name="IPAddress">The IP address to connect to.</param>
        /// <param name="TCPPort">The optional TCP port to connect to. Default is 443.</param>
        /// <param name="Description">An optional description of this DNS HTTPS client.</param>
        /// <param name="Mode">The optional DNS request mode. Default is GET.</param>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        /// <param name="HTTPUserAgent">An optional HTTP user agent.</param>
        /// <param name="HTTPAuthentication">An optional HTTP authentication.</param>
        /// <param name="TLSHostname">An optional hostname for TLS SNI (Server Name Indication) and remote certificate validation.</param>
        /// <param name="RemoteCertificateValidationHandler">An optional remote TLS server certificate validator.</param>
        /// <param name="TLSProtocols">The TLS protocols to use. Defaults to TLS 1.3 if not specified, and on macOS to TLS 1.2 and 1.3.</param>
        /// <param name="CipherSuitesPolicy">The TLS cipher suites policy to use. If null, the system defaults will be used.</param>
        /// <param name="CertificateChainPolicy">An optional TLS certificate chain policy to use for validating the server's certificate chain.</param>
        /// <param name="CertificateRevocationCheckMode">An optional TLS certificate revocation check mode to use for validating the server's certificate.</param>
        /// <param name="AllowRenegotiation">Whether to allow TLS renegotiation. Defaults to true if not specified.</param>
        /// <param name="AllowTLSResume">Whether to allow TLS session resumption. Defaults to false if not specified.</param>
        /// <param name="PreferIPv4">An optional IP version preference.</param>
        /// <param name="ConnectTimeout">An optional timeout for the connection attempt.</param>
        /// <param name="ReceiveTimeout">An optional timeout for receiving data.</param>
        /// <param name="SendTimeout">An optional timeout for sending data.</param>
        /// <param name="TransmissionRetryDelay">An optional delegate to calculate the delay between transmission retries.</param>
        /// <param name="MaxNumberOfRetries">An optional maximum number of transmission retries.</param>
        /// <param name="BufferSize">An optional buffer size for sending and receiving data.</param>
        /// <param name="DisableLogging">Disable logging of connection events and errors.</param>
        /// <param name="Logger">An optional logger.</param>
        /// <param name="LoggerFactory">An optional logger factory.</param>
        /// <returns>The new DNS HTTPS client, also when the connect failed, and the result of the connect.</returns>
        public static async Task<(DNSHTTPSClient?, TCPConnectionResult)>

            ConnectNew(IPAddress                                                 IPAddress,
                       IPPort?                                                    TCPPort                              = null,
                       I18NString?                                                Description                          = null,
                       DNSHTTPSMode?                                              Mode                                 = null,
                       Boolean?                                                   RecursionDesired                     = null,
                       TimeSpan?                                                  QueryTimeout                         = null,

                       String?                                                    HTTPUserAgent                        = null,
                       IHTTPAuthentication?                                       HTTPAuthentication                   = null,

                       String?                                                    TLSHostname                          = null,
                       RemoteTLSServerCertificateValidationHandler<IHTTPClient>?  RemoteCertificateValidationHandler   = null,
                       SslProtocols?                                              TLSProtocols                         = null,
                       CipherSuitesPolicy?                                        CipherSuitesPolicy                   = null,
                       X509ChainPolicy?                                           CertificateChainPolicy               = null,
                       X509RevocationMode?                                        CertificateRevocationCheckMode       = null,
                       Boolean?                                                   AllowRenegotiation                   = null,
                       Boolean?                                                   AllowTLSResume                       = null,

                       IPVersionPreference?                                       PreferIPv4                           = null,
                       TimeSpan?                                                  ConnectTimeout                       = null,
                       TimeSpan?                                                  ReceiveTimeout                       = null,
                       TimeSpan?                                                  SendTimeout                          = null,
                       TransmissionRetryDelayDelegate?                            TransmissionRetryDelay               = null,
                       UInt16?                                                    MaxNumberOfRetries                   = null,
                       UInt32?                                                    BufferSize                           = null,

                       Boolean?                                                   DisableLogging                       = null,
                       ILogger<DNSHTTPSClient>?                                   Logger                               = null,
                       ILoggerFactory?                                            LoggerFactory                        = null)

        {

            var client = new DNSHTTPSClient(

                             IPAddress,
                             TCPPort,
                             Description,
                             Mode,
                             RecursionDesired,
                             QueryTimeout,

                             HTTPUserAgent,
                             HTTPAuthentication,

                             TLSHostname,
                             RemoteCertificateValidationHandler,
                             TLSProtocols,
                             CipherSuitesPolicy,
                             CertificateChainPolicy,
                             CertificateRevocationCheckMode,
                             AllowRenegotiation,
                             AllowTLSResume,

                             PreferIPv4,
                             ConnectTimeout,
                             ReceiveTimeout,
                             SendTimeout,
                             TransmissionRetryDelay,
                             MaxNumberOfRetries,
                             BufferSize,

                             DisableLogging,
                             Logger,
                             LoggerFactory

                         );

            var response = await client.ConnectAsync().ConfigureAwait(false);

            return (client, response);

        }

        #endregion

        #region ConnectNew (URL, ...)

        /// <summary>
        /// Create a new DNS HTTPS client and connect it to the given URL.
        /// </summary>
        /// <param name="URL">The URL to connect to.</param>
        /// <param name="Description">An optional description of this DNS HTTPS client.</param>
        /// <param name="Mode">The optional DNS request mode. Default is GET.</param>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        /// <param name="HTTPUserAgent">An optional HTTP user agent.</param>
        /// <param name="HTTPAuthentication">An optional HTTP authentication.</param>
        /// <param name="TLSHostname">An optional hostname for TLS SNI (Server Name Indication) and remote certificate validation.</param>
        /// <param name="RemoteCertificateValidationHandler">An optional remote TLS server certificate validator.</param>
        /// <param name="TLSProtocols">The TLS protocols to use. Defaults to TLS 1.3 if not specified, and on macOS to TLS 1.2 and 1.3.</param>
        /// <param name="CipherSuitesPolicy">The TLS cipher suites policy to use. If null, the system defaults will be used.</param>
        /// <param name="CertificateChainPolicy">An optional TLS certificate chain policy to use for validating the server's certificate chain.</param>
        /// <param name="CertificateRevocationCheckMode">An optional TLS certificate revocation check mode to use for validating the server's certificate.</param>
        /// <param name="AllowRenegotiation">Whether to allow TLS renegotiation. Defaults to true if not specified.</param>
        /// <param name="AllowTLSResume">Whether to allow TLS session resumption. Defaults to false if not specified.</param>
        /// <param name="PreferIPv4">An optional IP version preference.</param>
        /// <param name="ConnectTimeout">An optional timeout for the connection attempt.</param>
        /// <param name="ReceiveTimeout">An optional timeout for receiving data.</param>
        /// <param name="SendTimeout">An optional timeout for sending data.</param>
        /// <param name="TransmissionRetryDelay">An optional delegate to calculate the delay between transmission retries.</param>
        /// <param name="MaxNumberOfRetries">An optional maximum number of transmission retries.</param>
        /// <param name="BufferSize">An optional buffer size for sending and receiving data.</param>
        /// <param name="DisableLogging">Disable logging of connection events and errors.</param>
        /// <param name="DNSClient">An optional DNS client to use.</param>
        /// <param name="Logger">An optional logger.</param>
        /// <param name="LoggerFactory">An optional logger factory.</param>
        /// <returns>The new DNS HTTPS client, also when the connect failed, and the result of the connect.</returns>
        public static async Task<(DNSHTTPSClient?, TCPConnectionResult)>

            ConnectNew(URL                                                        URL,
                       I18NString?                                                Description                          = null,
                       DNSHTTPSMode?                                              Mode                                 = null,
                       Boolean?                                                   RecursionDesired                     = null,
                       TimeSpan?                                                  QueryTimeout                         = null,

                       String?                                                    HTTPUserAgent                        = null,
                       IHTTPAuthentication?                                       HTTPAuthentication                   = null,

                       String?                                                    TLSHostname                          = null,
                       RemoteTLSServerCertificateValidationHandler<IHTTPClient>?  RemoteCertificateValidationHandler   = null,
                       SslProtocols?                                              TLSProtocols                         = null,
                       CipherSuitesPolicy?                                        CipherSuitesPolicy                   = null,
                       X509ChainPolicy?                                           CertificateChainPolicy               = null,
                       X509RevocationMode?                                        CertificateRevocationCheckMode       = null,
                       Boolean?                                                   AllowRenegotiation                   = null,
                       Boolean?                                                   AllowTLSResume                       = null,

                       IPVersionPreference?                                       PreferIPv4                           = null,
                       TimeSpan?                                                  ConnectTimeout                       = null,
                       TimeSpan?                                                  ReceiveTimeout                       = null,
                       TimeSpan?                                                  SendTimeout                          = null,
                       TransmissionRetryDelayDelegate?                            TransmissionRetryDelay               = null,
                       UInt16?                                                    MaxNumberOfRetries                   = null,
                       UInt32?                                                    BufferSize                           = null,

                       Boolean?                                                   DisableLogging                       = null,
                       IDNSClient?                                                 DNSClient                            = null,
                       ILogger<DNSHTTPSClient>?                                   Logger                               = null,
                       ILoggerFactory?                                            LoggerFactory                        = null)

        {

            var client = new DNSHTTPSClient(

                             URL,
                             Description,
                             Mode,
                             RecursionDesired,
                             QueryTimeout,

                             HTTPUserAgent,
                             HTTPAuthentication,

                             TLSHostname,
                             RemoteCertificateValidationHandler,
                             TLSProtocols,
                             CipherSuitesPolicy,
                             CertificateChainPolicy,
                             CertificateRevocationCheckMode,
                             AllowRenegotiation,
                             AllowTLSResume,

                             PreferIPv4,
                             ConnectTimeout,
                             ReceiveTimeout,
                             SendTimeout,
                             TransmissionRetryDelay,
                             MaxNumberOfRetries,
                             BufferSize,

                             DisableLogging,
                             DNSClient,
                             Logger,
                             LoggerFactory

                         );

            var response = await client.ConnectAsync().ConfigureAwait(false);

            return (client, response);

        }

        #endregion


        #region Query (DomainName,     ResourceRecordTypes, Timeout = null, RecursionDesired = null, ForceUpdate = false, ...)

        public Task<DNSInfo> Query(DomainName                           DomainName,
                                   IEnumerable<DNSResourceRecordTypes>  ResourceRecordTypes,
                                   TimeSpan?                            Timeout             = null,
                                   Boolean?                             RecursionDesired    = null,
                                   Boolean?                             ForceUpdate         = false,
                                   CancellationToken                    CancellationToken   = default)

            => QueryHTTP(
                   DNSServiceName.Parse(DomainName.FullName),
                   ResourceRecordTypes,
                   Timeout,
                   RecursionDesired,
                   ForceUpdate,
                   null,
                   null,
                   CancellationToken
               );


        public Task<DNSInfo> QueryHTTP(DomainName                           DomainName,
                                       IEnumerable<DNSResourceRecordTypes>  ResourceRecordTypes,
                                       TimeSpan?                            Timeout                   = null,
                                       Boolean?                             RecursionDesired          = null,
                                       Boolean?                             ForceUpdate               = false,
                                       ClientRequestLogHandler?             HTTPRequestLogDelegate    = null,
                                       ClientResponseLogHandler?            HTTPResponseLogDelegate   = null,
                                       CancellationToken                    CancellationToken         = default)

            => QueryHTTP(
                   DNSServiceName.Parse(DomainName.FullName),
                   ResourceRecordTypes,
                   Timeout,
                   RecursionDesired,
                   ForceUpdate,
                   HTTPRequestLogDelegate,
                   HTTPResponseLogDelegate,
                   CancellationToken
               );

        #endregion

        #region Query (DNSServiceName, ResourceRecordTypes, RecursionDesired = null, ForceUpdate = false, ...)

        public Task<DNSInfo> Query(DNSServiceName                       DNSServiceName,
                                   IEnumerable<DNSResourceRecordTypes>  ResourceRecordTypes,
                                   TimeSpan?                            Timeout             = null,
                                   Boolean?                             RecursionDesired    = null,
                                   Boolean?                             ForceUpdate         = false,
                                   CancellationToken                    CancellationToken   = default)

            => QueryHTTP(
                   DNSServiceName,
                   ResourceRecordTypes,
                   Timeout,
                   RecursionDesired,
                   ForceUpdate,
                   null,
                   null,
                   CancellationToken
               );

        public async Task<DNSInfo> QueryHTTP(DNSServiceName                       DNSServiceName,
                                             IEnumerable<DNSResourceRecordTypes>  ResourceRecordTypes,
                                             TimeSpan?                            Timeout                   = null,
                                             Boolean?                             RecursionDesired          = null,
                                             Boolean?                             ForceUpdate               = false,
                                             ClientRequestLogHandler?             HTTPRequestLogDelegate    = null,
                                             ClientResponseLogHandler?            HTTPResponseLogDelegate   = null,
                                             CancellationToken                    CancellationToken         = default)
        {

            #region Initial checks

            var stopwatch = Stopwatch.StartNew();

            var resourceRecordTypes = ResourceRecordTypes.Distinct().ToList();

            if (resourceRecordTypes.Count == 0)
                resourceRecordTypes = [ DNSResourceRecordTypes.Any ];

            #endregion


            // The DNS JSON API supports only one record type per query parameter.
            // If multiple types are requested, fan out to sequential queries and merge results.
            if (Mode == DNSHTTPSMode.JSON && resourceRecordTypes.Count > 1)
                return await QueryHTTPMultiTypeJSONAsync(
                                 DNSServiceName,
                                 resourceRecordTypes,
                                 Timeout,
                                 RecursionDesired,
                                 ForceUpdate,
                                 HTTPRequestLogDelegate,
                                 HTTPResponseLogDelegate,
                                 CancellationToken
                             ).ConfigureAwait(false);

            #region More than one record type is more than one query

            // RFC 9619 §4: "A DNS message with OPCODE = 0 MUST NOT include a
            // QDCOUNT parameter whose value is greater than 1." This used to make
            // one message of every type it was given, which a server following
            // the RFC answers with FORMERR for all of them. See OneQuestionPerQuery.
            if (resourceRecordTypes.Count > 1)
                return await OneQuestionPerQuery.AskEachTypeAsync(
                                 resourceRecordTypes,
                                 resourceRecordType => QueryHTTP(
                                                           DNSServiceName,
                                                           [ resourceRecordType ],
                                                           Timeout,
                                                           RecursionDesired,
                                                           ForceUpdate,
                                                           HTTPRequestLogDelegate,
                                                           HTTPResponseLogDelegate,
                                                           CancellationToken
                                                       ),
                                 Timeout
                             ).ConfigureAwait(false);

            #endregion


            var dnsQuery  = DNSPacket.Query(
                                DNSServiceName,
                                UDPPayloadSize,
                                RecursionDesired ?? this.RecursionDesired ?? true,
                                this.DnssecOK,
                                EDNSOptions.Count > 0 ? EDNSOptions : null,
                                [.. resourceRecordTypes]
                            );

            // RFC 8484 §4.1: "SHOULD use a DNS ID of 0 in every DNS request."
            // Before signing, not after — a TSIG or SIG(0) covers the header the
            // ID sits in, so a signature computed over the old ID would not
            // verify against the message that goes out.
            if (ZeroTransactionId)
                dnsQuery = dnsQuery.WithTransactionId(0);

            // RFC 8484 §4.1 carries an ordinary DNS message; the signature covers
            // that message, so it is applied before the base64url encoding or the
            // POST body, exactly as on any other transport. HTTPS authenticates
            // the resolver and hides the query from the path — neither of which
            // says who asked.
            var dnsBytes  = SerializeQuery(dnsQuery, out var requestMAC);

            ObjectDisposedException.ThrowIf(disposed, this);

            var effectiveTimeout = Timeout ?? QueryTimeout;
            var asked            = Stopwatch.GetTimestamp();

            // The query's deadline runs from here, because connecting is part of
            // asking. It used to be set only once a connection was there, and the
            // connecting before it had no deadline at all: against a refused port
            // a 3 s query came back after 8.2 s, the time the reconnects took.
            //
            // The wait for the lock is part of asking too, and so is the client's
            // own token: disposing the client cancels it, and a query queued
            // behind another stops waiting rather than waiting for a lock nobody
            // is going to hand over.
            //
            // The client's token is held on to and asked below in place of the
            // field - see DNSTCPClient for what reading the field cost.
            var clientLifetime = LiveClientCancellationTokenSource.Token;

            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(
                                     clientLifetime,
                                     CancellationToken
                                 );
            deadline.CancelAfter(effectiveTimeout);

            var holdsLock = false;

            try
            {

                await httpStreamLock.WaitAsync(deadline.Token).
                                     ConfigureAwait(false);

                holdsLock = true;

                // And a connection that could not be made is the answer. Sending
                // anyway handed the request to SendRequest, which tried to connect
                // again, as often as it is allowed to retry, before giving up with
                // a response that had no status - read further down as a timeout,
                // since by then the deadline had passed.
                //
                // The same test SendRequest makes, so that a connection the server
                // has closed is noticed here and not only in there. Asking only
                // IsConnected missed it: the socket is still connected on this
                // side, and it was SendRequest's retries that met the refusal.
                if (!IsConnected || !IsHTTPConnected || IsConnectionClosed || IsConnectionLifetimeExceeded || tcpClient is null)
                {

                    var connected = await ReconnectAsync(deadline.Token).ConfigureAwait(false);

                    if (!connected.IsSuccess)
                        return CouldNotConnect(connected, dnsQuery, effectiveTimeout, Stopwatch.GetElapsedTime(asked), deadline, clientLifetime, CancellationToken);

                }

                stopwatch.Restart();

                // LiveClient..., not ??=: the latter fills in a token source
                // which is missing, never one which has already been cancelled -
                // and ReconnectAsync cancels this one. Linked to a spent token,
                // timeoutCTS is dead before the first await, and the catch below
                // then reports that as this query's own timeout.
                using var timeoutCTS = CancellationTokenSource.CreateLinkedTokenSource(
                                           LiveClientCancellationTokenSource.Token,
                                           CancellationToken,
                                           deadline.Token
                                       );

                var httpRequestBuilder = DefaultRequestBuilder(this);

                httpRequestBuilder.SetHost(RemoteURL.HostHeader);

                if (Mode == DNSHTTPSMode.GET)
                {
                    httpRequestBuilder.HTTPMethod     = HTTPMethod.GET;
                    httpRequestBuilder.Path           = RemoteURL.Path;
                    httpRequestBuilder.Accept         = AcceptTypes.FromHTTPContentTypes(HTTPContentType.Application.DNSMessage);
                    httpRequestBuilder.QueryString.Add("dns", dnsBytes.ToBase64URL());
                }
                else if (Mode == DNSHTTPSMode.POST)
                {
                    httpRequestBuilder.HTTPMethod     = HTTPMethod.POST;
                    httpRequestBuilder.Path           = RemoteURL.Path;
                    httpRequestBuilder.Accept         = AcceptTypes.FromHTTPContentTypes(HTTPContentType.Application.DNSMessage);
                    httpRequestBuilder.ContentType    = HTTPContentType.Application.DNSMessage;
                    httpRequestBuilder.ContentLength  = (UInt64) dnsBytes.Length;
                    httpRequestBuilder.Content        = dnsBytes;
                }
                else if (Mode == DNSHTTPSMode.JSON)
                {
                    httpRequestBuilder.HTTPMethod     = HTTPMethod.GET;
                    httpRequestBuilder.Path           = RemoteURL.Path;
                    httpRequestBuilder.Accept         = AcceptTypes.FromHTTPContentTypes(HTTPContentType.Application.DNSJson);
                    httpRequestBuilder.QueryString.Add("name", DNSServiceName.ToString().TrimEnd('.'));
                    httpRequestBuilder.QueryString.Add("type", ((UInt16) resourceRecordTypes.First()).ToString());
                }

                var httpRequest = httpRequestBuilder.AsImmutable;

                HTTPResponse httpResponse;

                try
                {
                    httpResponse = await SendRequest(
                                             httpRequest,
                                             true,
                                             HTTPRequestLogDelegate,
                                             HTTPResponseLogDelegate,
                                             CancellationToken: timeoutCTS.Token
                                         ).ConfigureAwait(false);
                }
                // Not when the client is being disposed - see DNSTCPClient.
                catch (IOException) when (!disposed)
                {

                    // The connection this client held had gone away under it. One
                    // reconnect, within the same deadline, and if that one is
                    // refused too, that is the answer rather than a second send.
                    var reconnected = await ReconnectAsync(deadline.Token).ConfigureAwait(false);

                    if (!reconnected.IsSuccess)
                        return CouldNotConnect(reconnected, dnsQuery, effectiveTimeout, Stopwatch.GetElapsedTime(asked), deadline, clientLifetime, CancellationToken);

                    httpResponse = await SendRequest(
                                             httpRequest,
                                             true,
                                             HTTPRequestLogDelegate,
                                             HTTPResponseLogDelegate,
                                             CancellationToken: timeoutCTS.Token
                                         ).ConfigureAwait(false);
                }

                stopwatch.Stop();

                var serverConfig = OriginOf(effectiveTimeout);

                // Check HTTP status code before attempting to parse the response body.
                // Non-2xx responses (429 Rate Limit, 403 Forbidden, 503 Unavailable, etc.)
                // must not be fed to the DNS wire-format parser.
                if (httpResponse.HTTPStatusCode.Code < 200 ||
                    httpResponse.HTTPStatusCode.Code >= 300)
                {

                    // Status code 0 is Hermod's own and no server can send it:
                    // the HTTP client never got an answer, so there is no status
                    // from the resolver to report. Everything here used to be
                    // called "returned HTTP {code}", which credited a resolver
                    // that had said nothing with the client's own 400.
                    if (httpResponse.HTTPStatusCode == HTTPStatusCode.ClientError)
                    {

                        logger.LogWarning(
                            "DNS HTTPS query to {DNSServer} was never answered: {Reason}",
                            DNSServerLabel,
                            httpResponse.GetResponseBodyAsUTF8String(HTTPContentType.Text.PLAIN)
                        );

                        // A query that ran out of its own time is a timeout, and
                        // every other transport says so. Here the deadline never
                        // surfaces as an exception — the HTTP layer turns it into
                        // this statusless response first — so the TimedOut path
                        // below is unreachable and a caller deciding whether to
                        // retry was told "failed" for a resolver that was merely
                        // slow. The distinction is the same one the catch below
                        // draws: our deadline, not the caller's cancellation.
                        if (timeoutCTS.IsCancellationRequested &&
                           !CancellationToken.IsCancellationRequested &&
                           !clientLifetime.IsCancellationRequested &&
                           !disposed)
                        {
                            return DNSInfo.TimedOut(
                                       serverConfig,
                                       dnsQuery.TransactionId,
                                       effectiveTimeout
                                   );
                        }

                    }

                    else
                        logger.LogWarning(
                            "DNS HTTPS query to {DNSServer} returned HTTP {HTTPStatusCode}",
                            DNSServerLabel,
                            httpResponse.HTTPStatusCode.Code
                        );

                    return DNSInfo.Failed(
                               serverConfig,
                               dnsQuery.TransactionId,
                               effectiveTimeout,
                               Stopwatch.GetElapsedTime(asked)
                           );

                }

                // JSON mode: parse the JSON response
                if (Mode == DNSHTTPSMode.JSON &&
                    TryParseJSONResponse(
                        serverConfig,
                        httpResponse,
                        out var dnsInfo,
                        effectiveTimeout,
                        stopwatch.Elapsed
                    ))
                {
                    return dnsInfo;
                }

                // Binary mode: parse the wire-format response
                var body = httpResponse.HTTPBody ?? [];

                if (body.Length < 12)
                {

                    logger.LogWarning(
                        "DNS HTTPS response from {DNSServer} too short: {Length} bytes, minimum 12",
                        DNSServerLabel,
                        body.Length
                    );

                    return DNSInfo.Failed(
                               serverConfig,
                               dnsQuery.TransactionId,
                               effectiveTimeout,
                               Stopwatch.GetElapsedTime(asked)
                           );

                }

                if (!TransactionSecurity.TryAcceptResponse(ref body, requestMAC, dnsBytes, out var reason))
                {

                    logger.LogWarning(
                        "Discarding a DNS HTTPS response from {DNSServer} that failed transaction-signature verification: {Reason}",
                        DNSServerLabel,
                        reason
                    );

                    return DNSInfo.Failed(
                               serverConfig,
                               dnsQuery.TransactionId,
                               effectiveTimeout,
                               Stopwatch.GetElapsedTime(asked)
                           );

                }

                return DNSInfo.ReadResponse(
                           serverConfig,
                           dnsQuery.TransactionId,
                           dnsQuery.Questions,
                           new MemoryStream(body),
                           effectiveTimeout,
                           stopwatch.Elapsed
                       );

            }
            catch (Exception e) when (disposed && !CancellationToken.IsCancellationRequested)
            {

                // The client was disposed under the query - one event with one
                // answer, whatever it came out as. See DNSTCPClient.
                logger.LogWarning(
                    e,
                    "DNS HTTPS query to {DNSServer} was cancelled by the client - it did not time out",
                    DNSServerLabel
                );

                return DNSInfo.Failed(
                           OriginOf(),
                           dnsQuery.TransactionId,
                           effectiveTimeout,
                           Stopwatch.GetElapsedTime(asked)
                       );

            }
            catch (OperationCanceledException ocx) when (!CancellationToken.IsCancellationRequested)
            {

                // Two different things arrive here and they are not the same
                // failure: this query's own CancelAfter firing, which is a
                // timeout, and the client's token being cancelled from
                // elsewhere - a reconnect - which is not.
                //
                // This branch used to call both of them a timeout and say
                // nothing about either. That is how a cancellation which
                // happened in under a millisecond was reported as a 23.5 second
                // timeout, silently, and stayed unexplained for as long as it
                // did: the two neighbouring catches log, this one did not.
                if (clientLifetime.IsCancellationRequested)
                {

                    logger.LogWarning(
                        ocx,
                        "DNS HTTPS query to {DNSServer} was cancelled by the client - it did not time out",
                        DNSServerLabel
                    );

                    return DNSInfo.Failed(
                               OriginOf(),
                               dnsQuery.TransactionId,
                               effectiveTimeout,
                               Stopwatch.GetElapsedTime(asked)
                           );

                }

                logger.LogWarning(
                    "DNS HTTPS query to {DNSServer} timed out after {Timeout}s",
                    DNSServerLabel,
                    effectiveTimeout.TotalSeconds
                );

                return DNSInfo.TimedOut(
                           OriginOf(),
                           dnsQuery.TransactionId,
                           effectiveTimeout
                       );

            }
            catch (OperationCanceledException)
            {

                // External cancellation (race-cancel or caller-initiated).
                // Silent return — not a real failure.
                return DNSInfo.Failed(
                           OriginOf(),
                           dnsQuery.TransactionId,
                           effectiveTimeout,
                           Stopwatch.GetElapsedTime(asked)
                       );

            }
            catch (Exception ex)
            {

                logger.LogError(
                    ex,
                    "DNS HTTPS query to {DNSServer} failed",
                    DNSServerLabel
                );

                await Log($"DNS HTTPS query to {DNSServerLabel} failed: [{ex.GetType().Name}] {ex.Message}").ConfigureAwait(false);

                return DNSInfo.Failed(
                           OriginOf(),
                           dnsQuery.TransactionId,
                           effectiveTimeout,
                           Stopwatch.GetElapsedTime(asked)
                       );

            }
            finally
            {
                if (holdsLock)
                    httpStreamLock.Release();
            }

        }

        #endregion

        #region (private) CouldNotConnect(ConnectionResult, Query, Timeout, Runtime, Deadline, ClientLifetime, CancellationToken)

        /// <summary>
        /// What a query says when it could not get a connection to ask over.
        /// </summary>
        /// <remarks>
        /// A failure, unless the deadline is what ended the connecting - then it is
        /// the timeout the caller would get from every other transport. The
        /// caller's own cancellation is neither, and is reported as a failure, the
        /// way the catch for it below reports it; so is the client going away,
        /// which cancels the deadline too.
        /// </remarks>
        private DNSInfo CouldNotConnect(TCPConnectionResult      ConnectionResult,
                                        DNSPacket                Query,
                                        TimeSpan                 Timeout,
                                        TimeSpan                 Runtime,
                                        CancellationTokenSource  Deadline,
                                        CancellationToken        ClientLifetime,
                                        CancellationToken        CancellationToken)
        {

            logger.LogWarning(
                "DNS HTTPS query to {DNSServer} was never answered, as no connection could be made: {Reason}",
                DNSServerLabel,
                ConnectionResult.Errors.AggregateWith(", ")
            );

            return Deadline.IsCancellationRequested &&
                   !CancellationToken.IsCancellationRequested &&
                   !ClientLifetime.IsCancellationRequested &&
                   !disposed
                       ? DNSInfo.TimedOut(OriginOf(Timeout), Query.TransactionId, Timeout)
                       : DNSInfo.Failed  (OriginOf(Timeout), Query.TransactionId, Timeout, Runtime);

        }

        #endregion

        #region (private) SerializeQuery(Query, out RequestMAC)

        /// <summary>
        /// Serialize a query for an RFC 8484 request: padded if this client pads,
        /// and signed if it signs.
        /// </summary>
        /// <param name="Query">The query to encode into the request.</param>
        /// <param name="RequestMAC">The TSIG MAC of the query that actually goes out, which the response's MAC folds in (RFC 8945 §4.3.1).</param>
        /// <remarks>
        /// <para>
        /// The same two passes as the other encrypted transports: a trial run
        /// carrying an empty Padding option, then the real one. RFC 8467 §4.1
        /// names the trap directly — "An implementor needs to consider that even
        /// the zero-length 'Padding' option increases the length of the packet by
        /// 4 octets" — so the trial carries the option rather than the arithmetic
        /// carrying a constant.
        /// </para>
        /// <para>
        /// Measured after signing, since a TSIG or SIG(0) record is part of what
        /// an observer counts.
        /// </para>
        /// <para>
        /// What is measured is the DNS message, before base64url widens it by a
        /// third for a GET. The RFCs pad DNS messages; the encoding of the
        /// request around one is HTTP's business, and RFC 8484 §4.1 leaves the
        /// HTTP layer its own padding to use or not use. A block-aligned message
        /// stays block-aligned in its bucket either way, since base64url is a
        /// fixed expansion rather than a variable one.
        /// </para>
        /// </remarks>
        private Byte[] SerializeQuery(DNSPacket   Query,
                                      out Byte[]? RequestMAC)
        {

            if (PaddingBlockSize == 0 || !DNSPadding.HasEDNS(Query))
                return TransactionSecurity.SignQuery(Query.ToByteArray(), out RequestMAC);

            var trial   = TransactionSecurity.SignQuery(DNSPadding.WithPadding(Query, 0).ToByteArray(), out var trialMAC);

            var octets  = DNSPadding.OctetsFor(trial.Length, PaddingBlockSize);

            if (octets == 0)
            {
                RequestMAC = trialMAC;
                return trial;
            }

            return TransactionSecurity.SignQuery(DNSPadding.WithPadding(Query, octets).ToByteArray(), out RequestMAC);

        }

        #endregion

        #region (private) QueryHTTPMultiTypeJSONAsync(...)

        /// <summary>
        /// The DNS JSON API supports only one record type per query parameter.
        /// When multiple types are requested, this method fans out to sequential
        /// single-type queries and merges the results into a single DNSInfo.
        /// Sequential because we share one HTTP/1.1 connection with a semaphore.
        /// </summary>
        private async Task<DNSInfo> QueryHTTPMultiTypeJSONAsync(DNSServiceName                       DNSServiceName,
                                                                List<DNSResourceRecordTypes>          ResourceRecordTypes,
                                                                TimeSpan?                            Timeout,
                                                                Boolean?                             RecursionDesired,
                                                                Boolean?                             ForceUpdate,
                                                                ClientRequestLogHandler?             HTTPRequestLogDelegate,
                                                                ClientResponseLogHandler?            HTTPResponseLogDelegate,
                                                                CancellationToken                    CancellationToken)
        {

            // Fan out: one query per record type (sequentially, since we share one HTTP/1.1 connection)
            var allAnswers     = new List<IDNSResourceRecord>();
            var allAuthorities = new List<IDNSResourceRecord>();
            DNSInfo? lastResponse = null;

            foreach (var recordType in ResourceRecordTypes)
            {

                var response = await QueryHTTP(
                                         DNSServiceName,
                                         [ recordType ],
                                         Timeout,
                                         RecursionDesired,
                                         ForceUpdate,
                                         HTTPRequestLogDelegate,
                                         HTTPResponseLogDelegate,
                                         CancellationToken
                                     ).ConfigureAwait(false);

                lastResponse = response;

                if (response.ResponseCode == DNSResponseCodes.NoError)
                {
                    allAnswers.    AddRange(response.Answers);
                    allAuthorities.AddRange(response.Authorities);
                }

                // On NXDOMAIN, the domain itself doesn't exist — no point querying further types
                if (response.ResponseCode == DNSResponseCodes.NameError)
                    return response;

            }

            if (lastResponse is null)
                return DNSInfo.TimedOut(
                           OriginOf(),
                           0,
                           Timeout ?? QueryTimeout
                       );

            return new DNSInfo(
                       Origin:                 lastResponse.Origin,
                       QueryId:                lastResponse.QueryId,
                       IsAuthoritativeAnswer:  lastResponse.AuthoritativeAnswer,
                       IsTruncated:            lastResponse.IsTruncated,
                       RecursionDesired:       lastResponse.RecursionRequested,
                       RecursionAvailable:     lastResponse.RecursionAvailable,
                       ResponseCode:           lastResponse.ResponseCode,
                       Answers:                allAnswers,
                       Authorities:            allAuthorities,
                       AdditionalRecords:      [],
                       IsValid:                lastResponse.IsValid,
                       IsTimeout:              lastResponse.IsTimeout,
                       Timeout:                lastResponse.Timeout,
                       Runtime:                lastResponse.Runtime
                   );

        }

        #endregion


        #region (private static) TryParseJSONResponse(ServerConfig, HTTPResponse, out DNSInfo)

        /// <summary>
        /// Parse a DNS JSON response (application/dns-json) as returned by
        /// Google (https://dns.google/resolve) and Cloudflare (https://cloudflare-dns.com/dns-query).
        /// </summary>
        private static Boolean TryParseJSONResponse(DNSServerConfig                   ServerConfig,
                                                    HTTPResponse                      HTTPResponse,
                                                    [NotNullWhen(true)] out DNSInfo?  DNSInfo,
                                                    TimeSpan                          Timeout,
                                                    TimeSpan                          Runtime)
        {

            var body = HTTPResponse.HTTPBodyAsUTF8String?.Trim();

            if (String.IsNullOrEmpty(body))
            {

                DNSInfo = new DNSInfo(
                              Origin:                 ServerConfig,
                              QueryId:                0,
                              IsAuthoritativeAnswer:  false,
                              IsTruncated:            false,
                              RecursionDesired:       true,
                              RecursionAvailable:     false,
                              ResponseCode:           DNSResponseCodes.ServerFailure,
                              Answers:                [],
                              Authorities:            [],
                              AdditionalRecords:      [],
                              IsValid:                false,
                              IsTimeout:              false,
                              Timeout:                Timeout,
                              Runtime:                TimeSpan.Zero
                          );

                return false;

            }

            var json = JObject.Parse(body);

            var status = json["Status"]?.Value<Int32>() ?? 2;
            var tc     = json["TC"]?.    Value<Boolean>() ?? false;
            var rd     = json["RD"]?.    Value<Boolean>() ?? true;
            var ra     = json["RA"]?.    Value<Boolean>() ?? false;
            // Google and Cloudflare both report these, and they are the only way
            // a JSON answer can say it was validated — there is no header to read
            // the bits out of. RFC 4035 §3.2.
            var ad     = json["AD"]?.    Value<Boolean>() ?? false;
            var cd     = json["CD"]?.    Value<Boolean>() ?? false;

            var answers           = new List<IDNSResourceRecord>();
            var authorities       = new List<IDNSResourceRecord>();
            var additionalRecords = new List<IDNSResourceRecord>();

            if (json["Answer"] is JArray answerArray)
                foreach (var record in answerArray)
                {
                    if (TryParseJSONResourceRecord(record, out var dnsResourceRecord))
                        answers.Add(dnsResourceRecord);
                }

            if (json["Authority"] is JArray authorityArray)
                foreach (var record in authorityArray)
                {
                    if (TryParseJSONResourceRecord(record, out var dnsResourceRecord))
                        authorities.Add(dnsResourceRecord);
                }

            // A DNS answer has four sections. This reader used to carry two and
            // hand an empty list for the third, which is where glue lives.
            if (json["Additional"] is JArray additionalArray)
                foreach (var record in additionalArray)
                {
                    if (TryParseJSONResourceRecord(record, out var dnsResourceRecord))
                        additionalRecords.Add(dnsResourceRecord);
                }

            DNSInfo = new DNSInfo(
                          Origin:                 ServerConfig,
                          QueryId:                0,
                          IsAuthoritativeAnswer:  false,
                          IsTruncated:            tc,
                          RecursionDesired:       rd,
                          RecursionAvailable:     ra,
                          ResponseCode:           (DNSResponseCodes) status,
                          Answers:                answers,
                          Authorities:            authorities,
                          AdditionalRecords:      additionalRecords,
                          IsValid:                true,
                          IsTimeout:              false,
                          Timeout:                Timeout,
                          Runtime:                Runtime,
                          AuthenticData:          ad,
                          CheckingDisabled:       cd
                      );

            return true;

        }

        #endregion

        #region (private static) TryParseJSONResourceRecord(Record, out ResourceRecord)

        /// <summary>
        /// Parse a single resource record out of a DNS JSON answer.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The <c>data</c> field of this API is the presentation form of the
        /// RDATA — the same text a zone file carries — so a JSON record is a
        /// zone-file line with its fields handed over separately, and the
        /// zone-file reader is what should read it.
        /// </para>
        /// <para>
        /// It used to have a dispatch table of its own, forty entries long, and
        /// everything outside it was dropped without a word: not refused, not
        /// logged, simply absent from the answer. That cost every name with an
        /// underscore or a wildcard in it, because the table was reached only
        /// after a strict <c>DomainName</c> parse, and every type the table did
        /// not list, including the RFC 3597 §5 generic form this API returns for
        /// one. An answer short of a record is indistinguishable from NODATA.
        /// </para>
        /// </remarks>
        private static Boolean TryParseJSONResourceRecord(JToken                                       Record,
                                                          [NotNullWhen(true)] out IDNSResourceRecord?  ResourceRecord)
        {

            ResourceRecord = null;

            var name  = Record["name"]?.Value<String>() ?? "";
            var type  = Record["type"]?.Value<UInt16>() ?? 0;
            var ttl   = Record["TTL"]?. Value<UInt32>() ?? 0;
            var data  = Record["data"]?.Value<String>() ?? "";

            if (name.Length == 0 || data.Length == 0)
                return false;

            // Every name in this API is absolute, whether or not it says so with
            // a dot — there is no origin in a JSON answer for a relative one to be
            // relative to. Saying it explicitly keeps the zone-file reader, which
            // does have an origin to consider, from having to guess.
            if (!name.EndsWith('.'))
                name += ".";

            // RFC 3597 §5's TYPEnnn form for a type with no mnemonic, which is
            // also how this API names one.
            var mnemonic = ADNSResourceRecord.TypeName((DNSResourceRecordTypes) type);

            // The one exception to "the data field is the presentation form":
            // Google writes a TXT's or an SPF's data as the bare text, the
            // character-strings joined with nothing quoted or escaped, where
            // Cloudflare quotes each string. Read as a zone file reads RDATA,
            // the bare text would be split at every blank. It is one text, so
            // it is written down as one before the zone-file reader sees it.
            if ((type == (UInt16) DNSResourceRecordTypes.TXT ||
                 type == (UInt16) DNSResourceRecordTypes.SPF) &&
                !TXT.IsPresentationFormat(data, out _))
            {
                data = TXT.PresentationOf(data);
            }

            return ADNSResourceRecord.TryParseZoneFileString(
                       $"{name} {ttl} IN {mnemonic} {data}",
                       out ResourceRecord,
                       out _
                   );

        }

        #endregion


        #region Google DNS

        public static DNSHTTPSClient Google(DNSHTTPSMode?                                              Mode                                 = null,
                                            Boolean?                                                   RecursionDesired                     = null,
                                            TimeSpan?                                                  QueryTimeout                         = null,

                                            String?                                                    TLSHostname                          = null,
                                            RemoteTLSServerCertificateValidationHandler<IHTTPClient>?  RemoteCertificateValidator           = null,
                                            SslProtocols?                                              TLSProtocols                         = null,
                                            CipherSuitesPolicy?                                        CipherSuitesPolicy                   = null,
                                            X509ChainPolicy?                                           CertificateChainPolicy               = null,
                                            X509RevocationMode?                                        CertificateRevocationCheckMode       = null,
                                            Boolean?                                                   AllowRenegotiation                   = null,
                                            Boolean?                                                   AllowTLSResume                       = null,

                                            IPVersionPreference?                                       PreferIPv4                           = null,
                                            TimeSpan?                                                  ConnectTimeout                       = null,
                                            TimeSpan?                                                  ReceiveTimeout                       = null,
                                            TimeSpan?                                                  SendTimeout                          = null,
                                            TransmissionRetryDelayDelegate?                            TransmissionRetryDelay               = null,
                                            UInt16?                                                    MaxNumberOfRetries                   = null,
                                            UInt32?                                                    BufferSize                           = null,
                                            String?                                                    HTTPUserAgent                        = null,

                                            Boolean?                                                   DisableLogging                       = null,
                                            IDNSClient?                                                 DNSClient                            = null,
                                            ILogger<DNSHTTPSClient>?                                   Logger                               = null,
                                            ILoggerFactory?                                            LoggerFactory                        = null)

            => new (
                   URL.Parse(Mode == DNSHTTPSMode.JSON
                                 ? "https://dns.google/resolve"
                                 : "https://dns.google/dns-query"),
                   I18NString.Create("Google"),
                   Mode,
                   RecursionDesired,
                   QueryTimeout,

                   HTTPUserAgent,
                   null,

                   TLSHostname,
                   RemoteCertificateValidator,
                   TLSProtocols,
                   CipherSuitesPolicy,
                   CertificateChainPolicy,
                   CertificateRevocationCheckMode,
                   AllowRenegotiation,
                   AllowTLSResume,

                   PreferIPv4,
                   ConnectTimeout,
                   ReceiveTimeout,
                   SendTimeout,
                   TransmissionRetryDelay,
                   MaxNumberOfRetries,
                   BufferSize,

                   DisableLogging,
                   DNSClient,
                   Logger,
                   LoggerFactory
               );

        #endregion

        #region Cloudflare DNS

        public static DNSHTTPSClient Cloudflare_DNSName(DNSHTTPSMode?                                              Mode                                 = null,
                                                        Boolean?                                                   RecursionDesired                     = null,
                                                        TimeSpan?                                                  QueryTimeout                         = null,

                                                        String?                                                    HTTPUserAgent                        = null,

                                                        String?                                                    TLSHostname                          = null,
                                                        RemoteTLSServerCertificateValidationHandler<IHTTPClient>?  RemoteCertificateValidator           = null,
                                                        SslProtocols?                                              TLSProtocols                         = null,
                                                        CipherSuitesPolicy?                                        CipherSuitesPolicy                   = null,
                                                        X509ChainPolicy?                                           CertificateChainPolicy               = null,
                                                        X509RevocationMode?                                        CertificateRevocationCheckMode       = null,
                                                        Boolean?                                                   AllowRenegotiation                   = null,
                                                        Boolean?                                                   AllowTLSResume                       = null,

                                                        IPVersionPreference?                                       PreferIPv4                           = null,
                                                        TimeSpan?                                                  ConnectTimeout                       = null,
                                                        TimeSpan?                                                  ReceiveTimeout                       = null,
                                                        TimeSpan?                                                  SendTimeout                          = null,
                                                        TransmissionRetryDelayDelegate?                            TransmissionRetryDelay               = null,
                                                        UInt16?                                                    MaxNumberOfRetries                   = null,
                                                        UInt32?                                                    BufferSize                           = null,

                                                        Boolean?                                                   DisableLogging                       = null,
                                                        IDNSClient?                                                 DNSClient                            = null,
                                                        ILogger<DNSHTTPSClient>?                                   Logger                               = null,
                                                        ILoggerFactory?                                            LoggerFactory                        = null)

            => new (
                   URL.Parse("https://one.one.one.one/dns-query"),
                   I18NString.Create("Cloudflare (one.one.one.one)"),
                   Mode,
                   RecursionDesired,
                   QueryTimeout,

                   HTTPUserAgent,
                   null,

                   TLSHostname,
                   RemoteCertificateValidator,
                   TLSProtocols,
                   CipherSuitesPolicy,
                   CertificateChainPolicy,
                   CertificateRevocationCheckMode,
                   AllowRenegotiation,
                   AllowTLSResume,

                   PreferIPv4,
                   ConnectTimeout,
                   ReceiveTimeout,
                   SendTimeout,
                   TransmissionRetryDelay,
                   MaxNumberOfRetries,
                   BufferSize,

                   DisableLogging,
                   DNSClient,
                   Logger,
                   LoggerFactory
               );

        public static DNSHTTPSClient Cloudflare_IPv4_1(DNSHTTPSMode?                                              Mode                                 = null,
                                                       Boolean?                                                   RecursionDesired                     = null,
                                                       TimeSpan?                                                  QueryTimeout                         = null,

                                                       String?                                                    HTTPUserAgent                        = null,

                                                       String?                                                    TLSHostname                          = null,
                                                       RemoteTLSServerCertificateValidationHandler<IHTTPClient>?  RemoteCertificateValidationHandler   = null,
                                                       SslProtocols?                                              TLSProtocols                         = null,
                                                       CipherSuitesPolicy?                                        CipherSuitesPolicy                   = null,
                                                       X509ChainPolicy?                                           CertificateChainPolicy               = null,
                                                       X509RevocationMode?                                        CertificateRevocationCheckMode       = null,
                                                       Boolean?                                                   AllowRenegotiation                   = null,
                                                       Boolean?                                                   AllowTLSResume                       = null,

                                                       IPVersionPreference?                                       PreferIPv4                           = null,
                                                       TimeSpan?                                                  ConnectTimeout                       = null,
                                                       TimeSpan?                                                  ReceiveTimeout                       = null,
                                                       TimeSpan?                                                  SendTimeout                          = null,
                                                       TransmissionRetryDelayDelegate?                            TransmissionRetryDelay               = null,
                                                       UInt16?                                                    MaxNumberOfRetries                   = null,
                                                       UInt32?                                                    BufferSize                           = null,

                                                       Boolean?                                                   DisableLogging                       = null,
                                                       IDNSClient?                                                 DNSClient                            = null)

            => new (
                   URL.Parse("https://1.1.1.1/dns-query"),
                   I18NString.Create("Cloudflare (1.1.1.1)"),
                   Mode,
                   RecursionDesired,
                   QueryTimeout,

                   HTTPUserAgent,
                   null,

                   TLSHostname,
                   RemoteCertificateValidationHandler,
                   TLSProtocols,
                   CipherSuitesPolicy,
                   CertificateChainPolicy,
                   CertificateRevocationCheckMode,
                   AllowRenegotiation,
                   AllowTLSResume,

                   PreferIPv4,
                   ConnectTimeout,
                   ReceiveTimeout,
                   SendTimeout,
                   TransmissionRetryDelay,
                   MaxNumberOfRetries,
                   BufferSize,

                   DisableLogging,
                   DNSClient
               );

        public static DNSHTTPSClient Cloudflare_IPv4_2(DNSHTTPSMode?                                              Mode                                 = null,
                                                       Boolean?                                                   RecursionDesired                     = null,
                                                       TimeSpan?                                                  QueryTimeout                         = null,

                                                       String?                                                    HTTPUserAgent                        = null,

                                                       String?                                                    TLSHostname                          = null,
                                                       RemoteTLSServerCertificateValidationHandler<IHTTPClient>?  RemoteCertificateValidationHandler   = null,
                                                       SslProtocols?                                              TLSProtocols                         = null,
                                                       CipherSuitesPolicy?                                        CipherSuitesPolicy                   = null,
                                                       X509ChainPolicy?                                           CertificateChainPolicy               = null,
                                                       X509RevocationMode?                                        CertificateRevocationCheckMode       = null,
                                                       Boolean?                                                   AllowRenegotiation                   = null,
                                                       Boolean?                                                   AllowTLSResume                       = null,

                                                       IPVersionPreference?                                       PreferIPv4                           = null,
                                                       TimeSpan?                                                  ConnectTimeout                       = null,
                                                       TimeSpan?                                                  ReceiveTimeout                       = null,
                                                       TimeSpan?                                                  SendTimeout                          = null,
                                                       TransmissionRetryDelayDelegate?                            TransmissionRetryDelay               = null,
                                                       UInt16?                                                    MaxNumberOfRetries                   = null,
                                                       UInt32?                                                    BufferSize                           = null,

                                                       Boolean?                                                   DisableLogging                       = null,
                                                       IDNSClient?                                                 DNSClient                            = null)

            => new (
                   URL.Parse("https://1.0.0.1/dns-query"),
                   I18NString.Create("Cloudflare (1.0.0.1)"),
                   Mode,
                   RecursionDesired,
                   QueryTimeout,

                   HTTPUserAgent,
                   null,

                   TLSHostname,
                   RemoteCertificateValidationHandler,
                   TLSProtocols,
                   CipherSuitesPolicy,
                   CertificateChainPolicy,
                   CertificateRevocationCheckMode,
                   AllowRenegotiation,
                   AllowTLSResume,

                   PreferIPv4,
                   ConnectTimeout,
                   ReceiveTimeout,
                   SendTimeout,
                   TransmissionRetryDelay,
                   MaxNumberOfRetries,
                   BufferSize,

                   DisableLogging,
                   DNSClient
               );

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this object.
        /// </summary>
        public override String ToString()

            => $"Using DNS server: {DNSServerLabel}";

        #endregion


        public override async ValueTask DisposeAsync()
        {

            disposed = true;

            // The client's token first, and only then the streams. Skipping the
            // reconnect in the query's IOException catch was not enough here: a
            // query in flight is inside SendRequest, and SendRequest's retry
            // loop reconnects on its own. AHTTPClient.DisposeAsync disposes the
            // HTTP stream well before ATCPClient.Close cancels this token, so
            // the read failed, and the loop found a broken connection and a
            // token nobody had cancelled yet. It connected again, to the
            // resolver, for a client that was going away - 32 of 800 queries
            // abandoned eight at a time. Cancelled first, the token the loop
            // is given is cancelled too, since it is linked to this one, and
            // the loop stops.
            try { clientCancellationTokenSource?.Cancel(); } catch { }

            // The lock is not disposed - see DNSTCPClient for why a query in
            // flight needs it to stay.
            await base.DisposeAsync().ConfigureAwait(false);

        }


    }

}
