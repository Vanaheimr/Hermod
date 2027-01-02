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

using System.Net.Security;
using System.Runtime.CompilerServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

using Microsoft.Extensions.Logging;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.TCP;
using org.GraphDefined.Vanaheimr.Hermod.PKI;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod
{

    /// <summary>
    /// A Transport Layer Security (TLS) client.
    /// </summary>
    public abstract class ATLSClient : ATCPClient
    {

        #region Data

        /// <summary>
        /// The TLS stream, where the connection speaks TLS by SslStream:
        /// see <see cref="TLSStream"/> for whichever it is.
        /// </summary>
        protected SslStream? tlsStream;

        /// <summary>
        /// The TLS stream of a connection that speaks raw public keys
        /// (RFC 7250), which SslStream cannot.
        /// </summary>
        protected Stream?    rawPublicKeyTLSStream;

        /// <summary>
        /// The tunnel through the forward proxy, where there is one: the stream
        /// the TLS to the remote runs over, or the remote is spoken to over
        /// where there is no TLS to it.
        /// </summary>
        private   HTTPProxyTunnel?  proxyTunnel;

        #endregion

        #region Properties

        /// <summary>
        /// Use this hostname for TLS SNI (Server Name Indication) and remote certificate validation.
        /// If null, the RemoteURL's hostname or the RemoteIPAddress will be used.
        /// </summary>
        public String?                                                   TLSHostname                      { get; }

        /// <summary>
        /// The remote TLS server certificate validation handler.
        /// </summary>
        public RemoteTLSServerCertificateValidationHandler<ATLSClient>?  RemoteCertificateValidator       { get; }

        /// <summary>
        /// The local TLS client certificate selection handler.
        /// </summary>
        public LocalCertificateSelectionHandler?                         LocalCertificateSelector         { get; }

        /// <summary>
        /// The TLS client certificates to use for authentication. Ignored if ClientCertificateContext is provided.
        /// </summary>
        public IEnumerable<X509Certificate2>                             ClientCertificates               { get; private set; } = [];

        /// <summary>
        /// The TLS client certificate context, including the client certificate and any intermediate CAs.
        /// If provided, this takes precedence over ClientCertificates.
        /// </summary>
        public SslStreamCertificateContext?                              ClientCertificateContext         { get; private set; }

        /// <summary>
        /// The TLS client certificate chain, including the client certificate and any intermediate CAs.
        /// </summary>
        public IEnumerable<X509Certificate2>                             ClientCertificateChain           { get; } = [];

        /// <summary>
        /// The TLS protocols to use. Defaults to <see cref="TLSDefaults.ClientProtocols"/>
        /// if not specified: TLS 1.3, and on macOS TLS 1.2 as well.
        /// </summary>
        public SslProtocols                                              TLSProtocols                     { get; } = TLSDefaults.ClientProtocols;

        /// <summary>
        /// The TLS cipher suites policy to use.
        /// If null, the system defaults will be used.
        /// </summary>
        public CipherSuitesPolicy?                                       CipherSuitesPolicy               { get; }

        /// <summary>
        /// The TLS certificate chain policy to use for validating the server's certificate chain.
        /// </summary>
        public X509ChainPolicy?                                          CertificateChainPolicy           { get; }

        /// <summary>
        /// The TLS certificate revocation check mode to use for validating the server's certificate.
        /// </summary>
        public X509RevocationMode?                                       CertificateRevocationCheckMode   { get; }

        /// <summary>
        /// The TLS application protocols to use for ALPN (Application-Layer Protocol Negotiation).
        /// If empty, ALPN will be disabled.
        /// </summary>
        public IEnumerable<SslApplicationProtocol>                       ApplicationProtocols             { get; protected set; } = [];

        /// <summary>
        /// Whether to enforce TLS. If true, the client will attempt to establish a TLS connection immediately after connecting,
        /// </summary>
        public Boolean                                                   EnforceTLS                       { get; }

        /// <summary>
        /// Whether to allow TLS renegotiation.
        /// Defaults to true if not specified.
        /// </summary>
        public Boolean?                                                  AllowRenegotiation               { get; }

        /// <summary>
        /// Whether to allow TLS session resumption.
        /// Defaults to false if not specified.
        /// </summary>
        public Boolean?                                                  AllowTLSResume                   { get; }

        /// <summary>
        /// How long a TLS handshake may take before it is given up, on top of the
        /// cancellation token handed to it. Null, the default, means no deadline of its
        /// own: a server that never answers the ClientHello is then waited for until
        /// that token is cancelled.
        /// </summary>
        protected virtual TimeSpan?                                      TLSHandshakeTimeout
            => null;

        /// <summary>
        /// The key pins of the server, where this endpoint is key-pinned and
        /// its server's key may come raw, without a certificate (RFC 7250).
        /// Asked for every TLS handshake.
        /// </summary>
        /// <remarks>
        /// Where the key pins it gives say that raw public keys are offered
        /// (<see cref="KeyPinPolicy.RawPublicKeys"/> is Prefer or Require),
        /// the handshake is run by the TLS stack that speaks them
        /// (<see cref="BouncyCastleTLS"/>, TLS 1.3 only): the server's key -
        /// raw, or in a certificate where the server knows no raw public
        /// keys - is checked against these key pins and against nothing
        /// else, and the RemoteCertificateValidator is not asked. The
        /// client's own key, where it has one, is offered raw as well.
        ///
        /// Where this is not set, gives nothing, or gives key pins without
        /// raw public keys, the handshake is SslStream's and the
        /// RemoteCertificateValidator decides, as before.
        /// </remarks>
        public Func<KeyPinPolicy?>?                                      ServerKeyPins                    { get; set; }

        /// <summary>
        /// Told the result of the key pin check of a handshake that offered
        /// raw public keys: a refusal at once, and an accepted or learned
        /// key once the server has proven to hold it.
        /// </summary>
        public Action<KeyPinValidation>?                                 OnServerKeyPinValidated          { get; set; }

        /// <summary>
        /// What the TLS handshake of the current connection came to: the TLS
        /// stack, the application protocol, the certificate types and the
        /// key of the server.
        /// </summary>
        public TLSSession?                                               TLSSession                       { get; protected set; }

        /// <summary>
        /// Whether to take note of what the server says first in a TLS handshake: <see cref="TLSServerAnswer"/>.
        /// Not for a server whose key may come raw, as that is another TLS stack.
        /// </summary>
        public Boolean                                                   NotesTLSServerAnswer             { get; set; }

        /// <summary>
        /// What the server said first in the latest TLS handshake, also in one that failed, where
        /// this was to be noted; or null when that was nothing, or no TLS.
        /// </summary>
        public TLSServerAnswer?                                          TLSServerAnswer
            => tlsServerAnswer?.Answer;

        private TLSServerAnswerStream?                                   tlsServerAnswer;

        /// <summary>
        /// Take the key pins that stand behind the given validator of server
        /// certificates, where it says them (KeyPinValidator.WithKeyPins) and
        /// none were set: a client that is given such a validator and
        /// nothing else speaks raw public keys where its key pins offer them.
        /// </summary>
        /// <param name="Validator">The validator this client was given, as it was given.</param>
        protected void TakeKeyPinsOf(Delegate? Validator)
        {

            if (ServerKeyPins is null &&
                KeyPinValidator.TryGetKeyPins(Validator, out var policy, out var onValidated))
            {
                ServerKeyPins              = policy;
                OnServerKeyPinValidated  ??= onValidated;
            }

        }

        /// <summary>
        /// The TLS stream, whichever TLS stack it runs on.
        /// </summary>
        protected Stream? TLSStream

            => rawPublicKeyTLSStream ?? tlsStream;

        protected Stream? ActiveStream

            => TLSStream ?? TransportStream;

        /// <summary>
        /// What the TLS to the remote runs over: the tunnel through the forward
        /// proxy where there is one, and the TCP connection otherwise.
        /// </summary>
        protected Stream? TransportStream

            => tcpClient is null
                   ? null
                   : proxyTunnel?.Stream ?? tcpClient.GetStream();

        /// <summary>
        /// The forward proxy the connection is tunnelled through with CONNECT,
        /// or null to connect to the remote directly. Asked at every connect.
        /// </summary>
        protected HTTPProxy?                                             ForwardProxy                     { get; set; }

        /// <summary>
        /// What the TLS to the forward proxy came to, where the current
        /// connection goes through an "https" proxy.
        /// </summary>
        public TLSSession?                                               ProxyTLSSession
            => proxyTunnel?.ProxyTLSSession;

        /// <summary>
        /// Why the last connect did not get through the forward proxy, or null
        /// where it did or there is none.
        /// </summary>
        protected HTTPProxyException?                                    ProxyFailure                     { get; private set; }

        /// <summary>
        /// The forward proxy's host and port, where there is one.
        /// </summary>
        protected override (String Host, IPPort Port)?                   ConnectVia
            => ForwardProxy is HTTPProxy proxy
                   ? (proxy.Host, proxy.Port)
                   : null;

        public Boolean IsTLSActive

            => TLSStream is not null;

        #endregion

        #region Constructor(s)

        #region (protected) ATLSClient(IPAddress,  TCPPort, ...)

        protected ATLSClient(IPAddress                                                IPAddress,
                             IPPort                                                    TCPPort,
                             I18NString?                                               Description                      = null,

                             String?                                                   TLSHostname                      = null,
                             RemoteTLSServerCertificateValidationHandler<ATLSClient>?  RemoteCertificateValidator       = null,
                             LocalCertificateSelectionHandler?                         LocalCertificateSelector         = null,
                             IEnumerable<X509Certificate2>?                            ClientCertificates               = null,
                             SslStreamCertificateContext?                              ClientCertificateContext         = null,
                             IEnumerable<X509Certificate2>?                            ClientCertificateChain           = null,
                             SslProtocols?                                             TLSProtocols                     = null,
                             CipherSuitesPolicy?                                       CipherSuitesPolicy               = null,
                             X509ChainPolicy?                                          CertificateChainPolicy           = null,
                             X509RevocationMode?                                       CertificateRevocationCheckMode   = null,
                             Boolean?                                                  EnforceTLS                       = null,
                             IEnumerable<SslApplicationProtocol>?                      ApplicationProtocols             = null,
                             Boolean?                                                  AllowRenegotiation               = null,
                             Boolean?                                                  AllowTLSResume                   = null,

                             IPVersionPreference?                                      IPVersionPreference              = null,
                             TimeSpan?                                                 ConnectTimeout                   = null,
                             TimeSpan?                                                 ReceiveTimeout                   = null,
                             TimeSpan?                                                 SendTimeout                      = null,
                             TransmissionRetryDelayDelegate?                           TransmissionRetryDelay           = null,
                             UInt16?                                                   MaxNumberOfRetries               = null,
                             UInt32?                                                   InternalBufferSize               = null,

                             Boolean?                                                  DisableLogging                   = null,
                             ILogger<ATLSClient>?                                      Logger                           = null,
                             ILoggerFactory?                                           LoggerFactory                    = null)

            : base(IPAddress,
                   TCPPort,
                   Description,
                   IPVersionPreference,
                   ConnectTimeout,
                   ReceiveTimeout,
                   SendTimeout,
                   TransmissionRetryDelay,
                   MaxNumberOfRetries,
                   InternalBufferSize,

                   DisableLogging,
                   Logger,
                   LoggerFactory)

        {

            this.RemoteCertificateValidator      = RemoteCertificateValidator;
            TakeKeyPinsOf(RemoteCertificateValidator);
            this.LocalCertificateSelector        = LocalCertificateSelector;
            this.TLSHostname                     = TLSHostname;
            this.ClientCertificates              = ClientCertificates               ?? [];
            this.ClientCertificateContext        = ClientCertificateContext;
            this.ClientCertificateChain          = ClientCertificateChain           ?? [];
            this.TLSProtocols                    = TLSProtocols                     ?? TLSDefaults.ClientProtocols;
            this.CipherSuitesPolicy              = CipherSuitesPolicy;
            this.CertificateChainPolicy          = CertificateChainPolicy;
            this.CertificateRevocationCheckMode  = CertificateRevocationCheckMode;
            this.EnforceTLS                      = EnforceTLS                       ?? false;
            this.ApplicationProtocols            = ApplicationProtocols?.Distinct() ?? [];
            this.AllowRenegotiation              = AllowRenegotiation;
            this.AllowTLSResume                  = AllowTLSResume;

        }

        #endregion

        #region (protected) ATLSClient(URL, ...)

        protected ATLSClient(URL                                                       URL,
                             I18NString?                                               Description                      = null,

                             String?                                                   TLSHostname                      = null,
                             RemoteTLSServerCertificateValidationHandler<ATLSClient>?  RemoteCertificateValidator       = null,
                             LocalCertificateSelectionHandler?                         LocalCertificateSelector         = null,
                             IEnumerable<X509Certificate2>?                            ClientCertificates               = null,
                             SslStreamCertificateContext?                              ClientCertificateContext         = null,
                             IEnumerable<X509Certificate2>?                            ClientCertificateChain           = null,
                             SslProtocols?                                             TLSProtocols                     = null,
                             CipherSuitesPolicy?                                       CipherSuitesPolicy               = null,
                             X509ChainPolicy?                                          CertificateChainPolicy           = null,
                             X509RevocationMode?                                       CertificateRevocationCheckMode   = null,
                             Boolean?                                                  EnforceTLS                       = null,
                             IEnumerable<SslApplicationProtocol>?                      ApplicationProtocols             = null,
                             Boolean?                                                  AllowRenegotiation               = null,
                             Boolean?                                                  AllowTLSResume                   = null,

                             IPVersionPreference?                                      IPVersionPreference              = null,
                             TimeSpan?                                                 ConnectTimeout                   = null,
                             TimeSpan?                                                 ReceiveTimeout                   = null,
                             TimeSpan?                                                 SendTimeout                      = null,
                             TransmissionRetryDelayDelegate?                           TransmissionRetryDelay           = null,
                             UInt16?                                                   MaxNumberOfRetries               = null,
                             UInt32?                                                   InternalBufferSize               = null,

                             Boolean?                                                  DisableLogging                   = null,
                             IDNSClient?                                               DNSClient                        = null,
                             ILogger<ATLSClient>?                                      Logger                           = null,
                             ILoggerFactory?                                           LoggerFactory                    = null)

            : base(URL,
                   Description,

                   IPVersionPreference,
                   ConnectTimeout,
                   ReceiveTimeout,
                   SendTimeout,
                   TransmissionRetryDelay,
                   MaxNumberOfRetries,
                   InternalBufferSize,

                   DisableLogging,
                   DNSClient,
                   Logger,
                   LoggerFactory)

        {

            this.TLSHostname                     = TLSHostname;
            this.RemoteCertificateValidator      = RemoteCertificateValidator;
            TakeKeyPinsOf(RemoteCertificateValidator);
            this.LocalCertificateSelector        = LocalCertificateSelector;
            this.ClientCertificates              = ClientCertificates               ?? [];
            this.ClientCertificateContext        = ClientCertificateContext;
            this.ClientCertificateChain          = ClientCertificateChain           ?? [];
            this.TLSProtocols                    = TLSProtocols                     ?? TLSDefaults.ClientProtocols;
            this.CipherSuitesPolicy              = CipherSuitesPolicy;
            this.CertificateChainPolicy          = CertificateChainPolicy;
            this.CertificateRevocationCheckMode  = CertificateRevocationCheckMode;
            this.EnforceTLS                      = EnforceTLS                       ?? false;
            this.ApplicationProtocols            = ApplicationProtocols?.Distinct() ?? [];
            this.AllowRenegotiation              = AllowRenegotiation;
            this.AllowTLSResume                  = AllowTLSResume;

        }

        #endregion

        #region (protected) ATLSClient(DomainName, DNSService, ...)

        protected ATLSClient(DomainName                                                DomainName,
                             SRV_Spec                                                  DNSService,
                             I18NString?                                               Description                      = null,

                             String?                                                   TLSHostname                      = null,
                             RemoteTLSServerCertificateValidationHandler<ATLSClient>?  RemoteCertificateValidator       = null,
                             LocalCertificateSelectionHandler?                         LocalCertificateSelector         = null,
                             IEnumerable<X509Certificate2>?                            ClientCertificates               = null,
                             SslStreamCertificateContext?                              ClientCertificateContext         = null,
                             IEnumerable<X509Certificate2>?                            ClientCertificateChain           = null,
                             SslProtocols?                                             TLSProtocols                     = null,
                             CipherSuitesPolicy?                                       CipherSuitesPolicy               = null,
                             X509ChainPolicy?                                          CertificateChainPolicy           = null,
                             X509RevocationMode?                                       CertificateRevocationCheckMode   = null,
                             Boolean?                                                  EnforceTLS                       = null,
                             IEnumerable<SslApplicationProtocol>?                      ApplicationProtocols             = null,
                             Boolean?                                                  AllowRenegotiation               = null,
                             Boolean?                                                  AllowTLSResume                   = null,

                             IPVersionPreference?                                      IPVersionPreference              = null,
                             TimeSpan?                                                 ConnectTimeout                   = null,
                             TimeSpan?                                                 ReceiveTimeout                   = null,
                             TimeSpan?                                                 SendTimeout                      = null,
                             TransmissionRetryDelayDelegate?                           TransmissionRetryDelay           = null,
                             UInt16?                                                   MaxNumberOfRetries               = null,
                             UInt32?                                                   InternalBufferSize               = null,

                             Boolean?                                                  DisableLogging                   = null,
                             IDNSClient?                                               DNSClient                        = null,
                             ILogger<ATLSClient>?                                      Logger                           = null,
                             ILoggerFactory?                                           LoggerFactory                    = null)

            : base(DomainName,
                   DNSService,
                   Description,

                   IPVersionPreference,
                   ConnectTimeout,
                   ReceiveTimeout,
                   SendTimeout,
                   TransmissionRetryDelay,
                   MaxNumberOfRetries,
                   InternalBufferSize,

                   DisableLogging,
                   DNSClient,
                   Logger,
                   LoggerFactory)

        {

            this.TLSHostname                     = TLSHostname;
            this.RemoteCertificateValidator      = RemoteCertificateValidator;
            TakeKeyPinsOf(RemoteCertificateValidator);
            this.LocalCertificateSelector        = LocalCertificateSelector;
            this.ClientCertificates              = ClientCertificates               ?? [];
            this.ClientCertificateContext        = ClientCertificateContext;
            this.ClientCertificateChain          = ClientCertificateChain           ?? [];
            this.TLSProtocols                    = TLSProtocols                     ?? TLSDefaults.ClientProtocols;
            this.CipherSuitesPolicy              = CipherSuitesPolicy;
            this.CertificateChainPolicy          = CertificateChainPolicy;
            this.CertificateRevocationCheckMode  = CertificateRevocationCheckMode;
            this.EnforceTLS                      = EnforceTLS                       ?? false;
            this.ApplicationProtocols            = ApplicationProtocols?.Distinct() ?? [];
            this.AllowRenegotiation              = AllowRenegotiation;
            this.AllowTLSResume                  = AllowTLSResume;

        }

        #endregion

        #endregion


        #region ReconnectAsync(CancellationToken = default)

        public override async Task<TCPConnectionResult>

            ReconnectAsync(CancellationToken CancellationToken = default)

        {

            try
            {

                await EndTLS().ConfigureAwait(false);

                try { tlsStream?.Dispose(); } catch { }
                tlsStream = null;

                try { rawPublicKeyTLSStream?.Dispose(); } catch { }
                rawPublicKeyTLSStream = null;

                try { proxyTunnel?.Stream.Dispose(); } catch { }
                proxyTunnel = null;

                TLSSession = null;

                var tcpConnectionResult = await base.ReconnectAsync(CancellationToken);

                // recreates _cts and tcpClient
                return await AfterSuccessfulConnect(
                                 tcpConnectionResult,
                                 CancellationToken
                             );

            }
            catch (Exception e)
            {

                await Log(e.Message);

                if (e.StackTrace is not null)
                    await Log(e.StackTrace);

            }

            return TCPConnectionResult.Failed($"{nameof(ATLSClient)}.{nameof(ReconnectAsync)} TCP reconnect failed!");

        }

        #endregion

        #region (protected) ConnectAsync(CancellationToken = default)

        protected override async Task<TCPConnectionResult>

            ConnectAsync(CancellationToken CancellationToken = default)

        {

            var response = await base.ConnectAsync(CancellationToken);

            if (!response.IsSuccess)
                return response;

            return await AfterSuccessfulConnect(response, CancellationToken);

        }

        #endregion

        #region (private)   EndTLS() / CloseConnection()

        /// <summary>
        /// Tell the peer that this is the end of the connection (RFC 8446 §6.1).
        /// </summary>
        private async Task EndTLS()
        {

            if (tcpClient is null)
                return;

            await TLSCloseNotify.SayAsync(tlsStream).ConfigureAwait(false);

            // This one says it when it is closed.
            if (rawPublicKeyTLSStream is { } rawStream)
            {
                try
                {
                    await rawStream.DisposeAsync().ConfigureAwait(false);
                }
                catch
                {
                    // the peer is gone already
                }
            }

        }

        /// <summary>
        /// Close the connection, and tell the peer before (RFC 8446 §6.1).
        /// </summary>
        public override async Task CloseConnection()
        {
            await EndTLS().ConfigureAwait(false);
            await base.CloseConnection().ConfigureAwait(false);
        }

        #endregion

        #region (protected) StartTLS(CancellationToken = default)

        protected async Task<TCPConnectionResult>

            StartTLS(CancellationToken CancellationToken = default)

        {

            if (tcpClient is null)
                return TCPConnectionResult.Failed($"{nameof(ATLSClient)}.{nameof(StartTLS)}.{nameof(tcpClient)} is null!");

            var remoteCertificateValidationErrors = new List<Error>();

            try
            {

                var tcpStream = TransportStream;

                if (tcpStream is null)
                    return TCPConnectionResult.Failed($"{nameof(ATLSClient)}.{nameof(StartTLS)}.{nameof(tcpStream)} is null!");

                // A key-pinned server whose key may come raw (RFC 7250): the
                // TLS stack that speaks raw public keys, as SslStream cannot.
                if (ServerKeyPins?.Invoke() is { RawPublicKeys: not RawPublicKeyMode.Off } serverKeyPins)
                    return await StartTLSWithRawPublicKeys(tcpStream, serverKeyPins, CancellationToken);

                tlsServerAnswer = NotesTLSServerAnswer
                                      ? new TLSServerAnswerStream(tcpStream)
                                      : null;

                tlsStream = new SslStream(
                                tlsServerAnswer ?? tcpStream,
                                leaveInnerStreamOpen: false
                            );


                #region A Client Certificate Chain was provided (while ClientCertificates and ClientCertificateContext are empty!)

                if (!ClientCertificates.Any() &&
                     ClientCertificateContext is null &&
                     ClientCertificateChain.Any())
                {

                    var clientCertificate          = ClientCertificateChain.First(cert => !cert.IsCertificateAuthority());
                    var intermediateCAs            = ClientCertificateChain.Where(cert =>  cert.IsCertificateAuthority()).ToArray();

                    this.ClientCertificates        = [ ClientCertificateChain.First() ];
                    this.ClientCertificateContext  = SslStreamCertificateContext.Create(
                                                         clientCertificate,
                                                         [.. intermediateCAs]
                                                     );

                }

                #endregion

                var authenticationOptions = new SslClientAuthenticationOptions {

                                                ApplicationProtocols                  = ApplicationProtocols.IsNeitherNullNorEmpty()
                                                                                            ? ApplicationProtocols?.ToList()
                                                                                            : null,
                                                AllowRenegotiation                    = AllowRenegotiation ?? true,
                                                AllowTlsResume                        = AllowTLSResume     ?? false,
                                                TargetHost                            = TLSHostname ??
                                                                                        (!RemoteURL.IsNullOrEmpty
                                                                                             ? RemoteURL.Host.ToString() // SNI!
                                                                                             : DomainName?.      ToString() ??
                                                                                               RemoteIPAddress?. ToString()),
                                                ClientCertificates                    = ClientCertificateContext is null &&
                                                                                       ClientCertificates.IsNeitherNullNorEmpty()
                                                                                             ? [.. ClientCertificates]
                                                                                             : null,
                                                ClientCertificateContext              = ClientCertificateContext,
                                                CertificateRevocationCheckMode        = CertificateRevocationCheckMode ?? X509RevocationMode.NoCheck,
                                                EncryptionPolicy                      = EncryptionPolicy.RequireEncryption,
                                                EnabledSslProtocols                   = TLSProtocols,
                                                CipherSuitesPolicy                    = CipherSuitesPolicy,
                                                CertificateChainPolicy                = CertificateChainPolicy,
                                                RemoteCertificateValidationCallback   = RemoteCertificateValidator is not null
                                                                                            ? (sender, certificate, chain, policyErrors) => {

                                                                                                  var result = RemoteCertificateValidator(
                                                                                                                   sender,
                                                                                                                   certificate is not null
                                                                                                                       ? new X509Certificate2(certificate)
                                                                                                                       : null,
                                                                                                                   chain,
                                                                                                                   this,
                                                                                                                   policyErrors
                                                                                                               );

                                                                                                  remoteCertificateValidationErrors = [.. result.Errors];

                                                                                                  return result.IsValid;

                                                                                              }
                                                                                            : null

                                            };

                if (LocalCertificateSelector is not null)
                {
                    authenticationOptions.LocalCertificateSelectionCallback = (sender, targetHost, localCertificates, remoteCertificate, acceptableIssuers) => {
                        return LocalCertificateSelector(
                                   sender,
                                   targetHost,
                                   localCertificates.Cast<X509Certificate2>(),
                                   remoteCertificate is not null
                                       ? new X509Certificate2(remoteCertificate)
                                       : null,
                                   acceptableIssuers
                               );
                    };
                }

                using var handshakeDeadline = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);

                if (TLSHandshakeTimeout.HasValue)
                    handshakeDeadline.CancelAfter(TLSHandshakeTimeout.Value);

                try
                {
                    await tlsStream.AuthenticateAsClientAsync(
                              authenticationOptions,
                              handshakeDeadline.Token
                          );
                }
                catch (OperationCanceledException) when (handshakeDeadline.IsCancellationRequested && !CancellationToken.IsCancellationRequested)
                {
                    return TCPConnectionResult.Failed(
                               $"{nameof(ATLSClient)}.{nameof(StartTLS)}: the TLS handshake did not complete within {TLSHandshakeTimeout!.Value.TotalSeconds} seconds"
                           );
                }

            }
            catch (Exception e)
            {

                var errors  = new List<String>() {
                                  $"{nameof(ATLSClient)}.{nameof(StartTLS)}.tlsStream.{nameof(tlsStream.AuthenticateAsClientAsync)}: {e.Message}"
                              };

                while (e.InnerException is not null)
                {
                    e = e.InnerException;
                    errors.Add($"-- Inner Exception: {e.Message}");
                }

                if (remoteCertificateValidationErrors.Count > 0)
                    errors.AddRange($"Remote Certificate Validation Errors: {remoteCertificateValidationErrors.AggregateWith(", ")}");

                return TCPConnectionResult.Failed(errors);

            }

            TLSSession = TLSSession.Of(tlsStream);

            return TCPConnectionResult.Success();

        }

        #endregion

        #region (private)   StartTLSWithRawPublicKeys(TCPStream, ServerKeyPins, CancellationToken)

        /// <summary>
        /// The TLS handshake with a key-pinned server whose key may come raw
        /// (RFC 7250): TLS 1.3 by the stack that speaks raw public keys.
        /// </summary>
        private async Task<TCPConnectionResult> StartTLSWithRawPublicKeys(Stream             TCPStream,
                                                                          KeyPinPolicy       ServerKeyPins,
                                                                          CancellationToken  CancellationToken)
        {

            // RFC 7250 works with TLS 1.2 as well, but there the Certificate
            // messages travel in the clear: a passive observer would see both keys.
            if (TLSProtocols != SslProtocols.None && !TLSProtocols.HasFlag(SslProtocols.Tls13))
                return TCPConnectionResult.Failed(
                           $"{nameof(ATLSClient)}.{nameof(StartTLS)}: raw public keys are offered over TLS 1.3 alone, and this client is told to speak {TLSProtocols}."
                       );

            var host        = TLSHostname ??
                              (!RemoteURL.IsNullOrEmpty
                                   ? RemoteURL.Host.ToString()
                                   : DomainName?.ToString());

            // The client's own key: its certificate with the private key, and what leads from it towards a root.
            var ownKey      = ClientCertificates.    FirstOrDefault(certificate => certificate.HasPrivateKey) ??
                              ClientCertificateChain.FirstOrDefault(certificate => certificate.HasPrivateKey);

            using var handshakeDeadline = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);

            if (TLSHandshakeTimeout.HasValue)
                handshakeDeadline.CancelAfter(TLSHandshakeTimeout.Value);

            try
            {

                var session = await BouncyCastleTLS.AuthenticateAsClientAsync(

                                        TCPStream,

                                        new RawPublicKeyTLSClientParameters {

                                            ServerKeyPins            = ServerKeyPins,
                                            OnServerKeyPinValidated  = OnServerKeyPinValidated,

                                            // A name is indicated, an address is not (RFC 6066, section 3).
                                            ServerName               = host is not null && !System.Net.IPAddress.TryParse(host, out _)
                                                                           ? host
                                                                           : null,

                                            ApplicationProtocols     = [ .. ApplicationProtocols.Select(protocol => protocol.ToString()) ],

                                            ClientCertificate        = ownKey,
                                            ClientCertificateChain   = ownKey is not null
                                                                           ? [ .. ClientCertificateChain.Where(certificate => !certificate.Equals(ownKey) && !certificate.HasPrivateKey) ]
                                                                           : []

                                        },

                                        LeaveInnerStreamOpen:  false,
                                        CancellationToken:     handshakeDeadline.Token

                                    );

                rawPublicKeyTLSStream  = session.Stream;
                TLSSession             = session;

                return TCPConnectionResult.Success();

            }
            catch (OperationCanceledException) when (handshakeDeadline.IsCancellationRequested && !CancellationToken.IsCancellationRequested)
            {
                return TCPConnectionResult.Failed(
                           $"{nameof(ATLSClient)}.{nameof(StartTLS)}: the TLS handshake did not complete within {TLSHandshakeTimeout!.Value.TotalSeconds} seconds"
                       );
            }
            catch (Exception e)
            {

                var errors  = new List<String>() {
                                  $"{nameof(ATLSClient)}.{nameof(StartTLS)}: {e.Message}"
                              };

                while (e.InnerException is not null)
                {
                    e = e.InnerException;
                    errors.Add($"-- Inner Exception: {e.Message}");
                }

                return TCPConnectionResult.Failed(errors);

            }

        }

        #endregion

        #region (private)   AfterSuccessfulConnect(TCPConnectionResult, CancellationToken = default)

        private async Task<TCPConnectionResult> AfterSuccessfulConnect(TCPConnectionResult  TCPConnectionResult,
                                                                       CancellationToken    CancellationToken   = default)
        {

            // The name states a precondition which was never checked. ConnectAsync
            // above returns early on a failure; ReconnectAsync handed its result
            // straight in here without looking at it, so a refused connection went
            // on to a TLS handshake over the TcpClient that ConnectAsync__ had just
            // disposed - and
            //
            //     StartTLS.tlsStream.AuthenticateAsClientAsync:
            //     Cannot access a disposed object
            //
            // took the place of "connection refused" as the reason the caller was
            // given. Against the same closed port, the plain HTTP client said what
            // had happened and the HTTPS client did not.
            if (!TCPConnectionResult.IsSuccess)
                return TCPConnectionResult;

            #region Through a forward proxy: the tunnel first, and the TLS to the remote inside it

            ProxyFailure = null;

            // Of a connection before this one, which ReconnectAsync has not ended.
            try { proxyTunnel?.Stream.Dispose(); } catch { }
            proxyTunnel  = null;

            if (ForwardProxy is HTTPProxy proxy)
            {

                var (targetHost, targetPort) = ProxyTarget();

                try
                {

                    proxyTunnel = await HTTPProxyTunnel.OpenAsync(
                                            tcpClient!.GetStream(),
                                            proxy,
                                            targetHost,
                                            targetPort,
                                            TLSHandshakeTimeout ?? ConnectTimeout,
                                            CancellationToken
                                        ).ConfigureAwait(false);

                }
                catch (HTTPProxyException e)
                {

                    ProxyFailure = e;

                    ResolvedIPAddress = null;
                    ResolvedIPAddresses.Clear();
                    await Log($"No tunnel through the proxy {proxy}, closing the TCP connection: {e.Message}");

                    await CloseConnection();

                    return TCPConnectionResult.Failed($"{nameof(ATLSClient)}: {e.Message}");

                }

            }

            #endregion

            if (EnforceTLS ||
                RemoteURL.Scheme == URIScheme.tls   ||
                RemoteURL.Scheme == URIScheme.https ||
                RemoteURL.Scheme == URIScheme.wss)
            {

                var startTLSResult = await StartTLS(CancellationToken);

                if (startTLSResult.IsSuccess == false)
                {
                    ResolvedIPAddress = null;
                    ResolvedIPAddresses.Clear();
                    await Log("StartTLS failed, closing the entire TCP connection!");

                    // CloseConnection, not Close - the log line beside it says
                    // "connection" and means it. Close ends the client, and with
                    // it the token a caller's request is linked to, so a failed
                    // handshake inside a retry loop killed the request that was
                    // being retried.
                    await CloseConnection();
                }

                return startTLSResult;

            }

            return TCPConnectionResult;

        }

        #endregion

        #region (private)   ProxyTarget()

        /// <summary>
        /// What the forward proxy is asked for a tunnel to: the host of the
        /// remote's URL, else its DNS name or IP address, and its port, else the
        /// default port of its scheme.
        /// </summary>
        private (String Host, IPPort Port) ProxyTarget()
        {

            var host = !RemoteURL.IsNullOrEmpty
                           ? RemoteURL.Host.ToString()
                           : DomainName?.FullName.TrimEnd('.') ??
                             RemoteIPAddress?.ToString() ??
                             "";

            // An IPv6 address is bracketed in an authority (RFC 3986, Section 3.2.2).
            if (host.Contains(':') && !host.StartsWith('['))
                host = $"[{host}]";

            var port = RemoteURL.Port ??
                       RemotePort     ??
                       (RemoteURL.Scheme == URIScheme.https ||
                        RemoteURL.Scheme == URIScheme.wss   ||
                        RemoteURL.Scheme == URIScheme.tls
                            ? IPPort.HTTPS
                            : IPPort.HTTP);

            return (host, port);

        }

        #endregion


        #region (private)   LogEvent     (Logger, LogHandler, ...)

        private Task LogEvent<TDelegate>(TDelegate?                                         Logger,
                                         Func<TDelegate, Task>                              LogHandler,
                                         [CallerArgumentExpression(nameof(Logger))] String  EventName     = "",
                                         [CallerMemberName()]                       String  OICPCommand   = "")

            where TDelegate : Delegate

            => LogEvent(
                   nameof(ATLSClient),
                   Logger,
                   LogHandler,
                   EventName,
                   OICPCommand
               );

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Returns a text representation of this object.
        /// </summary>
        public override String ToString()

            => $"{nameof(ATLSClient)}: {LocalSocket} -> {RemoteSocket} (Connected: {IsConnected})";

        #endregion

    }

}
