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
using System.Text.Unicode;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Authentication;
using System.Runtime.CompilerServices;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography.X509Certificates;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using Newtonsoft.Json.Linq;

using Org.BouncyCastle.Security;
using Org.BouncyCastle.Crypto.Parameters;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.TOTP;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

using TOTPGenerator = org.GraphDefined.Vanaheimr.Hermod.TOTPGenerator;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.HTTP2;
using org.GraphDefined.Vanaheimr.Hermod.HTTP3;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Handshake;
using org.GraphDefined.Vanaheimr.Hermod.Logging;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.WebSocket
{


    /// <summary>
    /// The delegate for logging the HTTP request send by a HTTP client.
    /// </summary>
    /// <param name="Timestamp">The timestamp of the outgoing HTTP request.</param>
    /// <param name="WebSocketClient">The HTTP WebSocket client sending the HTTP request.</param>
    /// <param name="Request">The outgoing HTTP request.</param>
    public delegate Task ClientRequestLogHandler(DateTimeOffset    Timestamp,
                                                 IWebSocketClient  WebSocketClient,
                                                 HTTPRequest       Request);


    /// <summary>
    /// The delegate for logging the HTTP response received by a HTTP client.
    /// </summary>
    /// <param name="Timestamp">The timestamp of the incoming HTTP response.</param>
    /// <param name="WebSocketClient">The HTTP WebSocketclient receiving the HTTP request.</param>
    /// <param name="Request">The outgoing HTTP request, or null when the attempt failed before one was sent.</param>
    /// <param name="Response">The incoming HTTP response.</param>
    public delegate Task ClientResponseLogHandler(DateTimeOffset    Timestamp,
                                                  IWebSocketClient  WebSocketClient,
                                                  HTTPRequest?      Request,
                                                  HTTPResponse      Response);


    /// <summary>
    /// A HTTP WebSocket client.
    /// </summary>
    public class WebSocketClient : ATLSClient,
                                   IWebSocketClient
    {

        #region Data

        /// <summary>
        /// The default HTTP user agent string.
        /// </summary>
        public const           String  DefaultHTTPUserAgent  = "GraphDefined HTTP WebSocket Client";

        /// <summary>
        /// The default remote TCP port to connect to.
        /// </summary>
        public static readonly IPPort  DefaultRemotePort     = IPPort.Parse(443);


        protected Stream?           HTTPStream;

        /// <summary>
        /// What this client was made to offer for ALPN, before the version of
        /// HTTP its WebSocket is opened over had a say (WebSocketOver).
        /// </summary>
        private IEnumerable<SslApplicationProtocol>?  configuredApplicationProtocols;

        /// <summary>
        /// The server chose HTTP/2 and does not offer WebSockets over it: where
        /// the server chooses (WebSocketHTTPVersion.Auto), it is offered
        /// HTTP/1.1 alone from now on.
        /// </summary>
        private Boolean                               extendedConnectNotOffered;

        /// <summary>
        /// The HTTP/3 client the WebSocket of this attempt is opened with, its
        /// stream and the credential it shows: all three made for the attempt,
        /// and let go of with it (CloseTransport).
        /// </summary>
        private Http3Client?                          http3Client;
        private Stream?                               http3Stream;
        private ServerCertificate?                    http3Credential;

        /// <summary>
        /// The default maintenance interval.
        /// </summary>
        public           readonly TimeSpan                    DefaultMaintenanceEvery     = TimeSpan.FromSeconds(1);
        private          readonly Timer                       MaintenanceTimer;

        protected readonly        SemaphoreSlim               MaintenanceSemaphore        = new(1, 1);

        public           readonly TimeSpan                    DefaultWebSocketPingEvery   = TimeSpan.FromSeconds(30);

        private          readonly Timer                       WebSocketPingTimer;

        protected static readonly TimeSpan                    SemaphoreSlimTimeout        = TimeSpan.FromSeconds(5);

        private const             String                      LogfileName                 = "WebSocketClient.log";

        private                   Task?                       networkingTask;

        /// <summary>
        /// Whether the connection that just ended was ended by the other side
        /// or by the network - a loss to reconnect after - rather than by this
        /// application or by a protocol violation, which are not.
        /// </summary>
        private          volatile Boolean                     connectionLost;
        private readonly          CancellationTokenSource     networkingCancellationTokenSource;
        private readonly          CancellationToken           networkingCancellationToken;

        protected                 WebSocketClientConnection?  webSocketClientConnection;

        /// <summary>
        /// The connection this client speaks over now - for a connection to tell whether it still is.
        /// </summary>
        internal WebSocketClientConnection? CurrentConnection
            => webSocketClientConnection;

        /// <summary>
        /// The address of the far end of the connection this client speaks over now, whichever version of
        /// HTTP carries it: its TCP peer, or QUIC's over HTTP/3, which has no TCP connection - and so no
        /// <see cref="ATCPClient.CurrentRemoteIPAddress"/>. Null while it is not connected.
        /// </summary>
        public IPAddress? RemoteIPAddressInUse
            => webSocketClientConnection is { IsClosed: false } connection && connection.RemoteSocket != IPSocket.Zero
                   ? connection.RemoteSocket.IPAddress
                   : CurrentRemoteIPAddress;

        #endregion

        #region Properties

        /// <summary>
        /// The attached OCPP CP client (HTTP/websocket client) logger.
        /// </summary>
       // public WebSocketClient.CPClientLogger    Logger                          { get; }



        /// <summary>
        /// The virtual HTTP hostname to connect to.
        /// </summary>
        public HTTPHostname?                                                       VirtualHostname                       { get; }

        /// <summary>
        /// The remote TLS certificate validator.
        /// </summary>
        public new RemoteTLSServerCertificateValidationHandler<IWebSocketClient>?  RemoteCertificateValidator            { get; }

        /// <summary>
        /// An optional HTTP content type.
        /// </summary>
        public HTTPContentType?                                                ContentType                               { get; }

        /// <summary>
        /// The optional HTTP accept header.
        /// </summary>
        public AcceptTypes?                                                    Accept                                    { get; }

        /// <summary>
        /// The optional HTTP authentication to use.
        /// </summary>
        public IHTTPAuthentication?                                            HTTPAuthentication                        { get; set; }

        /// <summary>
        /// The optional Time-Based One-Time Password (TOTP) configuration.
        /// </summary>
        /// <remarks>
        /// A current token of it goes with every attempt to connect: under
        /// <see cref="TOTPLogin"/> in "Authorization: TOTP" where there is one,
        /// and in the "TOTP" request header otherwise, as the HTTP client sends
        /// it. Never bound to the TLS session: this client's TLS exports no
        /// keying material, so a configuration that asks for the binding is
        /// refused rather than sent unbound.
        /// </remarks>
        public TOTPConfig?                                                     TOTPConfig                                { get; set; }

        /// <summary>
        /// The optional login under which the one-time password of
        /// <see cref="TOTPConfig"/> goes in "Authorization: TOTP".
        /// </summary>
        /// <remarks>
        /// That header is the one a WebSocket server verifies a one-time password
        /// in. Without a login, the password goes in the "TOTP" request header,
        /// for a server that knows who is calling by other means.
        /// </remarks>
        public String?                                                         TOTPLogin                                 { get; set; }

        /// <summary>
        /// The optional forward proxy the WebSocket is opened through: asked
        /// with CONNECT for a tunnel to the server, with Proxy-Authorization
        /// where it was given an authentication or a one-time password. The
        /// TLS to the server, and the HTTP/1.1 or HTTP/2 the WebSocket is
        /// opened over, run inside the tunnel. HTTP/3 does not, as its QUIC
        /// is no TCP connection a CONNECT could carry.
        /// </summary>
        public HTTPProxy?                                                      Proxy
        {
            get => ForwardProxy;
            set => ForwardProxy = value;
        }

        /// <summary>
        /// The HTTP user agent identification.
        /// </summary>
        public String                                                          HTTPUserAgent                             { get; }

        /// <summary>
        /// The optional HTTP connection type.
        /// </summary>
        public ConnectionType?                                                 Connection                                { get; }

        /// <summary>
        /// The timeout for upstream requests.
        /// </summary>
        public TimeSpan                                                        RequestTimeout                            { get; set; }

        /// <summary>
        /// Connecting to a wss:// URL means TCP and TLS, so the handshake gets the
        /// connect timeout too. The connection attempt hands it no token, so a server
        /// that never answered the ClientHello held the attempt for good: Connect()
        /// returned only after RequestTimeout (ten minutes by default), and a reconnect
        /// policy never tried again, because the attempt it would retry never ended.
        /// </summary>
        protected override TimeSpan?                                           TLSHandshakeTimeout
            => ConnectTimeout;

        /// <summary>
        /// The CPO client (HTTP client) logger.
        /// </summary>
        public HTTPClientLogger?                                               HTTPLogger                                { get; set; }




        public UInt64                                                          KeepAliveMessageCount                     { get; private set; } = 0;



        /// <summary>
        /// Our local IP port.
        /// </summary>
        public IPPort                                                          LocalPort
            => CurrentLocalPort ?? IPPort.Zero;


        public Int32? Available
            => tcpClient?.Available;

        public Boolean Connected
            => IsConnected || http3Client is not null;

        [DisallowNull]
        public LingerOption? LingerState
        {
            get
            {
                return tcpClient?.Client?.LingerState;
            }
            set
            {
                if (tcpClient?.Client is not null)
                    tcpClient.Client.LingerState = value;
            }
        }

        [DisallowNull]
        public Boolean? NoDelay
        {
            get
            {
                return tcpClient?.NoDelay;
            }
            set
            {
                if (tcpClient is not null)
                    tcpClient.NoDelay = value.Value;
            }
        }

        [DisallowNull]
        public Byte TTL
        {
            get
            {
                return (Byte) (tcpClient?.Client?.Ttl ?? 0);
            }
            set
            {
                if (tcpClient?.Client is not null)
                    tcpClient.Client.Ttl = value;
            }
        }

        /// <summary>
        /// Disable all maintenance tasks.
        /// </summary>
        public Boolean                              DisableMaintenanceTasks              { get; set; }

        /// <summary>
        /// The maintenance interval.
        /// </summary>
        public TimeSpan                             MaintenanceEvery                     { get; }

        /// <summary>
        /// Whether to offer the "permessage-deflate" (RFC 7692) message compression
        /// extension to the server. Disabled by default.
        /// </summary>
        public Boolean                              EnablePerMessageDeflate              { get; set; }

        /// <summary>
        /// Disable web socket pings.
        /// </summary>
        public Boolean                              DisableWebSocketPings                { get; set; }

        /// <summary>
        /// The web socket ping interval.
        /// </summary>
        public TimeSpan                             WebSocketPingEvery                   { get; }

        /// <summary>
        /// The number of consecutive web socket ping intervals without any received
        /// frame (data, pong or otherwise) after which the connection is considered
        /// dead and closed locally (zombie/half-open connection detection).
        /// Zero disables the check. Default: 3 (≈ 3 × WebSocketPingEvery of silence).
        /// </summary>
        public UInt32                               MaxOutstandingPings                  { get; set; } = 3;

        /// <summary>
        /// The policy for automatically reconnecting after an unexpected loss of
        /// the WebSocket connection (exponential backoff with jitter). Assign a
        /// <see cref="WebSocketClientReconnectPolicy"/> to enable reconnects;
        /// null (the default) disables them. A clean, application-initiated close
        /// and a fatal protocol violation never trigger a reconnect.
        /// </summary>
        public WebSocketClientReconnectPolicy?      ReconnectPolicy                      { get; set; }

        /// <summary>
        /// The continuity token of this client's last connection to its server (white paper "EVQI Transport",
        /// section 12.5), presented on the next upgrade as OCPP-Previous-Connection, over TLS only: a server
        /// that still holds that connection open replaces it at once, without probing it and refusing this
        /// client meanwhile. Set from every 101; set it before the first Connect from where it was kept, so
        /// that a restart does not lose it. Null: none to present.
        /// </summary>
        public String?                              ContinuityToken                      { get; set; }

        /// <summary>
        /// The number of consecutive reconnect attempts since the last successfully
        /// (re)established connection. Reset to zero whenever a connection is
        /// established, incremented before each reconnect attempt.
        /// </summary>
        public UInt32                               ReconnectAttempts                    { get; private set; }

        /// <summary>
        /// The number of upgrades in a row the server answered 409 (Conflict):
        /// another connection of this client's identity is alive. Reset to zero
        /// whenever a connection is established.
        /// </summary>
        /// <remarks>
        /// A client refused again and again is either not the only one with its
        /// credentials, or its own old connection is still there - which the
        /// server's probe tells apart within seconds. What to make of several in
        /// a row - a security event, a warning on the station's own page - is the
        /// application's to say, told by <see cref="OnDuplicateSignal"/>.
        /// </remarks>
        public UInt32                               DuplicateRefusalsInARow              { get; private set; }

        /// <summary>
        /// Whether this client is connected, or on its way to being so: its networking
        /// loop is running and nobody has closed it. False once it has given up - an
        /// answer that means no, no reconnect policy to try again with, or the attempts
        /// its policy allows used up - or has been closed.
        /// </summary>
        /// <remarks>
        /// What a caller whose Connect() came back with a failure needs to know to say
        /// what happens next: with a reconnect policy, Connect() answers after the first
        /// attempt, and the client may well go on trying by itself.
        /// </remarks>
        public Boolean                              KeepsTrying
            => networkingTask is { IsCompleted: false } &&
               !networkingCancellationTokenSource.IsCancellationRequested;

        /// <summary>
        /// The networking loop of this client: done once its connection has ended
        /// and no reconnect follows - however it ended, with a close frame, by a
        /// lost TCP connection or by Close(). Null before Connect().
        /// </summary>
        /// <remarks>
        /// What a caller that carries a byte stream of its own over the connection
        /// waits for to learn that nothing will arrive any more: a lost connection
        /// does not always leave a close frame to be told of.
        /// </remarks>
        public Task?                                Networking
            => networkingTask;

        /// <summary>
        /// The maximum number of outgoing bytes that may be queued and in-flight
        /// (the send backpressure) before <see cref="BackpressureBehaviour"/> is
        /// applied. Zero (the default) disables the check.
        /// </summary>
        public UInt64                               MaxBackpressure                      { get; set; }

        /// <summary>
        /// What to do when a send would exceed <see cref="MaxBackpressure"/>.
        /// Default: close the connection (1009).
        /// </summary>
        public WebSocketBackpressureBehaviour       BackpressureBehaviour                { get; set; } = WebSocketBackpressureBehaviour.CloseConnection;

        /// <summary>
        /// The maximum size of an incoming text message. A larger message fails the connection
        /// with 1009 (message too big). The default is 64 MiB across all fragments.
        /// Set to null explicitly to disable the aggregate limit.
        /// Applied to every connection this client establishes.
        /// </summary>
        public UInt64?                              MaxTextMessageSizeIn                 { get; set; } = WebSocketFrame.DefaultMaxPayloadSize;

        /// <summary>
        /// The maximum size of an incoming binary message across all fragments.
        /// The default is 64 MiB. Set to null explicitly to disable the aggregate limit.
        /// Applied to every connection this client establishes.
        /// </summary>
        public UInt64?                              MaxBinaryMessageSizeIn               { get; set; } = WebSocketFrame.DefaultMaxPayloadSize;

        /// <summary>
        /// The maximum size of an outgoing text message. Null (the default) means no limit.
        /// Applied to every connection this client establishes.
        /// </summary>
        public UInt64?                              MaxTextMessageSizeOut                { get; set; }


        public TimeSpan?                            SlowNetworkSimulationDelay           { get; set; }


        public IEnumerable<String>                  SecWebSocketProtocols                { get; }

        /// <summary>
        /// Whether the server has to choose one of the subprotocols offered. RFC 6455
        /// lets it choose none, and leaves it to the client what to make of that: where
        /// only the subprotocol says what is spoken, the client closes the connection
        /// with 1002. Read with every attempt to connect; false by default.
        /// </summary>
        public Boolean                              RequireSubprotocol                   { get; set; }

        public Boolean                              CloseConnectionOnUnexpectedFrames    { get; set; } = false;

        /// <summary>
        /// The version of HTTP the WebSocket is opened over: HTTP/1.1 and its
        /// Upgrade unless said otherwise. Read with every attempt to connect,
        /// so a change is what the next attempt goes by.
        /// </summary>
        /// <remarks>
        /// <see cref="WebSocketHTTPVersion.HTTP2"/> opens it by an extended
        /// CONNECT (RFC 8441) and connects to nothing that does not take one:
        /// with TLS the server has to agree to "h2", without TLS it is spoken
        /// to in HTTP/2 from the first byte (prior knowledge, RFC 9113,
        /// Section 3.3). <see cref="WebSocketHTTPVersion.Auto"/> offers "h2"
        /// and "http/1.1" and takes what the server chooses; a server that
        /// chooses "h2" and then does not offer WebSockets over it is connected to
        /// again with "http/1.1" alone, and from then on at once.
        /// <see cref="WebSocketHTTPVersion.HTTP3"/> opens it by an extended
        /// CONNECT over QUIC (RFC 9220), on the UDP port of the number of the
        /// TCP port, and connects to nothing else; it needs TLS, as QUIC has
        /// nothing else. A server that said it is reached over HTTP/3
        /// (<c>Alt-Svc: h3=":port"</c>, RFC 7838) with an upgrade it accepted
        /// is asked over HTTP/3 by <see cref="WebSocketHTTPVersion.Auto"/> from
        /// then on: see <see cref="WebSocketAlternativeServices"/>. One that is
        /// not found there is asked as before, and its word forgotten. What the
        /// upgrade request says - the subprotocols, the extensions, the
        /// Authorization, a one-time password - is said either way, and so is
        /// what the server answers: see <see cref="WebSocketOverHTTP2"/>.
        /// </remarks>
        public WebSocketHTTPVersion                 WebSocketOver                        { get; set; } = WebSocketHTTPVersion.HTTP1_1;

        /// <summary>
        /// How long a server that said it is reached over HTTP/3 is given to
        /// be found there, by a client that leaves the version of HTTP to it,
        /// before it is asked the way it was: three seconds unless said
        /// otherwise, and never longer than a connection is given.
        /// </summary>
        public TimeSpan                             AlternativeServiceTimeout            { get; set; } = TimeSpan.FromSeconds(3);

        /// <summary>
        /// The version of HTTP the WebSocket of the last attempt to connect was
        /// asked for over, or null: before the first, and where the attempt did
        /// not get that far - nothing to connect to, or a server that does not
        /// take the version asked for.
        /// </summary>
        public HTTPVersion?                         HTTPVersionInUse                     { get; private set; }

        /// <summary>
        /// The optional error message when this client closed the HTTP WebSocket connection.
        /// </summary>
        public String?                              ClientCloseMessage                   { get; private set; }

        public ECPrivateKeyParameters?              AuthKey                              { get; }

        /// <summary>
        /// The attached debug logger.
        /// </summary>
        public ILogger                              Logger                               { get; }

        /// <summary>
        /// The attached logger factory.
        /// </summary>
        public ILoggerFactory                       LoggerFactory                        { get; }

        #endregion

        #region Events

        /// <summary>
        /// An event sent before the client waits and then attempts to reconnect
        /// after an unexpected loss of the WebSocket connection (see <see cref="ReconnectPolicy"/>).
        /// </summary>
        public event OnWebSocketClientReconnectingDelegate?           OnReconnecting;

        /// <summary>
        /// An event sent whenever the server told this client that another
        /// connection of its identity is there - its upgrade answered 409, its
        /// connection closed with 4000 or 4001 - with how long the client waits
        /// before it tries again (white paper "EVQI Transport", section 12.6).
        /// </summary>
        public event OnWebSocketClientDuplicateSignalDelegate?        OnDuplicateSignal;

        /// <summary>
        /// An event sent whenever a 101 gave this client's connection a continuity token, or gave none: what
        /// <see cref="ContinuityToken"/> became, to be kept where it survives a restart (white paper "EVQI
        /// Transport", section 12.5).
        /// </summary>
        public event OnWebSocketClientContinuityTokenDelegate?        OnContinuityToken;

        /// <summary>
        /// An event sent whenever the server has accepted the upgrade - before the
        /// first frame from it is read, so that whatever it takes to handle that
        /// frame, such as knowing who the server is, is in place. Sent again for
        /// the connection every reconnect opens.
        /// </summary>
        public event OnWebSocketClientConnectionAcceptedDelegate?     OnWebSocketConnectionAccepted;

        /// <summary>
        /// An event sent whenever a text message was sent.
        /// </summary>
        public event OnWebSocketClientTextMessageSentDelegate?         OnTextMessageSent;

        /// <summary>
        /// An event sent whenever a text message was received.
        /// </summary>
        public event OnWebSocketClientTextMessageReceivedDelegate?     OnTextMessageReceived;


        /// <summary>
        /// An event sent whenever a binary message was sent.
        /// </summary>
        public event OnWebSocketClientBinaryMessageSentDelegate?       OnBinaryMessageSent;

        /// <summary>
        /// An event sent whenever a binary message was received.
        /// </summary>
        public event OnWebSocketClientBinaryMessageReceivedDelegate?   OnBinaryMessageReceived;


        /// <summary>
        /// An event sent whenever a web socket ping frame was sent.
        /// </summary>
        public event OnWebSocketClientPingMessageSentDelegate?         OnPingMessageSent;

        /// <summary>
        /// An event sent whenever a web socket ping frame was received.
        /// </summary>
        public event OnWebSocketClientPingMessageReceivedDelegate?     OnPingMessageReceived;


        /// <summary>
        /// An event sent whenever a web socket pong frame was sent.
        /// </summary>
        public event OnWebSocketClientPongMessageSentDelegate?         OnPongMessageSent;

        /// <summary>
        /// An event sent whenever a web socket pong frame was received.
        /// </summary>
        public event OnWebSocketClientPongMessageReceivedDelegate?     OnPongMessageReceived;


        /// <summary>
        /// An event sent whenever a HTTP WebSocket CLOSE frame was sent.
        /// </summary>
        public event OnWebSocketClientCloseMessageSentDelegate?        OnCloseMessageSent;

        /// <summary>
        /// An event sent whenever a HTTP WebSocket CLOSE frame was received.
        /// </summary>
        public event OnWebSocketClientCloseMessageReceivedDelegate?    OnCloseMessageReceived;


        #region HTTPRequest-/ResponseLog

        /// <summary>
        /// A delegate for logging the HTTP request.
        /// </summary>
        public event ClientRequestLogHandler?   RequestLogDelegate;

        /// <summary>
        /// A delegate for logging the HTTP request/response.
        /// </summary>
        public event ClientResponseLogHandler?  ResponseLogDelegate;

        #endregion

        #endregion

        #region Constructor(s)

        #region WebSocketClient (IPAddress,  TCPPort, ...)

        /// <summary>
        /// Create a new charge point websocket client running on a charge point
        /// and connecting to a central system to invoke methods.
        /// </summary>
        /// <param name="RemoteURL">The remote URL of the HTTP endpoint to connect to.</param>
        /// <param name="VirtualHostname">An optional HTTP virtual hostname.</param>
        /// <param name="Description">An optional description of this HTTP/websocket client.</param>
        /// <param name="RemoteCertificateValidator">The remote TLS certificate validator.</param>
        /// <param name="LocalCertificateSelector">A delegate to select a TLS client certificate.</param>
        /// <param name="ClientCert">The TLS client certificate to use for HTTP authentication.</param>
        /// <param name="HTTPUserAgent">The HTTP user agent identification.</param>
        /// <param name="HTTPAuthentication">The optional HTTP authentication to use, e.g. HTTP Basic Auth.</param>
        /// <param name="RequestTimeout">An optional Request timeout.</param>
        /// <param name="TransmissionRetryDelay">The delay between transmission retries.</param>
        /// <param name="MaxNumberOfRetries">The maximum number of transmission retries for HTTP request.</param>
        /// <param name="LoggingPath">The logging path.</param>
        /// <param name="LoggingContext">An optional context for logging client methods.</param>
        /// <param name="LogfileCreator">A delegate to create a log file from the given context and log file name.</param>
        /// <param name="HTTPLogger">An HTTP logger.</param>
        /// <param name="DNSClient">The DNS client to use.</param>
        public WebSocketClient(IPAddress                                                      IPAddress,
                               IPPort                                                          TCPPort,
                               I18NString?                                                     Description                      = null,

                               HTTPHostname?                                                   VirtualHostname                  = null,
                               String?                                                         HTTPUserAgent                    = DefaultHTTPUserAgent,
                               IHTTPAuthentication?                                            HTTPAuthentication               = null,
                               IEnumerable<String>?                                            SecWebSocketProtocols            = null,
                               TimeSpan?                                                       RequestTimeout                   = null,

                               Boolean                                                         DisableWebSocketPings            = false,
                               TimeSpan?                                                       WebSocketPingEvery               = null,
                               TimeSpan?                                                       SlowNetworkSimulationDelay       = null,

                               Boolean                                                         DisableMaintenanceTasks          = false,
                               TimeSpan?                                                       MaintenanceEvery                 = null,

                               String?                                                         TLSHostname                      = null,
                               RemoteTLSServerCertificateValidationHandler<IWebSocketClient>?  RemoteCertificateValidator       = null,
                               LocalCertificateSelectionHandler?                               LocalCertificateSelector         = null,
                               IEnumerable<X509Certificate2>?                                  ClientCertificates               = null,
                               SslStreamCertificateContext?                                    ClientCertificateContext         = null,
                               IEnumerable<X509Certificate2>?                                  ClientCertificateChain           = null,
                               SslProtocols?                                                   TLSProtocols                     = null,
                               CipherSuitesPolicy?                                             CipherSuitesPolicy               = null,
                               X509ChainPolicy?                                                CertificateChainPolicy           = null,
                               X509RevocationMode?                                             CertificateRevocationCheckMode   = null,
                               Boolean?                                                        EnforceTLS                       = null,
                               IEnumerable<SslApplicationProtocol>?                            ApplicationProtocols             = null,
                               Boolean?                                                        AllowRenegotiation               = null,
                               Boolean?                                                        AllowTLSResume                   = null,
                               TOTPConfig?                                                     TOTPConfig                       = null,
                               String?                                                         TOTPLogin                        = null,

                               IPVersionPreference?                                            IPVersionPreference              = null,
                               TimeSpan?                                                       ConnectTimeout                   = null,
                               TimeSpan?                                                       ReceiveTimeout                   = null,
                               TimeSpan?                                                       SendTimeout                      = null,
                               TransmissionRetryDelayDelegate?                                 TransmissionRetryDelay           = null,
                               UInt16?                                                         MaxNumberOfRetries               = null,
                               UInt32?                                                         InternalBufferSize               = null,

                               Boolean?                                                        DisableLogging                   = null,
                               String?                                                         LoggingPath                      = null,
                               String                                                          LoggingContext                   = "logcontext", //CPClientLogger.DefaultContext,
                               LogfileCreatorDelegate?                                         LogfileCreator                   = null,
                               HTTPClientLogger?                                               HTTPLogger                       = null,

                               ILogger<ATLSClient>?                                            Logger                           = null,
                               ILoggerFactory?                                                 LoggerFactory                    = null)

            : base(IPAddress,
                   TCPPort,
                   Description,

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
                                               (IWebSocketClient) tlsClient,
                                               policyErrors
                                           )
                       : null,
                   LocalCertificateSelector,
                   ClientCertificates,
                   ClientCertificateContext,
                   ClientCertificateChain,
                   TLSProtocols,
                   CipherSuitesPolicy,
                   CertificateChainPolicy,
                   CertificateRevocationCheckMode,
                   EnforceTLS,
                   ApplicationProtocols,
                   AllowRenegotiation,
                   AllowTLSResume,

                   IPVersionPreference,
                   ConnectTimeout,
                   ReceiveTimeout,
                   SendTimeout,
                   TransmissionRetryDelay,
                   MaxNumberOfRetries,
                   InternalBufferSize,

                   DisableLogging,
                   null,
                   LoggerFactory)

        {

            this.VirtualHostname                    = VirtualHostname;
            this.RemoteCertificateValidator         = RemoteCertificateValidator;
            TakeKeyPinsOf(RemoteCertificateValidator);
            this.HTTPUserAgent                      = HTTPUserAgent           ?? DefaultHTTPUserAgent;
            this.HTTPAuthentication                 = HTTPAuthentication;
            this.RequestTimeout                     = RequestTimeout          ?? TimeSpan.FromMinutes(10);
            this.HTTPLogger                         = HTTPLogger;
            this.LoggerFactory                      = LoggerFactory           ?? NullLoggerFactory.Instance;
            this.Logger                             = Logger                  ?? this.LoggerFactory.CreateLogger<WebSocketClient>();

            this.SecWebSocketProtocols              = SecWebSocketProtocols   ?? [];
            this.TOTPConfig                         = TOTPConfig;
            this.TOTPLogin                          = TOTPLogin;

            this.DisableMaintenanceTasks            = DisableMaintenanceTasks;
            this.MaintenanceEvery                   = MaintenanceEvery        ?? DefaultMaintenanceEvery;
            this.MaintenanceTimer                   = new Timer(
                                                          DoMaintenanceSync,
                                                          null,
                                                          this.MaintenanceEvery,
                                                          this.MaintenanceEvery
                                                      );

            this.DisableWebSocketPings              = DisableWebSocketPings;
            this.WebSocketPingEvery                 = WebSocketPingEvery      ?? DefaultWebSocketPingEvery;
            this.WebSocketPingTimer                 = new Timer(
                                                          DoWebSocketPingSync,
                                                          null,
                                                          this.WebSocketPingEvery,
                                                          this.WebSocketPingEvery
                                                      );

            this.SlowNetworkSimulationDelay         = SlowNetworkSimulationDelay;

            this.networkingCancellationTokenSource  = new CancellationTokenSource();
            this.networkingCancellationToken        = networkingCancellationTokenSource.Token;

        }

        #endregion

        #region WebSocketClient (URL, ...)

        /// <summary>
        /// Create a new charge point websocket client running on a charge point
        /// and connecting to a central system to invoke methods.
        /// </summary>
        /// <param name="URL">The remote URL of the HTTP endpoint to connect to.</param>
        /// <param name="VirtualHostname">An optional HTTP virtual hostname.</param>
        /// <param name="Description">An optional description of this HTTP/websocket client.</param>
        /// <param name="RemoteCertificateValidator">The remote TLS certificate validator.</param>
        /// <param name="LocalCertificateSelector">A delegate to select a TLS client certificate.</param>
        /// <param name="ClientCert">The TLS client certificate to use for HTTP authentication.</param>
        /// <param name="HTTPUserAgent">The HTTP user agent identification.</param>
        /// <param name="HTTPAuthentication">The optional HTTP authentication to use, e.g. HTTP Basic Auth.</param>
        /// <param name="RequestTimeout">An optional Request timeout.</param>
        /// <param name="TransmissionRetryDelay">The delay between transmission retries.</param>
        /// <param name="MaxNumberOfRetries">The maximum number of transmission retries for HTTP request.</param>
        /// <param name="LoggingPath">The logging path.</param>
        /// <param name="LoggingContext">An optional context for logging client methods.</param>
        /// <param name="LogfileCreator">A delegate to create a log file from the given context and log file name.</param>
        /// <param name="HTTPLogger">An HTTP logger.</param>
        /// <param name="DNSClient">The DNS client to use.</param>
        public WebSocketClient(URL                                                             URL,
                               I18NString?                                                     Description                      = null,

                               HTTPHostname?                                                   VirtualHostname                  = null,
                               String?                                                         HTTPUserAgent                    = DefaultHTTPUserAgent,
                               IHTTPAuthentication?                                            HTTPAuthentication               = null,
                               IEnumerable<String>?                                            SecWebSocketProtocols            = null,
                               TimeSpan?                                                       RequestTimeout                   = null,

                               Boolean                                                         DisableWebSocketPings            = false,
                               TimeSpan?                                                       WebSocketPingEvery               = null,
                               TimeSpan?                                                       SlowNetworkSimulationDelay       = null,

                               Boolean                                                         DisableMaintenanceTasks          = false,
                               TimeSpan?                                                       MaintenanceEvery                 = null,

                               String?                                                         TLSHostname                      = null,
                               RemoteTLSServerCertificateValidationHandler<IWebSocketClient>?  RemoteCertificateValidator       = null,
                               LocalCertificateSelectionHandler?                               LocalCertificateSelector         = null,
                               IEnumerable<X509Certificate2>?                                  ClientCertificates               = null,
                               SslStreamCertificateContext?                                    ClientCertificateContext         = null,
                               IEnumerable<X509Certificate2>?                                  ClientCertificateChain           = null,
                               SslProtocols?                                                   TLSProtocols                     = null,
                               CipherSuitesPolicy?                                             CipherSuitesPolicy               = null,
                               X509ChainPolicy?                                                CertificateChainPolicy           = null,
                               X509RevocationMode?                                             CertificateRevocationCheckMode   = null,
                               Boolean?                                                        EnforceTLS                       = null,
                               IEnumerable<SslApplicationProtocol>?                            ApplicationProtocols             = null,
                               Boolean?                                                        AllowRenegotiation               = null,
                               Boolean?                                                        AllowTLSResume                   = null,
                               TOTPConfig?                                                     TOTPConfig                       = null,
                               String?                                                         TOTPLogin                        = null,

                               IPVersionPreference?                                            IPVersionPreference              = null,
                               TimeSpan?                                                       ConnectTimeout                   = null,
                               TimeSpan?                                                       ReceiveTimeout                   = null,
                               TimeSpan?                                                       SendTimeout                      = null,
                               TransmissionRetryDelayDelegate?                                 TransmissionRetryDelay           = null,
                               UInt16?                                                         MaxNumberOfRetries               = null,
                               UInt32?                                                         InternalBufferSize               = null,

                               Boolean?                                                        DisableLogging                   = null,
                               String?                                                         LoggingPath                      = null,
                               String                                                          LoggingContext                   = "logcontext", //CPClientLogger.DefaultContext,
                               LogfileCreatorDelegate?                                         LogfileCreator                   = null,
                               HTTPClientLogger?                                               HTTPLogger                       = null,

                               IDNSClient?                                                     DNSClient                        = null,
                               ILogger<ATLSClient>?                                            Logger                           = null,
                               ILoggerFactory?                                                 LoggerFactory                    = null)

            : base(URL,
                   Description,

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
                                               (IWebSocketClient) tlsClient,
                                               policyErrors
                                           )
                       : null,
                   LocalCertificateSelector,
                   ClientCertificates,
                   ClientCertificateContext,
                   ClientCertificateChain,
                   TLSProtocols,
                   CipherSuitesPolicy,
                   CertificateChainPolicy,
                   CertificateRevocationCheckMode,
                   EnforceTLS,
                   ApplicationProtocols,
                   AllowRenegotiation,
                   AllowTLSResume,

                   IPVersionPreference,
                   ConnectTimeout,
                   ReceiveTimeout,
                   SendTimeout,
                   TransmissionRetryDelay,
                   MaxNumberOfRetries,
                   InternalBufferSize,

                   DisableLogging,
                   DNSClient,
                   null,
                   LoggerFactory)

        {

            this.VirtualHostname                    = VirtualHostname;
            this.RemoteCertificateValidator         = RemoteCertificateValidator;
            TakeKeyPinsOf(RemoteCertificateValidator);
            this.HTTPUserAgent                      = HTTPUserAgent           ?? DefaultHTTPUserAgent;
            this.HTTPAuthentication                 = HTTPAuthentication;
            this.RequestTimeout                     = RequestTimeout          ?? TimeSpan.FromMinutes(10);
            this.HTTPLogger                         = HTTPLogger;
            this.LoggerFactory                      = LoggerFactory           ?? NullLoggerFactory.Instance;
            this.Logger                             = Logger                  ?? this.LoggerFactory.CreateLogger<WebSocketClient>();

            this.SecWebSocketProtocols              = SecWebSocketProtocols   ?? [];
            this.TOTPConfig                         = TOTPConfig;
            this.TOTPLogin                          = TOTPLogin;

            this.DisableMaintenanceTasks            = DisableMaintenanceTasks;
            this.MaintenanceEvery                   = MaintenanceEvery        ?? DefaultMaintenanceEvery;
            this.MaintenanceTimer                   = new Timer(
                                                          DoMaintenanceSync,
                                                          null,
                                                          this.MaintenanceEvery,
                                                          this.MaintenanceEvery
                                                      );

            this.DisableWebSocketPings              = DisableWebSocketPings;
            this.WebSocketPingEvery                 = WebSocketPingEvery      ?? DefaultWebSocketPingEvery;
            this.WebSocketPingTimer                 = new Timer(
                                                          DoWebSocketPingSync,
                                                          null,
                                                          this.WebSocketPingEvery,
                                                          this.WebSocketPingEvery
                                                      );

            this.SlowNetworkSimulationDelay         = SlowNetworkSimulationDelay;

            this.networkingCancellationTokenSource  = new CancellationTokenSource();
            this.networkingCancellationToken        = networkingCancellationTokenSource.Token;

        }

        #endregion

        #region WebSocketClient (DomainName, DNSService, ...)

        /// <summary>
        /// Create a new charge point websocket client running on a charge point
        /// and connecting to a central system to invoke methods.
        /// </summary>
        /// <param name="DomainName">The domain name of the HTTP endpoint to connect to.</param>
        /// <param name="DNSService">The DNS service to use for resolving the domain name.</param>
        /// 
        /// <param name="VirtualHostname">An optional HTTP virtual hostname.</param>
        /// <param name="Description">An optional description of this HTTP/websocket client.</param>
        /// <param name="RemoteCertificateValidator">The remote TLS certificate validator.</param>
        /// <param name="LocalCertificateSelector">A delegate to select a TLS client certificate.</param>
        /// <param name="ClientCert">The TLS client certificate to use for HTTP authentication.</param>
        /// <param name="HTTPUserAgent">The HTTP user agent identification.</param>
        /// <param name="HTTPAuthentication">The optional HTTP authentication to use, e.g. HTTP Basic Auth.</param>
        /// <param name="RequestTimeout">An optional Request timeout.</param>
        /// <param name="TransmissionRetryDelay">The delay between transmission retries.</param>
        /// <param name="MaxNumberOfRetries">The maximum number of transmission retries for HTTP request.</param>
        /// <param name="LoggingPath">The logging path.</param>
        /// <param name="LoggingContext">An optional context for logging client methods.</param>
        /// <param name="LogfileCreator">A delegate to create a log file from the given context and log file name.</param>
        /// <param name="HTTPLogger">An HTTP logger.</param>
        /// <param name="DNSClient">The DNS client to use.</param>
        public WebSocketClient(DomainName                                                      DomainName,
                               SRV_Spec                                                        DNSService,
                               I18NString?                                                     Description                      = null,

                               HTTPHostname?                                                   VirtualHostname                  = null,
                               String?                                                         HTTPUserAgent                    = DefaultHTTPUserAgent,
                               IHTTPAuthentication?                                            HTTPAuthentication               = null,
                               IEnumerable<String>?                                            SecWebSocketProtocols            = null,
                               TimeSpan?                                                       RequestTimeout                   = null,

                               Boolean                                                         DisableWebSocketPings            = false,
                               TimeSpan?                                                       WebSocketPingEvery               = null,
                               TimeSpan?                                                       SlowNetworkSimulationDelay       = null,

                               Boolean                                                         DisableMaintenanceTasks          = false,
                               TimeSpan?                                                       MaintenanceEvery                 = null,

                               String?                                                         TLSHostname                      = null,
                               RemoteTLSServerCertificateValidationHandler<IWebSocketClient>?  RemoteCertificateValidator       = null,
                               LocalCertificateSelectionHandler?                               LocalCertificateSelector         = null,
                               IEnumerable<X509Certificate2>?                                  ClientCertificates               = null,
                               SslStreamCertificateContext?                                    ClientCertificateContext         = null,
                               IEnumerable<X509Certificate2>?                                  ClientCertificateChain           = null,
                               SslProtocols?                                                   TLSProtocols                     = null,
                               CipherSuitesPolicy?                                             CipherSuitesPolicy               = null,
                               X509ChainPolicy?                                                CertificateChainPolicy           = null,
                               X509RevocationMode?                                             CertificateRevocationCheckMode   = null,
                               Boolean?                                                        EnforceTLS                       = null,
                               IEnumerable<SslApplicationProtocol>?                            ApplicationProtocols             = null,
                               Boolean?                                                        AllowRenegotiation               = null,
                               Boolean?                                                        AllowTLSResume                   = null,
                               TOTPConfig?                                                     TOTPConfig                       = null,
                               String?                                                         TOTPLogin                        = null,

                               IPVersionPreference?                                            IPVersionPreference              = null,
                               TimeSpan?                                                       ConnectTimeout                   = null,
                               TimeSpan?                                                       ReceiveTimeout                   = null,
                               TimeSpan?                                                       SendTimeout                      = null,
                               TransmissionRetryDelayDelegate?                                 TransmissionRetryDelay           = null,
                               UInt16?                                                         MaxNumberOfRetries               = null,
                               UInt32?                                                         InternalBufferSize               = null,

                               Boolean?                                                        DisableLogging                   = null,
                               String?                                                         LoggingPath                      = null,
                               String                                                          LoggingContext                   = "logcontext", //CPClientLogger.DefaultContext,
                               LogfileCreatorDelegate?                                         LogfileCreator                   = null,
                               HTTPClientLogger?                                               HTTPLogger                       = null,

                               IDNSClient?                                                     DNSClient                        = null,
                               ILogger<ATLSClient>?                                            Logger                           = null,
                               ILoggerFactory?                                                 LoggerFactory                    = null)

            : base(DomainName,
                   DNSService,
                   Description,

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
                                               (IWebSocketClient) tlsClient,
                                               policyErrors
                                           )
                       : null,
                   LocalCertificateSelector,
                   ClientCertificates,
                   ClientCertificateContext,
                   ClientCertificateChain,
                   TLSProtocols,
                   CipherSuitesPolicy,
                   CertificateChainPolicy,
                   CertificateRevocationCheckMode,
                   EnforceTLS,
                   ApplicationProtocols,
                   AllowRenegotiation,
                   AllowTLSResume,

                   IPVersionPreference,
                   ConnectTimeout,
                   ReceiveTimeout,
                   SendTimeout,
                   TransmissionRetryDelay,
                   MaxNumberOfRetries,
                   InternalBufferSize,

                   DisableLogging,
                   DNSClient,
                   null,
                   LoggerFactory)

        {

            this.VirtualHostname                    = VirtualHostname;
            this.RemoteCertificateValidator         = RemoteCertificateValidator;
            TakeKeyPinsOf(RemoteCertificateValidator);
            this.HTTPUserAgent                      = HTTPUserAgent           ?? DefaultHTTPUserAgent;
            this.HTTPAuthentication                 = HTTPAuthentication;
            this.RequestTimeout                     = RequestTimeout          ?? TimeSpan.FromMinutes(10);
            this.HTTPLogger                         = HTTPLogger;
            this.LoggerFactory                      = LoggerFactory           ?? NullLoggerFactory.Instance;
            this.Logger                             = Logger                  ?? this.LoggerFactory.CreateLogger<WebSocketClient>();

            this.SecWebSocketProtocols              = SecWebSocketProtocols   ?? [];
            this.TOTPConfig                         = TOTPConfig;
            this.TOTPLogin                          = TOTPLogin;

            this.DisableMaintenanceTasks            = DisableMaintenanceTasks;
            this.MaintenanceEvery                   = MaintenanceEvery        ?? DefaultMaintenanceEvery;
            this.MaintenanceTimer                   = new Timer(
                                                          DoMaintenanceSync,
                                                          null,
                                                          this.MaintenanceEvery,
                                                          this.MaintenanceEvery
                                                      );

            this.DisableWebSocketPings              = DisableWebSocketPings;
            this.WebSocketPingEvery                 = WebSocketPingEvery      ?? DefaultWebSocketPingEvery;
            this.WebSocketPingTimer                 = new Timer(
                                                          DoWebSocketPingSync,
                                                          null,
                                                          this.WebSocketPingEvery,
                                                          this.WebSocketPingEvery
                                                      );

            this.SlowNetworkSimulationDelay         = SlowNetworkSimulationDelay;

            this.networkingCancellationTokenSource  = new CancellationTokenSource();
            this.networkingCancellationToken        = networkingCancellationTokenSource.Token;

        }

        #endregion

        #endregion


        #region (private) OpenTCPConnection(RequestTimeout = null)

        private async Task OpenTCPConnection(TimeSpan? RequestTimeout = null)
        {

            RequestTimeout ??= TimeSpan.FromSeconds(60);

            var over = WebSocketOver;

            HTTPVersionInUse = null;

            // An attempt that ends here leaves no connection behind: nothing
            // was asked over it, and nothing will be.
            void LetGo()
            {
                try
                {
                    tcpClient?.Close();
                }
                catch
                { }
            }

            if (over == WebSocketHTTPVersion.HTTP3)
            {
                await OpenHTTP3Connection(RequestTimeout.Value).ConfigureAwait(false);
                return;
            }

            #region Over HTTP/3, where the server is left the choice and said it is reached over it (Alt-Svc)

            // Not through a proxy, which tunnels TCP alone.
            if (over == WebSocketHTTPVersion.Auto &&
                Proxy is null                     &&
                WebSocketAlternativeServices.TryGetHTTP3(RemoteURL, out var http3Port))
            {
                try
                {
                    await OpenHTTP3Connection(RequestTimeout.Value, http3Port, AlternativeServiceTimeout).ConfigureAwait(false);
                    return;
                }
                catch (Exception e)
                {
                    // Not found where it said: forgotten, and not believed again
                    // for a while, and it is asked the way it was when it said so.
                    WebSocketAlternativeServices.NotFound(RemoteURL);
                    Logger.LogDebug(e, "The server of {RemoteURL} was not reached over HTTP/3 on the UDP port {Port} it announced.", RemoteURL, http3Port);
                }
            }

            #endregion

            // What is offered for ALPN is what this attempt may come to: "h2"
            // alone where nothing else will do, both where the server chooses,
            // and what the client was made with otherwise.
            configuredApplicationProtocols ??= [.. ApplicationProtocols];

            ApplicationProtocols = over switch {
                                       WebSocketHTTPVersion.HTTP2  => [ SslApplicationProtocol.Http2 ],
                                       WebSocketHTTPVersion.Auto   => extendedConnectNotOffered
                                                                          ? [ SslApplicationProtocol.Http11 ]
                                                                          : [ SslApplicationProtocol.Http2, SslApplicationProtocol.Http11 ],
                                       _                           => configuredApplicationProtocols
                                   };

            var connectionResult = await ReconnectAsync(CancellationToken.None).ConfigureAwait(false);
            if (connectionResult.IsFailure)
            {

                // With what the proxy answered, where it answered.
                if (ProxyFailure is HTTPProxyException proxyFailure)
                    throw proxyFailure;

                throw new Exception(connectionResult.Errors.Select(error => error.ToString()).AggregateWith(", "));

            }

            HTTPStream = ActiveStream;

            if (HTTPStream is null)
                throw new Exception("The HTTP/WebSocket stream could not be created!");

            // What ALPN came to, whichever TLS stack ran the handshake.
            var agreedOnHTTP2  = TLSSession?.ApplicationProtocol == SslApplicationProtocol.Http2.ToString();

            if (over == WebSocketHTTPVersion.HTTP2 && TLSStream is not null && !agreedOnHTTP2)
            {
                LetGo();
                throw new Exception("The server did not agree to HTTP/2 (ALPN \"h2\"), and this WebSocket is to be opened over nothing else.");
            }

            #region Over HTTP/2: an extended CONNECT in place of the Upgrade (RFC 8441)

            // With TLS, where the server chose "h2"; without, where nothing but
            // HTTP/2 will do: it is then spoken from the first byte.
            if (agreedOnHTTP2 || (over == WebSocketHTTPVersion.HTTP2 && TLSStream is null))
            {

                var http2Connection = new HTTP2ClientConnection(
                                          HTTPStream,
                                          CancellationToken:  networkingCancellationToken,
                                          OwnsTransport:      false
                                      );

                try
                {
                    // Returns once the server's first SETTINGS are in, which say
                    // whether it takes an extended CONNECT.
                    await http2Connection.StartAsync().WaitAsync(RequestTimeout.Value).ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                    LetGo();
                    throw new Exception($"The server did not send its HTTP/2 SETTINGS within {RequestTimeout.Value.TotalSeconds:0.#} seconds.");
                }

                if (!http2Connection.ServerEnablesConnectProtocol)
                {

                    try
                    {
                        await http2Connection.CloseAsync().WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
                    }
                    catch
                    { }

                    if (over != WebSocketHTTPVersion.Auto)
                    {
                        LetGo();
                        throw new Exception("The server speaks HTTP/2 and does not offer WebSockets over it (SETTINGS_ENABLE_CONNECT_PROTOCOL, RFC 8441), and this WebSocket is to be opened over nothing else.");
                    }

                    // The server chose "h2" out of what was offered and cannot
                    // open a WebSocket over it. It is connected to again with
                    // "http/1.1" alone - now, and whenever this client comes back.
                    extendedConnectNotOffered = true;

                    await OpenTCPConnection(RequestTimeout).ConfigureAwait(false);
                    return;

                }

                HTTPStream        = new WebSocketOverHTTP2ClientStream(
                                        http2Connection,
                                        TLSStream is not null
                                            ? URIScheme.https
                                            : URIScheme.http
                                    );

                HTTPVersionInUse  = HTTPVersion.HTTP_2_0;

            }

            #endregion

            HTTPVersionInUse     ??= HTTPVersion.HTTP_1_1;

            HTTPStream.ReadTimeout = (Int32) RequestTimeout.Value.TotalMilliseconds;

        }

        #endregion

        #region (private) OpenHTTP3Connection(RequestTimeout)

        /// <summary>
        /// Connect over QUIC and HTTP/3, for a WebSocket that is opened by an
        /// extended CONNECT there (RFC 9220) and by nothing else.
        /// </summary>
        /// <remarks>
        /// The server is found by the DNS client of this client, asked for by
        /// the name its TLS would ask for, and judged by the validator its TLS
        /// would be judged by: told the certificate, the chain and what is
        /// wrong with them. Without a validator it is held to the roots of the
        /// operating system and to its name. A client certificate with its
        /// private key is shown where the server asks for one - with a key of
        /// ECDSA P-256, ECDSA P-384 or RSA, which is what a certificate that is
        /// there already can sign with over QUIC. What TLS over TCP has and
        /// this has not: a LocalCertificateSelector is not asked, and the
        /// protocols, cipher suites and revocation mode of this client are
        /// those of QUIC's TLS 1.3.
        /// </remarks>
        private async Task OpenHTTP3Connection(TimeSpan   RequestTimeout,
                                               IPPort?    Port             = null,
                                               TimeSpan?  ConnectWithin    = null)
        {

            await CloseTransport().ConfigureAwait(false);

            if (RemoteURL.Scheme != URIScheme.wss &&
                RemoteURL.Scheme != URIScheme.https)
                throw new Exception($"A WebSocket over HTTP/3 is one over TLS: QUIC has no other way, and '{RemoteURL}' asks for none.");

            var host        = RemoteURL.Host.ToString();
            // The UDP port of the number of the TCP port, unless the server said another (Alt-Svc).
            var port        = Port ?? RemoteURL.Port ?? IPPort.HTTPS;

            var validator   = RemoteCertificateValidator;

            // A key-pinned server whose key may come raw (RFC 7250): its key pins
            // themselves, as over TCP - a raw public key has no certificate a
            // validator could be shown.
            var rawKeyPins  = ServerKeyPins?.Invoke() is { RawPublicKeys: not RawPublicKeyMode.Off } serverKeyPins
                                  ? serverKeyPins
                                  : null;

            var validation  = rawKeyPins is not null
                                  ? CertificateValidationOptions.PinnedTo(rawKeyPins, OnServerKeyPinValidated)
                                  : validator is not null
                                        ? new CertificateValidationOptions {
                                              Judge = (certificate, chain, policyErrors) =>
                                                          validator(this, certificate, chain, this, policyErrors).IsValid
                                          }
                                        : CertificateValidationOptions.Default;

            var own         = ClientCertificates.    FirstOrDefault(certificate => certificate.HasPrivateKey) ??
                              ClientCertificateChain.FirstOrDefault(certificate => certificate.HasPrivateKey);

            var credential  = own is not null
                                  ? ServerCertificate.From(
                                        own,
                                        ClientCertificateChain.Where(certificate => !certificate.Equals(own) && !certificate.HasPrivateKey)
                                    )
                                  : null;

            // The client's own key is offered raw where the endpoint speaks raw public keys at all, as over TCP.
            if (credential is not null && rawKeyPins is not null)
                credential.RawPublicKeys = RawPublicKeyMode.Prefer;

            var client      = new Http3Client(
                                  host,
                                  port,
                                  certificateValidation:  validation,
                                  clientCertificate:      credential,
                                  dnsClient:              DNSClient,
                                  serverName:             TLSHostname
                              );

            async Task GiveUp()
            {
                try
                {
                    await client.DisposeAsync().ConfigureAwait(false);
                }
                catch
                { }
                credential?.Dispose();
            }

            try
            {
                // As long as a TLS handshake over TCP is given, where that is said.
                var within = ConnectTimeout < RequestTimeout ? ConnectTimeout : RequestTimeout;

                if (ConnectWithin.HasValue && ConnectWithin.Value < within)
                    within = ConnectWithin.Value;

                await client.ConnectAsync(within, networkingCancellationToken).ConfigureAwait(false);
            }
            catch (Exception e)
            {
                await GiveUp().ConfigureAwait(false);
                throw new Exception($"No HTTP/3 connection to {host}:{port}: {e.Message}", e);
            }

            // What the server offers is in its SETTINGS, which follow the handshake.
            await client.WaitUntilAsync(
                      connection => connection.ServerSettingsReceived || connection.IsClosing || connection.IsDraining || connection.IsClosed,
                      RequestTimeout,
                      networkingCancellationToken
                  ).ConfigureAwait(false);

            if (!await client.QueryAsync(connection => connection.ServerEnablesConnectProtocol, networkingCancellationToken).ConfigureAwait(false))
            {
                await GiveUp().ConfigureAwait(false);
                throw new Exception("The server speaks HTTP/3 and does not offer WebSockets over it (SETTINGS_ENABLE_CONNECT_PROTOCOL, RFC 9220), and this WebSocket is to be opened over nothing else.");
            }

            http3Client             = client;
            http3Credential         = credential;
            http3Stream             = new WebSocketOverHTTP3ClientStream(client, RequestTimeout);

            HTTPStream              = http3Stream;
            HTTPVersionInUse        = HTTPVersion.HTTP_3_0;
            HTTPStream.ReadTimeout  = (Int32) RequestTimeout.TotalMilliseconds;

        }

        #endregion

        #region (private) CloseTransport()

        /// <summary>
        /// Close what the WebSocket is on: the TCP connection, and over HTTP/3
        /// the QUIC connection that was made for it.
        /// </summary>
        private async Task CloseTransport()
        {

            var stream      = Interlocked.Exchange(ref http3Stream,     null);
            var credential  = Interlocked.Exchange(ref http3Credential, null);

            if (Interlocked.Exchange(ref http3Client, null) is not null || stream is not null)
            {

                // Ends the tunnel, closes the HTTP/3 connection and its socket.
                try
                {
                    stream?.Dispose();
                }
                catch
                { }

                credential?.Dispose();

            }

            await base.Close().ConfigureAwait(false);

        }

        #endregion

        #region (private) WhyTheTOTPCannotBeSent()

        /// <summary>
        /// Why the one-time password this client was given cannot go with its
        /// attempts to connect - or null, where it can or where there is none.
        /// </summary>
        /// <remarks>
        /// Each of these is a configuration that would otherwise leave as
        /// something it does not say: a login with no password to it, two
        /// things for the one Authorization header, a token weaker than asked
        /// for. A client that went out with any of them was answered 401 at
        /// best and let in on less than it was told to show at worst.
        /// </remarks>
        private String? WhyTheTOTPCannotBeSent()
        {

            if (TOTPLogin is not null && HTTPTOTPAuthentication.WhyNotALogin(TOTPLogin) is String whyNot)
                return $"The TOTP login given is none, {whyNot}; a one-time password needs a login to go in the Authorization header under.";

            if (TOTPLogin is not null && TOTPConfig is null)
                return $"A TOTP login ('{TOTPLogin}') was given without a TOTP configuration to make its one-time password from.";

            if (TOTPLogin is not null && HTTPAuthentication is not null)
                return "Both an HTTP authentication and a TOTP login were given, and an upgrade request has one Authorization header.";

            // Bound to the connection where that is known to be one whose TLS
            // exports what a token is bound with before it is made: HTTP/3, and
            // not "whichever the server takes", which may come to an SslStream.
            if (TOTPConfig?.TLSChannelBinding == true && WebSocketOver != WebSocketHTTPVersion.HTTP3)
                return TOTPConfig.TLSChannelBindingNotAvailable;

            return null;

        }

        #endregion

        #region (private) AuthorizationOfThisAttempt()

        /// <summary>
        /// What the upgrade request of this attempt authenticates with: a
        /// one-time password of this moment under the TOTP login where there is
        /// one, and the HTTP authentication given otherwise.
        /// </summary>
        /// <remarks>
        /// Made anew for every attempt, a reconnect hours later included: a
        /// one-time password is current for one validity period, and the one
        /// the client started with would be refused by then.
        /// </remarks>
        private async Task<IHTTPAuthentication?> AuthorizationOfThisAttempt()
        {

            if (TOTPLogin is null || TOTPConfig is null)
                return HTTPAuthentication;

            // Changed since Connect checked it, which is the only way to get
            // here with a configuration that cannot be sent.
            if (WhyTheTOTPCannotBeSent() is String why)
                throw new InvalidOperationException(why);

            var totp = await TOTPOfThisAttempt(TOTPConfig).ConfigureAwait(false);

            return HTTPTOTPAuthentication.Create(
                       TOTPLogin,
                       totp
                   );

        }

        #endregion

        #region (private) TOTPOfThisAttempt(Config)

        /// <summary>
        /// The one-time password of this moment, and whether it is bound to
        /// the connection this attempt is made over: see TOTPConfig.
        /// </summary>
        /// <remarks>
        /// Bound, it is made with keying material of the TLS session of this
        /// very connection (RFC 8446, Section 7.5), which the server has too
        /// and nobody else: read off this connection and shown on another, the
        /// password is not one. The material is asked of the connection the
        /// request is about to be sent over, so a reconnect binds to the
        /// connection it made and not to the one before.
        /// </remarks>
        private async Task<String> TOTPOfThisAttempt(TOTPConfig Config)
        {

            Byte[]? material = null;

            if (Config.TLSChannelBinding == true)
            {

                // No connection whose TLS exports anything: Connect refuses
                // that before it opens one, so this is a configuration changed
                // since, or an attempt that came to something else.
                if (http3Client is not { } overHTTP3)
                    throw new InvalidOperationException(TOTPConfig.TLSChannelBindingNotAvailable);

                material = await overHTTP3.QueryAsync(
                                     connection => connection.ExportKeyingMaterial(
                                                       TOTPGenerator.TLSExporterLabel,
                                                       ReadOnlySpan<Byte>.Empty,
                                                       TOTPGenerator.TLSExporterLength
                                                   ),
                                     networkingCancellationToken
                                 ).ConfigureAwait(false);

            }

            return TOTPGenerator.GenerateTOTP(
                       Config.SharedSecret,
                       Config.ValidityTime,
                       Config.Length,
                       Config.Alphabet,
                       null,
                       material,
                       Config.HashAlgorithm
                   ).Current;

        }

        #endregion

        #region (private) SendHTTPRequest(HTTPRequestBuilder, HTTPAuthorization, CancellationToken = default)

        private async Task<Tuple<HTTPRequest, String>>

            SendHTTPRequest(Action<HTTPRequest.Builder>?  HTTPRequestBuilder   = null,
                            IHTTPAuthentication?          HTTPAuthorization    = null,
                            CancellationToken             CancellationToken    = default)

        {

            // GET /webServices/ocpp/CP3211 HTTP/1.1
            // Host:                    some.server.com:33033
            // Connection:              Upgrade
            // Upgrade:                 websocket
            // Sec-WebSocket-Key:       x3JJHMbDL1EzLkh9GBhXDw==
            // Sec-WebSocket-Protocol:  ocpp2.1, ocpp2.0.1
            // Sec-WebSocket-Version:   13

            // RFC 6455 Section 4.1 / 11: The Sec-WebSocket-Key must be a nonce
            // from a strong source of entropy (cryptographically secure).
            var swkaSHA1Base64      = RandomExtensions.SecureRandomBytes(16).ToBase64();
            var expectedWSAccept    = SHA1.HashData((swkaSHA1Base64 + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").ToUTF8Bytes()).ToBase64();

            var httpRequestBuilder  = new HTTPRequest.Builder(this) {
                                          Path                  = RemoteURL.Path,
                                          QueryString           = RemoteURL.QueryString ?? QueryString.Empty,
                                          Host                  = RemoteURL.HostHeader,
                                          Connection            = ConnectionType.Upgrade,
                                          Upgrade               = "websocket",
                                          SecWebSocketKey       = swkaSHA1Base64,
                                          SecWebSocketProtocol  = SecWebSocketProtocols,
                                          SecWebSocketVersion   = "13",
                                          Authorization         = HTTPAuthorization
                                      };

            // A one-time password without a login goes in the "TOTP" request
            // header, as the HTTP client sends it; with one, it is the
            // Authorization above.
            if (TOTPConfig is not null && TOTPLogin is null)
            {

                var totp = await TOTPOfThisAttempt(TOTPConfig).ConfigureAwait(false);

                httpRequestBuilder.TOTP = new TOTPHTTPHeader(
                                              TOTPConfig.TLSChannelBinding == true
                                                  ? TOTPHTTPHeaderType.TLSChannelBinding
                                                  : TOTPHTTPHeaderType.RAW,
                                              totp
                                          );

            }

            // Offer the 'permessage-deflate' extension (RFC 7692), if enabled.
            if (EnablePerMessageDeflate)
                httpRequestBuilder.SetHeaderField("Sec-WebSocket-Extensions", WebSocketPerMessageDeflate.ClientOfferHeader);

            // The token of the last connection, over TLS only: nobody who never saw that TLS session has it,
            // and nobody is to see it on the way.
            if (WebSocketContinuity.IsWellFormed(ContinuityToken) &&
                (RemoteURL.Scheme == URIScheme.wss || RemoteURL.Scheme == URIScheme.https))
            {
                httpRequestBuilder.SetHeaderField(WebSocketContinuity.PreviousConnectionHeader, ContinuityToken!);
            }

            HTTPRequestBuilder?.Invoke(httpRequestBuilder);

            var httpRequest = httpRequestBuilder.AsImmutable;

            #region Call the optional HTTP request log delegate

            await LogEvent(
                      RequestLogDelegate,
                      loggingDelegate => loggingDelegate.Invoke(
                          Timestamp.Now,
                          this,
                          httpRequest
                      )
                  );

            #endregion

            if (HTTPStream is not null)
            {
                await HTTPStream.WriteAsync((httpRequest.EntirePDU + "\r\n\r\n").ToUTF8Bytes(), CancellationToken);
                await HTTPStream.FlushAsync(CancellationToken);
            }

            return new Tuple<HTTPRequest, String>(
                           httpRequest,
                           expectedWSAccept
                       );

        }

        #endregion

        #region (private) WaitForHTTPResponse(HTTPRequest, CancellationToken = default)

        private async Task<HTTPResponse> WaitForHTTPResponse(HTTPRequest        HTTPRequest,
                                                             CancellationToken  CancellationToken = default)
        {

            if (HTTPStream is null || (tcpClient is null && http3Client is null))
                return HTTPResponse.BadRequest(
                           HTTPRequest
                       );

            var buffer  = new Byte[16 * 1024];
            var pos     = 0U;
            var sw      = Stopwatch.StartNew();
            var within  = HTTPRequest.Timeout ?? TimeSpan.FromSeconds(5);

            // The deadline is kept by the reading itself, and not only looked at
            // between reads. A server that takes the connection and the request and
            // then says nothing at all - a hung process, a load balancer with nothing
            // behind it - never finishes a read, and a deadline looked at after one
            // was never looked at: the attempt waited for as long as the socket
            // stayed open, Connect() held its caller until its own request timeout,
            // and a client with a reconnect policy never tried again, because the
            // attempt it would have tried again after never ended. And a client
            // being closed ends a read that is waiting, rather than leaving it to the
            // socket underneath.
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken, networkingCancellationToken);

            if (within < TimeSpan.FromMilliseconds(Int32.MaxValue))
                deadline.CancelAfter(within > TimeSpan.Zero ? within : TimeSpan.Zero);

            try
            {

                // Read byte-by-byte until the end of the HTTP header block, as reading
                // larger chunks might already consume WebSocket frames sent by the
                // server directly after its HTTP response!
                while (pos < buffer.Length)
                {

                    var read = await HTTPStream.ReadAsync(
                                         buffer,
                                         (Int32) pos,
                                         1,
                                         deadline.Token
                                     );

                    if (read > 0)
                    {

                        pos += (UInt32) read;

                        if (pos           >= 4    &&
                            buffer[pos-4] == 0x0d &&
                            buffer[pos-3] == 0x0a &&
                            buffer[pos-2] == 0x0d &&
                            buffer[pos-1] == 0x0a)
                        {
                            break;
                        }

                    }
                    else
                        await Task.Delay(1, deadline.Token);

                    if (sw.Elapsed >= within)
                        throw new HTTPTimeoutException(sw.Elapsed);

                }

            }
            catch (Exception e) when (e is not HTTPTimeoutException                          &&
                                      deadline.IsCancellationRequested                       &&
                                      !CancellationToken.IsCancellationRequested             &&
                                      !networkingCancellationToken.IsCancellationRequested)
            {
                // Neither the caller nor Close(): the deadline - however the stream
                // underneath chose to say that its read was called off.
                throw new HTTPTimeoutException(sw.Elapsed);
            }

            var responseData  = buffer.ToUTF8String(pos);
            var lines         = responseData.Split('\n').Select(line => line?.Trim()).TakeWhile(line => line.IsNotNullOrEmpty()).ToArray();
            var httpResponse  = HTTPResponse.Parse(
                                    lines.AggregateWith(Environment.NewLine),
                                    [],
                                    HTTPRequest,
                                    CancellationToken: CancellationToken
                                );

            return httpResponse;

        }

        #endregion


        #region Connect(EventTrackingId = null, RequestTimeout = null, MaxNumberOfRetries = 0)

        /// <summary>
        /// Execute the given HTTP request and return its result.
        /// </summary>
        /// <param name="EventTrackingId"></param>
        /// <param name="RequestTimeout">An optional timeout.</param>
        /// <param name="MaxNumberOfRetries">The maximum number of retransmissions of this request.</param>
        /// <param name="CancellationToken">An optional cancellation token to cancel this request.</param>
        public async Task<Tuple<WebSocketClientConnection?, HTTPResponse>>

            Connect(EventTracking_Id?             EventTrackingId      = null,
                    TimeSpan?                     RequestTimeout       = null,
                    UInt16?                       MaxNumberOfRetries   = 0,
                    Action<HTTPRequest.Builder>?  HTTPRequestBuilder   = null,
                    CancellationToken             CancellationToken    = default)

        {

            // Before anything is opened: a one-time password that cannot be sent
            // as it was configured is not sent in some other way.
            if (WhyTheTOTPCannotBeSent() is String why)
                throw new InvalidOperationException(why);

            // Nor through a proxy that cannot be connected through as configured.
            if (Proxy?.WhyItCannotBeUsed() is String whyNotThroughTheProxy)
                throw new InvalidOperationException(whyNotThroughTheProxy);

            if (Proxy is not null && WebSocketOver == WebSocketHTTPVersion.HTTP3)
                throw new InvalidOperationException($"This WebSocket is to be opened over HTTP/3 and nothing else, and the proxy {Proxy} tunnels TCP, which QUIC is not.");

            RequestTimeout ??= this.RequestTimeout;

            HTTPResponse? waitingForHTTPResponse  = null;
            HTTPResponse? lastFailureResponse     = null;

            // Already connecting or connected: the answer to that attempt, as far
            // as there is one yet.
            if (networkingTask is not null)
                return new Tuple<WebSocketClientConnection?, HTTPResponse>(
                           webSocketClientConnection,
                           webSocketClientConnection?.HTTPResponse ?? FailureResponse(null, HTTPStatusCode.ClientError)
                       );

            ReconnectAttempts        = 0;
            DuplicateRefusalsInARow  = 0;
            connectionLost           = false;

            networkingTask = Task.Run(async () => {

                do
                {

                    HTTPRequest?  httpRequest   = null;
                    HTTPResponse? httpResponse  = null;

                    // How long a server that turned this attempt away for now asked
                    // to be left alone, where it said.
                    TimeSpan?     retryAfter    = null;

                    // What the server said of another connection of this client's
                    // identity, where it said anything: a 409, a 4000 or a 4001.
                    WebSocketDuplicateSignal? duplicateSignal = null;

                    try
                    {

                        await OpenTCPConnection(RequestTimeout);

                        var responseTuple     = await SendHTTPRequest(
                                                          HTTPRequestBuilder,
                                                          await AuthorizationOfThisAttempt().ConfigureAwait(false),
                                                          CancellationToken
                                                      );

                        httpRequest           = responseTuple.Item1;
                        var expectedWSAccept  = responseTuple.Item2;

                        httpResponse          = await WaitForHTTPResponse(httpRequest, CancellationToken);

                        #region Unauthorized? Maybe a "WWW-Authenticate Challenge"?

                        if (httpResponse.HTTPStatusCode == HTTPStatusCode.Unauthorized)
                        {

                            // WWW-Authenticate: Basic     realm     = "Restricted Area"

                            // WWW-Authenticate: Digest    realm     = "example.com",
                            //                             qop       = "auth",
                            //                             nonce     = "dcd98b7102dd2f0e8b11d0f600bfb0c093",
                            //                             opaque    = "5ccc069c403ebaf9f0171e9517f40e41"

                            // WWW-Authenticate: Challenge realm     = "charging.cloud",
                            //                             keyId     = "94g84hg...",
                            //                             hash      = "sha256",
                            //                             algorithm = "ECDSA",
                            //                             nonce     = "dcd98b7102dd2f0e8b11d0f600bfb0c093",
                            //                             opaque    = "5ccc069c403ebaf9f0171e9517f40e41"
                            if (httpResponse.WWWAuthenticate?.Method == "Challenge" &&
                                AuthKey is not null)
                            {

                                var keyId       = httpResponse.WWWAuthenticate.GetParameter("keyId");
                                var hash        = httpResponse.WWWAuthenticate.GetParameter("hash");
                                var algorithm   = httpResponse.WWWAuthenticate.GetParameter("algorithm");
                                var nonce       = httpResponse.WWWAuthenticate.GetParameter("nonce");
                                var opaque      = httpResponse.WWWAuthenticate.GetParameter("opaque");

                                var plainText   = $"{nonce}{opaque}";

                                var hashValue   = hash switch {
                                                      "sha512" => SHA512.HashData(plainText.ToUTF8Bytes()),
                                                      "sha384" => SHA384.HashData(plainText.ToUTF8Bytes()),
                                                      "sha256" => SHA256.HashData(plainText.ToUTF8Bytes()),
                                                      _        => throw new Exception($"Unknown hash method '{hash}' in WWW-Authenticate challenge!")
                                                  };

                                var blockSize   = hash switch {
                                                      "sha512" => 64,
                                                      "sha384" => 48,
                                                      "sha256" => 32,
                                                      _        => throw new Exception($"Unknown hash method '{hash}' in WWW-Authenticate challenge!")
                                                  };

                                var signer      = algorithm switch {
                                                      "sha256" => SignerUtilities.GetSigner("NONEwithECDSA"),
                                                      _        => throw new Exception($"Unknown algorithm '{algorithm}' in WWW-Authenticate challenge!")
                                                  };

                                signer.Init(true, AuthKey);
                                signer.BlockUpdate(hashValue, 0, blockSize);
                                var signature   = signer.GenerateSignature().ToBase64();

                                //ToDo: Reconnect as the http server might have closed the connection!
                                //ToDo: 2. Request
                                //ToDo: 2. Response processing

                            }

                        }

                        #endregion

                        #region Post auth...

                        // HTTP/1.1 101 Switching Protocols
                        // Upgrade:                 websocket
                        // Connection:              Upgrade
                        // Sec-WebSocket-Accept:    s3pPLMBiTxaQ9kYGzzhZRbK+xOo=
                        // Sec-WebSocket-Protocol:  ocpp1.6

                        // 1. Obtain the value of the "Sec-WebSocket-Key" request header without any leading or trailing whitespace
                        // 2. Concatenate it with "258EAFA5-E914-47DA-95CA-C5AB0DC85B11" (a special GUID specified by RFC 6455)
                        // 3. Compute SHA-1 and Base64 hash of the new value
                        // 4. Write the hash back as the value of "Sec-WebSocket-Accept" response header in an HTTP response
                        //var swk             = WSConnection.GetHTTPHeader("Sec-WebSocket-Key");
                        //var swka            = swk + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
                        //var swkaSha1        = System.Security.Cryptography.SHA1.Create().ComputeHash(Encoding.UTF8.GetBytes(swka));
                        //var swkaSha1Base64  = Convert.ToBase64String(swkaSha1);

                        var webSocketUpgradeAccepted = true;

                        // Validate the server's opening handshake (RFC 6455 Section 4.1).
                        var responseUpgrade     = httpResponse.GetHeaderField("Upgrade")    ?? "";
                        var responseConnection  = httpResponse.GetHeaderField("Connection") ?? "";

                        if (101 != httpResponse.HTTPStatusCode.Code) {

                            ClientCloseMessage  = $"Invalid HTTP StatusCode response: 101 != {httpResponse.HTTPStatusCode.Code}!";

                            // A server that cannot let the client in yet - a reverse proxy whose
                            // service is restarting, a server busy or not up yet - has not said
                            // no, and where a reconnect policy says so this is a loss to come
                            // back from. Anything else is an answer, and ends the attempts.
                            //
                            // One that says when to come back is taken at its word: the next
                            // attempt is not made before then. Coming back sooner only asks
                            // again the thing that has just said it cannot answer yet.
                            //
                            // A 409 says that another connection of this client's identity is
                            // alive (white paper "EVQI Transport", section 12.6). That is not
                            // "no" either: the other one may be this client's own, from before
                            // its path changed, and gone by the time the Retry-After is over.
                            // It used to end the attempts for good, so that a station refused
                            // once never came back.
                            if (httpResponse.HTTPStatusCode == HTTPStatusCode.Conflict)
                            {
                                duplicateSignal = WebSocketDuplicateSignal.Refused;
                                DuplicateRefusalsInARow++;
                            }

                            if (ReconnectPolicy is not null &&
                                (IsTemporaryRefusal(httpResponse.HTTPStatusCode) || duplicateSignal == WebSocketDuplicateSignal.Refused))
                            {
                                connectionLost  = true;
                                retryAfter      = WebSocketClientReconnectPolicy.RetryAfter(
                                                      httpResponse.RetryAfter,
                                                      httpResponse.Date ?? Timestamp.Now
                                                  );
                            }
                            else
                                networkingCancellationTokenSource.Cancel();

                            webSocketUpgradeAccepted = false;

                        }

                        // Step 2: The 'Upgrade' header must contain the "websocket" token.
                        else if (!responseUpgrade.Split(',').Any(v => v.Trim().Equals("websocket", StringComparison.OrdinalIgnoreCase))) {
                            ClientCloseMessage  = $"Invalid HTTP 'Upgrade' response header: '{responseUpgrade}' does not contain 'websocket'!";
                            networkingCancellationTokenSource.Cancel();
                            webSocketUpgradeAccepted = false;
                        }

                        // Step 3: The 'Connection' header must contain the "Upgrade" token.
                        else if (!responseConnection.Split(',').Any(v => v.Trim().Equals("Upgrade", StringComparison.OrdinalIgnoreCase))) {
                            ClientCloseMessage  = $"Invalid HTTP 'Connection' response header: '{responseConnection}' does not contain 'Upgrade'!";
                            networkingCancellationTokenSource.Cancel();
                            webSocketUpgradeAccepted = false;
                        }

                        // Step 4: The 'Sec-WebSocket-Accept' hash must match.
                        else if (expectedWSAccept != httpResponse.SecWebSocketAccept) {
                            ClientCloseMessage  = $"Invalid HTTP Sec-WebSocket-Accept response: {expectedWSAccept} != {httpResponse.SecWebSocketAccept}!";
                            networkingCancellationTokenSource.Cancel();
                            webSocketUpgradeAccepted = false;
                        }

                        // Step 5: The server must not accept an extension the client did not offer.
                        //         We only ever offer 'permessage-deflate' (and only if enabled).
                        else if (httpResponse.GetHeaderField("Sec-WebSocket-Extensions") is String responseExtensions &&
                                 responseExtensions.Trim().IsNotNullOrEmpty() &&
                                 responseExtensions.Split(',').Any(ext => {
                                     var extName = ext.Split(';')[0].Trim();
                                     return extName.IsNotNullOrEmpty() &&
                                            !(EnablePerMessageDeflate && extName.Equals("permessage-deflate", StringComparison.OrdinalIgnoreCase));
                                 })) {
                            ClientCloseMessage  = $"The server accepted an unsolicited WebSocket extension: '{responseExtensions}'!";
                            networkingCancellationTokenSource.Cancel();
                            webSocketUpgradeAccepted = false;
                        }

                        // Step 6: The server must not select a subprotocol the client did not offer,
                        //         and has to select one, where the client requires it.
                        else
                        {

                            var responseProtocol  = httpResponse.SecWebSocketProtocol?.Trim();
                            var wrongSubprotocol  = responseProtocol.IsNotNullOrEmpty()
                                                        ? SecWebSocketProtocols.Any(p => p.Equals(responseProtocol, StringComparison.Ordinal))
                                                              ? null
                                                              : "The server selected an unsolicited WebSocket subprotocol"
                                                        : RequireSubprotocol
                                                              ? "The server selected no WebSocket subprotocol"
                                                              : null;

                            if (wrongSubprotocol is not null)
                            {

                                ClientCloseMessage = responseProtocol.IsNotNullOrEmpty()
                                                         ? $"{wrongSubprotocol}: '{responseProtocol}'!"
                                                         : $"{wrongSubprotocol}!";

                                // The server has sent its 101 and takes the connection for open: it is
                                // told why it ends. Nobody here is told of a connection, as none was made.
                                if (HTTPStream is not null &&
                                    (tcpClient?.Client is not null || http3Client is not null))
                                {
                                    await NewConnection(HTTPStream).Close(
                                              WebSocketFrame.ClosingStatusCode.ProtocolError,
                                              $"{wrongSubprotocol}!"
                                          );
                                }

                                networkingCancellationTokenSource.Cancel();
                                webSocketUpgradeAccepted = false;

                            }

                        }

                        // The WebSocket connection over what the upgrade was asked for on.
                        WebSocketClientConnection NewConnection(Stream Transport)

                            => http3Client is { } overHTTP3

                                   // Over HTTP/3 there is no TCP socket: the ends are those of QUIC's.
                                   ? new WebSocketClientConnection(
                                         this,
                                         overHTTP3.LocalEndPoint  is { } localEnd  ? IPSocket.FromIPEndPoint(localEnd)  : IPSocket.Zero,
                                         overHTTP3.RemoteEndPoint is { } remoteEnd ? IPSocket.FromIPEndPoint(remoteEnd) : IPSocket.Zero,
                                         Transport,
                                         () => overHTTP3.Connection.IsClosed || overHTTP3.Connection.IsDraining,
                                         httpRequest,
                                         httpResponse,
                                         CustomData:                  null,
                                         SlowNetworkSimulationDelay:  null
                                     )

                                   : new WebSocketClientConnection(
                                         this,
                                         tcpClient!.Client,
                                         tcpClient.GetStream(),
                                         Transport,
                                         httpRequest,
                                         httpResponse,
                                         CustomData:                  null,
                                         SlowNetworkSimulationDelay:  null
                                     );

                        if (!webSocketUpgradeAccepted)
                            waitingForHTTPResponse = httpResponse;

                        // RFC 7838: where else the server says it is reached. Kept for the
                        // next attempt of a client that leaves the version of HTTP to it.
                        else if (http3Client is null && httpResponse.AltSvc is { } alternativeServices)
                            WebSocketAlternativeServices.Learn(RemoteURL, alternativeServices);

                        #endregion


                        #region Receive WebSocket frames...

                        var buffer  = new Byte[16 * 1024];
                        var pos     = 0U;

                        if (webSocketUpgradeAccepted &&
                            (tcpClient?.Client is not null || http3Client is not null) &&
                            HTTPStream        is not null)
                        {

                            // The connection was (re)established successfully:
                            // reset the reconnect backoff to start from InitialDelay again.
                            ReconnectAttempts        = 0;
                            DuplicateRefusalsInARow  = 0;

                            webSocketClientConnection = NewConnection(HTTPStream);

                            webSocketClientConnection.MaxBackpressure         = MaxBackpressure;
                            webSocketClientConnection.BackpressureBehaviour   = BackpressureBehaviour;
                            webSocketClientConnection.MaxTextMessageSizeIn    = MaxTextMessageSizeIn;
                            webSocketClientConnection.MaxBinaryMessageSizeIn  = MaxBinaryMessageSizeIn;
                            webSocketClientConnection.MaxTextMessageSizeOut   = MaxTextMessageSizeOut;

                            // permessage-deflate (RFC 7692): attach the negotiated extension, if the server accepted it.
                            if (EnablePerMessageDeflate)
                                webSocketClientConnection.PerMessageDeflate = WebSocketPerMessageDeflate.ServerAcceptedDeflate(
                                                                                  httpResponse.GetHeaderField("Sec-WebSocket-Extensions")
                                                                              );

                            // The token of this connection, for the next one; a token presented is
                            // used up either way, so a 101 without one leaves none.
                            var continuityToken = httpResponse.GetHeaderField(WebSocketContinuity.TokenHeader)?.Trim();

                            ContinuityToken = WebSocketContinuity.IsWellFormed(continuityToken)
                                                  ? continuityToken
                                                  : null;

                            await LogEvent(
                                      OnContinuityToken,
                                      loggingDelegate => loggingDelegate.Invoke(
                                          Timestamp.Now,
                                          this,
                                          ContinuityToken,
                                          networkingCancellationToken
                                      )
                                  );

                            // Before the first frame is read, and before whoever called Connect
                            // learns that the connection is open: a server may send the moment
                            // its 101 is out, and what it takes to handle that - who the server
                            // is, the way back to it - has to be in place by then.
                            await LogEvent(
                                      OnWebSocketConnectionAccepted,
                                      loggingDelegate => loggingDelegate.Invoke(
                                          Timestamp.Now,
                                          this,
                                          webSocketClientConnection,
                                          httpResponse,
                                          networkingCancellationToken
                                      )
                                  );

                            waitingForHTTPResponse = httpResponse;

                            WebSocketFrame.Opcodes? fragmentOpcode         = null;
                            var                     fragmentPayload        = new MemoryStream();
                            var                     fragmentCompressed     = false;
                            var                     utf8Validator          = new IncrementalUtf8Validator();
                            var                     lastActivityTimestamp  = Timestamp.Now;

                            do
                            {

                                    buffer = [];
                                    pos    = 0;

                                    var needMoreData = true;

                                    do
                                    {

                                        // Only read from the network when the buffer does not
                                        // already contain a complete frame: A blocking read
                                        // while unprocessed frames are pending would deadlock
                                        // with a remote endpoint waiting for our reply!
                                        if (needMoreData)
                                        {

                                            // Instead of busy-polling DataAvailable, asynchronously wait for
                                            // data with a periodic 1s wake-up to re-check the connection state.
                                            var readBuffer   = new Byte[64 * 1024];
                                            var readCount    = 0;
                                            var readTimeout  = false;

                                            using (var readCts = CancellationTokenSource.CreateLinkedTokenSource(networkingCancellationToken))
                                            {

                                                readCts.CancelAfter(TimeSpan.FromSeconds(1));

                                                try
                                                {
                                                    readCount = await webSocketClientConnection.ReadAsync(readBuffer, readCts.Token);
                                                }
                                                catch (OperationCanceledException) when (!networkingCancellationToken.IsCancellationRequested)
                                                {
                                                    readTimeout = true;
                                                }
                                                catch (Exception e)
                                                {
                                                    Logger.LogDebug(e, "Read error on HTTP WebSocket client connection.");
                                                    readCount = 0;
                                                }

                                            }

                                            // A read of zero bytes (real EOF), or a timeout while the remote TCP
                                            // connection is gone, means the connection was closed. A TCP FIN/RST
                                            // is invisible to DataAvailable-polling and must be detected explicitly!
                                            if ((!readTimeout && readCount == 0) ||
                                                (readTimeout && pos == 0 &&
                                                 (webSocketClientConnection.IsClosed || webSocketClientConnection.IsRemoteTCPConnectionClosed)))
                                            {

                                                // A connection that is being closed from this end waits for
                                                // just this, and nothing about it is unexpected.
                                                if (!webSocketClientConnection.CloseInProgress)
                                                {

                                                    // This synthetic close frame (status code 1006) is only
                                                    // used locally for the event and will never be sent!
                                                    await LogEvent(
                                                              OnCloseMessageReceived,
                                                              loggingDelegate => loggingDelegate.Invoke(
                                                                  Timestamp.Now,
                                                                  this,
                                                                  webSocketClientConnection,
                                                                  WebSocketFrame.Close(WebSocketFrame.ClosingStatusCode.AbnormalClosure),
                                                                  EventTracking_Id.New,
                                                                  WebSocketFrame.ClosingStatusCode.AbnormalClosure,
                                                                  "The remote TCP connection was closed unexpectedly!",
                                                                  CancellationToken
                                                              )
                                                          );

                                                    await webSocketClientConnection.Close();

                                                    ClientCloseMessage ??= "The remote TCP connection was closed unexpectedly!";

                                                }
                                                else
                                                {

                                                    // Closed, or being closed: the transport is not
                                                    // taken away from a close that is still under way.
                                                    await webSocketClientConnection.Close();

                                                    ClientCloseMessage ??= "The HTTP WebSocket connection was closed!";

                                                }

                                                // Ended by the other side - a close frame answered, or a
                                                // socket closed underneath - and so a loss to come back
                                                // from, where a reconnect policy says so.
                                                connectionLost = true;

                                                buffer = null;
                                                break;

                                            }

                                            // No data within the wake-up interval: check for a dead
                                            // (zombie/half-open) connection, then keep waiting
                                            // (a partial frame, if any, stays buffered).
                                            if (readTimeout)
                                            {

                                                // Zombie detection: if no frame (data or pong) has been received
                                                // within MaxOutstandingPings ping intervals, the peer is gone even
                                                // though Socket.Poll cannot see the half-open TCP connection.
                                                if (pos == 0 &&
                                                    !DisableWebSocketPings &&
                                                    MaxOutstandingPings > 0 &&
                                                    !webSocketClientConnection.IsClosed &&
                                                    Timestamp.Now - lastActivityTimestamp > TimeSpan.FromTicks(WebSocketPingEvery.Ticks * MaxOutstandingPings))
                                                {

                                                    Logger.LogWarning(
                                                        "HTTP WebSocket client connection timed out (no data or pong for {Silence}); closing dead connection.",
                                                        Timestamp.Now - lastActivityTimestamp
                                                    );

                                                    // This synthetic close frame (status code 1006) is only
                                                    // used locally for the event and will never be sent!
                                                    await LogEvent(
                                                              OnCloseMessageReceived,
                                                              loggingDelegate => loggingDelegate.Invoke(
                                                                  Timestamp.Now,
                                                                  this,
                                                                  webSocketClientConnection,
                                                                  WebSocketFrame.Close(WebSocketFrame.ClosingStatusCode.AbnormalClosure),
                                                                  EventTracking_Id.New,
                                                                  WebSocketFrame.ClosingStatusCode.AbnormalClosure,
                                                                  "The remote endpoint stopped responding (ping timeout)!",
                                                                  CancellationToken
                                                              )
                                                          );

                                                    await webSocketClientConnection.Close();

                                                    ClientCloseMessage ??= "The remote endpoint stopped responding (ping timeout)!";

                                                    connectionLost = true;

                                                    buffer = null;
                                                    break;

                                                }

                                                continue;

                                            }

                                            Array.Resize(ref buffer, (Int32) (pos + readCount));
                                            Array.Copy(readBuffer, 0, buffer, (Int32) pos, readCount);
                                            pos += (UInt32) readCount;

                                            // Any received bytes prove the peer is alive (liveness for zombie detection).
                                            lastActivityTimestamp = Timestamp.Now;

                                            needMoreData = false;

                                        }

                                        var parseResult = WebSocketFrame.Parse(buffer.AsSpan(0, (Int32) pos),
                                                                               out var frame,
                                                                               out var frameLength,
                                                                               out var errorResponse,
                                                                               out var suggestedCloseCode,
                                                                               Logger:    Logger,
                                                                               AllowRsv1: webSocketClientConnection.PerMessageDeflate is not null);

                                        if (parseResult == WebSocketFrame.ParseResult.Success &&
                                            frame is not null)
                                        {

                                            needMoreData = false;

                                            WebSocketFrame.ClosingStatusCode? failConnection = null;

                                            switch (frame.Opcode)
                                            {

                                                #region Text

                                                case WebSocketFrame.Opcodes.Text:

                                                    // RFC 6455 Section 5.4: A new data frame within
                                                    // a fragmented message must fail the connection!
                                                    if (fragmentOpcode is not null)
                                                    {
                                                        failConnection = WebSocketFrame.ClosingStatusCode.ProtocolError;
                                                        break;
                                                    }

                                                    // The accumulated message size must not exceed the configured limit.
                                                    if (webSocketClientConnection.MaxTextMessageSizeIn.HasValue &&
                                                        (UInt64) frame.Payload.Length > webSocketClientConnection.MaxTextMessageSizeIn.Value)
                                                    {
                                                        failConnection = WebSocketFrame.ClosingStatusCode.MessageTooBig;
                                                        break;
                                                    }

                                                    if (frame.IsFinal)
                                                    {

                                                        var textPayload = frame.Payload;

                                                        // permessage-deflate (RFC 7692): decompress a compressed message.
                                                        if (frame.IsCompressed && webSocketClientConnection.PerMessageDeflate is not null)
                                                        {
                                                            if (!webSocketClientConnection.PerMessageDeflate.TryDecompress(textPayload, out textPayload, out _, out var textExceededSizeLimit, webSocketClientConnection.MaxTextMessageSizeIn))
                                                            {
                                                                failConnection = textExceededSizeLimit
                                                                                     ? WebSocketFrame.ClosingStatusCode.MessageTooBig
                                                                                     : WebSocketFrame.ClosingStatusCode.InvalidPayloadData;
                                                                break;
                                                            }
                                                        }

                                                        // RFC 6455 Section 8.1
                                                        if (!Utf8.IsValid(textPayload))
                                                        {
                                                            failConnection = WebSocketFrame.ClosingStatusCode.InvalidPayloadData;
                                                            break;
                                                        }

                                                        await ProcessTextMessage(
                                                                  Timestamp.Now,
                                                                  webSocketClientConnection,
                                                                  frame,
                                                                  EventTracking_Id.New,
                                                                  textPayload.ToUTF8String(),
                                                                  CancellationToken
                                                              );

                                                    }
                                                    else
                                                    {

                                                        fragmentOpcode      = WebSocketFrame.Opcodes.Text;
                                                        fragmentCompressed  = frame.IsCompressed && webSocketClientConnection.PerMessageDeflate is not null;
                                                        fragmentPayload.SetLength(0);
                                                        fragmentPayload.Write(frame.Payload, 0, frame.Payload.Length);

                                                        // A compressed message can only be UTF-8 validated after decompression.
                                                        if (!fragmentCompressed)
                                                        {
                                                            utf8Validator.Reset();
                                                            if (!utf8Validator.Append(frame.Payload, false))
                                                                failConnection = WebSocketFrame.ClosingStatusCode.InvalidPayloadData;
                                                        }

                                                    }

                                                break;

                                                #endregion

                                                #region Binary

                                                case WebSocketFrame.Opcodes.Binary:

                                                    // RFC 6455 Section 5.4: A new data frame within
                                                    // a fragmented message must fail the connection!
                                                    if (fragmentOpcode is not null)
                                                    {
                                                        failConnection = WebSocketFrame.ClosingStatusCode.ProtocolError;
                                                        break;
                                                    }

                                                    // The accumulated message size must not exceed the configured limit.
                                                    if (webSocketClientConnection.MaxBinaryMessageSizeIn.HasValue &&
                                                        (UInt64) frame.Payload.Length > webSocketClientConnection.MaxBinaryMessageSizeIn.Value)
                                                    {
                                                        failConnection = WebSocketFrame.ClosingStatusCode.MessageTooBig;
                                                        break;
                                                    }

                                                    if (frame.IsFinal)
                                                    {

                                                        var binaryPayload = frame.Payload;

                                                        // permessage-deflate (RFC 7692): decompress a compressed message.
                                                        if (frame.IsCompressed && webSocketClientConnection.PerMessageDeflate is not null)
                                                        {
                                                            if (!webSocketClientConnection.PerMessageDeflate.TryDecompress(binaryPayload, out binaryPayload, out _, out var binaryExceededSizeLimit, webSocketClientConnection.MaxBinaryMessageSizeIn))
                                                            {
                                                                failConnection = binaryExceededSizeLimit
                                                                                     ? WebSocketFrame.ClosingStatusCode.MessageTooBig
                                                                                     : WebSocketFrame.ClosingStatusCode.InvalidPayloadData;
                                                                break;
                                                            }
                                                        }

                                                        await ProcessBinaryMessage(
                                                                  Timestamp.Now,
                                                                  webSocketClientConnection,
                                                                  frame,
                                                                  EventTracking_Id.New,
                                                                  binaryPayload,
                                                                  CancellationToken
                                                              );

                                                    }
                                                    else
                                                    {
                                                        fragmentOpcode      = WebSocketFrame.Opcodes.Binary;
                                                        fragmentCompressed  = frame.IsCompressed && webSocketClientConnection.PerMessageDeflate is not null;
                                                        fragmentPayload.SetLength(0);
                                                        fragmentPayload.Write(frame.Payload, 0, frame.Payload.Length);
                                                    }

                                                break;

                                                #endregion

                                                #region Continuation

                                                case WebSocketFrame.Opcodes.Continuation:

                                                    if (fragmentOpcode is null)
                                                    {
                                                        Logger.LogWarning("Received Continuation frame without preceding Text/Binary frame.");
                                                        failConnection = WebSocketFrame.ClosingStatusCode.ProtocolError;
                                                        break;
                                                    }

                                                    // The accumulated message size must not exceed the configured
                                                    // limit. This is checked BEFORE buffering, to bound the memory
                                                    // used by a maliciously fragmented message (RFC 6455 Section 7.4.1, 1009)!
                                                    var maxFragmentedSize = fragmentOpcode == WebSocketFrame.Opcodes.Text
                                                                                ? webSocketClientConnection.MaxTextMessageSizeIn
                                                                                : webSocketClientConnection.MaxBinaryMessageSizeIn;

                                                    if (maxFragmentedSize.HasValue &&
                                                        (UInt64) fragmentPayload.Length + (UInt64) frame.Payload.Length > maxFragmentedSize.Value)
                                                    {
                                                        failConnection = WebSocketFrame.ClosingStatusCode.MessageTooBig;
                                                        break;
                                                    }

                                                    fragmentPayload.Write(frame.Payload, 0, frame.Payload.Length);

                                                    // RFC 6455 Section 8.1: Fail fast on invalid UTF-8! (Only for
                                                    // uncompressed messages; a compressed message can only be
                                                    // validated after decompression at the final frame.)
                                                    if (fragmentOpcode == WebSocketFrame.Opcodes.Text &&
                                                        !fragmentCompressed &&
                                                        !utf8Validator.Append(frame.Payload, frame.IsFinal))
                                                    {
                                                        failConnection = WebSocketFrame.ClosingStatusCode.InvalidPayloadData;
                                                        break;
                                                    }

                                                    if (frame.IsFinal)
                                                    {

                                                        var completePayload = fragmentPayload.ToArray();

                                                        // permessage-deflate (RFC 7692): decompress the reassembled message.
                                                        if (fragmentCompressed && webSocketClientConnection.PerMessageDeflate is not null)
                                                        {
                                                            if (!webSocketClientConnection.PerMessageDeflate.TryDecompress(completePayload, out completePayload, out _, out var fragmentExceededSizeLimit, maxFragmentedSize))
                                                            {
                                                                failConnection = fragmentExceededSizeLimit
                                                                                     ? WebSocketFrame.ClosingStatusCode.MessageTooBig
                                                                                     : WebSocketFrame.ClosingStatusCode.InvalidPayloadData;
                                                                break;
                                                            }
                                                        }

                                                        // RFC 6455 Section 8.1: Validate the decompressed text message.
                                                        if (fragmentOpcode == WebSocketFrame.Opcodes.Text &&
                                                            fragmentCompressed &&
                                                            !Utf8.IsValid(completePayload))
                                                        {
                                                            failConnection = WebSocketFrame.ClosingStatusCode.InvalidPayloadData;
                                                            break;
                                                        }

                                                        if (fragmentOpcode == WebSocketFrame.Opcodes.Text)
                                                        {

                                                            await ProcessTextMessage(
                                                                      Timestamp.Now,
                                                                      webSocketClientConnection,
                                                                      frame,
                                                                      EventTracking_Id.New,
                                                                      completePayload.ToUTF8String(),
                                                                      CancellationToken
                                                                  );

                                                        }
                                                        else if (fragmentOpcode == WebSocketFrame.Opcodes.Binary)
                                                        {

                                                            await ProcessBinaryMessage(
                                                                      Timestamp.Now,
                                                                      webSocketClientConnection,
                                                                      frame,
                                                                      EventTracking_Id.New,
                                                                      completePayload,
                                                                      CancellationToken
                                                                  );

                                                        }

                                                        fragmentOpcode      = null;
                                                        fragmentCompressed  = false;
                                                        fragmentPayload.SetLength(0);

                                                    }

                                                break;

                                                #endregion

                                                #region Ping

                                                case WebSocketFrame.Opcodes.Ping:

                                                    Logger.LogTrace(
                                                        "HTTP WebSocket client {Client} received Ping frame: {Payload}",
                                                        Description?.FirstText() ?? RemoteURL.ToString(),
                                                        frame.Payload.ToUTF8String()
                                                    );

                                                    #region OnPingMessageReceived

                                                    await LogEvent(
                                                                OnPingMessageReceived,
                                                                loggingDelegate => loggingDelegate.Invoke(
                                                                    Timestamp.Now,
                                                                    this,
                                                                    webSocketClientConnection,
                                                                    frame,
                                                                    EventTracking_Id.New,
                                                                    frame.Payload,
                                                                    CancellationToken
                                                                )
                                                            );

                                                    #endregion

                                                    #region Send Pong

                                                    var sentStatus = await SendWebSocketFrame(
                                                                                WebSocketFrame.Pong(
                                                                                    frame.Payload,
                                                                                    WebSocketFrame.Fin.Final,
                                                                                    WebSocketFrame.MaskStatus.On,
                                                                                    RandomExtensions.SecureRandomBytes(4)
                                                                                ),
                                                                                EventTracking_Id.New,
                                                                                CancellationToken
                                                                            );

                                                    if (sentStatus == SentStatus.Success)
                                                    { }
                                                    else if (sentStatus == SentStatus.FatalError)
                                                    {
                                                        await webSocketClientConnection.Close(
                                                                    WebSocketFrame.ClosingStatusCode.ProtocolError
                                                                );
                                                    }
                                                    else
                                                        Logger.LogWarning(
                                                            "HTTP WebSocket client {Client} sending Pong frame failed with {SentStatus}.",
                                                            Description?.FirstText() ?? RemoteURL.ToString(),
                                                            sentStatus
                                                        );

                                                    #endregion

                                                    break;

                                                #endregion

                                                #region Pong

                                                case WebSocketFrame.Opcodes.Pong:

                                                    Logger.LogTrace(
                                                        "HTTP WebSocket client {Client} received Pong frame: {Payload}",
                                                        Description?.FirstText() ?? RemoteURL.ToString(),
                                                        frame.Payload.ToUTF8String()
                                                    );

                                                    #region OnPongMessageReceived

                                                    await LogEvent(
                                                                OnPongMessageReceived,
                                                                loggingDelegate => loggingDelegate.Invoke(
                                                                    Timestamp.Now,
                                                                    this,
                                                                    webSocketClientConnection,
                                                                    frame,
                                                                    EventTracking_Id.New,
                                                                    frame.Payload,
                                                                    CancellationToken
                                                                )
                                                            );

                                                    #endregion

                                                break;

                                                #endregion

                                                #region Close

                                                case WebSocketFrame.Opcodes.Close:

                                                    await LogEvent(
                                                                OnCloseMessageReceived,
                                                                loggingDelegate => loggingDelegate.Invoke(
                                                                    Timestamp.Now,
                                                                    this,
                                                                    webSocketClientConnection,
                                                                    frame,
                                                                    EventTracking_Id.New,
                                                                    frame.GetClosingStatusCode(),
                                                                    frame.GetClosingReason(),
                                                                    CancellationToken
                                                                )
                                                            );

                                                    // The close handshake demands that we send a close frame back,
                                                    // echoing the received close status code (RFC 6455 Section 5.5.1)!
                                                    var receivedCloseCode = frame.GetClosingStatusCode();

                                                    // Another connection of this client's identity took its place:
                                                    // a newer one (4000), or one that came while this one did not
                                                    // answer the server's probe (4001).
                                                    if (receivedCloseCode == WebSocketFrame.ClosingStatusCode.Superseded)
                                                        duplicateSignal = WebSocketDuplicateSignal.Superseded;

                                                    else if (receivedCloseCode == WebSocketFrame.ClosingStatusCode.Unresponsive)
                                                        duplicateSignal = WebSocketDuplicateSignal.Unresponsive;

                                                    // Where it was this end that closed, this is the answer
                                                    // its close is waiting for: nothing is sent back.
                                                    webSocketClientConnection.ServerHasClosed();

                                                    await webSocketClientConnection.Close(
                                                              receivedCloseCode == WebSocketFrame.ClosingStatusCode.NoStatusReceived
                                                                  ? WebSocketFrame.ClosingStatusCode.NormalClosure
                                                                  : receivedCloseCode
                                                          );

                                                    break;

                                                #endregion

                                                #region ...unknown/unexpected

                                                default:

                                                    Logger.LogWarning("Received unknown WebSocket frame opcode {Opcode}.", frame.Opcode);

                                                    if (CloseConnectionOnUnexpectedFrames)
                                                        await webSocketClientConnection.Close(WebSocketFrame.ClosingStatusCode.ProtocolError);

                                                break;

                                                #endregion

                                            }

                                            if (failConnection.HasValue)
                                            {

                                                Logger.LogWarning(
                                                    "Failing WebSocket connection with close code {CloseCode}.",
                                                    failConnection.Value
                                                );

                                                ClientCloseMessage ??= $"WebSocket protocol violation, failing connection with {failConnection.Value}!";

                                                await webSocketClientConnection.Close(failConnection.Value);

                                                buffer = null;

                                            }
                                            else if ((UInt64) buffer.Length > frameLength)
                                            {
                                                var newBuffer = new Byte[(UInt64) buffer.Length - frameLength];
                                                Array.Copy(buffer, (UInt32) frameLength, newBuffer, 0, newBuffer.Length);
                                                buffer = newBuffer;
                                                pos    = (UInt32) buffer.Length;
                                            }
                                            else
                                                buffer = null;

                                        }
                                        else if (parseResult == WebSocketFrame.ParseResult.ProtocolViolation)
                                        {

                                            Logger.LogWarning(
                                                "WebSocket protocol violation: {ErrorResponse}",
                                                errorResponse
                                            );

                                            ClientCloseMessage ??= $"WebSocket protocol violation: {errorResponse}";

                                            await webSocketClientConnection.Close(suggestedCloseCode);

                                            buffer = null;

                                        }
                                        else
                                            needMoreData = true;

                                    } while (buffer is not null &&
                                             !networkingCancellationToken.IsCancellationRequested &&
                                             ClientCloseMessage is null);

                            }
                            while (!networkingCancellationToken.IsCancellationRequested && ClientCloseMessage is null);

                        }
                        else
                            waitingForHTTPResponse ??= httpResponse;

                        #endregion


                        #region Close connection if requested!

                        if (httpResponse.Connection is null                 ||
                            httpResponse.Connection == ConnectionType.Close ||
                            ClientCloseMessage is not null)
                        {

                            await CloseTransport().ConfigureAwait(false);
                            HTTPStream = null;

                        }

                        #endregion

                    }

                    #region Catch...

                    catch (HTTPTimeoutException hte)
                    {

                        #region Create a HTTP response for the exception...

                        var failure             = FailureResponse(httpRequest, HTTPStatusCode.RequestTimeout);

                        failure.ContentType     = HTTPContentType.Application.JSON_UTF8;
                        failure.Content         = JSONObject.Create(
                                                      new JProperty("timeout",     (Int32) hte.Timeout.TotalMilliseconds),
                                                      new JProperty("message",     hte.Message),
                                                      new JProperty("stackTrace",  hte.StackTrace)
                                                  ).ToUTF8Bytes();

                        httpResponse            = failure;

                        #endregion

                        lastFailureResponse = httpResponse;

                        await CloseTransport().ConfigureAwait(false);
                        HTTPStream = null;

                    }
                    catch (HTTPProxyException proxyFailure)
                    {

                        #region Create a HTTP response for the proxy's refusal...

                        // What the proxy answered - 407 where it was not told
                        // who is connecting, or not believed -, and 502 where it
                        // was not reached as configured or answered nothing.
                        var failure             = FailureResponse(httpRequest, proxyFailure.HTTPStatusCode ?? HTTPStatusCode.BadGateway);

                        failure.ContentType     = HTTPContentType.Application.JSON_UTF8;
                        failure.Content         = JSONObject.Create(
                                                      new JProperty("message",            proxyFailure.Message),
                                                      new JProperty("proxy",              Proxy?.ToString()),
                                                      new JProperty("proxyAuthenticate",  new JArray(proxyFailure.ProxyAuthenticate))
                                                  ).ToUTF8Bytes();

                        httpResponse            = failure;

                        #endregion

                        lastFailureResponse = httpResponse;

                        await CloseTransport().ConfigureAwait(false);
                        HTTPStream = null;

                    }
                    catch (Exception e)
                    {

                        #region Create a HTTP response for the exception...

                        while (e.InnerException is not null)
                            e = e.InnerException;

                        var failure             = FailureResponse(httpRequest, HTTPStatusCode.BadRequest);

                        failure.ContentType     = HTTPContentType.Application.JSON_UTF8;
                        failure.Content         = JSONObject.Create(
                                                      new JProperty("message",     e.Message),
                                                      new JProperty("stackTrace",  e.StackTrace)
                                                  ).ToUTF8Bytes();

                        httpResponse            = failure;

                        #endregion

                        lastFailureResponse = httpResponse;

                        await CloseTransport().ConfigureAwait(false);
                        HTTPStream = null;

                    }

                    #endregion

                    #region Call the optional HTTP response log delegate

                    await ResponseLogDelegate.InvokeAllAsync(
                              handler => handler(
                                             Timestamp.Now,
                                             this,
                                             httpRequest,
                                             httpResponse
                                         ),
                              Logger
                          );

                    #endregion

                    #region Auto-reconnect: back off before the next connection attempt

                    // The connection has ended. Reconnect only on an *unexpected* loss
                    // (i.e. not on a clean, application-initiated close, which cancels
                    // the networking token, and not on a fatal protocol violation, which
                    // leaves a ClientCloseMessage and no loss), and only if a reconnect
                    // policy has been configured.
                    //
                    // A connection the other side ended - with a close frame, by closing
                    // its socket, or by no longer answering pings - is such a loss: it
                    // leaves a ClientCloseMessage too, and used to end the loop here, so
                    // that a client whose server restarted never came back.
                    //
                    // What the server said of another connection of this client's
                    // identity is told once, with when the next attempt comes - or
                    // that none does.
                    async Task TellOfDuplicate(TimeSpan? NextAttemptIn)
                    {

                        if (duplicateSignal is not WebSocketDuplicateSignal signal)
                            return;

                        Logger.LogWarning(
                            "HTTP WebSocket connection to '{RemoteURL}': {Signal} because of another connection of this identity ({RefusalsInARow} refusal(s) in a row); next attempt {NextAttempt}.",
                            RemoteURL,
                            signal,
                            DuplicateRefusalsInARow,
                            NextAttemptIn is TimeSpan nextAttemptIn
                                ? $"in {nextAttemptIn.TotalSeconds:F1}s"
                                : "none"
                        );

                        await LogEvent(
                                  OnDuplicateSignal,
                                  loggingDelegate => loggingDelegate.Invoke(
                                      Timestamp.Now,
                                      this,
                                      signal,
                                      DuplicateRefusalsInARow,
                                      NextAttemptIn,
                                      networkingCancellationToken
                                  )
                              );

                    }

                    if (!networkingCancellationToken.IsCancellationRequested &&
                        (ClientCloseMessage is null || connectionLost))
                    {

                        var reconnectPolicy = ReconnectPolicy;

                        // No policy => do not reconnect, leave the loop.
                        if (reconnectPolicy is null)
                        {
                            await TellOfDuplicate(null);
                            break;
                        }

                        ReconnectAttempts++;

                        if (reconnectPolicy.MaxAttempts.HasValue &&
                            ReconnectAttempts > reconnectPolicy.MaxAttempts.Value)
                        {
                            Logger.LogWarning(
                                "Giving up reconnecting to '{RemoteURL}' after {Attempts} failed attempt(s).",
                                RemoteURL,
                                reconnectPolicy.MaxAttempts.Value
                            );
                            await TellOfDuplicate(null);
                            break;
                        }

                        // Why the last connection ended has been said, in the log and
                        // in OnCloseMessageReceived; it is no reason to stay away, and
                        // left standing it would end the loop below.
                        ClientCloseMessage  = null;
                        connectionLost      = false;

                        // Superseded by a newer connection of its identity, a client
                        // that came back at once would take that one's place in turn -
                        // under a server that lets the newest win, for as long as both
                        // run, with a backoff reset by every connection it gets. It
                        // stays away for SupersededBackOff instead.
                        var reconnectDelay = duplicateSignal == WebSocketDuplicateSignal.Superseded
                                                 ? reconnectPolicy.DelayAfterSuperseded(ReconnectAttempts)
                                                 : reconnectPolicy.DelayForAttempt     (ReconnectAttempts, retryAfter);

                        await TellOfDuplicate(reconnectDelay);

                        if (retryAfter.HasValue)
                            Logger.LogInformation(
                                "HTTP WebSocket connection to '{RemoteURL}' lost; reconnect attempt {Attempt} in {Delay:F1}s, the server having asked for {RetryAfter:F1}s.",
                                RemoteURL,
                                ReconnectAttempts,
                                reconnectDelay.TotalSeconds,
                                retryAfter.Value.TotalSeconds
                            );

                        else
                            Logger.LogInformation(
                                "HTTP WebSocket connection to '{RemoteURL}' lost; reconnect attempt {Attempt} in {Delay:F1}s.",
                                RemoteURL,
                                ReconnectAttempts,
                                reconnectDelay.TotalSeconds
                            );

                        await LogEvent(
                                  OnReconnecting,
                                  loggingDelegate => loggingDelegate.Invoke(
                                      Timestamp.Now,
                                      this,
                                      ReconnectAttempts,
                                      reconnectDelay,
                                      networkingCancellationToken
                                  )
                              );

                        try
                        {
                            await Task.Delay(reconnectDelay, networkingCancellationToken).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException)
                        {
                            break;
                        }

                    }

                    else
                        await TellOfDuplicate(null);

                    #endregion

                }
                while (!networkingCancellationToken.IsCancellationRequested && ClientCloseMessage is null);

            }, CancellationToken);

            var connectionAttempts  = networkingTask;
            var ts                  = Timestamp.Now;

            // Wait for the response to the upgrade request, but not beyond the end of the
            // networking task: when the connection attempt failed and no reconnect policy
            // keeps trying, nothing will arrive any more, and the caller gets the failure of
            // that attempt instead of waiting for the whole request timeout.
            //
            // Nor beyond the first attempt that failed where a reconnect policy does keep
            // trying: the caller is told how the first attempt went, and the client goes on
            // by itself - OnWebSocketConnectionAccepted says when it gets through. Waiting
            // for that instead held the caller for up to the request timeout, ten minutes
            // by default, for a server that was simply not there yet.
            while (waitingForHTTPResponse is null &&
                   !(ReconnectPolicy is not null && lastFailureResponse is not null) &&
                   !connectionAttempts.IsCompleted &&
                   ts + RequestTimeout > Timestamp.Now) {
                await Task.Delay(10, CancellationToken);
            }

            waitingForHTTPResponse ??= lastFailureResponse;

            waitingForHTTPResponse ??= new HTTPResponse.Builder(

                                           Timestamp.Now,
                                           EventTracking_Id.New,
                                           TimeSpan.Zero,

                                           new HTTPSource(),
                                           webSocketClientConnection?.LocalSocket  ?? IPSocket.Zero,
                                           webSocketClientConnection?.RemoteSocket ?? IPSocket.Zero,
                                           ConnectionType.Close,

                                           HTTPStatusCode.BadRequest,
                                           $"Timeout of {RequestTimeout.Value.TotalSeconds} seconds reached!!!"

                                       ).AsImmutable;

            return new Tuple<WebSocketClientConnection?, HTTPResponse>(
                       webSocketClientConnection,
                       waitingForHTTPResponse
                   );

        }

        #endregion

        #region Disconnect()

        public void Disconnect()
        {
            networkingCancellationTokenSource.Cancel();
        }

        #endregion

        #region (private static) FailureResponse(Request, StatusCode)

        /// <summary>
        /// The answer to an attempt that failed - for the request it made, or,
        /// where it failed before it had made one, for none.
        /// </summary>
        /// <remarks>
        /// An attempt that finds nothing listening, or no address for the name,
        /// fails before there is a request. The answer to it used to be built
        /// from that request regardless, and the NullReferenceException that
        /// made escaped the very catch it was built in: the networking loop
        /// ended there, and a reconnect policy was never asked. So a client
        /// whose server was still down at its first attempt to come back - any
        /// restart that took longer than the first backoff - stayed away.
        /// </remarks>
        /// <param name="Request">The request the attempt made, if it got that far.</param>
        /// <param name="StatusCode">What the attempt came to.</param>
        private static HTTPResponse.Builder FailureResponse(HTTPRequest?    Request,
                                                            HTTPStatusCode  StatusCode)

            => Request is not null

                   ? new HTTPResponse.Builder(Request) {
                         HTTPStatusCode = StatusCode
                     }

                   : new HTTPResponse.Builder(
                         Timestamp.Now,
                         EventTracking_Id.New,
                         TimeSpan.Zero,
                         new HTTPSource(),
                         IPSocket.Zero,
                         IPSocket.Zero,
                         ConnectionType.Close,
                         StatusCode
                     );

        #endregion

        #region (private static) IsTemporaryRefusal(StatusCode)

        /// <summary>
        /// Whether an answer to the upgrade request says "not yet" rather than
        /// "no": a request that timed out, too many requests, or a server error
        /// - which is what a reverse proxy answers while the service behind it
        /// restarts.
        /// </summary>
        /// <param name="StatusCode">The status the upgrade request was answered with.</param>
        private static Boolean IsTemporaryRefusal(HTTPStatusCode StatusCode)
            => StatusCode.Code is 408 or 429 or (>= 500 and <= 599);

        #endregion


        #region (Timer) DoWebSocketPing(State)

        private UInt64 pingCounter;

        private void DoWebSocketPingSync(Object? State)
        {
            if (!DisableWebSocketPings)
                _ = DoWebSocketPing(State);
        }

        private async Task DoWebSocketPing(Object? State)
        {

            var lockAcquired = false;

            try
            {

                lockAcquired = await MaintenanceSemaphore.WaitAsync(SemaphoreSlimTimeout).
                                                          ConfigureAwait(false);

                if (lockAcquired)
                {

                    if (HTTPStream is not null)
                    {

                        pingCounter++;

                        await SendWebSocketFrame(
                                  WebSocketFrame.Ping(
                                      $"{pingCounter}:{Description?.FirstText() ?? RemoteURL.ToString()}:{UUIDv7.Generate()}".ToUTF8Bytes(),
                                      WebSocketFrame.Fin.Final,
                                      WebSocketFrame.MaskStatus.On,
                                      RandomExtensions.SecureRandomBytes(4)
                                  ),
                                  EventTracking_Id.New,
                                  CancellationToken.None
                              ).ConfigureAwait(false);

                    }

                }
                else
                    Logger.LogWarning("Could not acquire the HTTP WebSocket ping task lock.");

            }
            catch (ObjectDisposedException)
            {
                WebSocketPingTimer.Dispose();
            }
            catch (Exception e)
            {

                while (e.InnerException is not null)
                    e = e.InnerException;

                Logger.LogError(e, "Exception within the HTTP WebSocket ping task.");

            }
            finally
            {
                if (lockAcquired)
                {
                    try
                    {
                        MaintenanceSemaphore.Release();
                    }
                    catch (ObjectDisposedException)
                    {
                    }
                }
            }

        }

        #endregion

        #region (Timer) DoMaintenance(State)

        private void DoMaintenanceSync(Object? State)
        {
            if (!DisableMaintenanceTasks)
                _ = DoMaintenanceAsync(State);
        }

        private async Task DoMaintenanceAsync(Object? State)
        {

            var lockAcquired = false;

            try
            {

                lockAcquired = await MaintenanceSemaphore.WaitAsync(SemaphoreSlimTimeout).
                                                          ConfigureAwait(false);

                if (lockAcquired)
                {

                    await DoMaintenanceAsyncStep2(State).ConfigureAwait(false);

                }
                else
                    Logger.LogWarning(
                        "HTTP WebSocket client {Client} could not acquire the maintenance tasks lock.",
                        Description.IsNotNullOrEmpty() ? Description.FirstText() : RemoteURL
                    );

            }
            catch (ObjectDisposedException)
            {
                MaintenanceTimer.Dispose();
                HTTPStream = null;
            }
            catch (Exception e)
            {

                while (e.InnerException is not null)
                    e = e.InnerException;

                Logger.LogError(e, "Exception within the HTTP WebSocket maintenance task.");

            }
            finally
            {
                if (lockAcquired)
                {
                    try
                    {
                        MaintenanceSemaphore.Release();
                    }
                    catch (ObjectDisposedException)
                    {
                    }
                }
            }

        }

        protected internal virtual Task DoMaintenanceAsyncStep2(Object? State)
        {

            return Task.CompletedTask;

        }

        #endregion


        #region SendWebSocketFrame (WebSocketFrame, ...)

        public async Task<SentStatus> SendWebSocketFrame(WebSocketFrame     WebSocketFrame,
                                                         EventTracking_Id?  EventTrackingId     = null,
                                                         CancellationToken  CancellationToken   = default)
        {

            if (webSocketClientConnection is null)
                return SentStatus.FatalError;

            var eventTrackingId  = EventTrackingId ?? EventTracking_Id.New;

            var sentStatus       = await webSocketClientConnection.SendWebSocketFrame(
                                             WebSocketFrame,
                                             CancellationToken
                                         );

            #region OnTextMessageSent

            if (WebSocketFrame.Opcode == WebSocketFrame.Opcodes.Text)
            {

                await LogEvent(
                          OnTextMessageSent,
                          loggingDelegate => loggingDelegate.Invoke(
                              Timestamp.Now,
                              this,
                              webSocketClientConnection,
                              WebSocketFrame,
                              eventTrackingId,
                              WebSocketFrame.Payload.ToUTF8String(),
                              sentStatus,
                              CancellationToken
                          )
                      );

            }

            #endregion

            #region OnBinaryMessageSent

            else if (WebSocketFrame.Opcode == WebSocketFrame.Opcodes.Binary)
            {

                await LogEvent(
                          OnBinaryMessageSent,
                          loggingDelegate => loggingDelegate.Invoke(
                              Timestamp.Now,
                              this,
                              webSocketClientConnection,
                              WebSocketFrame,
                              eventTrackingId,
                              WebSocketFrame.Payload,
                              sentStatus,
                              CancellationToken
                          )
                      );

            }

            #endregion

            #region OnPingMessageSent

            else if (WebSocketFrame.Opcode == WebSocketFrame.Opcodes.Ping)
            {

                Logger.LogTrace(
                    "HTTP WebSocket client {Client} sent Ping frame: {Payload} => {SentStatus}",
                    Description?.FirstText() ?? RemoteURL.ToString(),
                    WebSocketFrame.Payload.ToUTF8String(),
                    sentStatus
                );

                await LogEvent(
                          OnPingMessageSent,
                          loggingDelegate => loggingDelegate.Invoke(
                              Timestamp.Now,
                              this,
                              webSocketClientConnection,
                              WebSocketFrame,
                              eventTrackingId,
                              WebSocketFrame.Payload,
                              sentStatus,
                              CancellationToken
                          )
                      );

            }

            #endregion

            #region OnPongMessageSent

            else if (WebSocketFrame.Opcode == WebSocketFrame.Opcodes.Pong)
            {

                Logger.LogTrace(
                    "HTTP WebSocket client {Client} sent Pong frame: {Payload} => {SentStatus}",
                    Description?.FirstText() ?? RemoteURL.ToString(),
                    WebSocketFrame.Payload.ToUTF8String(),
                    sentStatus
                );

                await LogEvent(
                          OnPongMessageSent,
                          loggingDelegate => loggingDelegate.Invoke(
                              Timestamp.Now,
                              this,
                              webSocketClientConnection,
                              WebSocketFrame,
                              eventTrackingId,
                              WebSocketFrame.Payload,
                              sentStatus,
                              CancellationToken
                          )
                      );

            }

            #endregion

            #region OnCloseMessageSent

            else if (WebSocketFrame.Opcode == WebSocketFrame.Opcodes.Close)
            {

                Logger.LogDebug(
                    "HTTP WebSocket client {Client} sent Close frame: {StatusCode}, {Reason} => {SentStatus}",
                    Description?.FirstText() ?? RemoteURL.ToString(),
                    WebSocketFrame.GetClosingStatusCode(),
                    WebSocketFrame.GetClosingReason() ?? "",
                    sentStatus
                );

                await LogEvent(
                          OnCloseMessageSent,
                          loggingDelegate => loggingDelegate.Invoke(
                              Timestamp.Now,
                              this,
                              webSocketClientConnection,
                              WebSocketFrame,
                              eventTrackingId,
                              WebSocketFrame.GetClosingStatusCode(),
                              WebSocketFrame.GetClosingReason(),
                              sentStatus,
                              CancellationToken
                          )
                      );

            }

            #endregion


            return sentStatus;

        }

        #endregion

        #region SendTextMessage    (Text,           ...)

        /// <summary>
        /// Send a web socket text frame
        /// </summary>
        /// <param name="Text">The text to send.</param>
        public Task<SentStatus> SendTextMessage(String             Text,
                                                EventTracking_Id?  EventTrackingId     = null,
                                                CancellationToken  CancellationToken   = default)

            => SendWebSocketFrame(
                   webSocketClientConnection?.PerMessageDeflate is not null
                       ? WebSocketFrame.TextRaw(
                             webSocketClientConnection.PerMessageDeflate.Compress(Text.ToUTF8Bytes()),
                             WebSocketFrame.Fin.Final,
                             WebSocketFrame.MaskStatus.On,
                             RandomExtensions.SecureRandomBytes(4),
                             Rsv1: WebSocketFrame.Rsv.On
                         )
                       : WebSocketFrame.Text(
                             Text,
                             WebSocketFrame.Fin.Final,
                             WebSocketFrame.MaskStatus.On,
                             RandomExtensions.SecureRandomBytes(4)
                         ),
                   EventTrackingId,
                   CancellationToken
               );

        #endregion

        #region SendBinaryMessage  (Bytes,          ...)

        /// <summary>
        /// Send a web socket binary frame
        /// </summary>
        /// <param name="Bytes">The array of bytes to send.</param>
        public Task<SentStatus> SendBinaryMessage(Byte[]             Bytes,
                                                  EventTracking_Id?  EventTrackingId     = null,
                                                  CancellationToken  CancellationToken   = default)

            => SendWebSocketFrame(
                   WebSocketFrame.Binary(
                       webSocketClientConnection?.PerMessageDeflate is not null
                           ? webSocketClientConnection.PerMessageDeflate.Compress(Bytes)
                           : Bytes,
                       WebSocketFrame.Fin.Final,
                       WebSocketFrame.MaskStatus.On,
                       RandomExtensions.SecureRandomBytes(4),
                       Rsv1: webSocketClientConnection?.PerMessageDeflate is not null
                                 ? WebSocketFrame.Rsv.On
                                 : WebSocketFrame.Rsv.Off
                   ),
                   EventTrackingId,
                   CancellationToken
               );

        #endregion


        #region Close(StatusCode = Normal, Reason = null)

        /// <summary>
        /// Close the connection.
        /// </summary>
        /// <param name="StatusCode">An optional status code for closing.</param>
        /// <param name="Reason">An optional reason for closing.</param>
        public async Task Close(WebSocketFrame.ClosingStatusCode  StatusCode          = WebSocketFrame.ClosingStatusCode.NormalClosure,
                                String?                           Reason              = null,
                                EventTracking_Id?                 EventTrackingId     = null,
                                CancellationToken                 CancellationToken   = default)
        {

            // The connection's close is begun before the networking is cancelled:
            // the loop that reads it calls that the end of the connection and would
            // close it without a word - before the close frame is out, or right
            // behind it, when what was sent before may be lost with it. Begun
            // first, it is the one close there is: it sends the close frame,
            // waits for the server to close, and the loop waits for it.
            Task? closing     = null;
            var   connection  = webSocketClientConnection;

            try
            {
                if (HTTPStream is not null &&
                    connection is not null &&
                   !connection.CloseInProgress)
                {

                    var eventTrackingId = EventTrackingId ?? EventTracking_Id.New;

                    closing = connection.Close(
                                  StatusCode,
                                  Reason,
                                  (closeFrame, cancellationToken) => SendWebSocketFrame(
                                                                         closeFrame,
                                                                         eventTrackingId,
                                                                         cancellationToken
                                                                     ),
                                  CancellationToken
                              );

                }
            }
            catch
            { }

            try
            {
                networkingCancellationTokenSource.Cancel();
            }
            catch
            { }

            try
            {
                WebSocketPingTimer.Dispose();
                MaintenanceTimer.  Dispose();
            }
            catch
            { }

            try
            {

                if (closing is not null)
                    await closing.ConfigureAwait(false);

                else if (HTTPStream is not null)
                {

                    await SendWebSocketFrame(
                              WebSocketFrame.Close(
                                  StatusCode,
                                  Reason,
                                  WebSocketFrame.Fin.Final,
                                  WebSocketFrame.MaskStatus.On,
                                  RandomExtensions.SecureRandomBytes(4)
                              ),
                              EventTrackingId ?? EventTracking_Id.New,
                              CancellationToken
                          );

                }

            }
            catch
            { }

            try
            {
                HTTPStream = null;
                await CloseTransport().ConfigureAwait(false);
            }
            catch
            { }

        }

        #endregion


        #region (virtual)   ProcessTextMessage   (Timestamp, Connection, TextFrame,   EventTrackingId, TextMessage,   CancellationToken)

        /// <summary>
        /// Process a text message received - the whole of it, put together where it came in
        /// fragments: tell of it (OnTextMessageReceived). A client that reads its text messages
        /// overrides this, and calls it first: who listens hears of the text before of what
        /// the client reads in it - as of a text message a WebSocket server receives.
        /// </summary>
        /// <param name="Timestamp">When the message was received.</param>
        /// <param name="Connection">The connection it was received over.</param>
        /// <param name="TextFrame">The (last) frame of the message.</param>
        /// <param name="EventTrackingId">An event tracking identification.</param>
        /// <param name="TextMessage">The text message.</param>
        /// <param name="CancellationToken">A cancellation token.</param>
        public virtual Task ProcessTextMessage(DateTimeOffset             Timestamp,
                                               WebSocketClientConnection  Connection,
                                               WebSocketFrame             TextFrame,
                                               EventTracking_Id           EventTrackingId,
                                               String                     TextMessage,
                                               CancellationToken          CancellationToken)

            => LogEvent(
                   OnTextMessageReceived,
                   loggingDelegate => loggingDelegate.Invoke(
                       Timestamp,
                       this,
                       Connection,
                       TextFrame,
                       EventTrackingId,
                       TextMessage,
                       CancellationToken
                   )
               );

        #endregion

        #region (virtual)   ProcessBinaryMessage (Timestamp, Connection, BinaryFrame, EventTrackingId, BinaryMessage, CancellationToken)

        /// <summary>
        /// Process a binary message received - the whole of it, put together where it came in
        /// fragments: tell of it (OnBinaryMessageReceived). A client that reads its binary
        /// messages overrides this, and calls it first: who listens hears of the bytes before
        /// of what the client reads in them - as of a binary message a WebSocket server receives.
        /// </summary>
        /// <param name="Timestamp">When the message was received.</param>
        /// <param name="Connection">The connection it was received over.</param>
        /// <param name="BinaryFrame">The (last) frame of the message.</param>
        /// <param name="EventTrackingId">An event tracking identification.</param>
        /// <param name="BinaryMessage">The binary message.</param>
        /// <param name="CancellationToken">A cancellation token.</param>
        public virtual Task ProcessBinaryMessage(DateTimeOffset             Timestamp,
                                                 WebSocketClientConnection  Connection,
                                                 WebSocketFrame             BinaryFrame,
                                                 EventTracking_Id           EventTrackingId,
                                                 Byte[]                     BinaryMessage,
                                                 CancellationToken          CancellationToken)

            => LogEvent(
                   OnBinaryMessageReceived,
                   loggingDelegate => loggingDelegate.Invoke(
                       Timestamp,
                       this,
                       Connection,
                       BinaryFrame,
                       EventTrackingId,
                       BinaryMessage,
                       CancellationToken
                   )
               );

        #endregion


        #region (private)   LogEvent     (Logger, LogHandler, ...)

        private Task LogEvent<TDelegate>(TDelegate?                                         Logger,
                                         Func<TDelegate, Task>                              LogHandler,
                                         [CallerArgumentExpression(nameof(Logger))] String  EventName   = "",
                                         [CallerMemberName()]                       String  Command     = "")

            where TDelegate : Delegate

                => LogEvent(
                       nameof(WebSocketClient),
                       Logger,
                       LogHandler,
                       EventName,
                       Command
                   );

        #endregion

        #region (private)   HandleErrors (Caller, ErrorResponse)

        private Task HandleErrors(String  Caller,
                                  String  ErrorResponse)

            => HandleErrors(
                   nameof(WebSocketClient),
                   Caller,
                   ErrorResponse
               );

        #endregion

        #region (private)   HandleErrors (Caller, ExceptionOccurred)

        private Task HandleErrors(String     Caller,
                                  Exception  ExceptionOccurred)

            => HandleErrors(
                   nameof(WebSocketClient),
                   Caller,
                   ExceptionOccurred
               );

        #endregion


        #region (protected) LogEvent     (Caller, Logger, LogHandler, ...)

        /// <remarks>
        /// <c>EventName</c> is passed on rather than left to the compiler a
        /// second time: down there the call site is this method, so
        /// <c>CallerArgumentExpression</c> would fill in "Logger" for every
        /// event there is.
        /// </remarks>
        protected new Task LogEvent<TDelegate>(String                                             Caller,
                                               TDelegate?                                         Logger,
                                               Func<TDelegate, Task>                              LogHandler,
                                               [CallerArgumentExpression(nameof(Logger))] String  EventName   = "",
                                               [CallerMemberName()]                       String  Command     = "")

            where TDelegate : Delegate

            => Logger.InvokeAllAsync(
                   LogHandler,
                   (exception, eventName) => HandleErrors($"{Caller}: {Command}.{eventName}", exception),
                   EventName
               );

        #endregion

        #region (protected) HandleErrors (Module, Caller, ErrorResponse)

        public override Task HandleErrors(String  Module,
                                          String  Caller,
                                          String  ErrorResponse)
        {

            Logger.LogError("{Module}.{Caller}: {ErrorResponse}", Module, Caller, ErrorResponse);

            return Task.CompletedTask;

        }

        #endregion

        #region (protected) HandleErrors (Module, Caller, ExceptionOccurred)

        public override Task HandleErrors(String     Module,
                                          String     Caller,
                                          Exception  ExceptionOccurred)
        {

            Logger.LogError(ExceptionOccurred, "{Module}.{Caller}", Module, Caller);

            return Task.CompletedTask;

        }

        #endregion


        #region Dispose() / DisposeAsync()

        /// <summary>
        /// Dispose this object.
        /// </summary>
        public override void Dispose()
        {
            DisposeAsync().AsTask().GetAwaiter().GetResult();
        }

        /// <summary>
        /// Dispose this object: close it as <see cref="Close"/> does, timers
        /// included, and then let go of what every TCP client holds.
        /// </summary>
        /// <remarks>
        /// The one inherited closed only the TCP connection, and its ping and
        /// maintenance timers ran on. A running timer keeps what it calls
        /// alive, so a client disposed of with <c>await using</c> never went
        /// away. Dispose() did close it, but never got to the base, and the DNS
        /// client the base had made stayed behind.
        /// </remarks>
        public override async ValueTask DisposeAsync()
        {
            await Close().ConfigureAwait(false);
            await base.DisposeAsync().ConfigureAwait(false);
        }

        #endregion

    }

}
