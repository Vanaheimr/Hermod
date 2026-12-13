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

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP2
{

    using org.GraphDefined.Vanaheimr.Hermod.ACME;
    using org.GraphDefined.Vanaheimr.Hermod.HTTP;
    using System.Collections.Concurrent;
    using System.Net;
    using System.Net.Security;
    using System.Net.Sockets;
    using System.Security.Authentication;
    using System.Security.Cryptography.X509Certificates;
    using System.Text;


    /// <summary>
    /// Serve a connection whose ALPN negotiation did not land on <c>h2</c> — either
    /// the peer chose <c>http/1.1</c>, or it offered no ALPN at all, which over TLS
    /// means the same thing (RFC 9113, Section 3.2 requires ALPN for h2).
    ///
    /// The stream is an authenticated <see cref="SslStream"/> positioned at the
    /// first application byte, so an existing HTTP/1.1 pipeline can take it as-is.
    /// Supplying one is also what makes this listener advertise <c>http/1.1</c>:
    /// without a handler the endpoint is h2-only and says so during the handshake,
    /// rather than promising a protocol it cannot serve.
    /// </summary>
    /// <param name="Stream">The negotiated TLS stream, ready for HTTP/1.1 bytes.</param>
    /// <param name="CancellationToken">Cancelled when the server is shutting down.</param>
    public delegate Task HTTP11FallbackHandler(Stream Stream, CancellationToken CancellationToken);


    /// <summary>
    /// A minimal HTTP/2 server that accepts TLS connections with ALPN "h2" negotiation,
    /// then hands each connection off to an HTTP2Connection for frame-level processing.
    /// 
    /// Usage:
    ///   var server = new HTTP2Server(
    ///       IPAddress.Any, 8443,
    ///       new X509Certificate2("server.pfx", "password"),
    ///       MyRequestHandler
    ///   );
    ///   await server.RunAsync();
    /// 
    /// The request handler receives decoded headers + body and returns response headers + body.
    /// This is where you'd plug in your existing HTTP/1.1 application logic.
    /// </summary>
    public sealed class HTTP2Server
    {

        private readonly IPEndPoint           endpoint;
        private readonly bool                 dualMode;
        private readonly X509Certificate2?    certificate;
        private readonly bool                 cleartext;
        private readonly HTTP2RequestHandler  requestHandler;
        private readonly HTTP2ConnectHandler? connectHandler;
        private readonly bool                 requireClientCertificate;
        private readonly Func<TlsCipherSuite, bool> isBlocklistedCipherSuite;
        private readonly Func<string, bool>?       isAuthorityServed;
        private readonly string[]?                originSet;
        private readonly (string Origin, string FieldValue)[]? alternativeServices;
        private readonly Func<List<(string Name, string Value)>, bool>? acceptEarlyData;
        private readonly RemoteCertificateValidationCallback? validateClientCertificate;
        private readonly HTTP2Timeouts         timeouts;
        private readonly HTTP2StreamingHandler? streamingHandler;
        private readonly long                  maxRequestBodySize;
        private readonly Int32                 connectionWindowSize;

        /// <summary>
        /// The HTTP/1.1 pipeline this listener falls back to, or null for an
        /// h2-only endpoint — in which case <c>http/1.1</c> is never advertised in
        /// the first place.
        /// </summary>
        private readonly HTTP11FallbackHandler? http11Fallback;
        private readonly CancellationTokenSource cts = new();

        private readonly TaskCompletionSource<IPEndPoint> boundEndPoint =
            new (TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>
        /// The endpoint the listener actually bound — completed once
        /// <see cref="RunAsync"/> has bound it, or faulted with whatever
        /// prevented that.
        /// </summary>
        /// <remarks>
        /// The constructor takes the port to bind, which is not the port that
        /// gets bound whenever the caller asks for zero. Without somewhere to
        /// read the answer, a caller wanting an ephemeral port has to grab one
        /// itself, release it, and hope it is still free a moment later — a race
        /// it can neither win nor detect, because if something else takes the
        /// port in between then this listener fails to bind while the caller's
        /// own probe cheerfully connects to the squatter.
        /// </remarks>
        public Task<IPEndPoint> BoundEndPoint
            => boundEndPoint.Task;

        /// <summary>
        /// Default buffered-request-body cap handed to each connection: 16 MiB.
        /// </summary>
        public const long DefaultMaxRequestBodySize = 16 * 1024 * 1024;

        /// <summary>
        /// Tracks currently-running connections so StopAsync can notify each of
        /// them with a GOAWAY before tearing everything down. Keyed by the
        /// connection itself (reference identity) — the value is unused.
        /// </summary>
        private readonly ConcurrentDictionary<HTTP2Connection, byte> activeConnections = new();

        /// <summary>
        /// Whether this server shows its key raw, without its certificate
        /// (RFC 7250): never, to a client that takes raw public keys, or to
        /// no other. Set before the server starts.
        /// </summary>
        /// <remarks>
        /// SslStream knows certificates alone. Where this is not Off, a client
        /// that offers raw public keys is answered by the TLS stack that
        /// speaks them (<see cref="BouncyCastleTLS"/>, TLS 1.3), and every
        /// other client by SslStream, as before.
        /// </remarks>
        public RawPublicKeyMode RawPublicKeys { get; set; } = RawPublicKeyMode.Off;

        /// <summary>
        /// Whether a client's key may come raw (RFC 7250): never, where the
        /// client offers it, or in no other way. Only with a
        /// <see cref="ClientKeyValidator"/>. Set before the server starts.
        /// </summary>
        public RawPublicKeyMode ClientRawPublicKeys { get; set; } = RawPublicKeyMode.Off;

        /// <summary>
        /// Asked whether the raw public key of a client is believed: a key
        /// without a certificate, to be judged by its key pin. A client whose
        /// key is refused gets no connection. The request handlers are not
        /// told the key: there is no certificate subject to surface.
        /// </summary>
        public Func<TLSPeerKey, TLSValidationResult>? ClientKeyValidator { get; set; }

        /// <summary>
        /// Who answers the tls-alpn-01 validations of an ACME certificate
        /// authority (RFC 8737) on this server's port: a responder made by
        /// <see cref="TLSALPN01ChallengeResponder.WithoutListener"/>, which the
        /// ACME client is given as well - or nobody.
        /// </summary>
        /// <remarks>
        /// Where it is set, the ClientHello is read before SslStream takes the
        /// connection: one that offers "acme-tls/1" is the responder's, and
        /// the connection is closed after its handshake (RFC 8737, section 4);
        /// every other goes on as before. Asked by every connection accepted
        /// after it was set.
        /// </remarks>
        public TLSALPN01ChallengeResponder? TLSALPN01Responder { get; set; }


        /// <param name="RequireClientCertificate">
        /// Enable mutual TLS: require the client to present an X.509 certificate
        /// during the TLS handshake (a client that presents none is rejected at the
        /// handshake, before any HTTP/2 frame). The validated certificate is
        /// surfaced to request handlers as a synthetic <c>x-client-cert-subject</c>
        /// header. mTLS is transport-layer authentication — orthogonal to, and
        /// combinable with, the HTTP-layer <see cref="HTTPAuthenticator"/>.
        /// </param>
        /// <param name="ValidateClientCertificate">
        /// Optional callback to validate the presented client certificate. If null
        /// while <paramref name="RequireClientCertificate"/> is true, the platform's
        /// default chain validation applies.
        /// </param>
        /// <param name="Cleartext">
        /// Serve HTTP/2 in cleartext ("h2c") with no TLS — the client is expected to
        /// have prior knowledge and sends the HTTP/2 connection preface directly over
        /// plain TCP (RFC 9113 §3.3). No ALPN negotiation and no
        /// <paramref name="Certificate"/> are involved (the RFC 7540 <c>Upgrade:
        /// h2c</c> dance was removed in RFC 9113 §3.1 and is not implemented). Chiefly
        /// useful behind a TLS-terminating proxy or for local testing. When true,
        /// <paramref name="Certificate"/> may be null and mTLS is unavailable.
        /// </param>
        /// <param name="IsBlocklistedCipherSuite">
        /// Decides whether a negotiated TLS 1.2 cipher suite is unacceptable for
        /// HTTP/2, in which case the connection is turned down with a GOAWAY of type
        /// INADEQUATE_SECURITY (RFC 9113, Section 9.2.2). Null (the default) applies
        /// the RFC's own rule, <see cref="HTTP2CipherSuites.IsBlocklisted(TlsCipherSuite)"/>.
        /// Because Section 9.2.2 states the rejection as a MAY, deployments differ:
        /// pass <c>_ => false</c> to interoperate with a peer stuck on a legacy
        /// suite, or a stricter predicate of your own. Only consulted for TLS 1.2 —
        /// every TLS 1.3 suite qualifies, and h2c has no TLS at all.
        /// </param>
        /// <param name="IsAuthorityServed">
        /// Decides whether this server is authoritative for the origin a request
        /// names in <c>:authority</c>; requests for any other origin are answered
        /// with 421 (Misdirected Request), which tells the client to retry on a
        /// connection of its own instead of trusting our answer (RFC 9113, Section
        /// 9.1.1 / RFC 9110, Section 15.5.20). Null (the default) derives the set
        /// from <paramref name="Certificate"/> — exactly the origins a client is
        /// entitled to coalesce onto this connection — and checks nothing at all in
        /// cleartext mode, where there is no certificate to derive it from. Pass
        /// <c>_ => true</c> to answer for every origin regardless.
        /// </param>
        /// <param name="OriginSet">
        /// Origins to announce in an ORIGIN frame right after the connection preface
        /// (RFC 8336), in RFC 6454 serialization ("https://example.com:8443") — the
        /// server stating what it is authoritative for, instead of leaving the client
        /// to infer it from the certificate. Null (the default) sends no ORIGIN frame
        /// at all; note that announcing an *empty* set would assert the opposite —
        /// that this connection is authoritative for nothing. When given, it also
        /// becomes the default answer for <paramref name="IsAuthorityServed"/>.
        /// </param>
        /// <param name="AcceptEarlyData">
        /// Decides whether a request an intermediary flagged <c>Early-Data: 1</c>
        /// (RFC 8470) may be processed, or must be declined with 425 (Too Early)
        /// because it might be a replay. Null (the default) accepts only safe
        /// methods, <see cref="HTTP2EarlyData.IsSafeToProcess"/>; pass
        /// <c>_ => true</c> to take the replay risk deliberately, restoring the
        /// behaviour of simply ignoring the field. Requests without the field are
        /// unaffected — this stack terminates no early data of its own, so the field
        /// is the only evidence there is.
        /// </param>
        /// <param name="HTTP11Fallback">
        /// An HTTP/1.1 pipeline to hand connections to when ALPN does not select
        /// <c>h2</c>. Supplying one is what makes this listener *advertise*
        /// <c>http/1.1</c> at all: with no handler the endpoint is h2-only and an
        /// http/1.1-only client fails ALPN negotiation, which is honest — offering a
        /// protocol and then not serving it is worse than not offering it, since a
        /// client that could have spoken h2 may pick http/1.1 and get nothing.
        /// </param>
        /// <param name="ConnectionWindowSize">
        /// The connection-level receive window each connection grants its client:
        /// at least RFC 9113's 65 535 octets, four stream windows (4 MiB) by
        /// default. The server gives back the window of a streamed request body or
        /// of tunnel bytes only once the handler has read them, so this is what
        /// one connection can be made to hold for handlers that do not read — and
        /// since all streams of a connection draw on it, it has to be larger than
        /// a stream's window, or a single stream whose handler has stalled stops
        /// all others on the connection. Smaller saves memory per connection;
        /// larger lets more streams stall at once, and lets more flow per round
        /// trip. See <see cref="HTTP2FlowControl"/>.
        /// </param>
        public HTTP2Server(
            IPAddress            Address,
            IPPort               Port,
            X509Certificate2?    Certificate,
            HTTP2RequestHandler  RequestHandler,
            HTTP2ConnectHandler? ConnectHandler = null,
            bool                 RequireClientCertificate  = false,
            RemoteCertificateValidationCallback? ValidateClientCertificate = null,
            HTTP2Timeouts?       Timeouts = null,
            HTTP2StreamingHandler? StreamingHandler = null,
            bool                 Cleartext = false,
            long                 MaxRequestBodySize = DefaultMaxRequestBodySize,
            Func<TlsCipherSuite, bool>? IsBlocklistedCipherSuite = null,
            Func<string, bool>?  IsAuthorityServed = null,
            IEnumerable<string>? OriginSet = null,
            IEnumerable<(string Origin, string FieldValue)>? AlternativeServices = null,
            HTTP11FallbackHandler? HTTP11Fallback = null,
            Func<List<(string Name, string Value)>, bool>? AcceptEarlyData = null,
            Int32                ConnectionWindowSize = HTTP2FlowControl.DefaultConnectionWindowSize,
            bool                 DualMode = false)
        {

            if (!Cleartext && Certificate is null)
                throw new ArgumentNullException(nameof(Certificate),
                    "A server certificate is required for HTTP/2 over TLS. Pass Cleartext: true to serve plaintext h2c instead.");

            // Here rather than once the first client connects: a size that cannot
            // be granted is the caller's mistake, not the client's.
            this.connectionWindowSize      = HTTP2FlowControl.CheckConnectionWindowSize(ConnectionWindowSize, nameof(ConnectionWindowSize));

            this.endpoint                  = new IPEndPoint(Address, Port.ToInt32());
            this.dualMode                  = DualMode;
            this.certificate               = Certificate;
            this.cleartext                 = Cleartext;
            this.requestHandler            = RequestHandler;
            this.connectHandler            = ConnectHandler;
            this.requireClientCertificate  = RequireClientCertificate;
            this.isBlocklistedCipherSuite  = IsBlocklistedCipherSuite ?? HTTP2CipherSuites.IsBlocklisted;

            this.originSet                 = OriginSet?.ToArray();
            this.alternativeServices       = AlternativeServices?.ToArray();
            this.http11Fallback            = HTTP11Fallback;
            this.acceptEarlyData           = AcceptEarlyData;

            // Three sources, most specific first. An announced Origin Set (RFC 8336)
            // outranks the certificate: having told the client exactly what we serve,
            // answering for something else would contradict our own announcement.
            // Failing that, the certificate's identities *are* the set of origins a
            // client may legitimately coalesce onto this listener. Cleartext h2c has
            // neither, and therefore nothing to check against.
            this.isAuthorityServed         = IsAuthorityServed                                     ??
                                             (this.originSet is not null && this.originSet.Length > 0
                                                  ? HTTPAuthority.ServedByOrigins(this.originSet)
                                                  : null)                                          ??
                                             (Certificate is not null
                                                  ? HTTPAuthority.ServedByCertificate(Certificate)
                                                  : null);
            this.validateClientCertificate = ValidateClientCertificate;
            this.timeouts                  = Timeouts ?? HTTP2Timeouts.Default;
            this.streamingHandler          = StreamingHandler;
            this.maxRequestBodySize        = MaxRequestBodySize;
        }


        /// <summary>
        /// Start listening and accepting connections. Runs until cancelled.
        /// </summary>
        public async Task RunAsync(CancellationToken ExternalToken = default)
        {

            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cts.Token, ExternalToken);
            var       token     = linkedCts.Token;

            var listener = new TcpListener(endpoint);

            if (dualMode && endpoint.AddressFamily == AddressFamily.InterNetworkV6)
                listener.Server.DualMode = true;

            try
            {
                listener.Start();
            }
            catch (Exception e)
            {
                // Tell whoever is waiting for the endpoint why it will never
                // arrive. Without this the bind failure lives only in this task,
                // and a caller polling the port cannot tell "not yet" from
                // "never" — or worse, connects to whatever took the port instead.
                boundEndPoint.TrySetException(e);
                throw;
            }

            boundEndPoint.TrySetResult((IPEndPoint) listener.LocalEndpoint);

            HTTP2EventSource.Log.ServerListening(listener.LocalEndpoint.ToString()!);

            try
            {

                while (!token.IsCancellationRequested)
                {

                    var tcpClient = await listener.AcceptTcpClientAsync(token);

                    // Disable Nagle. HTTP/2 is unusually exposed to it: the protocol
                    // deliberately emits small control frames (SETTINGS ACK,
                    // WINDOW_UPDATE, PING, RST_STREAM, and the HEADERS of a small
                    // response), and Nagle holds each small write until the previous
                    // segment is acknowledged. Paired with the peer's delayed ACK
                    // that adds a fixed stall to every exchange — measured here as a
                    // ~1 ms floor per request that no amount of concurrency could
                    // work around, because it is latency, not throughput.
                    tcpClient.NoDelay = true;
                    var remoteEP  = tcpClient.Client.RemoteEndPoint;

                    HTTP2EventSource.Log.ConnectionAccepted(remoteEP?.ToString() ?? "?", cleartext ? "h2c" : "tls");

                    // Handle each connection concurrently
                    _ = Task.Run(() => HandleConnectionAsync(tcpClient, token), token);

                }

            }
            finally
            {
                listener.Stop();
            }

        }

        /// <summary>
        /// Gracefully stop: notify every active connection with a GOAWAY (so
        /// peers see a proper reason instead of the socket just vanishing), then
        /// cancel to actually tear the connections and listener down. The GOAWAY
        /// sends are best-effort and bounded — a dead/unresponsive peer can't
        /// hang shutdown indefinitely.
        /// </summary>
        public async Task StopAsync()
        {

            var notifications = activeConnections.Keys
                                     .Select(connection => connection.InitiateGracefulShutdownAsync())
                                     .ToArray();

            try
            {
                await Task.WhenAll(notifications).WaitAsync(TimeSpan.FromSeconds(2), timeouts.TimeProvider);
            }
            catch
            {
                // Best-effort — proceed to hard-cancel regardless of stragglers
            }

            cts.Cancel();

        }


        /// <summary>
        /// Perform TLS handshake with ALPN negotiation, then run the HTTP/2 connection handler.
        /// </summary>
        private async Task HandleConnectionAsync(TcpClient Client, CancellationToken Token)
        {

            var remoteEP = Client.Client.RemoteEndPoint;

            try
            {

                using (Client)
                {

                    await using var networkStream = Client.GetStream();

                    // h2c (cleartext, prior-knowledge — RFC 9113 §3.3): no TLS and
                    // no ALPN. The client sends the HTTP/2 connection preface
                    // straight over plain TCP; we hand the raw network stream to the
                    // connection unchanged. mTLS is unavailable here (no TLS layer).
                    if (cleartext)
                    {
                        HTTP2EventSource.Log.AlpnNegotiated(remoteEP?.ToString() ?? "?", "h2c");
                        await RunConnectionAsync(networkStream, clientCertificate: null, Token);
                        return;
                    }

                    // A server that speaks raw public keys (RFC 7250) reads the
                    // ClientHello first: a client that offers them is answered
                    // by the TLS stack that speaks them, every other client by
                    // SslStream - which is then given what was read. So does a
                    // server that answers tls-alpn-01 validations: a ClientHello
                    // that offers "acme-tls/1" is the responder's.
                    Stream tlsTransport = networkStream;

                    var clientKeysRaw   = ClientKeyValidator is not null
                                              ? ClientRawPublicKeys
                                              : RawPublicKeyMode.Off;

                    var tlsALPN01       = TLSALPN01Responder;

                    if (RawPublicKeys != RawPublicKeyMode.Off ||
                        clientKeysRaw != RawPublicKeyMode.Off ||
                        tlsALPN01     is not null)
                    {

                        using var handshakeCts   = CancellationTokenSource.CreateLinkedTokenSource(Token);
                        using var handshakeTimer = timeouts.TimeProvider.CreateTimer(
                                                       static state => ((CancellationTokenSource) state!).Cancel(),
                                                       handshakeCts,
                                                       timeouts.Handshake,
                                                       Timeout.InfiniteTimeSpan);

                        try
                        {

                            var clientHello = await TLSClientHelloPeek.ReadAsync(networkStream, handshakeCts.Token);

                            // RFC 8737, section 4: nobody but the certificate
                            // authority offers "acme-tls/1", and its handshake is
                            // all there is. The responder bounds it by its own
                            // HandshakeTimeout.
                            if (tlsALPN01 is not null &&
                                TLSALPN01ChallengeResponder.IsValidation(clientHello))
                            {

                                var answered = await tlsALPN01.AnswerAsync(clientHello, networkStream, Token);

                                HTTP2EventSource.Log.AlpnNegotiated(remoteEP?.ToString() ?? "?",
                                                                    answered
                                                                        ? TLSALPN01ChallengeResponder.ApplicationProtocol
                                                                        : TLSALPN01ChallengeResponder.ApplicationProtocol + " (unanswered)");

                                return;

                            }

                            tlsTransport    = new org.GraphDefined.Vanaheimr.Hermod.Sockets.PrefixedStream(clientHello.Bytes, networkStream);

                            if (RawPublicKeys == RawPublicKeyMode.Require ||
                                (RawPublicKeys != RawPublicKeyMode.Off && clientHello.TakesARawServerKey) ||
                                (clientKeysRaw != RawPublicKeyMode.Off && clientHello.OffersARawClientKey))
                            {

                                var session = await BouncyCastleTLS.AuthenticateAsServerAsync(

                                                        tlsTransport,

                                                        new RawPublicKeyTLSServerParameters {
                                                            ServerCertificate           = certificate!,
                                                            ServerRawPublicKeys         = RawPublicKeys,
                                                            ApplicationProtocols        = http11Fallback is null
                                                                                              ? [ "h2" ]
                                                                                              : [ "h2", "http/1.1" ],
                                                            RequestClientCertificate    = requireClientCertificate || clientKeysRaw != RawPublicKeyMode.Off,
                                                            ClientRawPublicKeys         = clientKeysRaw,
                                                            ClientKeyValidator          = ClientKeyValidator,
                                                            ClientCertificateValidator  = validateClientCertificate ??
                                                                                          (requireClientCertificate
                                                                                               ? (sender, clientCertificate, chain, policyErrors) => policyErrors == SslPolicyErrors.None
                                                                                               : null)
                                                        },

                                                        CancellationToken: handshakeCts.Token

                                                    );

                                await using (session.Stream)
                                {

                                    if (session.ApplicationProtocol == "h2")
                                    {

                                        HTTP2EventSource.Log.ConnectionEstablished(remoteEP?.ToString() ?? "?",
                                                                                   "h2",
                                                                                   SslProtocols.Tls13.ToString(),
                                                                                   $"raw public keys: server {session.LocalCertificateType}, client {session.RemoteCertificateType}");

                                        await RunConnectionAsync(session.Stream, session.RemoteCertificate, Token);

                                    }

                                    else if (http11Fallback is not null)
                                    {
                                        HTTP2EventSource.Log.AlpnNegotiated(remoteEP?.ToString() ?? "?", session.ApplicationProtocol ?? "(none)");
                                        await http11Fallback(session.Stream, Token);
                                    }

                                    else
                                        HTTP2EventSource.Log.ConnectionRejected(remoteEP?.ToString() ?? "?",
                                                                                "no ALPN protocol offered; this endpoint serves h2 only");

                                }

                                return;

                            }

                        }
                        catch (OperationCanceledException) when (!Token.IsCancellationRequested)
                        {
                            HTTP2EventSource.Log.ConnectionRejected(remoteEP?.ToString() ?? "?", "TLS handshake timed out");
                            return;
                        }

                    }

                    var sslStream = new SslStream(tlsTransport, leaveInnerStreamOpen: false);

                    await using (sslStream)
                    {

                        // Configure TLS with ALPN for HTTP/2
                        var sslOptions = new SslServerAuthenticationOptions {

                            ServerCertificate          = certificate,
                            ClientCertificateRequired  = requireClientCertificate,   // mTLS
                            EnabledSslProtocols        = SslProtocols.Tls12 | SslProtocols.Tls13,

                            // RFC 9113, Section 9.2.1: an HTTP/2 deployment over
                            // TLS 1.2 MUST disable renegotiation. (TLS 1.3 removed
                            // the mechanism entirely; TLS compression, also
                            // forbidden there, is never offered by .NET.)
                            AllowRenegotiation         = false,

                            // ALPN (RFC 7301). "http/1.1" is offered only when an
                            // application actually supplied a handler for it —
                            // advertising a protocol we cannot serve is a promise
                            // made in the handshake and broken immediately after,
                            // and it is worse than not offering it: a client that
                            // could have spoken h2 may pick http/1.1 and then get
                            // nothing. With no handler this is an h2-only endpoint,
                            // and an http/1.1-only client fails ALPN negotiation
                            // outright — which is the honest answer.
                            ApplicationProtocols       = http11Fallback is null
                                                             ? [SslApplicationProtocol.Http2]
                                                             : [SslApplicationProtocol.Http2,
                                                                SslApplicationProtocol.Http11]

                        };

                        if (validateClientCertificate is not null)
                            sslOptions.RemoteCertificateValidationCallback = validateClientCertificate;

                        // Bound the TLS handshake: a client that opens the TCP
                        // connection but stalls the handshake must not tie up a
                        // connection slot indefinitely (Slowloris at the TLS layer).
                        using (var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(Token))
                        {
                            using var handshakeTimer = timeouts.TimeProvider.CreateTimer(
                                                           static state => ((CancellationTokenSource) state!).Cancel(),
                                                           handshakeCts,
                                                           timeouts.Handshake,
                                                           Timeout.InfiniteTimeSpan);
                            try
                            {
                                await sslStream.AuthenticateAsServerAsync(sslOptions, handshakeCts.Token);
                            }
                            catch (OperationCanceledException) when (!Token.IsCancellationRequested)
                            {
                                HTTP2EventSource.Log.ConnectionRejected(remoteEP?.ToString() ?? "?", "TLS handshake timed out");
                                return;
                            }
                        }

                        // Check which protocol was negotiated
                        var negotiatedProtocol = sslStream.NegotiatedApplicationProtocol;

                        if (negotiatedProtocol == SslApplicationProtocol.Http2)
                        {

                            HTTP2EventSource.Log.ConnectionEstablished(remoteEP?.ToString() ?? "?",
                                                                       "h2",
                                                                       sslStream.SslProtocol.ToString(),
                                                                       sslStream.NegotiatedCipherSuite.ToString());

                            // RFC 9113, Section 9.2.2: HTTP/2 over TLS 1.2 must not
                            // use a cipher suite from Appendix A — no forward secrecy
                            // or no AEAD. Detection has to happen here, after the
                            // handshake: CipherSuitesPolicy (which would prevent
                            // rather than detect) is not supported on Windows.
                            if (sslStream.SslProtocol == SslProtocols.Tls12 &&
                                isBlocklistedCipherSuite(sslStream.NegotiatedCipherSuite))
                            {

                                HTTP2EventSource.Log.ConnectionRejected(remoteEP?.ToString() ?? "?",
                                                    $"cipher suite {sslStream.NegotiatedCipherSuite} is blocklisted for HTTP/2 (RFC 9113, Appendix A)");

                                await RejectInadequateSecurityAsync(sslStream, sslStream.NegotiatedCipherSuite, timeouts, Token);
                                return;

                            }

                            // mTLS: the validated client certificate, if one was presented.
                            var clientCertificate = sslStream.RemoteCertificate as X509Certificate2;

                            await RunConnectionAsync(sslStream, clientCertificate, Token);

                        }
                        else if (http11Fallback is not null)
                        {

                            // Either the peer chose http/1.1, or it sent no ALPN at
                            // all — which over TLS means it is not speaking h2
                            // (RFC 9113, Section 3.2 requires ALPN for that), so it
                            // belongs to the fallback just as much as an explicit
                            // http/1.1 does.
                            HTTP2EventSource.Log.AlpnNegotiated(
                                remoteEP?.ToString() ?? "?",
                                negotiatedProtocol.Protocol.Length == 0 ? "(none)" : negotiatedProtocol.ToString());

                            await http11Fallback(sslStream, Token);

                        }
                        else
                        {
                            // No handler, so nothing was advertised beyond h2 either;
                            // reaching here means a client offered no ALPN at all.
                            HTTP2EventSource.Log.ConnectionRejected(
                                remoteEP?.ToString() ?? "?",
                                "no ALPN protocol offered; this endpoint serves h2 only");
                        }

                    }

                }

            }
            catch (AuthenticationException ex)
            {
                HTTP2EventSource.Log.ConnectionFailed(remoteEP?.ToString() ?? "?", $"TLS handshake failed: {ex.Message}");
            }
            catch (Exception ex)
            {
                HTTP2EventSource.Log.ConnectionFailed(remoteEP?.ToString() ?? "?", ex.Message);
            }
            finally
            {
                HTTP2EventSource.Log.ConnectionClosed(remoteEP?.ToString() ?? "?");
            }

        }


        /// <summary>
        /// Run one HTTP/2 connection over an already-established byte transport
        /// (a TLS <see cref="SslStream"/> or a cleartext network stream), tracking
        /// it in <see cref="activeConnections"/> for graceful shutdown.
        /// </summary>
        private async Task RunConnectionAsync(Stream Transport, X509Certificate2? clientCertificate, CancellationToken Token)
        {

            var connection = new HTTP2Connection(Transport, requestHandler, connectHandler, Token, clientCertificate, timeouts, streamingHandler, maxRequestBodySize, isAuthorityServed, originSet, alternativeServices, acceptEarlyData, connectionWindowSize);
            activeConnections.TryAdd(connection, 0);

            try
            {
                await connection.RunAsync();
            }
            finally
            {
                activeConnections.TryRemove(connection, out _);
            }

        }


        /// <summary>
        /// Turn down a connection whose TLS 1.2 cipher suite is blocklisted for
        /// HTTP/2 (RFC 9113, Section 9.2.2) with a connection error of type
        /// INADEQUATE_SECURITY.
        ///
        /// The server connection preface — a (here empty) SETTINGS frame — MUST be
        /// the first frame the server sends (Section 3.4), so it precedes the
        /// GOAWAY even though the connection ends immediately: a peer that reads a
        /// well-formed preface can attribute the failure to the cipher suite
        /// instead of to a broken HTTP/2 implementation. Best-effort — a peer that
        /// has already gone away just makes the write fail, which is fine.
        ///
        /// The drain afterwards is not optional: the client sends its own preface
        /// and SETTINGS, and closing a socket before they are read makes TCP send
        /// an RST — for data already unread in the receive buffer, or for data that
        /// arrives once the socket is closed. On the client's side that aborts its
        /// write and can discard the GOAWAY we just wrote; the peer would see a
        /// broken connection instead of the reason. Same hazard as
        /// <c>HTTP2Connection.DrainForCloseAsync</c>, with one difference: here the
        /// client's data cannot already be in flight. It sends its preface only
        /// once its own handshake has completed, which is when our last handshake
        /// flight, and the GOAWAY behind it, reaches it. So the preface arrives at
        /// the earliest one round trip after the GOAWAY was written, later still on
        /// a busy client, and a fixed grace period counted from the GOAWAY closes in
        /// its face on any link slower than that period. The drain therefore waits
        /// for the client's preface first, for as long as any connection is given
        /// to send one (<see cref="HTTP2Timeouts.Preface"/>), and only then allows
        /// the short grace period for whatever else was already on its way. Waiting
        /// that long opens nothing new: any connection may take as long before its
        /// preface. Bounded in volume as before.
        /// </summary>
        private static async Task RejectInadequateSecurityAsync(Stream            Transport,
                                                                TlsCipherSuite    CipherSuite,
                                                                HTTP2Timeouts     Timeouts,
                                                                CancellationToken Token)
        {

            try
            {

                await Transport.WriteAsync(HTTP2Frame.CreateSettings().Serialize(), Token);

                await Transport.WriteAsync(
                          HTTP2Frame.CreateGoAway(
                              0,
                              HTTP2ErrorCode.INADEQUATE_SECURITY,
                              $"Cipher suite {CipherSuite} must not be used for HTTP/2 (RFC 9113, Appendix A)"
                          ).Serialize(),
                          Token
                      );

                await Transport.FlushAsync(Token);

            }
            catch
            {
                // Best-effort: the peer is being dropped either way.
            }

            // The client connection preface: 24 octets, then a SETTINGS frame
            // (Section 3.4), whose length is in the first 3 octets of its header.
            const Int32 PrefaceOctets = 24;
            const Int32 MaxDrain      = 256 * 1024;

            try
            {

                var buffer   = new byte[8192];
                var head     = new byte[PrefaceOctets + 9];
                var drained  = 0;
                var expected = MaxDrain;   // until the SETTINGS frame's length is known

                // 1. The client's preface, for as long as any connection is given to send one.
                using (var prefaceTimeout = new CancellationTokenSource(Timeouts.Preface, Timeouts.TimeProvider))
                using (var prefaceCts     = CancellationTokenSource.CreateLinkedTokenSource(Token, prefaceTimeout.Token))
                {
                    while (drained < expected)
                    {

                        var read = await Transport.ReadAsync(buffer, prefaceCts.Token);
                        if (read == 0)
                            return;

                        var hadHead = drained >= head.Length;

                        if (!hadHead)
                            buffer.AsSpan(0, Math.Min(read, head.Length - drained)).CopyTo(head.AsSpan(drained));

                        drained += read;

                        if (!hadHead && drained >= head.Length)
                            expected = Math.Min(MaxDrain,
                                                head.Length + (head[PrefaceOctets] << 16 | head[PrefaceOctets + 1] << 8 | head[PrefaceOctets + 2]));

                    }
                }

                // 2. Then a short grace period for whatever else was already on its way.
                using var graceCts = CancellationTokenSource.CreateLinkedTokenSource(Token);
                graceCts.CancelAfter(TimeSpan.FromMilliseconds(250));

                while (drained < MaxDrain)
                {
                    var read = await Transport.ReadAsync(buffer, graceCts.Token);
                    if (read == 0)
                        break;
                    drained += read;
                }

            }
            catch
            {
                // Timeout, cancellation, or an already-closed socket — best effort.
            }

        }


    }

}
