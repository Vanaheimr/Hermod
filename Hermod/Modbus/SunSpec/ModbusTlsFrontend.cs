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

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using org.GraphDefined.Vanaheimr.Hermod.TCP;

namespace org.GraphDefined.Vanaheimr.Hermod.SunSpecModbusTLS.Common
{

    /// <summary>
    /// Modbus/TLS (mbaps) frontend. Terminates TLS, enforces mutual auth against a
    /// pinned CA, extracts the SunSpec role from the client cert, applies the RBAC
    /// policy, then delegates execution to a pluggable <see cref="IModbusBackend"/>.
    ///
    /// There is NO unencrypted listener. If a peer fails the TLS handshake, doesn't
    /// present a valid client cert, or its cert lacks a known role, the connection is
    /// dropped before any Modbus byte is forwarded to the backend.
    /// </summary>
    public sealed class ModbusTlsFrontend : IDisposable
    {

        private readonly ModbusTlsFrontendOptions  _opts;
        private readonly IModbusBackendFactory     _backendFactory;
        private readonly AuthorizationPolicy       _authz;
        private readonly ILogger                   _logger;
        private readonly TcpListener               _listener;
        private readonly CertificateBinding?       _defaultBinding;
        private readonly Dictionary<String, CertificateBinding> _sniBindings;

        // When these are set, the certificate and the trusted CAs are asked for at
        // every handshake rather than read once at construction - which is what
        // lets a certificate be replaced under a running frontend.
        private readonly Func<String?, ServerCertificateChain>?       _serverCertificateSelector;
        private readonly Func<IReadOnlyCollection<X509Certificate2>>? _clientTrustAnchors;

        // Building one of these walks the chain, so it is done once per distinct
        // chain rather than once per handshake. Keyed by the thumbprints of
        // everything in the chain: a context built before the intermediates were
        // known must not go on being used after they are.
        private static readonly ConcurrentDictionary<String, SslStreamCertificateContext> _certificateContexts = new();
        private readonly CancellationTokenSource   _cts = new();

        private long                               _connectionCounter;

        // A socket somebody else bound and made listen - systemd, for a .socket
        // unit - which RunAsync() accepts on rather than binding _listener. It
        // stays its giver's: nothing here closes it. See ListenOn().
        private Socket?                            _handedOver;

        // Whether RunAsync() is between its start and its end: a socket to accept
        // on is given before.
        private Int32                              _running;

        // Completed once RunAsync() has bound the listener - see BoundEndPoint.
        private readonly TaskCompletionSource<System.Net.IPEndPoint> _boundEndPoint =
            new (TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>
        /// The endpoint the listener actually bound - completed once
        /// <see cref="RunAsync"/> has bound it and built the TLS contexts of the
        /// certificates it knows, or faulted with whatever prevented that: the
        /// bind, or a certificate selector that had no certificate to show.
        /// </summary>
        /// <remarks>
        /// The options name the port to bind, which is not the port that gets
        /// bound when they name port 0. Without somewhere to read the answer, a
        /// caller that wants any free port has to find one itself, let go of it
        /// and hope it is still free a moment later - a race it can neither win
        /// nor notice, because whatever took the port in between answers its
        /// probe. Reported for the first run of the frontend.
        /// </remarks>
        public Task<System.Net.IPEndPoint> BoundEndPoint
            => _boundEndPoint.Task;

        /// <summary>
        /// Raised once per Modbus request, refused ones included.
        /// </summary>
        /// <remarks>
        /// Synchronous and inside the request path, because a host that writes
        /// these down wants them in the order they happened. A handler that throws
        /// is logged and otherwise ignored: an audit log that cannot be written is
        /// not a reason to stop answering a meter.
        /// </remarks>
        public event Action<ModbusRequestInfo>?    OnModbusRequest;

        /// <summary>
        /// Raised once per connection, when its TLS handshake held and before its
        /// first request is read.
        /// </summary>
        /// <remarks>
        /// Synchronous, like <see cref="OnModbusRequest"/>, so that a host knows
        /// a connection before it hears of a request on it. A handler that throws
        /// is logged and otherwise ignored.
        /// </remarks>
        public event Action<ModbusConnectionInfo>? OnConnectionOpened;

        /// <summary>
        /// Raised once per connection that was said to be open, when it is over -
        /// closed by the client, timed out, or ended with the frontend.
        /// </summary>
        public event Action<ModbusConnectionInfo>? OnConnectionClosed;

        public ModbusTlsFrontend(ModbusTlsFrontendOptions     opts,
                                 IModbusBackendFactory        backendFactory,
                                 AuthorizationPolicy          authz,
                                 ILogger<ModbusTlsFrontend>?  logger   = null)
        {

            _opts                       = opts;
            _backendFactory             = backendFactory;
            _authz                      = authz;
            _logger                     = (ILogger?)logger ?? NullLogger.Instance;
            _serverCertificateSelector  = opts.ServerCertificateSelector;
            _clientTrustAnchors         = opts.ClientTrustAnchors;

            if (_serverCertificateSelector is null && opts.ServerPfxPath is null)
                throw new ArgumentException("Either a ServerPfxPath or a ServerCertificateSelector is needed: a TLS server has to have a certificate to show.", nameof(opts));

            if (_clientTrustAnchors is null && opts.CaCertPath is null)
                throw new ArgumentException("Either a CaCertPath or ClientTrustAnchors are needed: mutual authentication has to have something to anchor on.", nameof(opts));

            _defaultBinding     = opts.ServerPfxPath is not null && opts.CaCertPath is not null
                                      ? LoadBinding(null, opts.ServerPfxPath, opts.ServerPfxPassword, opts.CaCertPath)
                                      : null;

            _sniBindings        = opts.SNIBindings?.
                                       ToDictionary(
                                           binding => NormalizeServerName(binding.ServerName),
                                           binding => LoadBinding(binding.ServerName, binding.ServerPfxPath, binding.ServerPfxPassword, binding.CaCertPath)
                                       ) ??
                                   [];

            if (_defaultBinding is not null && !_defaultBinding.ServerCertWithKey.HasPrivateKey)
                throw new InvalidOperationException("Server cert PFX has no private key.");

            _listener           = new TcpListener(opts.ListenAddress, opts.ListenPort.ToInt32());

        }

        #region ListenOn(ListeningSocket)

        /// <summary>
        /// Accept on the given socket from the next <see cref="RunAsync"/> on,
        /// rather than binding the address and port of the options: a socket
        /// somebody else bound and made listen - systemd, which hands a service
        /// the sockets of its .socket unit when it starts it (socket activation).
        /// </summary>
        /// <remarks>
        /// <para>
        /// <see cref="BoundEndPoint"/> then names the address and port the socket
        /// is bound to, whatever the options said: the socket is where clients
        /// reach this frontend. A client of IPv4 on a socket of both families
        /// (BindIPv6Only=both) is named by its IPv4 address, as it would be on a
        /// listener of IPv4, and not as ::ffff:a.b.c.d.
        /// </para>
        /// <para>
        /// The socket stays its giver's. The end of <see cref="RunAsync"/> stops
        /// accepting on it and leaves it open, and so does <see cref="Dispose"/>:
        /// under systemd it is one of the sockets of the unit, which outlive the
        /// process, and a frontend run again accepts on it again.
        /// </para>
        /// </remarks>
        /// <param name="ListeningSocket">A TCP socket, bound to an IP address and listening.</param>
        /// <exception cref="ArgumentException">Where it is not a TCP socket that is bound to an IP address and listening.</exception>
        /// <exception cref="InvalidOperationException">Where this frontend is running.</exception>
        public void ListenOn(Socket ListeningSocket)
        {

            ArgumentNullException.ThrowIfNull(ListeningSocket);

            if (Volatile.Read(ref _running) != 0)
                throw new InvalidOperationException("The Modbus/TLS frontend is running: it is given a socket to accept on before RunAsync().");

            if (ListeningSocket.SocketType != SocketType.Stream ||
                ListeningSocket.LocalEndPoint is not System.Net.IPEndPoint localEndPoint)
            {
                throw new ArgumentException("Not a TCP socket bound to an IP address.", nameof(ListeningSocket));
            }

            if (!IsListening(ListeningSocket))
                throw new ArgumentException($"The socket on {localEndPoint} is not listening.", nameof(ListeningSocket));

            _handedOver = ListeningSocket;

        }

        /// <summary>
        /// Whether the given socket listens (SO_ACCEPTCONN), where the operating
        /// system says; true where it does not.
        /// </summary>
        private static Boolean IsListening(Socket Socket)
        {
            try
            {
                return Socket.GetSocketOption(SocketOptionLevel.Socket, SocketOptionName.AcceptConnection) is Int32 accepting
                           ? accepting != 0
                           : true;
            }
            catch (SocketException)
            {
                return true;
            }
        }

        #endregion

        public async Task RunAsync(CancellationToken externalCt = default)
        {

            if (Interlocked.Exchange(ref _running, 1) != 0)
                throw new InvalidOperationException("The Modbus/TLS frontend is running already.");

            try
            {
                await AcceptAsync(externalCt).ConfigureAwait(false);
            }
            finally
            {
                Volatile.Write(ref _running, 0);
            }

        }

        private async Task AcceptAsync(CancellationToken externalCt)
        {

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(externalCt, _cts.Token);

            var ct         = linked.Token;
            var handedOver = _handedOver;

            // Only a listener of this frontend's own is stopped: a socket that was
            // handed over stays open for whoever gave it.
            void StopListening()
            {
                if (handedOver is null)
                    _listener.Stop();
            }

            System.Net.IPEndPoint boundEndPoint;

            try
            {

                if (handedOver is null)
                {
                    _listener.Server.KeepPortToItself();
                    _listener.Start();
                }

                boundEndPoint = (System.Net.IPEndPoint) (handedOver?.LocalEndPoint ?? _listener.LocalEndpoint);

            }
            catch (Exception e)
            {
                // Whoever waits for the endpoint learns why it will not come,
                // rather than polling a port that something else may answer.
                _boundEndPoint.TrySetException(e);
                throw;
            }

            _logger.LogInformation("mbaps frontend listening on {Endpoint} (TLS-only, mutual auth)",
                boundEndPoint);

            ServerCertificateChain startupChain;

            try
            {

                // Before the first await, so that a frontend which has no
                // certificate to show fails in the call to RunAsync() itself, where
                // a host that starts it can see so at once.
                startupChain = ServerCertificateFor(null);

                _logger.LogInformation("server cert: {Subject}", startupChain.Certificate.Subject);
                _logger.LogInformation("intermediates sent: {Count}", startupChain.Intermediates.Count);
                _logger.LogInformation("trusted CA: {Subject}", String.Join(", ", TrustAnchorsFor(null).Select(anchor => anchor.Subject)));

            }
            catch (Exception e)
            {
                StopListening();
                _boundEndPoint.TrySetException(e);
                throw;
            }

            // The TLS contexts of the certificates known now are built before anyone
            // is told where to connect, rather than by the first handshake that needs
            // one. Building a context walks the chain, and on Windows opens the
            // intermediate CA store to put the intermediates there - which took 6 to
            // 15 seconds on a loaded machine whose store held 3,900 certificates, all
            // of it on the handshake clock of whichever client came first. Nor could
            // the handshake timeout cut it short: the build is synchronous, so it ran
            // to its end, and then the client was dropped for having taken too long.
            //
            // Whatever fails here is failed alike: the listener was started above,
            // and left open it would take connections nobody accepts, while whoever
            // waits for BoundEndPoint would wait in vain.
            try
            {
                await Task.Run(() => PrepareCertificateContexts(startupChain), CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception e)
            {
                StopListening();
                _boundEndPoint.TrySetException(e);
                throw;
            }

            _boundEndPoint.TrySetResult(boundEndPoint);

            try
            {
                while (!ct.IsCancellationRequested)
                {
                    var tcp = handedOver is not null
                                  ? new TcpClient { Client = await handedOver.AcceptAsync(ct).ConfigureAwait(false) }
                                  : await _listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                    var connId = Interlocked.Increment(ref _connectionCounter);
                    _ = HandleConnectionAsync(tcp, connId, ct);
                }
            }
            catch (OperationCanceledException) { /* shutdown */ }
            finally
            {
                StopListening();
            }

        }

        private async Task HandleConnectionAsync(TcpClient tcp, long connId, CancellationToken ct)
        {

            // An IPv4 client on a socket of both families - one systemd handed
            // over, BindIPv6Only=both - is named by its IPv4 address.
            var remote = (tcp.Client.RemoteEndPoint is System.Net.IPEndPoint { Address.IsIPv4MappedToIPv6: true } mapped
                              ? new System.Net.IPEndPoint(mapped.Address.MapToIPv4(), mapped.Port)
                              : tcp.Client.RemoteEndPoint)?.ToString() ?? "?";

            // Outer activity covers the entire connection lifetime - handshake plus request loop.
            using var connActivity = Telemetry.ActivitySource.StartActivity(
                "mbaps.connection", ActivityKind.Server);
            connActivity?.SetTag("net.peer.address", remote);
            connActivity?.SetTag("mbaps.connection_id", connId);

            // Connection-scoped log scope: every log line inside this method
            // automatically carries connection_id and peer.
            using var logScope = _logger.BeginScope(new Dictionary<string, object>
            {
                ["connection_id"] = connId,
                ["peer"]          = remote,
            });

            ServerMetrics.ActiveConnections.Add(1);
            _logger.LogInformation("accept tcp from {Peer}", remote);

            IModbusBackend?       backend = null;
            String?               role    = null;
            ModbusConnectionInfo? opened  = null;

            try
            {

                tcp.NoDelay = true;

                using var net = tcp.GetStream();
                using var ssl = new SslStream(net, leaveInnerStreamOpen: false);

                // Everything about this handshake is decided in one place, once
                // the ClientHello has been read: which certificate to show, which
                // intermediates to send with it, and which CAs the client may
                // chain to. All three can depend on the name the client asked for,
                // and none of them can be known before it arrives - which is why
                // this is a callback and not a set of options built above.
                ServerOptionsSelectionCallback optionsFor = (stream, clientHello, state, token) => {

                    var serverName = String.IsNullOrWhiteSpace(clientHello.ServerName)
                                         ? null
                                         : clientHello.ServerName;

                    return ValueTask.FromResult(
                               new SslServerAuthenticationOptions {

                                   // The whole chain and not only the leaf: without
                                   // the intermediates a client that does not
                                   // already hold them cannot build a path to its
                                   // trust anchor, and says so as a handshake
                                   // failure with nothing useful in it.
                                   ServerCertificateContext        = ContextFor(ServerCertificateFor(serverName)),

                                   ClientCertificateRequired       = true,
                                   EnabledSslProtocols             = SslProtocols.Tls12 | SslProtocols.Tls13,
                                   CertificateRevocationCheckMode  = X509RevocationMode.NoCheck, // demo: no CRL/OCSP infra
                                   AllowRenegotiation              = false,                      // mbaps doesn't need it

                                   // Never a session resumed: every request is
                                   // decided by the role in the client's certificate,
                                   // and a resumed session shows none - the client
                                   // would be refused at every connection. On Linux a
                                   // client offers a session for a name to every
                                   // server of that name, and one of two frontends of
                                   // one certificate in a process took it up.
                                   AllowTlsResume                  = false,
                                   EncryptionPolicy                = EncryptionPolicy.RequireEncryption,

                                   RemoteCertificateValidationCallback = (sender, certificate, certificateChain, policyErrors) =>
                                                                             ValidateClientCertificate(
                                                                                 sender,
                                                                                 certificate,
                                                                                 certificateChain,
                                                                                 policyErrors,
                                                                                 TrustAnchorsFor(serverName)
                                                                             )

                               }
                           );

                };

                using var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                handshakeCts.CancelAfter(_opts.HandshakeTimeout);

                // ----- TLS handshake (instrumented) -----
                using var handshakeActivity = Telemetry.ActivitySource.StartActivity(
                    "mbaps.handshake", ActivityKind.Server);
                var handshakeSw = Stopwatch.StartNew();
                string handshakeOutcome = "ok";
                try
                {
                    await ssl.AuthenticateAsServerAsync(optionsFor, null, handshakeCts.Token).ConfigureAwait(false);
                }
                catch (AuthenticationException ex)
                {
                    handshakeOutcome = "bad_cert";
                    handshakeActivity?.SetStatus(ActivityStatusCode.Error, ex.Message);
                    _logger.LogWarning(ex, "TLS handshake failed: {ExceptionType}", ex.GetType().Name);
                    return;
                }
                catch (OperationCanceledException) when (handshakeCts.IsCancellationRequested && !ct.IsCancellationRequested)
                {
                    handshakeOutcome = "timeout";
                    handshakeActivity?.SetStatus(ActivityStatusCode.Error, "handshake timeout");
                    _logger.LogWarning("TLS handshake timeout after {Timeout}", _opts.HandshakeTimeout);
                    return;
                }
                catch (Exception ex)
                {
                    handshakeOutcome = "io";
                    handshakeActivity?.SetStatus(ActivityStatusCode.Error, ex.Message);
                    _logger.LogWarning(ex, "TLS handshake failed: {ExceptionType}", ex.GetType().Name);
                    return;
                }
                finally
                {
                    handshakeSw.Stop();
                    var tags = new TagList { { "outcome", handshakeOutcome } };
                    ServerMetrics.Handshakes.Add(1, tags);
                    ServerMetrics.HandshakeDuration.Record(handshakeSw.Elapsed.TotalSeconds, tags);
                }

                var clientCert = ssl.RemoteCertificate is X509Certificate2 c
                    ? c
                    : throw new InvalidOperationException("missing client cert after handshake");
                role = RoleExtractor.TryExtractRole(clientCert);

                handshakeActivity?.SetTag("tls.protocol_version", ssl.SslProtocol.ToString());
                handshakeActivity?.SetTag("tls.cipher_suite",     ssl.NegotiatedCipherSuite.ToString());
                handshakeActivity?.SetTag("mbaps.role",           ServerMetrics.RoleLabel(role));
                connActivity?.SetTag("mbaps.role",                ServerMetrics.RoleLabel(role));

                _logger.LogInformation("TLS up: proto={Protocol} cipher={CipherSuite} client={ClientSubject} role={Role}",
                    ssl.SslProtocol, ssl.NegotiatedCipherSuite, clientCert.Subject, role ?? "(none)");

                // Said before the backend is made and the first request read: a
                // host that shows who is connected knows this client from here
                // on, whether it ever asks anything or not.
                opened = new ModbusConnectionInfo(
                             connId,
                             remote,
                             role,
                             clientCert.Subject,
                             clientCert.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256),
                             ssl.SslProtocol,
                             DateTimeOffset.UtcNow
                         );

                Tell(OnConnectionOpened, opened);

                backend = await _backendFactory.CreateAsync(connId, role, ct).ConfigureAwait(false);

                var certificateRole = role;

                await PumpModbusAsync(ssl, () => certificateRole, backend, connId, remote, ct).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                connActivity?.SetStatus(ActivityStatusCode.Error, ex.Message);
                _logger.LogWarning(ex, "connection error: {ExceptionType}", ex.GetType().Name);
            }
            finally
            {
                if (backend is not null)
                {
                    try { await backend.DisposeAsync().ConfigureAwait(false); }
                    catch (Exception ex) { _logger.LogWarning(ex, "backend dispose failed"); }
                }
                try { tcp.Close(); } catch { }
                ServerMetrics.ActiveConnections.Add(-1);
                _logger.LogInformation("closed");

                if (opened is not null)
                    Tell(OnConnectionClosed, opened);
            }
        }

        /// <summary>
        /// Validates the client cert chain against the CAs this frontend trusts.
        /// </summary>
        /// <remarks>
        /// More than one, because a meter in the field is reached by peers whose
        /// certificates were issued by different people - the operator's own PKI
        /// and a manufacturer's, say - and a trust anchor being replaced is a thing
        /// that happens while both the old and the new one have to work.
        /// </remarks>
        private Boolean ValidateClientCertificate(Object                                 sender,
                                                  X509Certificate?                       cert,
                                                  X509Chain?                             _ignoreSystemChain,
                                                  SslPolicyErrors                        errors,
                                                  IReadOnlyCollection<X509Certificate2>  trustAnchors)
        {

            if (trustAnchors.Count == 0)
            {
                _logger.LogWarning("no trust anchor configured: every client certificate is refused");
                return false;
            }


            if (cert is null)
            {
                _logger.LogWarning("client presented no certificate");
                return false;
            }

            var x = cert as X509Certificate2 ?? X509CertificateLoader.LoadCertificate(cert.Export(X509ContentType.Cert));

            using var chain = new X509Chain
            {
                ChainPolicy = {
                    RevocationMode    = X509RevocationMode.NoCheck,
                    TrustMode         = X509ChainTrustMode.CustomRootTrust,
                    VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority,
                },
            };
            foreach (var anchor in trustAnchors)
                chain.ChainPolicy.CustomTrustStore.Add(anchor);

            if (_ignoreSystemChain is not null)
            {
                foreach (var chainElement in _ignoreSystemChain.ChainElements)
                {
                    if (!chainElement.Certificate.Thumbprint.Equals(x.Thumbprint, StringComparison.OrdinalIgnoreCase))
                        chain.ChainPolicy.ExtraStore.Add(chainElement.Certificate);
                }
            }

            if (!chain.Build(x) ||
                !trustAnchors.Any(anchor => IsAnchoredByTrustedCA(x, chain, anchor)))
            {
                foreach (var s in chain.ChainStatus)
                    _logger.LogWarning("chain status: {Status} {Information}", s.Status, s.StatusInformation?.Trim());
                return false;
            }

            var eku = x.Extensions["2.5.29.37"] as X509EnhancedKeyUsageExtension;
            if (eku is not null && !eku.EnhancedKeyUsages.OfType<System.Security.Cryptography.Oid>()
                    .Any(o => o.Value == "1.3.6.1.5.5.7.3.2"))
            {
                _logger.LogWarning("client cert lacks clientAuth EKU (subject={Subject})", x.Subject);
                return false;
            }

            return true;

        }

        private static Boolean IsAnchoredByTrustedCA(X509Certificate2 peerCertificate,
                                                     X509Chain         chain,
                                                     X509Certificate2  trustedCa)
        {

            if (peerCertificate.IssuerName.RawData.SequenceEqual(trustedCa.SubjectName.RawData))
                return true;

            return chain.ChainElements.
                       Cast<X509ChainElement>().
                       Any(chainElement => chainElement.Certificate.Thumbprint.Equals(trustedCa.Thumbprint, StringComparison.OrdinalIgnoreCase));

        }

        /// <summary>
        /// Serve Modbus over the given stream - an SSH channel, a WebSocket - as
        /// over a Modbus/TLS connection after its handshake: frame by frame, each
        /// request decided by the same policy and handed to a backend of its own,
        /// until the stream ends, falls idle, or the frontend is disposed.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Whoever hands the stream over has decided who is at the other end - a
        /// login of an SSH server or of a WebSocket port - and says which SunSpec
        /// role that is. Asked at every request rather than once, because a login
        /// can be put into another group while it is connected, and what it may do
        /// is what its group says now.
        /// </para>
        /// <para>
        /// The connection is said to be open before the first request is read, and
        /// to be closed when this returns, as one of the port is - see
        /// <see cref="OnConnectionOpened"/>.
        /// </para>
        /// </remarks>
        /// <param name="Stream">The stream the frames come and go over.</param>
        /// <param name="RoleOf">The SunSpec role of the other end now, or null for none.</param>
        /// <param name="Peer">Where the other end is.</param>
        /// <param name="Transport">What the stream goes over: "SSH", "WebSocket".</param>
        /// <param name="Login">The login the other end signed in with.</param>
        /// <param name="CancellationToken">Ends the connection.</param>
        public async Task ServeAsync(Stream             Stream,
                                     Func<String?>      RoleOf,
                                     String             Peer,
                                     String             Transport,
                                     String             Login,
                                     CancellationToken  CancellationToken = default)
        {

            using var linked  = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken, _cts.Token);
            var ct            = linked.Token;
            var connId        = Interlocked.Increment(ref _connectionCounter);

            using var logScope = _logger.BeginScope(new Dictionary<string, object>
            {
                ["connection_id"] = connId,
                ["peer"]          = Peer,
            });

            ServerMetrics.ActiveConnections.Add(1);

            var opened = new ModbusConnectionInfo(
                             connId,
                             Peer,
                             RoleOf(),
                             Login,
                             "",
                             SslProtocols.None,
                             DateTimeOffset.UtcNow,
                             Transport,
                             Login
                         );

            _logger.LogInformation("{Transport} up: login={Login} role={Role}", Transport, Login, opened.Role ?? "(none)");

            IModbusBackend? backend = null;

            Tell(OnConnectionOpened, opened);

            try
            {

                backend = await _backendFactory.CreateAsync(connId, opened.Role, ct).ConfigureAwait(false);

                await PumpModbusAsync(Stream, RoleOf, backend, connId, Peer, ct).ConfigureAwait(false);

            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "connection error: {ExceptionType}", ex.GetType().Name);
            }
            finally
            {

                if (backend is not null)
                {
                    try { await backend.DisposeAsync().ConfigureAwait(false); }
                    catch (Exception ex) { _logger.LogWarning(ex, "backend dispose failed"); }
                }

                ServerMetrics.ActiveConnections.Add(-1);
                _logger.LogInformation("closed");

                Tell(OnConnectionClosed, opened);

            }

        }

        /// <summary>
        /// Read frames in a loop, authorize, dispatch to backend, write responses.
        /// The role is asked anew for every request.
        /// </summary>
        private async Task PumpModbusAsync(Stream             ssl,
                                           Func<String?>      roleOf,
                                           IModbusBackend     backend,
                                           long               connId,
                                           String             peer,
                                           CancellationToken  ct)
        {

            while (!ct.IsCancellationRequested)
            {

                ModbusFrame req;

                // SslStream.ReadTimeout governs synchronous reads only, and this read
                // is asynchronous, so the idle timeout has to come from the token
                // instead. Without it a peer that falls silent without closing - one
                // whose network went away, most often - holds its connection, and the
                // socket under it, until the process ends.
                using var idleCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                idleCts.CancelAfter(_opts.IdleTimeout);

                try {
                    req = await ModbusFrame.ReadAsync(ssl, idleCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (idleCts.IsCancellationRequested && !ct.IsCancellationRequested)
                {
                    _logger.LogInformation("idle for {IdleTimeout}, closing", _opts.IdleTimeout);
                    return;
                }
                catch (EndOfStreamException)
                {
                    return;
                }
                catch (IOException) {
                    return;
                }

                if (req.Pdu.Length == 0)
                {
                    _logger.LogWarning("empty PDU");
                    return;
                }

                var fc   = (ModbusFunctionCodes)req.Pdu[0];
                var role = roleOf();
                byte[] respPdu;
                try
                {
                    respPdu = await DispatchAsync(fc, req, role, backend, connId, peer, ct).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "dispatch error: {ExceptionType}", ex.GetType().Name);
                    respPdu = ModbusPDU.BuildException(fc, ModbusExceptionCode.ServerDeviceFailure);
                    Report(connId, peer, role, req, fc, 0, 0, true, null,
                           ModbusExceptionCode.ServerDeviceFailure, respPdu.Length, TimeSpan.Zero);
                }

                var resp  = new ModbusFrame(req.TransactionId, req.UnitId, respPdu);
                var bytes = resp.ToBytes();

                // SslStream.WriteTimeout is synchronous-only in the same way as its
                // read counterpart. A peer that asks and then stops reading leaves
                // the send buffer full, and this write waits on a window that never
                // opens - so the deadline has to come from the token here as well.
                using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                writeCts.CancelAfter(_opts.WriteTimeout);

                try
                {
                    await ssl.WriteAsync(bytes, writeCts.Token).ConfigureAwait(false);
                    await ssl.FlushAsync(writeCts.Token).       ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (writeCts.IsCancellationRequested && !ct.IsCancellationRequested)
                {
                    _logger.LogWarning("peer stopped reading for {WriteTimeout}, closing", _opts.WriteTimeout);
                    return;
                }

            }

        }

        /// <summary>
        /// Parse the request PDU just enough to evaluate the RBAC policy. If allowed,
        /// hand the original PDU to the backend untouched. Authorization is enforced
        /// here once per request - the backend is intentionally policy-agnostic.
        /// </summary>
        private async Task<byte[]> DispatchAsync(ModbusFunctionCodes  fc,
                                                 ModbusFrame          req,
                                                 String?              role,
                                                 IModbusBackend       backend,
                                                 long                 connId,
                                                 String               peer,
                                                 CancellationToken    ct)
        {

            var fcLabel   = $"0x{(byte)fc:X2}";
            var roleLabel = ServerMetrics.RoleLabel(role);

            // Per-request span for tracing. Cheap when no listener is attached.
            using var activity = Telemetry.ActivitySource.StartActivity(
                                     "mbaps.request",
                                     ActivityKind.Server
                                 );
            activity?.SetTag("modbus.fc",      fcLabel);
            activity?.SetTag("modbus.unit_id", req.UnitId);
            activity?.SetTag("mbaps.role",     roleLabel);

            var sw = Stopwatch.StartNew();
            string decision = "deny";
            try
            {

                var pdu = req.Pdu;

                if (!TryParseAddressRange(fc, pdu, out var addr, out var qty))
                {
                    _logger.LogWarning("malformed PDU: fc={FunctionCode}", fcLabel);
                    activity?.SetStatus(ActivityStatusCode.Error, "malformed PDU");
                    var malformed = ModbusPDU.BuildException(fc, ModbusExceptionCode.IllegalFunction);
                    Report(connId, peer, role, req, fc, 0, 0, false, "malformed PDU",
                           ModbusExceptionCode.IllegalFunction, malformed.Length, sw.Elapsed);
                    return malformed;
                }

                activity?.SetTag("modbus.address",  addr);
                activity?.SetTag("modbus.quantity", qty);

                var d = _authz.Authorize(role, fc, addr, qty);
                if (!d.Allowed)
                {
                    _logger.LogWarning(
                        "RBAC DENY: fc={FunctionCode} addr={Address} qty={Quantity} role={Role} reason={Reason}",
                        fcLabel, addr, qty, role ?? "(none)", d.Reason);
                    ServerMetrics.AuthorizationDenials.Add(1, new TagList
                    {
                        { "role",   roleLabel },
                        { "fc",     fcLabel   },
                        { "reason", d.Reason ?? "?" },
                    });
                    activity?.SetTag("mbaps.deny_reason", d.Reason);
                    activity?.SetStatus(ActivityStatusCode.Error, d.Reason);
                    var denied = ModbusPDU.BuildException(fc, ModbusExceptionCode.IllegalFunction);
                    Report(connId, peer, role, req, fc, addr, qty, false, d.Reason,
                           ModbusExceptionCode.IllegalFunction, denied.Length, sw.Elapsed);
                    return denied;
                }

                decision = "allow";
                _logger.LogDebug("RBAC ALLOW: fc={FunctionCode} addr={Address} qty={Quantity} role={Role}",
                    fcLabel, addr, qty, role ?? "(none)");

                var resp = await backend.ProcessRequestAsync(req.UnitId, pdu, ct).ConfigureAwait(false);

                Report(connId, peer, role, req, fc, addr, qty, true, null,
                       ExceptionCodeOf(resp), resp.Length, sw.Elapsed);

                return resp;

            }
            finally
            {
                sw.Stop();
                var tags = new TagList {
                    { "fc",       fcLabel   },
                    { "role",     roleLabel },
                    { "decision", decision  },
                };
                ServerMetrics.Requests.Add(1, tags);
                ServerMetrics.RequestDuration.Record(sw.Elapsed.TotalSeconds, tags);
            }
        }

        /// <summary>
        /// Tell whoever keeps track of the connections that one began or ended.
        /// </summary>
        private void Tell(Action<ModbusConnectionInfo>?  Handler,
                          ModbusConnectionInfo           Connection)
        {

            if (Handler is null)
                return;

            try
            {
                Handler(Connection);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "a Modbus connection handler threw: {ExceptionType}", ex.GetType().Name);
            }

        }

        /// <summary>
        /// Hand one finished request to whoever is writing them down.
        /// </summary>
        private void Report(long                  connId,
                            String                peer,
                            String?               role,
                            ModbusFrame           req,
                            ModbusFunctionCodes   fc,
                            ushort                addr,
                            ushort                qty,
                            Boolean               allowed,
                            String?               denyReason,
                            ModbusExceptionCode?  exceptionCode,
                            Int32                 responseLength,
                            TimeSpan              duration)
        {

            var handler = OnModbusRequest;

            if (handler is null)
                return;

            try
            {
                handler(
                    new ModbusRequestInfo(
                        DateTimeOffset.UtcNow,
                        connId,
                        peer,
                        role,
                        req.UnitId,
                        req.TransactionId,
                        fc,
                        addr,
                        qty,
                        allowed,
                        denyReason,
                        exceptionCode,
                        responseLength,
                        duration
                    )
                );
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "a Modbus request handler threw: {ExceptionType}", ex.GetType().Name);
            }

        }

        /// <summary>
        /// The exception a response PDU carries, or null when it is an ordinary
        /// answer. Per [MB] a Modbus exception echoes the function code with its
        /// high bit set, and puts the code in the byte after it.
        /// </summary>
        private static ModbusExceptionCode? ExceptionCodeOf(byte[] responsePdu)

            => responsePdu.Length >= 2 && (responsePdu[0] & 0x80) != 0
                   ? (ModbusExceptionCode) responsePdu[1]
                   : null;

        /// <summary>
        /// Pull the (firstAddress, quantity) pair out of a request PDU for FCs the
        /// policy understands. Returns false for malformed PDUs or unsupported FCs;
        /// the caller turns that into Modbus exception 0x01.
        /// </summary>
        private static bool TryParseAddressRange(ModbusFunctionCodes fc, byte[] pdu, out ushort addr, out ushort qty)
        {

            addr = 0; qty = 0;

            switch (fc)
            {
                case ModbusFunctionCodes.ReadHoldingRegisters:
                case ModbusFunctionCodes.ReadInputRegisters:
                case ModbusFunctionCodes.ReadCoils:
                case ModbusFunctionCodes.ReadDiscreteInputs:
                {
                    if (pdu.Length != 5) return false;
                    addr = BinaryPrimitives.ReadUInt16BigEndian(pdu.AsSpan(1, 2));
                    qty  = BinaryPrimitives.ReadUInt16BigEndian(pdu.AsSpan(3, 2));
                    if (qty == 0) return false;
                    return true;
                }

                case ModbusFunctionCodes.WriteSingleRegister:
                case ModbusFunctionCodes.WriteSingleCoil:
                {
                    if (pdu.Length != 5) return false;
                    addr = BinaryPrimitives.ReadUInt16BigEndian(pdu.AsSpan(1, 2));
                    qty  = 1;
                    return true;
                }

                case ModbusFunctionCodes.WriteMultipleRegisters:
                case ModbusFunctionCodes.WriteMultipleCoils:
                {
                    if (pdu.Length < 6) return false;
                    addr = BinaryPrimitives.ReadUInt16BigEndian(pdu.AsSpan(1, 2));
                    qty  = BinaryPrimitives.ReadUInt16BigEndian(pdu.AsSpan(3, 2));
                    var byteCount = pdu[5];
                    if (qty == 0) return false;
                    // Sanity-check the byte-count for register writes (FC10).
                    if (fc == ModbusFunctionCodes.WriteMultipleRegisters &&
                        (byteCount != qty * 2 || pdu.Length != 6 + byteCount))
                        return false;
                    return true;
                }

                case ModbusFunctionCodes.ReadWriteMultipleRegisters:
                {
                    // Bytes: FC | ReadAddr(2) | ReadQty(2) | WriteAddr(2) | WriteQty(2) | ByteCount(1) | data...
                    if (pdu.Length < 10) return false;
                    var rqty = BinaryPrimitives.ReadUInt16BigEndian(pdu.AsSpan(3, 2));
                    var waddr = BinaryPrimitives.ReadUInt16BigEndian(pdu.AsSpan(5, 2));
                    var wqty = BinaryPrimitives.ReadUInt16BigEndian(pdu.AsSpan(7, 2));
                    if (rqty == 0 || wqty == 0) return false;
                    // Authorize on the WRITE address range - more restrictive of the two.
                    addr = waddr;
                    qty  = wqty;
                    return true;
                }

                default:
                    return false;

            }
        }

        /// <summary>
        /// The certificate to show a client that asked for this name, with the
        /// intermediates that lead to it.
        /// </summary>
        private ServerCertificateChain ServerCertificateFor(String? serverName)

            => _serverCertificateSelector is not null
                   ? _serverCertificateSelector(serverName)
                   : SelectBinding(serverName).ServerChain;

        /// <summary>
        /// The TLS context for a chain, built once and kept.
        /// </summary>
        /// <remarks>
        /// offline: true, so that building it never reaches for the network - no
        /// AIA fetch, no CRL, no OCSP. A server that pauses a handshake to
        /// download something is a server somebody can hold still by not
        /// answering.
        ///
        /// A context kept is checked before it is handed out again. The contexts
        /// are kept for every frontend of the process, by the thumbprints of the
        /// chain, while the certificates in them are their callers': one that was
        /// disposed since - its frontend stopped, the certificate replaced or
        /// loaded anew from the same file - leaves a context whose certificate has
        /// no handle any more, and every handshake with it fails with "invalid
        /// handle". Such a context is built again, from the chain asked for now.
        /// Two builds of the same chain at once are alike, so whichever is kept
        /// last does.
        /// </remarks>
        private static SslStreamCertificateContext ContextFor(ServerCertificateChain chain)
        {

            if (_certificateContexts.TryGetValue(chain.CacheKey, out var kept) && IsUsable(kept, chain))
                return kept;

            var built = SslStreamCertificateContext.Create(
                            target:                  chain.Certificate,
                            additionalCertificates:  chain.HasIntermediates ? chain.Intermediates : null,
                            offline:                 true
                        );

            _certificateContexts[chain.CacheKey] = built;

            return built;

        }

        /// <summary>
        /// Whether a context kept can still be shown: its certificate not
        /// disposed, and the one of the chain asked for.
        /// </summary>
        private static Boolean IsUsable(SslStreamCertificateContext  context,
                                        ServerCertificateChain       chain)
        {
            try
            {

                var certificate = context.TargetCertificate;

                return certificate.Handle != IntPtr.Zero &&
                       certificate.HasPrivateKey         &&
                       certificate.Thumbprint == chain.Certificate.Thumbprint;

            }
            catch (CryptographicException)
            {
                // A disposed certificate says so when it is asked anything.
                return false;
            }
        }

        /// <summary>
        /// What a chain is called in a message: the subject of its certificate,
        /// or, where that cannot be read any more - the certificate was disposed -
        /// the thumbprints it is kept by, which are read once, when it is made.
        /// </summary>
        private static String NameOf(ServerCertificateChain chain)
        {
            try
            {
                return chain.Certificate.Subject;
            }
            catch (CryptographicException)
            {
                return chain.CacheKey;
            }
        }

        /// <summary>
        /// Build the TLS contexts of the certificates this frontend knows at start:
        /// the one it shows a client that names no server, and without a selector
        /// also every SNI binding's.
        /// </summary>
        /// <param name="StartupChain">What ServerCertificateFor(null) answered at start.</param>
        /// <remarks>
        /// Ahead of time only, not instead of: a selector is still asked at every
        /// handshake, so a certificate replaced under a running frontend is shown
        /// from the next handshake on, which builds its context then. And a context
        /// that cannot be built here is left to the handshake, which fails for it
        /// as it always did - the warning is all that is added.
        /// </remarks>
        private void PrepareCertificateContexts(ServerCertificateChain StartupChain)
        {

            IEnumerable<ServerCertificateChain> chains = _serverCertificateSelector is null
                                                             ? [ StartupChain, .. _sniBindings.Values.Select(binding => binding.ServerChain) ]
                                                             : [ StartupChain ];

            foreach (var chain in chains)
            {
                try
                {
                    ContextFor(chain);
                }
                catch (Exception e)
                {
                    // Named safely: the certificate that failed may be a disposed one,
                    // which throws when it is asked for its subject as well.
                    _logger.LogWarning(e, "the TLS context of {Certificate} could not be built in advance: {ExceptionType}", NameOf(chain), e.GetType().Name);
                }
            }

        }

        /// <summary>
        /// Whether the TLS context of this chain has been built - for tests.
        /// </summary>
        internal static Boolean HasCertificateContextFor(ServerCertificateChain Chain)

            => _certificateContexts.ContainsKey(Chain.CacheKey);

        /// <summary>
        /// The CAs a client certificate may chain to for this name.
        /// </summary>
        private IReadOnlyCollection<X509Certificate2> TrustAnchorsFor(String? serverName)

            => _clientTrustAnchors is not null
                   ? _clientTrustAnchors()
                   : [SelectBinding(serverName).TrustedCa];

        private CertificateBinding SelectBinding(String? serverName)
        {

            if (!String.IsNullOrWhiteSpace(serverName) &&
                _sniBindings.TryGetValue(NormalizeServerName(serverName), out var binding))
            {
                _logger.LogDebug("selected SNI binding for {ServerName}: server cert={ServerSubject}, client CA={CaSubject}",
                                 serverName,
                                 binding.ServerCertWithKey.Subject,
                                 binding.TrustedCa.Subject);
                return binding;
            }

            return _defaultBinding
                       ?? throw new InvalidOperationException("No certificate binding was loaded: this frontend was given selectors instead, and one of them did not answer.");

        }

        private static CertificateBinding LoadBinding(String? serverName,
                                                      String  serverPfxPath,
                                                      String? serverPfxPassword,
                                                      String  caCertPath)
        {

            return new CertificateBinding(
                       serverName,
                       LoadChain(serverPfxPath, serverPfxPassword),
                       X509CertificateLoader.LoadCertificateFromFile(caCertPath)
                   );

        }

        private static String NormalizeServerName(String serverName)

            => serverName.Trim().TrimEnd('.').ToLowerInvariant();

        /// <summary>
        /// The certificate out of a PKCS#12 file, and whatever else was in there
        /// with it.
        /// </summary>
        /// <remarks>
        /// The whole collection rather than one certificate: a PKCS#12 file that
        /// carries the intermediates is the ordinary way to hand a server its
        /// chain, and reading only the leaf out of it would quietly throw them
        /// away. The leaf is the one with the private key.
        /// </remarks>
        private static ServerCertificateChain LoadChain(string path, string? password)
        {

            var certificates = X509CertificateLoader.LoadPkcs12CollectionFromFile(
                                   path,
                                   password,
                                   X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable
                               );

            var leaf = certificates.Cast<X509Certificate2>().FirstOrDefault(certificate => certificate.HasPrivateKey)
                           ?? throw new InvalidOperationException($"'{path}' holds no certificate with a private key.");

            return new ServerCertificateChain(
                       leaf,
                       certificates.Cast<X509Certificate2>().Where(certificate => certificate.Thumbprint != leaf.Thumbprint)
                   );

        }

        private sealed record CertificateBinding(String?                 ServerName,
                                                 ServerCertificateChain  ServerChain,
                                                 X509Certificate2        TrustedCa)
        {
            public X509Certificate2 ServerCertWithKey => ServerChain.Certificate;
        }

        public void Dispose()
        {
            _cts.Cancel();

            // Only what this frontend loaded itself. Certificates handed over by a
            // selector belong to whoever holds that selector, and are very probably
            // still in use by it.
            _defaultBinding?.ServerCertWithKey.Dispose();
            _defaultBinding?.TrustedCa.Dispose();
            foreach (var binding in _sniBindings.Values)
            {
                binding.ServerCertWithKey.Dispose();
                binding.TrustedCa.Dispose();
            }
            _cts.Dispose();
        }

    }

}
