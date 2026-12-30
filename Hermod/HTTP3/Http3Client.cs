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

using System.Net;
using System.Net.Sockets;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Ech;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Handshake;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP3
{

    /// <summary>
    /// An HTTP/3 request has failed for good (cancelled, rejected, malformed or the connection was
    /// closed). <see cref="IsRetryable"/> indicates whether a repetition on a new connection is safe
    /// (RFC 9114 §5.2: requests rejected via GOAWAY).
    /// </summary>
    public sealed class Http3RequestException(string message, bool isRetryable = false) : Exception(message)
    {
        /// <summary>
        /// The request was provably not processed and may be repeated safely.
        /// </summary>
        public bool IsRetryable { get; } = isRetryable;
    }

    /// <summary>
    /// Task-based facade over <see cref="Http3ClientConnection"/>: owns the UDP socket, runs a
    /// background pump (receiving, timers, sending) and maps requests onto <c>await</c>-able tasks.
    /// The deterministic, transport-agnostic core remains untouched — this class only adds the socket,
    /// concurrency (all core accesses strictly serialised) and the asynchronous API.
    /// For advanced features (datagrams, WebTransport, Extended CONNECT) there are
    /// <see cref="PerformAsync"/>/<see cref="QueryAsync"/>/<see cref="WaitUntilAsync"/>.
    /// </summary>
    public sealed class Http3Client : IAsyncDisposable
    {
        private static readonly TimeSpan TickInterval = TimeSpan.FromMilliseconds(20);

        private readonly string _host;
        private readonly IPPort _port;
        private readonly string _authority;
        private readonly IDNSClient? _dnsClient;
        private readonly TimeProvider _timeProvider;
        private readonly string _serverName;
        private readonly IReadOnlyList<EchConfig>? _echConfigs;
        private readonly Func<IReadOnlyList<EchConfig>?, Http3ClientConnection> _newConnection;
        private Http3ClientConnection _connection;
        private readonly SemaphoreSlim _mutex = new(1, 1);
        private CancellationTokenSource _cts = new(); // the pump's, one for each connection attempt
        private readonly Dictionary<ulong, TaskCompletionSource<Http3Response>> _pending = [];
        private readonly HashSet<ResumptionTicket> _ticketsTaken = [];
        private readonly UdpBatchSender _sender = new();

        private UdpClient? _udp;
        private Task? _pumpTask;
        private bool _disposed;

        /// <param name="resumptionTicket">
        /// A ticket of an earlier connection to this server, from <see cref="TakeResumptionTicketAsync"/>:
        /// the handshake goes without a certificate then (RFC 8446 §2.2). One that has expired, or was
        /// issued for another <paramref name="serverName"/>, is left out, and one the server does not
        /// take costs nothing: both make a full handshake. No request goes out early by this alone, see
        /// <see cref="ConnectAndSendAsync"/>.
        /// </param>
        public Http3Client(string host,
                           IPPort? port = null,
                           CertificateValidationOptions? certificateValidation = null,
                           bool enableDatagrams = false,
                           ulong webTransportMaxSessions = 0,
                           TimeProvider? timeProvider = null,
                           KeyLog? keyLog = null,
                           ServerCertificate? clientCertificate = null,
                           IDNSClient? dnsClient = null,
                           string? serverName = null,
                           IReadOnlyList<EchConfig>? echConfigs = null,
                           bool greaseEch = true,
                           ResumptionTicket? resumptionTicket = null)
        {
            _host = host;
            _port = port ?? IPPort.HTTPS;
            _serverName = serverName ?? host;
            _authority = Authority(_serverName, _port);
            _dnsClient = dnsClient;
            _timeProvider = timeProvider ?? TimeProvider.System;
            _echConfigs = echConfigs;
            // The name the server is asked for (SNI) and its certificate is held to: the host, unless
            // the host is only where the server is found. A connection for each attempt: ECH may take
            // a second one, with the configurations the server handed out (RFC 9849 §6.1.6).
            _newConnection = configs => new Http3ClientConnection(_serverName,
                certificateValidation: certificateValidation,
                enableDatagrams: enableDatagrams,
                webTransportMaxSessions: webTransportMaxSessions,
                timeProvider: _timeProvider,
                resumptionTicket: resumptionTicket, // the attempt of an ECH retry, too: a rejected one did not use it up
                keyLog: keyLog,
                clientCertificate: clientCertificate,
                echConfigs: configs,
                greaseEch: greaseEch);
            _connection = _newConnection(echConfigs);
        }

        /// <summary>
        /// How the connection came to be with Encrypted Client Hello (RFC 9849): the attempts
        /// <see cref="ConnectAsync"/> took, the first one included - a second one with the
        /// configurations a server that did not accept ECH handed out, or without ECH where it has it
        /// disabled (§6.1.6). What became of ECH on the connection that stands is
        /// <see cref="Http3ClientConnection.EchStatus"/> of <see cref="Connection"/>.
        /// </summary>
        public int ConnectionAttempts { get; private set; }

        /// <summary>
        /// The ECHConfigList found in the HTTPS record of the server (RFC 9460 §9, the "ech" SvcParam),
        /// where <see cref="ConnectAsync"/> looked for one: with a DNS client and no configurations
        /// given to the constructor. <c>null</c> where there was none, or none was looked for.
        /// </summary>
        public IReadOnlyList<EchConfig>? DiscoveredEchConfigs { get; private set; }

        /// <summary>
        /// The underlying connection. After <see cref="ConnectAsync"/> the background pump is running —
        /// do NOT access it directly anymore, but via <see cref="PerformAsync"/>/<see cref="QueryAsync"/>
        /// (the pump and the API share the single-threaded core through a mutex).
        /// </summary>
        public Http3ClientConnection Connection => _connection;

        /// <summary>
        /// The local end of the socket, once <see cref="ConnectAsync"/> made it.
        /// </summary>
        public IPEndPoint? LocalEndPoint => _udp?.Client.LocalEndPoint as IPEndPoint;

        /// <summary>
        /// The server's end of the socket, once <see cref="ConnectAsync"/> made it.
        /// </summary>
        public IPEndPoint? RemoteEndPoint => _udp?.Client.RemoteEndPoint as IPEndPoint;

        /// <summary>
        /// Establishes the QUIC/TLS connection (socket, handshake, HTTP/3 initialisation) and starts the
        /// background pump. Throws <see cref="TimeoutException"/> when the handshake is not confirmed
        /// within <paramref name="timeout"/> (default 10 s). A host name is resolved with the DNS client
        /// given to the constructor, never with the resolver of the operating system: an IP address or
        /// "localhost" needs none, and a host name without one is refused with a
        /// <see cref="NameResolutionException"/>.
        /// <para>
        /// Encrypted Client Hello (RFC 9849): without configurations given to the constructor, the
        /// DNS client is asked for the HTTPS record of the server as well, and the ECHConfigList in it
        /// is used (see <see cref="DiscoveredEchConfigs"/>); an empty list given there asks for none.
        /// A server that does not accept ECH is retried once on a new connection to the same address
        /// (§6.1.6): with the configurations it handed out, or - where it handed out none, and so has
        /// ECH disabled - without ECH. A server that turns down the configurations it handed out
        /// itself is not retried again: that fails, as a handshake that fails otherwise does.
        /// </para>
        /// </summary>
        public Task ConnectAsync(TimeSpan? timeout = null, CancellationToken cancellationToken = default)
            => ConnectAsync(null, timeout, cancellationToken);

        /// <summary>
        /// <see cref="ConnectAsync(TimeSpan?, CancellationToken)"/> and <see cref="SendAsync"/> in one: the
        /// request goes out as soon as it can, and the response is returned as soon as it is there.
        /// <para>
        /// With a ticket that allows it that is along with the ClientHello, in 0-RTT packets, and the
        /// response takes one round trip. <b>Anyone who records such a request can send it again</b>
        /// (RFC 8470 §3), which is why it takes this call: use it for requests that do no harm when they
        /// are repeated. One with an unsafe method never goes early, but right after the handshake
        /// (§4). So does every request where there is no such ticket, or the server does not accept
        /// early data.
        /// </para>
        /// <para>
        /// A server that answers 425 (Too Early) gets the request once more, not as early data (§5.2).
        /// <paramref name="timeout"/> is for the handshake, as with <c>ConnectAsync</c>, not for the response.
        /// </para>
        /// </summary>
        public async Task<Http3Response> ConnectAndSendAsync(Http3Request request, TimeSpan? timeout = null,
                                                             CancellationToken cancellationToken = default)
        {
            var first = new FirstRequest(request);
            await ConnectAsync(first, timeout, cancellationToken).ConfigureAwait(false);
            Http3Response response = await ResponseAsync(first.StreamId, first.Response, cancellationToken).ConfigureAwait(false);

            // With the response the 1-RTT keys are in place, so this one cannot go early any more. A 425
            // to a request that did not go early is an answer like any other.
            if (response.Status == 425 && request.Method.IsSafe &&
                await QueryAsync(c => c.EarlyDataAccepted, cancellationToken).ConfigureAwait(false))
                return await SendAsync(request, cancellationToken).ConfigureAwait(false);
            return response;
        }

        /// <summary>
        /// The request of <see cref="ConnectAndSendAsync"/>, on the connection attempt under way.
        /// </summary>
        private sealed class FirstRequest(Http3Request request)
        {
            public Http3Request Request { get; } = request;
            public ulong StreamId { get; set; }
            public TaskCompletionSource<Http3Response> Response { get; set; } = null!;
        }

        private async Task ConnectAsync(FirstRequest? first, TimeSpan? timeout, CancellationToken cancellationToken)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_pumpTask is not null)
                throw new InvalidOperationException("ConnectAsync has already been called.");

            // IPv4 first, as before, for a server listening on IPv4's any address.
            Task<IReadOnlyList<EchConfig>?> discovery = _echConfigs is null
                                                            ? DiscoverEchConfigsAsync(cancellationToken)
                                                            : Task.FromResult<IReadOnlyList<EchConfig>?>(null);
            var addresses = await NameResolution.ResolveAsync(_host, _dnsClient, cancellationToken).ConfigureAwait(false);
            System.Net.IPAddress address = addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
                                        ?? addresses[0];

            if (await discovery.ConfigureAwait(false) is { } discovered)
            {
                DiscoveredEchConfigs = discovered;
                _connection.Dispose();
                _connection = _newConnection(discovered);
            }

            bool retriedWithRetryConfigs = false;
            while (true)
            {
                ConnectionAttempts++;
                string? failure = await HandshakeAsync(address, first, timeout ?? TimeSpan.FromSeconds(10), cancellationToken).ConfigureAwait(false);
                if (failure is null)
                    break;

                // §6.1.6: a server that did not accept ECH, authenticated for the public name, after
                // which this client ended the handshake with ech_required.
                (bool echRequired, IReadOnlyList<EchConfig>? retryConfigs) = await QueryAsync(c =>
                    (c.EchStatus == EchStatus.Rejected &&
                     c.Quic.LocalCloseErrorCode == 0x100UL + (ulong)Quic.Tls.TlsAlert.EchRequired,
                     c.EchRetryConfigs), cancellationToken).ConfigureAwait(false);

                IReadOnlyList<EchConfig>? next;
                if (!echRequired)
                    throw new IOException($"QUIC/TLS handshake with {_host}:{_port} failed: {failure}");
                else if (retryConfigs is not { Count: > 0 })
                    next = null;                            // ECH disabled: "SHOULD retry ... with ECH disabled"
                else if (!retriedWithRetryConfigs)
                {
                    next = retryConfigs;                    // "SHOULD retry ... using the retry configurations"
                    retriedWithRetryConfigs = true;
                }
                else                                        // "SHOULD NOT accept retry_config in response to a connection
                    throw new IOException(                  //  initiated in response to a retry_config"
                        $"QUIC/TLS handshake with {_host}:{_port} failed: the server did not accept the ECH configurations it handed out itself.");

                await StopAttemptAsync().ConfigureAwait(false);
                _connection = _newConnection(next);
            }
            if (first is null)
                await PerformAsync(c => c.InitializeHttp3(), cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// One handshake of <see cref="ConnectAsync"/>: a socket to the address, the pump, and the
        /// wait. <c>null</c> once it is confirmed; why not, where the connection was closed. A first
        /// request goes along, and its response ends the wait, too: it says that the handshake is
        /// complete, and is there a round trip before the confirmation.
        /// </summary>
        private async Task<string?> HandshakeAsync(System.Net.IPAddress address, FirstRequest? first, TimeSpan timeout,
                                                   CancellationToken cancellationToken)
        {
            _udp = new UdpClient(address.AddressFamily);
            DisableIcmpUnreachableException(_udp);
            _udp.Connect(new IPEndPoint(address, _port.ToInt32()));

            await _mutex.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                _connection.Start();
                if (first is not null)
                {
                    _connection.InitializeHttp3();
                    first.Response = new TaskCompletionSource<Http3Response>(TaskCreationOptions.RunContinuationsAsynchronously);
                    // Nobody awaits the one of an attempt that is given up.
                    _ = first.Response.Task.ContinueWith(static task => _ = task.Exception, CancellationToken.None,
                                                         TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                                                         TaskScheduler.Default);
                    first.StreamId = _connection.SendRequest(first.Request);
                    _pending[first.StreamId] = first.Response;
                }
                FlushLocked();
            }
            finally { _mutex.Release(); }

            _pumpTask = Task.Run(PumpLoopAsync, CancellationToken.None);

            // A handshake that fails closes the connection: that is not waited out, and it says why.
            using (var wait = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                Task<bool> settled = WaitUntilAsync(c => c.HandshakeConfirmed || c.IsClosing || c.IsDraining || c.IsClosed,
                                                    timeout, wait.Token);
                if (first is not null)
                {
                    await Task.WhenAny(settled, first.Response.Task).ConfigureAwait(false);
                    if (first.Response.Task.IsCompletedSuccessfully)
                    {
                        wait.Cancel();
                        await ((Task) settled).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                        return null;
                    }
                }
                if (!await settled.ConfigureAwait(false))
                    throw new TimeoutException($"QUIC/TLS handshake with {_host}:{_port} not completed.");
            }

            if (await QueryAsync(c => c.HandshakeConfirmed, cancellationToken).ConfigureAwait(false))
                return null;
            return await QueryAsync(c => c.LocalCloseReason is { Length: > 0 } local
                                             ? local
                                             : c.PeerCloseFrame is { } peer
                                                   ? $"the server closed the connection: {peer.ReasonPhrase} (error {peer.ErrorCode})"
                                                   : "the connection was closed",
                                    cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// Ends a connection attempt that failed: its pump, its socket - its CONNECTION_CLOSE went out
        /// with the datagrams the pump sent last - and the connection itself.
        /// </summary>
        private async Task StopAttemptAsync()
        {
            _cts.Cancel();
            if (_pumpTask is { } pump)
                try { await pump.ConfigureAwait(false); } catch { /* pump shutdown */ }
            _pumpTask = null;
            _pending.Clear(); // a first request goes out anew with the next attempt
            _cts.Dispose();
            _cts = new CancellationTokenSource();
            _udp?.Dispose();
            _udp = null;
            _connection.Dispose();
        }

        /// <summary>
        /// The ECHConfigList of the server's HTTPS record (RFC 9460 §9; the "ech" SvcParam, key 5):
        /// asked of the DNS client - for the name the server is asked for, at
        /// <c>_port._https.name</c> where the port is not 443 (§9.1) - of the ServiceMode records
        /// whose target is that very name, the first by priority with a configuration this client can
        /// use. <c>null</c> without a DNS client, for an address or "localhost", and where the DNS
        /// gives none or fails: the connection goes on without ECH then.
        /// </summary>
        private async Task<IReadOnlyList<EchConfig>?> DiscoverEchConfigsAsync(CancellationToken cancellationToken)
        {
            if (_dnsClient is null || NameResolution.TryLiteral(_serverName, out _))
                return null;

            string origin = _serverName.Trim().TrimEnd('.');
            string name = _port == IPPort.HTTPS ? origin : $"_{_port.ToInt32()}._https.{origin}";
            if (!DNSServiceName.TryParse(name, out DNSServiceName? queryName, out _))
                return null;

            DNSInfo answer;
            try
            {
                answer = await _dnsClient.Query(queryName, [DNSResourceRecordTypes.HTTPS],
                                                CancellationToken: cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                return null;
            }

            foreach (HTTPS record in answer.Answers.OfType<HTTPS>()
                                                   .Where(record => record.Priority > 0 && TargetsOrigin(record.TargetName, origin))
                                                   .OrderBy(record => record.Priority))
            {
                if (record.SVCParameters.FirstOrDefault(parameter => parameter.Key == EchSvcParamKey).Value is { } list &&
                    EchConfigList.TryParse(list, out List<EchConfig> configs) &&
                    EchConfigList.SelectUsable(configs) is not null)
                    return configs;
            }
            return null;
        }

        /// <summary>
        /// The SvcParamKey of the ECHConfigList in SVCB and HTTPS records.
        /// </summary>
        private const ushort EchSvcParamKey = 5;

        /// <summary>
        /// Whether a ServiceMode record's target is the origin itself: "." (RFC 9460 §2.5.2) or its
        /// very name. The configuration of another target is that target's, at its own addresses.
        /// </summary>
        private static bool TargetsOrigin(DomainName target, string origin)
        {
            string name = target.FullName.TrimEnd('.');
            return name.Length == 0 || string.Equals(name, origin, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Windows reports an ICMP "port unreachable" as a SocketException on the UDP socket — disable
        /// that for a client socket so the pump does not fail on a (still) dead server port.
        /// </summary>
        private static void DisableIcmpUnreachableException(UdpClient udp)
        {
            if (!OperatingSystem.IsWindows())
                return;
            const int SIO_UDP_CONNRESET = unchecked((int)0x9800000C);
            udp.Client.IOControl(SIO_UDP_CONNRESET, [0, 0, 0, 0], null);
        }

        /// <summary>
        /// Sends a request and returns the complete response. On cancellation via
        /// <paramref name="cancellationToken"/> the request is annulled via RESET_STREAM/STOP_SENDING
        /// (RFC 9114 §4.1.1); final failures throw <see cref="Http3RequestException"/>.
        /// </summary>
        public async Task<Http3Response> SendAsync(Http3Request request, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var tcs = new TaskCompletionSource<Http3Response>(TaskCreationOptions.RunContinuationsAsynchronously);
            ulong streamId;

            await _mutex.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                streamId = _connection.SendRequest(request);
                _pending[streamId] = tcs;
                FlushLocked();
            }
            finally { _mutex.Release(); }

            return await ResponseAsync(streamId, tcs, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// Waits for the response; on cancellation the request is annulled.
        /// </summary>
        private async Task<Http3Response> ResponseAsync(ulong streamId, TaskCompletionSource<Http3Response> tcs,
                                                        CancellationToken cancellationToken)
        {
            var registration = cancellationToken.Register(() => _ = CancelRequestAsync(streamId, tcs));
            await using (registration.ConfigureAwait(false))
                return await tcs.Task.ConfigureAwait(false);
        }

        /// <summary>
        /// A ticket for the next connection to this server, for the constructor of its client; <c>null</c>
        /// where none is there within <paramref name="timeout"/> (default 1 s): a server sends them after
        /// the handshake, if at all. It comes with the server's SETTINGS, which 0-RTT needs (RFC 9114
        /// §7.2.4.2). Each ticket is handed out once, as a client SHOULD NOT use one for several
        /// connections: it would make them linkable (RFC 8446 §C.4), and our own server takes it once.
        /// </summary>
        public async Task<ResumptionTicket?> TakeResumptionTicketAsync(TimeSpan? timeout = null, CancellationToken cancellationToken = default)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            ResumptionTicket? taken = null;
            bool Take(Http3ClientConnection connection)
            {
                taken = connection.NewSessionTickets.LastOrDefault(ticket => ticket.ApplicationState is not null && !_ticketsTaken.Contains(ticket));
                return taken is not null && _ticketsTaken.Add(taken);
            }
            if (!await QueryAsync(Take, cancellationToken).ConfigureAwait(false))
                await WaitUntilAsync(Take, timeout ?? TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
            return taken;
        }

        /// <summary>
        /// The :authority of the requests built here (RFC 9114 §4.3.1): the name the server is asked
        /// for and its certificate is held to - not the host, where that is only where the server is
        /// found: "the :authority ... MUST identify the server's origin", and a server that is reached
        /// by its address will not take its address for it. The port goes with it unless it is the
        /// default one of https (RFC 9110 §4.2.2, §7.2); an IPv6 literal goes in brackets (RFC 3986 §3.2.2).
        /// </summary>
        internal static string Authority(string serverName, IPPort port)
        {
            string host = System.Net.IPAddress.TryParse(serverName, out System.Net.IPAddress? address) &&
                          address.AddressFamily == AddressFamily.InterNetworkV6 &&
                          !serverName.StartsWith('[')
                              ? $"[{serverName}]"
                              : serverName;
            return port == IPPort.HTTPS ? host : $"{host}:{port.ToInt32()}";
        }

        /// <summary>
        /// Convenient GET request.
        /// </summary>
        public Task<Http3Response> GetAsync(string path = "/", CancellationToken cancellationToken = default)
            => SendAsync(Http3Request.Get(_authority, path), cancellationToken);

        /// <summary>
        /// Convenient POST request with a body.
        /// </summary>
        public Task<Http3Response> PostAsync(string path, byte[] body,
                                             string contentType = "application/octet-stream",
                                             CancellationToken cancellationToken = default)
            => SendAsync(Http3Request.Post(_authority, path, body, contentType), cancellationToken);

        /// <summary>
        /// Executes an action serialised on the connection (e.g. sending a datagram, opening
        /// WebTransport) and flushes pending QUIC datagrams afterwards.
        /// </summary>
        public async Task PerformAsync(Action<Http3ClientConnection> action, CancellationToken cancellationToken = default)
        {
            await _mutex.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                action(_connection);
                FlushLocked();
            }
            finally { _mutex.Release(); }
        }

        /// <summary>
        /// Reads a value from the connection, serialised.
        /// </summary>
        public async Task<T> QueryAsync<T>(Func<Http3ClientConnection, T> query, CancellationToken cancellationToken = default)
        {
            await _mutex.WaitAsync(cancellationToken).ConfigureAwait(false);
            try { return query(_connection); }
            finally { _mutex.Release(); }
        }

        /// <summary>
        /// Waits (polling, the pump keeps working meanwhile) until the condition holds;
        /// <c>false</c> when <paramref name="timeout"/> expires.
        /// </summary>
        public async Task<bool> WaitUntilAsync(Func<Http3ClientConnection, bool> condition, TimeSpan timeout,
                                               CancellationToken cancellationToken = default)
        {
            long start = _timeProvider.GetTimestamp();
            while (_timeProvider.GetElapsedTime(start) < timeout)
            {
                if (await QueryAsync(condition, cancellationToken).ConfigureAwait(false))
                    return true;
                await Task.Delay(TimeSpan.FromMilliseconds(10), _timeProvider, cancellationToken).ConfigureAwait(false);
            }
            return false;
        }

        /// <summary>
        /// Closes the connection properly (CONNECTION_CLOSE with H3_NO_ERROR) and gives the peer a
        /// moment to receive the close packet.
        /// </summary>
        public async Task CloseAsync(CancellationToken cancellationToken = default)
        {
            if (_disposed || _pumpTask is null)
                return;
            await PerformAsync(c => c.CloseGracefully(), cancellationToken).ConfigureAwait(false);
            await Task.Delay(TimeSpan.FromMilliseconds(50), _timeProvider, cancellationToken).ConfigureAwait(false); // still deliver the close packet
        }

        // ---- Pump -----------------------------------------------------------------------------

        /// <summary>
        /// Upper bound on datagrams processed under one lock hold. Keeps a burst from starving the API
        /// calls that share the mutex, while still amortising the async machinery over many packets.
        /// </summary>
        private const int MaxDatagramsPerBatch = 64;

        private async Task PumpLoopAsync()
        {
            Task<UdpReceiveResult>? receive = null;
            while (!_cts.IsCancellationRequested)
            {
                try
                {
                    receive ??= _udp!.ReceiveAsync(_cts.Token).AsTask();

                    if (!receive.IsCompleted)
                    {
                        // Wait for a datagram OR the tick — and CANCEL the timer afterwards. Leaving it
                        // to expire would abandon one timer per loop pass, i.e. thousands during a
                        // download.
                        using var tick = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
                        await Task.WhenAny(receive, Task.Delay(TickInterval, _timeProvider, tick.Token)).ConfigureAwait(false);
                        tick.Cancel();
                    }

                    UdpReceiveResult? first = null;
                    if (receive.IsCompletedSuccessfully)
                    {
                        first = receive.Result;
                        receive = null;
                    }

                    await _mutex.WaitAsync(_cts.Token).ConfigureAwait(false);
                    try
                    {
                        if (first is { } result)
                        {
                            _connection.ProcessDatagram(result.Buffer);

                            // Drain whatever else is already queued on the socket in the SAME lock hold.
                            // One datagram per await cycle would cost a full async round trip plus a
                            // lock acquisition per packet — the dominant cost during a download.
                            // No async receive is outstanding here, so the synchronous read is safe.
                            for (int batched = 1; batched < MaxDatagramsPerBatch && _udp!.Available > 0; batched++)
                            {
                                IPEndPoint? from = null;
                                _connection.ProcessDatagram(_udp.Receive(ref from));
                            }
                        }
                        _connection.CheckTimeouts();
                        FlushLocked();
                        CompleteFinishedRequestsLocked();
                    }
                    finally { _mutex.Release(); }
                }
                catch (OperationCanceledException) { break; }
                catch (ObjectDisposedException) { break; }
                catch (SocketException) { receive = null; } // e.g. ICMP on non-Windows — keep pumping
            }
        }

        /// <summary>
        /// Sends CONNECTION_CLOSE before the socket goes away (RFC 9000 §10.2, RFC 9114 §5.2 with
        /// H3_NO_ERROR). Without it the client just vanishes: the server keeps the connection, its
        /// streams and its flow-control state until the idle timeout — 30 s by default — and its loss
        /// recovery keeps retransmitting at a port nobody is listening on. That storm of undeliverable
        /// packets is what starved the server before the ICMP guard was added; the guard makes the
        /// server survive rude peers, this makes us not be one.
        /// <para>
        /// Strictly best-effort and bounded: a dispose must not hang because a socket is already dead or
        /// the pump is wedged. Whatever fails here is exactly the situation the peer's idle timeout
        /// exists for.
        /// </para>
        /// </summary>
        private async Task SayGoodbyeAsync()
        {
            try
            {
                if (!await _mutex.WaitAsync(TimeSpan.FromMilliseconds(250)).ConfigureAwait(false))
                    return; // the pump is busy — leave it to the peer's idle timeout
                try
                {
                    if (_udp is null || _connection.IsClosing)
                        return;
                    _connection.CloseGracefully();
                    FlushLocked(); // the CONNECTION_CLOSE packet itself
                }
                finally { _mutex.Release(); }
            }
            catch (ObjectDisposedException) { }
            catch (SocketException) { }
        }

        private void FlushLocked()
        {
            if (_udp is null)
                return;
            // Connected socket (remote = null) ⇒ Send; on Linux bundled via GSO (RFC-neutral, syscalls only).
            _sender.Send(_udp.Client, _connection.GetDatagramsToSend(), remote: null);
        }

        /// <summary>
        /// Completes the tasks of all requests whose outcome is settled (response present or failed for
        /// good); with a closed connection, all outstanding requests fail.
        /// </summary>
        private void CompleteFinishedRequestsLocked()
        {
            if (_pending.Count == 0)
                return;
            foreach ((ulong id, TaskCompletionSource<Http3Response> tcs) in _pending.ToArray())
            {
                if (_connection.TryGetResponse(id, out Http3Response? response))
                    tcs.TrySetResult(response!);
                else if (_connection.IsRequestRejected(id))
                    tcs.TrySetException(new Http3RequestException(
                        "The request was rejected via GOAWAY (RFC 9114 §5.2) — repeatable on a new connection.", isRetryable: true));
                else if (_connection.IsResponseMalformed(id))
                    tcs.TrySetException(new Http3RequestException("The response was malformed and was discarded (RFC 9114 §4.1.2)."));
                else if (_connection.IsResponseTooLarge(id))
                    tcs.TrySetException(new Http3RequestException("The response headers exceed our MAX_FIELD_SECTION_SIZE (RFC 9114 §4.2.2)."));
                else if (_connection.IsRequestCancelled(id))
                    tcs.TrySetException(new Http3RequestException("The request was cancelled (RFC 9114 §4.1.1)."));
                else
                    continue;
                _connection.ForgetRequest(id); // settled: the connection need not keep it any more
                _pending.Remove(id);
            }

            if (_connection.IsClosing || _connection.IsDraining || _connection.IsIdleTimedOut)
            {
                foreach (TaskCompletionSource<Http3Response> tcs in _pending.Values)
                    tcs.TrySetException(new Http3RequestException("The connection was closed."));
                _pending.Clear();
            }
        }

        private async Task CancelRequestAsync(ulong streamId, TaskCompletionSource<Http3Response> tcs)
        {
            try
            {
                await _mutex.WaitAsync().ConfigureAwait(false);
                try
                {
                    if (_pending.Remove(streamId))
                    {
                        _connection.ForgetRequest(streamId); // cancels it first, §4.1.1: RESET_STREAM + STOP_SENDING
                        FlushLocked();
                    }
                }
                finally { _mutex.Release(); }
            }
            catch (ObjectDisposedException) { }
            tcs.TrySetCanceled();
        }

        public async ValueTask DisposeAsync()
        {
            if (_disposed)
                return;
            _disposed = true;

            await SayGoodbyeAsync().ConfigureAwait(false);

            _cts.Cancel();
            if (_pumpTask is { } pump)
                try { await pump.ConfigureAwait(false); } catch { /* pump shutdown */ }
            foreach (TaskCompletionSource<Http3Response> tcs in _pending.Values)
                tcs.TrySetException(new Http3RequestException("The client was closed."));
            _pending.Clear();
            _udp?.Dispose();
            _connection.Dispose();
            _cts.Dispose();
            _mutex.Dispose();
        }
    }

}
