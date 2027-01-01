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

using System.IO.Pipelines;
using System.Buffers;
using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Threading.Channels;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.SFTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Server
{

    using IPAddress = System.Net.IPAddress;

    /// <summary>
    /// Asked once a client has signed in, with the whole session: null lets it in, a reason refuses it -
    /// see <see cref="SshServerOptions.AuthorizeSession"/>.
    /// </summary>
    /// <param name="Session">Who signed in, how, with which key, from where and to where.</param>
    /// <param name="CancellationToken">Fires when the connection ends, or the server stops.</param>
    public delegate ValueTask<String?> SshSessionAuthorizer(SshSessionInfo     Session,
                                                            CancellationToken  CancellationToken);


    /// <summary>
    /// Asked for every connection as soon as it is accepted, before a byte is sent: null goes on with the
    /// handshake, a reason closes the connection - see <see cref="SshServerOptions.AuthorizeConnection"/>.
    /// </summary>
    /// <param name="Peer">Where the connection comes from, or null where the socket could not tell.</param>
    /// <param name="Local">Which of this machine's addresses it reached, or null where the socket could not tell.</param>
    public delegate String? SshConnectionAuthorizer(IPSocket?  Peer,
                                                    IPSocket?  Local);


    /// <summary>
    /// Options for a high-level <see cref="SshServer"/>: the host keys, the authenticator, an exec handler,
    /// the port-forwarding policy and an optional typed audit sink.
    /// </summary>
    public sealed record SshServerOptions
    {
        /// <summary>
        /// The host keys offered during the handshake: the client's choice of algorithm picks the key -
        /// the first one that signs it - so a client that knows only one of them (an RSA key from
        /// <c>known_hosts</c>, a certificate) still gets that one. Certificates supported.
        /// </summary>
        public required IReadOnlyList<ISshHostKey>  HostKeys          { get; init; }

        /// <summary>
        /// The user authenticator (public keys / certificates / password / 2FA).
        /// </summary>
        public required ISshUserAuthenticator       Authenticator     { get; init; }

        /// <summary>
        /// Asked for every connection as soon as it is accepted, before the version exchange, so before
        /// this server has sent a byte. It is told where the connection comes from and which of this
        /// machine's addresses it reached. Null goes on with the handshake. A reason closes the
        /// connection without a word: the refusal is audited with that reason, and the client sees a
        /// connection that closed rather than an SSH server, with neither its version nor its host key.
        /// </summary>
        /// <remarks>
        /// For what an address alone decides, such as an access list. A client turned away here learns
        /// nothing of this server. One turned away by <see cref="AuthorizeSession"/> has already seen its
        /// version and host key, and has signed in. A refused connection does not count against the
        /// <see cref="SshServerLimits"/>. The authorizer is asked in the loop that accepts connections,
        /// so it has to answer at once: a lookup, not a question to another server. An authorizer that
        /// fails refuses, as an unanswered question must not count as a yes.
        /// </remarks>
        public SshConnectionAuthorizer?             AuthorizeConnection  { get; init; }

        /// <summary>
        /// Asked once a client has signed in, before it may open anything - with the whole session: who,
        /// how, with which key, from where, and to which of this machine's addresses. Null lets it in; a
        /// reason refuses it: the refusal is audited with that reason, and the client is disconnected
        /// with a plain "not permitted", which tells it nothing of the rules it met.
        /// </summary>
        /// <remarks>
        /// For what the authenticator cannot decide, because it is asked before the session is known:
        /// a key good from one network and not from another, an account that may not sign in on the
        /// address a device network is reached by. An authorizer that fails refuses, as an unanswered
        /// question must not count as a yes.
        /// </remarks>
        public SshSessionAuthorizer?                AuthorizeSession  { get; init; }

        /// <summary>
        /// Handles <c>exec</c> sessions, and <c>shell</c> sessions where there is no
        /// <see cref="ShellHandler"/>; when there is neither and no SFTP, session channels are refused.
        /// </summary>
        public SshExecHandler?                      ExecHandler       { get; init; }

        /// <summary>
        /// Handles interactive <c>shell</c> sessions: a conversation with the client for as long as the
        /// handler runs, with its terminal's size and signals as they come. When null, a shell request goes
        /// to the <see cref="ExecHandler"/>, as it always did.
        /// </summary>
        public SshShellHandler?                     ShellHandler      { get; init; }

        /// <summary>
        /// The environment variables a client may set for a shell with <c>env</c>, as sshd's
        /// <c>AcceptEnv</c> names them: <c>*</c> and <c>?</c> as wildcards, case-sensitive - for example
        /// <c>["LANG", "LC_*"]</c>. Empty (the default) refuses every one, as sshd does unless told
        /// otherwise; each refusal is audited.
        /// </summary>
        public IReadOnlyList<String>                AcceptEnv         { get; init; } = [];

        /// <summary>
        /// Enables the <c>sftp</c> subsystem over the given file system; when null, SFTP is refused.
        /// </summary>
        public ISftpFileSystem?                     SftpFileSystem    { get; init; }

        /// <summary>
        /// Optional SFTP access profile (least-privilege gating).
        /// </summary>
        public SshAccessProfile?                    SftpProfile       { get; init; }

        /// <summary>
        /// Optional SFTP quotas / bandwidth limits.
        /// </summary>
        public SftpLimits?                          SftpLimits        { get; init; }

        /// <summary>
        /// Serves the <c>sftp</c> subsystem session by session: asked when a session requests it, with who
        /// signed in, it answers what that session sees - its own file system, profile, limits and end - or
        /// null, and the request is refused and audited as one that is not served. Where it is set,
        /// <see cref="SftpFileSystem"/>, <see cref="SftpProfile"/> and <see cref="SftpLimits"/> are not used.
        /// </summary>
        /// <remarks>
        /// For a server whose accounts may each see something else: one file system for everybody cannot
        /// tell them apart.
        /// </remarks>
        public SftpSessionFactory?                  SftpSessions      { get; init; }

        /// <summary>
        /// Serves subsystems besides <c>sftp</c>, session by session: asked when a session requests one,
        /// with who signed in and the name asked for, it answers how to serve it - or null, and the request
        /// is refused and audited as one that is not served. <c>sftp</c> stays with the SFTP options above.
        /// </summary>
        /// <remarks>
        /// The handler is given the session and its channel, and the server closes the channel once the
        /// handler returns - see <see cref="SshSubsystemContext"/>.
        /// </remarks>
        public SshSubsystemFactory?                 Subsystems        { get; init; }

        /// <summary>
        /// Serves destinations of <c>direct-tcpip</c> channels that are the application's rather than the
        /// network's - <c>ssh -J operator@csms operator@CP001</c>, where the server takes "CP001" to a tunnel
        /// to that station. Asked before any port forwarding: a destination it answers for is no port
        /// forwarding, and one it answers null for is one as before - see <see cref="SshDestinationFactory"/>.
        /// </summary>
        public SshDestinationFactory?               Destinations      { get; init; }

        /// <summary>
        /// The port-forwarding policy (default: off).
        /// </summary>
        public ForwardingPolicy                     ForwardingPolicy  { get; init; } = ForwardingPolicy.None;

        /// <summary>
        /// Resolves a forwarding target's hostname to addresses; by default with <see cref="DNSClient"/>.
        /// Asked once a tunnel: the addresses the policy allowed are the ones connected to.
        /// </summary>
        public SshAddressResolver?                  AddressResolver   { get; init; }

        /// <summary>
        /// The DNS client a forwarding target's host name is resolved with, where there is no
        /// <see cref="AddressResolver"/>. Without either, a forward reaches IP addresses and "localhost" only:
        /// the resolver of the operating system is never asked.
        /// </summary>
        public DNS.IDNSClient?                      DNSClient         { get; init; }

        /// <summary>
        /// An optional typed audit-event sink. Every event of a connection carries the connection's id and
        /// its peer.
        /// </summary>
        /// <remarks>
        /// Nothing is granted that it failed to record: where it throws, nobody signs in, no command,
        /// shell, subsystem or forwarding starts, and no file is opened or changed over SFTP - see
        /// <see cref="ISshAuditSink.WriteAsync"/>. A client decides how much it does over SFTP, and so how
        /// much is recorded: two events an operation, and a third for every file it closes. With a
        /// <see cref="BoundedAuditSink"/> in front of it, the server goes on and the losses are counted.
        /// </remarks>
        public ISshAuditSink?                       AuditSink         { get; init; }

        /// <summary>
        /// Advertise all <see cref="HostKeys"/> to authenticated clients via
        /// <c>hostkeys-00@openssh.com</c>, and answer the matching proof challenges — the server half of
        /// OpenSSH's <c>UpdateHostKeys</c>, which lets a host key be rotated without clients tripping
        /// their host-key warning. Enabled by default; harmless for clients that ignore it.
        /// </summary>
        public Boolean                              AdvertiseHostKeys { get; init; } = true;

        /// <summary>
        /// Refuse a client that does not signal strict KEX (<c>kex-strict-c-v00@openssh.com</c>), the
        /// protection against Terrapin (CVE-2023-48795): its connection ends after the first key exchange,
        /// before it may authenticate, and the audit sink hears of it. Off by default, so that a client
        /// older than OpenSSH 9.6 can still sign in; strict KEX is used whenever the client signals it
        /// either way.
        /// </summary>
        public Boolean                              RequireStrictKex  { get; init; }

        /// <summary>
        /// The limits this server enforces: <see cref="SshServerLimits.MaxAuthTries"/>,
        /// <see cref="SshServerLimits.LoginGraceTime"/>, <see cref="SshServerLimits.MaxSessions"/>,
        /// <see cref="SshServerLimits.MaxConnections"/>, <see cref="SshServerLimits.MaxUnauthenticated"/>,
        /// <see cref="SshServerLimits.MaxUnauthenticatedPerAddress"/> and, where an interval is set, the
        /// <c>ClientAlive</c> probes, <see cref="SshServerLimits.MaxPacketSize"/> and
        /// <see cref="SshServerLimits.IdleTimeout"/>.
        /// </summary>
        public SshServerLimits                      Limits            { get; init; } = new ();

        /// <summary>
        /// When an authenticated connection renews its keys by itself (default 1 GiB / 1 h, RFC 4253 §9),
        /// or null to rekey only when the client asks. Each rekey is audited as a <c>RekeyedEvent</c>.
        /// </summary>
        public SshRekeyLimits?                      RekeyLimits       { get; init; } = SshRekeyLimits.Default;

        /// <summary>
        /// How long a stopping server gives its sessions to end by themselves - a shell to say goodbye -
        /// before it closes their connections (default 5 s).
        /// </summary>
        public TimeSpan                             ShutdownGracePeriod  { get; init; } = TimeSpan.FromSeconds(5);
    }


    /// <summary>
    /// A high-level SSH server over the connection multiplexer: it accepts connections, authenticates, and
    /// per connection multiplexes session channels (dispatched to the shell or exec handler),
    /// <c>direct-tcpip</c> tunnels (ACL-gated) and remote (<c>-R</c>) forwards — all concurrent on the one
    /// connection.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Stopping it is orderly: no connection is accepted any more, every session is told through the token
    /// its handler was given - a shell can say goodbye on a channel that is still open - and every
    /// connection whose sessions have ended is closed with a DISCONNECT that says why. What has not ended
    /// after <see cref="SshServerOptions.ShutdownGracePeriod"/> is closed regardless.
    /// </para>
    /// <para>
    /// A client that goes away is not a protocol error. One that closed its connection - with a DISCONNECT
    /// or without one - is recorded as having gone, and only a client that sent something malformed, or
    /// failed to authenticate, is sent a DISCONNECT saying "protocol error", and the audit sink the reason.
    /// </para>
    /// </remarks>
    public sealed class SshServer : IAsyncDisposable
    {

        #region (class) Connection

        /// <summary>
        /// What one connection has: its id, its peer, its audit context, its session count, and an end of
        /// its own.
        /// </summary>
        private sealed class Connection(Int64              Id,
                                        IPSocket?          Peer,
                                        IPSocket?          Local,
                                        String             Address,
                                        SshAuditContext?   Audit,
                                        CancellationToken  ServerToken) : IDisposable
        {

            public Int64                    Id        { get; } = Id;
            public String                   IdText    { get; } = Id.ToString();
            public IPSocket?                Peer      { get; } = Peer;
            public IPSocket?                Local     { get; } = Local;
            /// <summary>
            /// What it is counted against - see <see cref="CountedAs"/>.
            /// </summary>
            public String                   Address   { get; } = Address;
            public SshAuditContext?         Audit     { get; } = Audit;
            public CancellationTokenSource  Ending    { get; } = CancellationTokenSource.CreateLinkedTokenSource(ServerToken);
            public Int32                    Sessions;
            public Int32                    DirectTcpIp;

            /// <summary>
            /// The tunnels asked for and not yet answered: a name is resolved, a target connected to.
            /// </summary>
            public readonly ConcurrentDictionary<Task, Boolean> Answering = new ();

            /// <summary>
            /// The SFTP sessions being served, which say what became of the files left open when they end.
            /// </summary>
            public readonly ConcurrentDictionary<Task, Boolean> ServingSftp = new ();
            public Int32                    Authenticated;

            public void Dispose()
                => Ending.Dispose();

        }

        #endregion

        #region Data

        private readonly SshServerOptions                     options;
        private readonly ConcurrentDictionary<Int64, Task>    connections                = new ();
        private readonly ConcurrentDictionary<String, Int32>  unauthenticatedPerAddress  = new ();
        private readonly Lock                                 counting                   = new ();
        private          SshTcpListener?                      listener;
        private          CancellationTokenSource?             cts;
        private readonly CancellationTokenSource              stopping                   = new ();
        private          Task                                 acceptLoop                 = Task.CompletedTask;
        private          Int64                                nextConnectionId;
        private          Int32                                unauthenticated;
        private          Int32                                disposed;

        #endregion

        #region Properties

        /// <summary>
        /// The bound endpoint (after <see cref="StartAsync"/>).
        /// </summary>
        public IPSocket LocalEndPoint => listener!.LocalEndPoint;

        /// <summary>
        /// How many connections are open now, authenticated or not.
        /// </summary>
        public Int32    ConnectionCount
            => connections.Count;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a server with the given options (call <see cref="StartAsync"/> to bind and listen).
        /// </summary>
        public SshServer(SshServerOptions Options)
        {

            // A limit that could not be enforced must not be accepted as if it were.
            if (Options.Limits.MaxPacketSize is < SshServerLimits.MinimumMaxPacketSize or > SshPacketFraming.MaxPacketLength)
                throw new ArgumentOutOfRangeException(nameof(Options),
                                                      Options.Limits.MaxPacketSize,
                                                      $"{nameof(SshServerLimits.MaxPacketSize)} must lie between {SshServerLimits.MinimumMaxPacketSize} (RFC 4253 §6.1) and {SshPacketFraming.MaxPacketLength}.");

            this.options = Options;

        }

        #endregion


        #region StartAsync(Endpoint, CancellationToken)

        /// <summary>
        /// Bind the listener and start accepting connections. A port that cannot be had is thrown - as the
        /// <see cref="SocketException"/> the operating system said - before anything is accepted.
        /// </summary>
        public ValueTask StartAsync(IPSocket Endpoint, CancellationToken CancellationToken = default)
        {
            listener   = SshTcpListener.Start(Endpoint);
            cts        = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            acceptLoop = Task.Run(() => AcceptLoopAsync(cts.Token));
            return ValueTask.CompletedTask;
        }

        /// <summary>
        /// Start accepting connections on a socket somebody else bound and made listen - systemd, which
        /// hands a service the sockets of its .socket unit when it starts it (socket activation). The
        /// socket stays its giver's: a stop stops accepting on it, and leaves it open.
        /// </summary>
        /// <param name="ListeningSocket">A TCP socket, bound to an IP address and listening.</param>
        /// <param name="CancellationToken">An optional token to stop accepting.</param>
        public ValueTask StartAsync(Socket ListeningSocket, CancellationToken CancellationToken = default)
        {
            listener   = SshTcpListener.On(ListeningSocket);
            cts        = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            acceptLoop = Task.Run(() => AcceptLoopAsync(cts.Token));
            return ValueTask.CompletedTask;
        }

        #endregion


        #region (private) AcceptLoopAsync(CancellationToken)

        private async Task AcceptLoopAsync(CancellationToken CancellationToken)
        {

            // An accept waiting is ended by a stop as well: closing the socket
            // ended it before, but a socket handed over (StartAsync(Socket)) is
            // not closed, and would keep a stop waiting for the next client.
            using var acceptCancellation = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken, stopping.Token);

            while (!CancellationToken.IsCancellationRequested && !stopping.IsCancellationRequested)
            {

                IDuplexPipe  pipe;
                IPSocket?    peer;
                IPSocket?    local;

                try
                {
                    (pipe, peer, local) = await listener!.AcceptWithEndpointsAsync(acceptCancellation.Token).ConfigureAwait(false);
                }
                catch (Exception) when (CancellationToken.IsCancellationRequested || stopping.IsCancellationRequested)
                {
                    return;
                }
                catch (ObjectDisposedException)
                {
                    return;
                }
                catch (Exception exception)
                {

                    // One connection that could not be accepted - reset before it was, say - is no reason
                    // to accept no other: this loop used to end at the first, and silently.
                    await EmitAsync(Audit(null, null), new LimitExceededEvent(DateTimeOffset.UtcNow, "accept", $"{exception.GetType().Name}: {exception.Message}")).ConfigureAwait(false);

                    try
                    {
                        await Task.Delay(100, CancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }

                    continue;

                }

                await TakeAsync(pipe, peer, local, CancellationToken).ConfigureAwait(false);

            }
        }

        #endregion

        #region (private) TakeAsync(Pipe, Peer, Local, ServerToken)

        /// <summary>
        /// Take a connection, however it came - accepted on the port, or handed in -: ask whether it may
        /// come, count it against the limits, and run it. The running connection, or null where it was
        /// turned away and closed.
        /// </summary>
        private async Task<Task?> TakeAsync(IDuplexPipe        pipe,
                                            IPSocket?          peer,
                                            IPSocket?          local,
                                            CancellationToken  ServerToken)
        {

            var address  = AddressOf(peer);

            // Before anything is sent, and before the connection counts against the limits: a client
            // turned away by where it comes from learns nothing of this server, not even that it is one.
            if (options.AuthorizeConnection is SshConnectionAuthorizer authorizeConnection)
            {

                String? refusal;

                try
                {
                    refusal = authorizeConnection(peer, local);
                }
                catch (Exception exception)
                {
                    refusal = $"the server could not decide: {exception.Message}";
                }

                if (refusal is not null)
                {
                    await EmitAsync(Audit(null, peer), new PolicyDeniedEvent(DateTimeOffset.UtcNow, "connection", address, refusal)).ConfigureAwait(false);
                    await CloseAsync(pipe).ConfigureAwait(false);
                    return null;
                }

            }

            // An IPv6 address by its /64, which its host picks any of at will.
            var counted  = CountedAs(peer);
            var refused  = Admit(counted);

            if (refused is not null)
            {
                await EmitAsync(Audit(null, peer), new LimitExceededEvent(DateTimeOffset.UtcNow, "connections", refused)).ConfigureAwait(false);
                await CloseAsync(pipe).ConfigureAwait(false);
                return null;
            }

            var id          = Interlocked.Increment(ref nextConnectionId);
            var connection  = new Connection(id, peer, local, counted, Audit(id.ToString(), peer), ServerToken);

            // Registered before it runs, so that a connection that ends at once is removed after it
            // was added and not before.
            var registered  = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var running     = Task.Run(async () => {
                                  await registered.Task.ConfigureAwait(false);
                                  await HandleConnectionAsync(connection, pipe).ConfigureAwait(false);
                              });

            connections[id] = running;
            registered.SetResult();

            return running;

        }

        #endregion

        #region ServeAsync(Pipe, Peer = null, Local = null, CancellationToken = default)

        /// <summary>
        /// Serve one connection that is there already - one handed in by a WebSocket endpoint
        /// (<see cref="SshWebSocketEndpoint"/>), or one this end opened itself
        /// (<see cref="ConnectOut"/>) - as though it had been accepted on the port: the same
        /// authorization of where it comes from, the same limits, the same audit. A server
        /// that serves connections only this way need not be started.
        /// </summary>
        /// <param name="Pipe">The connection.</param>
        /// <param name="Peer">Where the other end is, as far as it is known - for the authorization, the limits per address and the audit.</param>
        /// <param name="Local">Where this end is.</param>
        /// <param name="CancellationToken">Ends the connection where it is cancelled.</param>
        /// <returns>Done once the connection has ended - at once where it was turned away.</returns>
        public async Task ServeAsync(IDuplexPipe        Pipe,
                                     IPSocket?          Peer               = null,
                                     IPSocket?          Local              = null,
                                     CancellationToken  CancellationToken  = default)
        {

            if (Volatile.Read(ref disposed) != 0)
            {
                await CloseAsync(Pipe).ConfigureAwait(false);
                throw new ObjectDisposedException(nameof(SshServer));
            }

            Peer  ??= (Pipe as DuplexPipe)?.RemoteSocket;
            Local ??= (Pipe as DuplexPipe)?.LocalSocket;

            using var serving = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken,
                                                                                cts?.Token ?? CancellationToken.None);

            var running = await TakeAsync(Pipe, Peer, Local, serving.Token).ConfigureAwait(false);

            if (running is not null)
                await running.ConfigureAwait(false);

        }

        #endregion

        #region ConnectOut(WebSocket, CancellationToken = default)

        /// <summary>
        /// Be an SSH server over a WebSocket this end opens itself - as a charging station
        /// is that may only connect out, through a firewall or a proxy that lets nothing out but
        /// HTTPS, and is reached by its back end that way (<see cref="SshOverWebSocket"/>).
        /// The WebSocket client stays its caller's to dispose of.
        /// </summary>
        /// <param name="WebSocket">The WebSocket client, not connected yet.</param>
        /// <param name="CancellationToken">Ends the connection where it is cancelled.</param>
        /// <returns>Done once the connection has ended.</returns>
        /// <exception cref="SshWebSocketException">The server did not take the upgrade to SSH over WebSocket.</exception>
        public async Task ConnectOut(SshWebSocketClient  WebSocket,
                                     CancellationToken   CancellationToken = default)
        {

            var pipe = await WebSocket.OpenAsync(CancellationToken).ConfigureAwait(false);

            await ServeAsync(pipe, pipe.RemoteSocket, pipe.LocalSocket, CancellationToken).ConfigureAwait(false);

        }

        #endregion

        #region (private) Admit(Address) / Authenticated(Connection)

        /// <summary>
        /// Count a connection from the given address in - or say which limit it would exceed.
        /// </summary>
        private String? Admit(String Address)
        {

            var limits = options.Limits;

            lock (counting)
            {

                if (connections.Count >= limits.MaxConnections)
                    return $"{limits.MaxConnections} connection(s) are open";

                if (unauthenticated >= limits.MaxUnauthenticated)
                    return $"{limits.MaxUnauthenticated} connection(s) have not authenticated yet";

                if (unauthenticatedPerAddress.GetValueOrDefault(Address) >= limits.MaxUnauthenticatedPerAddress)
                    return $"{limits.MaxUnauthenticatedPerAddress} connection(s) from {Address} have not authenticated yet";

                unauthenticated++;
                unauthenticatedPerAddress[Address] = unauthenticatedPerAddress.GetValueOrDefault(Address) + 1;

                return null;

            }

        }

        /// <summary>
        /// The connection is no longer one that has not authenticated: it did, or it ended. Once.
        /// </summary>
        private void Authenticated(Connection Connection)
        {

            if (Interlocked.Exchange(ref Connection.Authenticated, 1) != 0)
                return;

            lock (counting)
            {

                unauthenticated--;

                var left = unauthenticatedPerAddress.GetValueOrDefault(Connection.Address) - 1;

                if (left > 0)
                    unauthenticatedPerAddress[Connection.Address] = left;
                else
                    unauthenticatedPerAddress.TryRemove(Connection.Address, out _);

            }

        }

        #endregion

        #region (private) HandleConnectionAsync(Connection, Pipe)

        private async Task HandleConnectionAsync(Connection   Connection,
                                                 IDuplexPipe  Pipe)
        {

            var audit             = Connection.Audit;
            var token             = Connection.Ending.Token;
            SshTransport? transport = null;

            await EmitAsync(audit, new ConnectionOpenedEvent(DateTimeOffset.UtcNow)).ConfigureAwait(false);

            try
            {

                SshAuthResult auth;

                // The handshake and the authentication within the grace time, or not at all: a client that
                // connects and says nothing would otherwise hold its slot for ever.
                using (var grace = CancellationTokenSource.CreateLinkedTokenSource(token, stopping.Token))
                {

                    grace.CancelAfter(options.Limits.LoginGraceTime);

                    try
                    {

                        transport = await SshTransport.ServerHandshakeAsync(Pipe,
                                                                            options.HostKeys,
                                                                            MaxPacketLength:    options.Limits.MaxPacketSize,
                                                                            RequireStrictKex:   options.RequireStrictKex,
                                                                            CancellationToken:  grace.Token).ConfigureAwait(false);

                        if (transport.PeerIdentification is SshIdentificationString client)
                            await EmitAsync(audit, new VersionExchangedEvent(DateTimeOffset.UtcNow, SshIdentificationString.Default.ToString(), client.ToString())).ConfigureAwait(false);

                        // What we actually agreed on is the first thing anyone asks when a connection misbehaves.
                        var negotiated = transport.Algorithms;
                        await EmitAsync(audit, new KexCompletedEvent(DateTimeOffset.UtcNow,
                                                                     negotiated.KeyExchange,
                                                                     negotiated.CipherClientToServer,
                                                                     negotiated.MacClientToServer,
                                                                     negotiated.HostKey,
                                                                     negotiated.KeyExchange.Contains("mlkem",   StringComparison.Ordinal) ||
                                                                     negotiated.KeyExchange.Contains("sntrup",  StringComparison.Ordinal),
                                                                     negotiated.StrictKex)).ConfigureAwait(false);

                        auth = await UserAuthentication.ServerAuthenticateAsync(transport,
                                                                                options.Authenticator,
                                                                                MaxAuthTries:       options.Limits.MaxAuthTries,
                                                                                AuditSink:          audit,
                                                                                Client:             Connection.Peer?.IPAddress.ToDotNet(),
                                                                                CancellationToken:  grace.Token).ConfigureAwait(false);

                    }
                    catch (OperationCanceledException) when (stopping.IsCancellationRequested && !token.IsCancellationRequested)
                    {
                        // Somebody not yet in has nothing to say goodbye to: the server stopping ends the
                        // handshake at once.
                        await SendDisconnectAsync(transport, DisconnectReason.ByApplication, "the server is shutting down").ConfigureAwait(false);
                        await EmitAsync(audit, new DisconnectedEvent(DateTimeOffset.UtcNow, (UInt32) DisconnectReason.ByApplication, "the server is shutting down")).ConfigureAwait(false);
                        return;
                    }
                    catch (OperationCanceledException) when (grace.IsCancellationRequested && !token.IsCancellationRequested)
                    {
                        await EmitAsync(audit, new LimitExceededEvent(DateTimeOffset.UtcNow, "login grace time", $"not authenticated within {options.Limits.LoginGraceTime.TotalSeconds:0} s")).ConfigureAwait(false);
                        await SendDisconnectAsync(transport, DisconnectReason.ByApplication, "authentication took too long").ConfigureAwait(false);
                        return;
                    }

                }

                Authenticated(Connection);

                // A source-address certificate may only be used from the addresses the CA named. The check
                // belongs here rather than in the validator: only the server knows where the client
                // actually connected from. An undeterminable peer address counts as a mismatch — a
                // restriction that cannot be evaluated must not be treated as satisfied.
                if (!auth.Restrictions.AllowsSource(Connection.Peer?.IPAddress.ToDotNet()))
                {

                    await EmitAsync(audit, new AuthenticationFailedEvent(DateTimeOffset.UtcNow, auth.Username, 0)).ConfigureAwait(false);

                    // Say so rather than dropping the connection silently: the client learns at once that
                    // its credential is not valid from here, instead of hanging until a timeout.
                    await SendDisconnectAsync(transport, DisconnectReason.NoMoreAuthMethodsAvailable, "this credential is not permitted from your address").ConfigureAwait(false);
                    return;

                }

                var session = new SshSessionInfo(
                                  Connection.IdText,
                                  auth.Username,
                                  auth.Method,
                                  auth.PublicKeyBlob,
                                  Connection.Peer,
                                  Connection.Local ?? listener?.LocalEndPoint,
                                  transport.PeerIdentification,
                                  auth.Restrictions
                              ) {
                                  Exporter = transport.Exporter
                              };

                // What the authenticator could not decide without the session: whether this one may
                // come in, from where it came and to where.
                if (options.AuthorizeSession is SshSessionAuthorizer authorize)
                {

                    String? refusal;

                    try
                    {
                        refusal = await authorize(session, token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (token.IsCancellationRequested)
                    {
                        return;
                    }
                    catch (Exception exception)
                    {
                        refusal = $"the server could not decide: {exception.Message}";
                    }

                    if (refusal is not null)
                    {
                        await EmitAsync(audit, new PolicyDeniedEvent(DateTimeOffset.UtcNow, "session", auth.Username.ToString(), refusal)).ConfigureAwait(false);
                        await SendDisconnectAsync(transport, DisconnectReason.NoMoreAuthMethodsAvailable, "not permitted").ConfigureAwait(false);
                        return;
                    }

                }

                var mux = new SshChannelMultiplexer(transport) {
                              RekeyLimits = options.RekeyLimits
                          };
                await using var muxScope = mux.ConfigureAwait(false);

                transport.Rekeyed = count => _ = EmitAsync(audit, new RekeyedEvent(DateTimeOffset.UtcNow, count)).AsTask();

                mux.ChannelAcceptor   = info => AcceptChannelAsync(info, Connection);

                mux.ChannelResponder  = info => info.ChannelType == "direct-tcpip"
                                                    ? AnswerTunnel(info, session, Connection)
                                                    : ValueTask.FromResult<Func<SshMuxChannel, Task>?>(null);

                // no-port-forwarding / restrict and a certificate without permit-port-forwarding narrow -R
                // exactly as they narrow -L in AcceptChannelAsync: the stricter side wins.
                SshRemoteForwarding.ServeRemoteForwards(mux,
                                                        options.ForwardingPolicy,
                                                        audit,
                                                        auth.Restrictions.AllowPortForwarding,
                                                        token);

                if (options.AdvertiseHostKeys)
                {

                    SshHostKeyRotation.ServeHostKeyProofs(mux, options.HostKeys);

                    // Advertise every host key we hold, so clients can learn a rotated-in key before the old
                    // one is retired. This must go out BEFORE the dispatch loop starts (sshd sends
                    // notify_hostkeys before entering its connection loop for the same reason): the
                    // announcement then precedes our channel-open confirmation on the wire, so an OpenSSH
                    // client challenges the unknown keys before it issues exec — and the sequential
                    // dispatch loop answers the challenge before the exec can run. Announced after Start(),
                    // the proof reply races the exec's exit-status/close, and a client running a
                    // short-lived command can disconnect before the reply — silently never updating its
                    // known_hosts.
                    await SshHostKeyRotation.AnnounceAsync(mux, options.HostKeys, token).ConfigureAwait(false);

                }

                mux.Start();

                var probing  = options.Limits.ClientAliveInterval is TimeSpan interval
                                   ? ProbeAsync(mux, interval, options.Limits.ClientAliveCountMax, Connection)
                                   : Task.CompletedTask;

                var watching = options.Limits.IdleTimeout is TimeSpan idle
                                   ? WatchIdleAsync(mux, transport, idle, Connection)
                                   : Task.CompletedTask;

                var serving  = new ConcurrentDictionary<SshMuxChannel, Task>();
                var gone     = await AcceptChannelsAsync(mux, session, serving, Connection).ConfigureAwait(false);

                if (gone)
                    await EmitAsync(audit, new DisconnectedEvent(DateTimeOffset.UtcNow, (UInt32) DisconnectReason.ByApplication, "the client closed the connection")).ConfigureAwait(false);

                else
                {

                    // Stopping: the sessions have been told, and are given the grace period to end - a
                    // shell to say goodbye. Then the client is told why the connection ends.
                    try
                    {
                        await Task.WhenAll(serving.Values).WaitAsync(options.ShutdownGracePeriod, token).ConfigureAwait(false);
                    }
                    catch
                    { }

                    await SendDisconnectAsync(transport, DisconnectReason.ByApplication, "the server is shutting down", mux).ConfigureAwait(false);
                    await EmitAsync(audit, new DisconnectedEvent(DateTimeOffset.UtcNow, (UInt32) DisconnectReason.ByApplication, "the server is shutting down")).ConfigureAwait(false);

                }

                await Connection.Ending.CancelAsync().ConfigureAwait(false);

                try
                {
                    await probing.ConfigureAwait(false);
                }
                catch
                { }

                try
                {
                    await watching.ConfigureAwait(false);
                }
                catch
                { }

            }
            catch (SshAuditException exception)
            {

                // Whoever this is authenticated, and must not be told otherwise - only that it is no use now.
                await SendDisconnectAsync(transport, DisconnectReason.ServiceNotAvailable, "nobody can sign in at the moment").ConfigureAwait(false);

                await EmitAsync(audit, new DisconnectedEvent(DateTimeOffset.UtcNow,
                                                             (UInt32) DisconnectReason.ServiceNotAvailable,
                                                             exception.Message)).ConfigureAwait(false);

            }
            catch (Exception exception) when (IsConnectionLost(exception))
            {

                // The client went - closed its window, lost its network, or stopped answering - and that
                // is not a protocol error, whatever the bytes it left behind look like.
                await EmitAsync(audit, new DisconnectedEvent(DateTimeOffset.UtcNow,
                                                             (UInt32) DisconnectReason.ConnectionLost,
                                                             Innermost(exception).Message)).ConfigureAwait(false);

            }
            catch (Exception exception)
            {

                // Never leave the peer waiting. Anything reaching here — a malformed packet, a failed
                // negotiation, a failed authentication — used to be swallowed silently while the connection
                // stayed open, so the client hung until its own timeout and we leaked the socket. The peer
                // gets a protocol-level goodbye with a deliberately generic reason (it is not necessarily
                // authenticated, so it learns nothing about our internals) while the detail goes to the
                // audit sink, where an operator can actually see it.
                await SendDisconnectAsync(transport, DisconnectReason.ProtocolError, "protocol error").ConfigureAwait(false);

                await EmitAsync(audit, new DisconnectedEvent(DateTimeOffset.UtcNow,
                                                             (UInt32) DisconnectReason.ProtocolError,
                                                             $"{exception.GetType().Name}: {exception.Message}")).ConfigureAwait(false);

            }
            finally
            {

                Authenticated(Connection);

                // However the connection ended: a client that was lost, rather than leaving, would otherwise
                // leave behind what runs until this is cancelled - the ports it had the server listen on
                // (ssh -R) for as long as the process lives. What an application's handler does on being
                // cancelled may throw, and is no reason to keep the connection.
                try
                {
                    await Connection.Ending.CancelAsync().ConfigureAwait(false);
                }
                catch
                { }

                // The tunnels under way and the SFTP sessions end with that, and say so in the audit before
                // the connection does.
                try
                {
                    await Task.WhenAll([ .. Connection.Answering.Keys, .. Connection.ServingSftp.Keys ]).WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false);
                }
                catch
                { }

                // The pipe owns the socket and closes it on completion — without this the connection would
                // linger for as long as the process lives. Where there is a transport, it completes the
                // writer, after the send in flight is done with it: completed under a window adjust or a
                // DISCONNECT, its buffers went back to the pool every connection rents from while still
                // being written into.
                if (transport is not null)
                {
                    await transport.CloseOutputAsync().ConfigureAwait(false);
                    transport.Dispose();
                    try { await Pipe.Input.CompleteAsync().ConfigureAwait(false); } catch { }
                }
                else
                    await CloseAsync(Pipe).ConfigureAwait(false);

                await EmitAsync(audit, new ConnectionClosedEvent(DateTimeOffset.UtcNow)).ConfigureAwait(false);

                connections.TryRemove(Connection.Id, out _);

                Connection.Dispose();

            }

        }

        #endregion

        #region (private) AcceptChannelsAsync(Mux, Session, Serving, Connection)

        /// <summary>
        /// Serve the channels the client opens until it goes - true - or the server is stopping - false.
        /// </summary>
        private async Task<Boolean> AcceptChannelsAsync(SshChannelMultiplexer                      Mux,
                                                        SshSessionInfo                             Session,
                                                        ConcurrentDictionary<SshMuxChannel, Task>  Serving,
                                                        Connection                                 Connection)
        {

            var       token        = Connection.Ending.Token;
            using var acceptingCts = CancellationTokenSource.CreateLinkedTokenSource(token, stopping.Token);

            while (true)
            {

                SshMuxChannel channel;

                try
                {
                    channel = await Mux.AcceptChannelAsync(acceptingCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (stopping.IsCancellationRequested && !token.IsCancellationRequested)
                {
                    // The server is stopping gracefully — let the caller drain open sessions.
                    return false;
                }
                catch (ChannelClosedException closed) when (closed.InnerException is null)
                {
                    // The client said goodbye with a DISCONNECT.
                    return true;
                }
                catch (ChannelClosedException closed)
                {
                    // The connection failed: the multiplexer completed its queue with why.
                    System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(closed.InnerException!).Throw();
                    throw;
                }

                if (channel.ChannelType == "session")
                {

                    // The channel alone gives nothing: what is asked for on it is recorded before it is given.
                    await EmitAsync(Connection.Audit, new ChannelOpenedEvent(DateTimeOffset.UtcNow, channel.ChannelType)).ConfigureAwait(false);

                    var served = ServeSessionAsync(channel, Session, Connection, token);

                    Serving[channel] = served;

                    _ = served.ContinueWith(_ => {
                            Serving.TryRemove(channel, out var __);
                            Interlocked.Decrement(ref Connection.Sessions);
                        }, TaskScheduler.Default);

                }

            }

        }

        #endregion

        #region (private) AcceptChannelAsync(Info, Connection)

        private async ValueTask<Boolean> AcceptChannelAsync(SshChannelOpenInfo  Info,
                                                            Connection          Connection)
        {

            if (stopping.IsCancellationRequested)
                return false;

            if (Info.ChannelType == "session")
            {

                if (options.ExecHandler is null && options.ShellHandler is null && options.SftpFileSystem is null && options.SftpSessions is null && options.Subsystems is null)
                    return false;

                if (Interlocked.Increment(ref Connection.Sessions) > options.Limits.MaxSessions)
                {
                    Interlocked.Decrement(ref Connection.Sessions);
                    await EmitAsync(Connection.Audit, new LimitExceededEvent(DateTimeOffset.UtcNow, "sessions", $"{options.Limits.MaxSessions} session(s) are open on this connection")).ConfigureAwait(false);
                    return false;
                }

                return true;

            }

            // A channel type nobody serves leaves a trace too, as forwarding that is off does - x11,
            // auth-agent@openssh.com and agent-connect, which a client has no business opening here, or
            // anything else: an operator should find what was asked for and turned away in the log.
            await EmitAsync(Connection.Audit, new PolicyDeniedEvent(DateTimeOffset.UtcNow, "channel", Info.ChannelType, "not served")).ConfigureAwait(false);

            return false;

        }

        #endregion

        #region (private) AnswerTunnel(Info, Session, Connection)

        /// <summary>
        /// How long the name of a tunnel's target may take to resolve, or a destination factory to answer.
        /// </summary>
        private static readonly TimeSpan TunnelResolveTimeout  = TimeSpan.FromSeconds(5);

        /// <summary>
        /// How long the target of a tunnel may take to be connected to.
        /// </summary>
        private static readonly TimeSpan TunnelConnectTimeout  = TimeSpan.FromSeconds(15);

        /// <summary>
        /// Answer a <c>direct-tcpip</c> channel, and keep the answer in mind until it is there: the end of
        /// the connection waits for it.
        /// </summary>
        private ValueTask<Func<SshMuxChannel, Task>?> AnswerTunnel(SshChannelOpenInfo  Info,
                                                                   SshSessionInfo      Session,
                                                                   Connection          Connection)
        {

            var answer = AnswerTunnelAsync(Info, Session, Connection, Connection.Ending.Token).AsTask();

            if (!answer.IsCompleted)
            {
                Connection.Answering[answer] = true;
                _ = answer.ContinueWith(_ => Connection.Answering.TryRemove(answer, out var __), TaskScheduler.Default);
            }

            return new ValueTask<Func<SshMuxChannel, Task>?>(answer);

        }

        /// <summary>
        /// Decide on a tunnel, record it, connect to its target, and only then answer how to serve it: what
        /// cannot be reached is refused as sshd refuses it, with "connect failed", rather than opened and
        /// closed at once.
        /// </summary>
        /// <exception cref="SshChannelOpenException">The tunnel is refused, or its target cannot be reached.</exception>
        private async ValueTask<Func<SshMuxChannel, Task>?> AnswerTunnelAsync(SshChannelOpenInfo  Info,
                                                                              SshSessionInfo      Session,
                                                                              Connection          Connection,
                                                                              CancellationToken   Ending)
        {

            static SshChannelOpenException Prohibited()
                => new (SshChannelOpenException.AdministrativelyProhibited, "administratively prohibited");

            async ValueTask<SshChannelOpenException> Denied(String Target, String Reason)
            {
                await EmitAsync(Connection.Audit, new PolicyDeniedEvent(DateTimeOffset.UtcNow, "direct-tcpip", Target, Reason)).ConfigureAwait(false);
                return Prohibited();
            }

            // no-port-forwarding / restrict on the authorizing entry narrows the server's own policy;
            // the stricter of the two always wins.
            async ValueTask MayForward()
            {

                if (!Session.Restrictions.AllowPortForwarding)
                    throw await Denied(DirectTcpIpTarget(Info.TypeData), "no port forwarding for this credential").ConfigureAwait(false);

                if (options.ForwardingPolicy.DirectTcpIp is null)
                    throw await Denied("", "forwarding is off").ConfigureAwait(false);

            }

            if (stopping.IsCancellationRequested)
                throw Prohibited();

            // A destination of the application's is asked for first, and is no port forwarding where it answers.
            if (options.Destinations is null)
                await MayForward().ConfigureAwait(false);

            if (Interlocked.Increment(ref Connection.DirectTcpIp) > options.Limits.MaxDirectTcpIp)
            {
                Interlocked.Decrement(ref Connection.DirectTcpIp);
                await EmitAsync(Connection.Audit, new LimitExceededEvent(DateTimeOffset.UtcNow, "direct-tcpip", $"{options.Limits.MaxDirectTcpIp} forwarding channel(s) are open on this connection")).ConfigureAwait(false);
                throw Prohibited();
            }

            try
            {

                var (host, port)  = ParseDirectTcpIp(Info.TypeData);
                var target        = $"{host}:{port}";

                if (options.Destinations is SshDestinationFactory destinations)
                {

                    SshDestinationHandler? handler;

                    using var askingCts = CancellationTokenSource.CreateLinkedTokenSource(Ending);
                    askingCts.CancelAfter(TunnelResolveTimeout);

                    try
                    {
                        handler = await destinations(Session, host, port, askingCts.Token).ConfigureAwait(false);
                    }
                    catch (Exception e)
                    {

                        // Where the connection has ended, nothing was refused.
                        if (Ending.IsCancellationRequested)
                            throw Prohibited();

                        throw await Denied(target, e.Message).ConfigureAwait(false);

                    }

                    if (handler is not null)
                    {

                        if (!await GrantTunnelAsync(Connection, target, Ending).ConfigureAwait(false))
                            throw Prohibited();

                        await EmitAsync(Connection.Audit, new ChannelOpenedEvent(DateTimeOffset.UtcNow, "direct-tcpip") { Target = target }).ConfigureAwait(false);

                        return channel => CountedAsync(ServeDestinationAsync(channel, Session, handler, Ending));

                    }

                    await MayForward().ConfigureAwait(false);

                }

                // Resolved ONCE, and exactly what the policy allows is connected to. Checking one resolution
                // and then connecting to a second lets an attacker-controlled name return an allowed address
                // for the check and a forbidden one for the connection (DNS rebinding), which is precisely
                // what AllowsAll's caller contract forbids.
                IReadOnlyList<IPAddress> addresses;

                using var resolveCts = CancellationTokenSource.CreateLinkedTokenSource(Ending);
                resolveCts.CancelAfter(TunnelResolveTimeout);

                // A target that cannot be resolved is refused as one the policy does not allow: whoever may
                // not reach a name need not learn whether it exists.
                try
                {
                    addresses = await ResolveAsync(host, resolveCts.Token).ConfigureAwait(false);
                }
                catch (Exception e) when (e is SshNameResolutionException or OperationCanceledException)
                {

                    // Where the connection has ended, nothing was refused.
                    if (Ending.IsCancellationRequested)
                        throw Prohibited();

                    throw await Denied(target, e is SshNameResolutionException ? e.Message : "the name was not resolved in time").ConfigureAwait(false);

                }

                if (!options.ForwardingPolicy.DirectTcpIp!.AllowsAll(addresses, port, host))
                    throw await Denied(target, "not allowed by the forwarding policy").ConfigureAwait(false);

                // Before the target is connected to: that alone tells the client something, and must not
                // happen unrecorded.
                if (!await GrantTunnelAsync(Connection, target, Ending).ConfigureAwait(false))
                    throw Prohibited();

                var socket = await ConnectTunnelAsync(addresses, port, target, Connection, Ending).ConfigureAwait(false);

                await EmitAsync(Connection.Audit, new ChannelOpenedEvent(DateTimeOffset.UtcNow, "direct-tcpip") { Target = target }).ConfigureAwait(false);

                return channel => CountedAsync(SshTcpRelay.RelayAsync(channel, socket, Ending));

            }
            catch
            {
                Interlocked.Decrement(ref Connection.DirectTcpIp);
                throw;
            }

            async Task CountedAsync(Task Served)
            {
                try
                {
                    await Served.ConfigureAwait(false);
                }
                finally
                {
                    Interlocked.Decrement(ref Connection.DirectTcpIp);
                }
            }

        }

        #endregion

        #region (private) ConnectTunnelAsync(Addresses, Port, Target, Connection, Ending)

        /// <summary>
        /// Connect to the target of a tunnel: to each of its addresses in turn, until one answers. Why none
        /// did is for the audit alone.
        /// </summary>
        /// <exception cref="SshChannelOpenException">The target cannot be reached.</exception>
        private async Task<Socket> ConnectTunnelAsync(IReadOnlyList<IPAddress>  Addresses,
                                                      IPPort                    Port,
                                                      String                    Target,
                                                      Connection                Connection,
                                                      CancellationToken         Ending)
        {

            using var connectCts  = CancellationTokenSource.CreateLinkedTokenSource(Ending, stopping.Token);
            connectCts.CancelAfter(TunnelConnectTimeout);

            var socket            = new Socket(SocketType.Stream, ProtocolType.Tcp);

            try
            {
                SshTcp.ConfigureConnectedSocket(socket);
                await socket.ConnectAsync([.. Addresses], Port.ToInt32(), connectCts.Token).ConfigureAwait(false);
                return socket;
            }
            catch (Exception exception)
            {

                socket.Dispose();

                var reason = exception switch {
                                 SocketException socketException                                   => socketException.SocketErrorCode.ToString(),
                                 OperationCanceledException when Ending.  IsCancellationRequested  => "the connection ended",
                                 OperationCanceledException when stopping.IsCancellationRequested  => "the server is stopping",
                                 OperationCanceledException                                        => $"not connected within {TunnelConnectTimeout.TotalSeconds} seconds",
                                 _                                                                 => exception.Message
                             };

                await EmitAsync(Connection.Audit, new TunnelFailedEvent(DateTimeOffset.UtcNow, Target, reason)).ConfigureAwait(false);

                throw new SshChannelOpenException(SshChannelOpenException.ConnectFailed, "connect failed");

            }

        }

        #endregion

        #region (private) GrantTunnelAsync(Connection, Target, CancellationToken)

        /// <summary>
        /// Record a tunnel the client may have. One that cannot be recorded is refused.
        /// </summary>
        private static async ValueTask<Boolean> GrantTunnelAsync(Connection         Connection,
                                                                 String             Target,
                                                                 CancellationToken  CancellationToken)

            => await SshAudit.GrantAsync(Connection.Audit,
                                         new TunnelRequestedEvent(DateTimeOffset.UtcNow, Target),
                                         "direct-tcpip",
                                         Target,
                                         CancellationToken).ConfigureAwait(false) is null;

        #endregion

        #region (private) ServeSessionAsync(Channel, Session, Connection, CancellationToken)

        private async Task ServeSessionAsync(SshMuxChannel      Channel,
                                             SshSessionInfo     Session,
                                             Connection         Connection,
                                             CancellationToken  CancellationToken)
        {

            Dictionary<String, Func<SshMuxChannel, CancellationToken, ValueTask>>? subsystems = null;
            SshSubsystemResolver?                                                     subsystemFor = null;

            // What the factory answered, and whether it was served: a file system made for a session the
            // client left before it was served is still the session's to dispose of.
            SftpSessionOptions? answered = null;
            var                 started  = 0;

            // Per session, where the server says so: asked only when the session asks for SFTP, so that a
            // shell on the same connection costs the factory nothing.
            if (options.SftpSessions is SftpSessionFactory sftpSessions)
                subsystemFor = async (name, _, ct) => {

                    if (name != "sftp" || await sftpSessions(Session, ct).ConfigureAwait(false) is not SftpSessionOptions sftp)
                        return null;

                    answered = sftp;

                    return (channel, token) => {
                        Interlocked.Exchange(ref started, 1);
                        return UntilItEndsAsync(() => ServeSftpAsync(channel, sftp, Session.ClientIdentification, Connection.Audit, token));
                    };

                };

            else if (options.SftpFileSystem is not null)
                subsystems = new () {
                    ["sftp"] = (ch, ct) => UntilItEndsAsync(() => ServeSftpAsync(ch, options.SftpFileSystem, options.SftpProfile, options.SftpLimits, Session.ClientIdentification, Connection.Audit, ct))
                };

            // Every other subsystem, where the server serves any: asked after SFTP, and never for "sftp",
            // which stays the SFTP options' to serve or refuse.
            if (options.Subsystems is SshSubsystemFactory factory)
            {

                var sftpFor = subsystemFor;

                subsystemFor = async (name, terminal, ct) => {

                    if (name == "sftp")
                        return sftpFor is not null
                                   ? await sftpFor(name, terminal, ct).ConfigureAwait(false)
                                   : null;

                    if (await factory(Session, name, ct).ConfigureAwait(false) is not SshSubsystemHandler handler)
                        return null;

                    return (channel, token) => ServeSubsystemAsync(channel, Session, name, terminal, handler, token);

                };

            }

            try
            {
                await SshSessionChannel.ServeAsync(Channel,
                                                   Session,
                                                   options.ExecHandler,
                                                   options.ShellHandler,
                                                   subsystems,
                                                   Connection.Audit,
                                                   stopping.Token,
                                                   CancellationToken,
                                                   options.AcceptEnv,
                                                   subsystemFor).ConfigureAwait(false);
            }
            catch
            {
                // Whatever ended the session, nobody serves its channel any more: closed, rather than left
                // to a client that waits on it - and to a count of sessions that no longer has it.
                try
                {
                    await Channel.CloseAsync(CancellationToken.None).ConfigureAwait(false);
                }
                catch
                { }
            }
            finally
            {
                if (answered is not null && Volatile.Read(ref started) == 0)
                    await DisposeFileSystemAsync(answered.FileSystem).ConfigureAwait(false);
            }

            // Known to the connection before it begins: a session runs until it first has to wait, and may
            // have opened files by then. The end of the connection would not wait for one it is told of
            // only afterwards, and its files would be missing in the audit, or come after the connection.
            async ValueTask UntilItEndsAsync(Func<ValueTask> Serve)
            {

                var ended = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

                Connection.ServingSftp.TryAdd(ended.Task, true);

                try
                {
                    await Serve().ConfigureAwait(false);
                }
                finally
                {
                    Connection.ServingSftp.TryRemove(ended.Task, out _);
                    ended.SetResult();
                }

            }

        }

        #endregion

        #region (private) ServeSubsystemAsync(Channel, Session, Name, Terminal, Handler, CancellationToken)

        /// <summary>
        /// Serve a subsystem the factory answered for: the handler is told when the client closed the
        /// channel and when the server is stopping, and once it returns - or fails - the channel is closed,
        /// so that no client is left with a channel nobody serves.
        /// </summary>
        /// <remarks>
        /// Before the channel is closed the client is told how the subsystem ended, as sshd tells it when
        /// the program behind a subsystem exits: exit-status 0 where the handler returned, 1 where it
        /// failed - unless the handler sent an exit-status of its own, or the channel is closed already.
        /// Without one, OpenSSH's <c>ssh -s</c> counts the subsystem as failed (exit code 255), however
        /// well it went.
        /// </remarks>
        private async ValueTask ServeSubsystemAsync(SshMuxChannel        Channel,
                                                    SshSessionInfo       Session,
                                                    String               Name,
                                                    SshTerminal          Terminal,
                                                    SshSubsystemHandler  Handler,
                                                    CancellationToken    CancellationToken)
        {

            using var closed  = new CancellationTokenSource();
            using var ended   = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken, stopping.Token, closed.Token);

            _ = Channel.Closed.ContinueWith(_ => {
                    try { closed.Cancel(); } catch (ObjectDisposedException) { }
                }, TaskScheduler.Default);

            var exitStatus = 1U;

            try
            {
                await Handler(new SshSubsystemContext(Session, Name, Channel, closed.Token, stopping.Token) { Terminal = Terminal }, ended.Token).ConfigureAwait(false);
                exitStatus = 0U;
            }
            finally
            {

                try
                {
                    await Channel.SendExitStatusAsync(exitStatus, CancellationToken.None).ConfigureAwait(false);
                }
                catch
                { }

                try
                {
                    await Channel.CloseAsync(CancellationToken.None).ConfigureAwait(false);
                }
                catch
                { }

            }

        }

        #endregion

        #region (private static) ServeSftpAsync(Channel, Sftp, ClientIdentification, AuditSink, CancellationToken)

        /// <summary>
        /// Serve one session's SFTP over what its factory answered: until the client closes it, the
        /// connection goes, or <see cref="SftpSessionOptions.Ends"/> fires - which closes the channel, so
        /// that the client is not left waiting for answers that will not come. The file system is the
        /// session's, and disposed when it is over.
        /// </summary>
        private static async ValueTask ServeSftpAsync(SshMuxChannel             Channel,
                                                      SftpSessionOptions        Sftp,
                                                      SshIdentificationString?  ClientIdentification,
                                                      ISshAuditSink?            AuditSink,
                                                      CancellationToken         CancellationToken)
        {

            using var serving = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken, Sftp.Ends);

            try
            {
                await ServeSftpAsync(Channel,
                                     Sftp.FileSystem,
                                     Sftp.Profile,
                                     Sftp.Limits,
                                     ClientIdentification,
                                     AuditSink,
                                     serving.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (Sftp.Ends.IsCancellationRequested && !CancellationToken.IsCancellationRequested)
            { }
            finally
            {
                await DisposeFileSystemAsync(Sftp.FileSystem).ConfigureAwait(false);
            }

        }

        #endregion

        #region (private static) ServeSftpAsync(Channel, FileSystem, Profile, Limits, ClientIdentification, AuditSink, CancellationToken)

        /// <summary>
        /// Serve SFTP on a channel, tell the client how it ended, and close the channel.
        /// </summary>
        /// <remarks>
        /// As sshd tells how its sftp-server exited (RFC 4254, section 6.10): exit-status 0 where the
        /// client ended the session, 1 where it broke the protocol or the session was ended for it. A
        /// request that was refused is neither: its answer said so. Without an exit-status OpenSSH's
        /// <c>scp</c>, whose exit code is the one of the <c>ssh</c> it runs, counts every copy as failed,
        /// however well it went.
        /// </remarks>
        private static async ValueTask ServeSftpAsync(SshMuxChannel             Channel,
                                                      ISftpFileSystem           FileSystem,
                                                      SshAccessProfile?         Profile,
                                                      SftpLimits?               Limits,
                                                      SshIdentificationString?  ClientIdentification,
                                                      ISshAuditSink?            AuditSink,
                                                      CancellationToken         CancellationToken)
        {

            var exitStatus = 1U;

            try
            {
                await SftpServer.ServeAsync(new SftpChannel(Channel), FileSystem, Profile, Limits, CancellationToken, ClientIdentification, AuditSink).ConfigureAwait(false);
                exitStatus = 0U;
            }
            finally
            {

                try
                {
                    await Channel.SendExitStatusAsync(exitStatus, CancellationToken.None).ConfigureAwait(false);
                }
                catch
                { }

                try
                {
                    await Channel.CloseAsync(CancellationToken.None).ConfigureAwait(false);
                }
                catch
                { }

            }

        }

        /// <summary>
        /// A channel as the SFTP server sees it. The SFTP server closes it when the session is over - but
        /// nothing may be sent on a channel after its CLOSE, and the exit-status is still to come. So
        /// closing it is left to whoever serves the session.
        /// </summary>
        private sealed class SftpChannel(SshMuxChannel Channel) : ISftpDuplex
        {

            private readonly StreamSftpDuplex duplex = new (Channel.AsStream());

            public ValueTask<Byte[]?> TryReadExactAsync(Int32 Count, CancellationToken CancellationToken = default)
                => duplex.TryReadExactAsync(Count, CancellationToken);

            public ValueTask<Byte[]>  ReadExactAsync   (Int32 Count, CancellationToken CancellationToken = default)
                => duplex.ReadExactAsync(Count, CancellationToken);

            public ValueTask          SendAsync        (ReadOnlyMemory<Byte> Data, CancellationToken CancellationToken = default)
                => duplex.SendAsync(Data, CancellationToken);

            public ValueTask          CloseAsync       (CancellationToken CancellationToken = default)
                => ValueTask.CompletedTask;

        }

        #endregion

        #region (private static) DisposeFileSystemAsync(FileSystem)

        /// <summary>
        /// Dispose of a session's file system, where it is disposable - and never let its failure become
        /// the session's.
        /// </summary>
        private static async ValueTask DisposeFileSystemAsync(ISftpFileSystem FileSystem)
        {
            try
            {
                switch (FileSystem)
                {

                    case IAsyncDisposable disposable:
                        await disposable.DisposeAsync().ConfigureAwait(false);
                        break;

                    case IDisposable disposable:
                        disposable.Dispose();
                        break;

                }
            }
            catch
            { }
        }

        #endregion

        #region (private) ServeDestinationAsync(Channel, Session, Handler, CancellationToken)

        /// <summary>
        /// Serve a destination the factory answered for: the handler is told when the client closed the
        /// channel and when the server is stopping, and once it returns - or fails - the channel is closed.
        /// </summary>
        private async Task ServeDestinationAsync(SshMuxChannel          Channel,
                                                 SshSessionInfo         Session,
                                                 SshDestinationHandler  Handler,
                                                 CancellationToken      CancellationToken)
        {

            using var closed  = new CancellationTokenSource();
            using var ended   = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken, stopping.Token, closed.Token);

            _ = Channel.Closed.ContinueWith(_ => {
                    try { closed.Cancel(); } catch (ObjectDisposedException) { }
                }, TaskScheduler.Default);

            try
            {

                var (host, port) = ParseDirectTcpIp(Channel.OpenData);

                await Handler(new SshDestinationContext(Session, host, port, Channel, closed.Token, stopping.Token), ended.Token).ConfigureAwait(false);

            }
            catch
            { }
            finally
            {
                try
                {
                    await Channel.CloseAsync(CancellationToken.None).ConfigureAwait(false);
                }
                catch
                { }
            }

        }

        #endregion

        #region (private) ProbeAsync(Mux, Interval, CountMax, Connection)

        /// <summary>
        /// Ask the client whether it is still there, every interval - <c>keepalive@openssh.com</c>, as sshd
        /// asks - and end the connection after as many unanswered questions in a row as allowed. A refusal
        /// is an answer: it says the client is there.
        /// </summary>
        private async Task ProbeAsync(SshChannelMultiplexer  Mux,
                                      TimeSpan               Interval,
                                      Int32                  CountMax,
                                      Connection             Connection)
        {

            var token       = Connection.Ending.Token;
            var unanswered  = 0;

            while (!token.IsCancellationRequested)
            {

                await Task.Delay(Interval, token).ConfigureAwait(false);

                try
                {
                    await Mux.SendGlobalRequestWithReplyAsync("keepalive@openssh.com", true, [], token).
                              AsTask().
                              WaitAsync(Interval, token).
                              ConfigureAwait(false);
                    unanswered = 0;
                }
                catch (TimeoutException)
                {
                    if (++unanswered >= CountMax)
                    {
                        await EmitAsync(Connection.Audit, new LimitExceededEvent(DateTimeOffset.UtcNow, "client alive", $"{unanswered} keepalive probe(s) unanswered")).ConfigureAwait(false);
                        await Connection.Ending.CancelAsync().ConfigureAwait(false);
                        return;
                    }
                }

            }

        }

        #endregion


        #region (private) WatchIdleAsync(Mux, Transport, IdleTimeout, Connection)

        /// <summary>
        /// End a connection on which no channel traffic has moved for <paramref name="IdleTimeout"/>,
        /// telling the client why. Sleeps until the earliest moment the timeout could expire and looks
        /// again, so traffic in between simply pushes the deadline out.
        /// </summary>
        private async Task WatchIdleAsync(SshChannelMultiplexer  Mux,
                                          SshTransport           Transport,
                                          TimeSpan               IdleTimeout,
                                          Connection             Connection)
        {

            var token = Connection.Ending.Token;

            while (!token.IsCancellationRequested)
            {

                var idle = Mux.ChannelIdleTime;

                if (idle < IdleTimeout)
                {
                    await Task.Delay(IdleTimeout - idle, token).ConfigureAwait(false);
                    continue;
                }

                await EmitAsync(Connection.Audit, new LimitExceededEvent(DateTimeOffset.UtcNow, "idle timeout", $"no channel traffic for {idle.TotalSeconds:0.#} s")).ConfigureAwait(false);
                await SendDisconnectAsync(Transport, DisconnectReason.ByApplication, "idle timeout", Mux).ConfigureAwait(false);
                await Connection.Ending.CancelAsync().ConfigureAwait(false);
                return;

            }

        }

        #endregion


        #region (private static) helpers

        private SshAuditContext? Audit(String? ConnectionId, IPSocket? Peer)

            => options.AuditSink is not null
                   ? new SshAuditContext(options.AuditSink, ConnectionId ?? "", Peer?.ToString(), SshRole.Server)
                   : null;

        private static ValueTask EmitAsync(ISshAuditSink? Sink, SshAuditEvent Event)
            => SshAudit.RecordAsync(Sink, Event);

        /// <summary>
        /// Tell the client why the connection ends - where there is a transport to tell it on, and it is
        /// still listening.
        /// </summary>
        private static async Task SendDisconnectAsync(SshTransport?           Transport,
                                                      DisconnectReason        Reason,
                                                      String                  Description,
                                                      SshChannelMultiplexer?  Mux = null)
        {

            if (Transport is null)
                return;

            var abw = new ArrayBufferWriter<Byte>();
            var w   = new SshPacketWriter(abw);
            w.WriteByte((Byte) SshMessageNumber.Disconnect);
            w.WriteUInt32((UInt32) Reason);
            w.WriteString(Description);
            w.WriteString("");

            try
            {

                // Through the multiplexer where there is one, which serialises everything sent on the
                // connection; straight onto the transport before there is.
                if (Mux is not null)
                    await Mux.SendAsync(abw.WrittenSpan.ToArray()).AsTask().WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                else
                    await Transport.SendPacketAsync(abw.WrittenSpan.ToArray()).AsTask().WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);

            }
            catch
            {
                // The peer may already be gone.
            }

        }

        /// <summary>
        /// Whether the given exception says the client went, rather than that it said something wrong.
        /// </summary>
        private static Boolean IsConnectionLost(Exception Exception)

            => Innermost(Exception) is SshConnectionClosedException
                                    or SshDisconnectedException
                                    or SshChannelClosedException
                                    or IOException
                                    or SocketException
                                    or ObjectDisposedException
                                    or OperationCanceledException;

        private static Exception Innermost(Exception Exception)
        {

            while (Exception is ChannelClosedException or AggregateException && Exception.InnerException is not null)
                Exception = Exception.InnerException;

            return Exception;

        }

        private static String AddressOf(IPSocket? Peer)
        {

            var address = Peer?.IPAddress.ToDotNet();

            if (address is null)
                return "";

            return address.IsIPv4MappedToIPv6
                       ? address.MapToIPv4().ToString()
                       : address.ToString();

        }

        /// <summary>
        /// Whom a connection from the given peer is counted against for the limits per address:
        /// <see cref="SourceAddress.KeyOf"/> - an IPv6 address by its /64.
        /// </summary>
        private static String CountedAs(IPSocket? Peer)

            => Peer?.IPAddress.ToDotNet() is System.Net.IPAddress address
                   ? SourceAddress.KeyOf(address)
                   : "";

        private static async Task CloseAsync(IDuplexPipe Pipe)
        {
            try { await Pipe.Output.CompleteAsync().ConfigureAwait(false); } catch { }
            try { await Pipe.Input. CompleteAsync().ConfigureAwait(false); } catch { }
        }

        private static (String Host, IPPort Port) ParseDirectTcpIp(Byte[] TypeData)
        {
            var r    = new SshPacketReader(TypeData);
            var host = r.ReadString();
            var port = IPPort.Parse((UInt16) r.ReadUInt32());
            return (host, port);
        }

        /// <summary>
        /// Where a tunnel was asked to go, for the audit of one refused before that was read; empty where
        /// it cannot be read.
        /// </summary>
        private static String DirectTcpIpTarget(Byte[] TypeData)
        {
            try
            {
                var (host, port) = ParseDirectTcpIp(TypeData);
                return $"{host}:{port}";
            }
            catch
            {
                return "";
            }
        }

        private async ValueTask<IReadOnlyList<IPAddress>> ResolveAsync(String Host, CancellationToken CancellationToken = default)
        {

            if (options.AddressResolver is not null)
                return await options.AddressResolver(Host, CancellationToken).ConfigureAwait(false);

            // Never the resolver of the operating system.
            return await SshTcp.ResolveAsync(Host, options.DNSClient, CancellationToken).ConfigureAwait(false);

        }

        #endregion

        #region DisposeAsync()

        /// <summary>
        /// Stop: accept no connection any more, ask every session to end - a shell is told through its
        /// token, while its channel is still open - give them <see cref="SshServerOptions.ShutdownGracePeriod"/>
        /// to do so, and then close whatever is left.
        /// </summary>
        public async ValueTask DisposeAsync()
        {

            if (Interlocked.Exchange(ref disposed, 1) != 0)
                return;

            await stopping.CancelAsync().ConfigureAwait(false);

            listener?.Dispose();

            try { await acceptLoop.ConfigureAwait(false); } catch { }

            try
            {
                // The grace period, and a little more for the goodbyes sent once it is over.
                await Task.WhenAll(connections.Values).WaitAsync(options.ShutdownGracePeriod + TimeSpan.FromSeconds(3)).ConfigureAwait(false);
            }
            catch
            { }

            if (cts is not null)
                await cts.CancelAsync().ConfigureAwait(false);

            try
            {
                await Task.WhenAll(connections.Values).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            }
            catch
            { }

            cts?.Dispose();
            if (connections.IsEmpty)
                stopping.Dispose();

        }

        #endregion

    }

}
