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

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.SSH.SFTP;
using System.Threading.Channels;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH
{

    #region Event catalog (grows with the milestones)

    /// <summary>
    /// A connection was opened.
    /// </summary>
    public sealed record ConnectionOpenedEvent(DateTimeOffset Timestamp) : SshAuditEvent(Timestamp);

    /// <summary>
    /// A connection was closed.
    /// </summary>
    public sealed record ConnectionClosedEvent(DateTimeOffset Timestamp) : SshAuditEvent(Timestamp);

    /// <summary>
    /// The SSH version strings were exchanged.
    /// </summary>
    public sealed record VersionExchangedEvent(DateTimeOffset Timestamp, String LocalVersion, String RemoteVersion) : SshAuditEvent(Timestamp);

    /// <summary>
    /// A key exchange completed with the negotiated algorithms.
    /// </summary>
    public sealed record KexCompletedEvent(DateTimeOffset Timestamp, String KeyExchange, String Cipher, String Mac, String HostKeyAlgorithm, Boolean PostQuantum, Boolean StrictKex) : SshAuditEvent(Timestamp);

    /// <summary>
    /// A rekey (key re-exchange) completed.
    /// </summary>
    public sealed record RekeyedEvent(DateTimeOffset Timestamp, Int32 KeyExchangeCount) : SshAuditEvent(Timestamp);

    /// <summary>
    /// A client trusts the host key the server showed. Recorded before it signs in.
    /// </summary>
    /// <param name="Fingerprint">The SHA-256 fingerprint of the key; for a host certificate, of the key it certifies.</param>
    /// <param name="TrustSource">
    /// Why: the <see cref="HostKeyDecision.Source"/> where <see cref="HostKeyPolicy.ForHost"/> decided,
    /// <c>callback</c> for a check of the application's own, <c>not verified</c> for
    /// <see cref="SshHostKeyVerification.AcceptAnyUnsafe"/>.
    /// </param>
    public sealed record HostKeyAcceptedEvent(DateTimeOffset Timestamp, String Fingerprint, String TrustSource) : SshAuditEvent(Timestamp)
    {
        /// <summary>
        /// The SHA-256 fingerprint of the CA, where it was a host certificate that was trusted.
        /// </summary>
        public String? CertificateAuthority { get; init; }
    }

    /// <summary>
    /// A client does not trust the host key the server showed, and does not sign in.
    /// </summary>
    /// <param name="Fingerprint">The SHA-256 fingerprint of the key; for a host certificate, of the key it certifies.</param>
    /// <param name="Reason">
    /// Which source of the policy rejected it and why, or that none vouched for it. For a host certificate
    /// also why its key was not trusted on its own.
    /// </param>
    public sealed record HostKeyRejectedEvent(DateTimeOffset Timestamp, String Fingerprint, String Reason) : SshAuditEvent(Timestamp)
    {
        /// <summary>
        /// The SHA-256 fingerprint of the CA the host certificate names, where it was one.
        /// </summary>
        public String? CertificateAuthority { get; init; }
    }

    /// <summary>
    /// A session channel was opened.
    /// </summary>
    public sealed record SessionOpenedEvent(DateTimeOffset Timestamp, User_Id Username) : SshAuditEvent(Timestamp);

    /// <summary>
    /// A session channel was closed.
    /// </summary>
    public sealed record SessionClosedEvent(DateTimeOffset Timestamp, User_Id Username) : SshAuditEvent(Timestamp);

    /// <summary>
    /// The client opened a channel of the given type (<c>session</c> / <c>direct-tcpip</c>).
    /// </summary>
    public sealed record ChannelOpenedEvent(DateTimeOffset Timestamp, String ChannelType) : SshAuditEvent(Timestamp)
    {
        /// <summary>
        /// Where a <c>direct-tcpip</c> channel goes, as the client asked for it (host:port); null for a session.
        /// </summary>
        public String? Target { get; init; }
    }

    /// <summary>
    /// The client asked for a tunnel (<c>direct-tcpip</c>: <c>ssh -L</c>, <c>-J</c>, <c>-W</c>) and may have it.
    /// Recorded before anything is connected to; a <see cref="ChannelOpenedEvent"/> or a
    /// <see cref="TunnelFailedEvent"/> of the same target follows. One it may not have is a
    /// <see cref="PolicyDeniedEvent"/>.
    /// </summary>
    /// <param name="Target">Where to, as the client asked for it (host:port).</param>
    public sealed record TunnelRequestedEvent(DateTimeOffset Timestamp, String Target) : SshAuditEvent(Timestamp);

    /// <summary>
    /// The target of a tunnel could not be connected to, and why. The client is told no more than
    /// "connect failed".
    /// </summary>
    /// <param name="Target">Where to, as the client asked for it (host:port).</param>
    /// <param name="Reason">Why not: the error of the socket, a timeout, or the end of the connection.</param>
    public sealed record TunnelFailedEvent(DateTimeOffset Timestamp, String Target, String Reason) : SshAuditEvent(Timestamp);

    /// <summary>
    /// The server listens on behalf of the client (<c>ssh -R</c>, <c>tcpip-forward</c>), until the
    /// <see cref="RemoteForwardClosedEvent"/> of the same address and port.
    /// </summary>
    /// <param name="BindAddress">The address as the client asked for it: a name, an IP address, or empty for all of them.</param>
    /// <param name="Port">The port, which the server chose where the client asked for 0.</param>
    /// <param name="Listening">What the server listens on.</param>
    public sealed record RemoteForwardOpenedEvent(DateTimeOffset Timestamp, String BindAddress, IPPort Port, IReadOnlyList<IPSocket> Listening) : SshAuditEvent(Timestamp);

    /// <summary>
    /// The server listens on behalf of the client no longer: the client cancelled it, or its connection ended.
    /// </summary>
    /// <param name="BindAddress">The address as the client asked for it.</param>
    /// <param name="Port">The port.</param>
    public sealed record RemoteForwardClosedEvent(DateTimeOffset Timestamp, String BindAddress, IPPort Port) : SshAuditEvent(Timestamp);

    /// <summary>
    /// A command was requested via <c>exec</c>.
    /// </summary>
    public sealed record ExecRequestedEvent(DateTimeOffset Timestamp, String Command) : SshAuditEvent(Timestamp);

    /// <summary>
    /// The exec handler failed on a command - which the client was told as exit status 255 - and why.
    /// </summary>
    public sealed record ExecFailedEvent(DateTimeOffset Timestamp, String Command, String Reason) : SshAuditEvent(Timestamp);

    /// <summary>
    /// A subsystem was requested.
    /// </summary>
    public sealed record SubsystemRequestedEvent(DateTimeOffset Timestamp, String Subsystem) : SshAuditEvent(Timestamp);

    /// <summary>
    /// The client asked for an SFTP operation that opens or changes something, and may have it. Recorded
    /// before anything is touched; an <see cref="SftpOperationEvent"/> of the same operation and path says
    /// how it ended. One it may not have is a <see cref="PolicyDeniedEvent"/>.
    /// </summary>
    /// <param name="Operation">
    /// <c>open</c>, <c>opendir</c>, <c>mkdir</c>, <c>rmdir</c>, <c>remove</c>, <c>rename</c>, <c>posix-rename</c>,
    /// <c>symlink</c>, <c>setstat</c>, <c>fsetstat</c>, <c>lsetstat</c> or <c>copy-data</c>.
    /// </param>
    /// <param name="Path">The path, as the client asked for it; for an operation on a handle, as it was opened.</param>
    public sealed record SftpRequestedEvent(DateTimeOffset Timestamp, String Operation, String Path) : SshAuditEvent(Timestamp)
    {

        /// <summary>
        /// The second path: where <c>rename</c>, <c>posix-rename</c> and <c>copy-data</c> go, and what a
        /// <c>symlink</c> points to.
        /// </summary>
        public String?              TargetPath  { get; init; }

        /// <summary>
        /// What an <c>open</c> is for: reading, writing, creating, truncating.
        /// </summary>
        public SftpOpenFlags?       OpenFlags   { get; init; }

        /// <summary>
        /// What <c>setstat</c>, <c>fsetstat</c> and <c>lsetstat</c> are to set.
        /// </summary>
        public SftpFileAttributes?  Attributes  { get; init; }

    }

    /// <summary>
    /// How an SFTP operation ended: each one a <see cref="SftpRequestedEvent"/> announced, and the
    /// <c>close</c> of every file, which says how much was read and written. Single reads and writes are
    /// not recorded, nor is looking at attributes, links and canonical paths - unless the file system
    /// answered that with "permission denied", as it does a path that leads out of its root.
    /// </summary>
    /// <param name="Operation">
    /// As in <see cref="SftpRequestedEvent"/>, or <c>close</c>, or <c>session</c> for a client whose SFTP
    /// could not be read, which ends its session.
    /// </param>
    /// <param name="Path">The path, as the client asked for it; for an operation on a handle, as it was opened.</param>
    /// <param name="Result">
    /// The name of the <see cref="SftpStatusCode"/>; for the <c>close</c> of a file, <c>Ok</c> means that
    /// every read and write on it went well, and <c>Abandoned</c> that the session ended with it open.
    /// </param>
    public sealed record SftpOperationEvent(DateTimeOffset Timestamp, String Operation, String Path, String Result) : SshAuditEvent(Timestamp)
    {

        /// <summary>
        /// The second path, as in <see cref="SftpRequestedEvent.TargetPath"/>.
        /// </summary>
        public String?  TargetPath    { get; init; }

        /// <summary>
        /// How many bytes were read from the file, for <c>close</c> and <c>copy-data</c>.
        /// </summary>
        public Int64    BytesRead     { get; init; }

        /// <summary>
        /// How many bytes were written to the file, for <c>close</c> and - to the second file -
        /// <c>copy-data</c>.
        /// </summary>
        public Int64    BytesWritten  { get; init; }

        /// <summary>
        /// Why it did not end well; null where it did.
        /// </summary>
        public String?  Reason        { get; init; }

    }

    /// <summary>
    /// A request was denied by an ACL, access profile or quota — what and why.
    /// </summary>
    public sealed record PolicyDeniedEvent(DateTimeOffset Timestamp, String PolicyType, String Target, String Reason) : SshAuditEvent(Timestamp);

    /// <summary>
    /// A configured limit was exceeded.
    /// </summary>
    public sealed record LimitExceededEvent(DateTimeOffset Timestamp, String Limit, String Detail) : SshAuditEvent(Timestamp);

    /// <summary>
    /// The connection was disconnected with a code and description.
    /// </summary>
    public sealed record DisconnectedEvent(DateTimeOffset Timestamp, UInt32 Code, String Description) : SshAuditEvent(Timestamp);

    #endregion


    #region SshAuditContext

    /// <summary>
    /// Stamps the per-connection envelope (connection id, peer endpoint, role) onto every event before
    /// forwarding it to an inner sink, so individual emit sites don't have to carry that context.
    /// </summary>
    public sealed class SshAuditContext : ISshAuditSink
    {

        private readonly ISshAuditSink  inner;
        private readonly String         connectionId;
        private readonly String?        peerEndpoint;
        private readonly SshRole        role;

        /// <summary>
        /// Create a context that stamps the given envelope onto events routed to <paramref name="Inner"/>.
        /// </summary>
        public SshAuditContext(ISshAuditSink Inner, String ConnectionId, String? PeerEndpoint, SshRole Role)
        {
            this.inner         = Inner;
            this.connectionId  = ConnectionId;
            this.peerEndpoint  = PeerEndpoint;
            this.role          = Role;
        }

        public ValueTask WriteAsync(SshAuditEvent Event, CancellationToken CancellationToken = default)
            => inner.WriteAsync(Event with {
                                    ConnectionId  = Event.ConnectionId ?? connectionId,
                                    PeerEndpoint  = Event.PeerEndpoint ?? peerEndpoint,
                                    Role          = Event.Role == default && role != default ? role : Event.Role
                                }, CancellationToken);

    }

    #endregion

    #region BoundedAuditSink

    /// <summary>
    /// How a <see cref="BoundedAuditSink"/> behaves when its queue is full.
    /// </summary>
    public enum AuditOverflowPolicy
    {
        /// <summary>
        /// Drop the oldest queued event to make room (and count it).
        /// </summary>
        DropOldest,
        /// <summary>
        /// Drop the incoming event (and count it).
        /// </summary>
        DropNewest,
        /// <summary>
        /// Apply backpressure — wait for room (may briefly block the caller).
        /// </summary>
        Block
    }


    /// <summary>
    /// A non-blocking audit sink: it stamps a monotonic sequence number, enqueues each event into a bounded
    /// buffer and forwards to an inner sink on a background pump — so a slow SIEM never stalls the connection.
    /// On overflow it applies an <see cref="AuditOverflowPolicy"/> and counts the drops (dropping audit events
    /// is itself worth surfacing). So is an inner sink that fails: the events it did not take are counted
    /// apart (<see cref="FailedCount"/>), with the last reason (<see cref="LastFailure"/>).
    /// </summary>
    public sealed class BoundedAuditSink : ISshAuditSink, IAsyncDisposable
    {

        #region Data

        private readonly ISshAuditSink                inner;
        private readonly AuditOverflowPolicy          policy;
        private readonly Channel<SshAuditEvent>       channel;
        private readonly Task                         pump;
        private Int64                                 sequence;
        private Int64                                 dropped;
        private Int64                                 failed;
        private Exception?                            lastFailure;

        #endregion

        #region Properties

        /// <summary>
        /// How many events never reached the inner sink: dropped due to overflow, or written after this sink
        /// was disposed. Those the inner sink failed on are counted by <see cref="FailedCount"/>.
        /// </summary>
        public Int64 DroppedCount => Interlocked.Read(ref dropped);

        /// <summary>
        /// How many events the inner sink failed on - a full disk, a SIEM that is away. They are lost, as
        /// the dropped ones are: together with <see cref="DroppedCount"/> this is what the log lacks.
        /// </summary>
        public Int64 FailedCount => Interlocked.Read(ref failed);

        /// <summary>
        /// Why the inner sink failed the last time it did; null when it never has.
        /// </summary>
        public Exception? LastFailure => Volatile.Read(ref lastFailure);

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a bounded audit sink forwarding to <paramref name="Inner"/>.
        /// </summary>
        public BoundedAuditSink(ISshAuditSink Inner, Int32 Capacity = 1024, AuditOverflowPolicy Policy = AuditOverflowPolicy.DropOldest)
        {
            this.inner    = Inner;
            this.policy   = Policy;
            this.channel  = System.Threading.Channels.Channel.CreateBounded<SshAuditEvent>(
                                new BoundedChannelOptions(Capacity) { FullMode = BoundedChannelFullMode.Wait, SingleReader = true });
            this.pump     = Task.Run(PumpAsync);
        }

        #endregion


        #region WriteAsync(Event, CancellationToken)

        public async ValueTask WriteAsync(SshAuditEvent Event, CancellationToken CancellationToken = default)
        {

            var stamped = Event with { SequenceNumber = Interlocked.Increment(ref sequence) };

            switch (policy)
            {

                case AuditOverflowPolicy.Block:
                    await channel.Writer.WriteAsync(stamped, CancellationToken).ConfigureAwait(false);
                    break;

                case AuditOverflowPolicy.DropNewest:
                    if (!channel.Writer.TryWrite(stamped))
                        Interlocked.Increment(ref dropped);
                    break;

                case AuditOverflowPolicy.DropOldest:
                default:
                    while (!channel.Writer.TryWrite(stamped))
                    {

                        if (channel.Reader.TryRead(out _))
                            Interlocked.Increment(ref dropped);

                        // Disposed: there will be no room any more. Otherwise the pump has emptied the
                        // queue in between, and there is room now.
                        else if (channel.Reader.Completion.IsCompleted)
                        {
                            Interlocked.Increment(ref dropped);
                            break;
                        }

                    }
                    break;

            }

        }

        #endregion

        #region (private) pump

        private async Task PumpAsync()
        {
            await foreach (var e in channel.Reader.ReadAllAsync().ConfigureAwait(false))
            {
                try
                {
                    await inner.WriteAsync(e).ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    // A broken sink must not kill the pump - but what it loses is counted.
                    Volatile.Write(ref lastFailure, exception);
                    Interlocked.Increment(ref failed);
                }
            }
        }

        #endregion

        #region DisposeAsync()

        /// <summary>
        /// Complete the queue and flush the pump to the inner sink.
        /// </summary>
        public async ValueTask DisposeAsync()
        {
            channel.Writer.TryComplete();
            try { await pump.ConfigureAwait(false); } catch { }
        }

        #endregion

    }

    #endregion

}
