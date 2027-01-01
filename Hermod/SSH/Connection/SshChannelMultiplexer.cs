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

using System.Buffers;
using System.Collections.Concurrent;
using System.Threading.Channels;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH
{

    /// <summary>
    /// An inbound channel-open request the multiplexer is asked to accept or reject.
    /// </summary>
    /// <param name="ChannelType">The channel type (e.g. <c>session</c>, <c>direct-tcpip</c>, <c>forwarded-tcpip</c>).</param>
    /// <param name="SenderChannel">The peer's channel id.</param>
    /// <param name="InitialWindow">The peer's initial window.</param>
    /// <param name="MaxPacket">The peer's maximum packet size.</param>
    /// <param name="TypeData">The remaining type-specific bytes (e.g. host/port for direct-tcpip).</param>
    public readonly record struct SshChannelOpenInfo(String ChannelType, UInt32 SenderChannel, UInt32 InitialWindow, UInt32 MaxPacket, Byte[] TypeData);

    /// <summary>
    /// An inbound global request (e.g. <c>tcpip-forward</c>).
    /// </summary>
    /// <param name="Name">The request name.</param>
    /// <param name="WantReply">Whether the peer expects a reply.</param>
    /// <param name="Data">The remaining request-specific bytes.</param>
    public readonly record struct SshGlobalRequestInfo(String Name, Boolean WantReply, Byte[] Data);

    /// <summary>
    /// The answer to a global request: REQUEST_SUCCESS or REQUEST_FAILURE, plus any response payload.
    /// Most requests carry no payload; <c>hostkeys-prove-00@openssh.com</c> answers with signatures.
    /// </summary>
    /// <param name="Success">Whether to answer REQUEST_SUCCESS (else REQUEST_FAILURE).</param>
    /// <param name="Data">The response-specific bytes that follow the reply message number.</param>
    public readonly record struct SshGlobalRequestReply(Boolean Success, Byte[] Data)
    {

        /// <summary>
        /// A successful reply without a payload.
        /// </summary>
        public static SshGlobalRequestReply Ok       { get; } = new (true,  []);

        /// <summary>
        /// A REQUEST_FAILURE reply.
        /// </summary>
        public static SshGlobalRequestReply Failed   { get; } = new (false, []);

        /// <summary>
        /// A successful reply carrying a response payload.
        /// </summary>
        public static SshGlobalRequestReply WithData(Byte[] Data) => new (true, Data);

    }


    /// <summary>
    /// The SSH connection multiplexer: a single background loop reads the transport and demultiplexes every
    /// packet to the right channel (or to connection-global handling), so <b>many channels run concurrently</b>
    /// on one connection — the foundation for parallel exec/SFTP/forwards and for remote (<c>-R</c>)
    /// forwarding. Both roles use it: open channels with <see cref="OpenChannelAsync"/>, accept incoming ones
    /// with <see cref="AcceptChannelAsync"/> (gated by <see cref="ChannelAcceptor"/>), and drive global
    /// requests via <see cref="SendGlobalRequestAsync"/> / <see cref="GlobalRequestHandler"/>. All sends are
    /// serialized; PING/PONG, peer-initiated rekey and DISCONNECT are handled centrally.
    /// </summary>
    public sealed class SshChannelMultiplexer : IAsyncDisposable
    {

        #region Constants

        internal const UInt32 InitialWindow              = 2 * 1024 * 1024;
        internal const UInt32 MaxPacket                  = 32 * 1024;
        private  const Int32  MaxQueuedAcceptedChannels  = 256;

        /// <summary>
        /// How many of the peer's channels may be waiting for their answer at once.
        /// </summary>
        internal const Int32  MaxUnansweredChannels      = 256;

        #endregion

        #region Data

        private readonly SshTransport                                             transport;
        private readonly Action                                                   throwIfDisposed;
        private readonly SemaphoreSlim                                            globalRequestGate    = new (1, 1);
        private readonly Lock                                                     globalRepliesSync    = new ();
        private readonly CancellationTokenSource                                  cts                  = new ();
        private readonly CancellationTokenSource                                  endedCts             = new ();
        private readonly ConcurrentDictionary<UInt32, SshMuxChannel>              channels             = new ();
        private readonly Channel<SshMuxChannel>                                   accepted             = System.Threading.Channels.Channel.CreateBounded<SshMuxChannel>(
                                                                                                             new BoundedChannelOptions(MaxQueuedAcceptedChannels) {
                                                                                                                 FullMode     = BoundedChannelFullMode.Wait,
                                                                                                                 SingleWriter = false
                                                                                                             });
        private readonly LinkedList<TaskCompletionSource<SshGlobalRequestReply>>  pendingGlobalReplies = new ();
        private Int32                                                             nextLocalId;
        private Int32                                                             unanswered;
        private Task                                                              runTask = Task.CompletedTask;
        private Int64                                                             lastChannelActivity;

        /// <summary>
        /// Why the connection ended, once it has: the receive loop is gone, and nothing will ever answer
        /// a channel opened from now on. The first reason stays: what fails after it is its consequence, as
        /// the socket that is cut once a keepalive went unanswered.
        /// </summary>
        private volatile Exception?                              ended;

        /// <summary>
        /// Completes once the connection has ended - see <see cref="Completion"/>.
        /// </summary>
        private readonly TaskCompletionSource                    completion = new (TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>
        /// Set by <see cref="DisposeAsync"/>: from then on, a send that gets the gate is refused.
        /// </summary>
        private Int32                                            disposed;

        #endregion

        #region Properties

        /// <summary>
        /// The underlying transport.
        /// </summary>
        public SshTransport Transport => transport;

        /// <summary>
        /// How long ago a channel message last crossed this connection, in either direction — opens,
        /// data, requests, closes. Global requests do not count, so keepalive probes and their replies
        /// keep a connection alive without making it look busy: this is what an idle timeout measures.
        /// </summary>
        public TimeSpan ChannelIdleTime
            => System.TimeProvider.System.GetElapsedTime(Interlocked.Read(ref lastChannelActivity));

        /// <summary>
        /// The session identifier of the underlying transport (the first exchange hash).
        /// </summary>
        public Byte[] SessionId => transport.SessionId;

        /// <summary>
        /// The host key algorithm of the last key exchange.
        /// </summary>
        internal String HostKeyAlgorithm => transport.Algorithms.HostKey;

        /// <summary>
        /// Whether this end is the server.
        /// </summary>
        public Boolean IsServer => transport.IsServer;

        /// <summary>
        /// Completes - never faults - once the connection has ended: the peer closed it, it failed, a
        /// keepalive went unanswered, or this side disposed of it. <see cref="EndReason"/> then says why.
        /// It completes before what waits on the connection fails: whoever learns of the end from a channel
        /// finds that the connection has ended. A multiplexer never <see cref="Start"/>ed never ends this way.
        /// </summary>
        public Task Completion => completion.Task;

        /// <summary>
        /// Fires when the multiplexer's receive loop ends; callers can link against this token and
        /// dispose their linked <see cref="CancellationTokenSource"/> without retaining continuations
        /// on <see cref="Completion"/>.
        /// </summary>
        internal CancellationToken EndedToken => endedCts.Token;

        /// <summary>
        /// Why the connection ended, once it has (<see cref="SshChannelClosedException"/> for an orderly
        /// end); null while it lasts.
        /// </summary>
        public Exception? EndReason => completion.Task.IsCompleted ? ended : null;

        /// <summary>
        /// Decides whether to accept an inbound channel-open (default: accept only <c>session</c>). Return
        /// true to confirm the channel (it is then queued for <see cref="AcceptChannelAsync"/>), false to
        /// refuse it with ADMINISTRATIVELY_PROHIBITED, or throw an <see cref="SshChannelOpenException"/> to
        /// refuse it with another reason.
        /// </summary>
        /// <remarks>
        /// An answer that takes its time - a name to resolve, a target to connect to - holds up nothing: the
        /// connection goes on, and further channels are asked about meanwhile. So this may be called again
        /// before it has answered, and the answers may overtake each other.
        /// </remarks>
        public Func<SshChannelOpenInfo, ValueTask<Boolean>> ChannelAcceptor { get; set; }
            = info => ValueTask.FromResult(info.ChannelType == "session");

        /// <summary>
        /// Handles an inbound global request (e.g. <c>tcpip-forward</c>); return true to answer
        /// REQUEST_SUCCESS, false for REQUEST_FAILURE. Default: refuse everything.
        /// </summary>
        public Func<SshGlobalRequestInfo, ValueTask<Boolean>> GlobalRequestHandler { get; set; }
            = _ => ValueTask.FromResult(false);

        /// <summary>
        /// An optional global-request handler that can answer with a <b>response payload</b> (which
        /// <see cref="GlobalRequestHandler"/> cannot). It is consulted <i>first</i>; returning
        /// <c>null</c> means "not mine" and falls through to <see cref="GlobalRequestHandler"/>, so
        /// independent features (e.g. <c>hostkeys-prove-00@openssh.com</c> and <c>tcpip-forward</c>)
        /// can be wired side by side without clobbering each other.
        /// </summary>
        public Func<SshGlobalRequestInfo, ValueTask<SshGlobalRequestReply?>>? GlobalRequestResponder { get; set; }

        /// <summary>
        /// An optional channel-open handler that takes the channel itself instead of queueing it for
        /// <see cref="AcceptChannelAsync"/>. It is consulted <i>first</i>: returning a handler confirms the
        /// channel and runs the handler on it in the background; returning <c>null</c> means "not mine" and
        /// falls through to <see cref="ChannelAcceptor"/>. A feature that consumes its own channels (e.g. the
        /// <c>forwarded-tcpip</c> channels of <c>ssh -R</c>) wires itself in here and passes on to the
        /// handler installed before, so features neither steal each other's channels nor clobber each other.
        /// It refuses a channel, and says why, by throwing an <see cref="SshChannelOpenException"/>.
        /// </summary>
        /// <remarks>
        /// Asked as <see cref="ChannelAcceptor"/> is: a slow answer holds up nothing. A handler returned is
        /// always run, so it may own what was opened for the channel, a socket say: where the connection
        /// ended before the channel was confirmed, it is run on a channel that has ended.
        /// </remarks>
        public Func<SshChannelOpenInfo, ValueTask<Func<SshMuxChannel, Task>?>>? ChannelResponder { get; set; }

        #endregion

        #region Constructor(s) / Start

        /// <summary>
        /// Create a multiplexer over an established transport (call <see cref="Start"/> to run the loop).
        /// </summary>
        public SshChannelMultiplexer(SshTransport Transport)
        {
            this.transport            = Transport;
            this.throwIfDisposed      = ThrowIfDisposed;
            this.lastChannelActivity  = System.TimeProvider.System.GetTimestamp();
        }

        /// <summary>
        /// Start the background receive/dispatch loop, and from now on renew the keys by
        /// <see cref="RekeyLimits"/>.
        /// </summary>
        public SshChannelMultiplexer Start()
        {

            transport.RekeyLimits = RekeyLimits;
            runTask = Task.Run(RunAsync);

            if (RekeyLimits?.Interval is TimeSpan interval)
                _ = Task.Run(() => RekeyOnTimeAsync(interval));

            return this;

        }

        /// <summary>
        /// When the connection renews its keys by itself (default <see cref="SshRekeyLimits.Default"/>:
        /// 1 GiB / 1 h), or null to rekey only when asked or when the peer does. Read by <see cref="Start"/>.
        /// </summary>
        public SshRekeyLimits? RekeyLimits { get; set; } = SshRekeyLimits.Default;

        #endregion


        #region OpenChannelAsync(ChannelType, TypeData, CancellationToken)

        /// <summary>
        /// Open a channel of the given type (client-initiated) and await the peer's confirmation. For
        /// <c>direct-tcpip</c> pass the host/port block as <paramref name="TypeData"/>.
        /// </summary>
        public async ValueTask<SshMuxChannel> OpenChannelAsync(String ChannelType, Byte[]? TypeData = null, CancellationToken CancellationToken = default)
        {

            var data    = TypeData ?? [];
            var channel = AllocateChannel(ChannelType, data);
            var localId = channel.LocalId;

            // A connection that has ended answers nothing, and the loop that would have failed this channel
            // with it is gone: without this, a channel opened after the server's DISCONNECT waited for its
            // confirmation for ever. Asked after the channel is registered, and the loop records why it
            // ended before it fails what is registered - so one of the two always sees the other.
            if (ended is Exception gone)
            {
                channels.TryRemove(localId, out _);
                channel.Fault(gone);
                await channel.OpenAwaitable.ConfigureAwait(false);
            }

            try
            {
                await SendAsync(SshChannelWire.ChannelOpen(ChannelType, localId, InitialWindow, MaxPacket, data), CancellationToken).ConfigureAwait(false);
                await channel.OpenAwaitable.WaitAsync(CancellationToken).ConfigureAwait(false);
                return channel;
            }
            catch
            {
                channels.TryRemove(localId, out _);
                if (channel.OpenAwaitable.IsCompletedSuccessfully)
                    try { await channel.CloseAsync().ConfigureAwait(false); } catch { }
                throw;
            }

        }

        private SshMuxChannel AllocateChannel(String ChannelType, Byte[] TypeData)
        {
            while (true)
            {
                var localId = unchecked((UInt32) Interlocked.Increment(ref nextLocalId));
                var channel = new SshMuxChannel(this, localId, ChannelType, TypeData);
                if (channels.TryAdd(localId, channel))
                    return channel;
            }
        }

        #endregion

        #region AcceptChannelAsync(CancellationToken)

        /// <summary>
        /// Await the next inbound channel that <see cref="ChannelAcceptor"/> accepted.
        /// </summary>
        public async ValueTask<SshMuxChannel> AcceptChannelAsync(CancellationToken CancellationToken = default)
            => await accepted.Reader.ReadAsync(CancellationToken).ConfigureAwait(false);

        #endregion

        #region SendGlobalRequestAsync(Name, WantReply, Data, CancellationToken)

        /// <summary>
        /// Send a global request (e.g. <c>tcpip-forward</c>); when <paramref name="WantReply"/>, await the SUCCESS/FAILURE reply.
        /// </summary>
        public async ValueTask<Boolean> SendGlobalRequestAsync(String Name, Boolean WantReply, Byte[] Data, CancellationToken CancellationToken = default)
            => (await SendGlobalRequestWithReplyAsync(Name, WantReply, Data, CancellationToken).ConfigureAwait(false)).Success;

        /// <summary>
        /// Send a global request and return the peer's full reply <i>including any response payload</i> —
        /// needed for requests that answer with data, such as <c>hostkeys-prove-00@openssh.com</c>.
        /// </summary>
        public async ValueTask<SshGlobalRequestReply> SendGlobalRequestWithReplyAsync(String Name, Boolean WantReply, Byte[] Data, CancellationToken CancellationToken = default)
        {

            if (!WantReply)
            {
                await SendAsync(SshChannelWire.GlobalRequest(Name, false, Data), CancellationToken).ConfigureAwait(false);
                return SshGlobalRequestReply.Ok;
            }

            var tcs = new TaskCompletionSource<SshGlobalRequestReply>(TaskCreationOptions.RunContinuationsAsynchronously);
            LinkedListNode<TaskCompletionSource<SshGlobalRequestReply>> node;

            // Serialize enqueue + wire send so concurrent want-reply global requests land in the same
            // FIFO order in pendingGlobalReplies and on the wire (RFC 4254 §4). globalRequestGate is
            // never held by ChannelData or DispatchAsync, so a rekey holding channel data cannot
            // deadlock global requests or control replies.
            await globalRequestGate.WaitAsync(CancellationToken).ConfigureAwait(false);
            try
            {
                lock (globalRepliesSync)
                {
                    if (ended is Exception gone)
                        throw gone;
                    if (Volatile.Read(ref disposed) != 0)
                        throw new SshChannelClosedException();
                    node = pendingGlobalReplies.AddLast(tcs);
                }

                try
                {
                    await SendAsync(SshChannelWire.GlobalRequest(Name, true, Data), CancellationToken).ConfigureAwait(false);
                }
                catch
                {
                    lock (globalRepliesSync)
                    {
                        if (node.List is not null)
                            pendingGlobalReplies.Remove(node);
                    }
                    throw;
                }
            }
            finally
            {
                globalRequestGate.Release();
            }

            return await tcs.Task.WaitAsync(CancellationToken).ConfigureAwait(false);

        }

        #endregion


        #region (internal) send helpers used by channels

        // BeforeWrite is asked each time the packet has its turn - again, once a key exchange it waited for is
        // over - and refuses it by throwing. Written is told that it is in the pipe, whatever comes of the flush.
        internal async ValueTask SendAsync(Byte[]             Payload,
                                           CancellationToken  CancellationToken  = default,
                                           Action?            BeforeWrite        = null,
                                           Action?            Written            = null)
        {
            RecordChannelActivity(Payload);
            ThrowIfDisposed();
            await transport.SendPacketCoreAsync(Payload, BeforeWrite ?? throwIfDisposed, CancellationToken, Written).ConfigureAwait(false);
        }

        internal void ThrowIfDisposed()
        {
            if (Volatile.Read(ref disposed) != 0)
                throw new SshChannelClosedException();
        }

        internal void Remove(UInt32 LocalId) => channels.TryRemove(LocalId, out _);

        // CHANNEL_OPEN (90) up to CHANNEL_FAILURE (100) is channel traffic; everything else is not.
        private void RecordChannelActivity(Byte[] Payload)
        {
            if (Payload.Length > 0 && Payload[0] is >= (Byte) SshMessageNumber.ChannelOpen and <= (Byte) SshMessageNumber.ChannelFailure)
                Interlocked.Exchange(ref lastChannelActivity, System.TimeProvider.System.GetTimestamp());
        }

        #endregion

        #region (private) run loop

        private async Task RunAsync()
        {
            try
            {
                while (true)
                {
                    var payload = await transport.ReceivePacketAsync(cts.Token).ConfigureAwait(false);
                    await DispatchAsync(payload).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) { }
            catch (Exception exception)         { FaultAll(exception); }
            finally                             { CompleteAll(); }
        }

        // The volume limit is checked on every send; time passes without one. On a quiet connection this
        // is what renews the keys once the interval is up - sleeping until the earliest moment it could
        // be, so a rekey in between (either side's) simply pushes the deadline out.
        private async Task RekeyOnTimeAsync(TimeSpan Interval)
        {
            try
            {
                while (!cts.IsCancellationRequested && ended is null)
                {

                    var wait = Interval - transport.TimeSinceKeyExchange;

                    if (wait <= TimeSpan.Zero)
                    {
                        await transport.StartRekeyAsync(cts.Token).ConfigureAwait(false);

                        // Started or already under way: either way the exchange needs a round trip.
                        wait = Interval < TimeSpan.FromSeconds(1) ? Interval : TimeSpan.FromSeconds(1);
                    }

                    await Task.Delay(wait, cts.Token).ConfigureAwait(false);

                }
            }
            catch
            {
                // Cancelled with the multiplexer, or the connection is gone - the receive loop reports that.
            }
        }

        private async ValueTask DispatchAsync(Byte[] Payload)
        {

            var message = (SshMessageNumber) Payload[0];

            RecordChannelActivity(Payload);

            switch (message)
            {

                case SshMessageNumber.ChannelOpen:
                    await HandleChannelOpenAsync(Payload).ConfigureAwait(false);
                    break;

                case SshMessageNumber.ChannelOpenConfirmation:
                {
                    var r = new SshPacketReader(Payload); r.ReadByte();
                    var local = r.ReadUInt32(); var remote = r.ReadUInt32(); var window = r.ReadUInt32(); var maxPkt = r.ReadUInt32();
                    if (channels.TryGetValue(local, out var ch))
                    {

                        // OpenSSH calls it an "open confirmation for non-opening channel" and disconnects.
                        if (!ch.IsOpening)
                            throw new SshWireException($"The peer confirmed channel {local} a second time.");

                        ch.OnOpenConfirmed(remote, window, maxPkt);

                    }
                    else
                        // The opener gave up (e.g. cancelled) before the peer's confirmation arrived — close
                        // the peer's half so it does not leak the channel.
                        await SendAsync(SshChannelWire.Close(remote)).ConfigureAwait(false);
                    break;
                }

                case SshMessageNumber.ChannelOpenFailure:
                {
                    var r = new SshPacketReader(Payload); r.ReadByte();
                    var local = r.ReadUInt32(); var reason = r.ReadUInt32(); var text = r.ReadString();

                    if (channels.TryGetValue(local, out var ch))
                    {

                        if (!ch.IsOpening)
                            throw new SshWireException($"The peer refused channel {local}, which is open.");

                        channels.TryRemove(local, out _);
                        ch.OnOpenFailed(reason, SshText.Printable(text));

                    }

                    break;
                }

                case SshMessageNumber.ChannelData:
                {
                    var r = new SshPacketReader(Payload); r.ReadByte();
                    var local = r.ReadUInt32(); var data = r.ReadBinaryString();
                    if (channels.TryGetValue(local, out var ch)) await ch.OnDataAsync(data).ConfigureAwait(false);
                    break;
                }

                case SshMessageNumber.ChannelExtendedData:
                {
                    var r = new SshPacketReader(Payload); r.ReadByte();
                    var local = r.ReadUInt32(); var code = r.ReadUInt32(); var data = r.ReadBinaryString();
                    if (channels.TryGetValue(local, out var ch)) await ch.OnExtendedDataAsync(code, data).ConfigureAwait(false);
                    break;
                }

                case SshMessageNumber.ChannelWindowAdjust:
                {
                    var r = new SshPacketReader(Payload); r.ReadByte();
                    var local = r.ReadUInt32(); var inc = r.ReadUInt32();
                    if (channels.TryGetValue(local, out var ch)) ch.OnWindowAdjust(inc);
                    break;
                }

                case SshMessageNumber.ChannelEof:
                {
                    var local = LocalOf(Payload);
                    if (channels.TryGetValue(local, out var ch)) await ch.OnEofAsync().ConfigureAwait(false);
                    break;
                }

                case SshMessageNumber.ChannelClose:
                {
                    var local = LocalOf(Payload);
                    if (channels.TryGetValue(local, out var ch)) await ch.OnCloseAsync().ConfigureAwait(false);
                    break;
                }

                case SshMessageNumber.ChannelRequest:
                {
                    var r = new SshPacketReader(Payload); r.ReadByte();
                    var local = r.ReadUInt32(); var type = r.ReadString(); var wantReply = r.ReadBoolean();
                    var rest  = Payload.AsSpan((Int32) r.Position).ToArray();
                    if (channels.TryGetValue(local, out var ch)) ch.OnRequest(new SshChannelRequest(type, wantReply, rest));
                    break;
                }

                case SshMessageNumber.ChannelSuccess:
                {
                    var local = LocalOf(Payload);
                    if (channels.TryGetValue(local, out var ch)) ch.OnRequestReply(true);
                    break;
                }

                case SshMessageNumber.ChannelFailure:
                {
                    var local = LocalOf(Payload);
                    if (channels.TryGetValue(local, out var ch)) ch.OnRequestReply(false);
                    break;
                }

                case SshMessageNumber.GlobalRequest:
                    await HandleGlobalRequestAsync(Payload).ConfigureAwait(false);
                    break;

                case SshMessageNumber.RequestSuccess:
                {
                    TaskCompletionSource<SshGlobalRequestReply>? okTcs = null;
                    lock (globalRepliesSync)
                    {
                        if (pendingGlobalReplies.First is { } first)
                        {
                            okTcs = first.Value;
                            pendingGlobalReplies.RemoveFirst();
                        }
                    }
                    okTcs?.TrySetResult(new SshGlobalRequestReply(true, Payload.AsSpan(1).ToArray()));
                    break;
                }

                case SshMessageNumber.RequestFailure:
                {
                    TaskCompletionSource<SshGlobalRequestReply>? failTcs = null;
                    lock (globalRepliesSync)
                    {
                        if (pendingGlobalReplies.First is { } first)
                        {
                            failTcs = first.Value;
                            pendingGlobalReplies.RemoveFirst();
                        }
                    }
                    failTcs?.TrySetResult(SshGlobalRequestReply.Failed);
                    break;
                }

                case SshMessageNumber.Ping:
                {
                    var r = new SshPacketReader(Payload); r.ReadByte(); var data = r.ReadBinaryString();
                    var abw = new ArrayBufferWriter<Byte>(); var w = new SshPacketWriter(abw);
                    w.WriteByte((Byte) SshMessageNumber.Pong); w.WriteBinaryString(data);
                    await SendAsync(abw.WrittenSpan.ToArray()).ConfigureAwait(false);
                    break;
                }

                case SshMessageNumber.KexInit:
                    await transport.RespondToRekeyAsync(Payload, cts.Token).ConfigureAwait(false);
                    break;

                // Why the peer went is why the connection ended, for everybody who waits on it.
                case SshMessageNumber.Disconnect:
                    var disconnected = SshDisconnectedException.From(Payload)!;
                    EndWith(new SshChannelClosedException(disconnected.Message, disconnected));
                    await cts.CancelAsync().ConfigureAwait(false);
                    break;

                // Nothing to do, and nothing unknown: an answer to a ping of ours, extensions, and what comes too
                // late for an authentication that is over - RFC 4252, section 5.1 wants that ignored.
                case SshMessageNumber.Pong:
                case SshMessageNumber.ExtInfo:
                case >= SshMessageNumber.UserAuthRequest and < SshMessageNumber.GlobalRequest:
                    break;

                // RFC 4253, section 11.4: what is not known MUST be answered so. Kept silent about, the peer
                // would wait for an answer that never comes.
                default:
                    await transport.SendUnimplementedAsync(transport.LastReceivedSequenceNumber, cts.Token).ConfigureAwait(false);
                    break;

            }

        }

        private async ValueTask HandleChannelOpenAsync(Byte[] Payload)
        {

            var r      = new SshPacketReader(Payload); r.ReadByte();
            var type   = r.ReadString();
            var sender = r.ReadUInt32();
            var window = r.ReadUInt32();
            var maxPkt = r.ReadUInt32();
            var rest   = Payload.AsSpan((Int32) r.Position).ToArray();

            var info   = new SshChannelOpenInfo(type, sender, window, maxPkt, rest);

            // Each of them holds memory until it is answered, and a peer may ask for as many as it likes.
            if (Interlocked.Increment(ref unanswered) > MaxUnansweredChannels)
            {
                Interlocked.Decrement(ref unanswered);
                await SendAsync(SshChannelWire.ChannelOpenFailure(sender, SshChannelOpenException.ResourceShortage, "too many pending channels")).ConfigureAwait(false);
                return;
            }

            var answer = AnswerChannelOpenAsync(info);

            // Answered at once, as nearly every channel is: in the order they came.
            if (answer.IsCompleted)
                await FinishChannelOpenAsync(info, answer).ConfigureAwait(false);

            // Not before a name is resolved or a target connected to, and nothing else on this connection
            // waits for that.
            else
                _ = Task.Run(async () => {
                        try
                        {
                            await FinishChannelOpenAsync(info, answer).ConfigureAwait(false);
                        }
                        catch (Exception exception)
                        {
                            // As it would have, had the receive loop waited for it.
                            Abort(exception);
                        }
                    });

        }

        /// <summary>
        /// What becomes of a channel the peer asked for: its handler, or none for <see cref="AcceptChannelAsync"/>,
        /// or why it is refused.
        /// </summary>
        private readonly record struct ChannelOpenAnswer(Func<SshMuxChannel, Task>? Handler, SshChannelOpenException? Refusal);

        private async ValueTask<ChannelOpenAnswer> AnswerChannelOpenAsync(SshChannelOpenInfo Info)
        {
            try
            {

                // The handler-capable responder gets first refusal; null means "not mine".
                if (ChannelResponder is not null && await ChannelResponder(Info).ConfigureAwait(false) is Func<SshMuxChannel, Task> handler)
                    return new (handler, null);

                // Before the acceptor is asked, which counts what it accepts.
                if (accepted.Reader.Count >= MaxQueuedAcceptedChannels)
                    return new (null, new SshChannelOpenException(SshChannelOpenException.ResourceShortage, "too many pending channels"));

                if (await ChannelAcceptor(Info).ConfigureAwait(false))
                    return new (null, null);

            }
            catch (SshChannelOpenException refusal)
            {
                return new (null, refusal);
            }
            catch (OperationCanceledException)
            { }

            return new (null, new SshChannelOpenException(SshChannelOpenException.AdministrativelyProhibited, "administratively prohibited"));

        }

        private async ValueTask FinishChannelOpenAsync(SshChannelOpenInfo Info, ValueTask<ChannelOpenAnswer> Answer)
        {

            ChannelOpenAnswer answer;

            try
            {
                answer = await Answer.ConfigureAwait(false);
            }
            finally
            {
                Interlocked.Decrement(ref unanswered);
            }

            if (answer.Refusal is SshChannelOpenException refusal)
            {
                await SendAsync(SshChannelWire.ChannelOpenFailure(Info.SenderChannel, refusal.Reason, refusal.Message)).ConfigureAwait(false);
                return;
            }

            SshMuxChannel channel;

            do
            {
                channel = new SshMuxChannel(this, unchecked((UInt32) Interlocked.Increment(ref nextLocalId)), Info.ChannelType, Info.TypeData);
                channel.OnOpenConfirmed(Info.SenderChannel, Info.InitialWindow, Info.MaxPacket);
            }
            while (!channels.TryAdd(channel.LocalId, channel));

            // The connection may have ended meanwhile, and with it whoever would have failed this channel:
            // asked after the channel is registered, as in OpenChannelAsync.
            var gone = ended;

            if (gone is null)
                try
                {
                    await SendAsync(SshChannelWire.ChannelOpenConfirmation(Info.SenderChannel, channel.LocalId, InitialWindow, MaxPacket)).ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    gone = exception;
                }

            if (gone is not null)
            {
                channels.TryRemove(channel.LocalId, out _);
                channel.Fault(gone);
            }

            // Run in any case: what the handler holds is let go of by nobody else.
            if (answer.Handler is Func<SshMuxChannel, Task> handler)
                _ = Task.Run(async () => {
                        try { await handler(channel).ConfigureAwait(false); }
                        catch { try { await channel.CloseAsync().ConfigureAwait(false); } catch { } }
                    });

            else if (gone is null && !accepted.Writer.TryWrite(channel))
                await channel.CloseAsync().ConfigureAwait(false);

            if (gone is not null)
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(gone).Throw();

        }

        private async ValueTask HandleGlobalRequestAsync(Byte[] Payload)
        {
            var r         = new SshPacketReader(Payload); r.ReadByte();
            var name      = r.ReadString();
            var wantReply = r.ReadBoolean();
            var rest      = Payload.AsSpan((Int32) r.Position).ToArray();

            var info  = new SshGlobalRequestInfo(name, wantReply, rest);

            // The payload-capable responder gets first refusal; null means "not mine".
            var reply = GlobalRequestResponder is not null
                            ? await GlobalRequestResponder(info).ConfigureAwait(false)
                            : null;

            reply ??= await GlobalRequestHandler(info).ConfigureAwait(false)
                          ? SshGlobalRequestReply.Ok
                          : SshGlobalRequestReply.Failed;

            if (wantReply)
            {
                var data     = reply.Value.Data;
                var response = new Byte[1 + data.Length];
                response[0]  = (Byte) (reply.Value.Success ? SshMessageNumber.RequestSuccess : SshMessageNumber.RequestFailure);
                data.CopyTo(response, 1);
                await SendAsync(response).ConfigureAwait(false);
            }
        }

        private static UInt32 LocalOf(Byte[] Payload)
        {
            var r = new SshPacketReader(Payload); r.ReadByte();
            return r.ReadUInt32();
        }

        // Why the connection ended: the given reason, unless there was one before. It has ended from here on,
        // before anything that waits on it is failed: whoever wakes up from that asks for a connection that
        // lasts, and was given this one again where it still seemed to.
        private Exception EndWith(Exception Reason)
        {
            var reason = Interlocked.CompareExchange(ref ended, Reason, null) ?? Reason;
            completion.TrySetResult();
            return reason;
        }

        private void FaultAll(Exception Exception)
        {
            var reason = EndWith(Exception);
            foreach (var ch in channels.Values) ch.Fault(reason);
            DrainGlobalReplies(reason);
            accepted.Writer.TryComplete(reason);
        }

        /// <summary>
        /// Give the connection up from outside the receive loop - a keepalive nobody answered: what waits
        /// on it fails with <paramref name="Reason"/>, and the loop stops.
        /// </summary>
        internal void Abort(Exception Reason)
        {
            FaultAll(Reason);
            try { cts.Cancel(); } catch (ObjectDisposedException) { }
        }

        private void CompleteAll()
        {
            var reason = EndWith(new SshChannelClosedException());
            foreach (var ch in channels.Values) ch.Fault(reason);
            DrainGlobalReplies(reason);
            accepted.Writer.TryComplete();
            try { endedCts.Cancel(); } catch (ObjectDisposedException) { }
        }

        private void DrainGlobalReplies(Exception Exception)
        {
            List<TaskCompletionSource<SshGlobalRequestReply>>? pending = null;
            lock (globalRepliesSync)
            {
                if (pendingGlobalReplies.Count > 0)
                {
                    pending = [.. pendingGlobalReplies];
                    pendingGlobalReplies.Clear();
                }
            }
            if (pending is not null)
                foreach (var tcs in pending)
                    tcs.TrySetException(Exception);
        }

        #endregion

        #region DisposeAsync()

        /// <summary>
        /// Stop the multiplexer and tear down all channels.
        /// </summary>
        /// <remarks>
        /// <see cref="globalRequestGate"/> is not disposed. Disposing a SemaphoreSlim drops whoever waits for
        /// it without an answer, and whoever holds it then fails to release it. Not disposed, the gate goes
        /// to each waiter in turn, and each is refused. It never had a wait handle, so there is nothing to
        /// free.
        /// </remarks>
        public async ValueTask DisposeAsync()
        {

            // A second call waits for what the first one waits for, and is done.
            if (Interlocked.Exchange(ref disposed, 1) != 0)
            {
                try { await runTask.ConfigureAwait(false); } catch { }
                return;
            }

            await cts.CancelAsync().ConfigureAwait(false);
            try { await runTask.ConfigureAwait(false); } catch { }
            cts.Dispose();

        }

        #endregion

    }

}
