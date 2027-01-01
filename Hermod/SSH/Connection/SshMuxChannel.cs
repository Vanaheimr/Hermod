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

using System.Buffers;
using System.Buffers.Binary;
using System.IO.Pipelines;
using System.Threading.Channels;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH
{

    /// <summary>
    /// An inbound channel request routed to a channel (e.g. <c>exec</c>, <c>pty-req</c>, <c>exit-status</c>).
    /// </summary>
    /// <param name="Type">The request type.</param>
    /// <param name="WantReply">Whether the sender wants a CHANNEL_SUCCESS/FAILURE reply.</param>
    /// <param name="Data">The request-specific bytes (after type + want-reply).</param>
    public readonly record struct SshChannelRequest(String Type, Boolean WantReply, Byte[] Data);


    /// <summary>
    /// Thrown when a channel open is refused by the peer. Thrown by <see cref="SshChannelMultiplexer.ChannelResponder"/>
    /// or <see cref="SshChannelMultiplexer.ChannelAcceptor"/>, it refuses the peer's channel with this
    /// reason - and its message, which the peer reads.
    /// </summary>
    public sealed class SshChannelOpenException : Exception
    {

        /// <summary>
        /// SSH_OPEN_ADMINISTRATIVELY_PROHIBITED (RFC 4254, section 5.1).
        /// </summary>
        public const UInt32 AdministrativelyProhibited  = 1;

        /// <summary>
        /// SSH_OPEN_CONNECT_FAILED: what the channel was to go to cannot be reached.
        /// </summary>
        public const UInt32 ConnectFailed               = 2;

        /// <summary>
        /// SSH_OPEN_UNKNOWN_CHANNEL_TYPE.
        /// </summary>
        public const UInt32 UnknownChannelType          = 3;

        /// <summary>
        /// SSH_OPEN_RESOURCE_SHORTAGE.
        /// </summary>
        public const UInt32 ResourceShortage            = 4;

        /// <summary>
        /// The SSH_MSG_CHANNEL_OPEN_FAILURE reason code.
        /// </summary>
        public UInt32 Reason { get; }
        /// <summary>
        /// Create a channel-open exception.
        /// </summary>
        public SshChannelOpenException(UInt32 Reason, String Message) : base(Message) { this.Reason = Reason; }
    }


    /// <summary>
    /// One channel on a <see cref="SshChannelMultiplexer"/>: inbound data is exposed as <see cref="Input"/> /
    /// <see cref="Error"/> streams (reading them replenishes the receive window), outbound data goes through
    /// <see cref="SendDataAsync"/> with the peer's window as backpressure, and channel requests flow both ways
    /// (<see cref="SendRequestAsync"/> / <see cref="ReadRequestAsync"/>). The multiplexer's receive loop feeds
    /// this object; consumers never touch the transport directly.
    /// </summary>
    public sealed class SshMuxChannel
    {

        #region Data

        private const Int32  MaxQueuedRequests      = 256;
        internal const UInt32 WindowAdjustThreshold = SshChannelMultiplexer.InitialWindow / 2;

        private readonly SshChannelMultiplexer                  mux;
        private readonly Pipe                                   stdout         = new (new PipeOptions(pauseWriterThreshold: 0, useSynchronizationContext: false));
        private readonly Pipe                                   stderr         = new (new PipeOptions(pauseWriterThreshold: 0, useSynchronizationContext: false));
        private readonly Channel<SshChannelRequest>             requests       = System.Threading.Channels.Channel.CreateBounded<SshChannelRequest>(
                                                                                     new BoundedChannelOptions(MaxQueuedRequests) {
                                                                                         FullMode     = BoundedChannelFullMode.Wait,
                                                                                         SingleWriter = true
                                                                                     });
        private readonly SemaphoreSlim                          requestGate    = new (1, 1);
        private readonly LinkedList<TaskCompletionSource<Boolean>> requestReplies = new ();
        private readonly TaskCompletionSource                   openTcs        = new (TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource                   closeTcs       = new (TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly Lock                                   sync           = new ();

        private UInt32                         remoteId;
        private UInt32                         remoteMaxPacket = SshChannelMultiplexer.MaxPacket;
        private Int64                          remoteWindow;
        private Int64                          bytesSent;
        private Int64                          localWindow     = SshChannelMultiplexer.InitialWindow;
        private UInt32                         pendingWindowAdjust;
        private TaskCompletionSource?          windowGrew;
        private Exception?                     faulted;
        private Boolean               sentEof, sentClose, sentExit, inboundDone;
        private volatile Boolean      closeWritten;            // set when the CLOSE has its turn, asked when anything else has
        private readonly Action       beforeData;
        private readonly Action       beforeClose;
        private Stream?                        inputStream, errorStream;

        #endregion

        #region Properties

        /// <summary>
        /// Our local channel id.
        /// </summary>
        public UInt32   LocalId      { get; }

        /// <summary>
        /// The channel type (<c>session</c>, <c>direct-tcpip</c>, <c>forwarded-tcpip</c>, …).
        /// </summary>
        public String   ChannelType  { get; }

        /// <summary>
        /// The type-specific open bytes (e.g. the host/port block for a forwarding channel).
        /// </summary>
        public Byte[]   OpenData     { get; }

        /// <summary>
        /// The inbound data stream (stdout); reading it returns receive-window credit to the peer.
        /// </summary>
        public Stream   Input   => inputStream ??= new ChannelReadStream(stdout.Reader, n => Replenish((UInt32) n));

        /// <summary>
        /// The inbound extended-data stream (stderr); reading it also returns window credit.
        /// </summary>
        public Stream   Error   => errorStream ??= new ChannelReadStream(stderr.Reader, n => Replenish((UInt32) n));

        /// <summary>
        /// Completes when the channel is fully closed.
        /// </summary>
        public Task     Closed  => closeTcs.Task;

        internal Task          OpenAwaitable => openTcs.Task;

        /// <summary>
        /// Whether the peer has still to answer the CHANNEL_OPEN of this channel.
        /// </summary>
        internal Boolean       IsOpening     => !openTcs.Task.IsCompleted;

        /// <summary>
        /// How much data has left on this channel: whether the peer still takes any.
        /// </summary>
        internal Int64  BytesSent => Interlocked.Read(ref bytesSent);

        /// <summary>
        /// Whether the peer closed the channel or the connection failed. True from the moment a send fails
        /// for it, which is a little before <see cref="Closed"/> completes.
        /// </summary>
        internal Boolean IsOver
        {
            get
            {
                lock (sync)
                    return faulted is not null;
            }
        }

        #endregion

        #region Constructor(s)

        internal SshMuxChannel(SshChannelMultiplexer Mux, UInt32 LocalId, String ChannelType, Byte[] OpenData)
        {
            this.mux          = Mux;
            this.LocalId      = LocalId;
            this.ChannelType  = ChannelType;
            this.OpenData     = OpenData;
            this.beforeData   = RefuseAfterClose;
            this.beforeClose  = () => { Mux.ThrowIfDisposed(); closeWritten = true; };
        }

        // Asked when the packet has its turn, not when it was handed over: data waits for a key exchange to end
        // while a CLOSE is queued behind its KEXINIT, and so the CLOSE overtook it. To the peer the channel was
        // gone then - OpenSSH ends the connection over a "packet [that] referred to nonexistent channel".
        private void RefuseAfterClose()
        {

            mux.ThrowIfDisposed();

            if (closeWritten)
                throw new SshChannelClosedException();

        }

        #endregion


        #region Outbound

        /// <summary>
        /// Send bytes as channel data, chunked to the peer's max packet and honouring the peer's window.
        /// </summary>
        public ValueTask SendDataAsync(ReadOnlyMemory<Byte> Data, CancellationToken CancellationToken = default)
            => SendWindowedAsync(Data, Extended: false, CancellationToken);

        /// <summary>
        /// Send bytes as extended (stderr) channel data, chunked to the peer's max packet and honouring
        /// the peer's window (RFC 4254 §5.2).
        /// </summary>
        public ValueTask SendErrorAsync(ReadOnlyMemory<Byte> Data, CancellationToken CancellationToken = default)
            => SendWindowedAsync(Data, Extended: true, CancellationToken);

        private async ValueTask SendWindowedAsync(ReadOnlyMemory<Byte> Data, Boolean Extended, CancellationToken CancellationToken)
        {
            var offset     = 0;
            var isWritten  = false;
            void written() => isWritten = true;

            while (offset < Data.Length)
            {
                Task? wait  = null;
                Int32 chunk = 0;
                lock (sync)
                {
                    if (faulted is not null)
                        throw faulted;

                    if (remoteWindow <= 0)
                    {
                        windowGrew ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                        wait = windowGrew.Task;
                    }
                    else
                    {
                        // Reserve the peer window credit BEFORE awaiting the send so concurrent writers
                        // on the same channel cannot oversubscribe remoteWindow.
                        var remaining = (UInt32) (Data.Length - offset);
                        var maxChunk  = Math.Min(remoteMaxPacket, remaining);
                        chunk         = (Int32) Math.Min((Int64) maxChunk, remoteWindow);
                        remoteWindow -= chunk;
                    }
                }

                if (wait is not null)
                {
                    await wait.WaitAsync(CancellationToken).ConfigureAwait(false);
                    continue;
                }

                if (chunk <= 0) continue;

                var packet = Extended
                                 ? SshChannelWire.ChannelExtendedData(remoteId, 1, Data.Slice(offset, chunk).Span)
                                 : SshChannelWire.ChannelData(remoteId, Data.Slice(offset, chunk).Span);

                isWritten = false;

                try
                {
                    await mux.SendAsync(packet, CancellationToken, beforeData, written).ConfigureAwait(false);
                }
                catch when (!isWritten)
                {
                    // Nothing was sent, so the peer will never adjust the window for it.
                    GiveBackRemoteWindow(chunk);
                    throw;
                }

                offset += chunk;
                Interlocked.Add(ref bytesSent, chunk);
            }
        }

        /// <summary>
        /// Send a channel request; when <paramref name="WantReply"/>, await the SUCCESS/FAILURE reply.
        /// </summary>
        /// <remarks>
        /// An <c>exit-status</c> or <c>exit-signal</c> sent this way is the channel's exit, so that
        /// <see cref="SendExitStatusAsync"/> sends no second one.
        /// </remarks>
        public async ValueTask<Boolean> SendRequestAsync(String Type, Boolean WantReply, Byte[] Payload, CancellationToken CancellationToken = default)
        {
            if (Type is "exit-status" or "exit-signal")
                lock (sync) sentExit = true;

            if (!WantReply)
            {
                await mux.SendAsync(SshChannelWire.ChannelRequest(remoteId, Type, false, Payload), CancellationToken, beforeData).ConfigureAwait(false);
                return true;
            }

            var tcs = new TaskCompletionSource<Boolean>(TaskCreationOptions.RunContinuationsAsynchronously);
            LinkedListNode<TaskCompletionSource<Boolean>> node;

            // Serialize enqueue + wire send so concurrent want-reply channel requests stay strictly FIFO
            // with the peer's CHANNEL_SUCCESS / CHANNEL_FAILURE replies (RFC 4254 §5.4).
            await requestGate.WaitAsync(CancellationToken).ConfigureAwait(false);
            try
            {
                lock (sync)
                {
                    if (faulted is not null)
                        throw faulted;
                    node = requestReplies.AddLast(tcs);
                }

                try
                {
                    await mux.SendAsync(SshChannelWire.ChannelRequest(remoteId, Type, true, Payload), CancellationToken, beforeData).ConfigureAwait(false);
                }
                catch
                {
                    lock (sync)
                    {
                        if (node.List is not null)
                            requestReplies.Remove(node);
                    }
                    throw;
                }
            }
            finally
            {
                requestGate.Release();
            }

            return await tcs.Task.WaitAsync(CancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// Tell the peer how the program behind this channel ended: the channel request <c>exit-status</c>
        /// (RFC 4254, section 6.10), once. Not where an <c>exit-status</c> or <c>exit-signal</c> went out
        /// already, and not after CLOSE, after which nothing may be sent on the channel. Whether it was sent.
        /// </summary>
        /// <param name="ExitStatus">The exit status: 0 for success.</param>
        /// <param name="CancellationToken">A cancellation token.</param>
        public async ValueTask<Boolean> SendExitStatusAsync(UInt32 ExitStatus, CancellationToken CancellationToken = default)
        {

            Boolean send;
            lock (sync) { send = !sentExit && !sentClose; sentExit = true; }

            if (!send)
                return false;

            var payload = new Byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(payload, ExitStatus);

            try
            {
                await mux.SendAsync(SshChannelWire.ChannelRequest(remoteId, "exit-status", false, payload), CancellationToken, beforeData).ConfigureAwait(false);
            }
            catch (SshChannelClosedException) when (closeWritten)
            {
                return false;   // the CLOSE was quicker
            }

            return true;

        }

        /// <summary>
        /// Send EOF (no more outbound data).
        /// </summary>
        public async ValueTask SendEofAsync(CancellationToken CancellationToken = default)
        {
            Boolean send;
            lock (sync) { send = !sentEof; sentEof = true; }
            if (send) await SendUnlessClosedAsync(SshChannelWire.Eof(remoteId), CancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// Send EOF and CLOSE for this channel.
        /// </summary>
        public async ValueTask CloseAsync(CancellationToken CancellationToken = default)
        {
            Boolean sendEof, sendClose;
            lock (sync) { sendEof = !sentEof; sentEof = true; sendClose = !sentClose; sentClose = true; }
            if (sendEof)   await SendUnlessClosedAsync(SshChannelWire.Eof(remoteId), CancellationToken).ConfigureAwait(false);
            if (sendClose) await mux.SendAsync(SshChannelWire.Close(remoteId), CancellationToken, beforeClose).ConfigureAwait(false);
        }

        #endregion

        #region Inbound

        /// <summary>
        /// Read the next inbound channel request (e.g. the server reads <c>exec</c>, the client reads <c>exit-status</c>); null at end.
        /// </summary>
        public async ValueTask<SshChannelRequest?> ReadRequestAsync(CancellationToken CancellationToken = default)
        {
            try
            {
                if (await requests.Reader.WaitToReadAsync(CancellationToken).ConfigureAwait(false) && requests.Reader.TryRead(out var req))
                    return req;
                return null;
            }
            catch (ChannelClosedException) { return null; }
        }

        /// <summary>
        /// Reply to the most recent want-reply request (rarely needed directly; used by request handlers).
        /// </summary>
        public ValueTask ReplyAsync(Boolean Success, CancellationToken CancellationToken = default)
            => SendUnlessClosedAsync(Success ? SshChannelWire.ChannelSuccess(remoteId) : SshChannelWire.ChannelFailure(remoteId), CancellationToken);

        // An EOF and an answer say nothing any more on a channel that is closed - by the peer, often enough, who
        // asked for something and then left. They are not sent, and that is no error of whoever sent them.
        private async ValueTask SendUnlessClosedAsync(Byte[] Packet, CancellationToken CancellationToken)
        {
            try
            {
                await mux.SendAsync(Packet, CancellationToken, beforeData).ConfigureAwait(false);
            }
            catch (SshChannelClosedException) when (closeWritten)
            { }
        }

        #endregion

        #region AsStream()

        /// <summary>
        /// View this channel's data plane as a bidirectional <see cref="Stream"/> (read = stdout, write = channel data).
        /// </summary>
        public Stream AsStream() => new MuxChannelDuplexStream(this);

        private sealed class MuxChannelDuplexStream : Stream
        {
            private readonly SshMuxChannel  channel;
            private readonly Stream         input;
            private Boolean                 closed;

            public MuxChannelDuplexStream(SshMuxChannel Channel) { channel = Channel; input = Channel.Input; }

            public override ValueTask<Int32> ReadAsync(Memory<Byte> b, CancellationToken ct = default) => input.ReadAsync(b, ct);
            public override Task<Int32> ReadAsync(Byte[] b, Int32 o, Int32 c, CancellationToken ct)      => input.ReadAsync(b.AsMemory(o, c), ct).AsTask();
            public override Int32 Read(Byte[] b, Int32 o, Int32 c)                                       => input.ReadAsync(b.AsMemory(o, c)).AsTask().GetAwaiter().GetResult();

            public override ValueTask WriteAsync(ReadOnlyMemory<Byte> b, CancellationToken ct = default) => channel.SendDataAsync(b, ct);
            public override Task WriteAsync(Byte[] b, Int32 o, Int32 c, CancellationToken ct)            => channel.SendDataAsync(b.AsMemory(o, c), ct).AsTask();
            public override void Write(Byte[] b, Int32 o, Int32 c)                                       => channel.SendDataAsync(b.AsMemory(o, c)).AsTask().GetAwaiter().GetResult();

            public override Boolean CanRead => !closed;
            public override Boolean CanWrite => !closed;
            public override Boolean CanSeek => false;
            public override Int64 Length => throw new NotSupportedException();
            public override Int64 Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
            public override void Flush() { }
            public override Task FlushAsync(CancellationToken ct) => Task.CompletedTask;
            public override Int64 Seek(Int64 o, SeekOrigin s) => throw new NotSupportedException();
            public override void SetLength(Int64 v) => throw new NotSupportedException();

            public override async ValueTask DisposeAsync()
            {
                if (closed) return; closed = true;
                try { await channel.CloseAsync().ConfigureAwait(false); } catch { }
                await base.DisposeAsync().ConfigureAwait(false);
            }
            protected override void Dispose(Boolean disposing)
            {
                if (closed) return; closed = true;
                if (disposing) try { channel.CloseAsync().AsTask().GetAwaiter().GetResult(); } catch { }
                base.Dispose(disposing);
            }
        }

        #endregion


        #region (internal) events from the multiplexer

        internal void OnOpenConfirmed(UInt32 RemoteId, UInt32 Window, UInt32 MaxPacket = SshChannelMultiplexer.MaxPacket)
        {
            lock (sync)
            {
                remoteId        = RemoteId;
                remoteWindow    = Window;
                remoteMaxPacket = MaxPacket == 0 ? SshChannelMultiplexer.MaxPacket : Math.Min(MaxPacket, SshChannelMultiplexer.MaxPacket);
            }
            openTcs.TrySetResult();
        }

        internal void OnOpenFailed(UInt32 Reason, String Text)
            => openTcs.TrySetException(new SshChannelOpenException(Reason, Text));

        internal async ValueTask OnDataAsync(Byte[] Data)
        {

            if (DropAfterEof(Data.Length))
                return;

            ConsumeLocalWindow(Data.Length);
            await stdout.Writer.WriteAsync(Data).ConfigureAwait(false);

        }

        internal async ValueTask OnExtendedDataAsync(UInt32 Code, Byte[] Data)
        {

            if (DropAfterEof(Data.Length))
                return;

            ConsumeLocalWindow(Data.Length);
            if (Code == 1) await stderr.Writer.WriteAsync(Data).ConfigureAwait(false);
            else           Replenish((UInt32) Data.Length);   // unknown extended data: just return the window
        }

        // The reader has seen the end of the data, and writing behind it is an error of the pipe - which ended
        // the connection, with every other channel on it. OpenSSH ignores such data, counting it against the
        // window all the same.
        private Boolean DropAfterEof(Int32 Bytes)
        {

            lock (sync)
                if (!inboundDone)
                    return false;

            ConsumeLocalWindow(Bytes);
            Replenish((UInt32) Bytes);

            return true;

        }

        private void GiveBackRemoteWindow(Int32 Bytes)
        {
            TaskCompletionSource? grew;
            lock (sync) { remoteWindow += Bytes; grew = windowGrew; windowGrew = null; }
            grew?.TrySetResult();
        }

        private void ConsumeLocalWindow(Int32 Bytes)
        {
            if (Bytes == 0) return;
            Boolean overflow;
            lock (sync)
            {
                localWindow -= Bytes;
                overflow     = localWindow < 0;
            }
            if (overflow)
                throw new SshWireException($"Peer exceeded the receive window on channel {LocalId}.");
        }

        internal void OnWindowAdjust(UInt32 Increment)
        {
            TaskCompletionSource? grew;
            lock (sync) { remoteWindow += Increment; grew = windowGrew; windowGrew = null; }
            grew?.TrySetResult();
        }

        internal async ValueTask OnEofAsync() => await CompleteDataAsync().ConfigureAwait(false);

        internal async ValueTask OnCloseAsync()
        {
            Boolean sendClose;
            lock (sync) { sendClose = !sentClose; sentClose = true; }
            if (sendClose) await mux.SendAsync(SshChannelWire.Close(remoteId), BeforeWrite: beforeClose).ConfigureAwait(false);
            await CompleteDataAsync().ConfigureAwait(false);
            requests.Writer.TryComplete();   // no more inbound requests once the channel closes
            DrainRequestReplies(new SshChannelClosedException());

            // No window update follows a CLOSE. A writer waiting for one looks again,
            // and finds the channel closed.
            TaskCompletionSource? grew;
            lock (sync) { grew = windowGrew; windowGrew = null; }
            grew?.TrySetResult();

            closeTcs.TrySetResult();
            mux.Remove(LocalId);
        }

        internal void OnRequest(SshChannelRequest Request)
        {
            if (!requests.Writer.TryWrite(Request))
                throw new SshWireException($"Too many unread channel requests queued on channel {LocalId}.");
        }

        internal void OnRequestReply(Boolean Success)
        {
            TaskCompletionSource<Boolean>? tcs = null;
            lock (sync)
            {
                if (requestReplies.First is { } first)
                {
                    tcs = first.Value;
                    requestReplies.RemoveFirst();
                }
            }
            tcs?.TrySetResult(Success);
        }

        internal void Fault(Exception Exception)
        {
            openTcs.TrySetException(Exception);
            closeTcs.TrySetException(Exception);
            try { stdout.Writer.Complete(Exception); } catch { }
            try { stderr.Writer.Complete(Exception); } catch { }
            requests.Writer.TryComplete();
            DrainRequestReplies(Exception);
            TaskCompletionSource? grew;
            lock (sync) { grew = windowGrew; windowGrew = null; }
            grew?.TrySetException(Exception);
        }

        private void DrainRequestReplies(Exception Exception)
        {
            List<TaskCompletionSource<Boolean>>? pending = null;
            lock (sync)
            {
                faulted ??= Exception;
                if (requestReplies.Count > 0)
                {
                    pending = [.. requestReplies];
                    requestReplies.Clear();
                }
            }
            if (pending is not null)
                foreach (var tcs in pending)
                    tcs.TrySetException(Exception);
        }

        #endregion

        #region (private) helpers

        private async ValueTask CompleteDataAsync()
        {
            Boolean complete;
            lock (sync) { complete = !inboundDone; inboundDone = true; }
            if (complete)
            {
                await stdout.Writer.CompleteAsync().ConfigureAwait(false);
                await stderr.Writer.CompleteAsync().ConfigureAwait(false);
            }
        }

        private void Replenish(UInt32 Bytes)
        {
            if (Bytes == 0) return;

            UInt32 toSend = 0;
            lock (sync)
            {
                if (sentClose || faulted is not null)
                    return;

                pendingWindowAdjust += Bytes;
                if (pendingWindowAdjust >= WindowAdjustThreshold)
                {
                    toSend               = pendingWindowAdjust;
                    pendingWindowAdjust  = 0;
                    localWindow         += toSend;
                }
            }

            if (toSend > 0)
                _ = SendWindowAdjustSafeAsync(toSend);
        }

        private async Task SendWindowAdjustSafeAsync(UInt32 Increment)
        {
            try
            {
                await mux.SendAsync(SshChannelWire.WindowAdjust(remoteId, Increment)).ConfigureAwait(false);
            }
            catch
            {
                // The channel or connection closed before the window update went out — nothing to report.
            }
        }

        #endregion


        #region (private) ChannelReadStream

        private sealed class ChannelReadStream : Stream
        {
            private readonly PipeReader    reader;
            private readonly Action<Int32> onConsumed;

            public ChannelReadStream(PipeReader Reader, Action<Int32> OnConsumed) { reader = Reader; onConsumed = OnConsumed; }

            public override async ValueTask<Int32> ReadAsync(Memory<Byte> Buffer, CancellationToken CancellationToken = default)
            {
                var result = await reader.ReadAsync(CancellationToken).ConfigureAwait(false);
                if (result.Buffer.IsEmpty && result.IsCompleted)
                    return 0;
                var toCopy = (Int32) Math.Min(Buffer.Length, result.Buffer.Length);
                result.Buffer.Slice(0, toCopy).CopyTo(Buffer.Span);
                reader.AdvanceTo(result.Buffer.GetPosition(toCopy));
                onConsumed(toCopy);
                return toCopy;
            }

            public override Task<Int32> ReadAsync(Byte[] b, Int32 o, Int32 c, CancellationToken ct) => ReadAsync(b.AsMemory(o, c), ct).AsTask();
            public override Int32 Read(Byte[] b, Int32 o, Int32 c) => ReadAsync(b.AsMemory(o, c), CancellationToken.None).AsTask().GetAwaiter().GetResult();

            public override Boolean CanRead => true;
            public override Boolean CanSeek => false;
            public override Boolean CanWrite => false;
            public override Int64 Length => throw new NotSupportedException();
            public override Int64 Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
            public override void Flush() { }
            public override Int64 Seek(Int64 o, SeekOrigin s) => throw new NotSupportedException();
            public override void SetLength(Int64 v) => throw new NotSupportedException();
            public override void Write(Byte[] b, Int32 o, Int32 c) => throw new NotSupportedException();
        }

        #endregion

    }


    #region SshChannelWire — connection-protocol message builders

    internal static class SshChannelWire
    {

        public static Byte[] ChannelOpen(String Type, UInt32 Sender, UInt32 Window, UInt32 MaxPacket, Byte[] TypeData)
        {
            var abw = new ArrayBufferWriter<Byte>(); var w = new SshPacketWriter(abw);
            w.WriteByte((Byte) SshMessageNumber.ChannelOpen);
            w.WriteString(Type); w.WriteUInt32(Sender); w.WriteUInt32(Window); w.WriteUInt32(MaxPacket);
            var head = abw.WrittenSpan.ToArray();
            return Concat(head, TypeData);
        }

        public static Byte[] ChannelOpenConfirmation(UInt32 Recipient, UInt32 Sender, UInt32 Window, UInt32 MaxPacket)
            => Build(SshMessageNumber.ChannelOpenConfirmation, (ref SshPacketWriter w) => { w.WriteUInt32(Recipient); w.WriteUInt32(Sender); w.WriteUInt32(Window); w.WriteUInt32(MaxPacket); });

        public static Byte[] ChannelOpenFailure(UInt32 Recipient, UInt32 Reason, String Description)
            => Build(SshMessageNumber.ChannelOpenFailure, (ref SshPacketWriter w) => { w.WriteUInt32(Recipient); w.WriteUInt32(Reason); w.WriteString(Description); w.WriteString(""); });

        public static Byte[] ChannelData(UInt32 Recipient, ReadOnlySpan<Byte> Data)
        {
            var abw = new ArrayBufferWriter<Byte>(); var w = new SshPacketWriter(abw);
            w.WriteByte((Byte) SshMessageNumber.ChannelData); w.WriteUInt32(Recipient); w.WriteBinaryString(Data);
            return abw.WrittenSpan.ToArray();
        }

        public static Byte[] ChannelExtendedData(UInt32 Recipient, UInt32 Code, ReadOnlySpan<Byte> Data)
        {
            var abw = new ArrayBufferWriter<Byte>(); var w = new SshPacketWriter(abw);
            w.WriteByte((Byte) SshMessageNumber.ChannelExtendedData); w.WriteUInt32(Recipient); w.WriteUInt32(Code); w.WriteBinaryString(Data);
            return abw.WrittenSpan.ToArray();
        }

        public static Byte[] WindowAdjust(UInt32 Recipient, UInt32 Increment)
            => Build(SshMessageNumber.ChannelWindowAdjust, (ref SshPacketWriter w) => { w.WriteUInt32(Recipient); w.WriteUInt32(Increment); });

        public static Byte[] ChannelRequest(UInt32 Recipient, String Type, Boolean WantReply, Byte[] Payload)
        {
            var abw = new ArrayBufferWriter<Byte>(); var w = new SshPacketWriter(abw);
            w.WriteByte((Byte) SshMessageNumber.ChannelRequest); w.WriteUInt32(Recipient); w.WriteString(Type); w.WriteBoolean(WantReply);
            return Concat(abw.WrittenSpan.ToArray(), Payload);
        }

        public static Byte[] GlobalRequest(String Name, Boolean WantReply, Byte[] Data)
        {
            var abw = new ArrayBufferWriter<Byte>(); var w = new SshPacketWriter(abw);
            w.WriteByte((Byte) SshMessageNumber.GlobalRequest); w.WriteString(Name); w.WriteBoolean(WantReply);
            return Concat(abw.WrittenSpan.ToArray(), Data);
        }

        public static Byte[] Eof(UInt32 Recipient)            => Build(SshMessageNumber.ChannelEof,     (ref SshPacketWriter w) => w.WriteUInt32(Recipient));
        public static Byte[] Close(UInt32 Recipient)          => Build(SshMessageNumber.ChannelClose,   (ref SshPacketWriter w) => w.WriteUInt32(Recipient));
        public static Byte[] ChannelSuccess(UInt32 Recipient) => Build(SshMessageNumber.ChannelSuccess, (ref SshPacketWriter w) => w.WriteUInt32(Recipient));
        public static Byte[] ChannelFailure(UInt32 Recipient) => Build(SshMessageNumber.ChannelFailure, (ref SshPacketWriter w) => w.WriteUInt32(Recipient));

        private delegate void Write(ref SshPacketWriter Writer);

        private static Byte[] Build(SshMessageNumber Message, Write Body)
        {
            var abw = new ArrayBufferWriter<Byte>(); var w = new SshPacketWriter(abw);
            w.WriteByte((Byte) Message);
            Body(ref w);
            return abw.WrittenSpan.ToArray();
        }

        private static Byte[] Concat(Byte[] A, Byte[] B)
        {
            if (B.Length == 0) return A;
            var result = new Byte[A.Length + B.Length];
            A.CopyTo(result, 0); B.CopyTo(result, A.Length);
            return result;
        }

    }

    #endregion

}
