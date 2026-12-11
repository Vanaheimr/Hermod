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

using System.Buffers.Binary;
using System.IO.Pipelines;

using Microsoft.Extensions.Logging;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// Sends what a DNS server pushes in a DSO session that a protocol of its own carries: DSO
    /// unidirectional messages, in wire format - PUSH, and a Retry Delay. False where they did not
    /// reach the client.
    /// </summary>
    /// <param name="Messages">The messages, in the order the server sent them.</param>
    /// <param name="CancellationToken">Gives up the wait.</param>
    public delegate Task<Boolean> DNSDSOPushSender(IReadOnlyList<Byte[]>  Messages,
                                                   CancellationToken      CancellationToken);


    /// <summary>
    /// The server half of a DSO session (RFC 8490) that a protocol of its own carries, message by
    /// message: OCPP's SubscribeDNS and PushDNS of the white paper "DNS Push for OCPP" (section
    /// 4.3). One per connection of that protocol, which is the session; disposed of when it ends.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The DSO messages are served as those of a DNS-over-TLS connection are - the same zones, push
    /// proxy, limits per client and events -, by the server's own handler of framed DNS streams on
    /// a stream in memory, with neither a read timeout nor an inactivity timeout or a keepalive
    /// interval: the connection is kept by its own protocol.
    /// </para>
    /// <para>
    /// What the server pushes goes out by <see cref="DNSDSOPushSender"/>, one batch at a time, at
    /// most <see cref="MaxBatchSize"/> messages; what comes meanwhile waits for the next one.
    /// Keepalives the server sends are dropped. A session the server ends - with a Retry Delay, or
    /// for a protocol error - is ended for the client with a Retry Delay as well, so that it knows
    /// its subscriptions are gone; the next messages begin a new one.
    /// </para>
    /// </remarks>
    public sealed class DNSDelegatedDSOSession : IAsyncDisposable
    {

        #region (class) Served

        /// <summary>
        /// One DSO session of the server, on one stream in memory.
        /// </summary>
        private sealed class Served
        {

            public Pipe                     ToServer    { get; } = new ();
            public Pipe                     FromServer  { get; } = new ();
            public CancellationTokenSource  Stop        { get; } = new ();
            public Task                     Serving     { get; set; } = Task.CompletedTask;
            public Task                     Reading     { get; set; } = Task.CompletedTask;
            public Boolean                  RetryDelaySent;
            public Boolean                  Closed;

            public Dictionary<UInt16, TaskCompletionSource<Byte[]>> Waiting { get; } = [];

        }

        #endregion

        #region (class) Duplex

        private sealed class Duplex(PipeReader Reader, PipeWriter Writer) : Stream
        {

            private readonly Stream reader = Reader.AsStream();
            private readonly Stream writer = Writer.AsStream();

            public override Boolean CanRead   => true;
            public override Boolean CanSeek   => false;
            public override Boolean CanWrite  => true;
            public override Int64   Length    => throw new NotSupportedException();
            public override Int64   Position  { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

            public override void Flush() => writer.Flush();
            public override Task FlushAsync(CancellationToken CancellationToken) => writer.FlushAsync(CancellationToken);
            public override Int32 Read(Byte[] Buffer, Int32 Offset, Int32 Count) => reader.Read(Buffer, Offset, Count);
            public override ValueTask<Int32> ReadAsync(Memory<Byte> Buffer, CancellationToken CancellationToken = default) => reader.ReadAsync(Buffer, CancellationToken);
            public override Task<Int32> ReadAsync(Byte[] Buffer, Int32 Offset, Int32 Count, CancellationToken CancellationToken) => reader.ReadAsync(Buffer, Offset, Count, CancellationToken);
            public override void Write(Byte[] Buffer, Int32 Offset, Int32 Count) => writer.Write(Buffer, Offset, Count);
            public override ValueTask WriteAsync(ReadOnlyMemory<Byte> Buffer, CancellationToken CancellationToken = default) => writer.WriteAsync(Buffer, CancellationToken);
            public override Task WriteAsync(Byte[] Buffer, Int32 Offset, Int32 Count, CancellationToken CancellationToken) => writer.WriteAsync(Buffer, Offset, Count, CancellationToken);
            public override Int64 Seek(Int64 Offset, SeekOrigin Origin) => throw new NotSupportedException();
            public override void SetLength(Int64 Value) => throw new NotSupportedException();

        }

        #endregion

        #region Data

        /// <summary>
        /// The most messages in one batch where nobody says otherwise: 16, as a PushDNS carries.
        /// </summary>
        public const Byte DefaultMaxBatchSize = 16;

        /// <summary>
        /// The Retry Delay a client is sent where the server ended a session for an error.
        /// </summary>
        public static readonly TimeSpan ErrorRetryDelay = TimeSpan.FromMinutes(1);

        private readonly Func<Stream, CancellationToken, Task>  serve;
        private readonly DNSDSOPushSender                       push;
        private readonly ILogger                                logger;
        private readonly Lock                                   sync       = new ();
        private readonly SemaphoreSlim                          writeLock  = new (1, 1);
        private readonly List<Byte[]>                           pushQueue  = [];
        private readonly CancellationTokenSource                lifetime   = new ();

        private Served?  current;
        private Boolean  pushing;
        private Boolean  disposed;

        #endregion

        #region Properties

        /// <summary>
        /// How the client is named in log lines.
        /// </summary>
        public String    Name               { get; }

        /// <summary>
        /// The most messages in one batch of the push sender.
        /// </summary>
        public Byte      MaxBatchSize       { get; }

        /// <summary>
        /// How long the messages of a batch wait for the server's responses to its requests.
        /// </summary>
        public TimeSpan  ResponseTimeout    { get; set; } = TimeSpan.FromSeconds(10);

        /// <summary>
        /// How often a batch of pushed messages is sent again where it did not reach the client,
        /// before the session is given up.
        /// </summary>
        public Byte      PushAttempts       { get; set; } = 3;

        #endregion

        #region Constructor(s)

        internal DNSDelegatedDSOSession(String                                 Name,
                                        Func<Stream, CancellationToken, Task>  Serve,
                                        DNSDSOPushSender                       Push,
                                        Byte                                   MaxBatchSize,
                                        ILogger                                Logger)
        {

            this.Name          = Name;
            this.serve         = Serve;
            this.push          = Push ?? throw new ArgumentNullException(nameof(Push));
            this.MaxBatchSize  = MaxBatchSize == 0
                                     ? throw new ArgumentOutOfRangeException(nameof(MaxBatchSize), "A batch holds at least one message.")
                                     : MaxBatchSize;
            this.logger        = Logger;

        }

        #endregion


        #region AnswerAsync(Messages, CancellationToken)

        /// <summary>
        /// Serve the DSO messages the client sent - SUBSCRIBE, UNSUBSCRIBE, RECONFIRM -, in their
        /// order, and hand back the responses to the requests among them, in their order. A request
        /// the server does not answer in time gets SERVFAIL.
        /// </summary>
        /// <param name="Messages">The DSO messages, in wire format.</param>
        /// <param name="CancellationToken">Gives up the wait.</param>
        /// <exception cref="ArgumentException">A message is no DSO request or unidirectional message, or two requests have the same MESSAGE ID.</exception>
        public async Task<IReadOnlyList<Byte[]>> AnswerAsync(IReadOnlyList<Byte[]>  Messages,
                                                             CancellationToken      CancellationToken = default)
        {

            ArgumentNullException.ThrowIfNull(Messages);

            var ids = new List<UInt16>();

            foreach (var message in Messages)
            {

                // RFC 1035 §4.1.1: QR is the first bit of the third octet, OPCODE the four after it.
                if (message is null || message.Length < DSOMessage.HeaderLength || (message[2] & 0x80) != 0 || ((message[2] >> 3) & 0x0F) != (Byte) DNSOpcode.DSO)
                    throw new ArgumentException("Every message is a DSO request or a DSO unidirectional message (RFC 8490 §5.4).", nameof(Messages));

                var id = BinaryPrimitives.ReadUInt16BigEndian(message);

                if (id != 0)
                {

                    if (ids.Contains(id))
                        throw new ArgumentException($"Two requests with the MESSAGE ID {id} (RFC 8490 §5.4.1).", nameof(Messages));

                    ids.Add(id);

                }

            }

            await writeLock.WaitAsync(CancellationToken).ConfigureAwait(false);

            Served                                       served;
            List<TaskCompletionSource<Byte[]>>           waiters = [];

            try
            {

                lock (sync)
                {

                    ObjectDisposedException.ThrowIf(disposed, this);

                    served = current ??= Start();

                    foreach (var id in ids)
                    {

                        if (served.Waiting.ContainsKey(id))
                            throw new ArgumentException($"A request with the MESSAGE ID {id} still waits for its response (RFC 8490 §5.4.1).", nameof(Messages));

                        var waiter = new TaskCompletionSource<Byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
                        served.Waiting[id] = waiter;
                        waiters.Add(waiter);

                    }

                }

                // A session closed meanwhile answers the requests with SERVFAIL as it ends.
                if (!served.Closed)
                    foreach (var message in Messages)
                        await served.ToServer.Writer.WriteAsync(DNSServer.FramedDNSMessage(message), CancellationToken).ConfigureAwait(false);

            }
            finally
            {
                writeLock.Release();
            }

            var responses = new List<Byte[]>(ids.Count);

            for (var i = 0; i < ids.Count; i++)
            {

                try
                {
                    responses.Add(await waiters[i].Task.WaitAsync(ResponseTimeout, CancellationToken).ConfigureAwait(false));
                }
                catch (TimeoutException)
                {

                    lock (sync)
                        served.Waiting.Remove(ids[i]);

                    responses.Add(DSOMessage.Response(ids[i], DNSResponseCodes.ServerFailure).ToByteArray());

                }

            }

            return responses;

        }

        #endregion


        #region (private) Start()

        /// <summary>
        /// Begin a session of the server on a new stream in memory. Under sync.
        /// </summary>
        private Served Start()
        {

            var served = new Served();
            var token  = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token, served.Stop.Token).Token;

            served.Serving = Task.Run(async () => {

                try
                {
                    await serve(new Duplex(served.ToServer.Reader, served.FromServer.Writer), token).ConfigureAwait(false);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    logger.LogInformation(e, "The DSO session of {Client} carried through a delegate ended", Name);
                }
                finally
                {
                    await served.FromServer.Writer.CompleteAsync().ConfigureAwait(false);
                }

            });

            served.Reading = Task.Run(() => ReadAsync(served));

            return served;

        }

        #endregion

        #region (private) ReadAsync(Served)

        /// <summary>
        /// Take what the server writes: responses to the requests waiting, and the messages it
        /// pushes. When the stream ends, so does the session.
        /// </summary>
        private async Task ReadAsync(Served Served)
        {

            var stream = Served.FromServer.Reader.AsStream();
            var length = new Byte[2];

            try
            {
                while (true)
                {

                    await stream.ReadExactlyAsync(length).ConfigureAwait(false);

                    var message = new Byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
                    await stream.ReadExactlyAsync(message).ConfigureAwait(false);

                    if (message.Length < DSOMessage.HeaderLength)
                        continue;

                    var id = BinaryPrimitives.ReadUInt16BigEndian(message);

                    if (id != 0)
                    {

                        TaskCompletionSource<Byte[]>? waiter;

                        lock (sync)
                            Served.Waiting.Remove(id, out waiter);

                        waiter?.TrySetResult(message);
                        continue;

                    }

                    if (!DSOMessage.TryParse(message, out var unidirectional, out _))
                        continue;

                    switch (unidirectional.PrimaryTLV)
                    {

                        // A carried session has no timers to update.
                        case DSOKeepaliveTLV:
                            continue;

                        // The client is told, and the server's session closed from this side,
                        // as a client closes its connection (RFC 8490 §6.6.1): the next messages
                        // begin a new one.
                        case DSORetryDelayTLV:

                            Served.RetryDelaySent = true;

                            Push(message);

                            lock (sync)
                                if (current == Served)
                                    current = null;

                            await CloseAsync(Served).ConfigureAwait(false);
                            continue;

                    }

                    Push(message);

                }
            }
            catch (Exception e) when (e is EndOfStreamException or OperationCanceledException or ObjectDisposedException or IOException)
            { }

            await Ended(Served).ConfigureAwait(false);

        }

        #endregion

        #region (private) Ended(Served)

        /// <summary>
        /// The server ended the session of the given stream: the requests waiting get SERVFAIL, and a
        /// client that was not told with a Retry Delay is told now.
        /// </summary>
        private async Task Ended(Served Served)
        {

            List<(UInt16 Id, TaskCompletionSource<Byte[]> Waiter)> waiters;
            Boolean                                                tell;

            lock (sync)
            {

                waiters = [.. Served.Waiting.Select(waiting => (waiting.Key, waiting.Value))];
                Served.Waiting.Clear();

                if (current == Served)
                    current = null;

                tell = !disposed && !Served.RetryDelaySent;

            }

            foreach (var (id, waiter) in waiters)
                waiter.TrySetResult(DSOMessage.Response(id, DNSResponseCodes.ServerFailure).ToByteArray());

            if (tell)
                Push(DSOMessage.Unidirectional(new DSORetryDelayTLV(ErrorRetryDelay), DNSResponseCodes.ServerFailure).ToByteArray());

            await CloseAsync(Served).ConfigureAwait(false);
            Served.Stop.Cancel();

        }

        #endregion

        #region (private) CloseAsync(Served)

        /// <summary>
        /// Close the server's stream from this side, as a client closes its connection: under the
        /// lock of the writes, which a pipe needs.
        /// </summary>
        private async Task CloseAsync(Served Served)
        {

            await writeLock.WaitAsync().ConfigureAwait(false);

            try
            {

                if (Served.Closed)
                    return;

                Served.Closed = true;

                await Served.ToServer.Writer.CompleteAsync().ConfigureAwait(false);

            }
            finally
            {
                writeLock.Release();
            }

        }

        #endregion

        #region (private) Push(Message)

        private void Push(Byte[] Message)
        {

            lock (sync)
            {

                if (disposed)
                    return;

                pushQueue.Add(Message);

                if (pushing)
                    return;

                pushing = true;

            }

            _ = Task.Run(PushAsync);

        }

        private async Task PushAsync()
        {

            var token = lifetime.Token;

            while (true)
            {

                List<Byte[]> batch;

                lock (sync)
                {

                    if (pushQueue.Count == 0 || disposed)
                    {
                        pushing = false;
                        return;
                    }

                    batch = pushQueue.Take(MaxBatchSize).ToList();
                    pushQueue.RemoveRange(0, batch.Count);

                }

                var sent = false;

                for (var attempt = 0; attempt < Math.Max((Byte) 1, PushAttempts) && !sent && !token.IsCancellationRequested; attempt++)
                {

                    if (attempt > 0)
                    {
                        try
                        {
                            await Task.Delay(TimeSpan.FromSeconds(1 << (attempt - 1)), token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException)
                        {
                            break;
                        }
                    }

                    try
                    {
                        sent = await push(batch, token).ConfigureAwait(false);
                    }
                    catch (Exception e) when (e is not OperationCanceledException)
                    {
                        logger.LogInformation(e, "{Count} pushed DSO message(s) did not reach {Client}", batch.Count, Name);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }

                }

                if (!sent && !token.IsCancellationRequested)
                {

                    // What the client holds is no longer what the server pushed: it is better off
                    // without its subscriptions, which it learns from the connection's end.
                    logger.LogWarning("{Count} pushed DSO message(s) did not reach {Client}: the DSO session is ended", batch.Count, Name);

                    Served? served;

                    lock (sync)
                    {
                        served = current;
                        current = null;
                        pushQueue.Clear();
                    }

                    if (served is not null)
                    {
                        served.RetryDelaySent = true;
                        await CloseAsync(served).ConfigureAwait(false);
                    }

                }

            }

        }

        #endregion


        #region ToString()

        /// <inheritdoc/>
        public override String ToString()

            => $"DSO session of {Name} through a delegate";

        #endregion

        #region DisposeAsync()

        /// <summary>
        /// The connection that carried the session is gone: the server ends the session and every
        /// subscription of it.
        /// </summary>
        public async ValueTask DisposeAsync()
        {

            Served? served;

            lock (sync)
            {

                if (disposed)
                    return;

                disposed = true;
                served   = current;
                current  = null;
                pushQueue.Clear();

            }

            if (served is not null)
            {

                await CloseAsync(served).ConfigureAwait(false);

                try
                {
                    await served.Serving.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
                }
                catch
                { }

            }

            lifetime.Cancel();

        }

        #endregion

    }

}
