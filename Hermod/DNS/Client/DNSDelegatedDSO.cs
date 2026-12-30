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

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// Sends a batch of DSO messages - SUBSCRIBE, UNSUBSCRIBE and RECONFIRM - to the server, and
    /// hands back the responses to the requests among them; null where the batch failed as a whole.
    /// </summary>
    /// <param name="Messages">The DSO messages, in wire format, in the order they are to be processed.</param>
    /// <param name="CancellationToken">Gives up the wait.</param>
    /// <exception cref="NotSupportedException">The server does not know the message that carries them: it does not do DNS Push, as a server that answers DSOTYPENI.</exception>
    public delegate Task<IReadOnlyList<Byte[]>?> DNSDSOBatchSender(IReadOnlyList<Byte[]>  Messages,
                                                                   CancellationToken      CancellationToken);


    /// <summary>
    /// A DNS Stateful Operations session (RFC 8490) that a protocol of its own carries, message
    /// by message, for a DNS Push client: OCPP's SubscribeDNS and PushDNS of the white paper
    /// "DNS Push for OCPP" (section 4.3). The connection of that protocol is the session.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Whoever holds the connection says when it is there (<see cref="Connected"/>) and when it is
    /// gone (<see cref="Disconnected"/>), sends the batches by <see cref="DNSDSOBatchSender"/>, and
    /// hands over what the server pushed (<see cref="ReceiveAsync"/>). A session is established
    /// without a Keepalive, and has neither an inactivity timeout nor a keepalive interval: the
    /// connection is kept by its own protocol, and its end ends every subscription.
    /// </para>
    /// <para>
    /// One batch is outstanding at a time, as one request is in OCPP-J; what is asked while it
    /// waits goes in the next one, at most <see cref="MaxBatchSize"/> messages, in order. A
    /// session that ends for a fatal error while the connection stays - a PUSH that cannot be
    /// read - sends an UNSUBSCRIBE for every subscription it held, since the server knows nothing
    /// of its end.
    /// </para>
    /// </remarks>
    public sealed class DNSDelegatedDSO : IDNSDSOChannel, IDisposable
    {

        #region (class) Outgoing

        private sealed class Outgoing(Byte[] Wire, UInt16 MessageId, Int32? Connection)
        {
            public Byte[]                         Wire        { get; } = Wire;
            public UInt16                         MessageId   { get; } = MessageId;
            public Int32?                         Connection  { get; } = Connection;
            public TaskCompletionSource<Boolean>  Sent        { get; } = new (TaskCreationOptions.RunContinuationsAsynchronously);
        }

        #endregion

        #region Data

        /// <summary>
        /// The most messages in one batch where nobody says otherwise: 16, as a SubscribeDNS
        /// carries (white paper "DNS Push for OCPP", section 4.3).
        /// </summary>
        public const Byte DefaultMaxBatchSize = 16;

        private readonly DNSDSOBatchSender                                          send;
        private readonly ILogger                                                    logger;
        private readonly Lock                                                       sync      = new ();
        private readonly List<Outgoing>                                             queue     = [];
        private readonly Dictionary<UInt16, TaskCompletionSource<DSOMessage?>>      waiting   = [];
        private readonly HashSet<UInt16>                                            longLived = [];
        private readonly CancellationTokenSource                                    lifetime  = new ();

        private Boolean  connected;
        private Boolean  established;
        private Boolean  subscribed;
        private Boolean  pumping;
        private Int32    connection;
        private UInt16   lastMessageId;
        private Int64?   retryNotBefore;
        private Int64?   notSupportedUntil;

        #endregion

        #region Properties

        /// <summary>
        /// The name of the server, in log lines.
        /// </summary>
        public String     Name               { get; }

        /// <summary>
        /// The most messages in one batch.
        /// </summary>
        public Byte       MaxBatchSize       { get; }

        /// <summary>
        /// How long the first message after a quiet spell waits for its siblings.
        /// </summary>
        public TimeSpan   BatchDelay         { get; set; } = TimeSpan.FromMilliseconds(5);

        /// <summary>
        /// How long a request waits for its response before the session is given up as being
        /// "in an unspecified state" (RFC 8490 §5.1.1).
        /// </summary>
        public TimeSpan   ResponseTimeout    { get; set; } = TimeSpan.FromSeconds(30);

        /// <summary>
        /// How long a server whose protocol does not know the messages is not asked again.
        /// </summary>
        public TimeSpan   NotSupportedPeriod { get; set; } = TimeSpan.FromHours(1);

        /// <summary>
        /// Whether the connection that carries the session is there.
        /// </summary>
        public Boolean    IsConnected
        {
            get
            {
                lock (sync)
                    return connected;
            }
        }

        /// <summary>
        /// Whether a session is established on the connection.
        /// </summary>
        public Boolean    IsEstablished
        {
            get
            {
                lock (sync)
                    return established;
            }
        }

        /// <summary>
        /// How many subscriptions the server holds for this session, as far as it has said so.
        /// </summary>
        public Int32      Subscriptions
        {
            get
            {
                lock (sync)
                    return longLived.Count;
            }
        }

        /// <inheritdoc/>
        public Func<Int32, DSOMessage, Byte[], String?>? OnUnidirectional { get; set; }

        /// <inheritdoc/>
        public event Action<Int32>? SessionEnded;

        /// <summary>
        /// The connection is there again: whatever waits for it may try at once.
        /// </summary>
        internal event Action? Reconnected;

        /// <inheritdoc/>
        public Int32? EstablishedConnection
        {
            get
            {
                lock (sync)
                    return established ? connection : null;
            }
        }

        /// <inheritdoc/>
        public DateTimeOffset? RetryNotBefore
        {
            get
            {
                lock (sync)
                    return ToDateTime(retryNotBefore);
            }
        }

        /// <inheritdoc/>
        public DateTimeOffset? NotSupportedUntil
        {
            get
            {
                lock (sync)
                    return ToDateTime(notSupportedUntil);
            }
        }

        private readonly DNSSubscribeHold subscribeHold = new ();

        /// <inheritdoc/>
        DNSSubscribeHold IDNSDSOChannel.SubscribeHold
            => subscribeHold;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a DSO session carried through a delegate.
        /// </summary>
        /// <param name="Name">The name of the server, in log lines.</param>
        /// <param name="Send">Sends a batch of DSO messages and hands back the responses.</param>
        /// <param name="Connected">Whether the connection that carries the session is there now.</param>
        /// <param name="MaxBatchSize">The most messages in one batch.</param>
        /// <param name="LoggerFactory">Makes the logger.</param>
        public DNSDelegatedDSO(String              Name,
                               DNSDSOBatchSender   Send,
                               Boolean             Connected       = true,
                               Byte                MaxBatchSize    = DefaultMaxBatchSize,
                               ILoggerFactory?     LoggerFactory   = null)
        {

            this.Name          = String.IsNullOrWhiteSpace(Name)
                                     ? throw new ArgumentException("A DSO session carried through a delegate needs the name of its server.", nameof(Name))
                                     : Name;
            this.send          = Send ?? throw new ArgumentNullException(nameof(Send));
            this.connected     = Connected;
            this.MaxBatchSize  = MaxBatchSize == 0
                                     ? throw new ArgumentOutOfRangeException(nameof(MaxBatchSize), "A batch holds at least one message.")
                                     : MaxBatchSize;
            this.logger        = (LoggerFactory ?? NullLoggerFactory.Instance).CreateLogger<DNSDelegatedDSO>();

        }

        #endregion


        #region Connected()

        /// <summary>
        /// The connection that carries the session is there (again), or ready to be sent
        /// to now: a subscription that waits for it is tried at once. Said again while it
        /// is connected, it is ready again - an OCPP connection that is up before its back
        /// end accepted the node, over which an attempt in between failed.
        /// </summary>
        public void Connected()
        {

            lock (sync)
                connected = true;

            Reconnected?.Invoke();

        }

        #endregion

        #region Disconnected()

        /// <summary>
        /// The connection that carries the session is gone, and with it the session and every
        /// subscription of it.
        /// </summary>
        public void Disconnected()
        {
            lock (sync)
                connected = false;

            End(null, Unsubscribe: false);
        }

        #endregion

        #region ReceiveAsync(Messages)

        /// <summary>
        /// What the server pushed: DSO unidirectional messages, in wire format - PUSH, and a Retry
        /// Delay that ends the session. False where one of them was a fatal error (RFC 8490
        /// §5.4.5), and the session was ended for it.
        /// </summary>
        /// <param name="Messages">The messages, in the order they came.</param>
        public Task<Boolean> ReceiveAsync(IReadOnlyList<Byte[]> Messages)
        {

            Int32 current;

            lock (sync)
            {

                // Pushed for a session that is gone: nobody holds those subscriptions.
                if (!established)
                    return Task.FromResult(true);

                current = connection;

            }

            foreach (var wire in Messages)
            {

                if (!DSOMessage.TryParse(wire, out var message, out var failure))
                {
                    End($"an unreadable DSO message: {failure.Error} (RFC 8490 §5.3.1)", Unsubscribe: true, current);
                    return Task.FromResult(false);
                }

                if (message.Kind != DSOMessageKind.Unidirectional)
                {
                    End($"a DSO {message.Kind} among the pushed messages, which carry unidirectional messages alone", Unsubscribe: true, current);
                    return Task.FromResult(false);
                }

                switch (message.PrimaryTLV)
                {

                    // §6.6.1: the session ends, and the client stays away for the delay. The
                    // server has ended its subscriptions itself.
                    case DSORetryDelayTLV retryDelay:

                        lock (sync)
                            retryNotBefore = Environment.TickCount64 + (Int64) retryDelay.Delay.TotalMilliseconds;

                        logger.LogInformation("{DNSServer} ended the DSO session with a Retry Delay of {RetryDelay}", Name, retryDelay.Delay);

                        End(null, Unsubscribe: false, current);
                        return Task.FromResult(true);

                    // A server may update the timers; a carried session has none.
                    case DSOKeepaliveTLV:
                        continue;

                }

                // Once: a DNS Push client may be let go of at any moment.
                var taker = OnUnidirectional;

                // RFC 8765 §6: "a client MUST be prepared to receive (and silently ignore) Push
                // Notifications for subscriptions it has previously removed" - also when the DNS
                // Push client that had them is gone, and the next one not there yet.
                if (taker is null && message.PrimaryTLV?.Type == DSOType.Push)
                {
                    lock (sync)
                        if (subscribed)
                            continue;
                }

                String? error;

                try
                {
                    error = taker is not null
                                ? taker(current, message, wire)
                                : $"a unidirectional message with the Primary TLV {message.PrimaryTLV?.Type}, and no DNS Push client to take it";
                }
                catch (Exception e)
                {
                    error = e.Message;
                }

                if (error is not null)
                {
                    End(error, Unsubscribe: true, current);
                    return Task.FromResult(false);
                }

            }

            return Task.FromResult(true);

        }

        #endregion


        #region (internal) EstablishAsync()

        /// <summary>
        /// Establish the session: without a message, as the connection is the session.
        /// </summary>
        internal Task<DSOEstablishment> EstablishAsync()
        {

            lock (sync)
            {

                var now = Environment.TickCount64;

                if (retryNotBefore > now)
                    return Task.FromResult(new DSOEstablishment(DSOEstablishmentResults.RetryDelay,        Until: ToDateTime(retryNotBefore)));

                if (notSupportedUntil > now)
                    return Task.FromResult(new DSOEstablishment(DSOEstablishmentResults.KnownNotToSupport, Until: ToDateTime(notSupportedUntil)));

                if (!connected)
                    return Task.FromResult(new DSOEstablishment(DSOEstablishmentResults.ConnectionFailed));

                established = true;

            }

            return Task.FromResult(new DSOEstablishment(DSOEstablishmentResults.Established,
                                                        InactivityTimeout:  Timeout.InfiniteTimeSpan,
                                                        KeepaliveInterval:  Timeout.InfiniteTimeSpan));

        }

        #endregion

        #region RequestAsync(PrimaryTLV, StartsLongLived, CancellationToken)

        /// <inheritdoc/>
        public async Task<(Int32 Connection, DSOMessage Response)?> RequestAsync(DSOTLV             PrimaryTLV,
                                                                                Boolean            StartsLongLived,
                                                                                CancellationToken  CancellationToken)
        {

            Int32                               current;
            UInt16                              id;
            Outgoing                            outgoing;
            TaskCompletionSource<DSOMessage?>   waiter = new (TaskCreationOptions.RunContinuationsAsynchronously);

            lock (sync)
            {

                if (!established)
                    return null;

                current        = connection;
                id             = NewMessageId();
                outgoing       = new Outgoing(DSOMessage.Request(id, PrimaryTLV).ToByteArray(), id, current);

                waiting[id]    = waiter;
                queue.Add(outgoing);

                // A PUSH may come from now on, for a subscription ended meanwhile as well.
                if (PrimaryTLV is DSOSubscribeTLV)
                    subscribed = true;

            }

            Pump();

            DSOMessage? response;

            try
            {

                if (!await outgoing.Sent.Task.WaitAsync(CancellationToken).ConfigureAwait(false))
                {
                    lock (sync)
                        waiting.Remove(id);
                    return null;
                }

                response = await waiter.Task.WaitAsync(ResponseTimeout, CancellationToken).ConfigureAwait(false);

            }
            catch (OperationCanceledException) when (PrimaryTLV is DSOSubscribeTLV)
            {
                UnsubscribeUnanswered(outgoing);
                throw;
            }
            catch (TimeoutException)
            {
                End($"the server did not answer a DSO request with Primary TLV {PrimaryTLV.Type} within {ResponseTimeout} (RFC 8490 §5.1.1)", Unsubscribe: true, current);
                return null;
            }

            if (response is null)
                return null;

            lock (sync)
            {

                if (connection != current || !established)
                    return null;

                if (StartsLongLived && response.ResponseCode == DNSResponseCodes.NoError)
                    longLived.Add(id);

            }

            return (current, response);

        }

        #endregion

        #region (private) UnsubscribeUnanswered(Subscribe)

        /// <summary>
        /// A SUBSCRIBE that nobody waits for any more: it does not go out where it is still
        /// queued; else an UNSUBSCRIBE is queued behind it, without waiting for its response
        /// (RFC 8765 §6.4.1). The server would hold the subscription otherwise, and take the
        /// next SUBSCRIBE for the same name as a duplicate, "a fatal error" (§6.2.1).
        /// </summary>
        private void UnsubscribeUnanswered(Outgoing Subscribe)
        {

            lock (sync)
            {

                waiting.Remove(Subscribe.MessageId);

                if (queue.Remove(Subscribe) || !established || connection != Subscribe.Connection)
                    return;

                queue.Add(new Outgoing(DSOMessage.Unidirectional(new DSOUnsubscribeTLV(Subscribe.MessageId)).ToByteArray(), 0, connection));

            }

            Pump();

        }

        #endregion

        #region SendUnidirectionalAsync(PrimaryTLV, Connection, CancellationToken)

        /// <inheritdoc/>
        public Task<Boolean> SendUnidirectionalAsync(DSOTLV             PrimaryTLV,
                                                     Int32?             Connection,
                                                     CancellationToken  CancellationToken)
        {

            Outgoing outgoing;

            lock (sync)
            {

                if (!established || (Connection is Int32 wanted && wanted != connection))
                    return Task.FromResult(false);

                if (PrimaryTLV is DSOUnsubscribeTLV unsubscribe)
                    longLived.Remove(unsubscribe.SubscribeMessageId);

                outgoing = new Outgoing(DSOMessage.Unidirectional(PrimaryTLV).ToByteArray(), 0, connection);
                queue.Add(outgoing);

            }

            Pump();

            return outgoing.Sent.Task.WaitAsync(CancellationToken);

        }

        #endregion

        #region EndLongLived(Connection)

        /// <inheritdoc/>
        public void EndLongLived(Int32 Connection)
        { }

        #endregion


        #region (private) End(Error, Unsubscribe, Connection = null)

        /// <summary>
        /// End the session of the given connection, or the current one: the requests waiting get
        /// no response, the messages queued for it do not go out, and the DNS Push client hears
        /// of it. Where the connection stays and the server knows nothing of the end, its
        /// subscriptions are unsubscribed.
        /// </summary>
        private void End(String?  Error,
                         Boolean  Unsubscribe,
                         Int32?   Connection = null)
        {

            List<TaskCompletionSource<DSOMessage?>>  waiters;
            List<Outgoing>                           dropped;
            Int32                                    ended;
            Boolean                                  wasEstablished;

            lock (sync)
            {

                if (Connection is Int32 wanted && wanted != connection)
                    return;

                ended           = connection;
                wasEstablished  = established;

                established     = false;
                subscribed      = false;
                connection++;

                waiters         = [.. waiting.Values];
                waiting.Clear();

                dropped         = queue.Where(outgoing => outgoing.Connection == ended).ToList();
                queue.RemoveAll(outgoing => outgoing.Connection == ended);

                if (Unsubscribe && connected)
                    foreach (var messageId in longLived)
                        queue.Add(new Outgoing(DSOMessage.Unidirectional(new DSOUnsubscribeTLV(messageId)).ToByteArray(), 0, null));

                longLived.Clear();

            }

            if (Error is not null)
                logger.LogWarning("The DSO session with {DNSServer} ended: {Error}", Name, Error);

            foreach (var waiter in waiters)
                waiter.TrySetResult(null);

            foreach (var outgoing in dropped)
                outgoing.Sent.TrySetResult(false);

            Pump();

            if (wasEstablished)
                SessionEnded?.Invoke(ended);

        }

        #endregion

        #region (private) Pump()

        /// <summary>
        /// Send what is queued, one batch at a time, until nothing is left.
        /// </summary>
        private void Pump()
        {

            lock (sync)
            {

                if (pumping || queue.Count == 0)
                    return;

                pumping = true;

            }

            _ = Task.Run(PumpAsync);

        }

        private async Task PumpAsync()
        {

            var token = lifetime.Token;

            while (true)
            {

                try
                {
                    await Task.Delay(BatchDelay, token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                { }

                List<Outgoing> batch;

                lock (sync)
                {

                    if (queue.Count == 0 || token.IsCancellationRequested)
                    {

                        pumping = false;

                        foreach (var outgoing in queue)
                            outgoing.Sent.TrySetResult(false);

                        if (token.IsCancellationRequested)
                            queue.Clear();

                        return;

                    }

                    batch = queue.Take(MaxBatchSize).ToList();
                    queue.RemoveRange(0, batch.Count);

                }

                IReadOnlyList<Byte[]>? responses;

                try
                {
                    responses = await send([.. batch.Select(outgoing => outgoing.Wire)], token).ConfigureAwait(false);
                }
                catch (NotSupportedException e)
                {

                    lock (sync)
                        notSupportedUntil = Environment.TickCount64 + (Int64) NotSupportedPeriod.TotalMilliseconds;

                    logger.LogInformation(e, "{DNSServer} does not take DSO messages: not asked again for {Period}", Name, NotSupportedPeriod);

                    // As a server that answers DSOTYPENI does: each request gets it.
                    responses = [.. batch.Where (outgoing => outgoing.MessageId != 0).
                                          Select(outgoing => DSOMessage.Response(outgoing.MessageId, DNSResponseCodes.DSOTypeNotImplemented).ToByteArray())];

                }
                catch (Exception e)
                {
                    logger.LogInformation(e, "A batch of {Count} DSO message(s) could not be sent to {DNSServer}", batch.Count, Name);
                    responses = null;
                }

                foreach (var outgoing in batch)
                    outgoing.Sent.TrySetResult(responses is not null);

                if (responses is null)
                {

                    // Nobody knows what reached the server: the requests get no response.
                    List<TaskCompletionSource<DSOMessage?>> failed = [];

                    lock (sync)
                        foreach (var outgoing in batch.Where(outgoing => outgoing.MessageId != 0))
                            if (waiting.Remove(outgoing.MessageId, out var waiter))
                                failed.Add(waiter);

                    foreach (var waiter in failed)
                        waiter.TrySetResult(null);

                    continue;

                }

                var answered = new Dictionary<UInt16, DSOMessage>();

                foreach (var wire in responses)
                    if (wire is not null && DSOMessage.TryParse(wire, out var response, out _) && response.Kind == DSOMessageKind.Response)
                        answered.TryAdd(response.MessageId, response);

                List<(TaskCompletionSource<DSOMessage?> Waiter, DSOMessage? Response)> done = [];

                lock (sync)
                    foreach (var outgoing in batch.Where(outgoing => outgoing.MessageId != 0))
                        if (waiting.Remove(outgoing.MessageId, out var waiter))
                            done.Add((waiter, answered.GetValueOrDefault(outgoing.MessageId)));

                foreach (var (waiter, response) in done)
                    waiter.TrySetResult(response);

            }

        }

        #endregion

        #region (private) NewMessageId()

        /// <summary>
        /// A MESSAGE ID no request waits with and no subscription uses (RFC 8490 §5.4.1). Under sync.
        /// </summary>
        private UInt16 NewMessageId()
        {

            do
            {
                lastMessageId++;
            }
            while (lastMessageId == 0 || waiting.ContainsKey(lastMessageId) || longLived.Contains(lastMessageId));

            return lastMessageId;

        }

        #endregion

        #region (private static) ToDateTime(Tick)

        private static DateTimeOffset? ToDateTime(Int64? Tick)

            => Tick is Int64 tick && tick > Environment.TickCount64
                   ? DateTimeOffset.UtcNow.AddMilliseconds(tick - Environment.TickCount64)
                   : null;

        #endregion


        #region ToString()

        /// <inheritdoc/>
        public override String ToString()

            => $"DSO through a delegate to {Name}";

        #endregion

        #region Dispose()

        /// <summary>
        /// End the session and send nothing more.
        /// </summary>
        public void Dispose()
        {
            lifetime.Cancel();
            End(null, Unsubscribe: false);
        }

        #endregion

    }

}
