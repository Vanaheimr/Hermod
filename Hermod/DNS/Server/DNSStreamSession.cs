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

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// What the server knows of one connection that carries DNS as a byte stream
    /// - TCP, TLS, a DNS-over-SSH channel -, and the DNS Stateful Operations
    /// session on it once the client has established one (RFC 8490).
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Writing.</b> Every message the server sends on the connection goes
    /// through <see cref="WriteAsync"/> and its lock: a response from the read
    /// loop, and a Retry Delay that <see cref="DNSServer.Stop"/> sends from
    /// another task, never interleave. After the Retry Delay nothing more is
    /// sent (§6.6.1: "MUST NOT send any further messages"). When the session
    /// ends, <see cref="DisposeAsync"/> cancels a write still running and waits
    /// for it, and no write begins after, since every write waits for the lock
    /// with <see cref="Token"/>: the stream, which the server closes right after
    /// the session, never goes under a write.
    /// </para>
    /// <para>
    /// <b>Timers.</b> Before the session is established the connection is
    /// governed as before, by <see cref="DNSServerOptions.TCPReadTimeout"/>
    /// (§5: "Standard DNS-over-TCP inactivity timeout handling is in effect").
    /// Once it is, a watchdog takes over and forcibly aborts a client that lets
    /// "five seconds or twice the current inactivity timeout value, whichever is
    /// greater" pass without activity (§6.4.1), or twice the keepalive interval
    /// without any message (§6.5.1). A request being processed is an operation in
    /// progress, during which neither timer runs (§6.3). Every complete message
    /// is activity, except that a Keepalive "resets only the keepalive timer".
    /// An active DNS Push subscription is a long-lived operation in progress:
    /// the inactivity timer does not run while there is one, the keepalive timer
    /// does (§6.3, §6.5.1), and every PUSH the server sends resets both.
    /// </para>
    /// <para>
    /// <b>DNS Push.</b> SUBSCRIBE, UNSUBSCRIBE and RECONFIRM (RFC 8765) are
    /// taken here, on the reader; the subscriptions and the PUSH messages to the
    /// client are a <see cref="DNSPushSession"/>'s, which writes through
    /// <see cref="WriteAsync"/> as well.
    /// </para>
    /// <para>
    /// The watchdog aborts by cancelling <see cref="Token"/>, which the reads
    /// and writes of the connection run with; whoever reads then learns from
    /// <see cref="ThrowIfAborted"/> that it was an abort and not a stop.
    /// </para>
    /// </remarks>
    internal sealed class DNSStreamSession : IAsyncDisposable
    {

        #region Data

        private readonly Stream                   stream;
        private readonly DNSServerOptions         options;
        private readonly ILogger                  logger;
        private readonly IPSocket                 remoteSocket;
        private readonly DNSPushSource?           pushSource;
        private readonly DNSPushSession?          push;
        private readonly String?                  clientIdentity;
        private readonly Boolean                  carried;
        private readonly DNSQuestionAdmission?    admitSubscription;

        private readonly SemaphoreSlim            writeLock  = new (1, 1);
        private readonly CancellationTokenSource  abort;
        private readonly CancellationToken        token;
        private readonly Timer                    watchdog;
        private readonly TaskCompletionSource     ended      = new (TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly Lock                     stateLock  = new ();

        // All under stateLock. Times are Environment.TickCount64, in milliseconds.
        private Boolean  established;
        private Boolean  busy;
        private Boolean  longLived;
        private Int32    pushSubscriptionCount;
        private Int64    lastActivity;
        private Int64    lastMessage;
        private UInt32   inactivityTimeout   = DSOKeepaliveTLV.Infinity;
        private UInt32   keepaliveInterval   = DSOKeepaliveTLV.Infinity;
        private Int64?   retryDelaySentAt;
        private String?  abortReason;

        /// <summary>
        /// Both timeouts of a session no Keepalive has set: fifteen seconds
        /// (RFC 8490 §6.2).
        /// </summary>
        private const UInt32 DefaultTimeoutMilliseconds = 15_000;

        #endregion

        #region Properties

        /// <summary>
        /// Cancelled when the server stops or the session is aborted.
        /// </summary>
        /// <remarks>
        /// Taken from the source once, when the session begins: Stop may still
        /// reach for it while the session is being let go of.
        /// </remarks>
        public CancellationToken  Token
            => token;

        /// <summary>
        /// Whether a DSO session is established on this connection (§5.1).
        /// </summary>
        public Boolean            IsEstablished
        {
            get
            {
                lock (stateLock)
                    return established;
            }
        }

        /// <summary>
        /// Whether the server has sent a Retry Delay, after which it answers
        /// nothing more (§6.6.1.1: "MUST silently ignore such incoming requests").
        /// </summary>
        public Boolean            RetryDelaySent
        {
            get
            {
                lock (stateLock)
                    return retryDelaySentAt.HasValue;
            }
        }

        /// <summary>
        /// How many DNS Push subscriptions are currently active on this session.
        /// </summary>
        public Int32              ActivePushSubscriptions
        {
            get
            {
                lock (stateLock)
                    return pushSubscriptionCount;
            }
        }

        /// <summary>
        /// Completes when the connection has been let go of.
        /// </summary>
        public Task               Ended
            => ended.Task;

        #endregion

        #region Constructor(s)

        /// <param name="Push">The zone to push the changes of (RFC 8765); null to refuse every SUBSCRIBE.</param>
        /// <param name="ClientIdentity">Who the transport knows the client as - the login of a DNS-over-SSH channel -, where it does: what its subscriptions are counted by.</param>
        /// <param name="Carried">Whether a protocol of its own carries the session, message by message - OCPP's SubscribeDNS and PushDNS -, and keeps it: no read timeout, and a session without an inactivity timeout and a keepalive interval (white paper "DNS Push for OCPP", section 4.3).</param>
        /// <param name="AdmitSubscription">Whether the client may subscribe to a name and type: a SUBSCRIBE of one it may not is REFUSED. Every one where null.</param>
        public DNSStreamSession(Stream                 Stream,
                                IPSocket               RemoteSocket,
                                DNSServerOptions       Options,
                                ILogger                Logger,
                                CancellationToken      CancellationToken,
                                DNSPushSource?         Push                = null,
                                String?                ClientIdentity      = null,
                                Boolean                Carried             = false,
                                DNSQuestionAdmission?  AdmitSubscription   = null)
        {

            this.clientIdentity     = ClientIdentity;
            this.carried            = Carried;
            this.admitSubscription  = AdmitSubscription;

            this.stream        = Stream;
            this.remoteSocket  = RemoteSocket;
            this.options       = Options;
            this.logger        = Logger;
            this.abort         = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            this.token         = abort.Token;
            this.watchdog      = new Timer(_ => Watch(), null, Timeout.Infinite, Timeout.Infinite);

            this.lastActivity  = Environment.TickCount64;
            this.lastMessage   = lastActivity;

            this.pushSource    = Push;
            this.push          = Push is not null
                                     ? new DNSPushSession(this, Options.DNSPushMaxQueuedChanges, Logger, RemoteSocket, Push.Clients, ClientIdentity)
                                     : null;

        }

        #endregion


        #region ReadTimeout

        /// <summary>
        /// How long the read of the next message may wait: the
        /// <see cref="DNSServerOptions.TCPReadTimeout"/> of a plain DNS stream,
        /// or none once a DSO session is established or a Retry Delay sent, where
        /// the watchdog keeps the time.
        /// </summary>
        public TimeSpan? ReadTimeout
        {
            get
            {

                lock (stateLock)
                {
                    if (carried || established || retryDelaySentAt.HasValue)
                        return null;
                }

                return options.TCPReadTimeout > TimeSpan.Zero
                           ? options.TCPReadTimeout
                           : null;

            }
        }

        #endregion

        #region MessageBegins()

        /// <summary>
        /// A complete message has arrived and is being processed: an operation
        /// in progress, during which no timer runs (§6.3).
        /// </summary>
        public void MessageBegins()
        {
            lock (stateLock)
            {
                busy         = true;
                lastMessage  = Environment.TickCount64;
                Reschedule();
            }
        }

        #endregion

        #region MessageEnds(Keepalive)

        /// <summary>
        /// The message has been processed and answered, if it had an answer.
        /// </summary>
        /// <param name="Keepalive">Whether it was a DSO Keepalive, which resets the keepalive timer only (§6.3, §7.1).</param>
        public void MessageEnds(Boolean Keepalive)
        {
            lock (stateLock)
            {

                var now = Environment.TickCount64;

                busy         = false;
                lastMessage  = now;

                if (!Keepalive)
                    lastActivity = now;

                Reschedule();

            }
        }

        #endregion

        #region MessageSent()

        /// <summary>
        /// A message the server sent of its own accord - a PUSH - has gone out:
        /// "the generation or reception of any complete DNS message" resets both
        /// timers (§6.3). A client that is pushed to often has no reason to send
        /// Keepalives, and is not aborted for it.
        /// </summary>
        public void MessageSent()
        {
            lock (stateLock)
            {

                var now = Environment.TickCount64;

                lastMessage   = now;
                lastActivity  = now;

                Reschedule();

            }
        }

        #endregion

        #region (private) LongLivedOperationsChanged()

        private void LongLivedOperationsChanged()
        {

            var count  = push?.Count ?? 0;
            var active = count > 0;

            lock (stateLock)
            {
                pushSubscriptionCount = count;
                longLived             = active;
                Reschedule();
            }

        }

        #endregion


        #region (internal static) Deadline(...)

        /// <summary>
        /// When the watchdog aborts the connection, and why; null for not at all.
        /// </summary>
        /// <param name="Established">Whether a DSO session is established.</param>
        /// <param name="Busy">Whether a message is being processed.</param>
        /// <param name="LongLived">Whether a long-lived operation is active - a DNS Push subscription -, during which the session is not inactive (§6.3) but must still be kept alive (§6.5.1).</param>
        /// <param name="LastActivity">When the last message other than a Keepalive was received or answered.</param>
        /// <param name="LastMessage">When the last message of any kind was received or answered.</param>
        /// <param name="InactivityTimeout">The granted inactivity timeout in milliseconds; 0xFFFFFFFF for infinity.</param>
        /// <param name="KeepaliveInterval">The granted keepalive interval in milliseconds; 0xFFFFFFFF for infinity.</param>
        /// <param name="RetryDelaySentAt">When a Retry Delay was sent, if one was.</param>
        /// <param name="MinimumAbortDelay">The floor of the inactivity rule, five seconds (§6.4.1), in milliseconds.</param>
        /// <param name="GracePeriod">How long the client has to close after a Retry Delay (§6.6.1: "five seconds"), in milliseconds.</param>
        internal static (Int64 At, String Reason)? Deadline(Boolean  Established,
                                                            Boolean  Busy,
                                                            Boolean  LongLived,
                                                            Int64    LastActivity,
                                                            Int64    LastMessage,
                                                            UInt32   InactivityTimeout,
                                                            UInt32   KeepaliveInterval,
                                                            Int64?   RetryDelaySentAt,
                                                            Int64    MinimumAbortDelay,
                                                            Int64    GracePeriod)
        {

            if (RetryDelaySentAt.HasValue)
                return (RetryDelaySentAt.Value + GracePeriod,
                        "the client did not close the connection after a Retry Delay (RFC 8490 §6.6.1)");

            if (!Established || Busy)
                return null;

            (Int64 At, String Reason)? deadline = null;

            if (InactivityTimeout != DSOKeepaliveTLV.Infinity && !LongLived)
                deadline = (LastActivity + Math.Max(MinimumAbortDelay, 2L * InactivityTimeout),
                            "the client was inactive for longer than its inactivity timeout allows (RFC 8490 §6.4.1)");

            if (KeepaliveInterval != DSOKeepaliveTLV.Infinity)
            {

                var at = LastMessage + 2L * KeepaliveInterval;

                if (deadline is null || at < deadline.Value.At)
                    deadline = (at, "the client sent nothing for twice its keepalive interval (RFC 8490 §6.5.1)");

            }

            return deadline;

        }

        #endregion

        #region (private) Reschedule()

        /// <summary>
        /// Point the watchdog at the current deadline. Under stateLock.
        /// </summary>
        private void Reschedule()
        {

            var deadline = CurrentDeadline();

            try
            {
                watchdog.Change(
                    deadline is null
                        ? Timeout.Infinite
                        : Math.Clamp(deadline.Value.At - Environment.TickCount64, 0, Int32.MaxValue - 1),
                    Timeout.Infinite
                );
            }
            catch (ObjectDisposedException)
            { }

        }

        private (Int64 At, String Reason)? CurrentDeadline()

            => Deadline(established,
                        busy,
                        longLived,
                        lastActivity,
                        lastMessage,
                        inactivityTimeout,
                        keepaliveInterval,
                        retryDelaySentAt,
                        (Int64) options.DSOMinimumAbortDelay.TotalMilliseconds,
                        (Int64) options.DSOStopGracePeriod.  TotalMilliseconds);

        #endregion

        #region (private) Watch()

        private void Watch()
        {

            String? reason = null;

            lock (stateLock)
            {

                var deadline = CurrentDeadline();

                if (deadline is null)
                    return;

                if (Environment.TickCount64 < deadline.Value.At)
                {
                    Reschedule();
                    return;
                }

                reason = deadline.Value.Reason;

            }

            Abort(reason);

        }

        #endregion

        #region Abort(Reason)

        /// <summary>
        /// Forcibly abort the connection: the reads and writes running with
        /// <see cref="Token"/> end, and <see cref="ThrowIfAborted"/> says why.
        /// </summary>
        /// <param name="Reason">Why.</param>
        public DSOSessionAbortedException Abort(String Reason)
        {

            lock (stateLock)
                abortReason ??= Reason;

            logger.LogDebug("Aborting the DNS stream of {RemoteSocket}: {Reason}", remoteSocket, Reason);

            // Not Cancel(): its continuations would run here, on the watchdog's
            // thread or the reader's, inside whatever they were doing. A session
            // let go of in the meantime has nothing left to abort - and an
            // exception on the watchdog's thread would end the process.
            try
            {
                _ = abort.CancelAsync();
            }
            catch (ObjectDisposedException)
            { }

            return new DSOSessionAbortedException(Reason);

        }

        #endregion

        #region ThrowIfAborted()

        /// <summary>
        /// Throw the <see cref="DSOSessionAbortedException"/> of an abort, when the
        /// connection was aborted; nothing when it was only cancelled.
        /// </summary>
        public void ThrowIfAborted()
        {

            String? reason;

            lock (stateLock)
                reason = abortReason;

            if (reason is not null)
                throw new DSOSessionAbortedException(reason);

        }

        #endregion


        #region WriteAsync(Message, Sending = null)

        /// <summary>
        /// Send one message, framed by its length, in one write (RFC 7766 §8) -
        /// unless a Retry Delay has gone out before it. A client that does not read it
        /// within the <see cref="DNSServerOptions.TCPWriteTimeout"/> loses the
        /// connection: part of the message may have gone, so nothing can follow it.
        /// </summary>
        /// <param name="Message">The DNS message.</param>
        /// <param name="Sending">What becomes true once the message is sent, made so under the lock just before it is: no other write comes between.</param>
        public async Task WriteAsync(Byte[]   Message,
                                     Action?  Sending   = null)
        {

            await writeLock.WaitAsync(Token).ConfigureAwait(false);

            try
            {

                if (RetryDelaySent)
                    return;

                Sending?.Invoke();

                // None on an SSH channel, whose time is that of its connection.
                using var writeTimeout = CancellationTokenSource.CreateLinkedTokenSource(Token);

                if (!carried && options.TCPWriteTimeout > TimeSpan.Zero)
                    writeTimeout.CancelAfter(options.TCPWriteTimeout);

                await stream.WriteAsync(DNSServer.FramedDNSMessage(Message), writeTimeout.Token).ConfigureAwait(false);
                await stream.FlushAsync(writeTimeout.Token).ConfigureAwait(false);

            }
            catch (OperationCanceledException) when (!Token.IsCancellationRequested)
            {
                throw Abort($"the client did not read a message within {options.TCPWriteTimeout}");
            }
            finally
            {
                writeLock.Release();
            }

        }

        #endregion

        #region ProcessDSOAsync(Message)

        /// <summary>
        /// Answer a DSO message (OPCODE 6), or abort the connection over it.
        /// </summary>
        /// <param name="Message">The message, without its length prefix.</param>
        /// <returns>Whether it was a Keepalive, which is not activity (§7.1).</returns>
        public async Task<Boolean> ProcessDSOAsync(ReadOnlyMemory<Byte> Message)
        {

            if (!DSOMessage.TryParse(Message.Span, out var message, out var failure))
            {

                if (failure.AnswerWithFormatError)
                {
                    await WriteAsync(DSOMessage.Response(failure.MessageId, DNSResponseCodes.FormatError).ToByteArray()).ConfigureAwait(false);
                    return false;
                }

                throw Abort($"an unreadable DSO message: {failure.Error} (RFC 8490 §5.3.1)");

            }

            logger.LogDebug("Received {DSOMessage} from {RemoteSocket}", message, remoteSocket);

            switch (message.Kind)
            {

                // This server sends no DSO requests yet, so no response can be one
                // it waits for (§5.5.2).
                case DSOMessageKind.Response:
                    throw Abort($"a DSO response to a request this server never sent: MESSAGE ID {message.MessageId} (RFC 8490 §5.5.2)");

                case DSOMessageKind.Unidirectional:
                    ProcessUnidirectional(message.PrimaryTLV!);
                    return false;

            }

            // §5.4.1: a MESSAGE ID is in use "if the client has used it to set up a
            // long-lived operation that has not yet been canceled".
            if (push?.IsActive(message.MessageId) == true)
                throw Abort($"a request with MESSAGE ID {message.MessageId}, which an active subscription uses (RFC 8490 §5.4.1)");

            var padded = message.AdditionalTLVs.Any(tlv => tlv is DSOEncryptionPaddingTLV);

            switch (message.PrimaryTLV!.Type)
            {

                case DSOType.Keepalive:

                    // The server is the authority: what it answers is what the
                    // client "MUST respect" (§7.1), whatever the client asked for.
                    var granted = carried
                                      ? new DSOKeepaliveTLV(DSOKeepaliveTLV.Infinity,
                                                            DSOKeepaliveTLV.Infinity)
                                      : new DSOKeepaliveTLV(options.DSOInactivityTimeout,
                                                            options.DSOKeepaliveInterval);

                    // Established as the response goes out, under the write lock:
                    // a client that has its response may stop the server at once,
                    // and Stop must find the session established then, or it sends
                    // no Retry Delay; and a Retry Delay it sends comes after the
                    // response, never before it.
                    await WriteAsync(Padded(DSOMessage.Response(message.MessageId, DNSResponseCodes.NoError, granted), padded),
                                     () => {
                                         lock (stateLock)
                                         {
                                             established        = true;
                                             inactivityTimeout  = granted.InactivityTimeoutMilliseconds;
                                             keepaliveInterval  = granted.KeepaliveIntervalMilliseconds;
                                         }
                                     }).ConfigureAwait(false);

                    return true;

                case DSOType.RetryDelay:
                    throw Abort("a Retry Delay from a client (RFC 8490 §7.2.1)");

                case DSOType.Subscribe when options.EnableDNSPush:
                    await SubscribeAsync(message.MessageId, message.PrimaryTLV, padded).ConfigureAwait(false);
                    return false;

                // "Whether a message is a DSO request message or a DSO unidirectional
                // message is determined only by the specification for the Primary
                // TLV" (§5.4.1).
                case DSOType.Unsubscribe:
                case DSOType.Reconfirm:
                    throw Abort($"a {message.PrimaryTLV.Type} with a MESSAGE ID: it is a unidirectional message (RFC 8490 §5.4.1)");

                case DSOType.Push:
                    throw Abort("a PUSH from a client (RFC 8765 §6.3)");

                // Nothing else is known. DSOTYPENI does not establish a session
                // (§5.1.1), so one that was not established stays as it was.
                default:
                    await WriteAsync(Padded(DSOMessage.Response(message.MessageId, DNSResponseCodes.DSOTypeNotImplemented), padded)).ConfigureAwait(false);
                    return false;

            }

        }

        /// <summary>
        /// §7.3: "if a DSO request message is received with an Encryption Padding
        /// TLV, then the DSO response MUST also include an Encryption Padding TLV".
        /// </summary>
        private static Byte[] Padded(DSOMessage  Response,
                                     Boolean     Padded)

            => (Padded
                    ? Response.WithPadding(DNSPadding.ResponseBlockSize)
                    : Response).ToByteArray();

        #endregion

        #region (private) ProcessUnidirectional(PrimaryTLV)

        /// <summary>
        /// A unidirectional message from the client: an UNSUBSCRIBE or a
        /// RECONFIRM on an established session (RFC 8765), or a fatal error. A
        /// Keepalive goes as a request (§7.1), a Retry Delay and a PUSH are the
        /// server's (§7.2.1, RFC 8765 §6.3), a SUBSCRIBE is a request (§5.4.1),
        /// and an unknown one cannot be answered with DSOTYPENI (§5.4.5).
        /// </summary>
        private void ProcessUnidirectional(DSOTLV PrimaryTLV)
        {

            switch (PrimaryTLV.Type)
            {

                case DSOType.Keepalive:
                    throw Abort("a Keepalive with MESSAGE ID zero (RFC 8490 §7.1)");

                case DSOType.RetryDelay:
                    throw Abort("a Retry Delay from a client (RFC 8490 §7.2.1)");

                case DSOType.Subscribe:
                    throw Abort("a SUBSCRIBE with MESSAGE ID zero: it is a request (RFC 8490 §5.4.1)");

                case DSOType.Push:
                    throw Abort("a PUSH from a client (RFC 8765 §6.3)");

                case DSOType.Unsubscribe or DSOType.Reconfirm when options.EnableDNSPush:

                    // §5.1: "Until a DSO Session has been implicitly or explicitly
                    // established, a client MUST NOT initiate DSO unidirectional
                    // messages."
                    if (!IsEstablished)
                        throw Abort($"a unidirectional {PrimaryTLV.Type} before a DSO session was established (RFC 8490 §5.1)");

                    switch (PrimaryTLV)
                    {

                        // One that is not active is ignored (RFC 8765 §6.4.1).
                        case DSOUnsubscribeTLV unsubscribe:
                            if (push?.End(unsubscribe.SubscribeMessageId) == true)
                                LongLivedOperationsChanged();
                            return;

                        case DSOReconfirmTLV { RRType: DNSResourceRecordTypes.Any } or
                             DSOReconfirmTLV { Class:  DNSQueryClasses.ANY }:
                            throw Abort("a RECONFIRM of type or class ANY (RFC 8765 §6.5.1)");

                        // What a RECONFIRM asks of a zone that is no Discovery Proxy is
                        // "currently undefined" (RFC 8765 §6.5): it is logged, as it MAY
                        // be, since many of them hint at a network that fails.
                        case DSOReconfirmTLV reconfirm:
                            logger.LogInformation("{RemoteSocket} asks to reconfirm {Name} {Type} {Class}",
                                                  remoteSocket, reconfirm.Name, reconfirm.RRType, reconfirm.Class);
                            return;

                        default:
                            throw Abort($"an unreadable {PrimaryTLV.Type} (RFC 8765 §6.4.1, §6.5.1)");

                    }

                default:
                    throw Abort($"a unidirectional DSO message of unknown type {PrimaryTLV} (RFC 8490 §5.4.5)");

            }

        }

        #endregion

        #region (private) SubscribeAsync(MessageId, PrimaryTLV, IsPadded)

        /// <summary>
        /// Answer a SUBSCRIBE (RFC 8765 §6.2): NOERROR and the records there are,
        /// in a PUSH right after; or one of the errors of §6.2.2, with the Retry
        /// Delay it recommends. NOERROR establishes the session, if no Keepalive
        /// has, with the timeouts of fifteen seconds every session has until one
        /// does (RFC 8490 §6.2).
        /// </summary>
        private async Task SubscribeAsync(UInt16   MessageId,
                                          DSOTLV   PrimaryTLV,
                                          Boolean  IsPadded)
        {

            if (PrimaryTLV is not DSOSubscribeTLV subscribe)
            {
                await FailAsync(MessageId, DNSResponseCodes.FormatError, DNSPushSession.FormatErrorRetryDelay, IsPadded).ConfigureAwait(false);
                return;
            }

            if (push is null || pushSource is null)
            {
                await FailAsync(MessageId, DNSResponseCodes.Refused, DNSPushSession.RefusedRetryDelay, IsPadded).ConfigureAwait(false);
                return;
            }

            var info = push.InfoOf(subscribe);

            // §6.2.1: "If a server receives such a duplicate SUBSCRIBE message, this
            // is a fatal error".
            if (push.IsActive(subscribe))
                throw Abort($"a second SUBSCRIBE of {subscribe.Name} {subscribe.RRType} {subscribe.Class} (RFC 8765 §6.2.1)");

            // DNS Push for OCPP §4.3: "A name that may not be resolved may not be
            // subscribed to."
            if (admitSubscription?.Invoke(new DNSQuestion(subscribe.Name, subscribe.RRType, subscribe.Class)) is ExtendedDNSErrorCode notAdmitted)
            {
                await RefuseAsync(MessageId, info, DNSResponseCodes.Refused, DNSPushSession.RefusedRetryDelay, IsPadded,
                                  $"the client may not resolve the name ({notAdmitted})").ConfigureAwait(false);
                return;
            }

            // A name not in the zone is NOTAUTH, or the push proxy's; a name in the
            // zone without records is no error at all: "The server MUST NOT return
            // NXDOMAIN" (§6.2.1).
            DNSZoneLookupStatus? status = null;

            if (pushSource.Store is not null)
            try
            {

                status = (await pushSource.Store.Lookup(
                                    new DNSQuestion(
                                        subscribe.Name,
                                        subscribe.RRType == DNSResourceRecordTypes.Any ? DNSResourceRecordTypes.SOA : subscribe.RRType,
                                        subscribe.Class  == DNSQueryClasses.ANY        ? DNSQueryClasses.IN         : subscribe.Class
                                    ),
                                    CancellationToken: Token
                                ).ConfigureAwait(false)).Status;

            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                logger.LogError(e, "Could not look up {Name} for a SUBSCRIBE of {RemoteSocket}", subscribe.Name, remoteSocket);
                await RefuseAsync(MessageId, info, DNSResponseCodes.ServerFailure, DNSPushSession.ServerFailureRetryDelay, IsPadded,
                                  "the zone could not be looked up").ConfigureAwait(false);
                return;
            }

            IDNSZoneChangeNotifier notifier;

            if (status is null or DNSZoneLookupStatus.NotAuthoritative or DNSZoneLookupStatus.Referral)
            {

                if (pushSource.Proxy is null)
                {
                    await RefuseAsync(MessageId, info, DNSResponseCodes.NotAuthorized, DNSPushSession.NotAuthoritativeRetryDelay, IsPadded,
                                      "the name is not in the zone of this server, which passes on no other").ConfigureAwait(false);
                    return;
                }

                // DNS Push for OCPP §5.2: "Type ANY is refused for names outside the
                // node's own zone" - it would follow every type of a name upstream -,
                // and so is every class but the Internet's, which upstream answers.
                if (subscribe.RRType == DNSResourceRecordTypes.Any ||
                    subscribe.Class is not (DNSQueryClasses.IN or DNSQueryClasses.ANY))
                {
                    await RefuseAsync(MessageId, info, DNSResponseCodes.Refused, DNSPushSession.RefusedRetryDelay, IsPadded,
                                      "type ANY, or a class other than IN, is not followed outside the zone of this server").ConfigureAwait(false);
                    return;
                }

                notifier = pushSource.Proxy.FeedOf(subscribe.Name, subscribe.RRType);

            }

            else if (pushSource.Notifier is not null)
                notifier = pushSource.Notifier;

            // A zone of its own that cannot say what changes in it.
            else
            {
                await RefuseAsync(MessageId, info, DNSResponseCodes.Refused, DNSPushSession.RefusedRetryDelay, IsPadded,
                                  "the zone of this server cannot say what changes in it").ConfigureAwait(false);
                return;
            }

            // DNS Push for OCPP §5.2: at most so many subscriptions per client, over
            // all its sessions where it is known; the ones it has stay.
            if (!pushSource.Clients.TryReserve(clientIdentity, push.Count))
            {
                await RefuseAsync(MessageId, info, DNSResponseCodes.Refused, DNSPushSession.RefusedRetryDelay, IsPadded,
                                  $"it holds {pushSource.Clients.MaxPerClient} subscription(s){(clientIdentity is null ? " on this session" : "")}, as many as it may").ConfigureAwait(false);
                return;
            }

            try
            {
                push.Begin(MessageId, subscribe, notifier);
            }
            catch (Exception e)
            {
                pushSource.Clients.Release(clientIdentity);
                logger.LogError(e, "Could not subscribe {RemoteSocket} to {Name}", remoteSocket, subscribe.Name);
                await RefuseAsync(MessageId, info, DNSResponseCodes.ServerFailure, DNSPushSession.ServerFailureRetryDelay, IsPadded,
                                  e.Message).ConfigureAwait(false);
                return;
            }

            LongLivedOperationsChanged();

            try
            {

                await WriteAsync(Padded(DSOMessage.Response(MessageId, DNSResponseCodes.NoError), IsPadded),
                                 () => {
                                     lock (stateLock)
                                     {
                                         if (!established)
                                         {
                                             established        = true;
                                             inactivityTimeout  = carried ? DSOKeepaliveTLV.Infinity : DefaultTimeoutMilliseconds;
                                             keepaliveInterval  = carried ? DSOKeepaliveTLV.Infinity : DefaultTimeoutMilliseconds;
                                         }
                                     }
                                 }).ConfigureAwait(false);

            }
            catch
            {
                push.End(MessageId);
                LongLivedOperationsChanged();
                throw;
            }

            pushSource.Clients.Answered(info, DNSResponseCodes.NoError);

            push.Open(MessageId);

        }

        /// <summary>
        /// Refuse a SUBSCRIBE, and tell why.
        /// </summary>
        private Task RefuseAsync(UInt16                   MessageId,
                                 DNSPushSubscriptionInfo  Info,
                                 DNSResponseCodes         ResponseCode,
                                 TimeSpan                 RetryDelay,
                                 Boolean                  IsPadded,
                                 String                   Why)
        {

            pushSource?.Clients.Answered(Info, ResponseCode, Why);

            return FailAsync(MessageId, ResponseCode, RetryDelay, IsPadded);

        }

        private Task FailAsync(UInt16            MessageId,
                               DNSResponseCodes  ResponseCode,
                               TimeSpan          RetryDelay,
                               Boolean           IsPadded)

            => WriteAsync(Padded(DSOMessage.Response(MessageId, ResponseCode, new DSORetryDelayTLV(RetryDelay)), IsPadded));

        #endregion

        #region CheckOrdinaryRequest(Request)

        /// <summary>
        /// An ordinary DNS message on an established DSO session may not carry the
        /// edns-tcp-keepalive option: "this is a fatal error" (§7.1.2).
        /// </summary>
        /// <param name="Request">The request.</param>
        public void CheckOrdinaryRequest(DNSPacket Request)
        {

            if (IsEstablished &&
                Request.AdditionalRRs.OfType<OPT>().Any(opt => opt.Options.OfType<EDNSKeepaliveOption>().Any()))
            {
                throw Abort("an edns-tcp-keepalive option on a DSO session (RFC 8490 §7.1.2)");
            }

        }

        #endregion

        #region SendRetryDelayAsync(Delay, Reason)

        /// <summary>
        /// Tell the client of an established DSO session to close the connection
        /// and to wait before it reconnects (§6.6.1, §7.2.1). After this the
        /// server sends nothing more on the connection, ignores what arrives, and
        /// aborts it once <see cref="DNSServerOptions.DSOStopGracePeriod"/> has
        /// passed without the client closing it.
        /// </summary>
        /// <param name="Delay">How long the client waits before it reconnects.</param>
        /// <param name="Reason">The RCODE: NOERROR for "a routine shutdown or restart".</param>
        public async Task SendRetryDelayAsync(TimeSpan          Delay,
                                              DNSResponseCodes  Reason)
        {

            if (!IsEstablished || RetryDelaySent || Ended.IsCompleted)
                return;

            Boolean locked;

            try
            {
                locked = await writeLock.WaitAsync(options.DSOStopGracePeriod, Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Aborted, or the connection went while Stop reached for it.
                return;
            }

            // A write that has not finished within the grace period is a client
            // that does not read: it would not read the Retry Delay either.
            if (!locked)
            {
                Abort("the client did not read, so a Retry Delay could not be sent (RFC 8490 §6.6.1)");
                return;
            }

            try
            {

                await stream.WriteAsync(DNSServer.FramedDNSMessage(DSOMessage.Unidirectional(new DSORetryDelayTLV(Delay), Reason).ToByteArray()), Token).ConfigureAwait(false);
                await stream.FlushAsync(Token).ConfigureAwait(false);

            }
            catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException)
            {
                logger.LogDebug(e, "Could not send a Retry Delay to {RemoteSocket}", remoteSocket);
            }
            finally
            {

                lock (stateLock)
                {
                    retryDelaySentAt = Environment.TickCount64;
                    Reschedule();
                }

                writeLock.Release();

            }

        }

        #endregion


        #region DisposeAsync()

        /// <summary>
        /// The connection ends: a write still running on it is cancelled and
        /// waited for, and none begins after, since every write waits for the
        /// lock with <see cref="Token"/> - so that the stream, which the server
        /// closes right after, never goes under a write.
        /// </summary>
        /// <remarks>
        /// A Retry Delay that Stop sends from another task is such a write. An
        /// SslStream disposed under it throws what it happens upon - an
        /// InvalidOperationException, "only allowed using a successfully
        /// authenticated context" -, and that came out of Stop.
        /// </remarks>
        public async ValueTask DisposeAsync()
        {

            // Cancelled rather than waited out: the client may not read, and a
            // message it would get now ends with the connection anyway.
            try
            {
                await abort.CancelAsync().ConfigureAwait(false);
            }
            catch (ObjectDisposedException)
            { }

            // Its subscriptions end with it (RFC 8765 §6.7), and its writer, whose
            // sends were just cancelled.
            if (push is not null)
                await push.DisposeAsync().ConfigureAwait(false);

            lock (stateLock)
            {
                pushSubscriptionCount = 0;
                longLived             = false;
            }

            await writeLock.WaitAsync().ConfigureAwait(false);
            writeLock.Release();

            watchdog.Dispose();
            abort.Dispose();
            ended.TrySetResult();

        }

        #endregion

    }

}
