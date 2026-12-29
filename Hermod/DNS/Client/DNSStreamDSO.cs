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
    /// The client half of DNS Stateful Operations (RFC 8490) for a DNS client
    /// that holds a TCP or TLS connection, or the DNS channel of an SSH
    /// connection: establishing a session, its timers, the server's Keepalive
    /// and Retry Delay, the errors that end it, and the requests and
    /// unidirectional messages a DNS Push client sends and takes in.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Shared rather than written into each client, for the reason
    /// <see cref="DNSKeepalivePolicy"/> is: RFC 8490 does not tell DoT from plain
    /// TCP or an SSH channel, and neither should the code. The clients lend it what only they
    /// have - their stream lock and connection, by way of the delegates - and
    /// read with the pipeline it makes.
    /// </para>
    /// <para>
    /// A session belongs to one connection, as the client counts them. A new
    /// connection has none until it is asked for again: the client does not
    /// re-establish a session by itself, since it cannot know whether whoever
    /// wanted it still does.
    /// </para>
    /// <para>
    /// Two things outlive a connection, both about the server rather than the
    /// session. A Retry Delay keeps the client from connecting at all until it
    /// has passed (§6.6.3) - plain queries included, which fail rather than
    /// reconnect. And a server that turned DSO down, never answered, or broke
    /// the protocol is not asked again for an hour (§5.1.1, §6.6.3.1, §6.6.3.3).
    /// </para>
    /// </remarks>
    internal sealed class DNSStreamDSO : IDNSDSOChannel, IDisposable
    {

        #region (enum) Due

        /// <summary>
        /// What the session's timer has to do next.
        /// </summary>
        internal enum Due
        {

            /// <summary>
            /// The keepalive interval has passed without a message: send a
            /// Keepalive (RFC 8490 §6.5.1).
            /// </summary>
            Keepalive,

            /// <summary>
            /// The inactivity timeout has passed without an operation: close the
            /// connection gracefully (§6.4.1).
            /// </summary>
            Close,

            /// <summary>
            /// An operation is in progress: look again later, since a query that
            /// gives up ends without a message to say so.
            /// </summary>
            Check

        }

        #endregion

        #region (class) Session

        /// <summary>
        /// The DSO session of one connection.
        /// </summary>
        private sealed class Session(Int32            Connection,
                                     DSOKeepaliveTLV  Requested)
        {

            public Int32            Connection          { get; } = Connection;

            /// <summary>
            /// The values the client asks for, again with every Keepalive (§7.1).
            /// </summary>
            public DSOKeepaliveTLV  Requested           { get; } = Requested;

            public DSOSessionStates State               { get; set; } = DSOSessionStates.Establishing;

            public UInt16           EstablishingId      { get; set; }

            public TaskCompletionSource<DSOEstablishment> Establishment { get; }
                = new (TaskCreationOptions.RunContinuationsAsynchronously);

            /// <summary>
            /// The DSO requests waiting for their responses, by MESSAGE ID, and
            /// whether each is a Keepalive: a Keepalive exchange is no operation
            /// for the inactivity timer (§6.4.1).
            /// </summary>
            public Dictionary<UInt16, Boolean> Pending  { get; } = [];

            /// <summary>
            /// The defaults until the server says otherwise (§6.2).
            /// </summary>
            public UInt32           InactivityTimeout   { get; set; } = 15_000;
            public UInt32           KeepaliveInterval   { get; set; } = 15_000;

            /// <summary>
            /// When the last message other than a Keepalive was sent or received.
            /// </summary>
            public Int64            LastActivity        { get; set; } = Environment.TickCount64;

            /// <summary>
            /// When the last message of any kind was sent or received.
            /// </summary>
            public Int64            LastMessage         { get; set; } = Environment.TickCount64;

            public Int64            EstablishDeadline   { get; set; }

            public Timer?           Timer               { get; set; }

            /// <summary>
            /// Whoever waits for the response to a DSO request other than a
            /// Keepalive, by MESSAGE ID.
            /// </summary>
            public Dictionary<UInt16, TaskCompletionSource<DSOMessage?>> Waiting { get; } = [];

            /// <summary>
            /// The requests that start a long-lived operation when answered
            /// NOERROR: a SUBSCRIBE (RFC 8765 §6.2).
            /// </summary>
            public HashSet<UInt16>  StartsLongLived     { get; } = [];

            /// <summary>
            /// How many long-lived operations are active: for as long as one is,
            /// the session is not inactive (RFC 8490 §6.3).
            /// </summary>
            public Int32            LongLived           { get; set; }

            /// <summary>
            /// Whether a SUBSCRIBE was sent on it: a PUSH may come from then on, for a
            /// subscription ended meanwhile as well (RFC 8765 §6).
            /// </summary>
            public Boolean          Subscribed          { get; set; }

            /// <summary>
            /// Whether its end has been told.
            /// </summary>
            public Boolean          Ended               { get; set; }

        }

        #endregion


        #region Data

        private static readonly TimeSpan Never = Timeout.InfiniteTimeSpan;

        private readonly Func<Func<Int32, Byte[]?>, Boolean, CancellationToken, Task<(Int32 Connection, Boolean Written)?>>  write;
        private readonly Func<Int32, Stream?>                         streamOf;
        private readonly Func<Int32, Task>                            closeConnection;
        private readonly Func<Int32, Func<Boolean>, TimeSpan, Task<Boolean>>  closeGracefully;
        private readonly Action<Int32>                                abort;
        private readonly Func<Int32, DNSInfo, Task>                   applyEDNSKeepalive;
        private readonly Action<Int32>                                standAside;
        private readonly Func<UInt16>                                 paddingBlockSize;
        private readonly ILogger                                      logger;
        private readonly Func<String>                                 serverLabel;

        private readonly Lock                                         sync      = new();
        private readonly CancellationTokenSource                      lifetime  = new();

        private Session?  session;

        /// <summary>
        /// The connection on which a DSO message was last sent: from then on, no
        /// edns-tcp-keepalive option goes out on it (RFC 8490 §7.1.2).
        /// </summary>
        private Int32     dsoSentOn  = -1;

        /// <summary>
        /// Until when a Retry Delay keeps the client away from the server, as
        /// Environment.TickCount64.
        /// </summary>
        private Int64     retryNotBefore;

        /// <summary>
        /// Until when the server counts as not supporting DSO, as
        /// Environment.TickCount64.
        /// </summary>
        private Int64     notSupportedUntil;

        private Boolean   disposed;

        #endregion

        #region Properties

        /// <summary>
        /// The pipeline the client reads its connections with: it offers every
        /// message to the session first.
        /// </summary>
        public DNSStreamPipeline  Pipeline                 { get; }

        /// <summary>
        /// How long a Keepalive that establishes a session is given before the
        /// connection is aborted (RFC 8490 §5.1.1: 30 seconds).
        /// </summary>
        public TimeSpan           EstablishmentTimeout     { get; set; } = TimeSpan.FromSeconds(30);

        /// <summary>
        /// How long a server that does not support DSO is left alone (§5.1.1:
        /// "at least an hour", §6.6.3.3).
        /// </summary>
        public TimeSpan           NotSupportedPeriod       { get; set; } = TimeSpan.FromHours(1);

        /// <summary>
        /// The smallest keepalive interval a server may grant; anything below is
        /// a fatal error (§6.5.2). Lowered by tests only, which cannot wait ten
        /// seconds for every Keepalive.
        /// </summary>
        public TimeSpan           MinimumKeepaliveInterval { get; set; } = DSOKeepaliveTLV.MinimumKeepaliveInterval;

        /// <summary>
        /// How long the graceful close after a Retry Delay waits for a write in
        /// progress before it aborts instead. The server allows five seconds
        /// (§6.6.1).
        /// </summary>
        public TimeSpan           RetryDelayCloseWait      { get; set; } = TimeSpan.FromSeconds(2);

        /// <summary>
        /// How long a DSO request other than a Keepalive is given for its
        /// response before the connection is aborted, as for the Keepalive that
        /// establishes a session (RFC 8490 §5.1.1).
        /// </summary>
        public TimeSpan           ResponseTimeout          { get; set; } = TimeSpan.FromSeconds(30);

        /// <summary>
        /// How long the UNSUBSCRIBE of a SUBSCRIBE given up on may take to go out.
        /// </summary>
        public TimeSpan           UnsubscribeTimeout       { get; set; } = TimeSpan.FromSeconds(5);

        /// <summary>
        /// A unidirectional message from the server whose Primary TLV is none of
        /// RFC 8490's: a PUSH (RFC 8765 §6.3). Called on the reader, in the order
        /// the messages arrived, with the connection, the message and its wire
        /// form (the owner names of a PUSH are compressed against it). Returns
        /// null when it took the message, or why the connection is to be
        /// aborted. Without it, every such message is a fatal error (§5.4.5) - but
        /// for a PUSH after a SUBSCRIBE, which is ignored: its subscription has
        /// ended (RFC 8765 §6).
        /// </summary>
        public Func<Int32, DSOMessage, Byte[], String?>?  OnUnidirectional  { get; set; }

        /// <summary>
        /// The session of the given connection is over, however it ended: with
        /// its connection, a Retry Delay, a protocol error, or the client.
        /// </summary>
        public event Action<Int32>?  SessionEnded;

        /// <summary>
        /// The connection of the established session, if there is one.
        /// </summary>
        public Int32? EstablishedConnection
        {
            get
            {
                lock (sync)
                    return session is { State: DSOSessionStates.Established } established
                               ? established.Connection
                               : null;
            }
        }


        /// <summary>
        /// Where the session of the current connection stands.
        /// </summary>
        public DSOSessionStates State
        {
            get
            {
                lock (sync)
                    return session?.State ?? DSOSessionStates.None;
            }
        }

        /// <summary>
        /// The inactivity timeout in force, while a session is established.
        /// </summary>
        public TimeSpan? InactivityTimeout
        {
            get
            {
                lock (sync)
                    return session is { State: DSOSessionStates.Established } established
                               ? ToTimeSpan(established.InactivityTimeout)
                               : null;
            }
        }

        /// <summary>
        /// The keepalive interval in force, while a session is established.
        /// </summary>
        public TimeSpan? KeepaliveInterval
        {
            get
            {
                lock (sync)
                    return session is { State: DSOSessionStates.Established } established
                               ? ToTimeSpan(established.KeepaliveInterval)
                               : null;
            }
        }

        /// <summary>
        /// Until when a Retry Delay keeps the client from connecting, if it does.
        /// </summary>
        public DateTimeOffset? RetryNotBefore
        {
            get
            {
                lock (sync)
                    return ToDateTime(retryNotBefore);
            }
        }

        /// <summary>
        /// Until when the server counts as not supporting DSO, if it does.
        /// </summary>
        public DateTimeOffset? NotSupportedUntil
        {
            get
            {
                lock (sync)
                    return ToDateTime(notSupportedUntil);
            }
        }

        /// <summary>
        /// The SUBSCRIBEs the server turned down, whose retry delay holds back every further
        /// SUBSCRIBE to it (RFC 8765 §6.2.2), whichever connection it goes out on.
        /// </summary>
        public DNSSubscribeHold SubscribeHold { get; } = new ();

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create the DSO half of one connection-holding client.
        /// </summary>
        /// <param name="Write">Under the client's stream lock: connect if asked to and needed, ask for the message to write on the connection held then - null for none -, and write it. Null when there is no connection to write to or the write failed.</param>
        /// <param name="StreamOf">The stream of the given connection, or null when that connection is no longer the client's.</param>
        /// <param name="CloseConnection">Close the given connection, as the pipeline does when it breaks.</param>
        /// <param name="CloseGracefully">Close the given connection gracefully - TLS close_notify, TCP FIN (RFC 8490 §5.3) - under the stream lock, waited for no longer than given, and only if the check still holds under it. False when it did not close.</param>
        /// <param name="Abort">Forcibly abort the given connection: a TCP RST (§5.3).</param>
        /// <param name="ApplyEDNSKeepalive">RFC 7828 for an answer on a connection without a session.</param>
        /// <param name="StandAside">Tell RFC 7828 to let the given connection be.</param>
        /// <param name="PaddingBlockSize">The block length DSO requests are padded to, or 0.</param>
        /// <param name="Logger">Where to say what happened to a session.</param>
        /// <param name="ServerLabel">How to name the server in a log line.</param>
        public DNSStreamDSO(Func<Func<Int32, Byte[]?>, Boolean, CancellationToken, Task<(Int32 Connection, Boolean Written)?>>  Write,
                            Func<Int32, Stream?>                                   StreamOf,
                            Func<Int32, Task>                                      CloseConnection,
                            Func<Int32, Func<Boolean>, TimeSpan, Task<Boolean>>    CloseGracefully,
                            Action<Int32>                                          Abort,
                            Func<Int32, DNSInfo, Task>                             ApplyEDNSKeepalive,
                            Action<Int32>                                          StandAside,
                            Func<UInt16>                                           PaddingBlockSize,
                            ILogger                                                Logger,
                            Func<String>                                           ServerLabel)
        {

            this.write               = Write;
            this.streamOf            = StreamOf;
            this.closeConnection     = CloseConnection;
            this.closeGracefully     = CloseGracefully;
            this.abort               = Abort;
            this.applyEDNSKeepalive  = ApplyEDNSKeepalive;
            this.standAside          = StandAside;
            this.paddingBlockSize    = PaddingBlockSize;
            this.logger              = Logger;
            this.serverLabel         = ServerLabel;

            this.Pipeline            = new DNSStreamPipeline(InterceptAsync);

        }

        #endregion


        #region EstablishAsync(InactivityTimeout, KeepaliveInterval, CancellationToken)

        /// <summary>
        /// Establish a session on the client's connection - connecting, if there
        /// is none - with a Keepalive that asks for the given timeouts (RFC 8490
        /// §5.1, §7.1). A session already established or being established on it
        /// is joined, not asked for twice.
        /// </summary>
        public async Task<DSOEstablishment> EstablishAsync(TimeSpan           InactivityTimeout,
                                                           TimeSpan           KeepaliveInterval,
                                                           CancellationToken  CancellationToken)
        {

            ObjectDisposedException.ThrowIf(disposed, this);

            var requested = new DSOKeepaliveTLV(InactivityTimeout, KeepaliveInterval);

            Session? existing;

            lock (sync)
            {

                var now = Environment.TickCount64;

                if (retryNotBefore > now)
                    return new DSOEstablishment(DSOEstablishmentResults.RetryDelay,        Until: ToDateTime(retryNotBefore));

                if (notSupportedUntil > now)
                    return new DSOEstablishment(DSOEstablishmentResults.KnownNotToSupport, Until: ToDateTime(notSupportedUntil));

                existing = session;

            }

            if (existing is not null && streamOf(existing.Connection) is not null)
                return await Joined(existing, CancellationToken).ConfigureAwait(false);

            Session? created   = null;
            Session? joined    = null;
            Session? replaced  = null;

            (Int32 Connection, Boolean Written)? written;

            try
            {

                written = await write(connection => {

                                        UInt16 id;

                                        lock (sync)
                                        {

                                            // Another call got there first, on this
                                            // very connection.
                                            if (session is not null && session.Connection == connection)
                                            {
                                                joined = session;
                                                return null;
                                            }

                                            // The session of a connection that is
                                            // gone, before its reader noticed.
                                            replaced = session;

                                            created = new Session(connection, requested);

                                            id = NewMessageId(created);

                                            created.EstablishingId     = id;
                                            created.Pending[id]        = true;
                                            created.EstablishDeadline  = Environment.TickCount64 + (Int64) EstablishmentTimeout.TotalMilliseconds;

                                            var timer = new Timer(OnTimer, created, Never, Never);
                                            created.Timer = timer;
                                            timer.Change(EstablishmentTimeout, Never);

                                            session    = created;
                                            dsoSentOn  = connection;

                                        }

                                        standAside(connection);

                                        return Serialized(DSOMessage.Request(id, requested));

                                    },
                                    true,
                                    CancellationToken).ConfigureAwait(false);

            }
            catch
            {

                // Cancelled while connecting or writing: whatever reached the
                // server, nobody waits for its answer.
                if (created is not null)
                    Discard(created, DSOEstablishmentResults.ConnectionFailed);

                throw;

            }

            if (replaced is not null)
                Discard(replaced, DSOEstablishmentResults.ConnectionDropped);

            if (joined is not null)
                return await Joined(joined, CancellationToken).ConfigureAwait(false);

            // Nothing reached the server: it has said nothing about DSO either way.
            if (written is null || created is null)
            {

                if (created is not null)
                    Discard(created, DSOEstablishmentResults.ConnectionFailed);

                return new DSOEstablishment(DSOEstablishmentResults.ConnectionFailed);

            }

            StartReader(created);

            return await created.Establishment.Task.WaitAsync(CancellationToken).ConfigureAwait(false);

        }

        private async Task<DSOEstablishment> Joined(Session            Session,
                                                    CancellationToken  CancellationToken)
        {

            var result = await Session.Establishment.Task.WaitAsync(CancellationToken).ConfigureAwait(false);

            // The values in force now, not the ones granted back then: a server
            // Keepalive may have changed them since.
            lock (sync)
                return result.IsEstablished && session == Session
                           ? result with {
                                 InactivityTimeout  = ToTimeSpan(Session.InactivityTimeout),
                                 KeepaliveInterval  = ToTimeSpan(Session.KeepaliveInterval)
                             }
                           : result;

        }

        #endregion

        #region RequestAsync(PrimaryTLV, StartsLongLived, CancellationToken)

        /// <summary>
        /// Send a DSO request other than a Keepalive on the established session,
        /// and wait for its response (RFC 8490 §5.4). Null when there is no
        /// established session, the request could not be written, or the session
        /// ended before the response came.
        /// </summary>
        /// <param name="PrimaryTLV">The request's Primary TLV: a SUBSCRIBE, mostly.</param>
        /// <param name="StartsLongLived">Whether a NOERROR response starts a long-lived operation, which keeps the session from being inactive until <see cref="EndLongLived"/> (§6.3).</param>
        /// <param name="CancellationToken">Stops the waits. A request already written stays outstanding: its response is still matched and, where it says NOERROR, still starts its operation - but for a SUBSCRIBE, which is unsubscribed.</param>
        /// <remarks>
        /// A server that does not answer within <see cref="ResponseTimeout"/> has
        /// left the session "in an unspecified state" (§5.1.1): the connection is
        /// aborted, as for the Keepalive that establishes a session.
        /// </remarks>
        public async Task<(Int32 Connection, DSOMessage Response)?> RequestAsync(DSOTLV             PrimaryTLV,
                                                                                Boolean            StartsLongLived,
                                                                                CancellationToken  CancellationToken)
        {

            ObjectDisposedException.ThrowIf(disposed, this);

            Session                                current;
            UInt16                                 id;
            TaskCompletionSource<DSOMessage?>      waiter = new (TaskCreationOptions.RunContinuationsAsynchronously);

            lock (sync)
            {

                if (session is not { State: DSOSessionStates.Established } established)
                    return null;

                current                = established;
                id                     = NewMessageId(current);

                current.Pending[id]    = false;
                current.Waiting[id]    = waiter;

                if (StartsLongLived)
                    current.StartsLongLived.Add(id);

                if (PrimaryTLV is DSOSubscribeTLV)
                    current.Subscribed = true;

            }

            (Int32 Connection, Boolean Written)? written = null;

            try
            {
                written = await write(connection => {

                                          lock (sync)
                                              if (session != current || connection != current.Connection)
                                                  return null;

                                          return Serialized(DSOMessage.Request(id, PrimaryTLV));

                                      },
                                      false,
                                      CancellationToken).ConfigureAwait(false);
            }
            finally
            {
                if (written is not { Written: true })
                    Withdraw(current, id);
            }

            if (written is not { Written: true })
                return null;

            lock (sync)
                Touch(current, Activity: true);

            DSOMessage? response;

            try
            {
                response = await waiter.Task.WaitAsync(ResponseTimeout, CancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (PrimaryTLV is DSOSubscribeTLV)
            {
                await UnsubscribeUnansweredAsync(current, id, waiter.Task).ConfigureAwait(false);
                throw;
            }
            catch (TimeoutException)
            {
                Fatal(current, $"the server did not answer a DSO request with Primary TLV {PrimaryTLV.Type} within {ResponseTimeout} (RFC 8490 §5.1.1)");
                return null;
            }

            return response is not null
                       ? (current.Connection, response)
                       : null;

        }

        /// <summary>
        /// A SUBSCRIBE that went out, and that nobody waits for any more: an
        /// UNSUBSCRIBE goes after it at once, as "the client is NOT required to
        /// wait for the SUBSCRIBE response before issuing the UNSUBSCRIBE message"
        /// (RFC 8765 §6.4.1). Without it the server would hold the subscription,
        /// and take the next SUBSCRIBE for the same name on this session as a
        /// duplicate, "a fatal error" (§6.2.1).
        /// </summary>
        private async Task UnsubscribeUnansweredAsync(Session            Session,
                                                      UInt16             MessageId,
                                                      Task<DSOMessage?>  Answer)
        {

            Boolean unanswered;

            // From here on, a NOERROR still to come starts no operation of the
            // session. Its MESSAGE ID stays pending: the response is expected.
            lock (sync)
                unanswered = Session.StartsLongLived.Remove(MessageId);

            // The response came while the wait was given up: handed over in a
            // moment - or null, where the session ended.
            if (!unanswered &&
                (await Answer.ConfigureAwait(false))?.ResponseCode != DNSResponseCodes.NoError)
            {
                return;
            }

            using var timeout = new CancellationTokenSource(UnsubscribeTimeout);

            try
            {
                await SendUnidirectionalAsync(new DSOUnsubscribeTLV(MessageId), Session.Connection, timeout.Token).ConfigureAwait(false);
            }
            catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException)
            { }

            if (!unanswered)
                EndLongLived(Session.Connection);

        }

        /// <summary>
        /// A request that did not go out: nobody waits for it, and it is no
        /// operation of the session.
        /// </summary>
        private void Withdraw(Session  Session,
                              UInt16   MessageId)
        {

            TaskCompletionSource<DSOMessage?>? waiter;

            lock (sync)
            {

                Session.Pending.        Remove(MessageId);
                Session.StartsLongLived.Remove(MessageId);
                Session.Waiting.        Remove(MessageId, out waiter);

                if (session == Session)
                    Reschedule(Session);

            }

            waiter?.TrySetResult(null);

        }

        #endregion

        #region SendUnidirectionalAsync(PrimaryTLV, Connection, CancellationToken)

        /// <summary>
        /// Send a DSO unidirectional message on the established session of the
        /// given connection: an UNSUBSCRIBE or a RECONFIRM (RFC 8765 §6.4, §6.5).
        /// False when that session is not established any more, or the write
        /// failed.
        /// </summary>
        /// <param name="PrimaryTLV">The message's Primary TLV.</param>
        /// <param name="Connection">The connection whose session it is for; null for whichever is established.</param>
        /// <param name="CancellationToken">Stops the wait for the stream lock and the write.</param>
        public async Task<Boolean> SendUnidirectionalAsync(DSOTLV             PrimaryTLV,
                                                           Int32?             Connection,
                                                           CancellationToken  CancellationToken)
        {

            ObjectDisposedException.ThrowIf(disposed, this);

            Session current;

            lock (sync)
            {

                if (session is not { State: DSOSessionStates.Established } established ||
                    (Connection is Int32 wanted && established.Connection != wanted))
                {
                    return false;
                }

                current = established;

            }

            (Int32 Connection, Boolean Written)? written = null;

            try
            {
                written = await write(connection => {

                                          lock (sync)
                                              if (session != current || connection != current.Connection)
                                                  return null;

                                          return Serialized(DSOMessage.Unidirectional(PrimaryTLV));

                                      },
                                      false,
                                      CancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            { }

            if (written is not { Written: true })
                return false;

            // §6.3: "the generation or reception of any complete DNS message ...
            // resets both timers".
            lock (sync)
                Touch(current, Activity: true);

            return true;

        }

        #endregion

        #region EndLongLived(Connection)

        /// <summary>
        /// A long-lived operation on the session of the given connection has
        /// ended - an UNSUBSCRIBE went out - and keeps the session busy no longer
        /// (RFC 8490 §6.3).
        /// </summary>
        public void EndLongLived(Int32 Connection)
        {
            lock (sync)
            {

                if (session is null || session.Connection != Connection || session.LongLived == 0)
                    return;

                session.LongLived--;

                // The inactivity timeout runs from now, not from the last
                // message: until now, the session was not inactive.
                session.LastActivity = Environment.TickCount64;

                Reschedule(session);

            }
        }

        #endregion

        #region Bars(out NotBefore)

        /// <summary>
        /// Whether a Retry Delay keeps the client from writing to the server at
        /// all for now (RFC 8490 §6.6.3): its connection is being closed, and a
        /// new one may not be opened before the delay has passed.
        /// </summary>
        public Boolean Bars(out DateTimeOffset NotBefore)
        {

            lock (sync)
            {

                if (retryNotBefore > Environment.TickCount64)
                {
                    NotBefore = ToDateTime(retryNotBefore)!.Value;
                    return true;
                }

                NotBefore = default;
                return false;

            }

        }

        #endregion

        #region SuppressesEDNSKeepalive(Connection)

        /// <summary>
        /// Whether a query on the given connection must go without an
        /// edns-tcp-keepalive option: a DSO message has been sent on it (RFC 8490
        /// §7.1.2: "from this point on").
        /// </summary>
        public Boolean SuppressesEDNSKeepalive(Int32 Connection)
        {
            lock (sync)
                return Connection == dsoSentOn;
        }

        #endregion

        #region Sent(Connection)

        /// <summary>
        /// A query was written to the given connection: activity, which clears
        /// the inactivity timer until its answer is in (§6.3).
        /// </summary>
        public void Sent(Int32 Connection)
        {
            lock (sync)
            {
                if (session is not null && session.Connection == Connection)
                    Touch(session, Activity: true);
            }
        }

        #endregion

        #region OnAnswerAsync(Connection, Answer)

        /// <summary>
        /// What the client does with every answer it reads: RFC 7828 on a
        /// connection without a session; on one with an established session, an
        /// edns-tcp-keepalive option is a fatal error (RFC 8490 §7.1.2).
        /// </summary>
        public Task OnAnswerAsync(Int32    Connection,
                                  DNSInfo  Answer)
        {

            Session? current;

            lock (sync)
            {

                current = session is not null && session.Connection == Connection
                              ? session
                              : null;

            }

            // Without a session - none asked for, or the server turned it down -
            // RFC 7828 is what there is.
            if (current is null)
                return applyEDNSKeepalive(Connection, Answer);

            if (current.State == DSOSessionStates.Established &&
                Answer.EDNSOptions.OfType<EDNSKeepaliveOption>().Any())
            {
                Fatal(current, "an edns-tcp-keepalive option arrived on a DSO session (RFC 8490 §7.1.2)");
            }

            return Task.CompletedTask;

        }

        #endregion


        #region (private) InterceptAsync(Connection, Message)

        /// <summary>
        /// Every complete message read on any connection, before it is matched to
        /// a query. True for a DSO message of a session, which is the session's.
        /// </summary>
        private async Task<Boolean> InterceptAsync(Int32   Connection,
                                                   Byte[]  Message)
        {

            Session? current;

            lock (sync)
                current = session is not null && session.Connection == Connection
                              ? session
                              : null;

            if (current is null)
                return false;

            if (!DSOMessage.IsDSO(Message))
            {

                // An answer: the end of an operation, which starts the
                // inactivity timer anew.
                lock (sync)
                    Touch(current, Activity: true);

                return false;

            }

            await HandleAsync(current, Message).ConfigureAwait(false);

            return true;

        }

        #endregion

        #region (private) HandleAsync(Session, Message)

        private async Task HandleAsync(Session  Session,
                                       Byte[]   Message)
        {

            if (!DSOMessage.TryParse(Message, out var message, out var failure))
            {

                // §5.4: a request whose counts are not zero gets a FORMERR; every
                // other unreadable message is one a compliant server never sends.
                if (failure.AnswerWithFormatError && Session.State == DSOSessionStates.Established)
                    await RespondAsync(Session, DSOMessage.Response(failure.MessageId, DNSResponseCodes.FormatError)).ConfigureAwait(false);

                else
                    Fatal(Session, $"the server sent a DSO message that cannot be read: {failure.Error} (RFC 8490 §5.3.1)");

                return;

            }

            switch (message.Kind)
            {

                case DSOMessageKind.Response:
                    HandleResponse(Session, message);
                    break;

                case DSOMessageKind.Unidirectional:
                    HandleUnidirectional(Session, message, Message);
                    break;

                default:
                    await HandleRequestAsync(Session, message).ConfigureAwait(false);
                    break;

            }

        }

        #endregion

        #region (private) HandleResponse(Session, Response)

        private void HandleResponse(Session     Session,
                                    DSOMessage  Response)
        {

            Boolean                             matched;
            Boolean                             keepalive;
            Boolean                             establishing  = false;
            TaskCompletionSource<DSOMessage?>?  waiter        = null;

            lock (sync)
            {

                matched = Session.Pending.Remove(Response.MessageId, out keepalive);

                if (matched)
                {

                    establishing = Response.MessageId == Session.EstablishingId &&
                                   Session.State      == DSOSessionStates.Establishing;

                    if (!keepalive)
                    {

                        Session.Waiting.Remove(Response.MessageId, out waiter);

                        // Counted before the timer is pointed anew below: the
                        // operation is active from its response on (§6.3).
                        if (Session.StartsLongLived.Remove(Response.MessageId) &&
                            Response.ResponseCode == DNSResponseCodes.NoError)
                        {
                            Session.LongLived++;
                        }

                    }

                    Touch(Session, Activity: !keepalive);

                }

            }

            // §5.5.2: a response whose MESSAGE ID "does not match the MESSAGE ID
            // of any of its outstanding operations, this is a fatal error".
            if (!matched)
            {
                Fatal(Session, $"the server sent a DSO response with MESSAGE ID {Response.MessageId}, which matches no request (RFC 8490 §5.5.2)");
                return;
            }

            if (!keepalive)
            {
                waiter?.TrySetResult(Response);
                return;
            }

            var granted = Response.TLVs.FirstOrDefault() as DSOKeepaliveTLV;

            if (!establishing)
            {

                // A later Keepalive's response: the server's values from now on
                // (§7.1). One that failed changes nothing.
                if (Response.ResponseCode == DNSResponseCodes.NoError)
                {

                    if (granted is null)
                        Fatal(Session, "the server answered a Keepalive with NOERROR and no Keepalive TLV (RFC 8490 §7.1)");

                    else
                        Apply(Session, granted);

                }

                return;

            }

            if (Response.ResponseCode != DNSResponseCodes.NoError)
            {

                // §5.1.1: NOTIMP from a server that does not know the opcode, and
                // any other RCODE: no session, plain DNS goes on, and no more DSO
                // on this connection.
                var until = MarkNotSupported(Session,
                                             Response.TLVs.OfType<DSORetryDelayTLV>().FirstOrDefault()?.Delay);

                logger.LogInformation(
                    "DNS server {DNSServer} answered the DSO Keepalive with {ResponseCode}: no DSO session",
                    serverLabel(),
                    Response.ResponseCode
                );

                Session.Establishment.TrySetResult(new DSOEstablishment(
                                                       DSOEstablishmentResults.NotSupported,
                                                       Response.ResponseCode,
                                                       Until: until
                                                   ));

                return;

            }

            if (granted is null)
            {
                Fatal(Session, "the server answered the Keepalive with NOERROR and no Keepalive TLV (RFC 8490 §7.1)");
                return;
            }

            if (!Acceptable(Session, granted))
                return;

            lock (sync)
            {

                if (session != Session)
                    return;

                Session.State              = DSOSessionStates.Established;
                Session.InactivityTimeout  = granted.InactivityTimeoutMilliseconds;
                Session.KeepaliveInterval  = granted.KeepaliveIntervalMilliseconds;

            }

            logger.LogDebug(
                "DSO session with {DNSServer} established: inactivity timeout {InactivityTimeout}, keepalive interval {KeepaliveInterval}",
                serverLabel(),
                granted.InactivityTimeout,
                granted.KeepaliveInterval
            );

            Session.Establishment.TrySetResult(new DSOEstablishment(
                                                   DSOEstablishmentResults.Established,
                                                   DNSResponseCodes.NoError,
                                                   granted.InactivityTimeout,
                                                   granted.KeepaliveInterval
                                               ));

            lock (sync)
                Reschedule(Session);

        }

        #endregion

        #region (private) HandleUnidirectional(Session, Message)

        private void HandleUnidirectional(Session     Session,
                                          DSOMessage  Message,
                                          Byte[]      Wire)
        {

            // §5.1: a server sends nothing of its own before the session is
            // established.
            if (Session.State != DSOSessionStates.Established)
            {
                Fatal(Session, "the server sent a DSO unidirectional message before the session was established (RFC 8490 §5.1)");
                return;
            }

            // Once: a DNS Push client may be let go of at any moment.
            var taker = OnUnidirectional;

            switch (Message.PrimaryTLV)
            {

                // §7.1: new session timeouts, to be used from now on. It resets
                // the keepalive timer and leaves the inactivity timer alone.
                case DSOKeepaliveTLV keepalive:

                    lock (sync)
                        Touch(Session, Activity: false);

                    Apply(Session, keepalive);

                    break;

                case DSORetryDelayTLV retryDelay:
                    RetryDelay(Session, retryDelay, Message.ResponseCode);
                    break;

                // One that whoever uses the session knows: a PUSH, for a DNS
                // Push client. A complete message, so both timers start anew
                // (§6.3).
                case DSOTLV other when other.Type != DSOType.EncryptionPadding && taker is not null:

                    lock (sync)
                        Touch(Session, Activity: true);

                    if (taker(Session.Connection, Message, Wire) is String reason)
                        Fatal(Session, reason);

                    break;

                // RFC 8765 §6: "a client MUST be prepared to receive (and silently
                // ignore) Push Notifications for subscriptions it has previously
                // removed" - also when the DNS Push client that had them is gone,
                // and the next one not there yet.
                case { Type: DSOType.Push } when Session.Subscribed:

                    lock (sync)
                        Touch(Session, Activity: true);

                    break;

                // §5.4.5: "a DSO unidirectional message ... containing both an
                // unrecognized Primary TLV and a zero MESSAGE ID ... is a fatal
                // error" - and Encryption Padding is never a Primary TLV (§7.3).
                default:
                    Fatal(Session, $"the server sent a DSO unidirectional message with Primary TLV {Message.PrimaryTLV?.Type}, which a client does not accept (RFC 8490 §5.4.5)");
                    break;

            }

        }

        #endregion

        #region (private) HandleRequestAsync(Session, Request)

        private async Task HandleRequestAsync(Session     Session,
                                              DSOMessage  Request)
        {

            if (Session.State != DSOSessionStates.Established)
            {
                Fatal(Session, "the server sent a DSO request before the session was established (RFC 8490 §5.1)");
                return;
            }

            switch (Request.PrimaryTLV?.Type)
            {

                // §7.1: "If a client receives a DSO Keepalive request message
                // with a nonzero MESSAGE ID, then this is a fatal error".
                case DSOType.Keepalive:
                    Fatal(Session, "the server sent a DSO Keepalive as a request (RFC 8490 §7.1)");
                    return;

                // Neither is ever a Primary TLV of a server's request (§8.2).
                case DSOType.RetryDelay:
                case DSOType.EncryptionPadding:
                    Fatal(Session, $"the server sent a DSO request with Primary TLV {Request.PrimaryTLV!.Type}, which is never one (RFC 8490 §8.2)");
                    return;

                // RFC 8765 §6.3.1: a PUSH is unidirectional, its MESSAGE ID zero.
                // Told apart from an unknown request only where the session is
                // used for DNS Push.
                case DSOType.Push when OnUnidirectional is not null:
                    Fatal(Session, "the server sent a PUSH as a request (RFC 8765 §6.3.1)");
                    return;

                // RFC 8765 §6.2: "If a server does send a SUBSCRIBE request over a
                // DSO session initiated by a client, this is a fatal error"; §6.4
                // and §6.5 say the same of UNSUBSCRIBE and RECONFIRM, which are
                // unidirectional besides (RFC 8490 §5.4.1). Known as such, like a
                // PUSH, only where the session is used for DNS Push; elsewhere they
                // are unknown TLVs, and DSOTYPENI is the answer (§5.4.5).
                case DSOType.Subscribe   when OnUnidirectional is not null:
                case DSOType.Unsubscribe when OnUnidirectional is not null:
                case DSOType.Reconfirm   when OnUnidirectional is not null:
                    Fatal(Session, $"the server sent a {Request.PrimaryTLV!.Type} request, which only a client sends (RFC 8765 §6.2, §6.4, §6.5)");
                    return;

                // §5.4.5: an unrecognized Primary TLV in a request gets DSOTYPENI,
                // without the TLV, and the session goes on.
                default:

                    lock (sync)
                        Touch(Session, Activity: true);

                    await RespondAsync(Session, DSOMessage.Response(Request.MessageId, DNSResponseCodes.DSOTypeNotImplemented)).ConfigureAwait(false);

                    return;

            }

        }

        #endregion


        #region (private) Acceptable(Session, Keepalive) / Apply(Session, Keepalive)

        /// <summary>
        /// Whether the server's values may be used. §6.5.2: a keepalive interval
        /// below ten seconds "is a fatal error and the client MUST forcibly abort
        /// the connection immediately".
        /// </summary>
        private Boolean Acceptable(Session          Session,
                                   DSOKeepaliveTLV  Keepalive)
        {

            if (Keepalive.KeepaliveIntervalMilliseconds != DSOKeepaliveTLV.Infinity &&
                Keepalive.KeepaliveInterval < MinimumKeepaliveInterval)
            {
                Fatal(Session, $"the server granted a keepalive interval of {Keepalive.KeepaliveInterval}, below {MinimumKeepaliveInterval} (RFC 8490 §6.5.2)");
                return false;
            }

            return true;

        }

        /// <summary>
        /// The server's values from now on. The inactivity timer runs on from
        /// where it is (§7.1.1): a session that has been idle for longer than the
        /// new timeout closes at once.
        /// </summary>
        private void Apply(Session          Session,
                           DSOKeepaliveTLV  Keepalive)
        {

            if (!Acceptable(Session, Keepalive))
                return;

            lock (sync)
            {

                if (session != Session)
                    return;

                Session.InactivityTimeout  = Keepalive.InactivityTimeoutMilliseconds;
                Session.KeepaliveInterval  = Keepalive.KeepaliveIntervalMilliseconds;

                Reschedule(Session);

            }

        }

        #endregion

        #region (private) RetryDelay(Session, RetryDelay, ResponseCode)

        /// <summary>
        /// §6.6.1: "the client MUST make note of the reconnect delay for this
        /// server and then immediately close the connection gracefully"; what is
        /// still outstanding will "certainly not be receiving any response"
        /// (§6.6.1.1) and fails.
        /// </summary>
        private void RetryDelay(Session           Session,
                                DSORetryDelayTLV  RetryDelay,
                                DNSResponseCodes  ResponseCode)
        {

            lock (sync)
            {

                if (session != Session)
                    return;

                // Not randomized (§6.6.3): the server jitters, if it wants to.
                retryNotBefore = Math.Max(retryNotBefore,
                                          Environment.TickCount64 + RetryDelay.DelayMilliseconds);

                session = null;

            }

            // §7.2.1: the RCODE says why; "they should treat unknown RCODE values
            // the same as RCODE=NOERROR".
            logger.LogInformation(
                "DNS server {DNSServer} ended the DSO session with a Retry Delay of {RetryDelay} ({ResponseCode})",
                serverLabel(),
                RetryDelay.Delay,
                ResponseCode
            );

            Stop(Session);

            Pipeline.End(Session.Connection, DNSStreamPipeline.Ending.Failed);

            _ = Task.Run(async () => {

                try
                {
                    if (!await closeGracefully(Session.Connection, () => true, RetryDelayCloseWait).ConfigureAwait(false))
                        abort(Session.Connection);
                }
                catch
                {
                    abort(Session.Connection);
                }

            });

        }

        #endregion

        #region (private) Fatal(Session, Reason)

        /// <summary>
        /// §5.3.1: the server broke the protocol. The connection is forcibly
        /// aborted, and the server marked as not supporting DSO (§6.6.3.1).
        /// </summary>
        private void Fatal(Session  Session,
                           String   Reason)
        {

            DateTimeOffset? until;

            lock (sync)
            {

                if (session != Session)
                    return;

                session  = null;
                until    = Mark();

            }

            logger.LogWarning(
                "DSO session with {DNSServer} aborted: {Reason}",
                serverLabel(),
                Reason
            );

            Stop(Session);

            abort(Session.Connection);

            // Asked again on a new connection, if they like - without DSO.
            Pipeline.End(Session.Connection, DNSStreamPipeline.Ending.Broken);

            Session.Establishment.TrySetResult(new DSOEstablishment(DSOEstablishmentResults.ProtocolError, Until: until));

        }

        #endregion

        #region (private) MarkNotSupported(Session, RetryDelay) / Mark()

        private DateTimeOffset? MarkNotSupported(Session    Session,
                                                 TimeSpan?  RetryDelay)
        {

            DateTimeOffset? until;

            lock (sync)
            {

                until = Mark(RetryDelay);

                if (session == Session)
                    session = null;

            }

            Stop(Session);

            return until;

        }

        /// <summary>
        /// The server does not support DSO, for an hour at least. Under sync.
        /// </summary>
        private DateTimeOffset? Mark(TimeSpan? AtLeast = null)
        {

            var period = AtLeast is TimeSpan delay && delay > NotSupportedPeriod
                             ? delay
                             : NotSupportedPeriod;

            notSupportedUntil = Math.Max(notSupportedUntil,
                                         Environment.TickCount64 + (Int64) period.TotalMilliseconds);

            return ToDateTime(notSupportedUntil);

        }

        #endregion

        #region (private) End(Session) / Stop(Session)

        /// <summary>
        /// The session is over because its connection is.
        /// </summary>
        private void End(Session Session)
        {

            DateTimeOffset? until = null;
            Boolean         establishing;

            lock (sync)
            {

                if (session != Session)
                    return;

                session       = null;
                establishing  = Session.State == DSOSessionStates.Establishing;

                // §5.1.1: "If the server drops the connection the client SHOULD
                // mark that service instance as not supporting DSO".
                if (establishing)
                    until = Mark();

            }

            Stop(Session);

            if (establishing)
                Session.Establishment.TrySetResult(new DSOEstablishment(DSOEstablishmentResults.ConnectionDropped, Until: until));

            else
                logger.LogDebug("DSO session with {DNSServer} ended with its connection", serverLabel());

        }

        /// <summary>
        /// The session's timer ends with it, and so does every wait for one of
        /// its responses. Whoever listens is told, once.
        /// </summary>
        private void Stop(Session Session)
        {

            Timer?                               timer;
            TaskCompletionSource<DSOMessage?>[]  waiting;
            Boolean                              first;

            lock (sync)
            {

                timer          = Session.Timer;
                Session.Timer  = null;

                waiting        = [.. Session.Waiting.Values];
                Session.Waiting.Clear();

                first          = !Session.Ended;
                Session.Ended  = true;

            }

            try { timer?.Dispose(); } catch { }

            foreach (var waiter in waiting)
                waiter.TrySetResult(null);

            if (first)
            {
                try
                {
                    SessionEnded?.Invoke(Session.Connection);
                }
                catch (Exception e)
                {
                    logger.LogWarning(e, "A handler of the end of the DSO session with {DNSServer} failed", serverLabel());
                }
            }

        }

        /// <summary>
        /// A session that is let go of without a word about the server: whoever
        /// waits for it learns how it ended.
        /// </summary>
        private void Discard(Session                  Session,
                             DSOEstablishmentResults  Result)
        {

            lock (sync)
                if (session == Session)
                    session = null;

            Stop(Session);

            Session.Establishment.TrySetResult(new DSOEstablishment(Result));

        }

        #endregion


        #region (private) StartReader(Session)

        /// <summary>
        /// Read the session's connection for as long as the session lasts: the
        /// server may write to it whenever it likes.
        /// </summary>
        private void StartReader(Session Session)
        {

            _ = Task.Run(async () => {

                var ended = true;

                try
                {
                    ended = await Pipeline.ReadWhileAsync(
                                      Session.Connection,
                                      streamOf,
                                      closeConnection,
                                      OnAnswerAsync,
                                      () => {
                                          lock (sync)
                                              return session == Session;
                                      },
                                      lifetime.Token
                                  ).ConfigureAwait(false);
                }
                catch
                { }
                finally
                {
                    if (ended)
                        End(Session);
                }

            });

        }

        #endregion

        #region (private) OnTimer(State)

        private void OnTimer(Object? State)
        {

            if (State is not Session timed)
                return;

            Due? due;

            lock (sync)
            {

                if (session != timed)
                    return;

                var now = Environment.TickCount64;

                if (timed.State == DSOSessionStates.Establishing)
                {

                    if (now < timed.EstablishDeadline)
                    {
                        Arm(timed, timed.EstablishDeadline - now);
                        return;
                    }

                    due = null;

                }

                else
                {

                    var next = Next(timed, now);

                    if (next is null)
                        return;

                    if (next.Value.At > now || next.Value.Action == Due.Check)
                    {
                        Arm(timed, Math.Max(next.Value.At - now, 1));
                        return;
                    }

                    due = next.Value.Action;

                }

            }

            switch (due)
            {

                case null:
                    NoResponse(timed);
                    break;

                case Due.Keepalive:
                    _ = SendKeepaliveAsync(timed);
                    break;

                case Due.Close:
                    _ = CloseIdleAsync(timed);
                    break;

            }

        }

        #endregion

        #region (private) NoResponse(Session)

        /// <summary>
        /// §5.1.1: no response to the Keepalive in time leaves the server "in an
        /// unspecified state", so "the client MUST forcibly abort the connection".
        /// </summary>
        private void NoResponse(Session Session)
        {

            DateTimeOffset? until;

            lock (sync)
            {

                if (session != Session)
                    return;

                session  = null;
                until    = Mark();

            }

            logger.LogWarning(
                "DNS server {DNSServer} did not answer the DSO Keepalive within {Timeout}: connection aborted",
                serverLabel(),
                EstablishmentTimeout
            );

            Stop(Session);

            abort(Session.Connection);

            Pipeline.End(Session.Connection, DNSStreamPipeline.Ending.Broken);

            Session.Establishment.TrySetResult(new DSOEstablishment(DSOEstablishmentResults.NoResponse, Until: until));

        }

        #endregion

        #region (private) SendKeepaliveAsync(Session)

        /// <summary>
        /// §6.5.1: the keepalive interval passed "without any DNS messages being
        /// sent or received", so the client sends a Keepalive, asking again for
        /// what it asked for at first (§7.1). One still waiting for its response
        /// is no reason not to: it is a message sent, the next interval runs
        /// from it, and when that passes in silence too, §6.5.1 asks again.
        /// </summary>
        private async Task SendKeepaliveAsync(Session Session)
        {

            UInt16 id;
            Int64  before;
            Int64  committed;

            lock (sync)
            {

                if (session != Session || Session.State != DSOSessionStates.Established)
                    return;

                id = NewMessageId(Session);

                Session.Pending[id] = true;

                // From here on the Keepalive counts as sent: a reschedule while
                // it is being written finds the next one an interval away, and
                // not due at once.
                before               = Session.LastMessage;
                committed            = Environment.TickCount64;
                Session.LastMessage  = committed;

            }

            (Int32 Connection, Boolean Written)? written = null;

            try
            {
                written = await write(connection => {

                                          lock (sync)
                                              if (session != Session || connection != Session.Connection)
                                                  return null;

                                          return Serialized(DSOMessage.Request(id, Session.Requested));

                                      },
                                      false,
                                      lifetime.Token).ConfigureAwait(false);
            }
            catch
            { }

            lock (sync)
            {

                if (written is { Written: true })
                    Touch(Session, Activity: false);

                else
                {

                    // The connection is going: its reader ends the session.
                    Session.Pending.Remove(id);

                    // Nothing went out, unless something else did meanwhile.
                    if (Session.LastMessage == committed)
                        Session.LastMessage = before;

                    if (session == Session)
                        Arm(Session, 100);

                }

            }

        }

        #endregion

        #region (private) CloseIdleAsync(Session)

        /// <summary>
        /// §6.4.1: "If, at any time during the life of the DSO Session, the
        /// inactivity timeout value ... elapses without there being any operation
        /// active on the DSO Session, the client MUST close the connection
        /// gracefully." Checked again under the stream lock, which a query being
        /// written holds: that one is activity, and the session stays.
        /// </summary>
        private async Task CloseIdleAsync(Session Session)
        {

            Boolean closed;

            try
            {
                closed = await closeGracefully(
                                   Session.Connection,
                                   () => {
                                       lock (sync)
                                       {

                                           if (session != Session)
                                               return false;

                                           var now  = Environment.TickCount64;
                                           var next = Next(Session, now);

                                           if (next is not { Action: Due.Close } || next.Value.At > now)
                                               return false;

                                           // Under the stream lock and this one:
                                           // nothing can begin on the session now.
                                           session = null;
                                           return true;

                                       }
                                   },
                                   TimeSpan.Zero
                               ).ConfigureAwait(false);
            }
            catch
            {
                closed = false;
            }

            if (closed)
            {

                lock (sync)
                    if (session == Session)
                        session = null;

                logger.LogDebug("DSO session with {DNSServer} closed after its inactivity timeout", serverLabel());

                Stop(Session);

                return;

            }

            lock (sync)
                if (session == Session)
                    Arm(Session, 100);

        }

        #endregion

        #region (private) RespondAsync(Session, Response)

        private async Task RespondAsync(Session     Session,
                                        DSOMessage  Response)
        {
            try
            {
                await write(connection => {

                                lock (sync)
                                    if (session != Session || connection != Session.Connection)
                                        return null;

                                return Serialized(Response);

                            },
                            false,
                            lifetime.Token).ConfigureAwait(false);
            }
            catch
            { }
        }

        #endregion


        #region (internal static) Next(...)

        /// <summary>
        /// What the timer of an established session does next, and when; null
        /// for nothing at all.
        /// </summary>
        /// <param name="Busy">Whether an operation is active: a query or a DSO request other than a Keepalive waits for its response (§6.3).</param>
        /// <param name="LastActivity">When the last message other than a Keepalive was sent or received.</param>
        /// <param name="LastMessage">When the last message of any kind was sent or received; a Keepalive still waiting for its response is one sent (§6.5.1).</param>
        /// <param name="InactivityTimeout">The inactivity timeout in milliseconds; 0xFFFFFFFF for infinity.</param>
        /// <param name="KeepaliveInterval">The keepalive interval in milliseconds; 0xFFFFFFFF for infinity.</param>
        /// <param name="Now">The time now.</param>
        internal static (Int64 At, Due Action)? Next(Boolean  Busy,
                                                     Int64    LastActivity,
                                                     Int64    LastMessage,
                                                     UInt32   InactivityTimeout,
                                                     UInt32   KeepaliveInterval,
                                                     Int64    Now)
        {

            (Int64 At, Due Action)? next = null;

            if (InactivityTimeout != DSOKeepaliveTLV.Infinity)
                next = Busy
                           // A query that gives up ends without a message, so
                           // nothing would say when the session went idle.
                           ? (Now + Math.Max(InactivityTimeout, 100), Due.Check)
                           : (LastActivity + InactivityTimeout,       Due.Close);

            if (KeepaliveInterval != DSOKeepaliveTLV.Infinity)
            {

                var at = LastMessage + KeepaliveInterval;

                // A close that is due as well wins: keeping a session alive that
                // is about to be closed is no use.
                if (next is null || at < next.Value.At)
                    next = (at, Due.Keepalive);

            }

            return next;

        }

        private (Int64 At, Due Action)? Next(Session  Session,
                                             Int64    Now)

            => Next(Pipeline.Outstanding > 0 || Session.Pending.ContainsValue(false) || Session.LongLived > 0,
                    Session.LastActivity,
                    Session.LastMessage,
                    Session.InactivityTimeout,
                    Session.KeepaliveInterval,
                    Now);

        #endregion

        #region (private) Touch(Session, Activity) / Reschedule(Session) / Arm(Session, Milliseconds)

        /// <summary>
        /// A message was sent or received. Under sync.
        /// </summary>
        private void Touch(Session  Session,
                           Boolean  Activity)
        {

            var now = Environment.TickCount64;

            Session.LastMessage = now;

            if (Activity)
                Session.LastActivity = now;

            if (Session.State == DSOSessionStates.Established)
                Reschedule(Session);

        }

        /// <summary>
        /// Point the timer at what is due next; at once, if it is overdue. Under sync.
        /// </summary>
        private void Reschedule(Session Session)
        {

            if (Session.State != DSOSessionStates.Established)
                return;

            var now   = Environment.TickCount64;
            var next  = Next(Session, now);

            if (next is null)
                Arm(Session, Timeout.Infinite);

            else
                Arm(Session, Math.Max(next.Value.At - now, 0));

        }

        /// <summary>
        /// Under sync.
        /// </summary>
        private static void Arm(Session  Session,
                                Int64    Milliseconds)
        {
            try
            {
                Session.Timer?.Change(
                    Milliseconds < 0
                        ? Timeout.Infinite
                        : Math.Min(Milliseconds, Int32.MaxValue - 1),
                    Timeout.Infinite
                );
            }
            catch (ObjectDisposedException)
            { }
        }

        #endregion

        #region (private) NewMessageId(Session) / Serialized(Message)

        /// <summary>
        /// A MESSAGE ID for a request: not zero, and none of a request still
        /// waiting on this session (§5.5.2). Under sync.
        /// </summary>
        private static UInt16 NewMessageId(Session Session)
        {

            UInt16 id;

            do
                id = (UInt16) Random.Shared.Next(1, 0x10000);
            while (Session.Pending.ContainsKey(id));

            return id;

        }

        /// <summary>
        /// A DSO message on the wire, padded as the client pads its queries
        /// (RFC 8490 §7.3, RFC 8467).
        /// </summary>
        private Byte[] Serialized(DSOMessage Message)
        {

            var blockSize = paddingBlockSize();

            return (blockSize > 0
                        ? Message.WithPadding(blockSize)
                        : Message).ToByteArray();

        }

        #endregion

        #region (private static) ToTimeSpan(Milliseconds) / ToDateTime(TickCount)

        private static TimeSpan ToTimeSpan(UInt32 Milliseconds)

            => Milliseconds == DSOKeepaliveTLV.Infinity
                   ? Timeout.InfiniteTimeSpan
                   : TimeSpan.FromMilliseconds(Milliseconds);

        private static DateTimeOffset? ToDateTime(Int64 TickCount)
        {

            var left = TickCount - Environment.TickCount64;

            return left > 0
                       ? DateTimeOffset.UtcNow.AddMilliseconds(left)
                       : null;

        }

        #endregion


        #region Dispose()

        public void Dispose()
        {

            Session? current;

            lock (sync)
            {

                if (disposed)
                    return;

                disposed  = true;
                current   = session;
                session   = null;

            }

            if (current is not null)
            {
                Stop(current);
                current.Establishment.TrySetResult(new DSOEstablishment(DSOEstablishmentResults.ConnectionDropped));
            }

            try { lifetime.Cancel();  } catch { }
            lifetime.Dispose();

        }

        #endregion

    }

}
