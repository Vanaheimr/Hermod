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

using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Threading.Channels;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// Where a DNS Push subscription stands (RFC 8765).
    /// </summary>
    public enum DNSPushSubscriptionStates
    {

        /// <summary>
        /// A SUBSCRIBE is on its way, or a session is being established for it.
        /// </summary>
        Subscribing,

        /// <summary>
        /// The server answered the SUBSCRIBE with NOERROR: it pushes the changes.
        /// </summary>
        Subscribed,

        /// <summary>
        /// The server turned the SUBSCRIBE down, could not be reached, or the
        /// session ended: the client tries again at <see cref="DNSPushSubscription.RetryAt"/>.
        /// </summary>
        Waiting,

        /// <summary>
        /// The subscription was cancelled, or its client disposed.
        /// </summary>
        Ended

    }


    /// <summary>
    /// What one PUSH message (or the end of a session) changed about the records
    /// of one subscription.
    /// </summary>
    /// <param name="Added">Records that are new, or whose TTL changed.</param>
    /// <param name="Removed">Records that are gone: removed by the server, or expired after the session ended.</param>
    public sealed record DNSPushChanges(IReadOnlyList<IDNSResourceRecord>  Added,
                                        IReadOnlyList<IDNSResourceRecord>  Removed);


    /// <summary>
    /// The records of a subscription changed.
    /// </summary>
    /// <param name="Subscription">The subscription.</param>
    /// <param name="Changes">What changed.</param>
    public delegate Task OnDNSPushChangesDelegate(DNSPushSubscription  Subscription,
                                                  DNSPushChanges       Changes);


    /// <summary>
    /// One DNS Push subscription (RFC 8765 §6.2): a name, a type and a class whose
    /// records the server pushes, for as long as the subscription is not
    /// disposed. Its client re-subscribes on its own after a refusal or a lost
    /// session.
    /// </summary>
    public sealed class DNSPushSubscription : IAsyncDisposable
    {

        #region Data

        private readonly DNSPushClient  client;

        #endregion

        #region Properties

        /// <summary>
        /// The name subscribed to.
        /// </summary>
        public DNSServiceName             Name            { get; }

        /// <summary>
        /// The record type subscribed to; <see cref="DNSResourceRecordTypes.Any"/> for all.
        /// </summary>
        public DNSResourceRecordTypes     Type            { get; }

        /// <summary>
        /// The class subscribed to; <see cref="DNSQueryClasses.ANY"/> for all.
        /// </summary>
        public DNSQueryClasses            Class           { get; }

        /// <summary>
        /// Where the subscription stands.
        /// </summary>
        public DNSPushSubscriptionStates  State
        {
            get
            {
                lock (client.Sync)
                    return state;
            }
        }

        /// <summary>
        /// The RCODE of the last answer to a SUBSCRIBE, or of the Keepalive that
        /// could not establish a session for it; null when there was none.
        /// </summary>
        public DNSResponseCodes?          ResponseCode
        {
            get
            {
                lock (client.Sync)
                    return responseCode;
            }
        }

        /// <summary>
        /// While <see cref="DNSPushSubscriptionStates.Waiting"/>: when the client
        /// tries again.
        /// </summary>
        public DateTimeOffset?            RetryAt
        {
            get
            {
                lock (client.Sync)
                    return state == DNSPushSubscriptionStates.Waiting
                               ? retryAt
                               : null;
            }
        }

        /// <summary>
        /// While <see cref="DNSPushSubscriptionStates.Waiting"/>: whether its session
        /// ended because the server sent a Retry Delay (RFC 8490 §6.6.1), or its last
        /// attempt was kept back by one, which keeps the client away from that server
        /// until <see cref="RetryAt"/>.
        /// </summary>
        internal Boolean                  RetryDelayed
        {
            get
            {
                lock (client.Sync)
                    return state == DNSPushSubscriptionStates.Waiting && retryDelayed;
            }
        }

        /// <summary>
        /// The records the client knows of: those the server pushed, and those
        /// that have not expired yet since the session ended.
        /// </summary>
        public IReadOnlyList<IDNSResourceRecord>  Records
        {
            get
            {
                lock (client.Sync)
                    return [.. records.Values.Select(entry => entry.Record)];
            }
        }

        #endregion

        #region Events

        /// <summary>
        /// The records changed. Handlers are called one after another, in the
        /// order the changes arrived; one that throws is logged.
        /// </summary>
        public event OnDNSPushChangesDelegate?  OnChanges;

        #endregion

        #region State (guarded by the client's lock)

        internal sealed class Entry(IDNSResourceRecord Record)
        {

            public IDNSResourceRecord  Record       { get; set; } = Record;

            /// <summary>
            /// While aging: the tick (Environment.TickCount64) it expires at.
            /// </summary>
            public Int64?              ExpiresAt    { get; set; }

        }

        private  DNSPushSubscriptionStates   currentState   = DNSPushSubscriptionStates.Subscribing;

        internal DNSPushSubscriptionStates   state
        {
            get
            {
                return currentState;
            }
            set
            {
                currentState = value;
                StateChanged?.Invoke();
            }
        }

        /// <summary>
        /// Called under the client's lock whenever <see cref="state"/> is set: it must
        /// not block, nor call back into the client.
        /// </summary>
        internal Action?                     StateChanged;

        internal DNSResponseCodes?           responseCode;
        internal Boolean                     retryDelayed;
        internal DateTimeOffset?             retryAt;
        internal Int64                       retryAtTick;
        internal TimeSpan                    backoff        = TimeSpan.Zero;

        /// <summary>
        /// Counts the attempts to subscribe: an outcome that arrives for one but
        /// the latest is ignored.
        /// </summary>
        internal Int64                       attempt;

        /// <summary>
        /// The connection the subscription is on, or is being made on.
        /// </summary>
        internal Int32?                      connection;

        /// <summary>
        /// The message ID of the SUBSCRIBE the server accepted: what an
        /// UNSUBSCRIBE names (§6.4).
        /// </summary>
        internal UInt16?                     messageId;

        /// <summary>
        /// The SUBSCRIBE that is under way, from right before it goes out until its
        /// answer was taken in.
        /// </summary>
        internal Asking?                     asking;

        /// <summary>
        /// A SUBSCRIBE under way.
        /// </summary>
        /// <param name="GiveUp">Gives up on its answer: it is unsubscribed then.</param>
        /// <param name="Done">Whether it was answered, failed, or its UNSUBSCRIBE went out.</param>
        internal sealed record Asking(CancellationTokenSource  GiveUp,
                                      TaskCompletionSource     Done);

        internal readonly Dictionary<String, Entry>  records = [];

        internal readonly String             normalizedName;

        #endregion

        #region Constructor(s)

        internal DNSPushSubscription(DNSPushClient             Client,
                                     DNSServiceName            Name,
                                     DNSResourceRecordTypes    Type,
                                     DNSQueryClasses           Class,
                                     OnDNSPushChangesDelegate? OnChanges)
        {

            this.client          = Client;
            this.Name            = Name;
            this.Type            = Type;
            this.Class           = Class;
            this.normalizedName  = ZoneDenialOfExistence.Normalize(Name.FullName);

            if (OnChanges is not null)
                this.OnChanges  += OnChanges;

        }

        #endregion


        #region (internal) Matches(Name, Type, Class)

        /// <summary>
        /// Whether a record of the given owner name, type and class is one this
        /// subscription asked for: of its class, of its type, or a CNAME, which
        /// stands in for every type of its name.
        /// </summary>
        internal Boolean Matches(String                  NormalizedName,
                                 DNSResourceRecordTypes  Type,
                                 DNSQueryClasses         Class)

            => NormalizedName == normalizedName &&
               (this.Class == DNSQueryClasses.ANY        || this.Class == Class) &&
               (this.Type  == DNSResourceRecordTypes.Any || this.Type  == Type || Type == DNSResourceRecordTypes.CNAME);

        #endregion

        #region (internal) RaiseAsync(Changes, Logger)

        internal Task RaiseAsync(DNSPushChanges  Changes,
                                 ILogger         Logger)

            => OnChanges.InvokeAllAsync(handler => handler(this, Changes),
                                        Logger);

        #endregion


        #region DisposeAsync()

        /// <summary>
        /// Cancel the subscription: an UNSUBSCRIBE goes to the server if it had
        /// accepted it, or was asked and has not answered yet (§6.4), and no change
        /// is reported any more.
        /// </summary>
        public ValueTask DisposeAsync()
            => new (client.UnsubscribeAsync(this));

        #endregion

        #region (override) ToString()

        /// <inheritdoc/>
        public override String ToString()
            => $"{Name} {Type} {Class}: {State}";

        #endregion

    }


    /// <summary>
    /// A DNS Push Notifications client (RFC 8765) on the DSO session of a DNS
    /// client's connection: DNS over TLS, the DNS channel of an SSH connection,
    /// or - only to a server that allows it - plain TCP.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The push client does not own the DNS client: disposing it ends its
    /// subscriptions, not the connection, and the DNS client goes on answering
    /// queries on that very connection. A DNS client has one push client at a
    /// time.
    /// </para>
    /// <para>
    /// A subscription is an intent the client keeps: when the server turns it
    /// down, or the session ends, the client subscribes again - after the Retry
    /// Delay the server asked for, the delay RFC 8765 §6.2.2 suggests for the
    /// RCODE, and an exponential backoff, whichever is latest. Meanwhile the
    /// records it knew of age by their TTLs (§6.3.1); records the server
    /// confirms again after the new SUBSCRIBE stop aging.
    /// </para>
    /// </remarks>
    public sealed class DNSPushClient : IAsyncDisposable
    {

        #region Data

        /// <summary>
        /// The TTL that marks a collective removal (RFC 8765 §6.3.1).
        /// </summary>
        public const UInt32 CollectiveRemoval   = 0xFFFFFFFE;

        /// <summary>
        /// The TTL that marks the removal of one record (RFC 8765 §6.3.1).
        /// </summary>
        public const UInt32 IndividualRemoval   = 0xFFFFFFFF;

        /// <summary>
        /// The longest PUSH message a server may send, counted from the start of
        /// the DSO header: 16,384 octets with the two of the length prefix (RFC
        /// 8765 §6.3.1). A longer one is a fatal error.
        /// </summary>
        public const Int32  MaximumPushMessageLength = 16_382;

        /// <summary>
        /// Where the Primary TLV's data of a DSO message begins.
        /// </summary>
        private const Int32 PushDataOffset      = DSOMessage.HeaderLength + DSOTLV.HeaderLength;

        private readonly IDNSDSOChannel                                                             dso;
        private readonly Func<TimeSpan?, TimeSpan?, CancellationToken, Task<DSOEstablishment>>      establish;
        private readonly ILogger                                                                    logger;
        private readonly String                                                                     serverLabel;

        private readonly List<DNSPushSubscription>                                                  subscriptions  = [];
        private readonly HashSet<Task>                                                              attempts       = [];
        private readonly Channel<(DNSPushSubscription Subscription, DNSPushChanges Changes)>        changes;
        private readonly CancellationTokenSource                                                    lifetime       = new();
        private readonly Task                                                                       dispatcher;
        private readonly Task                                                                       maintainer;
        private readonly Func<Int32, DSOMessage, Byte[], String?>                                   onUnidirectional;

        private          TaskCompletionSource                                                       wakeup         = new (TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly DNSDelegatedDSO?                                                           delegated;
        private          Boolean                                                                    disposed;

        #endregion

        #region Properties

        /// <summary>
        /// Guards the state of the client and its subscriptions.
        /// </summary>
        internal Object      Sync                   { get; } = new();

        /// <summary>
        /// The inactivity timeout to ask for when the client establishes a
        /// session; null for the DNS client's default.
        /// </summary>
        public TimeSpan?     InactivityTimeout      { get; set; }

        /// <summary>
        /// The keepalive interval to ask for when the client establishes a
        /// session; null for the DNS client's default.
        /// </summary>
        public TimeSpan?     KeepaliveInterval      { get; set; }

        /// <summary>
        /// The first delay before a failed subscription is tried again; it
        /// doubles with every failure that follows, up to <see cref="MaximumBackoff"/>.
        /// </summary>
        public TimeSpan      InitialBackoff         { get; set; } = TimeSpan.FromSeconds(1);

        /// <summary>
        /// The longest the backoff grows to.
        /// </summary>
        public TimeSpan      MaximumBackoff         { get; set; } = TimeSpan.FromMinutes(5);

        /// <summary>
        /// How long to wait before a SUBSCRIBE refused with DSOTYPENI or NOTIMP
        /// is tried again: the server does not do DNS Push.
        /// </summary>
        public TimeSpan      NotSupportedDelay      { get; set; } = TimeSpan.FromHours(1);

        /// <summary>
        /// How long <see cref="DisposeAsync"/> tries to get its UNSUBSCRIBEs out.
        /// </summary>
        public TimeSpan      UnsubscribeTimeout     { get; set; } = TimeSpan.FromSeconds(5);

        /// <summary>
        /// The subscriptions that have not ended.
        /// </summary>
        public IReadOnlyList<DNSPushSubscription> Subscriptions
        {
            get
            {
                lock (Sync)
                    return [.. subscriptions];
            }
        }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// A DNS Push client on the connection of a DNS-over-TLS client.
        /// </summary>
        /// <param name="DNSClient">The DNS client whose connection the session is on.</param>
        /// <param name="Logger">Where to say what happened to a subscription.</param>
        /// <param name="LoggerFactory">Makes the logger, when none is given.</param>
        public DNSPushClient(DNSTLSClient             DNSClient,
                             ILogger<DNSPushClient>?  Logger          = null,
                             ILoggerFactory?          LoggerFactory   = null)

            : this(DNSClient.DSO,
                   (inactivity, keepalive, cancellationToken) => DNSClient.EstablishDSOAsync(inactivity, keepalive, cancellationToken),
                   DNSClient.ToString() ?? "DNS-over-TLS server",
                   Logger,
                   LoggerFactory)

        { }

        /// <summary>
        /// A DNS Push client on the DNS channel of a DNS-over-SSH client.
        /// </summary>
        /// <param name="DNSClient">The DNS client whose channel the session is on.</param>
        /// <param name="Logger">Where to say what happened to a subscription.</param>
        /// <param name="LoggerFactory">Makes the logger, when none is given.</param>
        public DNSPushClient(DNSSSHClient             DNSClient,
                             ILogger<DNSPushClient>?  Logger          = null,
                             ILoggerFactory?          LoggerFactory   = null)

            : this(DNSClient.DSO,
                   (inactivity, keepalive, cancellationToken) => DNSClient.EstablishDSOAsync(inactivity, keepalive, cancellationToken),
                   DNSClient.ToString() ?? "DNS-over-SSH server",
                   Logger,
                   LoggerFactory)

        { }

        /// <summary>
        /// A DNS Push client on the connection of a DNS-over-TCP client. RFC 8765
        /// §6.1 asks for TLS; a server only answers SUBSCRIBE on plain TCP when
        /// it is told to - for an internal network, or a test.
        /// </summary>
        /// <param name="DNSClient">The DNS client whose connection the session is on.</param>
        /// <param name="Logger">Where to say what happened to a subscription.</param>
        /// <param name="LoggerFactory">Makes the logger, when none is given.</param>
        public DNSPushClient(DNSTCPClient             DNSClient,
                             ILogger<DNSPushClient>?  Logger          = null,
                             ILoggerFactory?          LoggerFactory   = null)

            : this(DNSClient.DSO,
                   (inactivity, keepalive, cancellationToken) => DNSClient.EstablishDSOAsync(inactivity, keepalive, cancellationToken),
                   DNSClient.ToString() ?? "DNS-over-TCP server",
                   Logger,
                   LoggerFactory)

        { }

        /// <summary>
        /// A DNS Push client in a DSO session that a protocol of its own carries: OCPP's
        /// SubscribeDNS and PushDNS (white paper "DNS Push for OCPP", section 4.3).
        /// </summary>
        /// <param name="DSO">The session, carried through a delegate.</param>
        /// <param name="Logger">Where to say what happened to a subscription.</param>
        /// <param name="LoggerFactory">Makes the logger, when none is given.</param>
        public DNSPushClient(DNSDelegatedDSO          DSO,
                             ILogger<DNSPushClient>?  Logger          = null,
                             ILoggerFactory?          LoggerFactory   = null)

            : this(DSO,
                   (inactivity, keepalive, cancellationToken) => DSO.EstablishAsync(),
                   DSO.Name,
                   Logger,
                   LoggerFactory)

        {
            this.delegated          = DSO;
            DSO.Reconnected        += TryNow;
        }

        private DNSPushClient(IDNSDSOChannel                                                         DSO,
                              Func<TimeSpan?, TimeSpan?, CancellationToken, Task<DSOEstablishment>>  Establish,
                              String                                                                 ServerLabel,
                              ILogger<DNSPushClient>?                                                Logger,
                              ILoggerFactory?                                                        LoggerFactory)
        {

            this.dso               = DSO;
            this.establish         = Establish;
            this.serverLabel       = ServerLabel;
            this.logger            = Logger ?? (LoggerFactory ?? NullLoggerFactory.Instance).CreateLogger<DNSPushClient>();
            this.onUnidirectional  = OnUnidirectional;

            lock (dso)
            {

                if (dso.OnUnidirectional is not null)
                    throw new InvalidOperationException("This DNS client already has a DNS Push client!");

                dso.OnUnidirectional  = onUnidirectional;

            }

            dso.SessionEnded      += OnSessionEnded;

            this.changes           = Channel.CreateUnbounded<(DNSPushSubscription, DNSPushChanges)>(
                                         new UnboundedChannelOptions {
                                             SingleReader                   = true,
                                             AllowSynchronousContinuations  = false
                                         }
                                     );

            this.dispatcher        = Task.Run(DispatchAsync);
            this.maintainer        = Task.Run(MaintainAsync);

        }

        #endregion


        #region SubscribeAsync(Name, Type, Class = IN, OnChanges = null, CancellationToken = default)

        /// <summary>
        /// Subscribe to the records of the given name, type and class (RFC 8765
        /// §6.2), and return the subscription once the first attempt has an
        /// outcome. A refusal or an unreachable server is no exception: the
        /// subscription is then <see cref="DNSPushSubscriptionStates.Waiting"/>
        /// and is tried again on its own.
        /// </summary>
        /// <param name="Name">The name.</param>
        /// <param name="Type">The record type; <see cref="DNSResourceRecordTypes.Any"/> for all.</param>
        /// <param name="Class">The class; <see cref="DNSQueryClasses.ANY"/> for all.</param>
        /// <param name="OnChanges">Told of every change, from the first PUSH on.</param>
        /// <param name="CancellationToken">Stops the wait for the first outcome, and cancels the subscription.</param>
        /// <exception cref="InvalidOperationException">There already is a subscription for this name, type and class (§6.2: the server would refuse it).</exception>
        public async Task<DNSPushSubscription> SubscribeAsync(DNSServiceName             Name,
                                                              DNSResourceRecordTypes     Type,
                                                              DNSQueryClasses            Class               = DNSQueryClasses.IN,
                                                              OnDNSPushChangesDelegate?  OnChanges           = null,
                                                              CancellationToken          CancellationToken   = default)
        {

            ArgumentNullException.ThrowIfNull(Name);

            DNSPushSubscription subscription;

            lock (Sync)
            {

                ObjectDisposedException.ThrowIf(disposed, this);

                subscription = new DNSPushSubscription(this, Name, Type, Class, OnChanges);

                if (subscriptions.Any(existing => existing.normalizedName == subscription.normalizedName &&
                                                  existing.Type           == Type &&
                                                  existing.Class          == Class))
                {
                    throw new InvalidOperationException($"There already is a DNS Push subscription for {Name} {Type} {Class}!");
                }

                subscriptions.Add(subscription);

            }

            var first = Track(AttemptAsync(subscription));

            try
            {
                await first.WaitAsync(CancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
            {
                await UnsubscribeAsync(subscription).ConfigureAwait(false);
                throw;
            }

            return subscription;

        }

        #endregion

        #region ReconfirmAsync(ResourceRecord, CancellationToken = default)

        /// <summary>
        /// Tell the server that a record it pushed does not seem to work (RFC 8765
        /// §6.5): it may check, and remove it if it is stale.
        /// </summary>
        /// <param name="ResourceRecord">The record; neither its type nor its class may be ANY.</param>
        /// <param name="CancellationToken">Stops the write.</param>
        /// <returns>Whether the RECONFIRM went out on an established session.</returns>
        public Task<Boolean> ReconfirmAsync(IDNSResourceRecord  ResourceRecord,
                                            CancellationToken   CancellationToken   = default)
        {

            ArgumentNullException.ThrowIfNull(ResourceRecord);

            if (ResourceRecord.Type  == DNSResourceRecordTypes.Any)
                throw new ArgumentException("A RECONFIRM names one record: its type cannot be ANY (RFC 8765 §6.5)!",  nameof(ResourceRecord));

            if (ResourceRecord.Class == DNSQueryClasses.ANY)
                throw new ArgumentException("A RECONFIRM names one record: its class cannot be ANY (RFC 8765 §6.5)!", nameof(ResourceRecord));

            ObjectDisposedException.ThrowIf(disposed, this);

            return dso.SendUnidirectionalAsync(new DSOReconfirmTLV(ResourceRecord), null, CancellationToken);

        }

        #endregion


        #region (private) AttemptAsync(Subscription)

        /// <summary>
        /// One attempt to subscribe: establish the session if there is none, send
        /// the SUBSCRIBE, and take in its answer.
        /// </summary>
        private async Task AttemptAsync(DNSPushSubscription Subscription)
        {

            Int64 attempt;

            lock (Sync)
            {

                if (disposed || Subscription.state == DNSPushSubscriptionStates.Ended)
                    return;

                attempt                   = ++Subscription.attempt;
                Subscription.state        = DNSPushSubscriptionStates.Subscribing;
                Subscription.connection   = null;
                Subscription.messageId    = null;

            }

            // §6.2.2: a SUBSCRIBE the server turned down holds back every further one to
            // it, for another name too, until its retry delay is over.
            if (dso.SubscribeHold.Current is var (heldUntil, heldFor))
            {
                Failed(Subscription, attempt, heldFor, heldUntil, null);
                return;
            }

            var token = lifetime.Token;

            DSOEstablishment establishment;

            try
            {
                establishment = await establish(InactivityTimeout, KeepaliveInterval, token).ConfigureAwait(false);
            }
            catch (Exception e)
            {

                if (e is not OperationCanceledException)
                    logger.LogInformation(e, "No DSO session with {DNSServer} for the DNS Push subscription {Subscription}", serverLabel, Subscription.Name);

                Failed(Subscription, attempt, null, null, null);
                return;

            }

            if (!establishment.IsEstablished)
            {

                var notSupported = establishment.Result is DSOEstablishmentResults.NotSupported
                                                        or DSOEstablishmentResults.KnownNotToSupport;

                // Still inside a Retry Delay (RFC 8490 §6.6.1): the attempt never got to
                // the server, and whoever uses the subscription knows it as RetryDelayed -
                // as after the session the Retry Delay ended.
                Failed(Subscription,
                       attempt,
                       establishment.ResponseCode,
                       establishment.Until,
                       notSupported ? NotSupportedDelay : null,
                       RetryDelayed: establishment.Result == DSOEstablishmentResults.RetryDelay);

                return;

            }

            if (dso.EstablishedConnection is not Int32 connection)
            {
                Failed(Subscription, attempt, null, null, null);
                return;
            }

            using var giveUp  = CancellationTokenSource.CreateLinkedTokenSource(token);
            var       asking  = new DNSPushSubscription.Asking(giveUp, new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously));

            // Before the SUBSCRIBE goes out: the server sends the records there
            // are right behind its NOERROR (§6.2.2), and the reader hands that
            // PUSH over before the answer has made it back here.
            lock (Sync)
            {

                if (Subscription.attempt != attempt)
                    return;

                Subscription.connection  = connection;
                Subscription.asking      = asking;

            }

            try
            {
                await AskAsync(Subscription, attempt, connection, giveUp.Token).ConfigureAwait(false);
            }
            finally
            {

                lock (Sync)
                    if (ReferenceEquals(Subscription.asking, asking))
                        Subscription.asking = null;

                asking.Done.TrySetResult();

            }

        }

        #endregion

        #region (private) AskAsync(Subscription, Attempt, Connection, CancellationToken)

        /// <summary>
        /// Send the SUBSCRIBE of an attempt on the session of the given connection,
        /// and take in its answer.
        /// </summary>
        private async Task AskAsync(DNSPushSubscription  Subscription,
                                    Int64                Attempt,
                                    Int32                Connection,
                                    CancellationToken    CancellationToken)
        {

            (Int32 Connection, DSOMessage Response)? answer;

            try
            {
                answer = await dso.RequestAsync(new DSOSubscribeTLV(Subscription.Name, Subscription.Type, Subscription.Class),
                                                StartsLongLived: true,
                                                CancellationToken).ConfigureAwait(false);
            }
            catch (Exception e)
            {

                if (e is not OperationCanceledException)
                    logger.LogInformation(e, "The DNS Push subscription {Subscription} could not be sent to {DNSServer}", Subscription.Name, serverLabel);

                Failed(Subscription, Attempt, null, null, null);
                return;

            }

            if (answer is not (Int32 answeredOn, DSOMessage response))
            {
                Failed(Subscription, Attempt, null, null, null);
                return;
            }

            var accepted = response.ResponseCode == DNSResponseCodes.NoError;

            if (accepted)
            {

                var unwanted = false;

                lock (Sync)
                {

                    if (Subscription.attempt != Attempt || answeredOn != Connection)
                        unwanted = true;

                    else
                    {
                        Subscription.state         = DNSPushSubscriptionStates.Subscribed;
                        Subscription.responseCode  = DNSResponseCodes.NoError;
                        Subscription.messageId     = response.MessageId;
                        Subscription.backoff       = TimeSpan.Zero;
                        Subscription.retryAt       = null;
                    }

                }

                // Cancelled, or lost and tried again, while the server was
                // answering: what the server now holds nobody wants.
                if (unwanted)
                {

                    await Unsubscribe(answeredOn, response.MessageId).ConfigureAwait(false);

                    if (answeredOn != Connection)
                        Failed(Subscription, Attempt, null, null, null);

                }

                return;

            }

            var delay = response.AdditionalTLVs.OfType<DSORetryDelayTLV>().FirstOrDefault()?.Delay
                            ?? DefaultRetryDelay(response.ResponseCode);

            // §6.2.2: "For RCODE = 9 (NOTAUTH), the time delay applies to requests for other
            // names falling within the same zone. [...] For all other RCODEs, the time delay
            // applies to all subsequent requests to this server." The zone of a NOTAUTH is
            // not known here, and a REFUSED is one name's (DNS Push for OCPP, section 5.2):
            // their delay stays the subscription's own.
            dso.SubscribeHold.Hold(delay, response.ResponseCode);

            Failed(Subscription,
                   Attempt,
                   response.ResponseCode,
                   null,
                   delay);

        }

        #endregion

        #region (private) DefaultRetryDelay(ResponseCode)

        /// <summary>
        /// How long to wait before a SUBSCRIBE refused with the given RCODE and
        /// no Retry Delay is tried again - the delays the server side suggests
        /// in its Retry Delay TLVs (RFC 8765 §6.2.2).
        /// </summary>
        private TimeSpan DefaultRetryDelay(DNSResponseCodes ResponseCode)

            => ResponseCode switch {
                   DNSResponseCodes.FormatError            => DNSPushSession.FormatErrorRetryDelay,
                   DNSResponseCodes.ServerFailure          => DNSPushSession.ServerFailureRetryDelay,
                   DNSResponseCodes.Refused                => DNSPushSession.RefusedRetryDelay,
                   DNSResponseCodes.NotAuthorized          => DNSPushSession.NotAuthoritativeRetryDelay,
                   DNSResponseCodes.NotImplemented         => NotSupportedDelay,
                   DNSResponseCodes.DSOTypeNotImplemented  => NotSupportedDelay,
                   _                                       => TimeSpan.FromMinutes(5)
               };

        #endregion

        #region (private) Failed(Subscription, Attempt, ResponseCode, Until, Delay, RetryDelayed = false)

        /// <summary>
        /// An attempt did not lead to a subscription: wait, then try again.
        /// </summary>
        /// <param name="RetryDelayed">Whether a Retry Delay of the server's kept the attempt from it.</param>
        private void Failed(DNSPushSubscription  Subscription,
                            Int64                Attempt,
                            DNSResponseCodes?    ResponseCode,
                            DateTimeOffset?      Until,
                            TimeSpan?            Delay,
                            Boolean              RetryDelayed   = false)
        {

            var notBefore = Later(dso.RetryNotBefore, dso.NotSupportedUntil);

            lock (Sync)
            {

                if (Subscription.attempt != Attempt || Subscription.state == DNSPushSubscriptionStates.Ended)
                    return;

                Subscription.responseCode = ResponseCode;
                Subscription.retryDelayed = RetryDelayed;

                Wait(Subscription, Later(notBefore, Until), Delay);

            }

            if (ResponseCode is DNSResponseCodes code)
                logger.LogInformation("{DNSServer} refused the DNS Push subscription {Subscription} with {ResponseCode}; next attempt at {RetryAt}",
                                      serverLabel, Subscription.Name, code, Subscription.RetryAt);

        }

        #endregion

        #region (private) Wait(Subscription, NotBefore, Delay)

        /// <summary>
        /// Set the subscription waiting, until the latest of: the backoff, the
        /// given point in time and the given delay. Under the lock.
        /// </summary>
        private void Wait(DNSPushSubscription  Subscription,
                          DateTimeOffset?      NotBefore,
                          TimeSpan?            Delay)
        {

            Subscription.backoff      = Subscription.backoff == TimeSpan.Zero
                                            ? InitialBackoff
                                            : TimeSpan.FromTicks(Math.Min(Subscription.backoff.Ticks * 2, MaximumBackoff.Ticks));

            var wait                  = Subscription.backoff;

            if (Delay is TimeSpan delay && delay > wait)
                wait = delay;

            var now                   = DateTimeOffset.UtcNow;

            if (NotBefore is DateTimeOffset notBefore && notBefore - now > wait)
                wait = notBefore - now;

            Subscription.state        = DNSPushSubscriptionStates.Waiting;
            Subscription.connection   = null;
            Subscription.messageId    = null;
            Subscription.retryAt      = now + wait;
            Subscription.retryAtTick  = Environment.TickCount64 + (Int64) Math.Ceiling(wait.TotalMilliseconds);

            Wake();

        }

        private static DateTimeOffset? Later(DateTimeOffset? A, DateTimeOffset? B)

            => A is null ? B
             : B is null ? A
             : A > B     ? A
                         : B;

        #endregion

        #region (internal) UnsubscribeAsync(Subscription)

        /// <summary>
        /// End a subscription: tell the server, if it had accepted it, or was asked
        /// and has not answered yet (§6.4, §6.4.1). The UNSUBSCRIBE went out once this
        /// is done: whoever subscribes to the name next, on the same session, comes
        /// after it.
        /// </summary>
        internal async Task UnsubscribeAsync(DNSPushSubscription Subscription)
        {

            Int32?                       connection;
            UInt16?                      messageId;
            DNSPushSubscription.Asking?  asking;

            lock (Sync)
            {

                if (Subscription.state == DNSPushSubscriptionStates.Ended)
                    return;

                asking       = Subscription.asking;

                connection   = Subscription.state == DNSPushSubscriptionStates.Subscribed
                                   ? Subscription.connection
                                   : null;

                messageId    = Subscription.messageId;

                Subscription.state       = DNSPushSubscriptionStates.Ended;
                Subscription.attempt++;
                Subscription.connection  = null;
                Subscription.messageId   = null;

                subscriptions.Remove(Subscription);

            }

            if (connection is Int32 on && messageId is UInt16 id)
                await Unsubscribe(on, id).ConfigureAwait(false);

            // Its SUBSCRIBE is still to be answered: nobody waits for that.
            else if (asking is not null)
            {

                try
                {
                    await asking.GiveUp.CancelAsync().ConfigureAwait(false);
                }
                catch (ObjectDisposedException)
                { }

                try
                {
                    await asking.Done.Task.WaitAsync(UnsubscribeTimeout).ConfigureAwait(false);
                }
                catch (TimeoutException)
                { }

            }

        }

        /// <summary>
        /// Send an UNSUBSCRIBE for the SUBSCRIBE with the given message ID, and
        /// let its long-lived operation end (RFC 8490 §6.3). Best effort: a
        /// session that is gone has nothing to unsubscribe from.
        /// </summary>
        private async Task Unsubscribe(Int32   Connection,
                                       UInt16  MessageId)
        {

            using var timeout = new CancellationTokenSource(UnsubscribeTimeout);

            try
            {
                await dso.SendUnidirectionalAsync(new DSOUnsubscribeTLV(MessageId), Connection, timeout.Token).ConfigureAwait(false);
            }
            catch (ObjectDisposedException)
            { }
            catch (OperationCanceledException)
            { }

            try
            {
                dso.EndLongLived(Connection);
            }
            catch (ObjectDisposedException)
            { }

        }

        #endregion


        #region (private) OnSessionEnded(Connection)

        /// <summary>
        /// The session of the given connection is over: its subscriptions wait
        /// for the next attempt, and their records age (RFC 8765 §6.3.1) - those
        /// with a TTL of 0 are gone at once.
        /// </summary>
        private void OnSessionEnded(Int32 Connection)
        {

            var retryNotBefore  = dso.RetryNotBefore;
            var retryDelayed    = retryNotBefore > DateTimeOffset.UtcNow;
            var notBefore       = Later(retryNotBefore, dso.NotSupportedUntil);
            var now             = Environment.TickCount64;

            lock (Sync)
            {

                foreach (var subscription in subscriptions)
                {

                    if (subscription.connection != Connection ||
                        subscription.state is not (DNSPushSubscriptionStates.Subscribed or DNSPushSubscriptionStates.Subscribing))
                    {
                        continue;
                    }

                    // An attempt still under way has lost its session.
                    subscription.attempt++;

                    if (subscription.state == DNSPushSubscriptionStates.Subscribed)
                        subscription.backoff = TimeSpan.Zero;

                    subscription.responseCode = null;

                    // The server sent a Retry Delay (RFC 8490 §6.6.1), and that ended
                    // the session: whoever uses the subscription may want another
                    // server meanwhile.
                    subscription.retryDelayed = retryDelayed;

                    Wait(subscription, notBefore, null);

                    foreach (var entry in subscription.records.Values)
                        entry.ExpiresAt ??= now + (Int64) entry.Record.TimeToLive.TotalMilliseconds;

                    Expire(subscription, now);

                }

            }

        }

        #endregion

        #region (private) OnUnidirectional(Connection, Message, Wire)

        /// <summary>
        /// A unidirectional message from the server that the DSO session did not
        /// take itself: a PUSH, or a fatal error (RFC 8490 §5.4.5). Runs on the
        /// reader of the connection.
        /// </summary>
        private String? OnUnidirectional(Int32       Connection,
                                         DSOMessage  Message,
                                         Byte[]      Wire)
        {

            if (Message.PrimaryTLV?.Type != DSOType.Push)
                return $"the server sent a unidirectional message with the unknown Primary TLV {Message.PrimaryTLV?.Type} (RFC 8490 §5.4.5)";

            if (!TryParsePush(Wire, out var parsed, out var error))
                return error;

            lock (Sync)
            {

                var changed = new Dictionary<DNSPushSubscription, (List<IDNSResourceRecord> Added, List<IDNSResourceRecord> Removed)>();

                (List<IDNSResourceRecord> Added, List<IDNSResourceRecord> Removed) Of(DNSPushSubscription Subscription)
                {

                    if (!changed.TryGetValue(Subscription, out var lists))
                    {
                        lists = ([], []);
                        changed[Subscription] = lists;
                    }

                    return lists;

                }

                var live = subscriptions.Where(subscription => subscription.connection == Connection &&
                                                               subscription.state is DNSPushSubscriptionStates.Subscribed
                                                                                  or DNSPushSubscriptionStates.Subscribing).
                                         ToArray();

                foreach (var change in parsed)
                {
                    foreach (var subscription in live)
                    {

                        if (subscription.normalizedName != change.NormalizedName)
                            continue;

                        switch (change.Kind)
                        {

                            case ChangeKinds.Add:
                                {

                                    if (!subscription.Matches(change.NormalizedName, change.Type, change.Class))
                                        break;

                                    var identity = DNSZoneRecordIdentity.Of(change.Record!);

                                    if (subscription.records.TryGetValue(identity, out var known))
                                    {

                                        known.ExpiresAt = null;

                                        if (known.Record.TimeToLive == change.Record!.TimeToLive)
                                            break;

                                        known.Record = change.Record!;

                                    }
                                    else
                                        subscription.records[identity] = new DNSPushSubscription.Entry(change.Record!);

                                    Of(subscription).Added.Add(change.Record!);

                                }
                                break;

                            case ChangeKinds.Remove:
                                {

                                    if (!subscription.Matches(change.NormalizedName, change.Type, change.Class))
                                        break;

                                    if (subscription.records.Remove(DNSZoneRecordIdentity.Of(change.Record!), out var removed))
                                        Of(subscription).Removed.Add(removed.Record);

                                }
                                break;

                            case ChangeKinds.RemoveAll:
                                {

                                    foreach (var (identity, entry) in subscription.records.ToArray())
                                    {

                                        if ((change.Class == DNSQueryClasses.ANY        || entry.Record.Class == change.Class) &&
                                            (change.Type  == DNSResourceRecordTypes.Any || entry.Record.Type  == change.Type  || change.Class == DNSQueryClasses.ANY))
                                        {
                                            subscription.records.Remove(identity);
                                            Of(subscription).Removed.Add(entry.Record);
                                        }

                                    }

                                }
                                break;

                        }

                    }
                }

                foreach (var (subscription, (added, removed)) in changed)
                    if (added.Count > 0 || removed.Count > 0)
                        changes.Writer.TryWrite((subscription, new DNSPushChanges(added, removed)));

            }

            return null;

        }

        #endregion

        #region (internal static) TryParsePush(Wire, out Changes, out Error)

        internal enum ChangeKinds
        {
            Add,
            Remove,
            RemoveAll
        }

        /// <summary>
        /// One change of a PUSH. For a collective removal, Type and Class are the
        /// pattern - ANY for all - and there is no record.
        /// </summary>
        internal sealed record Change(ChangeKinds             Kind,
                                      String                  NormalizedName,
                                      DNSResourceRecordTypes  Type,
                                      DNSQueryClasses         Class,
                                      IDNSResourceRecord?     Record);

        /// <summary>
        /// Read the changes of a PUSH message (RFC 8765 §6.3.1) from its wire
        /// form: the owner names are compressed against the whole message.
        /// </summary>
        /// <param name="Wire">The whole DSO message, its PUSH TLV first.</param>
        /// <param name="Changes">The changes, in their order; changes with a TTL the RFC gives no meaning are left out.</param>
        /// <param name="Error">Why the PUSH is a fatal error.</param>
        internal static Boolean TryParsePush(Byte[]                                     Wire,
                                             out List<Change>                           Changes,
                                             [NotNullWhen(false)] out String?           Error)
        {

            Changes  = [];
            Error    = null;

            if (Wire.Length < PushDataOffset)
            {
                Error = "the PUSH message is too short";
                return false;
            }

            // §6.3.1: "If a client receives a PUSH message with a DNS message
            // length larger than 16,382 bytes, this is a fatal error".
            if (Wire.Length > MaximumPushMessageLength)
            {
                Error = $"the server sent a PUSH message of {Wire.Length} octets, longer than {MaximumPushMessageLength} (RFC 8765 §6.3.1)";
                return false;
            }

            var end  = PushDataOffset + BinaryPrimitives.ReadUInt16BigEndian(Wire.AsSpan(DSOMessage.HeaderLength + 2));

            if (end > Wire.Length)
            {
                Error = "the PUSH TLV runs past the end of its message";
                return false;
            }

            if (end == PushDataOffset)
            {
                Error = "the server sent a PUSH without any change (RFC 8765 §6.3.1)";
                return false;
            }

            using var stream  = new MemoryStream(Wire, 0, end, writable: false, publiclyVisible: true);
            var position      = PushDataOffset;

            while (position < end)
            {

                stream.Position = position;

                String name;

                try
                {
                    name = DNSTools.ExtractName(stream);
                }
                catch (Exception e)
                {
                    Error = $"a change of a PUSH has an unreadable owner name: {e.Message}";
                    return false;
                }

                var fields = (Int32) stream.Position;

                if (end - fields < 10)
                {
                    Error = "a change of a PUSH runs past the end of its TLV (RFC 8765 §6.3.1)";
                    return false;
                }

                var type        = (DNSResourceRecordTypes) BinaryPrimitives.ReadUInt16BigEndian(Wire.AsSpan(fields));
                var @class      = (DNSQueryClasses)        BinaryPrimitives.ReadUInt16BigEndian(Wire.AsSpan(fields + 2));
                var ttl         =                          BinaryPrimitives.ReadUInt32BigEndian(Wire.AsSpan(fields + 4));
                var rdLength    =                          BinaryPrimitives.ReadUInt16BigEndian(Wire.AsSpan(fields + 8));
                var changeEnd   = fields + 10 + rdLength;

                if (changeEnd > end)
                {
                    Error = "a change of a PUSH runs past the end of its TLV (RFC 8765 §6.3.1)";
                    return false;
                }

                var normalized  = ZoneDenialOfExistence.Normalize(name == "" ? "." : name);

                if (ttl == CollectiveRemoval)
                {

                    if (rdLength != 0)
                    {
                        Error = "a collective removal in a PUSH has RDATA (RFC 8765 §6.3.1)";
                        return false;
                    }

                    Changes.Add(new Change(ChangeKinds.RemoveAll, normalized, type, @class, null));

                }

                else if (ttl != IndividualRemoval && ttl >= 0x80000000)
                {
                    // §6.3.1 gives a TTL from 0x80000000 on a meaning only for the
                    // two values above, and names no error for the others: such a
                    // change is ignored.
                }

                else
                {

                    if (type == DNSResourceRecordTypes.Any || @class == DNSQueryClasses.ANY)
                    {
                        Error = $"a PUSH {(ttl == IndividualRemoval ? "removes" : "adds")} a record of type or class ANY (RFC 8765 §6.3.1)";
                        return false;
                    }

                    // Read from a stream that ends with the change: a record
                    // type reads its RDATA by its own idea of its length, and
                    // must not take octets of the next change for it.
                    IDNSResourceRecord? record;
                    Int64               read;

                    try
                    {

                        using var change  = new MemoryStream(Wire, 0, changeEnd, writable: false, publiclyVisible: true) {
                                                Position = position
                                            };

                        record            = DNSInfo.ReadResourceRecord(change);
                        read              = change.Position;

                    }
                    catch (Exception e)
                    {
                        Error = $"a record in a PUSH is unreadable: {e.Message}";
                        return false;
                    }

                    if (record is null || read != changeEnd)
                    {
                        Error = "a record in a PUSH does not fill its RDLENGTH";
                        return false;
                    }

                    Changes.Add(new Change(ttl == IndividualRemoval ? ChangeKinds.Remove : ChangeKinds.Add,
                                           normalized,
                                           type,
                                           @class,
                                           record));

                }

                position = changeEnd;

            }

            return true;

        }

        #endregion


        #region (private) Expire(Subscription, Now)

        /// <summary>
        /// Drop the records that have aged out, and report them. Under the lock.
        /// </summary>
        /// <returns>The tick the next record expires at, if any is aging.</returns>
        private Int64? Expire(DNSPushSubscription  Subscription,
                              Int64                Now)
        {

            List<IDNSResourceRecord>? removed = null;
            Int64?                    next    = null;

            foreach (var (identity, entry) in Subscription.records.ToArray())
            {

                if (entry.ExpiresAt is not Int64 expiresAt)
                    continue;

                if (expiresAt <= Now)
                {
                    Subscription.records.Remove(identity);
                    (removed ??= []).Add(entry.Record);
                }

                else if (next is null || expiresAt < next)
                    next = expiresAt;

            }

            if (removed is not null)
                changes.Writer.TryWrite((Subscription, new DNSPushChanges([], removed)));

            return next;

        }

        #endregion

        #region (private) MaintainAsync()

        /// <summary>
        /// Try the waiting subscriptions again when they are due, and let aging
        /// records expire.
        /// </summary>
        private async Task MaintainAsync()
        {

            var token = lifetime.Token;

            while (!token.IsCancellationRequested)
            {

                Task                       wait;
                List<DNSPushSubscription>  due   = [];
                Int64?                     next  = null;
                var                        now   = Environment.TickCount64;

                lock (Sync)
                {

                    if (wakeup.Task.IsCompleted)
                        wakeup = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

                    wait = wakeup.Task;

                    foreach (var subscription in subscriptions)
                    {

                        if (Expire(subscription, now) is Int64 expiresAt && (next is null || expiresAt < next))
                            next = expiresAt;

                        if (subscription.state != DNSPushSubscriptionStates.Waiting)
                            continue;

                        if (subscription.retryAtTick <= now)
                        {
                            // Not due twice: the attempt sets it again under the lock.
                            subscription.state = DNSPushSubscriptionStates.Subscribing;
                            due.Add(subscription);
                        }

                        else if (next is null || subscription.retryAtTick < next)
                            next = subscription.retryAtTick;

                    }

                }

                foreach (var subscription in due)
                    _ = Track(AttemptAsync(subscription));

                var delay = next is Int64 at
                                ? TimeSpan.FromMilliseconds(Math.Clamp(at - now, 0, Int32.MaxValue - 1))
                                : Timeout.InfiniteTimeSpan;

                try
                {
                    await Task.WhenAny(wait, Task.Delay(delay, token)).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                { }

            }

        }

        private void Wake()
        {
            lock (Sync)
                wakeup.TrySetResult();
        }

        /// <summary>
        /// The connection that carries a delegated session is there again: every subscription
        /// that waits for its next attempt is tried at once, rather than at the end of its backoff.
        /// </summary>
        private void TryNow()
        {

            var now = Environment.TickCount64;

            lock (Sync)
            {

                foreach (var subscription in subscriptions)
                    if (subscription.state == DNSPushSubscriptionStates.Waiting && subscription.retryAtTick > now)
                        subscription.retryAtTick = now;

                wakeup.TrySetResult();

            }

        }

        private Task Track(Task Attempt)
        {

            lock (Sync)
                attempts.Add(Attempt);

            _ = Attempt.ContinueWith(done => {

                    lock (Sync)
                        attempts.Remove(done);

                    if (done.Exception is not null)
                        logger.LogWarning(done.Exception, "An attempt to subscribe to DNS Push notifications from {DNSServer} failed", serverLabel);

                },
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);

            return Attempt;

        }

        #endregion

        #region (private) DispatchAsync()

        /// <summary>
        /// Tell the handlers of the changes, one change set after another, in the
        /// order they arrived - off the reader, which must not wait for them.
        /// </summary>
        private async Task DispatchAsync()
        {

            await foreach (var (subscription, changed) in changes.Reader.ReadAllAsync().ConfigureAwait(false))
            {

                lock (Sync)
                    if (subscription.state == DNSPushSubscriptionStates.Ended)
                        continue;

                await subscription.RaiseAsync(changed, logger).ConfigureAwait(false);

            }

        }

        #endregion


        #region DisposeAsync()

        /// <summary>
        /// End every subscription - UNSUBSCRIBE where the server had accepted it -
        /// and let go of the DNS client, which goes on.
        /// </summary>
        public async ValueTask DisposeAsync()
        {

            DNSPushSubscription[] all;

            lock (Sync)
            {

                if (disposed)
                    return;

                disposed  = true;
                all       = [.. subscriptions];

            }

            foreach (var subscription in all)
            {
                try
                {
                    await UnsubscribeAsync(subscription).ConfigureAwait(false);
                }
                catch (Exception e)
                {
                    logger.LogDebug(e, "Could not unsubscribe from {Subscription} at {DNSServer}", subscription.Name, serverLabel);
                }
            }

            dso.SessionEnded -= OnSessionEnded;

            if (delegated is not null)
                delegated.Reconnected -= TryNow;

            lock (dso)
                if (dso.OnUnidirectional == onUnidirectional)
                    dso.OnUnidirectional = null;

            lifetime.Cancel();
            changes.Writer.TryComplete();

            Task[] running;

            lock (Sync)
                running = [.. attempts];

            try
            {
                await Task.WhenAll([ maintainer, dispatcher, .. running ]).ConfigureAwait(false);
            }
            catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException)
            { }

            lifetime.Dispose();

        }

        #endregion

        #region (override) ToString()

        /// <inheritdoc/>
        public override String ToString()
            => $"DNS Push client of {serverLabel}: {Subscriptions.Count} subscription(s)";

        #endregion

    }

}
