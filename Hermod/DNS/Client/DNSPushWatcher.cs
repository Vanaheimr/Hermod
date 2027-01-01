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

using System.Diagnostics.CodeAnalysis;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using org.GraphDefined.Vanaheimr.Illias;
using DaneAuthenticator = org.GraphDefined.Vanaheimr.Hermod.SMTP.DaneAuthenticator;
using DaneResolver      = org.GraphDefined.Vanaheimr.Hermod.SMTP.DaneResolver;
using DaneResult        = org.GraphDefined.Vanaheimr.Hermod.SMTP.DaneResult;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// What answers a <see cref="DNSClient"/>'s queries for the names a push server keeps
    /// it up to date about.
    /// </summary>
    internal interface IDNSPushAnswers
    {

        Boolean TryAnswer(DNSServiceName                    Name,
                          DNSResourceRecordTypes            Type,
                          Boolean                           RecursionDesired,
                          TimeSpan                          Timeout,
                          TimeSpan                          Runtime,
                          [NotNullWhen(true)] out DNSInfo?  Answer);

    }


    /// <summary>
    /// Where the records of a <see cref="DNSPushWatch"/> come from.
    /// </summary>
    public enum DNSPushWatchModes
    {

        /// <summary>
        /// Neither a subscription nor a first answer yet.
        /// </summary>
        Starting,

        /// <summary>
        /// A push server has the subscription and pushes the changes (RFC 8765).
        /// </summary>
        Pushed,

        /// <summary>
        /// No push server has it: the records are asked for again when their TTL
        /// runs out (RFC 8765 §6.8).
        /// </summary>
        Polling,

        /// <summary>
        /// The watch was disposed of, or its watcher.
        /// </summary>
        Ended

    }


    /// <summary>
    /// The records of a <see cref="DNSPushWatch"/> changed.
    /// </summary>
    /// <param name="Watch">The watch.</param>
    /// <param name="Changes">What changed.</param>
    public delegate Task OnDNSPushWatchChangesDelegate(DNSPushWatch    Watch,
                                                       DNSPushChanges  Changes);


    /// <summary>
    /// What became of an attempt to subscribe at one of a DNS client's own name servers.
    /// </summary>
    public enum DNSPushAttemptResults
    {

        /// <summary>
        /// It took the subscription.
        /// </summary>
        Subscribed,

        /// <summary>
        /// It does not know DSO or DNS Push (NOTIMP, DSOTYPENI): the name is asked for
        /// at the end of its TTL, as before.
        /// </summary>
        NotSupported,

        /// <summary>
        /// It refused the subscription (REFUSED, NOTAUTH).
        /// </summary>
        Refused,

        /// <summary>
        /// It answered with another error, or asked to be tried again later.
        /// </summary>
        RetryLater,

        /// <summary>
        /// No connection to it could carry a DSO session.
        /// </summary>
        NotConnected

    }


    /// <summary>
    /// One of a DNS client's own name servers was asked to take a subscription.
    /// </summary>
    /// <param name="Timestamp">When it answered.</param>
    /// <param name="Watcher">The watcher that asked.</param>
    /// <param name="NameServer">The name server.</param>
    /// <param name="Name">The name of the subscription.</param>
    /// <param name="Type">Its record type.</param>
    /// <param name="Result">What became of it.</param>
    /// <param name="ResponseCode">The response code of the answer, where there was one.</param>
    public delegate Task OnDNSPushNameServerAnsweredDelegate(DateTimeOffset          Timestamp,
                                                             DNSPushWatcher          Watcher,
                                                             DNSServerConfig         NameServer,
                                                             DNSServiceName          Name,
                                                             DNSResourceRecordTypes  Type,
                                                             DNSPushAttemptResults   Result,
                                                             DNSResponseCodes?       ResponseCode);


    /// <summary>
    /// The records of one name, type and class, kept up to date by a push server where
    /// one can be found and has the subscription, and by asking again at the end of
    /// their TTL where not.
    /// </summary>
    public sealed class DNSPushWatch : IAsyncDisposable
    {

        #region Data

        private readonly DNSPushWatcher  watcher;

        #endregion

        #region Properties

        /// <summary>
        /// The name watched.
        /// </summary>
        public DNSServiceName          Name     { get; }

        /// <summary>
        /// The record type watched; <see cref="DNSResourceRecordTypes.Any"/> for all.
        /// </summary>
        public DNSResourceRecordTypes  Type     { get; }

        /// <summary>
        /// The class watched; <see cref="DNSQueryClasses.ANY"/> for all.
        /// </summary>
        public DNSQueryClasses         Class    { get; }

        /// <summary>
        /// Where the records come from now.
        /// </summary>
        public DNSPushWatchModes       Mode
        {
            get
            {
                lock (Sync)
                    return mode;
            }
        }

        /// <summary>
        /// While <see cref="DNSPushWatchModes.Pushed"/> by a push server that was looked
        /// for: that push server.
        /// </summary>
        public DNSPushServer?          Server
        {
            get
            {
                lock (Sync)
                    return mode == DNSPushWatchModes.Pushed
                               ? subscribedAt
                               : null;
            }
        }

        /// <summary>
        /// While <see cref="DNSPushWatchModes.Pushed"/> by one of the DNS client's own
        /// name servers, on the connection the client asks it on: that name server.
        /// </summary>
        public DNSServerConfig?        NameServer
        {
            get
            {
                lock (Sync)
                    return mode == DNSPushWatchModes.Pushed
                               ? subscribedAtNameServer
                               : null;
            }
        }

        /// <summary>
        /// The records as they are known now.
        /// </summary>
        public IReadOnlyList<IDNSResourceRecord>  Records
        {
            get
            {
                lock (Sync)
                    return [ .. records.Values.Select(entry => entry.Record) ];
            }
        }

        #endregion

        #region Events

        /// <summary>
        /// The records changed. Handlers are called one after another, in the order of
        /// the changes, and the watch waits for them; one that throws is logged.
        /// </summary>
        public event OnDNSPushWatchChangesDelegate?  OnChanges;

        #endregion

        #region State

        internal readonly Object                   Sync        = new();

        // Guarded by Sync.
        internal DNSPushWatchModes                 mode        = DNSPushWatchModes.Starting;
        internal readonly Dictionary<String, (IDNSResourceRecord Record, Int64? ExpiresAt)>  records  = [];
        private  TaskCompletionSource              wakeup      = new (TaskCreationOptions.RunContinuationsAsynchronously);

        // The watch's own task's, and EndAsync's once that task ended.
        internal DNSPushSubscription?              subscription;
        internal DNSPushWatcher.Session?           session;
        // Where the subscription is: at a push server that was looked for, or at one of
        // the DNS client's own name servers. Set and cleared with the subscription, not
        // by what the records come from meanwhile: a session its push client mends is
        // pushed by the same server again.
        internal volatile DNSPushServer?           subscribedAt;
        internal volatile DNSServerConfig?         subscribedAtNameServer;
        // The key of <see cref="notBefore"/> the subscription is at: at a name server,
        // its connection for queries or its port of DNS Push.
        internal volatile String?                  subscribedKey;

        /// <summary>
        /// Whether the subscription brought its first PUSH, and until when it is due:
        /// the records come after the NOERROR (RFC 8765 §6.2).
        /// </summary>
        internal volatile Boolean                  pushedYet;

        /// <summary>
        /// Where the records came from that age now, since the session that pushed them
        /// ended and nobody answered for them: until their TTL runs out they are what
        /// the DNS client is answered with (RFC 8765 §6.3.1, "record aging resumes" -
        /// they are aged, not dropped; DNS Push for OCPP, criterion T8). Null while they
        /// are pushed, polled, or none are left. Under <see cref="Sync"/>.
        /// </summary>
        internal          DNSServerConfig?         agingFrom;

        /// <summary>
        /// Where the records were pushed from last: the push server, or the name server,
        /// the subscription was at. Kept beyond the subscription, for
        /// <see cref="agingFrom"/>.
        /// </summary>
        internal volatile DNSServerConfig?         pushedFrom;

        /// <summary>
        /// Where it subscribes is to be looked at again: the name servers, or which of them
        /// take subscriptions, changed (<see cref="DNSPushWatcher.Reconsider"/>).
        /// </summary>
        internal volatile Boolean                  reconsider;

        /// <summary>
        /// Whether the records age by their TTL when nobody answers for them; or
        /// stay as they are until someone does: no news is no change (DNS Push for
        /// OCPP, section 5.3).
        /// </summary>
        public Boolean                             AgesWhenUnanswered { get; }

        /// <summary>
        /// Where it was asked, the DNS client's name servers it may subscribe at - those of
        /// them that the watcher subscribes at, too -, and no push server it looks for: a
        /// subscription tested at one name server alone ("DNS Push in Operation", TestDNSPush).
        /// Null: wherever the watcher subscribes.
        /// </summary>
        public Func<DNSServerConfig, Boolean>?     SubscribeOnlyAt    { get; }
        internal          Int64                    firstPushDue;

        /// <summary>
        /// Push servers not to be tried again before the tick (Environment.TickCount64)
        /// given: they turned the subscription down or could not be reached.
        /// </summary>
        internal readonly Dictionary<String, Int64>  notBefore  = [];

        /// <summary>
        /// The name servers whose connection for queries takes no DSO session: what it
        /// answered, NOTIMP or DSOTYPENI (RFC 8765 §6.1). While that answer holds the
        /// connection back, its port of DNS Push is asked all the same, by holds of its
        /// own (DNS Push for OCPP, decision Q3).
        /// </summary>
        internal readonly Dictionary<String, DNSResponseCodes>  withoutDSO  = [];

        /// <summary>
        /// When a server's Retry Delay that ended the session is over (Environment.TickCount64):
        /// the subscription is tried again then, and not only at the next query - the server's
        /// push client would have subscribed again then, too.
        /// </summary>
        internal          Int64?                   resubscribeAt;

        internal readonly CancellationTokenSource  lifetime    = new();
        internal readonly TaskCompletionSource     started     = new (TaskCreationOptions.RunContinuationsAsynchronously);
        internal          Task                     loop        = Task.CompletedTask;

        internal readonly String                   Key;

        #endregion

        #region Constructor(s)

        internal DNSPushWatch(DNSPushWatcher                  Watcher,
                              DNSServiceName                  Name,
                              DNSResourceRecordTypes          Type,
                              DNSQueryClasses                 Class,
                              OnDNSPushWatchChangesDelegate?  OnChanges,
                              Boolean                         AgesWhenUnanswered   = true,
                              Func<DNSServerConfig, Boolean>? SubscribeOnlyAt      = null)
        {

            this.watcher             = Watcher;
            this.Name                = Name;
            this.Type                = Type;
            this.Class               = Class;
            this.Key                 = KeyOf(Name, Type, Class);
            this.AgesWhenUnanswered  = AgesWhenUnanswered;
            this.SubscribeOnlyAt     = SubscribeOnlyAt;

            if (OnChanges is not null)
                this.OnChanges += OnChanges;

        }

        #endregion


        #region (internal static) KeyOf(Name, Type, Class)

        internal static String KeyOf(DNSServiceName          Name,
                                     DNSResourceRecordTypes  Type,
                                     DNSQueryClasses         Class)

            => $"{ZoneDenialOfExistence.Normalize(Name.FullName)}|{Type}|{Class}";

        #endregion

        #region (internal) Wake() / Woken()

        /// <summary>
        /// Something the watch's task waits for happened. Called under the lock of a
        /// push client, too: it only completes a task, whose continuations run elsewhere.
        /// </summary>
        internal void Wake()
        {
            lock (Sync)
                wakeup.TrySetResult();
        }

        /// <summary>
        /// What the next <see cref="Wake"/> completes. Taken before the state is looked
        /// at, so that no wake-up in between is lost.
        /// </summary>
        internal Task Woken()
        {
            lock (Sync)
            {

                if (wakeup.Task.IsCompleted)
                    wakeup = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

                return wakeup.Task;

            }
        }

        #endregion

        #region (internal) Apply(Current, ExpiresAt, Mode)

        /// <summary>
        /// The records are now these, from the given source: what changed. Records are the
        /// same when their owner, type, class and data are, whatever their TTL.
        /// </summary>
        internal DNSPushChanges? Apply(IEnumerable<IDNSResourceRecord>      Current,
                                       Func<IDNSResourceRecord, Int64?>     ExpiresAt,
                                       DNSPushWatchModes                    Mode)
        {

            var next = new Dictionary<String, (IDNSResourceRecord Record, Int64? ExpiresAt)>();

            foreach (var record in Current)
                next[DNSZoneRecordIdentity.Of(record)] = (record, ExpiresAt(record));

            lock (Sync)
            {

                mode          = Mode;
                agingFrom     = null;

                var removed   = records.Where (entry => !next.   ContainsKey(entry.Key)).Select(entry => entry.Value.Record).ToArray();
                var added     = next.   Where (entry => !records.ContainsKey(entry.Key)).Select(entry => entry.Value.Record).ToArray();

                records.Clear();

                foreach (var entry in next)
                    records[entry.Key] = entry.Value;

                return added.Length > 0 || removed.Length > 0
                           ? new DNSPushChanges(added, removed)
                           : null;

            }

        }

        #endregion

        #region (internal) Age(Now, Mode)

        /// <summary>
        /// No fresh records came: those known go on aging from when they stopped being
        /// pushed (RFC 8765 §6.3.1), and the expired ones go.
        /// </summary>
        internal DNSPushChanges? Age(Int64              Now,
                                     DNSPushWatchModes  Mode,
                                     Boolean            Expire   = true)
        {
            lock (Sync)
            {

                mode          = Mode;

                if (!Expire)
                    return null;

                foreach (var key in records.Keys.ToArray())
                    if (records[key].ExpiresAt is null)
                        records[key] = (records[key].Record, Now + (Int64) records[key].Record.TimeToLive.TotalMilliseconds);

                var expired = records.Where(entry => entry.Value.ExpiresAt <= Now).ToArray();

                foreach (var entry in expired)
                    records.Remove(entry.Key);

                return expired.Length > 0
                           ? new DNSPushChanges([], [ .. expired.Select(entry => entry.Value.Record) ])
                           : null;

            }
        }

        #endregion

        #region (internal) RaiseAsync(Changes, Logger)

        internal Task RaiseAsync(DNSPushChanges  Changes,
                                 ILogger         Logger)

            => OnChanges.InvokeAllAsync(handler => handler(this, Changes),
                                        Logger);

        #endregion


        #region DisposeAsync()

        /// <summary>
        /// End the watch: its subscription is cancelled, and no change is reported any more.
        /// </summary>
        public ValueTask DisposeAsync()
            => new (watcher.EndAsync(this));

        #endregion

        #region (override) ToString()

        /// <inheritdoc/>
        public override String ToString()
            => $"{Name} {Type} {Class}: {Mode}";

        #endregion

    }


    /// <summary>
    /// Keeps records up to date the way RFC 8765 has a client do it: by DNS Push
    /// Notifications from the push servers of their zone where there are any, and by
    /// asking again at the end of their TTL where not - and answers the queries of its
    /// <see cref="DNSClient"/> for them while they are pushed.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A watch is subscribed at the DNS client's own name servers first, where it asks
    /// them over TLS or SSH: on the connection it asks them on, which DSO sessions share
    /// with queries (RFC 8490 §5.1; DNS Push for OCPP, decision Q3). Where none takes
    /// the subscription, the push servers of the name's zone are looked for.
    /// </para>
    /// <para>
    /// For every watch the zone apex is found by its SOA record, and the push servers by
    /// the SRV records of the services in <see cref="Services"/>, in that order: TLS or
    /// SSH is this client's choice, never the SRV records' (DNS Push for OCPP, section
    /// 4.4). The servers of a service are tried in the order RFC 2782 gives them. A TLS
    /// server's certificate must be valid for the SRV target. An SSH server is only
    /// tried where <see cref="SSHOptions"/> gives a login and a host key check for it.
    /// </para>
    /// <para>
    /// A server that turns the subscription down, cannot be reached, or fails its
    /// authentication is not tried again for that watch before its Retry Delay, or
    /// <see cref="RetryDelay"/>. With none left, the records are asked for at the end of
    /// their TTL plus two seconds (§6.8), at most every <see cref="MaximumPollInterval"/>,
    /// and the servers are tried again before every such query.
    /// </para>
    /// <para>
    /// Watches on one server share its session (§6.1). When a session is lost, its push
    /// client subscribes again on its own; the records are asked for meanwhile, and age
    /// from the moment they stopped being pushed when no answer comes. A session the
    /// server ended with a Retry Delay (RFC 8490 §6.6.1) is not waited for: its watches
    /// go on to the next server, as for a subscription turned down.
    /// </para>
    /// <para>
    /// The watcher answers its DNS client's queries for a watched name and type from
    /// the pushed records - ahead of the cache, as RFC 8765 §6.3.1 keeps them current
    /// without aging them - and drops the cached answers of a name whose records were
    /// pushed to change. Not for a client that wants DNSSEC records: a PUSH has no
    /// signatures, and for a validating client only invalidates (DNS Push for OCPP,
    /// section 6.4).
    /// </para>
    /// </remarks>
    public sealed class DNSPushWatcher : IAsyncDisposable,
                                         IDNSPushAnswers
    {

        #region (internal class) Session

        /// <summary>
        /// The connection to one push server, and its push client, shared by every watch
        /// subscribed there.
        /// </summary>
        internal sealed class Session(String            Key,
                                      IAsyncDisposable  Transport,
                                      DNSPushClient     Push,
                                      DNSServerConfig?  NameServer   = null,
                                      DNSServerConfig?  PushPortOf   = null)
        {
            public String            Key         { get; } = Key;
            public IAsyncDisposable  Transport   { get; } = Transport;
            public DNSPushClient     Push        { get; } = Push;

            /// <summary>
            /// The DNS client's own name server, where the connection is the client's:
            /// not the watcher's to close.
            /// </summary>
            public DNSServerConfig?  NameServer  { get; } = NameServer;

            /// <summary>
            /// The name server whose port of DNS Push this is a connection to, as it was when
            /// the connection was made: with the client certificate it shows.
            /// </summary>
            public DNSServerConfig?  PushPortOf  { get; } = PushPortOf;

            public Int32             Users       { get; set; }

            public ValueTask CloseTransportAsync()
                => NameServer is null
                       ? Transport.DisposeAsync()
                       : ValueTask.CompletedTask;
        }

        #endregion

        #region Data

        private static readonly TimeSpan                  PollSlack  = TimeSpan.FromSeconds(2);

        private readonly DNSClient                        resolver;
        private readonly Dictionary<String, DNSPushWatch> watches    = [];
        private readonly Dictionary<String, Session>      sessions   = [];
        private readonly SemaphoreSlim                    sessionLock = new (1, 1);

        /// <summary>
        /// For tests: awaited when a session has left the table, right before its push
        /// client is let go of.
        /// </summary>
        internal Func<Task>?                              LettingGoOfAPushClient;

        /// <summary>
        /// The DSO sessions carried by another protocol whose return this watcher follows.
        /// </summary>
        private readonly HashSet<DNSDelegatedDSO>         followed    = [];
        private readonly ILogger<DNSPushWatcher>          logger;
        private readonly ILoggerFactory                   loggerFactory;
        private          Boolean                          disposed;

        #endregion

        #region Properties

        /// <summary>
        /// Whether a watch is subscribed at the DNS client's own name servers first: at
        /// those it asks over TLS or SSH, in its order, on the connection it asks them on
        /// (DNS Push for OCPP, decision Q3: one connection fewer). Push servers are looked
        /// for where none of them takes the subscription. True, by default.
        /// </summary>
        public Boolean                                    SubscribeAtNameServers { get; set; } = true;

        /// <summary>
        /// Which of the DNS client's name servers over TLS or SSH are asked to take
        /// subscriptions, where <see cref="SubscribeAtNameServers"/> is set: all of them,
        /// where null. Call <see cref="Reconsider"/> when what it says changes.
        /// </summary>
        public Func<DNSServerConfig, Boolean>?            SubscribeAt            { get; set; }

        /// <summary>
        /// The port of DNS Push of a name server over TLS (RFC 8765 §6.1: 5352), or null
        /// where it has none. Dialled only where the connection the DNS client asks it on
        /// answered a subscription with NOTIMP or DSOTYPENI.
        /// </summary>
        public Func<DNSServerConfig, IPPort?>?            PushPortOf             { get; set; }

        /// <summary>
        /// The push services looked up, in the order they are tried. TLS only, by default.
        /// None, and no push servers are looked for: a station subscribes at its name
        /// servers only (DNS Push for OCPP, section 3.3).
        /// </summary>
        public IReadOnlyList<DNSPushServices>             Services               { get; set; } = [ DNSPushServices.TLS ];

        /// <summary>
        /// Judges a TLS push server's certificate, which TLS compared with the SRV target
        /// already. Where none is given, the DNS client's
        /// <see cref="DNSClient.RemoteCertificateValidator"/> does - a push server is a name
        /// server like any other - and where it has none, the machine.
        /// </summary>
        public DNSServerCertificateValidationHandler?     CertificateValidator   { get; set; }

        /// <summary>
        /// DANE for the TLS push servers that were looked for (RFC 8765 §7.2, RFC 7673): where
        /// the zone's SRV RRset is DNSSEC-secure, a target whose address and TLSA records are
        /// secure too must show a certificate that one of its usable TLSA records names, and
        /// nothing else is asked; a target whose records do not validate is skipped, and a
        /// service whose SRV RRset does not validate is not used at all. Without secure TLSA
        /// records the <see cref="CertificateValidator"/> judges, as without DANE. Null, by
        /// default: no DANE.
        /// </summary>
        /// <remarks>
        /// The resolver needs a DNS client of its own: it asks with the DNSSEC OK bit, and a DNS
        /// client that does is not answered from what is pushed.
        /// </remarks>
        public DaneResolver?                              DANE                   { get; set; }

        /// <summary>
        /// The login and the host key check for an SSH push server: an SRV record names no
        /// account, and its SSHFP records are only as good as the DNSSEC validation they
        /// passed (Internet-Draft "DNS over SSH", section 3.8). Null - or no delegate -
        /// leaves the server out.
        /// </summary>
        public Func<DNSPushServer, SSHClientOptions?>?    SSHOptions             { get; set; }

        /// <summary>
        /// As <see cref="SSHOptions"/>, for a caller that has to look something up first -
        /// the SSHFP records of the target, validated with DNSSEC, before the key exchange
        /// that cannot wait for them. Asked instead of <see cref="SSHOptions"/> where it is
        /// given; an exception leaves the server out, as null does.
        /// </summary>
        public Func<DNSPushServer, CancellationToken, ValueTask<SSHClientOptions?>>?  SSHOptionsAsync  { get; set; }

        /// <summary>
        /// How long a server is left alone that could not be reached, or turned a
        /// subscription down without a Retry Delay; and how soon a query that failed is
        /// asked again. One minute, by default.
        /// </summary>
        public TimeSpan                                   RetryDelay             { get; set; } = TimeSpan.FromMinutes(1);

        /// <summary>
        /// The longest time between two queries while no push server has a watch, however
        /// long the TTL: the push servers are tried again before every query. One hour,
        /// by default.
        /// </summary>
        public TimeSpan                                   MaximumPollInterval    { get; set; } = TimeSpan.FromHours(1);

        /// <summary>
        /// The timeout of the queries this watcher asks: for the zone, its push servers,
        /// their addresses and the records. The DNS client's own, by default.
        /// </summary>
        public TimeSpan?                                  QueryTimeout           { get; set; }

        /// <summary>
        /// How long the connection to a push server that was looked for may take, and then
        /// the TLS handshake on it. A server that takes longer is left alone for
        /// <see cref="RetryDelay"/>, and the records are asked for meanwhile. The TLS
        /// client's default, five seconds, by default.
        /// </summary>
        public TimeSpan?                                  ConnectTimeout         { get; set; }

        /// <summary>
        /// Whether the DNS client's queries for a pushed name are answered with the pushed
        /// records. True, by default.
        /// </summary>
        public Boolean                                    AnswerQueries          { get; set; } = true;

        /// <summary>
        /// Where the order of SRV records of one priority comes from.
        /// </summary>
        internal Random                                   Random                 { get; set; } = Random.Shared;

        /// <summary>
        /// The watches.
        /// </summary>
        public IReadOnlyList<DNSPushWatch> Watches
        {
            get
            {
                lock (watches)
                    return [ .. watches.Values ];
            }
        }

        /// <summary>
        /// How many push servers this watcher has a session with now.
        /// </summary>
        public Int32 Sessions
        {
            get
            {
                lock (sessions)
                    return sessions.Count;
            }
        }

        #endregion

        #region Events

        /// <summary>
        /// One of the DNS client's own name servers was asked to take a subscription:
        /// what became of it.
        /// </summary>
        public event OnDNSPushNameServerAnsweredDelegate?  OnNameServerAnswered;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// A DNS Push watcher on a DNS client: the client finds the zones and their push
        /// servers, asks for the records no push server has, and is answered for the
        /// pushed ones. A DNS client has one watcher at a time.
        /// </summary>
        /// <param name="Resolver">The DNS client.</param>
        /// <param name="Logger">Where to say what happened to a watch.</param>
        /// <param name="LoggerFactory">Makes the logger, and those of the push clients.</param>
        public DNSPushWatcher(DNSClient                 Resolver,
                              ILogger<DNSPushWatcher>?  Logger          = null,
                              ILoggerFactory?           LoggerFactory   = null)
        {

            ArgumentNullException.ThrowIfNull(Resolver);

            this.resolver       = Resolver;
            this.loggerFactory  = LoggerFactory ?? NullLoggerFactory.Instance;
            this.logger         = Logger        ?? this.loggerFactory.CreateLogger<DNSPushWatcher>();

            if (!Resolver.AttachPush(this))
                throw new InvalidOperationException("The DNS client has a DNS Push watcher already.");

        }

        #endregion


        #region SubscriptionsAt(NameServer)

        /// <summary>
        /// How many of the watches are pushed by the given one of the DNS client's own name
        /// servers now.
        /// </summary>
        /// <param name="NameServer">The name server.</param>
        public Int32 SubscriptionsAt(DNSServerConfig NameServer)

            => Watches.Count(watch => NameServer.Equals(watch.NameServer));

        #endregion

        #region Reconsider()

        /// <summary>
        /// The DNS client's name servers, or <see cref="SubscribeAt"/> or <see cref="PushPortOf"/>,
        /// changed: every watch lets go of a subscription at a name server that is no longer
        /// to have it, and one that is not pushed tries to subscribe again at once, rather
        /// than at the end of its TTL.
        /// </summary>
        public void Reconsider()
        {
            foreach (var watch in Watches)
            {
                watch.reconsider = true;
                watch.Wake();
            }
        }

        #endregion


        #region WatchAsync(Name, Type, Class = IN, OnChanges = null, CancellationToken = default)

        /// <summary>
        /// Watch the records of a name, a type and a class. Returns once a push server has
        /// the subscription, or the records were asked for because none has.
        /// </summary>
        /// <param name="Name">The name.</param>
        /// <param name="Type">The record type; <see cref="DNSResourceRecordTypes.Any"/> for all.</param>
        /// <param name="Class">The class; <see cref="DNSQueryClasses.ANY"/> for all.</param>
        /// <param name="OnChanges">Told of every change.</param>
        /// <param name="AgesWhenUnanswered">Whether the records age by their TTL when nobody answers for them (RFC 8765 §6.3.1), or stay as they are until someone does.</param>
        /// <param name="SubscribeOnlyAt">Subscribe at those of the DNS client's name servers alone that this picks, and look for no push server; null: wherever the watcher subscribes.</param>
        /// <param name="CancellationToken">Gives up waiting for the first outcome, and ends the watch.</param>
        /// <exception cref="InvalidOperationException">The name, type and class are watched already.</exception>
        public async Task<DNSPushWatch> WatchAsync(DNSServiceName                  Name,
                                                   DNSResourceRecordTypes          Type,
                                                   DNSQueryClasses                 Class               = DNSQueryClasses.IN,
                                                   OnDNSPushWatchChangesDelegate?  OnChanges           = null,
                                                   Boolean                         AgesWhenUnanswered  = true,
                                                   Func<DNSServerConfig, Boolean>? SubscribeOnlyAt     = null,
                                                   CancellationToken               CancellationToken   = default)
        {

            ArgumentNullException.ThrowIfNull(Name);

            var watch = new DNSPushWatch(this, Name, Type, Class, OnChanges, AgesWhenUnanswered, SubscribeOnlyAt);

            lock (watches)
            {

                ObjectDisposedException.ThrowIf(disposed, this);

                if (!watches.TryAdd(watch.Key, watch))
                    throw new InvalidOperationException($"{Name} {Type} {Class} is watched already.");

            }

            watch.loop = Task.Run(() => RunAsync(watch), CancellationToken.None);

            try
            {
                await watch.started.Task.WaitAsync(CancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
            {
                await EndAsync(watch).ConfigureAwait(false);
                throw;
            }

            return watch;

        }

        #endregion


        #region (private) RunAsync(Watch)

        /// <summary>
        /// The task of a watch: subscribed where it can be, asked for where it cannot.
        /// </summary>
        private async Task RunAsync(DNSPushWatch Watch)
        {

            var    token     = Watch.lifetime.Token;
            Int64? nextPoll  = null;

            while (!token.IsCancellationRequested)
            {

                var woken = Watch.Woken();

                try
                {

                    // The DNS client let go of its connection to the name server that
                    // has the subscription - other servers, or a connection closed to be
                    // judged anew: the subscription goes with it, and is made again on
                    // the connection there is now.
                    if (Watch.session is { NameServer: DNSServerConfig nameServer } shared &&
                        !resolver.IsPooled(nameServer, shared.Transport))
                    {
                        await DropSubscriptionAsync(Watch, Timestamp.Now).ConfigureAwait(false);
                    }

                    if (Watch.reconsider)
                    {

                        Watch.reconsider = false;

                        // A name server the DNS client no longer asks, or that is no longer
                        // to take subscriptions - also on a connection to its port of DNS
                        // Push, which is the watcher's own, and which goes, too, once the
                        // client certificate it was made with is not the one shown any more.
                        if (Watch.subscribedAtNameServer is DNSServerConfig subscribedAt &&
                            (!resolver.DNSServers.Contains(subscribedAt) || !TakesSubscriptions(subscribedAt) ||
                             (Watch.session?.PushPortOf is DNSServerConfig madeFor && !resolver.IsShownTheCertificateOf(madeFor))))
                        {
                            await DropSubscriptionAsync(Watch, Timestamp.Now).ConfigureAwait(false);
                        }

                        Watch.notBefore.Clear();
                        Watch.withoutDSO.Clear();
                        nextPoll = null;

                    }

                    // A server that turns the subscription down when its push client
                    // subscribes again after a lost session, or that ended the session
                    // with a Retry Delay (RFC 8490 §6.6.1): on to the next one, and back
                    // to this one not before its delay (DNS Push for OCPP, section 6.1).
                    if (Watch.subscription is DNSPushSubscription turnedDown &&
                        (IsTurnedDown(turnedDown) || turnedDown.RetryDelayed))
                    {

                        // With no other server to take it, the subscription is made
                        // again when the delay is over, as its push client would have.
                        if (turnedDown.RetryDelayed)
                            Watch.resubscribeAt = NotBefore(turnedDown.RetryAt);

                        await DropSubscriptionAsync(Watch, turnedDown.RetryAt).ConfigureAwait(false);

                    }

                    if (Watch.subscription is null &&
                        Watch.resubscribeAt is Int64 resubscribeAt &&
                        Environment.TickCount64 >= resubscribeAt)
                    {
                        Watch.resubscribeAt = null;
                        nextPoll            = null;
                    }

                    if (Watch.subscription is DNSPushSubscription { State: DNSPushSubscriptionStates.Subscribed } subscription)
                    {

                        nextPoll             = null;
                        Watch.resubscribeAt  = null;

                        // Subscribed, but the first PUSH is still on its way: what was
                        // polled stays as it is, instead of going and coming back. A
                        // server that has sent nothing within a query's time holds
                        // no records.
                        var due = Watch.firstPushDue - Environment.TickCount64;

                        if (!Watch.pushedYet && subscription.Records.Count == 0 && due > 0)
                        {

                            lock (Watch.Sync)
                                Watch.mode = DNSPushWatchModes.Pushed;

                            Watch.started.TrySetResult();

                            await Task.WhenAny(woken, Task.Delay(TimeSpan.FromMilliseconds(due), token)).ConfigureAwait(false);
                            continue;

                        }

                        Watch.pushedYet = true;

                        Watch.pushedFrom = Watch.subscribedAt is DNSPushServer pushServer
                                               ? new DNSServerConfig(pushServer.Target,
                                                                     pushServer.Port,
                                                                     pushServer.Service == DNSPushServices.SSH ? DNSTransport.SSH : DNSTransport.TLS)
                                               : Watch.subscribedAtNameServer;

                        var pushed = Watch.Apply(subscription.Records, _ => null, DNSPushWatchModes.Pushed);

                        if (pushed is not null)
                        {
                            resolver.RemoveFromCache(Watch.Name);
                            await Watch.RaiseAsync(pushed, logger).ConfigureAwait(false);
                        }

                        Watch.started.TrySetResult();

                        await woken.WaitAsync(token).ConfigureAwait(false);
                        continue;

                    }

                    if (nextPoll is null || Environment.TickCount64 >= nextPoll)
                    {

                        // §6.8: the client "should first make a new attempt to establish a
                        // DNS Push Notification subscription" before every query.
                        if (Watch.subscription is null &&
                            await TrySubscribeAsync(Watch, token).ConfigureAwait(false))
                        {
                            continue;
                        }

                        var (answer, interval) = await PollAsync(Watch, token).ConfigureAwait(false);
                        var now                = Environment.TickCount64;

                        // Records pushed until now, which nobody answered for: they age
                        // from now, and answer the DNS client until their TTL ran out - and
                        // then stale, where it serves stale (RFC 8767; DNS Push for OCPP,
                        // criterion T8).
                        if (answer is null && Watch.AgesWhenUnanswered)
                            BeginAging(Watch);

                        var polled = answer is not null
                                         ? Watch.Apply(answer, record => now + (Int64) record.TimeToLive.TotalMilliseconds, DNSPushWatchModes.Polling)
                                         : Watch.Age  (now, DNSPushWatchModes.Polling, Watch.AgesWhenUnanswered);

                        if (polled is not null)
                            await Watch.RaiseAsync(polled, logger).ConfigureAwait(false);

                        Watch.started.TrySetResult();

                        nextPoll = Environment.TickCount64 + (Int64) interval.TotalMilliseconds;

                    }

                    var until = Watch.resubscribeAt is Int64 again && again < nextPoll.Value
                                    ? again
                                    : nextPoll.Value;

                    var wait  = TimeSpan.FromMilliseconds(Math.Max(0, until - Environment.TickCount64));

                    await Task.WhenAny(woken, Task.Delay(wait, token)).ConfigureAwait(false);

                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception e)
                {

                    logger.LogWarning(e, "DNS Push watch {Watch} failed; trying again in {RetryDelay}", Watch, RetryDelay);

                    Watch.started.TrySetResult();
                    nextPoll = Environment.TickCount64 + (Int64) RetryDelay.TotalMilliseconds;

                    try
                    {
                        await Task.WhenAny(woken, Task.Delay(RetryDelay, token)).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }

                }

            }

        }

        #endregion

        #region (private) TrySubscribeAsync(Watch, CancellationToken)

        /// <summary>
        /// Subscribe at the first that accepts: one of the DNS client's own name servers,
        /// or one of the push servers of the watch's zone; whether one did.
        /// </summary>
        private async Task<Boolean> TrySubscribeAsync(DNSPushWatch       Watch,
                                                      CancellationToken  CancellationToken)
        {

            if (SubscribeAtNameServers)
            {
                foreach (var nameServer in resolver.DNSServers)
                {

                    if (!TakesSubscriptions(nameServer) || Watch.SubscribeOnlyAt?.Invoke(nameServer) == false)
                        continue;

                    var key = KeyOf(nameServer);

                    DNSResponseCodes? responseCode;

                    if (Watch.notBefore.TryGetValue(key, out var notBefore) && Environment.TickCount64 < notBefore)
                    {

                        // Its connection for queries is held back. Where that is for want of
                        // DSO on it, its port of DNS Push is not: that port has holds of its
                        // own (DNS Push for OCPP, decision Q3).
                        if (!Watch.withoutDSO.TryGetValue(key, out var without))
                            continue;

                        responseCode = without;

                    }
                    else
                    {

                        var session = await AcquireAsync(nameServer, CancellationToken).ConfigureAwait(false);

                        if (session is null)
                        {
                            Watch.notBefore[key] = Environment.TickCount64 + (Int64) RetryDelay.TotalMilliseconds;
                            Watch.withoutDSO.Remove(key);
                            await TellAsync(nameServer, Watch, DNSPushAttemptResults.NotConnected, null).ConfigureAwait(false);
                            continue;
                        }

                        var (taken, answered) = await TrySubscribeAtAsync(Watch, session, key, null, nameServer, CancellationToken).ConfigureAwait(false);

                        if (answered is DNSResponseCodes.NotImplemented or DNSResponseCodes.DSOTypeNotImplemented)
                            Watch.withoutDSO[key] = answered.Value;
                        else
                            Watch.withoutDSO.Remove(key);

                        if (taken)
                            return true;

                        responseCode = answered;

                    }

                    // Its connection for queries does not take a DSO session: its port of
                    // DNS Push, where it has one (RFC 8765 §6.1).
                    if (nameServer.Transport == DNSTransport.TLS                                                        &&
                        responseCode is DNSResponseCodes.NotImplemented or DNSResponseCodes.DSOTypeNotImplemented      &&
                        PushPortOf?.Invoke(nameServer) is IPPort pushPort                                               &&
                        pushPort != nameServer.Port)
                    {

                        var pushKey = KeyOf(nameServer, pushPort);

                        if (Watch.notBefore.TryGetValue(pushKey, out var pushNotBefore) && Environment.TickCount64 < pushNotBefore)
                            continue;

                        var dedicated = await AcquireAsync(nameServer, pushPort, CancellationToken).ConfigureAwait(false);

                        if (dedicated is null)
                        {
                            Watch.notBefore[pushKey] = Environment.TickCount64 + (Int64) RetryDelay.TotalMilliseconds;
                            await TellAsync(nameServer, Watch, DNSPushAttemptResults.NotConnected, null).ConfigureAwait(false);
                            continue;
                        }

                        if ((await TrySubscribeAtAsync(Watch, dedicated, pushKey, null, nameServer, CancellationToken).ConfigureAwait(false)).Taken)
                            return true;

                    }

                }
            }

            // Held to the name servers the caller picked: no push server of the zone.
            if (Services.Count == 0 || Watch.SubscribeOnlyAt is not null)
                return false;

            var zone = await DNSPushDiscovery.FindZoneAsync(resolver, Watch.Name, QueryTimeout, CancellationToken).ConfigureAwait(false);

            if (zone is null)
            {
                logger.LogDebug("No zone found for {Name}: it is asked for instead", Watch.Name);
                return false;
            }

            foreach (var service in Services.Distinct())
            {

                var servers = await DNSPushDiscovery.FindServersAsync(resolver, zone, service, QueryTimeout, Random, CancellationToken).ConfigureAwait(false);

                // RFC 7673 §3.1: DANE applies to the targets of a secure SRV RRset; §3.4: one
                // that does not validate, or cannot be asked for, ends the attempt.
                var dane    = DANE is DaneResolver daneResolver && service == DNSPushServices.TLS && servers.Count > 0
                                  ? await SecureSRVAsync(daneResolver, zone, service, CancellationToken).ConfigureAwait(false)
                                  : (Usable: true, Records: null);

                if (!dane.Usable)
                    continue;

                foreach (var server in servers)
                {

                    var key = KeyOf(server);

                    if (Watch.notBefore.TryGetValue(key, out var notBefore) && Environment.TickCount64 < notBefore)
                        continue;

                    IReadOnlyList<TLSA>? tlsa = null;

                    if (dane.Records is not null)
                    {

                        var (usable, records) = await TLSAOfAsync(DANE!, dane.Records, server, CancellationToken).ConfigureAwait(false);

                        if (!usable)
                        {
                            Watch.notBefore[key] = Environment.TickCount64 + (Int64) RetryDelay.TotalMilliseconds;
                            continue;
                        }

                        tlsa = records;

                    }

                    var session = await AcquireAsync(server, tlsa, CancellationToken).ConfigureAwait(false);

                    if (session is null)
                    {
                        Watch.notBefore[key] = Environment.TickCount64 + (Int64) RetryDelay.TotalMilliseconds;
                        continue;
                    }

                    if ((await TrySubscribeAtAsync(Watch, session, key, server, null, CancellationToken).ConfigureAwait(false)).Taken)
                        return true;

                }

            }

            return false;

        }

        #endregion

        #region (private) TrySubscribeAtAsync(Watch, Session, Key, Server, NameServer, CancellationToken)

        /// <summary>
        /// Subscribe in the given session; whether the server took the subscription, and
        /// its response code. The session is released where not. One of the DNS client's
        /// own name servers is told of in <see cref="OnNameServerAnswered"/>.
        /// </summary>
        private async Task<(Boolean Taken, DNSResponseCodes? ResponseCode)> TrySubscribeAtAsync(DNSPushWatch       Watch,
                                                        Session            Session,
                                                        String             Key,
                                                        DNSPushServer?     Server,
                                                        DNSServerConfig?   NameServer,
                                                        CancellationToken  CancellationToken)
        {

            var where = (Object?) Server ?? NameServer;

            DNSPushSubscription subscription;

            try
            {
                subscription = await Session.Push.SubscribeAsync(Watch.Name, Watch.Type, Watch.Class, CancellationToken: CancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException || !CancellationToken.IsCancellationRequested)
            {
                logger.LogDebug(e, "Could not subscribe to {Name} at {Server}", Watch.Name, where);
                Watch.notBefore[Key] = Environment.TickCount64 + (Int64) RetryDelay.TotalMilliseconds;
                await ReleaseAsync(Session).ConfigureAwait(false);

                if (NameServer is not null)
                    await TellAsync(NameServer, Watch, DNSPushAttemptResults.NotConnected, null).ConfigureAwait(false);

                return (false, null);
            }
            catch
            {
                await ReleaseAsync(Session).ConfigureAwait(false);
                throw;
            }

            if (subscription.State == DNSPushSubscriptionStates.Subscribed)
            {

                Watch.subscription            = subscription;
                Watch.session                 = Session;
                Watch.subscribedAt            = Server;
                Watch.subscribedAtNameServer  = NameServer;
                Watch.subscribedKey           = Key;
                Watch.pushedYet               = false;
                Watch.firstPushDue            = Environment.TickCount64 + (Int64) (QueryTimeout ?? resolver.QueryTimeout).TotalMilliseconds;

                subscription.OnChanges += (_, _) => {
                    Watch.pushedYet = true;
                    Watch.Wake();
                    return Task.CompletedTask;
                };

                lock (Session.Push.Sync)
                    subscription.StateChanged = Watch.Wake;

                logger.LogDebug("{Name} {Type} is pushed by {Server}", Watch.Name, Watch.Type, where);

                if (NameServer is not null)
                    await TellAsync(NameServer, Watch, DNSPushAttemptResults.Subscribed, DNSResponseCodes.NoError).ConfigureAwait(false);

                return (true, DNSResponseCodes.NoError);

            }

            logger.LogDebug("{Server} did not take the subscription to {Name}: {ResponseCode}", where, Watch.Name, subscription.ResponseCode);

            var notBefore = NotBefore(subscription.RetryAt);

            Watch.notBefore[Key] = notBefore;

            // A Retry Delay (RFC 8490 §6.6.1) still kept the attempt from the server: the
            // watch woke at the end of the delay by its own clock, which can run a tick or
            // a millisecond ahead of the DSO channel's. The subscription is made again when
            // the delay is over, as after the session that the delay ended - not only at the
            // next query (DNS Push for OCPP, section 6.3).
            if (subscription.RetryDelayed)
                Watch.resubscribeAt = notBefore;

            var refusedWith = subscription.ResponseCode;

            await subscription.DisposeAsync().ConfigureAwait(false);
            await ReleaseAsync(Session).ConfigureAwait(false);

            if (NameServer is not null)
                await TellAsync(NameServer, Watch, ResultOf(refusedWith), refusedWith).ConfigureAwait(false);

            return (false, refusedWith);

        }

        #endregion

        #region (private) DropSubscriptionAsync(Watch, RetryAt)

        private async Task DropSubscriptionAsync(DNSPushWatch     Watch,
                                                 DateTimeOffset?  RetryAt)
        {

            var subscription = Watch.subscription;
            var session      = Watch.session;
            var server       = Watch.subscribedAt;
            var nameServer   = Watch.subscribedAtNameServer;
            var key          = Watch.subscribedKey;

            Watch.subscription            = null;
            Watch.session                 = null;
            Watch.subscribedAt            = null;
            Watch.subscribedAtNameServer  = null;
            Watch.subscribedKey           = null;

            if (server is not null)
                Watch.notBefore[KeyOf(server)] = NotBefore(RetryAt);

            // At a name server: where the subscription was, on its connection for queries
            // or on its port of DNS Push - a Retry Delay on that port holds that port.
            if (nameServer is not null)
                Watch.notBefore[key ?? KeyOf(nameServer)] = NotBefore(RetryAt);

            if (subscription is not null)
                await subscription.DisposeAsync().ConfigureAwait(false);

            if (session is not null)
                await ReleaseAsync(session).ConfigureAwait(false);

        }

        #endregion

        #region (private) BeginAging(Watch)

        /// <summary>
        /// The records of a watch that were pushed until now begin to age, as nobody
        /// answered for them: where they came from is kept for the answers of the DNS
        /// client, and the records are handed to it for serving stale once their TTL
        /// ran out (RFC 8767). Nothing where they were not pushed, or age already.
        /// </summary>
        private void BeginAging(DNSPushWatch Watch)
        {

            IDNSResourceRecord[] records;
            DNSServerConfig?     origin = null;

            lock (Watch.Sync)
            {

                if (Watch.mode != DNSPushWatchModes.Pushed || !Watch.pushedYet || Watch.agingFrom is not null)
                    return;

                records = [ .. Watch.records.Values.
                                   Select(entry => entry.Record).
                                   Where (record => record.Class == DNSQueryClasses.IN) ];

                // The subscription is gone by now: where the records were pushed from
                // was kept with them.
                if (records.Length > 0)
                {

                    if (Watch.pushedFrom is not DNSServerConfig from ||
                        records.Any(record => record.Type == DNSResourceRecordTypes.CNAME))
                    {
                        return;
                    }

                    origin = from;

                    Watch.agingFrom = origin;

                }

            }

            // Every record was taken back while the name was watched: an answer from
            // before the subscription is not served stale after it (RFC 8767 §4).
            if (origin is null)
            {
                resolver.ForgetStale(Watch.Name, Watch.Type);
                return;
            }

            resolver.KeepPushedForStale(Watch.Name,
                                        Watch.Type,
                                        new DNSInfo(
                                            Origin:                 origin,
                                            QueryId:                0,
                                            IsAuthoritativeAnswer:  false,
                                            IsTruncated:            false,
                                            RecursionDesired:       true,
                                            RecursionAvailable:     false,
                                            ResponseCode:           DNSResponseCodes.NoError,
                                            Answers:                records,
                                            Authorities:            [],
                                            AdditionalRecords:      [],
                                            IsValid:                true,
                                            IsTimeout:              false,
                                            Timeout:                QueryTimeout ?? resolver.QueryTimeout,
                                            Runtime:                TimeSpan.Zero
                                        ));

        }

        #endregion

        #region (private) PollAsync(Watch, CancellationToken)

        /// <summary>
        /// Ask for the records: what they are, or null where no answer came, and when to
        /// ask again.
        /// </summary>
        private async Task<(IDNSResourceRecord[]? Records, TimeSpan Interval)> PollAsync(DNSPushWatch       Watch,
                                                                                          CancellationToken  CancellationToken)
        {

            DNSInfo response;

            try
            {
                response = await resolver.Query(Watch.Name,
                                                [ Watch.Type ],
                                                QueryTimeout,
                                                ForceUpdate:        true,
                                                CancellationToken:  CancellationToken).
                                          ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException || !CancellationToken.IsCancellationRequested)
            {
                logger.LogDebug(e, "Could not ask for {Name} {Type}", Watch.Name, Watch.Type);
                return (null, RetryDelay);
            }

            if (response.IsTimeout ||
                response.IsStale   ||
                response.ResponseCode is not (DNSResponseCodes.NoError or DNSResponseCodes.NameError))
            {
                return (null, RetryDelay);
            }

            var normalizedName = ZoneDenialOfExistence.Normalize(Watch.Name.FullName);

            var records        = response.Answers.
                                     Where(record => ZoneDenialOfExistence.Normalize(record.DomainName.FullName) == normalizedName &&
                                                     (Watch.Class == DNSQueryClasses.ANY        || record.Class == Watch.Class) &&
                                                     (Watch.Type  == DNSResourceRecordTypes.Any || record.Type  == Watch.Type   || record.Type == DNSResourceRecordTypes.CNAME)).
                                     ToArray();

            // §6.8: "at least the minimum of 900 seconds (15 minutes) or two seconds more
            // than the TTL of the answer RRset".
            var ttl            = records.Length > 0
                                     ? records.Min(record => record.TimeToLive)
                                     : DNSCache.ComputeNegativeCacheTTL(response);

            var interval       = ttl + PollSlack;

            return (records, interval < MaximumPollInterval ? interval : MaximumPollInterval);

        }

        #endregion

        #region (private) AcquireAsync(NameServer, CancellationToken)

        /// <summary>
        /// The session on the connection the DNS client asks one of its name servers on:
        /// the one there is, or a new one; null where that connection cannot carry one -
        /// another transport, or a DNS Push client of somebody else's on it already.
        /// </summary>
        private async Task<Session?> AcquireAsync(DNSServerConfig    NameServer,
                                                  CancellationToken  CancellationToken)
        {

            var key = KeyOf(NameServer);

            await sessionLock.WaitAsync(CancellationToken).ConfigureAwait(false);

            try
            {

                lock (sessions)
                {
                    if (sessions.TryGetValue(key, out var existing))
                    {

                        if (resolver.IsPooled(NameServer, existing.Transport))
                        {
                            existing.Users++;
                            return existing;
                        }

                        // The DNS client let go of that connection: the watches still in
                        // the old session leave it as they notice.
                        sessions.Remove(key);

                    }
                }

                Session? session;

                try
                {

                    session = resolver.PushTransportFor(NameServer) switch {
                                  DNSTLSClient tls  => new Session(key, tls, new DNSPushClient(tls, LoggerFactory: loggerFactory), NameServer),
                                  DNSSSHClient ssh  => new Session(key, ssh, new DNSPushClient(ssh, LoggerFactory: loggerFactory), NameServer),
                                  DNSDelegatedClient { DSO: DNSDelegatedDSO dso } delegated
                                                    => new Session(key, delegated, new DNSPushClient(Follow(dso), LoggerFactory: loggerFactory), NameServer),
                                  _                 => null
                              };

                }
                catch (InvalidOperationException e)
                {
                    logger.LogDebug(e, "The connection to {NameServer} has a DNS Push client already", NameServer);
                    return null;
                }

                if (session is null)
                    return null;

                session.Users = 1;

                lock (sessions)
                    sessions[key] = session;

                return session;

            }
            finally
            {
                sessionLock.Release();
            }

        }

        #endregion

        #region (private) AcquireAsync(NameServer, PushPort, CancellationToken)

        /// <summary>
        /// A session on a connection of the watcher's own to the port of DNS Push of one of
        /// the DNS client's name servers over TLS: the one there is, or a new one, with the
        /// name server's certificate checked as the DNS client checks it; null where it
        /// cannot be made.
        /// </summary>
        private async Task<Session?> AcquireAsync(DNSServerConfig    NameServer,
                                                  IPPort             PushPort,
                                                  CancellationToken  CancellationToken)
        {

            var key = KeyOf(NameServer, PushPort);

            await sessionLock.WaitAsync(CancellationToken).ConfigureAwait(false);

            try
            {

                lock (sessions)
                {
                    if (sessions.TryGetValue(key, out var existing))
                    {

                        if (existing.PushPortOf is null || resolver.IsShownTheCertificateOf(existing.PushPortOf))
                        {
                            existing.Users++;
                            return existing;
                        }

                        // Made with another client certificate than the server is shown now:
                        // the watches still in it leave it as they notice.
                        sessions.Remove(key);

                    }
                }

                var asked = resolver.AsAskedNow(NameServer);

                DNSTLSClient? transport;

                try
                {
                    transport = resolver.PushTransportOnPort(asked, PushPort);
                }
                catch (Exception e)
                {
                    logger.LogDebug(e, "No connection to the port {PushPort} of {NameServer}", PushPort, NameServer);
                    return null;
                }

                if (transport is null)
                    return null;

                // No name server of the session: the connection is the watcher's to close.
                var session = new Session(key, transport, new DNSPushClient(transport, LoggerFactory: loggerFactory), PushPortOf: asked) {
                                  Users = 1
                              };

                lock (sessions)
                    sessions[key] = session;

                return session;

            }
            finally
            {
                sessionLock.Release();
            }

        }

        #endregion

        #region (private) Follow(DSO)

        /// <summary>
        /// Follow the return of a DSO session that another protocol carries - an OCPP
        /// connection that is ready again: every watch that is not pushed tries to
        /// subscribe again at once, rather than after its retry delay, which an attempt
        /// while the connection was not ready - before its back end accepted the node -
        /// has set.
        /// </summary>
        private DNSDelegatedDSO Follow(DNSDelegatedDSO DSO)
        {

            lock (followed)
                if (followed.Add(DSO))
                    DSO.Reconnected += Reconsider;

            return DSO;

        }

        #endregion

        #region (private) TakesSubscriptions(NameServer)

        /// <summary>
        /// Whether one of the DNS client's name servers is asked to take subscriptions.
        /// </summary>
        private Boolean TakesSubscriptions(DNSServerConfig NameServer)

            => SubscribeAtNameServers                                              &&
               DNSClient.CarriesDSO(NameServer)                                    &&
               (SubscribeAt is null || SubscribeAt(NameServer));

        #endregion

        #region (private) TellAsync(NameServer, Watch, Result, ResponseCode) / ResultOf(ResponseCode)

        private Task TellAsync(DNSServerConfig        NameServer,
                               DNSPushWatch           Watch,
                               DNSPushAttemptResults  Result,
                               DNSResponseCodes?      ResponseCode)

            => OnNameServerAnswered.InvokeAllAsync(handler => handler(Timestamp.Now,
                                                                       this,
                                                                       NameServer,
                                                                       Watch.Name,
                                                                       Watch.Type,
                                                                       Result,
                                                                       ResponseCode),
                                                    logger);

        /// <summary>
        /// What an answer other than NOERROR means for a subscription.
        /// </summary>
        private static DNSPushAttemptResults ResultOf(DNSResponseCodes? ResponseCode)

            => ResponseCode switch {
                   DNSResponseCodes.NotImplemented or DNSResponseCodes.DSOTypeNotImplemented  => DNSPushAttemptResults.NotSupported,
                   DNSResponseCodes.Refused        or DNSResponseCodes.NotAuthorized          => DNSPushAttemptResults.Refused,
                   null                                                                       => DNSPushAttemptResults.NotConnected,
                   _                                                                          => DNSPushAttemptResults.RetryLater
               };

        #endregion

        #region (private) SecureSRVAsync(DANE, Zone, Service, CancellationToken)

        /// <summary>
        /// The SRV RRset of a push service as DANE sees it (RFC 7673 §3.1, §3.4): not usable
        /// where it does not validate or cannot be asked for; its records where it is secure;
        /// no records - no DANE - where it is not signed.
        /// </summary>
        private async Task<(Boolean Usable, IReadOnlyList<SRV>? Records)> SecureSRVAsync(DaneResolver       DANE,
                                                                                          DNSServiceName     Zone,
                                                                                          DNSPushServices    Service,
                                                                                          CancellationToken  CancellationToken)
        {

            var serviceName = DNSServiceName.FromLabels([ .. DNSPushDiscovery.ServiceLabel(Service).Split('.'), .. Zone.Labels ]);

            var (records, status, failure) = await DANE.ResolveValidatedAsync(serviceName, DNSResourceRecordTypes.SRV, CancellationToken).ConfigureAwait(false);

            switch (status)
            {

                case DNSSECValidationResult.Secure:
                    return (true, [ .. records.OfType<SRV>() ]);

                case DNSSECValidationResult.Bogus or DNSSECValidationResult.Indeterminate:
                    logger.LogWarning("DANE: the SRV records of {Service} are {Status}{Failure}: its push servers are not used",
                                      serviceName, status, failure is null ? "" : $" ({failure})");
                    return (false, null);

                default:
                    return (true, null);

            }

        }

        #endregion

        #region (private) TLSAOfAsync(DANE, SecureSRV, Server, CancellationToken)

        /// <summary>
        /// The usable TLSA records of a push server whose SRV RRset is secure (RFC 7673 §3.2 to
        /// §3.4): not usable where the server is no target of that RRset, or its address or TLSA
        /// records do not validate or cannot be asked for; its usable records where there are
        /// any secure ones; null - its certificate judged as without DANE - where not.
        /// </summary>
        private async Task<(Boolean Usable, IReadOnlyList<TLSA>? Records)> TLSAOfAsync(DaneResolver         DANE,
                                                                                        IReadOnlyList<SRV>   SecureSRV,
                                                                                        DNSPushServer        Server,
                                                                                        CancellationToken    CancellationToken)
        {

            // What the DNS client found must be what DNSSEC vouches for: else whoever forged the
            // client's answer picked the target.
            if (!SecureSRV.Any(record => record.Port == Server.Port &&
                                         ZoneDenialOfExistence.Normalize(record.Target.FullName) == ZoneDenialOfExistence.Normalize(Server.Target.FullName)))
            {
                logger.LogWarning("DANE: {Server} is no target of the secure SRV records: it is not used", Server);
                return (false, null);
            }

            var result = await DANE.ResolveTlsaAsync(Server.Target.FullName, Server.Port, ExpandCNAME: false, CancellationToken).ConfigureAwait(false);

            if (result.MustDefer)
            {
                logger.LogWarning("DANE: the TLSA records of {Server} cannot be trusted ({Status}: {Detail}): it is not used", Server, result.Status, result.Detail);
                return (false, null);
            }

            return result.IsUsable
                       ? (true, [ .. result.Records.Where(DaneResult.IsUsableRecord) ])
                       : (true, null);

        }

        #endregion

        #region (private) AcquireAsync(Server, TLSA, CancellationToken)

        /// <summary>
        /// The session with a push server: the one there is, or a new one; null where the
        /// server cannot be used.
        /// </summary>
        private async Task<Session?> AcquireAsync(DNSPushServer         Server,
                                                  IReadOnlyList<TLSA>?  TLSA,
                                                  CancellationToken     CancellationToken)
        {

            var key = KeyOf(Server);

            await sessionLock.WaitAsync(CancellationToken).ConfigureAwait(false);

            try
            {

                lock (sessions)
                {
                    if (sessions.TryGetValue(key, out var existing))
                    {
                        existing.Users++;
                        return existing;
                    }
                }

                SSHClientOptions? sshOptions = null;

                if (Server.Service == DNSPushServices.SSH)
                {

                    try
                    {
                        sshOptions = SSHOptionsAsync is not null
                                         ? await SSHOptionsAsync(Server, CancellationToken).ConfigureAwait(false)
                                         : SSHOptions?.Invoke(Server);
                    }
                    catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception e)
                    {
                        logger.LogWarning(e, "No SSH login for {Server}", Server);
                    }

                    if (sshOptions is null)
                    {
                        logger.LogDebug("No SSH login for {Server}: it is not used", Server);
                        return null;
                    }

                }

                var address = await AddressOfAsync(Server.Target, CancellationToken).ConfigureAwait(false);

                if (address is null)
                {
                    logger.LogDebug("No address for {Server}", Server);
                    return null;
                }

                Session session;

                if (Server.Service == DNSPushServices.SSH)
                {

                    var ssh = new DNSSSHClient(address.Value.ToString(),
                                               sshOptions!,
                                               Server.Port,
                                               LoggerFactory: loggerFactory);

                    session = new Session(key, ssh, new DNSPushClient(ssh, LoggerFactory: loggerFactory));

                }
                else
                {

                    var asKnown = new DNSServerConfig(Server.Target,
                                                      address.Value,
                                                      Server.Port,
                                                      DNSTransport.TLS);

                    var tls     = new DNSTLSClient(address.Value,
                                                   Server.Port,
                                                   TLSHostname:                 Server.Target.FullName.TrimEnd('.'),
                                                   RemoteCertificateValidator:  (sender, certificate, chain, client, policyErrors) => TLSA is not null
                                                                                                                                           ? JudgeByDANE(TLSA, Server, certificate, chain)
                                                                                                                                           : Judge(asKnown, certificate, chain, policyErrors),
                                                   ConnectTimeout:              ConnectTimeout,
                                                   LoggerFactory:               loggerFactory);

                    session     = new Session(key, tls, new DNSPushClient(tls, LoggerFactory: loggerFactory));

                }

                session.Users = 1;

                lock (sessions)
                    sessions[key] = session;

                return session;

            }
            finally
            {
                sessionLock.Release();
            }

        }

        #endregion

        #region (private) ReleaseAsync(Session)

        private async Task ReleaseAsync(Session Session)
        {

            await sessionLock.WaitAsync().ConfigureAwait(false);

            Boolean last;

            try
            {

                lock (sessions)
                {

                    last = --Session.Users == 0;

                    // Not a newer session under the same key: one that replaced a
                    // connection the DNS client let go of.
                    if (last && sessions.TryGetValue(Session.Key, out var current) && ReferenceEquals(current, Session))
                        sessions.Remove(Session.Key);

                }

                // The push client is let go of before the lock is: a watch that takes
                // one on the same connection next - a DSO session carried by another
                // protocol has room for one push client at a time - finds the old one
                // gone, rather than the session still taken, which it was told as
                // NotConnected, and kept away for the retry delay.
                if (last)
                {

                    if (LettingGoOfAPushClient is Func<Task> lettingGo)
                        await lettingGo().ConfigureAwait(false);

                    await Session.Push.DisposeAsync().ConfigureAwait(false);

                }

            }
            finally
            {
                sessionLock.Release();
            }

            if (last)
                await Session.CloseTransportAsync().ConfigureAwait(false);

        }

        #endregion

        #region (private) AddressOfAsync(Target, CancellationToken)

        private async Task<IPAddress?> AddressOfAsync(DomainName         Target,
                                                      CancellationToken  CancellationToken)
        {

            var response = await resolver.Query(Target,
                                                [ DNSResourceRecordTypes.A, DNSResourceRecordTypes.AAAA ],
                                                QueryTimeout,
                                                CancellationToken: CancellationToken).
                                          ConfigureAwait(false);

            foreach (var a in response.Answers.OfType<A>())
                return a.IPv4Address;

            foreach (var aaaa in response.Answers.OfType<AAAA>())
                return aaaa.IPv6Address;

            return null;

        }

        #endregion

        #region (private) Judge(Server, Certificate, Chain, PolicyErrors)

        private TLSValidationResult Judge(DNSServerConfig    Server,
                                          X509Certificate2?  Certificate,
                                          X509Chain?         Chain,
                                          SslPolicyErrors    PolicyErrors)

            => (CertificateValidator ?? resolver.RemoteCertificateValidator) is DNSServerCertificateValidationHandler validator
                   ? validator(Server, Certificate, Chain, PolicyErrors)
                   : TLSValidationExtensions.AskTheOS(this, Certificate, Chain, Server, PolicyErrors);

        #endregion

        #region (private) JudgeByDANE(TLSA, Server, Certificate, Chain)

        /// <summary>
        /// A certificate one of the secure, usable TLSA records names (RFC 7673 §4.2): DANE-EE
        /// as it is, DANE-TA with a name of the SRV target or the zone (§4.1); neither PKIX nor
        /// the <see cref="CertificateValidator"/> is asked.
        /// </summary>
        private TLSValidationResult JudgeByDANE(IReadOnlyList<TLSA>  TLSA,
                                                DNSPushServer        Server,
                                                X509Certificate2?    Certificate,
                                                X509Chain?           Chain)
        {

            if (Certificate is null)
                return TLSValidationResult.Failed("DANE: no certificate");

            return DaneAuthenticator.Matches(TLSA,
                                             Certificate,
                                             Chain,
                                             [ Server.Target.FullName, Server.Zone.FullName ],
                                             new DANELog(logger))
                       ? TLSValidationResult.Success()
                       : TLSValidationResult.Failed($"DANE: the certificate of {Server} matches none of its TLSA records");

        }

        #endregion

        #region (private class) DANELog

        /// <summary>
        /// The DANE code's log, written to the watcher's.
        /// </summary>
        private sealed class DANELog(ILogger Logger) : SMTP.ILogger
        {
            public void Log(SMTP.LogLevel level, String message)
                => Logger.Log(level switch {
                                  SMTP.LogLevel.Debug    => LogLevel.Debug,
                                  SMTP.LogLevel.Info     => LogLevel.Information,
                                  SMTP.LogLevel.Warning  => LogLevel.Warning,
                                  _                      => LogLevel.Error
                              },
                              "{Message}",
                              message);
        }

        #endregion

        #region (private static) IsTurnedDown(Subscription)

        /// <summary>
        /// Whether the server answered the subscription with an error: not a session
        /// that was lost, which its push client mends on its own.
        /// </summary>
        private static Boolean IsTurnedDown(DNSPushSubscription Subscription)

            => Subscription.State        == DNSPushSubscriptionStates.Waiting &&
               Subscription.ResponseCode is DNSResponseCodes responseCode    &&
               responseCode              != DNSResponseCodes.NoError;

        #endregion

        #region (private) NotBefore(RetryAt)

        private Int64 NotBefore(DateTimeOffset? RetryAt)
        {

            var delay = RetryAt.HasValue
                            ? RetryAt.Value - Timestamp.Now
                            : RetryDelay;

            if (delay < TimeSpan.Zero)
                delay = TimeSpan.Zero;

            return Environment.TickCount64 + (Int64) delay.TotalMilliseconds;

        }

        #endregion

        #region (private static) KeyOf(Server)

        private static String KeyOf(DNSPushServer Server)

            => $"{Server.Service}|{ZoneDenialOfExistence.Normalize(Server.Target.FullName)}|{Server.Port}";

        private static String KeyOf(DNSServerConfig NameServer)

            => $"NameServer|{NameServer}";

        private static String KeyOf(DNSServerConfig  NameServer,
                                    IPPort           PushPort)

            => $"PushPort|{NameServer}|{PushPort}";

        #endregion


        #region (internal) EndAsync(Watch)

        internal async Task EndAsync(DNSPushWatch Watch)
        {

            lock (watches)
            {
                if (watches.TryGetValue(Watch.Key, out var known) && ReferenceEquals(known, Watch))
                    watches.Remove(Watch.Key);
            }

            await Watch.lifetime.CancelAsync().ConfigureAwait(false);

            try
            {
                await Watch.loop.ConfigureAwait(false);
            }
            catch (Exception e)
            {
                logger.LogDebug(e, "The task of DNS Push watch {Watch} ended with an exception", Watch);
            }

            if (Watch.subscription is not null)
                await DropSubscriptionAsync(Watch, null).ConfigureAwait(false);

            lock (Watch.Sync)
                Watch.mode = DNSPushWatchModes.Ended;

            Watch.started.TrySetResult();

        }

        #endregion

        #region (IDNSPushAnswers) TryAnswer(Name, Type, RecursionDesired, Timeout, Runtime, out Answer)

        Boolean IDNSPushAnswers.TryAnswer(DNSServiceName                    Name,
                                          DNSResourceRecordTypes            Type,
                                          Boolean                           RecursionDesired,
                                          TimeSpan                          Timeout,
                                          TimeSpan                          Runtime,
                                          [NotNullWhen(true)] out DNSInfo?  Answer)
        {

            Answer = null;

            if (!AnswerQueries || Type == DNSResourceRecordTypes.Any)
                return false;

            DNSPushWatch? watch;

            lock (watches)
            {
                if (!watches.TryGetValue(DNSPushWatch.KeyOf(Name, Type, DNSQueryClasses.IN),  out watch) &&
                    !watches.TryGetValue(DNSPushWatch.KeyOf(Name, Type, DNSQueryClasses.ANY), out watch))
                {
                    return false;
                }
            }

            IDNSResourceRecord[] records;
            DNSPushServer?       server;
            DNSServerConfig?     nameServer;

            lock (watch.Sync)
            {

                // Records pushed until a session ended that nobody answered for since:
                // they age, and answer with what is left of their TTL until it ran out.
                if (watch.agingFrom is DNSServerConfig agingFrom)
                {

                    var now    = Environment.TickCount64;
                    var aging  = watch.records.Values.
                                     Where (entry => entry.Record.Class == DNSQueryClasses.IN && entry.ExpiresAt > now).
                                     Select(entry => ADNSResourceRecord.WithTimeToLive(entry.Record, TimeSpan.FromMilliseconds(entry.ExpiresAt!.Value - now))).
                                     ToArray();

                    if (aging.Length == 0)
                        return false;

                    Answer = new DNSInfo(
                                 Origin:                 agingFrom,
                                 QueryId:                0,
                                 IsAuthoritativeAnswer:  false,
                                 IsTruncated:            false,
                                 RecursionDesired:       RecursionDesired,
                                 RecursionAvailable:     false,
                                 ResponseCode:           DNSResponseCodes.NoError,
                                 Answers:                aging,
                                 Authorities:            [],
                                 AdditionalRecords:      [],
                                 IsValid:                true,
                                 IsTimeout:              false,
                                 Timeout:                Timeout,
                                 Runtime:                Runtime
                             );

                    return true;

                }

                // Not what was polled before the first PUSH either.
                if (watch.mode != DNSPushWatchModes.Pushed || !watch.pushedYet)
                    return false;

                records = [ .. watch.records.Values.
                                   Select(entry => entry.Record).
                                   Where (record => record.Class == DNSQueryClasses.IN) ];

                server      = watch.subscribedAt;
                nameServer  = watch.subscribedAtNameServer;

            }

            var origin = server is not null
                             ? new DNSServerConfig(server.Target,
                                                   server.Port,
                                                   server.Service == DNSPushServices.SSH ? DNSTransport.SSH : DNSTransport.TLS)
                             : nameServer;

            // An alias is the resolver's to follow, and a name without records may as
            // well not exist: neither is told from here.
            if (records.Length == 0 || origin is null || records.Any(record => record.Type == DNSResourceRecordTypes.CNAME))
                return false;

            Answer = new DNSInfo(
                         Origin:                 origin,
                         QueryId:                0,
                         IsAuthoritativeAnswer:  false,
                         IsTruncated:            false,
                         RecursionDesired:       RecursionDesired,
                         RecursionAvailable:     false,
                         ResponseCode:           DNSResponseCodes.NoError,
                         Answers:                records,
                         Authorities:            [],
                         AdditionalRecords:      [],
                         IsValid:                true,
                         IsTimeout:              false,
                         Timeout:                Timeout,
                         Runtime:                Runtime
                     );

            return true;

        }

        #endregion


        #region DisposeAsync()

        /// <summary>
        /// End every watch, and every session with a push server. The DNS client is
        /// answered by its servers and its cache again.
        /// </summary>
        public async ValueTask DisposeAsync()
        {

            DNSPushWatch[] all;

            lock (watches)
            {

                if (disposed)
                    return;

                disposed = true;
                all      = [ .. watches.Values ];

            }

            resolver.DetachPush(this);

            lock (followed)
            {
                foreach (var dso in followed)
                    dso.Reconnected -= Reconsider;
                followed.Clear();
            }

            foreach (var watch in all)
                await EndAsync(watch).ConfigureAwait(false);

            Session[] left;

            lock (sessions)
            {
                left = [ .. sessions.Values ];
                sessions.Clear();
            }

            foreach (var session in left)
            {
                await session.Push.DisposeAsync().       ConfigureAwait(false);
                await session.CloseTransportAsync().     ConfigureAwait(false);
            }

        }

        #endregion

        #region (override) ToString()

        /// <inheritdoc/>
        public override String ToString()
            => $"DNS Push watcher: {Watches.Count} watch(es), {Sessions} session(s)";

        #endregion

    }

}
