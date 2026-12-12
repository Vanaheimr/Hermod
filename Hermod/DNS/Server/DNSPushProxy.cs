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

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// A push proxy passed a change of a name upstream on to its subscribers.
    /// </summary>
    /// <param name="Timestamp">When.</param>
    /// <param name="Proxy">The proxy.</param>
    /// <param name="Name">The name.</param>
    /// <param name="Type">The record type.</param>
    /// <param name="Changes">What changed.</param>
    /// <param name="Subscribers">How many subscribers the change concerned, and was pushed to.</param>
    public delegate Task OnDNSPushProxyPassedOnDelegate(DateTimeOffset          Timestamp,
                                                        DNSPushProxy            Proxy,
                                                        DNSServiceName          Name,
                                                        DNSResourceRecordTypes  Type,
                                                        DNSPushChanges          Changes,
                                                        Int32                   Subscribers);


    /// <summary>
    /// A name and type a push proxy watches upstream, as it stands now - what a Local
    /// Controller says of the names it holds for its stations ("DNS Push in Operation",
    /// section 5.2, DNSProxiedSubscription).
    /// </summary>
    /// <param name="Name">The name.</param>
    /// <param name="Type">The record type.</param>
    /// <param name="Subscribers">How many subscribers it has now; none while it lingers.</param>
    /// <param name="Mode">How it is watched upstream: Starting until upstream first answered, then Pushed or Polling.</param>
    /// <param name="NameServer">Where it is subscribed, where it is pushed by one of the DNS client's own name servers.</param>
    /// <param name="LastChange">When a change of it last came from upstream - its first records included.</param>
    public sealed record DNSPushProxyUpstream(DNSServiceName          Name,
                                              DNSResourceRecordTypes  Type,
                                              Int32                   Subscribers,
                                              DNSPushWatchModes       Mode,
                                              DNSServerConfig?        NameServer,
                                              DateTimeOffset?         LastChange);


    /// <summary>
    /// Keeps the subscribers of a DNS server up to date about names outside its own
    /// zone (DNS Push for OCPP, section 5.3): one watch upstream per name and type,
    /// for all of them together - pushed where a push server of the name's zone
    /// takes the subscription, asked for again at the end of the TTL where none
    /// does -, and every change it brings pushed on to each of them.
    /// </summary>
    /// <remarks>
    /// <para>
    /// This goes beyond RFC 8765, which has a client subscribe at the zone's own
    /// push server. It lets a client that cannot reach that server - a charging
    /// station in a private network - have push at all, and makes the polling of
    /// many clients the polling of one proxy.
    /// </para>
    /// <para>
    /// <b>What a new subscriber gets</b> is what the proxy has at once: the
    /// server answers the SUBSCRIBE without waiting for upstream, and a name the
    /// proxy has not watched before gets its records in a PUSH as soon as upstream
    /// answers. Records the proxy asked for have their TTL counted down from
    /// when it got them, so that a subscriber that loses its session keeps them
    /// as long as it may; pushed records keep theirs (RFC 8765 §6.3.1).
    /// </para>
    /// <para>
    /// <b>When upstream does not answer</b> the proxy pushes nothing: no news is
    /// no change. Its subscribers keep their records while their subscription
    /// lasts.
    /// </para>
    /// <para>
    /// <b>Its watches</b> are the watcher's like any other: the name and type the
    /// proxy watches cannot be watched by anyone else on the same watcher. A
    /// watch ends when its name has had no subscriber for <see cref="Linger"/>:
    /// a station that lost its session and subscribes again finds the records
    /// still there, and the proxy does not subscribe upstream anew.
    /// </para>
    /// </remarks>
    public sealed class DNSPushProxy : IAsyncDisposable
    {

        #region Events

        /// <summary>
        /// A change of a name upstream was passed on: told after the subscribers
        /// were, with how many of them it concerned (DNS Push for OCPP, section 5.4).
        /// Not waited for.
        /// </summary>
        public event OnDNSPushProxyPassedOnDelegate?  OnPassedOn;

        #endregion

        #region (private) class Upstream

        /// <summary>
        /// One name and type watched upstream, and its subscribers.
        /// </summary>
        private sealed class Upstream(String                  Key,
                                      DNSServiceName          Name,
                                      DNSResourceRecordTypes  Type)
        {

            public String                  Key    { get; } = Key;
            public DNSServiceName          Name   { get; } = Name;
            public DNSResourceRecordTypes  Type   { get; } = Type;

            public readonly Lock           Sync   = new ();

            // Under Sync: the records as they came, with when they did, and who
            // is told of their changes.
            public readonly Dictionary<String, (IDNSResourceRecord Record, Int64 ReceivedAt)>  Records  = [];
            public readonly List<Subscriber>                                                    Feeds    = [];
            public          Boolean                                                             Pushed;
            public          DateTimeOffset?                                                     LastChange;

            // Under the proxy's lock.
            public Int32          Users;
            public Int64          Idle;      // counts the times Users fell to 0
            public Task           Started  = Task.CompletedTask;
            public Task?          Ended;

            // Set once Started is done.
            public DNSPushWatch?  Watch;

        }

        private sealed record Subscriber(Action<DNSZoneChangeSet>            OnChange,
                                         Func<IDNSResourceRecord, Boolean>?  Filter);

        #endregion

        #region (private) class NameFeed

        /// <summary>
        /// What a push session subscribes to for one name and type.
        /// </summary>
        private sealed class NameFeed(DNSPushProxy            Proxy,
                                      DNSServiceName          Name,
                                      DNSResourceRecordTypes  Type) : IDNSZoneChangeNotifier
        {

            public Int64 Revision
                => Proxy.Revision;

            public DNSZoneSubscription Subscribe(Action<DNSZoneChangeSet>            OnChange,
                                                 Func<IDNSResourceRecord, Boolean>?  Filter = null)

                => Proxy.Subscribe(Name, Type, OnChange, Filter);

        }

        #endregion

        #region Data

        private readonly Lock                            sync       = new ();
        private readonly Dictionary<String, Upstream>    upstreams  = [];
        private readonly Dictionary<String, Upstream>    ending     = [];
        private readonly CancellationTokenSource         lifetime   = new ();
        private readonly ILogger                         logger;
        private          TimeSpan                        linger;
        private          Int64                           revision;
        private          Boolean                         disposed;

        #endregion

        #region Properties

        /// <summary>
        /// What watches the names upstream: its discovery, its services and their
        /// authentication, and its polling are the proxy's.
        /// </summary>
        public DNSPushWatcher  Watcher    { get; }

        /// <summary>
        /// How long a name is still watched upstream after its last subscriber
        /// left; zero ends its watch at once. 30 seconds by default. A change
        /// applies to the names that lose their last subscriber afterwards.
        /// </summary>
        public TimeSpan        Linger
        {
            get
            {
                lock (sync)
                    return linger;
            }
            set
            {
                ArgumentOutOfRangeException.ThrowIfLessThan(value, TimeSpan.Zero);
                lock (sync)
                    linger = value;
            }
        }

        /// <summary>
        /// The default of <see cref="Linger"/>.
        /// </summary>
        public static readonly TimeSpan DefaultLinger = TimeSpan.FromSeconds(30);

        /// <summary>
        /// How many names and types are watched upstream now: for subscribers,
        /// or for <see cref="Linger"/> after their last one left.
        /// </summary>
        public Int32           Names
        {
            get
            {
                lock (sync)
                    return upstreams.Count;
            }
        }

        /// <summary>
        /// The names and types watched upstream now, with how many subscribers each has
        /// and how it is watched - those that linger without a subscriber included.
        /// </summary>
        public IReadOnlyList<DNSPushProxyUpstream> Upstreams
        {
            get
            {

                (Upstream Upstream, Int32 Users)[] all;

                lock (sync)
                    all = [ .. upstreams.Values.Select(upstream => (upstream, upstream.Users)) ];

                var list = new List<DNSPushProxyUpstream>(all.Length);

                foreach (var (upstream, users) in all)
                {

                    DateTimeOffset? lastChange;

                    lock (upstream.Sync)
                        lastChange = upstream.LastChange;

                    var watch = upstream.Watch;

                    list.Add(new DNSPushProxyUpstream(upstream.Name,
                                                      upstream.Type,
                                                      users,
                                                      watch?.Mode ?? DNSPushWatchModes.Starting,
                                                      watch?.NameServer,
                                                      lastChange));

                }

                return list;

            }
        }

        /// <summary>
        /// How many subscribers a name and type has now.
        /// </summary>
        internal Int32 SubscribersOf(DNSServiceName          Name,
                                     DNSResourceRecordTypes  Type)
        {

            Upstream? upstream;

            lock (sync)
                upstreams.TryGetValue(DNSPushWatch.KeyOf(Name, Type, DNSQueryClasses.IN), out upstream);

            if (upstream is null)
                return 0;

            lock (upstream.Sync)
                return upstream.Feeds.Count;

        }

        /// <summary>
        /// Counts the changes the proxy passed on.
        /// </summary>
        public Int64           Revision
            => Interlocked.Read(ref revision);

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a push proxy that watches names upstream with the given watcher.
        /// </summary>
        /// <param name="Watcher">Watches the names upstream; the caller's to dispose of, after the proxy.</param>
        /// <param name="Linger">How long a name is still watched after its last subscriber left; <see cref="DefaultLinger"/> when none is given.</param>
        /// <param name="Logger">An optional logger.</param>
        public DNSPushProxy(DNSPushWatcher          Watcher,
                            TimeSpan?               Linger   = null,
                            ILogger<DNSPushProxy>?  Logger   = null)
        {

            ArgumentNullException.ThrowIfNull(Watcher);

            if (Linger is TimeSpan given)
                ArgumentOutOfRangeException.ThrowIfLessThan(given, TimeSpan.Zero, nameof(Linger));

            this.Watcher  = Watcher;
            this.linger   = Linger ?? DefaultLinger;
            this.logger   = (ILogger?) Logger ?? NullLogger.Instance;

        }

        #endregion


        #region FeedOf(Name, Type)

        /// <summary>
        /// What a push session subscribes to for a name and type (of the Internet
        /// class): the records the proxy has of it, and their changes.
        /// </summary>
        /// <remarks>
        /// Also for whoever runs the proxy and wants a name of its own watched: its
        /// <see cref="DNSPushWatcher"/> holds one watch per name and type, and a second
        /// one beside the proxy's would be refused. A subscription to the feed keeps the
        /// name watched upstream, and the DNS client answered from what is pushed, as
        /// one of a push session does.
        /// </remarks>
        public IDNSZoneChangeNotifier FeedOf(DNSServiceName          Name,
                                               DNSResourceRecordTypes  Type)

            => new NameFeed(this, Name, Type);

        #endregion

        #region (private) Subscribe(Name, Type, OnChange, Filter)

        private DNSZoneSubscription Subscribe(DNSServiceName                      Name,
                                              DNSResourceRecordTypes              Type,
                                              Action<DNSZoneChangeSet>            OnChange,
                                              Func<IDNSResourceRecord, Boolean>?  Filter)
        {

            var key = DNSPushWatch.KeyOf(Name, Type, DNSQueryClasses.IN);

            Upstream upstream;

            lock (sync)
            {

                ObjectDisposedException.ThrowIf(disposed, this);

                if (!upstreams.TryGetValue(key, out var known))
                {

                    known           = new Upstream(key, Name, Type);
                    upstreams[key]  = known;

                    // The watch of the last subscriber may still be ending: the
                    // watcher takes a name once at a time.
                    var previous    = ending.TryGetValue(key, out var gone) ? gone.Ended : null;
                    var fresh       = known;

                    known.Started   = Task.Run(() => StartAsync(fresh, previous));

                }

                upstream = known;
                upstream.Users++;

            }

            var subscriber = new Subscriber(OnChange, Filter);

            IDNSResourceRecord[] snapshot;
            Int64                at;

            lock (upstream.Sync)
            {

                upstream.Feeds.Add(subscriber);

                var now   = Environment.TickCount64;

                snapshot  = [ .. upstream.Records.Values.
                                  Select(entry => upstream.Pushed
                                                      ? entry.Record
                                                      : CountedDown(entry.Record, now - entry.ReceivedAt)).
                                  Where (record => Filter is null || Filter(record)) ];

                at        = Revision;

            }

            return new DNSZoneSubscription(at,
                                           snapshot,
                                           _ => {

                                               lock (upstream.Sync)
                                                   upstream.Feeds.Remove(subscriber);

                                               Release(upstream);

                                           });

        }

        #endregion

        #region (private) StartAsync(Upstream, Previous)

        private async Task StartAsync(Upstream  Upstream,
                                      Task?     Previous)
        {

            try
            {

                if (Previous is not null)
                    await Previous.ConfigureAwait(false);

                Upstream.Watch = await Watcher.WatchAsync(
                                           Upstream.Name,
                                           Upstream.Type,
                                           DNSQueryClasses.IN,
                                           OnChanges:           (watch, changes) => {
                                                                    PassOn(Upstream, watch, changes);
                                                                    return Task.CompletedTask;
                                                                },
                                           AgesWhenUnanswered:  false,
                                           CancellationToken:   lifetime.Token
                                       ).ConfigureAwait(false);

                logger.LogInformation("DNS Push proxy watches {Name} {Type} upstream: {Mode}", Upstream.Name, Upstream.Type, Upstream.Watch.Mode);

            }
            catch (OperationCanceledException) when (lifetime.IsCancellationRequested)
            { }
            catch (Exception e)
            {
                logger.LogError(e, "DNS Push proxy could not watch {Name} {Type} upstream", Upstream.Name, Upstream.Type);
            }

        }

        #endregion

        #region (private) PassOn(Upstream, Watch, Changes)

        /// <summary>
        /// On the watch's task: keep the records, and tell every subscriber of what
        /// concerns it. The push sessions only queue what they are told.
        /// </summary>
        private void PassOn(Upstream        Upstream,
                            DNSPushWatch    Watch,
                            DNSPushChanges  Changes)
        {

            Int32 reached = 0;

            lock (Upstream.Sync)
            {

                var now = Environment.TickCount64;

                Upstream.Pushed      = Watch.Mode == DNSPushWatchModes.Pushed;
                Upstream.LastChange  = Timestamp.Now;

                foreach (var record in Changes.Removed)
                    Upstream.Records.Remove(DNSZoneRecordIdentity.Of(record));

                foreach (var record in Changes.Added)
                    Upstream.Records[DNSZoneRecordIdentity.Of(record)] = (record, now);

                var changeSet = new DNSZoneChangeSet(Interlocked.Increment(ref revision), Changes.Added, Changes.Removed);

                foreach (var subscriber in Upstream.Feeds)
                {

                    var theirs = subscriber.Filter is null
                                     ? changeSet
                                     : changeSet.Where(subscriber.Filter);

                    if (theirs.IsEmpty)
                        continue;

                    subscriber.OnChange(theirs);
                    reached++;

                }

            }

            logger.LogInformation("DNS Push proxy: {Name} {Type} changed upstream ({Added} added, {Removed} removed), pushed to {Subscribers} subscriber(s)",
                                  Upstream.Name, Upstream.Type, Changes.Added.Count, Changes.Removed.Count, reached);

            if (OnPassedOn is OnDNSPushProxyPassedOnDelegate handlers)
            {

                var at = Timestamp.Now;

                foreach (var handler in handlers.GetInvocationList().Cast<OnDNSPushProxyPassedOnDelegate>())
                    _ = TellAsync(handler, at, Upstream.Name, Upstream.Type, Changes, reached);

            }

        }

        private async Task TellAsync(OnDNSPushProxyPassedOnDelegate  Handler,
                                     DateTimeOffset                  Timestamp,
                                     DNSServiceName                  Name,
                                     DNSResourceRecordTypes          Type,
                                     DNSPushChanges                  Changes,
                                     Int32                           Subscribers)
        {
            try
            {
                await Handler(Timestamp, this, Name, Type, Changes, Subscribers).ConfigureAwait(false);
            }
            catch (Exception e)
            {
                logger.LogError(e, "DNS Push proxy: {Handler} failed on a change of {Name} {Type}", nameof(OnPassedOn), Name, Type);
            }
        }

        #endregion

        #region (private) Release(Upstream)

        /// <summary>
        /// A subscriber is gone; the last one ends the watch - at once, or when
        /// no new one came for <see cref="Linger"/>.
        /// </summary>
        private void Release(Upstream Upstream)
        {

            lock (sync)
            {

                if (--Upstream.Users > 0)
                    return;

                if (!disposed && linger > TimeSpan.Zero)
                {

                    var idle   = ++Upstream.Idle;
                    var delay  = linger;
                    var token  = lifetime.Token;

                    _ = Task.Run(() => LingerAsync(Upstream, idle, delay, token));

                    return;

                }

                End(Upstream);

            }

        }

        #endregion

        #region (private) LingerAsync(Upstream, Idle, Delay, CancellationToken)

        /// <summary>
        /// End the watch unless a subscriber came within the delay.
        /// </summary>
        private async Task LingerAsync(Upstream           Upstream,
                                       Int64              Idle,
                                       TimeSpan           Delay,
                                       CancellationToken  CancellationToken)
        {

            try
            {
                await Task.Delay(Delay, CancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // The proxy is disposed: it ends its watches itself.
                return;
            }

            lock (sync)
            {

                // A subscriber came - and maybe left again, then a later delay decides.
                if (disposed || Upstream.Users > 0 || Upstream.Idle != Idle)
                    return;

                End(Upstream);

            }

        }

        #endregion

        #region (private) End(Upstream)

        /// <summary>
        /// Under the proxy's lock: forget the name, and end its watch.
        /// </summary>
        private void End(Upstream Upstream)
        {

            if (upstreams.TryGetValue(Upstream.Key, out var current) && current == Upstream)
                upstreams.Remove(Upstream.Key);

            // A disposed proxy ends its watches itself.
            if (disposed)
                return;

            ending[Upstream.Key] = Upstream;
            Upstream.Ended       = Task.Run(() => EndAsync(Upstream));

        }

        #endregion

        #region (private) EndAsync(Upstream)

        private async Task EndAsync(Upstream Upstream)
        {

            try
            {

                await Upstream.Started.ConfigureAwait(false);

                if (Upstream.Watch is DNSPushWatch watch)
                {
                    await watch.DisposeAsync().ConfigureAwait(false);
                    logger.LogInformation("DNS Push proxy no longer watches {Name} {Type}: no subscriber left", Upstream.Name, Upstream.Type);
                }

            }
            catch (Exception e)
            {
                logger.LogWarning(e, "DNS Push proxy could not end its watch of {Name} {Type}", Upstream.Name, Upstream.Type);
            }
            finally
            {
                lock (sync)
                {
                    if (ending.TryGetValue(Upstream.Key, out var current) && current == Upstream)
                        ending.Remove(Upstream.Key);
                }
            }

        }

        #endregion

        #region (private static) CountedDown(Record, Elapsed)

        /// <summary>
        /// A record with what is left of its TTL after the given milliseconds.
        /// </summary>
        private static IDNSResourceRecord CountedDown(IDNSResourceRecord  Record,
                                                      Int64               Elapsed)
        {

            var left = Math.Max(0, (Int64) Record.TimeToLive.TotalSeconds - Elapsed / 1000);

            return ADNSResourceRecord.WithTimeToLive(Record, TimeSpan.FromSeconds(left));

        }

        #endregion


        #region DisposeAsync()

        /// <summary>
        /// End every watch upstream. Subscribers are told nothing more; the server
        /// should be stopped first.
        /// </summary>
        public async ValueTask DisposeAsync()
        {

            Upstream[] all;

            lock (sync)
            {

                if (disposed)
                    return;

                disposed  = true;
                all       = [ .. upstreams.Values, .. ending.Values ];

                upstreams.Clear();

            }

            await lifetime.CancelAsync().ConfigureAwait(false);

            foreach (var upstream in all)
            {

                try
                {

                    await upstream.Started.ConfigureAwait(false);

                    if (upstream.Ended is not null)
                        await upstream.Ended.ConfigureAwait(false);

                    else if (upstream.Watch is DNSPushWatch watch)
                        await watch.DisposeAsync().ConfigureAwait(false);

                }
                catch (Exception e)
                {
                    logger.LogWarning(e, "DNS Push proxy could not end its watch of {Name} {Type}", upstream.Name, upstream.Type);
                }

            }

            lifetime.Dispose();

        }

        #endregion


        #region (override) ToString()

        /// <inheritdoc/>
        public override String ToString()

            => $"DNS Push proxy, {Names} name(s) watched upstream";

        #endregion

    }

}
