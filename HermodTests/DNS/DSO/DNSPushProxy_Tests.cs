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

using System.Diagnostics;
using System.Threading.Channels;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

using static org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DSO.DNSPushWatcher_Tests;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DSO
{

    /// <summary>
    /// The push proxy of a Local Controller (DNS Push for OCPP, section 5.3): stations
    /// subscribe at it to names outside its own zone, and it watches each name once
    /// upstream - subscribed at the zone's push server, or asked for again at the end
    /// of the TTL - and pushes every change on.
    /// </summary>
    /// <remarks>
    /// The Local Controller is a DNS server whose forwarding handler asks the resolver
    /// of <see cref="DNSPushWatcher_Tests"/> further up, with a zone of its own,
    /// lc.test. Its stations subscribe over plain TCP.
    /// </remarks>
    [TestFixture]
    public class DNSPushProxy_Tests
    {

        #region Helpers

        private static readonly DNSServiceName Own = DNSServiceName.Parse("own.lc.test.");

        private static InMemoryDNSZone OwnZone()

            => new InMemoryDNSZone().
                   Add(new SOA(
                           DomainName.        Parse("lc.test."),
                           DNSQueryClasses.IN,
                           TimeSpan.          FromHours(1),
                           DomainName.        Parse("ns.lc.test."),
                           SimpleEMailAddress.Parse("hostmaster@lc.test"),
                           1,
                           TimeSpan.          FromHours(1),
                           TimeSpan.          FromMinutes(15),
                           TimeSpan.          FromDays(7),
                           TimeSpan.          FromSeconds(1)
                       )).
                   Add(AnA(Own, "10.0.0.1"));

        /// <summary>
        /// A Local Controller: its zone, its server for the stations, and its proxy.
        /// </summary>
        private sealed class LocalController : IAsyncDisposable
        {

            public required InMemoryDNSZone  Zone     { get; init; }
            public required DNSServer        Server   { get; init; }
            public required DNSPushWatcher   Watcher  { get; init; }
            public required DNSPushProxy     Proxy    { get; init; }

            public DNSTCPClient Station()

                => new (IPv4Address.Localhost,
                        Port:          Server.ActiveTCPUnicastSocket!.Value.Port,
                        QueryTimeout:  Wait);

            public async ValueTask DisposeAsync()
            {
                await Server.Stop();
                await Proxy.  DisposeAsync();
                await Watcher.DisposeAsync();
            }

        }

        private static async Task<LocalController> StartLocalController(DNSClient  Upstream,
                                                                        Boolean    WithProxy   = true,
                                                                        TimeSpan?  Linger      = null)
        {

            var zone     = OwnZone();
            var watcher  = new DNSPushWatcher(Upstream) { CertificateValidator = NameOnly, ConnectTimeout = Patience };
            var proxy    = new DNSPushProxy(watcher, Linger);

            var server   = new DNSServer(
                               new ForwardingDNSRequestHandler(Upstream, new AuthoritativeDNSRequestHandler(zone)),
                               new DNSServerOptions {
                                   EnableUDPUnicast    = false,
                                   EnableUDPMulticast  = false,
                                   TCPUnicastSocket    = new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                                   DNSPushOverTCP      = true,
                                   DNSPushProxy        = WithProxy ? proxy : null
                               }
                           );

            await server.Start();

            return new LocalController {
                       Zone     = zone,
                       Server   = server,
                       Watcher  = watcher,
                       Proxy    = proxy
                   };

        }

        /// <summary>
        /// A station: its connection to the Local Controller, and its push client.
        /// </summary>
        private sealed class Station(DNSTCPClient Client) : IAsyncDisposable
        {

            public DNSTCPClient   Client  { get; } = Client;
            public DNSPushClient  Push    { get; } = new (Client);

            public async ValueTask DisposeAsync()
            {
                await Push.  DisposeAsync();
                await Client.DisposeAsync();
            }

        }

        /// <summary>
        /// What the handlers of a subscription were told, in order.
        /// </summary>
        private sealed class Told
        {

            private readonly Channel<DNSPushChanges> changes = Channel.CreateUnbounded<DNSPushChanges>();

            public Task Handler(DNSPushSubscription Subscription, DNSPushChanges Changes)
            {
                changes.Writer.TryWrite(Changes);
                return Task.CompletedTask;
            }

            public async Task<(String[] Added, String[] Removed)> Next(TimeSpan? Within = null)
            {
                var next = await changes.Reader.ReadAsync().AsTask().WaitAsync(Within ?? Wait);
                return (Addresses(next.Added), Addresses(next.Removed));
            }

            public async Task Nothing(TimeSpan For, String Because)
            {

                await Task.Delay(For);

                if (changes.Reader.TryRead(out var unexpected))
                    Assert.Fail($"{Because}, but was told: +[{String.Join(", ", Addresses(unexpected.Added))}] -[{String.Join(", ", Addresses(unexpected.Removed))}]");

            }

        }

        /// <summary>
        /// A name server's zone that counts the queries for the A records of api.example.test.
        /// </summary>
        private sealed class CountingZone(InMemoryDNSZone Zone) : IDNSZoneStore
        {

            private Int32 asked;

            public InMemoryDNSZone Zone   { get; } = Zone;

            public Int32           Asked  => Volatile.Read(ref asked);

            public Task<DNSZoneLookupResult> Lookup(DNSQuestion Question, Boolean DNSSECOK = false, CancellationToken CancellationToken = default)
            {

                if (Question.QueryType == DNSResourceRecordTypes.A &&
                    Question.DomainName.FullName.Equals(Api.FullName, StringComparison.OrdinalIgnoreCase))
                {
                    Interlocked.Increment(ref asked);
                }

                return Zone.Lookup(Question, DNSSECOK, CancellationToken);

            }

        }

        #endregion


        #region Upstream: polled or pushed

        [Test]
        public async Task AStation_IsPushed_WhatTheProxyAsksForUpstream_AtTheEndOfTheTTL()
        {

            await using var setup  = await Start(PublishSRV: false);

            setup.NameZone.Set(AnA(Api, "127.0.0.42", TTLSeconds: 1));

            await using var lc       = await StartLocalController(setup.Resolver);
            await using var station  = new Station(lc.Station());

            var told          = new Told();
            var subscription  = await station.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            Assert.That(subscription.State,         Is.EqualTo(DNSPushSubscriptionStates.Subscribed), "a name outside the Local Controller's zone");
            Assert.That((await told.Next()).Added,  Is.EqualTo(new[] { "127.0.0.42" }));

            setup.NameZone.Add(AnA(Api, "127.0.0.45", TTLSeconds: 1));

            Assert.That((await told.Next()).Added,  Is.EqualTo(new[] { "127.0.0.45" }), "asked for again upstream, and pushed on");

            setup.NameZone.Set(AnA(Api, "127.0.0.45", TTLSeconds: 1));

            Assert.That((await told.Next()).Removed, Is.EqualTo(new[] { "127.0.0.42" }));

            Assert.That(lc.Proxy.Names,                  Is.EqualTo(1));
            Assert.That(lc.Watcher.Watches.Single().Mode, Is.EqualTo(DNSPushWatchModes.Polling));

        }

        [Test]
        public async Task EveryChangePassedOn_IsTold_WithTheStationsItReached()
        {

            await using var setup  = await Start(PublishSRV: false);

            setup.NameZone.Set(AnA(Api, "127.0.0.42", TTLSeconds: 1));

            await using var lc     = await StartLocalController(setup.Resolver);

            var passed = new System.Collections.Concurrent.ConcurrentQueue<(String Name, DNSResourceRecordTypes Type, Int32 Added, Int32 Removed, Int32 Subscribers)>();

            lc.Proxy.OnPassedOn += (_, proxy, name, type, changes, subscribers) => {
                                       Assert.That(proxy, Is.SameAs(lc.Proxy));
                                       passed.Enqueue((name.FullName, type, changes.Added.Count, changes.Removed.Count, subscribers));
                                       return Task.CompletedTask;
                                   };

            await using var first   = new Station(lc.Station());
            await using var second  = new Station(lc.Station());

            var toldFirst   = new Told();
            var toldSecond  = new Told();

            await first. Push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: toldFirst. Handler);
            await second.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: toldSecond.Handler);

            await toldFirst. Next();
            await toldSecond.Next();

            setup.NameZone.Add(AnA(Api, "127.0.0.45", TTLSeconds: 1));

            Assert.That((await toldFirst. Next()).Added, Is.EqualTo(new[] { "127.0.0.45" }));
            Assert.That((await toldSecond.Next()).Added, Is.EqualTo(new[] { "127.0.0.45" }));

            await Eventually(() => passed.Contains(("api.example.test.", DNSResourceRecordTypes.A, 1, 0, 2)),
                             "the change was not told with the two stations it reached: " + String.Join("; ", passed));

        }

        [Test]
        public async Task AStation_IsPushed_WhatThePushServerOfTheZonePushes()
        {

            await using var setup    = await Start();
            await using var lc       = await StartLocalController(setup.Resolver);
            await using var station  = new Station(lc.Station());

            var told          = new Told();
            var subscription  = await station.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            Assert.That((await told.Next()).Added,  Is.EqualTo(new[] { "127.0.0.42" }));

            // Changed where only push sees it.
            setup.PushZone.Add(AnA(Api, "127.0.0.45"));

            Assert.That((await told.Next(TimeSpan.FromSeconds(2))).Added, Is.EqualTo(new[] { "127.0.0.45" }), "pushed through");

            Assert.That(lc.Watcher.Watches.Single().Mode, Is.EqualTo(DNSPushWatchModes.Pushed));
            Assert.That(lc.Watcher.Sessions,              Is.EqualTo(1));

        }

        [Test]
        public async Task AStationsWatcher_SubscribesAtItsLocalController_OnItsDNSOverTLSConnection()
        {

            await using var setup  = await Start();

            var certificate  = CertificateFor("lc.test");
            var lcWatcher    = new DNSPushWatcher(setup.Resolver) { CertificateValidator = NameOnly, ConnectTimeout = Patience };
            var proxy        = new DNSPushProxy(lcWatcher);

            var lc           = new DNSServer(
                                   new ForwardingDNSRequestHandler(setup.Resolver, new AuthoritativeDNSRequestHandler(OwnZone())),
                                   new DNSServerOptions {
                                       EnableUDPUnicast      = false,
                                       EnableUDPMulticast    = false,
                                       EnableTCPUnicast      = false,
                                       EnableTLSUnicast      = true,
                                       TLSUnicastSocket      = new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                                       TLSServerCertificate  = certificate,
                                       EnableDNSPush         = true,
                                       DNSPushProxy          = proxy
                                   }
                               );

            await lc.Start();

            // The station: DNS over TLS to its Local Controller, and no push servers of
            // its own to look for (DNS Push for OCPP, section 3.3).
            var (station, nameServer) = OverTLS(TLSPort(lc));

            await using var _               = station;
            await using var stationWatcher  = new DNSPushWatcher(station) { Services = [] };

            try
            {

                var watch = await stationWatcher.WatchAsync(Api, DNSResourceRecordTypes.A);

                Assert.That(watch.Mode,        Is.EqualTo(DNSPushWatchModes.Pushed));
                Assert.That(watch.NameServer,  Is.EqualTo(nameServer), "at the Local Controller");

                await Eventually(() => Addresses(watch.Records).SequenceEqual([ "127.0.0.42" ]), "what the proxy has, pushed");

                // Changed where only push sees it: the zone's push server, the proxy, the station.
                setup.PushZone.Add(AnA(Api, "127.0.0.45"));

                await Eventually(() => Addresses(watch.Records).SequenceEqual([ "127.0.0.42", "127.0.0.45" ]), "pushed through to the station");

                Assert.That(Addresses((await station.Query(Api, [ DNSResourceRecordTypes.A ])).Answers),
                            Is.EqualTo(new[] { "127.0.0.42", "127.0.0.45" }),
                            "the station's DNS client is answered from what was pushed");

                Assert.That(lcWatcher.Watches.Single().Mode, Is.EqualTo(DNSPushWatchModes.Pushed), "the Local Controller is pushed upstream");

            }
            finally
            {
                await lc.Stop();
                await proxy.    DisposeAsync();
                await lcWatcher.DisposeAsync();
                certificate.Dispose();
            }

        }

        #endregion

        #region Once for all stations

        [Test]
        public async Task Upstreams_SayWhatIsWatched_ForHowManyStations()
        {

            await using var setup  = await Start(PublishSRV: false);

            setup.NameZone.Set(AnA(Api, "127.0.0.42", TTLSeconds: 1));

            await using var lc     = await StartLocalController(setup.Resolver);

            Assert.That(lc.Proxy.Upstreams, Is.Empty, "nothing is watched before a station subscribes");

            var first   = new Station(lc.Station());
            var second  = new Station(lc.Station());
            var firstGone = false;

            try
            {

                var toldFirst   = new Told();
                var toldSecond  = new Told();

                await first. Push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: toldFirst. Handler);
                await second.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: toldSecond.Handler);

                await toldFirst. Next();
                await toldSecond.Next();

                var upstream = lc.Proxy.Upstreams.Single();

                Assert.Multiple(() => {
                    Assert.That(upstream.Name.FullName,  Is.EqualTo(Api.FullName));
                    Assert.That(upstream.Type,           Is.EqualTo(DNSResourceRecordTypes.A));
                    Assert.That(upstream.Subscribers,    Is.EqualTo(2));
                    Assert.That(upstream.Mode,           Is.EqualTo(DNSPushWatchModes.Polling), "no push server of the zone: asked for at the end of the TTL");
                    Assert.That(upstream.NameServer,     Is.Null);
                    Assert.That(upstream.LastChange,     Is.Not.Null, "the first records are a change");
                });

                await first.DisposeAsync();
                firstGone = true;

                await Eventually(() => lc.Proxy.Upstreams.SingleOrDefault()?.Subscribers == 1,
                                 "a station gone is a subscriber less: " + String.Join("; ", lc.Proxy.Upstreams));

            }
            finally
            {
                if (!firstGone)
                    await first.DisposeAsync();
                await second.DisposeAsync();
            }

        }

        [Test]
        public async Task ManyStations_AreOneWatchUpstream_AskedForOncePerTTL()
        {

            var zone      = new CountingZone(NewZone(ApiTTL: 2));
            var names     = await NameServer(zone);

            try
            {

                await using var resolver  = Resolver(names);
                await using var lc        = await StartLocalController(resolver);

                // A query that fails on a loaded machine is tried again soon, not after
                // the minute of the default.
                lc.Watcher.RetryDelay = TimeSpan.FromMilliseconds(500);

                var stations  = new List<Station>();
                var told      = new List<Told>();

                try
                {

                    for (var i = 0; i < 5; i++)
                    {

                        var station = new Station(lc.Station());
                        var theirs  = new Told();

                        stations.Add(station);
                        told.    Add(theirs);

                        await station.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: theirs.Handler);

                        Assert.That((await theirs.Next()).Added, Is.EqualTo(new[] { "127.0.0.42" }), $"station {i}");

                    }

                    Assert.That(lc.Proxy.Names,            Is.EqualTo(1), "one name upstream for all");
                    Assert.That(lc.Watcher.Watches.Count,  Is.EqualTo(1));

                    // TTL 2 s: asked for again every 4 s, by the proxy alone. Five stations
                    // asking each for themselves would be five queries and more within 6 s;
                    // the proxy asks once or twice, a third time after a failed query.
                    var before = zone.Asked;
                    await Task.Delay(TimeSpan.FromSeconds(6));
                    var during = zone.Asked - before;

                    Assert.That(during, Is.AtMost(3), "once per TTL and two seconds, not once per station");

                    // And the proxy goes on asking: a change reaches every station.
                    zone.Zone.Add(AnA(Api, "127.0.0.45", 2));

                    foreach (var theirs in told)
                        Assert.That((await theirs.Next(TimeSpan.FromSeconds(20))).Added, Is.EqualTo(new[] { "127.0.0.45" }), "the change reaches every station");

                }
                finally
                {
                    foreach (var station in stations)
                        await station.DisposeAsync();
                }

            }
            finally
            {
                await names.Stop();
            }

        }

        [Test]
        public async Task TheLastStationGone_EndsTheWatchUpstream_AndTheNextStartsItAgain()
        {

            // Pushed upstream: a watch that ends closes its TLS session, which takes
            // a moment - long enough for the next subscriber to come before.
            await using var setup  = await Start();
            await using var lc     = await StartLocalController(setup.Resolver, Linger: TimeSpan.Zero);

            await using var first  = new Station(lc.Station());
            await using var second = new Station(lc.Station());

            var one  = await first. Push.SubscribeAsync(Api, DNSResourceRecordTypes.A);
            var two  = await second.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A);

            await Eventually(() => one.Records.Count == 1 && two.Records.Count == 1, "both told");

            await one.DisposeAsync();
            await Task.Delay(TimeSpan.FromMilliseconds(300));

            Assert.That(lc.Proxy.Names,                   Is.EqualTo(1), "one station still subscribed");
            Assert.That(lc.Proxy.SubscribersOf(Api, DNSResourceRecordTypes.A), Is.EqualTo(1), "the other is told nothing more");

            await two.DisposeAsync();
            await Eventually(() => lc.Proxy.Names == 0, "the last station unsubscribed");

            // At once: the watch upstream may still be ending.
            var told   = new Told();
            var three  = await first.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            Assert.That((await told.Next()).Added, Is.EqualTo(new[] { "127.0.0.42" }), "watched upstream again");

            Assert.That(lc.Proxy.Names,            Is.EqualTo(1));
            Assert.That(lc.Watcher.Watches.Count,  Is.EqualTo(1));

        }

        #endregion

        #region The linger after the last station

        [Test]
        public async Task AStationBackWithinTheLinger_FindsTheRecords_OnTheSameWatchUpstream()
        {

            await using var setup    = await Start();
            await using var lc       = await StartLocalController(setup.Resolver);
            await using var station  = new Station(lc.Station());

            var one   = await station.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A);

            await Eventually(() => one.Records.Count == 1, "told");

            var watch = lc.Watcher.Watches.Single();

            await one.DisposeAsync();
            await Eventually(() => lc.Proxy.SubscribersOf(Api, DNSResourceRecordTypes.A) == 0, "unsubscribed");
            await Task.Delay(TimeSpan.FromMilliseconds(300));

            Assert.That(lc.Proxy.Names,                    Is.EqualTo(1),  "watched on for the linger, 30 s by default");
            Assert.That(lc.Watcher.Watches.Single(),       Is.SameAs(watch));

            var told  = new Told();
            var two   = await station.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            Assert.That((await told.Next()).Added,         Is.EqualTo(new[] { "127.0.0.42" }), "what the proxy kept");
            Assert.That(lc.Watcher.Watches.Single(),       Is.SameAs(watch), "not watched upstream anew");
            Assert.That(watch.Mode,                        Is.EqualTo(DNSPushWatchModes.Pushed));

        }

        [Test]
        public async Task AStationBackWithinTheLinger_KeepsTheWatch_PastIt()
        {

            await using var setup    = await Start();
            await using var lc       = await StartLocalController(setup.Resolver, Linger: TimeSpan.FromSeconds(1));
            await using var station  = new Station(lc.Station());

            var one   = await station.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A);

            await Eventually(() => one.Records.Count == 1, "told");

            var watch = lc.Watcher.Watches.Single();

            await one.DisposeAsync();
            await Eventually(() => lc.Proxy.SubscribersOf(Api, DNSResourceRecordTypes.A) == 0, "unsubscribed");

            var told  = new Told();
            var two   = await station.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            Assert.That((await told.Next()).Added, Is.EqualTo(new[] { "127.0.0.42" }));

            await Task.Delay(TimeSpan.FromSeconds(2));

            Assert.That(lc.Proxy.Names,               Is.EqualTo(1), "the linger ends nothing while a station is subscribed");
            Assert.That(lc.Watcher.Watches.Single(),  Is.SameAs(watch));

            setup.PushZone.Add(AnA(Api, "127.0.0.43"));

            Assert.That((await told.Next()).Added,    Is.EqualTo(new[] { "127.0.0.43" }), "still pushed on");

        }

        [Test]
        public async Task NoStationForTheLinger_EndsTheWatchUpstream()
        {

            await using var setup    = await Start();
            await using var lc       = await StartLocalController(setup.Resolver, Linger: TimeSpan.FromSeconds(2));
            await using var station  = new Station(lc.Station());

            var one = await station.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A);

            await Eventually(() => one.Records.Count == 1, "told");

            await one.DisposeAsync();
            await Eventually(() => lc.Proxy.SubscribersOf(Api, DNSResourceRecordTypes.A) == 0, "unsubscribed");

            var left = Stopwatch.StartNew();

            Assert.That(lc.Proxy.Names, Is.EqualTo(1), "not at once");

            await Eventually(() => lc.Proxy.Names == 0 && lc.Watcher.Watches.Count == 0, "the linger is over");

            Assert.That(left.Elapsed, Is.GreaterThan(TimeSpan.FromSeconds(1.5)), "not before the linger is over");

        }

        [Test]
        public async Task AStationThatCameAndWentAgain_StartsTheLingerAnew()
        {

            var linger = TimeSpan.FromSeconds(3);

            await using var setup    = await Start();
            await using var lc       = await StartLocalController(setup.Resolver, Linger: linger);
            await using var station  = new Station(lc.Station());

            var one    = await station.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A);

            await Eventually(() => one.Records.Count == 1, "told");

            await one.DisposeAsync();
            await Eventually(() => lc.Proxy.SubscribersOf(Api, DNSResourceRecordTypes.A) == 0, "unsubscribed");

            var first  = Stopwatch.StartNew();

            await Task.Delay(TimeSpan.FromSeconds(1.5));

            var two    = await station.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A);
            await Eventually(() => lc.Proxy.SubscribersOf(Api, DNSResourceRecordTypes.A) == 1, "back");
            await two.DisposeAsync();
            await Eventually(() => lc.Proxy.SubscribersOf(Api, DNSResourceRecordTypes.A) == 0, "gone again");

            var second = Stopwatch.StartNew();

            // The first linger is over, the second is not. On a runner slow
            // enough that the first one ended already, there is nothing left
            // to wait for - and a negative delay is no delay Task.Delay takes.
            var rest   = linger + TimeSpan.FromSeconds(0.7) - first.Elapsed;

            if (rest > TimeSpan.Zero)
                await Task.Delay(rest);

            if (second.Elapsed >= linger - TimeSpan.FromSeconds(0.3))
                Assert.Inconclusive("too slow to tell the two lingers apart");

            Assert.That(lc.Proxy.Names, Is.EqualTo(1), "the linger of the first station ends nothing: another came since");

            await Eventually(() => lc.Proxy.Names == 0, "the second linger is over");

        }

        [Test]
        public async Task ANegativeLinger_IsRefused()
        {

            await using var setup    = await Start(PublishSRV: false);
            await using var watcher  = new DNSPushWatcher(setup.Resolver);
            await using var proxy    = new DNSPushProxy(watcher);

            Assert.That(proxy.Linger,                                                  Is.EqualTo(DNSPushProxy.DefaultLinger));
            Assert.That(() => proxy.Linger = TimeSpan.FromSeconds(-1),                 Throws.InstanceOf<ArgumentOutOfRangeException>());
            Assert.That(() => new DNSPushProxy(watcher, TimeSpan.FromSeconds(-1)),     Throws.InstanceOf<ArgumentOutOfRangeException>());

        }

        #endregion

        #region What the proxy takes, and what not

        [Test]
        public async Task TheLocalControllersOwnZone_IsNotProxied()
        {

            await using var setup    = await Start(PublishSRV: false);
            await using var lc       = await StartLocalController(setup.Resolver);
            await using var station  = new Station(lc.Station());

            var told          = new Told();
            var subscription  = await station.Push.SubscribeAsync(Own, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            Assert.That(subscription.State,         Is.EqualTo(DNSPushSubscriptionStates.Subscribed));
            Assert.That((await told.Next()).Added,  Is.EqualTo(new[] { "10.0.0.1" }));

            lc.Zone.Add(AnA(Own, "10.0.0.2"));

            Assert.That((await told.Next()).Added,  Is.EqualTo(new[] { "10.0.0.2" }), "pushed from the zone");
            Assert.That(lc.Proxy.Names,             Is.Zero);

        }

        [Test]
        public async Task OutsideTheZone_TypeANY_AndOtherClasses_AreRefused()
        {

            await using var setup    = await Start(PublishSRV: false);
            await using var lc       = await StartLocalController(setup.Resolver);
            await using var station  = new Station(lc.Station());

            var any    = await station.Push.SubscribeAsync(Api, DNSResourceRecordTypes.Any);
            var chaos  = await station.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A, DNSQueryClasses.CH);

            Assert.That(any.  ResponseCode, Is.EqualTo(DNSResponseCodes.Refused), "§5.2: it would follow every type upstream");
            Assert.That(chaos.ResponseCode, Is.EqualTo(DNSResponseCodes.Refused), "nothing but the Internet class is asked upstream");
            Assert.That(lc.Proxy.Names,     Is.Zero);

            var own = await station.Push.SubscribeAsync(Own, DNSResourceRecordTypes.Any);

            Assert.That(own.State,          Is.EqualTo(DNSPushSubscriptionStates.Subscribed), "ANY within the zone is the zone's");

        }

        [Test]
        public async Task WithoutAProxy_NamesOutsideTheZone_AreNotAuthoritative()
        {

            await using var setup    = await Start(PublishSRV: false);
            await using var lc       = await StartLocalController(setup.Resolver, WithProxy: false);
            await using var station  = new Station(lc.Station());

            var outside  = await station.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A);
            var own      = await station.Push.SubscribeAsync(Own, DNSResourceRecordTypes.A);

            Assert.That(outside.ResponseCode,  Is.EqualTo(DNSResponseCodes.NotAuthorized), "RFC 8765 §6.2.2");
            Assert.That(own.State,             Is.EqualTo(DNSPushSubscriptionStates.Subscribed), "the zone behind the forwarding handler is pushed");

        }

        #endregion

        #region TTLs, and an upstream that does not answer

        [Test]
        public async Task AnUpstreamThatDoesNotAnswer_ChangesNothing()
        {

            var nameZone = new FailingZone(NewZone(ApiTTL: 1));
            var names    = await NameServer(nameZone);

            try
            {

                await using var resolver  = Resolver(names);
                await using var lc        = await StartLocalController(resolver);
                await using var station   = new Station(lc.Station());

                var told          = new Told();
                var subscription  = await station.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

                Assert.That((await told.Next()).Added, Is.EqualTo(new[] { "127.0.0.42" }));

                // SERVFAIL from now on.
                nameZone.Failing = true;

                await told.Nothing(TimeSpan.FromSeconds(5), "§5.3: no news is no change - not even after the TTL of one second");

                Assert.That(Addresses(subscription.Records),  Is.EqualTo(new[] { "127.0.0.42" }));
                Assert.That(lc.Watcher.Watches.Single().Mode, Is.EqualTo(DNSPushWatchModes.Polling));

            }
            finally
            {
                await names.Stop();
            }

        }

        [Test]
        public async Task ALaterStation_GetsWhatIsLeftOfAnAskedForTTL()
        {

            await using var setup   = await Start(PublishSRV: false);
            await using var lc      = await StartLocalController(setup.Resolver);
            await using var early   = new Station(lc.Station());
            await using var late    = new Station(lc.Station());

            // The proxy's clock starts at its answer to the first station at the latest,
            // and what the second station is told is read at the end of its subscription
            // at the earliest: the TTL is counted down by at least the 2.2 s between the
            // two, and by at most the time from before the first subscription until the
            // second station was told - a fixed 290 s took a loaded machine more than
            // twenty seconds to fall below.
            var elapsed = System.Diagnostics.Stopwatch.StartNew();

            var first   = await early.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A);
            await Eventually(() => first.Records.Count == 1, "told");

            Assert.That(first.Records.Single().TimeToLive, Is.EqualTo(TimeSpan.FromSeconds(300)));

            await Task.Delay(TimeSpan.FromSeconds(2.2));

            var second  = await late.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A);
            await Eventually(() => second.Records.Count == 1, "told");

            var atMost  = Math.Ceiling(elapsed.Elapsed.TotalSeconds) + 1;

            Assert.That(second.Records.Single().TimeToLive, Is.InRange(TimeSpan.FromSeconds(300 - atMost), TimeSpan.FromSeconds(298)), "§5.3: counted down");

        }

        [Test]
        public async Task ALaterStation_GetsWhatIsLeft_AfterAChange()
        {

            await using var setup   = await Start(PublishSRV: false);

            setup.NameZone.Set(AnA(Api, "127.0.0.42", TTLSeconds: 1));

            await using var lc      = await StartLocalController(setup.Resolver);
            await using var early   = new Station(lc.Station());
            await using var late    = new Station(lc.Station());

            var told    = new Told();
            await early.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            Assert.That((await told.Next()).Added, Is.EqualTo(new[] { "127.0.0.42" }));

            setup.NameZone.Set(AnA(Api, "127.0.0.45", TTLSeconds: 1));

            var changed = await told.Next();
            Assert.That(changed.Added,   Is.EqualTo(new[] { "127.0.0.45" }));
            Assert.That(changed.Removed, Is.EqualTo(new[] { "127.0.0.42" }));

            var second  = await late.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A);
            await Eventually(() => second.Records.Count > 0, "told");
            await Task.Delay(TimeSpan.FromMilliseconds(200));

            Assert.That(Addresses(second.Records), Is.EqualTo(new[] { "127.0.0.45" }), "not what is gone");

        }

        [Test]
        public async Task ALaterStation_GetsAPushedTTLAsItCame()
        {

            await using var setup   = await Start();
            await using var lc      = await StartLocalController(setup.Resolver);
            await using var early   = new Station(lc.Station());
            await using var late    = new Station(lc.Station());

            var first   = await early.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A);
            await Eventually(() => first.Records.Count == 1, "told");

            await Task.Delay(TimeSpan.FromSeconds(2.2));

            var second  = await late.Push.SubscribeAsync(Api, DNSResourceRecordTypes.A);
            await Eventually(() => second.Records.Count == 1, "told");

            Assert.That(second.Records.Single().TimeToLive, Is.EqualTo(TimeSpan.FromSeconds(300)), "RFC 8765 §6.3.1: pushed records do not age");

        }

        #endregion

    }

}
