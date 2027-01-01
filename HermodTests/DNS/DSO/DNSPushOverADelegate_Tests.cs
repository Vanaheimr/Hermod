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

using System.Collections.Concurrent;
using System.Threading.Channels;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DSO
{

    /// <summary>
    /// DNS Push in a DSO session that a protocol of its own carries, message by message - OCPP's
    /// SubscribeDNS and PushDNS of the white paper "DNS Push for OCPP" (section 4.3): the client
    /// half (DNSDelegatedDSO) against the server half (DNSDelegatedDSOSession), wired to each
    /// other in memory as the two ends of an OCPP connection would be.
    /// </summary>
    [TestFixture]
    public class DNSPushOverADelegate_Tests
    {

        #region Helpers

        private static readonly TimeSpan        Wait     = TimeSpan.FromSeconds(10);
        private static readonly DNSServiceName  Api      = DNSServiceName.Parse("api.example.test.");
        private static readonly IPSocket        Station  = new (IPv4Address.Parse("192.0.2.7"), IPPort.Parse(40000));
        private static readonly IPSocket        CSMS     = new (IPv4Address.Parse("192.0.2.1"), IPPort.Parse(443));

        private static InMemoryDNSZone NewZone()

            => new InMemoryDNSZone().
                   Add(new SOA(
                           DomainName.        Parse("example.test."),
                           DNSQueryClasses.IN,
                           TimeSpan.          FromHours(1),
                           DomainName.        Parse("ns.example.test."),
                           SimpleEMailAddress.Parse("hostmaster@example.test"),
                           1,
                           TimeSpan.          FromHours(1),
                           TimeSpan.          FromMinutes(15),
                           TimeSpan.          FromDays(7),
                           TimeSpan.          FromMinutes(3)
                       )).
                   Add(AnA(Api, "127.0.0.42"));

        private static A AnA(DNSServiceName Name, String Address, Int32 TTLSeconds = 300)

            => new (Name,
                    DNSQueryClasses.IN,
                    TimeSpan.FromSeconds(TTLSeconds),
                    IPv4Address.Parse(Address));

        private static String[] Addresses(IEnumerable<IDNSResourceRecord> Records)

            => [.. Records.OfType<A>().Select(a => a.IPv4Address.ToString()).Order()];

        /// <summary>
        /// A name server that is never started: it serves the sessions carried to it alone.
        /// </summary>
        private static DNSServer NameServer(IDNSZoneStore Zone)

            => new (new AuthoritativeDNSRequestHandler(Zone),
                    new DNSServerOptions {
                        EnableUDPUnicast    = false,
                        EnableUDPMulticast  = false,
                        EnableTCPUnicast    = false,
                        EnableDNSPush       = true
                    });

        /// <summary>
        /// The two ends of one carried session, wired as an OCPP connection would wire them: what
        /// the client sends is answered by the server's session, what the server pushes reaches
        /// the client. Messages are counted on the way.
        /// </summary>
        private sealed class Carried : IAsyncDisposable
        {

            public required DNSServer               Server       { get; init; }
            public          DNSQuestionAdmission?   Admit        { get; init; }
            public          DNSDelegatedDSOSession  ServerSide   { get; set; } = null!;
            public          DNSDelegatedDSO         ClientSide   { get; set; } = null!;
            public          Int32                   Batches;
            public          Int32                   Pushes;
            public          Boolean                 Cut;

            public DNSDelegatedDSOSession Open()

                => Server.OpenDelegatedDSOSession(
                       (messages, cancellationToken) => {
                           Interlocked.Increment(ref Pushes);
                           return Cut ? Task.FromResult(false) : ClientSide.ReceiveAsync(messages);
                       },
                       CSMS,
                       Station,
                       "OCPP",
                       "station-1",
                       AdmitSubscription: Admit
                   );

            public static Carried Over(DNSServer Server, DNSQuestionAdmission? Admit = null, Boolean Connected = true)
            {

                var carried = new Carried { Server = Server, Admit = Admit };

                carried.ServerSide = carried.Open();
                carried.ClientSide = new DNSDelegatedDSO(
                                         "csms",
                                         async (messages, cancellationToken) => {
                                             Interlocked.Increment(ref carried.Batches);
                                             return carried.Cut
                                                        ? null
                                                        : await carried.ServerSide.AnswerAsync(messages, cancellationToken);
                                         },
                                         Connected
                                     );

                return carried;

            }

            public async ValueTask DisposeAsync()
            {
                ClientSide.Dispose();
                await ServerSide.DisposeAsync();
            }

        }

        private sealed class Told
        {

            private readonly Channel<DNSPushChanges> changes = Channel.CreateUnbounded<DNSPushChanges>();

            public Task Handler(DNSPushSubscription Subscription, DNSPushChanges Changes)
            {
                changes.Writer.TryWrite(Changes);
                return Task.CompletedTask;
            }

            public Task WatchHandler(DNSPushWatch Watch, DNSPushChanges Changes)
            {
                changes.Writer.TryWrite(Changes);
                return Task.CompletedTask;
            }

            public async Task<(String[] Added, String[] Removed)> Next()
            {
                var next = await changes.Reader.ReadAsync().AsTask().WaitAsync(Wait);
                return (Addresses(next.Added), Addresses(next.Removed));
            }

        }

        private static Task Eventually(Func<Boolean> Condition, String Because)
            => DNSPushWatcher_Tests.Eventually(Condition, Because);

        #endregion


        #region ASubscription_IsToldOfTheRecords_AndOfEveryChange()

        /// <summary>
        /// T13 of the paper, without OCPP: a SUBSCRIBE in a batch, its NOERROR, the records there
        /// are and every change pushed; counted for the client by its identity.
        /// </summary>
        [Test]
        public async Task ASubscription_IsToldOfTheRecords_AndOfEveryChange()
        {

            var zone    = NewZone();
            var server  = NameServer(zone);

            await using var carried = Carried.Over(server);
            await using var push    = new DNSPushClient(carried.ClientSide);

            var told          = new Told();
            var subscription  = await push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            Assert.That(subscription.State,                             Is.EqualTo(DNSPushSubscriptionStates.Subscribed));
            Assert.That(carried.ClientSide.IsEstablished,               Is.True,  "established without a Keepalive: the connection is the session");
            Assert.That(carried.ClientSide.Subscriptions,               Is.EqualTo(1));
            Assert.That(server.DNSPushSubscriptionsOf("station-1"),     Is.EqualTo(1), "counted by the identity the carrier knows");

            Assert.That((await told.Next()).Added,                      Is.EqualTo(new[] { "127.0.0.42" }));

            zone.Add(AnA(Api, "127.0.0.43"));

            Assert.That((await told.Next()).Added,                      Is.EqualTo(new[] { "127.0.0.43" }));
            Assert.That(Addresses(subscription.Records),                Is.EqualTo(new[] { "127.0.0.42", "127.0.0.43" }));

            await subscription.DisposeAsync();

            await Eventually(() => server.DNSPushSubscriptionsOf("station-1") == 0, "an UNSUBSCRIBE goes in the next batch");
            Assert.That(carried.ClientSide.Subscriptions,               Is.Zero);

        }

        #endregion

        #region ANextPushClient_AfterOneLetGoOfBeforeItsAnswer_IsSubscribed()

        /// <summary>
        /// As DNSPushClient_Tests has it for a stream: a push client let go of while its SUBSCRIBE
        /// is with the server, and the next one for the same name. The UNSUBSCRIBE goes in the
        /// batch behind the SUBSCRIBE (RFC 8765 §6.4.1); the second would be a duplicate otherwise,
        /// "a fatal error" (§6.2.1).
        /// </summary>
        [Test]
        public async Task ANextPushClient_AfterOneLetGoOfBeforeItsAnswer_IsSubscribed()
        {

            var zone    = new DNSPushClient_Tests.HoldingZone(NewZone());
            var server  = NameServer(zone);

            await using var carried = Carried.Over(server);

            var first        = new DNSPushClient(carried.ClientSide);
            var subscribing  = first.SubscribeAsync(Api, DNSResourceRecordTypes.A);

            await zone.Asked.WaitAsync(Wait);
            await first.DisposeAsync().AsTask().WaitAsync(Wait);

            await using var second  = new DNSPushClient(carried.ClientSide);
            var told                = new Told();
            var again               = second.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            zone.LetGo();

            var subscription        = await again.WaitAsync(Wait);

            Assert.That(subscription.State,                          Is.EqualTo(DNSPushSubscriptionStates.Subscribed));
            Assert.That((await told.Next()).Added,                   Is.EqualTo(new[] { "127.0.0.42" }));
            Assert.That(carried.ClientSide.Subscriptions,            Is.EqualTo(1));
            Assert.That(server.DNSPushSubscriptionsOf("station-1"),  Is.EqualTo(1), "the first is held no longer");

            await subscribing.WaitAsync(Wait);

        }

        #endregion

        #region APushForAnEndedSubscription_WithoutAPushClient_IsIgnored()

        /// <summary>
        /// "A client MUST be prepared to receive (and silently ignore) Push Notifications for
        /// subscriptions it has previously removed" (RFC 8765 §6): also when the push client that
        /// had them is gone. Before the first SUBSCRIBE a PUSH is a fatal error still.
        /// </summary>
        [Test]
        public async Task APushForAnEndedSubscription_WithoutAPushClient_IsIgnored()
        {

            var push    = DNSPushSession.PushMessages([ (AnA(Api, "127.0.0.42"), false) ]).Single();
            var server  = NameServer(NewZone());

            await using var carried = Carried.Over(server);

            await carried.ClientSide.EstablishAsync();

            Assert.That(await carried.ClientSide.ReceiveAsync([ push ]),  Is.False, "nobody ever subscribed to anything");
            Assert.That(carried.ClientSide.IsEstablished,                 Is.False);

            await using (var first = new DNSPushClient(carried.ClientSide))
                await first.SubscribeAsync(Api, DNSResourceRecordTypes.A);

            Assert.That(carried.ClientSide.IsEstablished,                 Is.True);
            Assert.That(await carried.ClientSide.ReceiveAsync([ push ]),  Is.True);
            Assert.That(carried.ClientSide.IsEstablished,                 Is.True);

        }

        #endregion

        #region AQuietSession_IsKept()

        /// <summary>
        /// A carried session has neither an inactivity timeout nor a keepalive interval: a session
        /// over which nothing is said for longer than DSO's fifteen seconds of a session without a
        /// Keepalive would allow twice over is kept, and still pushes.
        /// </summary>
        [Test]
        public async Task AQuietSession_IsKept()
        {

            var zone    = NewZone();
            var server  = new DNSServer(new AuthoritativeDNSRequestHandler(zone),
                                        new DNSServerOptions {
                                            EnableUDPUnicast      = false,
                                            EnableUDPMulticast    = false,
                                            EnableTCPUnicast      = false,
                                            EnableDNSPush         = true,
                                            TCPReadTimeout        = TimeSpan.FromMilliseconds(200),
                                            DSOInactivityTimeout  = TimeSpan.FromMilliseconds(200),
                                            DSOKeepaliveInterval  = TimeSpan.FromMilliseconds(200),
                                            DSOMinimumAbortDelay  = TimeSpan.FromMilliseconds(200)
                                        });

            await using var carried = Carried.Over(server);
            await using var push    = new DNSPushClient(carried.ClientSide);

            var told          = new Told();
            var subscription  = await push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            Assert.That((await told.Next()).Added, Is.EqualTo(new[] { "127.0.0.42" }));

            await Task.Delay(TimeSpan.FromSeconds(2));

            zone.Add(AnA(Api, "127.0.0.44"));

            Assert.That((await told.Next()).Added,                   Is.EqualTo(new[] { "127.0.0.44" }), "the session outlived every timer the server has");
            Assert.That(subscription.State,                          Is.EqualTo(DNSPushSubscriptionStates.Subscribed));
            Assert.That(server.DNSPushSubscriptionsOf("station-1"),  Is.EqualTo(1));

        }

        #endregion

        #region TheConnectionsEnd_EndsTheSubscriptions_AndItsReturn_SubscribesAgainAtOnce()

        /// <summary>
        /// T7: the connection ends - the server's session with it -, a record changes meanwhile,
        /// the connection comes back: the subscription is asked for again at once, not at the end
        /// of its backoff, and its first PUSH brings the change.
        /// </summary>
        [Test]
        public async Task TheConnectionsEnd_EndsTheSubscriptions_AndItsReturn_SubscribesAgainAtOnce()
        {

            var zone    = NewZone();
            var server  = NameServer(zone);

            await using var carried = Carried.Over(server);
            await using var push    = new DNSPushClient(carried.ClientSide) { InitialBackoff = TimeSpan.FromMinutes(5) };

            var told          = new Told();
            var subscription  = await push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            Assert.That((await told.Next()).Added, Is.EqualTo(new[] { "127.0.0.42" }));

            carried.Cut = true;
            carried.ClientSide.Disconnected();
            await carried.ServerSide.DisposeAsync();

            await Eventually(() => subscription.State != DNSPushSubscriptionStates.Subscribed, "the end of the connection ends the subscription");
            Assert.That(server.DNSPushSubscriptionsOf("station-1"),  Is.Zero, "and the server's");
            Assert.That(Addresses(subscription.Records),             Is.EqualTo(new[] { "127.0.0.42" }), "the records stay, and age (§6.3.1 of RFC 8765)");

            zone.Set(AnA(Api, "127.0.0.45"));

            carried.ServerSide = carried.Open();
            carried.Cut        = false;
            carried.ClientSide.Connected();

            await Eventually(() => subscription.State == DNSPushSubscriptionStates.Subscribed, "subscribed again at once on the connection's return");

            var news = await told.Next();
            Assert.That(news.Added,                                  Is.EqualTo(new[] { "127.0.0.45" }));
            Assert.That(news.Removed,                                Is.Empty, "a record not pushed again ages out at the end of its TTL (§6.3.1 of RFC 8765)");
            Assert.That(server.DNSPushSubscriptionsOf("station-1"),  Is.EqualTo(1));

        }

        #endregion

        #region AName_TheClientMayNotResolve_IsRefused_AndTheOthersAreServed()

        /// <summary>
        /// A name that may not be resolved may not be subscribed to (white paper "DNS Push for OCPP",
        /// section 4.3): REFUSED, and the subscriptions beside it are served.
        /// </summary>
        [Test]
        public async Task AName_TheClientMayNotResolve_IsRefused_AndTheOthersAreServed()
        {

            var zone    = NewZone();
            var server  = NameServer(zone);

            await using var carried = Carried.Over(server, question => question.QueryType == DNSResourceRecordTypes.AAAA
                                                                           ? ExtendedDNSErrorCode.Prohibited
                                                                           : null);
            await using var push    = new DNSPushClient(carried.ClientSide);

            var refused   = await push.SubscribeAsync(Api, DNSResourceRecordTypes.AAAA);
            var admitted  = await push.SubscribeAsync(Api, DNSResourceRecordTypes.A);

            Assert.That(refused.State,                                  Is.EqualTo(DNSPushSubscriptionStates.Waiting));
            Assert.That(refused.ResponseCode,                           Is.EqualTo(DNSResponseCodes.Refused));
            Assert.That(admitted.State,                                 Is.EqualTo(DNSPushSubscriptionStates.Subscribed));
            Assert.That(server.DNSPushSubscriptionsOf("station-1"),     Is.EqualTo(1), "a refused one is not counted");

        }

        #endregion

        #region AProtocolThatDoesNotKnowTheMessages_IsNotSupported()

        /// <summary>
        /// T5: a server whose protocol does not know SubscribeDNS - an OCPP back end that answers
        /// NotImplemented - is a server that answers DSOTYPENI, and is not asked again for an hour.
        /// </summary>
        [Test]
        public async Task AProtocolThatDoesNotKnowTheMessages_IsNotSupported()
        {

            var batches = 0;

            using var dso = new DNSDelegatedDSO("csms", (messages, cancellationToken) => {
                                                    Interlocked.Increment(ref batches);
                                                    throw new NotSupportedException("NotImplemented");
                                                });

            await using var push = new DNSPushClient(dso);

            var subscription = await push.SubscribeAsync(Api, DNSResourceRecordTypes.A);

            Assert.That(subscription.State,         Is.EqualTo(DNSPushSubscriptionStates.Waiting));
            Assert.That(subscription.ResponseCode,  Is.EqualTo(DNSResponseCodes.DSOTypeNotImplemented));
            Assert.That(subscription.RetryAt,       Is.GreaterThan(DateTimeOffset.UtcNow.AddMinutes(59)));
            Assert.That(dso.NotSupportedUntil,      Is.Not.Null);
            Assert.That(batches,                    Is.EqualTo(1));

        }

        #endregion

        #region ARetryDelayOfTheServer_EndsTheSession_AndIsKept()

        /// <summary>
        /// A server that ends its sessions - its zone replaced, or it stops - sends a Retry Delay,
        /// which reaches the client in a push: the session ends, and the client stays away for the
        /// delay.
        /// </summary>
        [Test]
        public async Task ARetryDelayOfTheServer_EndsTheSession_AndIsKept()
        {

            var zone    = NewZone();
            var server  = NameServer(zone);

            await using var carried = Carried.Over(server);
            await using var push    = new DNSPushClient(carried.ClientSide);

            var told          = new Told();
            var subscription  = await push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            Assert.That((await told.Next()).Added, Is.EqualTo(new[] { "127.0.0.42" }));

            await server.EndDSOSessionsAsync();

            await Eventually(() => !carried.ClientSide.IsEstablished,  "the Retry Delay ends the session");
            Assert.That(carried.ClientSide.RetryNotBefore,              Is.Not.Null);
            Assert.That(subscription.State,                             Is.EqualTo(DNSPushSubscriptionStates.Waiting));
            await Eventually(() => server.DNSPushSubscriptionsOf("station-1") == 0, "the server's session is closed as a client closes its connection");

        }

        #endregion

        #region APushThatDoesNotArrive_EndsTheServersSession()

        /// <summary>
        /// What the server pushes that does not reach the client - after its attempts - ends the
        /// server's session: what the client holds is no longer what was pushed.
        /// </summary>
        [Test]
        public async Task APushThatDoesNotArrive_EndsTheServersSession()
        {

            var zone    = NewZone();
            var server  = NameServer(zone);

            await using var carried = Carried.Over(server);

            carried.ServerSide.PushAttempts = 2;

            await using var push    = new DNSPushClient(carried.ClientSide);

            var told          = new Told();
            var subscription  = await push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            Assert.That((await told.Next()).Added, Is.EqualTo(new[] { "127.0.0.42" }));

            carried.Cut = true;
            var pushes  = carried.Pushes;

            zone.Add(AnA(Api, "127.0.0.46"));

            await Eventually(() => server.DNSPushSubscriptionsOf("station-1") == 0, "the server gives the session up");
            Assert.That(carried.Pushes - pushes, Is.EqualTo(2), "tried as often as it was told");

        }

        #endregion

        #region AWatch_SubscribesAtOnce_WhenTheConnectionIsReady()

        /// <summary>
        /// A watch that tried while the connection was not ready yet - an OCPP connection
        /// before its back end accepted the station - subscribes as soon as it is, and does
        /// not wait for its retry delay of a minute.
        /// </summary>
        [Test]
        public async Task AWatch_SubscribesAtOnce_WhenTheConnectionIsReady()
        {

            var zone       = NewZone();
            var server     = NameServer(zone);
            var responder  = new DNSBatchResponder(new AuthoritativeDNSRequestHandler(zone));

            await using var carried = Carried.Over(server, Connected: false);

            var nameServer = DNSServerConfig.Delegated("csms",
                                                       (queries, timeout, context, cancellationToken) => responder.AnswerAsync(queries, timeout, CancellationToken: cancellationToken),
                                                       DSO: carried.ClientSide);

            await using var resolver = new DNSClient(ManualDNSServers:  [ nameServer ],
                                                     QueryTimeout:      TimeSpan.FromSeconds(5),
                                                     UseQueryCache:     true);

            await using var watcher  = new DNSPushWatcher(resolver);

            var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A);

            Assert.That(watch.Mode,                                 Is.EqualTo(DNSPushWatchModes.Polling), "not ready: polled");
            Assert.That(watcher.SubscriptionsAt(nameServer),        Is.Zero);
            Assert.That(watcher.RetryDelay,                         Is.EqualTo(TimeSpan.FromMinutes(1)));

            carried.ClientSide.Connected();

            await Eventually(() => watch.Mode == DNSPushWatchModes.Pushed, "subscribed once the connection is ready");

            Assert.That(watcher.SubscriptionsAt(nameServer),        Is.EqualTo(1));

        }

        #endregion

        #region AWatchThatTakesAPushClient_WhileTheLastIsLetGoOf_IsNotNotConnected()

        /// <summary>
        /// A name server asked through a delegate whose protocol knows no SubscribeDNS (T5): a
        /// watch is refused and, as the last one there, lets go of the push client on the
        /// delegate's DSO session - which has room for one push client at a time. Another watch
        /// that takes one right then is told NotSupported as well, and not NotConnected, which
        /// it was while the push client let go of still held the session; NotConnected kept it
        /// away for the retry delay of a minute (DNS Push for OCPP, T5, under load).
        /// </summary>
        [Test]
        public async Task AWatchThatTakesAPushClient_WhileTheLastIsLetGoOf_IsNotNotConnected()
        {

            var zone       = NewZone();
            var responder  = new DNSBatchResponder(new AuthoritativeDNSRequestHandler(zone));
            var told       = new ConcurrentQueue<(String Name, DNSPushAttemptResults Result)>();

            using var dso  = new DNSDelegatedDSO("csms", (messages, cancellationToken) => throw new NotSupportedException("NotImplemented"));

            var nameServer = DNSServerConfig.Delegated("csms",
                                                       (queries, timeout, context, cancellationToken) => responder.AnswerAsync(queries, timeout, CancellationToken: cancellationToken),
                                                       DSO: dso);

            await using var resolver = new DNSClient(ManualDNSServers:  [ nameServer ],
                                                     QueryTimeout:      TimeSpan.FromSeconds(5),
                                                     UseQueryCache:     false);

            await using var watcher  = new DNSPushWatcher(resolver);

            watcher.OnNameServerAnswered += (timestamp, sender, server, name, type, result, responseCode) => {
                told.Enqueue((name.FullName.TrimEnd('.'), result));
                return Task.CompletedTask;
            };

            // The second watch starts in the gap; it is given a second to take its push client
            // there, and goes on waiting for the lock where it has to.
            Task<DNSPushWatch>? second = null;

            watcher.LettingGoOfAPushClient = async () => {
                if (second is null)
                {
                    second = Task.Run(() => watcher.WatchAsync(DNSServiceName.Parse("host1.example.test."), DNSResourceRecordTypes.A));
                    await Task.WhenAny(second, Task.Delay(TimeSpan.FromSeconds(1)));
                }
            };

            await using var first = await watcher.WatchAsync(DNSServiceName.Parse("host0.example.test."), DNSResourceRecordTypes.A);

            await Eventually(() => second is not null, "the push client let go of");
            await using var then  = await second!.WaitAsync(Wait);

            await Eventually(() => told.Count == 2, "both told");

            Assert.That(told.OrderBy(answer => answer.Name),
                        Is.EqualTo(new[] { ("host0.example.test", DNSPushAttemptResults.NotSupported),
                                           ("host1.example.test", DNSPushAttemptResults.NotSupported) }));

        }

        #endregion

        #region AWatch_IsPushedByANameServerAskedThroughADelegate()

        /// <summary>
        /// The DNS client's own name server asked through a delegate - DNS over OCPP's ResolveDNS -
        /// whose protocol carries a DSO session as well: a watch subscribes there, and what is
        /// pushed answers the DNS client.
        /// </summary>
        [Test]
        public async Task AWatch_IsPushedByANameServerAskedThroughADelegate()
        {

            var zone       = NewZone();
            var server     = NameServer(zone);
            var responder  = new DNSBatchResponder(new AuthoritativeDNSRequestHandler(zone));

            await using var carried = Carried.Over(server);

            var nameServer = DNSServerConfig.Delegated("csms",
                                                       (queries, timeout, context, cancellationToken) => responder.AnswerAsync(queries, timeout, CancellationToken: cancellationToken),
                                                       DSO: carried.ClientSide);

            await using var resolver = new DNSClient(ManualDNSServers:  [ nameServer ],
                                                     QueryTimeout:      TimeSpan.FromSeconds(5),
                                                     UseQueryCache:     true);

            await using var watcher  = new DNSPushWatcher(resolver);

            var told  = new Told();
            var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.WatchHandler);

            Assert.That((await told.Next()).Added,  Is.EqualTo(new[] { "127.0.0.42" }));
            Assert.That(watch.Mode,                 Is.EqualTo(DNSPushWatchModes.Pushed));
            Assert.That(watch.NameServer,           Is.EqualTo(nameServer));
            Assert.That(watcher.SubscriptionsAt(nameServer), Is.EqualTo(1));

            zone.Add(AnA(Api, "127.0.0.47"));

            Assert.That((await told.Next()).Added,  Is.EqualTo(new[] { "127.0.0.47" }));

            var asked = await resolver.Query(Api, [ DNSResourceRecordTypes.A ]);
            Assert.That(Addresses(asked.Answers),   Is.EqualTo(new[] { "127.0.0.42", "127.0.0.47" }), "answered from what was pushed");

        }

        #endregion

    }

}
