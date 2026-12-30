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

using System.Collections.Concurrent;
using System.Diagnostics;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.Channels;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.Channels
{

    /// <summary>
    /// What a channel session does by itself (white paper "EVQI Transport", sections 4.2, 8.2 and 9.2),
    /// over a binding in memory: a lost channel opened again as its class says - a realtime one always,
    /// a bulk one only with a transfer pending, a privileged one never - with its back-off, and carried
    /// over a reconnect of the session; the limits of a station; and a channel closed once it was idle,
    /// or open, for long enough.
    /// </summary>
    [TestFixture]
    [Category("Unit")]
    public class ChannelPolicyTests
    {

        #region (private) Fixture

        private const String Station = "cs001";

        private sealed record Moved     (ChannelSessionState Before, ChannelSessionState Now, String? Why);
        private sealed record Opened    (String Channel, Boolean Reopened);
        private sealed record Reopening (String Channel, UInt32 Attempt, TimeSpan Delay, String Why);

        private sealed class Watched(ChannelSession Session) : IAsyncDisposable
        {

            public ChannelSession                Session       { get; } = Session;
            public ConcurrentQueue<Moved>        Moves         { get; } = new ();
            public ConcurrentQueue<Opened>       Opens         { get; } = new ();
            public ConcurrentQueue<Reopening>    Reopenings    { get; } = new ();
            public ConcurrentQueue<IChannel>     Channels      { get; } = new ();

            public ValueTask DisposeAsync()
                => Session.DisposeAsync();

        }

        /// <summary>
        /// A quick back-off without jitter, so that its delays can be checked.
        /// </summary>
        private static WebSocketClientReconnectPolicy Quick(UInt32?   MaxAttempts    = null,
                                                            TimeSpan? InitialDelay   = null,
                                                            TimeSpan? MaxDelay       = null)

            => new (InitialDelay:  InitialDelay ?? TimeSpan.FromMilliseconds(20),
                    MaxDelay:      MaxDelay     ?? InitialDelay ?? TimeSpan.FromMilliseconds(20),
                    JitterRatio:   0,
                    MaxAttempts:   MaxAttempts);

        /// <summary>
        /// A realtime channel opened again at once, with the given back-off, or the session's; every other never.
        /// </summary>
        private static Func<ChannelOptions, ChannelReopenPolicy> RealtimeAtOnce(WebSocketClientReconnectPolicy? Backoff = null)

            => options => options.Class == ChannelClass.Realtime
                              ? new ChannelReopenPolicy(Reopen: true, Backoff: Backoff)
                              : ChannelReopenPolicy.Never;

        private static Watched Watch(FakeChannelBinding                                 Binding,
                                     Func<ChannelOptions, ChannelReopenPolicy>?         ReopenPolicyOf   = null,
                                     Func<ChannelOptions, Boolean>?                     PendingWork      = null,
                                     ChannelSessionLimits?                              Limits           = null,
                                     WebSocketClientReconnectPolicy?                    Reconnect        = null,
                                     Func<IChannel, CancellationToken, Task<String?>>?  Negotiate        = null,
                                     TimeProvider?                                      Clock            = null)
        {

            var watched = new Watched(new ChannelSession(new ChannelSessionOptions {
                                                             PeerIdentity    = Station,
                                                             Binding         = Binding,
                                                             Reconnect       = Reconnect ?? Quick(),
                                                             Negotiate       = Negotiate,
                                                             ReopenPolicyOf  = ReopenPolicyOf ?? ChannelReopenPolicy.ForClass,
                                                             PendingWork     = PendingWork,
                                                             Limits          = Limits ?? ChannelSessionLimits.None,
                                                             TimeProvider    = Clock  ?? TimeProvider.System
                                                         }));

            watched.Session.OnStateChanged += (timestamp, session, before, now, why) => {
                watched.Moves.Enqueue(new Moved(before, now, why));
                return Task.CompletedTask;
            };

            watched.Session.OnChannelOpened += (timestamp, session, channel, reopened) => {
                watched.Opens.Enqueue(new Opened(channel.Name, reopened));
                watched.Channels.Enqueue(channel);
                return Task.CompletedTask;
            };

            watched.Session.OnChannelReopening += (timestamp, session, channel, attempt, delay, why) => {
                watched.Reopenings.Enqueue(new Reopening(channel, attempt, delay, why));
                return Task.CompletedTask;
            };

            return watched;

        }

        /// <summary>
        /// A negotiation that hands out a new token each time: tok-1, tok-2, ...
        /// </summary>
        private static Func<IChannel, CancellationToken, Task<String?>> Counting()
        {
            var tokens = 0;
            return (control, cancellationToken) => Task.FromResult<String?>($"tok-{Interlocked.Increment(ref tokens)}");
        }

        private static async Task Eventually(Func<Boolean> Condition, String What, Int32 Seconds = 10)
        {

            var watch = Stopwatch.StartNew();

            while (!Condition())
            {

                if (watch.Elapsed > TimeSpan.FromSeconds(Seconds))
                    Assert.Fail($"Not within {Seconds} s: {What}");

                await Task.Delay(10);

            }

        }

        /// <summary>
        /// Let time pass, and the session see it: it closed the channel, or waits again for its time to end.
        /// </summary>
        private static async Task Pass(ManualChannelClock Clock, TimeSpan Time, IChannel Channel)
        {
            Clock.Advance(Time);
            await Eventually(() => Channel.Completion.IsCompleted || Clock.Waiting > 0, "the session looked at the clock");
        }

        /// <summary>
        /// A session stopped as it announces the given attempt, before it waits for it.
        /// </summary>
        /// <param name="Announced">Completes once the attempt is announced.</param>
        /// <param name="GoOn">Lets the session wait for the attempt, and make it.</param>
        private sealed record Held(Task Announced, Action GoOn);

        /// <summary>
        /// Stop the session as it announces the given attempt at opening a channel again. The session
        /// waits for its handlers before its back-off begins, so what a test does until it calls GoOn
        /// is done before the back-off is over, however slow the machine is. Looking for the
        /// announcement every few milliseconds instead was too late now and then: the attempt was made,
        /// and the next one announced as well.
        /// </summary>
        private static Held HoldAt(Watched Watched, UInt32 Attempt)
        {

            var announced  = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var goOn       = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            Watched.Session.OnChannelReopening += (timestamp, session, channel, attempt, delay, why) => {

                if (attempt != Attempt)
                    return Task.CompletedTask;

                announced.TrySetResult();
                return goOn.Task;

            };

            return new Held(announced.Task, () => goOn.TrySetResult());

        }

        private static Int32 OpeningsOf(FakeChannelBinding Binding, String Name)
            => Binding.Openings.Count(opening => opening.Options.Name == Name);

        private static ChannelOptions Realtime(String Name = "live")
            => new (Name, ChannelClass.Realtime);

        private static ChannelOptions Bulk(String Name = "logs")
            => new (Name, ChannelClass.Bulk);

        private static ChannelOptions Privileged(String Name = "admin", String? Ticket = "ticket-1")
            => new (Name, ChannelClass.Privileged) { Ticket = Ticket };

        #endregion


        #region ThePolicyOfEachClass_AndTheLimitsOfAStation_AreSection8_2And9_2s

        [Test]
        public void ThePolicyOfEachClass_AndTheLimitsOfAStation_AreSection8_2And9_2s()
        {

            Assert.Multiple(() => {

                Assert.That(ChannelReopenPolicy.ForClass(Realtime()),                         Is.EqualTo(new ChannelReopenPolicy(Reopen: true, MaxInitialDelay: TimeSpan.FromSeconds(5))));
                Assert.That(ChannelReopenPolicy.ForClass(Bulk()),                             Is.EqualTo(new ChannelReopenPolicy(Reopen: true, OnlyWithPendingWork: true)));
                Assert.That(ChannelReopenPolicy.ForClass(Privileged()),                       Is.EqualTo(ChannelReopenPolicy.Never));
                Assert.That(ChannelReopenPolicy.ForClass(ChannelOptions.ForControl()),        Is.EqualTo(ChannelReopenPolicy.Never));
                Assert.That(ChannelReopenPolicy.Never.Reopen,                                 Is.False);

                Assert.That(ChannelSessionLimits.Station.MaxChannels,                         Is.EqualTo(4));
                Assert.That(ChannelSessionLimits.Station.MaxBulkChannels,                     Is.EqualTo(1));
                Assert.That(ChannelSessionLimits.Station.MinOpenInterval,                     Is.EqualTo(TimeSpan.FromSeconds(10)));
                Assert.That(ChannelSessionLimits.Station.RequireNegotiation,                  Is.True);
                Assert.That(ChannelSessionLimits.Station.RequireTicket,                       Is.True);

                Assert.That(ChannelSessionLimits.None,                                        Is.EqualTo(new ChannelSessionLimits()));

            });

        }

        #endregion

        #region AControlChannel_HasNoIdleTimeout_NorMaxLifetime_AndAFurtherChannelsAreLongerThanNothing

        [Test]
        [CancelAfter(30000)]
        public async Task AControlChannel_HasNoIdleTimeout_NorMaxLifetime_AndAFurtherChannelsAreLongerThanNothing(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();

            Assert.Multiple(() => {
                Assert.That(() => new ChannelSession(new ChannelSessionOptions { PeerIdentity = Station, Binding = binding, Control = ChannelOptions.ForControl() with { IdleTimeout = TimeSpan.FromMinutes(1) } }), Throws.ArgumentException);
                Assert.That(() => new ChannelSession(new ChannelSessionOptions { PeerIdentity = Station, Binding = binding, Control = ChannelOptions.ForControl() with { MaxLifetime = TimeSpan.FromMinutes(1) } }), Throws.ArgumentException);
                Assert.That(() => new ChannelSession(new ChannelSessionOptions { PeerIdentity = Station, Binding = binding, ReopenPolicyOf = null! }), Throws.ArgumentNullException);
                Assert.That(() => new ChannelSession(new ChannelSessionOptions { PeerIdentity = Station, Binding = binding, Limits = null! }),         Throws.ArgumentNullException);
            });

            await using var watched = Watch(binding);
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => session.OpenChannelAsync(Bulk()       with { IdleTimeout = TimeSpan.Zero },                CancellationToken));
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => session.OpenChannelAsync(Privileged() with { MaxLifetime = TimeSpan.FromSeconds(-1) },    CancellationToken));

            Assert.That(OpeningsOf(binding, "logs") + OpeningsOf(binding, "admin"), Is.Zero);

        }

        #endregion


        #region ALostRealtimeChannel_IsOpenedAgain_AndTheApplicationIsToldOfTheNewOne

        [Test]
        [CancelAfter(30000)]
        public async Task ALostRealtimeChannel_IsOpenedAgain_AndTheApplicationIsToldOfTheNewOne(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding, RealtimeAtOnce(), Negotiate: Counting());
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            var live = await session.OpenChannelAsync(Realtime(), CancellationToken);

            binding.Latest("live").LoseByPeer(1006, "gone", ChannelCloseScope.Connection);

            await Eventually(() => binding.OpenedCount("live") == 2 &&
                                   session.State == ChannelSessionState.Established &&
                                   watched.Opens.Count == 2, "opened again");

            var again = watched.Channels.Last();

            Assert.Multiple(() => {
                Assert.That(watched.Opens,                                  Is.EqualTo(new[] { new Opened("live", false), new Opened("live", true) }));
                Assert.That(watched.Reopenings.Single(),                    Is.EqualTo(new Reopening("live", 1, TimeSpan.Zero, "'live' was lost.")));
                Assert.That(again,                                          Is.Not.SameAs(live), "A new channel, for the application to use.");
                Assert.That(again.Name,                                     Is.EqualTo("live"));
                Assert.That(session.Channels,                               Does.Contain(again));
                Assert.That(session.LostChannels,                           Is.Empty);
                Assert.That(binding.Latest("live").Opening.SessionToken,    Is.EqualTo("tok-1"));
                Assert.That(watched.Moves.Last(),                           Is.EqualTo(new Moved(ChannelSessionState.Degraded, ChannelSessionState.Established, "'live' is open again.")));
            });

        }

        #endregion

        #region TheFirstReopening_WaitsARandomInitialDelay_WithinItsBound

        [Test]
        [CancelAfter(30000)]
        public async Task TheFirstReopening_WaitsARandomInitialDelay_WithinItsBound(CancellationToken CancellationToken)
        {

            var bound   = TimeSpan.FromMilliseconds(300);
            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding, options => ChannelReopenPolicy.ForClass(options) with { MaxInitialDelay = bound });
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            var delays = new List<TimeSpan>();

            for (var round = 1; round <= 5; round++)
            {

                await session.OpenChannelAsync(Realtime($"live{round}"), CancellationToken);

                var watch = Stopwatch.StartNew();

                binding.Latest($"live{round}").LoseByPeer(1006);

                await Eventually(() => binding.OpenedCount($"live{round}") == 2, $"live{round} opened again");

                var reopening = watched.Reopenings.Single(r => r.Channel == $"live{round}");

                Assert.Multiple(() => {
                    Assert.That(reopening.Delay,       Is.InRange(TimeSpan.Zero, bound));
                    Assert.That(watch.Elapsed,         Is.GreaterThanOrEqualTo(reopening.Delay - TimeSpan.FromMilliseconds(20)), "The delay is waited for.");
                });

                delays.Add(reopening.Delay);

            }

            Assert.That(delays.Distinct().Count(), Is.GreaterThan(1), "A delay chosen at random.");

        }

        #endregion

        #region AFailedReopening_BacksOff_UntilItSucceeds

        [Test]
        [CancelAfter(30000)]
        public async Task AFailedReopening_BacksOff_UntilItSucceeds(CancellationToken CancellationToken)
        {

            var backoff = new WebSocketClientReconnectPolicy(InitialDelay:   TimeSpan.FromMilliseconds(30),
                                                             MaxDelay:       TimeSpan.FromSeconds(1),
                                                             BackoffFactor:  2,
                                                             JitterRatio:    0);

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding, RealtimeAtOnce(backoff));
            var session = watched.Session;

            await session.StartAsync(CancellationToken);
            await session.OpenChannelAsync(Realtime(), CancellationToken);

            var refusals  = 0;
            binding.Refuse = opening => opening.Options.Name == "live" && Interlocked.Increment(ref refusals) <= 3
                                            ? new ChannelRefusedException("busy")
                                            : null;

            binding.Latest("live").LoseByPeer(1011);

            await Eventually(() => binding.OpenedCount("live") == 2 && session.State == ChannelSessionState.Established, "opened again");

            Assert.Multiple(() => {
                Assert.That(watched.Reopenings, Is.EqualTo(new[] {
                                                    new Reopening("live", 1, TimeSpan.Zero,                    "'live' was lost."),
                                                    new Reopening("live", 2, TimeSpan.FromMilliseconds(30),    "Opening 'live' again failed: busy"),
                                                    new Reopening("live", 3, TimeSpan.FromMilliseconds(60),    "Opening 'live' again failed: busy"),
                                                    new Reopening("live", 4, TimeSpan.FromMilliseconds(120),   "Opening 'live' again failed: busy")
                                                }));
                Assert.That(OpeningsOf(binding, "live"),    Is.EqualTo(5));
                Assert.That(watched.Opens.Last(),           Is.EqualTo(new Opened("live", true)));
            });

        }

        #endregion

        #region TheBackOff_GivesUp_AfterItsMaxAttempts_AndAFinalRefusal_AtOnce

        [Test]
        [CancelAfter(30000)]
        public async Task TheBackOff_GivesUp_AfterItsMaxAttempts_AndAFinalRefusal_AtOnce(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding, RealtimeAtOnce(Quick(MaxAttempts: 2)));
            var session = watched.Session;

            await session.StartAsync(CancellationToken);
            await session.OpenChannelAsync(Realtime("live"), CancellationToken);
            await session.OpenChannelAsync(Realtime("tele"), CancellationToken);

            binding.Refuse = opening => opening.Options.Name switch {
                                            "live"  => new ChannelRefusedException("busy"),
                                            "tele"  => new ChannelRefusedException("not here", Final: true),
                                            _       => null
                                        };

            binding.Latest("live").LoseByPeer(1006);
            binding.Latest("tele").LoseByPeer(1006);

            await Eventually(() => OpeningsOf(binding, "live") == 3 && OpeningsOf(binding, "tele") == 2, "the attempts made");

            // Nothing more comes: well past the back-off.
            await Task.Delay(300, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(OpeningsOf(binding, "live"),    Is.EqualTo(3), "The one of the application, and two attempts.");
                Assert.That(OpeningsOf(binding, "tele"),    Is.EqualTo(2), "The one of the application, and one attempt.");
                Assert.That(session.LostChannels,           Is.EquivalentTo(new[] { "live", "tele" }), "Given up, but still lost: the application's to open or forget.");
                Assert.That(session.State,                  Is.EqualTo(ChannelSessionState.Degraded));
                Assert.That(watched.Opens.Count(o => o.Reopened), Is.Zero);
            });

        }

        #endregion

        #region ForgettingALostChannel_OrOpeningItItself_StopsTheReopening

        [Test]
        [CancelAfter(30000)]
        public async Task ForgettingALostChannel_OrOpeningItItself_StopsTheReopening(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding, RealtimeAtOnce(Quick(InitialDelay: TimeSpan.FromMilliseconds(400))));
            var session = watched.Session;
            var second  = HoldAt(watched, 2);

            await session.StartAsync(CancellationToken);
            await session.OpenChannelAsync(Realtime("live"), CancellationToken);

            var refuse = true;
            binding.Refuse = opening => refuse && opening.Options.Name == "live" ? new ChannelRefusedException("busy") : null;

            binding.Latest("live").LoseByPeer(1006);

            // Forgotten once the first attempt failed and the second is announced.
            await second.Announced.WaitAsync(CancellationToken);

            Assert.That(await session.Forget("live"), Is.True);
            second.GoOn();

            await Task.Delay(700, CancellationToken);

            Assert.That(OpeningsOf(binding, "live"), Is.EqualTo(2), "The one of the application, and the first attempt: none after the channel was forgotten.");

            // Lost again, and this time the application opens it itself, before the back-off is over.
            await using var slow = Watch(binding, RealtimeAtOnce(Quick(InitialDelay: TimeSpan.FromMilliseconds(400))));
            var secondOfSlow = HoldAt(slow, 2);

            await slow.Session.StartAsync(CancellationToken);
            refuse = false;
            await slow.Session.OpenChannelAsync(Realtime("live"), CancellationToken);
            refuse = true;

            binding.Latest("live").LoseByPeer(1006);

            // A failed attempt, and the next one announced.
            await secondOfSlow.Announced.WaitAsync(CancellationToken);

            refuse = false;
            await slow.Session.OpenChannelAsync(Realtime("live"), CancellationToken);
            secondOfSlow.GoOn();

            var opened = binding.OpenedCount("live");
            await Task.Delay(700, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(binding.OpenedCount("live"),    Is.EqualTo(opened), "The session did not open it a second time.");
                Assert.That(slow.Opens,                     Is.EqualTo(new[] { new Opened("live", false), new Opened("live", false) }));
                Assert.That(slow.Session.State,             Is.EqualTo(ChannelSessionState.Established));
            });

        }

        #endregion

        #region ABulkChannel_IsOpenedAgainOnlyWithWorkPending_APrivilegedOneNever

        [Test]
        [CancelAfter(30000)]
        public async Task ABulkChannel_IsOpenedAgainOnlyWithWorkPending_APrivilegedOneNever(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding, PendingWork: options => options.Name == "firmware");
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            await session.OpenChannelAsync(Bulk("firmware"),   CancellationToken);
            await session.OpenChannelAsync(Bulk("logs"),       CancellationToken);
            await session.OpenChannelAsync(Privileged(),       CancellationToken);

            binding.Latest("firmware").LoseByPeer(1006);
            binding.Latest("logs").    LoseByPeer(1006);
            binding.Latest("admin").   LoseByPeer(1006);

            await Eventually(() => binding.OpenedCount("firmware") == 2, "the firmware transfer resumed");
            await Eventually(() => session.LostChannels.Order().SequenceEqual([ "admin", "logs" ]), "the session learned that the other two are lost");

            // Long enough for an opening nobody asked for.
            await Task.Delay(300, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(binding.OpenedCount("logs"),    Is.EqualTo(1), "No transfer pending.");
                Assert.That(binding.OpenedCount("admin"),   Is.EqualTo(1), "A new ticket is the application's to get.");
                Assert.That(session.LostChannels,           Is.EquivalentTo(new[] { "logs", "admin" }));
                Assert.That(session.State,                  Is.EqualTo(ChannelSessionState.Degraded));
                Assert.That(watched.Opens.Where(o => o.Reopened), Is.EqualTo(new[] { new Opened("firmware", true) }));
                Assert.That(watched.Reopenings.Select(r => r.Channel), Is.EqualTo(new[] { "firmware" }));
            });

        }

        #endregion

        #region TheWorkDone_DuringTheBackOff_EndsTheReopening

        [Test]
        [CancelAfter(30000)]
        public async Task TheWorkDone_DuringTheBackOff_EndsTheReopening(CancellationToken CancellationToken)
        {

            var pending = true;
            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding,
                                            options => ChannelReopenPolicy.ForClass(options) with { Backoff = Quick(InitialDelay: TimeSpan.FromMilliseconds(200)) },
                                            options => pending);
            var session = watched.Session;
            var second  = HoldAt(watched, 2);

            await session.StartAsync(CancellationToken);
            await session.OpenChannelAsync(Bulk(), CancellationToken);

            binding.Refuse = opening => opening.Options.Name == "logs" ? new ChannelRefusedException("busy") : null;
            binding.Latest("logs").LoseByPeer(1006);

            // A failed attempt, and the next one announced.
            await second.Announced.WaitAsync(CancellationToken);

            pending = false;
            second.GoOn();

            await Task.Delay(500, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(OpeningsOf(binding, "logs"),    Is.EqualTo(2), "The one of the application, and one attempt.");
                Assert.That(watched.Reopenings.Count,       Is.EqualTo(2));
            });

        }

        #endregion

        #region ChannelsOpenedAgain_AreCarriedOverAReconnectOfTheSession

        [Test]
        [CancelAfter(30000)]
        public async Task ChannelsOpenedAgain_AreCarriedOverAReconnectOfTheSession(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding, RealtimeAtOnce(), Negotiate: Counting());
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            await session.OpenChannelAsync(Realtime("live"),   CancellationToken);
            await session.OpenChannelAsync(Realtime("tele"),   CancellationToken);
            await session.OpenChannelAsync(Bulk(),             CancellationToken);
            await session.OpenChannelAsync(Privileged(),       CancellationToken);

            // "tele" is lost and not back yet when the control channel goes: carried as well.
            binding.Refuse = opening => opening.Options.Name == "tele" || opening.IsControl ? new ChannelRefusedException("down") : null;
            binding.Latest("tele").LoseByPeer(1006);
            await Eventually(() => OpeningsOf(binding, "tele") >= 2, "tele tried again");

            binding.Latest("control").LoseByPeer(1006, "connection reset");

            // A few failed attempts of the session: what is to come back is kept over them.
            await Eventually(() => binding.Openings.Count(opening => opening.IsControl) >= 3, "the session tried twice");
            Assert.That(session.LostChannels, Is.Empty, "Nothing is lost while there is no session.");

            binding.Refuse = null;

            await Eventually(() => session.State == ChannelSessionState.Established &&
                                   binding.OpenedCount("control") == 2 &&
                                   binding.OpenedCount("live")    == 2 &&
                                   binding.OpenedCount("tele")    == 2, "the session back, with its realtime channels");

            Assert.Multiple(() => {
                Assert.That(binding.Latest("live").Opening.SessionToken,     Is.EqualTo("tok-2"), "Opened again after the new negotiation.");
                Assert.That(binding.Latest("tele").Opening.SessionToken,     Is.EqualTo("tok-2"));
                Assert.That(binding.OpenedCount("logs"),                     Is.EqualTo(1));
                Assert.That(binding.OpenedCount("admin"),                    Is.EqualTo(1));
                Assert.That(session.Channels.Select(c => c.Name),            Is.EquivalentTo(new[] { "control", "live", "tele" }));
                Assert.That(watched.Moves.Single(m => m.Now == ChannelSessionState.Degraded && m.Before != ChannelSessionState.Established).Why,
                                                                             Is.EqualTo("To be opened again: 'live', 'tele'.").Or.EqualTo("To be opened again: 'tele', 'live'."));
                Assert.That(watched.Moves.Last().Now,                        Is.EqualTo(ChannelSessionState.Established));
                Assert.That(watched.Opens.Count(o => o.Reopened),            Is.EqualTo(2));
            });

        }

        #endregion

        #region AChannelForgottenWhileTheSessionIsAway_DoesNotComeBackWithIt

        [Test]
        [CancelAfter(30000)]
        public async Task AChannelForgottenWhileTheSessionIsAway_DoesNotComeBackWithIt(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding, RealtimeAtOnce());
            var session = watched.Session;

            await session.StartAsync(CancellationToken);
            await session.OpenChannelAsync(Realtime("live"), CancellationToken);
            await session.OpenChannelAsync(Realtime("tele"), CancellationToken);

            var down = true;
            binding.Refuse = opening => down && opening.IsControl ? new ChannelRefusedException("down") : null;
            binding.Latest("control").LoseByPeer(1006);

            await Eventually(() => binding.Openings.Count(opening => opening.IsControl) >= 2, "the session tried again");

            await session.Forget("live");

            down = false;

            await Eventually(() => session.State == ChannelSessionState.Established && binding.OpenedCount("tele") == 2, "the session back, with tele");
            await Task.Delay(200, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(binding.OpenedCount("live"),    Is.EqualTo(1));
                Assert.That(session.LostChannels,           Is.Empty);
            });

        }

        #endregion

        #region ClosingTheSession_ForgetsWhatWasToBeCarried

        [Test]
        [CancelAfter(30000)]
        public async Task ClosingTheSession_ForgetsWhatWasToBeCarried(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding, RealtimeAtOnce());
            var session = watched.Session;

            await session.StartAsync(CancellationToken);
            await session.OpenChannelAsync(Realtime(), CancellationToken);

            binding.Refuse = opening => opening.IsControl ? new ChannelRefusedException("down") : null;
            binding.Latest("control").LoseByPeer(1006);

            await Eventually(() => binding.Openings.Count(opening => opening.IsControl) >= 2, "the session tried again");

            await session.CloseAsync(1000, "bye", CancellationToken);

            Assert.Multiple(() => {
                Assert.That(session.State,                   Is.EqualTo(ChannelSessionState.Closed));
                Assert.That(binding.OpenedCount("live"),     Is.EqualTo(1));
                Assert.That(session.LostChannels,            Is.Empty);
            });

        }

        #endregion


        #region TheLimits_CountChannels_AndBulkChannels

        [Test]
        [CancelAfter(30000)]
        public async Task TheLimits_CountChannels_AndBulkChannels(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding, Limits: new ChannelSessionLimits { MaxChannels = 3, MaxBulkChannels = 1 });
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            var logs = await session.OpenChannelAsync(Bulk("logs"), CancellationToken);

            var bulk = await Assert.ThrowsAsync<ChannelLimitException>(() => session.OpenChannelAsync(Bulk("firmware"), CancellationToken));

            var live = await session.OpenChannelAsync(Realtime(), CancellationToken);

            var many = await Assert.ThrowsAsync<ChannelLimitException>(() => session.OpenChannelAsync(Privileged(), CancellationToken));

            Assert.Multiple(() => {
                Assert.That(bulk.Message,                       Does.Contain("1 bulk channel"));
                Assert.That(many.Message,                       Does.Contain("3 channels"));
                Assert.That(OpeningsOf(binding, "firmware"),    Is.Zero, "Never asked of the binding.");
                Assert.That(OpeningsOf(binding, "admin"),       Is.Zero);
            });

            // A closed channel makes room again.
            await live.CloseAsync(1000, "done", CancellationToken);
            await Eventually(() => session.Channels.Count == 2, "live closed");
            await session.OpenChannelAsync(Privileged(), CancellationToken);

            await logs.CloseAsync(1000, "done", CancellationToken);
            await Eventually(() => session.Channels.Count == 2, "logs closed");
            await session.OpenChannelAsync(Bulk("firmware"), CancellationToken);

        }

        #endregion

        #region TheLimits_CountAChannelBeingOpened

        [Test]
        [CancelAfter(30000)]
        public async Task TheLimits_CountAChannelBeingOpened(CancellationToken CancellationToken)
        {

            var binding = new GatedBinding();

            await using var session = new ChannelSession(new ChannelSessionOptions {
                                                             PeerIdentity  = Station,
                                                             Binding       = binding,
                                                             Limits        = new ChannelSessionLimits { MaxBulkChannels = 1 }
                                                         });

            await session.StartAsync(CancellationToken);

            binding.Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            var first = session.OpenChannelAsync(Bulk("logs"), CancellationToken);

            await Eventually(() => OpeningsOf(binding.Inner, "logs") == 1, "logs being opened");

            await Assert.ThrowsAsync<ChannelLimitException>(() => session.OpenChannelAsync(Bulk("firmware"), CancellationToken));

            binding.Gate.SetResult();
            await first;

            Assert.That(OpeningsOf(binding.Inner, "firmware"), Is.Zero);

        }

        /// <summary>
        /// A binding whose openings wait for a gate, once there is one.
        /// </summary>
        private sealed class GatedBinding : IChannelBinding
        {

            public FakeChannelBinding        Inner      { get; } = new ();
            public TaskCompletionSource?     Gate       { get; set; }
            public TransportBinding          Binding    => Inner.Binding;

            public async Task<IChannelTransport> OpenAsync(ChannelOpening     Opening,
                                                           CancellationToken  CancellationToken = default)
            {

                var transport = await Inner.OpenAsync(Opening, CancellationToken);

                if (Gate is TaskCompletionSource gate)
                    await gate.Task.WaitAsync(CancellationToken);

                return transport;

            }

        }

        #endregion

        #region TheLimits_WantANegotiation_AndATicket

        [Test]
        [CancelAfter(30000)]
        public async Task TheLimits_WantANegotiation_AndATicket(CancellationToken CancellationToken)
        {

            var limits = new ChannelSessionLimits { RequireNegotiation = true, RequireTicket = true };

            var binding = new FakeChannelBinding();
            await using (var unnegotiated = Watch(binding, Limits: limits))
            {

                await unnegotiated.Session.StartAsync(CancellationToken);

                var e = await Assert.ThrowsAsync<ChannelLimitException>(() => unnegotiated.Session.OpenChannelAsync(Realtime(), CancellationToken));
                Assert.That(e.Message, Does.Contain("negotiation"));

            }

            await using var negotiated = Watch(binding, Limits: limits, Negotiate: Counting());
            var session = negotiated.Session;

            await session.StartAsync(CancellationToken);

            await session.OpenChannelAsync(Realtime(), CancellationToken);

            var noTicket = await Assert.ThrowsAsync<ChannelLimitException>(() => session.OpenChannelAsync(Privileged(Ticket: null), CancellationToken));
            Assert.That(noTicket.Message, Does.Contain("ticket"));

            await Assert.ThrowsAsync<ChannelLimitException>(() => session.OpenChannelAsync(Privileged(Ticket: ""), CancellationToken));

            await session.OpenChannelAsync(Privileged(), CancellationToken);

            Assert.That(binding.Latest("admin").Opening.Options.Ticket, Is.EqualTo("ticket-1"));

        }

        #endregion

        #region TheLimits_SpaceTheOpenings_InOrder

        [Test]
        [CancelAfter(30000)]
        public async Task TheLimits_SpaceTheOpenings_InOrder(CancellationToken CancellationToken)
        {

            var interval  = TimeSpan.FromMilliseconds(200);
            var clock     = Stopwatch.StartNew();
            var at        = new ConcurrentDictionary<String, TimeSpan>();
            var binding   = new FakeChannelBinding { Refuse = opening => { at[opening.Options.Name] = clock.Elapsed; return null; } };

            await using var watched = Watch(binding, Limits: new ChannelSessionLimits { MinOpenInterval = interval });
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            var start = clock.Elapsed;

            await Task.WhenAll(session.OpenChannelAsync(Realtime("a"), CancellationToken),
                               session.OpenChannelAsync(Realtime("b"), CancellationToken),
                               session.OpenChannelAsync(Realtime("c"), CancellationToken));

            var times = new[] { at["a"], at["b"], at["c"] }.Order().ToArray();
            var slack = TimeSpan.FromMilliseconds(30);

            Assert.Multiple(() => {
                Assert.That(times[0] - start,       Is.LessThan(interval), "The first at once.");
                Assert.That(times[1] - times[0],    Is.GreaterThanOrEqualTo(interval - slack));
                Assert.That(times[2] - times[1],    Is.GreaterThanOrEqualTo(interval - slack));
            });

        }

        #endregion


        #region AnIdleChannel_IsClosed_ButNotWhileItIsUsed_AndIsNotLost

        [Test]
        [CancelAfter(30000)]
        public async Task AnIdleChannel_IsClosed_ButNotWhileItIsUsed_AndIsNotLost(CancellationToken CancellationToken)
        {

            // By a clock that only moves when it is told to: by the real one, a machine that stands still
            // for a moment lets the channel become idle, and rightly so.
            var clock   = new ManualChannelClock();
            var idle    = TimeSpan.FromMilliseconds(300);
            var step    = TimeSpan.FromMilliseconds(200);
            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding, PendingWork: _ => true, Clock: clock);
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            var logs      = await session.OpenChannelAsync(Bulk() with { IdleTimeout = idle }, CancellationToken);
            var transport = binding.Latest("logs");

            // Used for longer than its idle timeout: only sent to, then only received from.
            for (var i = 0; i < 6; i++)
            {
                await Pass(clock, step, logs);
                await logs.SendTextAsync($"chunk {i}", CancellationToken);
            }

            Assert.That(logs.Completion.IsCompleted, Is.False, "Not idle while it is sent to.");

            for (var i = 0; i < 6; i++)
            {
                await Pass(clock, step, logs);
                transport.Deliver(ChannelMessage.FromText($"ack {i}"));
                await logs.ReceiveAsync(CancellationToken);
            }

            Assert.That(logs.Completion.IsCompleted, Is.False, "Not idle while it is received from.");

            await Pass(clock, idle - TimeSpan.FromMilliseconds(1), logs);

            Assert.That(logs.Completion.IsCompleted, Is.False, "Not idle for long enough.");

            await Pass(clock, TimeSpan.FromMilliseconds(1), logs);

            var info  = await logs.Completion.WaitAsync(CancellationToken);

            await Eventually(() => session.Channels.Count == 1 && transport.IsDisposed, "logs gone");

            // Were it to be opened again, then by now.
            clock.Advance(TimeSpan.FromHours(1));
            await Task.Delay(200, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(info,                           Is.EqualTo(new ChannelCloseInfo(1000, $"The channel was idle for {idle}.", ChannelCloseScope.Channel, ClosedByPeer: false)));
                Assert.That(transport.ClosedWith,           Is.EqualTo(((UInt16) 1000, $"The channel was idle for {idle}.")));
                Assert.That(session.LostChannels,           Is.Empty, "Closed by this end: not lost.");
                Assert.That(session.State,                  Is.EqualTo(ChannelSessionState.Established));
                Assert.That(binding.OpenedCount("logs"),    Is.EqualTo(1), "Not opened again, work pending or not.");
            });

        }

        #endregion

        #region AClockThatIsSet_DoesNotChangeHowLongAChannelIsIdle(Hours)

        [Test]
        [CancelAfter(30000)]
        public async Task AClockThatIsSet_DoesNotChangeHowLongAChannelIsIdle([Values(1, -1)] Int32  Hours,
                                                                             CancellationToken      CancellationToken)
        {

            var clock   = new ManualChannelClock();
            await using var watched = Watch(new FakeChannelBinding(), Clock: clock);

            await watched.Session.StartAsync(CancellationToken);

            var channel = await watched.Session.OpenChannelAsync(Bulk() with { IdleTimeout = TimeSpan.FromMinutes(5) },
                                                                 CancellationToken);

            await Pass(clock, TimeSpan.FromMinutes(2), channel);
            await channel.SendTextAsync("still here", CancellationToken);

            clock.SetTimeOfDay(TimeSpan.FromHours(Hours));

            // Far enough for the session's timer to fire, so that it looks at the clock before the time is over.
            await Pass(clock, TimeSpan.FromMinutes(4), channel);
            Assert.That(channel.Completion.IsCompleted, Is.False, "Idle for 4 of 5 minutes.");

            await Pass(clock, TimeSpan.FromMinutes(1), channel);
            var info = await channel.Completion.WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);

            Assert.That(info.Reason, Is.EqualTo("The channel was idle for 00:05:00."));

        }

        #endregion

        #region AClockThatIsSet_DoesNotChangeHowLongAChannelIsOpen(Hours)

        [Test]
        [CancelAfter(30000)]
        public async Task AClockThatIsSet_DoesNotChangeHowLongAChannelIsOpen([Values(1, -1)] Int32  Hours,
                                                                             CancellationToken      CancellationToken)
        {

            var clock   = new ManualChannelClock();
            await using var watched = Watch(new FakeChannelBinding(), Clock: clock);

            await watched.Session.StartAsync(CancellationToken);

            var channel = await watched.Session.OpenChannelAsync(Privileged() with { IdleTimeout = TimeSpan.FromMinutes(4), MaxLifetime = TimeSpan.FromMinutes(5) },
                                                                 CancellationToken);

            await Pass(clock, TimeSpan.FromMinutes(2), channel);
            await channel.SendTextAsync("still here", CancellationToken);

            clock.SetTimeOfDay(TimeSpan.FromHours(Hours));

            // Far enough for the session's timer to fire, so that it looks at the clock before the time is over.
            await Pass(clock, TimeSpan.FromMinutes(2), channel);
            Assert.That(channel.Completion.IsCompleted, Is.False, "Open for 4 of 5 minutes, idle for 2 of 4.");

            await Pass(clock, TimeSpan.FromMinutes(1), channel);
            var info = await channel.Completion.WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);

            Assert.That(info.Reason, Is.EqualTo("The channel was open for its maximum lifetime of 00:05:00."));

        }

        #endregion

        #region AClockThatIsSet_DoesNotChangeThePauseBetweenTwoOpenings(Hours)

        [Test]
        [CancelAfter(30000)]
        public async Task AClockThatIsSet_DoesNotChangeThePauseBetweenTwoOpenings([Values(1, -1)] Int32  Hours,
                                                                                  CancellationToken      CancellationToken)
        {

            var clock   = new ManualChannelClock();
            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding, Limits: new ChannelSessionLimits { MinOpenInterval = TimeSpan.FromSeconds(10) }, Clock: clock);
            var session = watched.Session;

            await session.StartAsync(CancellationToken);
            await session.OpenChannelAsync(Realtime("a"), CancellationToken);

            clock.SetTimeOfDay(TimeSpan.FromHours(Hours));

            var second = session.OpenChannelAsync(Realtime("b"), CancellationToken);

            await Eventually(() => second.IsCompleted || clock.Waiting > 0, "b waits for its turn");
            Assert.That(binding.OpenedCount("b"), Is.Zero, "Not at once.");

            clock.Advance(TimeSpan.FromSeconds(9));
            Assert.That(clock.Waiting,            Is.EqualTo(1), "One second is left.");

            clock.Advance(TimeSpan.FromSeconds(1));
            await second.WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);

            Assert.That(binding.OpenedCount("b"), Is.EqualTo(1));

        }

        #endregion

        #region AChannel_IsClosedAfterItsMaxLifetime_UsedOrNot

        [Test]
        [CancelAfter(30000)]
        public async Task AChannel_IsClosedAfterItsMaxLifetime_UsedOrNot(CancellationToken CancellationToken)
        {

            var lifetime = TimeSpan.FromMilliseconds(400);
            var binding  = new FakeChannelBinding();
            await using var watched = Watch(binding);
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            var watch = Stopwatch.StartNew();
            var admin = await session.OpenChannelAsync(Privileged() with { MaxLifetime = lifetime, IdleTimeout = TimeSpan.FromMinutes(5) }, CancellationToken);

            while (!admin.Completion.IsCompleted && watch.Elapsed < TimeSpan.FromSeconds(5))
            {
                try
                {
                    await admin.SendTextAsync("still here", CancellationToken);
                }
                catch (InvalidOperationException)
                { }
                await Task.Delay(50, CancellationToken);
            }

            var info = await admin.Completion.WaitAsync(CancellationToken);

            Assert.Multiple(() => {
                Assert.That(info.Code,                       Is.EqualTo(1000));
                Assert.That(info.Reason,                     Is.EqualTo($"The channel was open for its maximum lifetime of {lifetime}."));
                Assert.That(info.ClosedByPeer,               Is.False);
                Assert.That(watch.Elapsed,                   Is.InRange(lifetime - TimeSpan.FromMilliseconds(50), lifetime + TimeSpan.FromSeconds(2)));
                Assert.That(binding.Latest("admin").ClosedWith?.Code, Is.EqualTo(1000));
                Assert.That(session.LostChannels,            Is.Empty);
            });

        }

        #endregion

    }

}
