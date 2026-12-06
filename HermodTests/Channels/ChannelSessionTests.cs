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
    /// The life of a channel session (white paper "EVQI Transport", section 4.7), over a binding in
    /// memory: established once its control channel is up and negotiated, Degraded by a lost channel
    /// until it is opened again or given up, every other channel closed once the control channel is
    /// lost - and the control channel opened again as the reconnect policy says, 4000 (Superseded) and
    /// Retry-After included.
    /// </summary>
    [TestFixture]
    [Category("Unit")]
    public class ChannelSessionTests
    {

        #region (private) Fixture

        private const String Station = "cs001";

        private sealed record Moved(ChannelSessionState Before, ChannelSessionState Now, String? Why);
        private sealed record Reconnecting(UInt32 Attempt, TimeSpan Delay, String Why);

        private sealed class Watched(ChannelSession Session) : IAsyncDisposable
        {

            public ChannelSession                     Session        { get; } = Session;
            public ConcurrentQueue<Moved>             Moves          { get; } = new ();
            public ConcurrentQueue<Reconnecting>      Reconnects     { get; } = new ();

            public ValueTask DisposeAsync()
                => Session.DisposeAsync();

        }

        /// <summary>
        /// A quick policy without jitter, so that its delays can be checked.
        /// </summary>
        private static WebSocketClientReconnectPolicy Quick(UInt32?    MaxAttempts         = null,
                                                            TimeSpan?  SupersededBackOff   = null)

            => new (InitialDelay:       TimeSpan.FromMilliseconds(20),
                    MaxDelay:           TimeSpan.FromMilliseconds(20),
                    JitterRatio:        0,
                    MaxAttempts:        MaxAttempts,
                    SupersededBackOff:  SupersededBackOff ?? TimeSpan.Zero);

        private static Watched Watch(FakeChannelBinding                                 Binding,
                                     WebSocketClientReconnectPolicy?                    Reconnect   = null,
                                     Func<IChannel, CancellationToken, Task<String?>>?  Negotiate   = null)
        {

            var watched = new Watched(new ChannelSession(new ChannelSessionOptions {
                                                             PeerIdentity  = Station,
                                                             Binding       = Binding,
                                                             Reconnect       = Reconnect,
                                                             Negotiate       = Negotiate,
                                                             // What the application does of a lost channel: what
                                                             // the session does by itself is ChannelPolicyTests'.
                                                             ReopenPolicyOf  = _ => ChannelReopenPolicy.Never
                                                         }));

            watched.Session.OnStateChanged += (timestamp, session, before, now, why) => {
                watched.Moves.Enqueue(new Moved(before, now, why));
                return Task.CompletedTask;
            };

            watched.Session.OnReconnecting += (timestamp, session, attempt, delay, why) => {
                watched.Reconnects.Enqueue(new Reconnecting(attempt, delay, why));
                return Task.CompletedTask;
            };

            return watched;

        }

        /// <summary>
        /// A negotiation that sends a NegotiateTransport over the control channel and hands out the given token.
        /// </summary>
        private static Func<IChannel, CancellationToken, Task<String?>> Negotiating(String Token)

            => async (control, cancellationToken) => {
                   await control.SendTextAsync("[2,\"1\",\"NegotiateTransport\",{}]", cancellationToken);
                   return Token;
               };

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

        private static ChannelOptions Bulk(String Name = "logs")
            => new (Name, ChannelClass.Bulk);

        private static ChannelOptions Realtime(String Name = "live")
            => new (Name, ChannelClass.Realtime);

        #endregion


        #region Start_OpensTheControlChannel_Negotiates_AndIsEstablished

        [Test]
        [CancelAfter(30000)]
        public async Task Start_OpensTheControlChannel_Negotiates_AndIsEstablished(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding, Negotiate: Negotiating("tok-1"));
            var session = watched.Session;

            Assert.That(session.State, Is.EqualTo(ChannelSessionState.Connecting));

            await session.StartAsync(CancellationToken);

            var opening = binding.Openings.Single();
            var control = binding.Latest("control");

            Assert.Multiple(() => {
                Assert.That(session.State,                           Is.EqualTo(ChannelSessionState.Established));
                Assert.That(opening.IsControl,                       Is.True);
                Assert.That(opening.PeerIdentity,                    Is.EqualTo(Station));
                Assert.That(opening.SessionToken,                    Is.Null, "The control channel is opened before any token is negotiated.");
                Assert.That(opening.Options.Class,                   Is.EqualTo(ChannelClass.Control));
                Assert.That(control.Sent.Single().Text,              Does.Contain("NegotiateTransport"));
                Assert.That(session.Channels.Select(c => c.Name),    Is.EqualTo(new[] { "control" }));
                Assert.That(session.Control!.Priority,               Is.EqualTo(new ChannelPriority(1)));
                Assert.That(watched.Moves.Single(),                  Is.EqualTo(new Moved(ChannelSessionState.Connecting, ChannelSessionState.Established, null)));
            });

            Assert.That(() => session.StartAsync(CancellationToken), Throws.InvalidOperationException);

        }

        #endregion

        #region AFurtherChannel_CarriesTheSessionToken_AndMessagesGoBothWays

        [Test]
        [CancelAfter(30000)]
        public async Task AFurtherChannel_CarriesTheSessionToken_AndMessagesGoBothWays(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding, Negotiate: Negotiating("tok-1"));
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            var logs      = await session.OpenChannelAsync(Bulk() with { Representation = "cbor" }, CancellationToken);
            var transport = binding.Latest("logs");

            Assert.Multiple(() => {
                Assert.That(transport.Opening.IsControl,      Is.False);
                Assert.That(transport.Opening.SessionToken,   Is.EqualTo("tok-1"));
                Assert.That(transport.Opening.PeerIdentity,   Is.EqualTo(Station));
                Assert.That(logs.Name,                        Is.EqualTo("logs"));
                Assert.That(logs.Class,                       Is.EqualTo(ChannelClass.Bulk));
                Assert.That(logs.Binding,                     Is.EqualTo(TransportBinding.SSH));
                Assert.That(logs.Representation,              Is.EqualTo("cbor"));
                Assert.That(logs.SubProtocol,                 Is.EqualTo("ocpp2.1"));
                Assert.That(logs.Priority,                    Is.EqualTo(new ChannelPriority(6, Incremental: true)));
                Assert.That(logs.Priority.ToString(),         Is.EqualTo("u=6, i"));
                Assert.That(session.Channels,                 Has.Count.EqualTo(2));
            });

            await logs.SendBinaryAsync(new Byte[] { 0xA1, 0x01 }, CancellationToken);
            await logs.SendTextAsync  ("hello",                   CancellationToken);

            transport.Deliver(ChannelMessage.FromText("[3,\"1\",{}]"));
            transport.Deliver(ChannelMessage.FromBinary(new Byte[] { 0x42 }));

            var first  = await logs.ReceiveAsync(CancellationToken);
            var second = await logs.ReceiveAsync(CancellationToken);

            await logs.UpdatePriorityAsync(new ChannelPriority(2), CancellationToken);

            Assert.Multiple(() => {
                Assert.That(transport.Sent.Select(m => m.Kind),   Is.EqualTo(new[] { ChannelMessageKind.Binary, ChannelMessageKind.Text }));
                Assert.That(transport.Sent.First().Payload.ToArray(), Is.EqualTo(new Byte[] { 0xA1, 0x01 }));
                Assert.That(first!.Text,                          Is.EqualTo("[3,\"1\",{}]"));
                Assert.That(second!.Kind,                         Is.EqualTo(ChannelMessageKind.Binary));
                Assert.That(second.Text,                          Is.Null);
                Assert.That(second.Payload.ToArray(),             Is.EqualTo(new Byte[] { 0x42 }));
                Assert.That(transport.Priorities.Single(),        Is.EqualTo(new ChannelPriority(2)));
                Assert.That(logs.Priority,                        Is.EqualTo(new ChannelPriority(2)));
            });

        }

        #endregion

        #region OpenChannel_RefusesAControlChannel_ADuplicateName_AndANotEstablishedSession

        [Test]
        [CancelAfter(30000)]
        public async Task OpenChannel_RefusesAControlChannel_ADuplicateName_AndANotEstablishedSession(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding);
            var session = watched.Session;

            Assert.That(() => session.OpenChannelAsync(Bulk(), CancellationToken), Throws.InvalidOperationException, "Not started.");

            await session.StartAsync(CancellationToken);
            await session.OpenChannelAsync(Bulk(), CancellationToken);

            Assert.Multiple(() => {
                Assert.That(() => session.OpenChannelAsync(new ChannelOptions("second", ChannelClass.Control), CancellationToken), Throws.ArgumentException);
                Assert.That(() => session.OpenChannelAsync(Bulk(),                                              CancellationToken), Throws.ArgumentException);
                Assert.That(() => session.OpenChannelAsync(Realtime("control"),                                 CancellationToken), Throws.ArgumentException);
                Assert.That(() => session.AcceptChannelsAsync(CancellationToken),                                                   Throws.TypeOf<NotSupportedException>());
                Assert.That(() => new ChannelOptions(" ", ChannelClass.Bulk),                                                       Throws.ArgumentException);
                Assert.That(() => new ChannelPriority(8),                                                                           Throws.TypeOf<ArgumentOutOfRangeException>());
            });

            Assert.That(binding.OpenedCount("logs"), Is.EqualTo(1));

        }

        #endregion


        #region AChannelLostByThePeer_DegradesTheSession_UntilItIsOpenedAgain

        [Test]
        [CancelAfter(30000)]
        public async Task AChannelLostByThePeer_DegradesTheSession_UntilItIsOpenedAgain(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding);
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            var live = await session.OpenChannelAsync(Realtime(), CancellationToken);

            binding.Latest("live").LoseByPeer(1006, "gone", ChannelCloseScope.Connection);

            var info = await live.Completion.WaitAsync(CancellationToken);

            // The state moves under the session's lock, its event right after: wait for the event.
            await Eventually(() => watched.Moves.Any(m => m.Now == ChannelSessionState.Degraded), "told it is Degraded");

            Assert.Multiple(() => {
                Assert.That(info,                                    Is.EqualTo(new ChannelCloseInfo(1006, "gone", ChannelCloseScope.Connection, ClosedByPeer: true)));
                Assert.That(session.LostChannels,                    Is.EqualTo(new[] { "live" }));
                Assert.That(session.Channels.Select(c => c.Name),    Is.EqualTo(new[] { "control" }));
                Assert.That(watched.Moves.Last().Why,                Does.Contain("'live' was lost"));
            });

            await session.OpenChannelAsync(Realtime(), CancellationToken);

            Assert.Multiple(() => {
                Assert.That(session.State,               Is.EqualTo(ChannelSessionState.Established));
                Assert.That(session.LostChannels,        Is.Empty);
                Assert.That(watched.Moves.Last(),        Is.EqualTo(new Moved(ChannelSessionState.Degraded, ChannelSessionState.Established, "'live' is open again.")));
                Assert.That(binding.OpenedCount("live"), Is.EqualTo(2));
            });

        }

        #endregion

        #region ALostChannelThatIsForgotten_NoLongerDegradesTheSession

        [Test]
        [CancelAfter(30000)]
        public async Task ALostChannelThatIsForgotten_NoLongerDegradesTheSession(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding);
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            await session.OpenChannelAsync(Realtime(),  CancellationToken);
            await session.OpenChannelAsync(Bulk(),      CancellationToken);

            binding.Latest("live").LoseByPeer(1011);
            binding.Latest("logs").LoseByPeer(1011);

            await Eventually(() => session.LostChannels.Count == 2 &&
                                   watched.Moves.Any(m => m.Now == ChannelSessionState.Degraded), "both lost, and told so");

            Assert.That(await session.Forget("live"),    Is.True);
            Assert.That(session.State,                   Is.EqualTo(ChannelSessionState.Degraded), "One is still lost.");
            Assert.That(await session.Forget("live"),    Is.False);
            Assert.That(await session.Forget("logs"),    Is.True);

            Assert.Multiple(() => {
                Assert.That(session.State,           Is.EqualTo(ChannelSessionState.Established));
                Assert.That(session.LostChannels,    Is.Empty);
                Assert.That(watched.Moves.Last(),    Is.EqualTo(new Moved(ChannelSessionState.Degraded, ChannelSessionState.Established, "'logs' was given up.")));
            });

        }

        #endregion

        #region AChannelClosedNormally_OrByThisEnd_IsNotLost

        [Test]
        [CancelAfter(30000)]
        public async Task AChannelClosedNormally_OrByThisEnd_IsNotLost(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding);
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            var logs = await session.OpenChannelAsync(Bulk(),     CancellationToken);
            var live = await session.OpenChannelAsync(Realtime(), CancellationToken);

            binding.Latest("logs").LoseByPeer(1000, "done");
            await live.CloseAsync(1000, "no longer needed", CancellationToken);

            var logsInfo = await logs.Completion.WaitAsync(CancellationToken);
            var liveInfo = await live.Completion.WaitAsync(CancellationToken);

            await Eventually(() => session.Channels.Count == 1, "only the control channel left");

            Assert.Multiple(() => {
                Assert.That(session.State,                       Is.EqualTo(ChannelSessionState.Established));
                Assert.That(session.LostChannels,                Is.Empty);
                Assert.That(logsInfo.ClosedByPeer,               Is.True);
                Assert.That(liveInfo,                            Is.EqualTo(new ChannelCloseInfo(1000, "no longer needed", ChannelCloseScope.Channel, ClosedByPeer: false)));
                Assert.That(binding.Latest("live").ClosedWith,   Is.EqualTo(((UInt16) 1000, "no longer needed")));
                Assert.That(binding.Latest("live").IsDisposed,   Is.True);
            });

            // A closed channel's name is free again.
            await session.OpenChannelAsync(Realtime(), CancellationToken);

        }

        #endregion


        #region LosingTheControlChannel_ClosesEveryOtherChannel_AndTheSessionComesBack

        [Test]
        [CancelAfter(30000)]
        public async Task LosingTheControlChannel_ClosesEveryOtherChannel_AndTheSessionComesBack(CancellationToken CancellationToken)
        {

            var tokens  = 0;
            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding,
                                            Quick(),
                                            (control, cancellationToken) => Task.FromResult<String?>($"tok-{Interlocked.Increment(ref tokens)}"));
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            var live = await session.OpenChannelAsync(Realtime(), CancellationToken);
            var logs = await session.OpenChannelAsync(Bulk(),     CancellationToken);

            binding.Latest("live").LoseByPeer(1006);
            await Eventually(() => session.State == ChannelSessionState.Degraded, "Degraded");

            // The control channel goes, and the session keeps out until the binding takes it again.
            var down = true;
            binding.Refuse = opening => down && opening.IsControl ? new ChannelRefusedException("down") : null;

            binding.Latest("control").LoseByPeer(1006, "connection reset");

            var logsInfo = await logs.Completion.WaitAsync(CancellationToken);

            await Eventually(() => watched.Reconnects.Count >= 2, "two attempts");

            Assert.Multiple(() => {
                Assert.That(session.State,                       Is.EqualTo(ChannelSessionState.Reconnecting).Or.EqualTo(ChannelSessionState.Connecting));
                Assert.That(logsInfo.Scope,                      Is.EqualTo(ChannelCloseScope.Session));
                Assert.That(logsInfo.ClosedByPeer,               Is.True);
                Assert.That(logsInfo.Code,                       Is.EqualTo(1006));
                Assert.That(binding.Latest("logs").ClosedWith,   Is.EqualTo(((UInt16) 1001, "The session lost its control channel.")));
                Assert.That(binding.Latest("logs").IsDisposed,   Is.True);
                Assert.That(session.Channels,                    Is.Empty);
                Assert.That(session.LostChannels,                Is.Empty, "What was lost is forgotten with the control channel.");
                Assert.That(session.Control,                     Is.Null);
                Assert.That(watched.Reconnects.First(),          Is.EqualTo(new Reconnecting(1, TimeSpan.FromMilliseconds(20), "The control channel was lost: 1006 connection reset")));
                Assert.That(watched.Reconnects.ElementAt(1).Attempt, Is.EqualTo(2));
                Assert.That(watched.Reconnects.ElementAt(1).Why, Does.Contain("could not be opened: down"));
                Assert.That(live.Completion.IsCompleted,         Is.True);
            });

            Assert.That(() => session.OpenChannelAsync(Bulk(), CancellationToken), Throws.InvalidOperationException);

            down = false;

            await Eventually(() => session.State == ChannelSessionState.Established, "Established again");

            var again = await session.OpenChannelAsync(Bulk(), CancellationToken);

            Assert.Multiple(() => {
                Assert.That(binding.OpenedCount("control"),               Is.EqualTo(2));
                Assert.That(binding.Latest("logs").Opening.SessionToken,  Is.EqualTo("tok-2"), "A further channel carries the token of the new negotiation.");
                Assert.That(session.Channels.Select(c => c.Name),         Is.EquivalentTo(new[] { "control", "logs" }));
                Assert.That(watched.Moves.Select(m => m.Now),             Does.Contain(ChannelSessionState.Reconnecting));
            });

            // The attempts start from 1 again after the session was established.
            binding.Latest("control").LoseByPeer(1006);
            await Eventually(() => session.State == ChannelSessionState.Established && binding.OpenedCount("control") == 3, "Established a third time");

            Assert.That(watched.Reconnects.Last().Attempt, Is.EqualTo(1));

        }

        #endregion

        #region WithoutAPolicy_LosingTheControlChannel_ClosesTheSession

        [Test]
        [CancelAfter(30000)]
        public async Task WithoutAPolicy_LosingTheControlChannel_ClosesTheSession(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding);
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            var logs = await session.OpenChannelAsync(Bulk(), CancellationToken);

            binding.Latest("control").LoseByPeer(1011, "server failed");

            var info = await session.Completion.WaitAsync(CancellationToken);

            Assert.Multiple(() => {
                Assert.That(session.State,                  Is.EqualTo(ChannelSessionState.Closed));
                Assert.That(info.Code,                      Is.EqualTo(1011));
                Assert.That(info.Scope,                     Is.EqualTo(ChannelCloseScope.Session));
                Assert.That(info.ClosedByPeer,              Is.True);
                Assert.That(logs.Completion.IsCompleted,    Is.True);
                Assert.That(binding.OpenedCount("control"), Is.EqualTo(1));
                Assert.That(watched.Reconnects,             Is.Empty);
                Assert.That(watched.Moves.Last().Now,       Is.EqualTo(ChannelSessionState.Closed));
            });

        }

        #endregion

        #region ARefusedStart_WithoutAPolicy_Throws_AndTheSessionIsClosed

        [Test]
        [CancelAfter(30000)]
        public async Task ARefusedStart_WithoutAPolicy_Throws_AndTheSessionIsClosed(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding { Refuse = opening => new ChannelRefusedException("unauthorized") };
            await using var watched = Watch(binding);
            var session = watched.Session;

            var refused = await Assert.ThrowsAsync<ChannelRefusedException>(() => session.StartAsync(CancellationToken));

            Assert.Multiple(() => {
                Assert.That(refused!.Message,               Is.EqualTo("unauthorized"));
                Assert.That(session.State,                  Is.EqualTo(ChannelSessionState.Closed));
                Assert.That(session.Completion.IsCompleted, Is.True);
                Assert.That(binding.Openings,               Has.Count.EqualTo(1));
            });

        }

        #endregion

        #region AFinalRefusal_EndsTheAttempts

        [Test]
        [CancelAfter(30000)]
        public async Task AFinalRefusal_EndsTheAttempts(CancellationToken CancellationToken)
        {

            var refusals = 0;
            var binding  = new FakeChannelBinding {
                               Refuse = opening => Interlocked.Increment(ref refusals) == 1
                                                       ? new ChannelRefusedException("busy")
                                                       : new ChannelRefusedException("bad credentials", Final: true)
                           };
            await using var watched = Watch(binding, Quick());

            var refused = await Assert.ThrowsAsync<ChannelRefusedException>(() => watched.Session.StartAsync(CancellationToken));

            Assert.Multiple(() => {
                Assert.That(refused!.Final,             Is.True);
                Assert.That(binding.Openings,           Has.Count.EqualTo(2));
                Assert.That(watched.Reconnects,         Has.Count.EqualTo(1));
                Assert.That(watched.Session.State,      Is.EqualTo(ChannelSessionState.Closed));
            });

        }

        #endregion

        #region MaxAttempts_EndsTheAttempts

        [Test]
        [CancelAfter(30000)]
        public async Task MaxAttempts_EndsTheAttempts(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding { Refuse = opening => new ChannelRefusedException("down") };
            await using var watched = Watch(binding, Quick(MaxAttempts: 2));

            await Assert.ThrowsAsync<ChannelRefusedException>(() => watched.Session.StartAsync(CancellationToken));

            Assert.Multiple(() => {
                Assert.That(binding.Openings,                          Has.Count.EqualTo(3), "The first attempt, and two more.");
                Assert.That(watched.Reconnects.Select(r => r.Attempt), Is.EqualTo(new[] { 1U, 2U }));
                Assert.That(watched.Session.State,                     Is.EqualTo(ChannelSessionState.Closed));
            });

        }

        #endregion

        #region ASupersededControlChannel_StaysAway_AnUnresponsiveOneComesBackAtOnce

        [Test]
        [CancelAfter(30000)]
        public async Task ASupersededControlChannel_StaysAway_AnUnresponsiveOneComesBackAtOnce(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding, Quick(SupersededBackOff: TimeSpan.FromMilliseconds(400)));
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            binding.Latest("control").LoseByPeer(4001, "Unresponsive");
            await Eventually(() => binding.OpenedCount("control") == 2 && session.State == ChannelSessionState.Established, "back after 4001");

            binding.Latest("control").LoseByPeer(4000, "Superseded");
            await Eventually(() => binding.OpenedCount("control") == 3 && session.State == ChannelSessionState.Established, "back after 4000");

            Assert.That(watched.Reconnects.Select(r => r.Delay),
                        Is.EqualTo(new[] { TimeSpan.FromMilliseconds(20), TimeSpan.FromMilliseconds(400) }));

        }

        #endregion

        #region ARetryAfter_IsWaitedFor

        [Test]
        [CancelAfter(30000)]
        public async Task ARetryAfter_IsWaitedFor(CancellationToken CancellationToken)
        {

            var refusals = 0;
            var binding  = new FakeChannelBinding {
                               Refuse = opening => Interlocked.Increment(ref refusals) == 1
                                                       ? new ChannelRefusedException("busy", RetryAfter: TimeSpan.FromMilliseconds(300))
                                                       : null
                           };
            await using var watched = Watch(binding, Quick());
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            binding.Latest("control").LoseByPeer(1013, "try again later", RetryAfter: TimeSpan.FromMilliseconds(250));
            await Eventually(() => binding.OpenedCount("control") == 2 && session.State == ChannelSessionState.Established, "back");

            Assert.That(watched.Reconnects.Select(r => r.Delay),
                        Is.EqualTo(new[] { TimeSpan.FromMilliseconds(300), TimeSpan.FromMilliseconds(250) }));

        }

        #endregion

        #region AFailedNegotiation_FailsTheAttempt

        [Test]
        [CancelAfter(30000)]
        public async Task AFailedNegotiation_FailsTheAttempt(CancellationToken CancellationToken)
        {

            var negotiations = 0;
            var binding      = new FakeChannelBinding();
            await using var watched = Watch(binding,
                                            Quick(),
                                            (control, cancellationToken) => Interlocked.Increment(ref negotiations) == 1
                                                                                ? throw new InvalidDataException("no NegotiateTransport")
                                                                                : Task.FromResult<String?>("tok"));

            await watched.Session.StartAsync(CancellationToken);

            Assert.Multiple(() => {
                Assert.That(watched.Session.State,                Is.EqualTo(ChannelSessionState.Established));
                Assert.That(binding.OpenedCount("control"),       Is.EqualTo(2));
                Assert.That(binding.Opened[0].ClosedWith?.Code,   Is.EqualTo(1001), "The control channel of the failed attempt is closed.");
                Assert.That(binding.Opened[0].IsDisposed,         Is.True);
                Assert.That(watched.Reconnects.Single().Why,      Does.Contain("no NegotiateTransport"));
            });

        }

        #endregion


        #region Close_ClosesEveryChannel_AndTheSession

        [Test]
        [CancelAfter(30000)]
        public async Task Close_ClosesEveryChannel_AndTheSession(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding, Quick());
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            var logs = await session.OpenChannelAsync(Bulk(), CancellationToken);

            await session.CloseAsync(1000, "bye", CancellationToken);

            var expected     = new ChannelCloseInfo(1000, "bye", ChannelCloseScope.Session, ClosedByPeer: false);
            var sessionInfo  = await session.Completion.WaitAsync(CancellationToken);
            var logsInfo     = await logs.Completion.WaitAsync(CancellationToken);

            Assert.Multiple(() => {
                Assert.That(session.State,                          Is.EqualTo(ChannelSessionState.Closed));
                Assert.That(sessionInfo,                            Is.EqualTo(expected));
                Assert.That(logsInfo,                               Is.EqualTo(expected));
                Assert.That(session.Channels,                       Is.Empty);
                Assert.That(binding.Latest("logs").ClosedWith,      Is.EqualTo(((UInt16) 1000, "bye")));
                Assert.That(binding.Latest("control").ClosedWith,   Is.EqualTo(((UInt16) 1000, "bye")));
                Assert.That(binding.Latest("control").IsDisposed,   Is.True);
                Assert.That(watched.Moves.Last(),                   Is.EqualTo(new Moved(ChannelSessionState.Established, ChannelSessionState.Closed, "Closed: bye")));
            });

            Assert.That(() => session.OpenChannelAsync(Bulk("again"), CancellationToken), Throws.InvalidOperationException);

            await session.CloseAsync(1000, "twice", CancellationToken);

            await Task.Delay(100, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(binding.OpenedCount("control"), Is.EqualTo(1), "A closed session does not come back.");
                Assert.That(watched.Reconnects,             Is.Empty);
            });

        }

        #endregion

        #region Close_FinishesOnceEveryChannelIsClosed_WithItsOwnReason

        [Test]
        [CancelAfter(30000)]
        public async Task Close_FinishesOnceEveryChannelIsClosed_WithItsOwnReason(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding, Quick());
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            // A channel slow to close: the session waits for it, and its loop, woken by the close, does
            // not finish the session meanwhile.
            binding.CloseDelay = TimeSpan.FromMilliseconds(300);
            await session.OpenChannelAsync(Bulk(), CancellationToken);

            var slow    = binding.Latest("logs");
            var closing = session.CloseAsync(1000, "bye", CancellationToken);

            await session.Completion.WaitAsync(CancellationToken);

            Assert.Multiple(() => {
                Assert.That(slow.ClosedWith,                                            Is.EqualTo(((UInt16) 1000, "bye")), "Closed before the session is.");
                Assert.That(watched.Moves.Where(m => m.Now == ChannelSessionState.Closed),
                                                                                        Is.EqualTo(new[] { new Moved(ChannelSessionState.Established, ChannelSessionState.Closed, "Closed: bye") }));
            });

            await closing;

        }

        #endregion

        #region AHandlerThatDisposesTheClosedSession_DoesNotHangTheClose

        [Test]
        [CancelAfter(30000)]
        public async Task AHandlerThatDisposesTheClosedSession_DoesNotHangTheClose(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding, Quick());
            var session  = watched.Session;
            var disposed = false;

            session.OnStateChanged += async (timestamp, sender, before, now, why) => {
                if (now == ChannelSessionState.Closed)
                {
                    await sender.DisposeAsync();
                    disposed = true;
                }
            };

            await session.StartAsync(CancellationToken);
            await session.OpenChannelAsync(Bulk(), CancellationToken);

            await session.CloseAsync(1000, "bye", CancellationToken).WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);

            Assert.Multiple(() => {
                Assert.That(disposed,         Is.True);
                Assert.That(session.State,    Is.EqualTo(ChannelSessionState.Closed));
            });

        }

        #endregion

        #region ClosingTheControlChannel_ClosesTheSession

        [Test]
        [CancelAfter(30000)]
        public async Task ClosingTheControlChannel_ClosesTheSession(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding, Quick());
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            var logs = await session.OpenChannelAsync(Bulk(), CancellationToken);

            await session.Control!.CloseAsync(1001, "station shuts down", CancellationToken);

            var info     = await session.Completion.WaitAsync(CancellationToken);
            var logsInfo = await logs.Completion.WaitAsync(CancellationToken);

            Assert.Multiple(() => {
                Assert.That(info,                           Is.EqualTo(new ChannelCloseInfo(1001, "station shuts down", ChannelCloseScope.Session, ClosedByPeer: false)));
                Assert.That(logsInfo.Scope,                 Is.EqualTo(ChannelCloseScope.Session));
                Assert.That(session.State,                  Is.EqualTo(ChannelSessionState.Closed));
                Assert.That(watched.Reconnects,             Is.Empty);
                Assert.That(binding.OpenedCount("control"), Is.EqualTo(1));
            });

        }

        #endregion

        #region ACancelledStart_ClosesTheSession

        [Test]
        [CancelAfter(30000)]
        public async Task ACancelledStart_ClosesTheSession(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding { Refuse = opening => new ChannelRefusedException("down") };
            await using var watched = Watch(binding, Quick());

            using var cancel = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);

            var starting = watched.Session.StartAsync(cancel.Token);

            await Eventually(() => binding.Openings.Count >= 2, "a second attempt");
            cancel.Cancel();

            Assert.That(() => starting, Throws.InstanceOf<OperationCanceledException>());

            await watched.Session.Completion.WaitAsync(CancellationToken);

            var openings = binding.Openings.Count;
            await Task.Delay(100, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(watched.Session.State,  Is.EqualTo(ChannelSessionState.Closed));
                Assert.That(openings,               Is.GreaterThan(1));
                Assert.That(binding.Openings.Count, Is.EqualTo(openings), "No attempt after the session closed.");
            });

        }

        #endregion


        #region TheEventAdapter_RaisesWhatArrives_InOrder_AndTheClose

        [Test]
        [CancelAfter(30000)]
        public async Task TheEventAdapter_RaisesWhatArrives_InOrder_AndTheClose(CancellationToken CancellationToken)
        {

            var binding = new FakeChannelBinding();
            await using var watched = Watch(binding);
            var session = watched.Session;

            await session.StartAsync(CancellationToken);

            var live      = await session.OpenChannelAsync(Realtime(), CancellationToken);
            var transport = binding.Latest("live");
            var heard     = new ConcurrentQueue<String>();
            var closed    = new TaskCompletionSource<ChannelCloseInfo>(TaskCreationOptions.RunContinuationsAsynchronously);

            await using var adapter = new ChannelEventAdapter(live);

            adapter.OnTextMessageReceived   += (timestamp, channel, text, cancellationToken) => {
                heard.Enqueue($"{channel.Name}: {text}");
                return Task.CompletedTask;
            };

            adapter.OnTextMessageReceived   += (timestamp, channel, text, cancellationToken) => throw new InvalidOperationException("A failing handler.");

            adapter.OnBinaryMessageReceived += (timestamp, channel, data, cancellationToken) => {
                heard.Enqueue($"{channel.Name}: {Convert.ToHexString(data.Span)}");
                return Task.CompletedTask;
            };

            adapter.OnClosed                += (timestamp, channel, info, cancellationToken) => {
                closed.TrySetResult(info);
                return Task.CompletedTask;
            };

            transport.Deliver(ChannelMessage.FromText("one"));
            transport.Deliver(ChannelMessage.FromBinary(new Byte[] { 0xCA, 0xFE }));
            transport.Deliver(ChannelMessage.FromText("three"));

            adapter.Start();

            Assert.That(() => adapter.Start(), Throws.InvalidOperationException);

            await Eventually(() => heard.Count == 3, "three messages");

            transport.LoseByPeer(1006, "gone");

            var info = await closed.Task.WaitAsync(CancellationToken);
            await adapter.Completion.WaitAsync(CancellationToken);

            Assert.Multiple(() => {
                Assert.That(heard,         Is.EqualTo(new[] { "live: one", "live: CAFE", "live: three" }));
                Assert.That(info.Code,     Is.EqualTo(1006));
                Assert.That(info.Reason,   Is.EqualTo("gone"));
            });

        }

        #endregion

    }

}
