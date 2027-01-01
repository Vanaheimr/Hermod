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
using System.Diagnostics;

using NUnit.Framework;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.Tests;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;
using org.GraphDefined.Vanaheimr.Hermod.Channels;
using org.GraphDefined.Vanaheimr.Hermod.Messaging;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Tests
{

    /// <summary>
    /// A channel session over SSH (white paper "EVQI Transport", section 4.9), against our own server:
    /// the control channel's HELLO says nothing of sessions, a further one's says what it is; the
    /// control and bulk channels share the connection of their login, a realtime or privileged one has
    /// one of its own; the
    /// server judges every further channel on books of its own - so it is no second connection of the
    /// control channel, but a second of itself is; and a lost connection takes every channel of it.
    /// </summary>
    [TestFixture]
    [Category("Loopback")]
    public class SshChannelBindingTests
    {

        #region (private) Fixture

        private const String OCPP     = "ocpp@open.charging.cloud";
        private const String Station  = "cs001";

        private readonly ISshHostKey  hostKey     = SshHostKey.GenerateEd25519();
        private readonly ISshHostKey  stationKey  = SshHostKey.GenerateEd25519();

        /// <summary>
        /// A HELLO as the server saw it: who signed in, over which SSH connection, and what it said.
        /// </summary>
        private sealed record Seen(String Login, String ConnectionId, SshMessageHello Hello)
        {
            public JObject                JSON          => Hello.JSON;
            public IReadOnlyList<String>  Subprotocols  => Hello.Subprotocols;
            public SshChannelHello?       Channel       => SshChannelHello.Read(Hello);
        }

        private sealed record Running(SshServer                                Server,
                                      IPPort                                   Port,
                                      SshMessageServer                         Messages,
                                      ConcurrentQueue<Seen>                    Hellos,
                                      ConcurrentQueue<SshDuplicateConnection>  Duplicates) : IAsyncDisposable
        {
            public ValueTask DisposeAsync() => Server.DisposeAsync();
        }

        /// <summary>
        /// A server of "ocpp2.1" that serves every login as the station "cs001", echoes what it is sent -
        /// and refuses a HELLO where the given function says so.
        /// </summary>
        private async Task<Running> StartAsync(CancellationToken                    CancellationToken,
                                               Func<SshMessageHello, SshHelloVerdict?>?  Refuse = null)
        {

            var hellos      = new ConcurrentQueue<Seen>();
            var duplicates  = new ConcurrentQueue<SshDuplicateConnection>();

            var messages    = new SshMessageServer(new SshMessageServerOptions {
                                  Subsystem     = OCPP,
                                  Subprotocols  = [ "ocpp2.1" ],
                                  ProbeTimeout  = TimeSpan.FromSeconds(1)
                              }) {
                                  ValidateHello = (server, context, hello, subprotocol, ct) => {
                                      hellos.Enqueue(new Seen(context.Session.Username.ToString(), context.Session.ConnectionId, hello));
                                      return ValueTask.FromResult(Refuse?.Invoke(hello) ?? SshHelloVerdict.Accept(Identity: Station));
                                  }
                              };

            messages.OnDuplicateConnection   += (timestamp, sender, duplicate, ct) => {
                                                    duplicates.Enqueue(duplicate);
                                                    return Task.CompletedTask;
                                                };

            messages.OnTextMessageReceived   += (timestamp, sender, connection, text,  ct) => connection.SendTextMessage  ($"echo:{text}", ct);
            messages.OnBinaryMessageReceived += (timestamp, sender, connection, bytes, ct) => connection.SendBinaryMessage([ .. bytes, 0xFF ], ct);

            var server      = new SshServer(new SshServerOptions {
                                  HostKeys       = [ hostKey ],
                                  Authenticator  = SshUserAuthenticator.ForAuthorizedKeys(stationKey.PublicKeyBlob),
                                  Subsystems     = (session, name, ct) => ValueTask.FromResult<SshSubsystemHandler?>(name == OCPP ? messages.Handler : null)
                              });

            await server.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto), CancellationToken);

            return new Running(server, server.LocalEndPoint.Port, messages, hellos, duplicates);

        }

        /// <summary>
        /// The binding of "cs001": the login "cs001" for the session's own role, "cs001-&lt;role&gt;" for another.
        /// </summary>
        private SshChannelBinding Binding(Running Running, SshChannelShape? Shape = null, TimeSpan? CloseTimeout = null)

            => new (new SshChannelBindingOptions {
                        ShapeOf       = options => Shape is SshChannelShape shape && options.Class != ChannelClass.Control
                                                       ? shape
                                                       : SshChannelBindingOptions.DefaultShapeOf(options),
                        Host          = "127.0.0.1",
                        Port          = Running.Port,
                        CloseTimeout  = CloseTimeout ?? SshMessageConnection.DefaultCloseTimeout,
                        Subprotocols  = [ "ocpp2.0.1", "ocpp2.1" ],
                        Login         = role => new SSHClientOptions {
                                                    Username       = User_Id.Parse(role is null ? Station : $"{Station}-{role}"),
                                                    VerifyHostKey  = blob => blob.AsSpan().SequenceEqual(hostKey.PublicKeyBlob),
                                                    Credentials    = [ stationKey ]
                                                }
                    });

        private static ChannelSession Session(SshChannelBinding                 Binding,
                                              WebSocketClientReconnectPolicy?   Reconnect = null)

            => new (new ChannelSessionOptions {
                        PeerIdentity  = Station,
                        Binding       = Binding,
                        Reconnect     = Reconnect,
                        Negotiate     = (control, ct) => Task.FromResult<String?>("tok-1")
                    });

        private static async Task Eventually(Func<Boolean> Condition, String What, Int32 Seconds = 10)
        {
            var until = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(Seconds);
            while (!Condition())
            {
                if (DateTimeOffset.UtcNow > until)
                    Assert.Fail($"{What} did not happen within {Seconds} s.");
                await Task.Delay(20);
            }
        }

        /// <summary>
        /// The server sends its WELCOME first and puts the connection on its books after: wait for them.
        /// </summary>
        private static async Task<SshMessageConnection> ServedOf(Running Running, String? Channel)
        {
            await Eventually(() => Running.Messages.ConnectionsOf(Station, Channel).Count == 1, $"The server serving '{Channel ?? "control"}'");
            return Running.Messages.ConnectionsOf(Station, Channel).Single();
        }

        private static ChannelOptions Bulk(String Name = "logs")
            => new (Name, ChannelClass.Bulk);

        #endregion


        #region TheControlChannel_SaysNothingOfSessions_AFurtherOneSaysWhatItIs_OnTheSharedConnection

        [Test]
        [CancelAfter(60000)]
        public async Task TheControlChannel_SaysNothingOfSessions_AFurtherOneSaysWhatItIs_OnTheSharedConnection(CancellationToken CancellationToken)
        {

            await using var running  = await StartAsync(CancellationToken);
            await using var binding  = Binding(running);
            await using var session  = Session(binding);

            await session.StartAsync(CancellationToken);

            var logs     = await session.OpenChannelAsync(Bulk() with { Representation = "cbor", Ticket = "not for bulk" }, CancellationToken);

            var control  = await ServedOf(running, null);
            var served   = await ServedOf(running, "logs");
            var hellos   = running.Hellos.ToArray();

            Assert.Multiple(() => {

                Assert.That(hellos,                                     Has.Length.EqualTo(2));
                Assert.That(hellos[0].Channel,                          Is.Null, "The control channel's HELLO says nothing of sessions.");
                Assert.That(hellos[0].JSON.ContainsKey("evqiSession"),  Is.False);
                Assert.That(hellos[0].Subprotocols,                     Is.EqualTo(new[] { "ocpp2.0.1", "ocpp2.1" }));

                Assert.That(hellos[1].Channel,                          Is.EqualTo(new SshChannelHello("logs", ChannelClass.Bulk, "cbor", "tok-1", null)));
                Assert.That(hellos[1].Subprotocols,                     Is.EqualTo(new[] { "ocpp2.1" }), "A further channel speaks what the control channel agreed on.");

                Assert.That(hellos[1].ConnectionId,                     Is.EqualTo(hellos[0].ConnectionId), "Both on the shared connection.");
                Assert.That(binding.SharedConnectionOf(null).Made,      Is.EqualTo(1));

                Assert.That(running.Messages.ChannelOf(control),        Is.Null);
                Assert.That(running.Messages.ChannelOf(served)!.Name,   Is.EqualTo("logs"));
                Assert.That(running.Messages.ConnectionsOf(Station),    Is.EqualTo(new[] { control }), "The identity's own books are the control channel's.");
                Assert.That(running.Messages.IdentityOf(served),        Is.EqualTo(Station));
                Assert.That(running.Duplicates,                         Is.Empty, "A further channel is no second connection of the control channel.");

                Assert.That(logs.Binding,                               Is.EqualTo(TransportBinding.SSH));
                Assert.That(logs.SubProtocol,                           Is.EqualTo("ocpp2.1"));
                Assert.That(logs.Representation,                        Is.EqualTo("cbor"));
                Assert.That(logs.Security.PeerCertificate,              Is.Null);

            });

            var security = (SshChannelSecurity) logs.Security;

            Assert.Multiple(() => {
                Assert.That(security.ServerHostKey,                        Is.EqualTo(hostKey.PublicKeyBlob));
                Assert.That(security.Exporter,                             Is.Not.Null);
                Assert.That(security.ExportKeyingMaterial("EXPORTER-x", 32), Is.Null);
            });

        }

        #endregion

        #region ASessionEnds_ThoughThePeerTakesNothingMore

        /// <summary>
        /// Whoever closes a session gets it closed: also where the server's application is stuck in a
        /// message and the window of the channel is used up, and where the link stands and the buffers of
        /// the connection are full. The CLOSE that cannot leave was waited for without a limit.
        /// </summary>
        [Test]
        [CancelAfter(90000)]
        [TestCase(false, SshChannelShape.Shared)]
        [TestCase(false, SshChannelShape.OwnConnection)]
        [TestCase(true,  SshChannelShape.Shared)]
        [TestCase(true,  SshChannelShape.OwnConnection)]
        public async Task ASessionEnds_ThoughThePeerTakesNothingMore(Boolean TheLinkStands, SshChannelShape Shape, CancellationToken CancellationToken)
        {

            await using var running  = await StartAsync(CancellationToken);

            // Plenty of everything: it is there to stand.
            var direction            = new LinkDirection(1_000_000_000, TimeSpan.Zero, TimeSpan.FromSeconds(10));
            await using var link     = TcpLinkEmulator.Start(running.Port, direction, direction);

            var stuck                = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            if (!TheLinkStands)
                running.Messages.OnBinaryMessageReceived += (timestamp, sender, connection, bytes, ct) => stuck.Task;

            await using var binding  = Binding(running with { Port = link.Port }, Shape, TimeSpan.FromSeconds(3));
            var session              = Session(binding);

            try
            {

                await session.StartAsync(CancellationToken);

                var logs  = await session.OpenChannelAsync(Bulk(), CancellationToken);
                var sent  = 0;

                if (TheLinkStands)
                    link.Stand();

                // 64 KiB at a time, until one does not get away.
                var sending = Task.Run(async () => {
                                  while (true)
                                  {
                                      await logs.SendBinaryAsync(new Byte[64 * 1024], CancellationToken);
                                      Interlocked.Increment(ref sent);
                                  }
                              }, CancellationToken);

                for (var before = -1; before != Volatile.Read(ref sent); )
                {
                    before = Volatile.Read(ref sent);
                    await Task.Delay(1000, CancellationToken);
                }

                var clock = Stopwatch.StartNew();

                await session.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(30), CancellationToken);
                await binding.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(30), CancellationToken);

                TestContext.Out.WriteLine($"{sent} messages were sent; the session and its connections were closed within {clock.Elapsed.TotalSeconds:F1} s.");

                // The message under way is not sent, and its sender learns it.
                await Assert.ThatAsync(async () => await sending.WaitAsync(TimeSpan.FromSeconds(5), CancellationToken), Throws.InvalidOperationException);

            }
            finally
            {
                stuck.TrySetResult();
            }

        }

        #endregion

        #region APrivilegedChannel_GoesOnAConnectionOfItsOwn_WithTheLoginOfItsRole_AndItsTicket

        [Test]
        [CancelAfter(60000)]
        public async Task APrivilegedChannel_GoesOnAConnectionOfItsOwn_WithTheLoginOfItsRole_AndItsTicket(CancellationToken CancellationToken)
        {

            await using var running  = await StartAsync(CancellationToken);
            await using var binding  = Binding(running);
            await using var session  = Session(binding);

            await session.StartAsync(CancellationToken);

            var ops     = await session.OpenChannelAsync(new ChannelOptions("ops", ChannelClass.Privileged) { Role = "ops", Ticket = "t-1" }, CancellationToken);
            var hellos  = running.Hellos.ToArray();

            Assert.Multiple(() => {
                Assert.That(hellos[1].Channel,                     Is.EqualTo(new SshChannelHello("ops", ChannelClass.Privileged, "json", "tok-1", "t-1")));
                Assert.That(hellos[1].Login,                       Is.EqualTo("cs001-ops"));
                Assert.That(hellos[1].ConnectionId,                Is.Not.EqualTo(hellos[0].ConnectionId), "A connection of its own.");
                Assert.That(((SshChannelSecurity) ops.Security).LocalRole, Is.EqualTo("ops"));
            });

            // Its own connection goes with it; the shared one stays.
            await ops.CloseAsync(1000, "done", CancellationToken);

            await Eventually(() => running.Messages.ConnectionsOf(Station, "ops").Count == 0, "The server forgetting 'ops'");

            Assert.That(session.Control!.Completion.IsCompleted, Is.False);

        }

        #endregion

        #region ARealtimeChannel_GoesOnAConnectionOfItsOwn_ABulkChannelOnTheSharedOne

        [Test]
        [CancelAfter(60000)]
        public async Task ARealtimeChannel_GoesOnAConnectionOfItsOwn_ABulkChannelOnTheSharedOne(CancellationToken CancellationToken)
        {

            await using var running  = await StartAsync(CancellationToken);
            await using var binding  = Binding(running);
            await using var session  = Session(binding);

            await session.StartAsync(CancellationToken);

            await session.OpenChannelAsync(Bulk(),                                           CancellationToken);
            await session.OpenChannelAsync(new ChannelOptions("meter", ChannelClass.Realtime), CancellationToken);

            var hellos = running.Hellos.ToArray();

            Assert.Multiple(() => {

                Assert.That(hellos,                                  Has.Length.EqualTo(3));
                Assert.That(hellos[1].Channel?.Name,                 Is.EqualTo("logs"));
                Assert.That(hellos[1].ConnectionId,                  Is.EqualTo(hellos[0].ConnectionId),     "The bulk channel shares the connection of the control channel.");
                Assert.That(hellos[2].Channel?.Name,                 Is.EqualTo("meter"));
                Assert.That(hellos[2].ConnectionId,                  Is.Not.EqualTo(hellos[0].ConnectionId), "The realtime channel has a connection of its own.");
                Assert.That(hellos[2].Login,                         Is.EqualTo(Station),                    "With the login of the session's own role.");
                Assert.That(binding.SharedConnectionOf(null).Made,   Is.EqualTo(1));

                Assert.That(SshChannelBindingOptions.DefaultShapeOf(new ChannelOptions("c",   ChannelClass.Control)),     Is.EqualTo(SshChannelShape.Shared));
                Assert.That(SshChannelBindingOptions.DefaultShapeOf(new ChannelOptions("rt",  ChannelClass.Realtime)),    Is.EqualTo(SshChannelShape.OwnConnection));
                Assert.That(SshChannelBindingOptions.DefaultShapeOf(new ChannelOptions("b",   ChannelClass.Bulk)),        Is.EqualTo(SshChannelShape.Shared));
                Assert.That(SshChannelBindingOptions.DefaultShapeOf(new ChannelOptions("p",   ChannelClass.Privileged)),  Is.EqualTo(SshChannelShape.OwnConnection));

            });

        }

        #endregion

        #region MessagesGoBothWays_OnAFurtherChannel

        [Test]
        [CancelAfter(60000)]
        public async Task MessagesGoBothWays_OnAFurtherChannel(CancellationToken CancellationToken)
        {

            await using var running  = await StartAsync(CancellationToken);
            await using var binding  = Binding(running);
            await using var session  = Session(binding);

            await session.StartAsync(CancellationToken);

            var logs = await session.OpenChannelAsync(Bulk(), CancellationToken);

            await logs.SendTextAsync  ("[2,\"1\",\"LogStatusNotification\",{}]", CancellationToken);
            await logs.SendBinaryAsync(new Byte[] { 0xA1, 0x02 },                CancellationToken);

            var text   = await logs.ReceiveAsync(CancellationToken);
            var binary = await logs.ReceiveAsync(CancellationToken);

            Assert.Multiple(() => {
                Assert.That(text!.Text,                Is.EqualTo("echo:[2,\"1\",\"LogStatusNotification\",{}]"));
                Assert.That(binary!.Kind,              Is.EqualTo(ChannelMessageKind.Binary));
                Assert.That(binary.Payload.ToArray(),  Is.EqualTo(new Byte[] { 0xA1, 0x02, 0xFF }));
            });

            await logs.UpdatePriorityAsync(new ChannelPriority(0), CancellationToken);

            Assert.That(logs.Priority, Is.EqualTo(new ChannelPriority(0)));

        }

        #endregion


        #region AFurtherChannel_IsJudgedOnItsOwnBooks_ASecondOfItIsRefused

        [Test]
        [CancelAfter(60000)]
        public async Task AFurtherChannel_IsJudgedOnItsOwnBooks_ASecondOfItIsRefused(CancellationToken CancellationToken)
        {

            await using var running  = await StartAsync(CancellationToken);
            await using var binding  = Binding(running);
            await using var session  = Session(binding);

            await session.StartAsync(CancellationToken);
            await session.OpenChannelAsync(Bulk(), CancellationToken);
            await ServedOf(running, "logs");

            // Another "logs" of the same identity, past the session: the live one answers the probe.
            var refused = await Assert.ThrowsAsync<ChannelRefusedException>(() => binding.OpenAsync(new ChannelOpening(Station, "tok-1", Bulk(), IsControl: false), CancellationToken));

            // The server sends its refusal first and says so after.
            await Eventually(() => !running.Duplicates.IsEmpty, "The server saying it refused a second 'logs'");

            Assert.Multiple(() => {
                Assert.That(refused!.Code,                              Is.EqualTo(SshMessageRefusal.ConnectionExists));
                Assert.That(refused.RetryAfter,                         Is.Not.Null);
                Assert.That(refused.Final,                              Is.False);
                Assert.That(refused.InnerException,                     Is.TypeOf<SshMessageRefusedException>());
                Assert.That(refused.Message,                            Does.Contain("The channel 'logs' of 'cs001'"));
                Assert.That(running.Duplicates.Single().Channel,        Is.EqualTo("logs"));
                Assert.That(running.Duplicates.Single().Identity,       Is.EqualTo(Station));
                Assert.That(running.Messages.ConnectionsOf(Station),    Has.Count.EqualTo(1), "The control channel was never judged.");
            });

            // A channel of another name is no second "logs".
            await session.OpenChannelAsync(Bulk("reports"), CancellationToken);

            Assert.That(running.Duplicates, Has.Count.EqualTo(1));

        }

        #endregion

        #region ARefusal_IsFinal_UnlessItSaysWhenToComeBack_AndAnInvalidHelloIsRefused

        [Test]
        [CancelAfter(60000)]
        public async Task ARefusal_IsFinal_UnlessItSaysWhenToComeBack_AndAnInvalidHelloIsRefused(CancellationToken CancellationToken)
        {

            await using var running  = await StartAsync(CancellationToken, hello => SshChannelHello.Read(hello)?.Name switch {
                                                                               "busy"     => SshHelloVerdict.Refuse("busy", "later", TimeSpan.FromSeconds(7)),
                                                                               "never"    => SshHelloVerdict.Refuse("not-allowed"),
                                                                               _          => null
                                                                           });
            await using var binding  = Binding(running);
            await using var session  = Session(binding);

            await session.StartAsync(CancellationToken);

            var busy    = await Assert.ThrowsAsync<ChannelRefusedException>(() => session.OpenChannelAsync(Bulk("busy"),      CancellationToken));
            var never   = await Assert.ThrowsAsync<ChannelRefusedException>(() => session.OpenChannelAsync(Bulk("never"),     CancellationToken));
            var invalid = await Assert.ThrowsAsync<ChannelRefusedException>(() => session.OpenChannelAsync(Bulk("bad name"),  CancellationToken));

            Assert.Multiple(() => {

                Assert.That(busy!.Code,          Is.EqualTo("busy"));
                Assert.That(busy.RetryAfter,     Is.EqualTo(TimeSpan.FromSeconds(7)));
                Assert.That(busy.Final,          Is.False);

                Assert.That(never!.Code,         Is.EqualTo("not-allowed"));
                Assert.That(never.Final,         Is.True);

                Assert.That(invalid!.Code,       Is.EqualTo(SshMessageRefusal.InvalidHello));
                Assert.That(invalid.Message,     Does.Contain("bad name"));
                Assert.That(invalid.Final,       Is.True);

                Assert.That(session.State,       Is.EqualTo(ChannelSessionState.Established), "A refused further channel leaves the session as it is.");
                Assert.That(session.Channels,    Has.Count.EqualTo(1));

            });

        }

        #endregion


        #region AChannelTheServerCloses_EndsAlone

        [Test]
        [CancelAfter(60000)]
        public async Task AChannelTheServerCloses_EndsAlone(CancellationToken CancellationToken)
        {

            await using var running  = await StartAsync(CancellationToken);
            await using var binding  = Binding(running);
            await using var session  = Session(binding);

            await session.StartAsync(CancellationToken);

            var logs = await session.OpenChannelAsync(Bulk(), CancellationToken);

            await (await ServedOf(running, "logs")).Close(MessageCloseCode.PolicyViolation, "not on this channel");

            var info = await logs.Completion.WaitAsync(CancellationToken);

            await Eventually(() => session.State == ChannelSessionState.Degraded, "Degraded");

            Assert.Multiple(() => {
                Assert.That(info,                                   Is.EqualTo(new ChannelCloseInfo(1008, "not on this channel", ChannelCloseScope.Channel, ClosedByPeer: true)));
                Assert.That(session.Control!.Completion.IsCompleted, Is.False);
                Assert.That(binding.SharedConnectionOf(null).Made,  Is.EqualTo(1));
                Assert.That(session.LostChannels,                   Is.EqualTo(new[] { "logs" }));
            });

        }

        #endregion

        #region LosingTheSharedConnection_TakesEveryChannelOfIt

        [Test]
        [CancelAfter(60000)]
        public async Task LosingTheSharedConnection_TakesEveryChannelOfIt(CancellationToken CancellationToken)
        {

            await using var running  = await StartAsync(CancellationToken);
            await using var binding  = Binding(running);

            // Straight through the binding, with no session to close the others first.
            var control  = await binding.OpenAsync(new ChannelOpening(Station, null,    ChannelOptions.ForControl(), IsControl: true),  CancellationToken);
            var logs     = await binding.OpenAsync(new ChannelOpening(Station, "tok-1", Bulk(),                      IsControl: false), CancellationToken);
            var ops      = await binding.OpenAsync(new ChannelOpening(Station, "tok-1", new ChannelOptions("ops", ChannelClass.Privileged), IsControl: false), CancellationToken);

            await binding.SharedConnectionOf(null).Current!.DisposeAsync();

            var controlInfo  = await control.Completion.WaitAsync(CancellationToken);
            var logsInfo     = await logs.   Completion.WaitAsync(CancellationToken);

            Assert.Multiple(() => {
                Assert.That(controlInfo.Scope,         Is.EqualTo(ChannelCloseScope.Connection));
                Assert.That(logsInfo.Scope,            Is.EqualTo(ChannelCloseScope.Connection));
                Assert.That(logsInfo.Code,             Is.EqualTo(1006));
                Assert.That(controlInfo.ClosedByPeer,  Is.True, "A lost connection is never this end's doing.");
                Assert.That(logsInfo.ClosedByPeer,     Is.True);
                Assert.That(ops.Completion.IsCompleted, Is.False, "A channel on a connection of its own goes on.");
            });

            Assert.That(await logs.ReceiveAsync(CancellationToken), Is.Null);
            Assert.That(() => logs.SendTextAsync("late", CancellationToken), Throws.InvalidOperationException);

            await ops.DisposeAsync();
            await logs.DisposeAsync();
            await control.DisposeAsync();

        }

        #endregion

        #region LosingTheSharedConnection_TheSessionComesBack_OnANewOne

        [Test]
        [CancelAfter(60000)]
        public async Task LosingTheSharedConnection_TheSessionComesBack_OnANewOne(CancellationToken CancellationToken)
        {

            await using var running  = await StartAsync(CancellationToken);
            await using var binding  = Binding(running);
            await using var session  = Session(binding, new WebSocketClientReconnectPolicy(InitialDelay: TimeSpan.FromMilliseconds(100),
                                                                                           MaxDelay:     TimeSpan.FromMilliseconds(200)));

            await session.StartAsync(CancellationToken);

            var logs = await session.OpenChannelAsync(Bulk(), CancellationToken);

            await binding.SharedConnectionOf(null).Current!.DisposeAsync();

            var logsInfo = await logs.Completion.WaitAsync(CancellationToken);

            await Eventually(() => session.State == ChannelSessionState.Established && binding.SharedConnectionOf(null).Made == 2, "Established on a new connection", 30);

            // Opened again after the new negotiation, as section 4.7 says.
            await session.OpenChannelAsync(Bulk(), CancellationToken);

            var hellos = running.Hellos.ToArray();

            Assert.Multiple(() => {
                Assert.That(logsInfo.Scope,               Is.EqualTo(ChannelCloseScope.Connection).Or.EqualTo(ChannelCloseScope.Session));
                Assert.That(logsInfo.ClosedByPeer,        Is.True);
                Assert.That(hellos.Count(h => h.Channel is null),          Is.EqualTo(2), "The control channel, twice.");
                Assert.That(hellos.Select(h => h.ConnectionId).Distinct(), Has.Exactly(2).Items);
                Assert.That(session.Channels.Select(c => c.Name),          Is.EquivalentTo(new[] { "control", "logs" }));
            });

        }

        #endregion

    }

}
