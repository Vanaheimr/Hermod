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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.Channels;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP.WebSockets
{

    /// <summary>
    /// A channel session over HTTP/1.x (white paper "EVQI Transport", sections 2.1, 4.5 and 4.6), against
    /// our own server: every channel a WebSocket of its own; the control channel's upgrade says nothing of
    /// sessions, a further one's says what it is in EVQI-Channel, EVQI-Session and EVQI-Ticket, and goes to
    /// the channel endpoint; the server judges every further channel on books of its own, and ends the
    /// further channels of a control channel that went, or of a session a newer one replaced.
    /// </summary>
    [TestFixture]
    [Category("Loopback")]
    public class WebSocketChannelBindingTests
    {

        #region (private) Fixture

        private const String Station = "cs001";

        /// <summary>
        /// An upgrade request as the server saw it: to which path, who signed in, and what it said.
        /// </summary>
        private sealed record Seen(String                  Path,
                                   String?                 Login,
                                   String?                 ChannelHeader,
                                   String?                 SessionHeader,
                                   String?                 TicketHeader,
                                   IReadOnlyList<String>   Subprotocols)
        {
            public WebSocketChannelHello? Channel
                => WebSocketChannelHello.Read(ChannelHeader, SessionHeader, TicketHeader);
        }

        /// <summary>
        /// A server of "ocpp2.1" that serves every path ending in "cs001" as the station "cs001", echoes what
        /// it is sent, lets in whoever signs in - and nobody with a channel named "never".
        /// </summary>
        private sealed class StationServer() : WebSocketServer(HTTPPort:               IPPort.Zero,
                                                               RequireAuthentication:  true,
                                                               SecWebSocketProtocols:  [ "ocpp2.1" ],
                                                               AutoStart:              true)
        {

            public ConcurrentQueue<Seen>                          Requests    { get; } = new ();
            public ConcurrentQueue<WebSocketDuplicateConnection>  Duplicates  { get; } = new ();

            protected override Task<String?> AuthenticateAsync(WebSocketServerConnection  Connection,
                                                               HTTPRequest                Request,
                                                               CancellationToken          CancellationToken)
            {

                var login = (Request.Authorization as HTTPBasicAuthentication)?.Username ?? Station;

                Requests.Enqueue(new Seen(Request.Path.ToString(),
                                          login,
                                          Request.GetHeaderField(WebSocketChannelHello.ChannelHeader),
                                          Request.GetHeaderField(WebSocketChannelHello.SessionHeader),
                                          Request.GetHeaderField(WebSocketChannelHello.TicketHeader),
                                          [.. Request.SecWebSocketProtocol.SelectMany(value => value.Split(',')).Select(value => value.Trim())]));

                return Task.FromResult<String?>(
                           Request.GetHeaderField(WebSocketChannelHello.ChannelHeader)?.StartsWith("never;") == true
                               ? null
                               : login
                       );

            }

            protected override WebSocketDuplicateIdentity? DuplicateIdentityOf(WebSocketServerConnection  Connection,
                                                                               HTTPRequest                Request)

                => Request.Path.ToString().EndsWith("/" + Station)
                       ? new WebSocketDuplicateIdentity(Station)
                       : null;

            public override Task ProcessTextMessage(DateTimeOffset             Timestamp,
                                                    AWebSocketEndpoint         Server,
                                                    WebSocketServerConnection  Connection,
                                                    EventTracking_Id           EventTrackingId,
                                                    WebSocketFrame             TextFrame,
                                                    String                     TextMessage,
                                                    CancellationToken          CancellationToken)

                => SendTextMessage(Connection, $"echo:{TextMessage}", EventTrackingId, CancellationToken);

            public override Task ProcessBinaryMessage(DateTimeOffset             Timestamp,
                                                      AWebSocketEndpoint         Server,
                                                      WebSocketServerConnection  Connection,
                                                      EventTracking_Id           EventTrackingId,
                                                      WebSocketFrame             BinaryFrame,
                                                      Byte[]                     BinaryMessage,
                                                      CancellationToken          CancellationToken)

                => SendBinaryMessage(Connection, [ .. BinaryMessage, 0xFF ], EventTrackingId, CancellationToken);

        }

        private readonly List<StationServer> servers = [];

        [TearDown]
        public async Task Shutdown()
        {

            foreach (var server in servers)
            {
                await server.Shutdown(Wait: true);
                await server.DisposeAsync();
            }

            servers.Clear();

        }

        private StationServer Serve(WebSocketDuplicatePolicy Policy = WebSocketDuplicatePolicy.Probe)
        {

            var server = new StationServer {
                             DuplicatePolicy  = Policy,
                             ProbeTimeout     = TimeSpan.FromSeconds(1)
                         };

            server.OnDuplicateConnection += (timestamp, sender, duplicate, ct) => {
                server.Duplicates.Enqueue(duplicate);
                return Task.CompletedTask;
            };

            servers.Add(server);

            return server;

        }

        /// <summary>
        /// The binding of "cs001": the control channel at /ocpp/cs001, further channels at
        /// /ocpp-channels/cs001, privileged ones at /ops/cs001 - each signing in as "cs001", or as
        /// "cs001-&lt;role&gt;" for another role.
        /// </summary>
        private static WebSocketChannelBinding Binding(StationServer                         Server,
                                                       ConcurrentQueue<WebSocketChannelDial>?  Dials = null)

            => new (new WebSocketChannelBindingOptions {
                        ControlURL     = URL.Parse($"ws://127.0.0.1:{Server.IPPort}/ocpp/{Station}"),
                        ChannelsURL    = URL.Parse($"ws://127.0.0.1:{Server.IPPort}/ocpp-channels/{Station}"),
                        PrivilegedURL  = URL.Parse($"ws://127.0.0.1:{Server.IPPort}/ops/{Station}"),
                        Subprotocols   = [ "ocpp2.0.1", "ocpp2.1" ],
                        Client         = dial => {
                                             Dials?.Enqueue(dial);
                                             return new WebSocketClient(dial.URL,
                                                                        SecWebSocketProtocols:  dial.Subprotocols,
                                                                        HTTPAuthentication:     HTTPBasicAuthentication.Create(dial.Opening.Options.Role is String role
                                                                                                                                   ? $"{Station}-{role}"
                                                                                                                                   : Station,
                                                                                                                               "secret"));
                                         }
                    });

        private static ChannelSession Session(WebSocketChannelBinding          Binding,
                                              WebSocketClientReconnectPolicy?  Reconnect = null)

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

        private static async Task<WebSocketServerConnection> ServedOf(StationServer Server, String? Channel)
        {
            await Eventually(() => Server.ConnectionsOf(Station, Channel).Count == 1, $"The server serving '{Channel ?? "control"}'");
            return Server.ConnectionsOf(Station, Channel).Single();
        }

        private static ChannelOptions Bulk(String Name = "logs")
            => new (Name, ChannelClass.Bulk);

        private static ChannelOpening Control()
            => new (Station, null, ChannelOptions.ForControl(), IsControl: true);

        private static ChannelOpening Further(ChannelOptions Options)
            => new (Station, "tok-1", Options, IsControl: false);

        #endregion


        #region TheControlChannel_SaysNothingOfSessions_AFurtherOneSaysWhatItIs_AtTheChannelEndpoint

        [Test]
        [CancelAfter(60000)]
        public async Task TheControlChannel_SaysNothingOfSessions_AFurtherOneSaysWhatItIs_AtTheChannelEndpoint(CancellationToken CancellationToken)
        {

            var server               = Serve();
            var binding              = Binding(server);
            await using var session  = Session(binding);

            await session.StartAsync(CancellationToken);

            var logs     = await session.OpenChannelAsync(Bulk() with { Representation = "cbor", Ticket = "not for bulk" }, CancellationToken);
            var control  = await ServedOf(server, null);
            var served   = await ServedOf(server, "logs");
            var requests = server.Requests.ToArray();

            Assert.Multiple(() => {

                Assert.That(requests,                              Has.Length.EqualTo(2));

                Assert.That(requests[0].Path,                      Is.EqualTo("/ocpp/cs001"));
                Assert.That(requests[0].ChannelHeader,             Is.Null, "The control channel's request says nothing of sessions.");
                Assert.That(requests[0].SessionHeader,             Is.Null);
                Assert.That(requests[0].Subprotocols,              Is.EqualTo(new[] { "ocpp2.0.1", "ocpp2.1" }));

                Assert.That(requests[1].Path,                      Is.EqualTo("/ocpp-channels/cs001"), "A further channel goes to the channel endpoint.");
                Assert.That(requests[1].ChannelHeader,             Is.EqualTo("logs; class=bulk; repr=cbor"));
                Assert.That(requests[1].Channel,                   Is.EqualTo(new WebSocketChannelHello("logs", ChannelClass.Bulk, "cbor", "tok-1", null)));
                Assert.That(requests[1].TicketHeader,              Is.Null, "Only a privileged channel carries its ticket.");
                Assert.That(requests[1].Subprotocols,              Is.EqualTo(new[] { "ocpp2.1" }), "A further channel speaks what the control channel agreed on.");

                Assert.That(server.ChannelOf(control),             Is.Null);
                Assert.That(server.ChannelOf(served)!.Name,        Is.EqualTo("logs"));
                Assert.That(server.ChannelOf(served)!.Session,     Is.EqualTo("tok-1"));
                Assert.That(server.ConnectionsOf(Station),         Is.EqualTo(new[] { control }), "The identity's own books are the control channel's.");
                Assert.That(server.ChannelsOf(control),            Is.EqualTo(new[] { served }), "The channel came under the control channel.");
                Assert.That(server.IdentityOf(served),             Is.EqualTo(Station));
                Assert.That(server.Duplicates,                     Is.Empty, "A further channel is no second connection of the control channel.");

                Assert.That(logs.Binding,                          Is.EqualTo(TransportBinding.HTTP1));
                Assert.That(logs.SubProtocol,                      Is.EqualTo("ocpp2.1"));
                Assert.That(logs.Representation,                   Is.EqualTo("cbor"));
                Assert.That(logs.Security,                         Is.TypeOf<WebSocketChannelSecurity>());
                Assert.That(logs.Security.ExportKeyingMaterial("EXPORTER-x", 32), Is.Null);

            });

        }

        #endregion

        #region APrivilegedChannel_GoesToItsOwnEndpoint_WithTheClientOfItsRole_AndItsTicket

        [Test]
        [CancelAfter(60000)]
        public async Task APrivilegedChannel_GoesToItsOwnEndpoint_WithTheClientOfItsRole_AndItsTicket(CancellationToken CancellationToken)
        {

            var server               = Serve();
            var dials                = new ConcurrentQueue<WebSocketChannelDial>();
            var binding              = Binding(server, dials);
            await using var session  = Session(binding);

            await session.StartAsync(CancellationToken);

            var ops       = await session.OpenChannelAsync(new ChannelOptions("ops", ChannelClass.Privileged) { Role = "ops", Ticket = "t-1" }, CancellationToken);
            var requests  = server.Requests.ToArray();

            Assert.Multiple(() => {
                Assert.That(requests[1].Path,                     Is.EqualTo("/ops/cs001"));
                Assert.That(requests[1].Login,                    Is.EqualTo("cs001-ops"), "The client of the channel's role.");
                Assert.That(requests[1].Channel,                  Is.EqualTo(new WebSocketChannelHello("ops", ChannelClass.Privileged, "json", "tok-1", "t-1")));
                Assert.That(requests[0].Login,                    Is.EqualTo(Station));
                Assert.That(dials.Select(dial => dial.Opening.Options.Name), Is.EqualTo(new[] { "control", "ops" }));
                Assert.That(ops.Security.LocalRole,               Is.EqualTo("ops"));
            });

            await ops.CloseAsync(1000, "done", CancellationToken);
            await Eventually(() => server.ConnectionsOf(Station, "ops").Count == 0, "The server forgetting 'ops'");

            Assert.That(session.Control!.Completion.IsCompleted, Is.False, "A channel dies alone.");

        }

        #endregion

        #region MessagesGoBothWays_OnAFurtherChannel

        [Test]
        [CancelAfter(60000)]
        public async Task MessagesGoBothWays_OnAFurtherChannel(CancellationToken CancellationToken)
        {

            var server               = Serve();
            await using var session  = Session(Binding(server));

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

            // HTTP/1.x carries no priority: it is recorded, and nothing else.
            await logs.UpdatePriorityAsync(new ChannelPriority(0), CancellationToken);
            Assert.That(logs.Priority, Is.EqualTo(new ChannelPriority(0)));

        }

        #endregion

        #region AFurtherChannel_IsJudgedOnItsOwnBooks_ASecondOfItIsRefused

        [Test]
        [CancelAfter(60000)]
        public async Task AFurtherChannel_IsJudgedOnItsOwnBooks_ASecondOfItIsRefused(CancellationToken CancellationToken)
        {

            var server               = Serve();
            var binding              = Binding(server);
            await using var session  = Session(binding);

            await session.StartAsync(CancellationToken);
            await session.OpenChannelAsync(Bulk(), CancellationToken);
            await ServedOf(server, "logs");

            // Another "logs" of the same identity, past the session: the live one answers the probe.
            var refused = await Assert.ThrowsAsync<ChannelRefusedException>(() => binding.OpenAsync(Further(Bulk()), CancellationToken));

            Assert.Multiple(() => {
                Assert.That(refused!.Code,                        Is.EqualTo("409"));
                Assert.That(refused.RetryAfter,                   Is.Not.Null);
                Assert.That(refused.Final,                        Is.False, "Another connection of the channel is alive: not a no.");
                Assert.That(refused.Message,                      Does.StartWith("The channel 'logs' of 'cs001' was refused").And.Contain("409"));
                Assert.That(server.Duplicates.Single().Channel,   Is.EqualTo("logs"));
                Assert.That(server.Duplicates.Single().Identity,  Is.EqualTo(Station));
                Assert.That(server.ConnectionsOf(Station),        Has.Count.EqualTo(1), "The control channel was never judged.");
            });

            // A channel of another name is no second "logs".
            await session.OpenChannelAsync(Bulk("reports"), CancellationToken);

            Assert.That(server.Duplicates, Has.Count.EqualTo(1));

        }

        #endregion

        #region ARefusal_IsFinal_WhereAskingAgainIsPointless_AndAnInvalidChannelIsRefused

        [Test]
        [CancelAfter(60000)]
        public async Task ARefusal_IsFinal_WhereAskingAgainIsPointless_AndAnInvalidChannelIsRefused(CancellationToken CancellationToken)
        {

            var server               = Serve();
            await using var session  = Session(Binding(server));

            await session.StartAsync(CancellationToken);

            var never    = await Assert.ThrowsAsync<ChannelRefusedException>(() => session.OpenChannelAsync(Bulk("never"),     CancellationToken));
            var invalid  = await Assert.ThrowsAsync<ChannelRefusedException>(() => session.OpenChannelAsync(Bulk("bad name"),  CancellationToken));

            Assert.Multiple(() => {
                Assert.That(never!.Code,         Is.EqualTo("401"));
                Assert.That(never.Final,         Is.True, "Credentials refused: asking again is pointless.");
                Assert.That(invalid!.Code,       Is.EqualTo("400"));
                Assert.That(invalid.Message,     Does.Contain("bad name"));
                Assert.That(invalid.Final,       Is.False);
                Assert.That(session.State,       Is.EqualTo(ChannelSessionState.Established), "A refused further channel leaves the session as it is.");
                Assert.That(session.Channels,    Has.Count.EqualTo(1));
            });

        }

        #endregion

        #region NoAnswer_IsNoRefusal

        [Test]
        [CancelAfter(60000)]
        public async Task NoAnswer_IsNoRefusal(CancellationToken CancellationToken)
        {

            // A port nothing listens on: the session is to try again, not to give up.
            var server   = Serve();
            var port     = server.IPPort;

            await server.Shutdown(Wait: true);

            var binding  = new WebSocketChannelBinding(new WebSocketChannelBindingOptions {
                               ControlURL      = URL.Parse($"ws://127.0.0.1:{port}/ocpp/{Station}"),
                               RequestTimeout  = TimeSpan.FromSeconds(5)
                           });

            var failure  = await Assert.CatchAsync(() => binding.OpenAsync(Control(), CancellationToken));

            Assert.That(failure, Is.InstanceOf<IOException>(), failure?.ToString());

        }

        #endregion

        #region AChannelTheServerCloses_EndsAlone

        [Test]
        [CancelAfter(60000)]
        public async Task AChannelTheServerCloses_EndsAlone(CancellationToken CancellationToken)
        {

            var server               = Serve();
            await using var session  = Session(Binding(server));

            await session.StartAsync(CancellationToken);

            var logs = await session.OpenChannelAsync(Bulk(), CancellationToken);

            await (await ServedOf(server, "logs")).Close(WebSocketFrame.ClosingStatusCode.PolicyViolation, "not on this channel", CancellationToken);

            var info = await logs.Completion.WaitAsync(CancellationToken);

            await Eventually(() => session.State == ChannelSessionState.Degraded, "Degraded");

            Assert.Multiple(() => {
                Assert.That(info,                                    Is.EqualTo(new ChannelCloseInfo(1008, "not on this channel", ChannelCloseScope.Channel, ClosedByPeer: true)));
                Assert.That(session.Control!.Completion.IsCompleted, Is.False);
                Assert.That(session.LostChannels,                    Is.EqualTo(new[] { "logs" }));
            });

        }

        #endregion

        #region TheControlChannelGoing_TheServerEndsItsChannels

        [Test]
        [CancelAfter(60000)]
        public async Task TheControlChannelGoing_TheServerEndsItsChannels(CancellationToken CancellationToken)
        {

            var server   = Serve();
            var binding  = Binding(server);

            // Straight through the binding, with no session to close the others first.
            var control  = await binding.OpenAsync(Control(),          CancellationToken);
            var logs     = await binding.OpenAsync(Further(Bulk()),    CancellationToken);
            var reports  = await binding.OpenAsync(Further(Bulk("reports")), CancellationToken);

            await ServedOf(server, "logs");

            await control.CloseAsync(1000, "bye", CancellationToken);

            var logsInfo     = await logs.   Completion.WaitAsync(CancellationToken);
            var reportsInfo  = await reports.Completion.WaitAsync(CancellationToken);

            Assert.Multiple(() => {
                Assert.That(logsInfo,     Is.EqualTo(new ChannelCloseInfo(1001, "The control channel of 'cs001' is gone.", ChannelCloseScope.Channel, ClosedByPeer: true)));
                Assert.That(reportsInfo.Code,                         Is.EqualTo(1001));
                Assert.That(server.ConnectionsOf(Station, "logs"),    Is.Empty);
                Assert.That(server.ConnectionsOf(Station, "reports"), Is.Empty);
            });

            Assert.That(await logs.ReceiveAsync(CancellationToken), Is.Null);
            Assert.That(() => logs.SendTextAsync("late", CancellationToken), Throws.InvalidOperationException);

            await reports.DisposeAsync();
            await logs.   DisposeAsync();
            await control.DisposeAsync();

        }

        #endregion

        #region ANewerSession_ReplacesTheOldOne_WithAllItsChannels

        [Test]
        [CancelAfter(60000)]
        public async Task ANewerSession_ReplacesTheOldOne_WithAllItsChannels(CancellationToken CancellationToken)
        {

            var server   = Serve(WebSocketDuplicatePolicy.Replace);

            var older    = Binding(server);
            var control  = await older.OpenAsync(Control(),       CancellationToken);
            var logs     = await older.OpenAsync(Further(Bulk()), CancellationToken);

            var oldControl = await ServedOf(server, null);
            await ServedOf(server, "logs");

            // A newer session of the same identity: its control channel replaces the old one.
            var newer       = Binding(server);
            var newControl  = await newer.OpenAsync(Control(), CancellationToken);

            var controlInfo = await control.Completion.WaitAsync(CancellationToken);
            var logsInfo    = await logs.   Completion.WaitAsync(CancellationToken);

            // The newer session's own channel is not touched by the old control channel's end.
            var newLogs     = await newer.OpenAsync(Further(Bulk()), CancellationToken);

            await Eventually(() => oldControl.IsClosed, "The old control channel closing");
            await Task.Delay(300, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(controlInfo.Code,                       Is.EqualTo(4000));
                Assert.That(logsInfo,                               Is.EqualTo(new ChannelCloseInfo(4000, "The session of 'cs001' was replaced by a newer one.", ChannelCloseScope.Channel, ClosedByPeer: true)));
                Assert.That(newLogs.Completion.IsCompleted,         Is.False);
                Assert.That(newControl.Completion.IsCompleted,      Is.False);
                Assert.That(server.ConnectionsOf(Station, "logs"),  Has.Count.EqualTo(1));
            });

            foreach (var transport in new[] { newLogs, newControl, logs, control })
                await transport.DisposeAsync();

        }

        #endregion

        #region LosingTheControlChannel_TheSessionComesBack

        [Test]
        [CancelAfter(60000)]
        public async Task LosingTheControlChannel_TheSessionComesBack(CancellationToken CancellationToken)
        {

            var server               = Serve();
            await using var session  = Session(Binding(server), new WebSocketClientReconnectPolicy(InitialDelay: TimeSpan.FromMilliseconds(100),
                                                                                                   MaxDelay:     TimeSpan.FromMilliseconds(200)));

            await session.StartAsync(CancellationToken);

            var logs = await session.OpenChannelAsync(Bulk(), CancellationToken);

            await (await ServedOf(server, null)).Close(WebSocketFrame.ClosingStatusCode.InternalServerError, "restarting", CancellationToken);

            var logsInfo = await logs.Completion.WaitAsync(CancellationToken);

            await Eventually(() => session.State == ChannelSessionState.Established && server.Requests.Count(request => request.ChannelHeader is null) == 2, "Established again", 30);

            // Opened again after the new negotiation, as section 4.7 says.
            await session.OpenChannelAsync(Bulk(), CancellationToken);

            Assert.Multiple(() => {
                Assert.That(logsInfo.ClosedByPeer || logsInfo.Scope == ChannelCloseScope.Session, Is.True, logsInfo.ToString());
                Assert.That(session.Channels.Select(channel => channel.Name),                     Is.EquivalentTo(new[] { "control", "logs" }));
                Assert.That(server.ConnectionsOf(Station, "logs"),                                Has.Count.EqualTo(1));
            });

        }

        #endregion

    }

}
