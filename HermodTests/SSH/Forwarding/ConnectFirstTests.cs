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

using System.Net;
using System.Net.Sockets;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Tests
{

    /// <summary>
    /// A tunnel is confirmed once its target is connected to, and refused with "connect failed" where it
    /// cannot be - by the server for <c>-L</c>, by the client for <c>-R</c>. Before, the channel was opened and
    /// closed at once, which looked like a target that hung up; the audit said nothing of it, and a name
    /// that took its time to resolve held up everything else on the connection.
    /// </summary>
    [TestFixture]
    [Category("Loopback")]
    public class ConnectFirstTests
    {

        #region ATargetThatRefuses_RefusesTheTunnel_AndIsAudited

        [Test]
        [CancelAfter(30000)]
        public async Task ATargetThatRefuses_RefusesTheTunnel_AndIsAudited(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);
            await using var client = await server.ConnectAsync(CancellationToken);

            var closed   = ClosedPort();
            var refusal  = await Assert.ThrowsAsync<SshChannelOpenException>(async () => await client.OpenTCPStream("127.0.0.1", closed, CancellationToken));
            var tunnels  = server.Audit.Events.Where(auditEvent => auditEvent is TunnelRequestedEvent or TunnelFailedEvent or ChannelOpenedEvent).ToArray();

            Assert.Multiple(() => {
                Assert.That(refusal!.Reason,   Is.EqualTo(SshChannelOpenException.ConnectFailed));
                Assert.That(refusal. Message,  Is.EqualTo("connect failed"), "why it failed is not the client's to know");
                Assert.That(tunnels.Select(auditEvent => auditEvent.EventType),                Is.EqualTo(new[] { nameof(TunnelRequestedEvent), nameof(TunnelFailedEvent) }));
                Assert.That(tunnels.OfType<TunnelRequestedEvent>().Single().Target,            Is.EqualTo($"127.0.0.1:{closed}"));
                Assert.That(tunnels.OfType<TunnelFailedEvent>().   Single().Target,            Is.EqualTo($"127.0.0.1:{closed}"));
                Assert.That(tunnels.OfType<TunnelFailedEvent>().   Single().Reason,            Is.EqualTo(nameof(SocketError.ConnectionRefused)));
            });

            // Two at a time are allowed, and what failed is not counted any longer.
            using var target = Listen(out var port);

            await using var first   = await client.OpenTCPStream("127.0.0.1", port, CancellationToken);
            await using var second  = await client.OpenTCPStream("127.0.0.1", port, CancellationToken);

            await Assert.ThatAsync(async () => await client.OpenTCPStream("127.0.0.1", port, CancellationToken),
                                   Throws.InstanceOf<SshChannelOpenException>().With.Property("Reason").EqualTo(SshChannelOpenException.AdministrativelyProhibited),
                                   "the limit still holds");

        }

        #endregion

        #region ATunnelIsConnected_OnceItIsConfirmed

        [Test]
        [CancelAfter(30000)]
        public async Task ATunnelIsConnected_OnceItIsConfirmed(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);
            await using var client = await server.ConnectAsync(CancellationToken);

            using var target       = Listen(out var port);
            await using var tunnel = await client.OpenTCPStream("127.0.0.1", port, CancellationToken);

            Assert.That(target.Pending(), Is.True, "the channel was confirmed before its target was connected to");

            // And its end is the end of the count.
            using (var arrived = await target.AcceptTcpClientAsync(CancellationToken))
            {
                await arrived.GetStream().WriteAsync("hello"u8.ToArray(), CancellationToken);
                var hello = new Byte[5];
                await tunnel.ReadExactlyAsync(hello, CancellationToken);
                Assert.That(hello, Is.EqualTo("hello"u8.ToArray()));
            }

            Assert.That(await tunnel.ReadAsync(new Byte[1], CancellationToken), Is.Zero);

        }

        #endregion

        #region ASlowName_HoldsUpNothingElse

        /// <summary>
        /// While one tunnel waits for a name, commands run on the same connection and another tunnel opens.
        /// </summary>
        [Test]
        [CancelAfter(30000)]
        public async Task ASlowName_HoldsUpNothingElse(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);
            await using var client = await server.ConnectAsync(CancellationToken);

            using var target  = Listen(out var port);
            var waiting       = client.OpenTCPStream("slow.example", port, CancellationToken).AsTask();

            await server.Asked.Task.WaitAsync(CancellationToken);

            // Less than the five seconds a name may take, so that this cannot be what let it through.
            Assert.That((await client.Execute("work", CancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(4), CancellationToken)).ExitCode, Is.Zero);

            await using var other = await client.OpenTCPStream("127.0.0.1", port, CancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(4), CancellationToken);

            Assert.That(waiting.IsCompleted, Is.False, "the slow one is still waiting");

            server.Answer.TrySetResult([ System.Net.IPAddress.Loopback ]);
            await using var slow = await waiting;

        }

        #endregion

        #region AConnectionThatEnds_GivesItsTunnelsUp(Host)

        /// <summary>
        /// A client that is gone while its tunnel is being made - a name resolved, or the application asked:
        /// noticed at once, that is given up first, and nobody was refused anything.
        /// </summary>
        [TestCase("slow.example")]
        [TestCase("slow.station")]
        [CancelAfter(30000)]
        public async Task AConnectionThatEnds_GivesItsTunnelsUp(String Host, CancellationToken CancellationToken)
        {

            await using var server  = await StartAsync(CancellationToken);
            var             client  = await server.ConnectAsync(CancellationToken);
            var             waiting = client.OpenTCPStream(Host, IPPort.Parse(80), CancellationToken).AsTask();

            await server.Asked.Task.WaitAsync(CancellationToken);

            var gone = System.Diagnostics.Stopwatch.StartNew();
            await client.DisposeAsync();

            await Assert.ThatAsync(async () => await waiting, Throws.Exception);

            while (!server.Audit.Events.OfType<ConnectionClosedEvent>().Any())
                await Task.Delay(10, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(gone.Elapsed,                       Is.LessThan(TimeSpan.FromSeconds(4)), "the server waited for the name");
                Assert.That(server.GivenUp,                     Is.True, "the connection was gone before its tunnel was");
                Assert.That(server.Audit.Events.OfType<PolicyDeniedEvent>(), Is.Empty, "nothing was refused");
            });

        }

        #endregion

        #region ALocalTargetThatRefuses_RefusesTheForwardedChannel

        /// <summary>
        /// The other way round: a channel of <c>ssh -R</c>, whose target is on the client's side.
        /// </summary>
        [Test]
        [CancelAfter(30000)]
        public async Task ALocalTargetThatRefuses_RefusesTheForwardedChannel(CancellationToken CancellationToken)
        {

            await using var pair = await MuxPair.ConnectAsync(CancellationToken);

            pair.Server.GlobalRequestHandler = _ => ValueTask.FromResult(true);
            pair.Start();

            using var target      = Listen(out var open);

            await using var bad   = await SshRemoteForwarding.RequestRemoteForward(pair.Client, "127.0.0.1", IPPort.Parse(8080), "127.0.0.1", ClosedPort(), CancellationToken);
            await using var good  = await SshRemoteForwarding.RequestRemoteForward(pair.Client, "127.0.0.1", IPPort.Parse(8081), "127.0.0.1", open,         CancellationToken);

            var refusal           = await Assert.ThrowsAsync<SshChannelOpenException>(async () => await pair.Server.OpenChannelAsync("forwarded-tcpip", Forwarded(8080), CancellationToken));

            Assert.Multiple(() => {
                Assert.That(refusal!.Reason,   Is.EqualTo(SshChannelOpenException.ConnectFailed));
                Assert.That(refusal. Message,  Is.EqualTo("connect failed"));
            });

            var channel = await pair.Server.OpenChannelAsync("forwarded-tcpip", Forwarded(8081), CancellationToken);

            Assert.That(target.Pending(), Is.True, "the channel was confirmed before its target was connected to");

            await channel.CloseAsync(CancellationToken);

        }

        #endregion


        #region ARefusal_CarriesItsReason

        [Test]
        [CancelAfter(30000)]
        public async Task ARefusal_CarriesItsReason([Values] Boolean ByTheResponder, [Values] Boolean Later, CancellationToken CancellationToken)
        {

            await using var pair = await MuxPair.ConnectAsync(CancellationToken);

            async Task RefuseAsync()
            {
                if (Later)
                    await Task.Delay(20, CancellationToken);
                throw new SshChannelOpenException(SshChannelOpenException.UnknownChannelType, "never heard of it");
            }

            if (ByTheResponder)
                pair.Server.ChannelResponder = async info => { await RefuseAsync(); return null; };
            else
                pair.Server.ChannelAcceptor  = async info => { await RefuseAsync(); return true; };

            pair.Start();

            var refusal = await Assert.ThrowsAsync<SshChannelOpenException>(async () => await pair.Client.OpenChannelAsync("x", CancellationToken: CancellationToken));

            Assert.Multiple(() => {
                Assert.That(refusal!.Reason,   Is.EqualTo(SshChannelOpenException.UnknownChannelType));
                Assert.That(refusal. Message,  Is.EqualTo("never heard of it"));
            });

        }

        #endregion

        #region AHandler_IsRun_ThoughTheConnectionEndedBefore

        /// <summary>
        /// What was opened for a channel is its handler's to close - a socket, say -, so a handler returned
        /// is run even where the channel can no longer be confirmed.
        /// </summary>
        [Test]
        [CancelAfter(30000)]
        public async Task AHandler_IsRun_ThoughTheConnectionEndedBefore(CancellationToken CancellationToken)
        {

            await using var pair  = await MuxPair.ConnectAsync(CancellationToken);

            var asked             = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var answer            = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var ran               = new TaskCompletionSource<SshMuxChannel>(TaskCreationOptions.RunContinuationsAsynchronously);

            pair.Server.ChannelResponder = async info => {
                asked.TrySetResult();
                await answer.Task;
                return channel => { ran.TrySetResult(channel); return Task.CompletedTask; };
            };

            pair.Start();

            _ = pair.Client.OpenChannelAsync("x", CancellationToken: CancellationToken).AsTask().ContinueWith(task => task.Exception, TaskScheduler.Default);
            await asked.Task.WaitAsync(CancellationToken);

            await pair.ClientPipe.Output.CompleteAsync();
            await pair.Server.Completion.WaitAsync(CancellationToken);

            answer.TrySetResult();

            var channel = await ran.Task.WaitAsync(TimeSpan.FromSeconds(5), CancellationToken);

            await Task.WhenAny(channel.Closed, Task.Delay(TimeSpan.FromSeconds(5), CancellationToken));

            Assert.That(channel.Closed.IsFaulted, Is.True, "the handler sees a channel that has ended");

        }

        #endregion

        #region AnAnswerThatFails_EndsTheConnection_AsEver

        /// <summary>
        /// Whatever else an acceptor throws ended the connection when the receive loop waited for it, and
        /// still does: it must not leave the peer waiting for an answer.
        /// </summary>
        [Test]
        [CancelAfter(30000)]
        public async Task AnAnswerThatFails_EndsTheConnection_AsEver([Values] Boolean Later, CancellationToken CancellationToken)
        {

            await using var pair = await MuxPair.ConnectAsync(CancellationToken);

            pair.Server.ChannelAcceptor = async info => {
                if (Later)
                    await Task.Delay(20, CancellationToken);
                throw new InvalidOperationException("no idea");
            };

            pair.Start();

            _ = pair.Client.OpenChannelAsync("x", CancellationToken: CancellationToken).AsTask().ContinueWith(task => task.Exception, TaskScheduler.Default);

            await pair.Server.Completion.WaitAsync(TimeSpan.FromSeconds(5), CancellationToken);

            Assert.That(pair.Server.EndReason, Is.InstanceOf<InvalidOperationException>());

        }

        #endregion

        #region ChannelsWaitingForAnAnswer_AreBounded

        [Test]
        [CancelAfter(30000)]
        public async Task ChannelsWaitingForAnAnswer_AreBounded(CancellationToken CancellationToken)
        {

            const Int32 most = 256;

            await using var pair = await MuxPair.ConnectAsync(CancellationToken);

            var answer = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            pair.Server.ChannelResponder = async info => {
                await answer.Task;
                return channel => channel.CloseAsync().AsTask();
            };

            pair.Start();

            var waiting  = Enumerable.Range(0, most).Select(_ => pair.Client.OpenChannelAsync("x", CancellationToken: CancellationToken).AsTask()).ToArray();
            var refusal  = await Assert.ThrowsAsync<SshChannelOpenException>(async () => await pair.Client.OpenChannelAsync("x", CancellationToken: CancellationToken));

            Assert.Multiple(() => {
                Assert.That(refusal!.Reason,                          Is.EqualTo(SshChannelOpenException.ResourceShortage));
                Assert.That(waiting.Any(task => task.IsCompleted),    Is.False);
            });

            answer.TrySetResult();
            await Task.WhenAll(waiting);

            Assert.That(await pair.Client.OpenChannelAsync("x", CancellationToken: CancellationToken), Is.Not.Null, "answered, they count no longer");

        }

        #endregion


        #region (private) helpers

        private static TcpListener Listen(out IPPort Port)
        {
            var listener = new TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();
            Port = IPPort.Parse(((IPEndPoint) listener.LocalEndpoint).Port);
            return listener;
        }

        /// <summary>
        /// A port nobody listens on: one that was free a moment ago.
        /// </summary>
        private static IPPort ClosedPort()
        {
            using var listener = Listen(out var port);
            return port;
        }

        private static Byte[] Forwarded(UInt16 Port)
        {
            var abw = new System.Buffers.ArrayBufferWriter<Byte>();
            var w   = new SshPacketWriter(abw);
            w.WriteString("127.0.0.1"); w.WriteUInt32(Port);
            w.WriteString("127.0.0.1"); w.WriteUInt32(50000);
            return abw.WrittenSpan.ToArray();
        }

        /// <summary>
        /// The multiplexers of both ends, over a pipe.
        /// </summary>
        private sealed record MuxPair(SshChannelMultiplexer Client, SshChannelMultiplexer Server, System.IO.Pipelines.IDuplexPipe ClientPipe) : IAsyncDisposable
        {

            public static async Task<MuxPair> ConnectAsync(CancellationToken CancellationToken)
            {

                var (clientPipe, serverPipe)  = DuplexPipe.CreateConnectedPair();
                var clientTask                = SshTransport.ClientHandshakeAsync(clientPipe, VerifyHostKey: SshHostKeyVerification.AcceptAnyUnsafe, CancellationToken: CancellationToken);
                var serverTask                = SshTransport.ServerHandshakeAsync(serverPipe, Ed25519KeyPair.Generate(), CancellationToken: CancellationToken);

                return new MuxPair(new SshChannelMultiplexer(await clientTask),
                                   new SshChannelMultiplexer(await serverTask),
                                   clientPipe);

            }

            public void Start()
            {
                Client.Start();
                Server.Start();
            }

            public async ValueTask DisposeAsync()
            {
                await Client.DisposeAsync();
                await Server.DisposeAsync();
            }

        }

        /// <summary>
        /// A server that forwards to the loopback, two tunnels at a time, and resolves "slow.example" once it
        /// is told what to.
        /// </summary>
        private sealed class TestServer : IAsyncDisposable
        {

            private readonly ISshHostKey userKey = SshHostKey.GenerateEd25519();

            public TestServer()
            {

                Server = new SshServer(new SshServerOptions {
                             HostKeys          = [ SshHostKey.GenerateEd25519() ],
                             Authenticator     = SshUserAuthenticator.ForAuthorizedKeys(userKey.PublicKeyBlob),
                             ExecHandler       = (context, ct) => ValueTask.FromResult(0),
                             ForwardingPolicy  = ForwardingPolicy.LoopbackOnly,
                             Limits            = new SshServerLimits { MaxDirectTcpIp = 2 },
                             AuditSink         = Audit,
                             AddressResolver   = async (host, ct) => {

                                                     if (host != "slow.example")
                                                         return [ System.Net.IPAddress.Parse(host) ];

                                                     return await AnswerAsync(ct);

                                                 },
                             Destinations      = async (session, host, port, ct) => {

                                                     if (host == "slow.station")
                                                         await AnswerAsync(ct);

                                                     return null;

                                                 }
                         });

            }

            public SshServer                                              Server  { get; }
            public CollectingAuditSink                                    Audit   { get; } = new ();
            public TaskCompletionSource                                   Asked   { get; } = new (TaskCreationOptions.RunContinuationsAsynchronously);
            public TaskCompletionSource<IReadOnlyList<System.Net.IPAddress>>  Answer  { get; } = new (TaskCreationOptions.RunContinuationsAsynchronously);

            /// <summary>
            /// Whether an answer was given up, which takes a moment.
            /// </summary>
            public volatile Boolean GivenUp;

            private async ValueTask<IReadOnlyList<System.Net.IPAddress>> AnswerAsync(CancellationToken CancellationToken)
            {

                Asked.TrySetResult();

                try
                {
                    return await Answer.Task.WaitAsync(CancellationToken);
                }
                catch (OperationCanceledException)
                {
                    await Task.Delay(200, default(CancellationToken));
                    GivenUp = true;
                    throw;
                }

            }

            public ValueTask<SSHClient> ConnectAsync(CancellationToken CancellationToken)
                => SSHClient.Connect("127.0.0.1", Server.LocalEndPoint.Port, new SSHClientOptions {
                       Username       = User_Id.Parse("achim"),
                       VerifyHostKey  = SshHostKeyVerification.AcceptAnyUnsafe,
                       Credentials    = [ userKey ]
                   }, CancellationToken);

            public ValueTask DisposeAsync() => Server.DisposeAsync();

        }

        private static async Task<TestServer> StartAsync(CancellationToken CancellationToken)
        {
            var server = new TestServer();
            await server.Server.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto), CancellationToken);
            return server;
        }

        #endregion

    }

}
