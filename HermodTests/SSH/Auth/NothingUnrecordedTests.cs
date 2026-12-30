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
    /// What the audit sink fails to record is not granted - a sign-in, a command, a shell, a subsystem, a
    /// tunnel or a remote forward alike -, and the client is told so. What it fails to report is lost, and
    /// nothing else. Before, a sign-in and a command broke off without an answer, and a tunnel was opened
    /// unrecorded.
    /// </summary>
    [TestFixture]
    [Category("Security")]
    public class NothingUnrecordedTests
    {

        #region ASignInThatIsNotRecorded_IsRefused(EventType)

        [Test]
        [CancelAfter(20000)]
        public async Task ASignInThatIsNotRecorded_IsRefused([Values(nameof(AuthMethodSucceededEvent), nameof(AuthenticationSucceededEvent))] String  EventType,
                                                             CancellationToken                                                                         CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);

            server.FailOn = auditEvent => auditEvent.EventType == EventType;

            await Assert.ThatAsync(async () => await server.ConnectAsync(CancellationToken), Throws.Exception);

            // Reported once the client was told, so it may still be on its way.
            while (!server.Audit.Events.OfType<ConnectionClosedEvent>().Any())
                await Task.Delay(10, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(NotRecorded(server).PolicyType,                                   Is.EqualTo("authentication"));
                Assert.That(server.Audit.Events.OfType<AuthenticationSucceededEvent>(),       Is.Empty);
                Assert.That(server.Audit.Events.OfType<DisconnectedEvent>().Single().Code,    Is.EqualTo((UInt32) DisconnectReason.ServiceNotAvailable));
            });

            server.FailOn = _ => false;

            await using var client = await server.ConnectAsync(CancellationToken);
            Assert.That((await client.Execute("work", CancellationToken)).ExitCode, Is.Zero, "once the sink is well again, so is the server");

        }

        #endregion

        #region WhatASessionAsksForAndIsNotRecorded_IsRefused(Type)

        [TestCase("exec",       nameof(ExecRequestedEvent))]
        [TestCase("shell",      nameof(SessionOpenedEvent))]
        [TestCase("subsystem",  nameof(SubsystemRequestedEvent))]
        [CancelAfter(20000)]
        public async Task WhatASessionAsksForAndIsNotRecorded_IsRefused(String Type, String EventType, CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);
            await using var client = await server.ConnectAsync(CancellationToken);

            server.FailOn = auditEvent => auditEvent.EventType == EventType;

            var data     = Type == "shell" ? [] : SshSessionChannel.EncodeString("work");
            var channel  = await client.Multiplexer.OpenChannelAsync("session", CancellationToken: CancellationToken);

            Assert.That(await channel.SendRequestAsync(Type, true, data, CancellationToken), Is.False, "the client is told");

            await channel.Closed.WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);

            Assert.Multiple(() => {
                Assert.That(server.Ran,                      Is.Empty, "nothing ran");
                Assert.That(NotRecorded(server).PolicyType,  Is.EqualTo(Type));
            });

            server.FailOn = _ => false;

            var next = await client.Multiplexer.OpenChannelAsync("session", CancellationToken: CancellationToken);
            Assert.That(await next.SendRequestAsync(Type, true, data, CancellationToken), Is.True, "the connection goes on");
            await next.Closed.WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);
            Assert.That(server.Ran, Is.EqualTo(new[] { Type }));

        }

        #endregion

        #region ATunnelThatIsNotRecorded_IsRefused(Host)

        /// <summary>
        /// To the network, and to a destination of the application's. The refused one is not counted: the
        /// server allows one tunnel at a time, and the next is let through.
        /// </summary>
        [TestCase("127.0.0.1")]
        [TestCase("CP001")]
        [CancelAfter(20000)]
        public async Task ATunnelThatIsNotRecorded_IsRefused(String Host, CancellationToken CancellationToken)
        {

            using var target = new TcpListener(System.Net.IPAddress.Loopback, 0);
            target.Start();
            var port = IPPort.Parse(((IPEndPoint) target.LocalEndpoint).Port);

            await using var server = await StartAsync(CancellationToken);
            await using var client = await server.ConnectAsync(CancellationToken);

            server.FailOn = auditEvent => auditEvent is TunnelRequestedEvent;

            await Assert.ThatAsync(async () => await client.OpenTCPStream(Host, port, CancellationToken),
                                   Throws.InstanceOf<SshChannelOpenException>());

            Assert.Multiple(() => {
                Assert.That(target.Pending(),            Is.False, "nothing was connected to");
                Assert.That(server.Ran,                  Is.Empty);
                Assert.That(NotRecorded(server).Target,  Is.EqualTo($"{Host}:{port}"));
            });

            server.FailOn = _ => false;

            await using var tunnel = await client.OpenTCPStream(Host, port, CancellationToken);

            Assert.That(server.Audit.Events.OfType<ChannelOpenedEvent>().Single(opened => opened.ChannelType == "direct-tcpip").Target,
                        Is.EqualTo($"{Host}:{port}"),
                        "a tunnel is recorded with where it goes");

            Assert.That(server.Audit.Events.OfType<TunnelFailedEvent>(), Is.Empty);

        }

        #endregion

        #region ARemoteForwardThatIsNotRecorded_IsRefused

        [Test]
        [CancelAfter(20000)]
        public async Task ARemoteForwardThatIsNotRecorded_IsRefused(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);
            await using var client = await server.ConnectAsync(CancellationToken);

            IPSocket? listening = null;

            server.FailOn = auditEvent => {
                if (auditEvent is not RemoteForwardOpenedEvent opened)
                    return false;
                listening = opened.Listening.Single();
                return true;
            };

            await Assert.ThatAsync(async () => await client.RequestRemoteForward("127.0.0.1", IPPort.Zero, "127.0.0.1", IPPort.Parse(9), CancellationToken),
                                   Throws.InstanceOf<SshForwardingException>());

            using var external = new TcpClient();

            await Assert.ThatAsync(async () => await external.ConnectAsync(listening!.Value.ToIPEndPoint(), CancellationToken),
                                   Throws.InstanceOf<SocketException>(),
                                   "nothing listens");

            Assert.Multiple(() => {
                Assert.That(NotRecorded(server).PolicyType,                            Is.EqualTo("tcpip-forward"));
                Assert.That(server.Audit.Events.OfType<RemoteForwardClosedEvent>(),    Is.Empty, "what was never opened is not closed");
            });

        }

        #endregion

        #region WhatIsMerelyReported_IsLost_AndNothingElse

        /// <summary>
        /// A sink that takes the grants and fails on everything else: attempts, refusals, ends.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task WhatIsMerelyReported_IsLost_AndNothingElse(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);

            server.FailOn = auditEvent => auditEvent is not (AuthMethodSucceededEvent or AuthenticationSucceededEvent or ExecRequestedEvent or
                                                             SessionOpenedEvent or SubsystemRequestedEvent or RemoteForwardOpenedEvent or TunnelRequestedEvent);

            // The first key is refused, which is an attempt that failed.
            await using var client = await server.ConnectAsync(CancellationToken, SshHostKey.GenerateEd25519());

            var shell    = await client.Multiplexer.OpenChannelAsync("session", CancellationToken: CancellationToken);
            var refused  = await shell.SendRequestAsync("env",    true, [ .. SshSessionChannel.EncodeString("PATH"), .. SshSessionChannel.EncodeString("/") ], CancellationToken);
            var granted  = await shell.SendRequestAsync("shell",  true, [], CancellationToken);

            await shell.Closed.WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);

            await using (await client.RequestRemoteForward("127.0.0.1", IPPort.Zero, "127.0.0.1", IPPort.Parse(9), CancellationToken))
            { }

            using (var target = new TcpListener(System.Net.IPAddress.Loopback, 0))
            {
                target.Start();
                await using var tunnel = await client.OpenTCPStream("127.0.0.1", IPPort.Parse(((IPEndPoint) target.LocalEndpoint).Port), CancellationToken);
            }

            Assert.Multiple(() => {
                Assert.That(refused,     Is.False);
                Assert.That(granted,     Is.True);
                Assert.That(server.Ran,  Is.EqualTo(new[] { "shell" }));
            });

            Assert.That((await client.Execute("work", CancellationToken)).ExitCode, Is.Zero);

        }

        #endregion

        #region WithABoundedAuditSinkInFront_EverythingGoesOn

        /// <summary>
        /// Availability instead of accountability is one line of the operator's, and what it costs is counted.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task WithABoundedAuditSinkInFront_EverythingGoesOn(CancellationToken CancellationToken)
        {

            await using var bounded = new BoundedAuditSink(new DelegateAuditSink(_ => throw new IOException("the disk is full")));
            await using var server  = await StartAsync(CancellationToken, bounded);
            await using var client  = await server.ConnectAsync(CancellationToken);

            Assert.That((await client.Execute("work", CancellationToken)).ExitCode, Is.Zero);

            while (bounded.FailedCount == 0)
                await Task.Delay(10, CancellationToken);

            Assert.That(bounded.LastFailure, Is.InstanceOf<IOException>());

        }

        #endregion


        #region (private) helpers

        /// <summary>
        /// The one refusal in the audit, which says that something was not recorded.
        /// </summary>
        private static PolicyDeniedEvent NotRecorded(TestServer Server)
        {
            var denied = Server.Audit.Events.OfType<PolicyDeniedEvent>().Single();
            Assert.That(denied.Reason, Is.EqualTo("not recorded: IOException: the disk is full"));
            return denied;
        }

        /// <summary>
        /// A server that serves everything, says what it ran, and whose audit sink fails on demand.
        /// </summary>
        private sealed class TestServer : IAsyncDisposable
        {

            private readonly ISshHostKey userKey = SshHostKey.GenerateEd25519();

            public TestServer(ISshAuditSink? AuditSink)
            {

                Server = new SshServer(new SshServerOptions {
                             HostKeys          = [ SshHostKey.GenerateEd25519() ],
                             Authenticator     = SshUserAuthenticator.ForAuthorizedKeys(userKey.PublicKeyBlob),
                             ForwardingPolicy  = ForwardingPolicy.LoopbackOnly,
                             Limits            = new SshServerLimits { MaxDirectTcpIp = 1 },
                             ExecHandler       = (context, ct) => { Ran.Add("exec");       return ValueTask.FromResult(0); },
                             ShellHandler      = (context, ct) => { Ran.Add("shell");      return ValueTask.FromResult(0); },
                             Subsystems        = (session, name, ct) => ValueTask.FromResult<SshSubsystemHandler?>(
                                                     (context, token) => { Ran.Add("subsystem"); return ValueTask.CompletedTask; }),
                             Destinations      = (session, host, port, ct) => ValueTask.FromResult<SshDestinationHandler?>(
                                                     host == "CP001"
                                                         ? (context, token) => { Ran.Add("destination"); return ValueTask.CompletedTask; }
                                                         : null),
                             AuditSink         = AuditSink ?? new DelegateAuditSink(async (auditEvent, ct) => {

                                                     // At once or later, a sink may fail either way.
                                                     if (auditEvent.GetHashCode() % 2 == 0)
                                                         await Task.Yield();

                                                     if (FailOn(auditEvent))
                                                         throw new IOException("the disk is full");

                                                     await Audit.WriteAsync(auditEvent, ct);

                                                 })
                         });

            }

            public SshServer                    Server  { get; }
            public CollectingAuditSink          Audit   { get; } = new ();
            public List<String>                 Ran     { get; } = [];
            public Func<SshAuditEvent, Boolean> FailOn  { get; set; } = _ => false;

            public ValueTask<SSHClient> ConnectAsync(CancellationToken CancellationToken, params ISshHostKey[] KeysBefore)
                => SSHClient.Connect("127.0.0.1", Server.LocalEndPoint.Port, new SSHClientOptions {
                       Username       = User_Id.Parse("achim"),
                       VerifyHostKey  = SshHostKeyVerification.AcceptAnyUnsafe,
                       Credentials    = [ .. KeysBefore, userKey ]
                   }, CancellationToken);

            public ValueTask DisposeAsync() => Server.DisposeAsync();

        }

        private static async Task<TestServer> StartAsync(CancellationToken CancellationToken, ISshAuditSink? AuditSink = null)
        {
            var server = new TestServer(AuditSink);
            await server.Server.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto), CancellationToken);
            return server;
        }

        #endregion

    }

}
