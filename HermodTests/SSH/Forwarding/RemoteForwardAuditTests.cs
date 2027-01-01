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
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Tests
{

    /// <summary>
    /// A client that has the server listen (<c>ssh -R</c>) is in the audit: on what, until when, and what it
    /// was refused and why. Before, it could open a port on the server without leaving a trace - and one
    /// that was lost, rather than leaving, left the port open.
    /// </summary>
    [TestFixture]
    [Category("Security")]
    public class RemoteForwardAuditTests
    {

        #region ARemoteForward_IsAudited_UntilItEnds(End)

        public enum End
        {
            Cancelled,
            ClientLeaves,
            ClientIsLost
        }

        [Test]
        [CancelAfter(20000)]
        public async Task ARemoteForward_IsAudited_UntilItEnds([Values] End End, CancellationToken CancellationToken)
        {

            await using var session = await StartAsync(ForwardingPolicy.LoopbackOnly, null, CancellationToken);

            var reply  = await session.Client.SendGlobalRequestWithReplyAsync("tcpip-forward", true, AddressAndPort("127.0.0.1", IPPort.Zero), CancellationToken);
            var port   = IPPort.Parse((UInt16) new SshPacketReader(reply.Data).ReadUInt32());

            Assert.That(await ListensAsync(port, CancellationToken), Is.True);

            var opened = session.Audit.Events.OfType<RemoteForwardOpenedEvent>().Single();

            Assert.Multiple(() => {
                Assert.That(opened.BindAddress,   Is.EqualTo("127.0.0.1"));
                Assert.That(opened.Port,          Is.EqualTo(port), "the port the server chose, not the 0 it was asked for");
                Assert.That(opened.Listening,     Is.EqualTo(new[] { new IPSocket(IPv4Address.Localhost, port) }));
                Assert.That(session.Audit.Events.OfType<RemoteForwardClosedEvent>(), Is.Empty);
            });

            switch (End)
            {

                case End.Cancelled:
                    Assert.That(await session.Client.SendGlobalRequestAsync("cancel-tcpip-forward", true, AddressAndPort("127.0.0.1", port), CancellationToken), Is.True);
                    break;

                case End.ClientLeaves:
                    await session.Client.SendAsync(Goodbye());
                    break;

                // The end of its bytes, and no DISCONNECT before it.
                case End.ClientIsLost:
                    await session.ClientPipe.Output.CompleteAsync();
                    break;

            }

            if (End != End.Cancelled)
                await session.Served.WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);

            Assert.That(await ListensAsync(port, CancellationToken), Is.False, "the port is closed");

            // Ended once, though the connection of a cancelled forward ends as well.
            await session.ClientPipe.Output.CompleteAsync();
            await session.Served.WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);

            var events = session.Audit.Events.ToList();
            var closed = events.OfType<RemoteForwardClosedEvent>().Single();

            Assert.Multiple(() => {
                Assert.That(closed.BindAddress,      Is.EqualTo("127.0.0.1"));
                Assert.That(closed.Port,             Is.EqualTo(port));
                Assert.That(events.IndexOf(closed),  Is.LessThan(events.FindIndex(auditEvent => auditEvent is ConnectionClosedEvent)));
            });

        }

        #endregion

        #region AClientLostWhileItsForwardIsRecorded_LeavesNoPortBehind

        /// <summary>
        /// The port is bound before it can be recorded, since only then is it known which it is. A sink that
        /// is still writing when the connection ends must not leave it bound.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task AClientLostWhileItsForwardIsRecorded_LeavesNoPortBehind(CancellationToken CancellationToken)
        {

            var asked = new TaskCompletionSource<IPPort>(TaskCreationOptions.RunContinuationsAsynchronously);

            using var ending = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);

            await using var session = await StartAsync(ForwardingPolicy.LoopbackOnly, null, ending.Token, new DelegateAuditSink(async (auditEvent, ct) => {
                                          if (auditEvent is RemoteForwardOpenedEvent opened)
                                          {
                                              asked.TrySetResult(opened.Port);
                                              await Task.Delay(Timeout.Infinite, ct);
                                          }
                                      }));

            await session.Client.SendGlobalRequestAsync("tcpip-forward", false, AddressAndPort("127.0.0.1", IPPort.Zero), CancellationToken);

            var port = await asked.Task.WaitAsync(CancellationToken);

            await ending.CancelAsync();
            await session.Served.WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);

            Assert.That(await ListensAsync(port, CancellationToken), Is.False);

        }

        #endregion

        #region ARefusedRemoteForward_IsAudited(...)

        [TestCase("127.0.0.1",  false,  true,   "no port forwarding for this credential")]
        [TestCase("127.0.0.1",  true,   false,  "forwarding is off")]
        [TestCase("example",    true,   true,   "not an address to listen on")]
        [TestCase("192.0.2.1",  true,   true,   "not allowed by the forwarding policy")]
        [CancelAfter(20000)]
        public async Task ARefusedRemoteForward_IsAudited(String Address, Boolean Permitted, Boolean On, String Reason, CancellationToken CancellationToken)
        {

            await using var session = await StartAsync(On ? ForwardingPolicy.LoopbackOnly : ForwardingPolicy.None,
                                                       Permitted ? null : "no-port-forwarding",
                                                       CancellationToken);

            await RefusedAsync(session, AddressAndPort(Address, IPPort.Parse(8080)), $"{Address}:8080", Reason, CancellationToken);

        }

        #endregion

        #region ARemoteForwardOfEverything_IsAuditedAsSuch

        /// <summary>
        /// The empty address is every address (RFC 4254 §7.1), and an operator reads it as "*".
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task ARemoteForwardOfEverything_IsAuditedAsSuch(CancellationToken CancellationToken)
        {
            await using var session = await StartAsync(ForwardingPolicy.LoopbackOnly, null, CancellationToken);
            await RefusedAsync(session, AddressAndPort("", IPPort.Parse(8080)), "*:8080", "not allowed by the forwarding policy", CancellationToken);
        }

        #endregion

        #region ARemoteForwardOnAPortInUse_IsAudited

        [Test]
        [CancelAfter(20000)]
        public async Task ARemoteForwardOnAPortInUse_IsAudited(CancellationToken CancellationToken)
        {

            using var taken = new TcpListener(System.Net.IPAddress.Loopback, 0);
            taken.Start();
            var port = IPPort.Parse(((IPEndPoint) taken.LocalEndpoint).Port);

            await using var session = await StartAsync(ForwardingPolicy.LoopbackOnly, null, CancellationToken);

            await RefusedAsync(session, AddressAndPort("127.0.0.1", port), $"127.0.0.1:{port}", $"cannot be listened on: {SocketError.AddressAlreadyInUse}", CancellationToken);

        }

        #endregion

        #region AnUnreadableRemoteForward_IsAudited

        [Test]
        [CancelAfter(20000)]
        public async Task AnUnreadableRemoteForward_IsAudited(CancellationToken CancellationToken)
        {
            await using var session = await StartAsync(ForwardingPolicy.LoopbackOnly, null, CancellationToken);
            await RefusedAsync(session, [ 0, 0, 0, 9, 65 ], "", "the request cannot be read", CancellationToken);
        }

        #endregion


        #region (private) helpers

        private static async Task RefusedAsync(TestSession Session, Byte[] Request, String Target, String Reason, CancellationToken CancellationToken)
        {

            Assert.That(await Session.Client.SendGlobalRequestAsync("tcpip-forward", true, Request, CancellationToken), Is.False);

            var denied = Session.Audit.Events.OfType<PolicyDeniedEvent>().Single();

            Assert.Multiple(() => {
                Assert.That(denied.PolicyType,  Is.EqualTo("tcpip-forward"));
                Assert.That(denied.Target,      Is.EqualTo(Target));
                Assert.That(denied.Reason,      Is.EqualTo(Reason));
                Assert.That(Session.Audit.Events.OfType<RemoteForwardOpenedEvent>(), Is.Empty);
            });

        }

        private static async Task<Boolean> ListensAsync(IPPort Port, CancellationToken CancellationToken)
        {

            using var external = new TcpClient();

            try
            {
                await external.ConnectAsync(System.Net.IPAddress.Loopback, Port.ToInt32(), CancellationToken);
                return true;
            }
            catch (SocketException)
            {
                return false;
            }

        }

        private static Byte[] AddressAndPort(String Address, IPPort Port)
        {
            var abw = new System.Buffers.ArrayBufferWriter<Byte>();
            var w   = new SshPacketWriter(abw);
            w.WriteString(Address);
            w.WriteUInt32(Port.ToUInt16());
            return abw.WrittenSpan.ToArray();
        }

        private static Byte[] Goodbye()
        {
            var abw = new System.Buffers.ArrayBufferWriter<Byte>();
            var w   = new SshPacketWriter(abw);
            w.WriteByte  ((Byte)   SshMessageNumber.Disconnect);
            w.WriteUInt32((UInt32) DisconnectReason.ByApplication);
            w.WriteString("bye");
            w.WriteString("");
            return abw.WrittenSpan.ToArray();
        }

        private sealed record TestSession(SshServer                             Server,
                                          Task                                  Served,
                                          System.IO.Pipelines.IDuplexPipe       ClientPipe,
                                          SshChannelMultiplexer                 Client,
                                          CollectingAuditSink                   Audit) : IAsyncDisposable
        {
            public async ValueTask DisposeAsync()
            {
                await Client.DisposeAsync();
                await Server.DisposeAsync();
            }
        }

        /// <summary>
        /// A real server on one end of a pipe, and on the other a client whose end of it the tests can take away.
        /// </summary>
        private static async Task<TestSession> StartAsync(ForwardingPolicy Policy, String? KeyOptions, CancellationToken CancellationToken, ISshAuditSink? AuditSink = null)
        {

            var (clientPipe, serverPipe)  = DuplexPipe.CreateConnectedPair();
            var userKey                   = SshHostKey.GenerateEd25519();
            var line                      = $"{KeyOptions} {SshPublicKey.FromHostKey(userKey, "device").ToAuthorizedKeyLine()}".Trim();
            var audit                     = new CollectingAuditSink();

            var server                    = new SshServer(new SshServerOptions {
                                                HostKeys          = [ SshHostKey.GenerateEd25519() ],
                                                Authenticator     = SshUserAuthenticator.ForAuthorizedKeys(AuthorizedKeysFile.Parse(line)),
                                                ForwardingPolicy  = Policy,
                                                AuditSink         = AuditSink ?? audit
                                            });

            var served                    = server.ServeAsync(serverPipe, CancellationToken: CancellationToken);
            var transport                 = await SshTransport.ClientHandshakeAsync(clientPipe, VerifyHostKey: SshHostKeyVerification.AcceptAnyUnsafe, CancellationToken: CancellationToken);
            await UserAuthentication.ClientPublicKeyAuthenticateAsync(transport, User_Id.Parse("achim"), userKey, CancellationToken: CancellationToken);

            return new TestSession(server, served, clientPipe, new SshChannelMultiplexer(transport).Start(), audit);

        }

        #endregion

    }

}
