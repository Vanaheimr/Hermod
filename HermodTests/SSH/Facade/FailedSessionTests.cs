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

using System.Buffers.Binary;
using System.Text;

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
    /// A session the server fails to serve ends, and the client hears of it. Before, a handler that threw
    /// and a request that could not be read left the channel open and the client waiting for ever, with
    /// nothing in the audit.
    /// </summary>
    [TestFixture]
    public class FailedSessionTests
    {

        #region ExecHandlerThatThrows_EndsTheCommand_WithStatus255

        /// <summary>
        /// What the handler wrote before it failed arrives, exit status 255 follows, and the reason is in
        /// the audit - and nowhere the client could read it. The connection goes on.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task ExecHandlerThatThrows_EndsTheCommand_WithStatus255(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);
            await using var client = await server.ConnectAsync(CancellationToken);

            var failed = await client.Execute("fail", CancellationToken);
            var after  = await client.Execute("work", CancellationToken);

            await server.WaitForAsync<ExecFailedEvent>(CancellationToken);

            Assert.Multiple(() => {

                Assert.That(failed.ExitCode,        Is.EqualTo(255));
                Assert.That(failed.StandardOutput,  Is.EqualTo("started\n"));
                Assert.That(failed.StandardError,   Is.Empty, "the client is not told why");

                Assert.That(after.ExitCode,         Is.Zero, "the next command on the connection is served");

                var audited = server.Audit.Events.OfType<ExecFailedEvent>().Single();
                Assert.That(audited.Command,        Is.EqualTo("fail"));
                Assert.That(audited.Reason,         Is.EqualTo("InvalidOperationException: the database is away"));

            });

        }

        #endregion

        #region ExecHandlerThatTimesOutByItself_EndsTheCommand

        /// <summary>
        /// A handler that gives up with an <see cref="OperationCanceledException"/> of its own has failed as
        /// any other: nobody cancelled the session.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task ExecHandlerThatTimesOutByItself_EndsTheCommand(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);
            await using var client = await server.ConnectAsync(CancellationToken);

            var result = await client.Execute("time out", CancellationToken);

            await server.WaitForAsync<ExecFailedEvent>(CancellationToken);

            Assert.That(result.ExitCode, Is.EqualTo(255));

        }

        #endregion

        #region AClientThatClosesTheChannel_IsNoFailureOfTheHandler

        /// <summary>
        /// A client that leaves in the middle of a command cancels the handler's token, or fails its next
        /// write if that comes first. Neither is audited as a failed command, and the connection goes on.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task AClientThatClosesTheChannel_IsNoFailureOfTheHandler(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);
            await using var client = await server.ConnectAsync(CancellationToken);

            var channel = await client.Multiplexer.OpenChannelAsync("session", CancellationToken: CancellationToken);

            Assert.That(await channel.SendRequestAsync("exec", true, SshString("write until it fails"), CancellationToken), Is.True);

            await channel.CloseAsync(CancellationToken);

            Assert.That(await server.WriteFailed.Task.WaitAsync(CancellationToken), Is.InstanceOf<SshChannelClosedException>().Or.InstanceOf<OperationCanceledException>());

            var after = await client.Execute("work", CancellationToken);

            Assert.Multiple(() => {
                Assert.That(after.ExitCode,                                  Is.Zero);
                Assert.That(server.Audit.Events.OfType<ExecFailedEvent>(),   Is.Empty);
            });

        }

        #endregion

        #region ARequestThatCannotBeRead_IsRefusedAndAudited

        /// <summary>
        /// A request that announces nine bytes and brings one: refused, audited, and the channel is still
        /// good for a request that can be read.
        /// </summary>
        [TestCase("exec")]
        [TestCase("subsystem")]
        [CancelAfter(20000)]
        public async Task ARequestThatCannotBeRead_IsRefusedAndAudited(String Type, CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);
            await using var client = await server.ConnectAsync(CancellationToken);

            var channel   = await client.Multiplexer.OpenChannelAsync("session", CancellationToken: CancellationToken);
            var unread    = await channel.SendRequestAsync(Type,   true, [ 0, 0, 0, 9, 65 ],  CancellationToken);
            var readable  = await channel.SendRequestAsync("exec", true, SshString("work"),   CancellationToken);

            Assert.Multiple(() => {

                Assert.That(unread,    Is.False);
                Assert.That(readable,  Is.True);

                var denied = server.Audit.Events.OfType<PolicyDeniedEvent>().Single();
                Assert.That(denied.PolicyType,  Is.EqualTo(Type));
                Assert.That(denied.Reason,      Is.EqualTo("the request cannot be read"));

            });

        }

        #endregion

        #region ASessionThatFails_ClosesItsChannel

        /// <summary>
        /// Whatever else ends the serving of a session closes its channel: here by an entry in AcceptEnv
        /// that is none, which nothing on the way expects.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task ASessionThatFails_ClosesItsChannel(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);
            await using var client = await server.ConnectAsync(CancellationToken);

            var channel = await client.Multiplexer.OpenChannelAsync("session", CancellationToken: CancellationToken);
            await channel.SendRequestAsync("env", false, [ .. SshString("LANG"), .. SshString("C") ], CancellationToken);
            await channel.Closed.WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);

            Assert.That((await client.Execute("work", CancellationToken)).ExitCode, Is.Zero);

        }

        #endregion

        #region AnApplicationThatThrowsWhenCancelled_DoesNotKeepALostConnection

        /// <summary>
        /// The end of a connection cancels what was asked of the application on it, and what the application
        /// does on that may throw. A lost connection is closed and forgotten all the same.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task AnApplicationThatThrowsWhenCancelled_DoesNotKeepALostConnection(CancellationToken CancellationToken)
        {

            var (clientPipe, serverPipe)  = DuplexPipe.CreateConnectedPair();
            var userKey                   = SshHostKey.GenerateEd25519();
            var audit                     = new CollectingAuditSink();

            await using var server        = new SshServer(new SshServerOptions {
                                                HostKeys       = [ SshHostKey.GenerateEd25519() ],
                                                Authenticator  = SshUserAuthenticator.ForAuthorizedKeys(userKey.PublicKeyBlob),
                                                AuditSink      = audit,
                                                Subsystems     = (session, name, ct) => {
                                                    ct.Register(() => throw new InvalidOperationException("not now"));
                                                    return ValueTask.FromResult<SshSubsystemHandler?>(null);
                                                }
                                            });

            var served                    = server.ServeAsync(serverPipe, CancellationToken: CancellationToken);
            var transport                 = await SshTransport.ClientHandshakeAsync(clientPipe, VerifyHostKey: SshHostKeyVerification.AcceptAnyUnsafe, CancellationToken: CancellationToken);
            await UserAuthentication.ClientPublicKeyAuthenticateAsync(transport, User_Id.Parse("achim"), userKey, CancellationToken: CancellationToken);

            await using var client        = new SshChannelMultiplexer(transport).Start();
            var channel                   = await client.OpenChannelAsync("session", CancellationToken: CancellationToken);

            Assert.That(await channel.SendRequestAsync("subsystem", true, SshString("any"), CancellationToken), Is.False);

            // The end of its bytes, and no DISCONNECT before it.
            await clientPipe.Output.CompleteAsync();
            await served.WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);

            Assert.That(audit.Events.OfType<ConnectionClosedEvent>().Count(), Is.EqualTo(1));

        }

        #endregion


        #region (private) helpers

        private static Byte[] SshString(String Text)
        {
            var text    = Encoding.UTF8.GetBytes(Text);
            var encoded = new Byte[4 + text.Length];
            BinaryPrimitives.WriteUInt32BigEndian(encoded, (UInt32) text.Length);
            text.CopyTo(encoded, 4);
            return encoded;
        }

        private sealed class TestServer(SshServer Server, ISshHostKey UserKey, CollectingAuditSink Audit, TaskCompletionSource<Exception> WriteFailed) : IAsyncDisposable
        {

            public CollectingAuditSink              Audit        { get; } = Audit;

            /// <summary>
            /// What ended the handler that writes until it fails.
            /// </summary>
            public TaskCompletionSource<Exception>  WriteFailed  { get; } = WriteFailed;

            public ValueTask<SSHClient> ConnectAsync(CancellationToken CancellationToken)
                => SSHClient.Connect("127.0.0.1", Server.LocalEndPoint.Port, new SSHClientOptions {
                       Username       = User_Id.Parse("achim"),
                       VerifyHostKey  = SshHostKeyVerification.AcceptAnyUnsafe,
                       Credentials    = [ UserKey ]
                   }, CancellationToken);

            /// <summary>
            /// Wait for an event that is written after the client was answered.
            /// </summary>
            public async Task WaitForAsync<TEvent>(CancellationToken CancellationToken)
            {
                while (!Audit.Events.OfType<TEvent>().Any())
                    await Task.Delay(10, CancellationToken);
            }

            public ValueTask DisposeAsync() => Server.DisposeAsync();

        }

        private static async Task<TestServer> StartAsync(CancellationToken CancellationToken)
        {

            var userKey      = SshHostKey.GenerateEd25519();
            var audit        = new CollectingAuditSink();
            var writeFailed  = new TaskCompletionSource<Exception>(TaskCreationOptions.RunContinuationsAsynchronously);

            var server       = new SshServer(new SshServerOptions {
                                   HostKeys       = [ SshHostKey.GenerateEd25519() ],
                                   Authenticator  = SshUserAuthenticator.ForAuthorizedKeys(userKey.PublicKeyBlob),
                                   AuditSink      = audit,
                                   AcceptEnv      = [ null! ],
                                   ExecHandler    = async (context, ct) => {

                                       switch (context.Command)
                                       {

                                           case "fail":
                                               await context.WriteAsync("started\n", ct);
                                               throw new InvalidOperationException("the database is away");

                                           case "time out":
                                               throw new OperationCanceledException("the handler's own timeout");

                                           case "write until it fails":
                                               try
                                               {
                                                   while (true)
                                                   {
                                                       await context.WriteAsync(".", ct);
                                                       await Task.Delay(5, ct);
                                                   }
                                               }
                                               catch (Exception exception)
                                               {
                                                   writeFailed.TrySetResult(exception);
                                                   throw;
                                               }

                                           default:
                                               return 0;

                                       }

                                   }
                               });

            await server.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto), CancellationToken);

            return new TestServer(server, userKey, audit, writeFailed);

        }

        #endregion

    }

}
