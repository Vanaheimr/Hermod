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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.SSH;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Tests
{

    /// <summary>
    /// A command that runs for a while, and what the client does in the meantime.
    /// </summary>
    [TestFixture]
    [Category("Loopback")]
    public class ExecRulesTests
    {

        #region (private) Run(Handler, CancellationToken)

        private sealed record Running(SshChannelMultiplexer  Client,
                                      SshChannelMultiplexer  Server,
                                      SshMuxChannel          Channel,
                                      Task                   Serving) : IAsyncDisposable
        {
            public async ValueTask DisposeAsync()
            {
                await Client.DisposeAsync();
                await Server.DisposeAsync();
            }
        }

        private static async Task<(SshChannelMultiplexer Client, SshChannelMultiplexer Server)> ConnectedAsync(CancellationToken CancellationToken)
        {
            var (clientPipe, serverPipe) = DuplexPipe.CreateConnectedPair();
            var server = SshTransport.ServerHandshakeAsync(serverPipe, Ed25519KeyPair.Generate(), CancellationToken: CancellationToken).AsTask();
            var client = await SshTransport.ClientHandshakeAsync(clientPipe, VerifyHostKey: SshHostKeyVerification.AcceptAnyUnsafe, CancellationToken: CancellationToken);
            return (new SshChannelMultiplexer(client).Start(), new SshChannelMultiplexer(await server).Start());
        }

        private static async Task<Running> Run(SshExecHandler Handler, CancellationToken CancellationToken)
        {

            var (client, server) = await ConnectedAsync(CancellationToken);

            var serving = Task.Run(async () => {
                              var channel = await server.AcceptChannelAsync(CancellationToken);
                              await SshSessionChannel.ServeAsync(channel, User_Id.Parse("achim"), Handler, CancellationToken: CancellationToken);
                          }, CancellationToken);

            var opened  = await client.OpenChannelAsync("session", CancellationToken: CancellationToken);

            Assert.That(await opened.SendRequestAsync("exec", true, SshSessionChannel.EncodeString("sleep"), CancellationToken), Is.True);

            return new Running(client, server, opened, serving);

        }

        #endregion


        #region WhileACommandRuns_TheClientIsAnswered

        /// <summary>
        /// Nobody read the channel's requests while a command ran. One that wants an answer waited for the
        /// command to end, and after 256 of them - a window drawn larger with the mouse during "ssh -t host
        /// command" is as many - the whole connection ended.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task WhileACommandRuns_TheClientIsAnswered(CancellationToken CancellationToken)
        {

            var enough = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            await using var running = await Run(async (_, ct) => { await enough.Task.WaitAsync(ct); return 3; }, CancellationToken);

            for (var i = 0; i < 5; i++)
            {

                for (var j = 0; j < 100; j++)
                    await running.Channel.SendRequestAsync("window-change", false, new Byte[16], CancellationToken);

                Assert.That(await running.Channel.SendRequestAsync("auth-agent-req@openssh.com", true, [], CancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(5), CancellationToken),
                            Is.False,
                            "refused, and at once");

            }

            enough.SetResult();

            var result = await SshSessionChannel.CaptureAsync(running.Channel, CancellationToken);
            await running.Serving;

            Assert.That(result.ExitCode, Is.EqualTo(3));

        }

        #endregion

        #region ACommandNobodyWaitsFor_IsToldSo

        /// <summary>
        /// The client closes the channel, and the command that runs on it is told through its token, as a
        /// shell is. It went on until it wrote something, or for ever.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task ACommandNobodyWaitsFor_IsToldSo(CancellationToken CancellationToken)
        {

            await using var running = await Run(async (_, ct) => { await Task.Delay(Timeout.Infinite, ct); return 0; }, CancellationToken);

            await running.Channel.CloseAsync(CancellationToken);
            await running.Serving.WaitAsync(TimeSpan.FromSeconds(5), CancellationToken);

        }

        #endregion

        #region NothingIsSaidOnAChannelTheClientClosed

        /// <summary>
        /// A client that closes the channel gets a CLOSE back, and after it no EOF, no answer and no exit
        /// status: to it the channel is gone, and OpenSSH ends the connection over such a packet.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task NothingIsSaidOnAChannelTheClientClosed(CancellationToken CancellationToken)
        {

            var (client, server)  = await ConnectedAsync(CancellationToken);
            await using var _     = client;
            await using var __    = server;

            var opened            = await client.OpenChannelAsync("session", CancellationToken: CancellationToken);
            var channel           = await server.AcceptChannelAsync(CancellationToken);

            await opened. CloseAsync(CancellationToken);
            await channel.Closed.WaitAsync(TimeSpan.FromSeconds(5), CancellationToken);

            await channel.ReplyAsync  (true, CancellationToken);
            await channel.SendEofAsync(CancellationToken);
            await channel.CloseAsync  (CancellationToken);

            // And the connection is as good as before.
            var opening           = client.OpenChannelAsync("session", CancellationToken: CancellationToken).AsTask();
            await server.AcceptChannelAsync(CancellationToken);
            await opening;

        }

        #endregion

        #region AClientThatGivesUp_ClosesItsChannel

        /// <summary>
        /// A command somebody stopped waiting for held its channel open for as long as the connection lasted,
        /// on both sides.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task AClientThatGivesUp_ClosesItsChannel(CancellationToken CancellationToken)
        {

            var (client, server)  = await ConnectedAsync(CancellationToken);
            await using var _     = client;
            await using var __    = server;

            using var impatient   = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            var executing         = SshSessionChannel.ExecuteAsync(client, "sleep", impatient.Token).AsTask();
            var channel           = await server.AcceptChannelAsync(CancellationToken);

            Assert.That((await channel.ReadRequestAsync(CancellationToken))?.Type, Is.EqualTo("exec"));
            await channel.ReplyAsync(true, CancellationToken);

            await impatient.CancelAsync();
            await Assert.CatchAsync<OperationCanceledException>(() => executing);

            await channel.Closed.WaitAsync(TimeSpan.FromSeconds(5), CancellationToken);

        }

        #endregion

    }

}
