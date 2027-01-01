/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Hermod <https://www.github.com/Vanaheimr/Hermod>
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

using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;
using org.GraphDefined.Vanaheimr.Hermod.Tests.TCP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// More clients at once than the server accepts at that moment: they wait at its listening
    /// socket, on Windows as well, where 200 of them did and the next one was refused.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        /// <summary>
        /// A logger that does not return from the message about the first connection until it
        /// may - and with it the accept loop, which writes that message.
        /// </summary>
        private sealed class HoldingLogger : ILogger
        {

            private Int32 connections;

            public ManualResetEventSlim  MayGoOn    { get; } = new (false);

            public TaskCompletionSource  Holding    { get; } = new (TaskCreationOptions.RunContinuationsAsynchronously);

            public void Log(LogLevel level, String message)
            {
                if (message.Contains("Connection from") && Interlocked.Increment(ref connections) == 1)
                {
                    Holding.SetResult();
                    MayGoOn.Wait(WaitingClients.Patience);
                }
            }

        }


        [Test]
        [Platform(Exclude = "MacOsX", Reason = WaitingClients.NotOnMacOS)]
        public async Task Clients_that_come_faster_than_they_are_accepted_wait()
        {

            using var timeout    = new CancellationTokenSource(WaitingClients.Patience);
            var directory        = Directory.CreateTempSubdirectory("hermod-smtp-").FullName;
            var logger           = new HoldingLogger();
            const Int32 plenty   = 10 * WaitingClients.AtEach;

            var server           = new SMTPServer(new SMTPServerConfig {
                                                      Hostname           = "mx.hermod.test",
                                                      ListenAddresses    = [ System.Net.IPAddress.Loopback ],
                                                      Port               = IPPort.Zero,
                                                      SubmissionPort     = IPPort.Zero,
                                                      EnableImplicitTls  = false,
                                                      MailStoragePath    = directory,
                                                      LocalDomains       = [ "hermod.test" ]
                                                  },
                                                  new NoDNS(),
                                                  logger,
                                                  mailStorage:      new MemoryStorage(),
                                                  rateLimitConfig:  new RateLimitConfig {
                                                                        MaxTotalConnections           = plenty,
                                                                        MaxConnectionsPerIp           = plenty,
                                                                        MaxConnectionsPerIpPerMinute  = plenty
                                                                    });

            var running          = server.Start();

            await using var stop = new Stopper(async () => {
                logger.MayGoOn.Set();
                try { await server.DisposeAsync(); } catch { }
                try { await running.WaitAsync(TimeSpan.FromSeconds(5)); } catch { }
                try { Directory.Delete(directory, recursive: true); } catch { }
            });

            using var first      = new System.Net.Sockets.TcpClient();
            await first.ConnectAsync(server.MtaEndPoints[0], timeout.Token);
            await logger.Holding.Task.WaitAsync(timeout.Token);

            using var clients    = await WaitingClients.Connect(timeout.Token, server.MtaEndPoints[0]);

            logger.MayGoOn.Set();

            Assert.That(await clients.HearText(4, timeout.Token), Has.All.EqualTo("220 "));

        }

    }

}
