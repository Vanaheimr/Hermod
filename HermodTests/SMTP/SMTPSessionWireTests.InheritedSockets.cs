/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using System.Net.Sockets;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// Listening sockets handed over - as systemd's socket activation hands them over - in
    /// place of the ports the server would bind: accepted on, reported, and left open when the
    /// server stops, for their owner to hand over again.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        private static Socket ListeningSocket()
        {
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, 0));
            socket.Listen();
            return socket;
        }

        private static SMTPServer HandedOver(Socket Mta, Socket Submission, String Directory)

            => new (new SMTPServerConfig {
                        Hostname                    = "mx.hermod.test",
                        ListenAddresses             = [ System.Net.IPAddress.Loopback ],
                        Port                        = IPPort.Zero,
                        SubmissionPort              = IPPort.Zero,
                        InheritedMtaSockets         = [ Mta ],
                        InheritedSubmissionSockets  = [ Submission ],
                        EnableImplicitTls           = false,
                        MailStoragePath             = Directory,
                        LocalDomains                = [ "hermod.test" ]
                    },
                    new NoDNS(),
                    new QuietLogger(),
                    mailStorage: new MemoryStorage());


        [Test]
        public async Task Handed_over_sockets_are_accepted_on_and_reported_and_nothing_is_bound()
        {

            using var mta         = ListeningSocket();
            using var submission  = ListeningSocket();
            var directory         = Directory.CreateTempSubdirectory("hermod-smtp-").FullName;

            await using var server = HandedOver(mta, submission, directory);
            var running            = server.Start();

            try
            {

                Assert.That(server.MtaEndPoints,         Is.EqualTo(new[] { mta.LocalEndPoint }),         "the handed-over end point, not a port 0 of its own");
                Assert.That(server.SubmissionEndPoints,  Is.EqualTo(new[] { submission.LocalEndPoint }));

                Assert.That(await GreetingFrom((System.Net.IPEndPoint) mta.LocalEndPoint!),         Does.StartWith("220 "));
                Assert.That(await GreetingFrom((System.Net.IPEndPoint) submission.LocalEndPoint!),  Does.StartWith("220 "));

            }
            finally
            {
                await server.Stop();
                try { await running.WaitAsync(TimeSpan.FromSeconds(5)); } catch { }
                try { Directory.Delete(directory, recursive: true); } catch { }
            }

        }


        /// <summary>
        /// Stop ends the accepting and closes nothing it was handed: a second server greets on
        /// the very same sockets - as after a restart under systemd, which keeps them.
        /// </summary>
        [Test]
        public async Task Stop_leaves_handed_over_sockets_open_for_the_next_server()
        {

            using var mta         = ListeningSocket();
            using var submission  = ListeningSocket();
            var endPoint          = (System.Net.IPEndPoint) mta.LocalEndPoint!;

            foreach (var round in new[] { 1, 2 })
            {

                var directory = Directory.CreateTempSubdirectory("hermod-smtp-").FullName;
                var server    = HandedOver(mta, submission, directory);
                var running   = server.Start();

                try
                {
                    Assert.That(await GreetingFrom(endPoint), Does.StartWith("220 "), $"round {round}");
                }
                finally
                {
                    await server.DisposeAsync();
                    await running.WaitAsync(TimeSpan.FromSeconds(5));
                    try { Directory.Delete(directory, recursive: true); } catch { }
                }

                Assert.That(mta.IsBound,                  Is.True, "the server closed a socket it was handed");
                Assert.That(mta.LocalEndPoint,            Is.EqualTo(endPoint));

            }

        }

    }

}
