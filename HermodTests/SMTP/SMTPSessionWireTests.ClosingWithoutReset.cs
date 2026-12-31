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

using NUnit.Framework;

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// A connection the server closes with a 421 (RFC 5321 §3.8, §4.2.2) while octets of the
    /// client are still on their way: the client gets the 421, and then the end of the
    /// connection - no reset, which on Windows takes the 421 from the client that has not
    /// read it yet.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        [Test]
        public async Task A_client_that_has_sent_more_than_the_server_reads_gets_the_421_and_no_reset()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            // Five of these and the server closes the connection; the others it never reads.
            var sending = wire.SendAsync(String.Concat(Enumerable.Repeat("NONSENSE\r\n", 25_000)));

            var codes   = await wire.DrainAsync(TimeSpan.FromSeconds(5));

            Assert.That(codes, Is.EqualTo(new[] { 500, 500, 500, 500, 500, 421 }));

            await sending.WaitAsync(TimeSpan.FromSeconds(10));

        }


        /// <summary>
        /// RFC 3030 §2: "The message data is sent immediately after the trailing CR LF of the BDAT
        /// command line" - and so it is on its way when the server says that it cannot find it.
        /// </summary>
        [Test]
        public async Task A_client_whose_chunk_cannot_be_found_gets_the_421_and_no_reset()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            var sending = wire.SendAsync("BDAT -1\r\n" + new String('x', 250_000));

            // Long enough for a reset to come before the reply is read.
            await Task.Delay(500);

            var codes   = await wire.DrainAsync(TimeSpan.FromSeconds(5));

            Assert.That(codes, Is.EqualTo(new[] { 421 }));

            await sending.WaitAsync(TimeSpan.FromSeconds(10));

        }


        [Test]
        public async Task A_client_in_the_middle_of_sending_its_DATA_gets_the_421_of_a_shutdown_and_no_reset()
        {

            await using var server = new Server(MaxMessageSize: 512 * 1024 * 1024);
            using var wire         = await server.ConnectAsync();

            await OpenTransaction(wire);
            Assert.That(await wire.CommandAsync("DATA"), Is.EqualTo(354));

            using var stop = new CancellationTokenSource();
            var line       = new String('x', 998) + "\r\n";

            var sending    = Task.Run(async () => {
                                 while (!stop.IsCancellationRequested)
                                     await wire.SendAsync(line);
                             });

            await Task.Delay(100);

            var stopping   = server.StopAsync();
            var reply      = await wire.ReplyAsync(TimeSpan.FromSeconds(5));

            await stop.CancelAsync();
            await sending.WaitAsync(TimeSpan.FromSeconds(10));

            Assert.That(reply.Code, Is.EqualTo(421));
            Assert.That(await wire.TryReplyAsync(TimeSpan.FromSeconds(3)), Is.Null, "the server closes the connection");

            await stopping.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.That(server.Storage.Messages, Is.Empty);

        }

    }

}
