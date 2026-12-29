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
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// RFC 5321 §4.5.3.2: the server waits SessionTimeout for the client, then gives up; §3.8
    /// allows closing then. It says why first: 421 4.4.2.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        private static SMTPServerConfig WithShortTimeout(SMTPServerConfig config)
            => config with { SessionTimeout = TimeSpan.FromSeconds(1) };


        private static async Task AssertTimedOut(Wire wire)
        {

            var reply = await wire.ReplyAsync(TimeSpan.FromSeconds(5));

            Assert.That(reply.Code, Is.EqualTo(421));
            Assert.That(reply.Text, Does.StartWith("4.4.2 "), $"reply text was \"{reply.Text}\"");
            Assert.That(await wire.TryReplyAsync(TimeSpan.FromSeconds(3)), Is.Null, "the server closes the connection");

        }


        [Test]
        public async Task An_idle_client_gets_421_and_the_connection_closes()
        {

            await using var server = new Server(Configure: WithShortTimeout);
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"), Is.EqualTo(250));

            await AssertTimedOut(wire);

        }


        [Test]
        public async Task A_client_idle_in_the_middle_of_DATA_gets_421_and_nothing_is_delivered()
        {

            await using var server = new Server(Configure: WithShortTimeout);
            using var wire         = await server.ConnectAsync();

            await OpenTransaction(wire);
            Assert.That(await wire.CommandAsync("DATA"), Is.EqualTo(354));
            await wire.SendAsync("Subject: half a message\r\n\r\nand then nothing");

            await AssertTimedOut(wire);
            Assert.That(server.Storage.Messages, Is.Empty);

        }


        [Test]
        public async Task A_client_idle_in_the_middle_of_a_BDAT_chunk_gets_421()
        {

            await using var server = new Server(Configure: WithShortTimeout);
            using var wire         = await server.ConnectAsync();

            await OpenTransaction(wire);
            await wire.SendAsync("BDAT 100 LAST\r\nonly twenty octets..");

            await AssertTimedOut(wire);
            Assert.That(server.Storage.Messages, Is.Empty);

        }


        [Test]
        public async Task A_client_that_keeps_talking_is_not_timed_out()
        {

            await using var server = new Server(Configure: WithShortTimeout);
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"), Is.EqualTo(250));

            for (var i = 0; i < 4; i++)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(600));
                Assert.That(await wire.CommandAsync("NOOP"), Is.EqualTo(250));
            }

        }


        #region The TLS handshake (S-96)

        private static SMTPServerConfig WithTlsAndShortTimeout(SMTPServerConfig config)
            => WithShortTimeout(WithServerCertificate(config)) with {
                   EnableImplicitTls  = true,
                   ImplicitTlsPort    = IPPort.Zero
               };

        /// <summary>
        /// A client that has its 220 to STARTTLS, or is connected to the implicit-TLS port: the
        /// next octet is one of the TLS handshake, and it is the client's.
        /// </summary>
        private static async Task<(TcpClient TCP, Wire Wire)> BeforeTheHandshake(Server Server, Boolean ImplicitTls)
        {

            var tcp   = new TcpClient("127.0.0.1", (ImplicitTls ? Server.ImplicitTlsPort!.Value : Server.Port).ToInt32());
            var wire  = new Wire(tcp);

            if (!ImplicitTls)
            {
                Assert.That((await wire.ReplyAsync()).Code,                  Is.EqualTo(220));
                Assert.That(await wire.CommandAsync("EHLO client.example"),  Is.EqualTo(250));
                Assert.That(await wire.CommandAsync("STARTTLS"),             Is.EqualTo(220));
            }

            return (tcp, wire);

        }


        [TestCase(false, false)]
        [TestCase(false, true)]
        [TestCase(true,  false)]
        [TestCase(true,  true)]
        [Description("RFC 5321 §4.5.3.2.7: \"An SMTP server SHOULD have a timeout of at least 5 minutes while it is awaiting the next command from the sender\" - and it holds while the server awaits the TLS handshake, or the rest of it; no 421 in the middle of one")]
        public async Task A_client_that_does_not_finish_the_TLS_handshake_is_timed_out(Boolean ImplicitTls, Boolean Begun)
        {

            await using var server = new Server(Configure: WithTlsAndShortTimeout);
            var (tcp, wire)        = await BeforeTheHandshake(server, ImplicitTls);
            using var _            = wire;

            // The beginning of a ClientHello, whose record has 512 octets by its header.
            if (Begun)
                await wire.SendAsync([ 0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xFC, 0x03, 0x03 ]);

            using var cts  = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            var received   = new List<Byte>();
            var buffer     = new Byte[4096];
            Int32 read;

            try
            {
                while ((read = await tcp.GetStream().ReadAsync(buffer, cts.Token)) > 0)
                    received.AddRange(buffer[..read]);
            }
            catch (OperationCanceledException)
            {
                Assert.Fail("with a session timeout of one second, the connection is still open after 8");
            }

            Assert.That(Encoding.Latin1.GetString([.. received]), Does.Not.Contain("421"));

        }


        [TestCase(false)]
        [TestCase(true)]
        [Description("RFC 5321 §4.5.3.2.7: a client that begins the handshake in time is served, and has the timeout anew for each command that follows")]
        public async Task A_client_that_takes_its_time_with_the_TLS_handshake_is_served(Boolean ImplicitTls)
        {

            await using var server = new Server(Configure: config => WithTlsAndShortTimeout(config) with { SessionTimeout = TimeSpan.FromSeconds(3) });
            var (_, wire)          = await BeforeTheHandshake(server, ImplicitTls);
            using var __           = wire;

            await Task.Delay(TimeSpan.FromSeconds(1));
            await wire.StartTlsAsync();

            if (ImplicitTls)
                Assert.That((await wire.ReplyAsync()).Code,              Is.EqualTo(220));

            Assert.That(await wire.CommandAsync("EHLO client.example"),  Is.EqualTo(250));

            await Task.Delay(TimeSpan.FromSeconds(2.5));
            Assert.That(await wire.CommandAsync("NOOP"),                 Is.EqualTo(250));

        }

        #endregion

    }

}
