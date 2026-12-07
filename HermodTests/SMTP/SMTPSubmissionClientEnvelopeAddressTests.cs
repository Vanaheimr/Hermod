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

using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.TLS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// RFC 5321 §4.1.2: ASCII "control characters" (decimal value 0-31 and 127) "MUST NOT be used
    /// in MAIL or RCPT commands or other commands that require mailbox names"; §2.3.8: CR and LF
    /// only as the CRLF that ends a line. An envelope address with one in it - a CR LF would end
    /// the command and name the server a recipient, or a command, of its own - is not sent at all.
    /// The finding C-29 of SMTPConformanceTests.
    /// </summary>
    [TestFixture]
    public class SMTPSubmissionClientEnvelopeAddressTests
    {

        private sealed class Server : IDisposable
        {

            private readonly TcpListener              listener = new (System.Net.IPAddress.Loopback, 0);

            /// <summary>
            /// The lines received, each as it arrived up to its CR LF - a bare CR or LF in it kept.
            /// </summary>
            public readonly ConcurrentQueue<String>   Commands = new();

            public IPPort Port
                => IPPort.Parse((UInt16) ((System.Net.IPEndPoint) listener.LocalEndpoint).Port);

            public Server()
            {
                listener.Start();
                _ = Task.Run(ServeAsync);
            }

            private static async Task<String?> ReadLineAsync(NetworkStream Stream)
            {

                var line   = new StringBuilder();
                var buffer = new Byte[1];

                while (await Stream.ReadAsync(buffer) == 1)
                {

                    line.Append((Char) buffer[0]);

                    if (line.Length >= 2 && line[^2] == '\r' && line[^1] == '\n')
                        return line.ToString(0, line.Length - 2);

                }

                return null;

            }

            private async Task ServeAsync()
            {
                try
                {

                    using var client = await listener.AcceptTcpClientAsync();
                    using var stream = client.GetStream();

                    async Task Reply(String Line)
                        => await stream.WriteAsync(Encoding.ASCII.GetBytes(Line + "\r\n"));

                    await Reply("220 envelope.test ESMTP");

                    var inData = false;
                    String? line;

                    while ((line = await ReadLineAsync(stream)) is not null)
                    {

                        if (inData)
                        {
                            if (line == ".") { await Reply("250 queued"); inData = false; }
                            continue;
                        }

                        Commands.Enqueue(line);
                        var upper = line.ToUpperInvariant();

                        if      (upper.StartsWith("EHLO")) await Reply("250 envelope.test");
                        else if (upper == "DATA")        { await Reply("354 go ahead"); inData = true; }
                        else if (upper == "QUIT")        { await Reply("221 bye"); return; }
                        else                               await Reply("250 ok");

                    }

                }
                catch
                {
                    // the client hung up
                }
            }

            public void Dispose()
                => listener.Stop();

        }


        private static async Task<(SMTPSendResult Result, String[] Commands)> Send(String MailFrom, String RcptTo)
        {

            using var server = new Server();
            using var client = new SMTPSubmissionClient(DomainName.Parse("127.0.0.1"),
                                                        server.Port,
                                                        LocalDomain:                 "client.example",
                                                        UseTLS:                      TLSUsage.NoTLS,
                                                        RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success(),
                                                        ConnectionTimeout:           TimeSpan.FromSeconds(3),
                                                        CommandTimeout:              TimeSpan.FromSeconds(3));

            var mail   = EMail.Parse([
                             "From: app@client.example",
                             "To: you@envelope.test",
                             "Subject: envelope",
                             "",
                             "body"
                         ]);

            var result = await client.SendWithResult(new EMailEnvelop(EMailAddressList.Create(SimpleEMailAddress.Parse(MailFrom)),
                                                                      EMailAddressList.Create(SimpleEMailAddress.Parse(RcptTo)),
                                                                      mail),
                                                     NumberOfRetries: 2);

            await Task.Delay(100);

            return (result, server.Commands.ToArray());

        }


        [TestCase("app@client.example",                         "you@envelope.test\r\nRCPT TO:<postmaster",              TestName = "CR LF and a command in the domain of a recipient")]
        [TestCase("app@client.example",                         "you\r\nRCPT TO:<postmaster>\r\nNOOP <x@envelope.test",  TestName = "CR LF and a command in the local part of a recipient")]
        [TestCase("app@client.example\r\nRCPT TO:<postmaster",  "you@envelope.test",                                     TestName = "CR LF and a command in the reverse-path")]
        [TestCase("app@client.example",                         "you@envelope.test\nRCPT TO:<postmaster",                TestName = "A bare LF in the domain of a recipient")]
        [TestCase("app@client.example",                         "you@envelope.test\rRCPT TO:<postmaster",                TestName = "A bare CR in the domain of a recipient")]
        [TestCase("app@client.example",                         "you\there@envelope.test",                               TestName = "An HT in the local part of a recipient")]
        [TestCase("app\x7F@client.example",                     "you@envelope.test",                                     TestName = "A DEL in the local part of the reverse-path")]
        public async Task An_envelope_address_with_a_control_character_is_not_sent(String MailFrom, String RcptTo)
        {

            var (result, commands) = await Send(MailFrom, RcptTo);

            Assert.That(result.Status,            Is.EqualTo(MailSentStatus.InvalidEnvelopeAddress), String.Join(" | ", commands));
            Assert.That(result.Attempts,          Is.EqualTo(1), "the caller's error is not retried");
            Assert.That(commands,                 Has.None.StartsWith("MAIL").And.None.StartsWith("RCPT").And.None.StartsWith("NOOP"), String.Join(" | ", commands));
            Assert.That(commands.LastOrDefault(), Is.EqualTo("QUIT"));

        }


        [TestCase("app@client.example",    "first.last@envelope.test")]
        [TestCase("a-b+c@client.example",  "you@sub.envelope.test")]
        public async Task An_envelope_without_control_characters_is_sent_as_it_is(String MailFrom, String RcptTo)
        {

            var (result, commands) = await Send(MailFrom, RcptTo);

            Assert.That(result.Status,                                         Is.EqualTo(MailSentStatus.ok), String.Join(" | ", commands));
            Assert.That(commands.Where(command => command.StartsWith("MAIL")), Has.One.StartsWith($"MAIL FROM:<{MailFrom}>"));
            Assert.That(commands.Where(command => command.StartsWith("RCPT")), Is.EqualTo(new[] { $"RCPT TO:<{RcptTo}>" }));

        }

    }

}
