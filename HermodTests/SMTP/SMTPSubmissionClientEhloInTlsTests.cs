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
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.TLS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The EHLO the submission client sends again inside TLS, and the reply to it. RFC 3207 §4.2:
    /// "Upon completion of the TLS handshake, the SMTP protocol is reset to the initial state";
    /// RFC 5321 §4.1.1.1: "In any event, a client MUST issue HELO or EHLO before starting a mail
    /// transaction". A refused EHLO is none: HELO for a server that does not know EHLO, and for
    /// any other refusal no mail transaction. The finding C-30 of SMTPConformanceTests.
    /// </summary>
    [TestFixture]
    public class SMTPSubmissionClientEhloInTlsTests
    {

        private sealed class Server : IDisposable
        {

            private readonly TcpListener       listener = new (System.Net.IPAddress.Loopback, 0);
            private readonly X509Certificate2  certificate;
            private readonly String[]?         ehloReplyInTls;
            private readonly String            heloReplyInTls;

            /// <summary>
            /// The command lines received, each with whether it came inside TLS.
            /// </summary>
            public readonly ConcurrentQueue<(String Line, Boolean Tls)> Commands = new();

            public volatile Boolean MessageStored;

            public IPPort Port
                => IPPort.Parse(((System.Net.IPEndPoint) listener.LocalEndpoint).Port);

            /// <param name="EhloReplyInTls">The reply to EHLO inside TLS, or null for the extension list.</param>
            /// <param name="HeloReplyInTls">The reply to HELO inside TLS.</param>
            public Server(String[]? EhloReplyInTls, String HeloReplyInTls = "250 ehlo.test")
            {
                certificate     = SelfSignedCertificate();
                ehloReplyInTls  = EhloReplyInTls;
                heloReplyInTls  = HeloReplyInTls;
                listener.Start();
                _ = Task.Run(ServeAsync);
            }

            private async Task ServeAsync()
            {
                try
                {

                    using var client = await listener.AcceptTcpClientAsync();
                    Stream    stream = client.GetStream();
                    var       reader = new StreamReader(stream, Encoding.ASCII);
                    var       writer = new StreamWriter(stream, new UTF8Encoding(false)) { NewLine = "\r\n", AutoFlush = true };
                    var       tls    = false;
                    var       inData = false;

                    await writer.WriteLineAsync("220 ehlo.test ESMTP");

                    String? line;
                    while ((line = await reader.ReadLineAsync()) is not null)
                    {

                        if (inData)
                        {
                            if (line == ".") { await writer.WriteLineAsync("250 2.0.0 Ok: queued"); MessageStored = true; inData = false; }
                            continue;
                        }

                        Commands.Enqueue((line, tls));
                        var upper = line.ToUpperInvariant();

                        if (upper.StartsWith("EHLO"))
                        {
                            if (tls && ehloReplyInTls is not null)
                                foreach (var reply in ehloReplyInTls)
                                    await writer.WriteLineAsync(reply);
                            else
                            {
                                await writer.WriteLineAsync("250-ehlo.test");
                                await writer.WriteLineAsync("250-8BITMIME");
                                await writer.WriteLineAsync(tls ? "250 ENHANCEDSTATUSCODES" : "250 STARTTLS");
                            }
                        }

                        else if (upper.StartsWith("HELO"))
                            await writer.WriteLineAsync(tls ? heloReplyInTls : "250 ehlo.test");

                        else if (upper == "STARTTLS")
                        {
                            await writer.WriteLineAsync("220 2.0.0 Ready to start TLS");
                            var ssl = new SslStream(stream, leaveInnerStreamOpen: false);
                            await ssl.AuthenticateAsServerAsync(certificate, clientCertificateRequired: false, checkCertificateRevocation: false);
                            stream = ssl;
                            reader = new StreamReader(ssl, Encoding.ASCII);
                            writer = new StreamWriter(ssl, new UTF8Encoding(false)) { NewLine = "\r\n", AutoFlush = true };
                            tls    = true;
                        }

                        else if (upper == "DATA")  { await writer.WriteLineAsync("354 End data"); inData = true; }
                        else if (upper == "QUIT")  { await writer.WriteLineAsync("221 2.0.0 Bye"); return; }
                        else                         await writer.WriteLineAsync("250 2.0.0 Ok");

                    }

                }
                catch
                {
                    // the client hung up
                }
            }

            private static X509Certificate2 SelfSignedCertificate()
            {
                using var rsa = RSA.Create(2048);
                var req = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                var san = new SubjectAlternativeNameBuilder();
                san.AddDnsName("localhost");
                san.AddIpAddress(System.Net.IPAddress.Loopback);
                req.CertificateExtensions.Add(san.Build());
                var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
                return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);
            }

            public void Dispose()
            {
                try { listener.Stop(); } catch { }
                certificate.Dispose();
            }

        }


        private static async Task<(SMTPSendResult Result, (String Line, Boolean Tls)[] Commands, Boolean Stored)> Send(String[]? EhloReplyInTls, String HeloReplyInTls = "250 ehlo.test")
        {

            using var server = new Server(EhloReplyInTls, HeloReplyInTls);
            using var client = new SMTPSubmissionClient(DomainName.Parse("127.0.0.1"),
                                                        server.Port,
                                                        LocalDomain:                 "client.example",
                                                        UseTLS:                      TLSUsage.STARTTLS,
                                                        RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success(),
                                                        ConnectionTimeout:           TimeSpan.FromSeconds(5),
                                                        CommandTimeout:              TimeSpan.FromSeconds(5));

            var result = await client.SendWithResult(new EMailEnvelop(EMail.Parse([
                                                         "From: app@client.example",
                                                         "To: you@ehlo.test",
                                                         "Subject: EHLO inside TLS",
                                                         "",
                                                         "hello"
                                                     ])),
                                                     NumberOfRetries: 2);

            await Task.Delay(200);

            return (result, server.Commands.ToArray(), server.MessageStored);

        }


        [TestCase("554 5.7.1 Not you",                TestName = "No mail transaction after a 554 to the EHLO inside TLS")]
        [TestCase("421 4.3.2 Service shutting down",  TestName = "No mail transaction after a 421 to the EHLO inside TLS")]
        [TestCase("451 4.3.0 Try again later",        TestName = "No mail transaction after a 451 to the EHLO inside TLS")]
        public async Task No_mail_transaction_after_a_refused_EHLO_inside_TLS(String Reply)
        {

            var (result, commands, stored) = await Send([ Reply ]);

            var insideTls = commands.Where(command => command.Tls).Select(command => command.Line).ToArray();

            Assert.That(result.Status,    Is.Not.EqualTo(MailSentStatus.ok), String.Join(" | ", insideTls));
            Assert.That(result.Attempts,  Is.EqualTo(1), "a refusal is not retried");
            Assert.That(insideTls,        Has.None.StartsWith("MAIL").And.None.StartsWith("RCPT").And.None.EqualTo("DATA"), String.Join(" | ", insideTls));
            Assert.That(stored,           Is.False);

        }


        [TestCase("500 5.5.1 Command unrecognized",   TestName = "HELO after a 500 to the EHLO inside TLS")]
        [TestCase("502 5.5.1 Not implemented",        TestName = "HELO after a 502 to the EHLO inside TLS")]
        [TestCase("550 5.7.1 Access denied",          TestName = "HELO after a 550 to the EHLO inside TLS")]
        public async Task HELO_after_an_EHLO_inside_TLS_the_server_does_not_know(String Reply)
        {

            var (result, commands, stored) = await Send([ Reply ]);

            var insideTls = commands.Where(command => command.Tls).Select(command => command.Line).ToList();
            var mail      = insideTls.FindIndex(line => line.StartsWith("MAIL"));

            Assert.That(result.Status,                               Is.EqualTo(MailSentStatus.ok), String.Join(" | ", insideTls));
            Assert.That(insideTls.Take(2),                           Is.EqualTo(new[] { "EHLO client.example", "HELO client.example" }));
            Assert.That(mail,                                        Is.GreaterThan(1), "the transaction follows the HELO");
            Assert.That(stored,                                      Is.True);

        }


        [Test]
        public async Task No_mail_transaction_when_the_HELO_inside_TLS_is_refused_too()
        {

            var (result, commands, stored) = await Send([ "502 5.5.1 Not implemented" ], HeloReplyInTls: "554 5.7.1 Not you either");

            var insideTls = commands.Where(command => command.Tls).Select(command => command.Line).ToArray();

            Assert.That(result.Status, Is.Not.EqualTo(MailSentStatus.ok));
            Assert.That(insideTls,     Has.None.StartsWith("MAIL"), String.Join(" | ", insideTls));
            Assert.That(stored,        Is.False);

        }


        [Test]
        public async Task The_message_goes_after_an_accepted_EHLO_inside_TLS()
        {

            var (result, commands, stored) = await Send(null);

            var insideTls = commands.Where(command => command.Tls).Select(command => command.Line).ToArray();

            Assert.That(result.Status,              Is.EqualTo(MailSentStatus.ok));
            Assert.That(result.TLSActive,           Is.True);
            Assert.That(insideTls.FirstOrDefault(), Is.EqualTo("EHLO client.example"));
            Assert.That(insideTls,                  Has.One.StartsWith("MAIL"));
            Assert.That(stored,                     Is.True);

        }

    }

}
