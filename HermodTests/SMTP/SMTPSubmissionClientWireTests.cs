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

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.TLS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// End-to-end wire tests for the SMTPSubmissionClient against a scriptable in-process fake server,
    /// including "mean" servers that abruptly drop or stall the TCP connection (à la the WebSocket
    /// Autobahn suite). The point is that these are detected cleanly and FAST — never after a 60s wait.
    /// </summary>
    [TestFixture]
    public class SMTPSubmissionClientWireTests
    {

        #region C-35: a Return-Path in a message that is sent

        [Test(Description = "C-35 - RFC 5321 §4.4: \"A message-originating SMTP system SHOULD NOT send a message that already contains a Return-path header field\" - a message that was received has one")]
        public async Task A_message_is_sent_without_the_Return_Path_it_was_received_with()
        {

            using var server = new FakeSmtpServer(FakeSmtpServer.Mode.Normal);
            using var client = new SMTPSubmissionClient(DomainName.Parse("127.0.0.1"), server.Port, LocalDomain: "client.example", UseTLS: TLSUsage.NoTLS);

            var status = await client.Send(new EMailEnvelop(EMail.Parse([
                                               "Return-Path:",
                                               " <bounces@list.example>",
                                               "Received: from a.example by b.example; Fri, 01 Jan 2027 09:00:00 +0000",
                                               "From: <app@client.example>",
                                               "To: <you@example.org>",
                                               "Subject: sent on",
                                               "",
                                               "Return-Path: <body@client.example>"
                                           ])), NumberOfRetries: 0);

            Assert.Multiple(() => {
                Assert.That(status,            Is.EqualTo(MailSentStatus.ok));
                Assert.That(server.DataLines,  Has.None.Contains("bounces@"));
                Assert.That(server.DataLines,  Has.One.StartsWith("Received: from a.example"));
                Assert.That(server.DataLines,  Has.One.StartsWith("Return-Path:").And.One.EqualTo("Return-Path: <body@client.example>"));
            });

        }

        #endregion

        #region A scriptable fake SMTP server

        private sealed class FakeSmtpServer : IDisposable
        {

            public enum Mode { Normal, DropAfterGreeting, DropAfterMailFrom, DropDuringData, HangAfterGreeting }

            private readonly TcpListener   listener;
            private readonly Mode          mode;
            private readonly Int32         dropFirst;   // drop this many leading connections (after greeting)
            private Int32                  connections;

            public readonly List<String>  Commands  = [];   // received SMTP commands
            public readonly List<String>  DataLines = [];   // received DATA body lines (verbatim, incl. dot-stuffing)

            public IPPort Port        => IPPort.Parse(((System.Net.IPEndPoint) listener.LocalEndpoint).Port);
            public Int32 Connections => connections;

            public FakeSmtpServer(Mode Mode, Int32 DropFirstConnections = 0)
            {
                mode       = Mode;
                dropFirst  = DropFirstConnections;
                listener   = new TcpListener(System.Net.IPAddress.Loopback, 0);
                listener.Start();
                _ = Task.Run(AcceptLoopAsync);
            }

            // Accept connections repeatedly, so retries reconnect to us.
            private async Task AcceptLoopAsync()
            {
                try
                {
                    while (true)
                    {
                        var client   = await listener.AcceptTcpClientAsync();
                        var connIndex = connections++;
                        _ = Task.Run(() => ServeAsync(client, connIndex));
                    }
                }
                catch { /* listener stopped */ }
            }

            private async Task ServeAsync(TcpClient client, Int32 connIndex)
            {
                try
                {
                    using (client)
                    using (var stream = client.GetStream())
                    using (var reader = new StreamReader(stream, Encoding.ASCII))
                    using (var writer = new StreamWriter(stream, new UTF8Encoding(false)) { NewLine = "\r\n", AutoFlush = true })
                    {

                        await writer.WriteLineAsync("220 fake.test ESMTP");

                        // The first `dropFirst` connections always drop after the greeting (to drive retries).
                        var effective = connIndex < dropFirst ? Mode.DropAfterGreeting : mode;

                        if (effective == Mode.DropAfterGreeting) { client.Close(); return; }
                        if (effective == Mode.HangAfterGreeting) { await Task.Delay(TimeSpan.FromSeconds(30)); return; }

                        var inData = false;
                        String? line;

                        while ((line = await reader.ReadLineAsync()) is not null)
                        {

                            if (inData)
                            {
                                if (line == ".") { await writer.WriteLineAsync("250 2.0.0 Ok: queued"); inData = false; continue; }
                                DataLines.Add(line);
                                if (effective == Mode.DropDuringData) { client.Close(); return; }
                                continue;
                            }

                            Commands.Add(line);
                            var upper = line.ToUpperInvariant();

                            if (upper.StartsWith("EHLO") || upper.StartsWith("HELO"))
                            {
                                await writer.WriteLineAsync("250-fake.test");
                                await writer.WriteLineAsync("250-SIZE 10485760");
                                await writer.WriteLineAsync("250-8BITMIME");
                                await writer.WriteLineAsync("250-SMTPUTF8");
                                await writer.WriteLineAsync("250-DSN");
                                await writer.WriteLineAsync("250 ENHANCEDSTATUSCODES");
                            }
                            else if (upper.StartsWith("MAIL FROM"))
                            {
                                if (effective == Mode.DropAfterMailFrom) { client.Close(); return; }
                                await writer.WriteLineAsync("250 2.1.0 Ok");
                            }
                            else if (upper.StartsWith("RCPT TO")) await writer.WriteLineAsync("250 2.1.5 Ok");
                            else if (upper == "DATA")             { await writer.WriteLineAsync("354 End data with <CR><LF>.<CR><LF>"); inData = true; }
                            else if (upper == "QUIT")             { await writer.WriteLineAsync("221 2.0.0 Bye"); client.Close(); return; }
                            else                                  await writer.WriteLineAsync("250 Ok");

                        }
                    }
                }
                catch { /* the client tore down the connection — expected in the mean cases */ }
            }

            public void Dispose()
            {
                try { listener.Stop(); } catch { }
            }

        }

        #endregion

        private static SMTPSubmissionClient ClientFor(FakeSmtpServer server)
            => new (DomainName.Parse("127.0.0.1"),
                    server.Port,
                    UseTLS:             TLSUsage.NoTLS,
                    ConnectionTimeout:  TimeSpan.FromSeconds(3),
                    CommandTimeout:     TimeSpan.FromSeconds(2));

        private static EMailEnvelop Message(String body)
            => new (EMail.Parse([
                        "From: me@example.com",
                        "To: you@example.org",
                        "Subject: Wire test",
                        "Content-Type: text/plain; charset=utf-8",
                        "",
                        .. body.Split("\n")
                    ]));

        [Test]
        public async Task Normal_send_completes_and_dot_stuffs_the_body()
        {

            using var server = new FakeSmtpServer(FakeSmtpServer.Mode.Normal);
            using var client = ClientFor(server);

            // A body containing a bare "." line: if it is NOT dot-stuffed, DATA terminates early and
            // the text after it is parsed as commands (a broken send).
            var result = await client.Send(Message("before the dot\n.\nafter the dot"));

            Assert.That(result, Is.EqualTo(MailSentStatus.ok));

            // MAIL FROM has the correct RFC 5321 syntax (no space after the colon).
            Assert.That(server.Commands, Has.Some.StartsWith("MAIL FROM:<me@example.com>"));
            Assert.That(server.Commands, Has.Some.StartsWith("RCPT TO:<you@example.org>"));

            // The bare "." was stuffed to ".." and the text after it survived (no early DATA end).
            Assert.That(server.DataLines, Does.Contain(".."));
            Assert.That(server.DataLines, Does.Contain("after the dot"));

        }

        [Test]
        public void Server_dropping_after_greeting_is_detected_fast_and_clean()
            => AssertFastClean(FakeSmtpServer.Mode.DropAfterGreeting, MailSentStatus.ConnectionClosed);

        [Test]
        public void Server_dropping_after_MAIL_FROM_is_detected_fast_and_clean()
            => AssertFastClean(FakeSmtpServer.Mode.DropAfterMailFrom, MailSentStatus.ConnectionClosed);

        [Test]
        public void Server_dropping_during_DATA_is_detected_fast_and_clean()
            => AssertFastClean(FakeSmtpServer.Mode.DropDuringData, MailSentStatus.ConnectionClosed);

        [Test]
        public void Server_that_hangs_times_out_fast_and_clean()
            => AssertFastClean(FakeSmtpServer.Mode.HangAfterGreeting, MailSentStatus.Timeout);

        private static void AssertFastClean(FakeSmtpServer.Mode mode, MailSentStatus expected)
        {

            using var server = new FakeSmtpServer(mode);
            using var client = ClientFor(server);

            // NumberOfRetries: 0 — measure the detection latency of a single attempt.
            var sw     = Stopwatch.StartNew();
            var result = client.Send(Message("hello world"), NumberOfRetries: 0).GetAwaiter().GetResult();
            sw.Stop();

            Assert.That(result, Is.EqualTo(expected), $"mean server ({mode}) must be classified as {expected}");
            Assert.That(sw.Elapsed, Is.LessThan(TimeSpan.FromSeconds(10)),
                        $"detection must be fast (was {sw.Elapsed.TotalSeconds:F1}s) — never a 60s hang");

        }

        [Test]
        public async Task Transient_drops_are_retried_until_success()
        {

            // The first two connections drop after the greeting; the third is served normally.
            using var server = new FakeSmtpServer(FakeSmtpServer.Mode.Normal, DropFirstConnections: 2);
            using var client = ClientFor(server);

            var result = await client.Send(Message("retry me"), NumberOfRetries: 3);

            Assert.That(result,             Is.EqualTo(MailSentStatus.ok), "a retry must eventually succeed");
            Assert.That(server.Connections, Is.EqualTo(3), "two dropped attempts + one success");

        }

        [Test]
        public async Task Retries_are_bounded_by_NumberOfRetries()
        {

            // Every connection drops → the client gives up after 1 + NumberOfRetries attempts.
            using var server = new FakeSmtpServer(FakeSmtpServer.Mode.DropAfterGreeting);
            using var client = ClientFor(server);

            var result = await client.Send(Message("nope"), NumberOfRetries: 2);

            Assert.That(result,             Is.EqualTo(MailSentStatus.ConnectionClosed));
            Assert.That(server.Connections, Is.EqualTo(3), "1 initial attempt + 2 retries");

        }

        [Test]
        public void A_hanging_server_is_aborted_promptly_when_the_caller_cancels()
        {

            // The server accepts the connection then goes silent. With fully-async I/O the caller's
            // CancellationToken must abort the in-flight read at once — not wait for the command timeout.
            using var server = new FakeSmtpServer(FakeSmtpServer.Mode.HangAfterGreeting);
            using var client = ClientFor(server);   // CommandTimeout is 2s

            using var cts = new System.Threading.CancellationTokenSource(TimeSpan.FromMilliseconds(300));

            var sw     = Stopwatch.StartNew();
            var result = client.Send(Message("cancel me"), NumberOfRetries: 0, CancellationToken: cts.Token)
                               .GetAwaiter().GetResult();
            sw.Stop();

            // Cancellation lands well before the 2s command timeout would have fired.
            Assert.That(sw.Elapsed, Is.LessThan(TimeSpan.FromSeconds(1)),
                        $"caller cancellation must abort promptly (was {sw.Elapsed.TotalSeconds:F1}s)");
            Assert.That(result, Is.Not.EqualTo(MailSentStatus.ok));

        }

        #region SendWithResult — the detailed result object

        [Test]
        public async Task SendWithResult_reports_the_final_reply_and_per_recipient_results()
        {

            using var server = new FakeSmtpServer(FakeSmtpServer.Mode.Normal);
            using var client = ClientFor(server);

            var envelope = new EMailEnvelop(
                               EMailAddressList.Parse("me@example.com"),
                               EMailAddressList.Create(
                                   SimpleEMailAddress.Parse("alice@example.org"),
                                   SimpleEMailAddress.Parse("bob@example.org")
                               ),
                               EMail.Parse([
                                   "From: me@example.com",
                                   "To: alice@example.org, bob@example.org",
                                   "Subject: Rich result",
                                   "Content-Type: text/plain; charset=utf-8",
                                   "",
                                   "hello"
                               ])
                           );

            var result = await client.SendWithResult(envelope, NumberOfRetries: 0);

            Assert.That(result.IsSuccess,          Is.True);
            Assert.That(result.Status,             Is.EqualTo(MailSentStatus.ok));

            // The final acknowledgement is the end-of-DATA "250 2.0.0 Ok: queued".
            Assert.That(result.StatusCode,         Is.EqualTo(SMTPStatusCodes.Ok));
            Assert.That(result.EnhancedStatusCode, Is.EqualTo("2.0.0"), "the RFC 3463 enhanced code must be parsed");
            Assert.That(result.Response,           Does.Contain("queued"));

            // One per-recipient result each, both accepted with their own enhanced code.
            Assert.That(result.Recipients,         Has.Count.EqualTo(2));
            Assert.That(result.Recipients.All(r => r.Accepted), Is.True);
            Assert.That(result.Recipients.Select(r => r.Address.ToString()),
                        Is.EquivalentTo(new[] { "alice@example.org", "bob@example.org" }));
            Assert.That(result.Recipients.First(r => r.Address.ToString() == "alice@example.org").EnhancedStatusCode,
                        Is.EqualTo("2.1.5"));

            Assert.That(result.Attempts,           Is.EqualTo(1));

            // The result implicitly reduces to the coarse status for legacy call sites.
            MailSentStatus coarse = result;
            Assert.That(coarse,                    Is.EqualTo(MailSentStatus.ok));

        }

        [Test]
        public async Task SendWithResult_counts_attempts_across_retries()
        {

            // Two dropped connections, then success on the third.
            using var server = new FakeSmtpServer(FakeSmtpServer.Mode.Normal, DropFirstConnections: 2);
            using var client = ClientFor(server);

            var result = await client.SendWithResult(Message("retry me"), NumberOfRetries: 3);

            Assert.That(result.IsSuccess, Is.True);
            Assert.That(result.Attempts,  Is.EqualTo(3), "two dropped attempts + one success");

        }

        [Test]
        public async Task SendWithResult_on_a_dropped_connection_has_no_final_reply()
        {

            using var server = new FakeSmtpServer(FakeSmtpServer.Mode.DropAfterGreeting);
            using var client = ClientFor(server);

            var result = await client.SendWithResult(Message("nope"), NumberOfRetries: 0);

            Assert.That(result.Status,        Is.EqualTo(MailSentStatus.ConnectionClosed));
            Assert.That(result.IsSuccess,     Is.False);
            Assert.That(result.StatusCode,    Is.Null, "there was no server reply to record");
            Assert.That(result.Recipients,    Is.Empty, "the transaction never reached RCPT TO");

        }

        #endregion

    }

}
