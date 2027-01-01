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

using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The inbound SMTP session over raw sockets: line endings (RFC 5321 §2.3.8, SMTP
    /// smuggling) and BDAT chunk consumption (RFC 3030 §2).
    ///
    /// Raw sockets because what is under test is which bytes end a line and which bytes
    /// are data; any SMTP client library would send only the well-formed versions.
    /// </summary>
    [TestFixture]
    public partial class SMTPSessionWireTests
    {

        #region Test doubles and the server

        private sealed class NoDNS : IDNSClient
        {

            private static readonly DNSServerConfig origin = new (IPv4Address.Localhost, IPPort.Parse(53));

            private static Task<DNSInfo> Empty()
                => Task.FromResult(new DNSInfo(origin, 0, true, false, true, false, DNSResponseCodes.NoError,
                                               [], [], [], true, false, TimeSpan.FromSeconds(1), TimeSpan.Zero));

            public Task<DNSInfo> Query(DomainName DomainName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                       Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
                => Empty();

            public Task<DNSInfo> Query(DNSServiceName DNSServiceName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                       Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
                => Empty();

            public void Dispose() { }

            public ValueTask DisposeAsync()
                => ValueTask.CompletedTask;

            public override String ToString()
                => "no DNS";

        }

        private sealed class MemoryStorage : IMailStorage
        {

            public readonly ConcurrentQueue<String>                                      Messages  = new();
            public readonly ConcurrentQueue<Byte[]?>                                     RawBytes  = new();
            public readonly ConcurrentQueue<(String From, IReadOnlyList<String> To)>     Envelopes = new();
            public readonly ConcurrentQueue<DnsVerificationResult?>                      Verifications = new();

            /// <summary>
            /// When set, the next store throws it - a full disk, a database that is away.
            /// </summary>
            public Exception? Failure;

            /// <summary>
            /// When set, every store of a message whose text contains this throws.
            /// </summary>
            public String? FailFor;

            public Task<String> StoreAsync(EMailMessage message, String envelopeFrom, IEnumerable<String> envelopeTo, CancellationToken ct = default)
            {

                if (Interlocked.Exchange(ref Failure, null) is { } failure)
                    throw failure;

                if (FailFor is not null && message.RawMessage.Contains(FailFor, StringComparison.Ordinal))
                    throw new IOException("There is not enough space on the disk.");

                Messages.Enqueue(message.RawMessage);
                RawBytes.Enqueue(message.RawBytes);
                Envelopes.Enqueue((envelopeFrom, [.. envelopeTo]));
                Verifications.Enqueue(message.Verification);
                return Task.FromResult("memory");

            }

        }

        private sealed class QuietLogger : ILogger
        {
            public void Log(LogLevel level, String message) { }
        }

        /// <summary>
        /// The server's queue, which fails to take a message when told to - a queue directory on
        /// a full disk, a queue database that is down.
        /// </summary>
        private sealed class FailableQueue(IMailQueue Queue, Func<Func<QueuedMail, Boolean>?> FailsFor) : IMailQueue
        {

            public Task EnqueueAsync(QueuedMail mail, CancellationToken ct = default)
                => FailsFor() is { } failsFor && failsFor(mail)
                       ? throw new IOException("There is not enough space on the disk.")
                       : Queue.EnqueueAsync(mail, ct);

            public Task<IReadOnlyList<QueuedMail>> GetPendingAsync(Int32 maxItems = 50, CancellationToken ct = default)
                => Queue.GetPendingAsync(maxItems, ct);

            public Task<QueuedMail?> GetByIdAsync(String id, CancellationToken ct = default)
                => Queue.GetByIdAsync(id, ct);

            public Task UpdateAsync(QueuedMail mail, CancellationToken ct = default)
                => Queue.UpdateAsync(mail, ct);

            public Task RemoveAsync(String id, CancellationToken ct = default)
                => Queue.RemoveAsync(id, ct);

            public Task<Int32> GetQueueLengthAsync(CancellationToken ct = default)
                => Queue.GetQueueLengthAsync(ct);

            public Task<IReadOnlyList<QueuedMail>> GetFailedAsync(Int32 maxItems = 100, CancellationToken ct = default)
                => Queue.GetFailedAsync(maxItems, ct);

            public System.Threading.Channels.ChannelReader<QueuedMail> NewMailReader
                => Queue.NewMailReader;

            public void SignalRetryCheck()
                => Queue.SignalRetryCheck();

            public System.Threading.Channels.ChannelReader<Boolean> RetryCheckReader
                => Queue.RetryCheckReader;

        }


        private sealed class Server : IAsyncDisposable
        {

            public readonly MemoryStorage  Storage = new();
            public readonly IPPort         Port;
            public readonly IPPort         SubmissionPort;

            /// <summary>
            /// The implicit-TLS port, if the configuration enables one and the server has a certificate for it.
            /// </summary>
            public readonly IPPort?        ImplicitTlsPort;

            /// <summary>
            /// The queue of relayed mail - and of the reports the server sends - if it has one.
            /// </summary>
            public readonly FileMailQueue? Queue;

            /// <summary>
            /// When set, the queue fails to take every message this holds true for.
            /// </summary>
            public Func<QueuedMail, Boolean>? QueueFailsFor;

            private readonly SMTPServer    server;

            public Int32 SessionsUnderWay
                => server.SessionsUnderWay;
            private readonly Task          running;
            private readonly String        directory;

            /// <param name="RateLimits">Default: the server's, except that a failed AUTH is answered at once.</param>
            /// <param name="Configure">Changes to the server configuration below.</param>
            /// <param name="RecipientValidator">Decides at RCPT whether a local recipient exists; none means catch-all.</param>
            /// <param name="UserStore">Who signs in; none: the server's file store in its directory.</param>
            /// <param name="Submission">Where a signed-in client's message goes; none: stored or queued by the server.</param>
            /// <param name="WithQueue">A queue for relayed mail - which nothing empties; without one, nothing is relayed.</param>
            /// <param name="SenderValidator">Decides which addresses a signed-in client may send as; none means any.</param>
            /// <param name="Logger">What the server reports goes there; none: nowhere.</param>
            public Server(Boolean                                    RejectBareLineEndings  = true,
                          Int32                                      MaxMessageSize         = 64 * 1024,
                          RateLimitConfig?                           RateLimits             = null,
                          IDNSClient?                                DNS                    = null,
                          Func<SMTPServerConfig, SMTPServerConfig>?  Configure              = null,
                          IRecipientValidator?                       RecipientValidator     = null,
                          IUserStore?                                UserStore              = null,
                          IMailSubmission?                           Submission             = null,
                          Boolean                                    WithQueue              = false,
                          ISenderValidator?                          SenderValidator        = null,
                          ILogger?                                   Logger                 = null)
            {

                directory       = Directory.CreateTempSubdirectory("hermod-smtp-").FullName;

                // The ports are the ones the system chooses at the bind, on the address the tests
                // connect to. Choosing a free one first and binding it later left a window for
                // another socket to take it, and a server on the wildcard address does not even
                // notice when it has: Windows lets another listener hold 127.0.0.1 on the same
                // port, and a connection to 127.0.0.1 then reaches that one - whosever it is, in
                // this process or another test run on the same machine. Bound to 127.0.0.1 itself,
                // the port is the server's alone, or the bind fails where it can be seen.
                var config      = new SMTPServerConfig {
                                      Hostname               = "mx.hermod.test",
                                      ListenAddresses        = [ System.Net.IPAddress.Loopback ],
                                      Port                   = IPPort.Zero,
                                      SubmissionPort         = IPPort.Zero,
                                      EnableImplicitTls      = false,
                                      ImplicitTlsPort        = IPPort.Zero,
                                      MailStoragePath        = directory,
                                      LocalDomains           = [ "hermod.test" ],
                                      MaxMessageSize         = MaxMessageSize,
                                      RejectBareLineEndings  = RejectBareLineEndings,
                                      SessionTimeout         = TimeSpan.FromSeconds(10)
                                  };

                server          = new SMTPServer(Configure?.Invoke(config) ?? config,
                                                 DNS ?? new NoDNS(),
                                                 Logger ?? new QuietLogger(),
                                                 userStore:           UserStore,
                                                 // Relayed mail waits there; nothing takes it out.
                                                 mailQueue:           (Queue = WithQueue ? new FileMailQueue(directory, new QuietLogger()) : null) is { } queue
                                                                          ? new FailableQueue(queue, () => QueueFailsFor)
                                                                          : null,
                                                 rateLimitConfig:     RateLimits ?? new RateLimitConfig { AuthFailDelayMs = 0 },
                                                 mailStorage:         Storage,
                                                 recipientValidator:  RecipientValidator,
                                                 mailSubmission:      Submission,
                                                 senderValidator:     SenderValidator);

                // Start() binds every port before it returns, and throws a bind that fails; the
                // task it returns runs the accept loops for the server's lifetime.
                running         = server.Start();

                Port            = IPPort.Parse(server.MtaEndPoints[0].Port);
                SubmissionPort  = IPPort.Parse(server.SubmissionEndPoints[0].Port);
                ImplicitTlsPort = server.ImplicitTlsEndPoints.Count > 0 ? IPPort.Parse(server.ImplicitTlsEndPoints[0].Port) : null;

            }

            /// <param name="From">The local address to connect from - another of the loopback
            /// network than 127.0.0.1, say; null: the platform's choice.</param>
            public async Task<Wire> ConnectAsync(IPPort? Port = null, System.Net.IPAddress? From = null)
            {

                for (var attempt = 0; ; attempt++)
                {
                    try
                    {

                        var tcp  = From is null ? new TcpClient() : new TcpClient(new System.Net.IPEndPoint(From, 0));
                        tcp.Connect("127.0.0.1", (Port ?? this.Port).ToInt32());

                        var wire = new Wire(tcp);
                        Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(220));
                        return wire;
                    }
                    catch (SocketException) when (attempt < 50)
                    {
                        await Task.Delay(20);
                    }
                }

            }

            /// <summary>
            /// Stop the server, with clients connected or not.
            /// </summary>
            public Task StopAsync()
                => server.Stop();

            public async ValueTask DisposeAsync()
            {
                try { await server.DisposeAsync(); } catch { }
                try { await running.WaitAsync(TimeSpan.FromSeconds(5)); } catch { }
                try { Directory.Delete(directory, recursive: true); } catch { }
            }

        }

        /// <summary>
        /// A raw client: writes exactly the given bytes, reads complete replies.
        /// </summary>
        private sealed class Wire(TcpClient client) : IDisposable
        {

            private          Stream         stream  = client.GetStream();
            private readonly StringBuilder  pending = new();

            /// <summary>
            /// How long a reply that has to come may take: generous, for a busy machine.
            /// </summary>
            private static readonly TimeSpan  ReplyLimit = TimeSpan.FromSeconds(30);

            /// <summary>
            /// The client half of the TLS handshake, after the server's 220 to STARTTLS - or
            /// first thing on an implicit-TLS port. The server's self-signed certificate is
            /// accepted, and returned.
            /// </summary>
            /// <param name="TargetHost">The name the client asks for (SNI).</param>
            public async Task<X509Certificate2?> StartTlsAsync(String             TargetHost         = "mx.hermod.test",
                                                               X509Certificate2?  ClientCertificate  = null)
            {

                Assert.That(pending.Length, Is.Zero, "nothing may follow the 220 to STARTTLS");

                var tls = new SslStream(stream, leaveInnerStreamOpen: false, (_, _, _, _) => true);
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
                          TargetHost          = TargetHost,
                          ClientCertificates  = ClientCertificate is null ? null : [ ClientCertificate ]
                      });
                stream  = tls;

                return tls.RemoteCertificate is { } certificate
                           ? X509CertificateLoader.LoadCertificate(certificate.GetRawCertData())
                           : null;

            }

            /// <summary>
            /// A command, and every line of its reply - the keywords of an EHLO, say.
            /// </summary>
            public async Task<(Int32 Code, List<String> Lines)> CommandLinesAsync(String line)
            {

                await SendAsync(line + "\r\n");

                using var cts = new CancellationTokenSource(ReplyLimit);
                var lines     = new List<String>();
                var buffer    = new Byte[4096];

                while (true)
                {

                    var text = pending.ToString();
                    var end  = text.IndexOf("\r\n", StringComparison.Ordinal);

                    while (end >= 0)
                    {
                        var replyLine = text[..end];
                        pending.Remove(0, end + 2);
                        lines.Add(replyLine.Length > 4 ? replyLine[4..] : "");
                        if (replyLine.Length < 4 || replyLine[3] != '-')
                            return (Int32.Parse(replyLine[..3]), lines);
                        text = pending.ToString();
                        end  = text.IndexOf("\r\n", StringComparison.Ordinal);
                    }

                    var read = await stream.ReadAsync(buffer, cts.Token);

                    if (read == 0)
                        throw new IOException("The server closed the connection.");

                    pending.Append(Encoding.ASCII.GetString(buffer, 0, read));

                }

            }

            public Task SendAsync(String text)
                => stream.WriteAsync(Encoding.ASCII.GetBytes(text)).AsTask();

            public Task SendAsync(Byte[] bytes)
                => stream.WriteAsync(bytes).AsTask();

            /// <summary>
            /// The next complete reply, or null when none arrives within the timeout.
            /// </summary>
            public async Task<(Int32 Code, String Text)> ReplyAsync(TimeSpan? Timeout = null)
                => await TryReplyAsync(Timeout ?? ReplyLimit) ?? throw new TimeoutException("No reply.");

            public async Task<(Int32 Code, String Text)?> TryReplyAsync(TimeSpan? Timeout = null)
            {

                using var cts = new CancellationTokenSource(Timeout ?? TimeSpan.FromSeconds(5));
                var buffer    = new Byte[4096];

                while (true)
                {

                    var text = pending.ToString();
                    var end  = text.IndexOf("\r\n", StringComparison.Ordinal);

                    while (end >= 0)
                    {
                        var line = text[..end];
                        if (line.Length < 4 || line[3] != '-')
                        {
                            pending.Remove(0, text.IndexOf("\r\n", StringComparison.Ordinal) + 2);
                            return (Int32.Parse(line[..3]), line.Length > 4 ? line[4..] : "");
                        }
                        pending.Remove(0, end + 2);
                        text = pending.ToString();
                        end  = text.IndexOf("\r\n", StringComparison.Ordinal);
                    }

                    Int32 read;
                    try
                    {
                        read = await stream.ReadAsync(buffer, cts.Token);
                    }
                    catch (OperationCanceledException)
                    {
                        return null;
                    }

                    if (read == 0)
                        return null;

                    pending.Append(Encoding.ASCII.GetString(buffer, 0, read));

                }

            }

            /// <summary>
            /// Every reply that arrives within the window.
            /// </summary>
            public async Task<List<Int32>> DrainAsync(TimeSpan Window)
            {
                var codes = new List<Int32>();
                while (await TryReplyAsync(Window) is { } reply)
                    codes.Add(reply.Code);
                return codes;
            }

            public async Task<Int32> CommandAsync(String line)
            {
                await SendAsync(line + "\r\n");
                return (await ReplyAsync()).Code;
            }

            public void Dispose()
                => client.Dispose();

        }

        private static async Task OpenTransaction(Wire wire)
        {
            Assert.That(await wire.CommandAsync("EHLO client.example"),              Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test>"),       Is.EqualTo(250));
        }

        #endregion


        #region Line endings (RFC 5321 §2.3.8)

        // The ambiguous end-of-data forms SMTP smuggling uses.
        private static readonly String[] AmbiguousTerminators = [ "\n.\n", "\n.\r\n", "\r\n.\n", "\r.\r", "\r.\r\n", "\r\n.\r" ];


        [TestCaseSource(nameof(AmbiguousTerminators))]
        public async Task An_ambiguous_end_of_data_does_not_end_the_message(String Terminator)
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            await OpenTransaction(wire);
            Assert.That(await wire.CommandAsync("DATA"), Is.EqualTo(354));

            await wire.SendAsync("Subject: outer\r\n\r\nfirst" + Terminator +
                                 "MAIL FROM:<smuggled@victim.example>\r\nRCPT TO:<alice@hermod.test>\r\nDATA\r\n" +
                                 "Subject: smuggled\r\n\r\nsecond\r\n.\r\n");

            // One end of data, one reply: the bare CR/LF makes the message unacceptable by
            // default, and the commands after it were content, so none of them is answered.
            Assert.That(await wire.DrainAsync(TimeSpan.FromSeconds(1)), Is.EqualTo(new[] { 550 }));
            Assert.That(server.Storage.Messages,                        Is.Empty);

        }


        [TestCaseSource(nameof(AmbiguousTerminators))]
        public async Task Normalized_bare_line_endings_still_leave_one_message(String Terminator)
        {

            await using var server = new Server(RejectBareLineEndings: false);
            using var wire         = await server.ConnectAsync();

            await OpenTransaction(wire);
            Assert.That(await wire.CommandAsync("DATA"), Is.EqualTo(354));

            await wire.SendAsync("Subject: outer\r\n\r\nfirst" + Terminator +
                                 "MAIL FROM:<smuggled@victim.example>\r\nRCPT TO:<alice@hermod.test>\r\nDATA\r\n" +
                                 "Subject: smuggled\r\n\r\nsecond\r\n.\r\n");

            Assert.That(await wire.DrainAsync(TimeSpan.FromSeconds(1)), Is.EqualTo(new[] { 250 }));
            Assert.That(server.Storage.Messages, Has.Count.EqualTo(1));

            var stored = server.Storage.Messages.Single();

            // The would-be second transaction is content of the first, and every line of it
            // ends in CR LF now.
            Assert.That(stored, Does.Contain("MAIL FROM:<smuggled@victim.example>\r\n"));
            Assert.That(stored.Replace("\r\n", ""), Does.Not.Contain('\r').And.Not.Contain('\n'));

        }


        [TestCase("NOOP\nNOOP\r\n")]
        [TestCase("NOOP\rNOOP\r\n")]
        public async Task A_bare_CR_or_LF_does_not_end_a_command(String Bytes)
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            await wire.SendAsync(Bytes);

            Assert.That(await wire.DrainAsync(TimeSpan.FromSeconds(1)), Is.EqualTo(new[] { 500 }),
                        "one line, so one reply — and that line is not a valid command");

        }


        [Test(Description = "RFC 3461 §5.4: a conforming MTA MUST be able to accept SMTP command-lines which are at least 1036 characters long")]
        public async Task A_command_line_of_1036_octets_is_read_as_a_command()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            var line = "NOOP " + new String('x', 1036 - "NOOP ".Length - 2);

            Assert.That(line.Length + 2,                Is.EqualTo(1036));
            Assert.That(await wire.CommandAsync(line),  Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("NOOP"), Is.EqualTo(250), "the session is still in step");

        }


        [Test]
        public async Task A_dot_line_inside_DATA_still_ends_the_message()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            await OpenTransaction(wire);
            Assert.That(await wire.CommandAsync("DATA"), Is.EqualTo(354));

            await wire.SendAsync("Subject: plain\r\n\r\n..stuffed\r\nbody\r\n.\r\nNOOP\r\n");

            Assert.That(await wire.DrainAsync(TimeSpan.FromSeconds(1)), Is.EqualTo(new[] { 250, 250 }));
            Assert.That(server.Storage.Messages.Single(), Does.EndWith("\r\n\r\n.stuffed\r\nbody\r\n"));

        }


        [Test]
        public async Task A_connection_lost_during_DATA_delivers_nothing()
        {

            await using var server = new Server();

            using (var wire = await server.ConnectAsync())
            {
                await OpenTransaction(wire);
                Assert.That(await wire.CommandAsync("DATA"), Is.EqualTo(354));
                await wire.SendAsync("Subject: cut off\r\n\r\nhalf a message\r\n");
            }

            await Task.Delay(500);

            Assert.That(server.Storage.Messages, Is.Empty, "a transaction without its end of data must not be delivered");

        }

        #endregion

        #region BDAT chunks (RFC 3030 §2)

        private static Byte[] Bdat(String Payload, Boolean Last, Int32? AnnouncedSize = null)
        {
            var bytes = Encoding.ASCII.GetBytes(Payload);
            return [ .. Encoding.ASCII.GetBytes($"BDAT {AnnouncedSize ?? bytes.Length}{(Last ? " LAST" : "")}\r\n"), .. bytes ];
        }


        [Test]
        public async Task A_BDAT_refused_for_its_sequence_still_consumes_its_chunk()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"), Is.EqualTo(250));

            // No MAIL, no RCPT: 503 — and the chunk, two valid commands, is data to discard.
            await wire.SendAsync(Bdat("NOOP\r\nNOOP\r\n", Last: true));

            Assert.That(await wire.DrainAsync(TimeSpan.FromSeconds(1)), Is.EqualTo(new[] { 503 }));
            Assert.That(await wire.CommandAsync("NOOP"),               Is.EqualTo(250), "the session is still in step");

        }


        [Test]
        public async Task A_BDAT_refused_for_its_size_still_consumes_its_chunk()
        {

            await using var server = new Server(MaxMessageSize: 1024);
            using var wire         = await server.ConnectAsync();

            await OpenTransaction(wire);

            var payload = "NOOP\r\nNOOP\r\n" + new String('x', 2000);
            await wire.SendAsync(Bdat(payload, Last: true));

            Assert.That(await wire.DrainAsync(TimeSpan.FromSeconds(1)), Is.EqualTo(new[] { 552 }));
            Assert.That(await wire.CommandAsync("NOOP"),               Is.EqualTo(250));

        }


        [Test]
        public async Task BDAT_chunks_are_delivered_verbatim()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            await OpenTransaction(wire);

            await wire.SendAsync(Bdat("Subject: chunked\r\n\r\n.\r\n", Last: false));
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250));

            await wire.SendAsync(Bdat("bare\nLF is binary-safe here\r\n", Last: true));
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250));

            Assert.That(server.Storage.Messages.Single(), Does.EndWith("\r\n\r\n.\r\nbare\nLF is binary-safe here\r\n"));

        }

        #endregion

        #region AUTH refusals (RFC 4954 §4, §6; RFC 2034 §4)

        // SCRAM-SHA-256 is offered in cleartext, so these need no certificate. The user store
        // is the server's default, empty one: every user is unknown. The base64 argument below
        // is "not a scram message".

        [TestCase("AUTH NO-SUCH-MECHANISM",                                     504, "5.5.4", TestName = "An unknown mechanism is 504 5.5.4")]
        [TestCase("AUTH SCRAM-SHA-256 bm90IGEgc2NyYW0gbWVzc2FnZQ==",           535, "5.7.8", TestName = "A malformed SCRAM message is 535 5.7.8")]
        public async Task An_AUTH_refusal_carries_its_reply_code_once(String Command, Int32 Code, String EnhancedCode)
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"), Is.EqualTo(250));

            await wire.SendAsync(Command + "\r\n");
            var reply = await wire.ReplyAsync();

            // Not "535 535 5.7.8 …": the enhanced code follows the reply code directly.
            Assert.That(reply.Code, Is.EqualTo(Code));
            Assert.That(reply.Text, Does.StartWith(EnhancedCode + " "), $"reply text was \"{reply.Text}\"");

        }


        [Test]
        public async Task A_failed_SCRAM_proof_is_535_5_7_8()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"), Is.EqualTo(250));

            // An unknown user still gets a challenge (no account enumeration), so the
            // refusal comes with the proof.
            await wire.SendAsync("AUTH SCRAM-SHA-256 " + Convert.ToBase64String(Encoding.ASCII.GetBytes("n,,n=nobody,r=abcdef")) + "\r\n");
            var challenge = await wire.ReplyAsync();
            Assert.That(challenge.Code, Is.EqualTo(334));

            var serverNonce = Encoding.ASCII.GetString(Convert.FromBase64String(challenge.Text)).Split(',')[0][2..];
            await wire.SendAsync(Convert.ToBase64String(Encoding.ASCII.GetBytes($"c=biws,r={serverNonce},p=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")) + "\r\n");
            var reply = await wire.ReplyAsync();

            Assert.That(reply.Code, Is.EqualTo(535));
            Assert.That(reply.Text, Does.StartWith("5.7.8 "), $"reply text was \"{reply.Text}\"");

        }

        #endregion


    }

}
