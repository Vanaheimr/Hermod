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
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.TLS;

using Microsoft.Extensions.Logging;

using ILogger  = Microsoft.Extensions.Logging.ILogger;
using LogLevel = Microsoft.Extensions.Logging.LogLevel;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The submission client's AUTH exchange (RFC 4954 §4): no initial response that would make
    /// the AUTH command longer than a command line may be, and a challenge that is no base64
    /// cancelled with "*".
    /// </summary>
    [TestFixture]
    public class SMTPSubmissionClientAuthExchangeTests
    {

        /// <summary>
        /// The certificate of every <see cref="TlsAuthServer"/> of the fixture: one key made and
        /// imported once, not once a test - on Windows each import makes a key container of its
        /// own in the user's profile, which SChannel opens again for each handshake.
        /// </summary>
        private static readonly Lazy<X509Certificate2> certificate = new (SelfSignedCertificate);

        /// <summary>
        /// The servers of the running test: told of when it fails. The tests of a fixture run
        /// one after the other (HermodTests/Parallelization.cs).
        /// </summary>
        private static readonly ConcurrentQueue<TlsAuthServer> serversOfTheTest = new();

        private static X509Certificate2 SelfSignedCertificate()
        {
            using var rsa = RSA.Create(2048);
            var request = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var san     = new SubjectAlternativeNameBuilder();
            san.AddDnsName("localhost");
            san.AddIpAddress(System.Net.IPAddress.Loopback);
            request.CertificateExtensions.Add(san.Build());
            using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
            // SChannel takes no ephemeral key, and .NET on macOS loads none: there the key goes to
            // the user's key set (as in SunSpecModbusTLSTests), on Linux it stays in memory.
            return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), null, OperatingSystem.IsLinux() ? X509KeyStorageFlags.EphemeralKeySet : X509KeyStorageFlags.UserKeySet);
        }

        [SetUp]
        public void ForgetTheServersOfTheLastTest()
            => serversOfTheTest.Clear();

        /// <summary>
        /// A failed test tells what its servers read, and what went wrong on either side - a
        /// handshake that fails says no more than TLSUnavailable in the result.
        /// </summary>
        [TearDown]
        public void TellOfTheServersOfAFailedTest()
        {

            if (TestContext.CurrentContext.Result.Outcome.Status != NUnit.Framework.Interfaces.TestStatus.Failed)
                return;

            foreach (var server in serversOfTheTest)
                TestContext.Out.WriteLine(server.Diagnosis);

        }

        [OneTimeTearDown]
        public void DisposeTheCertificate()
        {
            if (certificate.IsValueCreated)
                certificate.Value.Dispose();
        }


        /// <summary>
        /// What the client logged at information level and above, and what the server ran into.
        /// </summary>
        private sealed class Notes : ILoggerFactory
        {

            private readonly ConcurrentQueue<String> notes = new();

            public void Add(String Note)
                => notes.Enqueue($"{DateTime.UtcNow:HH:mm:ss.fff} {Note}");

            public IEnumerable<String> All
                => notes.ToArray();

            public ILogger CreateLogger(String CategoryName)
                => new Logger(this);

            public void AddProvider(ILoggerProvider Provider)
            { }

            public void Dispose()
            { }

            private sealed class Logger(Notes Notes) : ILogger
            {

                public IDisposable? BeginScope<TState>(TState state)
                    where TState : notnull
                    => null;

                public Boolean IsEnabled(LogLevel logLevel)
                    => logLevel >= LogLevel.Information;

                public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, String> formatter)
                {
                    if (IsEnabled(logLevel))
                        Notes.Add($"client {logLevel}: {formatter(state, exception)}{(exception is null ? "" : $" ({exception.GetType().Name}: {exception.Message})")}");
                }

            }

        }


        /// <summary>
        /// A server behind STARTTLS that offers the given mechanisms and answers every line of an
        /// AUTH exchange as told; it records every line it reads.
        /// </summary>
        private sealed class TlsAuthServer : IDisposable
        {

            private readonly TcpListener            listener = new (System.Net.IPAddress.Loopback, 0);
            private readonly String[]               mechanisms;
            private readonly Func<String, String>   auth;

            public readonly ConcurrentQueue<String> Lines = new();
            public readonly Notes                   Notes = new();
            public volatile Boolean                 MessageStored;

            /// <summary>
            /// The port it listens on; taken when it starts, as a stopped listener has none.
            /// </summary>
            public IPPort Port { get; }

            /// <summary>
            /// The lines read, and the notes of client and server.
            /// </summary>
            public String Diagnosis
                => $"Server on port {Port}:{Environment.NewLine}" +
                   $"  read: {String.Join(" | ", Lines)}{Environment.NewLine}" +
                   String.Concat(Notes.All.Select(note => $"  {note}{Environment.NewLine}"));

            /// <param name="Mechanisms">The mechanisms of the AUTH keyword.</param>
            /// <param name="Auth">The reply to the AUTH command and to each line of its exchange; a 334 keeps the exchange open.</param>
            public TlsAuthServer(String[] Mechanisms, Func<String, String> Auth)
            {
                mechanisms = Mechanisms;
                auth       = Auth;
                listener.Start();
                Port       = IPPort.Parse(((System.Net.IPEndPoint) listener.LocalEndpoint).Port);
                serversOfTheTest.Enqueue(this);
                _ = Task.Run(ServeAsync);
            }

            private async Task ServeAsync()
            {
                try
                {

                    using var client  = await listener.AcceptTcpClientAsync();
                    Stream    stream  = client.GetStream();
                    var       reader  = new StreamReader(stream, Encoding.ASCII);
                    var       writer  = new StreamWriter(stream, new UTF8Encoding(false)) { NewLine = "\r\n", AutoFlush = true };
                    var       tls     = false;
                    var       inAuth  = false;
                    var       inData  = false;

                    await writer.WriteLineAsync("220 fake.test ESMTP");

                    String? line;
                    while ((line = await reader.ReadLineAsync()) is not null)
                    {

                        if (inData)
                        {
                            if (line == ".") { await writer.WriteLineAsync("250 2.0.0 Ok: queued"); MessageStored = true; inData = false; }
                            continue;
                        }

                        Lines.Enqueue(line);

                        var upper = line.ToUpperInvariant();

                        if (inAuth || upper.StartsWith("AUTH"))
                        {
                            var reply = auth(line);
                            inAuth = reply.StartsWith("334");
                            await writer.WriteLineAsync(reply);
                        }

                        else if (upper.StartsWith("EHLO"))
                        {
                            await writer.WriteLineAsync("250-fake.test");
                            await writer.WriteLineAsync("250-8BITMIME");
                            await writer.WriteLineAsync(tls ? $"250-AUTH {String.Join(' ', mechanisms)}" : "250-STARTTLS");
                            await writer.WriteLineAsync("250 ENHANCEDSTATUSCODES");
                        }

                        else if (upper == "STARTTLS")
                        {
                            await writer.WriteLineAsync("220 2.0.0 Ready to start TLS");
                            var ssl = new SslStream(stream, leaveInnerStreamOpen: false);
                            await ssl.AuthenticateAsServerAsync(certificate.Value, clientCertificateRequired: false, checkCertificateRevocation: false);
                            Notes.Add($"server: TLS {ssl.SslProtocol} established");
                            stream = ssl;
                            reader = new StreamReader(ssl, Encoding.ASCII);
                            writer = new StreamWriter(ssl, new UTF8Encoding(false)) { NewLine = "\r\n", AutoFlush = true };
                            tls    = true;
                        }

                        else if (upper.StartsWith("MAIL FROM")) await writer.WriteLineAsync("250 2.1.0 Ok");
                        else if (upper.StartsWith("RCPT TO"))    await writer.WriteLineAsync("250 2.1.5 Ok");
                        else if (upper == "DATA")                { await writer.WriteLineAsync("354 End data"); inData = true; }
                        else if (upper == "QUIT")                { await writer.WriteLineAsync("221 2.0.0 Bye"); return; }
                        else                                     await writer.WriteLineAsync("250 Ok");

                    }

                }
                catch (Exception e)
                {
                    // Mostly the client tearing down the connection - and a failed handshake,
                    // which only this tells of.
                    Notes.Add($"server: {e.GetType().Name}: {e.Message}{(e.InnerException is null ? "" : $" ({e.InnerException.GetType().Name}: {e.InnerException.Message})")}");
                }
            }

            public void Dispose()
            {
                try { listener.Stop(); } catch { }
            }

        }


        private static SMTPSubmissionClient ClientFor(TlsAuthServer Server, String Password, String Login = "app")
            => new (DomainName.Parse("127.0.0.1"),
                    Server.Port,
                    Login:                       Login,
                    Password:                    Password,
                    UseTLS:                      TLSUsage.STARTTLS,
                    RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success(),
                    ConnectionTimeout:           TimeSpan.FromSeconds(5),
                    CommandTimeout:              TimeSpan.FromSeconds(5),
                    LoggerFactory:               Server.Notes);

        private static EMailEnvelop Message()
            => new (EMail.Parse([
                        "From: app@example.com",
                        "To: you@example.org",
                        "Subject: AUTH exchange",
                        "Content-Type: text/plain; charset=utf-8",
                        "",
                        "hello"
                    ]));

        private static String Base64(String Text)
            => Convert.ToBase64String(Encoding.UTF8.GetBytes(Text));

        /// <summary>
        /// PLAIN: an empty challenge to AUTH without an initial response, 235 to any response.
        /// </summary>
        private static String Plain(String Line)
            => Line.Equals("AUTH PLAIN", StringComparison.OrdinalIgnoreCase) ? "334 " : "235 2.7.0 Authentication successful";


        #region The initial response and the line length (RFC 4954 §4, RFC 5321 §4.5.3.1.4)

        [Test]
        public async Task A_long_password_goes_after_the_challenge()
        {

            var password = new String('p', 400);

            using var server = new TlsAuthServer([ "PLAIN" ], Plain);
            using var client = ClientFor(server, password);

            var result = await client.Send(Message(), NumberOfRetries: 0);
            var lines  = server.Lines.ToList();
            var auth   = lines.FindIndex(line => line.StartsWith("AUTH", StringComparison.OrdinalIgnoreCase));

            Assert.Multiple(() => {
                Assert.That(result,                                                     Is.EqualTo(MailSentStatus.ok));
                Assert.That(Encoding.UTF8.GetByteCount(lines[auth]) + 2,                     Is.LessThanOrEqualTo(512), "the AUTH command fits a command line; the response after the 334 need not");
                Assert.That(lines[auth],                                                Is.EqualTo("AUTH PLAIN"));
                Assert.That(lines[auth + 1],                                            Is.EqualTo(Base64("\0app\0" + password)));
            });

        }


        [Test]
        public async Task A_short_password_goes_as_the_initial_response()
        {

            using var server = new TlsAuthServer([ "PLAIN" ], Plain);
            using var client = ClientFor(server, "secret");

            var result = await client.Send(Message(), NumberOfRetries: 0);

            Assert.Multiple(() => {
                Assert.That(result,          Is.EqualTo(MailSentStatus.ok));
                Assert.That(server.Lines,    Does.Contain("AUTH PLAIN " + Base64("\0app\0secret")));
            });

        }

        #endregion


        #region A challenge that is no base64 (RFC 4954 §4)

        public static IEnumerable<TestCaseData> ChallengesThatAreNoBase64()
        {

            var serverFirst = Base64("r=abc,s=c2FsdA==,i=4096");

            TestCaseData Case(String Mechanism, String Name, String Challenge)
                => new TestCaseData(Mechanism, Challenge).SetName($"{Mechanism}: a challenge that is no base64 is cancelled: {Name}");

            yield return Case("SCRAM-SHA-256", "not the alphabet",  "334 %%% not base64 %%%");
            yield return Case("SCRAM-SHA-256", "a space inside it", "334 " + serverFirst.Insert(8, " "));
            yield return Case("CRAM-MD5",      "not the alphabet",  "334 %%% not base64 %%%");
            yield return Case("CRAM-MD5",      "a space inside it", "334 " + Base64("<1896.697170952@postoffice.example>").Insert(8, " "));

        }


        [TestCaseSource(nameof(ChallengesThatAreNoBase64))]
        public async Task A_challenge_that_is_no_base64_is_cancelled(String Mechanism, String Challenge)
        {

            String Auth(String Line)
                => Line == "*"                                           ? "501 5.7.0 Authentication cancelled"
                 : Line.StartsWith("AUTH", StringComparison.Ordinal)     ? Challenge
                 :                                                         "535 5.7.8 Authentication credentials invalid";

            using var server = new TlsAuthServer([ Mechanism ], Auth);
            using var client = ClientFor(server, "secret");

            var result = await client.Send(Message(), NumberOfRetries: 0);
            var lines  = server.Lines.ToList();
            var auth   = lines.FindIndex(line => line.StartsWith("AUTH", StringComparison.OrdinalIgnoreCase));

            Assert.Multiple(() => {
                Assert.That(auth,                                           Is.Not.Negative);
                Assert.That(lines.ElementAtOrDefault(auth + 1),             Is.EqualTo("*"), "the answer to the challenge");
                Assert.That(lines,                                          Has.None.StartsWith("MAIL FROM"));
                Assert.That(result,                                         Is.EqualTo(MailSentStatus.InvalidLogin));
                Assert.That(server.MessageStored,                           Is.False);
            });

        }

        #endregion


        #region The server-first-message of SCRAM-SHA-256 (RFC 5802 §5.1, §7)

        /// <summary>
        /// A SCRAM-SHA-256 server for the password "secret": its server-first-message is
        /// <paramref name="Prefix"/>, the client's nonce and its own, the salt, 4096 iterations
        /// and <paramref name="Suffix"/>; the client-final-message is answered with the
        /// server-final-message of RFC 5802 §5 - the proof is not checked -, the empty response
        /// to it with 235, a "*" with 501.
        /// </summary>
        private static Func<String, String> ScramServer(String Prefix = "", String Suffix = "", String? Nonce = null, String Iterations = "4096", String? Salt = null)
        {

            var salt        = RandomNumberGenerator.GetBytes(16);
            var bare        = "";
            var serverFirst = "";
            var authMessage = "";

            return line => {

                if (line == "*")
                    return "501 5.7.0 Authentication cancelled";

                if (line.StartsWith("AUTH", StringComparison.OrdinalIgnoreCase))
                {
                    var clientFirst = Encoding.UTF8.GetString(Convert.FromBase64String(line.Split(' ')[2]));
                    bare            = clientFirst[(clientFirst.IndexOf(',', clientFirst.IndexOf(',') + 1) + 1)..];
                    var clientNonce = bare.Split(',').First(attribute => attribute.StartsWith("r=", StringComparison.Ordinal))[2..];
                    serverFirst     = $"{Prefix}r={Nonce ?? clientNonce + "c2VydmVy"},s={Salt ?? Convert.ToBase64String(salt)},i={Iterations}{Suffix}";
                    return "334 " + Base64(serverFirst);
                }

                if (line.Length == 0)
                    return "235 2.7.0 Authentication successful";

                var clientFinal = Encoding.UTF8.GetString(Convert.FromBase64String(line));
                authMessage     = $"{bare},{serverFirst},{clientFinal[..clientFinal.LastIndexOf(",p=", StringComparison.Ordinal)]}";

                return "334 " + Base64("v=" + Convert.ToBase64String(ScramSha256Client.ServerSignature(ScramSha256Client.SaltedPassword("secret", salt, Int32.Parse(Iterations)), authMessage)));

            };

        }


        [TestCase("m=ext,",          TestName = "SCRAM-SHA-256: a server-first-message with m= is cancelled: m=ext")]
        [TestCase("m=mandatory-x,",  TestName = "SCRAM-SHA-256: a server-first-message with m= is cancelled: m=mandatory-x")]
        [Description("RFC 5802 §5.1: \"m: This attribute is reserved for future extensibility. In this version of SCRAM, its presence in a client or a server message MUST cause authentication failure when the attribute is parsed by the other end\" - the exchange is cancelled with \"*\" (RFC 4954 §4), and no message goes")]
        public async Task A_server_first_message_with_m_is_cancelled(String Prefix)
        {

            using var server = new TlsAuthServer([ "SCRAM-SHA-256" ], ScramServer(Prefix: Prefix));
            using var client = ClientFor(server, "secret");

            var result = await client.Send(Message(), NumberOfRetries: 0);
            var lines  = server.Lines.ToList();
            var auth   = lines.FindIndex(line => line.StartsWith("AUTH", StringComparison.OrdinalIgnoreCase));

            Assert.Multiple(() => {
                Assert.That(auth,                                Is.Not.Negative);
                Assert.That(lines.ElementAtOrDefault(auth + 1),  Is.EqualTo("*"), "the answer to the server-first-message");
                Assert.That(lines,                               Has.None.StartsWith("MAIL FROM"));
                Assert.That(result,                              Is.EqualTo(MailSentStatus.InvalidLogin));
                Assert.That(server.MessageStored,                Is.False);
            });

        }


        [TestCase("+4096",        null,     TestName = "SCRAM-SHA-256: a server-first-message is cancelled: i=+4096")]
        [TestCase(" 4096",        null,     TestName = "SCRAM-SHA-256: a server-first-message is cancelled: i= 4096")]
        [TestCase("04096",        null,     TestName = "SCRAM-SHA-256: a server-first-message is cancelled: i=04096")]
        [TestCase("0",            null,     TestName = "SCRAM-SHA-256: a server-first-message is cancelled: i=0")]
        [TestCase("-1",           null,     TestName = "SCRAM-SHA-256: a server-first-message is cancelled: i=-1")]
        [TestCase("",             null,     TestName = "SCRAM-SHA-256: a server-first-message is cancelled: i= without a value")]
        [TestCase("2147483648",   null,     TestName = "SCRAM-SHA-256: a server-first-message is cancelled: i= beyond an Int32")]
        [TestCase("2147483647",   null,     TestName = "SCRAM-SHA-256: a server-first-message is cancelled: i= as large as an Int32, minutes to compute")]
        [TestCase("4096",         "!!!!",   TestName = "SCRAM-SHA-256: a server-first-message is cancelled: s= that is no base64")]
        [Description("RFC 5802 §7: salt = \"s=\" base64, iteration-count = \"i=\" posit-number, posit-number = %x31-39 *DIGIT, \"A positive number\" - a server-first-message with another i= or s= is answered with \"*\" (RFC 4954 §4), not with a proof and not with another command, and no message goes. The finding C-31 of SMTPConformanceTests")]
        public async Task A_server_first_message_with_an_iteration_count_or_salt_outside_the_grammar_is_cancelled(String Iterations, String? Salt)
        {

            using var server = new TlsAuthServer([ "SCRAM-SHA-256" ], ScramServer(Iterations: Iterations, Salt: Salt));
            using var client = ClientFor(server, "secret");

            var result = await client.Send(Message(), NumberOfRetries: 0);
            var lines  = server.Lines.ToList();
            var auth   = lines.FindIndex(line => line.StartsWith("AUTH", StringComparison.OrdinalIgnoreCase));

            Assert.Multiple(() => {
                Assert.That(auth,                                Is.Not.Negative);
                Assert.That(lines.ElementAtOrDefault(auth + 1),  Is.EqualTo("*"), "the answer to the server-first-message");
                Assert.That(lines,                               Has.None.StartsWith("MAIL FROM"));
                Assert.That(result,                              Is.EqualTo(MailSentStatus.InvalidLogin));
                Assert.That(server.MessageStored,                Is.False);
            });

        }


        [TestCase("1",      TestName = "SCRAM-SHA-256: a server-first-message signs in: i=1")]
        [TestCase("4097",   TestName = "SCRAM-SHA-256: a server-first-message signs in: i=4097")]
        [TestCase("10000",  TestName = "SCRAM-SHA-256: a server-first-message signs in: i=10000")]
        [Description("RFC 5802 §7: iteration-count = \"i=\" posit-number - the client derives its proof with the count the server names")]
        public async Task A_server_first_message_with_a_positive_iteration_count_signs_in(String Iterations)
        {

            using var server = new TlsAuthServer([ "SCRAM-SHA-256" ], ScramServer(Iterations: Iterations));
            using var client = ClientFor(server, "secret");

            var result = await client.Send(Message(), NumberOfRetries: 0);

            Assert.Multiple(() => {
                Assert.That(result,               Is.EqualTo(MailSentStatus.ok), String.Join(" | ", server.Lines));
                Assert.That(server.MessageStored, Is.True);
            });

        }


        [Test(Description = "RFC 5802 §5.1: \"The client MUST verify that the initial part of the nonce used in subsequent messages is the same as the nonce it initially specified\" - a server-first-message whose nonce is not the client's is answered with \"*\" (RFC 4954 §4), not left without a response")]
        public async Task A_server_first_message_with_a_nonce_not_of_the_client_is_cancelled()
        {

            using var server = new TlsAuthServer([ "SCRAM-SHA-256" ], ScramServer(Nonce: "bm90LXRoZS1jbGllbnRz"));
            using var client = ClientFor(server, "secret");

            var result = await client.Send(Message(), NumberOfRetries: 0);
            var lines  = server.Lines.ToList();
            var auth   = lines.FindIndex(line => line.StartsWith("AUTH", StringComparison.OrdinalIgnoreCase));

            Assert.Multiple(() => {
                Assert.That(lines.ElementAtOrDefault(auth + 1),  Is.EqualTo("*"), "the answer to the server-first-message");
                Assert.That(lines,                               Has.None.StartsWith("MAIL FROM"));
                Assert.That(result,                              Is.EqualTo(MailSentStatus.InvalidLogin));
            });

        }


        [TestCase("",             TestName = "SCRAM-SHA-256: a server-first-message signs in: as it is")]
        [TestCase(",x=ignored",   TestName = "SCRAM-SHA-256: a server-first-message signs in: with an optional extension")]
        [TestCase(",x=1,x=2",     TestName = "SCRAM-SHA-256: a server-first-message signs in: with an optional extension twice")]
        [TestCase(",i=1",         TestName = "SCRAM-SHA-256: a server-first-message signs in: with an i among its extensions")]
        [Description("RFC 5802 §5.1: \"Unknown optional extensions MUST be ignored upon receipt\", and §7: server-first-message = [reserved-mext \",\"] nonce \",\" salt \",\" iteration-count [\",\" extensions]")]
        public async Task A_server_first_message_signs_in(String Suffix)
        {

            using var server = new TlsAuthServer([ "SCRAM-SHA-256" ], ScramServer(Suffix: Suffix));
            using var client = ClientFor(server, "secret");

            var result = await client.Send(Message(), NumberOfRetries: 0);

            Assert.Multiple(() => {
                Assert.That(result,               Is.EqualTo(MailSentStatus.ok), String.Join(" | ", server.Lines));
                Assert.That(server.MessageStored, Is.True);
            });

        }

        #endregion


        #region Which mechanism is next (C-44)

        [TestCase("534 5.7.9 Authentication mechanism is too weak",  true)]
        [TestCase("432 4.7.12 A password transition is needed",      true)]
        [TestCase("504 5.5.4 Unrecognized authentication type",      true)]
        [TestCase("535 5.7.8 Authentication credentials invalid",    false)]
        [TestCase("454 4.7.0 Temporary authentication failure",      false)]
        [Description("C-44 - RFC 4954 §6, 534: \"The client SHOULD retry with a new authentication mechanism\"; 432: \"This is typically done by authenticating once using the [PLAIN] authentication mechanism\"; §4: 504 to a mechanism the server does not support. What is said of the password is said once")]
        public async Task A_refused_mechanism_is_followed_by_the_next_one(String Refusal, Boolean Next)
        {

            using var server = new TlsAuthServer([ "SCRAM-SHA-256", "PLAIN" ], line => line.StartsWith("AUTH SCRAM", StringComparison.Ordinal) ? Refusal : Plain(line));
            using var client = ClientFor(server, "secret");

            var result = await client.Send(Message(), NumberOfRetries: 0);
            var auth   = server.Lines.Where(line => line.StartsWith("AUTH", StringComparison.Ordinal)).Select(line => line.Split(' ')[1]);

            Assert.Multiple(() => {
                Assert.That(auth,                  Is.EqualTo(Next ? new[] { "SCRAM-SHA-256", "PLAIN" } : [ "SCRAM-SHA-256" ]));
                Assert.That(result,                Next ? Is.EqualTo(MailSentStatus.ok) : Is.Not.EqualTo(MailSentStatus.ok));
                Assert.That(server.MessageStored,  Is.EqualTo(Next));
            });

        }

        #endregion

        #region What a refusal says (C-42, C-47)

        [TestCase("454 4.7.0 Temporary authentication failure",      MailSentStatus.AuthenticationUnavailable,  454)]
        [TestCase("421 4.3.2 Shutting down",                         MailSentStatus.AuthenticationUnavailable,  421)]
        [TestCase("432 4.7.12 A password transition is needed",      MailSentStatus.InvalidLogin,               432)]
        [TestCase("535 5.7.8 Authentication credentials invalid",    MailSentStatus.InvalidLogin,               535)]
        [Description("C-42 - RFC 4954 §6, 454: \"The client SHOULD NOT prompt the user for another password in this case, and should instead notify the user of server failure\" - a login that could not be checked is not a wrong one, and the reply is in the result")]
        public async Task A_login_that_could_not_be_checked_is_not_a_wrong_one(String Refusal, MailSentStatus Expected, Int32 Code)
        {

            using var server = new TlsAuthServer([ "PLAIN" ], _ => Refusal);
            using var client = ClientFor(server, "secret");

            var result = await client.SendWithResult(Message(), NumberOfRetries: 0);

            Assert.Multiple(() => {
                Assert.That(result.Status,                Is.EqualTo(Expected));
                Assert.That((Int32?) result.StatusCode,   Is.EqualTo(Code));
                Assert.That(result.Response,              Does.Contain(Refusal[4..]));
            });

        }

        #endregion

        #region The name, prepared with SASLprep (C-39, C-45)

        [TestCase("us\u00ADer",        "user")]
        [TestCase("\uFF55ser",         "user")]
        [TestCase("use\u0301r",        "us\u00E9r")]
        [TestCase("app",               "app")]
        [Description("C-45 - RFC 4954 §4: \"both client and server SHOULD (*) use the [SASLprep] profile of the [StringPrep] algorithm to prepare these names for transmission or comparison\"")]
        public async Task A_login_goes_as_SASLprep_has_it_with_PLAIN(String Login, String Name)
        {

            using var server = new TlsAuthServer([ "PLAIN" ], Plain);
            using var client = ClientFor(server, "secret", Login);

            await client.Send(Message(), NumberOfRetries: 0);

            Assert.That(server.Lines, Does.Contain("AUTH PLAIN " + Base64($"\0{Name}\0secret")));

        }

        [TestCase("us\u00ADer",        "user")]
        [TestCase("app",               "app")]
        [Description("C-39 - RFC 5802 §5.1: the client prepares the user name with SASLprep before it sends it")]
        public async Task A_login_goes_as_SASLprep_has_it_with_SCRAM(String Login, String Name)
        {

            using var server = new TlsAuthServer([ "SCRAM-SHA-256" ], ScramServer());
            using var client = ClientFor(server, "secret", Login);

            var result = await client.Send(Message(), NumberOfRetries: 0);
            var first  = server.Lines.Single(line => line.StartsWith("AUTH", StringComparison.Ordinal)).Split(' ')[2];

            Assert.Multiple(() => {
                Assert.That(result,                                                       Is.EqualTo(MailSentStatus.ok));
                Assert.That(Encoding.UTF8.GetString(Convert.FromBase64String(first)),     Does.StartWith($"n,,n={Name},r="));
            });

        }

        #endregion

    }

}
