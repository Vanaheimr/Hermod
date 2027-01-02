/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;
using org.GraphDefined.Vanaheimr.Hermod.TLS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// How both SMTP clients and the server end a TLS connection (RFC 8446 §6.1), and with which cipher
    /// suites they have one (RFC 9325 §4). The findings C-38, C-48, O-58, S-111 and T-27 of
    /// SMTPConformanceTests.
    /// </summary>
    [TestFixture]
    public class TLSCloseNotifyTests
    {

        #region Setup

        private const String CloseNotify = "RFC 8446 §6.1: \"Each party MUST send a \"close_notify\" alert before closing its write side of the connection, unless it has already sent some error alert\"";

        private sealed class QuietLogger : ILogger
        {
            public void Log(LogLevel level, String message) { }
        }

        private static readonly Lazy<X509Certificate2> certificate = new (() => {

            using var rsa  = RSA.Create(2048);
            var request    = new CertificateRequest("CN=127.0.0.1", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));

            return X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pfx), null);

        });

        [OneTimeTearDown]
        public void DisposeTheCertificate()
        {
            if (certificate.IsValueCreated)
                certificate.Value.Dispose();
        }


        /// <summary>
        /// A server that offers STARTTLS, takes one message, and reads on behind QUIT until the
        /// connection ends.
        /// </summary>
        private sealed class Server : IDisposable
        {

            private readonly TcpListener  listener  = new (System.Net.IPAddress.Loopback, 0);

            public IPPort                 Port      { get; }

            /// <summary>
            /// Whether the client ended TLS with an alert, and whether its message came over TLS.
            /// </summary>
            public Task<(Boolean Alert, SslProtocols Protocol, Boolean Message)>  Ended     { get; }

            public Server(SslProtocols Protocols)
            {
                listener.Start();
                Port   = IPPort.Parse((UInt16) ((System.Net.IPEndPoint) listener.LocalEndpoint).Port);
                Ended  = Task.Run(() => ServeAsync(Protocols));
            }

            private async Task<(Boolean, SslProtocols, Boolean)> ServeAsync(SslProtocols Protocols)
            {

                using var client   = await listener.AcceptTcpClientAsync();
                Stream    stream   = client.GetStream();
                var       reader   = new StreamReader(stream, Encoding.ASCII);
                var       tap      = default(TlsRecordTap);
                var       tls      = default(SslStream);
                var       message  = false;

                Task Write(String Text)
                    => stream.WriteAsync(Encoding.ASCII.GetBytes(Text + "\r\n")).AsTask();

                try
                {

                    await Write("220 tls.test ESMTP");

                    while (await reader.ReadLineAsync() is { } line)
                    {
                        switch (line.Split(' ')[0].ToUpperInvariant())
                        {

                            case "EHLO":
                                await Write(tls is null ? "250-tls.test\r\n250 STARTTLS" : "250 tls.test");
                                break;

                            case "STARTTLS":
                                await Write("220 2.0.0 Ready to start TLS");
                                tap     = new TlsRecordTap(client.GetStream());
                                tls     = new SslStream(tap, leaveInnerStreamOpen: false);
                                await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = certificate.Value, EnabledSslProtocols = Protocols });
                                stream  = tls;
                                reader  = new StreamReader(stream, Encoding.ASCII);
                                break;

                            case "DATA":
                                await Write("354 go ahead");
                                while (await reader.ReadLineAsync() is { } data && data != ".")
                                { }
                                message = tls is not null;
                                await Write("250 2.0.0 queued");
                                break;

                            case "QUIT":
                                await Write("221 2.0.0 bye");
                                break;

                            default:
                                await Write("250 2.0.0 ok");
                                break;

                        }
                    }

                }
                catch (IOException)
                {
                    // the client closed the connection
                }

                return (tap?.EndsWithAnAlert ?? false, tls?.SslProtocol ?? SslProtocols.None, message);

            }

            public void Dispose()
                => listener.Stop();

        }


        private static EMailEnvelop Message()
            => new (EMail.Parse([
                        "From: app@client.example",
                        "To: you@tls.test",
                        "Subject: the end of TLS",
                        "",
                        "hello"
                    ]));

        private static async Task<MailSentStatus> Submit(IPPort Port, TLSUsage Usage = TLSUsage.STARTTLS)
        {

            using var client = new SMTPSubmissionClient(DomainName.Parse("127.0.0.1"),
                                                        Port,
                                                        LocalDomain:                 "client.example",
                                                        UseTLS:                      Usage,
                                                        RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success(),
                                                        ConnectionTimeout:           TimeSpan.FromSeconds(10),
                                                        CommandTimeout:              TimeSpan.FromSeconds(10));

            return await client.Send(Message(), NumberOfRetries: 0);

        }

        private static async Task<SendStatus> Relay(IPPort Port)

            => (await new SMTPOutboundClient(new SmtpOutboundConfig {
                                                 LocalHostname               = "relay.hermod.test",
                                                 SmartHost                   = "127.0.0.1",
                                                 SmartHostPort               = Port,
                                                 RemoteCertificateValidator  = (_, _, _, _) => true
                                             },
                                             null,
                                             new TlsRptTests.TxtDNS(),
                                             new QuietLogger()).SendAsync("tls.test", "app@client.example", [ "you@tls.test" ], "Subject: the end of TLS\r\n\r\nhello\r\n")).Status;

        #endregion


        #region close_notify (C-38, O-58, S-111)

        [Test(Description = "C-38, C-48 - " + CloseNotify + "; RFC 9325 §3.1.1: \"Implementations MUST support TLS 1.2\" - a server that has no later version is submitted to")]
        public async Task The_submission_client_ends_TLS_with_an_alert([Values(SslProtocols.Tls12, SslProtocols.None)] SslProtocols Protocols)
        {

            using var server = new Server(Protocols);

            Assert.That(await Submit(server.Port), Is.EqualTo(MailSentStatus.ok));

            var (alert, protocol, message) = await server.Ended.WaitAsync(TimeSpan.FromSeconds(30));

            Assert.Multiple(() => {
                Assert.That(message,   Is.True);
                Assert.That(alert,     Is.True, $"over {protocol}");
            });

        }


        [Test(Description = "O-58 - " + CloseNotify)]
        public async Task The_relay_ends_TLS_with_an_alert([Values(SslProtocols.Tls12, SslProtocols.None)] SslProtocols Protocols)
        {

            using var server = new Server(Protocols);

            Assert.That(await Relay(server.Port), Is.EqualTo(SendStatus.Success));

            var (alert, protocol, message) = await server.Ended.WaitAsync(TimeSpan.FromSeconds(30));

            Assert.Multiple(() => {
                Assert.That(message,   Is.True);
                Assert.That(alert,     Is.True, $"over {protocol}");
            });

        }


        /// <summary>
        /// A server with a certificate and an implicit-TLS port, in a directory of its own.
        /// </summary>
        private static async Task WithServer(Func<IPPort, Task> Do)
        {

            var directory = Directory.CreateTempSubdirectory("hermod-smtp-").FullName;

            try
            {

                var pfx = Path.Combine(directory, "server.pfx");

                using (var rsa = RSA.Create(2048))
                {
                    var request    = new CertificateRequest("CN=mx.hermod.test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                    using var made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
                    await File.WriteAllBytesAsync(pfx, made.Export(X509ContentType.Pfx, "test"));
                }

                await using var server = new SMTPServer(new SMTPServerConfig {
                                                            Hostname             = "mx.hermod.test",
                                                            ListenAddresses      = [ System.Net.IPAddress.Loopback ],
                                                            Port                 = IPPort.Zero,
                                                            SubmissionPort       = IPPort.Zero,
                                                            EnableImplicitTls    = true,
                                                            ImplicitTlsPort      = IPPort.Zero,
                                                            MailStoragePath      = directory,
                                                            LocalDomains         = [ "hermod.test" ],
                                                            CertificatePath      = pfx,
                                                            CertificatePassword  = "test",
                                                            SessionTimeout       = TimeSpan.FromSeconds(10)
                                                        },
                                                        new TlsRptTests.TxtDNS(),
                                                        new QuietLogger());

                var running = server.Start();

                await Do(IPPort.Parse(server.ImplicitTlsEndPoints[0].Port));

                await server.Stop();
                await running.WaitAsync(TimeSpan.FromSeconds(10));

            }
            finally
            {
                try { Directory.Delete(directory, recursive: true); } catch { }
            }

        }


        [TestCase(SslProtocols.Tls12)]
        [TestCase(SslProtocols.None)]
        [Description("S-111 - " + CloseNotify + " - the server, after QUIT")]
        public Task The_server_ends_TLS_with_an_alert(SslProtocols Protocols)

            => WithServer(async port => {

                   using var client = new TcpClient();
                   await client.ConnectAsync("127.0.0.1", port.ToInt32());

                   var tap          = new TlsRecordTap(client.GetStream());
                   using var tls    = new SslStream(tap, leaveInnerStreamOpen: false, (_, _, _, _) => true);
                   await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "mx.hermod.test", EnabledSslProtocols = Protocols });

                   using var reader = new StreamReader(tls, Encoding.ASCII);
                   Assert.That(await reader.ReadLineAsync(), Does.StartWith("220"));

                   await tls.WriteAsync("NOOP\r\n"u8.ToArray());
                   Assert.That(await reader.ReadLineAsync(), Does.StartWith("250"));
                   Assert.That(tap.EndsWithAnAlert,          Is.False, "the session goes on");

                   await tls.WriteAsync("QUIT\r\n"u8.ToArray());
                   Assert.That(await reader.ReadLineAsync(), Does.StartWith("221"));
                   Assert.That(await reader.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(10)), Is.Null);

                   Assert.That(tap.EndsWithAnAlert,          Is.True, $"over {tls.SslProtocol}");

               });


        [Test(Description = "Where there is no TLS session, there is none to end (a guard)")]
        public async Task What_has_no_TLS_session_has_none_to_end()
        {

            var clock = System.Diagnostics.Stopwatch.StartNew();

            await TLSCloseNotify.SayAsync(null);
            await TLSCloseNotify.SayAsync(new MemoryStream());
            await TLSCloseNotify.SayAsync(new SslStream(new MemoryStream()));

            Assert.That(clock.Elapsed, Is.LessThan(TimeSpan.FromSeconds(1)));

        }

        #endregion

        #region Cipher suites (C-48, T-27)

        [TestCase(TlsCipherSuite.TLS_AES_128_GCM_SHA256,                          false, false)]
        [TestCase(TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256,                    false, false)]
        [TestCase(TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,           false, false)]
        [TestCase(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,         false, false)]
        [TestCase(TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8,              false, false)]
        [TestCase(TlsCipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,     false, false)]
        [TestCase(TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,           true,  false)]
        [TestCase(TlsCipherSuite.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,             true,  true)]
        [TestCase(TlsCipherSuite.TLS_ECDHE_RSA_WITH_RC4_128_SHA,                  true,  true)]
        [TestCase(TlsCipherSuite.TLS_ECDHE_RSA_WITH_NULL_SHA,                     true,  true)]
        [TestCase(TlsCipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256,                 true,  true)]
        [TestCase(TlsCipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA256,                 true,  true)]
        [TestCase(TlsCipherSuite.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,             true,  true)]
        [TestCase(TlsCipherSuite.TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256,            true,  true)]
        [Description("T-27, C-48 - RFC 9325 §4.1: \"Implementations SHOULD NOT negotiate cipher suites based on RSA key transport, a.k.a. \"static RSA\"\"; §4.2: a cipher suite in CBC mode \"SHOULD NOT be used unless the encrypt_then_mac extension [RFC7366] is also successfully negotiated\"")]
        public void A_cipher_suite_is_weak(TlsCipherSuite Suite, Boolean Weak, Boolean WeakWithEncryptThenMAC)
        {
            Assert.Multiple(() => {
                Assert.That(TLSCipherSuites.IsWeak(Suite, EncryptThenMAC: false),  Is.EqualTo(Weak));
                Assert.That(TLSCipherSuites.IsWeak(Suite, EncryptThenMAC: true),   Is.EqualTo(WeakWithEncryptThenMAC));
            });
        }


        /// <summary>
        /// A TLS 1.2 client with the cipher suites it is given, which no operating system keeps from it.
        /// </summary>
        private sealed class SuiteClient(Int32[] Suites) : Org.BouncyCastle.Tls.DefaultTlsClient(new Org.BouncyCastle.Tls.Crypto.Impl.BC.BcTlsCrypto(new Org.BouncyCastle.Security.SecureRandom()))
        {

            private sealed class AnyServer : Org.BouncyCastle.Tls.TlsAuthentication
            {
                public void                                     NotifyServerCertificate(Org.BouncyCastle.Tls.TlsServerCertificate ServerCertificate) { }
                public Org.BouncyCastle.Tls.TlsCredentials?     GetClientCredentials   (Org.BouncyCastle.Tls.CertificateRequest   CertificateRequest) => null;
            }

            protected override Int32[]                                   GetSupportedCipherSuites() => Suites;
            protected override Org.BouncyCastle.Tls.ProtocolVersion[]    GetSupportedVersions()     => Org.BouncyCastle.Tls.ProtocolVersion.TLSv12.Only();
            public    override Org.BouncyCastle.Tls.TlsAuthentication    GetAuthentication()        => new AnyServer();

        }

        [TestCase(Org.BouncyCastle.Tls.CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256,        false)]
        [TestCase(Org.BouncyCastle.Tls.CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA,           false)]
        [TestCase(Org.BouncyCastle.Tls.CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,  true)]
        [Description("T-27 - RFC 9325 §4.1, as above: a client that has nothing better than RSA key transport gets no greeting - where SChannel has agreed to it, and where OpenSSL does not")]
        public Task A_client_with_RSA_key_transport_alone_has_no_session(Int32 Suite, Boolean Greeted)

            => WithServer(async port => {

                   using var client = new TcpClient();
                   await client.ConnectAsync("127.0.0.1", port.ToInt32());
                   client.ReceiveTimeout = client.SendTimeout = 10_000;

                   String? greeting;

                   try
                   {
                       var protocol      = new Org.BouncyCastle.Tls.TlsClientProtocol(client.GetStream());
                       await Task.Run(() => protocol.Connect(new SuiteClient([ Suite ])));
                       using var reader  = new StreamReader(protocol.Stream);
                       greeting          = await Task.Run(reader.ReadLine);
                   }
                   // An alert, or a connection closed without one.
                   catch (IOException)
                   {
                       greeting          = null;
                   }

                   Assert.That(greeting, Greeted ? Does.StartWith("220") : Is.Null);

               });

        #endregion

    }

}
