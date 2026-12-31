/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.ACME;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.HTTP2;
using org.GraphDefined.Vanaheimr.Hermod.TCP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.ACME
{

    using IPAddress = System.Net.IPAddress;

    /// <summary>
    /// tls-alpn-01 (RFC 8737) answered on the port of Hermod's own HTTPS
    /// servers - an HTTPServer, and so every TCP server, an HTTP2Server and
    /// a WebSocket server - by a responder without a listener of its own,
    /// given to the server as
    /// its TLSALPN01Responder: the certificate authority's handshake is the
    /// responder's, and every other client is served as before.
    /// </summary>
    [TestFixture]
    public class TLSALPN01InHermodServersTests
    {

        #region Data

        private X509Certificate2              serverCertificate = null!;

        private TestACMEServer?               ca;
        private TLSALPN01ChallengeResponder?  tlsALPN01;

        #endregion

        #region Setup / Teardown

        [OneTimeSetUp]
        public void Init()
        {

            using var key     = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            var request       = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
            var names         = new SubjectAlternativeNameBuilder();

            names.AddDnsName("localhost");

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.1") ], false));
            request.CertificateExtensions.Add(names.Build());

            using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),
                                                         DateTimeOffset.UtcNow.AddDays(1));

            // SChannel takes no ephemeral key.
            serverCertificate = X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx),
                                                                 null,
                                                                 X509KeyStorageFlags.Exportable);

        }

        [OneTimeTearDown]
        public void Shutdown()
        {
            serverCertificate?.Dispose();
        }

        [SetUp]
        public async Task SetUp()
        {
            ca         = await TestACMEServer.StartAsync();
            tlsALPN01  = TLSALPN01ChallengeResponder.WithoutListener();
        }

        [TearDown]
        public async Task TearDown()
        {
            if (tlsALPN01 is not null)
                await tlsALPN01.DisposeAsync();
            if (ca is not null)
                await ca.DisposeAsync();
        }

        #endregion

        #region (private) ClientWithAccountAsync()

        private async Task<ACMEClient> ClientWithAccountAsync()
        {

            var client = new ACMEClient(ca!.DirectoryURL,
                                        ACMEAccountKey.Generate(),
                                        PollInterval:  TimeSpan.FromMilliseconds(100),
                                        PollTimeout:   TestACMEServer.PollTimeout);

            await client.CreateAccountAsync(["admin@example.org"], TermsOfServiceAgreed: true);

            return client;

        }

        #endregion

        #region (private) HandshakeAsync(Port, ServerName, Protocols)

        /// <summary>
        /// A handshake with the server's port: the certificate shown and the
        /// protocol negotiated, or null where the connection was not answered.
        /// </summary>
        private static async Task<(X509Certificate2 Certificate, String Protocol)?> HandshakeAsync(UInt16           Port,
                                                                                                   String           ServerName,
                                                                                                   params String[]  Protocols)
        {

            using var timeout  = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            using var tcp      = new TcpClient(AddressFamily.InterNetwork);

            await tcp.ConnectAsync(IPAddress.Loopback, Port, timeout.Token);

            await using var tls = new SslStream(tcp.GetStream(), false, (sender, certificate, chain, errors) => true);

            try
            {

                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
                                                        TargetHost                      = ServerName,
                                                        ApplicationProtocols            = [ .. Protocols.Select(protocol => new SslApplicationProtocol(protocol)) ],
                                                        EnabledSslProtocols             = SslProtocols.Tls12 | SslProtocols.Tls13,
                                                        CertificateRevocationCheckMode  = X509RevocationMode.NoCheck
                                                    },
                                                    timeout.Token);

                return (new X509Certificate2(tls.RemoteCertificate!),
                        tls.NegotiatedApplicationProtocol.ToString());

            }
            catch (Exception e) when (e is AuthenticationException or IOException)
            {
                return null;
            }

        }

        #endregion

        #region (private) StartHTTP2ServerAsync()

        private async Task<(HTTP2Server Server, UInt16 Port, Task Running)> StartHTTP2ServerAsync()
        {

            var server   = new HTTP2Server(IPAddress.Loopback,
                                           IPPort.Zero,
                                           serverCertificate,
                                           (streamId, headers, body, cancellationToken) => Task.FromResult<(List<(String Name, String Value)>, Byte[]?)>(([(":status", "204")], null))) {
                               TLSALPN01Responder = tlsALPN01
                           };

            var running  = server.RunAsync();
            var port     = (UInt16) (await server.BoundEndPoint.WaitAsync(TimeSpan.FromSeconds(5))).Port;

            return (server, port, running);

        }

        #endregion

        #region (private) StartWebSocketServer(AcceptHTTP2 = false)

        private WebSocketServer StartWebSocketServer(Boolean AcceptHTTP2 = false)

            => new (HTTPPort:                   IPPort.Zero,
                    RequireAuthentication:      false,
                    ServerCertificateSelector:  (tcpServer, tcpClient) => serverCertificate,
                    AutoStart:                  true) {
                   AcceptHTTP2         = AcceptHTTP2,
                   TLSALPN01Responder  = tlsALPN01
               };

        #endregion

        #region (private) WebSocketClient(HTTPVersion)

        /// <summary>
        /// A WebSocket client over TLS, believing every server certificate,
        /// over the given HTTP version and no other.
        /// </summary>
        private static (ClientWebSocket WebSocket, HttpMessageInvoker Invoker) WebSocketClient(Version HTTPVersion)
        {

            var webSocket = new ClientWebSocket();

            webSocket.Options.HttpVersion        = HTTPVersion;
            webSocket.Options.HttpVersionPolicy  = HttpVersionPolicy.RequestVersionExact;
            webSocket.Options.CollectHttpResponseDetails = true;

            return (webSocket,
                    new HttpMessageInvoker(new SocketsHttpHandler {
                                               SslOptions = new SslClientAuthenticationOptions {
                                                                RemoteCertificateValidationCallback = (sender, certificate, chain, errors) => true
                                                            }
                                           }));

        }

        #endregion


        #region AnHTTPServer_ProvesItsNameOnItsOwnPort()

        [Test]
        public async Task AnHTTPServer_ProvesItsNameOnItsOwnPort()
        {

            var httpServer = await HTTPServer.StartNew(ServerCertificateSelector: (tcpServer, tcpClient) => serverCertificate);

            try
            {

                httpServer.TLSALPN01Responder = tlsALPN01;
                ca!.TLSALPN01EndPoint         = () => new IPEndPoint(IPAddress.Loopback, httpServer.TCPPort.ToUInt16());

                using var client  = await ClientWithAccountAsync();
                var certificate   = await client.ObtainCertificateAsync(["www.example.org"], [ tlsALPN01! ]);

                Assert.That(certificate.Certificate.GetNameInfo(X509NameType.DnsName, false),  Is.EqualTo("www.example.org"));
                Assert.That(ca.TLSALPN01ServerNames,                                           Does.Contain("www.example.org"));
                Assert.That(tlsALPN01!.Answered,                                               Is.EqualTo(1));

            }
            finally
            {
                await httpServer.DisposeAsync();
            }

        }

        #endregion

        #region AnHTTPServer_ServesEveryoneElseAsBefore()

        [Test]
        public async Task AnHTTPServer_ServesEveryoneElseAsBefore()
        {

            var httpServer = await HTTPServer.StartNew(ServerCertificateSelector: (tcpServer, tcpClient) => serverCertificate);

            try
            {

                httpServer.TLSALPN01Responder = tlsALPN01;

                var port        = httpServer.TCPPort.ToUInt16();

                // A challenge is open for www.example.org.
                var challenge   = new ACMEChallengeTask(ACMEIdentifier.From("www.example.org"), false, "tls-alpn-01", "token-1", "token-1.thumbprint");

                await tlsALPN01!.PrepareAsync(challenge, CancellationToken.None);

                var https       = await HandshakeAsync(port, "www.example.org", "http/1.1");
                var plain       = await HandshakeAsync(port, "localhost");
                var otherName   = await HandshakeAsync(port, "mail.example.org", "acme-tls/1");
                var validation  = await HandshakeAsync(port, "www.example.org",  "acme-tls/1");

                // The client is done with a TLS 1.3 handshake before the server
                // is: what the responder counts, it counts a moment later.
                await tlsALPN01.AwaitValidationAsync(challenge, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(10));

                Assert.That(https?.Protocol,                        Is.EqualTo("http/1.1"));
                Assert.That(https?.Certificate.Thumbprint,          Is.EqualTo(serverCertificate.Thumbprint), "the server's own certificate, though the name has a challenge open");
                Assert.That(plain?.Certificate.Thumbprint,          Is.EqualTo(serverCertificate.Thumbprint), "a client without ALPN");
                Assert.That(otherName,                              Is.Null,                                  "acme-tls/1 for a name without a challenge: closed, nothing shown");
                Assert.That(validation?.Protocol,                   Is.EqualTo("acme-tls/1"));
                Assert.That(validation?.Certificate.Thumbprint,     Is.Not.EqualTo(serverCertificate.Thumbprint));
                Assert.That(validation?.Certificate.Extensions[TLSALPN01ChallengeResponder.ACMEIdentifierOID], Is.Not.Null);
                Assert.That(tlsALPN01.Answered,                     Is.EqualTo(1));
                Assert.That(tlsALPN01.Refused,                      Is.EqualTo(1));

                // And HTTP goes on over the server's own handshake.
                using var httpClient = new HttpClient(new SocketsHttpHandler {
                                                          SslOptions = new SslClientAuthenticationOptions {
                                                                           RemoteCertificateValidationCallback = (sender, certificate, chain, errors) => true
                                                                       }
                                                      });

                using var response   = await httpClient.GetAsync($"https://localhost:{port}/");

                Assert.That((Int32) response.StatusCode, Is.GreaterThanOrEqualTo(200), "an HTTP answer");

            }
            finally
            {
                await httpServer.DisposeAsync();
            }

        }

        #endregion

        #region AnHTTPServerWithoutAResponder_KnowsNoACMETLS1()

        [Test]
        public async Task AnHTTPServerWithoutAResponder_KnowsNoACMETLS1()
        {

            var httpServer = await HTTPServer.StartNew(ServerCertificateSelector: (tcpServer, tcpClient) => serverCertificate);

            try
            {

                // Prepared, but the server was not given the responder.
                await tlsALPN01!.PrepareAsync(new ACMEChallengeTask(ACMEIdentifier.From("www.example.org"), false, "tls-alpn-01", "token-1", "token-1.thumbprint"),
                                              CancellationToken.None);

                var validation = await HandshakeAsync(httpServer.TCPPort.ToUInt16(), "www.example.org", "acme-tls/1");

                Assert.That(validation?.Protocol, Is.Not.EqualTo("acme-tls/1"));
                Assert.That(tlsALPN01.Answered,   Is.Zero);

            }
            finally
            {
                await httpServer.DisposeAsync();
            }

        }

        #endregion


        #region AnHTTP2Server_ProvesItsNameOnItsOwnPort()

        [Test]
        public async Task AnHTTP2Server_ProvesItsNameOnItsOwnPort()
        {

            var (server, port, running) = await StartHTTP2ServerAsync();

            try
            {

                ca!.TLSALPN01EndPoint = () => new IPEndPoint(IPAddress.Loopback, port);

                using var client  = await ClientWithAccountAsync();
                var certificate   = await client.ObtainCertificateAsync(["www.example.org", "192.0.2.7"], [ tlsALPN01! ]);

                Assert.That(certificate.Certificate.GetNameInfo(X509NameType.DnsName, false),  Is.EqualTo("www.example.org"));
                Assert.That(ca.TLSALPN01ServerNames,                                           Does.Contain("7.2.0.192.in-addr.arpa"));
                Assert.That(tlsALPN01!.Answered,                                               Is.EqualTo(2));

            }
            finally
            {
                await server.StopAsync();
                try { await running; } catch { }
            }

        }

        #endregion

        #region AnHTTP2Server_ServesEveryoneElseAsBefore()

        [Test]
        public async Task AnHTTP2Server_ServesEveryoneElseAsBefore()
        {

            var (server, port, running) = await StartHTTP2ServerAsync();

            try
            {

                var challenge   = new ACMEChallengeTask(ACMEIdentifier.From("www.example.org"), false, "tls-alpn-01", "token-1", "token-1.thumbprint");

                await tlsALPN01!.PrepareAsync(challenge, CancellationToken.None);

                var h2          = await HandshakeAsync(port, "www.example.org",  "h2");
                var otherName   = await HandshakeAsync(port, "mail.example.org", "acme-tls/1");
                var validation  = await HandshakeAsync(port, "www.example.org",  "acme-tls/1");

                // The client is done with a TLS 1.3 handshake before the server
                // is: what the responder counts, it counts a moment later.
                await tlsALPN01.AwaitValidationAsync(challenge, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(10));

                Assert.That(h2?.Protocol,                     Is.EqualTo("h2"));
                Assert.That(h2?.Certificate.Thumbprint,       Is.EqualTo(serverCertificate.Thumbprint));
                Assert.That(otherName,                        Is.Null);
                Assert.That(validation?.Protocol,             Is.EqualTo("acme-tls/1"));
                Assert.That(validation?.Certificate.Thumbprint, Is.Not.EqualTo(serverCertificate.Thumbprint));
                Assert.That(tlsALPN01.Answered,               Is.EqualTo(1));
                Assert.That(tlsALPN01.Refused,                Is.EqualTo(1));

                // And HTTP/2 goes on over the server's own handshake.
                using var httpClient = new HttpClient(new SocketsHttpHandler {
                                                          SslOptions = new SslClientAuthenticationOptions {
                                                                           RemoteCertificateValidationCallback = (sender, certificate, chain, errors) => true
                                                                       }
                                                      }) {
                                           DefaultRequestVersion  = HttpVersion.Version20,
                                           DefaultVersionPolicy   = HttpVersionPolicy.RequestVersionExact
                                       };

                using var response   = await httpClient.GetAsync($"https://localhost:{port}/");

                Assert.That(response.StatusCode,  Is.EqualTo(HttpStatusCode.NoContent));
                Assert.That(response.Version,     Is.EqualTo(HttpVersion.Version20));

            }
            finally
            {
                await server.StopAsync();
                try { await running; } catch { }
            }

        }

        #endregion


        #region AWebSocketServer_ProvesItsNameOnItsOwnPort()

        [Test]
        public async Task AWebSocketServer_ProvesItsNameOnItsOwnPort()
        {

            await using var server = StartWebSocketServer();

            ca!.TLSALPN01EndPoint = () => new IPEndPoint(IPAddress.Loopback, server.IPPort.ToUInt16());

            using var client  = await ClientWithAccountAsync();
            var certificate   = await client.ObtainCertificateAsync(["www.example.org", "192.0.2.7"], [ tlsALPN01! ]);

            Assert.That(certificate.Certificate.GetNameInfo(X509NameType.DnsName, false),  Is.EqualTo("www.example.org"));
            Assert.That(ca.TLSALPN01ServerNames,                                           Does.Contain("www.example.org"));
            Assert.That(ca.TLSALPN01ServerNames,                                           Does.Contain("7.2.0.192.in-addr.arpa"));
            Assert.That(tlsALPN01!.Answered,                                               Is.EqualTo(2));
            Assert.That(server.TCPListener.TLSALPN01Responder,                             Is.SameAs(tlsALPN01), "its listener's");
            Assert.That(((ITCPServer) server).TLSALPN01Responder,                          Is.SameAs(tlsALPN01), "the server's own, as a TCP server");

        }

        #endregion

        #region AWebSocketServer_ServesEveryoneElseAsBefore()

        [Test]
        public async Task AWebSocketServer_ServesEveryoneElseAsBefore()
        {

            await using var server = StartWebSocketServer();

            var port        = server.IPPort.ToUInt16();

            // A challenge is open for www.example.org.
            var challenge   = new ACMEChallengeTask(ACMEIdentifier.From("www.example.org"), false, "tls-alpn-01", "token-1", "token-1.thumbprint");

            await tlsALPN01!.PrepareAsync(challenge, CancellationToken.None);

            var plain       = await HandshakeAsync(port, "www.example.org");
            var otherName   = await HandshakeAsync(port, "mail.example.org", "acme-tls/1");
            var validation  = await HandshakeAsync(port, "www.example.org",  "acme-tls/1");

            // The client is done with a TLS 1.3 handshake before the server
            // is: what the responder counts, it counts a moment later.
            await tlsALPN01.AwaitValidationAsync(challenge, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(10));

            Assert.That(plain?.Certificate.Thumbprint,          Is.EqualTo(serverCertificate.Thumbprint), "the server's own certificate, though the name has a challenge open");
            Assert.That(plain?.Protocol,                        Is.Empty,                                 "the server offers no ALPN of its own, as before");
            Assert.That(otherName,                              Is.Null,                                  "acme-tls/1 for a name without a challenge: closed, nothing shown");
            Assert.That(validation?.Protocol,                   Is.EqualTo("acme-tls/1"));
            Assert.That(validation?.Certificate.Thumbprint,     Is.Not.EqualTo(serverCertificate.Thumbprint));
            Assert.That(validation?.Certificate.Extensions[TLSALPN01ChallengeResponder.ACMEIdentifierOID], Is.Not.Null);
            Assert.That(tlsALPN01.Answered,                     Is.EqualTo(1));
            Assert.That(tlsALPN01.Refused,                      Is.EqualTo(1));

            // And WebSockets go on over the server's own handshake.
            var (webSocket, invoker) = WebSocketClient(HttpVersion.Version11);

            using (webSocket)
            using (invoker)
            {

                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));

                await webSocket.ConnectAsync(new Uri($"wss://localhost:{port}/"), invoker, timeout.Token);

                Assert.That(webSocket.State,                    Is.EqualTo(WebSocketState.Open));

                await webSocket.CloseAsync(WebSocketCloseStatus.NormalClosure, null, timeout.Token);

            }

        }

        #endregion

        #region AWebSocketServerOverHTTP2_ServesH2AndProvesItsName()

        [Test]
        public async Task AWebSocketServerOverHTTP2_ServesH2AndProvesItsName()
        {

            await using var server = StartWebSocketServer(AcceptHTTP2: true);

            var port        = server.IPPort.ToUInt16();

            var challenge   = new ACMEChallengeTask(ACMEIdentifier.From("www.example.org"), false, "tls-alpn-01", "token-1", "token-1.thumbprint");

            await tlsALPN01!.PrepareAsync(challenge, CancellationToken.None);

            var h2          = await HandshakeAsync(port, "www.example.org", "h2", "http/1.1");
            var validation  = await HandshakeAsync(port, "www.example.org", "acme-tls/1");

            await tlsALPN01.AwaitValidationAsync(challenge, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(10));

            Assert.That(h2?.Protocol,                           Is.EqualTo("h2"));
            Assert.That(h2?.Certificate.Thumbprint,             Is.EqualTo(serverCertificate.Thumbprint));
            Assert.That(validation?.Protocol,                   Is.EqualTo("acme-tls/1"));
            Assert.That(validation?.Certificate.Thumbprint,     Is.Not.EqualTo(serverCertificate.Thumbprint));
            Assert.That(tlsALPN01.Answered,                     Is.EqualTo(1));

            // And a WebSocket over HTTP/2 (RFC 8441) goes on as before.
            var (webSocket, invoker) = WebSocketClient(HttpVersion.Version20);

            using (webSocket)
            using (invoker)
            {

                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));

                await webSocket.ConnectAsync(new Uri($"wss://localhost:{port}/"), invoker, timeout.Token);

                Assert.That(webSocket.State,                    Is.EqualTo(WebSocketState.Open));
                Assert.That(webSocket.HttpStatusCode,           Is.EqualTo(HttpStatusCode.OK), "the answer to an extended CONNECT over HTTP/2");

                await webSocket.CloseAsync(WebSocketCloseStatus.NormalClosure, null, timeout.Token);

            }

        }

        #endregion

    }

}
