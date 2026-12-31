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
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.ACME;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.ACME
{

    using IPAddress = System.Net.IPAddress;

    /// <summary>
    /// tls-alpn-01 (RFC 8737, and RFC 8738 for addresses): the responder
    /// listens while a challenge is open, shows the validation certificate to a
    /// handshake that offers "acme-tls/1" for the name and to no other - and
    /// <see cref="TestACMEServer"/> checks the answer by a handshake of its own.
    /// </summary>
    [TestFixture]
    public class TLSALPN01ChallengeResponderTests
    {

        #region Data

        private TestACMEServer?               ca;
        private TLSALPN01ChallengeResponder?  tlsALPN01;

        #endregion

        #region Setup / Teardown

        [SetUp]
        public async Task SetUp()
        {

            ca         = await TestACMEServer.StartAsync();
            tlsALPN01  = new TLSALPN01ChallengeResponder(new IPEndPoint(IPAddress.Loopback, 0));

            // Asked when the validation comes: the port is the system's choice,
            // and there is none before the first challenge is prepared.
            ca.TLSALPN01EndPoint = () => tlsALPN01.LocalEndPoint;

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

        #region (private) ClientWithAccountAsync() / Task(Identifier, ...)

        private async Task<ACMEClient> ClientWithAccountAsync()
        {

            var client = new ACMEClient(ca!.DirectoryURL,
                                        ACMEAccountKey.Generate(),
                                        PollInterval:  TimeSpan.FromMilliseconds(100),
                                        PollTimeout:   TestACMEServer.PollTimeout);

            await client.CreateAccountAsync(["admin@example.org"], TermsOfServiceAgreed: true);

            return client;

        }

        private static ACMEChallengeTask Task(String NameOrAddress, String Token = "token-1")

            => new (ACMEIdentifier.From(NameOrAddress),
                    Wildcard:          false,
                    Type:              "tls-alpn-01",
                    Token:             Token,
                    KeyAuthorization:  $"{Token}.thumbprint");

        #endregion

        #region (private) HandshakeAsync(EndPoint, ServerName, Protocols)

        /// <summary>
        /// A handshake as a certificate authority makes it - or as anybody else
        /// does: the certificate shown, whatever was negotiated, or null where
        /// the connection was not answered.
        /// </summary>
        private static async Task<X509Certificate2?> HandshakeAsync(IPEndPoint  EndPoint,
                                                                    String      ServerName,
                                                                    params      String[] Protocols)
        {

            using var timeout  = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            using var tcp      = new TcpClient(AddressFamily.InterNetwork);

            await tcp.ConnectAsync(EndPoint.Address, EndPoint.Port, timeout.Token);

            X509Certificate2? shown = null;

            await using var tls = new SslStream(tcp.GetStream(), false, (sender, certificate, chain, errors) => {
                                      if (certificate is not null)
                                          shown = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
                                      return true;
                                  });

            try
            {

                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
                                                        TargetHost                      = ServerName,
                                                        ApplicationProtocols            = Protocols.Length > 0
                                                                                              ? [ .. Protocols.Select(protocol => new SslApplicationProtocol(protocol)) ]
                                                                                              : null,
                                                        EnabledSslProtocols             = SslProtocols.Tls12 | SslProtocols.Tls13,
                                                        CertificateRevocationCheckMode  = X509RevocationMode.NoCheck
                                                    },
                                                    timeout.Token);

                return shown;

            }
            catch (Exception e) when (e is AuthenticationException or IOException)
            {
                shown?.Dispose();
                return null;
            }

        }

        #endregion


        #region ANameIsProvenOnTheListener_WhichIsGoneAfterwards()

        /// <summary>
        /// An order of a name, answered by tls-alpn-01 alone: the certificate
        /// authority's handshake gets the validation certificate, and once the
        /// challenge is cleaned up nothing listens any more.
        /// </summary>
        [Test]
        public async Task ANameIsProvenOnTheListener_WhichIsGoneAfterwards()
        {

            using var client  = await ClientWithAccountAsync();

            var certificate   = await client.ObtainCertificateAsync(["www.example.org"], [ tlsALPN01! ]);

            Assert.Multiple(() => {
                Assert.That(certificate.Identifiers.Single().Value,  Is.EqualTo("www.example.org"));
                Assert.That(ca!.Validations,                         Is.EqualTo(new[] { "tls-alpn-01 www.example.org" }));
                Assert.That(ca.TLSALPN01ServerNames,                 Is.EqualTo(new[] { "www.example.org" }));
                Assert.That(tlsALPN01!.Answered,                     Is.EqualTo(1));
                Assert.That(tlsALPN01.Open,                          Is.Zero);
                Assert.That(tlsALPN01.LocalEndPoint,                 Is.Null, "listening only while a challenge is open");
            });

        }

        #endregion

        #region AnAddressIsProvenByItsReverseName(Address, ReverseName)

        /// <summary>
        /// An address is asked for by its reverse name (RFC 8738, section 6), for
        /// SNI takes no addresses, and the certificate names the address.
        /// </summary>
        [TestCase("192.0.2.7",    "7.2.0.192.in-addr.arpa")]
        [TestCase("2001:db8::1",  "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa")]
        public async Task AnAddressIsProvenByItsReverseName(String Address, String ReverseName)
        {

            using var client  = await ClientWithAccountAsync();

            var certificate   = await client.ObtainCertificateAsync([ Address ], [ tlsALPN01! ]);

            Assert.Multiple(() => {
                Assert.That(certificate.Identifiers.Single(),  Is.EqualTo(new ACMEIdentifier("ip", Address)));
                Assert.That(ca!.Validations,                   Is.EqualTo(new[] { $"tls-alpn-01 {Address}" }));
                Assert.That(ca.TLSALPN01ServerNames,           Is.EqualTo(new[] { ReverseName }));
                Assert.That(TLSALPN01ChallengeResponder.ServerNameOf(new ACMEIdentifier("ip", Address)), Is.EqualTo(ReverseName));
            });

        }

        #endregion

        #region SeveralNames_ShareTheListener()

        /// <summary>
        /// The names of one order are prepared all at once: one listener, a
        /// certificate for each name.
        /// </summary>
        [Test]
        public async Task SeveralNames_ShareTheListener()
        {

            using var client  = await ClientWithAccountAsync();

            var certificate   = await client.ObtainCertificateAsync(["www.example.org", "time.example.org", "192.0.2.7"], [ tlsALPN01! ]);

            Assert.Multiple(() => {
                Assert.That(certificate.Identifiers,  Has.Count.EqualTo(3));
                Assert.That(ca!.Validations,          Is.EquivalentTo(new[] { "tls-alpn-01 www.example.org", "tls-alpn-01 time.example.org", "tls-alpn-01 192.0.2.7" }));
                Assert.That(tlsALPN01!.Answered,      Is.EqualTo(3));
                Assert.That(tlsALPN01.LocalEndPoint,  Is.Null);
            });

        }

        #endregion


        #region TheValidationCertificate_IsWhatRFC8737AsksFor(NameOrAddress)

        /// <summary>
        /// Self-signed, the name or the address as its only alternative name, and
        /// the SHA-256 digest of the key authorization in a critical
        /// acmeIdentifier extension, as an OCTET STRING of 32 bytes.
        /// </summary>
        [TestCase("www.example.org")]
        [TestCase("192.0.2.7")]
        public void TheValidationCertificate_IsWhatRFC8737AsksFor(String NameOrAddress)
        {

            var task                     = Task(NameOrAddress);
            using var certificate        = TLSALPN01ChallengeResponder.CreateValidationCertificate(task);

            var alternativeNames         = new X509SubjectAlternativeNameExtension(certificate.Extensions["2.5.29.17"]!.RawData);
            var acmeIdentifier           = certificate.Extensions[TLSALPN01ChallengeResponder.ACMEIdentifierOID];

            Byte[] digest                = [ 0x04, 0x20, .. SHA256.HashData(Encoding.UTF8.GetBytes(task.KeyAuthorization)) ];

            Assert.Multiple(() => {

                Assert.That(certificate.HasPrivateKey,                       Is.True);
                Assert.That(certificate.IssuerName.RawData,                  Is.EqualTo(certificate.SubjectName.RawData), "self-signed");

                if (task.Identifier.Type == "ip")
                {
                    Assert.That(alternativeNames.EnumerateIPAddresses(),     Is.EqualTo(new[] { IPAddress.Parse(NameOrAddress) }));
                    Assert.That(alternativeNames.EnumerateDnsNames(),        Is.Empty);
                }
                else
                {
                    Assert.That(alternativeNames.EnumerateDnsNames(),        Is.EqualTo(new[] { NameOrAddress }));
                    Assert.That(alternativeNames.EnumerateIPAddresses(),     Is.Empty);
                }

                Assert.That(acmeIdentifier,                                  Is.Not.Null);
                Assert.That(acmeIdentifier!.Critical,                        Is.True);
                Assert.That(acmeIdentifier.RawData,                          Is.EqualTo(digest));

            });

        }

        #endregion

        #region ServerNames()

        /// <summary>
        /// A name as it is, in lower case and without a final dot; an address by
        /// its reverse name.
        /// </summary>
        [Test]
        public void ServerNames()
        {

            Assert.That(TLSALPN01ChallengeResponder.ServerNameOf(new ACMEIdentifier("dns", "WWW.Example.org.")),  Is.EqualTo("www.example.org"));
            Assert.That(TLSALPN01ChallengeResponder.ServerNameOf(new ACMEIdentifier("ip",  "127.0.0.1")),         Is.EqualTo("1.0.0.127.in-addr.arpa"));
            Assert.That(TLSALPN01ChallengeResponder.ServerNameOf(new ACMEIdentifier("ip",  "::1")),               Is.EqualTo("1." + String.Concat(Enumerable.Repeat("0.", 31)) + "ip6.arpa"));

        }

        #endregion

        #region NoWildcards()

        /// <summary>
        /// A wildcard is proven through DNS only; a name or an address can be
        /// proven here.
        /// </summary>
        [Test]
        public void NoWildcards()
        {

            Assert.That(tlsALPN01!.CanAnswer(new ACMEIdentifier("dns", "example.org"), Wildcard: true),   Is.False);
            Assert.That(tlsALPN01. CanAnswer(new ACMEIdentifier("dns", "example.org"), Wildcard: false),  Is.True);
            Assert.That(tlsALPN01. CanAnswer(new ACMEIdentifier("ip",  "192.0.2.7"),   Wildcard: false),  Is.True);

        }

        #endregion


        #region OnlyAcmeTls1ForAnOpenName_IsAnswered()

        /// <summary>
        /// A handshake that offers no application protocol at all - which
        /// SslStream would complete, showing the certificate - or not
        /// "acme-tls/1", that asks for a name
        /// without an open challenge, or that names none, is closed unanswered;
        /// the certificate authority's own is answered, and the challenge counts
        /// as fetched.
        /// </summary>
        [Test]
        public async Task OnlyAcmeTls1ForAnOpenName_IsAnswered()
        {

            var task = Task("www.example.org");

            await tlsALPN01!.PrepareAsync(task, CancellationToken.None);

            var endPoint = tlsALPN01.LocalEndPoint!;

            Assert.That(await HandshakeAsync(endPoint, "www.example.org"),                     Is.Null, "no ALPN at all");
            Assert.That(await HandshakeAsync(endPoint, "www.example.org",  "h2", "http/1.1"),  Is.Null, "no acme-tls/1");
            Assert.That(await HandshakeAsync(endPoint, "time.example.org", "acme-tls/1"),      Is.Null, "another name");
            Assert.That(await HandshakeAsync(endPoint, "",                 "acme-tls/1"),      Is.Null, "no name");

            Assert.That(tlsALPN01.AwaitValidationAsync(task, CancellationToken.None).IsCompleted, Is.False, "not fetched yet");

            using var shown = await HandshakeAsync(endPoint, "WWW.example.org", "acme-tls/1");

            Assert.That(shown,                Is.Not.Null);
            Assert.That(shown!.Extensions[TLSALPN01ChallengeResponder.ACMEIdentifierOID], Is.Not.Null);

            await tlsALPN01.AwaitValidationAsync(task, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(10));

            Assert.That(tlsALPN01.Refused,    Is.EqualTo(4));
            Assert.That(tlsALPN01.Answered,   Is.EqualTo(1));

            await tlsALPN01.CleanUpAsync(task, CancellationToken.None);

            Assert.That(tlsALPN01.LocalEndPoint, Is.Null);

        }

        #endregion

        #region TheListenerStays_WhileAChallengeIsOpen()

        /// <summary>
        /// Two challenges: the listener stays for the second when the first is
        /// cleaned up, and its certificate is gone with it.
        /// </summary>
        [Test]
        public async Task TheListenerStays_WhileAChallengeIsOpen()
        {

            var first   = Task("www.example.org",  "token-1");
            var second  = Task("time.example.org", "token-2");

            await tlsALPN01!.PrepareAsync(first,  CancellationToken.None);
            await tlsALPN01. PrepareAsync(second, CancellationToken.None);

            var endPoint = tlsALPN01.LocalEndPoint!;

            await tlsALPN01.CleanUpAsync(first, CancellationToken.None);

            Assert.That(tlsALPN01.LocalEndPoint,  Is.EqualTo(endPoint));
            Assert.That(tlsALPN01.Open,           Is.EqualTo(1));

            Assert.That(await HandshakeAsync(endPoint, "www.example.org",  "acme-tls/1"),  Is.Null,     "cleaned up");

            using var shown = await HandshakeAsync(endPoint, "time.example.org", "acme-tls/1");

            Assert.That(shown, Is.Not.Null, "still open");

            await tlsALPN01.CleanUpAsync(second, CancellationToken.None);

            Assert.That(tlsALPN01.LocalEndPoint,  Is.Null);

        }

        #endregion

        #region WithoutListener_TheCertificateIsForAnotherServer()

        /// <summary>
        /// A responder for a TLS server of the caller's listens nowhere: the
        /// certificate is asked for by the server name, and giving it out counts
        /// as the challenge fetched.
        /// </summary>
        [Test]
        public async Task WithoutListener_TheCertificateIsForAnotherServer()
        {

            await using var responder = TLSALPN01ChallengeResponder.WithoutListener();

            var task = Task("192.0.2.7");

            await responder.PrepareAsync(task, CancellationToken.None);

            Assert.Multiple(() => {
                Assert.That(responder.EndPoint,                                       Is.Null);
                Assert.That(responder.LocalEndPoint,                                  Is.Null);
                Assert.That(responder.TryGetCertificate("192.0.2.7",          out _), Is.False, "by its reverse name only");
                Assert.That(responder.AwaitValidationAsync(task, default).IsCompleted, Is.False);
            });

            Assert.That(responder.TryGetCertificate("7.2.0.192.IN-ADDR.ARPA.", out var certificate), Is.True);
            Assert.That(certificate!.Extensions[TLSALPN01ChallengeResponder.ACMEIdentifierOID],     Is.Not.Null);
            Assert.That(responder.AwaitValidationAsync(task, default).IsCompleted,                   Is.True);

            await responder.CleanUpAsync(task, CancellationToken.None);

            Assert.That(responder.TryGetCertificate("7.2.0.192.in-addr.arpa", out _), Is.False);

        }

        #endregion

        #region APortInUse_IsSaid()

        /// <summary>
        /// Where the port cannot be had, preparing the challenge fails - and
        /// leaves nothing open behind.
        /// </summary>
        [Test]
        public async Task APortInUse_IsSaid()
        {

            using var holder = new TcpListener(IPAddress.Loopback, 0);
            holder.Start();

            await using var responder = new TLSALPN01ChallengeResponder((IPEndPoint) holder.LocalEndpoint);

            await Assert.ThrowsAsync<SocketException>(async () => await responder.PrepareAsync(Task("www.example.org"), CancellationToken.None));
            Assert.That(responder.Open,           Is.Zero);
            Assert.That(responder.LocalEndPoint,  Is.Null);

        }

        #endregion

    }

}
