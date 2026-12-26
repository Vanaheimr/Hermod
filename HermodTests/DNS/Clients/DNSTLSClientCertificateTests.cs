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

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.Clients
{

    /// <summary>
    /// A client certificate shown to a name server over TLS that asks for one: by a
    /// DNS-over-TLS client given it, and by a resolver whose configuration of the
    /// server carries it - on the connection for queries, and on the one it makes to
    /// the server's port of DNS Push.
    /// </summary>
    /// <remarks>
    /// Against a DNS server of Hermod's own on the loopback that requires a client
    /// certificate, and says which it was shown.
    /// </remarks>
    [TestFixture]
    public class DNSTLSClientCertificateTests
    {

        #region Data

        private static readonly TimeSpan  Patience     = TimeSpan.FromSeconds(10);

        private X509Certificate2          certificate  = default!;
        private X509Certificate2          clientA      = default!;
        private X509Certificate2          clientB      = default!;
        private DNSServer                 server       = default!;
        private DNSServerConfig           nameServer   = default!;

        private readonly List<String?>    shown        = [];

        #endregion

        #region Setup / TearDown

        [SetUp]
        public async Task Setup()
        {

            certificate  = CreateSelfSigned("CN=localhost", Server: true);
            clientA      = CreateSelfSigned("CN=cs001",     Server: false);
            clientB      = CreateSelfSigned("CN=cs002",     Server: false);

            lock (shown)
                shown.Clear();

            server       = new DNSServer(
                               new AuthoritativeDNSRequestHandler(
                                   new InMemoryDNSZone().
                                       Add(new A(
                                               DomainName. Parse("api.example.test."),
                                               DNSQueryClasses.IN,
                                               TimeSpan.   FromMinutes(5),
                                               IPv4Address.Parse("127.0.0.42")
                                           ))
                               ),
                               new DNSServerOptions {
                                   EnableUDPUnicast               = false,
                                   EnableUDPMulticast             = false,
                                   EnableTCPUnicast               = false,
                                   EnableTLSUnicast               = true,
                                   EnableDNSPush                  = false,
                                   TLSUnicastSocket               = new IPSocket(IPv4Address.Localhost, IPPort.Parse(0)),
                                   TLSServerCertificate           = certificate,
                                   TLSClientCertificateRequired   = true,
                                   // Says which certificate it was shown, and lets in nobody without one.
                                   TLSClientCertificateValidator  = (_, clientCertificate, _, _) => {
                                                                        lock (shown)
                                                                            shown.Add(clientCertificate?.GetCertHashString());
                                                                        return clientCertificate is not null;
                                                                    }
                               }
                           );

            await server.Start();

            nameServer   = new DNSServerConfig(
                               IPv4Address.Localhost,
                               server.ActiveTLSUnicastSocket!.Value.Port,
                               DNSTransport.TLS
                           );

        }

        [TearDown]
        public async Task TearDown()
        {

            await server.Stop();

            certificate.Dispose();
            clientA.    Dispose();
            clientB.    Dispose();

        }

        #endregion


        #region (helpers) CreateSelfSigned(Subject, Server) / Shown / Resolver(NameServer) / Answers(Resolver)

        /// <summary>
        /// A certificate that signed itself, with its key, through a PKCS#12 so that
        /// Windows' TLS signs with it: a server's for the loopback, or a client's.
        /// </summary>
        private static X509Certificate2 CreateSelfSigned(String   Subject,
                                                         Boolean  Server)
        {

            using var key    = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            var request      = new CertificateRequest(Subject, key, HashAlgorithmName.SHA256);

            if (Server)
            {
                var names = new SubjectAlternativeNameBuilder();
                names.AddDnsName  ("localhost");
                names.AddIpAddress(System.Net.IPAddress.Loopback);
                request.CertificateExtensions.Add(names.Build());
            }

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid(Server ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2") ], false));

            using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));

            return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);

        }

        /// <summary>
        /// The certificates the server was shown, one per handshake; null for a
        /// handshake without one.
        /// </summary>
        private String?[] Shown
        {
            get
            {
                lock (shown)
                    return [.. shown];
            }
        }

        /// <summary>
        /// A resolver asking the given name server and nobody else, never its cache,
        /// and believing the server's certificate.
        /// </summary>
        private static DNSClient Resolver(DNSServerConfig NameServer)

            => new ([ NameServer ],
                    QueryTimeout:             Patience,
                    SearchForIPv4DNSServers:  false,
                    SearchForIPv6DNSServers:  false,
                    UseQueryCache:            false) {
                   MaxRetries                  = 0,
                   RemoteCertificateValidator  = (_, _, _, _) => TLSValidationResult.Success()
               };

        private static async Task<String[]> Answers(DNSClient Resolver)
        {

            try
            {

                var info = await Resolver.Query(DomainName.Parse("api.example.test."),
                                                [ DNSResourceRecordTypes.A ],
                                                Timeout: Patience);

                return [.. info.Answers.OfType<A>().Select(answer => answer.IPv4Address.ToString())];

            }
            catch (Exception)
            {
                // A resolver that got no answer from the only server it may ask
                // has no answer, whichever way it says so.
                return [];
            }

        }

        #endregion


        #region A_DNSTLSClient_shows_the_client_certificate_it_was_given

        [Test]
        public async Task A_DNSTLSClient_shows_the_client_certificate_it_was_given()
        {

            await using var client = new DNSTLSClient(
                                         IPv4Address.Localhost,
                                         TCPPort:                     nameServer.Port,
                                         QueryTimeout:                Patience,
                                         ConnectTimeout:              Patience,
                                         RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success(),
                                         ClientCertificateChain:      [ clientA ]
                                     );

            var response = await client.Query<A>(DomainName.Parse("api.example.test."), Timeout: Patience);

            Assert.Multiple(() => {
                Assert.That(response.ResponseCode,                         Is.EqualTo(DNSResponseCodes.NoError));
                Assert.That(response.FilteredAnswers.Select(a => a.IPv4Address.ToString()), Is.EqualTo(new[] { "127.0.0.42" }));
                Assert.That(Shown,                                         Is.EqualTo(new[] { clientA.Thumbprint }));
            });

        }

        #endregion

        #region Without_one_a_server_that_requires_one_answers_nothing

        [Test]
        public async Task Without_one_a_server_that_requires_one_answers_nothing()
        {

            await using var client = new DNSTLSClient(
                                         IPv4Address.Localhost,
                                         TCPPort:                     nameServer.Port,
                                         QueryTimeout:                TimeSpan.FromSeconds(3),
                                         ConnectTimeout:              TimeSpan.FromSeconds(3),
                                         MaxNumberOfRetries:          0,
                                         RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success()
                                     );

            var answered = 0;

            try
            {
                answered = (await client.Query<A>(DomainName.Parse("api.example.test."), Timeout: TimeSpan.FromSeconds(3))).FilteredAnswers.Count();
            }
            catch (Exception)
            { }

            Assert.Multiple(() => {
                Assert.That(answered,                                Is.Zero, "answered without a client certificate");
                Assert.That(Shown,                                   Is.All.Null, "a certificate was shown that was not given");
            });

        }

        #endregion

        #region A_name_server_configured_with_one_is_asked_with_it

        [Test]
        public async Task A_name_server_configured_with_one_is_asked_with_it()
        {

            var withA = nameServer.WithTLSClientCertificate([ clientA ]);

            using var resolver = Resolver(withA);

            var answers = await Answers(resolver);

            Assert.Multiple(() => {
                Assert.That(answers,                                       Is.EqualTo(new[] { "127.0.0.42" }));
                Assert.That(Shown,                                         Is.EqualTo(new[] { clientA.Thumbprint }));
                Assert.That(withA,                                         Is.EqualTo(nameServer), "the certificate is not part of what the server is");
                Assert.That(withA.Port,                                    Is.EqualTo(nameServer.Port));
                Assert.That(withA.TLSClientCertificateChain!.Select(c => c.Thumbprint), Is.EqualTo(new[] { clientA.Thumbprint }));
                Assert.That(nameServer.TLSClientCertificateChain,          Is.Null, "the server it was made from shows none");
            });

        }

        #endregion

        #region Another_certificate_for_the_same_server_is_shown_on_a_new_connection

        /// <summary>
        /// Given the same server with another client certificate, the resolver lets go
        /// of the connection made with the one before: the next query makes a new one,
        /// and shows the new certificate. The same certificate again keeps the
        /// connection.
        /// </summary>
        [Test]
        public async Task Another_certificate_for_the_same_server_is_shown_on_a_new_connection()
        {

            using var resolver = Resolver(nameServer.WithTLSClientCertificate([ clientA ]));

            Assert.That(await Answers(resolver), Is.EqualTo(new[] { "127.0.0.42" }));

            resolver.SetDNSServers([ nameServer.WithTLSClientCertificate([ clientA ]) ]);

            Assert.That(await Answers(resolver), Is.EqualTo(new[] { "127.0.0.42" }));
            Assert.That(Shown,                   Is.EqualTo(new[] { clientA.Thumbprint }), "the same certificate made a new connection");

            resolver.SetDNSServers([ nameServer.WithTLSClientCertificate([ clientB ]) ]);

            Assert.That(await Answers(resolver), Is.EqualTo(new[] { "127.0.0.42" }));
            Assert.That(Shown,                   Is.EqualTo(new[] { clientA.Thumbprint, clientB.Thumbprint }), "the new certificate was not shown");

        }

        #endregion

        #region An_attempt_from_before_the_change_does_not_bring_the_old_certificate_back

        /// <summary>
        /// A subscription, or a query, that took the server from the resolver before it was
        /// given another client certificate, and makes its connection after: the connection is
        /// everybody's from then on, and shows the certificate the server is shown now - a new
        /// one, one switched on again, and none where it was switched off.
        /// </summary>
        [TestCase("A",  "B")]
        [TestCase(null, "A")]
        [TestCase("A",  null)]
        public async Task An_attempt_from_before_the_change_does_not_bring_the_old_certificate_back(String? Before, String? Now)
        {

            using var resolver  = Resolver(Showing(Before));

            var before          = resolver.DNSServers.Single();

            resolver.SetDNSServers([ Showing(Now) ]);

            // What the attempt under way does next.
            var connection      = resolver.PushTransportFor(before);

            Assert.That(connection,               Is.Not.Null);
            Assert.That(await Answers(resolver),  Is.EqualTo(Now is null ? [] : new[] { "127.0.0.42" }));
            Assert.That(Shown,                    Is.Not.Empty);
            Assert.That(Shown,                    Is.All.EqualTo(CertificateNamed(Now)?.Thumbprint), "shown the certificate from before");

        }

        private X509Certificate2? CertificateNamed(String? Name)

            => Name switch {
                   "A"  => clientA,
                   "B"  => clientB,
                   _    => null
               };

        private DNSServerConfig Showing(String? Name)

            => CertificateNamed(Name) is X509Certificate2 shown
                   ? nameServer.WithTLSClientCertificate([ shown ])
                   : nameServer;

        #endregion

        #region A_subscription_on_the_port_of_DNS_Push_goes_with_its_certificate

        /// <summary>
        /// A subscription on the name server's port of DNS Push has a connection of its own: it
        /// is let go of, too, once the server is shown another client certificate, and made
        /// again with that one.
        /// </summary>
        [Test]
        public async Task A_subscription_on_the_port_of_DNS_Push_goes_with_its_certificate()
        {

            var shownThere  = new List<String?>();

            // The server for queries takes no subscriptions; this one is its port of DNS Push.
            var push        = new DNSServer(
                                  new AuthoritativeDNSRequestHandler(
                                      new InMemoryDNSZone().
                                          Add(new SOA(
                                                  DomainName. Parse("example.test."),
                                                  DNSQueryClasses.IN,
                                                  TimeSpan.   FromMinutes(5),
                                                  DomainName. Parse("ns.example.test."),
                                                  SimpleEMailAddress.Parse("hostmaster@example.test"),
                                                  1,
                                                  TimeSpan.   FromHours(1),
                                                  TimeSpan.   FromMinutes(10),
                                                  TimeSpan.   FromDays(7),
                                                  TimeSpan.   FromMinutes(5)
                                              )).
                                          Add(new A(
                                                  DomainName. Parse("api.example.test."),
                                                  DNSQueryClasses.IN,
                                                  TimeSpan.   FromMinutes(5),
                                                  IPv4Address.Parse("127.0.0.42")
                                              ))
                                  ),
                                  new DNSServerOptions {
                                      EnableUDPUnicast               = false,
                                      EnableUDPMulticast             = false,
                                      EnableTCPUnicast               = false,
                                      EnableTLSUnicast               = true,
                                      EnableDNSPush                  = true,
                                      TLSUnicastSocket               = new IPSocket(IPv4Address.Localhost, IPPort.Parse(0)),
                                      TLSServerCertificate           = certificate,
                                      TLSClientCertificateRequired   = true,
                                      TLSClientCertificateValidator  = (_, clientCertificate, _, _) => {
                                                                           lock (shownThere)
                                                                               shownThere.Add(clientCertificate?.GetCertHashString());
                                                                           return clientCertificate is not null;
                                                                       }
                                  }
                              );

            await push.Start();

            try
            {

                await using var resolver  = Resolver(nameServer.WithTLSClientCertificate([ clientA ]));

                await using var watcher   = new DNSPushWatcher(resolver) {
                                                Services    = [],
                                                PushPortOf  = _ => push.ActiveTLSUnicastSocket!.Value.Port
                                            };

                String?[] ShownThere()
                {
                    lock (shownThere)
                        return [.. shownThere];
                }

                var watch = await watcher.WatchAsync(DNSServiceName.Parse("api.example.test."), DNSResourceRecordTypes.A);

                Assert.That(watch.NameServer,  Is.EqualTo(nameServer), "not subscribed");
                Assert.That(ShownThere(),      Is.EqualTo(new[] { clientA.Thumbprint }));

                resolver.SetDNSServers([ nameServer.WithTLSClientCertificate([ clientB ]) ]);
                watcher. Reconsider();

                var deadline = DateTimeOffset.UtcNow + Patience;

                while ((ShownThere().Length < 2 || watch.NameServer is null) && DateTimeOffset.UtcNow < deadline)
                    await Task.Delay(20);

                Assert.Multiple(() => {
                    Assert.That(ShownThere(),      Is.EqualTo(new[] { clientA.Thumbprint, clientB.Thumbprint }), "the subscription stayed on the connection with the certificate from before");
                    Assert.That(watch.NameServer,  Is.EqualTo(nameServer), "not subscribed again");
                    Assert.That(watcher.Sessions,  Is.EqualTo(1));
                });

            }
            finally
            {
                await push.Stop();
            }

        }

        #endregion

        #region The_connection_to_the_port_of_DNS_Push_shows_it_too

        [Test]
        public async Task The_connection_to_the_port_of_DNS_Push_shows_it_too()
        {

            var withA = nameServer.WithTLSClientCertificate([ clientA ]);

            using var resolver = Resolver(withA);

            await using var push = resolver.PushTransportOnPort(withA, nameServer.Port);

            Assert.That(push, Is.Not.Null);

            var response = await push!.Query<A>(DomainName.Parse("api.example.test."), Timeout: Patience);

            Assert.Multiple(() => {
                Assert.That(response.FilteredAnswers.Count(),  Is.EqualTo(1));
                Assert.That(Shown,                             Is.EqualTo(new[] { clientA.Thumbprint }));
            });

        }

        #endregion

        #region Only_a_server_over_TLS_is_shown_one

        [Test]
        public void Only_a_server_over_TLS_is_shown_one()
        {

            var overUDP = new DNSServerConfig(IPv4Address.Localhost, IPPort.Parse(53), DNSTransport.UDP);

            Assert.Multiple(() => {
                Assert.That(() => overUDP.   WithTLSClientCertificate([ clientA ]), Throws.ArgumentException);
                Assert.That(() => nameServer.WithTLSClientCertificate([]),          Throws.ArgumentException);
            });

        }

        #endregion

    }

}
