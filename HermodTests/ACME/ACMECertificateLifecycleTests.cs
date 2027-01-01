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

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.ACME;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.ACME
{

    /// <summary>
    /// What comes around an issued certificate (RFC 8555, sections 7.5.2, 7.6
    /// and 7.4.2): giving up an authorization, revoking by the certificate's
    /// own key, and the alternate chains of a certificate - against
    /// <see cref="TestACMEServer"/>.
    /// </summary>
    [TestFixture]
    public class ACMECertificateLifecycleTests
    {

        #region Data

        private const String DefaultRoot = "Hermod Test ACME Root";

        private TestACMEServer?            ca;
        private HTTPServer?                port80;
        private HTTP01ChallengeResponder?  http01;

        #endregion

        #region Setup / Teardown

        [SetUp]
        public async Task SetUp()
        {

            ca      = await TestACMEServer.StartAsync();

            port80  = new HTTPServer(
                          IPAddress:  IPv4Address.Localhost,
                          TCPPort:    IPPort.Zero,
                          AutoStart:  true
                      );

            http01  = new HTTP01ChallengeResponder();
            http01.RegisterAt(port80);

            ca.HTTP01Port = port80.TCPPort.ToUInt16();

        }

        [TearDown]
        public async Task TearDown()
        {
            if (port80 is not null)
                await port80.DisposeAsync();
            if (ca is not null)
                await ca.DisposeAsync();
        }

        #endregion

        #region (private) NewClient() / ClientWithAccountAsync() / ObtainAsync(...)

        private ACMEClient NewClient()

            => new (ca!.DirectoryURL,
                    ACMEAccountKey.Generate(),
                    PollInterval:  TimeSpan.FromMilliseconds(100),
                    PollTimeout:   TestACMEServer.PollTimeout);

        private async Task<ACMEClient> ClientWithAccountAsync()
        {
            var client = NewClient();
            await client.CreateAccountAsync(["admin@example.org"], TermsOfServiceAgreed: true);
            return client;
        }

        private async Task<ACMECertificate> ObtainAsync(ACMEClient   Client,
                                                        ACMEKeyType  KeyType         = ACMEKeyType.ECDSA_P256,
                                                        String?      PreferredChain  = null)
        {
            try
            {
                return await Client.ObtainCertificateAsync(["www.example.org"], [ http01! ], KeyType, PreferredChain: PreferredChain);
            }
            catch (ACMEException) when (!ca!.IssuanceErrors.IsEmpty)
            {
                throw new AssertionException($"The test authority did not issue: {String.Join(Environment.NewLine, ca.IssuanceErrors)}");
            }
        }

        private static async Task<IReadOnlyList<Uri>> AuthorizationsOfTheFirstOrderAsync(ACMEClient Client)

            => (await Client.GetOrderAsync((await Client.GetOrdersAsync())[0])).Authorizations;

        #endregion


        #region AnAuthorizationIsDeactivated_AndStaysSo()

        /// <summary>
        /// RFC 8555, section 7.5.2: a won authorization is given up, and the
        /// server says so when it is read again.
        /// </summary>
        [Test]
        public async Task AnAuthorizationIsDeactivated_AndStaysSo()
        {

            using var client          = await ClientWithAccountAsync();
            await ObtainAsync(client);

            var authorizationURL      = (await AuthorizationsOfTheFirstOrderAsync(client)).Single();

            Assert.That((await client.GetAuthorizationAsync(authorizationURL)).Status, Is.EqualTo("valid"), "won by the issuance");

            var deactivated           = await client.DeactivateAuthorizationAsync(authorizationURL);
            var readAgain             = await client.GetAuthorizationAsync(authorizationURL);

            Assert.That(deactivated.Status,          Is.EqualTo("deactivated"));
            Assert.That(deactivated.URL,             Is.EqualTo(authorizationURL));
            Assert.That(deactivated.Identifier.Value, Is.EqualTo("www.example.org"));
            Assert.That(readAgain.Status,            Is.EqualTo("deactivated"));

            // Once deactivated, never anything else again: a second time is refused.
            var refused = await Assert.ThrowsAsync<ACMEException>(() => client.DeactivateAuthorizationAsync(authorizationURL));
            Assert.That(refused!.Problem?.ShortType, Is.EqualTo("malformed"));

        }

        #endregion

        #region APendingAuthorizationDeactivated_TakesItsOrderWithIt()

        /// <summary>
        /// RFC 8555, section 7.1.6: an order with a deactivated authorization
        /// can no longer become ready - it is invalid.
        /// </summary>
        [Test]
        public async Task APendingAuthorizationDeactivated_TakesItsOrderWithIt()
        {

            using var client  = await ClientWithAccountAsync();

            var order         = await client.NewOrderAsync([ ACMEIdentifier.From("www.example.org") ]);
            var deactivated   = await client.DeactivateAuthorizationAsync(order.Authorizations.Single());

            Assert.That(deactivated.Status,                             Is.EqualTo("deactivated"));
            Assert.That((await client.GetOrderAsync(order.URL)).Status, Is.EqualTo("invalid"));

        }

        #endregion

        #region AnotherAccountsAuthorizationIsNotDeactivated()

        [Test]
        public async Task AnotherAccountsAuthorizationIsNotDeactivated()
        {

            using var owner     = await ClientWithAccountAsync();
            using var stranger  = await ClientWithAccountAsync();

            var order           = await owner.NewOrderAsync([ ACMEIdentifier.From("www.example.org") ]);
            var refused         = await Assert.ThrowsAsync<ACMEException>(() => stranger.DeactivateAuthorizationAsync(order.Authorizations.Single()));

            Assert.That(refused!.Problem?.ShortType,                                                Is.EqualTo("unauthorized"));
            Assert.That((await owner.GetAuthorizationAsync(order.Authorizations.Single())).Status,  Is.EqualTo("pending"));

        }

        #endregion


        #region ACertificateIsRevokedByItsOwnKey_WithoutAnyAccount(KeyType, Algorithm)

        /// <summary>
        /// RFC 8555, section 7.6: whoever holds a certificate's key revokes it -
        /// a client without any account, the request signed by that key, which
        /// it carries as its "jwk", with the algorithm the key takes.
        /// </summary>
        [TestCase(ACMEKeyType.ECDSA_P256, "ES256")]
        [TestCase(ACMEKeyType.ECDSA_P384, "ES384")]
        [TestCase(ACMEKeyType.RSA_2048,   "RS256")]
        public async Task ACertificateIsRevokedByItsOwnKey_WithoutAnyAccount(ACMEKeyType  KeyType,
                                                                             String       Algorithm)
        {

            using var owner       = await ClientWithAccountAsync();
            var certificate       = await ObtainAsync(owner, KeyType);

            using var keyHolder   = NewClient();

            await keyHolder.RevokeCertificateByItsKeyAsync(certificate.Certificate, Reason: 1);

            Assert.That(keyHolder.AccountURL,                                Is.Null, "no account was opened for it");
            Assert.That(ca!.Revoked[certificate.Certificate.SerialNumber],   Is.EqualTo(((Int32?) 1, Algorithm)));

        }

        #endregion

        #region AKeyKeptApartRevokesAsWell()

        /// <summary>
        /// The key from privkey.pem, the certificate from fullchain.pem: as a
        /// certificate kept by certbot is at hand.
        /// </summary>
        [Test]
        public async Task AKeyKeptApartRevokesAsWell()
        {

            using var owner         = await ClientWithAccountAsync();
            var certificate         = await ObtainAsync(owner);

            using var withoutKey    = X509Certificate2.CreateFromPem(certificate.Certificate.ExportCertificatePem());
            using var key           = ECDsa.Create();
            key.ImportFromPem(certificate.PrivateKeyPem);

            Assert.That(withoutKey.HasPrivateKey, Is.False);

            using var keyHolder     = NewClient();
            await keyHolder.RevokeCertificateByItsKeyAsync(withoutKey, key);

            Assert.That(ca!.Revoked[certificate.Certificate.SerialNumber], Is.EqualTo(((Int32?) null, "ES256")));

        }

        #endregion

        #region AKeyThatIsNotTheCertificatesIsRefused_BeforeAnythingIsSent()

        [Test]
        public async Task AKeyThatIsNotTheCertificatesIsRefused_BeforeAnythingIsSent()
        {

            using var owner         = await ClientWithAccountAsync();
            var certificate         = await ObtainAsync(owner);

            using var withoutKey    = X509Certificate2.CreateFromPem(certificate.Certificate.ExportCertificatePem());
            using var otherKey      = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var keyHolder     = NewClient();

            await Assert.ThrowsAsync<ArgumentException>(() => keyHolder.RevokeCertificateByItsKeyAsync(withoutKey, otherKey));
            await Assert.ThrowsAsync<ArgumentException>(() => keyHolder.RevokeCertificateByItsKeyAsync(withoutKey), "no key at all");

            Assert.That(ca!.Revoked, Is.Empty);

        }

        #endregion

        #region ACertificateIsRevokedByItsAccount_AndNotByAnother()

        /// <summary>
        /// RFC 8555, section 7.6, the other way: by the account that ordered
        /// it - which another account is not - signed by its "kid".
        /// </summary>
        [Test]
        public async Task ACertificateIsRevokedByItsAccount_AndNotByAnother()
        {

            using var owner     = await ClientWithAccountAsync();
            using var stranger  = await ClientWithAccountAsync();
            var certificate     = await ObtainAsync(owner);

            var refused         = await Assert.ThrowsAsync<ACMEException>(() => stranger.RevokeCertificateAsync(certificate.Certificate));
            Assert.That(refused!.Problem?.ShortType, Is.EqualTo("unauthorized"));
            Assert.That(ca!.Revoked,                 Is.Empty);

            await owner.RevokeCertificateAsync(certificate.Certificate, Reason: 4);

            Assert.That(ca.Revoked[certificate.Certificate.SerialNumber], Is.EqualTo(((Int32?) 4, "account")));

            var again           = await Assert.ThrowsAsync<ACMEException>(() => owner.RevokeCertificateByItsKeyAsync(certificate.Certificate));
            Assert.That(again!.Problem?.ShortType,   Is.EqualTo("alreadyRevoked"));

        }

        #endregion


        #region WithoutAPreference_TheDefaultChainIsTaken_AndTheOthersAreTold()

        /// <summary>
        /// RFC 8555, section 7.4.2: the server's "alternate" links are
        /// followed, each of the other chains fetched once and kept beside the
        /// certificate - and the default chain is the one it comes with.
        /// </summary>
        [Test]
        public async Task WithoutAPreference_TheDefaultChainIsTaken_AndTheOthersAreTold()
        {

            ca!.AlternateChains = 2;

            using var client    = await ClientWithAccountAsync();
            var certificate     = await ObtainAsync(client);

            Assert.That(ACMEClient.TopIssuer(certificate.FullChainPem),                Is.EqualTo(DefaultRoot));
            Assert.That(certificate.AlternateChains.Select(ACMEClient.TopIssuer),      Is.EqualTo(new[] { "Hermod Test ACME Alternate Root 1", "Hermod Test ACME Alternate Root 2" }));
            Assert.That(ca.AlternatesAsked,                                             Has.Count.EqualTo(2), "each once - the links of an alternate back to the others not followed");

        }

        #endregion

        #region APreferredChainIsTaken_WithTheCertificatesKey()

        /// <summary>
        /// The chain whose topmost certificate is issued by the preferred name -
        /// matched without regard to case - is the certificate's chain, with its
        /// key; the default one is among the others then.
        /// </summary>
        [Test]
        public async Task APreferredChainIsTaken_WithTheCertificatesKey()
        {

            ca!.AlternateChains = 2;

            using var client    = await ClientWithAccountAsync();
            var certificate     = await ObtainAsync(client, PreferredChain: "hermod test ACME alternate root 2");

            Assert.That(ACMEClient.TopIssuer(certificate.FullChainPem),                Is.EqualTo("Hermod Test ACME Alternate Root 2"));
            Assert.That(certificate.Chain.Certificate.HasPrivateKey,                    Is.True);
            Assert.That(certificate.Chain.Intermediates.Single().Issuer,                Is.EqualTo("CN=Hermod Test ACME Alternate Root 2"));
            Assert.That(certificate.AlternateChains.Select(ACMEClient.TopIssuer),      Is.EqualTo(new[] { DefaultRoot, "Hermod Test ACME Alternate Root 1" }));

        }

        #endregion

        #region APreferenceNoChainMeets_LeavesTheDefault()

        [Test]
        public async Task APreferenceNoChainMeets_LeavesTheDefault()
        {

            ca!.AlternateChains = 1;

            using var client    = await ClientWithAccountAsync();
            var certificate     = await ObtainAsync(client, PreferredChain: "ISRG Root X1");

            Assert.That(ACMEClient.TopIssuer(certificate.FullChainPem),  Is.EqualTo(DefaultRoot));
            Assert.That(certificate.AlternateChains,                     Has.Count.EqualTo(1));

        }

        #endregion

        #region AnAlternateThatCannotBeFetchedIsLeftOut_TheCertificateIsNot()

        /// <summary>
        /// The certificate is issued already, and its key exists in the client
        /// only: an alternate chain refused does not fail the issuance.
        /// </summary>
        [Test]
        public async Task AnAlternateThatCannotBeFetchedIsLeftOut_TheCertificateIsNot()
        {

            ca!.AlternateChains        = 1;
            ca.RefuseAlternateChains   = true;

            using var client           = await ClientWithAccountAsync();
            var certificate            = await ObtainAsync(client, PreferredChain: "Hermod Test ACME Alternate Root 1");

            Assert.That(ca.AlternatesAsked,                              Has.Count.EqualTo(1));
            Assert.That(ACMEClient.TopIssuer(certificate.FullChainPem),  Is.EqualTo(DefaultRoot));
            Assert.That(certificate.AlternateChains,                     Is.Empty);

        }

        #endregion

        #region AnAlternateOfAnotherCertificateIsLeftOut()

        /// <summary>
        /// An "alternate" chain that begins with another certificate is no
        /// chain of this one, whatever its issuer - not even where it is the
        /// preferred one.
        /// </summary>
        [Test]
        public async Task AnAlternateOfAnotherCertificateIsLeftOut()
        {

            ca!.AlternateChains                = 1;
            ca.AlternateOfAnotherCertificate   = true;

            using var client                   = await ClientWithAccountAsync();
            var certificate                    = await ObtainAsync(client, PreferredChain: "Hermod Test ACME Alternate Root 1");

            Assert.That(ACMEClient.TopIssuer(certificate.FullChainPem),  Is.EqualTo(DefaultRoot));
            Assert.That(certificate.AlternateChains,                     Is.Empty);

        }

        #endregion

        #region TopIssuerReadsTheTopmostCertificate()

        [Test]
        public void TopIssuerReadsTheTopmostCertificate()
        {

            using var key   = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var named = new CertificateRequest("CN=Leaf", key, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));
            using var bare  = new CertificateRequest("O=No Common Name", key, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));

            Assert.That(ACMEClient.TopIssuer(named.ExportCertificatePem()),                                   Is.EqualTo("Leaf"));
            Assert.That(ACMEClient.TopIssuer(bare.ExportCertificatePem() + "\n" + named.ExportCertificatePem()), Is.EqualTo("Leaf"), "the last one counts");
            Assert.That(ACMEClient.TopIssuer(""),                                                             Is.Null);

        }

        #endregion

    }

}
