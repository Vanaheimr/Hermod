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

using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.ACME;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.ACME
{

    /// <summary>
    /// What an account can do after it is opened (RFC 8555, sections 7.3.2,
    /// 7.3.5, 7.3.6 and 7.1.2.1): new contacts, another key, deactivation, and
    /// the list of its orders - against <see cref="TestACMEServer"/>.
    /// </summary>
    [TestFixture]
    public class ACMEAccountManagementTests
    {

        #region Data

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

        #region (private) NewClient(Key = null, AccountURL = null)

        private ACMEClient NewClient(ACMEAccountKey?  Key         = null,
                                     Uri?             AccountURL  = null)

            => new (ca!.DirectoryURL,
                    Key ?? ACMEAccountKey.Generate(),
                    AccountURL:    AccountURL,
                    PollInterval:  TimeSpan.FromMilliseconds(100),
                    PollTimeout:   TestACMEServer.PollTimeout);

        private async Task<ACMEClient> ClientWithAccountAsync(ACMEAccountKey? Key = null)
        {
            var client = NewClient(Key);
            await client.CreateAccountAsync(["admin@example.org"], TermsOfServiceAgreed: true);
            return client;
        }

        #endregion


        #region TheContactsOfAnAccountAreReplaced_AllOfThem()

        /// <summary>
        /// RFC 8555, section 7.3.2: an update names the contacts the account is
        /// to have - an address without a scheme a "mailto:" one, as when it was
        /// opened - and none at all leaves it none.
        /// </summary>
        [Test]
        public async Task TheContactsOfAnAccountAreReplaced_AllOfThem()
        {

            using var client  = await ClientWithAccountAsync();

            var updated  = await client.UpdateAccountAsync(["ops@example.org", "mailto:boss@example.org"]);
            var read     = await client.GetAccountAsync();
            var none     = await client.UpdateAccountAsync([]);

            Assert.That(updated.Contacts,  Is.EqualTo(new[] { "mailto:ops@example.org", "mailto:boss@example.org" }));
            Assert.That(updated.URL,       Is.EqualTo(client.AccountURL));
            Assert.That(read.Contacts,     Is.EqualTo(updated.Contacts), "the server has them");
            Assert.That(none.Contacts,     Is.Empty);

        }

        #endregion

        #region AnUpdatedContactIsCheckedAsANewOneIs()

        /// <summary>
        /// RFC 8555, section 7.3: a "mailto:" with header fields is refused on
        /// an update as well, before it is sent.
        /// </summary>
        [Test]
        public async Task AnUpdatedContactIsCheckedAsANewOneIs()
        {

            using var client = await ClientWithAccountAsync();

            await Assert.ThrowsAsync<ArgumentException>(() => client.UpdateAccountAsync(["ops@example.org?subject=renewal"]));
            Assert.That((await client.GetAccountAsync()).Contacts, Is.EqualTo(new[] { "mailto:admin@example.org" }), "nothing was changed");

        }

        #endregion

        #region ADeactivatedAccountTakesNoFurtherRequests()

        /// <summary>
        /// RFC 8555, section 7.3.6: the account is "deactivated", and the server
        /// takes no request of its key any more - neither an order nor a new
        /// account.
        /// </summary>
        [Test]
        public async Task ADeactivatedAccountTakesNoFurtherRequests()
        {

            using var key     = ACMEAccountKey.Generate();
            using var client  = await ClientWithAccountAsync(key);

            var deactivated   = await client.DeactivateAccountAsync();

            Assert.That(deactivated.Status, Is.EqualTo("deactivated"));

            var order         = await Assert.ThrowsAsync<ACMEException>(() => client.NewOrderAsync([ACMEIdentifier.From("www.example.org")]));
            Assert.That(order!.Problem?.ShortType, Is.EqualTo("unauthorized"), order.Message);

            using var again   = NewClient(ACMEAccountKey.FromPem(key.ToPem()));
            var reopen        = await Assert.ThrowsAsync<ACMEException>(() => again.CreateAccountAsync(["admin@example.org"], TermsOfServiceAgreed: true));
            Assert.That(reopen!.Problem?.ShortType, Is.EqualTo("unauthorized"), reopen.Message);

        }

        #endregion

        #region TheKeyOfAnAccountIsRolledOver_AndTheNewOneOrdersCertificates()

        /// <summary>
        /// RFC 8555, section 7.3.5: after the change the account is the new
        /// key's - found by it, not by the old one - and the client signs with
        /// it, its key authorizations included: a certificate is issued.
        /// </summary>
        [Test]
        public async Task TheKeyOfAnAccountIsRolledOver_AndTheNewOneOrdersCertificates()
        {

            using var oldKey  = ACMEAccountKey.Generate();
            using var newKey  = ACMEAccountKey.Generate();
            using var client  = await ClientWithAccountAsync(oldKey);
            var url           = client.AccountURL;

            var account       = await client.ChangeKeyAsync(newKey);

            Assert.That(client.AccountKey,  Is.SameAs(newKey));
            Assert.That(account.URL,        Is.EqualTo(url), "the same account");
            Assert.That(account.Status,     Is.EqualTo("valid"));

            using (var byNewKey = NewClient(ACMEAccountKey.FromPem(newKey.ToPem())))
                Assert.That((await byNewKey.FindAccountAsync())?.URL, Is.EqualTo(url), "the new key finds it");

            using (var byOldKey = NewClient(ACMEAccountKey.FromPem(oldKey.ToPem())))
                Assert.That(await byOldKey.FindAccountAsync(), Is.Null, "the old key does not");

            var certificate   = await client.ObtainCertificateAsync(["www.example.org"], [http01!]);

            Assert.That(certificate.Certificate.GetNameInfo(X509NameType.DnsName, false), Is.EqualTo("www.example.org"));

        }

        #endregion

        #region AKeyChangeAnsweredWithoutABodyAsksForTheAccount()

        /// <summary>
        /// RFC 8555, section 7.3.5 says only "200 (OK)": an answer without the
        /// account is no failure, and the account is asked for - with the new key.
        /// </summary>
        [Test]
        public async Task AKeyChangeAnsweredWithoutABodyAsksForTheAccount()
        {

            ca!.KeyChangeWithoutBody = true;

            using var newKey  = ACMEAccountKey.Generate();
            using var client  = await ClientWithAccountAsync();

            var account       = await client.ChangeKeyAsync(newKey);

            Assert.That(account.URL,       Is.EqualTo(client.AccountURL));
            Assert.That(account.Contacts,  Is.EqualTo(new[] { "mailto:admin@example.org" }));

        }

        #endregion

        #region ANewKeyThatIsAnotherAccountsIsAConflict_AndTheOldKeyStays()

        /// <summary>
        /// RFC 8555, section 7.3.5: a new key that has an account already is a
        /// "conflict"; nothing changes, and the client keeps signing with the
        /// key the account still has.
        /// </summary>
        [Test]
        public async Task ANewKeyThatIsAnotherAccountsIsAConflict_AndTheOldKeyStays()
        {

            using var keyOfA  = ACMEAccountKey.Generate();
            using var keyOfB  = ACMEAccountKey.Generate();
            using var a       = await ClientWithAccountAsync(keyOfA);
            using var b       = await ClientWithAccountAsync(keyOfB);

            var conflict      = await Assert.ThrowsAsync<ACMEException>(() => a.ChangeKeyAsync(ACMEAccountKey.FromPem(keyOfB.ToPem())));

            Assert.That(conflict!.Problem?.ShortType,               Is.EqualTo("conflict"), conflict.Message);
            Assert.That(a.AccountKey,                               Is.SameAs(keyOfA));
            Assert.That((await a.GetAccountAsync()).Status,         Is.EqualTo("valid"), "still signed with the key the account has");

        }

        #endregion

        #region TheSameKeyAgainIsNoKeyChange()

        [Test]
        public async Task TheSameKeyAgainIsNoKeyChange()
        {

            using var key     = ACMEAccountKey.Generate();
            using var client  = await ClientWithAccountAsync(key);

            await Assert.ThrowsAsync<ArgumentException>(() => client.ChangeKeyAsync(ACMEAccountKey.FromPem(key.ToPem())));

        }

        #endregion

        #region NoKeyChangeWhereTheDirectoryNamesNone()

        [Test]
        public async Task NoKeyChangeWhereTheDirectoryNamesNone()
        {

            ca!.OfferKeyChange = false;

            using var newKey  = ACMEAccountKey.Generate();
            using var client  = await ClientWithAccountAsync();

            var refused       = await Assert.ThrowsAsync<ACMEException>(() => client.ChangeKeyAsync(newKey));

            Assert.That(refused!.Message,      Does.Contain("keyChange"));
            Assert.That(client.AccountKey,     Is.Not.SameAs(newKey));

        }

        #endregion

        #region TheOrdersOfAnAccountAreListed_PageByPage()

        /// <summary>
        /// RFC 8555, section 7.1.2.1: the list comes in pages, each linking to
        /// the next with a Link header field of the relation "next" - and all of
        /// them are read, in order.
        /// </summary>
        [Test]
        public async Task TheOrdersOfAnAccountAreListed_PageByPage()
        {

            ca!.OrdersPerPage = 2;

            using var client  = await ClientWithAccountAsync();
            var ordered       = new List<Uri>();

            for (var i = 0; i < 5; i++)
                ordered.Add((await client.NewOrderAsync([ACMEIdentifier.From($"www{i}.example.org")])).URL);

            using var other   = await ClientWithAccountAsync();
            await other.NewOrderAsync([ACMEIdentifier.From("other.example.org")]);

            var listed        = await client.GetOrdersAsync();

            Assert.That(listed,              Is.EqualTo(ordered), "all of them, and only the account's");
            Assert.That(ca.OrderPagesAsked,  Has.Count.EqualTo(3));

        }

        #endregion

        #region AClientGivenItsAccountURLFindsTheListOfOrders()

        /// <summary>
        /// A client made with the account URL has not seen the account: the
        /// list's URL is asked for first.
        /// </summary>
        [Test]
        public async Task AClientGivenItsAccountURLFindsTheListOfOrders()
        {

            using var key     = ACMEAccountKey.Generate();
            using var first   = await ClientWithAccountAsync(key);
            var order         = await first.NewOrderAsync([ACMEIdentifier.From("www.example.org")]);

            using var later   = NewClient(ACMEAccountKey.FromPem(key.ToPem()), first.AccountURL);

            Assert.That(await later.GetOrdersAsync(), Is.EqualTo(new[] { order.URL }));

        }

        #endregion

        #region AnEmptyListIsNoOrders()

        [Test]
        public async Task AnEmptyListIsNoOrders()
        {

            using var client = await ClientWithAccountAsync();

            Assert.That(await client.GetOrdersAsync(), Is.Empty);

        }

        #endregion


        #region LinkHeaderFieldsAreReadAsRFC8288HasThem()

        /// <summary>
        /// RFC 8288, section 3: several links to a field, commas inside a target
        /// or a quoted parameter, relation types without regard to case and
        /// several to a "rel", targets relative to the request, and only the
        /// first "rel" of a link.
        /// </summary>
        [Test]
        public void LinkHeaderFieldsAreReadAsRFC8288HasThem()
        {

            var base_  = new Uri("https://ca.example/acme/orders/1");
            var links  = ACMEClient.Links([
                             "<https://ca.example/acme/orders/1?cursor=a,b>; title=\"x, y\"; rel=\"NEXT\", </acme/issuer>;rel=\"up index\"",
                             "<https://ca.example/acme/chain/2>; rel=alternate; rel=next",
                             "no link at all"
                         ],
                         base_);

            Assert.That(links.Select(link => $"{link.Relation} {link.Target.AbsoluteUri}"),
                        Is.EqualTo(new[] {
                            "next https://ca.example/acme/orders/1?cursor=a,b",
                            "up https://ca.example/acme/issuer",
                            "index https://ca.example/acme/issuer",
                            "alternate https://ca.example/acme/chain/2"
                        }));

        }

        #endregion

    }

}
