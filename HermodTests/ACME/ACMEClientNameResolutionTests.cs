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

using System.Net.Http;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.ACME;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.ACME
{

    /// <summary>
    /// The ACME client resolves the name of its server with Hermod's DNS
    /// client - the one given, or one that asks the machine's name servers -
    /// and never with the resolver of the operating system.
    /// </summary>
    [TestFixture]
    public class ACMEClientNameResolutionTests
    {

        #region Data

        private TestACMEServer? ca;

        #endregion

        #region Setup / Teardown

        [SetUp]
        public async Task SetUp()
        {
            ca = await TestACMEServer.StartAsync();
        }

        [TearDown]
        public async Task TearDown()
        {
            if (ca is not null)
                await ca.DisposeAsync();
        }

        #endregion

        #region (private) DirectoryAt(Host)

        /// <summary>
        /// The directory of the test server, at the given host instead of its address.
        /// </summary>
        private Uri DirectoryAt(String Host)

            => new UriBuilder(ca!.DirectoryURL) { Host = Host }.Uri;

        #endregion

        #region (private static) Loopback()

        /// <summary>
        /// A stand-in DNS client that names the loopback for every host.
        /// </summary>
        private static FakeDNSClient Loopback()
        {
            var dnsClient = new FakeDNSClient();
            dnsClient.IPv4Addresses.Add(IPv4Address.Localhost);
            return dnsClient;
        }

        #endregion


        #region TheServersName_IsResolvedByTheDNSClientGiven()

        [Test]
        public async Task TheServersName_IsResolvedByTheDNSClientGiven()
        {

            var dnsClient     = Loopback();
            using var key     = ACMEAccountKey.Generate();
            using var client  = new ACMEClient(DirectoryAt("ca.acme.test"), key, DNSClient: dnsClient);

            var directory     = await client.GetDirectoryAsync();

            Assert.That(directory.NewAccount,                                                     Is.Not.Null);
            Assert.That(dnsClient.QueriedNames.Select(name => name.FullName.TrimEnd('.')),       Does.Contain("ca.acme.test"));
            Assert.That(client.DNSClient,                                                         Is.SameAs(dnsClient));

            // The directory names the server by its address: the account is
            // opened there, and nothing else is looked up.
            var queries       = dnsClient.QueryCount;

            await client.CreateAccountAsync(TermsOfServiceAgreed: true);

            Assert.That(client.AccountURL,                                                        Is.Not.Null);
            Assert.That(dnsClient.QueryCount,                                                     Is.EqualTo(queries));

        }

        #endregion

        #region ANameTheDNSClientDoesNotKnow_IsNotAskedOfTheOperatingSystem()

        [Test]
        public async Task ANameTheDNSClientDoesNotKnow_IsNotAskedOfTheOperatingSystem()
        {

            // The DNS client knows no address for the name: that is the end of
            // it - a NameResolutionException, not the operating system's
            // SocketException of a name it looked up itself.
            var dnsClient     = new FakeDNSClient();
            using var key     = ACMEAccountKey.Generate();
            using var client  = new ACMEClient(DirectoryAt("ca.acme.test"), key, DNSClient: dnsClient);

            var failure       = await Assert.ThrowsAsync<HttpRequestException>(async () => await client.GetDirectoryAsync());

            Assert.That(failure!.InnerException,  Is.InstanceOf<NameResolutionException>(),  failure.ToString());
            Assert.That(dnsClient.QueryCount,     Is.GreaterThan(0));

        }

        #endregion

        #region AnAddressAndLocalhost_AskNoDNSClient()

        [TestCase("127.0.0.1")]
        [TestCase("localhost")]
        public async Task AnAddressAndLocalhost_AskNoDNSClient(String Host)
        {

            var dnsClient     = new FakeDNSClient();
            using var key     = ACMEAccountKey.Generate();
            using var client  = new ACMEClient(DirectoryAt(Host), key, DNSClient: dnsClient);

            await client.GetDirectoryAsync();

            Assert.That(dnsClient.QueryCount, Is.Zero);

        }

        #endregion

        #region WithoutADNSClient_TheMachinesNameServersAreAsked()

        [Test]
        public async Task WithoutADNSClient_TheMachinesNameServersAreAsked()
        {

            using var key     = ACMEAccountKey.Generate();
            using var client  = new ACMEClient(ca!.DirectoryURL, key);

            // An address needs no name server, and the default is no hindrance.
            await client.GetDirectoryAsync();

            var first         = client.DNSClient;

            Assert.That(first,             Is.InstanceOf<DNSClient>());
            Assert.That(client.DNSClient,  Is.SameAs(first), "one, made once");

        }

        #endregion

        #region AHandlerOfTheCallers_ConnectsByItself()

        [Test]
        public void AHandlerOfTheCallers_ConnectsByItself()
        {

            using var key      = ACMEAccountKey.Generate();
            using var handler  = new SocketsHttpHandler();
            using var client   = new ACMEClient(ca!.DirectoryURL, key, HTTPHandler: handler);

            Assert.That(client.DNSClient, Is.Null);

            Assert.That(() => new ACMEClient(ca.DirectoryURL, key, HTTPHandler: handler, DNSClient: new FakeDNSClient()),
                        Throws.ArgumentException.With.Property(nameof(ArgumentException.ParamName)).EqualTo("DNSClient"));

        }

        #endregion

        #region ADNSClientGiven_IsTheCallers()

        [Test]
        public async Task ADNSClientGiven_IsTheCallers()
        {

            var dnsClient     = Loopback();
            using var key     = ACMEAccountKey.Generate();

            using (var client = new ACMEClient(DirectoryAt("ca.acme.test"), key, DNSClient: dnsClient))
                await client.GetDirectoryAsync();

            Assert.That(dnsClient.DisposeCount, Is.Zero);

        }

        #endregion

    }

}
