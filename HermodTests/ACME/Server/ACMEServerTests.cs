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

using System.Collections.Concurrent;
using System.Security.Cryptography.X509Certificates;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.ACME;
using org.GraphDefined.Vanaheimr.Hermod.ACME.Server;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.ACME.Server
{

    /// <summary>
    /// Hermod's ACME server, with an issuer of the tests, against Hermod's
    /// own ACME client: what the server asks of its issuer - to check a
    /// profile, to sign, to deliver the chain, to revoke, to find a
    /// certificate again by its serial number - and what it makes of the
    /// answers. What the server checks of a client is the
    /// PKIConformanceTests' (OpenChargingCloud/PKIConformanceTests), which
    /// run against it as against the PKI.
    /// </summary>
    [TestFixture]
    public class ACMEServerTests
    {

        #region Data

        private String                     directory  = "";
        private TestACMEIssuer?            issuer;
        private ACMEState?                 state;
        private ACMEValidator?             validator;
        private ACMEServer?                server;
        private HTTPServer?                httpServer;
        private HTTPServer?                port80;
        private HTTP01ChallengeResponder?  http01;

        /// <summary>The zone dns-01 is written to and looked into: name to values.</summary>
        private readonly ConcurrentDictionary<String, ConcurrentDictionary<String, Byte>> zone = new (StringComparer.OrdinalIgnoreCase);

        #endregion

        #region Setup / Teardown

        [SetUp]
        public void SetUp()
        {

            directory = Path.Combine(Path.GetTempPath(), "hermod-acme-server-" + Guid.NewGuid().ToString("N")[..12]);
            Directory.CreateDirectory(directory);

            zone.Clear();

            port80     = new HTTPServer(IPAddress: IPv4Address.Localhost, TCPPort: IPPort.Zero, AutoStart: true);
            http01     = new HTTP01ChallengeResponder();
            http01.RegisterAt(port80);

            issuer     = new TestACMEIssuer();
            state      = new ACMEState(Path.Combine(directory, "accounts.json"));
            validator  = new ACMEValidator(new DNSClient(SearchForIPv4DNSServers: false, SearchForIPv6DNSServers: false)) {
                             LookupTXT = (name, _) => Task.FromResult<IReadOnlyList<String>>(zone.TryGetValue(name, out var values) ? [ .. values.Keys ] : [])
                         };

            server     = new ACMEServer(issuer, state, validator, SettingsOf(new JObject()));

            httpServer = new HTTPServer(IPAddress: IPv4Address.Localhost, TCPPort: IPPort.Zero, AutoStart: true);
            server.AttachTo(httpServer);

        }

        [TearDown]
        public async Task TearDown()
        {

            if (httpServer is not null)
                await httpServer.DisposeAsync();

            if (port80 is not null)
                await port80.DisposeAsync();

            validator?.Dispose();
            issuer?.Dispose();

            try
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, recursive: true);
            }
            catch (Exception)
            { }

        }

        #endregion

        #region (helpers)

        /// <summary>
        /// Settings of the server: signed by the issuer of the tests as a
        /// server's certificate, http-01 asked on the "port 80" of the test -
        /// and whatever else the given JSON says.
        /// </summary>
        private ACMEServerSettings SettingsOf(JObject More)
        {

            var json = new JObject(new JProperty("issuer",      "test"),
                                   new JProperty("http01Port",  port80!.TCPPort.ToUInt16()));

            json.Merge(More);

            Assert.That(ACMEServerSettings.TryParse(json, out var settings, out var error, issuer), Is.True, error);

            return settings!;

        }

        private Uri DirectoryURL
            => new ($"http://127.0.0.1:{httpServer!.TCPPort.ToUInt16()}/acme/directory");

        private ACMEClient NewClient()

            => new (DirectoryURL,
                    ACMEAccountKey.Generate(),
                    PollInterval:  TimeSpan.FromMilliseconds(100),
                    PollTimeout:   TimeSpan.FromSeconds(20));

        private DNS01ChallengeResponder DNS01()

            => new (Publish:   (name, value, ct) => {
                                   zone.GetOrAdd(name.TrimEnd('.'), _ => new ConcurrentDictionary<String, Byte>())[value] = 0;
                                   return Task.CompletedTask;
                               },
                    Withdraw:  (name, value, ct) => {
                                   if (zone.TryGetValue(name.TrimEnd('.'), out var values))
                                       values.TryRemove(value, out _);
                                   return Task.CompletedTask;
                               });

        #endregion


        #region AnAddressIsProvenByHTTP01_AndSignedByTheIssuer()

        [Test]
        public async Task AnAddressIsProvenByHTTP01_AndSignedByTheIssuer()
        {

            using var client  = NewClient();
            var account       = await client.CreateAccountAsync(["admin@example.org"]);
            var certificate   = await client.ObtainCertificateAsync(["127.0.0.1"], [ http01! ]);

            Assert.That(certificate.Certificate.Issuer,                     Is.EqualTo($"CN={TestACMEIssuer.RootName}"));
            Assert.That(certificate.FullChainPem,                           Does.Contain(issuer!.Root.ExportCertificatePem().Trim()), "the chain is the issuer's");

            var id = TestACMEIssuer.IdOf(certificate.Certificate);

            Assert.That(issuer.Get(id),                                     Is.Not.Null);
            Assert.That(issuer.SignedForOf(id),                             Does.StartWith("ACME account "));
            Assert.That(issuer.SignedAs.Single().Profile,                   Is.EqualTo("server"), "as the settings say");
            Assert.That(state!.IssuedFor(state.Accounts().Single().Id).Single().CertificateId, Is.EqualTo(id), "the server remembers whose it is");

        }

        #endregion

        #region AWildcardIsProvenByDNS01_AsANamedProfile()

        [Test]
        public async Task AWildcardIsProvenByDNS01_AsANamedProfile()
        {

            server!.Settings  = SettingsOf(new JObject(new JProperty("profiles", new JObject(
                                    new JProperty("shortlived", new JObject(new JProperty("issuer",     "TEST"),
                                                                            new JProperty("profile",    "client"),
                                                                            new JProperty("validDays",  7)))))));

            Assert.That(server.Settings.Profiles["shortlived"].Issuer, Is.EqualTo("test"), "in the issuer's own words");

            using var client  = NewClient();
            await client.CreateAccountAsync();
            var certificate   = await client.ObtainCertificateAsync(["*.example.org"], [ DNS01() ], Profile: "shortlived");

            Assert.That(issuer!.SignedAs.Single(), Is.EqualTo(new ACMEServerProfile("test", "client", 7)));
            Assert.That((certificate.Certificate.NotAfter - certificate.Certificate.NotBefore).TotalDays, Is.EqualTo(7).Within(0.1));
            Assert.That(certificate.Certificate.GetNameInfo(X509NameType.DnsName, false), Is.EqualTo("*.example.org"));

        }

        #endregion

        #region AProfileTheIssuerDoesNotSign_IsNoSetting()

        [Test]
        public void AProfileTheIssuerDoesNotSign_IsNoSetting()
        {

            Assert.That(ACMEServerSettings.TryParse(new JObject(new JProperty("issuer", "another")), out _, out var error, issuer), Is.False);
            Assert.That(error, Does.Contain("\"test\""));

            Assert.That(ACMEServerSettings.TryParse(new JObject(new JProperty("issuer", "test"), new JProperty("profile", "ca")), out _, out error, issuer), Is.False);

            Assert.That(ACMEServerSettings.TryParse(new JObject(new JProperty("profiles", new JObject(new JProperty("x", new JObject(new JProperty("issuer", "another")))))),
                                                    out _, out error, issuer), Is.False);
            Assert.That(error, Does.Contain("the profile 'x'"));

            // Without an issuer, the server's own words alone are looked at.
            Assert.That(ACMEServerSettings.TryParse(new JObject(new JProperty("issuer", "another")), out var settings, out error), Is.True, error);
            Assert.That(settings!.Default!.Issuer, Is.EqualTo("another"));

        }

        #endregion

        #region AnIssuerThatSignsNothingNow_IsAServerInternalProblem()

        [Test]
        public async Task AnIssuerThatSignsNothingNow_IsAServerInternalProblem()
        {

            issuer!.SignsNothing = "Its CA expired.";

            using var client = NewClient();
            await client.CreateAccountAsync();

            var e = await Assert.ThrowsAsync<ACMEException>(() => client.ObtainCertificateAsync(["127.0.0.1"], [ http01! ]));

            Assert.That(e!.Problem?.ShortType, Is.EqualTo("serverInternal"));
            Assert.That(e.Problem?.Detail,     Does.Contain("Its CA expired."));
            Assert.That(issuer.SignedAs,       Is.Empty, "it was not asked to sign");

        }

        #endregion

        #region ACSRTheIssuerRefuses_IsBadCSR_AndOneItCouldNotKeep_ServerInternal()

        [Test]
        public async Task ACSRTheIssuerRefuses_IsBadCSR_AndOneItCouldNotKeep_ServerInternal()
        {

            using var client = NewClient();
            await client.CreateAccountAsync();

            issuer!.RefusesCSRs = "Not this key.";

            var e = await Assert.ThrowsAsync<ACMEException>(() => client.ObtainCertificateAsync(["127.0.0.1"], [ http01! ]));
            Assert.That(e!.Problem?.ShortType, Is.EqualTo("badCSR"));
            Assert.That(e.Problem?.Detail,     Does.Contain("Not this key."));

            issuer.RefusesCSRs = null;
            issuer.DiskFull    = true;

            e = await Assert.ThrowsAsync<ACMEException>(() => client.ObtainCertificateAsync(["127.0.0.1"], [ http01! ]));
            Assert.That(e!.Problem?.ShortType, Is.EqualTo("serverInternal"));

            Assert.That(state!.IssuedFor(state.Accounts().Single().Id), Is.Empty);

        }

        #endregion

        #region ACertificateIsRevokedByTheIssuer_Once()

        [Test]
        public async Task ACertificateIsRevokedByTheIssuer_Once()
        {

            using var client  = NewClient();
            await client.CreateAccountAsync();
            var certificate   = await client.ObtainCertificateAsync(["127.0.0.1"], [ http01! ]);
            var id            = TestACMEIssuer.IdOf(certificate.Certificate);

            await client.RevokeCertificateAsync(certificate.Certificate, Reason: 4);

            Assert.That(issuer!.ReasonOf(id),   Is.EqualTo(4));
            Assert.That(issuer.Get(id)!.RevokedAt, Is.Not.Null);

            var e = await Assert.ThrowsAsync<ACMEException>(() => client.RevokeCertificateAsync(certificate.Certificate, Reason: 1));
            Assert.That(e!.Problem?.ShortType,  Is.EqualTo("alreadyRevoked"));
            Assert.That(issuer.ReasonOf(id),    Is.EqualTo(4));

        }

        #endregion

        #region TheRenewalInformation_IsOfTheCertificateTheIssuerFinds()

        [Test]
        public async Task TheRenewalInformation_IsOfTheCertificateTheIssuerFinds()
        {

            using var client  = NewClient();
            await client.CreateAccountAsync();
            var certificate   = await client.ObtainCertificateAsync(["127.0.0.1"], [ http01! ]);

            var info          = await client.GetRenewalInfoAsync(certificate.Certificate);

            Assert.That(info,            Is.Not.Null);
            Assert.That(info!.Start,     Is.GreaterThan(new DateTimeOffset(certificate.Certificate.NotBefore.ToUniversalTime())));
            Assert.That(info.End,        Is.LessThanOrEqualTo(new DateTimeOffset(certificate.Certificate.NotAfter.ToUniversalTime())));

        }

        #endregion

        #region AnAccountTheOperatorDeactivated_SignsNothingMore_AndStaysSo()

        /// <summary>
        /// The operator's deactivation (ACMEState.TryDeactivate) is RFC 8555,
        /// section 7.3.6's: the account is refused from then on, also after a
        /// restart, and is not deactivated twice.
        /// </summary>
        [Test]
        public async Task AnAccountTheOperatorDeactivated_SignsNothingMore_AndStaysSo()
        {

            using var client  = NewClient();
            await client.CreateAccountAsync();

            var account       = state!.Accounts().Single();

            Assert.That(state.TryDeactivate(account, out var error),   Is.True, error);
            Assert.That(account.Status,                                Is.EqualTo("deactivated"));
            Assert.That(state.TryDeactivate(account, out error),       Is.False);
            Assert.That(error,                                         Does.Contain("deactivated already"));

            var e = await Assert.ThrowsAsync<ACMEException>(() => client.NewOrderAsync([ Hermod.ACME.ACMEIdentifier.From("127.0.0.1") ]));
            Assert.That(e!.Problem?.ShortType,                         Is.EqualTo("unauthorized"));

            var again = new ACMEState(state.File);
            Assert.That(again.Account(account.Id)?.Status,             Is.EqualTo("deactivated"), "kept in the file");

        }

        #endregion

        #region WhatIsKept_IsReadAgain_InACultureOfTheDayFirst(Culture)

        /// <summary>
        /// The dates of the state file are read as they were written, in ISO
        /// 8601 with their offset, whatever the culture of the process: on the
        /// 13th, a day that is no month, an account, the key of a binding and
        /// the record of a certificate are all there after a restart, of the
        /// time they were kept at. Read by the culture's reading, they were
        /// left out on the 13th to the 31st (RFC 8555, section 7.3.1: an
        /// account registered is found by its key).
        /// </summary>
        [TestCase("de-DE")]
        [TestCase("en-GB")]
        public async Task WhatIsKept_IsReadAgain_InACultureOfTheDayFirst(String Culture)
        {

            System.Globalization.CultureInfo culture;

            try
            {
                culture = System.Globalization.CultureInfo.GetCultureInfo(Culture);
            }
            catch (System.Globalization.CultureNotFoundException)
            {
                Assert.Ignore($"the culture {Culture} is not here: .NET runs without the cultures of ICU");
                return;
            }

            const String when  = "2026-12-13T12:00:00.0000000+01:00";

            using var client   = NewClient();
            await client.CreateAccountAsync();

            var accountId      = state!.Accounts().Single().Id;
            var file           = state.File;

            // What the server wrote, of the 13th: the account's date set so,
            // a key of a binding and the record of a certificate beside it.
            var kept           = JObject.Parse(File.ReadAllText(file));

            ((JObject) ((JArray) kept["accounts"]!)[0])["createdAt"] = when;

            kept["externalAccountKeys"] = new JArray(new JObject(
                                              new JProperty("kid",          "kid-13"),
                                              new JProperty("hmacKey",      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
                                              new JProperty("createdAt",    when),
                                              new JProperty("createdBy",    "operator")));

            kept["certificates"]        = new JArray(new JObject(
                                              new JProperty("certificate",  "c13"),
                                              new JProperty("account",      accountId),
                                              new JProperty("issuedAt",     when)));

            File.WriteAllText(file, kept.ToString());

            var before = System.Globalization.CultureInfo.CurrentCulture;

            try
            {

                System.Globalization.CultureInfo.CurrentCulture = culture;

                var read = new ACMEState(file);
                var at   = DateTimeOffset.Parse(when, System.Globalization.CultureInfo.InvariantCulture);

                Assert.Multiple(() => {
                    Assert.That(read.LoadError,                                   Is.Null);
                    Assert.That(read.Account(accountId)?.CreatedAt,                   Is.EqualTo(at), "the account");
                    Assert.That(read.Account(accountId)?.CreatedAt.Offset,            Is.EqualTo(TimeSpan.FromHours(1)), "the account's offset");
                    Assert.That(read.ExternalAccountKeys().SingleOrDefault()?.CreatedAt, Is.EqualTo(at), "the key of a binding");
                    Assert.That(read.Issued("c13")?.IssuedAt,                     Is.EqualTo(at), "the certificate");
                });

            }
            finally
            {
                System.Globalization.CultureInfo.CurrentCulture = before;
            }

        }

        #endregion

        #region TheWebsiteOfTheMeta_IsAStringOrNotThere()

        /// <summary>
        /// RFC 8555, section 7.1.1: "website" of the directory's "meta" is a
        /// string, and optional - not there where the server has none, never
        /// null.
        /// </summary>
        [Test]
        public async Task TheWebsiteOfTheMeta_IsAStringOrNotThere()
        {

            using var http   = new HttpClient();

            var without      = JObject.Parse(await http.GetStringAsync(DirectoryURL))["meta"] as JObject;

            server!.Website  = "https://ca.example.org/";

            var with         = JObject.Parse(await http.GetStringAsync(DirectoryURL))["meta"] as JObject;

            Assert.That(without,                               Is.Not.Null);
            Assert.That(without!.ContainsKey("website"),      Is.False, without.ToString());
            Assert.That(with?["website"]?.Type,               Is.EqualTo(JTokenType.String));
            Assert.That(with!["website"]!.Value<String>(),    Is.EqualTo("https://ca.example.org/"));

        }

        #endregion

        #region WithoutAnythingToSign_TheDirectoryIsNotFound()

        [Test]
        public async Task WithoutAnythingToSign_TheDirectoryIsNotFound()
        {

            server!.Settings = ACMEServerSettings.None;

            using var http   = new HttpClient();
            var response     = await http.GetAsync(DirectoryURL);

            Assert.That((Int32) response.StatusCode,          Is.EqualTo(404));
            Assert.That(response.Content.Headers.ContentType?.MediaType, Is.EqualTo("application/problem+json"));

        }

        #endregion

    }

}
