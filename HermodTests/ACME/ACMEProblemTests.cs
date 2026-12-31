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

using System.Diagnostics;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.ACME;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.ACME
{

    /// <summary>
    /// Account keys of every algorithm, and what the client makes of a server
    /// that refuses (RFC 8555, sections 6.2, 6.6 and 7.3.3): another algorithm
    /// for an account still to be opened, changed terms of service said, and a
    /// short Retry-After of a busy server waited out - against
    /// <see cref="TestACMEServer"/>.
    /// </summary>
    [TestFixture]
    public class ACMEProblemTests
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

        #region (private) NewClient(...) / ClientWithAccountAsync(...) / ObtainAsync(...)

        private ACMEClient NewClient(ACMEAccountKey?  Key                = null,
                                     TimeSpan?        MaxRetryAfterWait  = null)

            => new (ca!.DirectoryURL,
                    Key ?? ACMEAccountKey.Generate(),
                    PollInterval:       TimeSpan.FromMilliseconds(100),
                    PollTimeout:        TestACMEServer.PollTimeout,
                    MaxRetryAfterWait:  MaxRetryAfterWait);

        private async Task<ACMEClient> ClientWithAccountAsync(ACMEAccountKey? Key = null, TimeSpan? MaxRetryAfterWait = null)
        {
            var client = NewClient(Key, MaxRetryAfterWait);
            await client.CreateAccountAsync(["admin@example.org"], TermsOfServiceAgreed: true);
            return client;
        }

        private Task<ACMECertificate> ObtainAsync(ACMEClient Client)

            => Client.ObtainCertificateAsync(["www.example.org"], [ http01! ]);

        #endregion


        #region AnAccountKeyOfEveryAlgorithm_OpensAnAccountAndOrders(Algorithm)

        /// <summary>
        /// An account key is ECDSA on P-256, P-384 or P-521, or RSA: each signs
        /// with its algorithm, each has its RFC 7638 thumbprint - which the
        /// server's http-01 check computes on its own - and each comes back the
        /// same out of its PEM.
        /// </summary>
        [TestCase("ES256")]
        [TestCase("ES384")]
        [TestCase("ES512")]
        [TestCase("RS256")]
        public async Task AnAccountKeyOfEveryAlgorithm_OpensAnAccountAndOrders(String Algorithm)
        {

            using var key       = ACMEAccountKey.Generate(Algorithm);
            using var again     = ACMEAccountKey.FromPem(key.ToPem());
            using var client    = await ClientWithAccountAsync(key);

            var certificate     = await ObtainAsync(client);

            Assert.That(key.Algorithm,            Is.EqualTo(Algorithm));
            Assert.That(again.Algorithm,          Is.EqualTo(Algorithm));
            Assert.That(again.Thumbprint,         Is.EqualTo(key.Thumbprint));
            Assert.That(ca!.NewAccountAlgorithms, Is.EqualTo(new[] { Algorithm }));
            Assert.That(certificate.Identifiers.Single().Value, Is.EqualTo("www.example.org"), "the key authorization of the http-01 answer checked out");

        }

        #endregion

        #region NoAccountKeyForAnAlgorithmItCannotSign()

        [Test]
        public void NoAccountKeyForAnAlgorithmItCannotSign()
        {
            Assert.Throws<ArgumentException>(() => ACMEAccountKey.Generate("HS256"));
            Assert.Throws<ArgumentException>(() => ACMEAccountKey.Generate("EdDSA"));
        }

        #endregion


        #region ARefusedAlgorithm_OpensTheAccountWithAKeyTheServerTakes()

        /// <summary>
        /// RFC 8555, section 6.2: badSignatureAlgorithm names the algorithms the
        /// server takes. No account exists for the refused key yet, so the client
        /// makes a key of the first of them it can sign with, opens the account
        /// with it - and says so, for the new key to be kept.
        /// </summary>
        [Test]
        public async Task ARefusedAlgorithm_OpensTheAccountWithAKeyTheServerTakes()
        {

            ca!.AccountAlgorithms = [ "EdDSA", "ES384", "RS256" ];

            using var givenKey  = ACMEAccountKey.Generate();
            using var client    = NewClient(givenKey);

            var changedTo       = new List<ACMEAccountKey>();
            client.OnAccountKeyChanged += changedTo.Add;

            var account         = await client.CreateAccountAsync(["admin@example.org"], TermsOfServiceAgreed: true);
            await ObtainAsync(client);

            Assert.That(account.Created,                Is.True);
            Assert.That(client.AccountKey.Algorithm,    Is.EqualTo("ES384"), "the first of the list it can sign with");
            Assert.That(changedTo,                      Is.EqualTo(new[] { client.AccountKey }));
            Assert.That(ca.NewAccountAlgorithms,        Is.EqualTo(new[] { "ES384" }), "the ES256 request was refused before it reached the account");
            Assert.That(givenKey.Sign([ 1, 2, 3 ]),     Is.Not.Empty, "the given key is the caller's, not disposed");

            // Kept as the event says, the new key finds the account again.
            using var restarted = NewClient(ACMEAccountKey.FromPem(changedTo[0].ToPem()));
            Assert.That((await restarted.FindAccountAsync())?.URL, Is.EqualTo(account.URL));

        }

        #endregion

        #region NoAlgorithmTheClientCanSign_LeavesTheKeyAndSaysWhich()

        [Test]
        public async Task NoAlgorithmTheClientCanSign_LeavesTheKeyAndSaysWhich()
        {

            ca!.AccountAlgorithms = [ "EdDSA" ];

            using var givenKey  = ACMEAccountKey.Generate();
            using var client    = NewClient(givenKey);

            var changed         = 0;
            client.OnAccountKeyChanged += _ => changed++;

            var refused         = await Assert.ThrowsAsync<ACMEException>(() => client.CreateAccountAsync(TermsOfServiceAgreed: true));

            Assert.That(refused!.Problem?.ShortType,   Is.EqualTo("badSignatureAlgorithm"));
            Assert.That(refused.Problem!.Algorithms,   Is.EqualTo(new[] { "EdDSA" }));
            Assert.That(refused.Message,               Does.Contain("EdDSA"));
            Assert.That(client.AccountKey,             Is.SameAs(givenKey));
            Assert.That(changed,                       Is.Zero);

        }

        #endregion

        #region TheKeyOfAnAccountThereIs_IsNotReplaced()

        /// <summary>
        /// An account opened already is its key: a server that refuses that
        /// key's algorithm later is answered with the refusal, not with another
        /// account behind the caller's back.
        /// </summary>
        [Test]
        public async Task TheKeyOfAnAccountThereIs_IsNotReplaced()
        {

            using var givenKey  = ACMEAccountKey.Generate();
            using var client    = await ClientWithAccountAsync(givenKey);

            ca!.AccountAlgorithms = [ "ES384" ];

            var refused         = await Assert.ThrowsAsync<ACMEException>(() => client.CreateAccountAsync(TermsOfServiceAgreed: true));
            var refusedOrder    = await Assert.ThrowsAsync<ACMEException>(() => ObtainAsync(client));

            Assert.That(refused!.Problem?.ShortType,       Is.EqualTo("badSignatureAlgorithm"));
            Assert.That(refusedOrder!.Problem?.Algorithms, Is.EqualTo(new[] { "ES384" }));
            Assert.That(client.AccountKey,                 Is.SameAs(givenKey));

        }

        #endregion

        #region AKeyChangeToAnotherAlgorithm_IsSaid()

        /// <summary>
        /// RFC 8555, section 7.3.5 between keys of two algorithms - the inner JWS
        /// RS256, the outer one ES256 - and the change is said as well.
        /// </summary>
        [Test]
        public async Task AKeyChangeToAnotherAlgorithm_IsSaid()
        {

            using var client  = await ClientWithAccountAsync();
            using var rsaKey  = ACMEAccountKey.Generate("RS256");

            var changedTo     = new List<ACMEAccountKey>();
            client.OnAccountKeyChanged += changedTo.Add;

            await client.ChangeKeyAsync(rsaKey);
            await ObtainAsync(client);

            Assert.That(changedTo,                  Is.EqualTo(new[] { rsaKey }));
            Assert.That(client.AccountKey.Algorithm, Is.EqualTo("RS256"));

        }

        #endregion


        #region ChangedTermsOfService_AreSaid_AndWhereToAgree()

        /// <summary>
        /// RFC 8555, section 7.3.3: a userActionRequired links to the new terms of
        /// service, and its "instance" is where the user agrees - both said, and
        /// both at hand.
        /// </summary>
        [Test]
        public async Task ChangedTermsOfService_AreSaid_AndWhereToAgree()
        {

            using var client          = await ClientWithAccountAsync();

            ca!.ChangedTermsOfService = "https://example.org/terms/v2";
            ca.AgreeAt                = "https://example.org/agree/v2";

            var refused               = await Assert.ThrowsAsync<ACMEException>(() => ObtainAsync(client));

            Assert.That(refused!.Problem?.ShortType,  Is.EqualTo("userActionRequired"));
            Assert.That(refused.TermsOfService,       Is.EqualTo(new Uri("https://example.org/terms/v2")));
            Assert.That(refused.Problem!.Instance,    Is.EqualTo(new Uri("https://example.org/agree/v2")));
            Assert.That(refused.Message,              Does.Contain("https://example.org/terms/v2").And.Contain("https://example.org/agree/v2"));

        }

        #endregion


        #region AShortRetryAfter_IsWaitedOut(Status)

        /// <summary>
        /// RFC 8555, section 6.6: a busy server - a 503, or a rate limit - that
        /// says to come back in a second is asked again after that second.
        /// </summary>
        [TestCase(503)]
        [TestCase(429)]
        public async Task AShortRetryAfter_IsWaitedOut(Int32 Status)
        {

            using var client  = await ClientWithAccountAsync();

            ca!.BusyStatus    = Status;
            ca.BusyRetryAfter = "1";
            ca.BusyAnswers    = 1;

            var stopwatch     = Stopwatch.StartNew();
            await ObtainAsync(client);

            Assert.That(ca.BusyRefused,       Is.EqualTo(1));
            Assert.That(stopwatch.Elapsed,    Is.GreaterThanOrEqualTo(TimeSpan.FromMilliseconds(900)), "the second was waited");

        }

        #endregion

        #region ALongRetryAfter_FailsTheRequest_AndSaysWhen()

        [Test]
        public async Task ALongRetryAfter_FailsTheRequest_AndSaysWhen()
        {

            using var client  = await ClientWithAccountAsync();

            ca!.BusyStatus    = 429;
            ca.BusyRetryAfter = "3600";
            ca.BusyAnswers    = 1;

            var refused       = await Assert.ThrowsAsync<ACMEException>(() => ObtainAsync(client));

            Assert.That(refused!.Problem?.ShortType,  Is.EqualTo("rateLimited"));
            Assert.That(refused.RetryAfter,           Is.EqualTo(TimeSpan.FromHours(1)).Within(TimeSpan.FromSeconds(5)));
            Assert.That(ca.BusyRefused,               Is.EqualTo(1));

        }

        #endregion

        #region NoRetryAfter_NoMaxRetryAfterWait_OrTooManyRefusals_FailTheRequest()

        /// <summary>
        /// Without a Retry-After there is nothing to wait for; with
        /// MaxRetryAfterWait zero the client never waits; and a server that
        /// stays busy is asked three times again, not forever.
        /// </summary>
        [Test]
        public async Task NoRetryAfter_NoMaxRetryAfterWait_OrTooManyRefusals_FailTheRequest()
        {

            using var client    = await ClientWithAccountAsync();
            using var impatient = await ClientWithAccountAsync(MaxRetryAfterWait: TimeSpan.Zero);

            ca!.BusyRetryAfter  = null;
            ca.BusyAnswers      = 1;
            await Assert.ThrowsAsync<ACMEException>(() => ObtainAsync(client));
            Assert.That(ca.BusyRefused, Is.EqualTo(1), "no Retry-After");

            ca.BusyRetryAfter   = "1";
            ca.BusyAnswers      = 1;
            await Assert.ThrowsAsync<ACMEException>(() => ObtainAsync(impatient));
            Assert.That(ca.BusyRefused, Is.EqualTo(2), "MaxRetryAfterWait zero");

            ca.BusyRetryAfter   = "0";
            ca.BusyAnswers      = 10;
            await Assert.ThrowsAsync<ACMEException>(() => ObtainAsync(client));
            Assert.That(ca.BusyRefused, Is.EqualTo(2 + 1 + 3), "the first refusal and three more");

        }

        #endregion

    }

}
