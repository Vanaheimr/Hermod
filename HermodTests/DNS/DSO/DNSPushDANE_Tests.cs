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

using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using static org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DSO.DNSPushWatcher_Tests;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DSO
{

    /// <summary>
    /// DANE for the push servers a watcher looks for (RFC 8765 §7.2, RFC 7673): the zone
    /// example.test is DNSSEC-signed, its SRV record names push.example.test, and the TLSA
    /// records of _port._tcp.push.example.test name the certificate the push server must
    /// show.
    /// </summary>
    /// <remarks>
    /// The watcher's DNS client asks without the DNSSEC OK bit; the DANE resolver has a
    /// DNS client of its own, to the same name server, and the zone's key as its trust
    /// anchor.
    /// </remarks>
    [TestFixture]
    public class DNSPushDANE_Tests
    {

        #region Helpers

        private static readonly DomainName Zone = DomainName.Parse("example.test.");

        private sealed class Quiet : org.GraphDefined.Vanaheimr.Hermod.SMTP.ILogger
        {
            public void Log(org.GraphDefined.Vanaheimr.Hermod.SMTP.LogLevel level, String message) { }
        }

        private static TLSValidationResult Accept(DNSServerConfig Server, X509Certificate2? Certificate, X509Chain? Chain, SslPolicyErrors PolicyErrors)
            => TLSValidationResult.Success();

        private static TLSValidationResult Reject(DNSServerConfig Server, X509Certificate2? Certificate, X509Chain? Chain, SslPolicyErrors PolicyErrors)
            => TLSValidationResult.Failed("the validator says no");

        /// <summary>
        /// DANE-EE(3), the SubjectPublicKeyInfo, SHA-256: the push server's own key.
        /// </summary>
        private static TLSA PinOf(DNSServer Push, X509Certificate2 Certificate)

            => new (DomainName.ParseLenient($"_{TLSPort(Push)}._tcp.push.example.test."),
                    DNSQueryClasses.IN,
                    TimeSpan.FromMinutes(5),
                    (Byte) TLSA_CertificateUsage.DANE_EE,
                    (Byte) TLSA_Selector.SubjectPublicKeyInfo,
                    (Byte) TLSA_MatchingType.SHA256,
                    SHA256.HashData(Certificate.PublicKey.ExportSubjectPublicKeyInfo()));

        private sealed class Setup : IAsyncDisposable
        {

            public required InMemoryDNSZone   NameZone     { get; init; }
            public required DNSServer         Names        { get; init; }
            public required DNSServer         Push         { get; init; }
            public required X509Certificate2  Certificate  { get; init; }
            public required DNSSECSigningKey  Key          { get; init; }
            public required DNSClient         Resolver     { get; init; }
            public required DNSClient         DANEClient   { get; init; }

            public DaneResolver DANE(DS? TrustAnchor = null)
                => new (DANEClient, new Quiet(), new DNSSECValidator(DANEClient, [ TrustAnchor ?? Key.DelegationSigner() ]));

            public async ValueTask DisposeAsync()
            {
                await Resolver.  DisposeAsync();
                await DANEClient.DisposeAsync();
                await Push. Stop();
                await Names.Stop();
                Certificate.Dispose();
                Key.Dispose();
            }

        }

        /// <summary>
        /// A name server for example.test - signed, unless told otherwise - with the SRV
        /// record of a push server over TLS, its address, and the TLSA records given.
        /// </summary>
        private static async Task<Setup> Start(Func<DNSServer, X509Certificate2, IEnumerable<TLSA>>?  TLSA   = null,
                                               Boolean                                                 Sign   = true)
        {

            var certificate = CertificateFor("push.example.test");
            var nameZone    = NewZone();
            var push        = await PushServer(NewZone(), certificate);

            nameZone.Add(AnA("push.example.test.", "127.0.0.1"));
            nameZone.Add(AnSRV(DNSPushServices.TLS, 0, TLSPort(push), "push.example.test."));

            foreach (var record in TLSA?.Invoke(push, certificate) ?? [])
                nameZone.Add(record);

            var key         = DNSSECSigningKey.Generate(Zone, 13, KeySigningKey: true);

            if (Sign)
                nameZone.Sign([ key ]);

            var names       = await NameServer(nameZone);

            return new Setup {
                       NameZone     = nameZone,
                       Names        = names,
                       Push         = push,
                       Certificate  = certificate,
                       Key          = key,
                       Resolver     = Resolver(names),
                       DANEClient   = Resolver(names)
                   };

        }

        #endregion


        #region Secure TLSA records decide

        [Test]
        public async Task AServerItsTLSARecordsName_IsTrusted_WhateverTheValidatorSays()
        {

            await using var setup   = await Start((push, certificate) => [ PinOf(push, certificate) ]);
            await using var watcher = new DNSPushWatcher(setup.Resolver) {
                                          ConnectTimeout        = Patience,
                                          CertificateValidator  = Reject,
                                          DANE                  = setup.DANE()
                                      };

            var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A);

            Assert.That(watch.Mode,          Is.EqualTo(DNSPushWatchModes.Pushed), "DANE-EE: the key is what counts, not PKIX");
            Assert.That(watch.Server?.Port,  Is.EqualTo(TLSPort(setup.Push)));

        }

        [Test]
        public async Task ACertificateNoneOfItsTLSARecordsName_IsNotTrusted_WhateverTheValidatorSays()
        {

            using var other = CertificateFor("push.example.test");

            await using var setup   = await Start((push, certificate) => [ PinOf(push, other) ]);
            await using var watcher = new DNSPushWatcher(setup.Resolver) {
                                          ConnectTimeout        = Patience,
                                          CertificateValidator  = Accept,
                                          DANE                  = setup.DANE()
                                      };

            var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A);

            Assert.That(watch.Mode,        Is.EqualTo(DNSPushWatchModes.Polling), "another key than the one DNSSEC vouches for");
            Assert.That(watcher.Sessions,  Is.EqualTo(0));

        }

        #endregion

        #region No DANE: the validator judges

        [Test]
        public async Task WithoutTLSARecords_TheValidatorJudges()
        {

            await using var setup   = await Start();
            await using var watcher = new DNSPushWatcher(setup.Resolver) {
                                          ConnectTimeout        = Patience,
                                          CertificateValidator  = NameOnly,
                                          DANE                  = setup.DANE()
                                      };

            var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A);

            Assert.That(watch.Mode, Is.EqualTo(DNSPushWatchModes.Pushed), "a secure denial: no DANE for this server");

        }

        [Test]
        public async Task AnUnsignedZone_IsNoDANE_TheValidatorJudges()
        {

            using var other = CertificateFor("push.example.test");

            // TLSA records of another key - in a zone nobody can vouch for.
            await using var setup   = await Start((push, certificate) => [ PinOf(push, other) ], Sign: false);

            var elsewhere = setup.Key.DelegationSigner();

            await using var watcher = new DNSPushWatcher(setup.Resolver) {
                                          ConnectTimeout        = Patience,
                                          CertificateValidator  = NameOnly,
                                          DANE                  = setup.DANE(new DS(DomainName.Parse("elsewhere.test."),
                                                                                    DNSQueryClasses.IN,
                                                                                    elsewhere.TimeToLive,
                                                                                    elsewhere.KeyTag,
                                                                                    elsewhere.Algorithm,
                                                                                    elsewhere.DigestType,
                                                                                    elsewhere.Digest))
                                      };

            var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A);

            Assert.That(watch.Mode, Is.EqualTo(DNSPushWatchModes.Pushed), "RFC 7673 §3.1: an insecure SRV RRset is no DANE");

        }

        #endregion

        #region What does not validate is not used

        [Test]
        public async Task SRVRecordsThatDoNotValidate_LeaveTheServiceUnused()
        {

            await using var setup   = await Start((push, certificate) => [ PinOf(push, certificate) ]);

            using var stranger      = DNSSECSigningKey.Generate(Zone, 13, KeySigningKey: true);

            await using var watcher = new DNSPushWatcher(setup.Resolver) {
                                          ConnectTimeout        = Patience,
                                          CertificateValidator  = Accept,
                                          DANE                  = setup.DANE(stranger.DelegationSigner())
                                      };

            var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A);

            Assert.That(watch.Mode,        Is.EqualTo(DNSPushWatchModes.Polling), "RFC 7673 §3.4: a bogus SRV RRset ends the attempt");
            Assert.That(watcher.Sessions,  Is.EqualTo(0));

        }

        [Test]
        public async Task ATLSARecordThatDoesNotValidate_LeavesTheServerUnused()
        {

            await using var setup   = await Start();

            // The right key, but added after the zone was signed: a stripped signature.
            setup.NameZone.Add(PinOf(setup.Push, setup.Certificate));

            await using var watcher = new DNSPushWatcher(setup.Resolver) {
                                          ConnectTimeout        = Patience,
                                          CertificateValidator  = Accept,
                                          DANE                  = setup.DANE()
                                      };

            var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A);

            Assert.That(watch.Mode,        Is.EqualTo(DNSPushWatchModes.Polling), "RFC 7673 §3.4: a bogus TLSA RRset, no connection to the target");
            Assert.That(watcher.Sessions,  Is.EqualTo(0));

        }

        [Test]
        public async Task AServerTheSecureSRVRecordsDoNotName_IsNotUsed()
        {

            // The watcher's DNS client is told of the push server by an unsigned zone; the
            // signed one names another port.
            var certificate = CertificateFor("push.example.test");
            var push        = await PushServer(NewZone(), certificate);

            var told        = NewZone();
            told.Add(AnA("push.example.test.", "127.0.0.1"));
            told.Add(AnSRV(DNSPushServices.TLS, 0, TLSPort(push), "push.example.test."));

            using var key   = DNSSECSigningKey.Generate(Zone, 13, KeySigningKey: true);

            var signed      = NewZone();
            signed.Add(AnA("push.example.test.", "127.0.0.1"));
            signed.Add(AnSRV(DNSPushServices.TLS, 0, IPPort.Parse(1), "push.example.test."));
            signed.Add(PinOf(push, certificate));
            signed.Sign([ key ]);

            var toldServer   = await NameServer(told);
            var signedServer = await NameServer(signed);

            await using var resolver    = Resolver(toldServer);
            await using var daneClient  = Resolver(signedServer);
            await using var watcher     = new DNSPushWatcher(resolver) {
                                              ConnectTimeout        = Patience,
                                              CertificateValidator  = Accept,
                                              DANE                  = new DaneResolver(daneClient, new Quiet(), new DNSSECValidator(daneClient, [ key.DelegationSigner() ]))
                                          };

            try
            {

                var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A);

                Assert.That(watch.Mode,        Is.EqualTo(DNSPushWatchModes.Polling), "whoever forged the DNS client's answer does not pick the target");
                Assert.That(watcher.Sessions,  Is.EqualTo(0));

            }
            finally
            {
                await push.        Stop();
                await toldServer.  Stop();
                await signedServer.Stop();
                certificate.Dispose();
            }

        }

        #endregion

    }

}
