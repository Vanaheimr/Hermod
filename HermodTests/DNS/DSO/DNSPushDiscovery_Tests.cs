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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DSO
{

    /// <summary>
    /// How the push servers of a name are found (RFC 8765 §6.1): the zone apex by
    /// SOA, the servers by SRV, in the order of RFC 2782.
    /// </summary>
    [TestFixture]
    public class DNSPushDiscovery_Tests
    {

        #region Helpers

        /// <summary>
        /// A resolver that answers from a script, and remembers what it was asked.
        /// </summary>
        private sealed class ScriptedResolver : IDNSClient
        {

            private readonly Dictionary<String, DNSInfo>  answers = new (StringComparer.OrdinalIgnoreCase);

            public List<String>  Asked    { get; } = [];

            /// <summary>
            /// What a name and type not in the script is answered with.
            /// </summary>
            public DNSInfo       Default  { get; set; } = Answer(DNSResponseCodes.NoError);

            public ScriptedResolver On(String Name, DNSResourceRecordTypes Type, DNSInfo Response)
            {
                answers[$"{Name}|{Type}"] = Response;
                return this;
            }

            public Task<DNSInfo> Query(DomainName                           DomainName,
                                       IEnumerable<DNSResourceRecordTypes>  ResourceRecordTypes,
                                       TimeSpan?                            Timeout             = null,
                                       Boolean?                             RecursionDesired    = null,
                                       Boolean?                             ForceUpdate         = false,
                                       CancellationToken                    CancellationToken   = default)

                => Query(DNSServiceName.Parse(DomainName.FullName), ResourceRecordTypes, Timeout, RecursionDesired, ForceUpdate, CancellationToken);

            public Task<DNSInfo> Query(DNSServiceName                       DNSServiceName,
                                       IEnumerable<DNSResourceRecordTypes>  ResourceRecordTypes,
                                       TimeSpan?                            Timeout             = null,
                                       Boolean?                             RecursionDesired    = null,
                                       Boolean?                             ForceUpdate         = false,
                                       CancellationToken                    CancellationToken   = default)
            {

                var type = ResourceRecordTypes.Single();
                var key  = $"{DNSServiceName.FullName.TrimEnd('.')}|{type}";

                Asked.Add(key);

                return Task.FromResult(answers.TryGetValue(key, out var response) ? response : Default);

            }

            public void      Dispose()      { }
            public ValueTask DisposeAsync() => ValueTask.CompletedTask;

            public override String ToString() => "a scripted resolver";

        }

        private static DNSInfo Answer(DNSResponseCodes                 ResponseCode,
                                      IEnumerable<IDNSResourceRecord>? Answers      = null,
                                      IEnumerable<IDNSResourceRecord>? Authorities  = null,
                                      Boolean                          IsTimeout    = false)

            => new (Origin:                 new DNSServerConfig(IPv4Address.Localhost),
                    QueryId:                0,
                    IsAuthoritativeAnswer:  false,
                    IsTruncated:            false,
                    RecursionDesired:       true,
                    RecursionAvailable:     true,
                    ResponseCode:           ResponseCode,
                    Answers:                Answers     ?? [],
                    Authorities:            Authorities ?? [],
                    AdditionalRecords:      [],
                    IsValid:                true,
                    IsTimeout:              IsTimeout,
                    Timeout:                TimeSpan.FromSeconds(1),
                    Runtime:                TimeSpan.Zero);

        private static SOA AnSOA(String Zone)

            => new (DomainName.        Parse(Zone),
                    DNSQueryClasses.IN,
                    TimeSpan.          FromHours(1),
                    DomainName.        Parse($"ns.{Zone}"),
                    SimpleEMailAddress.Parse($"hostmaster@{Zone.TrimEnd('.')}"),
                    1,
                    TimeSpan.          FromHours(1),
                    TimeSpan.          FromMinutes(15),
                    TimeSpan.          FromDays(7),
                    TimeSpan.          FromMinutes(3));

        private static SRV AnSRV(String Owner, UInt16 Priority, UInt16 Weight, UInt16 Port, String Target)

            => new (DNSServiceName.Parse(Owner),
                    DNSQueryClasses.IN,
                    TimeSpan.FromMinutes(5),
                    Priority,
                    Weight,
                    IPPort.Parse(Port),
                    DomainName.Parse(Target));

        private static Task<DNSServiceName?> Zone(ScriptedResolver Resolver, String Name)
            => DNSPushDiscovery.FindZoneAsync(Resolver, DNSServiceName.Parse(Name));

        #endregion


        #region The zone apex

        [Test]
        public async Task TheSOAOfTheNameItself_MakesItTheApex()
        {

            var resolver = new ScriptedResolver().
                               On("example.test", DNSResourceRecordTypes.SOA, Answer(DNSResponseCodes.NoError, [ AnSOA("example.test.") ]));

            Assert.That((await Zone(resolver, "example.test."))?.FullName, Is.EqualTo("example.test."));
            Assert.That(resolver.Asked, Is.EqualTo(new[] { "example.test|SOA" }));

        }

        [Test]
        public async Task ANegativeAnswer_NamesTheApexInItsAuthoritySection()
        {

            var resolver = new ScriptedResolver().
                               On("api.example.test",    DNSResourceRecordTypes.SOA, Answer(DNSResponseCodes.NoError,   Authorities: [ AnSOA("example.test.") ])).
                               On("gone.example.test",   DNSResourceRecordTypes.SOA, Answer(DNSResponseCodes.NameError, Authorities: [ AnSOA("example.test.") ]));

            Assert.That((await Zone(resolver, "api.example.test."))?. FullName, Is.EqualTo("example.test."), "NODATA");
            Assert.That((await Zone(resolver, "gone.example.test."))?.FullName, Is.EqualTo("example.test."), "NXDOMAIN");
            Assert.That(resolver.Asked, Has.Count.EqualTo(2), "one query each");

        }

        [Test]
        public async Task WithoutAnSOA_TheParentIsAsked()
        {

            var resolver = new ScriptedResolver().
                               On("example.test", DNSResourceRecordTypes.SOA, Answer(DNSResponseCodes.NoError, [ AnSOA("example.test.") ]));

            Assert.That((await Zone(resolver, "a.b.example.test."))?.FullName, Is.EqualTo("example.test."));
            Assert.That(resolver.Asked, Is.EqualTo(new[] { "a.b.example.test|SOA", "b.example.test|SOA", "example.test|SOA" }));

        }

        [Test]
        public async Task TheWalkEndsAtTwoLabels()
        {

            var resolver = new ScriptedResolver();

            Assert.That(await Zone(resolver, "a.example.test."), Is.Null);
            Assert.That(resolver.Asked, Is.EqualTo(new[] { "a.example.test|SOA", "example.test|SOA" }), "never the top-level domain");

        }

        [Test]
        public async Task TheSOAOfAnotherZone_DoesNotCount()
        {

            // A resolver that followed an alias into another zone answers with that
            // zone's SOA: the name's records are not served there.
            var resolver = new ScriptedResolver().
                               On("alias.example.test", DNSResourceRecordTypes.SOA, Answer(DNSResponseCodes.NoError, [ AnSOA("other.test.") ])).
                               On("example.test",       DNSResourceRecordTypes.SOA, Answer(DNSResponseCodes.NoError, [ AnSOA("example.test.") ]));

            Assert.That((await Zone(resolver, "alias.example.test."))?.FullName, Is.EqualTo("example.test."));

            // Nor one below the name.
            resolver = new ScriptedResolver().
                           On("example.test", DNSResourceRecordTypes.SOA, Answer(DNSResponseCodes.NoError, [ AnSOA("sub.example.test.") ]));

            Assert.That(await Zone(resolver, "example.test."), Is.Null);

        }

        [Test]
        public async Task AResolverThatFails_EndsTheWalk()
        {

            var failing = new ScriptedResolver { Default = Answer(DNSResponseCodes.ServerFailure) };

            Assert.That(await Zone(failing, "a.b.example.test."), Is.Null);
            Assert.That(failing.Asked, Has.Count.EqualTo(1), "SERVFAIL");

            var silent  = new ScriptedResolver { Default = Answer(DNSResponseCodes.NoError, IsTimeout: true) };

            Assert.That(await Zone(silent, "a.b.example.test."), Is.Null);
            Assert.That(silent.Asked, Has.Count.EqualTo(1), "a timeout");

        }

        #endregion

        #region The servers

        private static ScriptedResolver WithSRVs(DNSPushServices Service, params SRV[] Records)

            => new ScriptedResolver().
                   On($"{DNSPushDiscovery.ServiceLabel(Service)}.example.test", DNSResourceRecordTypes.SRV, Answer(DNSResponseCodes.NoError, Records));

        private static async Task<String[]> Targets(ScriptedResolver Resolver, DNSPushServices Service = DNSPushServices.TLS, Random? Random = null)

            => [ .. (await DNSPushDiscovery.FindServersAsync(Resolver, DNSServiceName.Parse("example.test."), Service, Random: Random)).
                        Select(server => $"{server.Target.FullName.TrimEnd('.')}:{server.Port}") ];

        [Test]
        public void TheServiceNames()
        {
            Assert.That(DNSPushDiscovery.ServiceLabel(DNSPushServices.TLS), Is.EqualTo("_dns-push-tls._tcp"));
            Assert.That(DNSPushDiscovery.ServiceLabel(DNSPushServices.SSH), Is.EqualTo("_dns-push-ssh._tcp"));
        }

        [Test]
        public async Task TheServers_OfEachService_AreAskedForBelowTheApex()
        {

            var tls = WithSRVs(DNSPushServices.TLS, AnSRV("_dns-push-tls._tcp.example.test.", 0, 0, 5352, "push.example.test."));
            var ssh = WithSRVs(DNSPushServices.SSH, AnSRV("_dns-push-ssh._tcp.example.test.", 0, 0, 22,   "lc.example.test."));

            Assert.That(await Targets(tls, DNSPushServices.TLS), Is.EqualTo(new[] { "push.example.test:5352" }));
            Assert.That(await Targets(ssh, DNSPushServices.SSH), Is.EqualTo(new[] { "lc.example.test:22" }));

            Assert.That(tls.Asked, Is.EqualTo(new[] { "_dns-push-tls._tcp.example.test|SRV" }));
            Assert.That(ssh.Asked, Is.EqualTo(new[] { "_dns-push-ssh._tcp.example.test|SRV" }));

            var servers = await DNSPushDiscovery.FindServersAsync(tls, DNSServiceName.Parse("example.test."), DNSPushServices.TLS);

            Assert.That(servers[0].Service,        Is.EqualTo(DNSPushServices.TLS));
            Assert.That(servers[0].Zone.FullName,  Is.EqualTo("example.test."));
            Assert.That(servers[0].TimeToLive,     Is.EqualTo(TimeSpan.FromMinutes(5)));

        }

        [Test]
        public async Task LowerPriorities_ComeFirst()
        {

            var resolver = WithSRVs(DNSPushServices.TLS,
                                    AnSRV("_dns-push-tls._tcp.example.test.", 20, 100, 5352, "c.example.test."),
                                    AnSRV("_dns-push-tls._tcp.example.test.",  0,   0, 5352, "a.example.test."),
                                    AnSRV("_dns-push-tls._tcp.example.test.", 10,  50, 5352, "b.example.test."));

            for (var round = 0; round < 20; round++)
                Assert.That(await Targets(resolver), Is.EqualTo(new[] { "a.example.test:5352", "b.example.test:5352", "c.example.test:5352" }));

        }

        [Test]
        public void AmongOnePriority_TheWeightsMakeTheOrder()
        {

            var heavy  = AnSRV("_dns-push-tls._tcp.example.test.", 0, 90, 5352, "heavy.example.test.");
            var light  = AnSRV("_dns-push-tls._tcp.example.test.", 0, 10, 5352, "light.example.test.");
            var zero   = AnSRV("_dns-push-tls._tcp.example.test.", 0,  0, 5352, "zero.example.test.");

            var random = new Random(4711);
            var first  = new Dictionary<String, Int32> { ["heavy"] = 0, ["light"] = 0, ["zero"] = 0 };

            for (var round = 0; round < 10_000; round++)
            {

                var order = DNSPushDiscovery.Order([ heavy, light, zero ], random).ToArray();

                Assert.That(order, Has.Length.EqualTo(3).And.Unique, "every record once");

                first[order[0].Target.Labels[0]]++;

            }

            // Weight 90 of 100: nine times out of ten; weight 0: hardly ever (one in 101).
            Assert.That(first["heavy"], Is.InRange(8_700, 9_200));
            Assert.That(first["light"], Is.InRange(  800, 1_200));
            Assert.That(first["zero"],  Is.InRange(   40,   200));

        }

        [Test]
        public async Task ATargetOfTheRoot_SaysThereIsNoService()
        {

            var resolver = WithSRVs(DNSPushServices.TLS, AnSRV("_dns-push-tls._tcp.example.test.", 0, 0, 0, "."));

            Assert.That(await Targets(resolver), Is.Empty);

        }

        [Test]
        public async Task NoRecords_AndRecordsOfAnotherName_AreNoServers()
        {

            Assert.That(await Targets(new ScriptedResolver { Default = Answer(DNSResponseCodes.NameError) }), Is.Empty, "NXDOMAIN");
            Assert.That(await Targets(new ScriptedResolver()), Is.Empty, "NODATA");

            var elsewhere = WithSRVs(DNSPushServices.TLS, AnSRV("_dns-push-tls._tcp.other.test.", 0, 0, 5352, "push.other.test."));

            Assert.That(await Targets(elsewhere), Is.Empty);

        }

        #endregion

    }

}
