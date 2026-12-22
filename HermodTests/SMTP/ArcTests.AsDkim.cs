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

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The signatures of an ARC set as DKIM's (RFC 8617 §4.1.2, §4.1.3, §5.2): the size of the
    /// key (RFC 8301 §3.2), the tags of its key record (RFC 6376 §3.2, §3.6.1, §6.1.2), a= in
    /// the AMS and the AS, and From among the fields the AMS signs (RFC 6376 §6.1.1). The
    /// findings A-8 and A-9 of SMTPConformanceTests.
    /// </summary>
    public partial class ArcTests
    {

        /// <summary>
        /// The TXT record of the forwarder's key, at the name given; every other query has no
        /// answer, and every one is noted.
        /// </summary>
        private sealed class KeyDNS(String Text, String name = "arc._domainkey.forwarder.example") : IDNSClient
        {

            private static readonly DNSServerConfig  origin = new (IPv4Address.Localhost, IPPort.Parse(53));

            public List<String> Queried { get; } = [];

            private Task<DNSInfo> Answer(String Owner, IEnumerable<DNSResourceRecordTypes> Types)
            {

                lock (Queried)
                    Queried.Add(Owner);

                var answers = Owner.TrimEnd('.').Equals(name, StringComparison.OrdinalIgnoreCase) && Types.Contains(DNSResourceRecordTypes.TXT)
                                  ? new IDNSResourceRecord[] { new TXT(DNSServiceName.Parse(name), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), Text) }
                                  : [];

                return Task.FromResult(new DNSInfo(origin, 0, true, false, true, false, DNSResponseCodes.NoError,
                                                   answers, [], [], true, false, TimeSpan.FromSeconds(1), TimeSpan.Zero));

            }

            public Task<DNSInfo> Query(DomainName DomainName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                       Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
                => Answer(DomainName.FullName, ResourceRecordTypes);

            public Task<DNSInfo> Query(DNSServiceName DNSServiceName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                       Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
                => Answer(DNSServiceName.FullName, ResourceRecordTypes);

            public override String ToString()
                => nameof(KeyDNS);

            public void Dispose() { }

            public ValueTask DisposeAsync()
                => ValueTask.CompletedTask;

        }

        /// <summary>
        /// One ARC set sealed with the fixture's key, validated as the server validates it -
        /// the key looked up in DNS, its record the tags given and then p=.
        /// </summary>
        private Task<ArcResult> ValidateUnder(String TagsBeforeKey)

            => new DNSVerifier(new KeyDNS(TagsBeforeKey + "p=" + spki), new QuietLogger()).
                   VerifyArcAsync(EMailMessage.Parse(HandSeal(Message(), 1, "none")));

        private static String WithoutAlgorithm(String Tags)
            => Tags.Replace("a=rsa-sha256; ", "");


        #region A-8: the key of an ARC signature

        [TestCase(512,  ArcResult.Fail, TestName = "An ARC set sealed with a key of 512 bits fails")]
        [TestCase(1024, ArcResult.Pass, TestName = "An ARC set sealed with a key of 1024 bits passes")]
        public async Task The_size_of_the_key_is_checked(Int32 Bits, ArcResult Expected)
        {

            using var small = RSAKeys.CreateOrIgnore(Bits);

            var result = await Validate(HandSeal(Message(), 1, "none", Key: small),
                                        Convert.ToBase64String(small.ExportSubjectPublicKeyInfo()));

            Assert.That(result, Is.EqualTo(Expected));

        }

        [TestCase("v=DKIM1; k=rsa; h=sha1; ",   TestName = "An ARC set whose key record says h=sha1 fails")]
        [TestCase("v=DKIM1; k=rsa; s=other; ",  TestName = "An ARC set whose key record says s=other fails")]
        [TestCase("v=DKIM1; k=ed25519; ",       TestName = "An ARC set whose key record says k=ed25519 fails")]
        [TestCase("v=DKIM1; k=rsa; k=rsa; ",    TestName = "An ARC set whose key record names k= twice fails")]
        [TestCase("k=rsa; v=DKIM1; ",           TestName = "An ARC set whose key record has v= after k= fails")]
        public async Task A_key_record_not_to_be_used_is_not_used(String TagsBeforeKey)
            => Assert.That(await ValidateUnder(TagsBeforeKey), Is.EqualTo(ArcResult.Fail));

        [TestCase("v=DKIM1; k=rsa; ",               TestName = "An ARC set whose key record is v=DKIM1; k=rsa passes")]
        [TestCase("v=DKIM1; k=rsa; h=sha1:sha256; ", TestName = "An ARC set whose key record says h=sha1:sha256 passes")]
        [TestCase("v=DKIM1; k=rsa; s=email; ",      TestName = "An ARC set whose key record says s=email passes")]
        [TestCase("v=DKIM1; k=rsa; s=*; ",          TestName = "An ARC set whose key record says s=* passes")]
        [TestCase("k=rsa; ",                        TestName = "An ARC set whose key record has no v= passes")]
        [TestCase("v=DKIM1; ",                      TestName = "An ARC set whose key record has no k= passes")]
        public async Task A_key_record_as_RFC_6376_has_it_is_used(String TagsBeforeKey)
            => Assert.That(await ValidateUnder(TagsBeforeKey), Is.EqualTo(ArcResult.Pass));

        #endregion

        #region A-9: the AMS and the AS as DKIM takes a signature

        [Test(Description = "RFC 8617 §4.1.2, RFC 6376 §3.5, §6.1.1: a= is required - an AMS without it fails")]
        public async Task An_AMS_without_a_fails()
            => Assert.That(await Validate(HandSeal(Message(), 1, "none", AmsTags: WithoutAlgorithm)), Is.EqualTo(ArcResult.Fail));

        [Test(Description = "RFC 8617 §4.1.3, RFC 6376 §3.5, §6.1.1: a= is required - an AS without it fails")]
        public async Task An_AS_without_a_fails()
            => Assert.That(await Validate(HandSeal(Message(), 1, "none", SealTags: WithoutAlgorithm)), Is.EqualTo(ArcResult.Fail));

        [Test(Description = "RFC 8617 §4.1.2, RFC 6376 §6.1.1: \"If the \"h=\" tag does not include the From header field, the Verifier MUST ignore the DKIM-Signature header field\" - an AMS over To and Subject fails")]
        public async Task An_AMS_that_does_not_sign_From_fails()
            => Assert.That(await Validate(HandSeal(Message(), 1, "none", SignedFields: [ "to", "subject" ])), Is.EqualTo(ArcResult.Fail));

        [Test(Description = "RFC 6376 §6.1.1: From named in another case is From - an AMS over \"FROM\" and Subject passes")]
        public async Task An_AMS_that_signs_FROM_passes()
            => Assert.That(await Validate(HandSeal(Message(), 1, "none", SignedFields: [ "FROM", "subject" ])), Is.EqualTo(ArcResult.Pass));

        [Test(Description = "RFC 6376 §5.4: From is the one field that must be signed - an AMS over From alone passes")]
        public async Task An_AMS_that_signs_From_alone_passes()
            => Assert.That(await Validate(HandSeal(Message(), 1, "none", SignedFields: [ "from" ])), Is.EqualTo(ArcResult.Pass));

        #endregion

    }

}
