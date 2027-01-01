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

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DNSSEC
{

    /// <summary>
    /// Records that verify are an answer only if they are about the question (RFC 4035
    /// §5.4). Every record here is genuine.
    /// </summary>
    [TestFixture]
    public class DNSSECValidatorAnswer_Tests
    {

        #region Data

        private DNSSECSigningKey                       key  = null!;
        private DNSSECSigningKey                       other  = null!;
        private DNSSECSigningKey                       island = null!;
        private Dictionary<String, IDNSResourceRecord[]>  zone = null!;

        [OneTimeSetUp]
        public void SignTheRecords()
        {

            key   = DNSSECSigningKey.Generate(DomainName.Parse("example"), 13, KeySigningKey: true);

            other   = DNSSECSigningKey.Generate(DomainName.Parse("other"),       13, KeySigningKey: true);
            island  = DNSSECSigningKey.Generate(DomainName.Parse("sub.example"), 13, KeySigningKey: true);

            zone  = new String[] {
                        "www.example.     300 IN A     192.0.2.1",
                        "mail.example.    300 IN A     192.0.2.2",
                        "alias.example.   300 IN CNAME www.example.",
                        "*.example.       300 IN A     192.0.2.3",
                        "example.         300 IN NSEC  *.example.       NS SOA RRSIG NSEC DNSKEY",
                        "*.example.       300 IN NSEC  alias.example.   A RRSIG NSEC",
                        "alias.example.   300 IN NSEC  mail.example.    CNAME RRSIG NSEC",
                        "mail.example.    300 IN NSEC  sub.example.     A RRSIG NSEC",
                        "sub.example.     300 IN NSEC  www.example.     NS RRSIG NSEC",
                        "www.example.     300 IN NSEC  example.         A RRSIG NSEC"
                    }.Select       (line   => ADNSResourceRecord.ParseZoneFileString(line)).
                      ToDictionary (record => $"{record.DomainName.FullName} {record.Type}",
                                    record => new[] { record, Sign(record) });

        }

        [OneTimeTearDown]
        public void DropTheKey()
        {
            key.   Dispose();
            other. Dispose();
            island.Dispose();
        }

        private RRSIG Sign(IDNSResourceRecord Record, DNSSECSigningKey? Key = null)
            => DNSSECZoneSigner.SignRRSet([ Record ], Key ?? key, DateTime.UtcNow.AddDays(-1), DateTime.UtcNow.AddDays(14));

        private IDNSResourceRecord[] Records(String Names)
            => [ .. Names.Split(", ", StringSplitOptions.RemoveEmptyEntries).
                          SelectMany(name => name.Split(" as ") is [ var original, var owner ]
                                                 ? zone[original].Select(record => ADNSResourceRecord.CloneWithOwner(record, DNSServiceName.Parse(owner)))
                                                 : zone[name]) ];

        #endregion


        #region AnAnswer_IsAboutTheQuestion(QName, Type, Answers, Authorities, Verdict)

        [TestCase("www.example.",   DNSResourceRecordTypes.A,    "www.example. A",                              "",                         DNSSECValidationResult.Secure, TestName = "AnAnswer_IsAboutTheQuestion(the name's own record)")]
        [TestCase("www.example.",   DNSResourceRecordTypes.A,    "mail.example. A",                             "",                         DNSSECValidationResult.Bogus,  TestName = "AnAnswer_IsAboutTheQuestion(another name's record)")]
        [TestCase("alias.example.", DNSResourceRecordTypes.A,    "alias.example. CNAME, www.example. A",        "",                         DNSSECValidationResult.Secure, TestName = "AnAnswer_IsAboutTheQuestion(an alias and its target)")]
        [TestCase("alias.example.", DNSResourceRecordTypes.A,    "alias.example. CNAME, mail.example. A",       "",                         DNSSECValidationResult.Bogus,  TestName = "AnAnswer_IsAboutTheQuestion(an alias and something else)")]
        [TestCase("alias.example.", DNSResourceRecordTypes.A,    "alias.example. CNAME",                        "",                         DNSSECValidationResult.Bogus,  TestName = "AnAnswer_IsAboutTheQuestion(an alias alone)")]
        [TestCase("x.example.",     DNSResourceRecordTypes.A,    "*.example. A as x.example.",                  "www.example. NSEC",        DNSSECValidationResult.Secure, TestName = "AnAnswer_IsAboutTheQuestion(a wildcard for a name that is not there)")]
        [TestCase("x.example.",     DNSResourceRecordTypes.A,    "*.example. A as x.example.",                  "",                         DNSSECValidationResult.Bogus,  TestName = "AnAnswer_IsAboutTheQuestion(a wildcard without a proof)")]
        [TestCase("www.example.",   DNSResourceRecordTypes.A,    "*.example. A as www.example.",                "www.example. NSEC",        DNSSECValidationResult.Bogus,  TestName = "AnAnswer_IsAboutTheQuestion(a wildcard for a name that is there)")]
        [TestCase("mail.example.",  DNSResourceRecordTypes.AAAA, "",                                            "mail.example. NSEC",       DNSSECValidationResult.Secure, TestName = "AnAnswer_IsAboutTheQuestion(no such type)")]
        [TestCase("sub.example.",   DNSResourceRecordTypes.A,    "",                                            "sub.example. NSEC",        DNSSECValidationResult.Bogus,  TestName = "AnAnswer_IsAboutTheQuestion(the parent's word about the child's data)")]
        public async Task AnAnswer_IsAboutTheQuestion(String                  QName,
                                                      DNSResourceRecordTypes  Type,
                                                      String                  Answers,
                                                      String                  Authorities,
                                                      DNSSECValidationResult  Verdict)
        {

            var resolver  = new CannedDNSClient().
                                Answer("example", DNSResourceRecordTypes.DNSKEY, key.DNSKEY, Sign(key.DNSKEY));

            var response  = new DNSInfo(
                                new DNSServerConfig(IPv4Address.Localhost, IPPort.DNS),
                                0, true, false, true, false,
                                DNSResponseCodes.NoError,
                                Records(Answers),
                                Records(Authorities),
                                [],
                                true, false,
                                TimeSpan.FromSeconds(5),
                                TimeSpan.Zero
                            );

            Assert.That(await new DNSSECValidator(resolver, [ key.DelegationSigner() ]).ValidateAsync(response, (DomainName.Parse(QName), Type)),
                        Is.EqualTo(Verdict));

        }

        #endregion

        #region EveryRecord_CountsForItsOwnZone(QName, Answers, Authorities, Verdict)

        /// <summary>
        /// example. and other. have a trust anchor each, and sub.example. is signed and has no
        /// DS record. A "!" marks a record without its signature.
        /// </summary>
        [TestCase("x.example.",     "",                                                            "www.example. NSEC example., example. NSEC a.example.", DNSSECValidationResult.Secure,   TestName = "EveryRecord_CountsForItsOwnZone(the control: the zone denies)")]
        [TestCase("x.example.",     "",                                                            "z.other. NSEC other.",                                         DNSSECValidationResult.Bogus,    TestName = "EveryRecord_CountsForItsOwnZone(another zone denies)")]
        [TestCase("x.example.",     "",                                                            "z.sub.example. NSEC sub.example.",                             DNSSECValidationResult.Bogus,    TestName = "EveryRecord_CountsForItsOwnZone(a zone without a DS denies)")]
        [TestCase("x.example.",     "",                                                            "z.other. NSEC other., www.example. NSEC example., example. NSEC a.example.", DNSSECValidationResult.Secure, TestName = "EveryRecord_CountsForItsOwnZone(another zone's record beside the proof)")]
        [TestCase("alias.example.", "alias.example. CNAME a.sub.example., a.sub.example. A 192.0.2.9",   "",                                                       DNSSECValidationResult.Insecure, TestName = "EveryRecord_CountsForItsOwnZone(the control: a signed alias into an unsigned zone)")]
        [TestCase("alias.example.", "!alias.example. CNAME a.sub.example., a.sub.example. A 192.0.2.9",  "",                                                       DNSSECValidationResult.Bogus,    TestName = "EveryRecord_CountsForItsOwnZone(an alias without a signature)")]
        public async Task EveryRecord_CountsForItsOwnZone(String                  QName,
                                                          String                  Answers,
                                                          String                  Authorities,
                                                          DNSSECValidationResult  Verdict)
        {

            IDNSResourceRecord[] Signed(String Records)
                => [ .. Records.Split(", ", StringSplitOptions.RemoveEmptyEntries).
                                SelectMany(text => {

                                    var parts   = text.TrimStart('!').Split(' ', 2);
                                    var record  = ADNSResourceRecord.ParseZoneFileString($"{parts[0]} 300 IN {parts[1]}{(parts[1].StartsWith("NSEC ") ? " A RRSIG NSEC" : "")}");
                                    var signer  = parts[0].EndsWith("other.") ? other : parts[0].EndsWith("sub.example.") ? island : key;

                                    return text[0] == '!'
                                               ? new[] { record }
                                               : [ record, Sign(record, signer) ];

                                }) ];

            var resolver  = new CannedDNSClient().
                                Answer   ("example",     DNSResourceRecordTypes.DNSKEY, key.   DNSKEY, Sign(key.   DNSKEY)).
                                Answer   ("other",       DNSResourceRecordTypes.DNSKEY, other. DNSKEY, Sign(other. DNSKEY, other)).
                                Answer   ("sub.example", DNSResourceRecordTypes.DNSKEY, island.DNSKEY, Sign(island.DNSKEY, island)).
                                Authority("sub.example", DNSResourceRecordTypes.DS,     zone["sub.example. NSEC"]);

            var response  = new DNSInfo(
                                new DNSServerConfig(IPv4Address.Localhost, IPPort.DNS),
                                0, true, false, true, false,
                                DNSResponseCodes.NoError,
                                Signed(Answers),
                                Signed(Authorities),
                                [],
                                true, false,
                                TimeSpan.FromSeconds(5),
                                TimeSpan.Zero
                            );

            Assert.That(await new DNSSECValidator(resolver, [ key.DelegationSigner(), other.DelegationSigner() ]).
                                  ValidateAsync(response, (DomainName.Parse(QName), DNSResourceRecordTypes.A)),
                        Is.EqualTo(Verdict));

        }

        #endregion

    }

}
