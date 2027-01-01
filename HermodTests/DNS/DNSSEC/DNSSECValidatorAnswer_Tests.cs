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
        private Dictionary<String, IDNSResourceRecord[]>  zone = null!;

        [OneTimeSetUp]
        public void SignTheRecords()
        {

            key   = DNSSECSigningKey.Generate(DomainName.Parse("example"), 13, KeySigningKey: true);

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
            => key.Dispose();

        private RRSIG Sign(IDNSResourceRecord Record)
            => DNSSECZoneSigner.SignRRSet([ Record ], key, DateTime.UtcNow.AddDays(-1), DateTime.UtcNow.AddDays(14));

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

    }

}
