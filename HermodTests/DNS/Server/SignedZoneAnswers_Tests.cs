/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.Server
{

    /// <summary>
    /// What an authoritative server says about the names of a signed zone: with the
    /// signatures and the proofs of RFC 4035 §3.1, also behind an alias.
    /// </summary>
    [TestFixture]
    public class SignedZoneAnswers_Tests
    {

        #region Data

        private static readonly DNSServiceName Apex = DNSServiceName.Parse("example.");

        private AuthoritativeDNSRequestHandler handler = null!;

        [OneTimeSetUp]
        public void SignTheZone()
        {

            using var key = DNSSECSigningKey.Generate(DomainName.Parse("example"), 13, KeySigningKey: true);

            handler = new AuthoritativeDNSRequestHandler(
                          new InMemoryDNSZone().
                              AddZoneFile("""
                                          $ORIGIN example.
                                          $TTL 3600
                                          @          IN SOA    ns host.example. 1 2 3 4 300
                                          @          IN NS     ns.other.
                                          a          IN A      192.0.2.1
                                          alias      IN CNAME  a
                                          lost       IN CNAME  gone
                                          empty      IN CNAME  txt
                                          txt        IN TXT    x
                                          host.ent   IN A      192.0.2.2
                                          *.star     IN CNAME  a
                                          cut        IN NS     ns.other.
                                          deep.cut   IN NS     ns.other.

                                          """).
                              Sign([ key ])
                      );

        }

        private async Task<DNSResponse> Ask(String                  Name,
                                            DNSResourceRecordTypes  Type,
                                            DNSQueryClasses         Class   = DNSQueryClasses.IN)
        {

            var query = DNSPacket.Query(DNSServiceName.Parse(Name + ".example."), 4096, false, true, null, Type);

            return (await handler.ProcessDNSRequest(
                              Class == DNSQueryClasses.IN
                                  ? query
                                  : DNSPacket.Parse(IPSocket.Zero, IPSocket.Zero, new MemoryStream(InClass(query, Class)))
                          ))!;

        }

        private static Byte[] InClass(DNSPacket Query, DNSQueryClasses Class)
        {

            var question = Query.Questions.Single();
            using var stream = new MemoryStream();
            stream.Write([ 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0 ]);

            foreach (var label in question.DomainName.FullName.TrimEnd('.').Split('.'))
                stream.Write([ (Byte) label.Length, .. System.Text.Encoding.ASCII.GetBytes(label) ]);

            stream.Write([ 0, 0, (Byte) question.QueryType, 0, (Byte) Class ]);

            return stream.ToArray();

        }

        private static String Names(IEnumerable<IDNSResourceRecord> Records)

            => String.Join(", ", Records.Select (record => $"{record.DomainName.FullName.Replace(".example.", "").Replace("example.", "@")} {(record is RRSIG signature ? $"RRSIG({signature.TypeCovered})" : record.Type)}").
                                         Order  (StringComparer.Ordinal));

        #endregion


        #region AnAnswer_HasItsProof(Name, Type, Code, Answers, Authorities)

        [TestCase("alias",  DNSResourceRecordTypes.A,   DNSResponseCodes.NoError,
                  "a A, a RRSIG(A), alias CNAME, alias RRSIG(CNAME)", "",
                  TestName = "AnAnswer_HasItsProof(an alias)")]
        [TestCase("lost",   DNSResourceRecordTypes.A,   DNSResponseCodes.NameError,
                  "lost CNAME, lost RRSIG(CNAME)", "@ NSEC, @ RRSIG(NSEC), @ RRSIG(SOA), @ SOA, host.ent NSEC, host.ent RRSIG(NSEC)",
                  TestName = "AnAnswer_HasItsProof(an alias to nothing)")]
        [TestCase("empty",  DNSResourceRecordTypes.A,   DNSResponseCodes.NoError,
                  "empty CNAME, empty RRSIG(CNAME)", "@ RRSIG(SOA), @ SOA, txt NSEC, txt RRSIG(NSEC)",
                  TestName = "AnAnswer_HasItsProof(an alias to a name without the type)")]
        [TestCase("x.star", DNSResourceRecordTypes.A,   DNSResponseCodes.NoError,
                  "a A, a RRSIG(A), x.star CNAME, x.star RRSIG(CNAME)", "*.star NSEC, *.star RRSIG(NSEC)",
                  TestName = "AnAnswer_HasItsProof(an alias from a wildcard)")]
        [TestCase("a",      DNSResourceRecordTypes.Any, DNSResponseCodes.NoError,
                  "a A, a NSEC, a RRSIG(A), a RRSIG(NSEC)", "",
                  TestName = "AnAnswer_HasItsProof(everything at a name, once)")]
        public async Task AnAnswer_HasItsProof(String                  Name,
                                               DNSResourceRecordTypes  Type,
                                               DNSResponseCodes        Code,
                                               String                  Answers,
                                               String                  Authorities)
        {

            var response = await Ask(Name, Type);

            Assert.That(response.ResponseCode,         Is.EqualTo(Code));
            Assert.That(response.AuthoritativeAnswer,  Is.True);
            Assert.That(Names(response.AnswerRRs),     Is.EqualTo(Answers));
            Assert.That(Names(response.AuthorityRRs),  Is.EqualTo(Authorities));

        }

        #endregion

        #region AnEmptyNonTerminal_IsProvenByTheRecordThatCoversIt()

        [Test]
        public async Task AnEmptyNonTerminal_IsProvenByTheRecordThatCoversIt()
        {

            var response = await Ask("ent", DNSResourceRecordTypes.A);

            Assert.That(response.ResponseCode,        Is.EqualTo(DNSResponseCodes.NoError));
            Assert.That(Names(response.AuthorityRRs), Is.EqualTo("@ RRSIG(SOA), @ SOA, empty NSEC, empty RRSIG(NSEC)"));

        }

        #endregion

        #region TheTopmostCut_IsTheOne()

        /// <summary>
        /// What is below a delegation is the child's, another delegation included.
        /// </summary>
        [Test]
        public async Task TheTopmostCut_IsTheOne()
        {

            var response = await Ask("x.deep.cut", DNSResourceRecordTypes.A);

            Assert.That(response.AuthoritativeAnswer, Is.False);
            Assert.That(response.AuthorityRRs.OfType<NS>().Select(ns => ns.DomainName.FullName), Is.EqualTo(new[] { "cut.example." }));

        }

        #endregion

        #region TheSOAOfADenial_LivesAsLongAsTheDenial()

        [Test]
        public async Task TheSOAOfADenial_LivesAsLongAsTheDenial()
        {

            var response = await Ask("txt", DNSResourceRecordTypes.A);

            Assert.That(response.AuthorityRRs.Where (record => record is SOA || record is RRSIG { TypeCovered: DNSResourceRecordTypes.SOA }).
                                              Select(record => record.TimeToLive.TotalSeconds),
                        Is.EqualTo(new[] { 300, 300 }));

        }

        #endregion

        #region AnotherClass_IsAnotherDatabase(Class, Code, IsAuthoritative)

        [TestCase(DNSQueryClasses.CH,  DNSResponseCodes.Refused, false)]
        [TestCase(DNSQueryClasses.ANY, DNSResponseCodes.NoError, false)]
        public async Task AnotherClass_IsAnotherDatabase(DNSQueryClasses Class, DNSResponseCodes Code, Boolean IsAuthoritative)
        {

            var response = await Ask("a", DNSResourceRecordTypes.A, Class);

            Assert.That(response.ResponseCode,        Is.EqualTo(Code));
            Assert.That(response.AuthoritativeAnswer, Is.EqualTo(IsAuthoritative));

        }

        #endregion

        #region AZoneTransfer_IsRefused(Type)

        [TestCase(DNSResourceRecordTypes.AXFR)]
        [TestCase(DNSResourceRecordTypes.IXFR)]
        public async Task AZoneTransfer_IsRefused(DNSResourceRecordTypes Type)
        {
            Assert.That((await Ask("a", Type)).ResponseCode, Is.EqualTo(DNSResponseCodes.Refused));
        }

        #endregion

    }

}
