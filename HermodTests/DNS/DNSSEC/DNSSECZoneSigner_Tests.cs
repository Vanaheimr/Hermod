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
    /// What a zone's chain of denial consists of: the names it is authoritative for, each
    /// once, and no others (RFC 4035 §2.3, RFC 5155 §7.1).
    /// </summary>
    [TestFixture]
    public class DNSSECZoneSigner_Tests
    {

        #region (private) Chain(Zone), Sign(Zone)

        private static List<IDNSResourceRecord> Sign(String Zone, Int32 TTLOfTheSOA = 3600)
        {

            using var key = DNSSECSigningKey.Generate(DomainName.Parse("example"), 13, KeySigningKey: true);

            return DNSSECZoneSigner.Sign(DNSZoneFile.Parse($"$ORIGIN example.\n$TTL 3600\n@ {TTLOfTheSOA} IN SOA ns host.example. 1 2 3 4 300\n@ IN NS ns\n" + Zone),
                                         DomainName.Parse("example"),
                                         [ key ]);

        }

        private static String Chain(String Zone)

            => String.Join(" ", Sign(Zone).OfType<NSEC>().
                                           Select (nsec => nsec.DomainName.FullName.Replace(".example.", "").Replace("example.", "@")).
                                           Order  (StringComparer.Ordinal));

        #endregion


        #region TheChain_HasTheNamesOfTheZone(Zone, Names)

        [TestCase("a IN A 192.0.2.1\nb IN A 192.0.2.2\n",                      "@ a b",       TestName = "TheChain_HasTheNamesOfTheZone(the control)")]
        [TestCase("sub IN NS ns.sub\nns.sub IN A 192.0.2.1\n",                 "@ sub",       TestName = "TheChain_HasTheNamesOfTheZone(a delegation)")]
        [TestCase("sub IN NS ns.other.\na\\.sub IN A 192.0.2.1\n",             @"@ a\.sub sub", TestName = "TheChain_HasTheNamesOfTheZone(a dot within a label)")]
        [TestCase("old IN DNAME new.other.\nx.old IN A 192.0.2.1\n",           "@ old",       TestName = "TheChain_HasTheNamesOfTheZone(a DNAME)")]
        public void TheChain_HasTheNamesOfTheZone(String Zone, String Names)
        {
            Assert.That(Chain(Zone), Is.EqualTo(Names));
        }

        #endregion

        #region ADNAMEAtTheApex_DoesNotOccludeTheHashedNames()

        /// <summary>
        /// The NSEC3 records are below the apex, and so below a DNAME that is there. They are
        /// signed all the same: without that nothing in the zone can be denied.
        /// </summary>
        [Test]
        public void ADNAMEAtTheApex_DoesNotOccludeTheHashedNames()
        {

            using var key = DNSSECSigningKey.Generate(DomainName.Parse("example"), 13, KeySigningKey: true);

            var signed = DNSSECZoneSigner.Sign(DNSZoneFile.Parse("$ORIGIN example.\n$TTL 3600\n@ IN SOA ns.other. host.example. 1 2 3 4 300\n@ IN NS ns.other.\n@ IN DNAME other.\n"),
                                               DomainName.Parse("example"),
                                               [ key ],
                                               NSEC3: NSEC3Parameters.Recommended);

            Assert.That(signed.OfType<NSEC3>().Count(),                                                    Is.EqualTo(1));
            Assert.That(signed.OfType<RRSIG>().Count(rrsig => rrsig.TypeCovered == DNSResourceRecordTypes.NSEC3), Is.EqualTo(1));

        }

        #endregion

        #region TheSameRecordTwice_IsOne()

        [Test]
        public void TheSameRecordTwice_IsOne()
        {

            var signed = Sign("a IN A 192.0.2.1\na IN A 192.0.2.1\n");

            Assert.That(signed.OfType<A>().Count(), Is.EqualTo(1));

        }

        #endregion

        #region TheChain_LivesAsLongAsADenial(TTLOfTheSOA, TTL)

        /// <summary>
        /// RFC 9077: the smaller of the SOA's MINIMUM and its time to live.
        /// </summary>
        [TestCase(3600, 300)]
        [TestCase( 200, 200)]
        public void TheChain_LivesAsLongAsADenial(Int32 TTLOfTheSOA, Int32 TTL)
        {
            Assert.That(Sign("", TTLOfTheSOA).OfType<NSEC>().Select(nsec => nsec.TimeToLive.TotalSeconds), Is.EqualTo(new[] { TTL }));
        }

        #endregion

    }

}
