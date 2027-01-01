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

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS
{

    /// <summary>
    /// What a zone file says, compared with the octets it stands for (RFC 1035 §5.1, and
    /// the presentation formats of the types).
    /// </summary>
    [TestFixture]
    public class ZoneFileOctets_Tests
    {

        #region (private) RDataOf(Record)

        private static String RDataOf(IDNSResourceRecord Record)
        {

            using var stream = new MemoryStream();
            Record.Serialize(stream, false, null);

            var octets = stream.ToArray();
            var end    = 0;

            while (octets[end] != 0)
                end += 1 + octets[end];

            return Convert.ToHexString(octets[(end + 11)..]).ToLower();

        }

        #endregion


        #region TheTextOfARecord_IsItsOctets(Text, RData)

        [TestCase(@"TXT ""a\255b"" """" c",                        "0361ff6200" + "0163")]
        [TestCase(@"HINFO ""a \""b\"""" \065\;\255",               "0561202262" + "22" + "03413bff")]
        [TestCase(@"CAA 0 issue ""a\;\255""",                      "0005" + "6973737565" + "613bff")]
        [TestCase(@"URI 10 1 ""http://a/\255""",                   "000a0001" + "687474703a2f2f612fff")]
        [TestCase(@"DNSKEY 256 3 ED25519 AQIDBA==",                "0100030f01020304")]
        [TestCase(@"CERT PGP 0 0 AQIDBA==",                        "000300000001020304")]
        [TestCase(@"CERT PKIX 1 RSASHA1 AQIDBA==",                 "000100010501020304")]
        [TestCase(@"HTTPS 1 . ech=AAQBAgME",                       "0001000005" + "0006" + "000401020304")]
        public void TheTextOfARecord_IsItsOctets(String Text, String RData)
        {

            var record = ADNSResourceRecord.ParseZoneFileString($"x.example. 300 IN {Text}");

            Assert.That(RDataOf(record),                                                            Is.EqualTo(RData));
            Assert.That(RDataOf(ADNSResourceRecord.ParseZoneFileString(record.ToZoneFileString())), Is.EqualTo(RData), "and again from its own text");

        }

        #endregion

        #region AZoneFile_Means(Lines, Meant)

        [TestCase("www IN 77 A 192.0.2.1\nftp IN A 192.0.2.2\n",      "ftp.z.test. 77")]
        [TestCase("$ORIGIN sub\nwww IN A 192.0.2.1\n",                "www.sub.z.test. 60")]
        [TestCase("www IN A 192.0.2.1\n$ORIGIN sub.z.test.\n  IN TXT x\n", "www.z.test. 60")]
        public void AZoneFile_Means(String Lines, String Meant)
        {

            var last = DNSZoneFile.Parse(Lines, DomainName.Parse("z.test."), TimeSpan.FromSeconds(60)).Last();

            Assert.That($"{last.DomainName.FullName} {last.TimeToLive.TotalSeconds}", Is.EqualTo(Meant));

        }

        #endregion

        #region WhatDoesNotMatch_IsRefused(Lines)

        [TestCase("www IN TXT \"a b\n")]
        [TestCase("www IN TXT ( \"a b\" \n")]
        [TestCase("www IN TXT \"a b\" )\n")]
        public void WhatDoesNotMatch_IsRefused(String Lines)
        {
            Assert.That(DNSZoneFile.TryParse("$TTL 60\n" + Lines, out _, out _, DomainName.Parse("z.test.")), Is.False);
        }

        #endregion

        #region TheTimersOfAnSOA_AreNumbersWithoutASign()

        [Test]
        public void TheTimersOfAnSOA_AreNumbersWithoutASign()
        {

            var soa = ADNSResourceRecord.ParseZoneFileString("x.example. 300 IN SOA ns.example. host.example. 4294967295 4294967295 1 2 3");

            Assert.That(soa.ToZoneFileString(), Does.Contain("4294967295 4294967295 1 2 3"));

        }

        #endregion

    }

}
