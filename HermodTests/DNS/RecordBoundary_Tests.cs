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
    /// RDLENGTH says where a record ends (RFC 1035 §4.1.3). A record whose fields end
    /// somewhere else is none, and the next one does not begin where they do.
    /// </summary>
    [TestFixture]
    public class RecordBoundary_Tests
    {

        #region (private) Record(Type, RData, Length = null)

        private static Byte[] Record(DNSResourceRecordTypes Type, Byte[] RData, Int32? Length = null)

            => [ 1, 0x78, 0,
                 (Byte) ((Int32) Type >> 8), (Byte) Type,
                 0, 1,
                 0, 0, 1, 44,
                 0, (Byte) (Length ?? RData.Length),
                 .. RData ];

        #endregion


        #region ARecord_EndsWhereItsFieldsDo(Type, RData)

        [TestCase(DNSResourceRecordTypes.A,           "c0000201")]
        [TestCase(DNSResourceRecordTypes.NS,          "016100")]
        [TestCase(DNSResourceRecordTypes.MX,          "000a016100")]
        [TestCase(DNSResourceRecordTypes.SRV,         "000100020003016100")]
        [TestCase(DNSResourceRecordTypes.HINFO,       "01610162")]
        [TestCase(DNSResourceRecordTypes.NSEC3PARAM,  "0100000000")]
        [TestCase(DNSResourceRecordTypes.NSEC,        "01610000024001")]
        public void ARecord_EndsWhereItsFieldsDo(DNSResourceRecordTypes Type, String RData)
        {

            var rdata = Convert.FromHexString(RData);

            Assert.That(DNSInfo.ReadResourceRecord(new MemoryStream(Record(Type, rdata)))?.Type, Is.EqualTo(Type), "the control");

            Assert.That(() => DNSInfo.ReadResourceRecord(new MemoryStream(Record(Type, [ .. rdata, 0 ]))),
                        Throws.InstanceOf<InvalidDataException>().Or.InnerException.InstanceOf<InvalidDataException>(),
                        "an octet more");

            Assert.That(() => DNSInfo.ReadResourceRecord(new MemoryStream([ .. Record(Type, rdata, rdata.Length - 1), 0, 0, 0, 0 ])),
                        Throws.InstanceOf<InvalidDataException>().Or.InnerException.InstanceOf<InvalidDataException>(),
                        "an octet less, and others behind it");

        }

        #endregion

        #region ANumberThatIsNotAllThere_IsNotCompleted()

        [Test]
        public void ANumberThatIsNotAllThere_IsNotCompleted()
        {

            Byte[] soa = [ 1, 0x61, 0, 1, 0x62, 1, 0x63, 0,  0, 0, 0, 1,  0, 0, 0, 2,  0, 0, 0, 3,  0, 0, 0, 4,  0, 0, 1, 44 ];

            Assert.That((DNSInfo.ReadResourceRecord(new MemoryStream(Record(DNSResourceRecordTypes.SOA, soa))) as SOA)?.Minimum.TotalSeconds,
                        Is.EqualTo(300), "the control");

            Assert.That(() => DNSInfo.ReadResourceRecord(new MemoryStream(Record(DNSResourceRecordTypes.SOA, soa[..^1], soa.Length))),
                        Throws.InstanceOf<Exception>());

        }

        #endregion

        #region AnUnknownFingerprint_IsKept()

        [Test]
        public void AnUnknownFingerprint_IsKept()
        {

            var record = DNSInfo.ReadResourceRecord(new MemoryStream(Record(DNSResourceRecordTypes.SSHFP, [ 99, 98, 1, 2, 3 ]))) as SSHFP;

            Assert.That(record?.Fingerprint, Is.EqualTo(new Byte[] { 1, 2, 3 }));

        }

        #endregion

    }

}
