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

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS
{

    /// <summary>
    /// A label is up to 63 octets, any octets (RFC 2181 §11), and a name is written with
    /// the escapes of RFC 1035 §5.1. Two names are the same if they differ in the case of
    /// ASCII letters, and of nothing else (RFC 4343 §3).
    /// </summary>
    [TestFixture]
    public class DNSNames_Tests
    {

        #region (private) Wire(Labels)

        private static Byte[] Wire(params Byte[][] Labels)
            => [ .. Labels.SelectMany(label => (Byte[]) [ (Byte) label.Length, .. label ]), 0 ];

        private static Byte[] Written(DNSServiceName Name)
        {
            using var stream = new MemoryStream();
            new SRV(Name, DNSQueryClasses.IN, TimeSpan.Zero, 1, 2, IPPort.Parse(3), DomainName.Parse("ns.example.")).Serialize(stream, false, null);
            return stream.ToArray();
        }

        #endregion


        #region ALabel_IsItsOctets_InBothDirections(Label, Text)

        [TestCase(new Byte[] { 0x61 },             "a")]
        [TestCase(new Byte[] { 0x61, 0x2E, 0x62 }, @"a\.b")]
        [TestCase(new Byte[] { 0xFF, 0xFE },       @"\255\254")]
        public void ALabel_IsItsOctets_InBothDirections(Byte[] Label, String Text)
        {

            var wire = Wire(Label, [ 0x74 ]);
            var name = DNSTools.ExtractDNSServiceName(new MemoryStream(wire));

            Assert.That(name.FullName,                                         Is.EqualTo(Text + ".t."));
            Assert.That(Written(name)[..wire.Length],                          Is.EqualTo(wire));
            Assert.That(Written(DNSServiceName.Parse(Text + ".t."))[..wire.Length], Is.EqualTo(wire));

        }

        #endregion

        #region OnlyTheCaseOfASCIILettersIsNoDifference()

        [Test]
        public void OnlyTheCaseOfASCIILettersIsNoDifference()
        {

            var zone = new InMemoryDNSZone().AddZoneFile("$ORIGIN example.\n$TTL 300\n@ IN SOA ns host.example. 1 2 3 4 5\n@ IN NS ns\nabc IN TXT a\n\\195\\164 IN TXT b\n");

            static String[] Ask(InMemoryDNSZone Zone, params Byte[] Label)
                => [ .. Zone.Lookup(new DNSQuestion(DNSTools.ExtractDNSServiceName(new MemoryStream(Wire(Label, "example"u8.ToArray()))),
                                                    DNSResourceRecordTypes.TXT,
                                                    DNSQueryClasses.IN)).Result.AnswerRRs.OfType<TXT>().Select(txt => txt.Text) ];

            Assert.That(Ask(zone, 0x41, 0x62, 0x43), Is.EqualTo(new[] { "a" }));
            Assert.That(Ask(zone, 0xC3, 0xA4),       Is.EqualTo(new[] { "b" }));
            Assert.That(Ask(zone, 0xC3, 0x84),       Is.Empty, "the octets of an upper case umlaut are others");

        }

        #endregion

    }

}
