/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using org.GraphDefined.Vanaheimr.Hermod.HTTP3;
using org.GraphDefined.Vanaheimr.Hermod.HTTP3.Qpack;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP3.QPack
{

    /// <summary>
    /// Tests of the dynamic QPACK table (RFC 9204): the byte-exact Appendix B.2 vector, Duplicate,
    /// encoder↔decoder round trip incl. dynamic reuse, and eviction.
    /// </summary>
    [TestFixture]
    public class QpackDynamicTableTests
    {
        [Test]
        public void Rfc9204_AppendixB2_DecodesDynamicFieldSection()
        {
            var decoder = new QpackDynamicDecoder(220);

            // Encoder stream: Set Capacity 220, Insert :authority www.example.com, Insert :path /sample/path.
            byte[] encoderStream = Convert.FromHexString(
                "3fbd01" +
                "c00f" + "7777772e6578616d706c652e636f6d" +
                "c10c" + "2f73616d706c652f70617468");
            Assert.That(decoder.ProcessEncoderInstructions(encoderStream), Is.EqualTo(QpackResult.Ok));
            Assert.That(decoder.Table.InsertCount, Is.EqualTo(2ul));
            Assert.That(decoder.Table.Size, Is.EqualTo(106ul)); // RFC: size 106 bytes

            // Field section (stream 4): RIC=2, Base=0, two post-base indices.
            byte[] fieldSection = Convert.FromHexString("03811011");
            Assert.That(decoder.Decode(fieldSection, out List<HeaderField> headers), Is.EqualTo(QpackResult.Ok));

            Assert.That(headers.Count, Is.EqualTo(2));
            Assert.That(headers[0].Name, Is.EqualTo(":authority"));
            Assert.That(headers[0].Value, Is.EqualTo("www.example.com"));
            Assert.That(headers[1].Name, Is.EqualTo(":path"));
            Assert.That(headers[1].Value, Is.EqualTo("/sample/path"));
        }

        [Test]
        public void EncoderStream_Duplicate_AddsCopyOfOlderEntry()
        {
            var decoder = new QpackDynamicDecoder(220);
            decoder.ProcessEncoderInstructions(Convert.FromHexString(
                "3fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d706c652f70617468"));

            // Duplicate with relative index 1 ⇒ absolute index InsertCount(2)-1-1 = 0 (:authority).
            Assert.That(decoder.ProcessEncoderInstructions([0x01]), Is.EqualTo(QpackResult.Ok));
            Assert.That(decoder.Table.InsertCount, Is.EqualTo(3ul));
            Assert.That(decoder.Table.TryGetByAbsolute(2, out (string Name, string Value) copy), Is.True);
            Assert.That(copy.Name, Is.EqualTo(":authority"));
            Assert.That(copy.Value, Is.EqualTo("www.example.com"));
        }

        [Test]
        public void EncoderDecoder_RoundTrip_UsesDynamicTable()
        {
            var encoder = new QpackDynamicEncoder();
            var decoder = new QpackDynamicDecoder(4096);
            decoder.ProcessEncoderInstructions(encoder.SetCapacity(4096));

            var headers = new List<HeaderField>
            {
                new(":method", "GET"),
                new(":scheme", "https"),
                new(":authority", "example.org"),
                new(":path", "/index.html"),
                new("custom-header", "custom-value"),
            };

            (byte[] instructions, byte[] section) = encoder.Encode(headers);
            Assert.That(decoder.ProcessEncoderInstructions(instructions), Is.EqualTo(QpackResult.Ok));
            Assert.That(decoder.Decode(section, out List<HeaderField> decoded), Is.EqualTo(QpackResult.Ok));

            Assert.That(decoded.Count, Is.EqualTo(headers.Count));
            for (int i = 0; i < headers.Count; i++)
            {
                Assert.That(decoded[i].Name, Is.EqualTo(headers[i].Name));
                Assert.That(decoded[i].Value, Is.EqualTo(headers[i].Value));
            }
            Assert.That(encoder.Table.InsertCount > 0, Is.True, "Non-static headers must use the dynamic table.");
            Assert.That(decoder.Table.InsertCount, Is.EqualTo(encoder.Table.InsertCount));
        }

        [Test]
        public void RepeatedHeader_ReferencesDynamicEntry_WithoutReinserting()
        {
            var encoder = new QpackDynamicEncoder();
            var decoder = new QpackDynamicDecoder(4096);
            decoder.ProcessEncoderInstructions(encoder.SetCapacity(4096));

            var headers = new List<HeaderField> { new(":authority", "example.org") };

            (byte[] i1, byte[] s1) = encoder.Encode(headers); // inserts
            decoder.ProcessEncoderInstructions(i1);
            Assert.That(decoder.Decode(s1, out _), Is.EqualTo(QpackResult.Ok));
            ulong afterFirst = encoder.Table.InsertCount;
            Assert.That(afterFirst, Is.EqualTo(1ul));

            (byte[] i2, byte[] s2) = encoder.Encode(headers); // references the existing line
            Assert.That(i2, Is.Empty);                                  // no new insert instruction
            Assert.That(encoder.Table.InsertCount, Is.EqualTo(afterFirst)); // no new entry

            Assert.That(decoder.ProcessEncoderInstructions(i2), Is.EqualTo(QpackResult.Ok));
            Assert.That(decoder.Decode(s2, out List<HeaderField> decoded), Is.EqualTo(QpackResult.Ok));
            Expect.Single(decoded);
            Assert.That(decoded[0].Name, Is.EqualTo(":authority"));
            Assert.That(decoded[0].Value, Is.EqualTo("example.org"));
        }

        [Test]
        public void DynamicTable_EvictsOldest_WhenOverCapacity()
        {
            var table = new QpackDynamicTable();
            table.SetCapacity(60); // one line (34 B) fits, two (68 B) do not

            Assert.That(table.Insert("a", "1"), Is.True); // size 1+1+32 = 34
            Assert.That(table.Insert("b", "2"), Is.True); // evicts "a"

            Assert.That(table.InsertCount, Is.EqualTo(2ul));
            Assert.That(table.Size, Is.EqualTo(34ul));
            Assert.That(table.TryGetByAbsolute(0, out _), Is.False, "The oldest entry must be evicted.");
            Assert.That(table.TryGetByAbsolute(1, out (string Name, string Value) e), Is.True);
            Assert.That(e.Name, Is.EqualTo("b"));
        }

        [Test]
        public void DynamicTable_EntryLargerThanCapacity_IsNotInserted()
        {
            var table = new QpackDynamicTable();
            table.SetCapacity(40); // < 34 + payload? "aa"+"bbbbbbbbbb" = 2+10+32 = 44 > 40
            Assert.That(table.Insert("aa", "bbbbbbbbbb"), Is.False);
            Assert.That(table.InsertCount, Is.EqualTo(0ul));
        }

        [Test]
        public void SectionAcknowledgment_ReleasesReferences_ReenablingEviction()
        {
            var encoder = new QpackDynamicEncoder();
            encoder.SetCapacity(80); // holds exactly two entries of 36 B each (name 3 + value 1 + 32)

            encoder.Encode(0, [new HeaderField("x-a", "1")]); // insert abs 0, referenced by stream 0
            encoder.Encode(4, [new HeaderField("x-b", "2")]); // insert abs 1, referenced by stream 4
            Assert.That(encoder.Table.InsertCount, Is.EqualTo(2ul));

            // Stream 8 would need a 3rd entry ⇒ would have to evict abs 0, which is referenced ⇒ no insert.
            encoder.Encode(8, [new HeaderField("x-c", "3")]);
            Assert.That(encoder.Table.InsertCount, Is.EqualTo(2ul));

            // The section acknowledgment for stream 0 releases abs 0.
            encoder.ProcessDecoderInstructions(QpackDynamicDecoder.EncodeSectionAcknowledgment(0));
            Assert.That(encoder.KnownReceivedCount, Is.EqualTo(2ul));

            // Now abs 0 is unreferenced and can be evicted ⇒ the 3rd entry fits.
            encoder.Encode(12, [new HeaderField("x-d", "4")]);
            Assert.That(encoder.Table.InsertCount, Is.EqualTo(3ul));
        }

        [Test]
        public void InsertCountIncrement_AdvancesKnownReceivedCount()
        {
            var encoder = new QpackDynamicEncoder();
            encoder.SetCapacity(4096);
            encoder.Encode(0, [new HeaderField("x-a", "1"), new HeaderField("x-b", "2")]);
            Assert.That(encoder.KnownReceivedCount, Is.EqualTo(0ul));

            encoder.ProcessDecoderInstructions(QpackDynamicDecoder.EncodeInsertCountIncrement(2));
            Assert.That(encoder.KnownReceivedCount, Is.EqualTo(2ul));
        }

        /// <summary>
        /// RFC 9204 Appendix B.2's field section, before the encoder stream that sets the capacity and
        /// inserts what it refers to: the request stream overtook it, as it may on the network. The
        /// Required Insert Count is reconstructed with the capacity the decoder announced, so the
        /// section waits for the inserts. It was reconstructed with the capacity set so far, which was
        /// 0, and the section failed: curl over WSL got a 400 for a GET in 4 of 96 requests.
        /// </summary>
        [Test]
        public void AFieldSection_BeforeTheEncoderStream_WaitsForIt()
        {
            var decoder = new QpackDynamicDecoder(220);
            byte[] fieldSection = Convert.FromHexString("03811011");

            Assert.That(decoder.Decode(fieldSection, out _), Is.EqualTo(QpackResult.Blocked));

            Assert.That(decoder.ProcessEncoderInstructions(Convert.FromHexString(
                "3fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d706c652f70617468")), Is.EqualTo(QpackResult.Ok));
            Assert.That(decoder.Decode(fieldSection, out List<HeaderField> headers), Is.EqualTo(QpackResult.Ok));
            Assert.That(headers.Select(h => (h.Name, h.Value)),
                        Is.EqualTo(new[] { (":authority", "www.example.com"), (":path", "/sample/path") }));
        }

        /// <summary>
        /// The encoder may set no more capacity than the decoder announced (RFC 9204 §3.2.3): 221
        /// against 220 is an encoder stream error (§4.3.1), and the capacity stays as it was.
        /// </summary>
        [Test]
        public void ACapacityAboveTheOneAnnounced_IsAnEncoderStreamError()
        {
            var decoder = new QpackDynamicDecoder(220);

            Assert.That(decoder.ProcessEncoderInstructions(Convert.FromHexString("3fbe01")), Is.EqualTo(QpackResult.DecompressionFailed));
            Assert.That(decoder.Table.Capacity, Is.Zero);
            Assert.That(decoder.ProcessEncoderInstructions(Convert.FromHexString("3fbd01")), Is.EqualTo(QpackResult.Ok));
            Assert.That(decoder.Table.Capacity, Is.EqualTo(220ul));
        }

        /// <summary>
        /// A field section that cannot be decoded is the connection error QPACK_DECOMPRESSION_FAILED
        /// (RFC 9204 §2.2), not an empty list of fields: a server answered that with 400, as a request
        /// without :method. Here a Base below zero: Required Insert Count 1, sign set, Delta Base 1.
        /// </summary>
        [Test]
        public void AFieldSectionThatCannotBeDecoded_IsQpackDecompressionFailed()
        {
            var errors = new List<ulong>();
            var qpack  = new Http3Qpack(4096, weAreClient: false, (code, _) => errors.Add(code));

            Assert.That(qpack.TryDecodeHeaders(0, Convert.FromHexString("0281d1")), Is.Null);
            Assert.That(errors, Is.EqualTo(new[] { Http3Error.QpackDecompressionFailed }));
        }
    }

}
