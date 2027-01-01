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

using System.Buffers.Binary;
using System.Text;

using Org.BouncyCastle.Bcpg;
using Org.BouncyCastle.Bcpg.OpenPgp;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod
{

    /// <summary>
    /// The octets of an OpenPGP object, ready for BouncyCastle: without the checksum of its armor, and
    /// without the packets RFC 9580 wants passed over. BouncyCastle refuses the whole object for either
    /// of them.
    /// </summary>
    internal static class PgpPackets
    {

        #region Decode(Input)

        /// <summary>
        /// The packets of an OpenPGP object, armored or binary, that there is something to do with.
        /// </summary>
        /// <param name="Input">The object.</param>
        internal static MemoryStream Decode(Stream Input)
            => Decode(Input, out _);

        /// <param name="Input">The object.</param>
        /// <param name="Malformed">Whether a signature was passed over, as it cannot be read.</param>
        internal static MemoryStream Decode(Stream Input, out Boolean Malformed)
        {

            using var octets = new MemoryStream();
            Input.CopyTo(octets);

            var binary = octets.ToArray();

            // The first octet of a packet has its highest bit set (RFC 9580 §4.2), no armor has.
            if (binary.Length > 0 && (binary[0] & 0x80) == 0)
            {

                using var decoder = PgpUtilities.GetDecoderStream(new MemoryStream(WithoutChecksum(binary)));
                using var decoded = new MemoryStream();
                decoder.CopyTo(decoded);

                binary = decoded.ToArray();

            }

            return new MemoryStream(Readable(binary, out Malformed), writable: false);

        }

        #endregion

        #region (private) WithoutChecksum(Armored)

        /// <summary>
        /// An armor without its CRC24 footer: "An implementation MUST NOT reject an OpenPGP object when
        /// the CRC24 footer is present, missing, malformed, or disagrees with the computed CRC24 sum"
        /// (RFC 9580 §6.1). What is encrypted has the MDC to tell a changed octet, and what is signed
        /// its signature.
        /// </summary>
        private static Byte[] WithoutChecksum(Byte[] Armored)
        {

            var text     = Encoding.Latin1.GetString(Armored);
            var kept     = new StringBuilder(text.Length);
            var inData   = false;
            var base64   = 0;

            for (var start = 0; start < text.Length; )
            {

                var end   = text.IndexOf('\n', start);
                var next  = end < 0 ? text.Length : end + 1;
                var line  = text.AsSpan(start, next - start).Trim();

                if (line.StartsWith("-----"))
                {
                    inData = false;
                    base64 = 0;
                }

                // An empty line ends the headers of the armor.
                else if (line.IsEmpty)
                    inData = true;

                // A line that begins with "=" is the footer - or the padding of base64 that was wrapped
                // right before it, when what came before is no multiple of four.
                else if (inData && line[0] == '=' && base64 % 4 == 0)
                {
                    start = next;
                    continue;
                }

                else if (inData)
                    base64 += line.Length;

                kept.Append(text, start, next - start);
                start = next;

            }

            return Encoding.Latin1.GetBytes(kept.ToString());

        }

        #endregion

        #region Readable(Packets, out Malformed)

        /// <summary>
        /// A sequence of packets without those to pass over:
        /// <para>
        /// - a Marker and a Padding packet: "Such a packet MUST be ignored when received" (RFC 9580 §5.8, §5.14),
        /// </para>
        /// <para>
        /// - a packet of an unknown type from 40 on: "an unknown non-critical packet MUST be ignored" (§4.3),
        /// </para>
        /// <para>
        /// - a signature that cannot be read: an implementation "MUST NOT halt processing on the packet
        /// stream or reject other signatures in the same packet stream just because an unknown or
        /// invalid signature exists" (§5.2.5),
        /// </para>
        /// <para>
        /// - a session key in a packet of another version than the encrypted data: "MUST discard any
        /// preceding ESK packet with a version that does not align with the version of the payload"
        /// (§10.3.2.1).
        /// </para>
        /// </summary>
        /// <param name="Packets">The packets, binary.</param>
        /// <param name="Malformed">Whether a signature was passed over.</param>
        /// <exception cref="PgpException">A packet of an unknown critical type: an implementation "MUST reject the whole packet sequence" (§4.3).</exception>
        internal static Byte[] Readable(Byte[] Packets, out Boolean Malformed)
        {

            Malformed = false;

            using var kept = new MemoryStream(Packets.Length);

            for (var start = 0; start < Packets.Length; )
            {

                // Cut off, or no packet at all: BouncyCastle says what it is.
                if (!TryNext(Packets, start, out var type, out var end))
                {
                    kept.Write(Packets.AsSpan(start));
                    break;
                }

                var packet = Packets.AsSpan(start, end - start);
                start = end;

                switch (type)
                {

                    case 10 or 21 or >= 40:
                        continue;

                    case 0 or 15 or 16 or (>= 22 and < 40):
                        throw new PgpException($"An unknown critical packet, of type {type}: the message is not read!");

                    case 2 or 4:
                        if (!CanBeRead(packet))
                        {
                            Malformed = true;
                            continue;
                        }
                        break;

                    case 1 or 3:
                        if (!CanBeRead(packet))
                            continue;
                        break;

                }

                kept.Write(packet);

            }

            return kept.ToArray();

        }

        #endregion

        #region (private) CanBeRead(Packet), TryNext(Packets, Start, out Type, out End)

        private static Boolean CanBeRead(ReadOnlySpan<Byte> Packet)
        {
            try
            {
                using var input = new BcpgInputStream(new MemoryStream(Packet.ToArray()));
                return input.ReadPacket() is not null;
            }
            // UnsupportedPacketVersionException is an Exception and no more, and a broken packet throws
            // whatever its reader runs into.
            catch (Exception)
            {
                return false;
            }
        }

        /// <summary>
        /// The type of the packet that begins at Start, and where it ends (RFC 9580 §4.2) - false when it
        /// does not end within the packets, or none begins there.
        /// </summary>
        private static Boolean TryNext(ReadOnlySpan<Byte> Packets, Int32 Start, out Int32 Type, out Int32 End)
        {

            Type = 0;
            End  = 0;

            var first    = Packets[Start];
            var position = (Int64) Start + 1;

            if ((first & 0x80) == 0)
                return false;

            // The legacy format: the length of the length is in the first octet - or there is none, and
            // the packet is all there is (§4.2.2).
            if ((first & 0x40) == 0)
            {

                Type = (first >> 2) & 0x0F;

                var octets = (first & 0x03) == 3 ? 0 : 1 << (first & 0x03);

                if (octets == 0)
                {
                    End = Packets.Length;
                    return true;
                }

                if (position + octets > Packets.Length)
                    return false;

                Int64 length = 0;
                foreach (var octet in Packets.Slice((Int32) position, octets))
                    length = length << 8 | octet;

                position += octets + length;

            }

            // The OpenPGP format (§4.2.1): in one octet, two or five - or the length of a part of the
            // body, with another length after it.
            else
            {

                Type = first & 0x3F;

                for (var partial = true; partial; )
                {

                    if (position >= Packets.Length)
                        return false;

                    var length = Packets[(Int32) position];

                    partial = length is >= 224 and < 255;

                    var octets = length < 192 || partial
                                     ? 1
                                     : length < 224
                                           ? 2
                                           : 5;

                    if (position + octets > Packets.Length)
                        return false;

                    position += octets + (octets, partial) switch {
                                             (1, false)  => length,
                                             (1, true)   => 1L << (length & 0x1F),
                                             (2, _)      => ((length - 192) << 8) + Packets[(Int32) position + 1] + 192,
                                             _           => BinaryPrimitives.ReadUInt32BigEndian(Packets.Slice((Int32) position + 1, 4))
                                         };

                }

            }

            if (position > Packets.Length)
                return false;

            End = (Int32) position;
            return true;

        }

        #endregion

    }

}
