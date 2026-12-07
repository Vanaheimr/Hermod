/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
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
using System.Diagnostics.CodeAnalysis;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// The SUBSCRIBE TLV of DNS Push Notifications (RFC 8765 §6.2.1): a client
    /// asks to be told about the records of one name, type and class.
    /// </summary>
    /// <remarks>
    /// <para>
    /// TYPE and CLASS 255 mean "ALL" here, not "ANY": every type, every class
    /// (§6.2.1). The name is matched as it is: an asterisk matches only an
    /// asterisk, never as a wildcard.
    /// </para>
    /// <para>
    /// A SUBSCRIBE whose data cannot be read - a name that does not end, a
    /// compression pointer, octets after the class - stays a plain
    /// <see cref="DSOTLV"/> when a message is parsed: the server answers it
    /// FORMERR (§6.2.2) and keeps the session.
    /// </para>
    /// </remarks>
    public sealed class DSOSubscribeTLV : DSOTLV
    {

        #region Properties

        /// <summary>
        /// The name.
        /// </summary>
        public DNSServiceName          Name     { get; }

        /// <summary>
        /// The type; <see cref="DNSResourceRecordTypes.Any"/> for all of them.
        /// </summary>
        public DNSResourceRecordTypes  RRType   { get; }

        /// <summary>
        /// The class; <see cref="DNSQueryClasses.ANY"/> for all of them.
        /// </summary>
        public DNSQueryClasses         Class    { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a SUBSCRIBE TLV.
        /// </summary>
        /// <param name="Name">The name.</param>
        /// <param name="RRType">The type; <see cref="DNSResourceRecordTypes.Any"/> for all of them.</param>
        /// <param name="Class">The class; <see cref="DNSQueryClasses.ANY"/> for all of them.</param>
        public DSOSubscribeTLV(DNSServiceName          Name,
                               DNSResourceRecordTypes  RRType,
                               DNSQueryClasses         Class   = DNSQueryClasses.IN)

            : base(DSOType.Subscribe,
                   DSOPushWire.NameTypeClass(Name, RRType, Class))

        {

            this.Name    = Name;
            this.RRType  = RRType;
            this.Class   = Class;

        }

        #endregion


        #region (static) TryRead(Data, out TLV)

        /// <summary>
        /// Read the data of a SUBSCRIBE TLV: exactly one uncompressed name, a type
        /// and a class (§6.2.1).
        /// </summary>
        /// <param name="Data">The DSO-DATA.</param>
        /// <param name="TLV">The TLV.</param>
        public static Boolean TryRead(ReadOnlySpan<Byte>                        Data,
                                      [NotNullWhen(true)] out DSOSubscribeTLV?  TLV)
        {

            TLV = null;

            if (!DSOPushWire.TryReadName(Data, out var name, out var length) ||
                Data.Length != length + 4)
            {
                return false;
            }

            TLV = new DSOSubscribeTLV(
                      name,
                      (DNSResourceRecordTypes) BinaryPrimitives.ReadUInt16BigEndian(Data[length..]),
                      (DNSQueryClasses)        BinaryPrimitives.ReadUInt16BigEndian(Data[(length + 2)..])
                  );

            return true;

        }

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this SUBSCRIBE TLV.
        /// </summary>
        public override String ToString()
            => $"Subscribe {Name} {RRType} {Class}";

        #endregion

    }


    /// <summary>
    /// The UNSUBSCRIBE TLV of DNS Push Notifications (RFC 8765 §6.4.1): a client
    /// ends the subscription it began with a SUBSCRIBE of this MESSAGE ID.
    /// </summary>
    /// <remarks>
    /// One that cannot be read - data that is not two octets - stays a plain
    /// <see cref="DSOTLV"/>, and the server aborts the connection over it: an
    /// UNSUBSCRIBE is unidirectional and has no answer to carry an error.
    /// </remarks>
    public sealed class DSOUnsubscribeTLV : DSOTLV
    {

        #region Data

        /// <summary>
        /// The length of the data of an UNSUBSCRIBE TLV: one MESSAGE ID.
        /// </summary>
        public const Int32 DataLength = 2;

        #endregion

        #region Properties

        /// <summary>
        /// The MESSAGE ID of the SUBSCRIBE that began the subscription.
        /// </summary>
        public UInt16  SubscribeMessageId    { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create an UNSUBSCRIBE TLV.
        /// </summary>
        /// <param name="SubscribeMessageId">The MESSAGE ID of the SUBSCRIBE that began the subscription.</param>
        public DSOUnsubscribeTLV(UInt16 SubscribeMessageId)

            : base(DSOType.Unsubscribe,
                   [ (Byte) (SubscribeMessageId >> 8), (Byte) SubscribeMessageId ])

        {
            this.SubscribeMessageId = SubscribeMessageId;
        }

        #endregion


        #region (static) TryRead(Data, out TLV)

        /// <summary>
        /// Read the data of an UNSUBSCRIBE TLV: exactly two octets (§6.4.1).
        /// </summary>
        /// <param name="Data">The DSO-DATA.</param>
        /// <param name="TLV">The TLV.</param>
        public static Boolean TryRead(ReadOnlySpan<Byte>                          Data,
                                      [NotNullWhen(true)] out DSOUnsubscribeTLV?  TLV)
        {

            TLV = Data.Length == DataLength
                      ? new DSOUnsubscribeTLV(BinaryPrimitives.ReadUInt16BigEndian(Data))
                      : null;

            return TLV is not null;

        }

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this UNSUBSCRIBE TLV.
        /// </summary>
        public override String ToString()
            => $"Unsubscribe {SubscribeMessageId}";

        #endregion

    }


    /// <summary>
    /// The RECONFIRM TLV of DNS Push Notifications (RFC 8765 §6.5.1): a client
    /// tells the server that one record it was given may no longer be true.
    /// </summary>
    /// <remarks>
    /// The RDATA is kept as it came: it may hold compression pointers, which
    /// count from the start of the message, not of this TLV (§6.5.1). One that
    /// cannot be read - a name that does not end or a compression pointer in
    /// the owner name, no room for type and class - stays a plain
    /// <see cref="DSOTLV"/>.
    /// </remarks>
    public sealed class DSOReconfirmTLV : DSOTLV
    {

        #region Properties

        /// <summary>
        /// The owner name of the record.
        /// </summary>
        public DNSServiceName          Name     { get; }

        /// <summary>
        /// The type of the record; never <see cref="DNSResourceRecordTypes.Any"/> from a compliant client.
        /// </summary>
        public DNSResourceRecordTypes  RRType   { get; }

        /// <summary>
        /// The class of the record; never <see cref="DNSQueryClasses.ANY"/> from a compliant client.
        /// </summary>
        public DNSQueryClasses         Class    { get; }

        /// <summary>
        /// The RDATA of the record, as it came.
        /// </summary>
        public ReadOnlyMemory<Byte>    RData    { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a RECONFIRM TLV.
        /// </summary>
        /// <param name="Name">The owner name of the record.</param>
        /// <param name="RRType">The type of the record.</param>
        /// <param name="Class">The class of the record.</param>
        /// <param name="RData">The uncompressed RDATA of the record.</param>
        public DSOReconfirmTLV(DNSServiceName          Name,
                               DNSResourceRecordTypes  RRType,
                               DNSQueryClasses         Class,
                               ReadOnlySpan<Byte>      RData)

            : base(DSOType.Reconfirm,
                   [ .. DSOPushWire.NameTypeClass(Name, RRType, Class), .. RData ])

        {

            this.Name    = Name;
            this.RRType  = RRType;
            this.Class   = Class;
            this.RData   = RData.ToArray();

        }

        /// <summary>
        /// Create a RECONFIRM TLV for the given record.
        /// </summary>
        /// <param name="ResourceRecord">The record that may no longer be true.</param>
        public DSOReconfirmTLV(IDNSResourceRecord ResourceRecord)

            : this(ResourceRecord.DomainName,
                   ResourceRecord.Type,
                   ResourceRecord.Class,
                   ADNSResourceRecord.RDataOf(ResourceRecord))

        { }

        #endregion


        #region (static) TryRead(Data, out TLV)

        /// <summary>
        /// Read the data of a RECONFIRM TLV: an uncompressed owner name, a type, a
        /// class and the RDATA, whose length is what is left (§6.5.1).
        /// </summary>
        /// <param name="Data">The DSO-DATA.</param>
        /// <param name="TLV">The TLV.</param>
        public static Boolean TryRead(ReadOnlySpan<Byte>                        Data,
                                      [NotNullWhen(true)] out DSOReconfirmTLV?  TLV)
        {

            TLV = null;

            if (!DSOPushWire.TryReadName(Data, out var name, out var length) ||
                Data.Length < length + 4)
            {
                return false;
            }

            TLV = new DSOReconfirmTLV(
                      name,
                      (DNSResourceRecordTypes) BinaryPrimitives.ReadUInt16BigEndian(Data[length..]),
                      (DNSQueryClasses)        BinaryPrimitives.ReadUInt16BigEndian(Data[(length + 2)..]),
                      Data[(length + 4)..]
                  );

            return true;

        }

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this RECONFIRM TLV.
        /// </summary>
        public override String ToString()
            => $"Reconfirm {Name} {RRType} {Class} ({RData.Length} octets of RDATA)";

        #endregion

    }


    /// <summary>
    /// The names on the wire of the DNS Push TLVs.
    /// </summary>
    internal static class DSOPushWire
    {

        /// <summary>
        /// An uncompressed name, a type and a class.
        /// </summary>
        public static Byte[] NameTypeClass(DNSServiceName          Name,
                                           DNSResourceRecordTypes  RRType,
                                           DNSQueryClasses         Class)
        {

            using var wire = new MemoryStream();

            Name.Serialize(wire, 0, UseCompression: false, Offsets: []);

            wire.WriteUInt16BE((UInt16) RRType);
            wire.WriteUInt16BE((UInt16) Class);

            return wire.ToArray();

        }

        /// <summary>
        /// Read an uncompressed name at the start of the data: labels of at most
        /// 63 octets, 255 octets in all, ending with the root label (RFC 1035
        /// §3.1). A compression pointer is refused: in the data of a TLV it could
        /// only point into the header in front of it.
        /// </summary>
        /// <param name="Data">The data.</param>
        /// <param name="Name">The name.</param>
        /// <param name="Length">How many octets of the data the name takes.</param>
        public static Boolean TryReadName(ReadOnlySpan<Byte>                       Data,
                                          [NotNullWhen(true)] out DNSServiceName?  Name,
                                          out Int32                                Length)
        {

            Name    = null;
            Length  = 0;

            var offset = 0;

            while (true)
            {

                // The root label at offset 254 at the latest: 255 octets in all.
                if (offset >= Data.Length || offset >= 255)
                    return false;

                var label = Data[offset];

                if (label == 0)
                    break;

                // A pointer (0xC0) or one of the two label types RFC 6891 §5
                // retired (0x40, 0x80).
                if (label > 63)
                    return false;

                offset += 1 + label;

            }

            Length = offset + 1;

            try
            {

                var text = DNSTools.ExtractName(new MemoryStream(Data[..Length].ToArray()));

                return DNSServiceName.TryParse(text, out Name, out _);

            }
            catch (Exception e) when (e is IOException or InvalidDataException or ArgumentException or FormatException)
            {
                return false;
            }

        }

    }

}
