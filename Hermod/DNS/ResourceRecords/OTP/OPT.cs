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

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// The DNS OPT (pseudo) resource record for DNS Extension Mechanisms (EDNS)
    /// https://www.rfc-editor.org/rfc/rfc6891
    /// </summary>
    public class OPT : IDNSPseudoResourceRecord, IDNSResourceRecord
    {

        #region Data

        /// <summary>
        /// The DNS OPT resource record type identifier.
        /// </summary>
        public const DNSResourceRecordTypes TypeId = DNSResourceRecordTypes.OPT;

        public DNSResourceRecordTypes Type
            => TypeId;

        #endregion

        #region Properties

        public UInt16                   UDPPayloadSize    { get; }  // Stored in Class field
        public Byte                     ExtendedRCODE     { get; }
        public Byte                     Version           { get; }
        public UInt16                   Flags             { get; }

        /// <summary>
        /// The "DNSSEC OK" bit — the most significant bit of the flags field
        /// (RFC 3225 §3, RFC 4035 §3.2.1). A querier sets it to say it can make
        /// use of the RRSIG and NSEC/NSEC3 records, and a responder that sees it
        /// clear MUST leave them out.
        /// </summary>
        public Boolean                  DnssecOK
            => (Flags & DnssecOKFlag) != 0;

        /// <summary>
        /// The "DNSSEC OK" bit within <see cref="Flags"/>.
        /// </summary>
        public const UInt16             DnssecOKFlag      = 0x8000;

        /// <summary>
        /// The flags of the OPT record a response carries, where this one came with
        /// the request: "The DO bit of the query MUST be copied in the response"
        /// (RFC 3225 §3). The other bits are reserved, and are sent as zero (RFC 6891 §6.1.4).
        /// </summary>
        public UInt16                   ResponseFlags
            => (UInt16) (Flags & DnssecOKFlag);

        public IEnumerable<EDNSOption>  Options           { get; } = [];



        public DNSQueryClasses          Class             { get; }

        public DNSServiceName           DomainName  => throw new NotImplementedException();

        public DateTimeOffset           EndOfLife         { get; }

        public String?                  RText       => throw new NotImplementedException();

        public IPAddress?              Source      => throw new NotImplementedException();

        public TimeSpan                 TimeToLive        { get; }

        /// <summary>
        /// Whether this OPT record came as it has to: at the root, and with options that end
        /// where its RDATA does.
        /// </summary>
        internal Boolean                IsWellFormed      { get; } = true;

        #endregion

        #region (static) CannotBeProcessed(Request)

        /// <summary>
        /// Whether a request is to be answered FORMERR because of its OPT record: "If there is a
        /// problem with processing the OPT record itself, such as an option value that is badly
        /// formatted or that includes out-of-range values, a FORMERR MUST be returned. If this
        /// occurs, the response MUST include an OPT record" (RFC 6891 §7). So it is for "a query
        /// message with more than one OPT RR" (§6.1.1).
        /// </summary>
        internal static Boolean CannotBeProcessed(DNSPacket Request)
        {

            var records = Request.AdditionalRRs.OfType<OPT>().ToArray();

            return records.Length > 1 ||
                   records.Any(record => !record.IsWellFormed);

        }

        #endregion

        #region Constructor

        #region OPT(DomainName Stream)

        public OPT(DomainName       DomainName,
                   DNSQueryClasses  Class,
                   UInt32           TTL,
                   Stream           Stream)

            //: this(DNSService.Parse(DomainName.FullName),
            //       Stream)

        { }


        /// <summary>
        /// Create a new OPT resource record from the given name and stream.
        /// The stream position must be right after the TYPE field has been read.
        /// Reads: CLASS (2), TTL (4), RDLENGTH (2), then RDATA (EDNS options).
        /// </summary>
        /// <param name="DomainName">The domain name of this OPT resource record.</param>
        /// <param name="Stream">A stream containing the OPT resource record data.</param>
        public OPT(DNSServiceName  DomainName,
                   Stream          Stream)
        {

            // "MUST be 0 (root domain)" (RFC 6891 §6.1.2)
            this.IsWellFormed    = DomainName.FullName == ".";

            // CLASS = UDP payload size
            this.UDPPayloadSize  = Stream.ReadUInt16BE();
            this.Class           = (DNSQueryClasses) UDPPayloadSize;

            // TTL = Extended RCODE (8), Version (8), Flags (16)
            var ttlBytes         = Stream.ReadUInt32BE();
            this.ExtendedRCODE   = (Byte)   (ttlBytes >> 24);
            this.Version         = (Byte)   ((ttlBytes >> 16) & 0xFF);
            this.Flags           = (UInt16) (ttlBytes & 0xFFFF);
            this.TimeToLive      = TimeSpan.Zero;
            this.EndOfLife       = DateTimeOffset.MaxValue;

            // RDLENGTH
            var rdLength         = Stream.ReadUInt16BE();

            // Parse EDNS options from RDATA
            var options          = new List<EDNSOption>();
            var bytesRead        = 0;

            while (bytesRead < rdLength)
            {

                if (rdLength - bytesRead < 4)
                {
                    // Remaining bytes too short for another option header — skip
                    this.IsWellFormed = false;
                    Stream.Seek(rdLength - bytesRead, SeekOrigin.Current);
                    break;
                }

                var optionCode    = Stream.ReadUInt16BE();
                var optionLength  = Stream.ReadUInt16BE();
                bytesRead        += 4;

                if (optionLength > rdLength - bytesRead)
                {
                    // Malformed: option claims more data than available — skip rest
                    this.IsWellFormed = false;
                    Stream.Seek(rdLength - bytesRead, SeekOrigin.Current);
                    break;
                }

                var optionData    = new Byte[optionLength];
                if (optionLength > 0)
                    Stream.ReadExactly(optionData, 0, optionLength);
                bytesRead        += optionLength;

                options.Add(
                    EDNSOption.Parse(optionCode, optionData)
                );

            }

            this.Options = options;

        }

        #endregion

        #region OPT(UDPPayloadSize, ExtendedRCODE, Version, Flags, Options = null)

        /// <summary>
        /// Create a new DNS OPT resource record.
        /// </summary>
        /// <param name="UDPPayloadSize">The UDP payload size.</param>
        /// <param name="ExtendedRCODE">The extended RCODE of this OPT resource record.</param>
        /// <param name="Version">The version of this OPT resource record.</param>
        /// <param name="Flags">The flags of this OPT resource record.</param>
        /// <param name="Options">An optional enumeration of EDNS options.</param>
        public OPT(UInt16                    UDPPayloadSize,
                   Byte                      ExtendedRCODE,
                   Byte                      Version,
                   UInt16                    Flags,
                   IEnumerable<EDNSOption>?  Options   = null)
        {

            this.UDPPayloadSize  = UDPPayloadSize;
            this.ExtendedRCODE   = ExtendedRCODE;
            this.Version         = Version;
            this.Flags           = Flags;
            this.Options         = Options ?? [];

        }

        #endregion

        #endregion



        /// <summary>
        /// Serialize the OPT RR to a byte array for inclusion in a DNS packet.
        /// </summary>
        /// <returns>The serialized byte array representing the OPT RR.</returns>
        public Byte[] Serialize()
        {

            var rrBytes = new List<Byte> {

                              // Name: Root domain (empty label followed by 0)
                              0x00,                // End of domain name

                              // Type: OPT (41)
                              (Byte) (41 >> 8),    // 0x00
                              (Byte) (41 & 0xFF),  // 0x29

                              // Class: UDP payload size
                              (Byte) (UDPPayloadSize >> 8),
                              (Byte) (UDPPayloadSize & 0xFF),

                              // TTL: Encoded extended RCODE, version, flags
                              ExtendedRCODE,
                              Version,
                              (Byte) (Flags >> 8),
                              (Byte) (Flags & 0xFF)

                          };

            // RDLength: Total length of options
            UInt16 rdLength = (UInt16) Options.Sum(opt => 4 + opt.Length);
            rrBytes.Add((Byte) (rdLength >> 8));
            rrBytes.Add((Byte) (rdLength & 0xFF));

            foreach (var opt in Options)
            {

                rrBytes.Add((Byte) (opt.Code   >>    8));
                rrBytes.Add((Byte) (opt.Code   &  0xFF));

                rrBytes.Add((Byte) (opt.Length >>    8));
                rrBytes.Add((Byte) (opt.Length &  0xFF));

                rrBytes.AddRange(opt.Data);

            }

            return [.. rrBytes];

        }

        public void Serialize(Stream                      Stream,
                              Boolean                     UseCompression       = true,
                              Dictionary<String, Int32>?  CompressionOffsets   = null)
        {

            // Name: Root domain (empty label followed by 0)
            Stream.WriteByte(0x00);  // End of domain name

            // Type: OPT (41)
            Stream.WriteByte((Byte) (41 >>    8));  // 0x00
            Stream.WriteByte((Byte) (41 &  0xFF));  // 0x29

            // Class: UDP payload size
            Stream.WriteByte((Byte) (UDPPayloadSize >> 8));
            Stream.WriteByte((Byte) (UDPPayloadSize & 0xFF));

            // TTL: Encoded extended RCODE, version, flags
            Stream.WriteByte(ExtendedRCODE);
            Stream.WriteByte(Version);

            Stream.WriteByte((Byte) (Flags >> 8));
            Stream.WriteByte((Byte) (Flags & 0xFF));

            // RDLength: Total length of options
            UInt16 rdLength = (UInt16) Options.Sum(opt => 4 + opt.Length);
            Stream.WriteByte((Byte)  (rdLength >> 8));
            Stream.WriteByte((Byte)  (rdLength & 0xFF));

            foreach (var opt in Options)
            {

                Stream.WriteByte((Byte) (opt.Code >> 8));
                Stream.WriteByte((Byte) (opt.Code & 0xFF));

                Stream.WriteByte((Byte) (opt.Length >> 8));
                Stream.WriteByte((Byte) (opt.Length & 0xFF));

                Stream.Write(opt.Data, 0, opt.Data.Length);

            }

        }



        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this DNS record.
        /// </summary>
        public override String ToString()

            => $"{ExtendedRCODE} {Version} {Flags} {Options.Count()} options, {base.ToString()}";

        #endregion

        #region ToZoneFileString()

        /// <summary>
        /// An OPT has no zone-file form, and RFC 6891 §6.1.1 is explicit about it.
        /// </summary>
        /// <remarks>
        /// "OPT RRs MUST NOT be cached, forwarded, or stored in or loaded from
        /// master files." An OPT carries the EDNS parameters of one message and
        /// means nothing outside it — its CLASS is a payload size and its TTL is a
        /// flags field, so even the columns of a master file would be lies.
        /// Refusing is the answer; refusing quietly, by inventing a line, would
        /// not be.
        /// </remarks>
        public String ToZoneFileString()

            => throw new NotSupportedException(
                   "An OPT resource record has no zone-file representation: RFC 6891 §6.1.1 says " +
                   "it \"MUST NOT be cached, forwarded, or stored in or loaded from master files\"."
               );

        #endregion

    }

}
