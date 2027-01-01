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

using System.Text;
using System.Globalization;
using System.Diagnostics.CodeAnalysis;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// The abstract DNS Resource Record class for objects returned in
    /// answers, authorities and additional record DNS responses.
    /// </summary>
    public abstract class ADNSResourceRecord : IDNSResourceRecord
    {

        #region Properties

        /// <summary>
        /// The domain name of this resource record.
        /// </summary>
        public DNSServiceName          DomainName    { get; }

        /// <summary>
        /// The type of this resource record.
        /// </summary>
        public DNSResourceRecordTypes  Type          { get; }

        /// <summary>
        /// The class of this resource record.
        /// </summary>
        public DNSQueryClasses         Class         { get; }

        /// <summary>
        /// The time to live of this resource record.
        /// </summary>
        public TimeSpan                TimeToLive    { get; }



        /// <summary>
        /// The end of life of this resource record.
        /// </summary>
        [NoDNSPaketInformation]
        public DateTimeOffset          EndOfLife     { get; }

        /// <summary>
        /// The source IP address of this resource record, if available.
        /// </summary>
        [NoDNSPaketInformation]
        public IPAddress?             Source        { get; }

        /// <summary>
        /// The text representation of this resource record, if available.
        /// </summary>
        [NoDNSPaketInformation]
        public String?                 RText         { get; }

        #endregion

        #region Constructor(s)

        #region (protected) ADNSResourceRecord(DomainName,     Type, DNSStream)

        protected ADNSResourceRecord(DomainName              DomainName,
                                     DNSResourceRecordTypes  Type,
                                     Stream                  DNSStream)

            : this(DNSServiceName.Parse(
                       DomainName.FullName
                   ),
                   Type,
                   DNSStream)

        { }

        #endregion

        #region TTL handling (RFC 2181 §8)

        /// <summary>
        /// The largest TTL RFC 2181 §8 allows on the wire: "a maximum value of
        /// 2147483647.  That is, a maximum of 2^31 - 1", carried in the low 31
        /// bits with the sign bit zero.
        /// </summary>
        public const UInt32 MaximumTimeToLive = 2147483647;

        /// <summary>
        /// The TTL a received record actually carries, per RFC 2181 §8.
        /// </summary>
        /// <param name="RawTTL">The 32 bits found in the TTL field.</param>
        /// <remarks>
        /// §8 settles what RFC 1035 left open — whether the field is signed, and
        /// how many of its bits count — and for the values that break its rule it
        /// names one outcome rather than leaving it to taste: "Implementations
        /// should treat TTL values received with the most significant bit set as
        /// if the entire value received was zero."
        ///
        /// Reading such a value literally is not a harmless over-read. The
        /// constructor turns the TTL into <see cref="EndOfLife"/>, so 0x80000001
        /// becomes an expiry 68 years out and 0xFFFFFFFF one 136 years out: an
        /// entry that never expires again, which is the outcome §8 exists to
        /// prevent. The freedom §8 grants next — "free to place an upper bound on
        /// any TTL received" — is a separate matter and is not exercised here.
        /// </remarks>
        private static UInt32 ReceivedTimeToLive(UInt32 RawTTL)

            => (RawTTL & 0x80000000) != 0
                   ? 0
                   : RawTTL;

        #endregion

        #region (protected) ADNSResourceRecord(DNSServiceName, Type, DNSStream)

        /// <summary>
        /// Create a new DNS resource record from the given name, type and DNS stream.
        /// </summary>
        /// <param name="DNSServiceName">A DNS service name.</param>
        /// <param name="Type">A valid DNS resource record type.</param>
        /// <param name="DNSStream">A stream containing the DNS resource record data.</param>
        protected ADNSResourceRecord(DNSServiceName          DNSServiceName,
                                     DNSResourceRecordTypes  Type,
                                     Stream                  DNSStream)
        {

            this.DomainName  = DNSServiceName;
            this.Type        = Type;
            this.Class       = (DNSQueryClasses)    DNSStream.ReadUInt16BE();  //((DNSStream.ReadByte() & Byte.MaxValue) <<  8 |  DNSStream.ReadByte() & Byte.MaxValue);
            this.TimeToLive  = TimeSpan.FromSeconds(ReceivedTimeToLive(DNSStream.ReadUInt32BE()));
            this.EndOfLife   = Timestamp.Now + TimeToLive;

            //var RDLength     = (DNSStream.ReadByte() & Byte.MaxValue) << 8 | DNSStream.ReadByte() & Byte.MaxValue;

        }

        #endregion

        #region (protected) ADNSResourceRecord(DomainName,     Type, Class, TimeToLive, RText = null)

        protected ADNSResourceRecord(DomainName              DomainName,
                                     DNSResourceRecordTypes  Type,
                                     DNSQueryClasses         Class,
                                     TimeSpan                TimeToLive,
                                     String?                 RText   = null)

            : this(DNSServiceName.Parse(
                       DomainName.FullName
                   ),
                   Type,
                   Class,
                   TimeToLive,
                   RText)

        { }

        #endregion

        #region (protected) ADNSResourceRecord(DNSServiceName, Type, Class, TimeToLive, RText = null)

        protected ADNSResourceRecord(DNSServiceName          DNSServiceName,
                                     DNSResourceRecordTypes  Type,
                                     DNSQueryClasses         Class,
                                     TimeSpan                TimeToLive,
                                     String?                 RText   = null)
        {

            this.DomainName  = DNSServiceName;
            this.Type        = Type;
            this.Class       = Class;
            this.TimeToLive  = TimeToLive;
            this.EndOfLife   = Timestamp.Now + TimeToLive;
            this.RText       = RText;

        }

        #endregion

        #endregion


        #region (private static) TryParseZoneFileRData(DNSServiceName, DomainName, Type, Class, TimeToLive, RData)

        private static Boolean TryParseZoneFileRData(DNSServiceName                               DNSServiceName,
                                                     DomainName?                                  DomainName,
                                                     DNSResourceRecordTypes                       Type,
                                                     DNSQueryClasses                              Class,
                                                     TimeSpan                                     TimeToLive,
                                                     String                                       RData,
                                                     [NotNullWhen(true)] out IDNSResourceRecord?  ResourceRecord,
                                                     DomainName?                                  Origin   = null)
        {

            // RFC 3597 §5: the generic RDATA encoding. It is tried first because
            // it is unambiguous — no type-specific presentation format begins
            // with the \# token — and because it is the only form available for a
            // type with no parser behind it.
            if (TryParseGenericRData(RData, out var genericRData))
            {

                ResourceRecord = ReadBackFromWire(
                                     DNSServiceName,
                                     Type,
                                     Class,
                                     TimeToLive,
                                     genericRData
                                 );

                return ResourceRecord is not null;

            }

            // A record built by a type parser is always class IN, because that is
            // the only class a JSON API has — but a zone file states one, RFC 1035
            // §3.2.4 defines more than one, and the zone and the wire both honour
            // whatever the record says. Rather than teach thirty-nine parsers a
            // class they have no use for, a record that came back in the wrong one
            // is rebuilt through the wire form, which carries the class already.
            Boolean InTheClassTheLineStated(ref IDNSResourceRecord? Record)
            {

                if (Record is null)
                    return false;

                if (Record.Class == Class)
                    return true;

                Record = ReadBackFromWire(DNSServiceName, Type, Class, TimeToLive, RDataOf(Record));

                return Record is not null;

            }

            if (DomainName is not null)
            {

                ResourceRecord = Type switch {

                    DNSResourceRecordTypes.A           => A.         TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.AAAA        => AAAA.      TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.NS          => NS.        TryParseFromJSON(DomainName, TimeToLive, RData, Origin),
                    DNSResourceRecordTypes.CNAME       => CNAME.     TryParseFromJSON(DomainName, TimeToLive, RData, Origin),
                    DNSResourceRecordTypes.SOA         => SOA.       TryParseFromJSON(DomainName, TimeToLive, RData, Origin),
                    DNSResourceRecordTypes.PTR         => PTR.       TryParseFromJSON(DomainName, TimeToLive, RData, Origin),
                    DNSResourceRecordTypes.HINFO       => HINFO.     TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.MX          => MX.        TryParseFromJSON(DomainName, TimeToLive, RData, Origin),
                    DNSResourceRecordTypes.TXT         => TXT.       TryParseZoneFile(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.RP          => RP.        TryParseFromJSON(DomainName, TimeToLive, RData, Origin),
                    DNSResourceRecordTypes.AFSDB       => AFSDB.     TryParseFromJSON(DomainName, TimeToLive, RData, Origin),
                    DNSResourceRecordTypes.LOC         => LOC.       TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.NAPTR       => NAPTR.     TryParseFromJSON(DomainName, TimeToLive, RData, Origin),
                    DNSResourceRecordTypes.KX          => KX.        TryParseFromJSON(DomainName, TimeToLive, RData, Origin),
                    DNSResourceRecordTypes.CERT        => CERT.      TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.DNAME       => DNAME.     TryParseFromJSON(DomainName, TimeToLive, RData, Origin),
                    DNSResourceRecordTypes.APL         => APL.       TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.DS          => DS.        TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.SSHFP       => SSHFP.     TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.IPSECKEY    => IPSECKEY.  TryParseFromJSON(DomainName, TimeToLive, RData, Origin),
                    DNSResourceRecordTypes.RRSIG       => RRSIG.     TryParseFromJSON(DomainName, TimeToLive, RData, Origin),
                    DNSResourceRecordTypes.NSEC        => NSEC.      TryParseFromJSON(DomainName, TimeToLive, RData, Origin),
                    DNSResourceRecordTypes.DNSKEY      => DNSKEY.    TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.DHCID       => DHCID.     TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.KEY         => KEY.       TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.SIG         => SIG.       TryParseFromJSON(DomainName, TimeToLive, RData, Origin),
                    DNSResourceRecordTypes.NSEC3       => NSEC3.     TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.NSEC3PARAM  => NSEC3PARAM.TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.TLSA        => TLSA.      TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.SMIMEA      => SMIMEA.    TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.HIP         => HIP.       TryParseFromJSON(DomainName, TimeToLive, RData, Origin),
                    DNSResourceRecordTypes.CDS         => CDS.       TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.CDNSKEY     => CDNSKEY.   TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.OPENPGPKEY  => OPENPGPKEY.TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.CSYNC       => CSYNC.     TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.ZONEMD      => ZONEMD.    TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.SVCB        => SVCB.      TryParseFromJSON(DomainName, TimeToLive, RData, Origin),
                    DNSResourceRecordTypes.HTTPS       => HTTPS.     TryParseFromJSON(DomainName, TimeToLive, RData, Origin),
                    DNSResourceRecordTypes.SPF         => SPF.       TryParseZoneFile(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.NID         => NID.       TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.L32         => L32.       TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.L64         => L64.       TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.LP          => LP.        TryParseFromJSON(DomainName, TimeToLive, RData, Origin),
                    DNSResourceRecordTypes.EUI48       => EUI48.     TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.EUI64       => EUI64.     TryParseFromJSON(DomainName, TimeToLive, RData),
                    DNSResourceRecordTypes.CAA         => CAA.       TryParseFromJSON(DomainName, TimeToLive, RData) is CAA { HasTextForm: true } caa ? caa : null,

                    DNSResourceRecordTypes.TKEY        => TryParseTKEYFromZoneFile   (DomainName, Class, TimeToLive, RData),
                    DNSResourceRecordTypes.TSIG        => TryParseTSIGFromZoneFile   (DomainName, Class, TimeToLive, RData),

                    _                                  => null

                };

                if (ResourceRecord is not null)
                    return InTheClassTheLineStated(ref ResourceRecord);

            }

            ResourceRecord = Type switch {

                DNSResourceRecordTypes.SRV         => SRV.TryParseFromJSON(DNSServiceName, TimeToLive, RData, Origin),
                DNSResourceRecordTypes.URI         => URI.TryParseFromJSON(DNSServiceName, TimeToLive, RData),

                _                                  => null

            };

            if (ResourceRecord is not null)
                return InTheClassTheLineStated(ref ResourceRecord);

            ResourceRecord = null;
            return false;

        }

        #endregion

        #region (private static) TryParseTKEYFromZoneFile(Name, Class, TimeToLive, RData)

        private static TKEY? TryParseTKEYFromZoneFile(DomainName       Name,
                                                      DNSQueryClasses  Class,
                                                      TimeSpan         TimeToLive,
                                                      String           RData)
        {

            try
            {

                var parts = RData.Split(' ', 6, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 6)
                    return null;

                if (!TryParseZoneFileTimestamp(parts[1], out var inception) ||
                    !TryParseZoneFileTimestamp(parts[2], out var expiration))
                {
                    return null;
                }

                return new TKEY(
                           Name,
                           Class,
                           TimeToLive,
                           DNS.DomainName.Parse(parts[0]),
                           (UInt32) inception,
                           (UInt32) expiration,
                           UInt16.Parse(parts[3]),
                           UInt16.Parse(parts[4]),
                           Convert.FromBase64String(parts[5]),
                           []
                       );

            }
            catch
            {
                return null;
            }

        }

        #endregion

        #region (private static) TryParseTSIGFromZoneFile(Name, Class, TimeToLive, RData)

        private static TSIG? TryParseTSIGFromZoneFile(DomainName       Name,
                                                      DNSQueryClasses  Class,
                                                      TimeSpan         TimeToLive,
                                                      String           RData)
        {

            try
            {

                var parts = RData.Split(' ', 6, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 6)
                    return null;

                if (!TryParseZoneFileTimestamp(parts[1], out var timeSigned))
                    return null;

                return new TSIG(
                           Name,
                           Class,
                           TimeToLive,
                           DNS.DomainName.Parse(parts[0]),
                           (UInt64) timeSigned,
                           UInt16.Parse(parts[2]),
                           Convert.FromBase64String(parts[3]),
                           UInt16.Parse(parts[4]),
                           UInt16.Parse(parts[5]),
                           []
                       );

            }
            catch
            {
                return null;
            }

        }

        #endregion

        #region (internal static) TokenizeZoneFileString(ZoneFileString)

        internal static List<String> TokenizeZoneFileString(String ZoneFileString)
        {

            var tokens      = new List<String>();
            var token       = new System.Text.StringBuilder();
            var inQuote     = false;
            var isEscaped   = false;

            foreach (var c in ZoneFileString ?? "")
            {

                if (isEscaped)
                {
                    token.Append(c);
                    isEscaped = false;
                    continue;
                }

                if (c == '\\')
                {
                    token.Append(c);
                    isEscaped = true;
                    continue;
                }

                if (c == '"')
                {
                    token.Append(c);
                    inQuote = !inQuote;
                    continue;
                }

                if (c == ';' && !inQuote)
                    break;

                if ((c == '(' || c == ')') && !inQuote)
                {
                    AddToken(tokens, token);
                    continue;
                }

                if (Char.IsWhiteSpace(c) && !inQuote)
                {
                    AddToken(tokens, token);
                    continue;
                }

                token.Append(c);

            }

            AddToken(tokens, token);

            return tokens;

        }

        #endregion

        #region (private static) AddToken(Tokens, Token)

        private static void AddToken(List<String>   Tokens,
                                     StringBuilder  Token)
        {

            if (Token.Length > 0)
            {
                Tokens.Add(Token.ToString());
                Token.Clear();
            }

        }

        #endregion

        #region (private static) TryParseGenericRData(RData, out Bytes)

        /// <summary>
        /// Try to read RDATA written in the RFC 3597 §5 generic encoding: the
        /// token <c>\#</c>, the length in octets, and that many octets as
        /// hexadecimal words.
        /// </summary>
        /// <param name="RData">The RDATA portion of a zone-file line.</param>
        /// <param name="Bytes">The decoded RDATA.</param>
        private static Boolean TryParseGenericRData(String                            RData,
                                                    [NotNullWhen(true)] out Byte[]?   Bytes)
        {

            Bytes = null;

            var words = RData.Split(' ', StringSplitOptions.RemoveEmptyEntries);

            if (words.Length < 2 || words[0] != @"\#")
                return false;

            if (!UInt16.TryParse(words[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var declaredLength))
                return false;

            var hexWords = words.Skip(2).ToArray();

            // §5: "each containing an even number of hexadecimal digits". Words
            // may be split anywhere on an octet boundary and nowhere else, so a
            // word of odd length is a typo, not a nibble to pad.
            if (hexWords.Any(word => word.Length % 2 != 0))
                return false;

            Byte[] rdata;

            try
            {
                rdata = Convert.FromHexString(String.Concat(hexWords));
            }
            catch (FormatException)
            {
                return false;
            }

            // The length is written out as well as implied, so the two can
            // disagree — and a record whose declared length is wrong would be
            // silently reshaped by trusting either one over the other.
            if (rdata.Length != declaredLength)
                return false;

            Bytes = rdata;
            return true;

        }

        #endregion

        #region (static) RDataOf(ResourceRecord)

        /// <summary>
        /// The RDATA octets of a resource record, taken from its own uncompressed
        /// wire form.
        /// </summary>
        /// <remarks>
        /// Public because three places want it and two of them had written their
        /// own: the zone-file reader rebuilding a record in another class, and
        /// DNSSEC canonicalisation, which needs exactly these octets to put under
        /// a signature.
        /// </remarks>
        /// <param name="ResourceRecord">A resource record.</param>
        public static Byte[] RDataOf(IDNSResourceRecord ResourceRecord)
        {

            using var wire = new MemoryStream();

            ResourceRecord.Serialize(wire, UseCompression: false);

            var bytes   = wire.ToArray();
            var offset  = 0;

            while (offset < bytes.Length && bytes[offset] != 0)
            {

                if ((bytes[offset] & 0xC0) == 0xC0)
                {
                    offset++;
                    break;
                }

                offset += 1 + bytes[offset];

            }

            offset += 1;    // the root label, or the second octet of a pointer
            offset += 8;    // type, class, TTL

            var length = (bytes[offset] << 8) | bytes[offset + 1];

            return bytes[(offset + 2)..(offset + 2 + length)];

        }

        #endregion

        #region (static) WithTimeToLive(ResourceRecord, TimeToLive)

        /// <summary>
        /// The given resource record with another time to live: read back from its own wire form,
        /// so that every type of record has one, and the record itself where that fails.
        /// </summary>
        /// <param name="ResourceRecord">A resource record.</param>
        /// <param name="TimeToLive">The time to live it is to have.</param>
        public static IDNSResourceRecord WithTimeToLive(IDNSResourceRecord  ResourceRecord,
                                                        TimeSpan            TimeToLive)
        {

            if (ResourceRecord.TimeToLive == TimeToLive)
                return ResourceRecord;

            try
            {
                return ReadBackFromWire(
                           ResourceRecord.DomainName,
                           ResourceRecord.Type,
                           ResourceRecord.Class,
                           TimeToLive,
                           RDataOf(ResourceRecord)
                       ) ?? ResourceRecord;
            }
            catch (Exception)
            {
                return ResourceRecord;
            }

        }

        #endregion

        #region (private static) ReadBackFromWire(DNSServiceName, Type, Class, TimeToLive, RData)

        /// <summary>
        /// Assemble a resource record from its wire image and read it back.
        /// </summary>
        /// <remarks>
        /// RFC 3597 §5 allows a record of <i>known</i> type to be written in the
        /// generic form, and then requires that "all further processing by the
        /// server MUST treat it as a known type". Going through the wire is how
        /// that requirement is met without a second parser: the octets are handed
        /// to the same registry that reads them off a socket, so a type with a
        /// parser comes back as that type and everything else comes back as an
        /// <see cref="UnknownRecord"/>.
        /// </remarks>
        private static IDNSResourceRecord? ReadBackFromWire(DNSServiceName          DNSServiceName,
                                                            DNSResourceRecordTypes  Type,
                                                            DNSQueryClasses         Class,
                                                            TimeSpan                TimeToLive,
                                                            Byte[]                  RData)
        {

            if (RData.Length > UInt16.MaxValue)
                return null;

            using var wire = new MemoryStream();

            DNSServiceName.Serialize(wire, 0, UseCompression: false, Offsets: []);

            wire.WriteUInt16BE((UInt16) Type);
            wire.WriteUInt16BE((UInt16) Class);
            wire.WriteUInt32BE((UInt32) Math.Min(TimeToLive.TotalSeconds, MaximumTimeToLive));
            wire.WriteUInt16BE((UInt16) RData.Length);
            wire.Write         (RData, 0, RData.Length);

            wire.Position = 0;

            try
            {
                return DNSInfo.ReadResourceRecord(wire);
            }
            catch (Exception)
            {
                // The octets are not a valid instance of a type that does have a
                // parser. §5 leaves no second chance here: the record must be
                // treated as that type, so it cannot quietly become opaque.
                return null;
            }

        }

        #endregion

        #region (internal static) TryParseMnemonic(Text, out Value)

        /// <summary>
        /// Read a class or type mnemonic: one of the names, and nothing else.
        /// </summary>
        /// <remarks>
        /// RFC 1035 §5.1: "Class and type use the standard mnemonics, TTL is a
        /// decimal integer." Enum.TryParse takes more than a name. It takes a
        /// decimal, and a comma-separated list of names, whose values it
        /// combines with a bitwise OR, and asking Enum.IsDefined afterwards
        /// only asks whether the result has a name. So a class reader took a
        /// TTL of 1 for IN and of 3 for CH, which the zone-file header tries
        /// before the TTL, and a type reader took "A,MX" for MX. A mnemonic is
        /// looked up by its name here, with the case of its letters ignored
        /// (RFC 1035 §2.3.3).
        /// </remarks>
        /// <param name="Text">The text of one token.</param>
        /// <param name="Value">The class or type the mnemonic names.</param>
        internal static Boolean TryParseMnemonic<TEnum>(String     Text,
                                                        out TEnum  Value)

            where TEnum : struct, Enum

            => Mnemonics<TEnum>.ByName.TryGetValue(Text, out Value);


        private static class Mnemonics<TEnum>

            where TEnum : struct, Enum

        {

            internal static readonly Dictionary<String, TEnum> ByName = Build();

            private static Dictionary<String, TEnum> Build()
            {

                var byName = new Dictionary<String, TEnum>(StringComparer.OrdinalIgnoreCase);

                foreach (var name in Enum.GetNames<TEnum>())
                    byName.TryAdd(name, Enum.Parse<TEnum>(name));

                return byName;

            }

        }

        #endregion

        #region (private static) TryParseDNSQueryClass(Text, out Class)

        internal static Boolean TryParseDNSQueryClass(String               Text,
                                                     out DNSQueryClasses  Class)
        {

            if (TryParseMnemonic(Text, out Class))
                return true;

            // RFC 3597 §5: a class with no mnemonic is written "CLASS" followed
            // by the decimal code — and a bare decimal is therefore not a class
            // at all. That is the point of the convention rather than a
            // formality: it is what lets "<name> 3600 IN A ..." and "<name> IN
            // 3600 A ..." both be read without having to guess which number is
            // the TTL. Accepting a bare decimal here read the TTL as a class,
            // which the next token then overwrote, and the record ended up with
            // whatever default TTL the caller had passed in.
            if (Text.StartsWith("CLASS", StringComparison.OrdinalIgnoreCase) &&
                UInt16.TryParse(Text[5..], NumberStyles.Integer, CultureInfo.InvariantCulture, out var classId))
            {
                Class = (DNSQueryClasses) classId;
                return true;
            }

            Class = default;
            return false;

        }

        #endregion

        #region (private static) TryParseDNSResourceRecordType(Text, out Type)

        private static Boolean TryParseDNSResourceRecordType(String                      Text,
                                                             out DNSResourceRecordTypes  Type)
        {

            if (TryParseMnemonic(Text, out Type))
                return true;

            if (Text.StartsWith("TYPE", StringComparison.OrdinalIgnoreCase) &&
                UInt16.TryParse(Text[4..], NumberStyles.Integer, CultureInfo.InvariantCulture, out var typeId))
            {
                Type = (DNSResourceRecordTypes) typeId;
                return true;
            }

            return false;

        }

        #endregion

        #region (private static) TryParseZoneFileTimeToLive(Text, out TimeToLive)

        /// <summary>
        /// Read a TTL as a zone file writes one.
        /// </summary>
        /// <remarks>
        /// RFC 1035 §5.1 spells a TTL as "a decimal integer", and that form is read
        /// first. The <c>1h</c> / <c>2w</c> / <c>1d12h</c> form after it is BIND's
        /// extension rather than the RFC's — but it is what zone files are written
        /// with, and a reader that refuses it refuses most files in the world.
        /// Nothing is written in that form: the presentation output stays the
        /// integer the RFC names.
        /// </remarks>
        /// <param name="Text">The presentation form of a TTL.</param>
        /// <param name="TimeToLive">The parsed TTL.</param>
        public static Boolean TryParseZoneFileTimeToLive(String        Text,
                                                         out TimeSpan  TimeToLive)
        {

            TimeToLive = TimeSpan.Zero;

            if (String.IsNullOrEmpty(Text))
                return false;

            if (UInt32.TryParse(Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var seconds))
            {
                TimeToLive = TimeSpan.FromSeconds(seconds);
                return true;
            }

            // <number><unit> one or more times, and nothing else: a number with no
            // unit after it or a unit with no number before it is not a TTL. That
            // matters beyond tidiness, because the header reader tries class, then
            // TTL, then type against the same token — anything this accepts too
            // freely is a record type it will never reach.
            var total  = 0UL;
            var index  = 0;

            while (index < Text.Length)
            {

                var start = index;

                while (index < Text.Length && Char.IsAsciiDigit(Text[index]))
                    index++;

                if (index == start || index >= Text.Length)
                    return false;

                if (!UInt64.TryParse(Text[start..index], NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) ||
                    value > UInt32.MaxValue)
                {
                    return false;
                }

                var factor = Char.ToLowerInvariant(Text[index]) switch {
                                 's'  =>       1UL,
                                 'm'  =>      60UL,
                                 'h'  =>    3600UL,
                                 'd'  =>   86400UL,
                                 'w'  =>  604800UL,
                                 _    =>       0UL
                             };

                if (factor == 0)
                    return false;

                total += value * factor;

                if (total > UInt32.MaxValue)
                    return false;

                index++;

            }

            TimeToLive = TimeSpan.FromSeconds(total);
            return true;

        }

        #endregion

        #region (protected static) TryParseSignatureTime(Text, out UnixTime)

        /// <summary>
        /// Read the signature time of an RRSIG or a SIG.
        /// </summary>
        /// <remarks>
        /// RFC 4034 §3.2 publishes two presentation forms and a reader owes both:
        /// "in the form YYYYMMDDHHmmSS in UTC", or as an unsigned decimal count of
        /// seconds since the epoch. RFC 2535 §4.4 says the same of SIG.
        /// <para>
        /// Shared rather than copied, because it was copied once already and the
        /// copy that RRSIG kept was the correct one while SIG, written from the
        /// same template, accepted only the integer — and so could not read the
        /// fourteen digits its own writer emits.
        /// </para>
        /// </remarks>
        /// <param name="Text">The presentation form of a signature time.</param>
        /// <param name="UnixTime">The number of seconds since the epoch.</param>
        protected static Boolean TryParseSignatureTime(String      Text,
                                                       out UInt32  UnixTime)
        {

            if (UInt32.TryParse(Text, out UnixTime))
                return true;

            UnixTime = 0;

            if (!DateTimeOffset.TryParseExact(
                    Text,
                    "yyyyMMddHHmmss",
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out var timestamp
                ))
            {
                return false;
            }

            var unixTime = timestamp.ToUnixTimeSeconds();

            if (unixTime < 0 || unixTime > UInt32.MaxValue)
                return false;

            UnixTime = (UInt32) unixTime;
            return true;

        }

        #endregion

        #region (private static) TryParseZoneFileTimestamp(Text, out UnixTime)

        private static Boolean TryParseZoneFileTimestamp(String     Text,
                                                         out Int64  UnixTime)
        {

            UnixTime = 0;

            if (!DateTimeOffset.TryParseExact(
                    Text,
                    "yyyyMMddHHmmss",
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out var timestamp
                ))
            {
                return false;
            }

            UnixTime = timestamp.ToUnixTimeSeconds();
            return true;

        }

        #endregion

        #region (private static) TryParseTypeBitmapType(Text, out TypeId)

        private static Boolean TryParseTypeBitmapType(String      Text,
                                                      out UInt16  TypeId)
        {

            if (TryParseMnemonic<DNSResourceRecordTypes>(Text, out var resourceRecordType))
            {
                TypeId = (UInt16) resourceRecordType;
                return true;
            }

            if (Text.StartsWith("TYPE", StringComparison.OrdinalIgnoreCase) &&
                UInt16.TryParse(Text[4..], NumberStyles.Integer, CultureInfo.InvariantCulture, out TypeId))
            {
                return true;
            }

            return UInt16.TryParse(Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out TypeId);

        }

        #endregion


        #region (static) ParseZoneFileString(ZoneFileString, DefaultTimeToLive = null)

        /// <summary>
        /// Parse a single BIND-style zone-file resource record line.
        /// </summary>
        /// <param name="ZoneFileString">A BIND-style zone-file resource record line.</param>
        /// <param name="DefaultTimeToLive">An optional TTL used when the zone-file line omits one.</param>
        /// <param name="Origin">An optional current origin, against which a relative name is completed (RFC 1035 §5.1).</param>
        public static IDNSResourceRecord ParseZoneFileString(String       ZoneFileString,
                                                             TimeSpan?    DefaultTimeToLive   = null,
                                                             DomainName?  Origin              = null)
        {

            if (TryParseZoneFileString(
                    ZoneFileString,
                    out var resourceRecord,
                    out var errorResponse,
                    DefaultTimeToLive,
                    Origin
                ))
            {
                return resourceRecord;
            }

            throw new ArgumentException(errorResponse, nameof(ZoneFileString));

        }

        #endregion

        #region (static) TryParseZoneFileString(ZoneFileString, out ResourceRecord, out ErrorResponse, DefaultTimeToLive = null)

        /// <summary>
        /// Try to parse a single BIND-style zone-file resource record line.
        /// </summary>
        /// <param name="ZoneFileString">A BIND-style zone-file resource record line.</param>
        /// <param name="ResourceRecord">The parsed DNS resource record.</param>
        /// <param name="ErrorResponse">An optional error response in case the parsing fails.</param>
        /// <param name="DefaultTimeToLive">An optional TTL used when the zone-file line omits one.</param>
        /// <param name="Origin">
        /// An optional current origin. RFC 1035 §5.1 completes a name that does not
        /// end in a dot against it, and resolves a free standing "@" to it. Without
        /// one every name is taken as complete, which is all a caller holding a
        /// single line can do — see <see cref="DNSZoneFile"/> for reading a whole one.
        /// </param>
        public static Boolean TryParseZoneFileString(String                                        ZoneFileString,
                                                     [NotNullWhen(true)]  out IDNSResourceRecord?  ResourceRecord,
                                                     [NotNullWhen(false)] out String?              ErrorResponse,
                                                     TimeSpan?                                     DefaultTimeToLive   = null,
                                                     DomainName?                                   Origin              = null)
        {

            ResourceRecord  = null;
            ErrorResponse   = null;

            var tokens = TokenizeZoneFileString(ZoneFileString);

            // RFC 1035 §5.1: "The RR begins with optional TTL and class fields, followed
            // by a type and RDATA field". A type is the one thing every record has to
            // state; whether it may go without RDATA is asked below.
            if (tokens.Count < 2)
            {
                ErrorResponse = "The given zone-file resource record must contain at least a name, a type and its RDATA!";
                return false;
            }

            var ownerNameText = tokens[0];

            if (!DNSServiceName.TryParse(ownerNameText, out var dnsServiceName, out ErrorResponse))
            {
                ErrorResponse = $"The owner name '{ownerNameText}' is not a domain name: {ErrorResponse}";
                return false;
            }

            // Lenient, because this is a resource record name and not a hostname.
            // RFC 2181 §11: "any binary string whatever can be used as the label
            // of any resource record" — hostname syntax restricts hostnames. The
            // two forms that reach a zone file in practice are the wildcard of
            // RFC 4592 §2.1.1 and the underscore names of RFC 8552, and refusing
            // either here did not report a bad name: it left domainName null,
            // which silently skipped the whole type dispatch below and surfaced
            // as "could not parse RDATA" for RDATA that was perfectly good.
            DNS.DomainName.TryParseLenient(
                ownerNameText,
                out var domainName,
                out var ownerNameError
            );

            // RFC 1035 §5.1: a name that does not end in a dot is relative to the
            // current origin, and "@" is the origin itself. Only a caller that has
            // the file around the line can supply one.
            if (Origin is not null)
            {

                var absolute = DNS.DomainName.Complete(ownerNameText, Origin);

                // With an origin in hand, the name that has to be valid is the
                // completed one and not the fragment written on the line. Judging
                // the fragment refused every owner name that is only a name once
                // it has been completed: "@" had a special case for exactly that
                // reason, and the bare "*" of a relative wildcard - which is how
                // a hand-written zone file spells one - had none, so the line was
                // rejected with a complaint about its owner name.
                if (DNS.DomainName.TryParseLenient(absolute, out var qualifiedName, out var qualifiedError))
                {
                    domainName      = qualifiedName;
                    ownerNameError  = null;
                }
                else
                    ownerNameError  = qualifiedError;

                // And the service name with it. SRV and URI are keyed on this one
                // rather than on the DomainName, so qualifying only the latter
                // would complete the owner of every type except the two whose
                // owner names are relative most often.
                if (DNSServiceName.TryParse(absolute, out var absoluteServiceName, out _))
                    dnsServiceName = absoluteServiceName;

            }

            var resourceRecordClass  = DNSQueryClasses.IN;
            var timeToLive           = DefaultTimeToLive ?? TimeSpan.Zero;
            var index                = 1;
            var typeFound            = false;
            var resourceRecordType   = default(DNSResourceRecordTypes);

            while (index < tokens.Count)
            {

                if (TryParseDNSQueryClass(tokens[index], out var parsedClass))
                {
                    resourceRecordClass = parsedClass;
                    index++;
                    continue;
                }

                if (TryParseZoneFileTimeToLive(tokens[index], out var parsedTimeToLive))
                {
                    timeToLive = parsedTimeToLive;
                    index++;
                    continue;
                }

                if (TryParseDNSResourceRecordType(tokens[index], out resourceRecordType))
                {
                    typeFound = true;
                    index++;
                    break;
                }

                ErrorResponse = $"Invalid zone-file resource record header token '{tokens[index]}'!";
                return false;

            }

            if (!typeFound)
            {
                ErrorResponse = "Missing DNS resource record type!";
                return false;
            }

            // An APL is the one type whose RDATA may legitimately be empty:
            // RFC 3123 §4 puts no lower bound on the number of prefixes, and a
            // list of none denies everything. BIND writes such a record as a
            // line that simply stops after the type, and reads it back again.
            if (index >= tokens.Count &&
                resourceRecordType != DNSResourceRecordTypes.APL)
            {
                ErrorResponse = $"Missing RDATA for DNS resource record type '{resourceRecordType}'!";
                return false;
            }

            if (!TryParseZoneFileRData(
                   dnsServiceName,
                   domainName,
                   resourceRecordType,
                   resourceRecordClass,
                   timeToLive,
                   String.Join(" ", tokens.Skip(index)),
                   out ResourceRecord,
                   Origin
               ))
            {
                // Which half of the line is at fault. A name that cannot become a
                // DomainName silently skips the type dispatch inside, so every
                // such line used to be reported as bad RDATA — and the RDATA was
                // usually perfect. SRV and URI are exempt: they are keyed on the
                // DNSServiceName and never needed the DomainName.
                ErrorResponse = domainName is null &&
                                resourceRecordType is not DNSResourceRecordTypes.SRV and
                                                      not DNSResourceRecordTypes.URI

                                    ? $"The owner name '{ownerNameText}' is not one the '{resourceRecordType}' zone-file parser accepts: {ownerNameError}"
                                    : $"Could not parse RDATA for DNS resource record type '{resourceRecordType}'!";

                return false;
            }

            if (ResourceRecord.Class != resourceRecordClass)
            {
                ErrorResponse = $"DNS resource record class '{resourceRecordClass}' is not supported by the '{resourceRecordType}' zone-file parser!";
                ResourceRecord = null;
                return false;
            }

            return true;

        }

        #endregion

        #region ToZoneFileString()

        /// <summary>
        /// Return the standard BIND zone-file representation of this resource record.
        /// Format: &lt;name&gt; &lt;TTL&gt; &lt;class&gt; &lt;type&gt; &lt;rdata&gt;
        /// </summary>
        public virtual String ToZoneFileString()
            => $"{DNSServiceName.ToZoneFileName(DomainName.FullName),-24} {(Int32) TimeToLive.TotalSeconds,-7} {ClassName(Class),-4} {TypeName(Type),-10} {ZoneFileRData()}";


        /// <summary>
        /// The presentation form of a resource record type: its mnemonic, or the
        /// RFC 3597 §5 "TYPE" + decimal code form when it has none.
        /// </summary>
        /// <param name="Type">A resource record type.</param>
        /// <remarks>
        /// The bare number that <c>ToString()</c> gives for an undefined enum
        /// value is not a substitute: nothing can read it back, because §5 is
        /// precisely the rule that a bare number in this position is a TTL.
        /// </remarks>
        public static String TypeName(DNSResourceRecordTypes Type)

            => Enum.IsDefined(Type)
                   ? Type.ToString()
                   : $"TYPE{(UInt16) Type}";


        /// <summary>
        /// The presentation form of a DNS class: its mnemonic, or the RFC 3597 §5
        /// "CLASS" + decimal code form when it has none.
        /// </summary>
        /// <param name="Class">A DNS class.</param>
        public static String ClassName(DNSQueryClasses Class)

            => Enum.IsDefined(Class)
                   ? Class.ToString()
                   : $"CLASS{(UInt16) Class}";

        /// <summary>
        /// Return the RDATA portion of this resource record in zone-file presentation format.
        /// </summary>
        protected abstract String ZoneFileRData();

        /// <summary>
        /// Whether a DNS type bit map (RFC 4034 §4.1.2) asserts the presence of
        /// the given type.
        /// </summary>
        /// <param name="TypeBitMaps">The raw type bit map bytes.</param>
        /// <param name="Type">The type to look for.</param>
        /// <remarks>
        /// This reads the bit rather than the decoded name, because that is what
        /// authenticated denial of existence turns on: RFC 4035 §5.4 proves a
        /// type absent precisely by its bit being clear, and a comparison against
        /// a rendered name would answer "no" for every type this build has no
        /// name for — turning an unknown type into a proof it does not exist.
        /// </remarks>
        public static Boolean TypeBitMapContains(Byte[]                  TypeBitMaps,
                                                 DNSResourceRecordTypes  Type)
        {

            var typeNumber   = (UInt16) Type;
            var wantedWindow = (Byte) (typeNumber >> 8);
            var offset       = 0;

            while (offset + 2 <= TypeBitMaps.Length)
            {

                var window        = TypeBitMaps[offset];
                var bitmapLength  = TypeBitMaps[offset + 1];

                offset += 2;

                if (offset + bitmapLength > TypeBitMaps.Length)
                    return false;

                if (window == wantedWindow)
                {

                    var bitIndex   = typeNumber & 0xFF;
                    var octetIndex = bitIndex >> 3;

                    if (octetIndex >= bitmapLength)
                        return false;

                    // Bit 0 is the most significant bit of the octet.
                    return (TypeBitMaps[offset + octetIndex] & (0x80 >> (bitIndex & 0x07))) != 0;

                }

                offset += bitmapLength;

            }

            return false;

        }

        /// <summary>
        /// Read a DNS type bit map, and refuse one that cannot be taken apart: each block has a
        /// bitmap length "from 1 to 32" and that many octets, and the blocks are "in increasing
        /// numerical order" (RFC 4034 §4.1.2).
        /// </summary>
        /// <param name="Stream">A stream positioned at the beginning of the bit map.</param>
        /// <param name="Length">The octets left of the RDATA.</param>
        protected static Byte[] ReadTypeBitMaps(Stream Stream, Int32 Length)
        {

            if (Length < 0)
                throw new InvalidDataException("The RDATA ends before its type bit map begins!");

            var typeBitMaps  = DNSTools.ExtractByteArray(Stream, (UInt32) Length);
            var window       = -1;

            for (var offset = 0; offset < typeBitMaps.Length; offset += 2 + typeBitMaps[offset + 1])
            {

                if (offset + 2 > typeBitMaps.Length                            ||
                    typeBitMaps[offset]     <= window                          ||
                    typeBitMaps[offset + 1] is 0 or > 32                       ||
                    offset + 2 + typeBitMaps[offset + 1] > typeBitMaps.Length)
                {
                    throw new InvalidDataException($"The type bit map is malformed at octet {offset}!");
                }

                window = typeBitMaps[offset];

            }

            return typeBitMaps;

        }

        /// <summary>
        /// Decode a DNS type bit map (RFC 4034 Section 4.1.2) into a space-separated string of type names.
        /// Used by NSEC, NSEC3, and CSYNC zone-file representations.
        /// </summary>
        /// <param name="TypeBitMaps">The raw type bit map bytes.</param>
        protected static String DecodeTypeBitMaps(Byte[] TypeBitMaps)
        {

            var types  = new List<String>();
            var offset = 0;

            while (offset < TypeBitMaps.Length)
            {

                if (offset + 2 > TypeBitMaps.Length)
                    break;

                var windowBlock  = TypeBitMaps[offset];
                var bitmapLength = TypeBitMaps[offset + 1];
                offset += 2;

                if (offset + bitmapLength > TypeBitMaps.Length)
                    break;

                for (var i = 0; i < bitmapLength; i++)
                {
                    var octet = TypeBitMaps[offset + i];
                    for (var bit = 0; bit < 8; bit++)
                    {
                        if ((octet & (0x80 >> bit)) != 0)
                        {
                            var typeNumber = windowBlock * 256 + i * 8 + bit;
                            types.Add(TypeName((DNSResourceRecordTypes) typeNumber));
                        }
                    }
                }

                offset += bitmapLength;

            }

            return String.Join(" ", types);

        }

        #endregion


        #region (protected static)   EncodeTypeBitMaps(Types)

        /// <summary>
        /// Encode a sequence of DNS resource record type names into a DNS type bit map
        /// (RFC 4034 Section 4.1.2). Used by NSEC, NSEC3, and CSYNC parsers.
        /// </summary>
        /// <param name="Types">DNS resource record type names or TYPE#### tokens.</param>
        /// <remarks>
        /// Public because a signer building an NSEC chain needs it from outside
        /// the record hierarchy, and a second implementation of a bitmap encoder
        /// is the last thing this codebase needs.
        /// </remarks>
        public static Byte[] EncodeTypeBitMaps(IEnumerable<String> Types)
        {

            var typeIds = new SortedSet<UInt16>();

            foreach (var type in Types)
            {
                if (TryParseTypeBitmapType(type, out var typeId))
                    typeIds.Add(typeId);
            }

            if (typeIds.Count == 0)
                return [];

            var bytes = new List<Byte>();

            foreach (var window in typeIds.GroupBy(typeId => typeId / 256))
            {

                var offsets       = window.Select(typeId => typeId % 256).ToArray();
                var bitmapLength  = offsets.Max() / 8 + 1;
                var bitmap        = new Byte[bitmapLength];

                foreach (var offset in offsets)
                    bitmap[offset / 8] |= (Byte) (0x80 >> (offset % 8));

                bytes.Add((Byte) window.Key);
                bytes.Add((Byte) bitmapLength);
                bytes.AddRange(bitmap);

            }

            return [.. bytes];

        }

        #endregion

        #region (protected abstract) SerializeRRData(Stream)

        /// <summary>
        /// Serialize the concrete DNS resource record to the given stream.
        /// </summary>
        /// <param name="Stream">The stream to write to.</param>
        /// <param name="UseCompression">Whether to use name compression (true by default).</param>
        /// <param name="CompressionOffsets">An optional dictionary for name compression offsets.</param>
        protected abstract void SerializeRRData(Stream                      Stream,
                                                Boolean                     UseCompression       = true,
                                                Dictionary<String, Int32>?  CompressionOffsets   = null);

        #endregion

        #region Serialize(Stream, UseCompression = true, CompressionOffsets = null)

        /// <summary>
        /// Serialize the abstract DNS resource record to the given stream.
        /// </summary>
        /// <param name="Stream">The stream to write to.</param>
        /// <param name="UseCompression">Whether to use name compression (true by default).</param>
        /// <param name="CompressionOffsets">An optional dictionary for name compression offsets.</param>
        public void Serialize(Stream                      Stream,
                              Boolean                     UseCompression       = true,
                              Dictionary<String, Int32>?  CompressionOffsets   = null)
        {

            DomainName.Serialize(
                Stream,
                (Int32) Stream.Position,
                UseCompression,
                CompressionOffsets
            );

            Stream.WriteUInt16BE((UInt16) Type);
            Stream.WriteUInt16BE((UInt16) Class);
            Stream.WriteUInt32BE((UInt32) Math.Min(TimeToLive.TotalSeconds, MaximumTimeToLive));

            SerializeRRData(
                Stream,
                UseCompression,
                CompressionOffsets
            );

        }

        #endregion

        #region (static) CloneWithOwner(ResourceRecord, NewOwner)

        /// <summary>
        /// The same resource record under a different owner name.
        /// </summary>
        /// <param name="ResourceRecord">The record to rewrite.</param>
        /// <param name="NewOwner">The owner name the copy should carry.</param>
        /// <remarks>
        /// <para>
        /// Wildcards are what this is for. RFC 4592 §3.3.1 has a server answer
        /// from a record whose owner name is <c>*.example.</c> while the answer
        /// section must show the queried name — the wildcard label never appears
        /// in the response, or a resolver would cache the answer under a name no
        /// one asked about.
        /// </para>
        /// <para>
        /// It goes through the wire form on purpose. Every record type is
        /// reachable from the registry by (name, stream), so splicing a new owner
        /// name in front of the untouched TYPE/CLASS/TTL/RDATA works for all of
        /// them, including types this method has never heard of. Nothing here
        /// needs to know what the RDATA means — which is the point, because an
        /// RRSIG rewritten this way must keep its <c>labels</c> field pointing at
        /// the wildcard (RFC 4035 §3.1.3.3), and a method that understood the
        /// RDATA would be tempted to "fix" it.
        /// </para>
        /// </remarks>
        public static IDNSResourceRecord CloneWithOwner(IDNSResourceRecord  ResourceRecord,
                                                        DNSServiceName      NewOwner)
        {

            if (ResourceRecord.DomainName.Equals(NewOwner))
                return ResourceRecord;

            using var original = new MemoryStream();

            ResourceRecord.Serialize(original, UseCompression: false, CompressionOffsets: []);
            original.Position = 0;

            // Skip the old owner name; everything after it is copied verbatim.
            DNSTools.ExtractName(original);

            var tail = new Byte[original.Length - original.Position];
            original.ReadExactly(tail);

            using var rewritten = new MemoryStream();

            NewOwner.Serialize(rewritten, 0, UseCompression: false, Offsets: []);
            rewritten.Write(tail, 0, tail.Length);
            rewritten.Position = 0;

            return DNSInfo.ReadResourceRecord(rewritten)
                       ?? throw new InvalidOperationException($"A {ResourceRecord.Type} record cannot be read back after rewriting its owner name!");

        }

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this object.
        /// </summary>
        public override String ToString()

            => String.Concat(

                   $"DomainName={DomainName}, Type={Type}, Class={Class}, TTL={TimeToLive.TotalSeconds} seconds, EndOfLife='{EndOfLife}'",

                   Source is not null
                       ? $"Source = {Source}"
                       : String.Empty

               );

        #endregion

    }

}
