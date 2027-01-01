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

using System.Text;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// Extensions methods for DNS SPF resource records.
    /// </summary>
    public static class DNS_SPF_Extensions
    {

        #region CacheSPF(this DNSClient, DomainName, Rules, Class = IN, TimeToLive = 365days)

        /// <summary>
        /// Add a DNS SPF record cache entry.
        /// </summary>
        /// <param name="DNSClient">A DNS client.</param>
        /// <param name="DomainName">The domain name of this SPF resource record.</param>
        /// <param name="Rules">The SPF rules of this resource record.</param>
        /// <param name="Class">The DNS query class of this resource record.</param>
        /// <param name="TimeToLive">The time to live of this resource record.</param>
        public static void CacheSPF(this DNSClient   DNSClient,
                                    DomainName       DomainName,
                                    String           Rules,
                                    DNSQueryClasses  Class        = DNSQueryClasses.IN,
                                    TimeSpan?        TimeToLive   = null)
        {

            var dnsRecord = new SPF(
                                DomainName,
                                Class,
                                TimeToLive ?? TimeSpan.FromDays(365),
                                Rules
                            );

            DNSClient.DNSCache.Add(
                dnsRecord.DomainName,
                dnsRecord
            );

        }

        #endregion

    }


    /// <summary>
    /// The DNS Sender Policy Framework (SPF) resource record type identifier.
    /// Defined in: https://www.rfc-editor.org/rfc/rfc4408
    /// Deprecated in: https://www.rfc-editor.org/rfc/rfc7208
    /// </summary>
    public class SPF : ADNSResourceRecord
    {

        #region Data

        /// <summary>
        /// The DNS Sender Policy Framework (SPF) resource record type identifier.
        /// </summary>
        public const DNSResourceRecordTypes TypeId = DNSResourceRecordTypes.SPF;

        private readonly Byte[][] octets;

        #endregion

        #region Properties

        /// <summary>
        /// The rules of this DNS Sender Policy Framework (SPF) resource record.
        /// </summary>
        public String  Rules    { get; }

        #endregion

        #region Constructor

        #region SPF(DomainName, Stream)

        /// <summary>
        /// Create a new SPF resource record from the given name and stream.
        /// </summary>
        /// <param name="DomainName">The domain name of this SPF resource record.</param>
        /// <param name="Stream">A stream containing the SPF resource record data.</param>
        public SPF(DomainName  DomainName,
                   Stream      Stream)

            : base(DomainName,
                   TypeId,
                   Stream)

        {

            // RFC 7208 §3.1: SPF shares the TXT RDATA format — one or more
            // <character-string>s. Read as rules they are one text; the record
            // keeps them as they came, because a signature covers where one ends
            // and the next begins.
            this.octets  = CharacterStrings.ReadAll(Stream, Stream.ReadUInt16BE());
            this.Rules   = String.Concat(this.octets.Select(CharacterStrings.Decode));

        }

        #endregion

        #region SPF(DomainName, Class, TimeToLive, RText)

        /// <summary>
        /// Create a new DNS SPF resource record.
        /// </summary>
        /// <param name="DomainName">The domain name of this SPF resource record.</param>
        /// <param name="Class">The DNS query class of this resource record.</param>
        /// <param name="TimeToLive">The time to live of this resource record.</param>
        /// <param name="RText">The text of this DNS SPF resource record.</param>
        public SPF(DomainName       DomainName,
                   DNSQueryClasses  Class,
                   TimeSpan         TimeToLive,
                   String           RText)

            : base(DomainName,
                   TypeId,
                   Class,
                   TimeToLive)

        {

            this.Rules   = RText;
            this.octets  = [.. CharacterStrings.Encode(RText).Chunk(CharacterStrings.MaxLength)];

        }

        #endregion

        #region (internal) SPF(DomainName, Class, TimeToLive, Octets)

        /// <summary>
        /// Create a new DNS SPF resource record from the octets of its character-strings.
        /// </summary>
        internal SPF(DomainName           DomainName,
                     DNSQueryClasses      Class,
                     TimeSpan             TimeToLive,
                     IEnumerable<Byte[]>  Octets)

            : base(DomainName,
                   TypeId,
                   Class,
                   TimeToLive)

        {

            this.octets  = [.. Octets];

            if (this.octets.Any(text => text.Length > CharacterStrings.MaxLength))
                throw new ArgumentException($"A character-string must not exceed {CharacterStrings.MaxLength} octets!", nameof(Octets));

            this.Rules   = String.Concat(this.octets.Select(CharacterStrings.Decode));

        }

        #endregion

        #endregion


        #region (static) TryParseFromJSON(Name, TimeToLive, Data)

        /// <summary>
        /// Try to parse this resource record from a DNS JSON API "data" field
        /// (e.g. Google dns.google/resolve or Cloudflare cloudflare-dns.com/dns-query).
        /// </summary>
        /// <param name="Name">The owner name of this resource record.</param>
        /// <param name="TimeToLive">The TTL of this resource record.</param>
        /// <param name="Data">The "data" field value from the JSON response.</param>
        /// <returns>The parsed resource record, or null if parsing fails.</returns>
        public static SPF? TryParseFromJSON(DomainName Name, TimeSpan TimeToLive, String Data)
        {
            try
            {

                // Google's bare text, or Cloudflare's presentation format: see
                // TXT.TryParseFromJSON.
                return TXT.TryReadPresentation(Data, out var strings)
                           ? new SPF(Name, DNSQueryClasses.IN, TimeToLive, strings)
                           : new SPF(Name, DNSQueryClasses.IN, TimeToLive, Data);

            }
            catch { return null; }
        }

        #endregion

        #region (static) TryParseZoneFile(Name, TimeToLive, RData)

        /// <summary>
        /// Try to parse this resource record from the RDATA of a zone-file line:
        /// character-strings, each quoted or not (RFC 1035 §5.1).
        /// </summary>
        /// <param name="Name">The owner name of this resource record.</param>
        /// <param name="TimeToLive">The TTL of this resource record.</param>
        /// <param name="RData">The RDATA as written.</param>
        /// <returns>The parsed resource record, or null if parsing fails.</returns>
        public static SPF? TryParseZoneFile(DomainName Name, TimeSpan TimeToLive, String RData)
        {
            try
            {

                // The same character-strings as a TXT's, read by the same reader
                // (RFC 1035 §5.1). The one text RFC 7208 §3.3 makes of them,
                // "concatenated together without adding spaces", is how they are
                // understood and not what is in the record.
                return CharacterStrings.TryParse(RData, out var strings)
                           ? new SPF(Name, DNSQueryClasses.IN, TimeToLive, strings)
                           : null;

            }
            catch { return null; }
        }

        #endregion

        #region (protected override) ZoneFileRData()

        /// <inheritdoc/>
        protected override String ZoneFileRData()
            => String.Join(' ', octets.Select(CharacterStrings.ToPresentation));

        #endregion

        #region (protected override) SerializeRRData(Stream, UseCompression = true, CompressionOffsets = null)

        /// <summary>
        /// Serialize the concrete DNS resource record to the given stream.
        /// </summary>
        /// <param name="Stream">The stream to write to.</param>
        /// <param name="UseCompression">Whether to use name compression (true by default).</param>
        /// <param name="CompressionOffsets">An optional dictionary for name compression offsets.</param>
        protected override void SerializeRRData(Stream                      Stream,
                                                Boolean                     UseCompression       = true,
                                                Dictionary<String, Int32>?  CompressionOffsets   = null)
        {

            var dataLen = octets.Sum(text => 1 + text.Length);
            if (dataLen > UInt16.MaxValue)
                throw new InvalidOperationException("RDATA exceeds maximum UInt16 length (65535 bytes)!");

            // RDLENGTH
            Stream.WriteUInt16BE(dataLen);

            foreach (var text in octets)
                CharacterStrings.Write(Stream, text);

        }

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this DNS record.
        /// </summary>
        public override String ToString()

            => $"{Rules}, {base.ToString()}";

        #endregion

    }

}
