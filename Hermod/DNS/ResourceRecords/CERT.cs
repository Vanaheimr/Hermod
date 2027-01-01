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

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// Extensions methods for DNS CERT resource records.
    /// </summary>
    public static class DNS_CERT_Extensions
    {

        #region CacheCERT(this DNSClient, DomainName, CertType, KeyTag, Algorithm, Certificate, Class = IN, TimeToLive = 365days)

        /// <summary>
        /// Add a DNS CERT record cache entry.
        /// </summary>
        /// <param name="DNSClient">A DNS client.</param>
        /// <param name="DomainName">The domain name of this CERT resource record.</param>
        /// <param name="CertType">The certificate type.</param>
        /// <param name="KeyTag">The key tag.</param>
        /// <param name="Algorithm">The algorithm.</param>
        /// <param name="Certificate">The certificate data.</param>
        /// <param name="Class">The DNS query class of this resource record.</param>
        /// <param name="TimeToLive">The time to live of this resource record.</param>
        public static void CacheCERT(this DNSClient   DNSClient,
                                     DomainName       DomainName,
                                     UInt16           CertType,
                                     UInt16           KeyTag,
                                     Byte             Algorithm,
                                     Byte[]           Certificate,
                                     DNSQueryClasses  Class        = DNSQueryClasses.IN,
                                     TimeSpan?        TimeToLive   = null)
        {

            var dnsRecord = new CERT(
                                DomainName,
                                Class,
                                TimeToLive ?? TimeSpan.FromDays(365),
                                CertType,
                                KeyTag,
                                Algorithm,
                                Certificate
                            );

            DNSClient.DNSCache.Add(
                dnsRecord.DomainName,
                dnsRecord
            );

        }

        #endregion

    }


    /// <summary>
    /// The DNS Certificate (CERT) resource record (RFC 4398).
    /// Stores certificates (PKIX, SPKI, PGP, etc.) in DNS.
    /// </summary>
    public class CERT : ADNSResourceRecord
    {

        #region Data

        /// <summary>
        /// The DNS CERT resource record type identifier.
        /// </summary>
        public const DNSResourceRecordTypes TypeId = DNSResourceRecordTypes.CERT;

        #endregion

        #region Properties

        /// <summary>
        /// The certificate type.
        /// </summary>
        public UInt16  CertType       { get; }

        /// <summary>
        /// The key tag.
        /// </summary>
        public UInt16  KeyTag         { get; }

        /// <summary>
        /// The algorithm.
        /// </summary>
        public Byte    Algorithm      { get; }

        /// <summary>
        /// The certificate data.
        /// </summary>
        public Byte[]  Certificate    { get; }

        #endregion

        #region Constructor

        #region CERT(DomainName, Stream)

        /// <summary>
        /// Create a new CERT resource record from the given name and stream.
        /// </summary>
        /// <param name="DomainName">The domain name of this CERT resource record.</param>
        /// <param name="Stream">A stream containing the CERT resource record data.</param>
        public CERT(DomainName  DomainName,
                    Stream      Stream)

            : base(DomainName,
                   TypeId,
                   Stream)

        {

            var rdLength = Stream.ReadUInt16BE();

            this.CertType     = Stream.ReadUInt16BE();
            this.KeyTag       = Stream.ReadUInt16BE();
            this.Algorithm    = Stream.ReadOctet();
            this.Certificate  = DNSTools.ExtractByteArray(Stream, (UInt32)(rdLength - 5));

        }

        #endregion

        #region CERT(DomainName, Class, TimeToLive, CertType, KeyTag, Algorithm, Certificate)

        /// <summary>
        /// Create a new DNS CERT resource record.
        /// </summary>
        /// <param name="DomainName">The domain name of this CERT resource record.</param>
        /// <param name="Class">The DNS query class of this resource record.</param>
        /// <param name="TimeToLive">The time to live of this resource record.</param>
        /// <param name="CertType">The certificate type.</param>
        /// <param name="KeyTag">The key tag.</param>
        /// <param name="Algorithm">The algorithm.</param>
        /// <param name="Certificate">The certificate data.</param>
        public CERT(DomainName       DomainName,
                    DNSQueryClasses  Class,
                    TimeSpan         TimeToLive,
                    UInt16           CertType,
                    UInt16           KeyTag,
                    Byte             Algorithm,
                    Byte[]           Certificate)

            : base(DomainName,
                   TypeId,
                   Class,
                   TimeToLive)

        {

            this.CertType     = CertType;
            this.KeyTag       = KeyTag;
            this.Algorithm    = Algorithm;
            this.Certificate  = Certificate;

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
        public static CERT? TryParseFromJSON(DomainName Name, TimeSpan TimeToLive, String Data)
        {
            try
            {
                var parts = Data.Split(' ', 4);
                if (parts.Length < 4) return null;
                return new CERT(Name, DNSQueryClasses.IN, TimeToLive,
                                ParseType(parts[0]),
                                UInt16.Parse(parts[1]),
                                DNSSECAlgorithmNumbers.Parse(parts[2]),
                                Convert.FromBase64String(parts[3]));
            }
            catch { return null; }
        }

        #endregion

        #region (private static) ParseType(Text)

        /// <summary>
        /// RFC 4398 §2.2: "the type field as an unsigned decimal integer or as a
        /// mnemonic symbol as listed in Section 2.1".
        /// </summary>
        private static UInt16 ParseType(String Text)

            => Text.ToUpperInvariant() switch {
                   "PKIX"     =>   1,
                   "SPKI"     =>   2,
                   "PGP"      =>   3,
                   "IPKIX"    =>   4,
                   "ISPKI"    =>   5,
                   "IPGP"     =>   6,
                   "ACPKIX"   =>   7,
                   "IACPKIX"  =>   8,
                   "URI"      => 253,
                   "OID"      => 254,
                   _          => UInt16.Parse(Text)
               };

        #endregion

        #region (protected override) ZoneFileRData()

        /// <inheritdoc/>
        protected override String ZoneFileRData()
            => $"{CertType} {KeyTag} {Algorithm} {Convert.ToBase64String(Certificate)}";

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

            // RDLENGTH (2 bytes): 5 (CertType + KeyTag + Algorithm) + Certificate.Length
            Stream.WriteUInt16BE(5 + Certificate.Length);

            Stream.WriteUInt16BE(CertType);
            Stream.WriteUInt16BE(KeyTag);
            Stream.WriteByte    (Algorithm);

            Stream.Write        (Certificate, 0, Certificate.Length);

        }

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this DNS record.
        /// </summary>
        public override String ToString()

            => $"CertType={CertType}, KeyTag={KeyTag}, Algorithm={Algorithm}, Certificate={BitConverter.ToString(Certificate)}, {base.ToString()}";

        #endregion

    }

}
