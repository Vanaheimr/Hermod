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

using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// Extensions methods for DNS SOA resource records.
    /// </summary>
    public static class DNS_SOA_Extensions
    {

        #region CacheSOA(this DNSClient, DomainName, Server, Email, Serial, Refresh, Retry, Expire, Minimum, Class = IN, TimeToLive = 365days)

        /// <summary>
        /// Add a DNS SOA record cache entry.
        /// </summary>
        /// <param name="DNSClient">A DNS client.</param>
        /// <param name="DomainName">The domain name of this SOA resource record.</param>
        /// <param name="Server">The name of the DNS server that is authoritative for the domain.</param>
        /// <param name="Email">The email address of the person responsible for the domain.</param>
        /// <param name="Serial">The serial number of the zone file, which is incremented each time the zone file is updated.</param>
        /// <param name="Refresh">The time interval (in seconds) that a secondary DNS server should wait before refreshing its zone file from the primary DNS server.</param>
        /// <param name="Retry">The time interval (in seconds) that a secondary DNS server should wait before retrying a failed refresh attempt.</param>
        /// <param name="Expire">The time interval (in seconds) that a secondary DNS server should consider the zone file valid before it expires.</param>
        /// <param name="Minimum">The minimum time interval (in seconds) that a DNS resolver should cache the SOA record.</param>
        /// <param name="Class">The DNS query class of this resource record.</param>
        /// <param name="TimeToLive">The time to live of this resource record.</param>
        public static void CacheSOA(this DNSClient      DNSClient,
                                    DomainName          DomainName,
                                    DomainName          Server,
                                    SimpleEMailAddress  Email,
                                    UInt32              Serial,
                                    TimeSpan            Refresh,
                                    TimeSpan            Retry,
                                    TimeSpan            Expire,
                                    TimeSpan            Minimum,
                                    DNSQueryClasses     Class        = DNSQueryClasses.IN,
                                    TimeSpan?           TimeToLive   = null)
        {

            var dnsRecord = new SOA(
                                DomainName,
                                Class,
                                TimeToLive ?? TimeSpan.FromDays(365),
                                Server,
                                Email,
                                Serial,
                                Refresh,
                                Retry,
                                Expire,
                                Minimum
                            );

            DNSClient.DNSCache.Add(
                dnsRecord.DomainName,
                dnsRecord
            );

        }

        #endregion

    }


    /// <summary>
    /// The DNS Start of Authority (SOA) resource record.
    /// </summary>
    public class SOA : ADNSResourceRecord
    {

        #region Data

        /// <summary>
        /// The DNS Start of Authority (SOA) resource record type identifier.
        /// </summary>
        public const DNSResourceRecordTypes TypeId = DNSResourceRecordTypes.SOA;

        #endregion

        #region Properties

        /// <summary>
        /// The name of the DNS server that is authoritative for the domain.
        /// </summary>
        public DomainName          Server     { get; }

        /// <summary>
        /// The mailbox of the person responsible for the domain, as the record holds it:
        /// "A &lt;domain-name&gt; which specifies the mailbox" (RFC 1035 §3.3.13).
        /// </summary>
        public DomainName          ResponsibleName    { get; }

        /// <summary>
        /// The email address of the person responsible for the domain: the first label
        /// of the <see cref="ResponsibleName"/> is its local part, and a dot within that
        /// label one of the local part's (RFC 1035 §8). Null for a name that is none,
        /// as the root is, which says that there is nobody to write to.
        /// </summary>
        public SimpleEMailAddress? EMail      { get; }

        /// <summary>
        /// The serial number of the zone file, which is incremented each time the zone file is updated.
        /// </summary>
        public UInt32              Serial     { get; }

        /// <summary>
        /// The time interval (in seconds) that a secondary DNS server should wait before refreshing its zone file from the primary DNS server.
        /// </summary>
        public TimeSpan            Refresh    { get; }

        /// <summary>
        /// The time interval (in seconds) that a secondary DNS server should wait before retrying a failed refresh attempt.
        /// </summary>
        public TimeSpan            Retry      { get; }

        /// <summary>
        /// The time interval (in seconds) that a secondary DNS server should consider the zone file valid before it expires.
        /// </summary>
        public TimeSpan            Expire     { get; }

        /// <summary>
        /// The minimum time interval (in seconds) that a DNS resolver should cache the SOA record.
        /// </summary>
        public TimeSpan            Minimum    { get; }

        #endregion

        #region Constructor

        #region SOA(DomainName, Stream)

        /// <summary>
        /// Create a new SOA resource record from the given name and stream.
        /// </summary>
        /// <param name="DomainName">The domain name of this SOA resource record.</param>
        /// <param name="Stream">A stream containing the SOA resource record data.</param>
        public SOA(DomainName  DomainName,
                   Stream      Stream)

            : base(DomainName,
                   TypeId,
                   Stream)

        {

            var rdLength = Stream.ReadUInt16BE();

            //var ss = (Stream as MemoryStream).ToArray().ToHexString();

            this.Server           = DNS.DomainName.FromWire(DNSTools.ExtractName(Stream));
            this.ResponsibleName  = DNS.DomainName.FromWire(DNSTools.ExtractName(Stream));
            this.EMail            = MailboxOf(ResponsibleName);
            this.Serial   = Stream.ReadUInt32BE();
            this.Refresh  = TimeSpan.FromSeconds(Stream.ReadUInt32BE());
            this.Retry    = TimeSpan.FromSeconds(Stream.ReadUInt32BE());
            this.Expire   = TimeSpan.FromSeconds(Stream.ReadUInt32BE());
            this.Minimum  = TimeSpan.FromSeconds(Stream.ReadUInt32BE());

        }

        #endregion

        #region SOA(DomainName, Class, TimeToLive, ...)

        /// <summary>
        /// Create a new DNS A resource record.
        /// </summary>
        /// <param name="DomainName">The domain name of this A resource record.</param>
        /// <param name="Class">The DNS query class of this resource record.</param>
        /// <param name="TimeToLive">The time to live of this resource record.</param>
        /// <param name="Server">The name of the DNS server that is authoritative for the domain.</param>
        /// <param name="EMail">The email address of the person responsible for the domain.</param>
        /// <param name="Serial">The serial number of the zone file, which is incremented each time the zone file is updated.</param>
        /// <param name="Refresh">The time interval (in seconds) that a secondary DNS server should wait before refreshing its zone file from the primary DNS server.</param>
        /// <param name="Retry">The time interval (in seconds) that a secondary DNS server should wait before retrying a failed refresh attempt.</param>
        /// <param name="Expire">The time interval (in seconds) that a secondary DNS server should consider the zone file valid before it expires.</param>
        /// <param name="Minimum">The minimum time interval (in seconds) that a DNS resolver should cache the SOA record.</param>
        public SOA(DomainName          DomainName,
                   DNSQueryClasses     Class,
                   TimeSpan            TimeToLive,
                   DomainName          Server,
                   SimpleEMailAddress  EMail,
                   UInt32              Serial,
                   TimeSpan            Refresh,
                   TimeSpan            Retry,
                   TimeSpan            Expire,
                   TimeSpan            Minimum)

            : base(DomainName,
                   TypeId,
                   Class,
                   TimeToLive)

        {

            this.Server           = Server;
            this.EMail            = EMail;
            this.ResponsibleName  = NameOf(EMail);
            this.Serial   = Serial;
            this.Refresh  = Refresh;
            this.Retry    = Retry;
            this.Expire   = Expire;
            this.Minimum  = Minimum;

        }

        #endregion

        #region (private) SOA(DomainName, Class, TimeToLive, Server, ResponsibleName, ...)

        private SOA(DomainName       DomainName,
                    DNSQueryClasses  Class,
                    TimeSpan         TimeToLive,
                    DomainName       Server,
                    DomainName       ResponsibleName,
                    UInt32           Serial,
                    TimeSpan         Refresh,
                    TimeSpan         Retry,
                    TimeSpan         Expire,
                    TimeSpan         Minimum)

            : base(DomainName,
                   TypeId,
                   Class,
                   TimeToLive)

        {

            this.Server           = Server;
            this.ResponsibleName  = ResponsibleName;
            this.EMail            = MailboxOf(ResponsibleName);
            this.Serial           = Serial;
            this.Refresh          = Refresh;
            this.Retry            = Retry;
            this.Expire           = Expire;
            this.Minimum          = Minimum;

        }

        #endregion

        #endregion


        #region (private static) MailboxOf(Name) / NameOf(EMail)

        /// <summary>
        /// The mailbox a domain name encodes: "The DNS encodes the &lt;local-part&gt; as a
        /// single label, and encodes the &lt;mail-domain&gt; as a domain name" (RFC 1035 §8).
        /// </summary>
        private static SimpleEMailAddress? MailboxOf(DomainName Name)

            => Name.Labels.Count > 1
                   ? SimpleEMailAddress.TryParse($"{Name.Labels[0]}@{String.Join('.', Name.Labels.Skip(1))}")
                   : null;


        /// <summary>
        /// The domain name that encodes a mailbox: see <see cref="MailboxOf"/>.
        /// </summary>
        private static DomainName NameOf(SimpleEMailAddress EMail)

            => DNS.DomainName.ParseLenient($"{DNSServiceName.EscapeLabel(EMail.User)}.{EMail.Domain.TrimEnd('.')}.");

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
        public static SOA? TryParseFromJSON(DomainName Name, TimeSpan TimeToLive, String Data, DomainName? Origin = null)
        {
            try
            {
                var parts = Data.Split(' ');
                return new SOA(Name, DNSQueryClasses.IN, TimeToLive,
                               DNS.DomainName.ParseLenient(parts[0], Origin),
                               // The RNAME is a domain name like any other (RFC 1035 §3.3.13), and
                               // so it may be relative, and the root when there is nobody to name.
                               DNS.DomainName.ParseLenient(parts[1], Origin),
                               // The serial is a number and the four after it are
                               // durations, which is why only the four take units.
                               UInt32.Parse(parts[2]),
                               Interval(parts[3]),
                               Interval(parts[4]),
                               Interval(parts[5]),
                               Interval(parts[6]));
            }
            catch { return null; }
        }

        private static TimeSpan Interval(String Text)

            => TryParseZoneFileTimeToLive(Text, out var interval)
                   ? interval
                   : throw new FormatException($"'{Text}' is not an SOA interval!");

        #endregion

        #region (protected override) ZoneFileRData()

        /// <inheritdoc/>
        protected override String ZoneFileRData()
            => $"{DNSServiceName.ToZoneFileName(Server.FullName)} {DNSServiceName.ToZoneFileName(ResponsibleName.FullName)} {Serial} {(UInt32) Refresh.TotalSeconds} {(UInt32) Retry.TotalSeconds} {(UInt32) Expire.TotalSeconds} {(UInt32) Minimum.TotalSeconds}";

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

            var tempStream = new MemoryStream();

            // MNAME (primary name server, domain-name with compression)
            var mnameOffset = (Int32) Stream.Position + 2 + (Int32) tempStream.Position;  // +2 for RDLength
            Server.Serialize(
                tempStream,
                mnameOffset,
                UseCompression,
                CompressionOffsets
            );

            // RNAME (responsible person's mailbox, domain-name with compression)
            var rnameOffset = (Int32) Stream.Position + 2 + (Int32) tempStream.Position;  // Update offset
            ResponsibleName.Serialize(
                tempStream,
                rnameOffset,
                UseCompression,
                CompressionOffsets
            );

            tempStream.WriteUInt32BE  (Serial);
            tempStream.WriteTimeSpanBE(Refresh);
            tempStream.WriteTimeSpanBE(Retry);
            tempStream.WriteTimeSpanBE(Expire);
            tempStream.WriteTimeSpanBE(Minimum);

            if (tempStream.Length > UInt16.MaxValue)
                throw new InvalidOperationException("RDATA exceeds maximum UInt16 length (65535 bytes)!");

            // RDLENGTH: Variable, when compression is used!
            Stream.WriteUInt16BE(tempStream.Length);

            // Copy RDATA to main stream
            tempStream.Position = 0;
            tempStream.CopyTo(Stream);

        }

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this DNS record.
        /// </summary>
        public override String ToString()

            => String.Concat(
                   $"SOA({DomainName}, ",
                   $"Server: {Server}, ",
                   $"Email: {EMail?.ToString() ?? ResponsibleName.FullName}, ",
                   $"Serial: {Serial}, ",
                   $"Refresh: {Refresh}, ",
                   $"Retry: {Retry}, ",
                   $"Expire: {Expire}, ",
                   $"Minimum: {Minimum}, ",
                   base.ToString()
               );

        #endregion

    }

}
