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

using Org.BouncyCastle.Asn1.Ocsp;

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    public static class DNSPacketExtensions
    {

        public static DNSResponse CreateResponse(this DNSPacket                   Request,

                                                 Byte                             Opcode,
                                                 Boolean                          AuthoritativeAnswer,
                                                 Boolean                          Truncation,
                                                 Boolean                          RecursionDesired,
                                                 Boolean                          RecursionAvailable,
                                                 DNSResponseCodes                 ResponseCode,

                                                 IEnumerable<IDNSResourceRecord>  AnswerRRs,
                                                 IEnumerable<IDNSResourceRecord>  AuthorityRRs,
                                                 IEnumerable<IDNSResourceRecord>  AdditionalRRs)

            => new (

                   Request:               Request,

                   TransactionId:         Request.TransactionId,
                   QueryOrResponse:       DNSQueryResponse.Response,
                   Opcode:                Opcode,
                   AuthoritativeAnswer:   AuthoritativeAnswer,
                   Truncation:            Truncation,
                   RecursionDesired:      RecursionDesired,
                   RecursionAvailable:    RecursionAvailable,
                   ResponseCode:          ResponseCode,

                   Questions:             Request.Questions,
                   AnswerRRs:             AnswerRRs,
                   AuthorityRRs:          AuthorityRRs,
                   AdditionalRRs:         AdditionalRRs

               );

    }


    public class DNSResponse : DNSPacket
    {

        #region Properties

        public DNSPacket?                       Request                { get; }

        /// <summary>
        /// Any continuation messages that follow this response on a framed stream —
        /// for a multi-message zone transfer (AXFR, RFC 5936 §2.2; IXFR, RFC 1995)
        /// whose records do not fit into a single 65535-octet DNS message. Empty
        /// for every single-message reply.
        /// </summary>
        public IReadOnlyList<DNSResponse>       ContinuationResponses  { get; init; } = [];

        #endregion

        #region Constructor(s)

        #region DNSPacket(LocalSocket, RemoteSocket, TransactionId, ... )

        /// <summary>
        /// Create a new DNS query.
        /// </summary>
        public DNSResponse(DNSPacket?                       Request,

                           UInt16                           TransactionId,
                           DNSQueryResponse                 QueryOrResponse,
                           Byte                             Opcode,
                           Boolean                          AuthoritativeAnswer,
                           Boolean                          Truncation,
                           Boolean                          RecursionDesired,
                           Boolean                          RecursionAvailable,
                           DNSResponseCodes                 ResponseCode,

                           IEnumerable<DNSQuestion>         Questions,
                           IEnumerable<IDNSResourceRecord>  AnswerRRs,
                           IEnumerable<IDNSResourceRecord>  AuthorityRRs,
                           IEnumerable<IDNSResourceRecord>  AdditionalRRs,

                           Boolean                          AuthenticData      = false,
                           Boolean                          CheckingDisabled   = false)

            : base(TransactionId,
                   QueryOrResponse,
                   Opcode,
                   AuthoritativeAnswer,
                   Truncation,
                   RecursionDesired,
                   RecursionAvailable,
                   ResponseCode,

                   Questions,
                   AnswerRRs,
                   AuthorityRRs,
                   AdditionalRRs,

                   AuthenticData,
                   CheckingDisabled,

                   Request?.LocalSocket  ?? IPSocket.Zero,
                   Request?.RemoteSocket ?? IPSocket.Zero)

        {

            this.Request = Request;

        }

        #endregion

        #endregion

    }


    /// <summary>
    /// A DNS query.
    /// </summary>
    public class DNSPacket
    {

        #region Data

        /// <summary>
        /// The default EDNS0 UDP payload size to advertise in DNS queries.
        /// </summary>
        public const UInt16  DefaultUDPPayloadSize = 4096;

        #endregion

        #region Properties

        public IPSocket                         LocalSocket            { get; }
        public IPSocket                         RemoteSocket           { get; }

        /// <summary>
        /// Whether the request arrived on a multicast listener rather than as a unicast query - where the
        /// link-local names of Multicast DNS are what is asked about (RFC 6762 §22.1).
        /// </summary>
        public Boolean                          ReceivedViaMulticast   { get; internal set; }

        /// <summary>
        /// Who asked, where the transport the request arrived over knows its client by more than an
        /// address: the login of the SSH connection of DNS-over-SSH. Null over every other transport.
        /// </summary>
        /// <remarks>
        /// Authenticated by the transport, not claimed in the message: a request handler may answer
        /// per identity - a view per charging station, say - where it would otherwise have only the
        /// source address to go by.
        /// </remarks>
        public String?                          ClientIdentity         { get; internal set; }

        /// <summary>
        /// Whether the request arrived on a byte stream - TCP, TLS, a channel of DNS-over-SSH - where
        /// a response is not cut to the size of a datagram: what a zone transfer needs, which RFC 5936
        /// §4.2 does not define over UDP. False over UDP, multicast and HTTP.
        /// </summary>
        public Boolean                          OverStream             { get; internal set; }

        /// <summary>
        /// Whether the request arrived over HTTP/HTTPS (RFC 8484 DoH).
        /// </summary>
        public Boolean                          OverHTTP               { get; internal set; }

        /// <summary>
        /// The name of the TSIG key the request was signed with and verified against (RFC 8945), or
        /// null for a request that was not signed with one.
        /// </summary>
        /// <remarks>
        /// Set only where the signature verified: a request whose signature did not is answered
        /// NOTAUTH before it reaches a request handler. A handler may grant per key what it would
        /// otherwise have only the source address to go by for - a zone transfer, say.
        /// </remarks>
        public DomainName?                      TSIGKeyName            { get; internal set; }


        /// <summary>
        /// The transaction identifier of this DNS query.
        /// </summary>
        public UInt16                           TransactionId          { get; }

        public DNSQueryResponse                 QueryOrResponse        { get; }
        public Byte                             Opcode                 { get; }
        public Boolean                          AuthoritativeAnswer    { get; }
        public Boolean                          Truncation             { get; }

        /// <summary>
        /// Whether recursion is desired or not.
        /// </summary>
        public Boolean                          RecursionDesired       { get; }
        public Boolean                          RecursionAvailable     { get; }

        /// <summary>
        /// Whether a security-aware resolver validated the data in this message
        /// (RFC 4035 §3.2.3, "Authentic Data").
        /// </summary>
        /// <remarks>
        /// RFC 6840 §5.7 is the sentence that makes it useful and the one that
        /// limits it: the bit means something to a stub only over a channel the
        /// stub trusts, which is what a DoT or DoH client is for.
        /// </remarks>
        public Boolean                          AuthenticData          { get; }

        /// <summary>
        /// Whether the sender does its own validation and the receiver should not
        /// do it on the sender's behalf (RFC 4035 §3.2.2, "Checking Disabled").
        /// </summary>
        public Boolean                          CheckingDisabled       { get; }

        public DNSResponseCodes                 ResponseCode           { get; }

        public IEnumerable<DNSQuestion>         Questions              { get; } = [];
        public IEnumerable<IDNSResourceRecord>  AnswerRRs              { get; } = [];
        public IEnumerable<IDNSResourceRecord>  AuthorityRRs           { get; } = [];
        public IEnumerable<IDNSResourceRecord>  AdditionalRRs          { get; } = [];

        #endregion

        #region Constructor(s)

        #region DNSPacket(LocalSocket, RemoteSocket, TransactionId, ... )

        /// <summary>
        /// Create a new DNS query.
        /// </summary>
        public DNSPacket(UInt16                           TransactionId,
                         DNSQueryResponse                 QueryOrResponse,
                         Byte                             Opcode,
                         Boolean                          AuthoritativeAnswer,
                         Boolean                          Truncation,
                         Boolean                          RecursionDesired,
                         Boolean                          RecursionAvailable,
                         DNSResponseCodes                 ResponseCode,

                         IEnumerable<DNSQuestion>         Questions,
                         IEnumerable<IDNSResourceRecord>  AnswerRRs,
                         IEnumerable<IDNSResourceRecord>  AuthorityRRs,
                         IEnumerable<IDNSResourceRecord>  AdditionalRRs,

                         Boolean                          AuthenticData      = false,
                         Boolean                          CheckingDisabled   = false,

                         IPSocket?                        LocalSocket        = null,
                         IPSocket?                        RemoteSocket       = null)

        {

            this.LocalSocket          = LocalSocket  ?? IPSocket.Zero;
            this.RemoteSocket         = RemoteSocket ?? IPSocket.Zero;

            this.TransactionId        = TransactionId;
            this.QueryOrResponse      = QueryOrResponse;
            this.Opcode               = Opcode;
            this.AuthoritativeAnswer  = AuthoritativeAnswer;
            this.Truncation           = Truncation;
            this.RecursionDesired     = RecursionDesired;
            this.AuthenticData        = AuthenticData;
            this.CheckingDisabled     = CheckingDisabled;
            this.RecursionAvailable   = RecursionAvailable;
            this.ResponseCode         = ResponseCode;

            this.Questions            = Questions;
            this.AnswerRRs            = AnswerRRs;
            this.AuthorityRRs         = AuthorityRRs;
            this.AdditionalRRs        = AdditionalRRs;

        }

        #endregion

        #endregion


        #region (internal) WithQuestion(Question)

        /// <summary>
        /// This request with another question, and everything else as it is: what a
        /// server asks itself when it goes "back to step 1" with the name an alias
        /// led to (RFC 1034 §4.3.2, step 3a).
        /// </summary>
        /// <param name="Question">The question to ask instead.</param>
        internal DNSPacket WithQuestion(DNSQuestion Question)

            => new (TransactionId,
                    QueryOrResponse,
                    Opcode,
                    AuthoritativeAnswer,
                    Truncation,
                    RecursionDesired,
                    RecursionAvailable,
                    ResponseCode,
                    [ Question ],
                    AnswerRRs,
                    AuthorityRRs,
                    AdditionalRRs,
                    AuthenticData,
                    CheckingDisabled,
                    LocalSocket,
                    RemoteSocket) {

                   ReceivedViaMulticast  = ReceivedViaMulticast,
                   ClientIdentity        = ClientIdentity,
                   OverStream            = OverStream,
                   OverHTTP              = OverHTTP,
                   TSIGKeyName           = TSIGKeyName

               };

        #endregion

        #region Query(DomainName, UDPPayloadSize = DefaultUDPPayloadSize)

        /// <summary>
        /// Create a new DNS request.
        /// </summary>
        /// <param name="DomainName">The domain name to query.</param>
        /// <param name="UDPPayloadSize">The EDNS0 UDP payload size to advertise. Set to 0 to disable EDNS0.</param>
        public static DNSPacket Query(DNSServiceName  DomainName,
                                      UInt16?         UDPPayloadSize = DefaultUDPPayloadSize)

            => Query(DomainName,
                     UDPPayloadSize,
                     true,
                     DNSResourceRecordTypes.Any);

        #endregion

        #region Query(DomainName, UDPPayloadSize,                   params DNSResourceRecordTypes)

        /// <summary>
        /// Create a new DNS request.
        /// </summary>
        /// <param name="DomainName">The domain name to query.</param>
        /// <param name="UDPPayloadSize">The EDNS0 UDP payload size to advertise. Set to 0 to disable EDNS0.</param>
        /// <param name="DNSResourceRecordTypes">The DNS resource record types to query.</param>
        public static DNSPacket Query(DNSServiceName                   DomainName,
                                      UInt16                           UDPPayloadSize,
                                      params DNSResourceRecordTypes[]  DNSResourceRecordTypes)

            => Query(DomainName,
                     UDPPayloadSize,
                     true,
                     DNSResourceRecordTypes);

        #endregion

        #region Query(DomainName, UDPPayloadSize, RecursionDesired, params ResourceRecordTypes)

        ///// <summary>
        ///// Create a new DNS request with EDNS0 support (RFC 6891).
        ///// Advertises a 4096-byte UDP payload size via an OPT pseudo-resource record.
        ///// </summary>
        ///// <param name="DomainName">The domain name to query.</param>
        ///// <param name="RecursionDesired">Whether recursion is desired or not.</param>
        ///// <param name="ResourceRecordTypes">The DNS resource record types to query.</param>
        //public static DNSPacket Query(DNSServiceName                   DomainName,
        //                              Boolean                          RecursionDesired,
        //                              params DNSResourceRecordTypes[]  ResourceRecordTypes)

        //    => Query(DomainName,
        //             RecursionDesired,
        //             4096,
        //             ResourceRecordTypes);

        #endregion

        #region Query(DomainName, UDPPayloadSize, RecursionDesired, ResourceRecordTypes)

        /// <summary>
        /// Create a new DNS request with EDNS0 support (RFC 6891).
        /// </summary>
        /// <param name="DomainName">The domain name to query.</param>
        /// <param name="UDPPayloadSize">The EDNS0 UDP payload size to advertise. Set to 0 to disable EDNS0.</param>
        /// <param name="RecursionDesired">Whether recursion is desired or not.</param>
        /// <param name="ResourceRecordTypes">The DNS resource record types to query.</param>
        public static DNSPacket Query(DNSServiceName                   DomainName,
                                      UInt16?                          UDPPayloadSize,
                                      Boolean                          RecursionDesired,
                                      params DNSResourceRecordTypes[]  ResourceRecordTypes)

            => Query(DomainName,
                     UDPPayloadSize,
                     RecursionDesired,
                     null,
                     ResourceRecordTypes);

        #endregion

        #region Query(DomainName, UDPPayloadSize, RecursionDesired, EDNSOptions, ResourceRecordTypes)

        /// <summary>
        /// Create a new DNS request with EDNS0 support (RFC 6891) and optional EDNS options.
        /// </summary>
        /// <param name="DomainName">The domain name to query.</param>
        /// <param name="UDPPayloadSize">The EDNS0 UDP payload size to advertise. Set to 0 to disable EDNS0.</param>
        /// <param name="RecursionDesired">Whether recursion is desired or not.</param>
        /// <param name="EDNSOptions">Optional EDNS0 options to include in the OPT record (e.g. Cookie, Client Subnet, Padding, Keepalive).</param>
        /// <param name="ResourceRecordTypes">The DNS resource record types to query.</param>
        public static DNSPacket Query(DNSServiceName                   DomainName,
                                      UInt16?                          UDPPayloadSize,
                                      Boolean                          RecursionDesired,
                                      IEnumerable<EDNSOption>?         EDNSOptions,
                                      params DNSResourceRecordTypes[]  ResourceRecordTypes)

            => Query(DomainName,
                     UDPPayloadSize,
                     RecursionDesired,
                     false,
                     EDNSOptions,
                     ResourceRecordTypes);

        #endregion

        #region Query(DomainName, UDPPayloadSize, RecursionDesired, DnssecOK, EDNSOptions, ResourceRecordTypes)

        /// <summary>
        /// Create a new DNS request with EDNS0 support (RFC 6891) and optional EDNS options.
        /// </summary>
        /// <param name="DomainName">The domain name to query.</param>
        /// <param name="UDPPayloadSize">The EDNS0 UDP payload size to advertise. Set to 0 to disable EDNS0.</param>
        /// <param name="RecursionDesired">Whether recursion is desired or not.</param>
        /// <param name="DnssecOK">Whether to set the EDNS0 "DNSSEC OK" (DO) bit, requesting that the resolver return the RRSIG/DNSKEY/DS records needed for DNSSEC validation (RFC 4035 §3.2.1, RFC 6891 §6.1.3).</param>
        /// <param name="EDNSOptions">Optional EDNS0 options to include in the OPT record (e.g. Cookie, Client Subnet, Padding, Keepalive).</param>
        /// <param name="ResourceRecordTypes">The DNS resource record types to query.</param>
        public static DNSPacket Query(DNSServiceName                   DomainName,
                                      UInt16?                          UDPPayloadSize,
                                      Boolean                          RecursionDesired,
                                      Boolean                          DnssecOK,
                                      IEnumerable<EDNSOption>?         EDNSOptions,
                                      params DNSResourceRecordTypes[]  ResourceRecordTypes)
        {

            var questions = new List<DNSQuestion>();

            if (ResourceRecordTypes is null || ResourceRecordTypes.Length == 0)
                questions = [ new DNSQuestion(DomainName, DNSResourceRecordTypes.Any, DNSQueryClasses.IN) ];

            else
                foreach (var resourceRecordType in ResourceRecordTypes)
                    questions.Add(new DNSQuestion(DomainName, resourceRecordType, DNSQueryClasses.IN));

            var additionalRRs = new List<IDNSResourceRecord>();

            if (UDPPayloadSize > 0)
                additionalRRs.Add(
                    new OPT(
                        UDPPayloadSize:  UDPPayloadSize ?? DefaultUDPPayloadSize,
                        ExtendedRCODE:   0,
                        Version:         0,
                        // RFC 6891 §6.1.3 / RFC 4035 §3.2.1: the DO bit is the most
                        // significant bit of the 16-bit OPT flags field (0x8000).
                        Flags:           (UInt16) (DnssecOK ? 0x8000 : 0x0000),
                        Options:         EDNSOptions
                    )
                );

            return new DNSPacket(
                       TransactionId:         (UInt16) Random.Shared.Next(0, 65536),
                       QueryOrResponse:       DNSQueryResponse.Query,
                       Opcode:                0x00,
                       AuthoritativeAnswer:   false,
                       Truncation:            false,
                       RecursionDesired:      RecursionDesired,
                       RecursionAvailable:    false,
                       ResponseCode:          DNSResponseCodes.NoError,
                       Questions:             questions,
                       AnswerRRs:             [],
                       AuthorityRRs:          [],
                       AdditionalRRs:         additionalRRs
                   );

        }

        #endregion






        //private static List<IDNSResourceRecord> ParseResourceRecords(Byte[] packet, ref Int32 position, UInt16 count)
        private static List<IDNSResourceRecord> ParseResourceRecords(Stream  Stream,
                                                                     UInt16  Count)
        {

            var records = new List<IDNSResourceRecord>();

            for (var i = 0; i < Count; i++)
            {

                var name         = DNSTools.ExtractName(Stream);

                var recordType   = (DNSResourceRecordTypes) Stream.ReadUInt16BE(); //((packet[position++] <<  8) |  packet[position++]);
                //var queryClass   = (DNSQueryClasses)        stream.ReadUInt16BE(); //((packet[position++] <<  8) |  packet[position++]);
                //var rawTTL       =                          stream.ReadUInt32BE(); //((packet[position++] << 24) | (packet[position++] << 16) | (packet[position++] << 8) | packet[position++]);
                //var timeToLive   = TimeSpan.FromSeconds     (rawTTL);
                //var rdataLength  =                          stream.ReadUInt32BE(); //(UInt16) ((packet[position++] <<  8) |  packet[position++]);
                //var rdataOffset  = position;

                // RFC 3597 §2: a type this parser has no case for is opaque data,
                // not a malformed message. Reading it by its outer shape — CLASS,
                // TTL, RDLENGTH, then RDLENGTH octets — keeps the stream aligned
                // for whatever follows; throwing here made the server answer
                // FORMERR to a query whose question it could read perfectly well,
                // and any record it did not happen to know — a TSIG, a future
                // type — was enough to trigger it.
                //
                // Keeping the record rather than skipping past it is the other
                // half of §2: "opaque" is a statement about the RDATA, not a
                // licence to drop the record. The type stays deliberately narrow
                // here — this is the request path, and a request that carries an
                // SSHFP has no business making the server run the SSHFP parser.
                if (recordType is not DNSResourceRecordTypes.A and
                                  not DNSResourceRecordTypes.OPT)
                {

                    records.Add(
                        new UnknownRecord(
                            // ExtractName gives the root name as the empty string,
                            // which is not a name any parser will take.
                            DNSServiceName.Parse(name == "" ? "." : name),
                            recordType,
                            Stream
                        )
                    );

                    continue;

                }

                IDNSResourceRecord record = recordType switch {
                    DNSResourceRecordTypes.A     => new A      (DNSServiceName.Parse(name), Stream),
                    DNSResourceRecordTypes.OPT   => new OPT    (DNSServiceName.Parse(name), Stream),
                    _                            => throw new InvalidDataException($"Unreachable: {recordType}")
                };

                records.Add(record);

            }

            return records;

        }

        #region Parse(LocalSocket, RemoteSocket, Stream)

        // ARSoft.Tools.Net
        public static DNSPacket Parse(IPSocket  LocalSocket,
                                      IPSocket  RemoteSocket,
                                      Stream    Stream)
        {

            // host -p 63 -t A heise.de  172.23.32.1

           // if (Packet.Length < 12)
           //     return null;

            //var position               = 0;

            var transactionId          = Stream.ReadUInt16BE(); // (UInt16) ((Packet[position++] << 8) | Packet[position++]);
            var flags1                 = Stream.ReadByte();     // Packet[position++];
            var flags2                 = Stream.ReadByte();     // Packet[position++];

            var queryOrResponse        = (flags1 & 0x80) != 0 ? DNSQueryResponse.Response : DNSQueryResponse.Query;
            var opcode                 = (Byte)   ((flags1 >> 3) & 0x0F);
            var authoritativeAnswer    = (flags1 & 0x04) != 0;
            var truncation             = (flags1 & 0x02) != 0;
            var recursionDesired       = (flags1 & 0x01) != 0;
            var recursionAvailable     = (flags2 & 0x80) != 0;
            // 0x40 is Z, which RFC 1035 §4.1.1 reserves and RFC 6895 §2 keeps
            // reserved; it is read past rather than acted on. 0x20 and 0x10 are
            // the two bits RFC 4035 §3.2 added between it and the RCODE.
            var authenticData          = (flags2 & 0x20) != 0;
            var checkingDisabled       = (flags2 & 0x10) != 0;
            var responseCode           = (DNSResponseCodes) (flags2 & 0x0F);

            var numberOfQuestions      = Stream.ReadUInt16BE(); // (UInt16) ((Packet[position++] << 8) | Packet[position++]);
            var numberOfAnswerRRs      = Stream.ReadUInt16BE(); // (UInt16) ((Packet[position++] << 8) | Packet[position++]);
            var numberOfAuthorityRRs   = Stream.ReadUInt16BE(); // (UInt16) ((Packet[position++] << 8) | Packet[position++]);
            var numberOfAdditionalRRs  = Stream.ReadUInt16BE(); // (UInt16) ((Packet[position++] << 8) | Packet[position++]);

            var questions              = new List<DNSQuestion>();

            for (var i = 0; i < numberOfQuestions; i++)
                questions.Add(DNSQuestion.Parse(Stream));// Packet, ref position));

            var answerRRs              = ParseResourceRecords(Stream, numberOfAnswerRRs);
            var authorityRRs           = ParseResourceRecords(Stream, numberOfAuthorityRRs);
            var additionalRRs          = ParseResourceRecords(Stream, numberOfAdditionalRRs);


            return new DNSPacket(

                       transactionId,
                       queryOrResponse,
                       opcode,
                       authoritativeAnswer,
                       truncation,
                       recursionDesired,
                       recursionAvailable,
                       responseCode,

                       questions,
                       answerRRs,
                       authorityRRs,
                       additionalRRs,

                       authenticData,
                       checkingDisabled,

                       LocalSocket,
                       RemoteSocket

                   );

        }

        #endregion

        #region Serialize()

        public void Serialize(Stream                      Stream,
                              Boolean                     UseCompression       = false,
                              Dictionary<String, Int32>?  CompressionOffsets   = null)
        {

            //var dnsPacket = new Byte[512];
            var packetPositionStart = Stream.Position;

            #region DNS Query Packet Header

            // TransactionId (2 Bytes)
            //dnsPacket[ 0] = (Byte) (TransactionId >> 8);
            //dnsPacket[ 1] = (Byte) (TransactionId & Byte.MaxValue);
            Stream.WriteUInt16BE(TransactionId);

            // Flags (2 Bytes)
            //dnsPacket[ 2] = 0x00;
            //dnsPacket[ 3] = 0x00;
            var flags1 = (Byte) 0x00;
            var flags2 = (Byte) 0x00;

            if (QueryOrResponse == DNSQueryResponse.Response)
                flags1 |= 0x80;

            // Set Opcode
            flags1 |= (Byte) ((Byte) Opcode << 3);

            // Set Authoritative Answer (AA)
            if (AuthoritativeAnswer)
                flags1 |= 0x04;

            // Set Truncation (TC)
            if (Truncation)
                flags1 |= 0x02;

            // Set Recursion Desired (RD)
            if (RecursionDesired)
                flags1 |= 0x01;

            // Set Recursion Available (RA)
            if (RecursionAvailable)
                flags2 |= 0x80;

            // 0x40 is Z and stays clear: RFC 1035 §4.1.1 reserves it and RFC 6895
            // §2 keeps it reserved.

            // Set Authentic Data (AD), RFC 4035 §3.2.3
            if (AuthenticData)
                flags2 |= 0x20;

            // Set Checking Disabled (CD), RFC 4035 §3.2.2
            if (CheckingDisabled)
                flags2 |= 0x10;

            // Set Response Code (RCODE)
            flags2 |= (Byte) ((Byte) ResponseCode & 0x0F);

            Stream.WriteByte(flags1);
            Stream.WriteByte(flags2);



            //var numberOfQuestions      = Questions.    Count();
            //dnsPacket[ 4] = (Byte) (numberOfQuestions      >> 8);
            //dnsPacket[ 5] = (Byte) (numberOfQuestions     & Byte.MaxValue);
            //
            //var numberOfAnswerRRs      = AnswerRRs.    Count();
            //dnsPacket[ 6] = (Byte) (numberOfAnswerRRs     >> 8);
            //dnsPacket[ 7] = (Byte) (numberOfAnswerRRs     & Byte.MaxValue);
            //
            //var numberOfAuthorityRRs   = AuthorityRRs. Count();
            //dnsPacket[ 8] = (Byte) (numberOfAuthorityRRs  >> 8);
            //dnsPacket[ 9] = (Byte) (numberOfAuthorityRRs  & Byte.MaxValue);
            //
            //var numberOfAdditionalRRs  = AdditionalRRs.Count();
            //dnsPacket[10] = (Byte) (numberOfAdditionalRRs >> 8);
            //dnsPacket[11] = (Byte) (numberOfAdditionalRRs & Byte.MaxValue);

            Stream.WriteUInt16BE((UInt16) Questions.    Count());
            Stream.WriteUInt16BE((UInt16) AnswerRRs.    Count());
            Stream.WriteUInt16BE((UInt16) AuthorityRRs. Count());
            Stream.WriteUInt16BE((UInt16) AdditionalRRs.Count());


            //var packetPosition = 12;

            #endregion

            #region Fill Question Section

            foreach (var question in Questions)
            {

                question.Serialize(
                    Stream,
                    (Int32) (Stream.Position - packetPositionStart),
                    UseCompression,
                    CompressionOffsets
                );

                //foreach (var domainNameLabel in question.DomainName.Labels)
                //{

                //    // Set Length label for domain name segment
                //    dnsPacket[packetPosition++] = (Byte) (domainNameLabel.Length & Byte.MaxValue);

                //    foreach (var character in Encoding.ASCII.GetBytes(domainNameLabel))
                //        dnsPacket[packetPosition++] = character;

                //}

                //// End-of-DomainName marker
                //dnsPacket[packetPosition++] = 0x00;

                //var queryType  = (UInt16) question.QueryType;
                //dnsPacket[packetPosition++] = (Byte) (queryType  >> 8);
                //dnsPacket[packetPosition++] = (Byte) (queryType   & 0xFF);

                //var queryClass = (UInt16) question.QueryClass;
                //dnsPacket[packetPosition++] = (Byte) (queryClass >> 8);
                //dnsPacket[packetPosition++] = (Byte) (queryClass  & 0xFF);

            }

            #endregion



            foreach (var answerRR     in AnswerRRs)
                answerRR.    Serialize(Stream, UseCompression, CompressionOffsets);

            foreach (var authorityRR  in AuthorityRRs)
                authorityRR. Serialize(Stream, UseCompression, CompressionOffsets);

            foreach (var additionalRR in AdditionalRRs)
                additionalRR.Serialize(Stream, UseCompression, CompressionOffsets);



            //var byteArray = Stream.ToByteArray();
            //Array.Copy(byteArray, 0, dnsPacket, packetPosition, byteArray.Length);
            //packetPosition += byteArray.Length;

            //Array.Resize(ref dnsPacket, packetPosition);

            //return dnsPacket;

        }

        #endregion


        #region WithTransactionId(TransactionId)

        /// <summary>
        /// The same message under a different transaction ID.
        /// </summary>
        /// <remarks>
        /// The ID is chosen at random when a query is built, which is what
        /// RFC 5452 §9.2 asks of a datagram transport — it is one of the few
        /// things making an off-path spoof hard. A transport that correlates
        /// request and response by itself does not need it and can be harmed by
        /// it, so it needs a way to say so. See RFC 8484 §4.1.
        /// </remarks>
        public DNSPacket WithTransactionId(UInt16 TransactionId)

            => new (TransactionId,
                    QueryOrResponse,
                    Opcode,
                    AuthoritativeAnswer,
                    Truncation,
                    RecursionDesired,
                    RecursionAvailable,
                    ResponseCode,

                    Questions,
                    AnswerRRs,
                    AuthorityRRs,
                    AdditionalRRs,

                    AuthenticData,
                    CheckingDisabled,

                    LocalSocket,
                    RemoteSocket);

        #endregion

        public Byte[] ToByteArray()
        {

            var ms = new MemoryStream();
            Serialize(
                ms,
                UseCompression:      false,
                CompressionOffsets:  []
            );

            return ms.ToArray();

        }


    }

}
