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

    public enum DNSZoneLookupStatus
    {

        Found,
        NoData,
        NameError,

        /// <summary>
        /// The name is not below the apex of any zone this store serves, so
        /// there is nothing here to search and nothing to report about it.
        /// </summary>
        /// <remarks>
        /// Distinct from <see cref="NameError"/> on purpose, and the distinction
        /// is the whole point: NXDOMAIN is an authoritative statement that a name
        /// does not exist, which RFC 8020 lets a resolver cache for the entire
        /// subtree beneath it. Saying that about a name this server was never
        /// responsible for asserts something it cannot know. RFC 1034 §4.3.2
        /// step 2 finds no zone to search in this case; the answer is REFUSED,
        /// with AA clear.
        /// </remarks>
        NotAuthoritative,

        /// <summary>
        /// The name lives below a delegation point: this server is not
        /// authoritative for it, and RFC 1034 §4.3.2 step 3b says to answer with
        /// the child zone's NS records rather than with data. The response
        /// carries no answer, and AA is clear.
        /// </summary>
        Referral,

        /// <summary>
        /// A DNAME above the name redirects it into another subtree (RFC 6672).
        /// The DNAME travels in <see cref="DNSZoneLookupResult.AnswerRRs"/>, and
        /// the caller performs the substitution and restarts the query — the same
        /// division of labour the CNAME rule already uses, and for the same
        /// reason: the rewritten name may be answered from this zone, from
        /// another DNAME, or from nowhere at all.
        /// </summary>
        Redirect,

        /// <summary>
        /// The name lies within a zone this server is configured to serve — for
        /// instance a secondary zone whose initial transfer has not completed or
        /// whose SOA expire timer has elapsed (RFC 1034 §4.3.5) — so the server
        /// cannot answer authoritatively right now and must reply SERVFAIL with
        /// AA clear rather than NXDOMAIN or REFUSED.
        /// </summary>
        ServerFailure

    }


    public sealed class DNSZoneLookupResult
    {

        public DNSZoneLookupStatus             Status             { get; }

        public IEnumerable<IDNSResourceRecord> AnswerRRs          { get; }

        public IEnumerable<IDNSResourceRecord> AuthorityRRs       { get; }

        public IEnumerable<IDNSResourceRecord> AdditionalRRs      { get; }

        /// <summary>
        /// With <see cref="DNSZoneLookupStatus.NotAuthoritative"/>: whether the store nevertheless holds records
        /// at a name below the one asked, so that the name exists as far as this store can tell. An answer
        /// about the name that is to be negative must then be NODATA: NXDOMAIN would deny those names too
        /// (RFC 8020 §2).
        /// </summary>
        public Boolean                         HoldsNamesBelow    { get; }


        private DNSZoneLookupResult(DNSZoneLookupStatus             Status,
                                    IEnumerable<IDNSResourceRecord> AnswerRRs,
                                    IEnumerable<IDNSResourceRecord> AuthorityRRs,
                                    IEnumerable<IDNSResourceRecord> AdditionalRRs,
                                    Boolean                         HoldsNamesBelow   = false)
        {

            this.Status           = Status;
            this.AnswerRRs        = AnswerRRs;
            this.AuthorityRRs     = AuthorityRRs;
            this.AdditionalRRs    = AdditionalRRs;
            this.HoldsNamesBelow  = HoldsNamesBelow;

        }


        public static DNSZoneLookupResult Found(IEnumerable<IDNSResourceRecord>  AnswerRRs,
                                                IEnumerable<IDNSResourceRecord>? AuthorityRRs    = null,
                                                IEnumerable<IDNSResourceRecord>? AdditionalRRs   = null)

            => new (
                   DNSZoneLookupStatus.Found,
                   AnswerRRs,
                   AuthorityRRs  ?? [],
                   AdditionalRRs ?? []
               );


        public static DNSZoneLookupResult NoData(IEnumerable<IDNSResourceRecord>? AuthorityRRs    = null,
                                                 IEnumerable<IDNSResourceRecord>? AdditionalRRs   = null)

            => new (
                   DNSZoneLookupStatus.NoData,
                   [],
                   AuthorityRRs  ?? [],
                   AdditionalRRs ?? []
               );


        public static DNSZoneLookupResult NameError(IEnumerable<IDNSResourceRecord>? AuthorityRRs    = null,
                                                    IEnumerable<IDNSResourceRecord>? AdditionalRRs   = null)

            => new (
                   DNSZoneLookupStatus.NameError,
                   [],
                   AuthorityRRs  ?? [],
                   AdditionalRRs ?? []
               );


        /// <summary>
        /// The name lies outside every zone this store serves.
        /// </summary>
        /// <param name="HoldsNamesBelow">Whether the store holds records at a name below the one asked.</param>
        public static DNSZoneLookupResult NotAuthoritative(Boolean HoldsNamesBelow = false)

            => new (
                   DNSZoneLookupStatus.NotAuthoritative,
                   [],
                   [],
                   [],
                   HoldsNamesBelow
               );


        /// <summary>
        /// The name is below a zone cut. The NS records of the child zone travel
        /// in the authority section, any glue in the additional section, and the
        /// answer section stays empty (RFC 1034 §4.3.2 step 3b).
        /// </summary>
        public static DNSZoneLookupResult Referral(IEnumerable<IDNSResourceRecord>  AuthorityRRs,
                                                   IEnumerable<IDNSResourceRecord>? AdditionalRRs   = null)

            => new (
                   DNSZoneLookupStatus.Referral,
                   [],
                   AuthorityRRs,
                   AdditionalRRs ?? []
               );


        /// <summary>
        /// A DNAME above the queried name redirects it (RFC 6672 §3.2 step 3c).
        /// The DNAME — and its RRSIG, when the querier asked for signatures — go
        /// into the answer section, because RFC 6672 §3.1 has the server include
        /// it "in all cases": it is what a validating resolver authenticates, and
        /// the synthesized CNAME beside it cannot be signed.
        /// </summary>
        public static DNSZoneLookupResult Redirect(IEnumerable<IDNSResourceRecord>  AnswerRRs)

            => new (
                   DNSZoneLookupStatus.Redirect,
                   AnswerRRs,
                   [],
                   []
               );


        /// <summary>
        /// The zone owning the queried name is temporarily unavailable (e.g. an
        /// unsynced or expired secondary zone, RFC 1034 §4.3.5): answer SERVFAIL
        /// without AA.
        /// </summary>
        public static DNSZoneLookupResult ServerFailure()

            => new (
                   DNSZoneLookupStatus.ServerFailure,
                   [],
                   [],
                   []
               );

    }


    public interface IDNSZoneStore
    {

        /// <summary>
        /// Answer one question from this zone.
        /// </summary>
        /// <param name="Question">The question to answer.</param>
        /// <param name="DNSSECOK">Whether the querier set the EDNS DO bit (RFC 4035 §3.2.1) and therefore wants the RRSIGs and the NSEC/NSEC3 records that prove a negative answer. A store holding no signatures may ignore this.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        Task<DNSZoneLookupResult> Lookup(DNSQuestion        Question,
                                         Boolean            DNSSECOK            = false,
                                         CancellationToken  CancellationToken   = default);

    }

}
