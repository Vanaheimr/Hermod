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
    /// Answers DNS queries by asking a resolver further up - a forwarder, RFC 8499 §6:
    /// what a client asks is asked of the given DNS client, and what that one learns
    /// is handed back. Where a local handler is given, it is asked first, and only
    /// what it does not know is passed on: names outside its zones, names it has
    /// delegated, and those an alias of its own leads to.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The answer is never authoritative (AA is clear), says that recursion is
    /// available (RA), and carries the response code, the answers, the authorities
    /// and the additional records of the resolver further up. Its OPT record is not
    /// passed on: the EDNS of one hop is not that of the next (RFC 6891 §6.1.1), so a
    /// request with an OPT record gets this server's own.
    /// </para>
    /// <para>
    /// Only a query with the RD bit is passed on: "the name server should never
    /// perform recursive service unless asked via RD" (RFC 1034 §4.3.1). Without it a
    /// client gets what the local handler holds, an alias or a referral as it is, and
    /// REFUSED for everything else, with the extended error "Not Authoritative" (20)
    /// that RFC 8914 §4.21 has for it. With it a client gets "either an error or the
    /// answer, but never referrals".
    /// </para>
    /// <para>
    /// What the resolver further up had in its cache is handed on with the time to
    /// live it has left. DNSSEC records are taken out for a client that did not set
    /// the DO bit (RFC 3225 §3), however the resolver further up was asked.
    /// </para>
    /// <para>
    /// The AD bit is never set: this server validates nothing itself, and RFC 4035
    /// §3.2.3 lets only a server that did set it. Whoever needs validated answers
    /// validates them.
    /// </para>
    /// <para>
    /// A resolver further up that does not answer, or not in time, makes the answer
    /// SERVFAIL: there is nothing else a client could do with it but try again. A
    /// request with an OPT record is told why, in an extended error of RFC 8914: "No
    /// Reachable Authority" (22) where nothing answered in time, "Network Error" (23)
    /// where asking failed. A stale answer (RFC 8767, see <see cref="DNSClient.ServeStale"/>)
    /// carries "Stale Answer" (3).
    /// </para>
    /// </remarks>
    public sealed class ForwardingDNSRequestHandler : IDNSRequestHandler
    {

        #region Data

        /// <summary>
        /// The size of the UDP payload this server says it accepts, where the
        /// request carries an OPT record: RFC 9715's 1232 octets.
        /// </summary>
        public const UInt16 DefaultUDPPayloadSize = 1232;

        /// <summary>
        /// How many aliases of the local zones are followed for one query.
        /// </summary>
        private const Int32 MaxAliases = 16;

        private readonly Func<IDNSClient>  upstream;

        #endregion

        #region Properties

        /// <summary>
        /// The resolver further up, as it is now.
        /// </summary>
        public IDNSClient           Upstream
            => upstream();

        /// <summary>
        /// The handler asked first - with the zones this server answers itself -, or
        /// null where everything is passed on. Its answers say that recursion is
        /// available, whatever it says itself: this server offers it.
        /// </summary>
        public IDNSRequestHandler?  Local            { get; }

        /// <summary>
        /// How long the resolver further up may take, or null for its own timeout.
        /// </summary>
        public TimeSpan?            Timeout          { get; }

        /// <summary>
        /// The size of the UDP payload this server says it accepts.
        /// </summary>
        public UInt16               UDPPayloadSize   { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Answer DNS queries by asking the given DNS client.
        /// </summary>
        /// <param name="Upstream">The resolver further up.</param>
        /// <param name="Local">An optional handler asked first, whose refusals alone are passed on.</param>
        /// <param name="Timeout">How long the resolver further up may take (default: its own timeout).</param>
        /// <param name="UDPPayloadSize">The size of the UDP payload this server says it accepts (default: 1232).</param>
        public ForwardingDNSRequestHandler(IDNSClient           Upstream,
                                           IDNSRequestHandler?  Local            = null,
                                           TimeSpan?            Timeout          = null,
                                           UInt16?              UDPPayloadSize   = null)

            : this(() => Upstream,
                   Local,
                   Timeout,
                   UDPPayloadSize)

        { }

        /// <summary>
        /// Answer DNS queries by asking whichever DNS client the given function returns
        /// at the time: the resolver of a program whose name servers change while it runs.
        /// </summary>
        /// <param name="Upstream">The resolver further up, as it is at the time of a query.</param>
        /// <param name="Local">An optional handler asked first, whose refusals alone are passed on.</param>
        /// <param name="Timeout">How long the resolver further up may take (default: its own timeout).</param>
        /// <param name="UDPPayloadSize">The size of the UDP payload this server says it accepts (default: 1232).</param>
        public ForwardingDNSRequestHandler(Func<IDNSClient>     Upstream,
                                           IDNSRequestHandler?  Local            = null,
                                           TimeSpan?            Timeout          = null,
                                           UInt16?              UDPPayloadSize   = null)
        {

            this.upstream        = Upstream ?? throw new ArgumentNullException(nameof(Upstream));
            this.Local           = Local;
            this.Timeout         = Timeout;
            this.UDPPayloadSize  = UDPPayloadSize ?? DefaultUDPPayloadSize;

        }

        #endregion


        #region ProcessDNSRequest(Request, CancellationToken = default)

        /// <summary>
        /// Answer the given request: from the local handler where it answers, from
        /// the resolver further up otherwise.
        /// </summary>
        /// <param name="Request">The request.</param>
        /// <param name="CancellationToken">An optional token to cancel this request.</param>
        public async Task<DNSResponse?> ProcessDNSRequest(DNSPacket          Request,
                                                          CancellationToken  CancellationToken = default)
        {

            if (Request.QueryOrResponse != DNSQueryResponse.Query)
                return null;

            if (OPT.CannotBeProcessed(Request))
                return Answer(Request, DNSResponseCodes.FormatError);

            // RFC 6891 §6.1.3: only EDNS version 0 is defined.
            var requestOPT = Request.AdditionalRRs.OfType<OPT>().FirstOrDefault();

            if (requestOPT is not null && requestOPT.Version > 0)
                return Answer(Request, DNSResponseCodes.BadVersion);

            if (Request.Opcode != 0)
                return Answer(Request, DNSResponseCodes.NotImplemented);

            // RFC 9619: a query has exactly one question.
            var questions = Request.Questions.ToArray();
            if (questions.Length != 1)
                return Answer(Request, DNSResponseCodes.FormatError);

            var question = questions[0];

            // What the local zones have to say, and where an alias of theirs led to
            // from there: the records on the way, and the name still to be asked for.
            DNSResponse? local   = null;
            var          aliases = new List<IDNSResourceRecord>();

            if (Local is not null)
            {

                var visited = new HashSet<DNSServiceName> { question.DomainName };

                while (true)
                {

                    var response = await Local.ProcessDNSRequest(
                                             local is null
                                                 ? Request
                                                 : Request.WithQuestion(question),
                                             CancellationToken
                                         ).ConfigureAwait(false);

                    if (response is null)
                        return null;

                    // RFC 1034 §4.3.1: without RD the zones' own answer is the
                    // answer, a referral or an alias that leads out of them alike.
                    // A refusal says "not mine", and nobody else is asked.
                    if (!Request.RecursionDesired)
                        return response.ResponseCode == DNSResponseCodes.Refused
                                   ? Answer(Request, DNSResponseCodes.Refused, Error: ExtendedDNSErrorCode.NotAuthoritative, Local: response)
                                   : WithRecursionAvailable(Request, response);

                    // "Not mine", §4.3.2 step 2, or "somebody else's", step 3b.
                    if (response.ResponseCode == DNSResponseCodes.Refused || IsReferral(response))
                    {
                        local ??= response;
                        break;
                    }

                    var target = OpenAlias(question, response);

                    // The answer - a name, the lack of one, an error - where no
                    // alias led here, as the local handler gave it.
                    if (target is null && local is null)
                        return WithRecursionAvailable(Request, response);

                    local ??= response;

                    // The end of an alias: its answer, or its lack of one.
                    if (target is null)
                        return Answer(
                                   Request,
                                   response.ResponseCode,
                                   [ .. aliases, .. response.AnswerRRs ],
                                   response.AuthorityRRs,
                                   response.AdditionalRRs.Where(record => record is not OPT),
                                   Local: local
                               );

                    aliases.AddRange(response.AnswerRRs);

                    // An alias that leads back to where it came from, or on and on:
                    // there is no answer, and what was found on the way is said.
                    if (!visited.Add(target) || visited.Count > MaxAliases)
                        return Answer(Request, DNSResponseCodes.NoError, aliases, Local: local);

                    question = new DNSQuestion(
                                   target,
                                   question.QueryType,
                                   question.QueryClass
                               );

                }

            }

            else if (!Request.RecursionDesired)
                return Answer(Request, DNSResponseCodes.Refused, Error: ExtendedDNSErrorCode.NotAuthoritative);

            // Nothing but the Internet class is asked further up: a resolver
            // further up answers no other class, and Chaos queries ask about this
            // server, which has nothing to say about itself.
            if (question.QueryClass != DNSQueryClasses.IN)
                return Answer(Request, DNSResponseCodes.Refused, Local: local);

            DNSInfo info;

            try
            {

                info = await upstream().Query(
                                 question.DomainName,
                                 [ question.QueryType ],
                                 Timeout,
                                 RecursionDesired:   true,
                                 ForceUpdate:        false,
                                 CancellationToken:  CancellationToken
                             ).ConfigureAwait(false);

            }
            catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception)
            {
                return Answer(Request, DNSResponseCodes.ServerFailure, Error: ExtendedDNSErrorCode.NetworkError, Local: local);
            }

            if (info.IsTimeout)
                return Answer(Request, DNSResponseCodes.ServerFailure, Error: ExtendedDNSErrorCode.NoReachableAuthority, Local: local);

            if (!info.IsValid)
                return Answer(Request, DNSResponseCodes.ServerFailure, Error: ExtendedDNSErrorCode.NetworkError, Local: local);

            var now       = Timestamp.Now;
            var dnssecOK  = requestOPT?.DnssecOK == true;

            IEnumerable<IDNSResourceRecord> HandOn(IEnumerable<IDNSResourceRecord>  Records,
                                                   Boolean                          Authority   = false)

                => Records.
                       Where (record => record is not OPT && (dnssecOK || !IsUnaskedDNSSEC(record, question.QueryType))).
                       Select(record => WithTimeLeft(record, now, Authority));

            return Answer(
                       Request,
                       info.ResponseCode,
                       [ .. aliases, .. HandOn(info.Answers) ],
                       HandOn(info.Authorities, Authority: true),
                       HandOn(info.AdditionalRecords),
                       info.IsStale
                           ? ExtendedDNSErrorCode.StaleAnswer
                           : null,
                       // Where an alias of the local zones led here, theirs is the
                       // first owner name in the answer section, which is what AA is
                       // about (RFC 1035 §4.1.1). A refusal and a referral say AA 0.
                       local
                   );

        }

        #endregion


        #region (private static) IsReferral(Response)

        /// <summary>
        /// Whether a response points to other name servers instead of answering: no
        /// answer and no SOA record, but NS records in its authority section (RFC 2308
        /// §2.2 tells it from the lack of a record by them).
        /// </summary>
        private static Boolean IsReferral(DNSResponse Response)

            =>  Response.ResponseCode == DNSResponseCodes.NoError &&
               !Response.AuthoritativeAnswer                      &&
               !Response.AnswerRRs.   Any()                       &&
               !Response.AuthorityRRs.OfType<SOA>().Any()         &&
                Response.AuthorityRRs.OfType<NS>(). Any();

        #endregion

        #region (private static) OpenAlias(Question, Response)

        /// <summary>
        /// The name the aliases in a response lead to, where the response has no
        /// record of the type asked for at it; null where there is no alias, or it was
        /// followed to its end.
        /// </summary>
        private static DNSServiceName? OpenAlias(DNSQuestion  Question,
                                                 DNSResponse  Response)
        {

            // Both are answered by the alias itself.
            if (Response.ResponseCode != DNSResponseCodes.NoError ||
                Question.QueryType is DNSResourceRecordTypes.CNAME or
                                      DNSResourceRecordTypes.Any)
            {
                return null;
            }

            var answers  = Response.AnswerRRs.ToArray();
            var visited  = new HashSet<DNSServiceName>();
            var name     = Question.DomainName;

            while (visited.Add(name))
            {

                if (answers.Any(record => record.Type == Question.QueryType && record.DomainName == name))
                    return null;

                var alias = answers.OfType<CNAME>().FirstOrDefault(cname => cname.DomainName == name);

                if (alias is null)
                    return name == Question.DomainName
                               ? null
                               : name;

                name = DNSServiceName.Parse(alias.CName.FullName);

            }

            // A loop within the response: it leads nowhere, and is handed back as it is.
            return null;

        }

        #endregion

        #region (private static) IsUnaskedDNSSEC(Record, QueryType)

        /// <summary>
        /// Whether a record is one of those a client without the DO bit must not be
        /// sent: a DNSSEC record it did not ask for by its type, or by ANY (RFC 3225 §3,
        /// RFC 4035 §3.2.1).
        /// </summary>
        private static Boolean IsUnaskedDNSSEC(IDNSResourceRecord      Record,
                                               DNSResourceRecordTypes  QueryType)

            => Record.Type is DNSResourceRecordTypes.RRSIG  or
                              DNSResourceRecordTypes.SIG    or
                              DNSResourceRecordTypes.DNSKEY or
                              DNSResourceRecordTypes.DS     or
                              DNSResourceRecordTypes.NSEC   or
                              DNSResourceRecordTypes.NSEC3  &&
               Record.Type != QueryType                     &&
               QueryType   != DNSResourceRecordTypes.Any;

        #endregion

        #region (private static) WithTimeLeft(Record, Now)

        /// <summary>
        /// A record with what is left of its time to live: "the time interval that the
        /// resource record may be cached before the source of the information should
        /// again be consulted" (RFC 1035 §3.2.1) began when it arrived here. An SOA
        /// record in the authority section tells how long the lack of a record may be
        /// cached, which is no longer than its MINIMUM field says (RFC 2308 §5).
        /// </summary>
        private static IDNSResourceRecord WithTimeLeft(IDNSResourceRecord  Record,
                                                       DateTimeOffset      Now,
                                                       Boolean             Authority)
        {

            // Whole seconds, rounded up: a record that has just arrived has all of it.
            var left  = Math.Ceiling((Record.EndOfLife - Now).TotalSeconds);
            var spent = Math.Max(0, Record.TimeToLive.TotalSeconds - left);
            var whole = Authority && Record is SOA soa && soa.Minimum < soa.TimeToLive
                            ? soa.Minimum.     TotalSeconds
                            : Record.TimeToLive.TotalSeconds;

            return ADNSResourceRecord.WithTimeToLive(
                       Record,
                       TimeSpan.FromSeconds(Math.Max(0, whole - spent))
                   );

        }

        #endregion

        #region (private static) WithRecursionAvailable(Request, Response)

        /// <summary>
        /// An answer of the local handler with the RA bit set: it "is true if the name
        /// server is willing to provide recursive service for the client, regardless of
        /// whether the client requested recursive service" (RFC 1034 §4.3.1).
        /// </summary>
        private static DNSResponse WithRecursionAvailable(DNSPacket    Request,
                                                          DNSResponse  Response)

            => Response.RecursionAvailable
                   ? Response
                   : new DNSResponse(
                         Response.Request ?? Request,
                         Response.TransactionId,
                         Response.QueryOrResponse,
                         Response.Opcode,
                         Response.AuthoritativeAnswer,
                         Response.Truncation,
                         Response.RecursionDesired,
                         RecursionAvailable: true,
                         Response.ResponseCode,
                         Response.Questions,
                         Response.AnswerRRs,
                         Response.AuthorityRRs,
                         Response.AdditionalRRs,
                         Response.AuthenticData,
                         Response.CheckingDisabled
                     ) {
                         ContinuationResponses = [.. Response.ContinuationResponses.Select(next => WithRecursionAvailable(Request, next))]
                     };

        #endregion

        #region (private) Answer(Request, ResponseCode, Answers = null, Authorities = null, Additionals = null, Error = null, Local = null)

        /// <summary>
        /// An answer of this server's own.
        /// </summary>
        /// <param name="Local">
        /// What the local handler said, if there is one and it was asked: its AA bit is
        /// this answer's, and so are the options of its OPT record - its DNS Cookie, which
        /// RFC 7873 §5.2.3 wants in every answer to a query that brought one, whoever knew
        /// the answer -, but for an extended error, which is about its own answer alone.
        /// </param>
        private DNSResponse Answer(DNSPacket                         Request,
                                   DNSResponseCodes                  ResponseCode,
                                   IEnumerable<IDNSResourceRecord>?  Answers       = null,
                                   IEnumerable<IDNSResourceRecord>?  Authorities   = null,
                                   IEnumerable<IDNSResourceRecord>?  Additionals   = null,
                                   ExtendedDNSErrorCode?             Error         = null,
                                   DNSResponse?                      Local         = null)
        {

            var additionals = new List<IDNSResourceRecord>(Additionals ?? []);

            // RFC 6891 §7: a request with an OPT record gets one back, which carries
            // the upper eight bits of an extended response code.
            if (Request.AdditionalRRs.OfType<OPT>().FirstOrDefault() is OPT requestOPT)
                additionals.Add(new OPT(
                                    UDPPayloadSize:  UDPPayloadSize,
                                    ExtendedRCODE:   (Byte) ((Int32) ResponseCode >> 4),
                                    Version:         0,
                                    Flags:           requestOPT.ResponseFlags,
                                    Options:         [
                                                         .. Local?.AdditionalRRs.OfType<OPT>().FirstOrDefault()?.Options.Where(option => option is not EDNSExtendedDNSError) ?? [],
                                                         .. Error.HasValue
                                                                ? new EDNSOption[] { new EDNSExtendedDNSError(Error.Value) }
                                                                : []
                                                     ]
                                ));

            return Request.CreateResponse(
                       Opcode:               Request.Opcode,
                       AuthoritativeAnswer:  Local?.AuthoritativeAnswer ?? false,
                       Truncation:           false,
                       // RFC 1035 §4.1.1 copies RD into the response - for a QUERY,
                       // and not for an opcode this server does not implement.
                       RecursionDesired:     Request.Opcode == 0 && Request.RecursionDesired,
                       RecursionAvailable:   true,
                       ResponseCode:         ResponseCode,
                       AnswerRRs:            Answers     ?? [],
                       AuthorityRRs:         Authorities ?? [],
                       AdditionalRRs:        additionals
                   );

        }

        #endregion

    }

}
