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

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// Whether a question may be answered: null where it may, the extended error of RFC 8914 to
    /// refuse it with otherwise - "Prohibited" (18) for a name or a type the asker may not ask for,
    /// "Blocked" (15) for one who asked too much.
    /// </summary>
    /// <param name="Question">The question of a query.</param>
    public delegate ExtendedDNSErrorCode? DNSQuestionAdmission(DNSQuestion Question);


    /// <summary>
    /// Answers batches of DNS queries that came as messages rather than over a socket - DNS over
    /// OCPP's ResolveDNS, the server side of <see cref="DNSTransport.Delegated"/> - one answer for
    /// every query, in their order, within a time.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Section 3.3 of the white paper "DNS over OCPP": whatever went wrong with one query is said in
    /// its answer, in DNS, and costs the others nothing - a query that is no query, has no or several
    /// questions, or cannot be read gets FORMERR; another opcode than QUERY NOTIMP; a zone transfer
    /// REFUSED with "Not Supported" (21); a question the asker may not ask REFUSED with what
    /// <see cref="DNSQuestionAdmission"/> says; a query without an answer in time SERVFAIL with "No
    /// Reachable Authority" (22).
    /// </para>
    /// <para>
    /// An answer is limited by the EDNS(0) payload size of its query - 512 octets without an OPT
    /// record - and truncated (TC 1) as over UDP where it does not fit (RFC 6891 §6.2.5). It is
    /// padded to a multiple of 468 octets, within that size, where its query has an OPT record
    /// (RFC 8467 §4.1): the carrier hides what a message says and not how long it is.
    /// </para>
    /// </remarks>
    public sealed class DNSBatchResponder
    {

        #region Data

        /// <summary>
        /// The most queries in one batch: 16, as a ResolveDNS carries.
        /// </summary>
        public const Int32 DefaultMaxQueries = 16;

        private readonly DNSMessagePipeline           pipeline;
        private readonly ILogger<DNSBatchResponder>   logger;

        #endregion

        #region Properties

        /// <summary>
        /// Whatever answers the questions: an authoritative zone, a forwarder, or both.
        /// </summary>
        public IDNSRequestHandler  Handler             { get; }

        /// <summary>
        /// The block length answers are padded to, or 0 to send them unpadded.
        /// </summary>
        public UInt16              PaddingBlockSize    { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Answer batches of DNS queries with the given handler.
        /// </summary>
        /// <param name="Handler">Whatever answers the questions.</param>
        /// <param name="PaddingBlockSize">The block length answers are padded to; 468 by default, 0 for none.</param>
        /// <param name="LoggerFactory">An optional logger factory.</param>
        public DNSBatchResponder(IDNSRequestHandler  Handler,
                                 UInt16?             PaddingBlockSize   = null,
                                 ILoggerFactory?     LoggerFactory      = null)
        {

            this.Handler           = Handler ?? throw new ArgumentNullException(nameof(Handler));
            this.PaddingBlockSize  = PaddingBlockSize ?? DNSPadding.ResponseBlockSize;
            this.logger            = (LoggerFactory ?? NullLoggerFactory.Instance).CreateLogger<DNSBatchResponder>();

            // The message limits of the pipeline are those of a datagram, raised to what a
            // message can carry at all: the payload size of each query is the limit.
            this.pipeline          = new DNSMessagePipeline(
                                         Handler,
                                         new DNSServerOptions {
                                             MaxUDPResponseSize = UInt16.MaxValue
                                         }
                                     );

        }

        #endregion


        #region AnswerAsync(Queries, Timeout, Admit = null, CancellationToken = default)

        /// <summary>
        /// One answer for every query, in their order, within the given time.
        /// </summary>
        /// <param name="Queries">The queries, each a complete DNS message in wire format.</param>
        /// <param name="Timeout">How long the asker waits: a query not answered by then is answered SERVFAIL.</param>
        /// <param name="Admit">Whether a question may be answered; every one where null.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        public async Task<IReadOnlyList<Byte[]>> AnswerAsync(IReadOnlyList<Byte[]>  Queries,
                                                              TimeSpan               Timeout,
                                                              DNSQuestionAdmission?  Admit               = null,
                                                              CancellationToken      CancellationToken   = default)
        {

            ArgumentNullException.ThrowIfNull(Queries);

            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            deadline.CancelAfter(Timeout);

            return await Task.WhenAll(
                             Queries.Select(query => AnswerOneAsync(query, Admit, deadline.Token))
                         ).ConfigureAwait(false);

        }

        #endregion

        #region FailAll(Queries, ResponseCode, Error = null)

        /// <summary>
        /// One answer for every query, in their order, each the same error without asking anybody:
        /// for a batch that must not be answered at all - one that came round in a loop is answered
        /// SERVFAIL. A query that cannot be read is answered FORMERR, as by <see cref="AnswerAsync"/>.
        /// </summary>
        /// <param name="Queries">The queries, each a complete DNS message in wire format.</param>
        /// <param name="ResponseCode">The RCODE of every answer.</param>
        /// <param name="Error">The extended error of RFC 8914 every answer carries, where its query has an OPT record.</param>
        public IReadOnlyList<Byte[]> FailAll(IReadOnlyList<Byte[]>  Queries,
                                             DNSResponseCodes       ResponseCode,
                                             ExtendedDNSErrorCode?  Error   = null)
        {

            ArgumentNullException.ThrowIfNull(Queries);

            return [.. Queries.Select(query => {

                if (query is null || query.Length < 12 || (query[2] & 0x80) != 0)
                    return HeaderOnly(query, DNSResponseCodes.FormatError);

                try
                {

                    var request = DNSPacket.Parse(
                                      IPSocket.Zero,
                                      IPSocket.Zero,
                                      new MemoryStream(query)
                                  );

                    return Serialize(Answer(request, ResponseCode, Error), request);

                }
                catch (Exception)
                {
                    return DNSMessagePipeline.BuildFormatErrorResponse(query)
                               ?? HeaderOnly(query, DNSResponseCodes.FormatError);
                }

            })];

        }

        #endregion

        #region (private) AnswerOneAsync(Query, Admit, Deadline)

        private async Task<Byte[]> AnswerOneAsync(Byte[]                 Query,
                                                  DNSQuestionAdmission?  Admit,
                                                  CancellationToken      Deadline)
        {

            #region Not a query at all

            // Not even a header: an answer of its own, with whatever ID there is.
            if (Query is null || Query.Length < 12)
                return HeaderOnly(Query, DNSResponseCodes.FormatError);

            // A response is never answered over a socket - two servers would loop -,
            // but here every query has its place in the answers, and gets FORMERR.
            if ((Query[2] & 0x80) != 0)
                return HeaderOnly(Query, DNSResponseCodes.FormatError);

            DNSPacket request;

            try
            {
                request = DNSPacket.Parse(
                              IPSocket.Zero,
                              IPSocket.Zero,
                              new MemoryStream(Query)
                          );
            }
            catch (Exception)
            {
                return DNSMessagePipeline.BuildFormatErrorResponse(Query)
                           ?? HeaderOnly(Query, DNSResponseCodes.FormatError);
            }

            #endregion

            #region NOTIMP, FORMERR, zone transfers, refusals

            if (OPT.CannotBeProcessed(request))
                return Serialize(Answer(request, DNSResponseCodes.FormatError), request);

            if (request.Opcode != 0)
                return Serialize(Answer(request, DNSResponseCodes.NotImplemented), request);

            var questions = request.Questions.ToArray();

            // RFC 9619: a query has exactly one question.
            if (questions.Length != 1)
                return Serialize(Answer(request, DNSResponseCodes.FormatError), request);

            var question = questions[0];

            if (question.QueryType is DNSResourceRecordTypes.AXFR or
                                      DNSResourceRecordTypes.IXFR)
            {
                return Serialize(Answer(request, DNSResponseCodes.Refused, ExtendedDNSErrorCode.NotSupported), request);
            }

            if (Admit?.Invoke(question) is ExtendedDNSErrorCode refusal)
                return Serialize(Answer(request, DNSResponseCodes.Refused, refusal), request);

            #endregion

            #region Ask the handler, in time

            try
            {

                var response = await pipeline.ProcessRequest(request, Deadline).
                                              WaitAsync(Deadline).
                                              ConfigureAwait(false);

                return response is not null
                           ? Serialize(response, request)
                           : Serialize(Answer(request, DNSResponseCodes.ServerFailure, ExtendedDNSErrorCode.NetworkError), request);

            }
            catch (OperationCanceledException)
            {
                return Serialize(Answer(request, DNSResponseCodes.ServerFailure, ExtendedDNSErrorCode.NoReachableAuthority), request);
            }
            catch (Exception e)
            {

                logger.LogWarning(
                    e,
                    "Answering a DNS query for '{Name}' ({Type}) failed",
                    question.DomainName,
                    question.QueryType
                );

                return Serialize(Answer(request, DNSResponseCodes.ServerFailure, ExtendedDNSErrorCode.Other), request);

            }

            #endregion

        }

        #endregion

        #region (private) Answer(Request, ResponseCode, Error = null)

        /// <summary>
        /// An answer without records: an error, with its extended error where the request has an
        /// OPT record to carry it.
        /// </summary>
        private static DNSResponse Answer(DNSPacket              Request,
                                          DNSResponseCodes       ResponseCode,
                                          ExtendedDNSErrorCode?  Error   = null)
        {

            var additionals = new List<IDNSResourceRecord>();

            if (Request.AdditionalRRs.OfType<OPT>().FirstOrDefault() is OPT requestOPT)
                additionals.Add(new OPT(
                                    UDPPayloadSize:  ForwardingDNSRequestHandler.DefaultUDPPayloadSize,
                                    ExtendedRCODE:   (Byte) ((Int32) ResponseCode >> 4),
                                    Version:         0,
                                    Flags:           requestOPT.ResponseFlags,
                                    Options:         Error.HasValue
                                                         ? [ new EDNSExtendedDNSError(Error.Value) ]
                                                         : null
                                ));

            return Request.CreateResponse(
                       Opcode:               Request.Opcode,
                       AuthoritativeAnswer:  false,
                       Truncation:           false,
                       RecursionDesired:     Request.Opcode == 0 && Request.RecursionDesired,
                       RecursionAvailable:   true,
                       ResponseCode:         ResponseCode,
                       AnswerRRs:            [],
                       AuthorityRRs:         [],
                       AdditionalRRs:        additionals
                   );

        }

        #endregion

        #region (private) Serialize(Response, Request)

        /// <summary>
        /// The answer as it goes back: within the payload size of its query, truncated where it
        /// does not fit, and padded where it fits.
        /// </summary>
        private Byte[] Serialize(DNSResponse  Response,
                                 DNSPacket    Request)
        {

            var limit = Request.AdditionalRRs.OfType<OPT>().FirstOrDefault() is OPT requestOPT
                            ? Math.Max(requestOPT.UDPPayloadSize, (UInt16) 512)
                            : 512;

            if (PaddingBlockSize > 0 && DNSPadding.HasEDNS(Response))
            {

                var trial = pipeline.Serialize(DNSPadding.WithPadding(Response, 0));

                if (trial.Length <= limit)
                {

                    var octets = DNSPadding.OctetsFor(trial.Length, PaddingBlockSize, limit);

                    return octets == 0
                               ? trial
                               : pipeline.Serialize(DNSPadding.WithPadding(Response, octets));

                }

            }

            // Too long, or not to be padded: as over UDP, truncated where it does not fit.
            return pipeline.SerializeDatagramResponse(Response, Request);

        }

        #endregion

        #region (private static) HeaderOnly(Query, ResponseCode)

        /// <summary>
        /// An answer of a header alone, for a query that is too short or no query: its ID where it
        /// has one, QR set, the RCODE, and no section.
        /// </summary>
        private static Byte[] HeaderOnly(Byte[]?           Query,
                                         DNSResponseCodes  ResponseCode)

            => [
                   Query?.Length > 0 ? Query[0] : (Byte) 0,
                   Query?.Length > 1 ? Query[1] : (Byte) 0,
                   0x80,
                   (Byte) ((Int32) ResponseCode & 0x0F),
                   0, 0,
                   0, 0,
                   0, 0,
                   0, 0
               ];

        #endregion

    }

}
