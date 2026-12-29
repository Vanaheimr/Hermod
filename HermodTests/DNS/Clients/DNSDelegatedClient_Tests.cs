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

using System.Collections.Concurrent;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.Clients
{

    /// <summary>
    /// <see cref="DNSTransport.Delegated"/>: a name server asked through a delegate, in batches, as
    /// DNS over OCPP asks with ResolveDNS - and <see cref="DNSBatchResponder"/>, which answers such a
    /// batch, and serving stale data (RFC 8767) when no name server answers.
    /// </summary>
    [TestFixture]
    public class DNSDelegatedClient_Tests
    {

        #region (private) Fixture

        private static A AnA(String Name, String Address, Int32 TTLSeconds = 300)

            => new (DomainName.Parse(Name), DNSQueryClasses.IN, TimeSpan.FromSeconds(TTLSeconds), IPv4Address.Parse(Address));

        private static AAAA AnAAAA(String Name, String Address)

            => new (DomainName.Parse(Name), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), IPv6Address.Parse(Address));

        /// <summary>
        /// The zone "example.test": host (A and AAAA), host0..host9, short (a TTL of one second), and
        /// big, with 60 addresses.
        /// </summary>
        private static InMemoryDNSZone Zone()
        {

            var zone = new InMemoryDNSZone().
                           Add(new SOA(DomainName.Parse("example.test."),
                                       DNSQueryClasses.IN,
                                       TimeSpan.FromMinutes(5),
                                       DomainName.Parse("ns.example.test."),
                                       SimpleEMailAddress.Parse("hostmaster@example.test"),
                                       1, TimeSpan.FromHours(1), TimeSpan.FromMinutes(10), TimeSpan.FromDays(1), TimeSpan.FromMinutes(1))).
                           Add(AnA   ("host.example.test.",  "192.0.2.1")).
                           Add(AnAAAA("host.example.test.",  "2001:db8::1")).
                           Add(AnA   ("short.example.test.", "192.0.2.2", TTLSeconds: 1));

            for (var i = 0; i < 10; i++)
                zone.Add(AnA($"host{i}.example.test.", $"192.0.2.{10 + i}"));

            for (var i = 0; i < 60; i++)
                zone.Add(AnA("big.example.test.", $"198.51.100.{i + 1}"));

            return zone;

        }

        /// <summary>
        /// Answers from the zone, and "slow.example.test" not before it is let go.
        /// </summary>
        private sealed class SlowZone(IDNSRequestHandler Zone) : IDNSRequestHandler
        {

            public async Task<DNSResponse?> ProcessDNSRequest(DNSPacket          Request,
                                                              CancellationToken  CancellationToken = default)
            {

                if (Request.Questions.First().DomainName.ToString().StartsWith("slow.", StringComparison.OrdinalIgnoreCase))
                    await Task.Delay(Timeout.Infinite, CancellationToken);

                return await Zone.ProcessDNSRequest(Request, CancellationToken);

            }

        }

        /// <summary>
        /// The far end of the delegate: a responder of the zone, and a record of every batch.
        /// </summary>
        private sealed class FarEnd
        {

            public DNSBatchResponder                                   Responder   { get; }
            public ConcurrentQueue<(Byte[][] Queries, Object? Context)> Batches    { get; } = new();

            /// <summary>
            /// Held by a test to keep a batch outstanding.
            /// </summary>
            public TaskCompletionSource?                               Gate        { get; set; }

            /// <summary>
            /// Set by a test to fail every batch.
            /// </summary>
            public Exception?                                          Failure     { get; set; }

            public FarEnd(IDNSRequestHandler? Handler = null)
            {
                Responder = new DNSBatchResponder(Handler ?? new SlowZone(new AuthoritativeDNSRequestHandler(Zone())));
            }

            public async Task<IReadOnlyList<Byte[]>> Send(IReadOnlyList<Byte[]>  Queries,
                                                           TimeSpan               Timeout,
                                                           Object?                Context,
                                                           CancellationToken      CancellationToken)
            {

                Batches.Enqueue(([.. Queries], Context));

                if (Gate is TaskCompletionSource gate)
                    await gate.Task.WaitAsync(CancellationToken);

                if (Failure is Exception failure)
                    throw failure;

                return await Responder.AnswerAsync(Queries, Timeout, CancellationToken: CancellationToken);

            }

        }

        private static DNSClient ClientOf(FarEnd FarEnd, Boolean UseCache = true)

            => new ([ DNSServerConfig.Delegated("lc1", FarEnd.Send, TimeSpan.FromSeconds(5), BatchDelay: Gathering) ],
                    QueryTimeout:   TimeSpan.FromSeconds(5),
                    UseQueryCache:  UseCache) {
                   MaxRetries = 0
               };

        /// <summary>
        /// Long enough for the queries a test asks together to be queued together on a busy
        /// machine.
        /// </summary>
        private static readonly TimeSpan Gathering = TimeSpan.FromMilliseconds(100);

        private static Byte[] WireOf(DNSPacket Message)
        {
            using var stream = new MemoryStream();
            Message.Serialize(stream, false, []);
            return stream.ToArray();
        }

        private static Byte[] QueryFor(String Name, DNSResourceRecordTypes Type, UInt16 PayloadSize = 4096, UInt16 TransactionId = 0)

            => WireOf(DNSPacket.Query(DNSServiceName.Parse(Name), PayloadSize, true, Type).WithTransactionId(TransactionId));

        private static DNSPacket Read(Byte[] Message)

            => DNSPacket.Parse(IPSocket.Zero, IPSocket.Zero, new MemoryStream(Message));

        private static ExtendedDNSErrorCode? ExtendedErrorOf(DNSPacket Message)

            => Message.AdditionalRRs.OfType<OPT>().SelectMany(opt => opt.Options).OfType<EDNSExtendedDNSError>().FirstOrDefault()?.InfoCode;

        #endregion


        #region The client

        [Test]
        public async Task Asks_A_And_AAAA_In_One_Batch()
        {

            var farEnd = new FarEnd();
            using var client = ClientOf(farEnd);

            var answer = await client.Query(DomainName.Parse("host.example.test"), [ DNSResourceRecordTypes.A, DNSResourceRecordTypes.AAAA ]);

            Assert.That(answer.ResponseCode,           Is.EqualTo(DNSResponseCodes.NoError));
            Assert.That(answer.Answers.OfType<A>   ().Select(a => a.IPv4Address.ToString()), Is.EqualTo(new[] { "192.0.2.1" }));
            Assert.That(answer.Answers.OfType<AAAA>().Count(),                                 Is.EqualTo(1));
            Assert.That(farEnd.Batches.Count,          Is.EqualTo(1), "both queries go in one batch");
            Assert.That(farEnd.Batches.Single().Queries.Length, Is.EqualTo(2));

        }

        [Test]
        public async Task Sends_Queries_With_ID_0_Padded_To_128_Octets()
        {

            var farEnd = new FarEnd();
            using var client = ClientOf(farEnd);

            await client.Query(DomainName.Parse("host0.example.test"), [ DNSResourceRecordTypes.A ]);

            var query = farEnd.Batches.Single().Queries.Single();

            Assert.That(query[0] << 8 | query[1],     Is.EqualTo(0), "DNS ID 0, as in DNS over HTTPS");
            Assert.That(query.Length % 128,           Is.EqualTo(0), "padded to a multiple of 128 octets");
            Assert.That(DNSPadding.IsPadded(Read(query)), Is.True);

        }

        [Test]
        public async Task Collects_The_Queries_Asked_While_A_Batch_Is_Outstanding()
        {

            var farEnd = new FarEnd { Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously) };
            using var client = ClientOf(farEnd);

            var first  = client.Query(DomainName.Parse("host0.example.test"), [ DNSResourceRecordTypes.A ]);

            Assert.That(SpinWait.SpinUntil(() => farEnd.Batches.Count == 1, TimeSpan.FromSeconds(5)), Is.True);

            var others = Enumerable.Range(1, 3).
                                    Select(i => client.Query(DomainName.Parse($"host{i}.example.test"), [ DNSResourceRecordTypes.A ])).
                                    ToArray();

            await Task.Delay(200);

            Assert.That(farEnd.Batches.Count, Is.EqualTo(1), "nothing more while one batch is outstanding");

            farEnd.Gate.SetResult();

            var answers = await Task.WhenAll([ first, .. others ]);

            Assert.That(answers.Select(answer => answer.Answers.OfType<A>().Single().IPv4Address.ToString()),
                        Is.EqualTo(new[] { "192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13" }));
            Assert.That(farEnd.Batches.Count,                       Is.EqualTo(2));
            Assert.That(farEnd.Batches.Last().Queries.Length,       Is.EqualTo(3), "the three asked meanwhile, together");

        }

        [Test]
        public async Task Sends_At_Most_MaxBatchSize_Queries_In_One_Batch()
        {

            var farEnd = new FarEnd();

            await using var client = new DNSDelegatedClient("lc1", farEnd.Send, MaxBatchSize: 4, BatchDelay: Gathering);

            var answers = await Task.WhenAll(Enumerable.Range(0, 10).
                                                        Select(i => client.Query(DomainName.Parse($"host{i}.example.test"), [ DNSResourceRecordTypes.A ])));

            Assert.That(answers.All(answer => answer.ResponseCode == DNSResponseCodes.NoError), Is.True);
            Assert.That(farEnd.Batches.Select(batch => batch.Queries.Length).Sum(),            Is.EqualTo(10));
            Assert.That(farEnd.Batches.All(batch => batch.Queries.Length <= 4),                Is.True);

        }

        [Test]
        public async Task Batches_Only_The_Queries_Of_One_Context_Together()
        {

            var farEnd = new FarEnd();

            await using var client = new DNSDelegatedClient("lc1", farEnd.Send, BatchDelay: Gathering);

            async Task<DNSInfo> AskFor(String Context, Int32 Host)
            {
                DNSDelegatedClient.BatchContext = Context;
                return await client.Query(DomainName.Parse($"host{Host}.example.test"), [ DNSResourceRecordTypes.A ]);
            }

            await Task.WhenAll(AskFor("cs1", 0), AskFor("cs2", 1), AskFor("cs1", 2));

            Assert.That(farEnd.Batches.Count, Is.EqualTo(2));
            Assert.That(farEnd.Batches.Single(batch => (String?) batch.Context == "cs1").Queries.Length, Is.EqualTo(2));
            Assert.That(farEnd.Batches.Single(batch => (String?) batch.Context == "cs2").Queries.Length, Is.EqualTo(1));
            Assert.That(DNSDelegatedClient.BatchContext, Is.Null, "the context stays in the flow that set it");

        }

        [Test]
        public async Task Fails_Every_Query_Of_A_Batch_That_Failed()
        {

            var farEnd = new FarEnd { Failure = new InvalidOperationException("not connected") };

            await using var client = new DNSDelegatedClient("lc1", farEnd.Send);

            var answer = await client.Query(DomainName.Parse("host.example.test"), [ DNSResourceRecordTypes.A, DNSResourceRecordTypes.AAAA ]);

            Assert.That(answer.IsValid,      Is.False);
            Assert.That(answer.ResponseCode, Is.EqualTo(DNSResponseCodes.ServerFailure));
            Assert.That(client.LastError,    Is.InstanceOf<InvalidOperationException>());

        }

        /// <summary>
        /// RFC 1035 §7.4: a possibly partial set of resource records is not cached.
        /// </summary>
        [TestCase(true)]
        [TestCase(false)]
        public async Task Caches_No_Truncated_Answer(Boolean Truncated)
        {

            // The first answer is made for a query offering 512 octets: some of
            // the 60 addresses, and TC. The complete one is the control: it is
            // cached, and asked for once.
            var farEnd = new FarEnd();
            var asked  = 0;

            using var client = new DNSClient(
                                   [ DNSServerConfig.Delegated(
                                         "lc1",
                                         (queries, timeout, context, cancellationToken) =>
                                             farEnd.Send(Interlocked.Increment(ref asked) == 1 && Truncated
                                                             ? [ QueryFor("big.example.test", DNSResourceRecordTypes.A, PayloadSize: 512) ]
                                                             : queries,
                                                         timeout, context, cancellationToken),
                                         TimeSpan.FromSeconds(5)
                                     ) ],
                                   QueryTimeout: TimeSpan.FromSeconds(5)
                               ) {
                                   MaxRetries = 0
                               };

            var first  = await client.Query(DomainName.Parse("big.example.test"), [ DNSResourceRecordTypes.A ]);
            var second = await client.Query(DomainName.Parse("big.example.test"), [ DNSResourceRecordTypes.A ]);

            Assert.That(first.IsTruncated,       Is.EqualTo(Truncated));
            Assert.That(first.Answers.Count(),   Truncated ? Is.InRange(1, 59) : Is.EqualTo(60));
            Assert.That(asked,                   Is.EqualTo(Truncated ? 2 : 1));
            Assert.That(second.IsTruncated,      Is.False);
            Assert.That(second.Answers.Count(),  Is.EqualTo(60));

        }

        /// <summary>
        /// A query without a time limit waits for its answer, alone and beside one that has a limit.
        /// </summary>
        [TestCase(false)]
        [TestCase(true)]
        public async Task A_Query_Without_A_Time_Limit_Waits_For_Its_Answer(Boolean BesideAHastyOne)
        {

            var given = new List<TimeSpan>();

            await using var client = new DNSDelegatedClient(
                                         "lc1",
                                         async (queries, timeout, context, cancellationToken) => {
                                             given.Add(timeout);
                                             await Task.Delay(TimeSpan.FromSeconds(1.5), cancellationToken);
                                             return await new DNSBatchResponder(new AuthoritativeDNSRequestHandler(Zone())).
                                                              AnswerAsync(queries, timeout, CancellationToken: cancellationToken);
                                         },
                                         BatchDelay: TimeSpan.FromMilliseconds(150)
                                     );

            var hasty   = BesideAHastyOne
                              ? client.Query(DomainName.Parse("host1.example.test"), [ DNSResourceRecordTypes.A ], TimeSpan.FromSeconds(1))
                              : null;

            var answer  = await client.Query(DomainName.Parse("host0.example.test"), [ DNSResourceRecordTypes.A ], Timeout.InfiniteTimeSpan);

            Assert.That(answer.IsTimeout,        Is.False);
            Assert.That(answer.Answers.Count(),  Is.EqualTo(1));
            Assert.That(given,                   Is.EqualTo(new[] { Timeout.InfiniteTimeSpan }));

            if (hasty is not null)
                Assert.That((await hasty).IsTimeout, Is.True, "its second was over");

        }

        /// <summary>
        /// Nothing but its caller ends the wait of such a query, and then it holds up no other.
        /// </summary>
        [Test]
        public async Task A_Cancelled_Query_Without_A_Time_Limit_Holds_Up_No_Other()
        {

            var asked = 0;
            var there = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            await using var client = new DNSDelegatedClient(
                                         "lc1",
                                         async (queries, timeout, context, cancellationToken) => {

                                             // The first batch is never answered, and its token not heeded.
                                             if (Interlocked.Increment(ref asked) == 1)
                                             {
                                                 there.SetResult();
                                                 await Task.Delay(Timeout.Infinite, CancellationToken.None);
                                             }

                                             return await new DNSBatchResponder(new AuthoritativeDNSRequestHandler(Zone())).
                                                              AnswerAsync(queries, timeout, CancellationToken: cancellationToken);

                                         }
                                     );

            using var gone  = new CancellationTokenSource();

            var first       = client.Query(DomainName.Parse("host0.example.test"), [ DNSResourceRecordTypes.A ], Timeout.InfiniteTimeSpan, CancellationToken: gone.Token);
            await there.Task.WaitAsync(TimeSpan.FromSeconds(10));
            gone.Cancel();

            Assert.That((await first).IsValid, Is.False);

            var second      = await client.Query(DomainName.Parse("host1.example.test"), [ DNSResourceRecordTypes.A ], TimeSpan.FromSeconds(10));

            Assert.That(second.Answers.Count(), Is.EqualTo(1));

        }

        /// <summary>
        /// Nor is a truncated response without an answer a NODATA to be remembered.
        /// </summary>
        [TestCase(true)]
        [TestCase(false)]
        public async Task Keeps_No_Truncated_Answer_As_A_NODATA(Boolean Truncated)
        {

            var zone  = Zone();
            var asked = 0;

            using var client = new DNSClient(
                                   [ DNSServerConfig.Delegated(
                                         "lc1",
                                         async (queries, timeout, context, cancellationToken) => {

                                             var answers = await new DNSBatchResponder(new AuthoritativeDNSRequestHandler(zone)).
                                                                     AnswerAsync(queries, timeout, CancellationToken: cancellationToken);

                                             // TC, in the third octet of the header.
                                             if (Interlocked.Increment(ref asked) == 1 && Truncated)
                                                 answers[0][2] |= 0x02;

                                             return answers;

                                         },
                                         TimeSpan.FromSeconds(5)
                                     ) ],
                                   QueryTimeout: TimeSpan.FromSeconds(5)
                               ) {
                                   MaxRetries = 0
                               };

            await client.Query(DomainName.Parse("host0.example.test"), [ DNSResourceRecordTypes.AAAA ]);
            await client.Query(DomainName.Parse("host0.example.test"), [ DNSResourceRecordTypes.AAAA ]);

            Assert.That(asked, Is.EqualTo(Truncated ? 2 : 1));

        }

        [Test]
        public void Is_A_Server_Of_Its_Own_Name()
        {

            Task<IReadOnlyList<Byte[]>> none(IReadOnlyList<Byte[]> queries, TimeSpan timeout, Object? context, CancellationToken token)
                => Task.FromResult<IReadOnlyList<Byte[]>>([]);

            // Two configurations made apart, so that the equality of their own is what is asserted.
            var lc1      = DNSServerConfig.Delegated("lc1", none);
            var lc1Again = DNSServerConfig.Delegated("lc1", none);
            var lc2      = DNSServerConfig.Delegated("lc2", none);

            Assert.That(lc1,            Is.EqualTo(lc1Again));
            Assert.That(lc1,            Is.Not.EqualTo(lc2));
            Assert.That(lc1.ToString(), Is.EqualTo("delegated://lc1"));
            Assert.That(lc1.IPAddress,  Is.Null);

        }

        #endregion

        #region The responder

        [Test]
        public async Task Answers_Every_Query_In_Order_With_Its_ID()
        {

            var responder = new FarEnd().Responder;

            var answers   = await responder.AnswerAsync([ QueryFor("host.example.test",  DNSResourceRecordTypes.AAAA, TransactionId: 4711),
                                                          QueryFor("nope.example.test",  DNSResourceRecordTypes.A),
                                                          QueryFor("host.example.test",  DNSResourceRecordTypes.A) ],
                                                        TimeSpan.FromSeconds(5));

            Assert.That(answers.Count,                                           Is.EqualTo(3));
            Assert.That(Read(answers[0]).TransactionId,                          Is.EqualTo(4711));
            Assert.That(Read(answers[0]).AnswerRRs.Select(record => record.Type), Is.EqualTo(new[] { DNSResourceRecordTypes.AAAA }));
            Assert.That(Read(answers[1]).ResponseCode,                           Is.EqualTo(DNSResponseCodes.NameError));
            Assert.That(Read(answers[2]).AnswerRRs.OfType<A>().Single().IPv4Address.ToString(), Is.EqualTo("192.0.2.1"));

        }

        [Test]
        public async Task Answers_What_Is_No_Proper_Query_In_DNS()
        {

            var responder  = new FarEnd().Responder;

            var twoQuestions = WireOf(DNSPacket.Query(DNSServiceName.Parse("host.example.test"), 4096, true, DNSResourceRecordTypes.A, DNSResourceRecordTypes.AAAA));

            var update       = QueryFor("host.example.test", DNSResourceRecordTypes.A);
            update[2]        = (Byte) ((update[2] & 0x87) | (5 << 3));

            var answers      = await responder.AnswerAsync([ twoQuestions,
                                                             update,
                                                             QueryFor("example.test", DNSResourceRecordTypes.AXFR),
                                                             [ 1, 2, 3 ] ],
                                                           TimeSpan.FromSeconds(5));

            Assert.That(Read(answers[0]).ResponseCode,  Is.EqualTo(DNSResponseCodes.FormatError),    "two questions");
            Assert.That(Read(answers[1]).ResponseCode,  Is.EqualTo(DNSResponseCodes.NotImplemented), "an UPDATE");
            Assert.That(Read(answers[2]).ResponseCode,  Is.EqualTo(DNSResponseCodes.Refused),        "a zone transfer");
            Assert.That(ExtendedErrorOf(Read(answers[2])), Is.EqualTo(ExtendedDNSErrorCode.NotSupported));
            Assert.That(answers[3].Length,              Is.EqualTo(12));
            Assert.That(answers[3][3] & 0x0F,           Is.EqualTo((Int32) DNSResponseCodes.FormatError), "too short for a query");

        }

        [Test]
        public async Task Refuses_What_The_Asker_May_Not_Ask_And_Answers_The_Rest()
        {

            var responder = new FarEnd().Responder;

            var answers   = await responder.AnswerAsync([ QueryFor("host.example.test", DNSResourceRecordTypes.A),
                                                          QueryFor("host.example.test", DNSResourceRecordTypes.AAAA) ],
                                                        TimeSpan.FromSeconds(5),
                                                        question => question.QueryType == DNSResourceRecordTypes.AAAA
                                                                        ? ExtendedDNSErrorCode.Prohibited
                                                                        : null);

            Assert.That(Read(answers[0]).ResponseCode,      Is.EqualTo(DNSResponseCodes.NoError));
            Assert.That(Read(answers[1]).ResponseCode,      Is.EqualTo(DNSResponseCodes.Refused));
            Assert.That(ExtendedErrorOf(Read(answers[1])),  Is.EqualTo(ExtendedDNSErrorCode.Prohibited));

        }

        [Test]
        public void Fails_Every_Query_With_The_Same_Error_Without_Asking()
        {

            var farEnd    = new FarEnd();

            var answers   = farEnd.Responder.FailAll([ QueryFor("host.example.test", DNSResourceRecordTypes.A),
                                                       [ 0x12, 0x34 ] ],
                                                     DNSResponseCodes.ServerFailure,
                                                     ExtendedDNSErrorCode.Other);

            Assert.That(answers,                            Has.Count.EqualTo(2));
            Assert.That(Read(answers[0]).ResponseCode,      Is.EqualTo(DNSResponseCodes.ServerFailure));
            Assert.That(ExtendedErrorOf(Read(answers[0])),  Is.EqualTo(ExtendedDNSErrorCode.Other));
            Assert.That(answers[1].Length,                  Is.EqualTo(12), "what is no query gets a header alone");
            Assert.That(answers[1][3] & 0x0F,               Is.EqualTo((Int32) DNSResponseCodes.FormatError));

        }

        [Test]
        public async Task Answers_A_Slow_Name_SERVFAIL_In_Time_And_The_Others()
        {

            var responder = new FarEnd().Responder;
            var started   = DateTimeOffset.UtcNow;

            var answers   = await responder.AnswerAsync([ QueryFor("slow.example.test", DNSResourceRecordTypes.A),
                                                          QueryFor("host.example.test", DNSResourceRecordTypes.A) ],
                                                        TimeSpan.FromSeconds(1));

            Assert.That(DateTimeOffset.UtcNow - started,    Is.LessThan(TimeSpan.FromSeconds(4)));
            Assert.That(Read(answers[0]).ResponseCode,      Is.EqualTo(DNSResponseCodes.ServerFailure));
            Assert.That(ExtendedErrorOf(Read(answers[0])),  Is.EqualTo(ExtendedDNSErrorCode.NoReachableAuthority));
            Assert.That(Read(answers[1]).ResponseCode,      Is.EqualTo(DNSResponseCodes.NoError));

        }

        [Test]
        public async Task Truncates_An_Answer_Beyond_The_Payload_Size_And_Pads_The_Others()
        {

            var responder = new FarEnd().Responder;

            var answers   = await responder.AnswerAsync([ QueryFor("big.example.test",  DNSResourceRecordTypes.A, PayloadSize: 512),
                                                          QueryFor("big.example.test",  DNSResourceRecordTypes.A, PayloadSize: 4096) ],
                                                        TimeSpan.FromSeconds(5));

            var truncated = Read(answers[0]);
            var whole     = Read(answers[1]);

            Assert.That(answers[0].Length,                  Is.LessThanOrEqualTo(512));
            Assert.That(truncated.Truncation,               Is.True);
            Assert.That(whole.Truncation,                   Is.False);
            Assert.That(whole.AnswerRRs.Count(),            Is.EqualTo(60));
            Assert.That(answers[1].Length % 468,            Is.EqualTo(0), "padded to a multiple of 468 octets");

        }

        #endregion

        #region Serving stale data

        [Test]
        public async Task Serves_A_Stale_Answer_While_No_Name_Server_Answers()
        {

            var farEnd = new FarEnd();
            using var client = ClientOf(farEnd);
            client.ServeStale = TimeSpan.FromHours(1);

            var fresh  = await client.Query(DomainName.Parse("host.example.test"), [ DNSResourceRecordTypes.A ]);

            // As if its time to live had run out.
            client.DNSCache.RemoveAll();
            farEnd.Failure = new InvalidOperationException("not connected");

            var stale  = await client.Query(DomainName.Parse("host.example.test"), [ DNSResourceRecordTypes.A ]);

            Assert.That(fresh.IsStale,                           Is.False);
            Assert.That(stale.IsStale,                           Is.True);
            Assert.That(stale.ResponseCode,                      Is.EqualTo(DNSResponseCodes.NoError));
            Assert.That(stale.Answers.OfType<A>().Single().IPv4Address.ToString(), Is.EqualTo("192.0.2.1"));
            Assert.That(stale.Answers.Single().TimeToLive,       Is.EqualTo(TimeSpan.FromSeconds(30)));

            // Through a forwarder, it says so.
            var forwarded = await new ForwardingDNSRequestHandler(client).
                                      ProcessDNSRequest(Read(QueryFor("host.example.test", DNSResourceRecordTypes.A)));

            Assert.That(forwarded!.ResponseCode,                 Is.EqualTo(DNSResponseCodes.NoError));
            Assert.That(ExtendedErrorOf(forwarded),              Is.EqualTo(ExtendedDNSErrorCode.StaleAnswer));

        }

        [Test]
        public async Task Serves_No_Stale_Answer_Beyond_Its_Time_Or_Unless_Asked_To()
        {

            var farEnd = new FarEnd();
            using var client = ClientOf(farEnd);

            await client.Query(DomainName.Parse("host.example.test"), [ DNSResourceRecordTypes.A ]);

            client.DNSCache.RemoveAll();
            farEnd.Failure = new InvalidOperationException("not connected");

            Assert.That((await client.Query(DomainName.Parse("host.example.test"), [ DNSResourceRecordTypes.A ])).IsValid,
                        Is.False, "ServeStale is off by default");

            farEnd.Failure = null;
            client.ServeStale = TimeSpan.FromSeconds(1);

            await client.Query(DomainName.Parse("short.example.test"), [ DNSResourceRecordTypes.A ]);

            client.DNSCache.RemoveAll();
            farEnd.Failure = new InvalidOperationException("not connected");

            await Task.Delay(TimeSpan.FromSeconds(2.5));

            Assert.That((await client.Query(DomainName.Parse("short.example.test"), [ DNSResourceRecordTypes.A ])).IsValid,
                        Is.False, "a TTL of one second and one more of ServeStale have passed");

        }

        /// <summary>
        /// RFC 8767 §4: a NoError and an NXDomain both "MUST be considered to have refreshed
        /// the data at the resolver". The first is for the type asked for, the second for the
        /// name - for this one, and for none that only begins or ends like it.
        /// </summary>
        [TestCase(false)]
        [TestCase(true)]
        public async Task Forgets_The_Stale_Answers_Its_Name_Server_Took_Back(Boolean TheWholeName)
        {

            var zone   = Zone();
            var farEnd = new FarEnd(new AuthoritativeDNSRequestHandler(zone));
            using var client = ClientOf(farEnd);
            client.ServeStale = TimeSpan.FromHours(1);

            async Task<String> Asked(String Name, DNSResourceRecordTypes Type)
            {
                var answer = await client.Query(DomainName.Parse(Name), [ Type ]);
                return answer.Answers.Any() ? answer.IsStale ? "stale" : "fresh" : "none";
            }

            var host   = "host.example.test";
            zone.Add(AnA("a.host.example.test.", "192.0.2.3"));

            await Asked(host,                  DNSResourceRecordTypes.A);
            await Asked(host,                  DNSResourceRecordTypes.AAAA);
            await Asked("host0.example.test",  DNSResourceRecordTypes.A);
            await Asked("a.host.example.test", DNSResourceRecordTypes.A);

            Assert.That(client.StaleAnswers, Is.EqualTo(4));

            // Below an existing name there would be no NXDOMAIN for the name itself.
            if (TheWholeName)
                zone.Remove(DNSServiceName.Parse("a.host.example.test."));

            zone.Remove(DNSServiceName.Parse("host.example.test."),
                        TheWholeName ? null : DNSResourceRecordTypes.A);

            client.DNSCache.RemoveAll();
            var taken  = await client.Query(DomainName.Parse("HOST.example.test"), [ DNSResourceRecordTypes.A ]);

            Assert.That(taken.ResponseCode, Is.EqualTo(TheWholeName ? DNSResponseCodes.NameError : DNSResponseCodes.NoError));
            Assert.That(taken.Answers,      Is.Empty);

            client.DNSCache.RemoveAll();
            farEnd.Failure = new InvalidOperationException("not connected");

            Assert.That(await Asked(host,                  DNSResourceRecordTypes.A),     Is.EqualTo("none"));
            Assert.That(await Asked(host,                  DNSResourceRecordTypes.AAAA),  Is.EqualTo(TheWholeName ? "none" : "stale"));
            Assert.That(await Asked("host0.example.test",  DNSResourceRecordTypes.A),     Is.EqualTo("stale"));
            Assert.That(await Asked("a.host.example.test", DNSResourceRecordTypes.A),     Is.EqualTo("stale"), "nobody asked for it since");

        }

        /// <summary>
        /// What may not be cached is not kept for later either: a part of a set (RFC 1035 §7.4)
        /// and a record with a TTL of zero (RFC 8767 §4). The first says nothing of what was
        /// kept before it, the second takes its place.
        /// </summary>
        [TestCase(true)]
        [TestCase(false)]
        public async Task Keeps_No_Stale_Answer_That_May_Not_Be_Cached(Boolean Truncated)
        {

            var zone   = Zone();
            var part   = false;

            using var client = new DNSClient(
                                   [ DNSServerConfig.Delegated(
                                         "lc1",
                                         async (queries, timeout, context, cancellationToken) => {

                                             var answers = await new DNSBatchResponder(new AuthoritativeDNSRequestHandler(zone)).
                                                                     AnswerAsync(queries, timeout, CancellationToken: cancellationToken);

                                             // TC, in the third octet of the header.
                                             if (part)
                                                 answers[0][2] |= 0x02;

                                             return answers;

                                         },
                                         TimeSpan.FromSeconds(5)
                                     ) ],
                                   QueryTimeout: TimeSpan.FromSeconds(5)
                               ) {
                                   MaxRetries = 0,
                                   ServeStale = TimeSpan.FromHours(1)
                               };

            await client.Query(DomainName.Parse("host0.example.test"), [ DNSResourceRecordTypes.A ]);

            Assert.That(client.StaleAnswers, Is.EqualTo(1));

            part = Truncated;

            if (!Truncated)
            {
                zone.Set(AnA("host0.example.test.", "192.0.2.10", TTLSeconds: 0));
                zone.Set(AnA("host1.example.test.", "192.0.2.11", TTLSeconds: 0));
            }

            client.DNSCache.RemoveAll();

            var again  = await client.Query(DomainName.Parse("host0.example.test"), [ DNSResourceRecordTypes.A ]);
            var other  = await client.Query(DomainName.Parse("host1.example.test"), [ DNSResourceRecordTypes.A ]);

            Assert.That(again.Answers.Count(),  Is.EqualTo(1));
            Assert.That(other.Answers.Count(),  Is.EqualTo(1));
            Assert.That(client.StaleAnswers,    Is.EqualTo(Truncated ? 1 : 0));

        }

        /// <summary>
        /// An alias that is answered leads to a name whose server is down. The answer put together of
        /// both is a stale one: told to be, not cached, and asked for again at the next query.
        /// </summary>
        [Test]
        public async Task A_Stale_Address_Behind_An_Alias_Makes_A_Stale_Answer()
        {

            var aliases  = Zone().Add(new CNAME(DomainName.Parse("www.example.test."),
                                                DNSQueryClasses.IN,
                                                TimeSpan.FromMinutes(5),
                                                DomainName.Parse("host.elsewhere.test.")));

            var targets  = new InMemoryDNSZone().
                               Add(new SOA(DomainName.Parse("elsewhere.test."),
                                           DNSQueryClasses.IN,
                                           TimeSpan.FromMinutes(5),
                                           DomainName.Parse("ns.elsewhere.test."),
                                           SimpleEMailAddress.Parse("hostmaster@elsewhere.test"),
                                           1, TimeSpan.FromHours(1), TimeSpan.FromMinutes(10), TimeSpan.FromDays(1), TimeSpan.FromMinutes(1))).
                               Add(AnA("host.elsewhere.test.", "192.0.2.1"));

            var down     = false;

            using var client = new DNSClient(
                                   [ DNSServerConfig.Delegated(
                                         "lc1",
                                         (queries, timeout, context, cancellationToken) => {

                                             var forTheTarget = Read(queries[0]).Questions.First().DomainName.FullName.StartsWith("host.elsewhere", StringComparison.OrdinalIgnoreCase);

                                             if (forTheTarget && down)
                                                 throw new InvalidOperationException("not connected");

                                             return new DNSBatchResponder(new AuthoritativeDNSRequestHandler(forTheTarget ? targets : aliases)).
                                                        AnswerAsync(queries, timeout, CancellationToken: cancellationToken);

                                         },
                                         TimeSpan.FromSeconds(5)
                                     ) ],
                                   QueryTimeout: TimeSpan.FromSeconds(5)
                               ) {
                                   MaxRetries = 0,
                                   ServeStale = TimeSpan.FromHours(1)
                               };

            Task<DNSInfo> Ask()
                => client.Query(DomainName.Parse("www.example.test"), [ DNSResourceRecordTypes.A ]);

            static String AddressOf(DNSInfo Answer)
                => String.Join(", ", Answer.Answers.OfType<A>().Select(a => a.IPv4Address));

            var fresh = await Ask();
            Assert.That(client.StaleAnswers, Is.EqualTo(2), "the alias, and the address");

            client.DNSCache.RemoveAll();
            down      = true;
            var stale = await Ask();

            down      = false;
            targets.Set(AnA("host.elsewhere.test.", "192.0.2.2"));
            var again = await Ask();

            Assert.Multiple(() => {
                Assert.That(AddressOf(fresh),  Is.EqualTo("192.0.2.1"));
                Assert.That(fresh.IsStale,     Is.False);
                Assert.That(AddressOf(stale),  Is.EqualTo("192.0.2.1"));
                Assert.That(stale.IsStale,     Is.True);
                Assert.That(AddressOf(again),  Is.EqualTo("192.0.2.2"));
                Assert.That(again.IsStale,     Is.False);
            });

        }

        [Test]
        public async Task Drops_The_Stale_Answers_When_Its_Name_Servers_Are_Given_Anew()
        {

            var farEnd = new FarEnd();
            using var client = ClientOf(farEnd);
            client.ServeStale = TimeSpan.FromHours(1);

            await client.Query(DomainName.Parse("host.example.test"), [ DNSResourceRecordTypes.A ]);

            Assert.That(client.StaleAnswers, Is.EqualTo(1));

            client.SetDNSServers([ DNSServerConfig.Delegated("lc2", farEnd.Send) ]);

            Assert.That(client.StaleAnswers, Is.EqualTo(0), "a server that is gone");

            await client.Query(DomainName.Parse("host.example.test"), [ DNSResourceRecordTypes.A ]);

            Assert.That(client.StaleAnswers, Is.EqualTo(1));

            // The same server again, as when what it is held to changed: what it
            // answered under the terms before is not served for later.
            client.SetDNSServers([ DNSServerConfig.Delegated("lc2", farEnd.Send) ]);

            Assert.That(client.StaleAnswers, Is.EqualTo(0), "the same server, given anew");

        }

        [Test]
        public async Task Keeps_No_Stale_Answers_Without_A_Cache()
        {

            var farEnd = new FarEnd();
            using var client = ClientOf(farEnd, UseCache: false);
            client.ServeStale = TimeSpan.FromHours(1);

            await client.Query(DomainName.Parse("host.example.test"), [ DNSResourceRecordTypes.A ]);

            farEnd.Failure = new InvalidOperationException("not connected");

            Assert.That(client.StaleAnswers,                                                                  Is.EqualTo(0));
            Assert.That((await client.Query(DomainName.Parse("host.example.test"), [ DNSResourceRecordTypes.A ])).IsValid,
                        Is.False, "serving stale is a cache's, and this client uses none");

        }

        [Test]
        public async Task A_Forwarder_Tells_Why_It_Failed()
        {

            var farEnd = new FarEnd { Failure = new InvalidOperationException("not connected") };
            using var client = ClientOf(farEnd);

            var answer = await new ForwardingDNSRequestHandler(client).
                                   ProcessDNSRequest(Read(QueryFor("host.example.test", DNSResourceRecordTypes.A)));

            Assert.That(answer!.ResponseCode,      Is.EqualTo(DNSResponseCodes.ServerFailure));
            Assert.That(ExtendedErrorOf(answer),   Is.EqualTo(ExtendedDNSErrorCode.NetworkError));

        }

        #endregion

    }

}
