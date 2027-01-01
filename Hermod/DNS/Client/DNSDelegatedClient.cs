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

using System.Diagnostics;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// A DNS client for a single DNS server asked through a delegate, in batches: for a protocol that
    /// carries DNS messages as messages of its own, such as ResolveDNS of the white paper
    /// "DNS over OCPP".
    /// </summary>
    /// <remarks>
    /// <para>
    /// One batch is outstanding at a time. The queries asked while it waits are collected and sent
    /// together in the next one, at most <see cref="DNSServerDelegate.MaxBatchSize"/> of them: a
    /// protocol that allows one outstanding request per connection - OCPP-J does - is held up by one
    /// request for a handful of names, and not by one for each of them (section 6.1 of the white
    /// paper). The first query after a quiet spell waits <see cref="BatchDelay"/> for its siblings:
    /// a caller that asks for A and AAAA asks for them together, and they go in one batch.
    /// </para>
    /// <para>
    /// Every query is a DNS message of its own with one question, its DNS ID 0 (as in DNS over HTTPS,
    /// RFC 8484 §4.1: the carrier matches the answers to the queries, by their position), padded to a
    /// multiple of 128 octets (RFC 8467 §4.1) where it has an OPT record. Its answer is read as an
    /// answer from any other server is, and a batch that failed as a whole fails each of its
    /// queries.
    /// </para>
    /// </remarks>
    public sealed class DNSDelegatedClient : IDNSClientWithEDNS, IDisposable, IAsyncDisposable
    {

        #region (class) Pending

        /// <summary>
        /// A query waiting for its answer: in the queue, or in the batch outstanding.
        /// </summary>
        private sealed class Pending(DNSPacket Query, Byte[] Wire, TimeSpan Timeout, Object? Context)
        {

            public Object?                           Context   { get; } = Context;
            public DNSPacket                         Query     { get; } = Query;
            public Byte[]                            Wire      { get; } = Wire;
            public TimeSpan                          Timeout   { get; } = Timeout;
            public Int64                             Asked     { get; } = Stopwatch.GetTimestamp();
            public TaskCompletionSource<DNSInfo>     Done      { get; } = new (TaskCreationOptions.RunContinuationsAsynchronously);

            /// <summary>
            /// Whether this query waits for its answer however long it takes.
            /// </summary>
            public Boolean IsUnlimited
                => Timeout == System.Threading.Timeout.InfiniteTimeSpan;

            /// <summary>
            /// How long this query may still wait, where it is not unlimited.
            /// </summary>
            public TimeSpan Left
                => Timeout - Stopwatch.GetElapsedTime(Asked);

        }

        #endregion

        #region Data

        /// <summary>
        /// The default DNS query timeout: 10 seconds, the default <c>timeout</c> of a ResolveDNS.
        /// </summary>
        public static readonly TimeSpan DefaultQueryTimeout  = TimeSpan.FromSeconds(10);

        /// <summary>
        /// How long the first query after a quiet spell waits for the queries asked with it.
        /// </summary>
        public static readonly TimeSpan DefaultBatchDelay    = TimeSpan.FromMilliseconds(5);

        private readonly DNSServerConfig                 origin;
        private readonly DNSServerDelegate               serverDelegate;
        private readonly List<Pending>                   queue          = [];
        private readonly Object                          queueLock      = new();
        private readonly CancellationTokenSource         lifetime       = new();
        private readonly ILogger<DNSDelegatedClient>     logger;

        private static readonly AsyncLocal<Object?>      batchContext   = new();

        /// <summary>
        /// Whether a batch is being collected or is outstanding: the one sender at a time.
        /// </summary>
        private Boolean                                  sending;
        private Int64                                    batchesSent;
        private volatile Boolean                         disposed;

        #endregion

        #region Properties

        /// <summary>
        /// What the queries asked from here on, in this flow of execution, are asked for: handed to
        /// <see cref="DNSBatchSender"/> with their batch, and only queries asked for the same
        /// context (by <see cref="Object.Equals(Object?)"/>) go into one batch.
        /// </summary>
        /// <remarks>
        /// For a server that forwards queries upwards and has to say on whose behalf - DNS over
        /// OCPP's <c>via</c>, the nodes a query passed (section 5.4 of the white paper): it sets the
        /// context, and asks its <see cref="DNSClient"/>, which asks this client. An
        /// <see cref="AsyncLocal{T}"/>: set inside an async method, it is that method's and of what
        /// it calls, and not its caller's.
        /// </remarks>
        public static Object? BatchContext
        {
            get => batchContext.Value;
            set => batchContext.Value = value;
        }

        /// <summary>
        /// The name of the server among the others.
        /// </summary>
        public String            Name
            => serverDelegate.Name;

        /// <summary>
        /// The most queries in one batch.
        /// </summary>
        public Byte              MaxBatchSize
            => serverDelegate.MaxBatchSize;

        /// <summary>
        /// Whether DNS recursion is desired.
        /// </summary>
        public Boolean?          RecursionDesired          { get; set; }

        /// <summary>
        /// The DNS query timeout.
        /// </summary>
        public TimeSpan          QueryTimeout              { get; set; }

        /// <summary>
        /// How long the first query after a quiet spell waits for the queries asked with it, before
        /// the batch goes; zero sends it at once.
        /// </summary>
        public TimeSpan          BatchDelay                { get; set; }

        /// <summary>
        /// Optional EDNS0 options to include in every DNS query.
        /// </summary>
        public List<EDNSOption>  EDNSOptions               { get; } = [];

        /// <inheritdoc />
        public Boolean           DnssecOK                  { get; set; }

        /// <summary>
        /// The EDNS(0) payload size this client advertises, which limits the size of each answer:
        /// an answer that does not fit comes back truncated (TC 1), as over UDP. 4096 by default, as
        /// section 3.2 of the white paper asks; 0 sends no OPT record at all, and leaves the answers
        /// at 512 octets and the queries unpadded.
        /// </summary>
        public UInt16            UDPPayloadSize            { get; set; } = DNSPacket.DefaultUDPPayloadSize;

        /// <summary>
        /// The block length queries are padded to, or 0 to send them unpadded.
        /// </summary>
        /// <remarks>
        /// A carrier that is encrypted hides what a message says and not how long it is: RFC 8467
        /// §4.1 asks for 128 octets, as over DNS over TLS.
        /// </remarks>
        public UInt16            PaddingBlockSize          { get; set; } = DNSPadding.QueryBlockSize;

        /// <summary>
        /// How many batches were sent so far.
        /// </summary>
        public Int64             BatchesSent
            => Interlocked.Read(ref batchesSent);

        /// <summary>
        /// Why the last batch failed as a whole - the exception the delegate threw -, or null where
        /// the last batch was answered, and before the first.
        /// </summary>
        public Exception?        LastError                 { get; private set; }

        #endregion

        /// <summary>
        /// The DSO session the same protocol carries, for DNS Push; null where it carries none.
        /// </summary>
        public DNSDelegatedDSO?  DSO
            => serverDelegate.DSO;

        #region Constructor(s)

        /// <summary>
        /// Create a new DNS client for the DNS server asked through the given delegate.
        /// </summary>
        /// <param name="Delegate">The name of the server and the delegate that asks it.</param>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 10 seconds.</param>
        /// <param name="LoggerFactory">An optional logger factory.</param>
        public DNSDelegatedClient(DNSServerDelegate  Delegate,
                                  Boolean?           RecursionDesired   = null,
                                  TimeSpan?          QueryTimeout       = null,
                                  ILoggerFactory?    LoggerFactory      = null)
        {

            ArgumentNullException.ThrowIfNull(Delegate);

            this.serverDelegate    = Delegate;
            this.origin            = DNSServerConfig.Delegated(Delegate, QueryTimeout);
            this.RecursionDesired  = RecursionDesired;
            this.QueryTimeout      = QueryTimeout ?? DefaultQueryTimeout;
            this.BatchDelay        = Delegate.BatchDelay ?? DefaultBatchDelay;
            this.logger            = (LoggerFactory ?? NullLoggerFactory.Instance).CreateLogger<DNSDelegatedClient>();

        }

        /// <summary>
        /// Create a new DNS client for the DNS server asked through the given delegate.
        /// </summary>
        /// <param name="Name">The name of the server among the others.</param>
        /// <param name="Send">Sends a batch of queries and hands back their answers.</param>
        /// <param name="MaxBatchSize">The most queries in one batch; 16 by default.</param>
        /// <param name="BatchDelay">How long the first query after a quiet spell waits for the queries asked with it; 5 ms by default.</param>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 10 seconds.</param>
        /// <param name="LoggerFactory">An optional logger factory.</param>
        public DNSDelegatedClient(String           Name,
                                  DNSBatchSender   Send,
                                  Byte?            MaxBatchSize       = null,
                                  TimeSpan?        BatchDelay         = null,
                                  Boolean?         RecursionDesired   = null,
                                  TimeSpan?        QueryTimeout       = null,
                                  ILoggerFactory?  LoggerFactory      = null)

            : this(new DNSServerDelegate(Name, Send, MaxBatchSize ?? DNSServerDelegate.DefaultMaxBatchSize, BatchDelay),
                   RecursionDesired,
                   QueryTimeout,
                   LoggerFactory)

        { }

        #endregion


        #region Query (DomainName,     ResourceRecordTypes, Timeout = null, RecursionDesired = null, ForceUpdate = false, ...)

        public Task<DNSInfo> Query(DomainName                           DomainName,
                                   IEnumerable<DNSResourceRecordTypes>  ResourceRecordTypes,
                                   TimeSpan?                            Timeout             = null,
                                   Boolean?                             RecursionDesired    = null,
                                   Boolean?                             ForceUpdate         = false,
                                   CancellationToken                    CancellationToken   = default)

            => Query(
                   DNSServiceName.Parse(DomainName.FullName),
                   ResourceRecordTypes,
                   Timeout,
                   RecursionDesired,
                   ForceUpdate,
                   CancellationToken
               );

        #endregion

        #region Query (DNSServiceName, ResourceRecordTypes, Timeout = null, RecursionDesired = null, ForceUpdate = false, ...)

        public async Task<DNSInfo> Query(DNSServiceName                       DNSServiceName,
                                         IEnumerable<DNSResourceRecordTypes>  ResourceRecordTypes,
                                         TimeSpan?                            Timeout             = null,
                                         Boolean?                             RecursionDesired    = null,
                                         Boolean?                             ForceUpdate         = false,
                                         CancellationToken                    CancellationToken   = default)
        {

            ObjectDisposedException.ThrowIf(disposed, this);

            var resourceRecordTypes = ResourceRecordTypes.Distinct().ToList();

            if (resourceRecordTypes.Count == 0)
                resourceRecordTypes = [ DNSResourceRecordTypes.Any ];

            var effectiveTimeout = Timeout ?? QueryTimeout;
            var stopwatch        = Stopwatch.StartNew();

            // RFC 9619 §4: one question per query - and here one query per type,
            // queued together, so that they go in one batch.
            var context  = BatchContext;

            var pendings = resourceRecordTypes.Select(resourceRecordType => {

                               var query = DNSPacket.Query(
                                               DNSServiceName,
                                               UDPPayloadSize,
                                               RecursionDesired ?? this.RecursionDesired ?? true,
                                               DnssecOK,
                                               EDNSOptions.Count > 0 ? EDNSOptions : null,
                                               resourceRecordType
                                           ).WithTransactionId(0);

                               return new Pending(query, SerializeQuery(query), effectiveTimeout, context);

                           }).ToArray();

            Enqueue(pendings);

            using var registration = CancellationToken.CanBeCanceled
                                         ? CancellationToken.Register(() => {
                                               foreach (var pending in pendings)
                                                   pending.Done.TrySetResult(Failed(pending));
                                           })
                                         : default;

            using var deadline     = new CancellationTokenSource(effectiveTimeout);
            using var expiry       = deadline.Token.Register(() => {
                                         foreach (var pending in pendings)
                                             pending.Done.TrySetResult(DNSInfo.TimedOut(origin, pending.Query.TransactionId, pending.Timeout));
                                     });

            var answers = await Task.WhenAll(pendings.Select(pending => pending.Done.Task)).
                                     ConfigureAwait(false);

            stopwatch.Stop();

            return answers.Length == 1
                       ? answers[0]
                       : OneQuestionPerQuery.Merge(answers, Timeout, stopwatch.Elapsed);

        }

        #endregion


        #region (private) Enqueue(Pendings)

        /// <summary>
        /// Queue the given queries, and start the sender where none is at work.
        /// </summary>
        private void Enqueue(IEnumerable<Pending> Pendings)
        {

            var start = false;

            lock (queueLock)
            {

                queue.AddRange(Pendings);

                if (!sending)
                {
                    sending = true;
                    start   = true;
                }

            }

            if (start)
                _ = Task.Run(SendAllAsync);

        }

        #endregion

        #region (private) SendAllAsync()

        /// <summary>
        /// Send batches for as long as queries wait, one at a time.
        /// </summary>
        private async Task SendAllAsync()
        {

            try
            {

                if (BatchDelay > TimeSpan.Zero)
                    await Task.Delay(BatchDelay, lifetime.Token).ConfigureAwait(false);

                while (!disposed)
                {

                    List<Pending> batch;

                    lock (queueLock)
                    {

                        // Those whose caller stopped waiting - timed out, cancelled -
                        // are not sent.
                        queue.RemoveAll(pending => pending.Done.Task.IsCompleted);

                        if (queue.Count == 0)
                        {
                            sending = false;
                            return;
                        }

                        // The first in the queue, and those asked for the same context
                        // behind it, in their order.
                        var context = queue[0].Context;

                        batch = queue.Where (pending => Equals(pending.Context, context)).
                                      Take  (MaxBatchSize).
                                      ToList();

                        foreach (var pending in batch)
                            queue.Remove(pending);

                    }

                    await SendAsync(batch).ConfigureAwait(false);

                }

            }
            catch (Exception e) when (e is OperationCanceledException || disposed)
            { }
            catch (Exception e)
            {
                logger.LogError(e, "The sender of DNS queries to {DNSServer} failed", origin);
            }

            // Disposed of, or failed: whatever waits is told so, and the next query
            // starts a sender of its own.
            List<Pending> left;

            lock (queueLock)
            {
                left    = [.. queue];
                queue.Clear();
                sending = false;
            }

            foreach (var pending in left)
                pending.Done.TrySetResult(Failed(pending));

        }

        #endregion

        #region (private) SendAsync(Batch)

        /// <summary>
        /// Send one batch and hand each of its queries its answer.
        /// </summary>
        private async Task SendAsync(IReadOnlyList<Pending> Batch)
        {

            // As long as the query that may wait the longest: the others have their
            // own deadlines, and are told "timed out" by them. An infinite timeout is
            // minus one millisecond, and no maximum would ever choose it.
            var unlimited  = Batch.Any(pending => pending.IsUnlimited);
            var timeout    = unlimited
                                 ? Timeout.InfiniteTimeSpan
                                 : Batch.Max(pending => pending.Left);

            if (!unlimited && timeout < TimeSpan.FromSeconds(1))
                timeout = TimeSpan.FromSeconds(1);

            var sent     = Stopwatch.GetTimestamp();

            using var waiting = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
            waiting.CancelAfter(timeout);

            // No time ends the wait of an unlimited batch, so it ends when nobody waits
            // any more: a query that was cancelled would hold up all that follow it.
            if (unlimited)
                _ = Task.WhenAll(Batch.Select(pending => pending.Done.Task)).
                         ContinueWith(
                             _ => {
                                 try
                                 {
                                     waiting.Cancel();
                                 }
                                 catch (ObjectDisposedException)
                                 {
                                     // The batch was answered, and its wait is over.
                                 }
                             },
                             TaskScheduler.Default
                         );

            IReadOnlyList<Byte[]> answers;

            try
            {

                Interlocked.Increment(ref batchesSent);

                answers = await serverDelegate.Send(
                                    Batch.Select(pending => pending.Wire).ToArray(),
                                    timeout,
                                    Batch[0].Context,
                                    waiting.Token
                                ).WaitAsync(waiting.Token).ConfigureAwait(false);

                LastError = null;

            }
            catch (OperationCanceledException) when (!lifetime.IsCancellationRequested)
            {

                if (!unlimited)
                    logger.LogWarning(
                        "A batch of {Count} DNS queries to {DNSServer} timed out after {Timeout}s",
                        Batch.Count,
                        origin,
                        timeout.TotalSeconds
                    );

                foreach (var pending in Batch)
                    pending.Done.TrySetResult(DNSInfo.TimedOut(origin, pending.Query.TransactionId, pending.Timeout));

                return;

            }
            catch (Exception e)
            {

                LastError = e;

                logger.LogWarning(
                    "A batch of {Count} DNS queries to {DNSServer} failed: [{Exception}] {Message}",
                    Batch.Count,
                    origin,
                    e.GetType().Name,
                    e.Message
                );

                foreach (var pending in Batch)
                    pending.Done.TrySetResult(Failed(pending));

                return;

            }

            var runtime = Stopwatch.GetElapsedTime(sent);

            for (var i = 0; i < Batch.Count; i++)
            {

                var pending = Batch[i];

                if (i >= answers.Count || answers[i] is not Byte[] answer)
                {
                    pending.Done.TrySetResult(Failed(pending));
                    continue;
                }

                DNSInfo response;

                try
                {
                    response = DNSInfo.ReadResponse(
                                   origin,
                                   pending.Query.TransactionId,
                                   pending.Query.Questions,
                                   new MemoryStream(answer),
                                   pending.Timeout,
                                   runtime
                               );
                }
                catch (Exception e)
                {

                    logger.LogWarning(
                        "An answer from {DNSServer} could not be read: [{Exception}] {Message}",
                        origin,
                        e.GetType().Name,
                        e.Message
                    );

                    response = DNSInfo.Invalid(origin, pending.Query.TransactionId, pending.Timeout, runtime);

                }

                pending.Done.TrySetResult(response);

            }

        }

        #endregion

        #region (private) SerializeQuery(Query)

        /// <summary>
        /// The query as it goes out: padded to the next multiple of <see cref="PaddingBlockSize"/>,
        /// where it has an OPT record to carry the option - see <see cref="DNSSSHClient"/>.
        /// </summary>
        private Byte[] SerializeQuery(DNSPacket Query)
        {

            static Byte[] serialize(DNSPacket message)
            {
                using var stream = new MemoryStream();
                message.Serialize(stream, false, []);
                return stream.ToArray();
            }

            if (PaddingBlockSize == 0 || !DNSPadding.HasEDNS(Query))
                return serialize(Query);

            var trial   = serialize(DNSPadding.WithPadding(Query, 0));
            var octets  = DNSPadding.OctetsFor(trial.Length, PaddingBlockSize);

            return octets == 0
                       ? trial
                       : serialize(DNSPadding.WithPadding(Query, octets));

        }

        #endregion

        #region (private) Failed(Pending)

        private DNSInfo Failed(Pending Pending)

            => DNSInfo.Failed(
                   origin,
                   Pending.Query.TransactionId,
                   Pending.Timeout,
                   Stopwatch.GetElapsedTime(Pending.Asked)
               );

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this object.
        /// </summary>
        public override String ToString()

            => $"Using DNS server: {origin}";

        #endregion

        #region Dispose() / DisposeAsync()

        /// <summary>
        /// Stop sending: whatever waits fails.
        /// </summary>
        public void Dispose()

            => DisposeAsync().AsTask().GetAwaiter().GetResult();

        /// <summary>
        /// Stop sending: whatever waits fails.
        /// </summary>
        public async ValueTask DisposeAsync()
        {

            if (disposed)
                return;

            disposed = true;

            await lifetime.CancelAsync().ConfigureAwait(false);

            List<Pending> left;

            lock (queueLock)
            {
                left = [.. queue];
                queue.Clear();
            }

            foreach (var pending in left)
                pending.Done.TrySetResult(Failed(pending));

        }

        #endregion

    }

}
