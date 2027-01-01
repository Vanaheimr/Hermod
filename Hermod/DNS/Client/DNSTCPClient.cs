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
using System.Net.Sockets;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// A DNS TCP client for a single DNS server.
    /// Reuses the TCP connection across queries, and pipelines concurrent
    /// queries on it (RFC 7766 §6.2.1.1).
    /// </summary>
    public class DNSTCPClient : ATCPClient,
                                IDNSClientWithTransport
    {

        #region Data

        /// <summary>
        /// The default DNS query timeout.
        /// </summary>
        public static readonly TimeSpan DefaultQueryTimeout = TimeSpan.FromSeconds(23.5);

        private readonly SemaphoreSlim tcpStreamLock = new(1, 1);

        /// <summary>
        /// RFC 7828 §3.2.2 for this connection: what the server last advertised,
        /// and the clock that ends the connection before that timeout expires.
        /// </summary>
        private readonly DNSKeepalivePolicy keepalive;

        /// <summary>
        /// Set by DisposeAsync, so that a query asked afterwards is refused rather
        /// than let in to reconnect a client that is going away.
        /// </summary>
        private volatile Boolean disposed;

        /// <summary>
        /// The queries outstanding on this client's connection, and whose turn it
        /// is to read it (RFC 7766 §6.2.1.1).
        /// </summary>
        private readonly DNSStreamPipeline pipeline;

        /// <summary>
        /// DNS Stateful Operations (RFC 8490) on this client's connection - see
        /// <see cref="EstablishDSOAsync"/>.
        /// </summary>
        private readonly DNSStreamDSO dso;

        /// <summary>
        /// Counts this client's connections, so that a query knows which one it
        /// was written to and is never handed a stream it was not written on.
        /// </summary>
        private Int32 connection;

        /// <summary>
        /// A connection by its number, and the TcpClient that is it.
        /// </summary>
        private sealed record Opened(Int32 Number, TcpClient Client);

        /// <summary>
        /// The connection last opened, as one object: a reader asks for a stream
        /// or a close by number, and gets that number's own TcpClient.
        /// </summary>
        /// <remarks>
        /// A reader whose read fails closes its connection without the stream
        /// lock. It used to check the counter and then close whatever the field
        /// held, in two steps. After a reset the next query does not wait for the
        /// reader: it counts a new connection under the lock and puts its
        /// TcpClient in the field. A reader held up between its two steps closed
        /// that one - the next query's answer was lost with it, or the connection
        /// was closed while it was still being opened.
        /// </remarks>
        private Opened? opened;

        #endregion

        #region Properties

        /// <summary>
        /// Whether DNS recursion is desired.
        /// </summary>
        public Boolean?  RecursionDesired    { get; set; }

        /// <summary>
        /// The DNS query timeout.
        /// </summary>
        public TimeSpan  QueryTimeout        { get; set; }

        /// <summary>
        /// The EDNS(0) payload size this client advertises (RFC 6891 §6.2.3).
        /// Set to 0 to send no OPT record at all, which announces no EDNS(0)
        /// support.
        /// </summary>
        /// <remarks>
        /// The number itself is a UDP reassembly limit and has nothing to do on
        /// a stream transport. What the field decides here is whether there is
        /// an OPT record at all: <see cref="DNSPacket.Query"/> omits the record
        /// entirely when this is 0, and that record is the only place
        /// <see cref="DnssecOK"/> can travel - RFC 3225 §3 puts the DO bit in
        /// the OPT flags - and the only place <see cref="EDNSOptions"/> can.
        /// Padding is deliberately not applied: RFC 8467 §4.1's recommendation
        /// "only applies if the DNS transport is encrypted", and this transport
        /// is not.
        /// </remarks>
        public UInt16            UDPPayloadSize            { get; set; } = DNSPacket.DefaultUDPPayloadSize;

        /// <summary>
        /// Optional EDNS0 options to include in every DNS query.
        /// </summary>
        public List<EDNSOption>  EDNSOptions  { get; } = [];

        /// <summary>
        /// Where this client says what went wrong, as
        /// <see cref="DNSHTTPSClient"/> has always had one. The base class keeps
        /// its own logger private, so a failure down here had nowhere to go -
        /// which is how a cancellation reported as a timeout stayed unexplained.
        /// </summary>
        private readonly ILogger<DNSTCPClient>  logger;

        /// <inheritdoc />
        public Boolean           DnssecOK     { get; set; }

        /// <summary>
        /// The idle timeout the server advertised in the last EDNS TCP Keepalive
        /// response option on the current connection (RFC 7828). Null if none
        /// was received on it: RFC 7828 §3.1 makes TIMEOUT "an idle timeout
        /// value for the TCP connection", so it does not outlive the connection.
        /// </summary>
        /// <remarks>
        /// Acting on it is not left to the caller: RFC 7828 §3.2.2 asks the
        /// client to close before this expires, and it does. The value is exposed
        /// because it says what the peer is willing to hold, which is worth
        /// seeing from outside.
        /// </remarks>
        public TimeSpan?  ServerKeepaliveTimeout
            => keepalive.ServerTimeout;

        /// <summary>
        /// Where the DSO session of the current connection stands (RFC 8490).
        /// </summary>
        public DSOSessionStates  DSOSessionState
            => dso.State;

        /// <summary>
        /// The inactivity timeout the server granted the established DSO session;
        /// <see cref="Timeout.InfiniteTimeSpan"/> for infinity.
        /// </summary>
        public TimeSpan?         DSOInactivityTimeout
            => dso.InactivityTimeout;

        /// <summary>
        /// The keepalive interval the server granted the established DSO session;
        /// <see cref="Timeout.InfiniteTimeSpan"/> for infinity.
        /// </summary>
        public TimeSpan?         DSOKeepaliveInterval
            => dso.KeepaliveInterval;

        /// <summary>
        /// Until when a DSO Retry Delay from the server keeps this client from
        /// connecting to it, queries included (RFC 8490 §6.6.3); null when none does.
        /// </summary>
        public DateTimeOffset?   DSORetryNotBefore
            => dso.RetryNotBefore;

        /// <summary>
        /// Until when the server counts as not supporting DSO, and is not asked
        /// again (RFC 8490 §5.1.1, §6.6.3.3); null when it does not.
        /// </summary>
        public DateTimeOffset?   DSONotSupportedUntil
            => dso.NotSupportedUntil;

        /// <summary>
        /// The DSO half of this client, for the tests to shorten its timers.
        /// </summary>
        internal DNSStreamDSO    DSO
            => dso;


        /// <summary>
        /// Where an answer from this client came from.
        /// </summary>
        /// <remarks>
        /// The address when there is one - the one actually connected, or the one
        /// this client was given - and the resolver's name when there is not.
        /// Every one of these used to be written as RemoteIPAddress!, putting a
        /// null into a field which did not admit one.
        /// </remarks>
        private DNSServerConfig OriginOf(TimeSpan? QueryTimeout = null)
        {

            var ipAddress   = CurrentRemoteIPAddress ?? RemoteIPAddress ?? RemoteURL.Host.IPAddress;
            var domainName  = RemoteURL.Host.DomainName;

            // A URL host is one or the other, so this is the name whenever there
            // is no address at all.
            return ipAddress is not null

                       ? new DNSServerConfig(
                             ipAddress.Value,
                             RemotePort ?? IPPort.DNS,
                             DNSTransport.TCP,
                             QueryTimeout
                         )

                       : new DNSServerConfig(
                             domainName!,
                             RemotePort ?? IPPort.DNS,
                             DNSTransport.TCP,
                             QueryTimeout
                         );

        }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a new DNS TCP client for the given DNS server.
        /// </summary>
        /// <param name="IPAddress">The DNS server to query.</param>
        public DNSTCPClient(IPAddress                       IPAddress,
                            IPPort?                          Port                     = null,
                            I18NString?                      Description              = null,
                            Boolean?                         RecursionDesired         = null,
                            TimeSpan?                        QueryTimeout             = null,

                            IPVersionPreference?             PreferIPv4               = null,
                            TimeSpan?                        ConnectTimeout           = null,
                            TimeSpan?                        ReceiveTimeout           = null,
                            TimeSpan?                        SendTimeout              = null,
                            TransmissionRetryDelayDelegate?  TransmissionRetryDelay   = null,
                            UInt16?                          MaxNumberOfRetries       = null,
                            UInt32?                          BufferSize               = null,
                            ILoggerFactory?                  LoggerFactory            = null)

            : base(IPAddress,
                   Port ?? IPPort.DNS,
                   Description,

                   PreferIPv4,
                   ConnectTimeout,
                   ReceiveTimeout,
                   SendTimeout,
                   TransmissionRetryDelay,
                   MaxNumberOfRetries,
                   BufferSize ?? 4096,
                   LoggerFactory: LoggerFactory)

        {

            this.RecursionDesired  = RecursionDesired ?? true;
            this.QueryTimeout      = QueryTimeout     ?? TimeSpan.FromSeconds(23.5);
            this.logger            = (LoggerFactory ?? NullLoggerFactory.Instance).CreateLogger<DNSTCPClient>();
            this.dso               = NewDSO();
            this.pipeline          = dso.Pipeline;
            this.keepalive         = new DNSKeepalivePolicy(tcpStreamLock, CloseConnectionOf, () => pipeline.Outstanding == 0);

        }

        #endregion


        #region EstablishDSOAsync(InactivityTimeout = null, KeepaliveInterval = null, CancellationToken = default)

        /// <summary>
        /// Establish a DNS Stateful Operations session (RFC 8490) on this
        /// client's connection - connecting, if there is none - by sending a
        /// Keepalive that asks for the given session timeouts.
        /// </summary>
        /// <param name="InactivityTimeout">The inactivity timeout to ask for; 15 seconds by default (§6.2), <see cref="Timeout.InfiniteTimeSpan"/> for infinity. The server decides.</param>
        /// <param name="KeepaliveInterval">The keepalive interval to ask for; 15 seconds by default, <see cref="Timeout.InfiniteTimeSpan"/> for infinity. The server decides.</param>
        /// <param name="CancellationToken">Stops the wait, not the attempt: the server's answer still decides the session.</param>
        /// <remarks>
        /// See <see cref="DNSTLSClient.EstablishDSOAsync"/>: the two behave alike.
        /// </remarks>
        public Task<DSOEstablishment> EstablishDSOAsync(TimeSpan?          InactivityTimeout   = null,
                                                        TimeSpan?          KeepaliveInterval   = null,
                                                        CancellationToken  CancellationToken   = default)
        {

            ObjectDisposedException.ThrowIf(disposed, this);

            return dso.EstablishAsync(InactivityTimeout ?? TimeSpan.FromSeconds(15),
                                      KeepaliveInterval ?? TimeSpan.FromSeconds(15),
                                      CancellationToken);

        }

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

            #region Initial checks

            var resourceRecordTypes = ResourceRecordTypes.Distinct().ToList();

            if (resourceRecordTypes.Count == 0)
                resourceRecordTypes = [ DNSResourceRecordTypes.Any ];

            #endregion

            #region More than one record type is more than one query

            // RFC 9619 §4: "A DNS message with OPCODE = 0 MUST NOT include a
            // QDCOUNT parameter whose value is greater than 1." This used to make
            // one message of every type it was given, which a server following
            // the RFC answers with FORMERR for all of them. See OneQuestionPerQuery.
            if (resourceRecordTypes.Count > 1)
                return await OneQuestionPerQuery.AskEachTypeAsync(
                                 resourceRecordTypes,
                                 resourceRecordType => Query(
                                                           DNSServiceName,
                                                           [ resourceRecordType ],
                                                           Timeout,
                                                           RecursionDesired,
                                                           ForceUpdate,
                                                           CancellationToken
                                                       ),
                                 Timeout
                             ).ConfigureAwait(false);

            #endregion


            // RFC 8490 §7.1.2 - see DNSTLSClient.
            var ednsOptions           = EDNSOptions.ToArray();
            var carriesEDNSKeepalive  = ednsOptions.OfType<EDNSKeepaliveOption>().Any();
            var withoutEDNSKeepalive  = carriesEDNSKeepalive && dso.SuppressesEDNSKeepalive(Volatile.Read(ref connection));

            DNSPacket  dnsQuery  = null!;
            Byte[]     data      = null!;

            void Prepare()
            {

                var options = withoutEDNSKeepalive
                                  ? ednsOptions.Where(option => option is not EDNSKeepaliveOption).ToArray()
                                  : ednsOptions;

                dnsQuery = DNSPacket.Query(
                               DNSServiceName,
                               UDPPayloadSize,
                               RecursionDesired ?? this.RecursionDesired ?? true,
                               this.DnssecOK,
                               options.Length > 0 ? options : null,
                               [.. resourceRecordTypes]
                           );

                using (var ms = new MemoryStream())
                {
                    ms.WriteByte(0);
                    ms.WriteByte(0);
                    dnsQuery.Serialize(ms, false, []);
                    data = ms.ToArray();
                }

                var dataLength  = data.Length - 2;
                data[0] = (Byte) (dataLength >> 8);
                data[1] = (Byte) (dataLength & 0xFF);

            }

            Prepare();

            #region TCP (pipelined on one connection, auto-reconnect on broken connection)

            ObjectDisposedException.ThrowIf(disposed, this);

            var effectiveTimeout = Timeout ?? QueryTimeout;
            var asked            = Stopwatch.GetTimestamp();

            // The deadline runs from here, the wait for the connection included.
            // It used to be set once the lock was held, and since one connection
            // serves one query at a time, a query for two types - two queries
            // since RFC 9619 - spent one deadline waiting before the second began
            // its own: 2.0 s for a 1 s timeout against a server that never answered.
            //
            // The client's token is in it for the same wait. Disposing the client
            // cancels it, and a query queued behind another then stops waiting
            // rather than waiting for a lock nobody is going to hand over.
            //
            // LiveClient..., not ??= - see DNSHTTPSClient for what a spent token
            // source costs here.
            //
            // Held on to, and asked below in place of the field, which is what
            // it used to be. The field is not this query's: a reconnect in the
            // middle of a dispose asked LiveClientCancellationTokenSource, found
            // the cancelled source and put a fresh one in its place - and the
            // query, reading the field, saw nothing cancelled and reported a
            // timeout, 69 ms into a 6 s deadline.
            var clientLifetime = LiveClientCancellationTokenSource.Token;

            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(
                                     clientLifetime,
                                     CancellationToken
                                 );
            deadline.CancelAfter(effectiveTimeout);

            try
            {

                // Asked at most twice: a connection that breaks under a query - the
                // server gone between two queries, a reset - gets one more try on
                // a new one, as it always has.
                for (var attempt = 1; ; attempt++)
                {

                    DNSStreamPipeline.Exchange exchange;

                    // RFC 7766 §6.2.1.1: "When a DNS client sends multiple queries
                    // to a server, it SHOULD NOT wait for an outstanding reply
                    // before sending the next query." The lock is held to connect
                    // and to write this query, and no longer: the answer is waited
                    // for below, with the next query free to be written meanwhile.
                    await tcpStreamLock.WaitAsync(deadline.Token).
                                        ConfigureAwait(false);

                    try
                    {

                        // RFC 7828 §3.2.2: after a TIMEOUT of 0 the client "SHOULD
                        // send no more queries on that connection and initiate
                        // closing the connection as soon as it has received all
                        // outstanding responses". DNSKeepalivePolicy marks the
                        // connection, and closes it itself only when nothing is
                        // outstanding and this lock is free.
                        // RFC 8490 §6.6.3: no connecting before a Retry Delay
                        // has passed - see DNSTLSClient.
                        if (dso.Bars(out var notBefore))
                            return RetryDelayed(dnsQuery, effectiveTimeout, Stopwatch.GetElapsedTime(asked), notBefore);

                        if (keepalive.ClosesWhenDrained(Volatile.Read(ref connection)))
                        {
                            await pipeline.Drained.WaitAsync(deadline.Token).ConfigureAwait(false);
                            await CloseConnection().ConfigureAwait(false);
                        }

                        // Counted before the connection is made: a query still
                        // reading the old one must not take the new one for its
                        // own, nor close it on its way out, nor apply to it what
                        // the old one's answers say about keepalive. And named by
                        // its number and its TcpClient at once, once it is made:
                        // a reader closes the connection it asks for by number,
                        // and without this lock - see opened.
                        if (!IsConnected || tcpClient is null)
                        {

                            var number = Interlocked.Increment(ref connection);

                            keepalive.Connected(number);

                            var connectionResult = await ReconnectAsync(deadline.Token).
                                                             ConfigureAwait(false);

                            // Ended by this query's deadline, it is a timeout - see DNSTLSClient.
                            if (connectionResult.IsFailure)
                                deadline.Token.ThrowIfCancellationRequested();

                            Volatile.Write(ref opened, tcpClient is TcpClient made
                                                           ? new Opened(number, made)
                                                           : null);

                        }

                        if (carriesEDNSKeepalive &&
                            dso.SuppressesEDNSKeepalive(Volatile.Read(ref connection)) != withoutEDNSKeepalive)
                        {
                            withoutEDNSKeepalive = !withoutEDNSKeepalive;
                            Prepare();
                        }

                        var tcpStream  = tcpClient!.GetStream();
                        var sent       = Stopwatch.GetTimestamp();

                        exchange       = pipeline.Register(
                                             dnsQuery.TransactionId,
                                             Volatile.Read(ref connection),
                                             message => Task.FromResult(Accept(message, dnsQuery, effectiveTimeout, sent))
                                         );

                        try
                        {
                            await tcpStream.WriteAsync(data, deadline.Token).ConfigureAwait(false);
                            await tcpStream.FlushAsync(deadline.Token).      ConfigureAwait(false);
                            dso.Sent(exchange.Connection);
                        }
                        // Not when the client is being disposed: DisposeAsync closes the
                        // connection, the write fails for that reason, and a reconnect then
                        // brought back what was being taken down.
                        catch (IOException) when (!disposed && attempt == 1)
                        {
                            pipeline.Withdraw(exchange);
                            await CloseConnection().ConfigureAwait(false);
                            continue;
                        }
                        catch
                        {
                            pipeline.Withdraw(exchange);
                            throw;
                        }

                    }
                    finally
                    {
                        tcpStreamLock.Release();
                    }

                    var (ending, answer) = await pipeline.AwaitAsync(
                                                     exchange,
                                                     StreamOf,
                                                     CloseConnectionOf,
                                                     dso.OnAnswerAsync,
                                                     deadline.Token
                                                 ).ConfigureAwait(false);

                    if (ending == DNSStreamPipeline.Ending.Answered)
                        return answer!;

                    if (ending == DNSStreamPipeline.Ending.Broken && attempt == 1 && !disposed)
                        continue;

                    return DNSInfo.Failed(
                               OriginOf(effectiveTimeout),
                               dnsQuery.TransactionId,
                               effectiveTimeout,
                               Stopwatch.GetElapsedTime(asked)
                           );

                }

            }
            catch (Exception e) when (disposed && !CancellationToken.IsCancellationRequested)
            {

                // The client was disposed under the query, and whatever that came
                // out as - a cancelled read, a socket closed in the middle of one,
                // a stream torn down - it is one event with one answer.
                logger.LogWarning(
                    e,
                    "DNS TCP query to {RemoteIPAddress}:{RemotePort} was cancelled by the client - it did not time out",
                    RemoteIPAddress,
                    RemotePort
                );

                return DNSInfo.Failed(
                           OriginOf(),
                           dnsQuery.TransactionId,
                           effectiveTimeout,
                           Stopwatch.GetElapsedTime(asked)
                       );

            }
            catch (OperationCanceledException ocx) when (!CancellationToken.IsCancellationRequested)
            {

                // A cancellation from elsewhere is not a timeout - see
                // DNSHTTPSClient for what calling it one silently cost.
                if (clientLifetime.IsCancellationRequested)
                {

                    logger.LogWarning(
                        ocx,
                        "DNS TCP query to {RemoteIPAddress}:{RemotePort} was cancelled by the client - it did not time out",
                        RemoteIPAddress,
                        RemotePort
                    );

                    return DNSInfo.Failed(
                               OriginOf(),
                               dnsQuery.TransactionId,
                               effectiveTimeout,
                               Stopwatch.GetElapsedTime(asked)
                           );

                }

                logger.LogWarning(
                    "DNS TCP query to {RemoteIPAddress}:{RemotePort} timed out after {Timeout}s",
                    RemoteIPAddress,
                    RemotePort,
                    effectiveTimeout.TotalSeconds
                );

                return DNSInfo.TimedOut(
                           OriginOf(),
                           dnsQuery.TransactionId,
                           effectiveTimeout
                       );

            }
            catch (SocketException se)
            {

                await Log($"DNS TCP query to {RemoteIPAddress}:{RemotePort} socket error: {se.SocketErrorCode} — {se.Message}").ConfigureAwait(false);

                return DNSInfo.Failed(
                           OriginOf(),
                           dnsQuery.TransactionId,
                           effectiveTimeout,
                           Stopwatch.GetElapsedTime(asked)
                       );

            }
            catch (OperationCanceledException)
            {

                // External cancellation (race-cancel or caller-initiated).
                // Silent return — not a real failure.
                return DNSInfo.Failed(
                           OriginOf(),
                           dnsQuery.TransactionId,
                           effectiveTimeout,
                           Stopwatch.GetElapsedTime(asked)
                       );

            }
            catch (Exception ex)
            {

                await Log($"DNS TCP query to {RemoteIPAddress}:{RemotePort} failed: [{ex.GetType().Name}] {ex.Message}").ConfigureAwait(false);

                return DNSInfo.Failed(
                           OriginOf(),
                           dnsQuery.TransactionId,
                           effectiveTimeout,
                           Stopwatch.GetElapsedTime(asked)
                       );

            }
            #endregion

        }

        #endregion

        #region (private) Accept(Message, Query, Timeout, Sent)

        /// <summary>
        /// The query's answer, or null when the message is not it.
        /// </summary>
        private DNSInfo? Accept(Byte[]     Message,
                                DNSPacket  Query,
                                TimeSpan   Timeout,
                                Int64      Sent)
        {

            var response = DNSInfo.ReadResponse(
                               OriginOf(Timeout),
                               Query.TransactionId,
                               Query.Questions,
                               new MemoryStream(Message),
                               Timeout,
                               Stopwatch.GetElapsedTime(Sent)
                           );

            // Not ours - RFC 7766 §7's other half, the matching rule, said so.
            return response.IsValid
                       ? response
                       : null;

        }

        #endregion

        #region (private) StreamOf(Connection) / CloseConnectionOf(Connection)

        /// <summary>
        /// The stream of the given connection, or null when that connection is
        /// no longer this client's.
        /// </summary>
        private Stream? StreamOf(Int32 Connection)
        {

            var current = Volatile.Read(ref opened);

            if (Connection != Volatile.Read(ref connection) || current is null || current.Number != Connection)
                return null;

            try
            {
                return current.Client.Connected
                           ? current.Client.GetStream()
                           : null;
            }
            catch (Exception e) when (e is InvalidOperationException or ObjectDisposedException)
            {
                return null;
            }

        }

        /// <summary>
        /// Close the given connection, and nothing else: its own TcpClient, not
        /// whatever the field holds by now.
        /// </summary>
        /// <remarks>
        /// The field is emptied only if it still holds that TcpClient, so that the
        /// next query opens a new connection. What else the base class's
        /// CloseConnection() resets - the end points, the connection's token - is
        /// reset again by the next connect. Reset here, without the stream lock,
        /// it could only land on that connect.
        /// </remarks>
        private Task CloseConnectionOf(Int32 Connection)
        {

            var current = Volatile.Read(ref opened);

            if (current is null || current.Number != Connection)
                return Task.CompletedTask;

            Interlocked.CompareExchange(ref tcpClient, null, current.Client);

            try { current.Client.Close();   } catch { }
            try { current.Client.Dispose(); } catch { }

            return Task.CompletedTask;

        }

        #endregion


        #region (private) NewDSO()

        /// <summary>
        /// The DSO half of this client, lent what only the client has.
        /// </summary>
        private DNSStreamDSO NewDSO()

            => new (WriteDSOAsync,
                    StreamOf,
                    CloseConnectionOf,
                    CloseGracefullyOf,
                    AbortConnectionOf,
                    (connection, answer) => keepalive.ApplyAsync(connection, answer),
                    connection           => keepalive.StandAsideFor(connection),
                    ()                   => 0,
                    logger,
                    ()                   => $"{RemoteIPAddress}:{RemotePort}");

        #endregion

        #region (private) WriteDSOAsync(Message, Connect, CancellationToken)

        /// <summary>
        /// Write a DSO message under the stream lock, on the connection held
        /// then, connecting first if asked to and there is none - see DNSTLSClient.
        /// </summary>
        private async Task<(Int32 Connection, Boolean Written)?> WriteDSOAsync(Func<Int32, Byte[]?>  Message,
                                                                              Boolean               Connect,
                                                                              CancellationToken     CancellationToken)
        {

            await tcpStreamLock.WaitAsync(CancellationToken).ConfigureAwait(false);

            try
            {

                if (disposed)
                    return null;

                if (Connect)
                {

                    if (keepalive.ClosesWhenDrained(Volatile.Read(ref connection)))
                    {
                        await pipeline.Drained.WaitAsync(CancellationToken).ConfigureAwait(false);
                        await CloseConnection().ConfigureAwait(false);
                    }

                    if (!IsConnected || tcpClient is null)
                    {

                        var number = Interlocked.Increment(ref connection);

                        keepalive.Connected(number);

                        await ReconnectAsync(CancellationToken).ConfigureAwait(false);

                        Volatile.Write(ref opened, tcpClient is TcpClient made
                                                       ? new Opened(number, made)
                                                       : null);

                    }

                }

                var current = Volatile.Read(ref opened);

                if (current is null || current.Number != Volatile.Read(ref connection) || !IsConnected)
                    return null;

                var message = Message(current.Number);

                if (message is null)
                    return (current.Number, false);

                var framed = new Byte[message.Length + 2];
                framed[0] = (Byte) (message.Length >> 8);
                framed[1] = (Byte) (message.Length & 0xFF);
                Buffer.BlockCopy(message, 0, framed, 2, message.Length);

                var stream = current.Client.GetStream();

                await stream.WriteAsync(framed, CancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(CancellationToken).      ConfigureAwait(false);

                return (current.Number, true);

            }
            catch (Exception e) when (e is IOException or ObjectDisposedException or InvalidOperationException or SocketException)
            {
                return null;
            }
            finally
            {
                tcpStreamLock.Release();
            }

        }

        #endregion

        #region (private) CloseGracefullyOf(Connection, StillWanted, LockWait)

        /// <summary>
        /// Close the given connection gracefully (RFC 8490 §5.3): a TCP FIN,
        /// under the stream lock - see DNSTLSClient.
        /// </summary>
        private async Task<Boolean> CloseGracefullyOf(Int32          Connection,
                                                      Func<Boolean>  StillWanted,
                                                      TimeSpan       LockWait)
        {

            if (!await tcpStreamLock.WaitAsync(LockWait).ConfigureAwait(false))
                return false;

            try
            {

                var current = Volatile.Read(ref opened);

                // Gone already.
                if (current is null || current.Number != Connection)
                    return true;

                if (!StillWanted())
                    return false;

                Interlocked.CompareExchange(ref tcpClient, null, current.Client);

                try { current.Client.Client.Shutdown(SocketShutdown.Send); } catch { }
                try { current.Client.Close();   } catch { }
                try { current.Client.Dispose(); } catch { }

                return true;

            }
            finally
            {
                tcpStreamLock.Release();
            }

        }

        #endregion

        #region (private) AbortConnectionOf(Connection)

        /// <summary>
        /// Forcibly abort the given connection: a TCP RST, by closing with a
        /// linger time of zero (RFC 8490 §5.3).
        /// </summary>
        private void AbortConnectionOf(Int32 Connection)
        {

            var current = Volatile.Read(ref opened);

            if (current is null || current.Number != Connection)
                return;

            Interlocked.CompareExchange(ref tcpClient, null, current.Client);

            // The socket itself, not the TcpClient: closing that closes its
            // NetworkStream first, which shuts the socket down - a FIN - before
            // the linger time of zero can turn the close into a RST.
            try
            {
                var socket = current.Client.Client;
                socket.LingerState = new LingerOption(true, 0);
                socket.Dispose();
            }
            catch
            { }

            try { current.Client.Dispose(); } catch { }

        }

        #endregion

        #region (private) RetryDelayed(Query, Timeout, Runtime, NotBefore)

        /// <summary>
        /// The answer to a query asked while a DSO Retry Delay keeps the client
        /// away from the server.
        /// </summary>
        private DNSInfo RetryDelayed(DNSPacket       Query,
                                     TimeSpan        Timeout,
                                     TimeSpan        Runtime,
                                     DateTimeOffset  NotBefore)
        {

            logger.LogWarning(
                "DNS TCP query to {RemoteIPAddress}:{RemotePort} not sent: the server asked for a DSO Retry Delay until {NotBefore}",
                RemoteIPAddress,
                RemotePort,
                NotBefore
            );

            return DNSInfo.Failed(
                       OriginOf(),
                       Query.TransactionId,
                       Timeout,
                       Runtime
                   );

        }

        #endregion


        #region Google DNS

        /// <summary>
        /// Randomly select one of the Google DNS servers.
        /// </summary>
        /// <remarks>
        /// IPv6 seems to be broken sometimes!
        /// </remarks>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static DNSTCPClient Google_Random(Boolean?         RecursionDesired = null,
                                                 TimeSpan?        QueryTimeout     = null,
                                                 ILoggerFactory?  LoggerFactory    = null)
        {
            var all = Google_All(RecursionDesired, QueryTimeout, LoggerFactory).ToList();
            return all[Random.Shared.Next(all.Count)];
        }

        /// <summary>
        /// Randomly select one of the Google IPv4 DNS servers.
        /// </summary>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static DNSTCPClient Google_Random_IPv4(Boolean?         RecursionDesired = null,
                                                      TimeSpan?        QueryTimeout     = null,
                                                      ILoggerFactory?  LoggerFactory    = null)
        {
            var all = Google_All_IPv4(RecursionDesired, QueryTimeout, LoggerFactory).ToList();
            return all[Random.Shared.Next(all.Count)];
        }

        /// <summary>
        /// Randomly select one of the Google IPv6 DNS servers.
        /// </summary>
        /// <remarks>
        /// IPv6 seems to be broken sometimes!
        /// </remarks>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static DNSTCPClient Google_Random_IPv6(Boolean?         RecursionDesired = null,
                                                      TimeSpan?        QueryTimeout     = null,
                                                      ILoggerFactory?  LoggerFactory    = null)
        {
            var all = Google_All_IPv6(RecursionDesired, QueryTimeout, LoggerFactory).ToList();
            return all[Random.Shared.Next(all.Count)];
        }


        /// <summary>
        /// All Google DNS servers.
        /// </summary>
        /// <remarks>
        /// IPv6 seems to be broken sometimes!
        /// </remarks>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static IEnumerable<DNSTCPClient> Google_All(Boolean?         RecursionDesired = null,
                                                           TimeSpan?        QueryTimeout     = null,
                                                           ILoggerFactory?  LoggerFactory    = null)

            => [
                   Google_IPv4_1(RecursionDesired, QueryTimeout, LoggerFactory),
                   Google_IPv4_2(RecursionDesired, QueryTimeout, LoggerFactory),
                   Google_IPv6_1(RecursionDesired, QueryTimeout, LoggerFactory),
                   Google_IPv6_2(RecursionDesired, QueryTimeout, LoggerFactory)
               ];

        /// <summary>
        /// All Google IPv4 DNS servers.
        /// </summary>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static IEnumerable<DNSTCPClient> Google_All_IPv4(Boolean?         RecursionDesired = null,
                                                                TimeSpan?        QueryTimeout     = null,
                                                                ILoggerFactory?  LoggerFactory    = null)

            => [
                   Google_IPv4_1(RecursionDesired, QueryTimeout, LoggerFactory),
                   Google_IPv4_2(RecursionDesired, QueryTimeout, LoggerFactory)
               ];

        /// <summary>
        /// All Google IPv6 DNS servers.
        /// </summary>
        /// <remarks>
        /// IPv6 seems to be broken sometimes!
        /// </remarks>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static IEnumerable<DNSTCPClient> Google_All_IPv6(Boolean?         RecursionDesired = null,
                                                                TimeSpan?        QueryTimeout     = null,
                                                                ILoggerFactory?  LoggerFactory    = null)

            => [
                   Google_IPv6_1(RecursionDesired, QueryTimeout, LoggerFactory),
                   Google_IPv6_2(RecursionDesired, QueryTimeout, LoggerFactory)
               ];


        /// <summary>
        /// Google DNS server 8.8.8.8
        /// </summary>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static DNSTCPClient Google_IPv4_1(Boolean?         RecursionDesired = null,
                                                 TimeSpan?        QueryTimeout     = null,
                                                 ILoggerFactory?  LoggerFactory    = null)

            => new (
                   IPv4Address.Parse("8.8.8.8"),
                   IPPort.DNS,
                   I18NString.Create("Google (8.8.8.8)"),
                   RecursionDesired,
                   QueryTimeout,
                   LoggerFactory: LoggerFactory
               );

        /// <summary>
        /// Google DNS server 8.8.4.4
        /// </summary>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static DNSTCPClient Google_IPv4_2(Boolean?         RecursionDesired = null,
                                                 TimeSpan?        QueryTimeout     = null,
                                                 ILoggerFactory?  LoggerFactory    = null)

            => new (
                   IPv4Address.Parse("8.8.4.4"),
                   IPPort.DNS,
                   I18NString.Create("Google (8.8.4.4)"),
                   RecursionDesired,
                   QueryTimeout,
                   LoggerFactory: LoggerFactory
               );


        /// <summary>
        /// Google DNS server 2001:4860:4860::8888
        /// </summary>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static DNSTCPClient Google_IPv6_1(Boolean?         RecursionDesired = null,
                                                 TimeSpan?        QueryTimeout     = null,
                                                 ILoggerFactory?  LoggerFactory    = null)

            => new (
                   IPv6Address.Parse("2001:4860:4860::8888"),
                   IPPort.DNS,
                   I18NString.Create("Google (2001:4860:4860::8888)"),
                   RecursionDesired,
                   QueryTimeout,
                   LoggerFactory: LoggerFactory
               );

        /// <summary>
        /// Google DNS server 2001:4860:4860::8844
        /// </summary>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static DNSTCPClient Google_IPv6_2(Boolean?         RecursionDesired = null,
                                                 TimeSpan?        QueryTimeout     = null,
                                                 ILoggerFactory?  LoggerFactory    = null)

            => new (
                   IPv6Address.Parse("2001:4860:4860::8844"),
                   IPPort.DNS,
                   I18NString.Create("Google (2001:4860:4860::8844)"),
                   RecursionDesired,
                   QueryTimeout,
                   LoggerFactory: LoggerFactory
               );

        #endregion

        #region Cloudflare DNS

        /// <summary>
        /// Randomly select one of the Cloudflare DNS servers.
        /// </summary>
        /// <remarks>
        /// IPv6 seems to be broken sometimes!
        /// </remarks>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static DNSTCPClient Cloudflare_Random(Boolean?         RecursionDesired = null,
                                                     TimeSpan?        QueryTimeout     = null,
                                                     ILoggerFactory?  LoggerFactory    = null)
        {
            var all = Cloudflare_All(RecursionDesired, QueryTimeout, LoggerFactory).ToList();
            return all[Random.Shared.Next(all.Count)];
        }

        /// <summary>
        /// Randomly select one of the Cloudflare IPv4 DNS servers.
        /// </summary>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static DNSTCPClient Cloudflare_Random_IPv4(Boolean?         RecursionDesired = null,
                                                          TimeSpan?        QueryTimeout     = null,
                                                          ILoggerFactory?  LoggerFactory    = null)
        {
            var all = Cloudflare_All_IPv4(RecursionDesired, QueryTimeout, LoggerFactory).ToList();
            return all[Random.Shared.Next(all.Count)];
        }

        /// <summary>
        /// Randomly select one of the Cloudflare IPv6 DNS servers.
        /// </summary>
        /// <remarks>
        /// IPv6 seems to be broken sometimes!
        /// </remarks>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static DNSTCPClient Cloudflare_Random_IPv6(Boolean?         RecursionDesired = null,
                                                          TimeSpan?        QueryTimeout     = null,
                                                          ILoggerFactory?  LoggerFactory    = null)
        {
            var all = Cloudflare_All_IPv6(RecursionDesired, QueryTimeout, LoggerFactory).ToList();
            return all[Random.Shared.Next(all.Count)];
        }


        /// <summary>
        /// All Cloudflare DNS servers.
        /// </summary>
        /// <remarks>
        /// IPv6 seems to be broken sometimes!
        /// </remarks>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static IEnumerable<DNSTCPClient> Cloudflare_All(Boolean?         RecursionDesired = null,
                                                               TimeSpan?        QueryTimeout     = null,
                                                               ILoggerFactory?  LoggerFactory    = null)

            => [
                   Cloudflare_IPv4_1(RecursionDesired, QueryTimeout, LoggerFactory),
                   Cloudflare_IPv4_2(RecursionDesired, QueryTimeout, LoggerFactory),
                   Cloudflare_IPv4_3(RecursionDesired, QueryTimeout, LoggerFactory),
                   Cloudflare_IPv4_4(RecursionDesired, QueryTimeout, LoggerFactory),
                   Cloudflare_IPv6_1(RecursionDesired, QueryTimeout, LoggerFactory),
                   Cloudflare_IPv6_2(RecursionDesired, QueryTimeout, LoggerFactory),
                   Cloudflare_IPv6_3(RecursionDesired, QueryTimeout, LoggerFactory),
                   Cloudflare_IPv6_4(RecursionDesired, QueryTimeout, LoggerFactory)
               ];

        /// <summary>
        /// All Cloudflare IPv4 DNS servers.
        /// </summary>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static IEnumerable<DNSTCPClient> Cloudflare_All_IPv4(Boolean?         RecursionDesired = null,
                                                                    TimeSpan?        QueryTimeout     = null,
                                                                    ILoggerFactory?  LoggerFactory    = null)

            => [
                   Cloudflare_IPv4_1(RecursionDesired, QueryTimeout, LoggerFactory),
                   Cloudflare_IPv4_2(RecursionDesired, QueryTimeout, LoggerFactory),
                   Cloudflare_IPv4_3(RecursionDesired, QueryTimeout, LoggerFactory),
                   Cloudflare_IPv4_4(RecursionDesired, QueryTimeout, LoggerFactory),
               ];

        /// <summary>
        /// All Cloudflare IPv6 DNS servers.
        /// </summary>
        /// <remarks>
        /// IPv6 seems to be broken sometimes!
        /// </remarks>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static IEnumerable<DNSTCPClient> Cloudflare_All_IPv6(Boolean?         RecursionDesired = null,
                                                                    TimeSpan?        QueryTimeout     = null,
                                                                    ILoggerFactory?  LoggerFactory    = null)

            => [
                   Cloudflare_IPv6_1(RecursionDesired, QueryTimeout, LoggerFactory),
                   Cloudflare_IPv6_2(RecursionDesired, QueryTimeout, LoggerFactory),
                   Cloudflare_IPv6_3(RecursionDesired, QueryTimeout, LoggerFactory),
                   Cloudflare_IPv6_4(RecursionDesired, QueryTimeout, LoggerFactory)
               ];


        /// <summary>
        /// Cloudflare DNS server 1.1.1.1
        /// </summary>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static DNSTCPClient Cloudflare_IPv4_1(Boolean?         RecursionDesired = null,
                                                     TimeSpan?        QueryTimeout     = null,
                                                     ILoggerFactory?  LoggerFactory    = null)

            => new (
                   IPv4Address.Parse("1.1.1.1"),
                   IPPort.DNS,
                   I18NString.Create("Cloudflare (1.1.1.1)"),
                   RecursionDesired,
                   QueryTimeout,
                   LoggerFactory: LoggerFactory
               );

        /// <summary>
        /// Cloudflare DNS server 1.0.0.1
        /// </summary>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static DNSTCPClient Cloudflare_IPv4_2(Boolean?         RecursionDesired = null,
                                                     TimeSpan?        QueryTimeout     = null,
                                                     ILoggerFactory?  LoggerFactory    = null)

            => new (
                   IPv4Address.Parse("1.0.0.1"),
                   IPPort.DNS,
                   I18NString.Create("Cloudflare (1.0.0.1)"),
                   RecursionDesired,
                   QueryTimeout,
                   LoggerFactory: LoggerFactory
               );

        /// <summary>
        /// Cloudflare DNS server 162.159.36.1
        /// </summary>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static DNSTCPClient Cloudflare_IPv4_3(Boolean?         RecursionDesired = null,
                                                     TimeSpan?        QueryTimeout     = null,
                                                     ILoggerFactory?  LoggerFactory    = null)

            => new (
                   IPv4Address.Parse("162.159.36.1"),
                   IPPort.DNS,
                   I18NString.Create("Cloudflare (162.159.36.1)"),
                   RecursionDesired,
                   QueryTimeout,
                   LoggerFactory: LoggerFactory
               );

        /// <summary>
        /// Cloudflare DNS server 162.159.46.1
        /// </summary>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static DNSTCPClient Cloudflare_IPv4_4(Boolean?         RecursionDesired = null,
                                                     TimeSpan?        QueryTimeout     = null,
                                                     ILoggerFactory?  LoggerFactory    = null)

            => new (
                   IPv4Address.Parse("162.159.46.1"),
                   IPPort.DNS,
                   I18NString.Create("Cloudflare (162.159.46.1)"),
                   RecursionDesired,
                   QueryTimeout,
                   LoggerFactory: LoggerFactory
               );


        /// <summary>
        /// Cloudflare DNS server 2606:4700:4700::1001
        /// </summary>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static DNSTCPClient Cloudflare_IPv6_1(Boolean?         RecursionDesired = null,
                                                     TimeSpan?        QueryTimeout     = null,
                                                     ILoggerFactory?  LoggerFactory    = null)

            => new (
                   IPv6Address.Parse("2606:4700:4700::1001"),
                   IPPort.DNS,
                   I18NString.Create("Cloudflare (2606:4700:4700::1001)"),
                   RecursionDesired,
                   QueryTimeout,
                   LoggerFactory: LoggerFactory
               );

        /// <summary>
        /// Cloudflare DNS server 2606:4700:4700::1111
        /// </summary>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static DNSTCPClient Cloudflare_IPv6_2(Boolean?         RecursionDesired = null,
                                                     TimeSpan?        QueryTimeout     = null,
                                                     ILoggerFactory?  LoggerFactory    = null)

            => new (
                   IPv6Address.Parse("2606:4700:4700::1111"),
                   IPPort.DNS,
                   I18NString.Create("Cloudflare (2606:4700:4700::1111)"),
                   RecursionDesired,
                   QueryTimeout,
                   LoggerFactory: LoggerFactory
               );

        /// <summary>
        /// Cloudflare DNS server 2606:4700:4700::0064
        /// </summary>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static DNSTCPClient Cloudflare_IPv6_3(Boolean?         RecursionDesired = null,
                                                     TimeSpan?        QueryTimeout     = null,
                                                     ILoggerFactory?  LoggerFactory    = null)

            => new (
                   IPv6Address.Parse("2606:4700:4700::0064"),
                   IPPort.DNS,
                   I18NString.Create("Cloudflare (2606:4700:4700::0064)"),
                   RecursionDesired,
                   QueryTimeout,
                   LoggerFactory: LoggerFactory
               );

        /// <summary>
        /// Cloudflare DNS server 2606:4700:4700::6400
        /// </summary>
        /// <param name="RecursionDesired">Whether DNS recursion is desired. Default is true.</param>
        /// <param name="QueryTimeout">The optional DNS query timeout. Default is 23.5 seconds.</param>
        public static DNSTCPClient Cloudflare_IPv6_4(Boolean?         RecursionDesired = null,
                                                     TimeSpan?        QueryTimeout     = null,
                                                     ILoggerFactory?  LoggerFactory    = null)

            => new (
                   IPv6Address.Parse("2606:4700:4700::6400"),
                   IPPort.DNS,
                   I18NString.Create("Cloudflare (2606:4700:4700::6400)"),
                   RecursionDesired,
                   QueryTimeout,
                   LoggerFactory: LoggerFactory
               );

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this object.
        /// </summary>
        public override String ToString()

            => $"Using DNS server: {RemoteIPAddress}:{RemotePort}";

        #endregion


        public override async ValueTask DisposeAsync()
        {

            disposed = true;

            keepalive.Dispose();
            dso.Dispose();

            // The lock is not disposed, and that is deliberate. A query in flight
            // holds it, and the cancellation in base.DisposeAsync is what ends
            // that query - which then releases the lock on its way out. Disposed
            // underneath it, the release threw ObjectDisposedException out of a
            // query that had a perfectly good answer to give: the client went
            // away. A SemaphoreSlim whose wait handle nobody asked for holds
            // nothing that needs freeing.
            await base.DisposeAsync().ConfigureAwait(false);

        }


    }

}
