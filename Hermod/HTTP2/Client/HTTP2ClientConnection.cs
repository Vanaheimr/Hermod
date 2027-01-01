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
using System.Net.Security;
using System.Buffers.Binary;
using System.Threading.Channels;
using System.Security.Cryptography;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP2
{

    /// <summary>
    /// The client-side counterpart of <see cref="HTTP2Connection"/> — the same
    /// framing/HPACK/flow-control machinery driven from the *client* role
    /// (RFC 9113):
    ///
    ///   - it *sends* the connection preface (the magic octets + its own SETTINGS)
    ///     first, then reads the server's SETTINGS (the mirror of the server's
    ///     read-then-send order);
    ///   - it *allocates* client-initiated odd stream IDs
    ///     (<see cref="HTTP2StreamManager.CreateLocalStream"/>) instead of
    ///     accepting them;
    ///   - it sends requests (HEADERS [+ DATA]) and assembles responses
    ///     (HEADERS [+ DATA]) — the inverse of the server's request-assembly /
    ///     response-send paths.
    ///
    /// Everything below the role — frames, HPACK, the stream state machine, flow
    /// control — is the shared, direction-neutral code reused unchanged.
    /// </summary>
    public sealed class HTTP2ClientConnection
    {

        private static readonly Byte[] ConnectionPreface = Encoding.ASCII.GetBytes("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

        private readonly Stream              transportStream;

        /// <summary>
        /// Whether the connection closes <see cref="transportStream"/> when it
        /// ends (see <see cref="CloseTransportAsync"/>): true for a transport
        /// <see cref="HTTP2Client.ConnectAsync"/> made, which nobody else holds,
        /// false for one the caller passed in and still owns.
        /// </summary>
        private readonly Boolean             ownsTransport;

        /// <summary>
        /// Set once the transport is being closed, so that it is closed once.
        /// </summary>
        private Int32                        transportClosing;

        /// <summary>
        /// The frame read loop, once <see cref="StartAsync"/> started it. It ends
        /// with the connection, an owned transport closed, which is what
        /// <see cref="CloseAsync"/> waits for.
        /// </summary>
        private Task?                        runLoop;

        private readonly HTTP2Settings       localSettings    = new();

        /// <summary>
        /// What the server has stated, and our own defaults for what it has not —
        /// but for MAX_HEADER_LIST_SIZE, whose initial value is unlimited (RFC
        /// 9113, Section 6.5.2): a server that never states one is held to none
        /// of ours.
        /// </summary>
        private readonly HTTP2Settings       remoteSettings   = new() { MaxHeaderListSize = UInt32.MaxValue };
        private readonly HTTP2StreamManager  streamManager    = new(HTTP2Role.Client);
        private readonly HPACKDecoder        hpackDecoder     = new();
        private readonly HPACKEncoder        hpackEncoder     = new();

        /// <summary>
        /// The write lock and the buffer behind it: every frame goes out under
        /// its lock, and only the last of the writers waiting for it flushes.
        /// </summary>
        private readonly HTTP2FrameWriter    frameWriter;

        /// <summary>
        /// Serializes request *starts* — allocating the next odd stream ID,
        /// HPACK-encoding the header block (the encoder's dynamic table is stateful
        /// and shared), and writing the HEADERS frame — as one atomic step. RFC
        /// 9113, Section 5.1.1 requires new stream IDs to open in increasing order
        /// (a higher ID implicitly closes lower ones), so two concurrent requests
        /// must not interleave their opens.
        ///
        /// Taken through <see cref="EnterStartAsync"/> and let go of through
        /// <see cref="LeaveStartAsync"/>, which keep the starts in line for it
        /// from flushing one by one.
        /// </summary>
        private readonly SemaphoreSlim  requestStartLock = new(1, 1);

        /// <summary>
        /// The starts that hold <see cref="requestStartLock"/> or wait for it.
        /// While there are any, they hold one batch open on the frame writer.
        /// </summary>
        private Int32                   startsInLine;

        private readonly CancellationTokenSource connectionCts;
        private readonly CancellationToken       cancellationToken;

        /// <summary>
        /// Whether the transport is an authenticated TLS stream — false for
        /// cleartext h2c. Statements a server makes about its own identity (the
        /// RFC 8336 Origin Set) are only meaningful when it has one.
        /// </summary>
        private readonly bool                    isSecure;

        /// <summary>
        /// Answers 401 challenges (RFC 9110, Section 11). One per connection, since
        /// it carries the Digest nonce counter; created lazily so a connection
        /// without credentials never allocates one.
        /// </summary>
        private readonly Lazy<HTTPClientAuthenticator> authenticator;

        /// <summary>
        /// Guards the send-side flow-control windows (stream + connection): the
        /// DATA writer loop takes from them, the read loop adds to them.
        /// </summary>
        private readonly Lock flowLock = new();

        /// <summary>
        /// Completed (and replaced) whenever the DATA writer loop should look
        /// again for something to send: DATA was queued, or a send window grew.
        /// See <see cref="SignalWriterWakeup"/> and <see cref="DataWriterLoopAsync"/>.
        /// </summary>
        private TaskCompletionSource windowChanged = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>
        /// Handed out to a stream's <see cref="HTTP2Stream.LastServedSequence"/>
        /// each time the writer loop sends from it, for the round robin among
        /// streams of equal priority (see <see cref="HTTP2SendOrder.Compare"/>).
        /// </summary>
        private Int64 writerSequence;

        /// <summary>
        /// Guards the receive windows, the connection's and each stream's, and
        /// what is owed on them. The read loop counts DATA against them as it
        /// arrives, and a stream's window of a tunnel or a streamed response is
        /// given back as the application reads it, on the application's task
        /// (see <see cref="ReplenishConsumedAsync"/>). Never held across an
        /// <c>await</c>: the WINDOW_UPDATE goes out after it is released.
        /// </summary>
        private readonly Lock recvLock = new();

        /// <summary>
        /// Bytes received connection-wide since our last connection-level
        /// WINDOW_UPDATE (batched replenish). Guarded by <see cref="recvLock"/>.
        /// </summary>
        private long connectionPendingRecvUpdate;

        private readonly TaskCompletionSource settingsReceived = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>
        /// Completes when the connection has finished — the frame read loop exited,
        /// whether via a clean <see cref="CloseAsync"/>, a peer GOAWAY teardown, or a
        /// fatal I/O error, and closed the transport if the connection owns it
        /// (see <see cref="CloseTransportAsync"/>). Never faults (it's a
        /// lifecycle signal, not a result), so a consumer like <see cref="HTTP2ClientPool"/> can simply <c>await</c> it to
        /// learn the connection died and replace it.
        /// </summary>
        private readonly TaskCompletionSource closed = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>
        /// Completes as soon as the connection can no longer take *new* streams —
        /// either it received a GOAWAY (in-flight streams may still be finishing) or
        /// it fully closed. This is the pool's cue to stop routing here and open a
        /// replacement, without waiting for the connection to fully drain.
        /// </summary>
        private readonly TaskCompletionSource unusable = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>
        /// Completes once the connection has received a GOAWAY and has no stream
        /// in flight any more, or has ended (see <see cref="Drained"/>). After a
        /// GOAWAY no new stream reaches the wire (see <see cref="RegisterExchange"/>),
        /// so a connection drained stays drained.
        /// </summary>
        private readonly TaskCompletionSource drained = new(TaskCreationOptions.RunContinuationsAsynchronously);

        private UInt32? continuationStreamId;
        private int     continuationFrameCount;
        private bool    goawayReceived;

        /// <summary>
        /// The header block being received: of a HEADERS frame and the
        /// CONTINUATION frames that follow it, which no other frame may
        /// interrupt (RFC 9113, Section 6.10). One for the connection, not one
        /// per exchange, as every block is decoded, whether an exchange is still
        /// there to take it or not (see <see cref="CompleteHeaderBlock"/>). Only
        /// the read loop touches it.
        /// </summary>
        private readonly MemoryStream headerBlock = new();

        /// <summary>
        /// Whether the HEADERS frame that began <see cref="headerBlock"/> ended
        /// the stream: END_STREAM is a flag of the HEADERS frame, and a
        /// CONTINUATION frame has none of its own (Section 6.10).
        /// </summary>
        private bool    headerBlockEndsStream;

        /// <summary>
        /// The last-stream-id and error code of the latest GOAWAY, for the refusal
        /// of every new stream after it (see <see cref="GoAwayRefusal"/>). Set
        /// under <see cref="exchangesLock"/>, together with <see cref="goawayReceived"/>.
        /// </summary>
        private UInt32          goawayLastStreamId;
        private HTTP2ErrorCode  goawayErrorCode;

        private readonly HTTP2ClientOptions options;

        /// <summary>
        /// Pulsed whenever a stream may have closed, so a request waiting for a
        /// free MAX_CONCURRENT_STREAMS slot counts again (see
        /// <see cref="WaitForStreamSlotAsync"/> and <see cref="SignalStreamSlotFreed"/>).
        /// Guarded by <see cref="exchangesLock"/>.
        /// </summary>
        private TaskCompletionSource streamSlotFreed = new(TaskCreationOptions.RunContinuationsAsynchronously);

        // Keepalive / liveness state.
        private long                     lastActivityTimestamp;    // options.TimeProvider.GetTimestamp() at last inbound frame
        private readonly Lock            pingLock             = new();
        private TaskCompletionSource?    pendingPingAck;
        private byte[]                   pendingPingPayload   = [];

        /// <summary>
        /// In-flight requests keyed by their stream ID (guarded by <see cref="exchangesLock"/>).
        /// </summary>
        private readonly Dictionary<UInt32, ClientExchange>  exchanges       = [];
        private readonly Lock                                exchangesLock   = new();


        #region Constructor(s)

        /// <param name="TransportStream">
        /// The byte transport: an <see cref="SslStream"/> for HTTP/2-over-TLS, or a
        /// raw <see cref="System.Net.Sockets.NetworkStream"/> for cleartext h2c
        /// (prior-knowledge, RFC 9113 §3.3). Only the <see cref="Stream"/> base API
        /// is used, so the connection is transport-agnostic.
        /// </param>
        /// <param name="OwnsTransport">
        /// Whether the connection closes <paramref name="TransportStream"/> when it
        /// ends, however it ends: after <see cref="CloseAsync"/>, a connection
        /// error, the keepalive's teardown, the server closing its side. True for
        /// a stream nobody else will close — one over a socket made for this
        /// connection, as <see cref="HTTP2Client.ConnectAsync"/> passes. The
        /// default, false, leaves the stream to whoever passed it in: the
        /// connection only stops using it.
        /// </param>
        public HTTP2ClientConnection(Stream               TransportStream,
                                     HTTP2ClientOptions?  Options             = null,
                                     CancellationToken    CancellationToken   = default,
                                     Boolean              OwnsTransport       = false)
        {

            this.transportStream        = TransportStream;
            this.frameWriter            = new HTTP2FrameWriter(TransportStream);
            this.ownsTransport          = OwnsTransport;
            this.isSecure               = TransportStream is SslStream { IsAuthenticated: true } or BouncyCastleTLSStream { IsAuthenticated: true };
            this.options                = Options ?? HTTP2ClientOptions.Default;
            this.connectionCts          = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            this.cancellationToken      = connectionCts.Token;
            this.lastActivityTimestamp  = this.options.TimeProvider.GetTimestamp();
            this.authenticator          = new Lazy<HTTPClientAuthenticator>(
                                              () => new HTTPClientAuthenticator(this.options.Credentials!),
                                              LazyThreadSafetyMode.ExecutionAndPublication);

        }

        #endregion


        #region Handshake + run loop

        /// <summary>
        /// Send the client connection preface (magic + our SETTINGS), then start
        /// the background frame loop and wait until the server's initial SETTINGS
        /// have been received (so callers don't race the handshake).
        /// </summary>
        public async Task StartAsync()
        {

            await transportStream.WriteAsync(ConnectionPreface, cancellationToken);

            await SendFrameAsync(HTTP2Frame.CreateSettings(
                (HTTP2SettingsParameter.MAX_CONCURRENT_STREAMS, localSettings.MaxConcurrentStreams),
                (HTTP2SettingsParameter.INITIAL_WINDOW_SIZE,    localSettings.InitialWindowSize),
                (HTTP2SettingsParameter.MAX_FRAME_SIZE,         localSettings.MaxFrameSize),
                (HTTP2SettingsParameter.ENABLE_PUSH,            0),  // We don't accept server push
                // RFC 9113, Section 6.5.2: the limit we hold a response's header
                // list to (see CompleteHeaderBlock).
                (HTTP2SettingsParameter.MAX_HEADER_LIST_SIZE,   localSettings.MaxHeaderListSize),
                // RFC 9218, Section 3: we use the modern priority scheme (the
                // "priority" header + PRIORITY_UPDATE), not RFC 7540 priority.
                (HTTP2SettingsParameter.NO_RFC7540_PRIORITIES,  1)
            ));

            // New streams' receive windows start at the INITIAL_WINDOW_SIZE we just
            // advertised; keep the manager in sync so the accounting matches.
            streamManager.LocalInitialWindowSize = localSettings.InitialWindowSize;

            // Raise the connection-level receive window above its 65535 default so
            // large responses aren't throttled (INITIAL_WINDOW_SIZE is stream-only),
            // to HTTP2ClientOptions.ConnectionWindowSize.
            var connectionBump = options.ConnectionWindowSize - streamManager.ConnectionRecvWindow;
            if (connectionBump > 0)
            {
                await SendFrameAsync(HTTP2Frame.CreateWindowUpdate(0, (UInt32) connectionBump));
                streamManager.ConnectionRecvWindow += connectionBump;
            }

            runLoop = Task.Run(RunAsync);

            // Every DATA frame of the connection goes out through it, for as long
            // as the connection lives (see DataWriterLoopAsync).
            _ = Task.Run(DataWriterLoopAsync);

            if (options.KeepAliveInterval > TimeSpan.Zero)
                _ = Task.Run(KeepAliveLoopAsync);

            await WaitForOutcomeAsync(settingsReceived.Task, cancellationToken);

        }

        private async Task RunAsync()
        {

            var goAwaySent = false;

            try
            {
                while (true)
                {
                    // However the connection ends, the loop leaves through the
                    // catch, which fails what is left on the connection. A read
                    // that ends with the connection's token gets there by
                    // itself. But the token may be cancelled while the loop
                    // handles a frame — by CloseAsync, or by the token the
                    // connection was made with — and a read need not look at
                    // it: SslStream hands out what it has decrypted already,
                    // whatever the token says. The loop stopped at its
                    // condition then, with no exception. A buffered request
                    // failed all the same, as it waits with the connection's
                    // token, but a streamed response waits with its caller's
                    // alone, and waited for good.
                    cancellationToken.ThrowIfCancellationRequested();

                    var frame = await ReadFrameAsync();

                    // Liveness: any inbound frame counts as the connection being alive.
                    Interlocked.Exchange(ref lastActivityTimestamp, options.TimeProvider.GetTimestamp());

                    if (continuationStreamId.HasValue && frame.Type != HTTP2FrameType.CONTINUATION)
                        throw new HTTP2ConnectionException(HTTP2ErrorCode.PROTOCOL_ERROR, "Expected CONTINUATION frame");

                    switch (frame.Type)
                    {
                        case HTTP2FrameType.SETTINGS:       await HandleSettingsAsync(frame); break;
                        case HTTP2FrameType.HEADERS:         HandleHeaders(frame);            break;
                        case HTTP2FrameType.CONTINUATION:    HandleContinuation(frame);       break;
                        case HTTP2FrameType.DATA:            await HandleDataAsync(frame);     break;
                        case HTTP2FrameType.WINDOW_UPDATE:   HandleWindowUpdate(frame);       break;
                        case HTTP2FrameType.PING:            await HandlePingAsync(frame);     break;
                        case HTTP2FrameType.RST_STREAM:      HandleRstStream(frame);          break;
                        case HTTP2FrameType.GOAWAY:          HandleGoAway(frame);             break;
                        case HTTP2FrameType.ORIGIN:          HandleOrigin(frame);             break;
                        case HTTP2FrameType.ALTSVC:          HandleAltSvc(frame);             break;
                        case HTTP2FrameType.PUSH_PROMISE:
                            // We advertised ENABLE_PUSH=0; a server that pushes anyway is in error.
                            throw new HTTP2ConnectionException(HTTP2ErrorCode.PROTOCOL_ERROR, "Server push not enabled");
                        case HTTP2FrameType.PRIORITY_UPDATE:
                            // RFC 9218, Section 7.1: only a client sends PRIORITY_UPDATE —
                            // a client that receives one must answer with a connection
                            // error, whatever stream it names and whatever it carries.
                            throw new HTTP2ConnectionException(HTTP2ErrorCode.PROTOCOL_ERROR,
                                "PRIORITY_UPDATE received by client (servers must not send it)");
                        default:
                            // PRIORITY, unknown types — ignore (RFC 9113, Section 4.1).
                            break;
                    }
                }
            }
            catch (Exception ex)
            {

                FailAllExchanges(ex);
                settingsReceived.TrySetException(ex);

                // RFC 9113, Section 5.4.1: an endpoint that ends a connection over
                // an error it found should tell the peer first, with a GOAWAY that
                // carries the error code (see SendGoAwayAsync). Other failures end
                // the connection as before: a failed transport (an IOException)
                // has no one to tell, and a cancellation means the connection is
                // being closed already.
                if (ex is HTTP2ConnectionException connectionError)
                    goAwaySent = await SendGoAwayAsync(connectionError.ErrorCode, connectionError.Message);

            }
            finally
            {

                // The token is cancelled at once, but what waits with it goes on
                // on the thread pool, not here: Cancel() ran the continuation of
                // every caller awaiting with it on this loop's thread — a write
                // waiting for the writer loop, say, and whatever its caller did
                // next — and the end of the connection, which a pool waits for,
                // waited for them (see HTTP2Stream.Reset, where 513797ae made the
                // same change for a stream's token). The writer loop ends with it
                // as well, on its own; nothing here waits for it.
                _ = connectionCts.CancelAsync();

                // The connection is gone, and with it every stream still open on
                // it: reset them all, as the server's RST_STREAM would, and as a
                // server connection resets its own at its end (37598d96). Failing
                // the exchanges does not reach an accepted tunnel: its CONNECT
                // has its answer, and nothing ended what it reads. A tunnel's
                // ReadAsync without a token of its own, and a WebSocket's
                // ReceiveAsync over it, waited for good on a connection that was
                // gone. The reset ends the tunnel's inbound side, and ReadAsync
                // returns null, as after the server's RST_STREAM; it abandons
                // what is queued on the stream, and a write waiting there fails
                // with an OperationCanceledException, as it did before (see
                // SendTunnelDataAsync); and it cancels the stream's token. It
                // sends nothing, and runs none of the callers' code here: their
                // continuations go to the thread pool, and nothing holds up the
                // end below. After the cancellation: a request or tunnel started
                // from now on fails before its HEADERS go out, and nobody is left
                // with a stream this misses.
                foreach (var stream in streamManager.GetSendableStreams())
                    stream.Reset();

                unusable.TrySetResult();   // no new streams from here on

                // RFC 9113, Section 5.4.1: after the GOAWAY of a connection error,
                // the TCP connection is closed. And after every other end as well:
                // a cancelled read does not close a socket, so one whose
                // connection ended over CloseAsync, the keepalive or the server's
                // end of stream stayed open until the GC finalized it.
                await CloseTransportAsync(DrainFirst: goAwaySent);

                closed.TrySetResult();     // wake any pool watcher awaiting this connection's death

                drained.TrySetResult();    // nothing is in flight on a connection that has ended

            }

        }

        #endregion


        #region Pool support — liveness + load

        /// <summary>
        /// Completes when this connection has finished (see <see cref="closed"/>) —
        /// a clean close, a peer GOAWAY teardown, or a fatal error. Never faults.
        /// </summary>
        public Task Closed => closed.Task;

        /// <summary>
        /// Completes as soon as the connection stops accepting new streams — a GOAWAY
        /// (while in-flight streams finish) or a full close. The pool's cue to prune
        /// and replace it. Never faults.
        /// </summary>
        public Task Unusable => unusable.Task;

        /// <summary>
        /// Completes once the connection has received a GOAWAY and its last stream
        /// in flight has closed (<see cref="ActiveStreamCount"/> is 0), or once it
        /// has ended. A connection that has received a GOAWAY takes no new stream,
        /// and the server need not close it (RFC 9113, Section 6.8): from here on
        /// it serves nothing, and <see cref="HTTP2ClientPool"/> closes it. Never
        /// faults.
        ///
        /// Streams, not requests: the stream of a request closes before its
        /// response or failure is handed on, and a retry of a refused request
        /// waits for its new stream with none open. Closing the connection right
        /// away cancels what waits for such an outcome, and a request answered
        /// in full, or refused for another connection to take, fails with "A task
        /// was canceled." instead. So the pool closes it once this has completed
        /// and its own requests on it have returned as well. Internal for that:
        /// a holder who cannot tell when its requests have returned has no use for
        /// it.
        /// </summary>
        internal Task Drained => drained.Task;

        /// <summary>
        /// Whether this connection can still take *new* requests: it hasn't been torn
        /// down and hasn't received a GOAWAY (after which the peer accepts no new
        /// streams). In-flight requests may still be completing; this only gates new
        /// ones — which is exactly what a pool needs to route around a draining or
        /// dead connection.
        /// </summary>
        public bool IsUsable => !goawayReceived && !cancellationToken.IsCancellationRequested;

        /// <summary>
        /// Number of streams in flight on this connection: those open or
        /// half-closed (RFC 9113, Section 5.1.2). Every request whose response
        /// has not ended is among them, and so is every request whose body is
        /// still being sent after its response has ended, and every open tunnel.
        /// </summary>
        public int ActiveStreamCount
            => streamManager.ActiveStreamCount;

        /// <summary>
        /// How many more streams may be opened before hitting the peer's advertised
        /// MAX_CONCURRENT_STREAMS — a pool prefers the connection with the most free
        /// slots (least loaded), and knows to open/await another when this is 0.
        /// Counted as the gate in <see cref="WaitForStreamSlotAsync"/> counts.
        /// </summary>
        public int AvailableStreamSlots
            => Math.Max(0, (int) streamManager.MaxConcurrentStreams - streamManager.ActiveStreamCount);

        #endregion


        #region Sending a request

        /// <summary>
        /// Send an HTTP/2 request and await the assembled response. Thread-safe:
        /// multiple requests may be in flight concurrently on the same connection
        /// (real client-side multiplexing). Pass Priority to signal an RFC 9218
        /// urgency/incremental hint via the <c>priority</c> request header.
        ///
        /// With <see cref="HTTP2ClientOptions.MaxRedirects"/> above zero, a
        /// redirection is followed automatically (RFC 9110, Section 15.4) as long as
        /// it stays on *this* origin — see <see cref="FollowRedirectsAsync"/> for why
        /// the origin boundary is where following stops. Each hop is answered by the
        /// same 401 logic, so a redirect into an authenticated area still works.
        /// </summary>
        public async Task<HTTP2Response> SendRequestAsync(HTTPMethod                          Method,
                                                          URIScheme                           Scheme,
                                                          String                              Authority,
                                                          String                              Path,
                                                          List<(String Name, String Value)>?  ExtraHeaders        = null,
                                                          Byte[]?                             Body                = null,
                                                          HTTP2Priority?                      Priority            = null,
                                                          CancellationToken                   CancellationToken   = default)

            => options.MaxRedirects > 0

                   ? await FollowRedirectsAsync(
                               Method,
                               Scheme,
                               Authority,
                               Path,
                               ExtraHeaders,
                               Body,
                               Priority,
                               CancellationToken
                           )

                   : await SendWithAuthenticationAsync(
                               Method,
                               Scheme,
                               Authority,
                               Path,
                               ExtraHeaders,
                               Body,
                               Priority,
                               CancellationToken
                           );


        /// <summary>
        /// Follow <c>Location</c> for as many hops as
        /// <see cref="HTTP2ClientOptions.MaxRedirects"/> allows, rewriting method and
        /// body per RFC 9110, Section 15.4 (see <see cref="HTTPRedirect"/>).
        ///
        /// Following stops at the origin boundary, and that is a deliberate
        /// architectural line rather than a shortcut: a connection speaks to the
        /// origin it connected to, and this stack's pooling is single-origin *by design*
        /// (see the README). Connecting to a second origin from inside a connection would
        /// quietly turn <see cref="HTTP2ClientConnection"/> into a multi-origin
        /// client. A cross-origin redirect is therefore returned to the caller
        /// unfollowed — the 3xx and its <c>Location</c> intact, so a layer that does
        /// own connection creation can act on it.
        ///
        /// The same boundary keeps credentials safe for free: since every followed
        /// hop is same-origin, an <c>Authorization</c> header can never travel to an
        /// origin that did not ask for it.
        /// </summary>
        private async Task<HTTP2Response> FollowRedirectsAsync(HTTPMethod                          Method,
                                                               URIScheme                           Scheme,
                                                               String                              Authority,
                                                               String                              Path,
                                                               List<(String Name, String Value)>?  ExtraHeaders,
                                                               Byte[]?                             Body,
                                                               HTTP2Priority?                      Priority,
                                                               CancellationToken                   CancellationToken)
        {

            var method    = Method;
            var scheme    = Scheme;
            var authority = Authority;
            var path      = Path;
            var body      = Body;
            var extra     = ExtraHeaders;

            List<String>? chain = null;

            for (var hop = 0; ; hop++)
            {

                var response = await SendWithAuthenticationAsync(
                                         method,
                                         scheme,
                                         authority,
                                         path,
                                         extra,
                                         body,
                                         Priority,
                                         CancellationToken
                                     );

                if (chain is not null)
                    response.RedirectChain = chain;

                if (hop >= options.MaxRedirects ||
                    !HTTPRedirect.TryResolve(
                         response.Status,
                         response.HeaderValue("location"),
                         scheme,
                         authority,
                         path,
                         method,
                         out var target
                    ) ||
                    !target!.SameOrigin)
                {
                    return response;
                }

                (chain ??= []).Add(target.ToString());

                method     = target.Method;
                scheme     = target.Scheme;
                authority  = target.Authority;
                path       = target.Path;

                if (!target.KeepBody)
                {

                    body = null;

                    // A follow-up without a body must not keep describing one — a GET
                    // still carrying the original content-length would be malformed.
                    if (extra is not null)
                        extra = [.. extra.Where(header => header.Name is not ("content-length" or "content-type"))];

                }

            }

        }

        /// <summary>
        /// One request, answering a 401 challenge once if we hold credentials for it.
        /// </summary>
        private async Task<HTTP2Response> SendWithAuthenticationAsync(HTTPMethod                          Method,
                                                                      URIScheme                           Scheme,
                                                                      String                              Authority,
                                                                      String                              Path,
                                                                      List<(String Name, String Value)>?  ExtraHeaders,
                                                                      Byte[]?                             Body,
                                                                      HTTP2Priority?                      Priority,
                                                                      CancellationToken                   CancellationToken)
        {

            using var activity = HTTP2Diagnostics.StartRequest(
                                     Method,
                                     Scheme,
                                     Authority,
                                     Path,
                                     0,
                                     "client"
                                 );

            // One issue of the request, repeated once if the origin answers 425.
            async Task<HTTP2Response> IssueAsync(List<(String Name, String Value)>? Headers)
            {

                var handle = await StartRequestAsync(Method, Scheme, Authority, Path, Headers, Body, Priority, CancellationToken);
                activity?.SetTag("http2.stream_id", handle.StreamId);

                var result = await handle.Response;

                // RFC 8470, Section 5.2: 425 (Too Early) says an intermediary
                // forwarded this out of *its* early data and the origin would not
                // risk a replay. It also says the request was not processed, so one
                // repeat is safe — and this connection's own handshake completed
                // long ago, which is precisely the condition the status asks us to
                // wait for. Exactly once: a second 425 is an answer, not a hint.
                //
                // The repeat drops any Early-Data field the caller attached, since
                // it is no longer true of this attempt — leaving it on would earn
                // the same refusal for the same stated reason.
                if (result.Status == 425)
                {

                    var retryHeaders = Headers?.Where(header => header.Name != "early-data").ToList();

                    var again = await StartRequestAsync(Method, Scheme, Authority, Path, retryHeaders, Body, Priority, CancellationToken);
                    activity?.SetTag("http2.stream_id", again.StreamId);

                    result = await again.Response;

                }

                return result;

            }

            var response = await IssueAsync(ExtraHeaders);

            HTTP2Diagnostics.Complete(activity, response.Status);

            // RFC 9110 Section 11.6.1: a 401 names the schemes the server will
            // accept. If we hold credentials for one of them, answer the challenge
            // and re-issue — exactly once. A second 401 means the credentials are
            // wrong, and repeating the request would only earn a third.
            //
            // Re-issuing the *same* request is also what keeps this safe: the
            // authority cannot change between the challenge and the answer, so
            // credentials can never leak to an origin that did not ask for them.
            if (response.Status == 401 &&
                options.Credentials is not null &&
                (ExtraHeaders is null || !ExtraHeaders.Any(header => header.Name == "authorization")))
            {

                var challenges = response.Headers.
                                     Where (header => header.Name == "www-authenticate").
                                     Select(header => header.Value).
                                     ToList();

                var authorization = challenges.Count > 0
                                        ? authenticator.Value.Answer(challenges, Method, Path)
                                        : null;

                if (authorization is not null)
                {

                    List<(String Name, String Value)> retryHeaders = ExtraHeaders is null ? [] : [.. ExtraHeaders];
                    retryHeaders.Add(("authorization", authorization));

                    return await IssueAsync(retryHeaders);

                }

            }

            return response;

        }

        /// <summary>
        /// Begin a request and return a handle *immediately* once its HEADERS are
        /// written — before the response arrives — exposing the allocated
        /// <see cref="HTTP2RequestHandle.StreamId"/> so the caller can reprioritize
        /// the in-flight request via <see cref="UpdatePriorityAsync"/> (RFC 9218
        /// PRIORITY_UPDATE) while awaiting <see cref="HTTP2RequestHandle.Response"/>.
        /// Written, and on the wire by the time the last of the requests started
        /// along with it returns: those go out together, flushed by that one
        /// (see <see cref="EnterStartAsync"/>).
        /// </summary>
        public async Task<HTTP2RequestHandle> StartRequestAsync(HTTPMethod                          Method,
                                                                URIScheme                           Scheme,
                                                                String                              Authority,
                                                                String                              Path,
                                                                List<(String Name, String Value)>?  ExtraHeaders        = null,
                                                                byte[]?                             Body                = null,
                                                                HTTP2Priority?                      Priority            = null,
                                                                CancellationToken                   CancellationToken   = default)
        {

            var hasBody = Body is not null && Body.Length > 0;

            var headers = new List<(String Name, String Value)> {
                              (":method",    Method.ToString()),
                              (":scheme",    Scheme.SchemeName),
                              (":authority", Authority),
                              (":path",      Path)
                          };

            // RFC 9218 Section 4: the priority hint, unless the caller already put
            // one in ExtraHeaders explicitly.
            if (Priority is not null && (ExtraHeaders is null || !ExtraHeaders.Any(h => h.Name == "priority")))
                headers.Add(("priority", Priority.Value.ToHeaderValue()));

            // RFC 9110 Section 12.5.3: ask for the codings we can undo — but never
            // over a caller's own accept-encoding, which may be deliberately
            // narrower (or an explicit "identity" to switch compression off for
            // one request).
            if (options.AutomaticDecompression &&
                (ExtraHeaders is null || !ExtraHeaders.Any(h => h.Name == "accept-encoding")))
                headers.Add(("accept-encoding", HTTPContentCoding.AcceptEncoding));

            // RFC 9530 Section 4: nothing obliges a server to digest what it sends,
            // so a client that intends to check has to ask. Same deference to a
            // caller's own field as above.
            if (options.VerifyDigests &&
                (ExtraHeaders is null || !ExtraHeaders.Any(h => h.Name == "want-content-digest")))
                headers.Add(("want-content-digest", HTTPDigest.Want));

            if (ExtraHeaders is not null)
                headers.AddRange(ExtraHeaders);

            var jarCookies = AddCookies(headers, Scheme, Authority, Path);

            // The exchange carries everything needed to re-issue the request on a
            // fresh stream should the server refuse this one (REFUSED_STREAM).
            var exchange = new ClientExchange{
                               RequestHeaders  = headers,
                               RequestBody     = Body,
                               HasBody         = hasBody,
                               RequestToken    = CancellationToken,
                               JarCookies      = jarCookies,
                               CookiesFrom     = (Scheme, Authority, Path)
                           };

            var streamId = await IssueOnNewStreamAsync(exchange);

            return new HTTP2RequestHandle(
                       streamId,
                       AwaitResponseAsync(exchange)
                   );

        }

        /// <summary>
        /// The cookies <see cref="HTTP2ClientOptions.CookieJar"/> has for a request
        /// of this connection right now, or null: what <see cref="HTTP2CachingClient"/>,
        /// which looks for a stored response before there is a request, has to
        /// know for a <c>Vary: Cookie</c>.
        /// </summary>
        internal String? JarCookiesFor(URIScheme Scheme, String Authority, String Path)

            => options.CookieJar?.CookiesFor(Scheme, Authority, Path);


        /// <summary>
        /// Add the cookies the jar has for this request, unless the caller has
        /// put a <c>cookie</c> field of its own there, or it is a TRACE, whose
        /// response would echo them (RFC 9110, Section 9.3.8). One field, not the
        /// crumbs RFC 9113, Section 8.2.3 allows for better compression: the
        /// encoder never indexes a cookie, so there is nothing to gain.
        /// </summary>
        /// <returns>The cookies added, or null.</returns>
        private String? AddCookies(List<(String Name, String Value)>  Headers,
                                   URIScheme                          Scheme,
                                   String                             Authority,
                                   String                             Path)
        {

            if (options.CookieJar is null || Headers.Any(header => header.Name == "cookie" || header is (":method", "TRACE")))
                return null;

            var cookies = JarCookiesFor(Scheme, Authority, Path);

            if (cookies is not null)
                Headers.Add(("cookie", cookies));

            return cookies;

        }

        /// <summary>
        /// Put the cookies of a final response into the jar. Those of an interim
        /// one are left out, as RFC 6265bis, Section 5.3 permits, and those in
        /// trailers are none.
        /// </summary>
        private void StoreCookies(ClientExchange                     Exchange,
                                  List<(String Name, String Value)>  Headers)
        {

            if (options.CookieJar is { } jar && Exchange.CookiesFrom is { } request)
                jar.Store(
                    request.Scheme,
                    request.Authority,
                    request.Path,
                    Headers.Where (header => header.Name == "set-cookie").
                            Select(header => header.Value)
                );

        }

        /// <summary>
        /// GET a representation into <paramref name="Destination"/>, resuming with a
        /// <c>Range</c> request if the transfer is interrupted (RFC 9110, Sections 14
        /// and 13.1.5).
        ///
        /// This is the client-side counterpart of the server's Range support, and it
        /// is built on the *streaming* response path for a reason: the buffered
        /// <see cref="SendRequestAsync"/> discards a partial body when the stream
        /// dies, and you cannot resume a download whose received prefix you have
        /// thrown away.
        ///
        /// A resume is only attempted when the server offered a validator we can
        /// guard it with — a *strong* entity-tag, or failing that a
        /// <c>Last-Modified</c> date. Every continuation carries <c>If-Range</c>, so
        /// the server itself decides whether the two halves belong to the same
        /// representation: it answers 206 to splice, or 200 to make us start over.
        /// A weak entity-tag deliberately does not qualify — "semantically
        /// equivalent" is not enough to concatenate what may be different bytes.
        ///
        /// Content codings are out of the picture: the request asks for
        /// <c>identity</c> unless the caller says otherwise, because byte ranges over
        /// a compressed representation would mean splicing compressed fragments and
        /// then decoding the seam. (Without an explicit <c>Accept-Encoding</c> a
        /// server is free to compress — RFC 9110, Section 12.5.3 — so saying nothing
        /// would not be safe here.)
        /// </summary>
        /// <param name="Destination">Where the body is written. Must be seekable to survive a restart.</param>
        /// <param name="MaxAttempts">Total requests allowed, the first one included.</param>
        /// <exception cref="InvalidOperationException">A restart is required but the destination cannot seek.</exception>
        public async Task<HTTP2DownloadResult> DownloadAsync(URIScheme                           Scheme,
                                                             String                              Authority,
                                                             String                              Path,
                                                             Stream                              Destination,
                                                             List<(String Name, String Value)>?  ExtraHeaders        = null,
                                                             Byte                                MaxAttempts         = 3,
                                                             CancellationToken                   CancellationToken   = default)
        {

            var     startPosition  = Destination.CanSeek ? Destination.Position : 0L;

            Int64   written        = 0;
            Int32   attempts       = 0,
                    resumes        = 0,
                    restarts       = 0;
            String? validator      = null;
            Int32   status         = 0;

            List<(String Name, String Value)>?  firstHeaders              = null;

            // RFC 9530 Section 3: the representation digest, and the running hash of
            // what we have written so far to check it against at the end.
            IncrementalHash?                    representationHash        = null;
            String?                             representationAlgorithm   = null;
            Byte[]?                             expectedDigest            = null;
            HTTPDigestVerification              digestVerification        = HTTPDigestVerification.NotPresent;

            try
            {

                while (true)
                {

                    attempts++;

                    var resuming  = written > 0 && validator is not null;
                    var headers   = ExtraHeaders is null
                                        ? []
                                        : new List<(String Name, String Value)>(ExtraHeaders);

                    if (!headers.Any(header => header.Name == "accept-encoding"))
                        headers.Add(("accept-encoding", "identity"));

                    // Ask for the one digest a spliced download can actually be checked
                    // against — no single range response's content digest says anything
                    // about the file they add up to.
                    if (options.VerifyDigests && !headers.Any(header => header.Name == "want-repr-digest"))
                        headers.Add(("want-repr-digest", HTTPDigest.Want));

                    if (resuming)
                    {
                        headers.Add(("range",    HTTPContentRange.RequestFrom(written)));
                        headers.Add(("if-range", validator!));
                        resumes++;
                    }

                    // Given up with the attempt, unless read to its end: a response
                    // the server may send no more of than its stream window until
                    // it is read — an error page not written to the destination, a
                    // body whose writing failed — would keep its stream, and the
                    // server, waiting until the connection ends.
                    await using var stream = await StartStreamingRequestAsync(
                                                       HTTPMethod.GET,
                                                       Scheme,
                                                       Authority,
                                                       Path,
                                                       headers,
                                                       null,
                                                       CancellationToken
                                                   );

                    // Ending the request fails if the server has reset the stream
                    // already, and the response side says what that means: it fails
                    // there too, unless the reset was RST_STREAM NO_ERROR after a
                    // complete response (RFC 9113, Section 8.1). That response
                    // stands, and a client must not discard it over such a reset.
                    try
                    {
                        await stream.CompleteRequestAsync(CancellationToken: CancellationToken);
                    }
                    catch (HTTP2StreamException)
                    { }

                    var head = await stream.GetResponseAsync(CancellationToken);
                    status   = head.Status;

                    firstHeaders ??= head.Headers;

                    // Anything other than a body-bearing success is the caller's to
                    // interpret — and must not be written into the destination, where an
                    // error page would masquerade as the representation.
                    if (status is not (200 or 206))
                    {

                        // 416 during a resume is not necessarily a failure: if the
                        // representation is exactly as long as what we already hold, the
                        // download is simply finished (RFC 9110, Section 14.4).
                        if (status == 416 && resuming && head.ContentRange?.CompleteLength == written)
                            return new HTTP2DownloadResult(
                                           200,
                                           firstHeaders,
                                           written,
                                           attempts,
                                           resumes,
                                           restarts,
                                           validator,
                                           VerifyRepresentation(
                                               representationHash,
                                               expectedDigest,
                                               digestVerification
                                           )
                                       );

                        return new HTTP2DownloadResult(
                                       status,
                                       head.Headers,
                                       written,
                                       attempts,
                                       resumes,
                                       restarts,
                                       validator,
                                       digestVerification
                                   );

                    }

                    // Where does this response actually start? A resume that came back
                    // 200, or a 206 whose Content-Range does not begin where we stopped,
                    // means the bytes we hold are no longer part of this representation.
                    var restarting = false;

                    if (resuming)
                    {

                        if (status == 200)
                            restarting = true;

                        else if (head.ContentRange?.Start != written)
                            restarting = true;

                    }

                    if (restarting)
                    {

                        if (!Destination.CanSeek)
                            throw new InvalidOperationException(
                                "The representation changed and the download must restart, but the destination stream cannot seek.");

                        Destination.Position = startPosition;
                        Destination.SetLength(startPosition);
                        written   = 0;
                        restarts++;
                        firstHeaders = head.Headers;

                        // A different representation is a different digest — the bytes
                        // hashed so far belonged to the one that just went away.
                        representationHash?.Dispose();
                        representationHash       = null;
                        representationAlgorithm  = null;
                        expectedDigest           = null;

                    }

                    // Pick the representation digest up from whichever response first
                    // offers one, but only while nothing has been written yet: a hash
                    // started mid-file could never match, and claiming it did would be
                    // the one failure mode this whole feature exists to prevent.
                    if (options.VerifyDigests && representationAlgorithm is null && written == 0 &&
                        head.HeaderValue("repr-digest") is String offered)
                    {

                        var digests = HTTPDigest.Parse(offered);

                        representationAlgorithm = Array.Find(HTTPDigest.Supported, digests.ContainsKey);

                        if (representationAlgorithm is not null)
                        {
                            expectedDigest     = digests[representationAlgorithm];
                            representationHash = HTTPDigest.CreateIncremental(representationAlgorithm);
                        }
                        else
                            digestVerification = HTTPDigestVerification.Unsupported;

                    }

                    // Only trust a validator we could actually guard a resume with.
                    validator = SelectResumeValidator(head) ?? validator;

                    try
                    {

                        byte[]? chunk;

                        while ((chunk = await stream.ReadAsync(CancellationToken)) is not null)
                        {
                            await Destination.WriteAsync(chunk, CancellationToken);
                            representationHash?.AppendData(chunk);
                            written += chunk.Length;
                        }

                        return new HTTP2DownloadResult(status, firstHeaders, written, attempts, resumes, restarts, validator,
                                                       VerifyRepresentation(representationHash, expectedDigest, digestVerification));

                    }
                    catch (Exception exception) when (exception is not HTTPDigestMismatchException &&
                                                      attempts < MaxAttempts && written > 0 && validator is not null)
                    {
                        // Interrupted mid-body, with something to resume from and a
                        // validator to make the resume safe: go round again. Anything
                        // else propagates — silently returning a truncated file would be
                        // far worse than a failed download.
                        //
                        // A digest mismatch is explicitly not an interruption: the whole
                        // representation arrived and was wrong. Retrying it would only
                        // fetch the same wrong bytes again — and, since the verdict is
                        // reached on the very statement that returns the result, would
                        // quietly turn a detected corruption back into a success.
                    }

                }

            }
            finally
            {
                representationHash?.Dispose();
            }

        }

        /// <summary>
        /// Compare the running hash of everything written against the
        /// <c>Repr-Digest</c> the server promised (RFC 9530, Section 3), once the
        /// last byte is in. A disagreement throws: the destination now holds a file
        /// that is not the representation it was supposed to be, and returning a
        /// success result for it would be the wrong kind of quiet.
        /// </summary>
        private static HTTPDigestVerification VerifyRepresentation(IncrementalHash?       Hash,
                                                                   Byte[]?                Expected,
                                                                   HTTPDigestVerification Fallback)
        {

            if (Hash is null || Expected is null)
                return Fallback;

            if (!Expected.AsSpan().SequenceEqual(Hash.GetCurrentHash()))
                throw new HTTPDigestMismatchException("repr-digest",
                    "The downloaded representation does not match the Repr-Digest the server sent (RFC 9530)");

            return HTTPDigestVerification.Match;

        }

        /// <summary>
        /// The validator a resume may be guarded by (RFC 9110, Section 13.1.5): a
        /// strong entity-tag, or a <c>Last-Modified</c> date when there is no strong
        /// tag. A *weak* tag yields null — it promises equivalence, not identity, and
        /// concatenating byte ranges needs identity.
        /// </summary>
        private static String? SelectResumeValidator(HTTP2ResponseHead Head)
        {

            if (Head.ETag is String etag && !HTTPValidators.SplitETag(etag).Weak)
                return etag;

            return Head.HeaderValue("last-modified");

        }

        /// <summary>
        /// Begin a bidirectional streaming request: send the HEADERS (keeping the
        /// request side open) and return an <see cref="HTTP2ClientStream"/> the caller
        /// drives — writing request-body chunks over time and reading the response
        /// incrementally. This is the client counterpart of the server's streaming
        /// seam, and the enabler for client-streaming / bidirectional gRPC (whose
        /// request and response messages interleave over one stream). Never
        /// auto-retried on REFUSED_STREAM (the outbound chunks aren't buffered for
        /// replay); a reset surfaces on the response side instead.
        /// </summary>
        public async Task<HTTP2ClientStream> StartStreamingRequestAsync(HTTPMethod                          Method,
                                                                        URIScheme                           Scheme,
                                                                        String                              Authority,
                                                                        String                              Path,
                                                                        List<(String Name, String Value)>?  ExtraHeaders        = null,
                                                                        HTTP2Priority?                      Priority            = null,
                                                                        CancellationToken                   CancellationToken   = default)
        {

            var headers = new List<(String Name, String Value)> {
                              (":method",    Method.ToString()),
                              (":scheme",    Scheme.SchemeName),
                              (":authority", Authority),
                              (":path",      Path)
                          };

            if (Priority is not null && (ExtraHeaders is null || !ExtraHeaders.Any(h => h.Name == "priority")))
                headers.Add(("priority", Priority.Value.ToHeaderValue()));

            if (ExtraHeaders is not null)
                headers.AddRange(ExtraHeaders);

            AddCookies(headers, Scheme, Authority, Path);

            // Vehicles shared between the exchange (connection side) and the returned
            // handle (caller side): created up front so neither needs to look the
            // other up after the exchange is removed on completion.
            var responseHead      = new TaskCompletionSource<HTTP2ResponseHead>(TaskCreationOptions.RunContinuationsAsynchronously);
            var responseChunks    = Channel.CreateUnbounded<Byte[]>();
            var responseTrailers  = new TaskCompletionSource<List<(String Name, String Value)>>(TaskCreationOptions.RunContinuationsAsynchronously);

            var exchange          = new ClientExchange {
                                        RequestHeaders    = headers,
                                        RequestBody       = null,
                                        HasBody           = false,
                                        RequestToken      = CancellationToken,
                                        IsStreaming       = true,
                                        CookiesFrom       = (Scheme, Authority, Path),
                                        ResponseHead      = responseHead,
                                        ResponseChunks    = responseChunks,
                                        ResponseTrailers  = responseTrailers
                                    };

            await IssueOnNewStreamAsync(exchange);

            return new HTTP2ClientStream(
                           this,
                           exchange.Stream,
                           responseHead.Task,
                           responseChunks.Reader,
                           responseTrailers.Task
                       );

        }

        /// <summary>
        /// Allocate a fresh outbound stream and write the request: gate on the
        /// peer's MAX_CONCURRENT_STREAMS, allocate + open the stream, encode and
        /// write HEADERS atomically under the request-start lock, then (if there's a
        /// body) send it concurrently. Reused verbatim by the REFUSED_STREAM retry
        /// path, which is why it lives apart from <see cref="StartRequestAsync"/>.
        /// </summary>
        private async Task<UInt32> IssueOnNewStreamAsync(ClientExchange Exchange)
        {

            // RFC 9113 Section 6.5.2: the peer has told us how large a header list it
            // is prepared to accept. Refusing here costs nothing; sending anyway costs
            // a round trip and comes back as a stream reset whose cause is invisible
            // from the call site that caused it.
            //
            // Before the lock, and therefore before a stream is allocated: a request
            // we are not going to send should not consume a stream ID or leave a gap
            // in the sequence. This also covers the REFUSED_STREAM retry path, whose
            // caller turns the throw into a failed response task.
            if (ExceedsPeerHeaderListSize(Exchange.RequestHeaders, out var headerListSize))
                throw new InvalidOperationException(
                    $"The request header list ({headerListSize} bytes uncompressed) exceeds the peer's " +
                    $"advertised MAX_HEADER_LIST_SIZE ({remoteSettings.MaxHeaderListSize} bytes)");

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, Exchange.RequestToken);

            HTTP2Stream stream;

            await EnterStartAsync(linked.Token);

            try
            {

                // Wait for a free stream slot rather than failing when the server's
                // MAX_CONCURRENT_STREAMS limit is momentarily reached.
                await WaitForStreamSlotInLineAsync(linked.Token);

                stream = streamManager.CreateLocalStream();
                stream.Open();
                Exchange.Stream = stream;

                // What the request asks of the server's send order is ours for its
                // body: the writer loop sends by it (see DataWriterLoopAsync).
                stream.Priority = HTTP2Priority.Of(Exchange.RequestHeaders);

                RegisterExchange(Exchange);

                // A streaming exchange keeps the request side open (HEADERS without
                // END_STREAM) so the caller can write DATA chunks over time; the
                // buffered path ends the stream now (no body) or streams the whole
                // body then closes (below).
                var keepOpen = Exchange.IsStreaming;

                var headerBlock = hpackEncoder.EncodeHeaderBlock(Exchange.RequestHeaders);
                await SendHeaderBlockAsync(stream.StreamId, headerBlock, EndStream: !Exchange.HasBody && !keepOpen);

                // From the moment these HEADERS are written, any writer's flush may
                // take them out, the server may reset the stream, and the read loop
                // may handle that before we get here. The stream is closed then, and
                // the reset already dealt with on the exchange — a refusal retried or
                // reported — so nothing is left to close, and throwing would replace
                // that outcome with a state error.
                if (!Exchange.HasBody && !keepOpen)
                    CloseLocalIfOpen(stream);

            }
            catch
            {
                await LeaveStartAsync(Quietly: true);
                throw;
            }

            await LeaveStartAsync();

            // This attempt's stream, not Exchange.Stream: a refusal handled in the
            // meantime has had its retry put a fresh stream there, which the retry
            // sends its own body on.
            if (Exchange.HasBody)
                _ = SendBodyThenCloseAsync(Exchange, stream);

            return stream.StreamId;

        }

        /// <summary>
        /// Whether a header list is larger than the peer's advertised
        /// <c>SETTINGS_MAX_HEADER_LIST_SIZE</c> (RFC 9113, Section 6.5.2) — the
        /// client-side mirror of the server's
        /// <c>EnforceOutboundHeaderListSize</c>, sharing its accounting through
        /// <see cref="HTTP2HeaderList.UncompressedSize"/>.
        ///
        /// A peer that has stated no limit has none (the setting's initial value is
        /// unlimited), and nothing is refused here. It used to be held to our own
        /// default — 8 KiB then — for as long as it stated nothing, which was the
        /// whole connection for a peer that never states the setting, and requests
        /// it would have taken were refused before they left.
        /// </summary>
        private Boolean ExceedsPeerHeaderListSize(List<(String Name, String Value)> Headers, out Int64 Size)
        {

            Size = HTTP2HeaderList.UncompressedSize(Headers);

            return Size > remoteSettings.MaxHeaderListSize;

        }

        /// <summary>
        /// Wait until fewer than MAX_CONCURRENT_STREAMS outbound streams are in
        /// flight: open or half-closed, as <see cref="HTTP2StreamManager.CreateLocalStream"/>
        /// counts them. Streams, not exchanges: a response that ends before its
        /// request body is all sent takes the exchange along, while the stream
        /// counts on, at both ends, until the body's END_STREAM. A gate that
        /// counted exchanges let the next request through, to fail in
        /// CreateLocalStream rather than wait.
        ///
        /// After a GOAWAY there is no slot to wait for: the server takes no new
        /// stream, and the client must open none (RFC 9113, Section 6.8). The
        /// request fails at once, and so does one waiting here when the GOAWAY
        /// comes, as <see cref="HandleGoAway"/> wakes it.
        /// </summary>
        private async Task WaitForStreamSlotAsync(CancellationToken Token)
        {
            while (true)
            {

                Task wait;
                lock (exchangesLock)
                {

                    if (goawayReceived)
                        throw GoAwayRefusal();

                    if (streamManager.ActiveStreamCount < streamManager.MaxConcurrentStreams)
                        return;

                    wait = streamSlotFreed.Task;

                }

                await wait.WaitAsync(Token);

            }
        }

        /// <summary>
        /// Take <see cref="requestStartLock"/>, as one more start in line for it.
        ///
        /// A start holds that lock across its HEADERS write, and the write was
        /// nearly all of its time there: a TLS record and a send, 26 of 30 µs
        /// with 64 requests in flight. One write each, one start after the
        /// other, made that write the connection's ceiling. So the starts in
        /// line now share one batch on the frame writer
        /// (<see cref="HTTP2FrameWriter.BeginBatch"/>): each writes its block
        /// into the buffer, and the last to leave the line flushes for all of
        /// them (<see cref="LeaveStartAsync"/>).
        ///
        /// While the batch is open, nobody else flushes either. That is safe
        /// because the starts in line wait for nothing but the lock, and the one
        /// holding it for nothing but the frame writer — except for a stream
        /// slot, which only a response frees, to a request the server must have
        /// first. A start ends the batch before that wait
        /// (<see cref="WaitForStreamSlotInLineAsync"/>).
        /// </summary>
        private async Task EnterStartAsync(CancellationToken Token)
        {

            if (Interlocked.Increment(ref startsInLine) == 1)
                frameWriter.BeginBatch();

            try
            {
                await requestStartLock.WaitAsync(Token);
            }
            catch
            {
                await LeaveLineAsync(Quietly: true);
                throw;
            }

        }

        /// <summary>
        /// Let go of <see cref="requestStartLock"/>, and leave the line.
        /// </summary>
        /// <param name="Quietly">Whether a failed flush is not this start's to report: it has failed already.</param>
        private Task LeaveStartAsync(Boolean Quietly = false)
        {

            requestStartLock.Release();

            return LeaveLineAsync(Quietly);

        }

        /// <summary>
        /// Leave the line of starts. The last one ends the line's batch, and
        /// flushes what the starts before it wrote, unless another writer is
        /// waiting and will. Its own block is among them, so a failed flush is
        /// its failure, as a failed write was when every start wrote its own.
        /// </summary>
        /// <param name="Quietly">Whether a failed flush is not this start's to report: it has failed already.</param>
        private async Task LeaveLineAsync(Boolean Quietly)
        {

            if (Interlocked.Decrement(ref startsInLine) > 0)
                return;

            try
            {
                await frameWriter.EndBatchAsync(cancellationToken);
            }
            catch when (Quietly)
            { }

        }

        /// <summary>
        /// <see cref="WaitForStreamSlotAsync"/>, for a start in line. If it has
        /// to wait, the line's batch ends first, so that what the starts before
        /// it wrote goes out: a slot comes free with a response, and the server
        /// answers no request it has not got. The starts behind it in line keep
        /// the batch theirs to end afterwards, as this one is still among them.
        /// </summary>
        private async Task WaitForStreamSlotInLineAsync(CancellationToken Token)
        {

            var slot = WaitForStreamSlotAsync(Token);

            if (slot.IsCompleted)
            {
                await slot;
                return;
            }

            try
            {
                await frameWriter.EndBatchAsync(cancellationToken);
            }
            catch
            {
                // The connection is ending, or its transport failed: either way
                // it ends, and with it the wait below.
            }

            try
            {
                await slot;
            }
            finally
            {
                frameWriter.BeginBatch();
            }

        }

        /// <summary>
        /// Register the exchange of a stream just opened. Under the lock under
        /// which <see cref="HandleGoAway"/> takes note of a GOAWAY and collects
        /// the exchanges it leaves unprocessed: a GOAWAY handled after the gate
        /// had let this request through, but before the exchange was registered,
        /// would neither have refused the stream nor failed the exchange, and the
        /// request would have waited for an answer that never comes. Such a
        /// stream has not reached the wire yet; it is closed again, and the
        /// request refused as at the gate.
        /// </summary>
        private void RegisterExchange(ClientExchange Exchange)
        {

            HTTP2RequestNotProcessedException refusal;

            lock (exchangesLock)
            {

                if (!goawayReceived)
                {
                    exchanges[Exchange.Stream.StreamId] = Exchange;
                    return;
                }

                refusal = GoAwayRefusal();

            }

            Exchange.Stream.Reset();
            SignalStreamSlotFreed();

            throw refusal;

        }

        /// <summary>
        /// The refusal of a new stream after a GOAWAY: an
        /// <see cref="HTTP2RequestNotProcessedException"/>, as for a request the
        /// GOAWAY leaves unprocessed, since this one was not even sent, and may be
        /// sent again on another connection, as <see cref="HTTP2ClientPool"/>
        /// does. Called under <see cref="exchangesLock"/>.
        /// </summary>
        private HTTP2RequestNotProcessedException GoAwayRefusal()

            => new (goawayErrorCode,
                    $"Server sent GOAWAY (lastStreamId={goawayLastStreamId}, {goawayErrorCode}) — no new streams, request not sent");

        /// <summary>
        /// Queue the request body on <paramref name="Stream"/> for the writer loop,
        /// whose last DATA frame carries END_STREAM and half-closes the stream
        /// (<see cref="DataWriterLoopAsync"/>), and wait for it to go out. Runs
        /// concurrently with other streams, and goes out between their DATA by
        /// the request's priority.
        ///
        /// On a stream that is reset meanwhile, the rest of the body stays
        /// unsent, as a write's does (<see cref="SendTunnelDataAsync"/>), but
        /// quietly: the reset has decided the exchange already — by the server
        /// (<see cref="HandleRstStream"/>), as a failure, as a retry of a refused
        /// request on a new stream, which sends the body there, or, after a
        /// complete response, as that response; by the writer loop, for a
        /// failure of its own there, as a failure (<see cref="ResetAfterStreamErrorAsync"/>).
        /// A failure from here would reach the exchange's Completion, which a
        /// retry has taken over: it would fail the retry, and change nothing
        /// else. Anything else means the connection is ending, which fails every
        /// exchange on it with the reason, and this one at the latest here.
        /// </summary>
        private async Task SendBodyThenCloseAsync(ClientExchange Exchange, HTTP2Stream Stream)
        {
            try
            {
                await EnqueueDataAsync(Stream, Exchange.RequestBody!, EndStream: true);
            }
            catch (OperationCanceledException e) when (e.CancellationToken == Stream.CancellationToken)
            { }
            catch (Exception ex)
            {
                Exchange.Completion.TrySetException(ex);
            }
        }

        /// <summary>
        /// Await the assembled response, honoring both the connection and the per-request cancellation.
        /// </summary>
        private async Task<HTTP2Response> AwaitResponseAsync(ClientExchange Exchange)
        {
            using var reqCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, Exchange.RequestToken);
            return await WaitForOutcomeAsync(Exchange.Completion.Task, reqCts.Token);
        }

        /// <summary>
        /// Wait for an outcome the read loop decides — a response, a tunnel's
        /// status, the server's SETTINGS — unless <paramref name="CancellationToken"/>,
        /// which includes the connection's, is cancelled first. First as in
        /// decided first: when the connection ends over an error, the read loop
        /// fails what waits with that error and only then cancels the connection,
        /// but the cancellation reaches the wait at once, while the outcome runs
        /// its continuations asynchronously. A request in flight when the server
        /// broke the protocol failed with "A task was canceled." that way, not
        /// with the connection error.
        /// </summary>
        private static async Task<T> WaitForOutcomeAsync<T>(Task<T> Outcome, CancellationToken CancellationToken)
        {
            try
            {
                return await Outcome.WaitAsync(CancellationToken);
            }
            catch (OperationCanceledException) when (Outcome.IsCompleted)
            {
                return await Outcome;
            }
        }

        /// <inheritdoc cref="WaitForOutcomeAsync{T}(Task{T}, CancellationToken)"/>
        private static async Task WaitForOutcomeAsync(Task Outcome, CancellationToken CancellationToken)
        {
            try
            {
                await Outcome.WaitAsync(CancellationToken);
            }
            catch (OperationCanceledException) when (Outcome.IsCompleted)
            {
                await Outcome;
            }
        }

        /// <summary>
        /// Re-issue a refused request on a fresh stream, reusing its Completion (RFC 9113 §8.1).
        /// </summary>
        private async Task RetryExchangeAsync(ClientExchange Exchange)
        {
            try
            {
                // Discard any partial response state from the refused attempt.
                Exchange.Body.SetLength(0);
                Exchange.Headers         = null;
                Exchange.HeadersReceived = false;
                Exchange.Trailers        = [];
                Exchange.Interim         = [];

                Exchange.DeclaredContentLength  = null;
                Exchange.ExpectedBodyLength     = null;
                Exchange.ReceivedBodyLength     = 0;

                await IssueOnNewStreamAsync(Exchange);
            }
            catch (Exception ex)
            {
                Exchange.Completion.TrySetException(ex);
            }
        }

        /// <summary>
        /// Reprioritize an in-flight request, streamed request or tunnel — a
        /// WebSocket's too — e.g. to promote a stalled download, or the log upload
        /// the server now waits for. The stream ID comes from an
        /// <see cref="HTTP2RequestHandle"/>, an <see cref="HTTP2ClientStream"/> or
        /// an <see cref="HTTP2ClientTunnel"/>. It changes two send orders:
        ///
        ///   - ours: the writer loop sends what is queued on the stream, and what
        ///     is written to it later, by the new priority from its next pick on
        ///     (<see cref="DataWriterLoopAsync"/>). A stream that has closed by
        ///     now has nothing more to send, and is left as it is;
        ///   - the server's, for what it sends back: a PRIORITY_UPDATE frame (RFC
        ///     9218, Section 7.1). A no-op-safe hint: the server may honor or
        ///     ignore it, and a PRIORITY_UPDATE for an already-finished stream is
        ///     silently dropped by the peer.
        /// </summary>
        public Task UpdatePriorityAsync(UInt32 StreamId, HTTP2Priority Priority, CancellationToken CancellationToken = default)
        {

            // The writer loop picks anew for every DATA frame, so its next one goes
            // by the new priority already. Nothing to wake it for: a priority makes
            // nothing sendable that was not.
            var stream = streamManager.TryGetStream(StreamId);

            if (stream is not null && stream.State != HTTP2StreamState.Closed)
                stream.Priority = Priority;

            return SendFrameAsync(HTTP2Frame.CreatePriorityUpdate(StreamId, Priority.ToHeaderValue()));

        }

        #endregion


        #region CONNECT tunnels (RFC 9113 §8.5; extended CONNECT RFC 8441)

        /// <summary>
        /// Open a CONNECT tunnel to <paramref name="Authority"/> and return a raw
        /// bidirectional byte tunnel once the server accepts it (2xx). Plain CONNECT
        /// (RFC 9113 §8.5) omits <paramref name="Protocol"/>/<paramref name="Scheme"/>/<paramref name="Path"/>;
        /// extended CONNECT (RFC 8441 — e.g. to bootstrap a WebSocket) requires all
        /// three. The stream is kept open (HEADERS without END_STREAM) so tunnel
        /// bytes can flow both ways. Throws if the server refuses the tunnel.
        ///
        /// <paramref name="Priority"/> is the tunnel's RFC 9218 priority, sent as
        /// the <c>priority</c> field of the CONNECT, unless
        /// <paramref name="ExtraHeaders"/> carries one already. It orders both
        /// directions among the connection's other streams: the server sends by
        /// it, and so does this connection's writer loop, with what is written to
        /// the tunnel (<see cref="DataWriterLoopAsync"/>) — so does a
        /// <c>priority</c> field in <paramref name="ExtraHeaders"/>. A tunnel
        /// opened with neither has the default priority (u=3). A WebSocket for
        /// real-time messages next to one that uploads a log file, say, opens with
        /// a lower urgency number, and its messages overtake the upload rather
        /// than queue behind it. Change it later with
        /// <see cref="HTTP2ClientTunnel.UpdatePriorityAsync"/>.
        /// </summary>
        public async Task<HTTP2ClientTunnel> OpenTunnelAsync(
            String                             Authority,
            String?                            Protocol          = null,
            URIScheme?                         Scheme            = null,
            String?                            Path              = null,
            List<(String Name, String Value)>? ExtraHeaders      = null,
            HTTP2Priority?                     Priority          = null,
            CancellationToken                  CancellationToken = default)
        {

            var headers = new List<(String Name, String Value)>
            {
                (":method",    "CONNECT"),
                (":authority", Authority)
            };

            // Extended CONNECT (RFC 8441 §4): :protocol plus — unlike plain CONNECT
            // — a mandatory :scheme and :path.
            if (Protocol is not null)
            {
                headers.Add((":protocol", Protocol));
                headers.Add((":scheme",   (Scheme ?? throw new ArgumentException("Extended CONNECT requires a scheme", nameof(Scheme))).SchemeName));
                headers.Add((":path",     Path   ?? throw new ArgumentException("Extended CONNECT requires a path",   nameof(Path))));
            }

            // RFC 9218 Section 4: the priority hint, unless the caller already put
            // one in ExtraHeaders explicitly — as for any other request.
            if (Priority is not null && (ExtraHeaders is null || !ExtraHeaders.Any(h => h.Name == "priority")))
                headers.Add(("priority", Priority.Value.ToHeaderValue()));

            if (ExtraHeaders is not null)
                headers.AddRange(ExtraHeaders);

            // The opening request of a WebSocket carries cookies as any other
            // does. A plain CONNECT has no path, and it speaks to a proxy, not to
            // the authority it names: no cookies go out with it, and none come in.
            (URIScheme, String, String)? cookiesFrom = Protocol is not null
                                                           ? (Scheme!, Authority, Path!)
                                                           : null;

            if (Protocol is not null)
                AddCookies(headers, Scheme!, Authority, Path!);

            var exchange = new ClientExchange
            {
                RequestHeaders = headers,
                RequestBody    = null,
                HasBody        = false,
                RequestToken   = CancellationToken,
                IsTunnel       = true,
                CookiesFrom    = cookiesFrom
            };

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, CancellationToken);

            // Open the stream and send CONNECT HEADERS *without* END_STREAM — the
            // request side stays open so we can send tunnel bytes.
            await EnterStartAsync(linked.Token);
            try
            {
                await WaitForStreamSlotInLineAsync(linked.Token);

                var stream = streamManager.CreateLocalStream();
                stream.Open();
                exchange.Stream = stream;

                // The writer loop sends the tunnel's bytes by the priority the
                // CONNECT asks for (see DataWriterLoopAsync).
                stream.Priority = HTTP2Priority.Of(headers);

                RegisterExchange(exchange);

                var block = hpackEncoder.EncodeHeaderBlock(headers);
                await SendHeaderBlockAsync(stream.StreamId, block, EndStream: false);
            }
            catch
            {
                await LeaveStartAsync(Quietly: true);
                throw;
            }

            await LeaveStartAsync();

            int status;

            try
            {
                status = await WaitForOutcomeAsync(exchange.TunnelStatus.Task, linked.Token);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {

                // The caller gave up before the server answered. Should the server
                // accept the CONNECT, nobody would hold the tunnel, read it, or end
                // it: it would keep its stream slot, and the server waiting, until
                // the connection ends. It is given up here, as a disposed tunnel
                // is, unless the server's answer has ended it already.
                await AbandonAsync(exchange.Stream, new ObjectDisposedException(nameof(HTTP2ClientTunnel), $"The opening of tunnel {exchange.Stream.StreamId} was cancelled."));

                throw;

            }

            if (status is < 200 or >= 300)
                throw new HTTP2TunnelRefusedException(exchange.Stream.StreamId,
                                                      status,
                                                      exchange.Headers ?? [],
                                                      $"CONNECT to '{Authority}' rejected with status {status}");

            return new HTTP2ClientTunnel(this, exchange.Stream, exchange.Headers ?? []);

        }

        /// <summary>
        /// End our side of a CONNECT the server rejected. The rejection hands no
        /// tunnel to anyone, so nobody else would end it, and the stream would
        /// stay open at both ends and keep its MAX_CONCURRENT_STREAMS slot for the
        /// rest of the connection. With END_STREAM when the rejection has ended
        /// the server's side, else with RST_STREAM CANCEL, as nothing reads the
        /// rest of the server's answer. The stream closes as that frame goes out,
        /// under the write lock, and not before: a request given the slot then
        /// has its HEADERS go out after it, rather than reach the server first
        /// and be refused there for want of it (<see cref="ResetStreamAsync"/>).
        /// No RST_STREAM goes out on a stream that is closed already: one the
        /// server has reset, or one a caller who gave up waiting for the answer
        /// has reset (<see cref="OpenTunnelAsync"/>).
        /// </summary>
        private async Task EndRejectedTunnelAsync(HTTP2Stream Stream, Boolean AnswerEnded)
        {
            try
            {

                if (AnswerEnded)
                    await EndTunnelAsync(Stream);

                else if (await ResetStreamAsync(Stream, HTTP2ErrorCode.CANCEL))
                    SignalStreamSlotFreed();

            }
            catch
            {
                // The write fails only as the connection ends, and every stream with it.
                // The end fails as well once the stream has been reset, which then
                // needs nothing more (EndTunnelAsync).
            }
        }

        /// <summary>
        /// Open a WebSocket (RFC 6455) over an extended-CONNECT tunnel (RFC 8441) —
        /// a convenience over <see cref="OpenTunnelAsync"/> with
        /// <c>:protocol = websocket</c>, returning a client-role
        /// <see cref="WebSocketConnection"/> (it masks every frame it sends).
        ///
        /// When <paramref name="PerMessageDeflate"/> is set, the client offers
        /// permessage-deflate (RFC 7692) via a <c>sec-websocket-extensions</c> header
        /// on the CONNECT request and only actually compresses if the server echoes
        /// its acceptance back — so a server that ignores the offer transparently
        /// yields an uncompressed connection.
        ///
        /// <paramref name="Priority"/> orders this WebSocket among the other
        /// streams of the connection, in both directions, as for any tunnel (see
        /// <see cref="OpenTunnelAsync"/>): several WebSockets over one connection
        /// — real-time messages on one, a bulk upload on another — each open with
        /// their own, and the more urgent one's messages go out first.
        /// <see cref="WebSocketConnection.UpdatePriorityAsync"/> changes it later.
        ///
        /// The WebSocket's <see cref="WebSocketConnection.Tunnel"/> is the
        /// <see cref="HTTP2ClientTunnel"/> of its stream — with its stream ID, the
        /// headers of the server's answer and its priority — and the WebSocket
        /// ends with the connection, as the tunnel does
        /// (<see cref="HTTP2ClientTunnel.ReadAsync"/>):
        /// <see cref="WebSocketConnection.ReceiveAsync"/> returns null then.
        ///
        /// <paramref name="MaxMessageSize"/> bounds every message the server sends,
        /// 64 MiB by default (<see cref="WebSocketConnection.MaxMessageSize"/>).
        /// </summary>
        public async Task<WebSocketConnection> OpenWebSocketAsync(
            String                             Authority,
            URIScheme                          Scheme,
            String                             Path,
            List<(String Name, String Value)>? ExtraHeaders      = null,
            bool                               PerMessageDeflate = false,
            HTTP2Priority?                     Priority          = null,
            ulong                              MaxMessageSize    = WebSocketConnection.DefaultMaxMessageSize,
            CancellationToken                  CancellationToken = default)
        {

            // Offer permessage-deflate as an ordinary request header on the extended
            // CONNECT (over HTTP/2 the WebSocket handshake headers are just fields).
            if (PerMessageDeflate)
            {
                ExtraHeaders = ExtraHeaders is null ? [] : [.. ExtraHeaders];
                ExtraHeaders.Add(("sec-websocket-extensions", WebSocketDeflate.Offer));
            }

            var tunnel = await OpenTunnelAsync(Authority, "websocket", Scheme, Path, ExtraHeaders, Priority, CancellationToken);

            // Only run the extension if the server accepted it (echoed back in its
            // sec-websocket-extensions response header, RFC 7692 §5.1).
            var accepted = PerMessageDeflate &&
                           WebSocketDeflate.WasAccepted(
                               tunnel.ResponseHeaders.FirstOrDefault(h => h.Name == "sec-websocket-extensions").Value);

            return new WebSocketConnection(tunnel, WebSocketRole.Client, PerMessageDeflate: accepted, MaxMessageSize: MaxMessageSize);

        }

        /// <summary>
        /// Send tunnel bytes as flow-controlled DATA frames (never END_STREAM):
        /// queued on the stream for the writer loop, which sends them a frame at a
        /// time, as the send windows allow and by the stream's priority, between
        /// the DATA of the connection's other streams (<see cref="DataWriterLoopAsync"/>).
        /// Returns once the last frame of them is sure to go out next
        /// (<see cref="EnqueueDataAsync"/>).
        ///
        /// Nothing goes out on a stream the server has reset (RFC 9113, Section
        /// 5.1: a closed stream carries no frame but PRIORITY). The write fails
        /// then, as the response side of the stream does and as the request's
        /// trailers do (<see cref="EndRequestWithTrailersAsync"/>): with an
        /// <see cref="HTTP2StreamException"/> that carries the reset's error code.
        /// At once, if the reset came first; when the reset comes, if the bytes
        /// still wait in the queue, for window or behind other streams; and once
        /// the writer loop has the write lock, if the reset was handled while a
        /// frame of them waited for the lock (<see cref="SendDataAsync"/>). Frames
        /// that went out before stay out. It used to return as if it had sent
        /// everything, and a caller writing an upload the server no longer wanted
        /// went on producing it for nothing. So it fails, with the code of our own
        /// RST_STREAM, on a stream the writer loop has reset for a failure of its
        /// own (<see cref="ResetAfterStreamErrorAsync"/>).
        ///
        /// The end of the connection resets the stream as well (<see cref="RunAsync"/>),
        /// but with no error code, and there is none to report: a write still
        /// queued then, or made after it, fails with an
        /// <see cref="OperationCanceledException"/>, as it did before that reset.
        /// Canceled with the stream's token, which the reset cancels and
        /// <see cref="ThrowIfReset"/> lets pass, or with the connection's,
        /// whichever reaches the write first; neither is the caller's. Nothing
        /// more of it goes out. A GOAWAY that leaves the stream unprocessed resets
        /// it the same way, with no error code (<see cref="HandleGoAway"/>), and a
        /// write there fails alike, with the stream's token; it used to go out,
        /// to a server that ignores it.
        ///
        /// A write after our side of the stream has ended fails at once with an
        /// <see cref="InvalidOperationException"/>, and sends nothing: DATA after
        /// END_STREAM is a protocol error (Section 5.1). Once
        /// <paramref name="CancellationToken"/> is cancelled, nothing is queued;
        /// cancelled while the write waits, it ends the wait, not the write: the
        /// bytes stay queued, and still go out, in order — a write given up on
        /// midway would leave a hole in what the stream carries.
        /// </summary>
        internal async Task SendTunnelDataAsync(HTTP2Stream Stream, byte[] Data, CancellationToken CancellationToken)
        {

            CancellationToken.ThrowIfCancellationRequested();

            if (Data.Length == 0)
                return;

            ThrowIfReset(Stream);

            if (HasEndedLocally(Stream))
                throw new InvalidOperationException($"Stream {Stream.StreamId} has ended on our side, and takes no more DATA");

            try
            {
                await EnqueueDataAsync(Stream, Data, EndStream: false, CancellationToken);
            }
            catch (OperationCanceledException e) when (e.CancellationToken == Stream.CancellationToken)
            {
                ThrowIfReset(Stream);
                throw;
            }

        }

        /// <summary>
        /// Send stream body bytes as flow-controlled DATA frames (never END_STREAM) —
        /// the send path shared by CONNECT tunnels and streaming requests; both are
        /// "raw bytes out on an open stream", flow-controlled identically.
        /// </summary>
        internal Task SendStreamDataAsync(HTTP2Stream Stream, byte[] Data, CancellationToken CancellationToken)
            => SendTunnelDataAsync(Stream, Data, CancellationToken);

        /// <summary>
        /// End our side of the stream with a zero-length END_STREAM DATA frame: of
        /// a tunnel (<see cref="HTTP2ClientTunnel.CloseAsync"/>), or of a streamed
        /// request without trailers (<see cref="HTTP2ClientStream.CompleteRequestAsync"/>).
        /// Queued behind the DATA written to the stream before it, for the writer
        /// loop to send, which half-closes the stream as it does
        /// (<see cref="SendDataAsync"/>); returns once that frame is sure to go out
        /// next, with our side ended.
        ///
        /// On a stream the server has reset nothing is sent, and the call fails as
        /// a write there does (<see cref="SendTunnelDataAsync"/>), and as ending the
        /// request with trailers does: with an <see cref="HTTP2StreamException"/>
        /// that carries the reset's error code. At once, if the reset came first;
        /// when the reset comes, if the end still waits in the queue; or else once
        /// the writer loop has the write lock, if the reset was handled while the
        /// frame waited for it. That holds after a complete response as well,
        /// which a server may follow with RST_STREAM NO_ERROR to stop the rest of
        /// an upload (RFC 9113, Section 8.1). Its response stands all the same:
        /// <see cref="DownloadAsync"/>, which ends its request right after the
        /// HEADERS, reads the response regardless.
        ///
        /// A second end sends nothing, and returns: our side has ended already,
        /// and a second END_STREAM would be DATA on a stream half-closed (local)
        /// (Section 5.1). It used to go out on the wire.
        ///
        /// Best-effort otherwise, as it has always been: an end that does not go
        /// out means the connection is ending, and every exchange on it fails with
        /// the reason.
        /// </summary>
        internal async Task EndTunnelAsync(HTTP2Stream Stream)
        {

            // At once, as a write on a reset stream fails, rather than after the
            // DATA queued before it, and after the wait for the write lock, which
            // another request's start may hold.
            ThrowIfReset(Stream);

            if (HasEndedLocally(Stream))
                return;

            try
            {
                await EnqueueDataAsync(Stream, [], EndStream: true);
            }
            catch (OperationCanceledException)
            {

                // Not sent: the stream was reset while the end waited for its turn
                // or for the write lock, or the connection is ending.
                ThrowIfReset(Stream);

            }

        }

        /// <summary>
        /// End the request with a trailing HEADERS block instead of an empty DATA
        /// frame (RFC 9113, Section 8.1) — the client-side mirror of the server's
        /// response trailers, and what a client-streaming gRPC call needs to say
        /// anything after its last message.
        ///
        /// The encode happens under <c>requestStartLock</c>, not merely under the
        /// write lock, and that is load-bearing: the HPACK encoder's dynamic table is
        /// stateful, so blocks must reach the wire in the order they were encoded.
        /// Request HEADERS are encoded under that same lock, so taking only the write
        /// lock here would let a trailer block be encoded *between* another request's
        /// encode and its write — a desynchronized decoder at the peer, and one that
        /// would only show up under concurrency.
        ///
        /// Unlike <see cref="EndTunnelAsync"/> this is not best-effort: a caller that
        /// asked to send trailers and got no exception is entitled to assume they
        /// were sent — written, and flushed by the last start in line with them
        /// (see <see cref="EnterStartAsync"/>), as request HEADERS are.
        ///
        /// Nothing is sent on a stream the server has reset (RFC 9113, Section 5.1:
        /// a closed stream carries no frame but PRIORITY), whether the reset came
        /// before the response or after a complete one (Section 8.1). The call fails
        /// instead, as the response side of the stream does: with an
        /// <see cref="HTTP2StreamException"/> that carries the reset's error code.
        /// That is decided under <c>requestStartLock</c>, right before the encoding,
        /// never after: the encoder adds the trailer fields to its dynamic table as
        /// it encodes them, and a block encoded but not sent would leave the
        /// server's decoder a step behind, for every later header block on the
        /// connection.
        ///
        /// The trailers go out behind every DATA written to the stream before
        /// them, which the writer loop sends (<see cref="DataWriterLoopAsync"/>):
        /// they wait until it has taken an empty marker queued behind that DATA.
        /// A write whose caller stopped waiting for it, with its own token, is
        /// still queued, and trailers that went out first would put that DATA
        /// after the stream's END_STREAM. Not through the writer loop itself: it
        /// would have to take <c>requestStartLock</c>, which a request waiting for
        /// a stream slot holds, and a slot may only come free once DATA has gone
        /// out. Trailers after the end of our side fail at once with an
        /// <see cref="InvalidOperationException"/>, as a write does then.
        /// </summary>
        internal async Task EndRequestWithTrailersAsync(HTTP2Stream                       Stream,
                                                        List<(String Name, String Value)> Trailers,
                                                        CancellationToken                 CancellationToken)
        {

            HTTP2Trailers.Validate(Stream.StreamId, Trailers);

            // Same limit as the request headers, but the stream exists by now, so this
            // is a stream-level failure like its sibling above rather than "you cannot
            // start this request".
            if (ExceedsPeerHeaderListSize(Trailers, out var trailerListSize))
                throw new HTTP2StreamException(HTTP2ErrorCode.INTERNAL_ERROR, Stream.StreamId,
                    $"The request trailer list ({trailerListSize} bytes uncompressed) exceeds the peer's " +
                    $"advertised MAX_HEADER_LIST_SIZE ({remoteSettings.MaxHeaderListSize} bytes)");

            // At once, as the response side of a reset stream fails, rather than
            // after a wait for the lock, which another request's start may hold.
            ThrowIfReset(Stream);

            if (HasEndedLocally(Stream))
                throw new InvalidOperationException($"Stream {Stream.StreamId} has ended on our side, and takes no trailers any more");

            // Behind the DATA queued before the trailers (see above). The marker
            // sends nothing; once the writer loop takes it, all before it is out.
            try
            {
                await EnqueueDataAsync(Stream, [], EndStream: false, CancellationToken);
            }
            catch (OperationCanceledException e) when (e.CancellationToken == Stream.CancellationToken)
            {
                ThrowIfReset(Stream);
                throw;
            }

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, CancellationToken);

            await EnterStartAsync(linked.Token);
            try
            {

                // Again under the lock, right before the encoding, for a reset the
                // read loop handled while this waited for it. A block encoded once
                // this check has passed is sent, even if a reset is handled before
                // it gets the write lock: the server must take frames that crossed
                // its RST_STREAM, and still decodes their header blocks (RFC 9113,
                // Sections 5.1 and 6.4).
                ThrowIfReset(Stream);

                var headerBlock = hpackEncoder.EncodeHeaderBlock(Trailers);
                await SendHeaderBlockAsync(Stream.StreamId, headerBlock, EndStream: true);

            }
            catch
            {
                await LeaveStartAsync(Quietly: true);
                throw;
            }

            await LeaveStartAsync();

            CloseLocalIfOpen(Stream);

        }

        /// <summary>
        /// Refuse a header block or DATA on a stream that has been reset, as the
        /// response side of that stream fails: with an
        /// <see cref="HTTP2StreamException"/> that carries the reset's error code,
        /// which the stream keeps — the server's (see <see cref="HandleRstStream"/>),
        /// or the one of our own RST_STREAM, once the writer loop has reset the
        /// stream for a failure of its own there (<see cref="ResetAfterStreamErrorAsync"/>),
        /// or once the client has refused its response — a malformed one, or a
        /// buffered one larger than it may be (<see cref="RefuseResponseAsync"/>)
        /// — or discarded it for the size of its header list
        /// (<see cref="DiscardOversizedResponseAsync"/>), while a streamed request
        /// may still be written on.
        /// The client's other resets carry no code: a stream a GOAWAY caught
        /// before its HEADERS went out (<see cref="RegisterExchange"/>), a CONNECT
        /// the server rejected (<see cref="EndRejectedTunnelAsync"/>) or one the
        /// caller gave up opening (<see cref="OpenTunnelAsync"/>), where nobody
        /// gets to write; a stream the application has given up
        /// (<see cref="AbandonAsync"/>, which says so on the stream:
        /// <see cref="HTTP2Stream.GivenUp"/>), where a write that waited on it
        /// fails as a call after its DisposeAsync does, with an
        /// <see cref="ObjectDisposedException"/>; and every stream still open at
        /// the end of the connection (<see cref="RunAsync"/>) or left unprocessed
        /// by a GOAWAY (<see cref="HandleGoAway"/>), which passes here, and where
        /// a write fails with an <see cref="OperationCanceledException"/>
        /// (see <see cref="SendTunnelDataAsync"/>).
        /// </summary>
        private static void ThrowIfReset(HTTP2Stream Stream)
        {

            if (Stream.OwnResetCode is { } ownCode)
                throw new HTTP2StreamException(ownCode, Stream.StreamId, $"Stream reset by client: {ownCode}");

            if (Stream.PeerResetCode is { } errorCode)
                throw new HTTP2StreamException(errorCode, Stream.StreamId, $"Stream reset by server: {errorCode}");

            if (Stream.GivenUp)
                throw new ObjectDisposedException(null, $"Stream {Stream.StreamId} was given up (DisposeAsync).");

        }

        #endregion


        #region Giving a stream up (DisposeAsync)

        /// <summary>
        /// Give up a stream the application will not read to its end: a streamed
        /// request (<see cref="HTTP2ClientStream.DisposeAsync"/>), a tunnel
        /// (<see cref="HTTP2ClientTunnel.DisposeAsync"/>), or a tunnel whose
        /// opening was cancelled (<see cref="OpenTunnelAsync"/>). Their window
        /// goes back to the server only as they are read (see
        /// <see cref="HandleDataAsync"/>), so a stream nobody reads any more would
        /// keep its slot, and the server waiting, until the connection ends.
        ///
        /// Whatever waits on the stream's response side stops waiting first, with
        /// <paramref name="Failure"/>: a read, and the response head or trailers
        /// that have not arrived — what had arrived stays. Then the stream is
        /// reset with RST_STREAM CANCEL, unless both sides have ended it, or it
        /// was reset (<see cref="ResetStreamAsync"/>); a write waiting for window
        /// on it gives up, and its slot is free.
        ///
        /// Best-effort: only the end of the connection can fail the RST_STREAM,
        /// and every stream ends with it.
        /// </summary>
        internal async Task AbandonAsync(HTTP2Stream Stream, Exception Failure)
        {

            // Before the reset: a write that the reset wakes learns why
            // (ThrowIfReset).
            Stream.GivenUp = true;

            var exchange = GetExchange(Stream.StreamId);

            if (exchange is { IsStreaming: true })
                FailStreaming(exchange, Failure);

            Stream.TunnelInbound?.Writer.TryComplete(Failure);

            var reset = false;

            try
            {
                reset = await ResetStreamAsync(Stream, HTTP2ErrorCode.CANCEL);
            }
            catch
            {
                // The connection is ending — every stream ends with it.
            }

            // Removing the exchange frees its slot as well.
            if (exchange is not null)
                RemoveExchange(Stream.StreamId);

            else if (reset)
                SignalStreamSlotFreed();

            if (reset)
                SignalWriterWakeup();

        }

        /// <summary>
        /// Reset a stream and tell the server, with RST_STREAM — unless it is
        /// closed already, both sides ended or reset, when nothing but PRIORITY
        /// may go out on it any more (RFC 9113, Section 5.1). Returns whether it
        /// was reset.
        ///
        /// The reset is made under the write lock, right before its RST_STREAM
        /// goes out, and decided there, against the read loop's END_STREAM and
        /// RST_STREAM, which change the stream without that lock
        /// (<see cref="HTTP2Stream.TryReset"/>). A stream-level WINDOW_UPDATE or
        /// DATA that gets the lock afterwards finds the stream closed
        /// (<see cref="SendStreamWindowUpdateAsync"/>, <see cref="SendDataAsync"/>),
        /// so none follows the RST_STREAM. And a request given the slot so freed
        /// sends its HEADERS after it, as they need the lock as well: the server
        /// never counts both streams at once.
        ///
        /// With <paramref name="KeepCode"/>, the stream keeps the RST_STREAM's code
        /// (<see cref="HTTP2Stream.OwnResetCode"/>), and a write on it fails with
        /// that code (see ThrowIfReset): for a stream the application may still
        /// write on, without having given it up.
        /// </summary>
        private async Task<Boolean> ResetStreamAsync(HTTP2Stream Stream, HTTP2ErrorCode ErrorCode, Boolean KeepCode = false)
        {

            var bytes = HTTP2Frame.CreateRstStream(Stream.StreamId, ErrorCode).Serialize();

            await frameWriter.EnterAsync(cancellationToken);

            try
            {

                if (!Stream.TryReset(KeepCode ? ErrorCode : null))
                    return false;

                await frameWriter.WriteAsync(bytes, cancellationToken);

                return true;

            }
            finally
            {
                await frameWriter.ExitAsync(cancellationToken);
            }

        }

        /// <summary>
        /// Whether our side of the stream has ended, with an END_STREAM of ours —
        /// on DATA, or on the request's trailers — rather than been cut short by
        /// a reset: half-closed (local), or closed without a reset, once the
        /// server has ended its side as well. Such a stream takes no more DATA
        /// from us, and no second END_STREAM (RFC 9113, Section 5.1).
        /// </summary>
        private static Boolean HasEndedLocally(HTTP2Stream Stream)

            => Stream.State switch {
                   HTTP2StreamState.HalfClosedLocal  => true,
                   HTTP2StreamState.Closed           => !Stream.WasReset,
                   _                                 => false
               };

        #endregion


        #region Sending helpers (header block)

        /// <summary>
        /// Write a header block as HEADERS (+ CONTINUATION if oversized), atomically under the write lock.
        /// </summary>
        private async Task SendHeaderBlockAsync(UInt32 StreamId, byte[] HeaderBlock, bool EndStream)
        {

            var maxPayload = (int) remoteSettings.MaxFrameSize;
            var frames     = new List<HTTP2Frame>();

            if (HeaderBlock.Length <= maxPayload)
            {
                frames.Add(HTTP2Frame.CreateHeaders(StreamId, HeaderBlock, EndStream, EndHeaders: true));
            }
            else
            {
                frames.Add(HTTP2Frame.CreateHeaders(StreamId, HeaderBlock[..maxPayload], EndStream, EndHeaders: false));

                var offset = maxPayload;
                while (offset < HeaderBlock.Length)
                {
                    var size   = Math.Min(HeaderBlock.Length - offset, maxPayload);
                    var isLast = offset + size >= HeaderBlock.Length;

                    frames.Add(new HTTP2Frame {
                        Type     = HTTP2FrameType.CONTINUATION,
                        Flags    = isLast ? HTTP2FrameFlags.END_HEADERS : HTTP2FrameFlags.NONE,
                        StreamId = StreamId,
                        Payload  = HeaderBlock[offset..(offset + size)]
                    });

                    offset += size;
                }
            }

            await SendFramesAsync(frames);

        }

        #endregion


        #region SETTINGS

        private async Task HandleSettingsAsync(HTTP2Frame Frame)
        {

            if (Frame.StreamId != 0)
                throw new HTTP2ConnectionException(HTTP2ErrorCode.PROTOCOL_ERROR, "SETTINGS must be on stream 0");

            if (Frame.IsAck)
                return;

            if (Frame.Length % 6 != 0)
                throw new HTTP2ConnectionException(HTTP2ErrorCode.FRAME_SIZE_ERROR, "SETTINGS payload must be a multiple of 6");

            ApplyRemoteSettings(Frame);
            await SendFrameAsync(HTTP2Frame.CreateSettingsAck());

            settingsReceived.TrySetResult();

        }

        private void ApplyRemoteSettings(HTTP2Frame Frame)
        {

            var payload = Frame.Payload.AsSpan();

            for (var i = 0; i < payload.Length; i += 6)
            {
                var id    = (HTTP2SettingsParameter) BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(i, 2));
                var value = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(i + 2, 4));

                switch (id)
                {
                    case HTTP2SettingsParameter.HEADER_TABLE_SIZE:
                        remoteSettings.HeaderTableSize = value;
                        // Bound our encoder's dynamic table to what the server's
                        // decoder will keep (RFC 7541, Section 6.3).
                        hpackEncoder.SetMaxDynamicTableSize((int) value);
                        break;

                    case HTTP2SettingsParameter.MAX_CONCURRENT_STREAMS:
                        remoteSettings.MaxConcurrentStreams = value;
                        // The server's advertised limit caps how many streams *we* may open.
                        streamManager.MaxConcurrentStreams = value;
                        break;

                    case HTTP2SettingsParameter.INITIAL_WINDOW_SIZE:
                        if (value > 0x7FFFFFFF)
                            throw new HTTP2ConnectionException(HTTP2ErrorCode.FLOW_CONTROL_ERROR, "INITIAL_WINDOW_SIZE too large");
                        lock (flowLock)
                        {
                            // The difference from the value the open streams were
                            // given: the RFC's 65535 until the server first states
                            // this setting (RFC 9113, Section 6.5.2), not
                            // remoteSettings', which starts out with what we
                            // advertise ourselves.
                            var delta = (Int64) value - streamManager.PeerInitialWindowSize;
                            remoteSettings.InitialWindowSize   = value;
                            streamManager.PeerInitialWindowSize = value;
                            streamManager.AdjustAllStreamWindows(delta);
                        }
                        SignalWriterWakeup();
                        break;

                    case HTTP2SettingsParameter.MAX_FRAME_SIZE:
                        if (value < 16384 || value > 16777215)
                            throw new HTTP2ConnectionException(HTTP2ErrorCode.PROTOCOL_ERROR, "MAX_FRAME_SIZE out of range");
                        remoteSettings.MaxFrameSize = value;
                        break;

                    case HTTP2SettingsParameter.MAX_HEADER_LIST_SIZE:
                        remoteSettings.MaxHeaderListSize = value;
                        break;

                    case HTTP2SettingsParameter.ENABLE_CONNECT_PROTOCOL:
                        // RFC 8441, Section 3: 1 says the server takes an extended
                        // CONNECT. A server that said so does not take it back.
                        if (value == 1)
                            remoteSettings.EnableConnectProtocol = true;
                        break;

                    default:
                        break;   // Unknown / not-acted-on settings ignored (RFC 9113, Section 6.5.2)
                }
            }

        }

        #endregion


        #region Response HEADERS / CONTINUATION

        private void HandleHeaders(HTTP2Frame Frame)
        {

            var headerData = StripPadding(Frame, Frame.Payload.AsSpan());

            if (Frame.HasPriority)
            {
                if (headerData.Length < 5)
                    throw new HTTP2ConnectionException(HTTP2ErrorCode.FRAME_SIZE_ERROR, "HEADERS+PRIORITY too short");
                headerData = headerData[5..];   // skip 4-byte dependency + 1-byte weight
            }

            continuationFrameCount = 0;

            headerBlock.SetLength(0);
            headerBlock.Write(headerData);
            headerBlockEndsStream = Frame.EndStream;
            EnforceHeaderBufferLimit();

            if (Frame.EndHeaders)
                CompleteHeaderBlock(Frame.StreamId);
            else
                continuationStreamId = Frame.StreamId;

        }

        private void HandleContinuation(HTTP2Frame Frame)
        {

            if (continuationStreamId != Frame.StreamId)
                throw new HTTP2ConnectionException(HTTP2ErrorCode.PROTOCOL_ERROR, "Unexpected CONTINUATION stream");

            // A server flooding us with CONTINUATION frames that never set
            // END_HEADERS is the CVE-2024-27316 class — bound it (mirror of the
            // server's inbound defense).
            if (++continuationFrameCount > options.MaxContinuationFrames)
                throw new HTTP2ConnectionException(HTTP2ErrorCode.ENHANCE_YOUR_CALM,
                    $"Server sent too many CONTINUATION frames ({options.MaxContinuationFrames} max)");

            headerBlock.Write(Frame.Payload);
            EnforceHeaderBufferLimit();

            if (Frame.EndHeaders)
            {
                continuationStreamId = null;
                CompleteHeaderBlock(Frame.StreamId);
            }

        }

        /// <summary>
        /// Bound what a response header block makes us hold before it is complete,
        /// so a server can't exhaust client memory by never setting END_HEADERS
        /// (the client-side mirror of the server's EnforceHeaderBufferLimit). A
        /// block is held whole until it can be decoded, as every block must be,
        /// and its decoded list is held to our MAX_HEADER_LIST_SIZE then (see
        /// CompleteHeaderBlock). Here its compressed bytes are bounded, at twice
        /// that limit: a server a little past the limit costs the one response,
        /// and only one far past it the connection.
        /// </summary>
        private void EnforceHeaderBufferLimit()
        {
            if (headerBlock.Length > MaxHeaderBlockSize)
                throw new HTTP2ConnectionException(HTTP2ErrorCode.ENHANCE_YOUR_CALM,
                    $"Response header block exceeds {MaxHeaderBlockSize} bytes, twice MAX_HEADER_LIST_SIZE ({localSettings.MaxHeaderListSize} bytes)");
        }

        /// <summary>
        /// The most of a header block's compressed bytes we hold, twice our
        /// MAX_HEADER_LIST_SIZE: see <see cref="EnforceHeaderBufferLimit"/>.
        /// </summary>
        private Int64 MaxHeaderBlockSize

            => 2 * (Int64) localSettings.MaxHeaderListSize;

        /// <summary>
        /// The header block of <paramref name="StreamId"/> is complete: decode it,
        /// and hand it to the stream's exchange, if one is still there to take
        /// it. A block no exchange takes any more — trailers, say, the server
        /// sent before it read our RST_STREAM, or after its response had ended
        /// the exchange — is decoded all the same, and then dropped. The HPACK
        /// dynamic table is connection-wide state, and RFC 9113, Section 5.1 has
        /// such frames minimally processed, "updating header compression state":
        /// left undecoded, a block that added to the server's table would leave
        /// ours a step behind, and every later block that refers to it would be
        /// decoded wrong, or fail. Such a block used to be dropped undecoded, and
        /// split into HEADERS and CONTINUATION it ended the connection: its
        /// CONTINUATION was taken for one on the wrong stream, or, once the
        /// exchange had gone between the two, the frame after it for a
        /// CONTINUATION missing.
        /// </summary>
        private void CompleteHeaderBlock(UInt32 StreamId)
        {

            var block = headerBlock.ToArray();
            headerBlock.SetLength(0);

            var decoded = hpackDecoder.DecodeHeaderBlock(block);

            var exchange = GetExchange(StreamId);
            if (exchange is null)
                return;

            // RFC 9113, Section 6.5.2: the MAX_HEADER_LIST_SIZE we stated is on the
            // decoded list of each block, interim responses and trailers included,
            // and it is measured before anything else looks at the list: a block of
            // a few kilobytes can decode to megabytes.
            var headerListSize = HTTP2HeaderList.UncompressedSize(decoded);

            if (headerListSize > localSettings.MaxHeaderListSize)
            {
                _ = DiscardOversizedResponseAsync(exchange, headerBlockEndsStream, headerListSize);
                return;
            }

            CompleteHeaderBlock(exchange, decoded, headerBlockEndsStream);

        }

        private void CompleteHeaderBlock(ClientExchange Exchange, List<(String Name, String Value)> Decoded, bool EndStream)
        {

            if (!Exchange.HeadersReceived)
            {

                // RFC 9113, Sections 8.1.1 and 8.3.2: a response, interim or
                // final, carries exactly one pseudo-header field, :status, before
                // every regular field, and its value is a status code. A header
                // block that breaks this makes the response malformed, and
                // "Clients MUST NOT accept a malformed response": it fails here,
                // before anything of it is handed over, and its stream is reset
                // (see RefuseResponseAsync). :status used to be read with
                // Int32.TryParse, once per use, and the first of two taken.
                if (!TryReadStatus(Decoded, out var responseStatus, out var malformedStatus))
                {

                    if (EndStream)
                        CloseRemoteIfOpen(Exchange.Stream);

                    _ = RefuseResponseAsync(Exchange, MalformedResponse(Exchange, malformedStatus));

                    return;

                }

                // RFC 9113, Section 8.2: so is one whose regular fields break the
                // rules the server holds a request's to (see TryFindMalformedField).
                if (TryFindMalformedField(Decoded, out var malformedField))
                {

                    if (EndStream)
                        CloseRemoteIfOpen(Exchange.Stream);

                    _ = RefuseResponseAsync(Exchange, MalformedResponse(Exchange, malformedField));

                    return;

                }

                // An interim (1xx) response (RFC 9110 §15.2 — e.g. 100 Continue, 103
                // Early Hints) precedes the final response: record it and keep
                // waiting, rather than mistaking it for the final response.
                if (responseStatus is >= 100 and < 200)
                {
                    Exchange.Interim.Add((responseStatus, Decoded));
                    return;   // do NOT set HeadersReceived — the final HEADERS follow
                }

                Exchange.Headers         = Decoded;
                Exchange.HeadersReceived = true;

                // A CONNECT tunnel: the response :status decides accept (2xx keeps
                // the stream open — subsequent DATA is tunnel bytes) vs. reject.
                if (Exchange.IsTunnel)
                {
                    var status = responseStatus;

                    StoreCookies(Exchange, Decoded);

                    if (status is >= 200 and < 300 && !EndStream)
                    {
                        Exchange.Stream.IsConnectTunnel = true;
                        Exchange.Stream.TunnelInbound   = Channel.CreateUnbounded<byte[]>();
                        Exchange.TunnelStatus.TrySetResult(status);
                    }
                    else
                    {

                        // Rejected (or immediately closed) — no tunnel. An
                        // END_STREAM ends the server's side of the stream too, not
                        // only the exchange: the stream counts until both have ended.
                        if (EndStream)
                            CloseRemoteIfOpen(Exchange.Stream);

                        Exchange.TunnelStatus.TrySetResult(status);
                        RemoveExchange(Exchange.Stream.StreamId);

                        // A rejection leaves our side to us: OpenTunnelAsync throws
                        // and hands the stream to nobody.
                        if (status is < 200 or >= 300)
                            _ = EndRejectedTunnelAsync(Exchange.Stream, AnswerEnded: EndStream);

                    }

                    return;
                }

                // RFC 9113, Section 8.1.1: a response whose content-length is no
                // length, or whose DATA do not add up to it, is malformed, and
                // "Clients MUST NOT accept a malformed response". The value is
                // read now, for a buffered response and a streamed one alike, and
                // one that is no length fails the response here, before its head
                // is handed over — even one that can have no content, which may
                // declare the length of what it leaves out, but no malformed one.
                // A response whose HEADERS end the stream has an empty body, and
                // one held to a length above zero is malformed as well: the
                // server's side has ended, so the stream takes an RST_STREAM only
                // if ours is still open (see RefuseResponseAsync).
                if (!TryParseContentLength(Decoded, out var declaredLength, out var malformed))
                {

                    if (EndStream)
                        CloseRemoteIfOpen(Exchange.Stream);

                    _ = RefuseResponseAsync(Exchange, MalformedResponse(Exchange, malformed));

                    return;

                }

                Exchange.DeclaredContentLength  = declaredLength;
                Exchange.ExpectedBodyLength     = HasNoContent(Exchange, Decoded) ? null : declaredLength;

                if (EndStream && Exchange.ExpectedBodyLength is > 0)
                {

                    CloseRemoteIfOpen(Exchange.Stream);

                    _ = RefuseResponseAsync(Exchange, BodyLengthMismatch(Exchange));

                    return;

                }

                // Before anybody learns of the response: the request it leads to,
                // a redirect's next hop first of all, needs its cookies.
                StoreCookies(Exchange, Decoded);

                // A streaming exchange: surface the response head immediately so the
                // caller can start reading the body (which arrives as DATA), and
                // finalize now if this response has no body/trailers (headers-only).
                if (Exchange.IsStreaming)
                {
                    Exchange.ResponseHead!.TrySetResult(new HTTP2ResponseHead(responseStatus, Decoded));

                    if (EndStream)
                        FinalizeStreamingResponse(Exchange);

                    return;
                }

                // A buffered response that declares more body than it may hold is
                // refused now, before any of it arrives, rather than at the DATA
                // frame that takes it past the limit (see HandleDataAsync) —
                // unless it can have no body at all, whatever it declares, and is
                // held to no length. HEADERS that end the stream and declare a
                // body have been refused above, as malformed.
                //
                // The read loop does not wait for the reset here, as it does not
                // for a rejected CONNECT's (above): should the write lock be busy,
                // it may handle DATA up to the server's END_STREAM before the
                // RST_STREAM goes out, which then crosses that END_STREAM, and
                // the server ignores it (Section 5.1).
                if (Exchange.ExpectedBodyLength is { } declared &&
                    declared > options.MaxResponseBodySize)
                {

                    _ = RefuseResponseAsync(
                            Exchange,
                            new HTTP2ResponseTooLargeException(
                                HTTP2ErrorCode.CANCEL,
                                Exchange.Stream.StreamId,
                                options.MaxResponseBodySize,
                                declared,
                                0,
                                $"Declared content-length {declared} exceeds the {options.MaxResponseBodySize}-byte limit of a buffered response (MaxResponseBodySize). " +
                                $"Stream reset by client: {HTTP2ErrorCode.CANCEL}"
                            )
                        );

                    return;

                }
            }
            else
            {

                // RFC 9113, Section 8.1: trailers carry no pseudo-header fields,
                // and a trailer block with one makes the response malformed. The
                // client used to hand such trailers over.
                if (Decoded.FirstOrDefault(field => field.Name.StartsWith(':')) is { Name: not null } pseudoHeader)
                {

                    if (EndStream)
                        CloseRemoteIfOpen(Exchange.Stream);

                    _ = RefuseResponseAsync(Exchange, MalformedResponse(Exchange, $"pseudo-header field '{pseudoHeader.Name}' in trailers"));

                    return;

                }

                // The rules of Section 8.2 hold for trailers' fields as well.
                if (TryFindMalformedField(Decoded, out var malformedTrailer))
                {

                    if (EndStream)
                        CloseRemoteIfOpen(Exchange.Stream);

                    _ = RefuseResponseAsync(Exchange, MalformedResponse(Exchange, $"{malformedTrailer} in trailers"));

                    return;

                }

                // Trailers that end the stream end the body as well, so it is
                // here, and not at a DATA frame with END_STREAM, that its length
                // is compared with the declared one (Section 8.1.1). Before the
                // trailers are stored: a malformed response hands over none.
                if (EndStream && !HasDeclaredBodyLength(Exchange))
                {

                    CloseRemoteIfOpen(Exchange.Stream);

                    _ = RefuseResponseAsync(Exchange, BodyLengthMismatch(Exchange));

                    return;

                }

                // A second header block is trailers (RFC 9113, Section 8.1).
                Exchange.Trailers = Decoded;

            }

            if (EndStream)
            {
                if (Exchange.IsStreaming)
                    FinalizeStreamingResponse(Exchange);
                else
                    CompleteResponse(Exchange);
            }

        }

        /// <summary>
        /// Discard a response whose header block decodes to a list past the
        /// MAX_HEADER_LIST_SIZE we stated. RFC 9113, Section 10.5.1 lets a client
        /// discard a response it cannot process, and has such a response treated
        /// as malformed: a stream error of type PROTOCOL_ERROR (Section 8.1.1), as
        /// a response without a :status is. The request fails with it, and the
        /// stream is reset, unless the block ended it; the connection and its other
        /// streams go on. What the server sent on the stream before it read our
        /// RST_STREAM is ignored, its header blocks decoded (see HandleHeaders).
        ///
        /// The exchange goes at once, on the read loop, so that nothing more of
        /// the stream reaches it. A block that ends the server's side closes the
        /// stream, if ours has ended as well, and nothing but PRIORITY goes out on
        /// a closed stream (RFC 9113, Section 5.1): the response is discarded, and
        /// that is all. Any other stream is reset with RST_STREAM PROTOCOL_ERROR,
        /// so that the server sends no more of the response, nor we of the
        /// request: decided and done under the write lock, so that nothing of ours
        /// follows it (<see cref="ResetStreamAsync"/>), and a write the request
        /// makes after it fails with that code (see ThrowIfReset). The request
        /// fails, and the stream's slot under MAX_CONCURRENT_STREAMS is free, once
        /// the RST_STREAM is out.
        /// </summary>
        private async Task DiscardOversizedResponseAsync(ClientExchange Exchange, Boolean EndStream, Int64 HeaderListSize)
        {

            var stream = Exchange.Stream;

            RemoveExchange(stream.StreamId);

            if (EndStream)
                CloseRemoteIfOpen(stream);

            var reset = false;

            try
            {
                reset = await ResetStreamAsync(stream, HTTP2ErrorCode.PROTOCOL_ERROR, KeepCode: true);
            }
            catch
            {
                // The write fails only as the connection ends, and every stream with it.
            }
            finally
            {

                FailExchange(Exchange,
                             new HTTP2StreamException(HTTP2ErrorCode.PROTOCOL_ERROR, stream.StreamId,
                                 $"The response header list ({HeaderListSize} bytes uncompressed) exceeds our " +
                                 $"MAX_HEADER_LIST_SIZE ({localSettings.MaxHeaderListSize} bytes)"));

                SignalStreamSlotFreed();

                // The writer loop lets go of what is queued on the stream.
                if (reset)
                    SignalWriterWakeup();

            }

        }

        /// <summary>
        /// Finalize a streaming response at END_STREAM: complete the body channel
        /// (so the reader sees end-of-stream) and hand over the trailers. Mirrors
        /// <see cref="CompleteResponse"/> for the streaming path.
        /// </summary>
        private void FinalizeStreamingResponse(ClientExchange Exchange)
        {
            CloseRemoteIfOpen(Exchange.Stream);
            RemoveExchange(Exchange.Stream.StreamId);

            // In case a body-less response never carried HEADERS through the head
            // path above (defensive — HEADERS always precede END_STREAM), make sure
            // the head is satisfied so a waiting GetResponseAsync can't hang.
            var statusText = Exchange.Headers?.FirstOrDefault(h => h.Name == ":status").Value;
            _ = int.TryParse(statusText, out var status);
            Exchange.ResponseHead!.TrySetResult(new HTTP2ResponseHead(status, Exchange.Headers ?? []));

            Exchange.ResponseChunks!.Writer.TryComplete();
            Exchange.ResponseTrailers!.TrySetResult(Exchange.Trailers);
        }

        #endregion


        #region Response DATA

        private async Task HandleDataAsync(HTTP2Frame Frame)
        {

            var exchange = GetExchange(Frame.StreamId);

            // RFC 9113, Section 6.1: the ENTIRE frame payload counts against flow
            // control — including the Pad Length byte and the padding itself —
            // so the replenish below must return the full length, not just the
            // useful data StripPadding leaves over.
            var flowLength = Frame.Payload.Length;

            // Section 6.9.1: the server may send no more than the windows we have
            // granted it — the connection's, for every DATA frame, and the
            // stream's, while its exchange is here to take the DATA. More is a
            // connection error. The stream's window is what bounds a tunnel or a
            // streamed response the application does not read (below), so it has
            // to hold. The connection's cannot run out as long as it goes back on
            // receipt: half of it goes back once it is owed, and no frame is
            // larger than half of the smallest connection window. It is counted
            // all the same, as the server counts it, so that the count holds
            // should that ever change.
            lock (recvLock)
            {

                streamManager.ConnectionRecvWindow -= flowLength;

                if (exchange is not null)
                    exchange.Stream.RecvWindow -= flowLength;

                if (streamManager.ConnectionRecvWindow < 0 || exchange?.Stream.RecvWindow < 0)
                    throw new HTTP2ConnectionException(HTTP2ErrorCode.FLOW_CONTROL_ERROR,
                                                       "Flow control window exceeded");

            }

            var payload  = StripPadding(Frame, Frame.Payload.AsSpan());
            var length   = payload.Length;

            // The stream window of what the application reads chunk by chunk —
            // tunnel bytes, a streamed response's body — is withheld until it
            // has read them (ReplenishConsumedAsync). That is the client's
            // backpressure: a stream the application does not read gets no more
            // than its window, and the server can send it nothing more until the
            // application reads, so the channel holds no more than a stream
            // window. The rest of the frame — a buffered response's body, which
            // is handed over whole at its end, padding nobody reads, DATA nobody
            // is here to take — goes back now. A chunk the channel does not take,
            // because the stream was reset or given up meanwhile, nobody will
            // read: it is dropped, and its window goes back as well.
            var withheld = 0;

            // Both channels are unbounded, so a write fails only on a channel that
            // is completed: by a reset, which the writer loop may make on a thread
            // of its own (see ResetAfterStreamErrorAsync) between the lookup of the
            // exchange and this write, or by a failure of the exchange. Nothing
            // reads such a channel any more. The chunk is dropped, as DATA on a
            // closed stream is (RFC 9113, Section 6.9) — its window is returned
            // below all the same — rather than throw into this loop, which would
            // end the connection (the client mirror of the server's 2cf453d8).
            if (exchange is not null)
            {

                // RFC 9113, Section 8.1.1: DATA that add up to more than the
                // declared content-length make the response malformed, and that
                // is certain at the frame that takes them past it: no later frame
                // brings the sum back. So the response is refused here, before
                // any of this frame reaches the reader of a streamed body, or a
                // buffered one, as the server refuses such a request. The frame's
                // window goes back to the connection, padding included, as for a
                // body past the limit (below). A tunnel is held to no length.
                if (exchange.ExpectedBodyLength is { } declared &&
                    exchange.ReceivedBodyLength + length > declared)
                {

                    exchange.ReceivedBodyLength += length;

                    await ReplenishReceiveWindowsAsync(null, StreamCredit: 0, ConnectionCredit: flowLength);

                    await RefuseResponseAsync(
                              exchange,
                              MalformedResponse(exchange, $"content-length {declared} exceeded: {exchange.ReceivedBodyLength} bytes of DATA received")
                          );

                    return;

                }

                if (exchange.Stream.IsConnectTunnel)
                {
                    // Tunnel bytes — hand them to the tunnel reader as they arrive.
                    if (length > 0 && exchange.Stream.TunnelInbound!.Writer.TryWrite(payload.ToArray()))
                        withheld = length;
                }
                else if (exchange.IsStreaming)
                {

                    exchange.ReceivedBodyLength += length;

                    // Streaming response body — hand each chunk to the reader as it
                    // arrives, rather than buffering the whole response.
                    if (length > 0 && exchange.ResponseChunks!.Writer.TryWrite(payload.ToArray()))
                        withheld = length;

                }
                else if (exchange.Body.Length + length > options.MaxResponseBodySize)
                {

                    // A buffered body is handed over whole at its end, and its
                    // window goes back on receipt (below): nothing but this limit
                    // keeps a server from making the client hold all it sends. The
                    // frame that would take the body past it is not taken in. Its
                    // window goes back to the connection all the same, padding
                    // included (Sections 6.1 and 6.9): the server has counted it
                    // there, and the connection goes on. Not to the stream, which
                    // the refusal resets.
                    var received = exchange.Body.Length + length;

                    await ReplenishReceiveWindowsAsync(null, StreamCredit: 0, ConnectionCredit: flowLength);

                    await RefuseResponseAsync(
                              exchange,
                              new HTTP2ResponseTooLargeException(
                                  HTTP2ErrorCode.CANCEL,
                                  Frame.StreamId,
                                  options.MaxResponseBodySize,
                                  exchange.DeclaredContentLength,
                                  received,
                                  $"Response body exceeds the {options.MaxResponseBodySize}-byte limit of a buffered response (MaxResponseBodySize): {received} bytes received. " +
                                  $"Stream reset by client: {HTTP2ErrorCode.CANCEL}"
                              )
                          );

                    return;

                }
                else
                {
                    exchange.ReceivedBodyLength += length;
                    exchange.Body.Write(payload);
                }

            }

            // Replenish flow control — batched, not one WINDOW_UPDATE per DATA
            // frame, and for the full payload incl. padding (Section 6.1).
            //
            // The connection's window on receipt, read or not: a tunnel or a
            // streamed response nobody reads keeps no window from the other
            // streams of the connection, and none of them waits for its reader.
            // The stream's for what is not withheld, unless this frame ends the
            // server's side: it can send nothing more on the stream then.
            await ReplenishReceiveWindowsAsync(exchange?.Stream,
                                               StreamCredit:      Frame.EndStream ? 0 : flowLength - withheld,
                                               ConnectionCredit:  flowLength);

            if (Frame.EndStream && exchange is not null)
            {
                if (exchange.Stream.IsConnectTunnel)
                {
                    // The server has ended its side of the tunnel, and the stream
                    // closes once ours has ended too, whichever comes first.
                    CloseRemoteIfOpen(exchange.Stream);
                    exchange.Stream.TunnelInbound!.Writer.TryComplete();
                    RemoveExchange(Frame.StreamId);
                }

                // The body ends with this frame, so its length is compared with
                // the declared one now (Section 8.1.1), as it is where trailers
                // end a body (see CompleteHeaderBlock). The server's side has
                // ended: the stream takes an RST_STREAM only if ours is still open.
                else if (!HasDeclaredBodyLength(exchange))
                {
                    CloseRemoteIfOpen(exchange.Stream);
                    await RefuseResponseAsync(exchange, BodyLengthMismatch(exchange));
                }

                else if (exchange.IsStreaming)
                    FinalizeStreamingResponse(exchange);   // no trailers — END_STREAM on DATA
                else
                    CompleteResponse(exchange);
            }

        }

        /// <summary>
        /// Return flow-control window to the server in batches — accumulate what is
        /// owed per stream and connection-wide, and emit a WINDOW_UPDATE only once
        /// the amount owed crosses half the respective window, instead of one
        /// stream + one connection WINDOW_UPDATE per DATA frame.
        /// <paramref name="StreamCredit"/> is owed on the stream, from a DATA frame
        /// or from what the application has read of it; <paramref name="ConnectionCredit"/>
        /// on the connection, from a DATA frame. <paramref name="Stream"/> is null
        /// for DATA on a stream we no longer track (a straggler), where only the
        /// connection window is returned.
        ///
        /// The stream's window only while the server may still send DATA on it,
        /// and <see cref="SendStreamWindowUpdateAsync"/> asks again once the write
        /// lock is its own: the stream may have ended or been reset meanwhile.
        /// The connection's needs nothing more than half of it owed: all of it
        /// goes back on receipt (see <see cref="HandleDataAsync"/>), so no stream's
        /// unread bytes can keep it from coming due, as they can on the server.
        /// </summary>
        private async Task ReplenishReceiveWindowsAsync(HTTP2Stream?  Stream,
                                                        Int32         StreamCredit,
                                                        Int32         ConnectionCredit)
        {

            UInt32 streamIncrement      = 0,
                   connectionIncrement  = 0;

            lock (recvLock)
            {

                if (StreamCredit > 0 && Stream is not null && MayStillSendData(Stream))
                {
                    Stream.PendingRecvUpdate += StreamCredit;
                    if (Stream.PendingRecvUpdate >= localSettings.InitialWindowSize / 2)
                    {
                        streamIncrement           = (UInt32) Stream.PendingRecvUpdate;
                        Stream.RecvWindow        += streamIncrement;
                        Stream.PendingRecvUpdate  = 0;
                    }
                }

                connectionPendingRecvUpdate += ConnectionCredit;
                if (connectionPendingRecvUpdate >= options.ConnectionWindowSize / 2)
                {
                    connectionIncrement                 = (UInt32) connectionPendingRecvUpdate;
                    streamManager.ConnectionRecvWindow += connectionIncrement;
                    connectionPendingRecvUpdate         = 0;
                }

            }

            if (streamIncrement > 0)
                await SendStreamWindowUpdateAsync(Stream!, streamIncrement);

            if (connectionIncrement > 0)
                await SendFrameAsync(HTTP2Frame.CreateWindowUpdate(0, connectionIncrement));

        }

        /// <summary>
        /// The application has read <paramref name="Count"/> bytes of a tunnel or
        /// of a streamed response (<see cref="HTTP2ClientTunnel.ReadAsync"/>,
        /// <see cref="HTTP2ClientStream.ReadAsync"/>): their stream window, which
        /// was withheld as they arrived (<see cref="HandleDataAsync"/>), goes back
        /// to the server — batched, and only while the server may still send DATA
        /// on the stream. Their connection window went back on receipt.
        ///
        /// Best-effort: only the end of the connection can fail the WINDOW_UPDATE,
        /// and nothing needs the window after that. The bytes are the caller's
        /// all the same.
        /// </summary>
        internal async Task ReplenishConsumedAsync(HTTP2Stream Stream, Int32 Count)
        {
            try
            {
                await ReplenishReceiveWindowsAsync(Stream, StreamCredit: Count, ConnectionCredit: 0);
            }
            catch
            {
                // The connection is ending — nothing left to give back.
            }
        }

        /// <summary>
        /// Send a stream-level WINDOW_UPDATE, if the server may still send DATA on
        /// the stream once the write lock is ours — see <see cref="MayStillSendData"/>.
        /// The window may have been counted while it could, and the stream ended
        /// or reset since: by the read loop, at the server's END_STREAM or
        /// RST_STREAM, which takes no lock, or by a reset of ours, which is made
        /// under the write lock right before its RST_STREAM goes out
        /// (<see cref="ResetStreamAsync"/>). So the WINDOW_UPDATE goes out before
        /// our RST_STREAM, or not at all — never on a stream closed on our side,
        /// which gets nothing but PRIORITY (RFC 9113, Section 5.1).
        /// </summary>
        private async Task SendStreamWindowUpdateAsync(HTTP2Stream Stream, UInt32 Increment)
        {

            var bytes = HTTP2Frame.CreateWindowUpdate(Stream.StreamId, Increment).Serialize();

            await frameWriter.EnterAsync(cancellationToken);

            try
            {

                if (!MayStillSendData(Stream))
                    return;

                await frameWriter.WriteAsync(bytes, cancellationToken);

            }
            finally
            {
                await frameWriter.ExitAsync(cancellationToken);
            }

        }

        /// <summary>
        /// Whether the server may still send DATA on the stream: while it is open,
        /// or closed on our side only. Once the server has ended its side, or the
        /// stream is closed or reset, its receive window matters no more (RFC
        /// 9113, Section 5.1): a stream-level WINDOW_UPDATE would tell the server
        /// nothing, and once the stream is closed, it must not be sent at all.
        /// </summary>
        private static Boolean MayStillSendData(HTTP2Stream Stream)

            => Stream.State is HTTP2StreamState.Open
                            or HTTP2StreamState.HalfClosedLocal;

        #endregion


        #region Refusing a response: content-length (RFC 9113, Section 8.1.1), MaxResponseBodySize

        /// <summary>
        /// Refuse a response: a malformed one (RFC 9113, Section 8.1.1) — whose
        /// pseudo-header fields are not a response's, or whose regular fields
        /// break the rules of Section 8.2, at the header block that carries them
        /// (see <see cref="TryReadStatus"/> and <see cref="TryFindMalformedField"/>),
        /// or whose content-length is no length, or whose DATA do not add up to it — at
        /// its HEADERS, at the DATA frame that takes its body past the declared
        /// length, or where its body ends — with PROTOCOL_ERROR, a stream error
        /// (Section 5.4.2); or a buffered one that would take more than
        /// <see cref="HTTP2ClientOptions.MaxResponseBodySize"/> — at its HEADERS,
        /// for the content-length it declares, or at the DATA frame that would
        /// take its body past the limit — with CANCEL: the server did nothing
        /// wrong there, the client wants no more of the stream.
        ///
        /// Its exchange goes at once, before anything is awaited, so that the read
        /// loop hands nothing more of the stream to it: DATA the server sent
        /// before it read the RST_STREAM finds no exchange, and gives its window
        /// back to the connection (see <see cref="HandleDataAsync"/>). Then the
        /// stream is reset with RST_STREAM and the code of <paramref name="Failure"/>,
        /// which the stream keeps: a write on a streamed request fails with it
        /// (<see cref="ThrowIfReset"/>). A request body still being sent on it
        /// stops there. A stream whose two sides have ended already — the
        /// server's with the malformed response's END_STREAM, which the caller
        /// has closed it with, ours with the request's — is closed, and takes no
        /// RST_STREAM (Section 5.1). Its slot is free then, or once the reset is
        /// on the wire — not before: the stream counts until it is reset, so the
        /// removal of the exchange wakes nobody waiting for a slot, as
        /// <see cref="RemoveExchange"/> would. The response fails last, with
        /// <paramref name="Failure"/>: a caller who goes on with another request
        /// finds the slot free. A streamed one fails what has not arrived of it
        /// — its head, if it is refused at its HEADERS, and its trailers — and
        /// its reader gets the failure after the chunks handed to it before.
        ///
        /// Trailers the server sent before it read the RST_STREAM find no
        /// exchange either: their header block is decoded, for the HPACK table
        /// the server has added to, and dropped (see <see cref="CompleteHeaderBlock(UInt32)"/>).
        /// </summary>
        private async Task RefuseResponseAsync(ClientExchange        Exchange,
                                               HTTP2StreamException  Failure)
        {

            lock (exchangesLock)
                exchanges.Remove(Exchange.Stream.StreamId);

            try
            {

                if (await ResetStreamAsync(Exchange.Stream, Failure.ErrorCode, KeepCode: true))

                    // The writer loop looks again: a request body queued on the
                    // stream is not sent, as the stream is closed now.
                    SignalWriterWakeup();

                SignalStreamSlotFreed();

            }
            catch
            {
                // The write fails only as the connection ends, and every stream with it.
            }

            FailExchange(Exchange, Failure);

        }

        /// <summary>
        /// Read the content-length a response declares (RFC 9113, Section 8.1.1):
        /// <paramref name="ContentLength"/> is null if it declares none. False,
        /// with what is wrong in <paramref name="Malformed"/>, if the response is
        /// malformed for it: a value that is no number of octets (RFC 9110,
        /// Section 8.6: 1*DIGIT — no sign, no blanks, and no list, not even of
        /// equal values, which the server rejects as well), or two fields that
        /// differ. Equal fields are one.
        /// </summary>
        private static Boolean TryParseContentLength(List<(String Name, String Value)>  Headers,
                                                     out Int64?                         ContentLength,
                                                     out String                         Malformed)
        {

            ContentLength  = null;
            Malformed      = "";

            String? first  = null;

            foreach (var (name, value) in Headers)
            {

                if (name != "content-length")
                    continue;

                if (!Int64.TryParse(value,
                                    System.Globalization.NumberStyles.None,
                                    System.Globalization.CultureInfo.InvariantCulture,
                                    out var length))
                {
                    ContentLength  = null;
                    Malformed      = $"invalid content-length '{value}'";
                    return false;
                }

                if (ContentLength is not null && ContentLength != length)
                {
                    ContentLength  = null;
                    Malformed      = $"conflicting content-length values '{first}' and '{value}'";
                    return false;
                }

                ContentLength    = length;
                first          ??= value;

            }

            return true;

        }

        /// <summary>
        /// Read the :status of a response's header block, final or interim (RFC
        /// 9113, Sections 8.1.1 and 8.3.2). False, with what is wrong in
        /// <paramref name="Malformed"/>, if the block is malformed for its
        /// pseudo-header fields — one after a regular field, one other than
        /// :status, a second :status, or none — or for the value of :status,
        /// which is three digits (RFC 9110, Section 15: 3DIGIT — no sign, no
        /// blanks) and no less than 100, where neither a final nor an interim
        /// response can be. A code from 600 to 999 is invalid, not malformed: a
        /// client SHOULD process such a response as if it had a 5xx status, and
        /// it is handed over with its code, as the HTTP/1.1 and the HTTP/3
        /// clients hand it over.
        /// </summary>
        private static Boolean TryReadStatus(List<(String Name, String Value)>  Headers,
                                             out Int32                          Status,
                                             out String                         Malformed)
        {

            Status           = 0;
            Malformed        = "";

            String? value    = null;
            var regularSeen  = false;

            foreach (var (name, fieldValue) in Headers)
            {

                if (!name.StartsWith(':'))
                {
                    regularSeen = true;
                    continue;
                }

                if (regularSeen)
                {
                    Malformed = $"pseudo-header field '{name}' after a regular field";
                    return false;
                }

                if (name != ":status")
                {
                    Malformed = $"pseudo-header field '{name}' in a response";
                    return false;
                }

                if (value is not null)
                {
                    Malformed = "duplicate pseudo-header field ':status'";
                    return false;
                }

                value = fieldValue;

            }

            if (value is null)
            {
                Malformed = "missing :status";
                return false;
            }

            if (value.Length != 3 || !value.All(Char.IsAsciiDigit) || value[0] == '0')
            {
                Malformed = $"invalid :status '{value}'";
                return false;
            }

            Status = (value[0] - '0') * 100 + (value[1] - '0') * 10 + (value[2] - '0');
            return true;

        }

        /// <summary>
        /// Fields that carry connection-specific semantics in HTTP/1.1, which an
        /// HTTP/2 message must not carry (RFC 9113, Section 8.2.2): the same set
        /// the server refuses in a request.
        /// </summary>
        private static readonly HashSet<String> ConnectionSpecificFields = new (StringComparer.Ordinal)
            { "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade" };

        /// <summary>
        /// Whether a response's header block or trailers carry a field that
        /// makes the response malformed (RFC 9113, Section 8.2), with what is wrong
        /// in <paramref name="Malformed"/>: an empty name, a character a field must
        /// not carry (Section 8.2.1, <see cref="HTTP2FieldCharacters"/>), a name
        /// that is not lowercase, a connection-specific field, or a te with
        /// any value other than "trailers" (Section 8.2.2). These are the rules
        /// the server holds a request's fields to (HTTP2Connection's
        /// ValidateRegularHeaderField), and nghttp2's, which curl uses, a
        /// response's — with nghttp2's te, which reads "trailers" in any case, as
        /// RFC 9110's ABNF does, and as the server does.
        /// Pseudo-header fields are TryReadStatus's.
        /// </summary>
        private static Boolean TryFindMalformedField(List<(String Name, String Value)>  Headers,
                                                     out String                         Malformed)
        {

            foreach (var (name, value) in Headers)
            {

                if (name.Length == 0)
                {
                    Malformed = "empty field name";
                    return true;
                }

                // Section 8.2.1: the characters of every field, a pseudo-header
                // field's value included.
                if (HTTP2FieldCharacters.TryFindViolation(name, value, out Malformed))
                    return true;

                if (name[0] == ':')
                    continue;

                if (name.Any(Char.IsAsciiLetterUpper))
                {
                    Malformed = $"field name '{name}' is not lowercase";
                    return true;
                }

                if (ConnectionSpecificFields.Contains(name))
                {
                    Malformed = $"connection-specific field '{name}'";
                    return true;
                }

                if (name == "te" && !value.Equals("trailers", StringComparison.OrdinalIgnoreCase))
                {
                    Malformed = $"te '{value}' other than \"trailers\"";
                    return true;
                }

            }

            Malformed = "";
            return false;

        }

        /// <summary>
        /// Whether a response's body, which has ended, is as long as it declares:
        /// true as well for one held to no length (<see cref="ClientExchange.ExpectedBodyLength"/>).
        /// </summary>
        private static Boolean HasDeclaredBodyLength(ClientExchange Exchange)

            => Exchange.ExpectedBodyLength is not { } declared ||
               Exchange.ReceivedBodyLength == declared;

        /// <summary>
        /// The failure of a malformed response (RFC 9113, Section 8.1.1): a stream
        /// error of type PROTOCOL_ERROR, which the stream is reset with.
        /// </summary>
        private static HTTP2StreamException MalformedResponse(ClientExchange Exchange, String Reason)

            => new (HTTP2ErrorCode.PROTOCOL_ERROR,
                    Exchange.Stream.StreamId,
                    $"Malformed response: {Reason}");

        /// <summary>
        /// The failure of a response whose body ended other than it declared.
        /// </summary>
        private static HTTP2StreamException BodyLengthMismatch(ClientExchange Exchange)

            => MalformedResponse(Exchange,
                                 $"content-length {Exchange.ExpectedBodyLength} does not match the {Exchange.ReceivedBodyLength} bytes of DATA received");

        /// <summary>
        /// Whether a response can have no content, whatever content-length it
        /// declares (RFC 9110, Section 6.4.1): the answer to a HEAD request, a 204
        /// and a 304. RFC 9113, Section 8.1.1 lets such a response give the
        /// length of the representation it leaves out, and a DATA frame may still
        /// end its stream, empty. (A 1xx is no final response, and is never asked
        /// about.)
        /// </summary>
        private static Boolean HasNoContent(ClientExchange                     Exchange,
                                            List<(String Name, String Value)>  ResponseHeaders)

            => Exchange.RequestHeaders.FirstOrDefault(header => header.Name == ":method").Value == "HEAD" ||
               ResponseHeaders.        FirstOrDefault(header => header.Name == ":status").Value is "204" or "304";

        #endregion


        #region WINDOW_UPDATE / PING / RST_STREAM / GOAWAY

        private void HandleWindowUpdate(HTTP2Frame Frame)
        {

            if (Frame.Length != 4)
                throw new HTTP2ConnectionException(HTTP2ErrorCode.FRAME_SIZE_ERROR, "WINDOW_UPDATE must be 4 bytes");

            var increment = BinaryPrimitives.ReadUInt32BigEndian(Frame.Payload) & 0x7FFFFFFFu;
            if (increment == 0)
                return;

            if (Frame.StreamId == 0)
            {
                lock (flowLock)
                    streamManager.ConnectionSendWindow += increment;
            }
            else
            {

                // To the stream, not through its exchange: a request body may go on
                // after its response has ended and taken the exchange along (RFC
                // 9113, Section 8.1), and without the server's credit it stops for
                // good once its send window has run out. A stream that is closed
                // takes the credit harmlessly, or is no longer there to take it.
                var stream = streamManager.TryGetStream(Frame.StreamId);
                if (stream is not null)
                    lock (flowLock)
                        stream.SendWindow += increment;

            }

            SignalWriterWakeup();

        }

        private async Task HandlePingAsync(HTTP2Frame Frame)
        {
            if (Frame.Length != 8)
                throw new HTTP2ConnectionException(HTTP2ErrorCode.FRAME_SIZE_ERROR, "PING must be 8 bytes");

            if (Frame.IsAck)
            {
                // A keepalive PING we sent just came back — the connection is alive.
                lock (pingLock)
                {
                    if (pendingPingAck is not null && Frame.Payload.AsSpan().SequenceEqual(pendingPingPayload))
                        pendingPingAck.TrySetResult();
                }
                return;
            }

            await SendFrameAsync(HTTP2Frame.CreatePingAck(Frame.Payload));
        }

        /// <summary>
        /// Optional liveness probe: after each idle interval, send a PING and expect
        /// its ACK back within KeepAliveTimeout. A missing ACK means the connection
        /// (or the network path) is dead — tear it down so waiting requests fail
        /// fast instead of hanging on a silently-broken socket.
        /// </summary>
        private async Task KeepAliveLoopAsync()
        {
            try
            {
                while (!cancellationToken.IsCancellationRequested)
                {
                    await Task.Delay(options.KeepAliveInterval, options.TimeProvider, cancellationToken);

                    // Skip the probe if we've seen inbound traffic recently.
                    if (options.TimeProvider.GetElapsedTime(Interlocked.Read(ref lastActivityTimestamp)) < options.KeepAliveInterval)
                        continue;

                    var payload = new byte[8];
                    System.Security.Cryptography.RandomNumberGenerator.Fill(payload);

                    var ackTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    lock (pingLock) { pendingPingAck = ackTcs; pendingPingPayload = payload; }

                    await SendFrameAsync(HTTP2Frame.CreatePing(payload));

                    try
                    {
                        await ackTcs.Task.WaitAsync(options.KeepAliveTimeout, options.TimeProvider, cancellationToken);
                    }
                    catch (TimeoutException)
                    {
                        FailAllExchanges(new HTTP2ConnectionException(HTTP2ErrorCode.NO_ERROR,
                            "Keepalive PING not acknowledged — connection is unresponsive"));

                        // On the thread pool, as at the end of the read loop (see
                        // RunAsync): not the callers' continuations on this loop.
                        _ = connectionCts.CancelAsync();

                        return;
                    }
                    finally
                    {
                        lock (pingLock) { pendingPingAck = null; }
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Connection ended — nothing to do.
            }
        }

        private void HandleRstStream(HTTP2Frame Frame)
        {
            var exchange = GetExchange(Frame.StreamId);
            if (exchange is null)
            {
                ResetAfterResponse(Frame);
                return;
            }

            var code = (HTTP2ErrorCode) BinaryPrimitives.ReadUInt32BigEndian(Frame.Payload);

            // The reset abandons what is queued on the stream, and every write
            // waiting for it fails (HTTP2Stream.Reset); the writer loop skips a
            // closed stream, and needs no wakeup for it.
            exchange.Stream.ResetByPeer(code);
            RemoveExchange(Frame.StreamId);

            // A tunnel exchange has no buffered-response Completion to fail and is
            // never auto-retried; surface the reset to whoever is opening/using it.
            if (exchange.IsTunnel)
            {
                exchange.TunnelStatus.TrySetException(
                    new HTTP2StreamException(code, Frame.StreamId, $"CONNECT stream reset by server: {code}"));
                return;
            }

            // A streaming exchange is likewise never auto-retried (its outbound
            // chunks aren't buffered for replay); surface the reset on the response
            // side (head / body channel / trailers).
            if (exchange.IsStreaming)
            {
                FailStreaming(exchange,
                    new HTTP2StreamException(code, Frame.StreamId, $"Stream reset by server: {code}"));
                return;
            }

            if (code == HTTP2ErrorCode.REFUSED_STREAM)
            {
                // RFC 9113 §8.1: REFUSED_STREAM guarantees the request was NOT
                // processed, so it is side-effect-safe to retry verbatim on a fresh
                // stream of this same connection — do so, bounded.
                if (exchange.RetryCount < options.MaxRefusedStreamRetries)
                {
                    exchange.RetryCount++;
                    _ = RetryExchangeAsync(exchange);
                }
                else
                {
                    exchange.Completion.TrySetException(
                        new HTTP2RequestNotProcessedException(code,
                            $"Server refused the stream after {exchange.RetryCount} retries"));
                }
            }
            else
            {
                exchange.Completion.TrySetException(
                    new HTTP2StreamException(code, Frame.StreamId, $"Stream reset by server: {code}"));
            }

        }

        /// <summary>
        /// An RST_STREAM for a stream that has no exchange any more, mostly because
        /// its response is complete. Our side of the stream may still be open all
        /// the same — a streamed request the caller has not ended, or a request
        /// body still being sent — and RFC 9113, Section 8.1 lets a server that
        /// has answered in full ask for the rest of the request not to be sent,
        /// with RST_STREAM NO_ERROR. The response stands: a client must not
        /// discard it over such a reset. But the stream is closed now, and nothing
        /// more of ours goes out on it (Section 5.1), so it is reset here as it
        /// would be with its exchange. A stream closed on both sides already stays
        /// as it is, and so does a stream we never opened.
        /// </summary>
        private void ResetAfterResponse(HTTP2Frame Frame)
        {

            var stream = streamManager.TryGetStream(Frame.StreamId);

            if (stream is null || stream.State == HTTP2StreamState.Closed)
                return;

            // What is queued on the stream is abandoned with it: a body waiting
            // for send window gives up, and so does a write (HTTP2Stream.Reset).
            stream.ResetByPeer((HTTP2ErrorCode) BinaryPrimitives.ReadUInt32BigEndian(Frame.Payload));

            // And its slot is free, which no removal of its exchange says any more.
            SignalStreamSlotFreed();

        }

        private void HandleGoAway(HTTP2Frame Frame)
        {
            var lastStreamId = BinaryPrimitives.ReadUInt32BigEndian(Frame.Payload.AsSpan(0, 4)) & 0x7FFFFFFFu;
            var code         = (HTTP2ErrorCode) BinaryPrimitives.ReadUInt32BigEndian(Frame.Payload.AsSpan(4, 4));

            // Streams above lastStreamId were definitely not processed (RFC 9113
            // §6.8) — fail them with the retry-safe exception so a caller (or a
            // connection pool) can re-issue them on a new connection. Noted under
            // the lock that registers exchanges, so that every exchange is either
            // among these or refused its stream (see RegisterExchange).
            List<ClientExchange> abandoned;
            lock (exchangesLock)
            {
                goawayLastStreamId  = lastStreamId;
                goawayErrorCode     = code;
                goawayReceived      = true;
                abandoned           = exchanges.Where(kv => kv.Key > lastStreamId).Select(kv => kv.Value).ToList();
            }

            unusable.TrySetResult();   // the peer accepts no new streams — pool should route elsewhere

            foreach (var ex in abandoned)
            {

                // The server will not act on such a stream, and ignores every
                // frame we send on it (§6.8): the stream is over, as though it had
                // never been opened. So it is closed here, by a reset of our own
                // that sends nothing, as a stream a GOAWAY catches before its
                // HEADERS go out is (RegisterExchange). It used to stay open until
                // the connection ended: a request body still being sent there, and
                // the writes of a streamed request or a tunnel, went out into the
                // void, at the cost of the streams the server still serves, and an
                // accepted tunnel read nothing more, yet waited — only a server
                // that breaks §6.8 leaves one above its last-stream-id, as
                // answering the CONNECT is acting on it. Now what is queued on the
                // stream is abandoned, a write there fails, and a tunnel reads its
                // end, null, as after the server's RST_STREAM (HTTP2Stream.Reset).
                // Closed before the exchange fails, as RegisterExchange closes the
                // stream before it refuses the request: whoever hears of the
                // failure finds the stream closed.
                ex.Stream.Reset();

                RemoveExchange(ex.Stream.StreamId);
                FailExchange(ex,
                    new HTTP2RequestNotProcessedException(code,
                        $"Server sent GOAWAY (lastStreamId={lastStreamId}, {code}) — request not processed"));

            }

            // A request waiting for a stream slot will get none on this
            // connection: wake it, to be refused (see WaitForStreamSlotAsync).
            SignalStreamSlotFreed();

        }

        /// <summary>
        /// RFC 8336, Section 2: the server's Origin Set — the origins it claims this
        /// connection is authoritative for. Purely informational here: this client
        /// pools per origin (see <see cref="HTTP2ClientPool"/>) and so never
        /// coalesces requests for a second origin onto an existing connection. It is
        /// surfaced because it is the input such a decision would need.
        ///
        /// Null until (and unless) an ORIGIN frame arrives; the RFC's default is
        /// "the Origin Set is unbounded", which is a different statement from an
        /// announced empty set.
        /// </summary>
        public IReadOnlyList<String>? OriginSet { get; private set; }

        /// <summary>
        /// Whether the server announced that it takes an extended CONNECT
        /// (SETTINGS_ENABLE_CONNECT_PROTOCOL, RFC 8441, Section 3) - what a
        /// WebSocket over this connection is opened with. Known once
        /// <see cref="StartAsync"/> has returned: a server says so in its
        /// first SETTINGS. A client must not send <c>:protocol</c> to a server
        /// that has not.
        /// </summary>
        public Boolean ServerEnablesConnectProtocol
            => remoteSettings.EnableConnectProtocol;

        private void HandleOrigin(HTTP2Frame Frame)
        {

            // RFC 8336, Section 2.1: an ORIGIN frame on any stream other than 0 is
            // invalid and MUST be ignored — pointedly not a connection error.
            if (Frame.StreamId != 0)
                return;

            // Section 2.4: the Origin Set only means anything if the connection is
            // authenticated, and h2c authenticates nothing. Learning it over
            // cleartext would let anyone on the path claim any origin.
            if (!isSecure)
                return;

            // Section 2.3: each frame *replaces* nothing — origins accumulate over
            // the life of the connection.
            OriginSet = [.. OriginSet ?? [], .. HTTP2Frame.ParseOrigins(Frame.Payload ?? [])];

        }

        /// <summary>
        /// RFC 7838: alternative services the server has advertised, keyed by the
        /// origin they apply to. Like <see cref="OriginSet"/> this is informational
        /// — acting on an alternative means connecting over a different protocol or port,
        /// which this single-origin, HTTP/2-only client does not do. It is surfaced
        /// because it is the input such a decision would need, and because the
        /// obvious future use (an HTTP/3 endpoint) is exactly what RFC 7838 exists
        /// for.
        /// </summary>
        public IReadOnlyDictionary<String, IReadOnlyList<HTTPAlternativeService>> AlternativeServices
            => alternativeServices;

        private readonly Dictionary<String, IReadOnlyList<HTTPAlternativeService>> alternativeServices =
            new(StringComparer.OrdinalIgnoreCase);

        private void HandleAltSvc(HTTP2Frame Frame)
        {

            if (!HTTP2Frame.TryParseAltSvc(Frame.Payload ?? [], out var origin, out var fieldValue))
                return;

            // RFC 7838, Section 4: on stream 0 the origin must be present, on any
            // other stream it must be absent. Either mismatch makes the frame
            // invalid, and the remedy the RFC gives is to ignore it — there is no
            // error code for a bad ALTSVC, because it is advisory.
            if (Frame.StreamId == 0)
            {
                if (origin.Length == 0)
                    return;
            }
            else
            {
                if (origin.Length != 0)
                    return;

                // The origin is the one the stream's request named.
                lock (exchangesLock)
                {
                    if (!exchanges.TryGetValue(Frame.StreamId, out var exchange))
                        return;

                    var scheme    = exchange.RequestHeaders.FirstOrDefault(h => h.Name == ":scheme").Value;
                    var authority = exchange.RequestHeaders.FirstOrDefault(h => h.Name == ":authority").Value;

                    if (scheme is null || authority is null)
                        return;

                    origin = $"{scheme}://{authority}";
                }
            }

            var parsed = HTTPAlternativeService.Parse(fieldValue, out var clear);

            lock (alternativeServices)
            {
                // "clear" is an instruction to forget, not an empty list to store.
                if (clear)
                    alternativeServices.Remove(origin);
                else if (parsed.Count > 0)
                    alternativeServices[origin] = parsed;
            }

        }

        /// <summary>
        /// Fail an exchange, routing to the streaming vehicles or the buffered Completion as appropriate.
        /// A tunnel fails only while its CONNECT waits for an answer: an accepted
        /// one has its status, and what it reads ends with the reset of its
        /// stream, at the server's RST_STREAM, at a GOAWAY that leaves the stream
        /// unprocessed (<see cref="HandleGoAway"/>), or at the end of the
        /// connection (<see cref="RunAsync"/>).
        /// </summary>
        private static void FailExchange(ClientExchange Exchange, Exception Ex)
        {
            if (Exchange.IsStreaming)
                FailStreaming(Exchange, Ex);
            else if (Exchange.IsTunnel)
                Exchange.TunnelStatus.TrySetException(Ex);
            else
                Exchange.Completion.TrySetException(Ex);
        }

        /// <summary>
        /// Propagate a failure to a streaming exchange's head, body channel, and trailers.
        /// </summary>
        private static void FailStreaming(ClientExchange Exchange, Exception Ex)
        {
            Exchange.ResponseHead?.TrySetException(Ex);
            Exchange.ResponseChunks?.Writer.TryComplete(Ex);
            Exchange.ResponseTrailers?.TrySetException(Ex);
        }

        #endregion


        #region Flow control (send) + the priority-aware DATA writer (RFC 9218)

        /// <summary>
        /// Wake the DATA writer loop, if it waits for something to send (see
        /// <see cref="DataWriterLoopAsync"/>) — DATA was queued, or a send window
        /// grew — then arm a fresh signal for its next wait.
        /// </summary>
        private void SignalWriterWakeup()
        {
            TaskCompletionSource previous;
            lock (flowLock)
            {
                previous      = windowChanged;
                windowChanged = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            }
            previous.TrySetResult();
        }

        /// <summary>
        /// Give send window back to a stream and to the connection: the window the
        /// writer loop took for DATA that did not go out, or for more than it took
        /// off the queue. The server counts only DATA it gets, and a connection
        /// window short of every frame kept off the wire would, frame by frame,
        /// stall every upload on the connection. The writer loop's next pick sees
        /// it; nothing else waits for window.
        /// </summary>
        private void GiveBackWindow(HTTP2Stream Stream, Int32 Bytes)
        {
            lock (flowLock)
            {
                Stream.SendWindow                  += Bytes;
                streamManager.ConnectionSendWindow += Bytes;
            }
        }

        /// <summary>
        /// Queue <paramref name="Data"/> on the stream (and, if
        /// <paramref name="EndStream"/>, our END_STREAM after it) for the writer
        /// loop to send, and wake the loop. The returned task completes once the
        /// last frame of it is sure to go out next: with the write lock the writer
        /// loop's, right before the write (<see cref="SendDataAsync"/>). Whatever
        /// the caller sends after it — the request's trailers, the HEADERS of the
        /// next request — waits for that lock, and goes out behind it.
        ///
        /// It is canceled instead once it never will go out: with the stream's own
        /// token once the stream is reset — before this call, while the DATA waits
        /// in the queue (<see cref="HTTP2OutboundQueue.AbandonAll"/>), or while the
        /// writer loop waits with it for the write lock; with the connection's
        /// token, once the connection ends; and with <paramref name="CancellationToken"/>,
        /// the caller's, once that is cancelled. That one ends only the wait: the
        /// DATA stays queued, and still goes out, in order. One wait per token
        /// rather than one on a linked token: the cancellation then carries the
        /// token that fired, and the caller can tell a reset from the end of the
        /// connection, and from its own token.
        /// </summary>
        internal Task EnqueueDataAsync(HTTP2Stream        Stream,
                                       Byte[]             Data,
                                       Boolean            EndStream,
                                       CancellationToken  CancellationToken = default)
        {

            var completion = Stream.OutboundQueue.EnqueueAsync(Data, EndStream);

            SignalWriterWakeup();

            var sent = completion.WaitAsync(cancellationToken);

            return CancellationToken.CanBeCanceled
                       ? sent.WaitAsync(CancellationToken)
                       : sent;

        }

        /// <summary>
        /// The single task that writes every DATA frame of this connection — the
        /// request bodies, buffered or streamed, the tunnels' bytes, and every
        /// END_STREAM on DATA — the mirror of the server's writer loop. Producers
        /// used to write their DATA themselves, each taking send window and the
        /// write lock as it could: once a window ran out, whoever the thread pool
        /// woke first took the next one, and a bulk upload, which took its next
        /// window right after its last frame, mostly won it over a small message
        /// waiting on another stream. Now they queue their DATA on their stream's
        /// <see cref="HTTP2OutboundQueue"/> (<see cref="EnqueueDataAsync"/>), and
        /// this loop alone decides whose bytes go out next, a DATA frame at a
        /// time, by RFC 9218 urgency and incremental (<see cref="HTTP2SendOrder"/>):
        /// the priority each stream's request asked the server for
        /// (<see cref="HTTP2Priority.Of"/>), or a later
        /// <see cref="UpdatePriorityAsync"/>. RFC 9218 orders the server's sending;
        /// that the client orders its own by the same signal is our choice. A
        /// message on an urgent stream so waits for the DATA frame being written,
        /// not for what a bulk upload on a less urgent stream still has queued.
        /// What the loop has handed to the transport is beyond it: bytes in the
        /// TLS and TCP send buffers go out first, whatever their stream.
        ///
        /// Runs for the connection's whole life, from <see cref="StartAsync"/>,
        /// alongside the read loop, and ends with the connection's cancellation.
        /// Nothing else may end it, since every body on the connection goes out
        /// through it. Its failures are handled the way the server's writer loop
        /// handles its own: a stream error resets that one stream, and the loop
        /// goes on (<see cref="ResetAfterStreamErrorAsync"/>); anything else ends
        /// the connection at once, with GOAWAY INTERNAL_ERROR, and fails every
        /// request on it with the reason, rather than leave the connection taking
        /// requests whose bodies nothing would send.
        ///
        /// While it has DATA to send, the loop holds a batch open on the frame
        /// writer (<see cref="HTTP2FrameWriter.BeginBatch"/>), and flushes once
        /// it runs out, as the server's does.
        /// </summary>
        private async Task DataWriterLoopAsync()
        {

            var batchOpen = false;

            try
            {

                while (!cancellationToken.IsCancellationRequested)
                {

                    // The wakeup is taken before the scan, not after it. A
                    // stream that opens, queues its DATA and signals between the
                    // scan and the pick below completes the very wakeup taken
                    // here, and the wait ends at once. Taken after the scan, it
                    // was the fresh one SignalWriterWakeup had just armed in its
                    // place: that stream was not among the candidates, and the
                    // loop slept with its DATA queued, until something unrelated
                    // woke it — on a connection with nothing else going on, until
                    // the idle timeout ended the connection.
                    Task wakeup;

                    lock (flowLock)
                        wakeup = windowChanged.Task;

                    var candidates = streamManager.GetSendableStreams();

                    HTTP2Stream? stream    = null;
                    var          reserved  = 0;

                    lock (flowLock)
                    {

                        stream = HTTP2SendOrder.PickNext(candidates, streamManager.ConnectionSendWindow, out var needsWindow);

                        if (stream is not null && needsWindow)
                        {

                            // PickNext confirmed both windows are positive for a
                            // pick that needs window, so this is always > 0.
                            reserved = (Int32) Math.Min(Math.Min(stream.SendWindow, streamManager.ConnectionSendWindow),
                                                        remoteSettings.MaxFrameSize);

                            stream.SendWindow                  -= reserved;
                            streamManager.ConnectionSendWindow -= reserved;

                        }

                    }

                    if (stream is null)
                    {

                        // Nothing to send, or nothing the windows allow: the batch
                        // ends, and what it wrote goes out before the loop sleeps.
                        // A server waiting for that DATA could not otherwise grant
                        // the window that would let the loop go on. Then one more
                        // scan, under a wakeup of its own, for a stream that
                        // queued meanwhile.
                        if (batchOpen)
                        {
                            batchOpen = false;
                            await frameWriter.EndBatchAsync(cancellationToken);
                            continue;
                        }

                        await wakeup.WaitAsync(cancellationToken);
                        continue;

                    }

                    // DATA to send: the frames this loop writes one after the
                    // other go out with one flush at the end of the batch.
                    if (!batchOpen)
                    {
                        frameWriter.BeginBatch();
                        batchOpen = true;
                    }

                    var taken = stream.OutboundQueue.TakeChunk(reserved);

                    if (taken is null)
                    {

                        // The stream was reset between the pick and the take, and
                        // its queue abandoned.
                        if (reserved > 0)
                            GiveBackWindow(stream, reserved);

                        continue;

                    }

                    var (chunk, endStream, _, completion) = taken.Value;

                    if (chunk.Length < reserved)
                        GiveBackWindow(stream, reserved - chunk.Length);

                    stream.LastServedSequence = Interlocked.Increment(ref writerSequence);

                    try
                    {

                        // The producer's task goes to the write of the last frame of
                        // its DATA, which completes it once that frame is sure to go
                        // out next (see SendDataAsync).
                        if (chunk.Length > 0 || endStream)
                            await SendDataAsync(stream, chunk, endStream, completion);

                        // An empty item without END_STREAM sends nothing: it says
                        // that what was queued before it is out, which trailers
                        // wait for (see EndRequestWithTrailersAsync).
                        else
                            completion?.TrySetResult();

                    }
                    catch (HTTP2StreamException e)
                    {
                        await ResetAfterStreamErrorAsync(stream, e);
                    }
                    finally
                    {

                        // A producer whose last frame did not go out learns it here;
                        // one whose frame did was told so as it went. Canceled with
                        // the stream's token if the stream was reset, as every
                        // write on a reset stream is, or else with the
                        // connection's, which is ending.
                        completion?.TrySetCanceled(stream.WasReset ? stream.CancellationToken : cancellationToken);

                    }

                }

            }
            catch (Exception) when (cancellationToken.IsCancellationRequested)
            {
                // The connection is ending — normal. A write going out when it
                // did fails with the cancellation, or, once the read loop has
                // closed the transport under it (see CloseTransportAsync), with
                // what the transport says when closed: an IOException, an
                // ObjectDisposedException. Neither is a failure of this loop.
            }
            catch (Exception e)
            {

                // Anything else leaves the connection without its writer, while the
                // read loop would go on, and requests would still start: their
                // HEADERS would go out, sent by their own tasks, but no body ever
                // would, and their streams would hold their slots until the
                // connection ended. So end it now: every request on it fails with
                // the reason, the server gets a GOAWAY, and the cancellation stops
                // the read loop. Write-only, as the read loop is still the
                // transport's reader. Cancelled with CancelAsync(): what waits
                // with the token goes on on the thread pool, not on this loop.
                HTTP2EventSource.Log.ConnectionError("WRITER_LOOP", e.ToString());

                FailAllExchanges(e);

                if (batchOpen)
                {
                    batchOpen = false;
                    frameWriter.AbandonBatch();
                }

                try
                {
                    await SendFrameAsync(HTTP2Frame.CreateGoAway(streamManager.LastPeerStreamId,
                                                                 HTTP2ErrorCode.INTERNAL_ERROR,
                                                                 "Internal client error"));
                }
                catch
                {
                    // Best-effort: the transport may be what failed.
                }

                _ = connectionCts.CancelAsync();

            }
            finally
            {
                // Ended by the connection's end: a GOAWAY, if one goes out, takes
                // along what the batch wrote.
                if (batchOpen)
                    frameWriter.AbandonBatch();
            }

        }

        /// <summary>
        /// A stream error in the writer loop's turn for one stream: DATA on a
        /// stream whose sending side has ended, say, which a write racing the end
        /// of its request queues (see <see cref="SendDataAsync"/>). The loop reads
        /// nothing from the server, so the error is ours, and confined to its
        /// stream (RFC 9113, Section 5.4.2): it must not end the loop that sends
        /// every other stream's body. The stream is reset with INTERNAL_ERROR, not
        /// with the code the exception carries; the event log keeps both code and
        /// message.
        ///
        /// The reset comes before the RST_STREAM takes the write lock, so nothing
        /// more of the stream follows it onto the wire, and what is queued on the
        /// stream fails, with the code of the RST_STREAM (<see cref="ThrowIfReset"/>).
        /// Then the response side of the stream fails with it, as it does after the
        /// server's RST_STREAM, and the stream's slot under MAX_CONCURRENT_STREAMS
        /// is free. A response the server has completed in the meantime stands.
        /// </summary>
        private async Task ResetAfterStreamErrorAsync(HTTP2Stream Stream, HTTP2StreamException Error)
        {

            HTTP2EventSource.Log.StreamError((Int32) Error.StreamId, Error.ErrorCode.ToString(), Error.Message);

            Stream.Reset(HTTP2ErrorCode.INTERNAL_ERROR);

            await SendFrameAsync(HTTP2Frame.CreateRstStream(Stream.StreamId, HTTP2ErrorCode.INTERNAL_ERROR));

            ClientExchange? exchange;

            lock (exchangesLock)
            {
                if (exchanges.TryGetValue(Stream.StreamId, out exchange))
                    exchanges.Remove(Stream.StreamId);
            }

            if (exchange is not null)
                FailExchange(exchange,
                             new HTTP2StreamException(HTTP2ErrorCode.INTERNAL_ERROR, Stream.StreamId,
                                                      $"Stream reset by client: {HTTP2ErrorCode.INTERNAL_ERROR}"));

            SignalStreamSlotFreed();

        }

        #endregion


        #region Exchange bookkeeping

        private sealed class ClientExchange
        {
            // The stream this attempt is on — reassigned when a refused request is
            // retried on a fresh stream.
            public HTTP2Stream                          Stream          { get; set; } = null!;

            // Request definition, kept so a REFUSED_STREAM can be re-issued verbatim.
            public required List<(String Name, String Value)> RequestHeaders { get; init; }
            public required byte[]?                     RequestBody     { get; init; }
            public required bool                        HasBody         { get; init; }
            public required CancellationToken           RequestToken    { get; init; }
            public int                                  RetryCount      { get; set; }

            // The request the cookies of the response belong to (null where it
            // sets none: a plain CONNECT), and the cookies the jar gave it.
            public (URIScheme Scheme, String Authority, String Path)?  CookiesFrom  { get; init; }
            public String?                              JarCookies      { get; init; }

            // CONNECT-tunnel exchange: completed with the response :status when the
            // response HEADERS arrive (a 2xx keeps the stream open as a tunnel).
            public bool                                 IsTunnel        { get; init; }
            public TaskCompletionSource<int>            TunnelStatus    { get; } =
                new(TaskCreationOptions.RunContinuationsAsynchronously);

            // Streaming exchange (HTTP2ClientStream): the response is delivered
            // incrementally rather than buffered — a head TCS (status + headers), a
            // body-chunk channel, and a trailers TCS, all shared with the handle.
            public bool                                                          IsStreaming      { get; init; }
            public TaskCompletionSource<HTTP2ResponseHead>?                      ResponseHead     { get; init; }
            public Channel<byte[]>?                                             ResponseChunks   { get; init; }
            public TaskCompletionSource<List<(String Name, String Value)>>?      ResponseTrailers { get; init; }

            // Response accumulation (reset between retry attempts). The header
            // block is accumulated by the connection (headerBlock).
            public MemoryStream                         Body            { get; } = new();
            public List<(String Name, String Value)>?   Headers         { get; set; }
            public List<(String Name, String Value)>    Trailers        { get; set; } = [];
            public List<(int Status, List<(String Name, String Value)> Headers)> Interim { get; set; } = [];
            public bool                                 HeadersReceived { get; set; }

            // RFC 9113, Section 8.1.1: the content-length the final response
            // declares, if any; the length its body must add up to — the declared
            // one, unless the response can have no content (HasNoContent); and
            // the DATA payload its body has brought so far, buffered or streamed.
            public Int64?                               DeclaredContentLength  { get; set; }
            public Int64?                               ExpectedBodyLength     { get; set; }
            public Int64                                ReceivedBodyLength     { get; set; }

            public TaskCompletionSource<HTTP2Response>  Completion      { get; } =
                new(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        private ClientExchange? GetExchange(UInt32 StreamId)
        {
            lock (exchangesLock)
                return exchanges.TryGetValue(StreamId, out var ex) ? ex : null;
        }

        private void RemoveExchange(UInt32 StreamId)
        {

            lock (exchangesLock)
                exchanges.Remove(StreamId);

            // Its stream has mostly just closed: the response has ended a request
            // that had ended, or a reset has ended both. One whose request body
            // is still being sent closes later, and says so where it does (see
            // CloseLocalIfOpen).
            SignalStreamSlotFreed();

        }

        /// <summary>
        /// Wake every request waiting at the MAX_CONCURRENT_STREAMS gate to count
        /// again (see <see cref="WaitForStreamSlotAsync"/>): a stream may have
        /// closed. Our side of a stream closes only once our last frame on it is
        /// sure to go out next (see <see cref="CloseLocalIfOpen"/>), so the
        /// request that takes its slot, whose HEADERS wait for the write lock,
        /// cannot overtake that frame. Closed streams leave the stream manager
        /// here, as the server's
        /// connection prunes its own: the gate counts through all the streams
        /// the manager holds, which would otherwise be every stream of the
        /// connection's life.
        ///
        /// After a GOAWAY, the stream that closes last makes the connection
        /// <see cref="Drained"/>. Every stream that closes passes here, as the
        /// gate would otherwise wait for good, and so does the GOAWAY itself
        /// (<see cref="HandleGoAway"/>), after it has noted the GOAWAY under the
        /// lock read here: whichever of the two comes last sees both.
        /// </summary>
        private void SignalStreamSlotFreed()
        {

            streamManager.PruneClosedStreams();

            TaskCompletionSource freed;
            Boolean              goaway;

            lock (exchangesLock)
            {
                freed           = streamSlotFreed;
                streamSlotFreed = new(TaskCreationOptions.RunContinuationsAsynchronously);
                goaway          = goawayReceived;
            }

            freed.TrySetResult();

            if (goaway && streamManager.ActiveStreamCount == 0)
                drained.TrySetResult();

        }

        private void CompleteResponse(ClientExchange Exchange)
        {

            CloseRemoteIfOpen(Exchange.Stream);
            RemoveExchange(Exchange.Stream.StreamId);

            var statusText = Exchange.Headers?.FirstOrDefault(h => h.Name == ":status").Value;

            if (statusText is null || !int.TryParse(statusText, out var status))
            {
                Exchange.Completion.TrySetException(
                    new HTTP2StreamException(HTTP2ErrorCode.PROTOCOL_ERROR, Exchange.Stream.StreamId,
                        "Response missing a valid :status pseudo-header"));
                return;
            }

            var headers = Exchange.Headers!;
            var body    = Exchange.Body.ToArray();
            String? decodedContentEncoding = null;
            var     digestVerification     = HTTPDigestVerification.NotPresent;

            // RFC 9530 Section 2: the digest describes the content as transferred, so
            // it has to be checked here — before the decoding below rewrites the very
            // bytes it covers. Corrupt content is surfaced rather than returned: a
            // caller who switched verification on did so to not be handed this.
            if (options.VerifyDigests)
            {

                digestVerification = HTTPDigest.Verify(
                                         headers.FirstOrDefault(h => h.Name == "content-digest").Value,
                                         body);

                if (digestVerification == HTTPDigestVerification.Mismatch)
                {
                    Exchange.Completion.TrySetException(
                        new HTTPDigestMismatchException("content-digest",
                            $"The {body.Length}-byte response content does not match its Content-Digest (RFC 9530)"));
                    return;
                }

            }

            // RFC 9110 Section 8.4: undo the content coding we asked for, so the
            // caller sees the identity representation. A body we cannot decode —
            // an unknown coding, or one that blows past MaxDecodedBodySize — must
            // not be passed off as identity, so the failure surfaces on the
            // response task rather than being swallowed.
            if (options.AutomaticDecompression)
            {
                try
                {
                    (body, decodedContentEncoding) = HTTPContentCoding.DecodeBody(headers, body, options.MaxDecodedBodySize);
                }
                catch (Exception ex)
                {
                    Exchange.Completion.TrySetException(ex);
                    return;
                }
            }

            Exchange.Completion.TrySetResult(new HTTP2Response {
                Status                 = status,
                Headers                = headers,
                Body                   = body,
                Trailers               = Exchange.Trailers,
                InformationalResponses = Exchange.Interim,
                DecodedContentEncoding = decodedContentEncoding,
                DigestVerification     = digestVerification,
                JarCookies             = Exchange.JarCookies
            });

        }

        private void FailAllExchanges(Exception Ex)
        {
            List<ClientExchange> all;
            TaskCompletionSource freed;
            lock (exchangesLock)
            {
                all = [.. exchanges.Values];
                exchanges.Clear();
                freed           = streamSlotFreed;
                streamSlotFreed = new(TaskCreationOptions.RunContinuationsAsynchronously);
            }
            freed.TrySetResult();   // release any request blocked on the concurrency gate
            foreach (var ex in all)
                FailExchange(ex, Ex);
        }

        #endregion


        #region Frame I/O + helpers

        private async Task<HTTP2Frame> ReadFrameAsync()
        {
            var header = new byte[HTTP2Frame.HeaderSize];
            await ReadExactAsync(header);

            var frame = HTTP2Frame.ParseHeader(header);

            if (frame.Length > localSettings.MaxFrameSize)
                throw new HTTP2ConnectionException(HTTP2ErrorCode.FRAME_SIZE_ERROR,
                    $"Frame length {frame.Length} exceeds MAX_FRAME_SIZE {localSettings.MaxFrameSize}");

            if (frame.Length > 0)
            {
                frame.Payload = new byte[frame.Length];
                await ReadExactAsync(frame.Payload);
            }

            return frame;
        }

        private async Task ReadExactAsync(byte[] Buffer)
        {
            var offset = 0;
            while (offset < Buffer.Length)
            {
                var read = await transportStream.ReadAsync(Buffer.AsMemory(offset, Buffer.Length - offset), cancellationToken);
                if (read == 0)
                    throw new IOException("Connection closed by peer");
                offset += read;
            }
        }

        /// <summary>
        /// Send a frame under the write lock. A GOAWAY is flushed at once, even
        /// with other writers waiting to flush after it: the connection ends
        /// right after it, and a writer waiting then gives up rather than flush.
        /// </summary>
        private async Task SendFrameAsync(HTTP2Frame Frame)
        {
            var bytes = Frame.Serialize();
            await frameWriter.EnterAsync(cancellationToken);
            try
            {
                await frameWriter.WriteAsync(bytes, cancellationToken);
            }
            finally { await frameWriter.ExitAsync(cancellationToken, Flush: Frame.Type == HTTP2FrameType.GOAWAY); }
        }

        private async Task SendFramesAsync(IReadOnlyList<HTTP2Frame> Frames)
        {
            await frameWriter.EnterAsync(cancellationToken);
            try
            {
                foreach (var frame in Frames)
                    await frameWriter.WriteAsync(frame.Serialize(), cancellationToken);
            }
            finally { await frameWriter.ExitAsync(cancellationToken); }
        }

        /// <summary>
        /// Write a DATA frame of a request body or a tunnel for the writer loop
        /// (<see cref="DataWriterLoopAsync"/>), unless its stream is closed by the
        /// time the write lock is the loop's. The read loop handles the server's
        /// RST_STREAM without that lock, so a stream that was open when the loop
        /// took the frame's window may be reset once the frame could go out, and
        /// a closed stream gets nothing but PRIORITY (RFC 9113, Section 5.1). A
        /// reset handled after this check still lets the frame out, as it lets
        /// out a trailer block (<see cref="EndRequestWithTrailersAsync"/>): the
        /// server must take frames that crossed its RST_STREAM (Sections 5.1 and
        /// 6.4). Returns whether the frame went out.
        ///
        /// A frame that does not go out spends none of the flow-control window the
        /// writer loop took for its payload (<see cref="GiveBackWindow"/>), given
        /// back under the lock, before anything after it can be written.
        ///
        /// Nor does DATA go out on a stream whose sending side has ended: that is
        /// an error of ours — DATA after END_STREAM — rather than a frame for the
        /// wire (Section 5.1). It throws before the write, and the writer loop
        /// resets that one stream (<see cref="ResetAfterStreamErrorAsync"/>).
        ///
        /// An END_STREAM ends our side of the stream here, under the lock, right
        /// before the frame is written, and <paramref name="Completion"/>, the
        /// producer's task, is completed after that, before the write: once the
        /// frame is sure to go out next. Whatever the producer sends after it —
        /// the request's trailers, say — waits for this lock and goes out behind
        /// it, and so do the HEADERS of a request that takes the slot a closing
        /// stream frees; a producer that returns from its end finds our side
        /// ended. Not after the write: a server that closes the connection
        /// once it has the frame could then end the producer's wait, with the
        /// connection's token, first. The completion runs its continuations
        /// asynchronously, as the outbound queue's do, or they would run under the
        /// write lock.
        /// </summary>
        private async Task<Boolean> SendDataAsync(HTTP2Stream            Stream,
                                                  Byte[]                 Payload,
                                                  Boolean                EndStream,
                                                  TaskCompletionSource?  Completion)
        {

            var bytes = HTTP2Frame.CreateData(Stream.StreamId, Payload, EndStream).Serialize();

            await frameWriter.EnterAsync(cancellationToken);

            try
            {

                var state = Stream.State;

                if (state is HTTP2StreamState.Closed or HTTP2StreamState.HalfClosedLocal)
                {

                    if (Payload.Length > 0)
                        GiveBackWindow(Stream, Payload.Length);

                    if (state == HTTP2StreamState.HalfClosedLocal)
                        throw new HTTP2StreamException(HTTP2ErrorCode.STREAM_CLOSED, Stream.StreamId,
                                                       $"DATA on stream {Stream.StreamId} after our END_STREAM");

                    return false;

                }

                if (EndStream)
                    CloseLocalIfOpen(Stream);

                Completion?.TrySetResult();

                await frameWriter.WriteAsync(bytes, cancellationToken);

                return true;

            }
            finally
            {
                await frameWriter.ExitAsync(cancellationToken);
            }

        }

        private static ReadOnlySpan<byte> StripPadding(HTTP2Frame Frame, ReadOnlySpan<byte> Payload)
        {
            if (!Frame.IsPadded)
                return Payload;
            if (Payload.Length < 1)
                throw new HTTP2ConnectionException(HTTP2ErrorCode.PROTOCOL_ERROR, "PADDED frame with no pad length");
            var padLength = Payload[0];
            if (padLength >= Payload.Length)
                throw new HTTP2ConnectionException(HTTP2ErrorCode.PROTOCOL_ERROR, "Pad length exceeds payload");
            return Payload.Slice(1, Payload.Length - 1 - padLength);
        }

        /// <summary>
        /// Half-close our side unless the stream is no longer open on it — usually
        /// because the read loop has handled an RST_STREAM in the meantime, which
        /// may happen between any test of the state and the transition, and so
        /// has to be one step (<see cref="HTTP2Stream.TryCloseLocal"/>). Called
        /// once our END_STREAM is sure to go out next: under the write lock right
        /// before the writer loop writes it on DATA (<see cref="SendDataAsync"/>),
        /// or once it is out, on HEADERS.
        ///
        /// A stream whose other side the server has ended closes here, and frees
        /// its slot: a request body sent on after its response, a streamed request
        /// or a tunnel ended after the server's side. Their exchanges are gone by
        /// then, and whoever waits for the slot learns of it from here.
        /// </summary>
        private void CloseLocalIfOpen(HTTP2Stream Stream)
        {
            if (Stream.TryCloseLocal() && Stream.State == HTTP2StreamState.Closed)
                SignalStreamSlotFreed();
        }

        private static void CloseRemoteIfOpen(HTTP2Stream Stream)
        {
            if (Stream.State is HTTP2StreamState.Open or HTTP2StreamState.HalfClosedLocal)
                Stream.CloseRemote();
        }

        #endregion


        #region Shutdown

        /// <summary>
        /// Send a best-effort GOAWAY and tear the connection down. Returns once the
        /// connection has ended, and closed its transport if it owns it (see the
        /// constructor's OwnsTransport).
        ///
        /// The GOAWAY goes out as that of a connection error does (see
        /// <see cref="SendGoAwayAsync"/>): within <see cref="GoAwayTimeout"/>, or
        /// not at all. It used to go out the plain way, which waits for the write
        /// lock with the connection's token, a token not cancelled before the
        /// GOAWAY is out: behind a write that did not end — the server no longer
        /// reads, say — CloseAsync did not return.
        ///
        /// Unlike after a connection error, nothing is drained before the close:
        /// a server need not close its side over a client's GOAWAY (Hermod's does
        /// not), and every close would wait the drain out. Should the server still
        /// be sending, the close may go out as a reset, and the server may not
        /// read the GOAWAY; it learns that the connection ended either way.
        ///
        /// On a transport the caller passed in, and still owns, it waits for the
        /// end of the connection for at most <see cref="ReadLoopEndTimeout"/>
        /// (see <see cref="AbortAsync"/>).
        /// </summary>
        public async Task CloseAsync()
        {

            if (!goawayReceived)
                await SendGoAwayAsync(HTTP2ErrorCode.NO_ERROR, null);

            await AbortAsync();

        }

        /// <summary>
        /// End the connection without a GOAWAY, and return once it has ended and
        /// closed its transport if it owns it. What <see cref="HTTP2Client.ConnectAsync"/>
        /// does with a connection whose <see cref="StartAsync"/> failed: a GOAWAY
        /// of its own could overtake that of the connection error it failed over.
        /// </summary>
        internal async Task AbortAsync()
        {

            connectionCts.Cancel();

            // The read loop ends with the cancellation, and closes the transport
            // on its way out. Without a read loop — StartAsync failed before it
            // started one, or was never called — that is left to us.
            if (runLoop is null)
                await CloseTransportAsync(DrainFirst: false);

            // An owned transport is closed once the loop has ended, and
            // only then: it is ours, and it is over a socket made for the
            // connection, whose reads end with the token.
            else if (ownsTransport)
                await runLoop;

            // A transport the caller passed in need not end a read with
            // the token: a read that ignores it ends with the next bytes
            // the server sends, or when the caller closes the transport.
            // Waiting for that for good left CloseAsync waiting for the
            // server, and a caller who closes the transport only after
            // CloseAsync waiting for itself (#69 with #72). Closing it is
            // not ours to do, so the wait is bounded: past it, the loop
            // ends, and fails what still waits on the connection, once the
            // read returns.
            else
            {
                try
                {
                    await runLoop.WaitAsync(ReadLoopEndTimeout, options.TimeProvider);
                }
                catch (TimeoutException)
                { }
            }

        }

        /// <summary>
        /// How long <see cref="AbortAsync"/> waits for the read loop to end on a
        /// transport the caller owns, whose read need not end with the token.
        /// </summary>
        private static readonly TimeSpan ReadLoopEndTimeout = TimeSpan.FromSeconds(1);

        /// <summary>
        /// How long a GOAWAY that ends the connection over an error may take, to
        /// get the write lock and to be written (see <see cref="SendGoAwayAsync"/>).
        /// </summary>
        private static readonly TimeSpan GoAwayTimeout = TimeSpan.FromSeconds(1);

        /// <summary>
        /// Tell the server why the connection ends, when it ends over an error we
        /// found (RFC 9113, Section 5.4.1): a GOAWAY with the error code and, as
        /// debug data, what went wrong. Its last-stream-id is that of the last
        /// stream the server opened: none, as we refuse server push.
        ///
        /// Best effort, and bounded. The read loop sends it before it cancels the
        /// connection, so a write that holds the write lock and does not end — the
        /// server no longer reads, say — would otherwise hold up the end of the
        /// connection for good, and with it everything that waits for
        /// <see cref="Closed"/> or <see cref="Unusable"/>, a pool among them. A
        /// GOAWAY that has not got the lock and gone out within
        /// <see cref="GoAwayTimeout"/>, on the options' TimeProvider, is given up.
        /// Returns whether it went out.
        ///
        /// The write lock is not released: the GOAWAY is the last frame of the
        /// connection, as Section 5.4.1 has the TCP connection closed after it,
        /// and every write still waiting for the lock fails with the cancellation
        /// that follows. Its flush takes along whatever earlier writers left in
        /// the buffer for a writer behind them, which this GOAWAY may have been.
        /// </summary>
        private async Task<Boolean> SendGoAwayAsync(HTTP2ErrorCode ErrorCode, String? DebugMessage)
        {

            var bytes = HTTP2Frame.CreateGoAway(streamManager.LastPeerStreamId, ErrorCode, DebugMessage).Serialize();

            using var timeout = new CancellationTokenSource(GoAwayTimeout, options.TimeProvider);
            using var bounded = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);

            try
            {
                await frameWriter.EnterAsync(bounded.Token);
            }
            catch (OperationCanceledException)
            {
                return false;
            }

            try
            {
                await frameWriter.WriteAsync(bytes, bounded.Token);
                await frameWriter.FlushAsync(bounded.Token);
                return true;
            }
            catch
            {
                // Best effort: the connection ends either way.
                return false;
            }

        }

        /// <summary>
        /// How long, and how much, the client reads and discards after the GOAWAY
        /// of a connection error before it closes the transport (see
        /// <see cref="DrainAsync"/>): the figures of the server's drain (see
        /// HTTP2Connection.DrainForCloseAsync).
        /// </summary>
        private static readonly TimeSpan  DrainTimeout   = TimeSpan.FromMilliseconds(250);
        private const           Int32     DrainMaxBytes  = 256 * 1024;

        /// <summary>
        /// Close the transport if the connection owns it, and only once: at the
        /// end of the read loop, or in <see cref="AbortAsync"/> when there is no
        /// read loop. Disposing the stream closes the socket under it: an
        /// <see cref="SslStream"/> made with leaveInnerStreamOpen false disposes
        /// its NetworkStream, and the NetworkStream of a TcpClient owns its
        /// socket. A transport the caller passed in, and still owns, stays open.
        /// </summary>
        /// <param name="DrainFirst">
        /// Whether the GOAWAY of a connection error went out, which the server
        /// should get to read before the close (see <see cref="DrainAsync"/>).
        /// </param>
        private async Task CloseTransportAsync(Boolean DrainFirst)
        {

            if (!ownsTransport || Interlocked.Exchange(ref transportClosing, 1) == 1)
                return;

            if (DrainFirst)
                await DrainAsync();

            try
            {
                await transportStream.DisposeAsync();
            }
            catch
            {
                // Closed it is, as far as it can be closed.
            }

        }

        /// <summary>
        /// Read and discard what the server still sends, until it closes its side,
        /// for at most <see cref="DrainTimeout"/> (on the options' TimeProvider)
        /// and <see cref="DrainMaxBytes"/>. Closing a socket with unread data in
        /// its receive buffer sends a reset rather than a FIN, and the reset may
        /// make the server's side discard the GOAWAY before it is read: the server
        /// then sees a broken connection, not the error it ended over (RFC 9113,
        /// Section 6.8). The server drains after its own GOAWAY for that reason.
        ///
        /// The read loop calls it on its way out, after its last read completed,
        /// so no other read is pending on the transport.
        /// </summary>
        private async Task DrainAsync()
        {

            try
            {

                using var timeout = new CancellationTokenSource(DrainTimeout, options.TimeProvider);

                var buffer   = new Byte[8192];
                var drained  = 0;

                while (drained < DrainMaxBytes)
                {

                    var read = await transportStream.ReadAsync(buffer, timeout.Token);
                    if (read == 0)
                        break;

                    drained += read;

                }

            }
            catch
            {
                // Timed out, or the transport failed: it is closed either way.
            }

        }

        #endregion

    }

}
