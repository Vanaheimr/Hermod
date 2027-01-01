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

using System.Net.Sockets;
using System.Net.Security;
using System.Collections.Concurrent;
using System.Security.Cryptography.X509Certificates;

using Microsoft.Extensions.Logging;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.TCP;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.Messaging;
using org.GraphDefined.Vanaheimr.Hermod.Sockets;

using static org.GraphDefined.Vanaheimr.Hermod.WebSocket.WebSocketFrame;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.WebSocket
{

    /// <summary>
    /// An HTTP WebSocket server connection.
    /// </summary>
    public class WebSocketServerConnection : IWebSocketConnection,
                                             IEquatable<WebSocketServerConnection>
    {

        #region Data

        /// <summary>
        /// The default maximum time an asynchronous send operation may take,
        /// whenever no explicit WriteTimeout was set on this connection.
        /// </summary>
        public static readonly TimeSpan                          DefaultSendTimeout     = TimeSpan.FromSeconds(30);

        /// <summary>
        /// The default maximum time to wait for sending a close frame.
        /// </summary>
        public static readonly TimeSpan                          DefaultCloseTimeout    = TimeSpan.FromSeconds(5);

        /// <summary>
        /// The default maximum time to wait, after a close frame was sent,
        /// for the client to close the connection.
        /// </summary>
        public static readonly TimeSpan                          DefaultCloseHandshakeTimeout  = TimeSpan.FromSeconds(2);

        private readonly  ConcurrentDictionary<String, Object?>  customData             = [];

        /// <summary>
        /// Counts the connections made so far, so every connection gets a
        /// number of its own.
        /// </summary>
        private static    Int64                                  lastSerialNumber;

        /// <summary>
        /// This connection's number: what orders two connections whose sockets
        /// are the same, see CompareTo.
        /// </summary>
        private readonly  Int64                                  serialNumber           = Interlocked.Increment(ref lastSerialNumber);

        /// <summary>
        /// The TCP connection, when this connection owns one.
        /// </summary>
        /// <remarks>
        /// <b>Null for a connection that was handed a stream rather than a
        /// socket</b> - a WebSocket mounted on an HTTP path, where the HTTP
        /// server accepted the connection, read the request and then gave the
        /// stream away. Everything this class does with the connection it does
        /// through <see cref="networkStream"/>; the socket is only needed for
        /// the two conveniences below and for closing, and closing is then the
        /// HTTP server's business.
        /// </remarks>
        private readonly  TcpClient?                             tcpClient;

        private readonly  Stream                                 networkStream;

        private readonly  NetworkStream?                         tcpStream;

        private readonly  Stream?                                tlsStream;

        public  volatile  Boolean                                IsClosed;

        /// <summary>
        /// Whether the closing handshake is in progress. While closing, the send
        /// backpressure limit is bypassed so the close frame can always be sent
        /// (otherwise a close triggered by backpressure would recurse).
        /// </summary>
        private volatile  Boolean                                isClosing;

        private readonly  SemaphoreSlim                          socketWriteSemaphore   = new (1, 1);

        /// <summary>
        /// One read at a time: the server's loop reads, and a close that waits for
        /// the client reads in its place while the loop is held - in the handler
        /// of a message, when it is that handler that closes - or has ended.
        /// </summary>
        private readonly  SemaphoreSlim                          socketReadSemaphore    = new (1, 1);

        /// <summary>
        /// Whether a close has begun: there is one close, and one close frame.
        /// </summary>
        private           Int32                                  closeStarted;

        /// <summary>
        /// The probe this connection is being asked, if any: the payload of
        /// its ping, and what is completed once the connection has answered.
        /// </summary>
        private readonly  Lock                                   probeLock              = new ();
        private           Byte[]?                                probePayload;
        private           TaskCompletionSource?                  probeAnswered;

        /// <summary>
        /// Completed when the close is done, for those who close while it is being closed.
        /// </summary>
        private readonly  TaskCompletionSource                   closeEnded             = new (TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>
        /// Completed when the client has closed: its close frame was read, or the
        /// stream has ended or failed.
        /// </summary>
        private readonly  TaskCompletionSource                   clientClosed           = new (TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>
        /// Completed once the answer to the upgrade request - the 101 Switching
        /// Protocols - has been sent, or once the connection is closed without
        /// one. Which of the two, <see cref="switchedProtocols"/> says.
        /// </summary>
        /// <remarks>
        /// No frame may go out before that answer: the peer would read it as part
        /// of the HTTP response. And a connection can be known to others a moment
        /// before its answer leaves, which is what the web socket server's
        /// OnWebSocketConnectionAccepted is for, so a frame sent in that moment
        /// waits here for the answer to go first.
        /// </remarks>
        private readonly  TaskCompletionSource                   upgradeAnswered        = new (TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>
        /// Whether the 101 Switching Protocols has actually gone out - and with
        /// it, whether a frame may.
        /// </summary>
        /// <remarks>
        /// upgradeAnswered alone cannot tell. Close() completes it as well, so
        /// that a frame waiting for a 101 that is not coming any more stops
        /// waiting - and then that frame went out, 101 or not, and so did the
        /// close frame Close() had been given a status for. A connection that was
        /// refused, or that never asked, or whose server was shut down while it
        /// asked, was sent four octets of WebSocket in the middle of the HTTP its
        /// client was reading: 88 02 03 EA, a close with 1002, after a refusal or
        /// in the place of an answer.
        ///
        /// Set only once the 101 has been sent, and nothing else sets it. Until
        /// then no frame goes out, however it is sent.
        /// </remarks>
        private volatile  Boolean                                switchedProtocols;

        /// <summary>
        /// Whether a 101 Switching Protocols is being sent, or has been - see
        /// <see cref="upgradeSendEnded"/>.
        /// </summary>
        private volatile  Boolean                                answeringUpgrade;

        /// <summary>
        /// Completed once the sending of a 101 Switching Protocols has ended,
        /// whether it went out or not.
        /// </summary>
        /// <remarks>
        /// Its client reads the 101 while it is being sent and counts itself on
        /// the WebSocket from then on - before switchedProtocols is set, which
        /// it is only once the send has returned. A close in that moment found
        /// the connection not switched and closed it without the close frame
        /// that client was owed: a server shut down just after a client had
        /// connected told it nothing, and the client found out from a connection
        /// that broke. A close that has a frame to send waits for this first.
        /// </remarks>
        private readonly  TaskCompletionSource                   upgradeSendEnded       = new (TaskCreationOptions.RunContinuationsAsynchronously);

        private           UInt64                                 messagesReceivedCounter;
        private           UInt64                                 messagesSentCounter;
        private           UInt64                                 framesReceivedCounter;
        private           UInt64                                 framesSentCounter;

        /// <summary>
        /// The number of outgoing bytes currently queued and in-flight (waiting for
        /// the write semaphore or being written) — the send backpressure.
        /// </summary>
        private           Int64                                  pendingSendBytes;

        #endregion

        #region Properties

        /// <summary>
        /// The HTTP WebSocket server.
        /// </summary>
        public AWebSocketEndpoint       WebSocketServer               { get; }

        /// <summary>
        /// The TCP connection the server accepted, for a WebSocket server on a
        /// port of its own: the one the server reports closed once the
        /// connection loop is done, and where who closed it is recorded.
        /// </summary>
        /// <remarks>
        /// The loop closes the socket, and after that the server cannot look
        /// at it any more to tell. Null for a connection that was handed a
        /// stream, where the HTTP server that owns the socket looks at it.
        /// </remarks>
        internal TCPConnection?         TCPConnection                 { get; init; }

        /// <summary>
        /// The version of HTTP this WebSocket was opened over: HTTP/1.1 and its
        /// Upgrade, or HTTP/2 and its extended CONNECT (RFC 8441). The HTTP
        /// request of the connection reads as an upgrade request either way:
        /// see <see cref="WebSocketOverHTTP2"/>.
        /// </summary>
        public HTTPVersion              HTTPVersion                   { get; init; } = HTTPVersion.HTTP_1_1;

        /// <summary>
        /// Keying material of the TLS session this WebSocket was opened over,
        /// under the label and of the length a one-time password is bound with
        /// (TOTPGenerator.TLSExporterLabel, an empty context) - or null, where
        /// the TLS of the connection exports none: an SslStream, which is what
        /// a WebSocket over HTTP/1.1 and HTTP/2 comes over. With it a
        /// password bound to this connection is verified; without it, such a
        /// password is refused and never taken for an unbound one.
        /// </summary>
        public Byte[]?                  TOTPTLSExporterMaterial       { get; init; }

        /// <summary>
        /// The local TCP socket.
        /// </summary>
        public IPSocket                 LocalSocket                   { get; }

        /// <summary>
        /// The remote TCP socket.
        /// </summary>
        public IPSocket                 RemoteSocket                  { get; }

        /// <summary>
        /// The optional HTTP request of this web socket connection. Can also be attached later.
        /// </summary>
        public HTTPRequest?             HTTPRequest                   { get; internal set; }

        /// <summary>
        /// The optional HTTP response of this web socket connection. Can also be attached later.
        /// </summary>
        public HTTPResponse?            HTTPResponse                  { get; internal set; }

        /// <summary>
        /// The creation timestamp.
        /// </summary>
        public DateTimeOffset           ConnectedSince                { get; }

        /// <summary>
        /// The last time data was sent.
        /// </summary>
        public DateTimeOffset?          LastSentTimestamp             { get; set; }

        /// <summary>
        /// The last time data was received.
        /// </summary>
        public DateTimeOffset?          LastReceivedTimestamp         { get; set; }

        /// <summary>
        /// Whether the connection is still assumed to be alive.
        /// </summary>
        public Boolean                  IsAlive                       { get; set; } = true;

        /// <summary>
        /// The number of WebSocket messages received.
        /// </summary>
        public UInt64                   MessagesReceivedCounter
            => messagesReceivedCounter;

        /// <summary>
        /// The number of WebSocket messages sent.
        /// </summary>
        public UInt64                   MessagesSentCounter
            => messagesSentCounter;

        /// <summary>
        /// The number of WebSocket frames received.
        /// </summary>
        public UInt64                   FramesReceivedCounter
            => framesReceivedCounter;

        /// <summary>
        /// The number of WebSocket frames sent.
        /// </summary>
        public UInt64                   FramesSentCounter
            => framesSentCounter;

        public UInt64?                  MaxTextMessageSizeIn          { get; set; }
        public UInt64?                  MaxTextMessageSizeOut         { get; set; }
        public UInt64?                  MaxTextFragmentLengthIn       { get; set; }
        public UInt64?                  MaxTextFragmentLengthOut      { get; set; }

        public UInt64?                  MaxBinaryMessageSizeIn        { get; set; }
        public UInt64?                  MaxBinaryMessageSizeOut       { get; set; }
        public UInt64?                  MaxBinaryFragmentLengthIn     { get; set; }
        public UInt64?                  MaxBinaryFragmentLengthOut    { get; set; }


        /// <summary>
        /// The maximum number of outgoing bytes that may be queued and in-flight
        /// (the send backpressure) before <see cref="BackpressureBehaviour"/> is
        /// applied. Zero (the default) disables the check.
        /// </summary>
        public UInt64                   MaxBackpressure               { get; set; }

        /// <summary>
        /// What to do when a send would exceed <see cref="MaxBackpressure"/>.
        /// Default: close the connection (1009).
        /// </summary>
        public WebSocketBackpressureBehaviour  BackpressureBehaviour  { get; set; } = WebSocketBackpressureBehaviour.CloseConnection;

        /// <summary>
        /// The number of outgoing bytes currently queued and in-flight but not yet
        /// written to the network (the current send backpressure), analogous to the
        /// "bufferedAmount" of the browser WebSocket API and uWebSockets.
        /// </summary>
        public UInt64                   BufferedAmount
            => (UInt64) Interlocked.Read(ref pendingSendBytes);


        /// <summary>
        /// For debugging reasons data can be send really really slow...
        /// </summary>
        public TimeSpan?                SlowNetworkSimulationDelay    { get; }


        /// <summary>
        /// The maximum time a close waits, after its close frame was sent, for the
        /// client to close the connection: with a close frame of its own, or by
        /// ending the stream. What was sent before the close is only sure to
        /// arrive when the client is given this time: a socket closed earlier may
        /// reset the connection, and a reset discards what the client has received
        /// and not yet read. TimeSpan.Zero closes at once.
        /// </summary>
        public TimeSpan                 CloseHandshakeTimeout         { get; set; } = DefaultCloseHandshakeTimeout;

        /// <summary>
        /// The amount of time a read operation blocks waiting for data.
        /// </summary>
        public TimeSpan ReadTimeout
        {
            get
            {
                return TimeSpan.FromMilliseconds(networkStream.ReadTimeout);
            }
            set
            {
                networkStream.ReadTimeout = (Int32) value.TotalMilliseconds;
            }
        }

        /// <summary>
        /// The amount of time a write operation blocks before failing.
        /// </summary>
        public TimeSpan WriteTimeout
        {
            get
            {
                return TimeSpan.FromMilliseconds(networkStream.WriteTimeout);
            }
            set
            {
                networkStream.WriteTimeout = (Int32) value.TotalMilliseconds;
            }
        }

        /// <summary>
        /// Whether data on the network stream is available for reading.
        /// </summary>
        public Boolean DataAvailable
        {
            get
            {
                try
                {
                    // False, not "unknown", for a connection without a socket of
                    // its own. Nothing in the read loop asks - it reads and
                    // blocks - so this is a convenience for callers, and a
                    // convenience that cannot answer says no.
                    return tcpStream?.DataAvailable == true;
                }
                catch
                {
                    return false;
                }
            }
        }

        /// <summary>
        /// The amount of data on the network stream available for reading.
        /// </summary>
        public Int32 Available
        {
            get
            {
                try
                {
                    return tcpClient?.Available ?? 0;
                }
                catch
                {
                    return 0;
                }
            }
        }

        public String?                  Login                         { get; internal set; }

        public X509Certificate2?        ClientCertificate             { get; private set; }

        /// <summary>
        /// The key the client proved to hold in the TLS handshake: the key of
        /// its <see cref="ClientCertificate"/>, or its raw public key
        /// (RFC 7250), which comes without a certificate - and so without a
        /// subject that could be taken for an identity.
        /// </summary>
        public TLSPeerKey?              ClientKey
        {

            get => clientKey ??= ClientCertificate is not null
                                     ? TLSPeerKey.FromCertificate(ClientCertificate)
                                     : null;

            init => clientKey = value;

        }

        private TLSPeerKey? clientKey;

        /// <summary>
        /// What the TLS handshake of this connection came to - the TLS stack,
        /// the application protocol, and whether the keys came raw
        /// (RFC 7250) or in certificates - where the WebSocket was opened
        /// over HTTP/1.1 on a TLS connection of its own; else null.
        /// </summary>
        public TLSSession?              TLSSession
            => TCPConnection?.TLSSession;

        /// <summary>
        /// Whether this connection runs over TLS: an HTTP/1.1 upgrade on a TLS connection, a stream of an
        /// HTTP/2 connection over TLS, or one of HTTP/3, which knows nothing else - whether or not its
        /// <see cref="TLSSession"/> is known.
        /// </summary>
        public Boolean                  IsOverTLS
        {
            get  => overTLS ?? (tlsStream is not null || TLSSession is not null);
            init => overTLS = value;
        }

        private readonly Boolean? overTLS;

        /// <summary>
        /// The negotiated "permessage-deflate" (RFC 7692) extension, or null if
        /// message compression was not negotiated for this connection.
        /// </summary>
        public WebSocketPerMessageDeflate?  PerMessageDeflate         { get; internal set; }

        /// <summary>
        /// The cancellation token source for closing this connection.
        /// </summary>
        public CancellationTokenSource  CancellationTokenSource       { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a new HTTP WebSocket server connection.
        /// </summary>
        /// <param name="WebSocketServer">An HTTP WebSocket server.</param>
        /// <param name="TcpClient">A TCP connection abstraction.</param>
        /// <param name="HTTPRequest">An optional HTTP request of this web socket connection. Can also be attached later.</param>
        /// <param name="HTTPResponse">An optional HTTP response of this web socket connection. Can also be attached later.</param>
        /// <param name="CustomData">Optional custom data to be stored within this web socket connection.</param>
        public WebSocketServerConnection(AWebSocketEndpoint                           WebSocketServer,
                                         TcpClient                                    TcpClient,
                                         Stream?                                      TLSStream,
                                         X509Certificate2?                            ClientCertificate            = null,
                                         HTTPRequest?                                 HTTPRequest                  = null,
                                         HTTPResponse?                                HTTPResponse                 = null,

                                         UInt64?                                      MaxTextMessageSizeIn         = null,
                                         UInt64?                                      MaxTextMessageSizeOut        = null,
                                         UInt64?                                      MaxTextFragmentLengthIn      = null,
                                         UInt64?                                      MaxTextFragmentLengthOut     = null,

                                         UInt64?                                      MaxBinaryMessageSizeIn       = null,
                                         UInt64?                                      MaxBinaryMessageSizeOut      = null,
                                         UInt64?                                      MaxBinaryFragmentLengthIn    = null,
                                         UInt64?                                      MaxBinaryFragmentLengthOut   = null,

                                         TimeSpan?                                    SlowNetworkSimulationDelay   = null,

                                         IEnumerable<KeyValuePair<String, Object?>>?  CustomData                   = null)
        {

            this.ConnectedSince                     = Timestamp.Now;
            this.CancellationTokenSource     = new CancellationTokenSource();
            this.WebSocketServer             = WebSocketServer;
            this.tcpClient                   = TcpClient;
            this.tcpStream                   = TcpClient.GetStream();
            this.tlsStream                   = TLSStream;
            this.networkStream               = tlsStream ?? tcpStream;
            this.LocalSocket                 = IPSocket.FromAcceptedEndPoint(TcpClient.Client.LocalEndPoint)  ?? IPSocket.Zero;
            this.RemoteSocket                = IPSocket.FromAcceptedEndPoint(TcpClient.Client.RemoteEndPoint) ?? IPSocket.Zero;
            this.ClientCertificate           = ClientCertificate;
            this.HTTPRequest                 = HTTPRequest;
            this.HTTPResponse                = HTTPResponse;

            this.MaxTextMessageSizeIn        = MaxTextMessageSizeIn;
            this.MaxTextMessageSizeOut       = MaxTextMessageSizeOut;
            this.MaxTextFragmentLengthIn     = MaxTextFragmentLengthIn;
            this.MaxTextFragmentLengthOut    = MaxTextFragmentLengthOut;

            this.MaxBinaryMessageSizeIn      = MaxBinaryMessageSizeIn;
            this.MaxBinaryMessageSizeOut     = MaxBinaryMessageSizeOut;
            this.MaxBinaryFragmentLengthIn   = MaxBinaryFragmentLengthIn;
            this.MaxBinaryFragmentLengthOut  = MaxBinaryFragmentLengthOut;

            this.SlowNetworkSimulationDelay  = SlowNetworkSimulationDelay;

            if (CustomData is not null)
            {
                foreach (var customData in CustomData)
                {
                    this.customData.TryAdd(customData.Key,
                                           customData.Value);
                }
            }

        }

        /// <summary>
        /// Create a WebSocket server connection over a stream somebody else
        /// accepted.
        /// </summary>
        /// <param name="WebSocketServer">The WebSocket server this connection belongs to.</param>
        /// <param name="NetworkStream">The stream, already through TLS if there is any.</param>
        /// <param name="LocalSocket">Where this end is.</param>
        /// <param name="RemoteSocket">Where the other end is.</param>
        /// <remarks>
        /// <b>For a WebSocket that lives on an HTTP path.</b> There the HTTP
        /// server accepted the connection, did the TLS, read the request and
        /// decided from its path that this is a WebSocket - so by the time this
        /// is reached there is a stream and no socket to be had, and the socket
        /// is not this class's to close anyway.
        ///
        /// Everything else is identical, which is the point: the frame loop, the
        /// backpressure, the close handshake and the timeouts all work through
        /// the stream and never asked what was underneath it.
        /// </remarks>
        public WebSocketServerConnection(AWebSocketEndpoint                           WebSocketServer,
                                         Stream                                       NetworkStream,
                                         IPSocket                                     LocalSocket,
                                         IPSocket                                     RemoteSocket,
                                         X509Certificate2?                            ClientCertificate            = null,
                                         HTTPRequest?                                 HTTPRequest                  = null,
                                         HTTPResponse?                                HTTPResponse                 = null,

                                         UInt64?                                      MaxTextMessageSizeIn         = null,
                                         UInt64?                                      MaxTextMessageSizeOut        = null,
                                         UInt64?                                      MaxTextFragmentLengthIn      = null,
                                         UInt64?                                      MaxTextFragmentLengthOut     = null,

                                         UInt64?                                      MaxBinaryMessageSizeIn       = null,
                                         UInt64?                                      MaxBinaryMessageSizeOut      = null,
                                         UInt64?                                      MaxBinaryFragmentLengthIn    = null,
                                         UInt64?                                      MaxBinaryFragmentLengthOut   = null,

                                         TimeSpan?                                    SlowNetworkSimulationDelay   = null,

                                         IEnumerable<KeyValuePair<String, Object?>>?  CustomData                   = null)
        {

            this.ConnectedSince              = Timestamp.Now;
            this.CancellationTokenSource     = new CancellationTokenSource();
            this.WebSocketServer             = WebSocketServer;
            this.tcpClient                   = null;
            this.tcpStream                   = NetworkStream as NetworkStream;
            this.tlsStream                   = NetworkStream is SslStream or BouncyCastleTLSStream ? NetworkStream : null;
            this.networkStream               = NetworkStream;
            this.LocalSocket                 = LocalSocket;
            this.RemoteSocket                = RemoteSocket;
            this.ClientCertificate           = ClientCertificate;
            this.HTTPRequest                 = HTTPRequest;
            this.HTTPResponse                = HTTPResponse;

            this.MaxTextMessageSizeIn        = MaxTextMessageSizeIn;
            this.MaxTextMessageSizeOut       = MaxTextMessageSizeOut;
            this.MaxTextFragmentLengthIn     = MaxTextFragmentLengthIn;
            this.MaxTextFragmentLengthOut    = MaxTextFragmentLengthOut;

            this.MaxBinaryMessageSizeIn      = MaxBinaryMessageSizeIn;
            this.MaxBinaryMessageSizeOut     = MaxBinaryMessageSizeOut;
            this.MaxBinaryFragmentLengthIn   = MaxBinaryFragmentLengthIn;
            this.MaxBinaryFragmentLengthOut  = MaxBinaryFragmentLengthOut;

            this.SlowNetworkSimulationDelay  = SlowNetworkSimulationDelay;

            if (CustomData is not null)
            {
                foreach (var customData in CustomData)
                {
                    this.customData.TryAdd(customData.Key,
                                           customData.Value);
                }
            }

        }

        #endregion


        #region Send               (Data,           CancellationToken = default)

        /// <summary>
        /// Send the given array of bytes.
        /// </summary>
        /// <param name="Data">The array of bytes to send.</param>
        /// <param name="CancellationToken">An optional cancellation token to cancel this request.</param>
        public async Task<SentStatus> Send(Byte[]             Data,
                                           CancellationToken  CancellationToken = default)
        {

            // Backpressure: account for the bytes about to be queued/written. If that
            // would push the outstanding send bytes beyond MaxBackpressure, either close
            // the connection (1009) or drop the message (the uWebSockets "maxBackpressure"
            // model). The reservation is released in the finally, once the write is done.
            var reservedBytes = 0L;

            if (MaxBackpressure > 0 && !isClosing)
            {

                reservedBytes  = Data.LongLength;
                var projected  = (UInt64) Interlocked.Add(ref pendingSendBytes, reservedBytes);

                if (projected > MaxBackpressure)
                {

                    Interlocked.Add(ref pendingSendBytes, -reservedBytes);
                    reservedBytes = 0L;

                    if (BackpressureBehaviour == WebSocketBackpressureBehaviour.CloseConnection)
                    {
                        WebSocketServer.Logger.LogWarning(
                            "WebSocket connection to {RemoteSocket}: send backpressure limit ({Limit} bytes) exceeded; closing connection.",
                            RemoteSocket,
                            MaxBackpressure
                        );
                        await Close(ClosingStatusCode.MessageTooBig);
                        return SentStatus.FatalError;
                    }

                    return SentStatus.Dropped;

                }

            }

            try
            {

                // Stream.WriteTimeout only applies to SYNCHRONOUS writes, therefore
                // WriteAsync(...) to a stalled remote endpoint would block forever,
                // hold the write semaphore and thereby also deadlock Close()!
                TimeSpan writeTimeout;
                try
                {
                    writeTimeout = networkStream.WriteTimeout > 0
                                       ? TimeSpan.FromMilliseconds(networkStream.WriteTimeout)
                                       : DefaultSendTimeout;
                }
                catch
                {
                    writeTimeout = DefaultSendTimeout;
                }

                if (!await socketWriteSemaphore.WaitAsync(writeTimeout, CancellationToken))
                    return SentStatus.Error;

                try
                {

                    if (SlowNetworkSimulationDelay.HasValue)
                        await SlowNetworkSimulation.WriteAsync(networkStream,
                                                               Data,
                                                               SlowNetworkSimulationDelay.Value,
                                                               CancellationToken);

                    else
                    {

                        using var timeoutCTS = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
                        timeoutCTS.CancelAfter(writeTimeout);

                        await networkStream.WriteAsync(Data,
                                                       timeoutCTS.Token);

                        await networkStream.FlushAsync(timeoutCTS.Token);

                    }

                    return SentStatus.Success;

                }
                catch (OperationCanceledException) when (!CancellationToken.IsCancellationRequested)
                {
                    // Write timeout: The stream state is undefined now,
                    // as a frame might have been sent partially!
                    return SentStatus.FatalError;
                }
                catch (Exception e)
                {

                    if (e.InnerException is SocketException socketException)
                    {
                        if (socketException.SocketErrorCode == SocketError.ConnectionReset)
                            return SentStatus.FatalError;
                    }

                }
                finally
                {
                    socketWriteSemaphore.Release();
                }

                return SentStatus.Error;

            }
            finally
            {
                if (reservedBytes > 0)
                    Interlocked.Add(ref pendingSendBytes, -reservedBytes);
            }

        }

        #endregion

        #region SendWebSocketFrame (WebSocketFrame, CancellationToken = default)

        /// <summary>
        /// Send the given web socket frame.
        /// </summary>
        /// <param name="WebSocketFrame">A web socket frame.</param>
        /// <param name="CancellationToken">An optional cancellation token to cancel this request.</param>
        public async Task<SentStatus> SendWebSocketFrame(WebSocketFrame     WebSocketFrame,
                                                         CancellationToken  CancellationToken   = default)
        {

            // Not before the 101 has gone out, see upgradeAnswered. Bounded like a
            // write: a frame that has waited longer than a write may take is not
            // going to be sent - most likely because a handler of
            // OnWebSocketConnectionAccepted is waiting for it, while the 101 is only
            // sent once that handler has returned.
            if (!upgradeAnswered.Task.IsCompleted)
            {
                try
                {
                    await upgradeAnswered.Task.WaitAsync(DefaultSendTimeout, CancellationToken);
                }
                catch (TimeoutException)
                {
                    return SentStatus.Error;
                }
            }

            // Answered, but not necessarily with a 101: Close() ends the wait as
            // well. On a connection that was never upgraded a frame is not sent
            // at all - see switchedProtocols.
            if (!switchedProtocols)
                return SentStatus.Error;

            if (WebSocketFrame.IsFinal)
                Interlocked.Increment(ref messagesSentCounter);

            Interlocked.Increment(ref framesSentCounter);
            LastSentTimestamp = Timestamp.Now;

            return await Send(WebSocketFrame.ToByteArray(),
                              CancellationToken);

        }

        #endregion

        #region (internal) UpgradeAnswered()

        /// <summary>
        /// The 101 Switching Protocols has been sent: frames may follow it now.
        /// </summary>
        /// <remarks>
        /// Only for a 101 that has gone out - not for one that could not be
        /// sent, and not for any other answer. See switchedProtocols, which is
        /// set first, so that a frame the answer lets go finds it set.
        /// </remarks>
        internal void UpgradeAnswered()
        {
            switchedProtocols = true;
            upgradeAnswered.TrySetResult();
            upgradeSendEnded.TrySetResult();
        }

        #endregion

        #region (internal) AnsweringUpgrade()

        /// <summary>
        /// A 101 Switching Protocols is about to be sent: a close that has a
        /// close frame to send waits until the sending has ended - see
        /// upgradeSendEnded.
        /// </summary>
        internal void AnsweringUpgrade()

            => answeringUpgrade = true;

        #endregion

        #region (internal) UpgradeNotAnswered()

        /// <summary>
        /// The 101 Switching Protocols could not be sent: a close waiting for it
        /// waits no longer, and sends no frame, as switchedProtocols says.
        /// </summary>
        internal void UpgradeNotAnswered()

            => upgradeSendEnded.TrySetResult();

        #endregion


        #region IncMessagesReceivedCounter()

        /// <summary>
        /// Increment the number of WebSocket messages received.
        /// </summary>
        public void IncMessagesReceivedCounter()
        {
            Interlocked.Increment(ref messagesReceivedCounter);
        }

        #endregion

        #region IncFramesReceivedCounter()

        /// <summary>
        /// Increment the number of WebSocket frames received.
        /// </summary>
        public void IncFramesReceivedCounter()
        {
            Interlocked.Increment(ref framesReceivedCounter);
        }

        #endregion

        #region (internal) Probing(Payload) / Heard(Frame) / ProbeOver()

        /// <summary>
        /// A probe with a ping of the given payload is about to be sent: what
        /// is returned completes once the connection has answered it - with a
        /// pong of the same payload, or with any frame other than a pong.
        /// </summary>
        /// <param name="Payload">The payload of the probe's ping.</param>
        internal Task Probing(Byte[] Payload)
        {
            lock (probeLock)
            {

                probePayload   = Payload;
                probeAnswered  = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

                return probeAnswered.Task;

            }
        }

        /// <summary>
        /// A frame was received on this connection. A pong to an earlier ping
        /// of the server's own does not answer a probe: it may have been on
        /// its way long before the probe was sent.
        /// </summary>
        /// <param name="Frame">The frame received.</param>
        internal void Heard(WebSocketFrame Frame)
        {
            lock (probeLock)
            {

                if (probeAnswered is null)
                    return;

                if (Frame.Opcode == Opcodes.Pong &&
                   !Frame.Payload.AsSpan().SequenceEqual(probePayload))
                {
                    return;
                }

                probeAnswered.TrySetResult();

                probePayload   = null;
                probeAnswered  = null;

            }
        }

        /// <summary>
        /// The probe is over, answered or not.
        /// </summary>
        internal void ProbeOver()
        {
            lock (probeLock)
            {
                probePayload   = null;
                probeAnswered  = null;
            }
        }

        #endregion

        #region Read(Buffer, Offset, Count)

        /// <summary>
        /// Tries to reads the given amount of data from the network stream.
        /// </summary>
        /// <param name="Buffer">The byte array for storing the received data.</param>
        /// <param name="Offset">An offset within the byte array.</param>
        /// <param name="Count">The maximum number of bytes to read and store.</param>
        /// <returns>Number of bytes read, or 0.</returns>
        public UInt32 Read(Byte[]  Buffer,
                           UInt32  Offset,
                           UInt32  Count)
        {

            try
            {

                return (UInt32) networkStream.Read(Buffer,
                                                   (Int32) Offset,
                                                   (Int32) Count);

            }
            catch
            {
                return 0;
            }

        }

        /// <summary>
        /// Tries to reads the given amount of data from the network stream.
        /// </summary>
        /// <param name="Buffer">The byte array for storing the received data.</param>
        /// <param name="Offset">An offset within the byte array.</param>
        /// <param name="Count">The maximum number of bytes to read and store.</param>
        /// <returns>Number of bytes read, or 0.</returns>
        public UInt32 Read(Byte[]  Buffer,
                           Int32   Offset,
                           Int32   Count)
        {

            try
            {

                return (UInt32) networkStream.Read(Buffer,
                                                   Offset,
                                                   Count);

            }
            catch
            {
                return 0;
            }

        }

        /// <summary>
        /// Asynchronously read data from the network stream into the given buffer.
        /// Unlike Read(...), a cancellation (e.g. a read timeout for the WebSocket
        /// ping cadence) surfaces as an OperationCanceledException instead of being
        /// swallowed, so the caller can distinguish a timeout from a closed connection.
        /// </summary>
        /// <param name="Buffer">The buffer for storing the received data.</param>
        /// <param name="CancellationToken">A cancellation token.</param>
        /// <returns>Number of bytes read; 0 indicates that the remote endpoint closed the connection.</returns>
        public async ValueTask<Int32> ReadAsync(Memory<Byte>       Buffer,
                                                CancellationToken  CancellationToken   = default)
        {

            await socketReadSemaphore.WaitAsync(CancellationToken).ConfigureAwait(false);

            try
            {

                var read = await networkStream.ReadAsync(Buffer, CancellationToken).ConfigureAwait(false);

                if (read == 0)
                    clientClosed.TrySetResult();

                return read;

            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                // Reset, or closed underneath: nothing more will come.
                clientClosed.TrySetResult();
                throw;
            }
            finally
            {
                socketReadSemaphore.Release();
            }

        }

        #endregion

        #region (internal) ClientHasClosed()

        /// <summary>
        /// The client's close frame was read: it has read all that was sent
        /// before, and a close that waits for it need not wait any longer.
        /// </summary>
        internal void ClientHasClosed()

            => clientClosed.TrySetResult();

        #endregion

        #region Close(StatusCode = NormalClosure, Reason = null, CancellationToken = default)

        /// <summary>
        /// Close this web socket connection.
        /// When a status code or reason is given, a HTTP WebSocket close frame will be sent -
        /// on a connection whose 101 Switching Protocols has gone out.
        /// </summary>
        /// <remarks>
        /// Before its 101 the client reads HTTP, and a close frame is four octets
        /// of garbage in it, after a refusal or where the answer should have
        /// been. A connection that was never upgraded is closed without one,
        /// whatever it is closed with.
        ///
        /// After its close frame the connection sends nothing more, says so to the
        /// client by closing its sending half - where the socket is its own - and
        /// waits, for no longer than <see cref="CloseHandshakeTimeout"/>, for the
        /// client to close: with its close frame, or by ending the stream. A
        /// socket closed at once may reset the connection, and a reset discards
        /// what the client has received and not yet read: the close frame, and
        /// the messages before it. A client that closed first is not waited for.
        ///
        /// There is one close: who closes a connection that is being closed
        /// returns when that close is done, and sends no second close frame.
        /// </remarks>
        /// <param name="StatusCode">An optional closing status code for the HTTP WebSocket close frame.</param>
        /// <param name="Reason">An optional closing reason for the HTTP WebSocket close frame.</param>
        /// <param name="CancellationToken">An optional cancellation token to cancel this request.</param>
        public async Task Close(ClosingStatusCode? StatusCode          = null,
                                String?            Reason              = null,
                                CancellationToken  CancellationToken   = default)
        {
            if (IsClosed)
                return;

            if (Interlocked.Exchange(ref closeStarted, 1) != 0)
            {

                // Being closed already, and closed when that is done - which
                // is bounded, as this is: a close from within what the first
                // one is waiting for must not wait for it for ever.
                try
                {
                    await closeEnded.Task.WaitAsync(DefaultCloseTimeout + CloseHandshakeTimeout, CancellationToken).ConfigureAwait(false);
                }
                catch
                { }

                return;

            }

            // A 101 on its way out may have been read already, and its client is
            // owed the close frame - which this would leave out while
            // switchedProtocols is not yet set. So a close that has a frame to
            // send waits for that send to end - for no longer than it would
            // wait to send the close frame itself - and decides after it. It is the
            // close already while it waits: one that came after it, and found the
            // 101 sent, would otherwise be the close in its place, and the client
            // be told another reason, or none.
            if ((StatusCode.HasValue || Reason is not null) &&
                answeringUpgrade &&
                !upgradeSendEnded.Task.IsCompleted)
            {

                try
                {
                    await upgradeSendEnded.Task.WaitAsync(DefaultCloseTimeout, CancellationToken);
                }
                catch
                { }

            }

            // The server's close, unless somebody said before: where the client
            // closed, the connection loop has said so before it calls this. Said
            // before anything is closed, because a read that fails once the
            // socket is gone looks just like a client that reset it.
            RecordClosedBy(ConnectionClosedBy.Server);

            // The closing handshake must never be blocked or dropped by the send
            // backpressure limit (and must not recurse when the close was itself
            // triggered by backpressure).
            isClosing = true;

            // Nor wait for a 101 that is not coming any more.
            upgradeAnswered.TrySetResult();

            try
            {

                // Not before a 101 has gone out, see switchedProtocols.
                if ((StatusCode.HasValue || Reason is not null) &&
                    switchedProtocols)
                {

                    // Closing must never block forever, even when a
                    // concurrent send operation is stuck!
                    SentStatus sentStatus;

                    using (var closeCTS = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken))
                    {

                        closeCTS.CancelAfter(DefaultCloseTimeout);

                        sentStatus = await SendWebSocketFrame(
                                               WebSocketFrame.Close(
                                                   StatusCode ?? ClosingStatusCode.NormalClosure,
                                                   Reason
                                               ),
                                               closeCTS.Token
                                           );

                    }

                    // A close frame that did not go out is not going to be answered.
                    if (sentStatus == SentStatus.Success)
                        await WaitForTheClientToClose(CancellationToken);

                }
            }
            catch (Exception e)
            {
                WebSocketServer.Logger.LogError(
                    e,
                    "Exception while closing WebSocket server connection {RemoteSocket}.",
                    RemoteSocket
                );
            }
            finally
            {
                try
                {
                    tlsStream?.Close();
                }
                catch
                { }

                try
                {
                    // A connection that was handed a stream closes the stream and
                    // no more. Whoever opened the socket closes the socket - for
                    // a WebSocket mounted on an HTTP path that is the HTTP
                    // server, which is still holding it and still has the
                    // logging and the keep-alive bookkeeping hanging off it.
                    if (tcpClient is not null)
                        tcpClient.Close();
                    else
                        networkStream.Close();
                }
                catch
                { }

                try
                {
                    CancellationTokenSource.Cancel();
                }
                catch
                { }

                IsClosed = true;

                closeEnded.TrySetResult();

            }
        }

        #endregion

        #region (private) WaitForTheClientToClose(CancellationToken)

        /// <summary>
        /// After the close frame: send nothing more, tell the client so, and wait
        /// for it to close - for no longer than <see cref="CloseHandshakeTimeout"/>.
        /// </summary>
        /// <param name="CancellationToken">An optional cancellation token to end the wait early.</param>
        private async Task WaitForTheClientToClose(CancellationToken CancellationToken)
        {

            if (CloseHandshakeTimeout <= TimeSpan.Zero || clientClosed.Task.IsCompleted)
                return;

            try
            {
                // Nothing is sent after a close frame (RFC 6455, section 5.5.1).
                // A client waits for the server to close the connection (section
                // 7.1.1), and the end of the stream is what it is given - while
                // what it still sends is taken, and not answered with a reset.
                // A connection that was handed a stream has no socket to do
                // that with: it waits for the client's close frame.
                tcpClient?.Client.Shutdown(SocketShutdown.Send);
            }
            catch
            {
                // Gone already.
                return;
            }

            await WebSocketCloseHandshake.WaitForThePeerToClose(
                      networkStream,
                      socketReadSemaphore,
                      clientClosed.Task,
                      CloseHandshakeTimeout,
                      CancellationToken
                  ).ConfigureAwait(false);

        }

        #endregion

        #region (internal) RecordClosedBy(ClosedBy)

        /// <summary>
        /// Record who closed this connection, for the report of the server that
        /// accepted it, unless somebody has already: the first to say is the
        /// one who closed it.
        /// </summary>
        /// <param name="ClosedBy">Who closed this connection.</param>
        internal void RecordClosedBy(ConnectionClosedBy ClosedBy)

            => TCPConnection?.RecordClosedBy(ClosedBy);

        #endregion


        #region IMessageConnection

        /// <summary>
        /// Messages go over an HTTP WebSocket.
        /// </summary>
        public MessageTransport Transport
            => MessageTransport.WebSocket;

        /// <summary>
        /// This end accepted the connection.
        /// </summary>
        public ConnectionRole Role
            => ConnectionRole.Server;

        /// <summary>
        /// The subprotocol the server chose in its upgrade response, if it chose one.
        /// </summary>
        public String? Subprotocol
            => HTTPResponse?.SecWebSocketProtocol;

        /// <summary>
        /// Send a text message, as the server sends it: compressed where that was agreed, and with the
        /// server's events.
        /// </summary>
        /// <param name="Text">The text.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        public Task<SentStatus> SendTextMessage(String             Text,
                                                CancellationToken  CancellationToken   = default)

            => WebSocketServer.SendTextMessage(this, Text, CancellationToken: CancellationToken);

        /// <summary>
        /// Send a binary message, as the server sends it: compressed where that was agreed, and with the
        /// server's events.
        /// </summary>
        /// <param name="Bytes">The bytes.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        public Task<SentStatus> SendBinaryMessage(Byte[]             Bytes,
                                                  CancellationToken  CancellationToken   = default)

            => WebSocketServer.SendBinaryMessage(this, Bytes, CancellationToken: CancellationToken);

        /// <summary>
        /// Close this connection with a close frame of the given code - RFC 6455's numbers, which
        /// <see cref="MessageCloseCode"/> shares.
        /// </summary>
        Task IMessageConnection.Close(MessageCloseCode   Code,
                                      String?            Reason,
                                      CancellationToken  CancellationToken)

            => Close((ClosingStatusCode) (UInt16) Code, Reason, CancellationToken);

        #endregion

        #region Custom data

        #region TryAddCustomData  (Key, Value)

        /// <summary>
        /// Add custom data to this HTTP WebSocket server connection.
        /// </summary>
        /// <param name="Key">A key.</param>
        /// <param name="Value">A value.</param>
        public Boolean TryAddCustomData(String Key, Object? Value)

            => customData.TryAdd(Key,
                                 Value);

        #endregion

        #region TryAddCustomData  (Key, NewValue, ComparisonValue)

        /// <summary>
        /// Add custom data to this HTTP WebSocket server connection.
        /// </summary>
        /// <param name="Key">A key.</param>
        /// <param name="Value">A new value.</param>
        /// <param name="ComparisonValue">The old value to be updated.</param>
        public Boolean TryAddCustomData(String   Key,
                                        Object?  NewValue,
                                        Object?  ComparisonValue)

            => customData.TryUpdate(Key,
                                    NewValue,
                                    ComparisonValue);

        #endregion

        #region HasCustomData     (Key)

        /// <summary>
        /// Checks whether the given data key is present within this HTTP WebSocket server connection.
        /// </summary>
        /// <param name="Key">A key.</param>
        public Boolean HasCustomData(String Key)

            => customData.ContainsKey(Key);

        #endregion

        #region TryGetCustomData  (Key)

        /// <summary>
        /// Tries to return the data associated with the given key from this HTTP WebSocket server connection.
        /// </summary>
        /// <param name="Key">A key.</param>
        public Object? TryGetCustomData(String Key)
        {

            if (customData.TryGetValue(Key, out var data))
                return data;

            return default;

        }

        #endregion

        #region TryGetCustomDataAs(Key)

        /// <summary>
        /// Tries to return the data associated with the given key from this HTTP WebSocket server connection.
        /// </summary>
        /// <typeparam name="T">The type of the stored value.</typeparam>
        /// <param name="Key">A key.</param>
        public T? TryGetCustomDataAs<T>(String Key)
            where T : struct
        {

            if (customData.TryGetValue(Key, out var data) && data is T dataT)
                return dataT;

            return default;

        }

        #endregion

        #region TryGetCustomData  (Key, out Value)

        /// <summary>
        /// Tries to return the data associated with the given key from this HTTP WebSocket server connection.
        /// </summary>
        /// <param name="Key">A key.</param>
        /// <param name="Value">The requested value.</param>
        public Boolean TryGetCustomData(String Key, out Object? Value)
        {

            if (customData.TryGetValue(Key, out Value))
                return true;

            Value = default;
            return false;

        }

        #endregion

        #region TryGetCustomDataAs(Key, out Value)

        /// <summary>
        /// Tries to return the data associated with the given key from this HTTP WebSocket server connection.
        /// </summary>
        /// <typeparam name="T">The type of the stored value.</typeparam>
        /// <param name="Key">A key.</param>
        /// <param name="Value">The requested value.</param>
        public Boolean TryGetCustomDataAs<T>(String Key, out T? Value)
        {

            if (customData.TryGetValue(Key, out var data) && data is T dataT)
            {
                Value = (T) dataT;
                return true;
            }

            Value = default;
            return false;

        }

        #endregion

        #endregion


        #region ToJSON(CustomWebSocketServerConnectionSerializer = null)

        /// <summary>
        /// Return a JSON representation of this object.
        /// </summary>
        /// <param name="CustomWebSocketConnectionSerializer">A delegate to serialize custom HTTP WebSocket connections.</param>
        public JObject ToJSON(CustomJObjectSerializerDelegate<IWebSocketConnection>? CustomWebSocketConnectionSerializer = null)
        {

            var json = JSONObject.Create(

                                 new JProperty("localSocket",   LocalSocket. ToString()),
                                 new JProperty("remoteSocket",  RemoteSocket.ToString()),

                           customData.IsEmpty
                               ? null
                               : new JProperty("customData",    JSONObject.Create(
                                                                    customData.Select(kvp => kvp.Value is not null
                                                                                                 ? new JProperty(kvp.Key, kvp.Value.ToString())
                                                                                                 : null)
                                                                ))

                       );

            return CustomWebSocketConnectionSerializer is not null
                       ? CustomWebSocketConnectionSerializer(this, json)
                       : json;

        }


        /// <summary>
        /// Return a JSON representation of this object.
        /// </summary>
        /// <param name="CustomWebSocketServerConnectionSerializer">A delegate to serialize custom HTTP WebSocket server connections.</param>
        public JObject ToJSON(CustomJObjectSerializerDelegate<WebSocketServerConnection>? CustomWebSocketServerConnectionSerializer)
        {

            var json = JSONObject.Create(

                                 new JProperty("localSocket",   LocalSocket. ToString()),
                                 new JProperty("remoteSocket",  RemoteSocket.ToString()),

                           customData.IsEmpty
                               ? null
                               : new JProperty("customData",    JSONObject.Create(
                                                                    customData.Select(kvp => kvp.Value is not null
                                                                                                 ? new JProperty(kvp.Key, kvp.Value.ToString())
                                                                                                 : null)
                                                                ))

                       );

            return CustomWebSocketServerConnectionSerializer is not null
                       ? CustomWebSocketServerConnectionSerializer(this, json)
                       : json;

        }

        #endregion


        #region Operator overloading

        #region Operator == (WebSocketConnection1, WebSocketConnection2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="WebSocketConnection1">An HTTP WebSocket server connection.</param>
        /// <param name="WebSocketConnection2">Another HTTP WebSocket server connection.</param>
        /// <returns>true|false</returns>
        public static Boolean operator == (WebSocketServerConnection? WebSocketConnection1,
                                           WebSocketServerConnection? WebSocketConnection2)
        {

            // If both are null, or both are same instance, return true.
            if (ReferenceEquals(WebSocketConnection1, WebSocketConnection2))
                return true;

            // If one is null, but not both, return false.
            if (WebSocketConnection1 is null || WebSocketConnection2 is null)
                return false;

            return WebSocketConnection1.Equals(WebSocketConnection2);

        }

        #endregion

        #region Operator != (WebSocketConnection1, WebSocketConnection2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="WebSocketConnection1">An HTTP WebSocket server connection.</param>
        /// <param name="WebSocketConnection2">Another HTTP WebSocket server connection.</param>
        /// <returns>true|false</returns>
        public static Boolean operator != (WebSocketServerConnection? WebSocketConnection1,
                                           WebSocketServerConnection? WebSocketConnection2)

            => !(WebSocketConnection1 == WebSocketConnection2);

        #endregion

        #region Operator <  (WebSocketConnection1, WebSocketConnection2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="WebSocketConnection1">An HTTP WebSocket server connection.</param>
        /// <param name="WebSocketConnection2">Another HTTP WebSocket server connection.</param>
        /// <returns>true|false</returns>
        public static Boolean operator < (WebSocketServerConnection? WebSocketConnection1,
                                          WebSocketServerConnection? WebSocketConnection2)
        {

            if (WebSocketConnection1 is null)
                throw new ArgumentNullException(nameof(WebSocketConnection1), "The given HTTP WebSocket server connection must not be null!");

            return WebSocketConnection1.CompareTo(WebSocketConnection2) < 0;

        }

        #endregion

        #region Operator <= (WebSocketConnection1, WebSocketConnection2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="WebSocketConnection1">An HTTP WebSocket server connection.</param>
        /// <param name="WebSocketConnection2">Another HTTP WebSocket server connection.</param>
        /// <returns>true|false</returns>
        public static Boolean operator <= (WebSocketServerConnection? WebSocketConnection1,
                                           WebSocketServerConnection? WebSocketConnection2)

            => !(WebSocketConnection1 > WebSocketConnection2);

        #endregion

        #region Operator >  (WebSocketConnection1, WebSocketConnection2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="WebSocketConnection1">An HTTP WebSocket server connection.</param>
        /// <param name="WebSocketConnection2">Another HTTP WebSocket server connection.</param>
        /// <returns>true|false</returns>
        public static Boolean operator > (WebSocketServerConnection? WebSocketConnection1,
                                          WebSocketServerConnection? WebSocketConnection2)
        {

            if (WebSocketConnection1 is null)
                throw new ArgumentNullException(nameof(WebSocketConnection1), "The given HTTP WebSocket server connection must not be null!");

            return WebSocketConnection1.CompareTo(WebSocketConnection2) > 0;

        }

        #endregion

        #region Operator >= (WebSocketConnection1, WebSocketConnection2)

        /// <summary>
        /// Compares two instances of this object.
        /// </summary>
        /// <param name="WebSocketConnection1">An HTTP WebSocket server connection.</param>
        /// <param name="WebSocketConnection2">Another HTTP WebSocket server connection.</param>
        /// <returns>true|false</returns>
        public static Boolean operator >= (WebSocketServerConnection? WebSocketConnection1,
                                           WebSocketServerConnection? WebSocketConnection2)

            => !(WebSocketConnection1 < WebSocketConnection2);

        #endregion

        #endregion

        #region IComparable<WebSocketConnection> Members

        #region CompareTo(Object)

        /// <summary>
        /// Compares two HTTP WebSocket server connections.
        /// </summary>
        /// <param name="Object">An HTTP WebSocket server connection to compare with.</param>
        public Int32 CompareTo(Object? Object)

            => Object is WebSocketServerConnection webSocketServerConnection
                   ? CompareTo(webSocketServerConnection)
                   : throw new ArgumentException("The given object is not a HTTP WebSocket server connection!",
                                                 nameof(Object));

        #endregion

        #region CompareTo(WebSocketConnection)

        /// <summary>
        /// Compares two HTTP WebSocket server connections.
        /// </summary>
        /// <param name="WebSocketConnection">An HTTP WebSocket server connection to compare with.</param>
        /// <remarks>
        /// Orders by the local socket, then the remote socket, and where both
        /// are the same - a client that came back from the same port, or two
        /// connections whose sockets were not to be had - by which connection
        /// was made first. So only a connection compares to itself as 0, as
        /// Equals has it.
        /// </remarks>
        public Int32 CompareTo(WebSocketServerConnection? WebSocketConnection)
        {

            if (WebSocketConnection is null)
                throw new ArgumentNullException(nameof(WebSocketConnection), "The given HTTP WebSocket server connection must not be null!");

            var c = LocalSocket. CompareTo(WebSocketConnection.LocalSocket);

            if (c == 0)
                c = RemoteSocket.CompareTo(WebSocketConnection.RemoteSocket);

            if (c == 0)
                c = serialNumber.CompareTo(WebSocketConnection.serialNumber);

            return c;

        }

        #endregion

        #endregion

        #region IEquatable<WebSocketConnection> Members

        #region Equals(Object)

        /// <summary>
        /// Compares two HTTP WebSocket server connections for equality.
        /// </summary>
        /// <param name="Object">An HTTP WebSocket server connection to compare with.</param>
        public override Boolean Equals(Object? Object)

            => Object is WebSocketServerConnection webSocketServerConnection &&
                   Equals(webSocketServerConnection);

        #endregion

        #region Equals(WebSocketConnection)

        /// <summary>
        /// Compares two HTTP WebSocket server connections for equality.
        /// </summary>
        /// <param name="WebSocketConnection">An HTTP WebSocket server connection to compare with.</param>
        /// <remarks>
        /// <b>A connection equals only itself.</b> Every connection a server
        /// accepted has the server's own address as its local socket, so that
        /// alone made all of them one, and even both sockets together name
        /// one connection only for as long as it is open: a client that comes
        /// back from the same port would be taken for the one before it.
        /// </remarks>
        public Boolean Equals(WebSocketServerConnection? WebSocketConnection)

            => ReferenceEquals(this, WebSocketConnection);

        #endregion

        #endregion

        #region (override) GetHashCode()

        /// <summary>
        /// Get the hash code of this object.
        /// </summary>
        public override Int32 GetHashCode()

            => HashCode.Combine(LocalSocket, RemoteSocket);

        #endregion

        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this object.
        /// </summary>
        public override String ToString()

            => $"{LocalSocket} <=> {RemoteSocket}";

        #endregion


    }

}
