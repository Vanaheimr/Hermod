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

using System.Net;
using System.Text;
using System.Buffers;
using System.Security.Cryptography.X509Certificates;
using System.Net.Security;
using System.Security.Authentication;
using System.Runtime.CompilerServices;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.TCP;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.Sockets;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP
{

    /// <summary>
    /// HTTP server started delegate.
    /// </summary>
    /// <param name="HTTPServer">The sender of this event.</param>
    /// <param name="Timestamp">The timestamp of the TCP server started event.</param>
    /// <param name="EventTrackingId">An unique event tracking identification for correlating this request with other events.</param>
    /// <param name="Message">An optional message.</param>
    public delegate Task HTTPServerStartedDelegate(DateTimeOffset    Timestamp,
                                                   AHTTPServer       HTTPServer,
                                                   EventTracking_Id  EventTrackingId,
                                                   String?           Message   = null);

    /// <summary>
    /// HTTP server stopped delegate.
    /// </summary>
    /// <param name="HTTPServer">The sender of this event.</param>
    /// <param name="Timestamp">The timestamp of the TCP server stopped event.</param>
    /// <param name="EventTrackingId">An unique event tracking identification for correlating this request with other events.</param>
    /// <param name="Message">An optional message.</param>
    public delegate Task HTTPServerStoppedDelegate(DateTimeOffset    Timestamp,
                                                   AHTTPServer       HTTPServer,
                                                   EventTracking_Id  EventTrackingId,
                                                   String?           Message   = null);


    /// <summary>
    /// The body of a response to a request the server refused while it read it - see
    /// <see cref="AHTTPServer.FormatRefusal"/>.
    /// </summary>
    /// <param name="RequestTarget">The request-target as the client sent it; null where there was no request line to read one from.</param>
    /// <param name="StatusCode">The status the server answers with, which stays.</param>
    /// <param name="Description">What the server says was wrong, as it would send it in plain text.</param>
    /// <returns>The media type and the octets of the body instead; null for the server's own plain text.</returns>
    public delegate (HTTPContentType ContentType, Byte[] Content)? HTTPRefusalFormatter(String?         RequestTarget,
                                                                                         HTTPStatusCode  StatusCode,
                                                                                         String          Description);


    /// <summary>
    /// An abstract HTTP server that listens for incoming TCP connections and parses HTTP requests, supporting pipelining.
    /// Subclasses process each request in <see cref="ProcessHTTPRequest"/>.
    /// </summary>
    public abstract class AHTTPServer : ATCPServer//, IHTTPServer
    {

        #region Data

        public const Int32  DefaultBufferSize                  =     32768;
        public const UInt32 DefaultMaxHTTPHeaderSize           = 32 * 1024;
        public const UInt32 DefaultMaxHTTPHeaderLineLength     =  8 * 1024;
        public const UInt32 DefaultMaxHTTPRequestTargetLength  =  8 * 1024;
        public const UInt32 DefaultMaxHTTPHeaderCount          =       100;
        public const UInt32 DefaultMaxHTTPChunkSizeLineLength  = ChunkedTransferEncodingStream.DefaultMaxChunkSizeLineLength;
        public const UInt32 DefaultMaxHTTPChunkTrailerLineLength = ChunkedTransferEncodingStream.DefaultMaxTrailerLineLength;
        public const UInt32 DefaultMaxHTTPChunkTrailerCount      = ChunkedTransferEncodingStream.DefaultMaxTrailerCount;
        public const UInt32 DefaultMaxHTTPChunkTrailerSize       = ChunkedTransferEncodingStream.DefaultMaxTrailerSize;
        public const UInt32 DefaultMaxHTTPChunkMetadataSize      = ChunkedTransferEncodingStream.DefaultMaxChunkMetadataSize;
        protected readonly ILogger<AHTTPServer> httpLogger;

        private static readonly Byte[] endOfHTTPHeaderDelimiter         = Encoding.UTF8.GetBytes("\r\n\r\n");
        const                   Byte   endOfHTTPHeaderDelimiterLength   = 4;
        private static readonly Byte[] endOfHTTPLineDelimiter           = Encoding.ASCII.GetBytes("\r\n");

        private static readonly Byte[] continueResponse                 = Encoding.ASCII.GetBytes("HTTP/1.1 100 Continue\r\n\r\n");

        /// <summary>
        /// The default HTTP server name.
        /// </summary>
        public  const  String  DefaultHTTPServerName    = "GraphDefined Hermod HTTP Server v2.0";

        ///// <summary>
        ///// The default HTTP service name.
        ///// </summary>
        //public  const  String  DefaultHTTPServiceName   = "GraphDefined Hermod HTTP Service v2.0";

        #endregion

        #region Properties

        /// <summary>
        /// This server speaks HTTP/1.1, and says so when a client asks over
        /// ALPN (RFC 7301). Nothing offered it until 2026-10-04, so a client
        /// that sent the extension — which curl and every browser do — got no
        /// answer and had to assume.
        /// </summary>
        /// <remarks>
        /// Only http/1.1, deliberately: this server does not speak h2, and ALPN
        /// is the one place where saying so is unambiguous. A client that offers
        /// h2 and http/1.1 now gets http/1.1 selected instead of being left to
        /// guess from the absence of an answer.
        /// </remarks>
        public override IEnumerable<SslApplicationProtocol>  TLSApplicationProtocols
            => [ SslApplicationProtocol.Http11 ];

        /// <summary>
        /// The buffer size for the TCP stream.
        /// </summary>
        public UInt32  BufferSize        { get; }

        /// <summary>
        /// The HTTP server name.
        /// </summary>
        public String  HTTPServerName    { get; } = DefaultHTTPServerName;

        private UInt64 maxHTTPBodySize;
        private Int64  bodyReadTimeoutTicks;

        /// <summary>
        /// The maximum request-body size accepted by this HTTP server: what a
        /// handler that reads HTTPBodyStream may be sent. An HTTPAPI may say
        /// less for its own requests, never more.
        /// </summary>
        public UInt64  MaxHTTPBodySize
        {
            get => Volatile.Read(ref maxHTTPBodySize);
            set
            {
                if (value == 0)
                    throw new ArgumentOutOfRangeException(nameof(MaxHTTPBodySize), "The maximum HTTP body size must be at least 1 byte.");
                Volatile.Write(ref maxHTTPBodySize, value);
            }
        }

        /// <summary>
        /// The maximum request-body size that HTTPBody holds in memory: what a
        /// handler that buffers may be sent. An HTTPAPI may say less for its own
        /// requests, never more.
        /// </summary>
        public UInt64  MaxBufferedHTTPBodySize   { get; }

        /// <summary>
        /// The most of a request body left unread by its handler that is read
        /// and thrown away to keep the connection; beyond it the response says
        /// "Connection: close" and the connection ends.
        /// </summary>
        public UInt64  MaxDiscardedHTTPBodySize  { get; }

        public UInt32  MaxHTTPHeaderSize          { get; }
        public UInt32  MaxHTTPHeaderLineLength    { get; }
        public UInt32  MaxHTTPRequestTargetLength { get; }
        public UInt32  MaxHTTPHeaderCount         { get; }
        public UInt32  MaxHTTPChunkSizeLineLength    { get; }
        public UInt32  MaxHTTPChunkTrailerLineLength { get; }
        public UInt32  MaxHTTPChunkTrailerCount      { get; }
        public UInt32  MaxHTTPChunkTrailerSize       { get; }
        public UInt32  MaxHTTPChunkMetadataSize      { get; }

        /// <summary>
        /// The maximum time allowed to receive one complete HTTP request header
        /// section, counted from when the server starts waiting for the request:
        /// on a new connection, or once the previous response on a kept-alive
        /// connection has been sent. It is therefore also the keep-alive idle
        /// timeout, and a client sending its header one byte at a time does not
        /// extend it.
        /// </summary>
        public TimeSpan HeaderReadTimeout { get; }

        /// <summary>
        /// The clock <see cref="HeaderReadTimeout"/> and <see cref="BodyReadTimeout"/> go by: the
        /// system's, unless a test lets the time pass itself.
        /// </summary>
        internal TimeProvider ReadTimeoutClock { get; set; } = TimeProvider.System;

        /// <summary>
        /// How long the rest of a request body that its handler left unread may
        /// take to arrive, to be thrown away and keep the connection: the receive
        /// timeout, or <see cref="BodyReadTimeout"/> where that is shorter. Past
        /// it the connection is closed once the response is sent.
        /// </summary>
        public TimeSpan DiscardTimeout
            => ReceiveTimeout == Timeout.InfiniteTimeSpan ||
               (BodyReadTimeout != Timeout.InfiniteTimeSpan && BodyReadTimeout < ReceiveTimeout)
                   ? BodyReadTimeout
                   : ReceiveTimeout;

        /// <summary>
        /// The maximum time allowed to receive one complete HTTP request body.
        /// </summary>
        public TimeSpan BodyReadTimeout
        {
            get => new (Interlocked.Read(ref bodyReadTimeoutTicks));
            set
            {
                ValidateReadTimeout(nameof(BodyReadTimeout), value);
                Interlocked.Exchange(ref bodyReadTimeoutTicks, value.Ticks);
            }
        }

        #endregion

        #region Content compression (RFC 9110, Section 8.4)

        /// <summary>
        /// Compress a response when the client said it could decompress one, the
        /// content type is worth compressing, and the handler did not already
        /// choose a coding of its own (RFC 9110, Sections 8.4 and 12.5.3).
        ///
        /// Off by default. It changes every response this server sends, and the
        /// cost — compressing per response rather than once per representation —
        /// is a trade only the operator can make. <see cref="SinglePageAppHandler"/>
        /// keeps doing it the better way for static files either way; a response
        /// that already carries a Content-Encoding is left alone.
        /// </summary>
        public Boolean  AutomaticContentCompression     { get; set; }

        /// <summary>
        /// Responses with a body smaller than this are never compressed, because
        /// below roughly a kilobyte the gzip framing and the extra header field
        /// cost more than the compression saves.
        /// </summary>
        public UInt64   MinimumCompressibleSize         { get; set; } = HTTPContentCompression.DefaultMinimumSize;

        #endregion

        #region Content digests (RFC 9530)

        /// <summary>
        /// Give every response that carries content a Content-Digest of the octets
        /// actually sent — after <see cref="AutomaticContentCompression"/> — in the
        /// algorithm the request's Want-Content-Digest prefers (RFC 9530,
        /// Sections 2 and 4). A response whose handler set one keeps it.
        ///
        /// Off by default, like the compression: it costs a hash per response,
        /// and a field on every one of them.
        /// </summary>
        public Boolean  AutomaticContentDigests         { get; set; }

        #endregion

        #region Misdirected requests (RFC 9110, Section 7.4)

        /// <summary>
        /// Which origins this server answers for, asked with the authority a request
        /// names in its Host field. A request for any other is refused with 421
        /// (Misdirected Request, RFC 9110, Section 15.5.20), and the connection is
        /// closed.
        ///
        /// Null, the default, leaves it to the certificate. On a TLS connection a
        /// request is served only for a host the certificate that connection
        /// presented is valid for, which Section 7.4 requires: "a request for an
        /// "https" resource MUST be rejected unless it has been received over a
        /// connection that has been secured via a certificate valid for that target
        /// URI's origin". A cleartext connection has no certificate, and nothing is
        /// checked on it.
        ///
        /// A predicate given here is asked instead, on every connection, cleartext
        /// ones included, as HTTP2Server asks its IsAuthorityServed. That is also
        /// the way out of the default: Section 7.4 excepts a connection from a
        /// trusted gateway, which a server cannot recognise by itself. Behind a
        /// proxy that terminates TLS and connects with a certificate of its own,
        /// give <c>_ =&gt; true</c>, or a predicate for the names the proxy forwards.
        /// </summary>
        public Func<String, Boolean>?  IsAuthorityServed  { get; set; }

        /// <summary>
        /// Asked for the body of every response to a request this server refused while it
        /// read it, before any handler saw it - a request-target with an encoded '/' or a
        /// control character in a segment, a header it cannot read. The status stays, and so
        /// does the closing of the connection; only the body is the application's - an API
        /// that answers every error in JSON answers these in JSON too. Null, a null answer
        /// or a formatter that throws: the server's own plain text.
        /// </summary>
        public HTTPRefusalFormatter?   FormatRefusal      { get; set; }

        #endregion

        #region Percent triplets in a decoded path (RFC 3986, Section 2.4)

        /// <summary>
        /// Whether a path may have a segment which, decoded once, still holds a '%' and
        /// two hex digits: "copy%2520of.txt", the file "copy%20of.txt". Asked with the
        /// path as the client sent it, without the query, and only for such a path.
        ///
        /// Null, the default, refuses every one of them with 400: a handler that decodes
        /// <see cref="HTTPRequest.Path"/>, which is decoded already, would make "%252F" a
        /// '/' that no check has seen. Say true only for paths whose handlers decode each
        /// segment once, or not at all. An encoded '/' or '\', a dot-segment and a control
        /// character are refused all the same. A predicate that throws has said false.
        /// </summary>
        public Func<String, Boolean>?  MayContainPercentTriplets  { get; set; }

        /// <summary>
        /// What <see cref="MayContainPercentTriplets"/> says of a path.
        /// </summary>
        internal Boolean PercentTripletsAreServed(String Path)
        {
            try
            {
                return MayContainPercentTriplets?.Invoke(Path) ?? false;
            }
            catch
            {
                // The application's predicate failed: the path is refused, and the
                // connection is not lost for it.
                return false;
            }
        }

        #endregion

        #region (private) Formatted(Refusal, RequestTarget) / (private static) RequestTargetOf(Header)

        /// <summary>
        /// The refusal with the body <see cref="FormatRefusal"/> gives it, where it gives one.
        /// </summary>
        private HTTPResponse Formatted(HTTPResponse  Refusal,
                                       String?       RequestTarget)
        {

            if (FormatRefusal is not HTTPRefusalFormatter format)
                return Refusal;

            try
            {

                if (format(RequestTarget,
                           Refusal.HTTPStatusCode,
                           Encoding.UTF8.GetString(Refusal.HTTPBody ?? [])) is not (HTTPContentType contentType, Byte[] content))
                    return Refusal;

                return new HTTPResponse.Builder(Refusal.Timestamp,
                                                Refusal.EventTrackingId,
                                                Refusal.Runtime,
                                                Refusal.HTTPSource,
                                                Refusal.LocalSocket,
                                                Refusal.RemoteSocket,
                                                ConnectionType.Close,
                                                Refusal.HTTPStatusCode) {
                           ContentType  = contentType,
                           Content      = content
                       }.AsImmutable;

            }
            catch
            {
                // The application's formatter failed: the refusal is sent as it was.
                return Refusal;
            }

        }

        /// <summary>
        /// The request-target of a request line - its second word - or null.
        /// </summary>
        private static String? RequestTargetOf(ReadOnlySpan<Byte> Header)
        {

            var endOfLine  = Header.IndexOf((Byte) '\n');
            var line       = Encoding.Latin1.GetString(endOfLine >= 0 ? Header[..endOfLine] : Header).TrimEnd('\r');
            var words      = line.Split(' ');

            return words.Length == 3 && words[1].Length > 0
                       ? words[1]
                       : null;

        }

        #endregion

        #region Events

        /// <summary>
        /// An event fired whenever the HTTP server started.
        /// </summary>
        public event HTTPServerStartedDelegate?  OnHTTPServerStarted;

        /// <summary>
        /// An event fired whenever the HTTP server stopped.
        /// </summary>
        public event HTTPServerStoppedDelegate?  OnHTTPServerStopped;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a new abstract HTTP server that listens on the given IP address and TCP port.
        /// </summary>
        /// <param name="IPAddress">The IP address to listen on. If null, both loopback addresses, [::1] and 127.0.0.1.</param>
        /// <param name="TCPPort">The TCP port to listen on. If null or 0, the operating system chooses one, and the TCPPort property tells which.</param>
        /// <param name="HTTPServerName">An optional HTTP server name. If null or empty, the default HTTP server name will be used.</param>
        /// <param name="Description">An optional multilingual description of this HTTP server.</param>
        ///
        /// <param name="BufferSize">An optional buffer size for the TCP stream. If null, the default buffer size of 32 KByte will be used. An HTTP request header section has to fit into it.</param>
        /// <param name="ReceiveTimeout">An optional receive timeout for the TCP stream. If null, the default receive timeout of 30 seconds will be used.</param>
        /// <param name="SendTimeout">An optional send timeout for the TCP stream. If null, the default send timeout of 30 seconds will be used.</param>
        /// <param name="LoggingHandler">An optional logging handler that will be called for each log message.</param>
        ///
        /// <param name="ServerCertificateSelector">An optional delegate to select a TLS server certificate for each accepted connection. Without a certificate, a connection does without TLS.</param>
        /// <param name="ClientCertificateValidator">An optional delegate to verify the TLS client certificate used for authentication. Where it is given, the TLS handshake asks the client for a certificate.</param>
        /// <param name="LocalCertificateSelector">An optional delegate to select the local TLS certificate used for authentication.</param>
        /// <param name="AllowedTLSProtocols">The TLS protocols to allow - TLS 1.2 and 1.3 where none are given.</param>
        /// <param name="ClientCertificateRequired">Whether TLS client certification is required. Kept in ClientCertificateRequired, but not read yet: the TLS handshake asks for a client certificate where a ClientCertificateValidator is given.</param>
        /// <param name="CheckCertificateRevocation">Whether TLS client certificate revocation should be verified. Kept in CheckCertificateRevocation, but not read yet: the TLS handshake checks no revocation.</param>
        ///
        /// <param name="ConnectionIdBuilder">An optional delegate to build a connection identification based on IP socket information. If null, the default connection identification will be used.</param>
        /// <param name="MaxClientConnections">An optional maximum number of concurrent TCP client connections. If null, the default maximum of 8192 concurrent TCP client connections will be used.</param>
        /// <param name="DNSClient">An optional DNS client for the warden and other DNS lookups. If null, the server makes one of its own.</param>
        ///
        /// <param name="DisableMaintenanceTasks">Whether to disable all maintenance tasks.</param>
        /// <param name="MaintenanceInitialDelay">The initial delay of the maintenance tasks.</param>
        /// <param name="MaintenanceEvery">The maintenance interval.</param>
        ///
        /// <param name="DisableWardenTasks">Whether to disable all warden tasks. Kept in DisableWardenTasks, but not read yet: the warden runs either way.</param>
        /// <param name="WardenInitialDelay">The initial delay of the warden tasks.</param>
        /// <param name="WardenCheckEvery">The warden check interval.</param>
        ///
        /// <param name="LoggerFactory">An optional logger factory.</param>
        /// <param name="AutoStart">Whether to automatically start the HTTP server.</param>
        /// <param name="MaxHTTPBodySize">The maximum request-body size accepted by this HTTP server, in bytes, streamed by HTTPBodyStream. If null, 4 GByte.</param>
        /// <param name="MaxHTTPHeaderSize">The maximum size of an HTTP request header section, in bytes, up to BufferSize. If null, 32 KByte, or BufferSize if that is smaller.</param>
        /// <param name="MaxHTTPHeaderLineLength">The maximum length of an HTTP request header field line, in bytes, up to MaxHTTPHeaderSize. If null, 8 KByte, or MaxHTTPHeaderSize if that is smaller.</param>
        /// <param name="MaxHTTPRequestTargetLength">The maximum length of an HTTP request-target, in bytes, up to MaxHTTPHeaderLineLength. If null, 8 KByte, or MaxHTTPHeaderLineLength if that is smaller.</param>
        /// <param name="MaxHTTPHeaderCount">The maximum number of header fields of an HTTP request. If null, 100.</param>
        /// <param name="MaxHTTPChunkSizeLineLength">The maximum length of a chunk-size line of a chunked HTTP request body, chunk extensions included. If null, 8 KByte.</param>
        /// <param name="MaxHTTPChunkTrailerLineLength">The maximum length of a trailer field line of a chunked HTTP request body. If null, 8 KByte.</param>
        /// <param name="MaxHTTPChunkTrailerCount">The maximum number of trailer fields of a chunked HTTP request body. If null, 100.</param>
        /// <param name="MaxHTTPChunkTrailerSize">The maximum size of the trailer section of a chunked HTTP request body, in bytes. If null, 32 KByte.</param>
        /// <param name="MaxHTTPChunkMetadataSize">The maximum size of all chunk-size lines and the trailer section of a chunked HTTP request body together, in bytes. If null, 64 KByte.</param>
        /// <param name="HeaderReadTimeout">The maximum time to wait for one complete HTTP request header section. It starts when the server starts waiting for the request - on a new connection, or once the previous response on a kept-alive connection has been sent - so it bounds the keep-alive idle wait and the header section together, and it does not start again with every read. If null, ReceiveTimeout.</param>
        /// <param name="BodyReadTimeout">The maximum time allowed to receive one complete HTTP request body. If null, ReceiveTimeout.</param>
        /// <param name="MaxBufferedHTTPBodySize">The maximum request-body size held in memory by HTTPBody, in bytes, up to Array.MaxLength. If null, 8 MByte.</param>
        /// <param name="MaxDiscardedHTTPBodySize">The most of a request body left unread by its handler that is read and thrown away to keep the connection, in bytes; beyond it the connection is closed. 0 closes it whenever anything is left. If null, 1 MByte.</param>
        public AHTTPServer(IPAddress?                                               IPAddress                       = null,
                           IPPort?                                                   TCPPort                         = null,
                           String?                                                   HTTPServerName                  = null,
                           I18NString?                                               Description                     = null,

                           UInt32?                                                   BufferSize                      = null,
                           TimeSpan?                                                 ReceiveTimeout                  = null,
                           TimeSpan?                                                 SendTimeout                     = null,
                           TCPEchoLoggingDelegate?                                   LoggingHandler                  = null,

                           ServerCertificateSelectorDelegate?                        ServerCertificateSelector       = null,
                           RemoteTLSClientCertificateValidationHandler<ITCPServer>?  ClientCertificateValidator      = null,
                           LocalCertificateSelectionHandler?                         LocalCertificateSelector        = null,
                           SslProtocols?                                             AllowedTLSProtocols             = null,
                           Boolean?                                                  ClientCertificateRequired       = null,
                           Boolean?                                                  CheckCertificateRevocation      = null,

                           ConnectionIdBuilder?                                      ConnectionIdBuilder             = null,
                           UInt32?                                                   MaxClientConnections            = null,
                           IDNSClient?                                               DNSClient                       = null,

                           Boolean?                                                  DisableMaintenanceTasks         = false,
                           TimeSpan?                                                 MaintenanceInitialDelay         = null,
                           TimeSpan?                                                 MaintenanceEvery                = null,

                           Boolean?                                                  DisableWardenTasks              = false,
                           TimeSpan?                                                 WardenInitialDelay              = null,
                           TimeSpan?                                                 WardenCheckEvery                = null,

                           ILoggerFactory?                                           LoggerFactory                   = null,
                           Boolean?                                                  AutoStart                       = false,
                           UInt64?                                                   MaxHTTPBodySize                 = null,
                           UInt32?                                                   MaxHTTPHeaderSize               = null,
                           UInt32?                                                   MaxHTTPHeaderLineLength         = null,
                           UInt32?                                                   MaxHTTPRequestTargetLength      = null,
                           UInt32?                                                   MaxHTTPHeaderCount              = null,
                           UInt32?                                                   MaxHTTPChunkSizeLineLength      = null,
                           UInt32?                                                   MaxHTTPChunkTrailerLineLength   = null,
                           UInt32?                                                   MaxHTTPChunkTrailerCount        = null,
                           UInt32?                                                   MaxHTTPChunkTrailerSize         = null,
                           UInt32?                                                   MaxHTTPChunkMetadataSize        = null,
                           TimeSpan?                                                 HeaderReadTimeout               = null,
                           TimeSpan?                                                 BodyReadTimeout                 = null,
                           UInt64?                                                   MaxBufferedHTTPBodySize         = null,
                           UInt64?                                                   MaxDiscardedHTTPBodySize        = null)

            : base(IPAddress,
                   TCPPort,
                   Description,
                   ReceiveTimeout,
                   SendTimeout,
                   LoggingHandler,

                   ServerCertificateSelector,
                   ClientCertificateValidator,
                   LocalCertificateSelector,
                   AllowedTLSProtocols,
                   ClientCertificateRequired,
                   CheckCertificateRevocation,

                   ConnectionIdBuilder,
                   MaxClientConnections,
                   DNSClient,

                   DisableMaintenanceTasks,
                   MaintenanceInitialDelay,
                   MaintenanceEvery,

                   DisableWardenTasks,
                   WardenInitialDelay,
                   WardenCheckEvery,

                   LoggerFactory,
                   AutoStart: false)

        {

            this.HTTPServerName  = HTTPServerName.IsNullOrEmpty()
                                       ? DefaultHTTPServerName
                                       : HTTPServerName.Trim();

            this.httpLogger      = (LoggerFactory ?? NullLoggerFactory.Instance).CreateLogger<AHTTPServer>();

            this.BufferSize      = BufferSize.HasValue
                                       ? BufferSize.Value > Int32.MaxValue
                                             ? throw new ArgumentOutOfRangeException(nameof(BufferSize), "The buffer size must not exceed Int32.MaxValue!")
                                             : (UInt32) BufferSize.Value
                                       : DefaultBufferSize;

            // Content-Length may be any number of 64 bits (RFC 9110, Section 8.6):
            // what is streamed is held to no smaller limit than the server says.
            this.MaxHTTPBodySize = MaxHTTPBodySize ?? AHTTPPDU.DefaultMaxHTTPBodySize;

            this.MaxDiscardedHTTPBodySize = MaxDiscardedHTTPBodySize ?? AHTTPPDU.DefaultMaxDiscardedHTTPBodySize;

            // What is held in memory can be no larger than one array of bytes.
            this.MaxBufferedHTTPBodySize = MaxBufferedHTTPBodySize ?? AHTTPPDU.DefaultMaxBufferedHTTPBodySize;
            if (this.MaxBufferedHTTPBodySize == 0 || this.MaxBufferedHTTPBodySize > AHTTPPDU.LargestBufferedHTTPBodySize)
                throw new ArgumentOutOfRangeException(nameof(MaxBufferedHTTPBodySize), $"The maximum buffered HTTP body size must be between 1 and {AHTTPPDU.LargestBufferedHTTPBodySize} bytes (Array.MaxLength).");

            this.MaxHTTPHeaderSize = MaxHTTPHeaderSize ?? Math.Min(DefaultMaxHTTPHeaderSize, this.BufferSize);
            if (this.MaxHTTPHeaderSize == 0 || this.MaxHTTPHeaderSize > this.BufferSize)
                throw new ArgumentOutOfRangeException(nameof(MaxHTTPHeaderSize), "The maximum HTTP header size must be between 1 and BufferSize bytes.");

            this.MaxHTTPHeaderLineLength = MaxHTTPHeaderLineLength ?? Math.Min(DefaultMaxHTTPHeaderLineLength, this.MaxHTTPHeaderSize);
            if (this.MaxHTTPHeaderLineLength == 0 || this.MaxHTTPHeaderLineLength > this.MaxHTTPHeaderSize)
                throw new ArgumentOutOfRangeException(nameof(MaxHTTPHeaderLineLength), "The maximum HTTP header line length must not exceed MaxHTTPHeaderSize.");

            this.MaxHTTPRequestTargetLength = MaxHTTPRequestTargetLength ?? Math.Min(DefaultMaxHTTPRequestTargetLength, this.MaxHTTPHeaderLineLength);
            if (this.MaxHTTPRequestTargetLength == 0 || this.MaxHTTPRequestTargetLength > this.MaxHTTPHeaderLineLength)
                throw new ArgumentOutOfRangeException(nameof(MaxHTTPRequestTargetLength), "The maximum HTTP request-target length must not exceed MaxHTTPHeaderLineLength.");

            this.MaxHTTPHeaderCount = MaxHTTPHeaderCount ?? DefaultMaxHTTPHeaderCount;
            if (this.MaxHTTPHeaderCount == 0)
                throw new ArgumentOutOfRangeException(nameof(MaxHTTPHeaderCount), "The maximum HTTP header count must be greater than zero.");

            this.MaxHTTPChunkSizeLineLength = MaxHTTPChunkSizeLineLength ?? DefaultMaxHTTPChunkSizeLineLength;
            if (this.MaxHTTPChunkSizeLineLength == 0)
                throw new ArgumentOutOfRangeException(nameof(MaxHTTPChunkSizeLineLength));

            this.MaxHTTPChunkTrailerLineLength = MaxHTTPChunkTrailerLineLength ?? DefaultMaxHTTPChunkTrailerLineLength;
            if (this.MaxHTTPChunkTrailerLineLength == 0)
                throw new ArgumentOutOfRangeException(nameof(MaxHTTPChunkTrailerLineLength));

            this.MaxHTTPChunkTrailerCount = MaxHTTPChunkTrailerCount ?? DefaultMaxHTTPChunkTrailerCount;
            if (this.MaxHTTPChunkTrailerCount == 0)
                throw new ArgumentOutOfRangeException(nameof(MaxHTTPChunkTrailerCount));

            this.MaxHTTPChunkTrailerSize = MaxHTTPChunkTrailerSize ?? DefaultMaxHTTPChunkTrailerSize;
            if (this.MaxHTTPChunkTrailerSize == 0)
                throw new ArgumentOutOfRangeException(nameof(MaxHTTPChunkTrailerSize));

            this.MaxHTTPChunkMetadataSize = MaxHTTPChunkMetadataSize ?? DefaultMaxHTTPChunkMetadataSize;
            if (this.MaxHTTPChunkMetadataSize == 0)
                throw new ArgumentOutOfRangeException(nameof(MaxHTTPChunkMetadataSize));

            this.HeaderReadTimeout = HeaderReadTimeout ?? this.ReceiveTimeout;
            ValidateReadTimeout(nameof(HeaderReadTimeout), this.HeaderReadTimeout);
            this.BodyReadTimeout   = BodyReadTimeout   ?? this.ReceiveTimeout;

            #region Subscribe to TCP server events

            base.OnTCPServerStarted += async (sender, timestamp, eventTrackingId, message) => {
                if (OnHTTPServerStarted is not null)
                    await OnHTTPServerStarted(timestamp, this, eventTrackingId, message);
            };

            base.OnTCPServerStopped += async (sender, timestamp, eventTrackingId, message) => {
                if (OnHTTPServerStopped is not null)
                    await OnHTTPServerStopped(timestamp, this, eventTrackingId, message);
            };

            #endregion

            if (AutoStart ?? false)
                Start().GetAwaiter().GetResult();

        }

        #endregion


        #region HandleConnection(TCPConnection, CancellationToken = default)

        protected override async Task HandleConnection(TCPConnection      TCPConnection,
                                                       CancellationToken  CancellationToken   = default)
        {

            var connection = new HTTPConnection(TCPConnection);

            if (activeClients.TryRemove(TCPConnection, out var task))
                activeClients.TryAdd   (connection,    task);

            try
            {

                var             networkstream  = connection.TCPClient.GetStream();
                await using var stream         = connection.TLSStream ?? networkstream
                                                     ?? throw new InvalidOperationException("Stream is not a NetworkStream.");

                await HandleHTTPStreamAsync(
                          stream,
                          IPSocket.FromAcceptedEndPoint((networkstream.Socket.LocalEndPoint  as IPEndPoint)!),
                          IPSocket.FromAcceptedEndPoint((networkstream.Socket.RemoteEndPoint as IPEndPoint)!),
                          TCPConnection.ServerCertificate,
                          TCPConnection.ClientCertificate,
                          connection,
                          CancellationToken
                      );

                // Who closed the connection, for the server to report once this
                // has returned. Asked here, while the socket can still tell:
                // the stream goes at the end of this block, and with it the
                // socket where there is no TLS. Whoever closed it has said so
                // on the connection listed in its place - Stop(), or a WebSocket
                // server that refused it - and otherwise the socket tells
                // whether the client hung up.
                TCPConnection.RecordClosedBy(
                    connection.RecordClosedBy(
                        connection.ClientHasHungUp()
                            ? ConnectionClosedBy.Client
                            : ConnectionClosedBy.Server
                    )
                );

            }
            catch (Exception e)
            {
                httpLogger.LogError(e, "Exception while handling HTTP connection.");
            }
            finally
            {

                activeClients.TryRemove(connection, out _);

                try
                {
                    connection.IsClosed = true;
                    connection.Dispose();

                    // And the socket, explicitly.
                    //
                    // Disposing the stream is not enough and looks as though it
                    // were: TcpClient.GetStream() hands out a NetworkStream that
                    // does not own the socket, so closing it leaves the connection
                    // standing. Nothing here is going to speak on it again - the
                    // loop above has ended, which means either "Connection: close",
                    // a protocol that took the connection over and finished with
                    // it, or a client that went away.
                    //
                    // It went unnoticed for as long as it did because the far side
                    // usually closes too, and then nobody is left waiting. Two
                    // places where somebody is: a WebSocket server throwing an
                    // occupant off, and a client that was told "Connection: close"
                    // and goes on to send a second request.
                    connection.TCPClient?.Close();
                }
                catch (Exception e)
                {
                    httpLogger.LogError(e, "Exception while disposing HTTP connection.");
                }
            }

        }

        #endregion

        #region HandleHTTPStreamAsync(Stream, LocalSocket, RemoteSocket, ...)

        /// <summary>
        /// Serve HTTP/1.1 on a stream that is already connected — and, when it
        /// came through TLS, already authenticated and already past ALPN.
        /// </summary>
        /// <remarks>
        /// <para>
        /// This is the whole of the HTTP/1.1 pipeline: request parsing, the
        /// header and body limits, timeouts, pipelining, chunked bodies, and the
        /// dispatch to <see cref="ProcessHTTPRequest"/>. What it deliberately does
        /// not do is own the connection — it neither accepts it nor disposes it,
        /// which is what lets somebody else decide where the stream came from.
        /// </para>
        /// <para>
        /// <see cref="HandleConnection"/> is one such caller, and the ordinary
        /// one. The other is ALPN: RFC 9113 §3.2 requires it to select <c>h2</c>,
        /// and a listener offering both protocols on one port has to hand the
        /// negotiated stream to whichever pipeline won — <c>http/1.1</c> lands
        /// here. Without this seam such a listener can only ever advertise one
        /// protocol, because a TCP server cannot be given a connection it did not
        /// accept.
        /// </para>
        /// </remarks>
        /// <param name="Stream">The stream to serve, positioned at the first request octet.</param>
        /// <param name="LocalSocket">The local endpoint, for the requests parsed off it.</param>
        /// <param name="RemoteSocket">The remote endpoint.</param>
        /// <param name="ServerCertificate">The certificate this side presented, if any.</param>
        /// <param name="ClientCertificate">The certificate the peer presented, if any.</param>
        /// <param name="Connection">The connection to keep keep-alive bookkeeping on, when there is one.</param>
        /// <param name="CancellationToken">Cancelled when the server is shutting down.</param>
        public async Task HandleHTTPStreamAsync(Stream             Stream,
                                                IPSocket           LocalSocket,
                                                IPSocket           RemoteSocket,
                                                X509Certificate2?  ServerCertificate   = null,
                                                X509Certificate2?  ClientCertificate   = null,
                                                HTTPConnection?    Connection          = null,
                                                CancellationToken  CancellationToken   = default)
        {

            CancellationTokenSource? bodyReadTimeoutCancellation   = null;
            var                      bodyReadTimeout               = Timeout.InfiniteTimeSpan;

            // One deadline per request, not one per read: a timeout that
            // starts again with every read is kept open by a client sending
            // one byte at a time, which is the whole of the Slowloris attack.
            // It is made when the loop first has to wait for a request - on a
            // new connection, or once the previous response has been sent -
            // so it bounds the keep-alive idle wait and the header section
            // together, and it is let go once that header section is complete.
            CancellationTokenSource? headerReadTimeoutCancellation = null;

            try
            {

                #region Data

                Int32           bufferSize     = (Int32) BufferSize;
                var             stream         = Stream;
                using var       bufferOwner    = MemoryPool<Byte>.Shared.Rent(bufferSize * 2);
                var             buffer         = bufferOwner.Memory;
                var             dataLength     = 0;

                var             localSocket    = LocalSocket;
                var             remoteSocket   = RemoteSocket;
                var             httpSource     = new HTTPSource(remoteSocket);

                // Kept here rather than on the connection, because there may not
                // be one: a stream handed over after ALPN has no HTTPConnection
                // behind it, and the count is still what RFC 9112 §9.3 lets a
                // server bound.
                var             messageCount   = 0U;

                // Once per connection, because the certificate is the
                // connection's: with a ServerCertificateSelector it is not the
                // same on every one, and its subjectAltName is read once here
                // rather than once per request.
                var             isAuthorityServed  = IsAuthorityServed ??
                                                     (ServerCertificate is not null
                                                          ? HTTPAuthority.ServedByCertificate(ServerCertificate)
                                                          : null);

                #endregion

                while (true)
                {

                    #region Read data if no delimiter found yet

                    if (dataLength < endOfHTTPHeaderDelimiterLength ||
                        buffer.Span[0..dataLength].IndexOf(endOfHTTPHeaderDelimiter.AsSpan()) < 0)
                    {

                        if (dataLength >= MaxHTTPHeaderSize)
                        {
                            await SendResponse(
                                      stream,
                                      CreateRequestParsingErrorResponse(
                                          httpSource,
                                          localSocket,
                                          remoteSocket,
                                          HTTPStatusCode.RequestHeaderFieldsTooLarge,
                                          "The HTTP request header section is too large.",
                                          CancellationToken
                                      ),
                                      CancellationToken
                                  );

                            break;
                        }

                        headerReadTimeoutCancellation ??= CreateReadTimeoutCancellationSource(
                                                              CancellationToken,
                                                              HeaderReadTimeout
                                                          );

                        // Will read data, or wait until the header deadline...
                        var bytesRead = await stream.ReadAsync(
                                             buffer.Slice(dataLength, bufferSize),
                                             headerReadTimeoutCancellation.Token
                                         );
                        if (bytesRead == 0)
                            break;

                        dataLength += bytesRead;

                    }

                    #endregion

                    #region Search for End-of-HTTPHeader

                    var endOfHTTPHeaderIndex = buffer.Span[0..dataLength].IndexOf(endOfHTTPHeaderDelimiter.AsSpan());
                    if (endOfHTTPHeaderIndex < 0)
                        continue;

                    // This request's header section is complete; the next
                    // request gets a deadline of its own.
                    headerReadTimeoutCancellation?.Dispose();
                    headerReadTimeoutCancellation = null;

                    if (!TryValidateHeaderLimits(
                             buffer.Span[..endOfHTTPHeaderIndex],
                             out var headerLimitStatusCode,
                             out var headerLimitDescription
                         ))
                    {
                        await SendResponse(
                                  stream,
                                  CreateRequestParsingErrorResponse(
                                      httpSource,
                                      localSocket,
                                      remoteSocket,
                                      headerLimitStatusCode,
                                      headerLimitDescription,
                                      CancellationToken
                                  ),
                                  CancellationToken
                              );

                        break;
                    }

                    #endregion

                    #region Parse HTTP Request

                    if (HTTPRequest.TryParse(

                            Timestamp.Now,
                            httpSource,
                            localSocket,
                            remoteSocket,

                            Encoding.Latin1.GetString(buffer[..endOfHTTPHeaderIndex].Span),

                            out var request,
                            out var httpParsingFailedResponse,

                            HTTPBody:                   null,
                            HTTPBodyStream:             null,
                            HTTPServer:                 this,
                            ServerCertificate:          ServerCertificate,
                            ClientCertificate:          ClientCertificate,

                            //HTTPBodyReceiveBufferSize:  null,
                            EventTrackingId:            EventTracking_Id.New,
                            CancellationToken:          CancellationToken

                        ))
                    {

                        messageCount++;

                        if (Connection is not null)
                        {
                            Connection.IsHTTPKeepAlive = request.IsKeepAlive;
                            Connection.IncrementKeepAliveMessageCount();
                            messageCount               = Connection.KeepAliveMessageCount;
                        }

                        request.KeepAliveMessageCount  = messageCount;

                        // For whoever the connection is handed to after an
                        // upgrade: a WebSocket server lent to a path asks about
                        // it what it would have asked about a connection it had
                        // accepted itself. See WebSocketUpgrade.
                        request.TCPConnection          = Connection;

                        // RFC 9110, Section 7.4: before routing, before OPTIONS *,
                        // and before the body, which is not read. So the
                        // connection is closed after the 421, and the client tries
                        // one of its own (Section 15.5.20). A request without Host
                        // names no origin and cannot be misdirected; that is an
                        // HTTP/1.0 one, since HTTP/1.1 requires the field.
                        //
                        // Only a target in absolute form names its scheme. One
                        // naming "https" on a cleartext connection has no
                        // certificate at all behind it, and is refused for the
                        // same sentence of Section 7.4 - unless a predicate of
                        // the server's own says which origins it serves, the
                        // way out for a trusted gateway.
                        if ((isAuthorityServed is not null &&
                             request.Host.IsNotNullOrEmpty &&
                            !isAuthorityServed(request.Host.ToString())) ||
                            (IsAuthorityServed is null &&
                             ServerCertificate is null &&
                             request.TargetScheme == "https"))
                        {
                            await SendResponse(
                                      stream,
                                      CreateMisdirectedRequestResponse(request),
                                      CancellationToken
                                  );

                            break;
                        }

                        if (request.HTTPMethod    == HTTPMethod.OPTIONS &&
                            request.RequestTarget == "*")
                        {
                            await SendResponse(
                                      stream,
                                      CreateServerOptionsResponse(request),
                                      CancellationToken
                                  );

                            break;
                        }

                        if (request.ContentLength is UInt64 contentLength &&
                            contentLength > MaxHTTPBodySize)
                        {
                            await SendResponse(
                                      stream,
                                      CreateRequestBodyTooLargeResponse(request),
                                      CancellationToken
                                  );

                            break;
                        }

                        // Chunked transfer coding was introduced with HTTP/1.1.
                        // Accepting it on an HTTP/1.0 request would make message
                        // framing ambiguous for peers that only implement 1.0.
                        if (request.ProtocolVersion == HTTPVersion.HTTP_1_0 &&
                            request.TransferEncoding.IsNotNullOrEmpty())
                        {
                            await SendResponse(
                                      stream,
                                      new HTTPResponse.Builder(request) {
                                          HTTPStatusCode  = HTTPStatusCode.BadRequest,
                                          Server          = HTTPServerName,
                                          Date            = Timestamp.Now,
                                          Connection      = ConnectionType.Close,
                                          Content         = "Transfer-Encoding is not supported for HTTP/1.0 requests.".ToUTF8Bytes()
                                      }.AsImmutable,
                                      CancellationToken
                                  );

                            break;
                        }

                        #region Shift remaining data

                        var remainingStart  = endOfHTTPHeaderIndex + endOfHTTPHeaderDelimiterLength;
                        var remainingLength = dataLength           - remainingStart;
                        buffer.Slice(remainingStart, remainingLength).CopyTo(buffer[..]);
                        dataLength = remainingLength;

                        #endregion

                        #region Validate Expect header and send 100 Continue before reading the body

                        var expects100Continue = false;

                        if (!TryGet100ContinueExpectation(request, out expects100Continue))
                        {

                            await SendResponse(
                                      stream,
                                      CreateExpectationFailedResponse(request),
                                      CancellationToken
                                  );

                            break;

                        }

                        // RFC 9110 allows omitting 100 Continue when body bytes have already arrived.
                        // HTTP/1.0 does not support interim 100 Continue responses.
                        if (request.ProtocolVersion == HTTPVersion.HTTP_1_1 &&
                            expects100Continue &&
                            dataLength == 0     &&
                            (request.IsChunkedTransferEncoding ||
                             request.ContentLength is UInt64 expectedContentLength && expectedContentLength > 0) &&
                            !await SendContinueResponse(stream, CancellationToken))
                        {
                            break;
                        }

                        #endregion

                        #region Setup HTTP body stream

                        Stream? bodyDataStream  = null;
                        Stream? bodyStream      = null;
                        ChunkedTransferEncodingStream? chunkedTransferEncodingStream = null;

                        var prefix = buffer[..dataLength];
                        if (request.IsChunkedTransferEncoding || request.ContentLength.HasValue)
                        {

                            bodyDataStream = new PrefixStream(
                                                 prefix,
                                                 stream,
                                                 LeaveInnerStreamOpen: true
                                             );

                            if (request.IsChunkedTransferEncoding)
                                bodyStream = chunkedTransferEncodingStream = new ChunkedTransferEncodingStream(
                                                                           bodyDataStream,
                                                                           LeaveInnerStreamOpen:    true,
                                                                           MaxChunkSizeLineLength:  MaxHTTPChunkSizeLineLength,
                                                                           MaxTrailerLineLength:    MaxHTTPChunkTrailerLineLength,
                                                                           MaxTrailerCount:         MaxHTTPChunkTrailerCount,
                                                                           MaxTrailerSize:          MaxHTTPChunkTrailerSize,
                                                                           MaxChunkMetadataSize:    MaxHTTPChunkMetadataSize
                                                                       );

                            else if (request.ContentLength.HasValue && request.ContentLength.Value > 0)
                                bodyStream = new LengthLimitedStream(
                                                 bodyDataStream,
                                                 request.ContentLength.Value,
                                                 LeaveInnerStreamOpen: true
                                              );

                            if (request.IsChunkedTransferEncoding && bodyStream is not null)
                                bodyStream = new MaximumLengthStream(
                                                 bodyStream,
                                                 MaxHTTPBodySize,
                                                 LeaveInnerStreamOpen: false
                                             );

                            // RFC 9112, Section 7: "Transfer-Encoding: gzip, chunked"
                            // is gzipped content, chunked. The parse answered 501 to
                            // a coding that cannot be undone, so what is left here
                            // can, and each step is held to the body limit as well.
                            if (request.IsChunkedTransferEncoding && bodyStream is not null &&
                                HTTPTransferCoding.TryGetCodingsToUndo(request.TransferCodings, out var transferCodings, out _) &&
                                transferCodings.Length > 0)
                            {
                                bodyStream = HTTPTransferCoding.DecodeStream(
                                                 bodyStream,
                                                 transferCodings,
                                                 MaxHTTPBodySize,
                                                 LeaveSourceOpen: false
                                             );
                            }

                            if (bodyStream is not null)
                            {
                                bodyReadTimeout             = BodyReadTimeout;
                                bodyReadTimeoutCancellation = CreateReadTimeoutCancellationSource(
                                                                  CancellationToken,
                                                                  bodyReadTimeout
                                                              );

                                bodyStream = new DeadlineStream(
                                                 bodyStream,
                                                 bodyReadTimeoutCancellation.Token,
                                                 bodyReadTimeout,
                                                 LeaveInnerStreamOpen: false
                                             );
                            }

                        }

                        request.HTTPBodyStream = bodyStream;
                        request.ChunkedTransferEncodingStream = chunkedTransferEncodingStream;

                        #endregion


                        // The handler may send interim responses while it runs
                        // (RFC 9110, Section 15.2), and none once it has
                        // returned: the final response comes next.
                        var informationalResponses     = new InformationalResponseWriter(stream);
                        request.InformationalResponses = informationalResponses;

                        HTTPResponse httpResponse;

                        try
                        {
                            httpResponse = await ProcessHTTPRequest(
                                                     request,
                                                     stream,
                                                     CancellationToken
                                                 );
                        }
                        finally
                        {
                            await informationalResponses.Close();
                        }

                        #region When the upper layer did not consume all of the body stream, we will discard the remaining data to support pipelining

                        if (bodyStream is not null)
                        {

                            var discardBuffer = new Byte[4096];
                            int read;

                            // RFC 9112, Section 9.6: a server that does not read
                            // the rest of a body closes the connection instead.
                            // Read and thrown away up to a limit - a body of a
                            // few kilobytes the handler did not need keeps the
                            // connection - and beyond it the response says
                            // "Connection: close". The limit of a body is
                            // gigabytes, and reading them for nothing is not.
                            UInt64 discarded = 0;

                            // Nor is waiting for them: the time a body may take
                            // is for a handler that wants it - an upload may be
                            // given hours -, and a client that sends what nobody
                            // reads one byte a minute held the connection all
                            // that time, without any answer. What is not there
                            // within the receive timeout closes the connection.
                            var       discardTimeout  = DiscardTimeout;
                            using var discardDeadline = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
                            discardDeadline.CancelAfter(discardTimeout);

                            try
                            {
                                while (discarded <= MaxDiscardedHTTPBodySize &&
                                       // One byte past the limit says whether there is more.
                                       (read = await bodyStream.ReadAsync(discardBuffer.AsMemory(0, MaxDiscardedHTTPBodySize - discarded >= (UInt64) discardBuffer.Length
                                                                                                        ? discardBuffer.Length
                                                                                                        : (Int32) (MaxDiscardedHTTPBodySize - discarded) + 1),
                                                                          discardDeadline.Token)) > 0)
                                {
                                    discarded += (UInt64) read;
                                }

                                if (discarded > MaxDiscardedHTTPBodySize)
                                {
                                    request.CloseConnectionAfterResponse = true;
                                    if (httpResponse.HTTPRequest is HTTPRequest answered)
                                        answered.CloseConnectionAfterResponse = true;
                                }
                            }
                            catch (HTTPBodyTooLargeException)
                            {
                                bodyStream.Dispose();
                                httpResponse = CreateRequestBodyTooLargeResponse(request);
                            }
                            catch (HTTPIncompleteBodyException)
                            {
                                bodyStream.Dispose();
                                httpResponse = CreateIncompleteRequestBodyResponse(request);
                            }
                            catch (HTTPChunkMetadataTooLargeException)
                            {
                                bodyStream.Dispose();
                                httpResponse = CreateInvalidChunkMetadataResponse(request);
                            }
                            catch (HTTPInvalidChunkException)
                            {
                                bodyStream.Dispose();
                                httpResponse = CreateInvalidChunkResponse(request);
                            }
                            catch (HTTPInvalidTransferCodingException)
                            {
                                bodyStream.Dispose();
                                httpResponse = CreateInvalidTransferCodingResponse(request);
                            }
                            catch (HTTPReadTimeoutException)
                            {
                                bodyStream.Dispose();
                                httpResponse = CreateRequestTimeoutResponse(request);
                            }
                            catch (OperationCanceledException) when (discardDeadline.IsCancellationRequested &&
                                                                     !CancellationToken.IsCancellationRequested &&
                                                                     (bodyReadTimeoutCancellation?.IsCancellationRequested == true ||
                                                                      (bodyReadTimeout != Timeout.InfiniteTimeSpan &&
                                                                       bodyReadTimeout <= discardTimeout)))
                            {
                                // Both ran out - the body's own deadline is the
                                // shorter one where it is all there is -, and that
                                // is the body's own: a 408, as above. A body's
                                // deadline that is no longer than this one began
                                // before it and is over as well, whichever of the
                                // two timers happened to fire first.
                                bodyStream.Dispose();
                                httpResponse = CreateRequestTimeoutResponse(request);
                            }
                            catch (OperationCanceledException) when (discardDeadline.IsCancellationRequested &&
                                                                     !CancellationToken.IsCancellationRequested)
                            {
                                // The answer stands - the handler is done -, and the
                                // connection ends with it: the rest of the body may
                                // still come, and nothing could tell it from the next
                                // request.
                                request.CloseConnectionAfterResponse = true;
                                if (httpResponse.HTTPRequest is HTTPRequest answered)
                                    answered.CloseConnectionAfterResponse = true;
                            }

                        }

                        #endregion

                        #region Get prefix consumed and shift buffer

                        UInt64 prefixConsumed = 0;
                        if (bodyDataStream is not null)
                        {

                            if (bodyDataStream is IPrefixInfo pi)
                                prefixConsumed = pi.PrefixConsumed;

                            bodyStream?.   Dispose();
                            bodyDataStream.Dispose();

                            bodyReadTimeoutCancellation?.Dispose();
                            bodyReadTimeoutCancellation = null;

                        }

                        if (prefixConsumed < (UInt64) dataLength)
                        {
                            buffer[(int) prefixConsumed..dataLength].CopyTo(buffer[..]);
                            dataLength -= (int) prefixConsumed;
                        }
                        else
                            dataLength = 0;

                        #endregion


                        if (request.ProtocolVersion == HTTPVersion.HTTP_1_0 &&
                            httpResponse.IsChunkedTransferEncoding &&
                            !httpResponse.AutomaticallyChunkContent)
                        {
                            httpResponse = new HTTPResponse.Builder(request) {
                                               HTTPStatusCode  = HTTPStatusCode.InternalServerError,
                                               Server          = HTTPServerName,
                                               Date            = Timestamp.Now,
                                               Connection      = ConnectionType.Close,
                                               ContentType     = HTTPContentType.Text.PLAIN,
                                               Content         = "Manually streamed chunked responses are not supported for HTTP/1.0 clients.".ToUTF8Bytes()
                                           }.AsImmutable;
                        }

                        // RFC 9110, Section 8.4: the last thing that happens to a
                        // response, after the handler, after the error paths above,
                        // and before anything reads it — so that what gets
                        // compressed is what is actually about to be sent, and
                        // every handler gets it without knowing about it.
                        if (AutomaticContentCompression)
                            httpResponse = HTTPContentCompression.Apply(
                                               request,
                                               httpResponse,
                                               MinimumCompressibleSize
                                           );

                        // RFC 9530, Section 2: of the octets as they travel.
                        // After the compression, though before it would be right
                        // too: the compression computes a digest it finds again
                        // over what it compresses. This way it is computed once.
                        if (AutomaticContentDigests)
                            httpResponse = HTTPContentDigests.Apply(
                                               request,
                                               httpResponse
                                           );

                        // RFC 9112, Section 7.1: what the header field announces
                        // is what the wire has to carry. A chunked response is
                        // announced in two steps that look independent - the
                        // Transfer-Encoding field, and a
                        // ChunkedTransferEncodingStream as the body - and the
                        // dispatch below keys on the second. So a handler that
                        // set only the first, plus a ChunkWorker, got correct
                        // headers, no body, no terminating chunk and no error:
                        // a truncated message its recipient can only diagnose
                        // as a timeout.
                        //
                        // The stream is something this layer can build, so it
                        // builds it, and the handler no longer needs to know
                        // about request.NetworkStream to send a chunked body.
                        //
                        // HTTPBodyStream is asked first on purpose: reading
                        // HTTPBody drains a body stream into an array, so the
                        // question "is there a static body" is only safe to ask
                        // once the stream is known to be absent.
                        if (httpResponse.IsChunkedTransferEncoding &&
                          !HasNoResponseBody(httpResponse) &&
                            httpResponse.HTTPBodyStream is null &&
                            httpResponse.HTTPBody?.Length is null or 0)
                        {
                            httpResponse.HTTPBodyStream = new ChunkedTransferEncodingStream(
                                                              stream,
                                                              LeaveInnerStreamOpen: true
                                                          );
                        }

                        var hasLiveChunkWorker = !HasNoResponseBody(httpResponse) &&
                                                 httpResponse.HTTPBodyStream is ChunkedTransferEncodingStream;
                        var hasSSEWorker       = !HasNoResponseBody(httpResponse) &&
                                                 httpResponse.ContentType == HTTPContentType.Text.EVENTSTREAM;

                        #region Hand the connection over to whatever speaks next

                        // RFC 9110, section 15.2.2: after a 101 what is on this
                        // connection is no longer HTTP. Two things follow from
                        // that, and the first is the surprising one.
                        //
                        // The worker runs *instead of* sending the response, not
                        // after it. The answer to an upgrade is the upgraded
                        // protocol's own business - for RFC 6455 it carries the
                        // Sec-WebSocket-Accept, the chosen subprotocol and the
                        // negotiated extensions, none of which this layer knows
                        // anything about. What a handler hands back here says
                        // only "101, and here is who takes over"; writing it as
                        // well would put two answers on one wire.
                        //
                        // Then the loop ends. There is no parsing a second
                        // request off this connection, no keep-alive, and no way
                        // back to HTTP - the break is the only correct ending
                        // rather than a shortcut.
                        //
                        // The exception is caught for the same reason as with the
                        // other two workers below: whatever goes wrong up there
                        // closes one connection and does not take the accept loop
                        // with it.
                        if (httpResponse.UpgradeWorker is not null)
                        {

                            try
                            {
                                await httpResponse.UpgradeWorker(
                                          httpResponse,
                                          stream
                                      );
                            }
                            catch (Exception e)
                            {
                                httpLogger.LogError(e, "HTTP server upgrade worker failed.");
                            }

                            break;

                        }

                        #endregion

                        await SendResponse(
                                  stream,
                                  httpResponse,
                                  CancellationToken,
                                  KeepStreamOpen: hasLiveChunkWorker || hasSSEWorker
                              );

                        #region Run the worker for live chunked HTTP responses

                        if (hasLiveChunkWorker &&
                            httpResponse.HTTPBodyStream is ChunkedTransferEncodingStream chunkedStream)
                        {
                            try
                            {
                                await httpResponse.ChunkWorker(
                                          httpResponse,
                                          chunkedStream
                                      );
                            }
                            catch (Exception e)
                            {
                                httpLogger.LogError(e, "HTTP server response worker failed.");
                            }

                            // A chunked body ends with the zero-length chunk and
                            // with nothing else. A worker that wrote one has
                            // nothing left to do here; one that returned without
                            // writing one - or that threw halfway - would
                            // otherwise leave the recipient waiting for a message
                            // that is already over. Finish is idempotent, which
                            // is what lets this be unconditional.
                            try
                            {
                                await chunkedStream.Finish(
                                          httpResponse.TrailingHeaders.ToDictionary(trailer => trailer.Key, trailer => trailer.Value),
                                          CancellationToken
                                      );
                            }
                            catch (Exception e)
                            {
                                httpLogger.LogError(e, "HTTP server could not terminate the chunked response.");
                            }

                        }

                        #endregion

                        #region Run the worker for HTTP SSE responses

                        if (hasSSEWorker)
                        {

                            httpResponse.HTTPBodyStream = stream;

                            try
                            {
                                await httpResponse.HTTPSSEWorker(
                                          httpResponse,
                                          new StreamWriter(httpResponse.HTTPBodyStream)
                                      );
                            }
                            catch (Exception e)
                            {
                                httpLogger.LogError(e, "HTTP server SSE response worker failed.");
                            }

                        }

                        #endregion

                        // An SSE body is delimited by the close of the connection
                        // and by nothing else: there is no Content-Length, and
                        // chunked transfer encoding is deliberately not used for
                        // it (see the remark in MapEventSource). RFC 9112 6.3
                        // calls that the last of the framing rules - the body
                        // ends when the connection does - so the connection
                        // cannot carry a second response however friendly the
                        // Connection header was, and keeping it open once the
                        // worker has finished leaves both ends waiting for the
                        // other: the client for events that will not come, this
                        // server for a request that will not come either.
                        //
                        // MapEventSource sends "Connection: keep-alive" and is
                        // the reason this is not left to the handler to get
                        // right. A browser finds out that its stream has ended -
                        // and that it may have to sign in again - by the stream
                        // ending.
                        if (hasSSEWorker || !httpResponse.IsKeepAlive || request.CloseConnectionAfterResponse)
                            break;

                    }

                    #endregion

                    #region Parsing failed, send error response

                    else
                    {

                        await SendResponse(
                                  stream,
                                  Formatted(httpParsingFailedResponse,
                                            RequestTargetOf(buffer[..endOfHTTPHeaderIndex].Span)),
                                  CancellationToken
                              );

                        break;

                    }

                    #endregion

                }

            }
            catch (OperationCanceledException) when (!CancellationToken.IsCancellationRequested)
            {
                // The header deadline expired before a complete request header arrived.
                httpLogger.LogDebug("HTTP header read deadline exceeded.");
            }
            catch (OperationCanceledException)
            {
                // The operation was cancelled, e.g. by a timeout.
                httpLogger.LogDebug("HTTP connection handling was cancelled.");
            }
            catch (ObjectDisposedException)
            {
                // The connection was disposed, e.g. by the client closing the connection.
                //DebugX.LogT("ObjectDisposedException in HTTPTestServer.HandleConnection(...)!");
            }
            catch (IOException)
            {
                // An I/O error occurred, e.g. the connection was closed by the client.
                //DebugX.LogException(ie, "IOException in HTTPTestServer.HandleConnection(...)");
            }
            catch (Exception e)
            {

                if (e.Message == "HTTP version not supported!")


                httpLogger.LogError(e, "Exception while handling HTTP connection.");

            }
            finally
            {
                headerReadTimeoutCancellation?.Dispose();
                bodyReadTimeoutCancellation?.  Dispose();
            }

        }

        #endregion



        #region Request limits and error responses

        private Boolean TryValidateHeaderLimits(ReadOnlySpan<Byte>  Header,
                                                out HTTPStatusCode  ErrorStatusCode,
                                                out String          ErrorDescription)
        {

            ErrorStatusCode  = HTTPStatusCode.BadRequest;
            ErrorDescription = "Invalid HTTP request header.";

            if (Header.Length > MaxHTTPHeaderSize)
            {
                ErrorStatusCode  = HTTPStatusCode.RequestHeaderFieldsTooLarge;
                ErrorDescription = "The HTTP request header section is too large.";
                return false;
            }

            var firstLineEnd = Header.IndexOf(endOfHTTPLineDelimiter.AsSpan());
            var firstLine    = firstLineEnd >= 0
                                   ? Header[..firstLineEnd]
                                   : Header;
            var firstSpace   = firstLine.IndexOf((Byte) ' ');
            var secondSpace  = firstSpace >= 0
                                   ? firstLine[(firstSpace + 1)..].IndexOf((Byte) ' ')
                                   : -1;

            if (secondSpace >= 0)
            {
                secondSpace += firstSpace + 1;

                if (secondSpace - firstSpace - 1 > MaxHTTPRequestTargetLength)
                {
                    ErrorStatusCode  = HTTPStatusCode.RequestURITooLong;
                    ErrorDescription = "The HTTP request-target is too long.";
                    return false;
                }
            }

            var headerCount = 0U;
            var offset      = firstLineEnd >= 0
                                  ? firstLineEnd + endOfHTTPLineDelimiter.Length
                                  : Header.Length;

            while (offset < Header.Length)
            {
                var remaining   = Header[offset..];
                var relativeEnd = remaining.IndexOf(endOfHTTPLineDelimiter.AsSpan());
                var lineLength  = relativeEnd >= 0
                                      ? relativeEnd
                                      : remaining.Length;

                if (lineLength > MaxHTTPHeaderLineLength)
                {
                    ErrorStatusCode  = HTTPStatusCode.RequestHeaderFieldsTooLarge;
                    ErrorDescription = "An HTTP request header field line is too large.";
                    return false;
                }

                headerCount++;
                if (headerCount > MaxHTTPHeaderCount)
                {
                    ErrorStatusCode  = HTTPStatusCode.RequestHeaderFieldsTooLarge;
                    ErrorDescription = "The HTTP request contains too many header fields.";
                    return false;
                }

                if (relativeEnd < 0)
                    break;

                offset += relativeEnd + endOfHTTPLineDelimiter.Length;
            }

            return true;

        }

        private HTTPResponse CreateRequestParsingErrorResponse(HTTPSource         HTTPSource,
                                                               IPSocket           LocalSocket,
                                                               IPSocket           RemoteSocket,
                                                               HTTPStatusCode     HTTPStatusCode,
                                                               String             Description,
                                                               CancellationToken  CancellationToken)
            => new HTTPResponse.Builder(
                   Timestamp.Now,
                   EventTracking_Id.New,
                   TimeSpan.Zero,
                   HTTPSource,
                   LocalSocket,
                   RemoteSocket,
                   ConnectionType.Close,
                   HTTPStatusCode,
                   Description,
                   CancellationToken
               ) {
                   Server = HTTPServerName
               }.AsImmutable;

        private static void ValidateReadTimeout(String Name,
                                                 TimeSpan Value)
        {
            if (Value != System.Threading.Timeout.InfiniteTimeSpan &&
                (Value <= TimeSpan.Zero || Value.TotalMilliseconds > Int32.MaxValue))
            {
                throw new ArgumentOutOfRangeException(
                    Name,
                    "The HTTP read timeout must be positive, infinite, or fit into the socket timeout range."
                );
            }
        }

        private CancellationTokenSource CreateReadTimeoutCancellationSource(
                                         CancellationToken CancellationToken,
                                         TimeSpan          Timeout)

            => new ReadTimeoutSource(
                   CancellationToken,
                   Timeout,
                   ReadTimeoutClock
               );

        /// <summary>
        /// Cancelled once the timeout is over, or with the given token. (A linked token source
        /// takes no clock.)
        /// </summary>
        private sealed class ReadTimeoutSource : CancellationTokenSource
        {

            private readonly CancellationTokenRegistration registration;

            public ReadTimeoutSource(CancellationToken  CancellationToken,
                                     TimeSpan           Timeout,
                                     TimeProvider       Clock)

                : base(Timeout, Clock)

            {
                this.registration = CancellationToken.UnsafeRegister(
                                        static source => ((ReadTimeoutSource) source!).Cancel(),
                                        this
                                    );
            }

            protected override void Dispose(Boolean Disposing)
            {

                // First, as it waits for a cancellation that is under way.
                if (Disposing)
                    registration.Dispose();

                base.Dispose(Disposing);

            }

        }

        #region (protected static) WithErrorContent (Response, Error)

        /// <summary>
        /// Gives one of this server's own error responses its content. That is the
        /// application/json object these responses have always carried, unless the
        /// request's Accept field prefers application/problem+json: then it is the
        /// same error as problem details (RFC 9457).
        ///
        /// Negotiated rather than switched, because existing clients read the JSON
        /// object's "description", and Section 4 names content negotiation as the
        /// way to add problem details to an API that already has a format. When
        /// Accept prefers them is decided by
        /// <see cref="HTTPProblemDetails.IsPreferredBy"/>.
        ///
        /// The problem is about:blank. These are protocol errors, which Section 4
        /// says a status code expresses better than a problem type does, and
        /// about:blank means no more than the code (Section 4.2.1). The title is
        /// the reason phrase, "description" becomes "detail", and every other
        /// member stays, as an extension. One of them has a name Section 3.1
        /// reserves: "type", the exception's type in a 500 when
        /// IncludeStackTracesInErrorResponses is set. As an extension it is
        /// "exceptionType".
        /// </summary>
        /// <param name="Response">An error response, with its status code set.</param>
        /// <param name="Error">The error, as the JSON object it has always been sent as.</param>
        protected static HTTPResponse.Builder WithErrorContent(HTTPResponse.Builder  Response,
                                                               JObject               Error)
        {

            if (Response.HTTPRequest    is not null &&
                Response.HTTPStatusCode is not null &&
                HTTPProblemDetails.IsPreferredBy(Response.HTTPRequest.Accept))
            {

                String? detail      = null;
                var     extensions  = new JObject();

                foreach (var member in Error.Properties())
                {

                    if (member.Name == "description" &&
                        member.Value.Type == JTokenType.String)
                    {
                        detail = member.Value.Value<String>();
                        continue;
                    }

                    extensions.Add(member.Name == "type" ? "exceptionType" : member.Name,
                                   member.Value.DeepClone());

                }

                return Response.SetProblemDetails(
                           HTTPProblemDetails.ForStatus(
                               Response.HTTPStatusCode,
                               detail,
                               extensions
                           )
                       );

            }

            Response.ContentType  = HTTPContentType.Application.JSON_UTF8;
            Response.Content      = Error.ToUTF8Bytes();

            return Response;

        }

        #endregion

        protected HTTPResponse CreateRequestBodyTooLargeResponse(HTTPRequest  Request,
                                                                 UInt64?      MaximumBytes   = null)
            => WithErrorContent(
                   new HTTPResponse.Builder(Request) {
                       HTTPStatusCode = HTTPStatusCode.RequestEntityTooLarge,
                       Server         = HTTPServerName,
                       Date           = Timestamp.Now,
                       Connection     = ConnectionType.Close
                   },
                   JSONObject.Create(
                       new JProperty("description", "The request body is too large."),
                       new JProperty("maximumBytes", MaximumBytes ?? Request.MaxHTTPBodySize)
                   )
               ).AsImmutable;

        protected HTTPResponse CreateIncompleteRequestBodyResponse(HTTPRequest Request)
            => WithErrorContent(
                   new HTTPResponse.Builder(Request) {
                       HTTPStatusCode = HTTPStatusCode.BadRequest,
                       Server         = HTTPServerName,
                       Date           = Timestamp.Now,
                       Connection     = ConnectionType.Close
                   },
                   JSONObject.Create(
                       new JProperty("description", "The request body ended before its declared Content-Length was received.")
                   )
               ).AsImmutable;

        private HTTPResponse CreateServerOptionsResponse(HTTPRequest Request)
            => new HTTPResponse.Builder(Request) {
                   HTTPStatusCode = HTTPStatusCode.NoContent,
                   Server         = HTTPServerName,
                   Date           = Timestamp.Now,
                   Connection     = ConnectionType.Close
               }.AsImmutable;

        protected HTTPResponse CreateInvalidChunkMetadataResponse(HTTPRequest Request)
            => WithErrorContent(
                   new HTTPResponse.Builder(Request) {
                       HTTPStatusCode = HTTPStatusCode.BadRequest,
                       Server         = HTTPServerName,
                       Date           = Timestamp.Now,
                       Connection     = ConnectionType.Close
                   },
                   JSONObject.Create(
                       new JProperty("description", "The chunked request metadata exceeds the configured limits.")
                   )
               ).AsImmutable;

        protected HTTPResponse CreateInvalidChunkResponse(HTTPRequest Request)
            => WithErrorContent(
                   new HTTPResponse.Builder(Request) {
                       HTTPStatusCode = HTTPStatusCode.BadRequest,
                       Server         = HTTPServerName,
                       Date           = Timestamp.Now,
                       Connection     = ConnectionType.Close
                   },
                   JSONObject.Create(
                       new JProperty("description", "The request contains invalid chunked transfer-coding syntax.")
                   )
               ).AsImmutable;

        protected HTTPResponse CreateInvalidTransferCodingResponse(HTTPRequest Request)
            => WithErrorContent(
                   new HTTPResponse.Builder(Request) {
                       HTTPStatusCode = HTTPStatusCode.BadRequest,
                       Server         = HTTPServerName,
                       Date           = Timestamp.Now,
                       Connection     = ConnectionType.Close
                   },
                   JSONObject.Create(
                       new JProperty("description", "The request body does not decode as its transfer codings say.")
                   )
               ).AsImmutable;

        private HTTPResponse CreateExpectationFailedResponse(HTTPRequest Request)
            => WithErrorContent(
                   new HTTPResponse.Builder(Request) {
                       HTTPStatusCode = HTTPStatusCode.ExpectationFailed,
                       Server         = HTTPServerName,
                       Date           = Timestamp.Now,
                       Connection     = ConnectionType.Close
                   },
                   JSONObject.Create(
                       new JProperty("description", "The request contains an unsupported Expect header field.")
                   )
               ).AsImmutable;

        private HTTPResponse CreateMisdirectedRequestResponse(HTTPRequest Request)
            => WithErrorContent(
                   new HTTPResponse.Builder(Request) {
                       HTTPStatusCode = HTTPStatusCode.MisdirectedRequest,
                       Server         = HTTPServerName,
                       Date           = Timestamp.Now,
                       Connection     = ConnectionType.Close
                   },
                   JSONObject.Create(
                       new JProperty("description", "This server is not authoritative for the origin the request names.")
                   )
               ).AsImmutable;

        private HTTPResponse CreateRequestTimeoutResponse(HTTPRequest Request)
            => WithErrorContent(
                   new HTTPResponse.Builder(Request) {
                       HTTPStatusCode = HTTPStatusCode.RequestTimeout,
                       Server         = HTTPServerName,
                       Date           = Timestamp.Now,
                       Connection     = ConnectionType.Close
                   },
                   JSONObject.Create(
                       new JProperty("description", "The request body read timed out.")
                   )
               ).AsImmutable;

        #endregion

        #region (protected, abstract) ProcessHTTPRequest(Request, Stream, CancellationToken = default)

        /// <summary>
        /// Process the given HTTP request.
        /// </summary>
        /// <param name="Request">The HTTP request to process.</param>
        /// <param name="Stream">The network stream for reading the HTTP body and sending the response.</param>
        /// <param name="CancellationToken">An optional cancellation token to cancel the processing of the HTTP request.</param>
        protected abstract Task<HTTPResponse> ProcessHTTPRequest(HTTPRequest        Request,
                                                                 Stream             Stream,
                                                                 CancellationToken  CancellationToken   = default);

        #endregion

        #region (private) HasNoResponseBody(Response)

        /// <summary>
        /// Whether the response semantics prohibit a message body.
        /// </summary>
        private static Boolean HasNoResponseBody(HTTPResponse Response)

            => Response.HTTPRequest?.HTTPMethod == HTTPMethod.HEAD ||
               Response.HTTPStatusCode.Code is >= 100 and < 200 or 204 or 205 or 304;

        #endregion



        /// <summary>
        /// HTTP header lines end with CRLF; a bare line feed is tolerated when splitting.
        /// </summary>
        private static readonly String[] headerLineSeparators = [ "\r\n", "\n" ];

        #region (protected) SendResponse(Stream, Response, CancellationToken = default, KeepStreamOpen = false)

        protected async Task SendResponse(Stream             Stream,
                                          HTTPResponse       Response,
                                          CancellationToken  CancellationToken   = default,
                                          Boolean            KeepStreamOpen      = false)
        {

            try
            {

                var isKeepAlive    = Response.IsKeepAlive;
                var responseHeader = Response.RawHTTPHeader;
                var useHTTP10CloseDelimitedBody = Response.HTTPRequest?.ProtocolVersion == HTTPVersion.HTTP_1_0 &&
                                                   Response.AutomaticallyChunkContent &&
                                                   Response.IsChunkedTransferEncoding;

                if (useHTTP10CloseDelimitedBody)
                {
                    responseHeader = String.Join(
                                         "\r\n",
                                         responseHeader.Split(headerLineSeparators, StringSplitOptions.None).
                                                        Where(line => !line.StartsWith("Transfer-Encoding:", StringComparison.OrdinalIgnoreCase) &&
                                                                      !line.StartsWith("Trailer:",           StringComparison.OrdinalIgnoreCase))
                                     );
                }

                if (!isKeepAlive &&
                    Response.Connection != ConnectionType.Close)
                {

                    var headerLines    = responseHeader.Split(headerLineSeparators, StringSplitOptions.None);
                    var hasConnection  = false;

                    for (var i = 0; i < headerLines.Length; i++)
                    {

                        if (headerLines[i].StartsWith("Connection:", StringComparison.OrdinalIgnoreCase))
                        {
                            headerLines[i] = "Connection: close";
                            hasConnection  = true;
                            break;
                        }

                    }

                    responseHeader = hasConnection
                                         ? String.Join("\r\n", headerLines)
                                         : String.Concat(responseHeader,
                                                         "\r\n",
                                                         "Connection: close");

                }

                await Stream.WriteAsync(
                          (responseHeader + "\r\n\r\n").ToUTF8Bytes(),
                          CancellationToken
                      );

                var hasStaticResponseBody = !HasNoResponseBody(Response) &&
                                            (Response.ContentLength.HasValue ||
                                             Response.IsChunkedTransferEncoding);

                // A ChunkedTransferEncodingStream is the output stream used by a
                // live ChunkWorker below. Other response streams and byte arrays
                // already contain the complete, wire-framed response body and
                // must be copied before the connection can be closed.
                if (hasStaticResponseBody &&
                    Response.HTTPBodyStream is not ChunkedTransferEncodingStream)
                {
                    if (Response.AutomaticallyChunkContent &&
                        !useHTTP10CloseDelimitedBody &&
                        Response.IsChunkedTransferEncoding)
                    {
                        var chunkedStream = new ChunkedTransferEncodingStream(Stream, LeaveInnerStreamOpen: true);

                        if (Response.HTTPBodyStream is not null)
                        {
                            await Response.HTTPBodyStream.CopyToAsync(
                                      chunkedStream,
                                      CancellationToken
                                  );
                        }
                        else if (Response.HTTPBody is Byte[] responseBody && responseBody.Length > 0)
                        {
                            await chunkedStream.WriteAsync(responseBody, CancellationToken);
                        }

                        await chunkedStream.Finish(
                                  Response.TrailingHeaders.ToDictionary(trailer => trailer.Key, trailer => trailer.Value),
                                  CancellationToken
                              );
                    }
                    else if (Response.HTTPBodyStream is not null)
                    {
                        await Response.HTTPBodyStream.CopyToAsync(
                                  Stream,
                                  CancellationToken
                              );
                    }
                    else if (Response.HTTPBody is Byte[] responseBody && responseBody.Length > 0)
                    {
                        await Stream.WriteAsync(
                                  responseBody,
                                  CancellationToken
                              );
                    }
                }

                await Stream.FlushAsync(CancellationToken);

                if (!isKeepAlive &&
                    !KeepStreamOpen)
                    await Stream.DisposeAsync();

            }
            catch (Exception e)
            {
                httpLogger.LogError(e, "Exception while sending HTTP response.");
            }
            finally
            {
                await DisposeResponseBodyStream(Stream, Response);
            }

        }

        #endregion

        #region (private) DisposeResponseBodyStream(Connection, Response)

        /// <summary>
        /// Close what a handler handed over as the body of its response, once
        /// it is sent - or once sending it failed, or there was nothing to send
        /// of it, as for a HEAD request or a 304.
        /// </summary>
        /// <remarks>
        /// A handler that answers with a stream - a file, typically - gives it
        /// away: it returns before the body is read, and nothing after that
        /// knows the stream but the response. Nobody disposes the response
        /// either, so this is the last place that can close it. Left to the
        /// garbage collector, a file stays open for an unknown time, and on
        /// Windows it can be neither replaced nor deleted in the meantime.
        ///
        /// A ChunkedTransferEncodingStream is left alone: it is how a live
        /// ChunkWorker writes onto the connection after this, not a resource
        /// of the handler's. So is the connection itself, should a handler
        /// have put it into its response.
        /// </remarks>
        /// <param name="Connection">The connection the response was sent on.</param>
        /// <param name="Response">The response.</param>
        private async ValueTask DisposeResponseBodyStream(Stream        Connection,
                                                          HTTPResponse  Response)
        {

            if (Response.HTTPBodyStream is not Stream body        ||
                body is ChunkedTransferEncodingStream             ||
                ReferenceEquals(body, Connection))
                return;

            try
            {
                await body.DisposeAsync();
            }
            catch (Exception e)
            {
                httpLogger.LogDebug(e, "Exception while closing the body stream of an HTTP response.");
            }

        }

        #endregion


        #region (protected) SendContinueResponse(Stream, CancellationToken = default)

        /// <summary>
        /// Send an HTTP/1.1 100 Continue interim response.
        /// </summary>
        /// <param name="Stream">The network stream.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        /// <returns>True when the interim response was sent successfully; otherwise false.</returns>
        protected async Task<Boolean> SendContinueResponse(Stream             Stream,
                                                            CancellationToken  CancellationToken   = default)
        {

            try
            {

                await Stream.WriteAsync(continueResponse, CancellationToken);
                await Stream.FlushAsync(CancellationToken);

                return true;

            }
            catch (Exception e)
            {
                httpLogger.LogError(e, "Exception while sending HTTP 100 Continue response.");
                return false;
            }

        }

        #endregion


        #region TryGet100ContinueExpectation(Request, out Expects100Continue)

        /// <summary>
        /// Validate all Expect header field values and detect 100-continue.
        /// </summary>
        /// <param name="Request">The HTTP request.</param>
        /// <param name="Expects100Continue">Whether the request expects 100 Continue.</param>
        /// <returns>True when every expectation is supported; otherwise false.</returns>
        private static Boolean TryGet100ContinueExpectation(HTTPRequest  Request,
                                                             out Boolean  Expects100Continue)
        {

            Expects100Continue = false;

            if (!Request.TryGetHeaderField(HTTPRequestHeaderField.Expect.Name, out var expectHeader))
                return true;

            var expectationValues = expectHeader switch {
                                        String   expectationValue  => new[] { expectationValue },
                                        String[] multipleExpectationValues => multipleExpectationValues,
                                        _                           => new[] { expectHeader?.ToString() ?? String.Empty }
                                    };

            foreach (var expectationValue in expectationValues)
            {

                var expectations = expectationValue.Split(',');

                if (expectations.Length == 0)
                    return false;

                foreach (var expectation in expectations)
                {

                    if (!expectation.Trim().Equals("100-continue", StringComparison.OrdinalIgnoreCase))
                        return false;

                    Expects100Continue = true;

                }

            }

            return Expects100Continue;

        }

        #endregion


        #region (private) LogEvent (Logger, LogHandler, ...)

        private Task LogEvent<TDelegate>(TDelegate?                                         Logger,
                                         Func<TDelegate, Task>                              LogHandler,
                                         [CallerArgumentExpression(nameof(Logger))] String  EventName     = "",
                                         [CallerMemberName()]                       String  OICPCommand   = "")

            where TDelegate : Delegate

            => LogEvent(
                   nameof(HTTPTestServer),
                   Logger,
                   LogHandler,
                   EventName,
                   OICPCommand
               );

        #endregion

        #region (override) ToString()

        /// <summary>
        /// Returns a text representation of this object.
        /// </summary>
        public override String ToString()

            => $"{IPAddress}:{TCPPort} (BufferSize: {BufferSize}, ReceiveTimeout: {ReceiveTimeout}, SendTimeout: {SendTimeout})";

        #endregion

    }

}
