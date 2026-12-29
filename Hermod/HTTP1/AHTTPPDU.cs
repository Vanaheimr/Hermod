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

using System.Text;
using System.Buffers;
using System.Collections;
using System.Net.Sockets;
using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP
{

    /// <summary>
    /// An abstract HTTP protocol data unit.
    /// An HTTP pdu has three parts:
    ///  - First a request/response specific first line
    ///  - A collection of key-value pairs of type &lt;string,object&gt;
    ///    for any kind of metadata
    ///  - A body hosting the transmitted content
    /// </summary>
    public abstract class AHTTPPDU : IEnumerable<KeyValuePair<String, Object>>,
                                     IDisposable
    {

        #region Data

        // Without a concurrency level a ConcurrentDictionary makes a lock for
        // every processor: 1 KB each on 16 of them and 3 KB on 64, for every
        // message, whether it holds anything or not. One lock is as safe, and a
        // message is not written to by many threads at once.

        /// <summary>
        /// The collection of all HTTP headers.
        /// </summary>
        protected readonly ConcurrentDictionary<String, Object?>  headerFields;
        protected readonly ConcurrentDictionary<String, Object>   headerFieldsParsed   = new (1,  7, StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// The HTTP trailer header fields received after a chunked message body.
        /// </summary>
        public ConcurrentDictionary<String, String>               TrailingHeaders      { get; } = new (1, 1, StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// The chunk extensions received for each chunk-size line, in wire order.
        /// </summary>
        public IReadOnlyList<IReadOnlyDictionary<String, IReadOnlyList<String>>>  ChunkExtensions  { get; internal set; } = [];

        internal ChunkedTransferEncodingStream?                   ChunkedTransferEncodingStream { get; set; }

        protected readonly static String[]  lineSeparator    = ["\n", "\r\n"];
        protected readonly static Char[]    colonSeparator   = [':'  ];
        protected readonly static Char[]    slashSeparator   = [ '/' ];
        protected readonly static Char[]    spaceSeparator   = [ ' ' ];
        protected readonly static Char[]    urlSeparator     = [ '?'     ];
        protected readonly static Char[]    hashSeparator    = [ '#' ];

        /// <summary>
        /// The default size of the HTTP body receive buffer (==8 KByte).
        /// </summary>
        public const UInt32 DefaultHTTPBodyReceiveBufferSize  =    8 * 1024 * 1024;

        /// <summary>
        /// The maximum size of the HTTP body receive buffer (==1 MByte).
        /// </summary>
        public const UInt32 MaxHTTPBodyReceiveBufferSize      = 1024 * 1024 * 1024;

        /// <summary>
        /// The default maximum size of an HTTP body (==4 GByte): what a handler
        /// that reads HTTPBodyStream may be sent. Content-Length is any number
        /// of 64 bits (RFC 9110, Section 8.6), and a larger body is refused
        /// with 413 (RFC 9110, Section 15.5.14).
        /// </summary>
        public const UInt64 DefaultMaxHTTPBodySize             = 4UL * 1024 * 1024 * 1024;

        /// <summary>
        /// The default maximum size of an HTTP body held in memory by HTTPBody
        /// (==8 MByte): a handler that buffers is never sent more than that,
        /// whatever a streaming one may be sent.
        /// </summary>
        public const UInt64 DefaultMaxBufferedHTTPBodySize     = 8UL * 1024 * 1024;

        /// <summary>
        /// The default maximum of a request body left unread by its handler that
        /// the server reads and throws away to keep the connection (==1 MByte):
        /// beyond it the response says "Connection: close" and the connection
        /// ends, rather than gigabytes being read for nothing (RFC 9112,
        /// Section 9.6).
        /// </summary>
        public const UInt64 DefaultMaxDiscardedHTTPBodySize    = 1UL * 1024 * 1024;

        /// <summary>
        /// The largest HTTP body that can be held in memory at all: the largest
        /// array of bytes .NET makes.
        /// </summary>
        public static readonly UInt64 LargestBufferedHTTPBodySize  = (UInt64) Array.MaxLength;

        #endregion

        #region Non-HTTP header fields

        /// <summary>
        /// The timestamp of the HTTP PDU generation.
        /// </summary>
        public DateTimeOffset           Timestamp            { get; }

        /// <summary>
        /// The cancellation token.
        /// </summary>
        public CancellationToken        CancellationToken    { get; }

        /// <summary>
        /// An unique event tracking identification for correlating this request with other events.
        /// </summary>
        public EventTracking_Id         EventTrackingId      { get; }


        public HTTPServer?         HTTPTestServerX      { get; internal set; }

        public AHTTPClient?         HTTPClient           { get; internal set; }

        /// <summary>
        /// The remote TCP/IP socket.
        /// </summary>
        public HTTPSource               HTTPSource           { get; internal set; }

        /// <summary>
        /// The IP socket of the HTTP packet.
        /// </summary>
        public IPSocket                 RemoteSocket         { get; internal set; }

        /// <summary>
        /// An additional enumeration of IP addresses, when the message has been forwarded between HTTP servers.
        /// </summary>
        public IEnumerable<IPAddress>  ForwardedFor
                   => HTTPSource.ForwardedFor;

        /// <summary>
        /// The local TCP/IP socket.
        /// </summary>
        public IPSocket                 LocalSocket                                  { get; internal set; }


        /// <summary>
        /// The RAW, unparsed and unverified HTTP header.
        /// </summary>
        public String                   RawHTTPHeader                                { get; internal set; }

        /// <summary>
        /// The raw unparsed HTTP protocol data unit.
        /// </summary>
        public String                   RawPDU                                       { get; }

        /// <summary>
        /// The first line of a HTTP request or response.
        /// </summary>
        public String                   FirstPDULine                                 { get; }

        /// <summary>
        /// Consume chunked transfer encoding immediately after reading the headers?
        /// </summary>
        public Boolean?                 ConsumeChunkedTransferEncodingImmediately    { get; }


        #region (protected) ConstructedHTTPHeader

        /// <summary>
        /// Return a text representation of this HTTP header.
        /// </summary>
        protected String ConstructedHTTPHeader
        {
            get
            {

                var sb = new StringBuilder();

                foreach (var headerField in headerFields)
                {

                    if (headerField.Key is null)
                        continue;

                    if (headerField.Value is null)
                        continue;

                    if      (headerField.Value is String              text)
                        sb.Append($"{headerField.Key}: {text}\r\n");

                    else if (headerField.Value is IEnumerable<String> listOfStrings)
                        sb.Append($"{headerField.Key}: {listOfStrings.AggregateCSV()}\r\n");

                    else if (headerField.Value is IEnumerable         listOfThings)
                    {

                        var list = new List<String>();

                        foreach (var thing in listOfThings)
                        {
                            if (thing is not null)
                            {

                                var thingText = thing?.ToString();

                                if (thingText is not null && thingText.IsNotNullOrEmpty())
                                    list.Add(thingText);

                            }
                        }

                        sb.Append($"{headerField.Key}: {list.AggregateCSV()}\r\n");

                    }

                    else
                        sb.Append($"{headerField.Key}: {headerField.Value}\r\n");

                }

                return sb.ToString().TrimEnd();

                //if (headerFields.Count > 0)
                //    return (from   keyValuePair in headerFields
                //            where  keyValuePair.Key   is not null
                //            where  keyValuePair.Value is not null
                //            select keyValuePair.Key.Trim() + ": " + keyValuePair.Value.ToString().Trim()).
                //            Aggregate((a, b) => a + "\r\n" + b).
                //            Trim();

                //return null;

            }
        }

        #endregion

        #region EntirePDU

        /// <summary>
        /// The entire HTTP protocol data unit.
        /// </summary>
        public String EntirePDU
        {
            get
            {

                TryReadHTTPBodyStream();

                if (httpBody?.Length > 0)
                    return RawHTTPHeader.Trim() + "\r\n\r\n" +
                           Encoding.UTF8.GetString(httpBody);

                //Note: Because of \n vs \r\n the content-length might be invalid when a PDU is loaded from disc!
                //0,
                //ContentLength.HasValue
                //    ? (Int32) ContentLength.Value//Math.Min(HTTPBody.Length, (Int32) ContentLength.Value)
                    //: HTTPBody.Length);

                return RawHTTPHeader;

            }
        }

        #endregion

        #endregion

        #region General header fields

        #region Cache-Control

        /// <summary>
        /// Cache Control
        /// </summary>
        public String? CacheControl

            => GetHeaderField(HTTPHeaderField.CacheControl);

        #endregion

        #region Connection

        /// <summary>
        /// Connection
        /// </summary>
        public ConnectionType? Connection

            => GetHeaderField(HTTPHeaderField.Connection);


        public Boolean IsConnectionClose
            => HasConnectionOption(ConnectionType.Close);

        private Boolean HasConnectionOption(ConnectionType ConnectionOption)
        {

            if (!headerFields.TryGetValue(HTTPHeaderField.Connection.Name, out var value) ||
                value is null)
            {
                return false;
            }

            var expectedOption = ConnectionOption.ToString();

            static IEnumerable<String> SplitOptions(String Text)
                => Text.Split(',', StringSplitOptions.RemoveEmptyEntries |
                                    StringSplitOptions.TrimEntries);

            return value switch
            {
                String         text             => SplitOptions(text).Any(option => option.Equals(expectedOption, StringComparison.OrdinalIgnoreCase)),
                String[]       texts            => texts.SelectMany(SplitOptions).Any(option => option.Equals(expectedOption, StringComparison.OrdinalIgnoreCase)),
                ConnectionType connectionType   => SplitOptions(connectionType.ToString()).Any(option => option.Equals(expectedOption, StringComparison.OrdinalIgnoreCase)),
                _                               => SplitOptions(value.ToString() ?? String.Empty).Any(option => option.Equals(expectedOption, StringComparison.OrdinalIgnoreCase))
            };

        }

        #endregion

        #region Upgrade

        /// <summary>
        /// Upgrade
        /// </summary>
        public String? Upgrade

            => GetHeaderField(HTTPHeaderField.Upgrade);

        #endregion

        #region Content-Encoding

        /// <summary>
        /// The content codings applied to the HTTP body, in the order of their
        /// application (e.g. "gzip"); empty when the body was sent as it is.
        /// </summary>
        public IEnumerable<String> ContentEncoding

            => GetHeaderFields(HTTPHeaderField.ContentEncoding) ?? [];

        #endregion

        #region Content-Language

        public IEnumerable<String> ContentLanguage

            => GetHeaderFields(HTTPHeaderField.ContentLanguage) ?? Array.Empty<String>();

        #endregion

        #region Content-Length

        public UInt64? ContentLength

            => GetHeaderField(HTTPHeaderField.ContentLength);

        #endregion

        #region Content-Location

        public String? ContentLocation

            => GetHeaderField(HTTPHeaderField.ContentLocation);

        #endregion

        #region Content-MD5

        /// <summary>
        /// Obsolete since RFC 7231 — see <see cref="ContentDigest"/>.
        /// </summary>
        public String? ContentMD5

            => GetHeaderField(HTTPHeaderField.ContentMD5);

        #endregion

        #region Digest fields (RFC 9530)

        /// <summary>
        /// The Content-Digest of the header section (RFC 9530, Section 2), its
        /// field lines joined into one Dictionary, or null. One in the trailer
        /// section is in <see cref="TrailingHeaders"/>, and
        /// <see cref="VerifyContentDigest"/> reads both.
        /// </summary>
        public String? ContentDigest

            => JoinedFieldLines(HTTPHeaderField.ContentDigest.Name);

        /// <summary>
        /// The Repr-Digest of the header section (RFC 9530, Section 3), its field
        /// lines joined into one Dictionary, or null.
        /// </summary>
        public String? ReprDigest

            => JoinedFieldLines(HTTPHeaderField.ReprDigest.Name);

        /// <summary>
        /// The Want-Content-Digest preferences (RFC 9530, Section 4), its field
        /// lines joined into one Dictionary, or null. Pass it to
        /// <see cref="HTTPDigest.SelectAlgorithm"/>.
        /// </summary>
        public String? WantContentDigest

            => JoinedFieldLines(HTTPHeaderField.WantContentDigest.Name);

        /// <summary>
        /// The Want-Repr-Digest preferences (RFC 9530, Section 4), its field lines
        /// joined into one Dictionary, or null.
        /// </summary>
        public String? WantReprDigest

            => JoinedFieldLines(HTTPHeaderField.WantReprDigest.Name);


        /// <summary>
        /// Check the content of this message against its Content-Digest
        /// (RFC 9530, Section 2), in the header section, the trailer section, or
        /// both — in which case both are checked and either disagreeing is a
        /// mismatch.
        ///
        /// The digest covers the octets as they travelled, so this has to be asked
        /// before a content coding is undone, and it refuses afterwards rather than
        /// report a mismatch the sender did not cause. The HTTP client checks
        /// before it decodes when its VerifyDigests is set.
        /// </summary>
        /// <exception cref="InvalidOperationException">The content coding was undone already (see <see cref="DecodedContentEncoding"/>).</exception>
        public HTTPDigestVerification VerifyContentDigest()
        {

            if (DecodedContentEncoding is not null)
                throw new InvalidOperationException($"The content coding '{DecodedContentEncoding}' was undone, and the Content-Digest describes the octets it was undone from: verify before decoding (RFC 9530, Section 2)!");

            // Reading the body also reads the trailer section of a chunked one.
            var content = HTTPBody ?? [];
            var header  = HTTPDigest.Verify(ContentDigest, content);
            var trailer = HTTPDigest.Verify(TrailingHeaders.TryGetValue(HTTPHeaderField.ContentDigest.Name, out var value)
                                                ? value
                                                : null,
                                            content);

            if (header  == HTTPDigestVerification.Mismatch || trailer == HTTPDigestVerification.Mismatch)
                return HTTPDigestVerification.Mismatch;

            if (header  == HTTPDigestVerification.Match    || trailer == HTTPDigestVerification.Match)
                return HTTPDigestVerification.Match;

            if (header  == HTTPDigestVerification.Unsupported || trailer == HTTPDigestVerification.Unsupported)
                return HTTPDigestVerification.Unsupported;

            return HTTPDigestVerification.NotPresent;

        }


        /// <summary>
        /// A field that is a list or a Dictionary, as one value: its field lines
        /// joined by commas (RFC 9110, Section 5.3; RFC 9651, Section 4.2). The
        /// header section keeps repeated lines as an array, which the generic
        /// typed lookup does not join.
        /// </summary>
        /// <param name="FieldName">The name of the header field.</param>
        protected String? JoinedFieldLines(String FieldName)

            => TryGetHeaderField(FieldName, out var value)
                   ? HTTPHeaderField.JoinFieldLines(FieldName, value)
                   : null;

        #endregion

        #region Content-Range

        public String? ContentRange

            => GetHeaderField(HTTPHeaderField.ContentRange);

        #endregion

        #region Content-Disposition

        /// <summary>
        /// Whether the content is to be shown or saved, and under which file name
        /// (RFC 6266). Null when the field is absent, repeated, or does not fit
        /// the grammar. The file name is advisory: store under SafeFileName, not
        /// FileName (Section 4.3).
        /// </summary>
        public HTTPContentDisposition? ContentDisposition

            => GetHeaderField(HTTPHeaderField.ContentDisposition);

        #endregion

        #region Content-Type

        public HTTPContentType? ContentType

            => GetHeaderField(HTTPHeaderField.ContentType);

        #endregion

        #region Date

        public DateTimeOffset? Date

            => GetHeaderField(HTTPHeaderField.Date);

        #endregion

        #region Via

        public String? Via

            => GetHeaderField(HTTPHeaderField.Via);

        #endregion

        #region Sec-WebSocket-Version

        /// <summary>
        /// Sec-WebSocket-Version
        /// </summary>
        public String? SecWebSocketVersion

            => GetHeaderField(HTTPHeaderField.SecWebSocketVersion);

        #endregion

        #region Transfer-Encoding

        /// <summary>
        /// Transfer-Encoding
        /// </summary>
        public String? TransferEncoding

            => GetHeaderField(HTTPResponseHeaderField.TransferEncoding);

        /// <summary>
        /// The transfer codings this message declares, in order, with the
        /// optional whitespace stripped. Empty when the field is absent.
        /// </summary>
        public String[] TransferCodings

            => TransferEncoding is null
                   ? []
                   : TransferEncoding.Split(
                         ",",
                         StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries
                     );

        /// <summary>
        /// Whether this HTTP PDU uses chunked transfer encoding: the chunked
        /// coding is the final one, and it is applied exactly once.
        ///
        /// "Exactly once" is not pedantry, and it is not what this used to
        /// test. RFC 9112 Section 6.1: "A sender MUST NOT apply the chunked
        /// transfer coding more than once to a message body (i.e., chunking
        /// an already chunked message is not allowed)." Looking only at the
        /// last coding accepted "chunked, chunked" - and, via RFC 9110
        /// Section 5.3, two Transfer-Encoding field lines each saying
        /// chunked - as ordinary chunked, de-chunking once and handing on a
        /// body the next hop may de-chunk again. Two recipients that read
        /// those bytes differently is the definition of a request-smuggling
        /// gadget, and no conforming sender can produce them, so refusing
        /// costs nothing.
        ///
        /// The last-coding test itself is right and stays: RFC 9112 Section
        /// 6.3 item 4 frames a body by chunked only when chunked is final.
        /// </summary>
        public Boolean IsChunkedTransferEncoding
        {
            get
            {

                var codings = TransferCodings;

                return codings.Length > 0 &&
                       codings[^1].Equals("chunked", StringComparison.OrdinalIgnoreCase) &&
                       codings.Count(coding => coding.Equals("chunked", StringComparison.OrdinalIgnoreCase)) == 1;

            }
        }

        /// <summary>
        /// Whether a Transfer-Encoding is present that no body can be framed
        /// from here: chunked absent, not final, or applied more than once.
        ///
        /// This is not the same as <see cref="IsChunkedTransferEncoding"/>
        /// being false, and the difference decides behaviour. "No transfer
        /// coding" means the body is framed by Content-Length or by the
        /// connection closing. "A transfer coding I cannot use" means the
        /// message boundary cannot be determined from the fields at all, and
        /// RFC 9112 Section 6.3 item 4 says what to do about it: a server
        /// MUST answer 400 and close, a client reads until the connection is
        /// closed. Treating the second case as the first is how chunk
        /// framing ends up being read as body octets - or, worse, left in
        /// the stream for whatever is read next.
        /// </summary>
        public Boolean HasUnframeableTransferEncoding

            => TransferEncoding is not null &&
              !IsChunkedTransferEncoding;

        #endregion

        #region Keep-Alive

        public KeepAliveType? KeepAlive
        {
            get
            {

                if (HasConnectionOption(ConnectionType.KeepAlive))
                    return GetHeaderField(HTTPHeaderField.KeepAlive);

                return null;

            }
        }

        public Boolean IsKeepAlive
        {
            get
            {

                var hasClose     = HasConnectionOption(ConnectionType.Close);
                var hasKeepAlive = HasConnectionOption(ConnectionType.KeepAlive);

                // The server stopped reading a body it was not asked to read:
                // what is left of it would be taken for the next request.
                if (this is HTTPRequest { CloseConnectionAfterResponse: true })
                    return false;

                if (this is HTTPResponse response &&
                    response.HTTPRequest is not null)
                {

                    if (!response.HTTPRequest.IsKeepAlive || hasClose)
                    {
                        return false;
                    }

                    // HTTP/1.0 persistence must be explicitly negotiated in
                    // both directions. HTTP/1.1 is persistent by default.
                    return response.HTTPRequest.ProtocolVersion == HTTPVersion.HTTP_1_1 ||
                           hasKeepAlive;

                }

                if (hasClose)
                    return false;

                if (hasKeepAlive)
                    return true;

                if (this is HTTPRequest request)
                    return request.ProtocolVersion == HTTPVersion.HTTP_1_1;

                return false;

            }
        }

        #endregion

        #endregion

        #region HTTPBody

        private Byte[]? httpBody;
        private readonly SemaphoreSlim httpBodyStreamSemaphore = new (1, 1);

        /// <summary>
        /// The HTTP body/content as an array of bytes.
        /// </summary>
        public Byte[]? HTTPBody
        {
            get
            {
                TryReadHTTPBodyStream();
                return httpBody;
            }
            internal set
            {
                httpBody = value;
            }
        }

        internal void ResizeBody(Int32 NewSize)
        {
            Array.Resize(ref httpBody, NewSize);
        }

        #endregion

        #region Content codings (RFC 9110, Section 8.4)

        /// <summary>
        /// The ceiling on a decoded body when a caller does not name one.
        ///
        /// An encoded body is a decompression bomb until proven otherwise:
        /// gzip reaches roughly 1000:1 on repetitive input, so a 64 KiB request
        /// body can ask for 64 MiB of memory, and a few of those concurrently
        /// are a denial of service. The limit bites *during* decompression —
        /// see <see cref="HTTPContentCoding.Decode(Byte[], String, Int64)"/> —
        /// not after, when the memory has already been taken.
        /// </summary>
        public const UInt64 DefaultMaxDecodedBodySize = 64UL * 1024 * 1024;

        #region DecodedContentEncoding

        /// <summary>
        /// The content codings <see cref="TryDecodeBodyStream"/> undid on this
        /// message, or null when nothing was undone.
        ///
        /// Once the body decodes on its way out of <see cref="HTTPBodyStream"/>,
        /// <c>Content-Encoding</c> no longer describes what the caller reads and is
        /// dropped — but "this arrived as gzip" is worth knowing, so it is kept
        /// here rather than lost.
        /// </summary>
        public String? DecodedContentEncoding { get; private set; }

        #endregion



        #region ContentCodings

        /// <summary>
        /// The content codings this message declares, in the order they were
        /// applied to the representation, with "identity" left out — it names
        /// the absence of a coding, which is the same thing as an empty list.
        /// </summary>
        public IEnumerable<String> ContentCodings

            => ContentEncoding.
                   SelectMany(value  => value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)).
                   Where     (coding => !coding.Equals("identity", StringComparison.OrdinalIgnoreCase));

        #endregion

        #region IsContentEncoded

        /// <summary>
        /// Whether <see cref="HTTPBody"/> holds encoded octets rather than the
        /// representation itself — i.e. whether reading it directly is wrong.
        /// </summary>
        public Boolean IsContentEncoded

            => ContentCodings.Any();

        #endregion

        #region DecodeBody             (MaxDecodedSize = null)

        /// <summary>
        /// The representation this message carries, with every content coding it
        /// declares undone. A message without a content coding returns its body
        /// unchanged, so this is always the right thing to read — the identity
        /// case costs one header lookup.
        /// </summary>
        /// <param name="MaxDecodedSize">The ceiling on the decoded size, <see cref="DefaultMaxDecodedBodySize"/> when null.</param>
        /// <exception cref="NotSupportedException">A declared coding is not one this stack can undo.</exception>
        /// <exception cref="InvalidDataException">The octets are not valid for the declared coding, or the decoded content exceeds the ceiling.</exception>
        public Byte[] DecodeBody(UInt64? MaxDecodedSize = null)
        {

            var body     = HTTPBody ?? [];
            var codings  = ContentCodings.ToArray();

            if (codings.Length == 0)
                return body;

            var limit    = (Int64) (MaxDecodedSize ?? DefaultMaxDecodedBodySize);

            // RFC 9110, Section 8.4: "Content-Encoding: gzip, br" means gzip was
            // applied first and Brotli to the result of that, so undoing them
            // means walking the list backwards. Getting this wrong is invisible
            // for the single-coding case, which is every case in practice —
            // which is precisely why it is worth a test rather than a comment.
            for (var i = codings.Length - 1; i >= 0; i--)
            {

                var coding = codings[i].Trim();

                if (!HTTPContentCoding.IsSupported(coding))
                    throw new NotSupportedException($"Unsupported content coding '{coding}'!");

                body = HTTPContentCoding.Decode(
                           body,
                           coding.ToLowerInvariant(),
                           limit
                       );

            }

            return body;

        }

        #endregion

        #region TryDecodeBody          (out Body, out ErrorResponse, MaxDecodedSize = null)

        /// <summary>
        /// The same as <see cref="DecodeBody(UInt64?)"/>, but for the receiving
        /// side, where a bad body is the peer's doing and has to become a status
        /// code rather than an exception.
        /// </summary>
        /// <param name="Body">The decoded representation, or empty when this returns false.</param>
        /// <param name="ErrorResponse">Why the body could not be decoded.</param>
        /// <param name="MaxDecodedSize">The ceiling on the decoded size, <see cref="DefaultMaxDecodedBodySize"/> when null.</param>
        public Boolean TryDecodeBody(out Byte[]   Body,
                                     out String?  ErrorResponse,
                                     UInt64?      MaxDecodedSize = null)
        {

            try
            {
                Body           = DecodeBody(MaxDecodedSize);
                ErrorResponse  = null;
                return true;
            }
            catch (Exception e)
            {
                Body           = [];
                ErrorResponse  = e.Message;
                return false;
            }

        }

        #endregion

        #region TryDecodeBodyStream    (out ErrorResponse, MaxDecodedSize = null, LeaveBodyStreamOpen = true)

        /// <summary>
        /// Put the content-coding reversal *into* <see cref="HTTPBodyStream"/>, so
        /// that everything reading from it sees the representation rather than the
        /// octets that carried it — the buffering in
        /// <see cref="TryReadHTTPBodyStreamAsync"/> as much as an event-stream
        /// consumer taking one line at a time.
        ///
        /// This is the half of RFC 9110, Section 8.4 that <see cref="DecodeBody"/>
        /// cannot do. A chunked, close-delimited or SSE body is never a byte array
        /// to begin with, and buffering one just to decode it would undo the reason
        /// it was streamed in the first place.
        ///
        /// On success two field lines are dropped, because they stop being true of
        /// what the caller now reads:
        /// <list type="bullet">
        ///   <item><c>Content-Encoding</c> — the body is the identity representation
        ///   from here on; what it arrived as is kept in <see cref="DecodedContentEncoding"/>.</item>
        ///   <item><c>Content-Length</c> — it counted the *encoded* octets, and here
        ///   it is not merely wrong but harmful: the buffering loop below stops
        ///   reading at it, so leaving it in place truncates the decoded body.</item>
        /// </list>
        /// <see cref="RawHTTPHeader"/> deliberately keeps both. It is the record of
        /// what arrived on the wire, which does not change because we decoded it.
        ///
        /// Nothing at all is touched when this returns false.
        /// </summary>
        /// <param name="ErrorResponse">Why the body stream was left alone.</param>
        /// <param name="MaxDecodedSize">The ceiling on every decoding step's output, <see cref="DefaultMaxDecodedBodySize"/> when null.</param>
        /// <param name="LeaveBodyStreamOpen">Whether disposing the new <see cref="HTTPBodyStream"/> leaves the current one open. True keeps ownership where it is, which is what a caller holding its own reference wants.</param>
        /// <returns>True when reading <see cref="HTTPBodyStream"/> now yields the representation — including the ordinary case of a message that declares no coding at all.</returns>
        public Boolean TryDecodeBodyStream(out String?  ErrorResponse,
                                           UInt64?      MaxDecodedSize        = null,
                                           Boolean      LeaveBodyStreamOpen   = true)
        {

            ErrorResponse = null;

            var codings = ContentCodings.ToArray();

            if (codings.Length == 0)
                return true;

            if (httpBody is not null)
            {
                ErrorResponse = "The HTTP body has already been read, use DecodeBody(...) instead!";
                return false;
            }

            if (HTTPBodyStream is null)
            {
                ErrorResponse = "There is no HTTP body stream to decode!";
                return false;
            }

            var unsupported = codings.FirstOrDefault(coding => !HTTPContentCoding.IsSupported(coding));

            if (unsupported is not null)
            {
                // A body we cannot decode is still a body the caller may want: it is
                // left exactly as received, header intact, rather than handed on as
                // an identity representation it is not.
                ErrorResponse = $"Unsupported content coding '{unsupported}'!";
                return false;
            }

            // Wrapping the stream hides what it is, and TryReadHTTPBodyStreamAsync
            // recognises a chunked body by the type of the stream in order to pick
            // up the trailer fields. Remember it here, while it is still visible,
            // so that decoding a chunked body does not quietly cost its trailers.
            if (HTTPBodyStream is ChunkedTransferEncodingStream chunkedBodyStream &&
                ChunkedTransferEncodingStream is null)
            {
                ChunkedTransferEncodingStream = chunkedBodyStream;
            }

            HTTPBodyStream          = HTTPContentCoding.DecodeStream(
                                          HTTPBodyStream,
                                          codings,
                                          MaxDecodedSize ?? DefaultMaxDecodedBodySize,
                                          LeaveBodyStreamOpen
                                      );

            DecodedContentEncoding  = String.Join(", ", codings);

            RemoveHeaderField(HTTPHeaderField.ContentEncoding.Name);
            RemoveHeaderField(HTTPHeaderField.ContentLength.  Name);

            return true;

        }

        #endregion

        #region TryDecodeBodyInPlace   (out ErrorResponse, MaxDecodedSize = null)

        /// <summary>
        /// <see cref="TryDecodeBodyStream"/> for a body that is already an array:
        /// the representation replaces the octets that carried it, and the message
        /// stops claiming a coding it no longer has.
        ///
        /// The two exist because the choice is not the caller's — a chunked body
        /// consumed the moment it arrived is an array before anybody can wrap its
        /// stream, and a body still on the wire is not an array at all. What they
        /// share is the rule about the field lines: a field describes the body the
        /// caller reads, or it is not there. So <c>Content-Encoding</c> goes in both
        /// cases, and <c>Content-Length</c> is rewritten here — where the decoded
        /// length is known and provably right — rather than dropped, which is all
        /// the stream version can honestly do.
        /// </summary>
        /// <param name="ErrorResponse">Why the body was left alone.</param>
        /// <param name="MaxDecodedSize">The ceiling on the decoded size, <see cref="DefaultMaxDecodedBodySize"/> when null.</param>
        /// <returns>True when <see cref="HTTPBody"/> is the representation — including the ordinary case of a message that declares no coding at all.</returns>
        public Boolean TryDecodeBodyInPlace(out String?  ErrorResponse,
                                            UInt64?      MaxDecodedSize   = null)
        {

            ErrorResponse = null;

            var codings = ContentCodings.ToArray();

            if (codings.Length == 0)
                return true;

            if (httpBody is null)
            {
                ErrorResponse = "The HTTP body has not been read yet, use TryDecodeBodyStream(...) instead!";
                return false;
            }

            if (!TryDecodeBody(out var decoded, out ErrorResponse, MaxDecodedSize))
                return false;

            httpBody                = decoded;
            DecodedContentEncoding  = String.Join(", ", codings);

            RemoveHeaderField(HTTPHeaderField.ContentEncoding.Name);
            RemoveHeaderField(HTTPHeaderField.ContentLength.  Name);
            SetHeaderField   (HTTPHeaderField.ContentLength, (UInt64?) decoded.LongLength);

            return true;

        }

        #endregion

        #region DecodedBodyAsUTF8String(MaxDecodedSize = null)

        /// <summary>
        /// The decoded representation as an UTF-8 string — the counterpart of
        /// <see cref="HTTPBodyAsUTF8String"/> for a message that declares a
        /// content coding.
        /// </summary>
        /// <param name="MaxDecodedSize">The ceiling on the decoded size, <see cref="DefaultMaxDecodedBodySize"/> when null.</param>
        public String DecodedBodyAsUTF8String(UInt64? MaxDecodedSize = null)

            => Encoding.UTF8.GetString(DecodeBody(MaxDecodedSize));

        #endregion

        #endregion

        #region HTTPBodyAsUTF8String

        /// <summary>
        /// Return the HTTP body/content as an UTF8 string.
        /// </summary>
        public String? HTTPBodyAsUTF8String
        {
            get
            {

                try
                {

                    TryReadHTTPBodyStream();

                    if (httpBody?.Length > 0)
                        return httpBody.ToUTF8String();

                }
                catch (HTTPBodyTooLargeException)
                {
                    throw;
                }
                catch (HTTPChunkMetadataTooLargeException)
                {
                    throw;
                }
                catch (HTTPInvalidChunkException)
                {
                    throw;
                }
                catch (HTTPInvalidTransferCodingException)
                {
                    throw;
                }
                catch (HTTPReadTimeoutException)
                {
                    throw;
                }
                catch (HTTPIncompleteBodyException)
                {
                    throw;
                }
                catch
                { }

                return null;

            }
        }

        #endregion

        #region HTTPBodyAsJSONObject

        /// <summary>
        /// Return the HTTP body/content as a JSON object.
        /// </summary>
        public JObject? HTTPBodyAsJSONObject
        {
            get
            {

                try
                {

                    TryReadHTTPBodyStream();

                    if (httpBody?.Length > 0)
                    {

                        var text = httpBody?.ToUTF8String();

                        if (text.IsNotNullOrEmpty())
                            return JObject.Parse(text);

                    }

                }
                catch (HTTPBodyTooLargeException)
                {
                    throw;
                }
                catch (HTTPChunkMetadataTooLargeException)
                {
                    throw;
                }
                catch (HTTPInvalidChunkException)
                {
                    throw;
                }
                catch (HTTPInvalidTransferCodingException)
                {
                    throw;
                }
                catch (HTTPReadTimeoutException)
                {
                    throw;
                }
                catch (HTTPIncompleteBodyException)
                {
                    throw;
                }
                catch
                { }

                return null;

            }
        }

        #endregion

        #region HTTPBodyAsJSONArray

        /// <summary>
        /// Return the HTTP body/content as a JSON array.
        /// </summary>
        public JArray? HTTPBodyAsJSONArray
        {
            get
            {

                try
                {

                    TryReadHTTPBodyStream();

                    if (httpBody?.Length > 0)
                    {

                        var text = httpBody?.ToUTF8String();

                        if (text.IsNotNullOrEmpty())
                            return JArray.Parse(text);

                    }

                }
                catch (HTTPBodyTooLargeException)
                {
                    throw;
                }
                catch (HTTPChunkMetadataTooLargeException)
                {
                    throw;
                }
                catch (HTTPInvalidChunkException)
                {
                    throw;
                }
                catch (HTTPInvalidTransferCodingException)
                {
                    throw;
                }
                catch (HTTPReadTimeoutException)
                {
                    throw;
                }
                catch (HTTPIncompleteBodyException)
                {
                    throw;
                }
                catch
                { }

                return null;

            }
        }

        #endregion

        #region HTTPBodyStream

        /// <summary>
        /// The HTTP body as a stream of bytes.
        /// </summary>
        public Stream? HTTPBodyStream { get; protected internal set; }

        #endregion

        #region HTTPBodyReceiveBufferSize

        /// <summary>
        /// The size of the HTTP body receive buffer.
        /// </summary>
        public UInt32  HTTPBodyReceiveBufferSize   { get; }

        /// <summary>
        /// The maximum number of body bytes that may be received, streamed by
        /// HTTPBodyStream or held in memory by HTTPBody.
        /// </summary>
        public UInt64  MaxHTTPBodySize             { get; internal set; }

        /// <summary>
        /// The maximum number of body bytes that HTTPBody holds in memory; the
        /// smaller of this and MaxHTTPBodySize is what it reads.
        /// </summary>
        public UInt64  MaxBufferedHTTPBodySize     { get; internal set; }

        #endregion

        #region CloseActionAfterBodyWasRead

        /// <summary>
        /// Shall the underlying connection be closed after the body was read?
        /// </summary>
        public Action?  CloseActionAfterBodyWasRead    { get; internal set; }

        #endregion

        #region (internal, static) NewHeaderFields()

        /// <summary>
        /// Header fields for one message: names without case, and one lock.
        /// </summary>
        internal static ConcurrentDictionary<String, Object?> NewHeaderFields()
            => new (1, 17, StringComparer.OrdinalIgnoreCase);

        #endregion

        #region Constructor(s)

        #region (protected) AHTTPPDU()

        /// <summary>
        /// Creates a new HTTP protocol data unit.
        /// </summary>
        protected AHTTPPDU()

            : this(Illias.Timestamp.Now,
                   EventTracking_Id.New,
                   NewHeaderFields())

        { }

        #endregion

        #region (private)   AHTTPPDU(Timestamp, EventTrackingId, HeaderFields)

        /// <summary>
        /// What every constructor begins with.
        /// </summary>
        /// <param name="Timestamp">The timestamp of the message.</param>
        /// <param name="EventTrackingId">An unique event tracking identification for correlating this message with other events.</param>
        /// <param name="HeaderFields">The header fields, which are kept and not copied.</param>
        private AHTTPPDU(DateTimeOffset                         Timestamp,
                         EventTracking_Id                       EventTrackingId,
                         ConcurrentDictionary<String, Object?>  HeaderFields)
        {

            this.Timestamp                  = Timestamp;
            this.EventTrackingId            = EventTrackingId;
            this.headerFields               = HeaderFields;
            this.HTTPBodyReceiveBufferSize  = DefaultHTTPBodyReceiveBufferSize;
            this.MaxHTTPBodySize             = DefaultMaxHTTPBodySize;
            this.MaxBufferedHTTPBodySize     = DefaultMaxBufferedHTTPBodySize;
            this.RawHTTPHeader              = "";
            this.RawPDU                     = "";
            this.FirstPDULine               = "";

        }

        #endregion

        #region (private protected) AHTTPPDU(Timestamp, HTTPSource, LocalSocket, RemoteSocket, HTTPHeader, FirstPDULine, HeaderFields, ...)

        /// <summary>
        /// Creates a new HTTP protocol data unit from a header section that was
        /// parsed already, and does not parse it a second time.
        /// </summary>
        /// <param name="Timestamp">The timestamp of the message.</param>
        /// <param name="HTTPSource">The HTTP source.</param>
        /// <param name="LocalSocket">The local TCP/IP socket.</param>
        /// <param name="RemoteSocket">The remote TCP/IP socket.</param>
        /// <param name="HTTPHeader">The text of the header section.</param>
        /// <param name="FirstPDULine">The first line of the header section.</param>
        /// <param name="HeaderFields">The header fields, which are kept and not copied.</param>
        /// <param name="HTTPBody">The HTTP body as an array of bytes.</param>
        /// <param name="HTTPBodyStream">The HTTP body as an stream of bytes.</param>
        /// <param name="HTTPBodyReceiveBufferSize">The size of the HTTP body receive buffer.</param>
        /// <param name="ConsumeChunkedTransferEncodingImmediately">Consume chunked transfer encoding immediately after reading the headers?</param>
        /// <param name="EventTrackingId">An unique event tracking identification for correlating this message with other events.</param>
        /// <param name="CancellationToken">A token to cancel the HTTP request processing.</param>
        private protected AHTTPPDU(DateTimeOffset                         Timestamp,
                                   HTTPSource                             HTTPSource,
                                   IPSocket                               LocalSocket,
                                   IPSocket                               RemoteSocket,
                                   String                                 HTTPHeader,
                                   String                                 FirstPDULine,
                                   ConcurrentDictionary<String, Object?>  HeaderFields,
                                   Byte[]?                                HTTPBody,
                                   Stream?                                HTTPBodyStream,
                                   UInt32?                                HTTPBodyReceiveBufferSize,
                                   Boolean?                               ConsumeChunkedTransferEncodingImmediately,
                                   EventTracking_Id?                      EventTrackingId,
                                   CancellationToken                      CancellationToken)

            : this(Timestamp,
                   EventTrackingId ?? EventTracking_Id.New,
                   HeaderFields)

        {

            this.HTTPSource                                 = HTTPSource;
            this.LocalSocket                                = LocalSocket;
            this.RemoteSocket                               = RemoteSocket;
            this.RawHTTPHeader                              = HTTPHeader.Trim();
            this.FirstPDULine                               = FirstPDULine;
            this.httpBody                                   = HTTPBody;
            this.HTTPBodyStream                             = HTTPBodyStream;
            this.HTTPBodyReceiveBufferSize                  = HTTPBodyReceiveBufferSize.HasValue
                                                                  ? HTTPBodyReceiveBufferSize.Value < MaxHTTPBodyReceiveBufferSize
                                                                        ? HTTPBodyReceiveBufferSize.Value
                                                                        : DefaultHTTPBodyReceiveBufferSize
                                                                  : DefaultHTTPBodyReceiveBufferSize;
            this.ConsumeChunkedTransferEncodingImmediately  = ConsumeChunkedTransferEncodingImmediately;
            this.CancellationToken                          = CancellationToken;

        }

        #endregion

        #region (protected) AHTTPPDU(HTTPPDU)

        /// <summary>
        /// Creates a new HTTP protocol data unit by copying another one.
        /// </summary>
        /// <param name="HTTPPDU">Another HTTP protocol data unit.</param>
        protected AHTTPPDU(AHTTPPDU HTTPPDU)

            : this()

        {

            this.Timestamp                                  = HTTPPDU.Timestamp;
            this.HTTPSource                                 = HTTPPDU.HTTPSource;
            this.RemoteSocket                               = HTTPPDU.RemoteSocket;
            this.LocalSocket                                = HTTPPDU.LocalSocket;
            this.RawHTTPHeader                              = HTTPPDU.RawHTTPHeader;
            this.RawPDU                                     = HTTPPDU.RawPDU;
            this.httpBody                                   = HTTPPDU.HTTPBody;
            this.HTTPBodyStream                             = HTTPPDU.HTTPBodyStream;
            this.HTTPBodyReceiveBufferSize                  = HTTPPDU.HTTPBodyReceiveBufferSize;
            this.MaxHTTPBodySize                             = HTTPPDU.MaxHTTPBodySize;
            this.MaxBufferedHTTPBodySize                     = HTTPPDU.MaxBufferedHTTPBodySize;
            this.ConsumeChunkedTransferEncodingImmediately  = HTTPPDU.ConsumeChunkedTransferEncodingImmediately;
            this.CancellationToken                          = HTTPPDU.CancellationToken;
            this.EventTrackingId                            = HTTPPDU.EventTrackingId;

            this.FirstPDULine                               = HTTPPDU.FirstPDULine;

            if (HTTPPDU.headerFields is not null)
                foreach (var field in HTTPPDU.headerFields)
                    headerFields.TryAdd(field.Key, field.Value);

        }

        #endregion

        #region (protected) AHTTPPDU(Timestamp, HTTPSource, LocalSocket, HTTPHeader, HTTPBody = null, HTTPBodyStream = null, CancellationToken = null, EventTrackingId = null)

        /// <summary>
        /// Creates a new HTTP protocol data unit.
        /// </summary>
        /// <param name="Timestamp">The timestamp of the request.</param>
        /// <param name="HTTPSource">The HTTP source.</param>
        /// <param name="LocalSocket">The local TCP/IP socket.</param>
        /// <param name="RemoteSocket">The remote TCP/IP socket.</param>
        /// <param name="HTTPHeader">A valid string representation of a http request header.</param>
        /// <param name="HTTPBody">The HTTP body as an array of bytes.</param>
        /// <param name="HTTPBodyStream">The HTTP body as an stream of bytes.</param>
        /// <param name="HTTPBodyReceiveBufferSize">The size of the HTTP body receive buffer.</param>
        /// <param name="ConsumeChunkedTransferEncodingImmediately">Consume chunked transfer encoding immediately after reading the headers?</param>
        /// <param name="CancellationToken">A token to cancel the HTTP request processing.</param>
        /// <param name="EventTrackingId">An unique event tracking identification for correlating this request with other events.</param>
        protected AHTTPPDU(DateTimeOffset     Timestamp,
                           HTTPSource         HTTPSource,
                           IPSocket           LocalSocket,
                           IPSocket           RemoteSocket,
                           String             HTTPHeader,
                           Byte[]?            HTTPBody                                    = null,
                           Stream?            HTTPBodyStream                              = null,
                           UInt32?            HTTPBodyReceiveBufferSize                   = DefaultHTTPBodyReceiveBufferSize,
                           Boolean?           ConsumeChunkedTransferEncodingImmediately   = true,
                           EventTracking_Id?  EventTrackingId                             = null,
                           CancellationToken  CancellationToken                           = default)

            : this(Timestamp,
                   HTTPSource,
                   LocalSocket,
                   RemoteSocket,
                   HTTPHeader,
                   "",
                   NewHeaderFields(),
                   HTTPBody,
                   HTTPBodyStream,
                   HTTPBodyReceiveBufferSize,
                   ConsumeChunkedTransferEncodingImmediately,
                   EventTrackingId,
                   CancellationToken)

        {

            #region Process first line...

            var allLines = RawHTTPHeader.Split(
                               lineSeparator,
                               StringSplitOptions.RemoveEmptyEntries
                           );

            if (allLines is null || allLines.Length < 1)
                throw new Exception("Bad request");

            FirstPDULine = allLines.First();

            if (FirstPDULine is null)
                throw new Exception("Bad request");

            #endregion

            #region ...process all other header lines

            foreach (var headerLine in allLines.Skip(1))
            {

                if (headerLine.IsNullOrEmpty())
                    break;

                var keyValuePair = headerLine.Split(colonSeparator, 2);

                // Not valid for every HTTP header... but at least for most...
                if (keyValuePair.Length == 1)
                    headerFields.TryAdd(keyValuePair[0].Trim(), String.Empty);

                else
                {

                    var key = keyValuePair[0].Trim();

                    if (key.IsNotNullOrEmpty())
                    {

                        if (!headerFields.ContainsKey(key))
                            headerFields.TryAdd(key, keyValuePair[1].Trim());

                        // Transfer-Encoding is combined into one comma-separated
                        // value rather than kept as separate lines, which is what
                        // RFC 9110 Section 5.3 says repeated field lines mean, and
                        // what HTTPRequest.TryParse already did on the server's own
                        // parse path.
                        //
                        // Leaving it in the String[] made the field VANISH rather
                        // than merely be awkward: GetHeaderField<String> cannot cast
                        // a String[] to a String and returns null, so a response
                        // carrying "Transfer-Encoding: chunked" twice was read as
                        // declaring no transfer coding at all - and its chunk framing
                        // was then either taken for body octets or left in the stream
                        // for the next read on that connection.
                        else if (key.Equals(HTTPHeaderField.TransferEncoding.Name, StringComparison.OrdinalIgnoreCase))
                            headerFields[key] = headerFields[key] switch {
                                                    String   text   => $"{text}, {keyValuePair[1].Trim()}",
                                                    String[] values => $"{String.Join(", ", values)}, {keyValuePair[1].Trim()}",
                                                    _               => keyValuePair[1].Trim()
                                                };

                        else
                        {

                            if (headerFields[key] is String existingValue)
                                headerFields[key] = new[] { existingValue, keyValuePair[1].Trim() };

                            else if (headerFields[key] is String[] existingValues)
                                headerFields[key] = existingValues.Append(keyValuePair[1].Trim()).ToArray();

                        }

                    }

                }

            }

            #endregion

        }

        #endregion

        #endregion


        #region TryGetHeaderField(FieldName)

        /// <summary>
        /// Return a http header field.
        /// </summary>
        /// <param name="FieldName">The key of the requested header field.</param>
        /// <param name="Value">The value of the requested header field.</param>
        /// <returns>True if the requested header exists; false otherwise.</returns>
        public Boolean TryGetHeaderField(String                           FieldName,
                                         [NotNullWhen(true)] out Object?  Value)

            => headerFields.TryGetValue(FieldName, out Value);

        #endregion

        #region TryGetHeaderField(HeaderField)

        /// <summary>
        /// Return a http header field.
        /// </summary>
        /// <param name="HeaderField">The key of the requested header field.</param>
        /// <param name="Value">The value of the requested header field.</param>
        /// <returns>True if the requested header exists; false otherwise.</returns>
        public Boolean TryGetHeaderField<T>(HTTPHeaderField<T>          HeaderField,
                                            [NotNullWhen(true)] out T?  Value)
        {

            if (headerFields.TryGetValue(HeaderField.Name, out var value) &&
                value is T valueT)
            {
                Value = valueT;
                return true;
            }

            Value = default;
            return false;

        }

        #endregion

        #region TryGet<T>(Key)

        /// <summary>
        /// Return a http header field.
        /// </summary>
        /// <typeparam name="T">The type of the value of the requested header field.</typeparam>
        /// <param name="Key">The key of the requested header field.</param>
        /// <param name="Value">The value of the requested header field.</param>
        /// <returns>True if the requested header exists; false otherwise.</returns>
        public Boolean TryGet<T>(String Key, out T? Value)
        {

            if (headerFields.TryGetValue(Key, out var value))
            {

                if (value is T)
                {
                    Value = (T) value;
                    return true;
                }

                else if (typeof(T).Equals(typeof(Int32)))
                {
                    if (Int32.TryParse(value?.ToString(), out var int32))
                    {
                        Value = (T) (Object) int32;
                        SetHeaderField(Key, Value);
                        return true;
                    }
                }

                else if (typeof(T).Equals(typeof(UInt32)))
                {
                    if (UInt32.TryParse(value?.ToString(), out var uInt32))
                    {
                        Value = (T) (Object) uInt32;
                        SetHeaderField(Key, Value);
                        return true;
                    }
                }

                else if (typeof(T).Equals(typeof(Int64)))
                {
                    if (Int64.TryParse(value?.ToString(), out var int64))
                    {
                        Value = (T) (Object) int64;
                        SetHeaderField(Key, Value);
                        return true;
                    }
                }

                else if (typeof(T).Equals(typeof(UInt64)))
                {
                    if (UInt64.TryParse(value?.ToString(), out var uInt64))
                    {
                        Value = (T) (Object) uInt64;
                        SetHeaderField(Key, Value);
                        return true;
                    }
                }

                else
                {
                    try
                    {

                        if (value is T valueT)
                        {
                            Value = valueT;
                            SetHeaderField(Key, valueT);
                            return true;
                        }

                        Value = default;
                        return false;

                    }
                    catch
                    {
                        Value = default;
                        return false;
                    }
                }

            }

            Value = default;
            return false;

        }

        #endregion


        /// <summary>
        /// Parse the given http header field.
        /// </summary>
        /// <param name="HeaderField">The key of the requested header field.</param>
        /// <param name="TryParser">The header field parser.</param>
        public TValue? TryParseHeaderStruct<TValue>(String             HeaderField,
                                                    TryParser<TValue>  TryParser,
                                                    TValue             DefaultValue)

            where TValue : struct

        {

            if (TryParser is not null &&
                headerFields.TryGetValue(HeaderField, out var value) &&
                value is String text &&
                TryParser(text, out var value2))
            {
                return value2;
            }

            return DefaultValue;

        }


        /// <summary>
        /// Parse the given http header field.
        /// </summary>
        /// <param name="HeaderField">The key of the requested header field.</param>
        /// <param name="TryParser">The header field parser.</param>
        public TValue? TryParseHeaderStruct<TValue>(String             HeaderField,
                                                    TryParser<TValue>  TryParser)

            where TValue : struct

        {

            if (TryParser is not null &&
                headerFields.TryGetValue(HeaderField, out var value) &&
                value is String text &&
                TryParser(text, out var value2))
            {
                return value2;
            }

            return default;

        }

        #region TryParseHeaderField(HeaderField, TryParser)

        /// <summary>
        /// Parse the given http header field.
        /// </summary>
        /// <param name="HeaderField">The key of the requested header field.</param>
        /// <param name="TryParser">The header field parser.</param>
        public TValue? TryParseHeaderField<TValue>(String             HeaderField,
                                                   TryParser<TValue>  TryParser)

            //where TValue : struct

        {

            if (TryParser is not null &&
                headerFields.TryGetValue(HeaderField, out var value) &&
                value is String text &&
                TryParser(text, out var value2))
            {
                return value2;
            }

            return default;

        }


        /// <summary>
        /// Parse the given http header field.
        /// </summary>
        /// <param name="HeaderField">The key of the requested header field.</param>
        /// <param name="TryParser">The header field parser.</param>
        public TValue? TryParseHeaderField<TValue>(String              HeaderField,
                                                   TryParser2<TValue>  TryParser)

          //  where TValue : struct

        {

            if (TryParser is not null &&
                headerFields.TryGetValue(HeaderField, out var value) &&
                value is String text &&
                TryParser(text, out var value2, out _))
            {
                return value2;
            }

            return default;

        }


        ///// <summary>
        ///// Parse the given http header field.
        ///// </summary>
        ///// <param name="HeaderField">The key of the requested header field.</param>
        ///// <param name="TryParser">The header field parser.</param>
        //public TValue? TryParseHeaderField<TValue>(HTTPHeaderField<TValue>  HeaderField,
        //                                           TryParser<TValue>        TryParser)

        //    where TValue : struct

        //{

        //    if (TryParser is not null &&
        //        headerFields.TryGetValue(HeaderField.Name, out var value) &&
        //        value is String text &&
        //        TryParser(text, out var Value))
        //    {
        //        return Value;
        //    }

        //    return default;

        //}

        #endregion

        #region TryParseHeaderField(HeaderField, TryParser, Value)

        /// <summary>
        /// Return a http header field.
        /// </summary>
        /// <param name="HeaderField">The key of the requested header field.</param>
        /// <param name="Value">The value of the requested header field.</param>
        /// <returns>True if the requested header exists; false otherwise.</returns>
        public Boolean TryParseHeaderField<TValue>(String             HeaderField,
                                                   TryParser<TValue>  TryParser,
                                                   out TValue?        Value)
        {

            if (TryParser is not null &&
                headerFields.TryGetValue(HeaderField, out var value) &&
                value is String text &&
                TryParser(text, out Value))
            {
                return true;
            }

            Value = default;
            return false;

        }


        ///// <summary>
        ///// Return a http header field.
        ///// </summary>
        ///// <param name="HeaderField">The key of the requested header field.</param>
        ///// <param name="Value">The value of the requested header field.</param>
        ///// <returns>True if the requested header exists; false otherwise.</returns>
        //public Boolean TryParseHeaderField<TValue>(HTTPHeaderField<TValue>  HeaderField,
        //                                           TryParser<TValue>        TryParser,
        //                                           out TValue?              Value)
        //{

        //    if (TryParser is not null &&
        //        headerFields.TryGetValue(HeaderField.Name, out var value) &&
        //        value is String text &&
        //        TryParser(text, out Value))
        //    {
        //        return true;
        //    }

        //    Value = default;
        //    return false;

        //}

        #endregion


        #region GetHeaderField        (FieldName)

        /// <summary>
        /// Return the value of the given HTTP header field.
        /// </summary>
        /// <param name="FieldName">The name of the header field.</param>
        public String? GetHeaderField(String FieldName)

            => headerFields.TryGetValue(FieldName, out var httpValue)
                   ? HTTPHeaderField.JoinFieldLines(FieldName, httpValue)
                   : null;

        #endregion

        #region GetHeaderField<T>     (FieldName)

        /// <summary>
        /// Return the value of the given HTTP header field.
        /// </summary>
        /// <param name="FieldName">The name of the header field.</param>
        public T? GetHeaderField<T>(String FieldName)

            => headerFields.TryGetValue(FieldName, out var httpValue)
                   ? httpValue is T valueT ? valueT : default
                   : default;

        #endregion

        #region GetHeaderStruct<T>    (FieldName, Parser)

        /// <summary>
        /// Return the given HTTP header field.
        /// </summary>
        /// <typeparam name="T">The expected type of the field value.</typeparam>
        /// <param name="FieldName">The name of the header field.</param>
        public T? GetHeaderStruct<T>(String FieldName, Func<String, T?> Parser)
            where T: struct
        {

            if (headerFields.TryGetValue(FieldName, out var headerValue))
            {

                if (headerValue is T valueT)
                    return valueT;

                if (headerValue is String text)
                {
                    try
                    {
                        return Parser(text);
                    }
                    catch
                    { }
                }

            }

            return null;

        }

        #endregion

        #region GetHeaderField<T>     (FieldName, Parser)

        /// <summary>
        /// Return the given HTTP header field.
        /// </summary>
        /// <typeparam name="T">The expected type of the field value.</typeparam>
        /// <param name="FieldName">The name of the header field.</param>
        public T? TryGetHeaderField<T>(String FieldName, Func<String, T?> Parser)
            where T: class
        {

            if (headerFields.TryGetValue(FieldName, out var headerValue))
            {

                if (headerValue is T valueT)
                    return valueT;

                if (headerValue is String text)
                {
                    try
                    {
                        return Parser(text);
                    }
                    catch
                    { }
                }

            }

            return default;

        }

        #endregion

        #region TryGetHeaderStruct<T> (FieldName, TryParser)

        /// <summary>
        /// Return the given HTTP header field.
        /// </summary>
        /// <typeparam name="T">The expected type of the field value.</typeparam>
        /// <param name="FieldName">The name of the header field.</param>
        public T? TryGetHeaderStruct<T>(String FieldName, TryParser<T> TryParser)
            where T: struct
        {

            if (headerFields.TryGetValue(FieldName, out var headerValue))
            {

                if (headerValue is T valueT)
                    return valueT;

                if (headerValue is String text &&
                    TryParser(text, out var parsedValue))
                {
                    return parsedValue;
                }

            }

            return null;

        }

        #endregion

        #region TryGetHeaderField<T>  (FieldName, TryParser)

        /// <summary>
        /// Return the given HTTP header field.
        /// </summary>
        /// <typeparam name="T">The expected type of the field value.</typeparam>
        /// <param name="FieldName">The name of the header field.</param>
        public T? TryGetHeaderField<T>(String FieldName, TryParser<T> TryParser)
            where T: class
        {

            if (headerFields.TryGetValue(FieldName, out var headerValue))
            {

                if (headerValue is T valueT)
                    return valueT;

                if (headerValue is String text &&
                    TryParser(text, out var parsedValue))
                {
                    return parsedValue;
                }

            }

            return default;

        }

        #endregion


        #region GetHeaderField        (HeaderField)

        /// <summary>
        /// Return the value of the given HTTP header field.
        /// </summary>
        /// <param name="HeaderField">The name of the header field.</param>
        public String? GetHeaderField(HTTPHeaderField HeaderField)

            => headerFields.TryGetValue(HeaderField.Name, out var httpValue)
                   ? HTTPHeaderField.JoinFieldLines(HeaderField.Name, httpValue)
                   : null;

        #endregion

        #region GetHeaderField        (HeaderField)

        /// <summary>
        /// Return the value of the given HTTP header field.
        /// </summary>
        /// <param name="HeaderField">The HTTP header field.</param>
        public T? GetHeaderField<T>(HTTPHeaderField<T> HeaderField)
        {

            if (headerFieldsParsed.TryGetValue(HeaderField.Name, out var parsedValues) &&
                parsedValues is T valuesT)
            {
                return valuesT;
            }

            if (headerFields.TryGetValue(HeaderField.Name, out var value) &&
                value is not null)
            {

                if (value is T valueT1)
                    return valueT1;

                //if (value is String text &&
                //    HeaderField.StringParser is not null &&
                //    HeaderField.StringParser(text, out var valueT) &&
                //    valueT is not null)
                //{
                //    headerFieldsParsed.TryAdd(HeaderField.Name, valueT);
                //    return valueT;
                //}

                if (value is String text)
                {

                    if (typeof(T).Equals(typeof(String)))
                    {
                        return (T) value;
                    }

                    if (HeaderField.StringParser is not null                  &&
                        HeaderField.StringParser(text, out var valueT, out _) &&
                        valueT is not null)
                    {
                        headerFieldsParsed.TryRemove(HeaderField.Name, out _);
                        headerFieldsParsed.TryAdd   (HeaderField.Name, valueT);
                        return valueT;
                    }

                }

                // The field came on more than one line.
                if (value is String[] lines                                        &&
                    HeaderField.FieldLinesParser is not null                       &&
                    HeaderField.FieldLinesParser(lines, out var linesValueT)       &&
                    linesValueT is not null)
                {
                    headerFieldsParsed.TryRemove(HeaderField.Name, out _);
                    headerFieldsParsed.TryAdd   (HeaderField.Name, linesValueT);
                    return linesValueT;
                }

                // A list on more than one line is one list (RFC 9110, Section 5.3).
                if (value is String[]                                              &&
                    HeaderField.FieldLinesParser is null                           &&
                    HeaderField.IsListBased)
                {

                    var joined = String.Join(", ", (String[]) value);

                    if (HeaderField.StringParser is not null                       &&
                        HeaderField.StringParser(joined, out var joinedValueT, out _) &&
                        joinedValueT is not null)
                    {
                        headerFieldsParsed.TryRemove(HeaderField.Name, out _);
                        headerFieldsParsed.TryAdd   (HeaderField.Name, joinedValueT);
                        return joinedValueT;
                    }

                }

            }

            return default;

        }

        #endregion

        #region GetHeaderFields       (HeaderField, DefaultT = default)

        /// <summary>
        /// Return the value of the given HTTP header field.
        /// </summary>
        /// <param name="HeaderField">The HTTP header field.</param>
        public T? GetHeaderFields<T>(HTTPHeaderField<T>  HeaderField,
                                     T?                  DefaultT   = default)
        {

            if (headerFieldsParsed.TryGetValue(HeaderField.Name, out var parsedValues) &&
                parsedValues is T valuesT)
            {
                return valuesT;
            }

            if (headerFields.TryGetValue(HeaderField.Name, out var value) &&
                value is not null)
            {

                // A list on more than one line is one list (RFC 9110, Section 5.3).
                if (value is String[] lines &&
                    HeaderField.IsListBased)
                {
                    value = String.Join(", ", lines);
                }

                if (value is String text &&
                    HeaderField.StringParser is not null)
                {

                    var text2 = text.Trim();

                    if (text2.IsNotNullOrEmpty() &&
                        HeaderField.StringParser(text2, out var listOfValues, out _) &&
                        listOfValues is not null)
                    {
                        headerFieldsParsed.TryAdd(HeaderField.Name, listOfValues);
                        return listOfValues;
                    }

                }

            }

            return DefaultT;

        }

        #endregion


        #region (protected internal) RemoveHeaderField(FieldName)

        /// <summary>
        /// Remove a HTTP header field.
        /// </summary>
        /// <param name="FieldName">The name of the header field.</param>
        protected internal void RemoveHeaderField(String FieldName)
        {

            headerFields.      TryRemove(FieldName, out _);

            // The parsed value is a cache of the raw one and GetHeaderField(s)
            // consults it first, so a removal that left it behind would remove the
            // field for everything reading the header text and for nothing reading
            // the typed property.
            headerFieldsParsed.TryRemove(FieldName, out _);

        }

        #endregion


        #region (protected internal) SetHeaderField(FieldName, Value)

        /// <summary>
        /// Set a HTTP header field.
        /// A field value of NULL will remove the field from the header.
        /// </summary>
        /// <param name="FieldName">The name of the header field.</param>
        /// <param name="Value">The value. NULL will remove the field from the header.</param>
        protected internal void SetHeaderField(String FieldName, Object Value)
        {

            if (Value is not null)
            {

                if (headerFields.ContainsKey(FieldName))
                    headerFields[FieldName] = Value;
                else
                    headerFields.TryAdd(FieldName, Value);

            }

            else
                headerFields.TryRemove(FieldName, out _);

        }

        #endregion

        #region (protected internal) SetHeaderField(HeaderField, Value)

        /// <summary>
        /// Set a HTTP header field.
        /// A field value of NULL will remove the field from the header.
        /// </summary>
        /// <param name="HeaderField">The HTTP header field.</param>
        /// <param name="Value">The value. NULL will remove the field from the header.</param>
        protected internal void SetHeaderField<T>(HTTPHeaderField<T> HeaderField, T Value)
        {

            if (Value is not null)
            {

                if (headerFields.ContainsKey(HeaderField.Name))
                    headerFields[HeaderField.Name] = Value;
                else
                    headerFields.TryAdd(HeaderField.Name, Value);

            }

            else
                if (headerFields.ContainsKey(HeaderField.Name))
                    headerFields.TryRemove(HeaderField.Name, out _);


            //// New collection...
            //if (Value is not null)
            //{

            //    if (_HeaderFields2.ContainsKey(HeaderField))
            //        _HeaderFields2[HeaderField] = Value;
            //    else
            //        _HeaderFields2.Add(HeaderField, Value);

            //}

            //else
            //    if (_HeaderFields2.ContainsKey(HeaderField))
            //    _HeaderFields2.Remove(HeaderField);

        }

        #endregion


        #region IEnumerable<KeyValuePair<String, Object>> Members

        /// <summary>
        /// Return a HTTP header enumerator.
        /// </summary>
        public IEnumerator<KeyValuePair<String, Object>> GetEnumerator()

            => headerFields.
                   Where(kvp => kvp.Value is not null).
                   Cast<KeyValuePair<String, Object>>().
                   GetEnumerator();

        /// <summary>
        /// Return a HTTP header enumerator.
        /// </summary>
        IEnumerator IEnumerable.GetEnumerator()

            => headerFields.
                   Where(kvp => kvp.Value is not null).
                   Cast<KeyValuePair<String, Object>>().
                   GetEnumerator();

        #endregion



        public async Task<Byte[]> ReadAllChunks()
        {

            if (HTTPBodyStream is ChunkedTransferEncodingStream chunkedStream)
            {

                var chunks = new MemoryStream();

                var trailers = await chunkedStream.ReadAllChunks(
                                         async (timestamp, elapsed, counter, data) => await chunks.WriteAsync(data)
                                     );

                SetTrailingHeaders(trailers);
                ChunkExtensions = chunkedStream.ChunkExtensions;

                return chunks.ToArray();

            }

            return [];

        }

        #region (internal) SetTrailingHeaders(Trailers)

        /// <summary>
        /// Store the trailer header fields received after a chunked message body.
        /// Multiple values for the same field are combined according to HTTP field-value semantics.
        /// </summary>
        /// <param name="Trailers">The received trailer header fields.</param>
        protected internal void SetTrailingHeaders(IEnumerable<(String Name, String Value)> Trailers)
        {

            foreach (var (name, value) in Trailers)
            {
                TrailingHeaders.AddOrUpdate(
                    name,
                    value,
                    (_, existingValue) => String.Concat(existingValue, ", ", value)
                );
            }

        }

        #endregion


        #region TryReadHTTPBodyStream()

        public Boolean TryReadHTTPBodyStream()
            => TryReadHTTPBodyStreamAsync().ConfigureAwait(false).GetAwaiter().GetResult();

        public async Task<Boolean> TryReadHTTPBodyStreamAsync(CancellationToken CancellationToken = default)
        {

            var invokeCloseAction = false;

            await httpBodyStreamSemaphore.WaitAsync(CancellationToken).ConfigureAwait(false);

            try
            {

                if (httpBody is not null)
                    return true;

                invokeCloseAction = true;

                if (HTTPBodyStream is null ||
                    (!IsChunkedTransferEncoding && ContentLength == 0))
                {
                    httpBody = [];
                    return true;
                }

                // Held in memory: never more than a buffer may hold, however
                // much more a stream may be sent.
                var maxBufferedSize = Math.Min(Math.Min(MaxHTTPBodySize, MaxBufferedHTTPBodySize), LargestBufferedHTTPBodySize);

                if (ContentLength is UInt64 contentLength &&
                    contentLength > maxBufferedSize)
                {
                    throw new HTTPBodyTooLargeException(
                        contentLength,
                        maxBufferedSize
                    );
                }

                // Never use Content-Length as an allocation size. Start with a
                // small bounded buffer and grow only with bytes actually read.
                using var memoryStream = new MemoryStream(16 * 1024);
                var buffer             = ArrayPool<Byte>.Shared.Rent(16 * 1024);
                UInt64 totalRead       = 0;

                try
                {
                    while (true)
                    {
                        var read = await HTTPBodyStream.ReadAsync(
                                             buffer.AsMemory(),
                                             CancellationToken
                                         ).ConfigureAwait(false);

                        if (read == 0)
                            break;

                        totalRead += (UInt64) read;
                        if (totalRead > maxBufferedSize)
                            throw new HTTPBodyTooLargeException(totalRead, maxBufferedSize);

                        await memoryStream.WriteAsync(
                            buffer.AsMemory(0, read),
                            CancellationToken
                        ).ConfigureAwait(false);

                        if (!IsChunkedTransferEncoding &&
                            ContentLength is UInt64 expectedLength &&
                            totalRead >= expectedLength)
                        {
                            break;
                        }
                    }

                    if (ChunkedTransferEncodingStream is not null)
                    {
                        SetTrailingHeaders(ChunkedTransferEncodingStream.TrailerHeaders);
                        ChunkExtensions = ChunkedTransferEncodingStream.ChunkExtensions;
                    }

                    else if (HTTPBodyStream is ChunkedTransferEncodingStream chunkedStream)
                    {
                        SetTrailingHeaders(chunkedStream.TrailerHeaders);
                        ChunkExtensions = chunkedStream.ChunkExtensions;
                    }

                    httpBody = memoryStream.ToArray();

                    return IsChunkedTransferEncoding ||
                           ContentLength is not UInt64 expectedBodyLength ||
                           totalRead == expectedBodyLength;
                }
                catch (HTTPBodyTooLargeException)
                {
                    throw;
                }
                catch (HTTPIncompleteBodyException)
                {
                    throw;
                }
                catch (HTTPChunkMetadataTooLargeException)
                {
                    throw;
                }
                catch (HTTPInvalidChunkException)
                {
                    throw;
                }
                catch (HTTPInvalidTransferCodingException)
                {
                    throw;
                }
                catch (HTTPReadTimeoutException)
                {
                    throw;
                }
                catch (InvalidDataException)
                {
                    // Octets that are not valid for their content coding, thrown by
                    // the decoder TryDecodeBodyStream() put in the way. It is not an
                    // IOException, so without this it would reach the catch-all
                    // below and the caller would see a null body and no reason for
                    // it — the one outcome worse than an exception.
                    throw;
                }
                catch (IOException ex)
                {
                    // Preserve socket timeout behavior while allowing body-size
                    // violations to reach the HTTP layer as 413.
                    if (ex is HTTPBodyTooLargeException)
                        throw;

                    if (ex is HTTPIncompleteBodyException)
                        throw;

                    if (ex.InnerException is SocketException socketException &&
                        socketException.ErrorCode == 10060)
                    {
                        httpBody = memoryStream.ToArray();
                        return false;
                    }

                    throw;
                }
                catch (Exception e)
                {
                    DebugX.LogT($"{nameof(AHTTPPDU)} could not read HTTP body ({ContentLength?.ToString() ?? "chunked"} bytes): {e.Message}");
                    return false;
                }
                finally
                {
                    ArrayPool<Byte>.Shared.Return(buffer);
                }

            }
            finally
            {

                if (invokeCloseAction)
                    InvokeCloseActionAfterBodyWasRead();

                httpBodyStreamSemaphore.Release();

            }

        }

        #endregion

        #region InvokeCloseActionAfterBodyWasRead()

        private void InvokeCloseActionAfterBodyWasRead()
        {

            var closeAction = CloseActionAfterBodyWasRead;
            CloseActionAfterBodyWasRead = null;

            try
            {
                closeAction?.Invoke();
            }
            catch (Exception e)
            {
                DebugX.LogException(e, $"while closing HTTP body stream!");
            }

        }

        #endregion


        #region NewContentStream()

        public MemoryStream NewContentStream()
        {

            var memoryStream = new MemoryStream();

            HTTPBodyStream = memoryStream;

            return memoryStream;

        }

        #endregion

        #region ContentStreamToArray(DataStream = null)

        public void ContentStreamToArray(Stream? DataStream = null)
        {

            if (DataStream is null)
                httpBody = HTTPBodyStream is null
                               ? []
                               : httpBody = ((MemoryStream) HTTPBodyStream).ToArray();

            else
                httpBody = ((MemoryStream) DataStream).ToArray();

        }

        #endregion


        #region Dispose()

        /// <summary>
        /// Release all resources, e.g. internal streams.
        /// </summary>
        public void Dispose()
        {

            InvokeCloseActionAfterBodyWasRead();

            HTTPBodyStream?.Dispose();
            HTTPBodyStream = null;

            GC.SuppressFinalize(this);

        }

        #endregion

    }

}

