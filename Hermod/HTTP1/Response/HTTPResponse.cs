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

using System.Collections.Concurrent;

using Newtonsoft.Json.Linq;

using System.Globalization;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP
{

    /// <summary>
    /// Extension methods for HTTP responses.
    /// </summary>
    public static class HTTPResponseExtensions
    {

        #region GetResponseBodyAsUTF8String  (this Request, HTTPContentType)

        public static String GetResponseBodyAsUTF8String(this HTTPResponse  Response,
                                                         HTTPContentType    HTTPContentType,
                                                         Boolean            AllowEmptyHTTPBody = false)
        {

            if (Response.ContentType != HTTPContentType)
                return "";

            if (!AllowEmptyHTTPBody)
            {

                if (Response.ContentLength == 0)
                    return "";

                if (!Response.TryReadHTTPBodyStream())
                    return "";

                if (Response.HTTPBody is null || Response.HTTPBody.Length == 0)
                    return "";

            }

            var responseBodyString = Response.HTTPBody?.ToUTF8String().Trim() ?? "";

            return responseBodyString.IsNullOrEmpty()
                       ? AllowEmptyHTTPBody
                             ? ""
                             : responseBodyString
                       : responseBodyString;

        }

        #endregion


        #region TryParseJObjectResponseBody   (this Request, out JSON, out HTTPResponse, AllowEmptyHTTPBody = false)

        public static Boolean TryParseJObjectResponseBody(this HTTPResponse  Response,
                                                          out JObject        JSON,
                                                          Boolean            AllowEmptyHTTPBody   = false)
        {

            #region AllowEmptyHTTPBody

            if (Response.ContentLength == 0 && AllowEmptyHTTPBody)
            {
                JSON = new JObject();
                return false;
            }

            #endregion

            #region Try to parse the JSON

            try
            {

                JSON = JObject.Parse(Response.GetResponseBodyAsUTF8String(HTTPContentType.Application.JSON_UTF8,
                                                                          AllowEmptyHTTPBody));

                return true;

            }
            catch
            {
                JSON = new JObject();
                return false;
            }

            #endregion

        }

        #endregion

        #region TryParseProblemDetails        (this Response, out ProblemDetails)

        /// <summary>
        /// The problem details (RFC 9457) a response carries: false unless its
        /// content type is application/problem+json and its content a JSON object.
        /// A member of the wrong type is ignored, as Section 3.1 requires; see
        /// <see cref="HTTPProblemDetails.Parse(JObject)"/>.
        /// </summary>
        /// <param name="Response">An HTTP response.</param>
        /// <param name="ProblemDetails">The problem details.</param>
        public static Boolean TryParseProblemDetails(this HTTPResponse                                                          Response,
                                                     [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out HTTPProblemDetails?  ProblemDetails)
        {

            ProblemDetails = null;

            if (Response.ContentType != HTTPContentType.Application.ProblemJSON)
                return false;

            var text = Response.GetResponseBodyAsUTF8String(HTTPContentType.Application.ProblemJSON);

            return text.IsNotNullOrEmpty() &&
                   HTTPProblemDetails.TryParse(text, out ProblemDetails);

        }

        #endregion

        #region TryParseJArrayResponseBody    (this Request, out JSON, out HTTPResponse, AllowEmptyHTTPBody = false)

        public static Boolean TryParseJArrayResponseBody(this HTTPResponse  Response,
                                                         out JArray         JSON,
                                                         Boolean            AllowEmptyHTTPBody   = false)
        {

            #region AllowEmptyHTTPBody

            if (Response.ContentLength == 0 && AllowEmptyHTTPBody)
            {
                JSON = new JArray();
                return true;
            }

            #endregion

            #region Try to parse the JSON array

            try
            {

                JSON = JArray.Parse(Response.GetResponseBodyAsUTF8String(HTTPContentType.Application.JSON_UTF8,
                                                                         AllowEmptyHTTPBody));

                return true;

            }
            catch
            {
                JSON = new JArray();
                return false;
            }

            #endregion

        }

        #endregion



        public static Byte[] CreateError(String Text)
            => (@"{ ""description"": String.Empty" + Text + @""" }").ToUTF8Bytes();


        public static HTTPResponse.Builder CreateBadRequest(HTTPRequest HTTPRequest, String Context, String ParameterName)
        {

            return new HTTPResponse.Builder(HTTPRequest) {
                       HTTPStatusCode  = HTTPStatusCode.BadRequest,
                       ContentType     = HTTPContentType.Application.JSON_UTF8,
                       Content         = JSONObject.Create(
                                             new JProperty("@context",     Context),
                                             new JProperty("description",  $"Missing '{ParameterName}' JSON property!")
                                         ).ToUTF8Bytes()
                   };

        }

        public static HTTPResponse.Builder CreateBadRequest(HTTPRequest HTTPRequest, String Context, String ParameterName, String Value)
        {

            return new HTTPResponse.Builder(HTTPRequest) {
                       HTTPStatusCode  = HTTPStatusCode.BadRequest,
                       ContentType     = HTTPContentType.Application.JSON_UTF8,
                       Content         = JSONObject.Create(
                                             new JProperty("@context",     Context),
                                             new JProperty("value",        Value),
                                             new JProperty("description",  $"Invalid '{ParameterName}' property value!")
                                         ).ToUTF8Bytes()
                   };

        }

        public static HTTPResponse.Builder CreateNotFound(HTTPRequest HTTPRequest, String Context, String ParameterName, String Value)
        {

            return new HTTPResponse.Builder(HTTPRequest) {
                       HTTPStatusCode  = HTTPStatusCode.NotFound,
                       ContentType     = HTTPContentType.Application.JSON_UTF8,
                       Content         = JSONObject.Create(
                                             new JProperty("@context",     Context),
                                             new JProperty("value",        Value),
                                             new JProperty("description",  $"Unknown '{ParameterName}' property value!")
                                         ).ToUTF8Bytes()
                   };

        }



        #region ParseContent       (this Response, ContentParser)

        public static HTTPResponse<TResult> ParseContent<TResult>(this HTTPResponse      Response,
                                                                  Func<Byte[], TResult>  ContentParser)

            => new (Response,
                    ContentParser(Response.HTTPBody ?? []));

        #endregion

        #region ParseContentStream (this Response, ContentParser)

        public static HTTPResponse<TResult> ParseContentStream<TResult>(this HTTPResponse      Response,
                                                                        Func<Stream, TResult>  ContentParser)

            => new (Response,
                    ContentParser(Response.HTTPBodyStream ?? new MemoryStream()));

        #endregion

        #region CreateLogEntry     (this Response)

        public static String CreateLogEntry(this HTTPResponse Response)

            => String.Concat(
                   HTTPResponse.RequestMarker,                                                                          Environment.NewLine,
                   Response.HTTPRequest?.HTTPSource.ToString(), " -> ", Response.HTTPRequest?.RemoteSocket.ToString(),  Environment.NewLine,
                   Response.HTTPRequest?.Timestamp.ToISO8601(),                                                         Environment.NewLine,
                   Response.HTTPRequest?.EventTrackingId,                                                               Environment.NewLine,
                   Response.HTTPRequest?.EntirePDU,                                                                     Environment.NewLine,
                   HTTPResponse.ResponseMarker,                                                                         Environment.NewLine,
                   Response.Timestamp.ToISO8601(),                                                                      Environment.NewLine,
                   Response.EntirePDU,                                                                                  Environment.NewLine,
                   HTTPResponse.EndMarker,                                                                              Environment.NewLine
               );

        #endregion

        #region AppendToLogfile    (this Response, Logfilename)


        private static readonly SemaphoreSlim appendToLogfileSemaphore = new (1, 1);

        /// <summary>
        /// Append the given HTTP response to the given log file.
        /// </summary>
        /// <param name="Response">The HTTP response.</param>
        /// <param name="Logfilename">The log file name, e.g. "HTTPResponses.log".</param>
        public static async Task AppendToLogfile(this HTTPResponse  Response,
                                                 String             Logfilename)
        {

            await appendToLogfileSemaphore.WaitAsync(TimeSpan.FromSeconds(5));

            try
            {

                await File.AppendAllTextAsync(
                          Logfilename,
                          CreateLogEntry(Response) + Environment.NewLine
                      );

            }
            catch (Exception e)
            {
                DebugX.LogException(e, $"{nameof(HTTPResponse)}.{nameof(AppendToLogfile)}({Logfilename}, ...)");
            }
            finally
            {
                appendToLogfileSemaphore.Release();
            }

        }

        #endregion

    }


    public enum LogFileNamePatterns
    {
        None,
        Monthly,
        Daily
    }


    #region HTTPResponse

    /// <summary>
    /// A read-only HTTP response header.
    /// </summary>
    public partial class HTTPResponse : AHTTPPDU
    {

        #region Data

        public  const String RequestMarker   = "<<< Request <<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<<";
        public  const String ResponseMarker  = ">>> Response >>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>>";
        public  const String EndMarker       = "======================================================================================";
        private const String Value           = "_";

        #endregion

        #region HTTPRequest

        /// <summary>
        /// The optional HTTP request for this HTTP response.
        /// </summary>
        public HTTPRequest?    HTTPRequest       { get; }

        #endregion

        #region HTTPStatusCode

        /// <summary>
        /// The HTTP status code.
        /// </summary>
        public HTTPStatusCode  HTTPStatusCode    { get; }

        #endregion

        public Func<HTTPResponse, ChunkedTransferEncodingStream, Task>  ChunkWorker      { get; set; } = (response, stream) => Task.CompletedTask;
        public Func<HTTPResponse, StreamWriter,                  Task>  HTTPSSEWorker    { get; set; } = (response, stream) => Task.CompletedTask;

        /// <summary>
        /// Takes the connection over once this response has been written.
        /// </summary>
        /// <remarks>
        /// <b>For a protocol that is not HTTP any more</b> - the WebSocket
        /// upgrade of RFC 6455, and whatever else answers 101. The handler
        /// returns the response, the server writes it and keeps the stream open,
        /// and this then owns the connection until it returns; the connection is
        /// closed afterwards, because there is no way back to HTTP on it.
        ///
        /// <b>Null and not a no-op</b>, unlike the two workers above. Those are
        /// reached only when the body already says they apply - a chunked stream,
        /// an event-stream content type - so an empty default is harmless there.
        /// Here the presence of the worker is the whole signal, and a default
        /// that does nothing would be a connection nobody speaks on and nobody
        /// closes.
        /// </remarks>
        public Func<HTTPResponse, Stream, Task>?                        UpgradeWorker    { get; set; }

        /// <summary>
        /// Whether the server shall apply chunked transfer encoding to the static response body.
        /// </summary>
        public Boolean AutomaticallyChunkContent { get; internal set; }

        #region Standard response header fields

        #region Age

        /// <summary>
        /// Age
        /// </summary>
        public UInt64? Age

            => GetHeaderField(HTTPResponseHeaderField.Age);

        #endregion

        #region Allow

        /// <summary>
        /// Allow
        /// </summary>
        public IEnumerable<HTTPMethod> Allow

            => GetHeaderFields(HTTPResponseHeaderField.Allow) ?? Array.Empty<HTTPMethod>();

        #endregion

        #region Accept-Ranges

        /// <summary>
        /// The range units this server accepts for the target resource,
        /// "none" when it accepts none.
        /// </summary>
        /// <seealso cref="https://www.rfc-editor.org/rfc/rfc9110.html#section-14.3"/>
        public String? AcceptRanges

            => GetHeaderField(HTTPResponseHeaderField.AcceptRanges);

        #endregion

        #region DAV

        /// <summary>
        /// DAV
        /// </summary>
        public String? DAV

            => GetHeaderField(HTTPResponseHeaderField.DAV);

        #endregion

        #region ETag

        /// <summary>
        /// E-Tag
        /// </summary>
        public String? ETag

            => GetHeaderField(HTTPResponseHeaderField.ETag);

        #endregion

        #region Expires

        /// <summary>
        /// Expires
        /// </summary>
        public String? Expires

            => GetHeaderField(HTTPResponseHeaderField.Expires);

        #endregion

        #region LastModified

        /// <summary>
        /// LastModified
        /// </summary>
        public DateTimeOffset? LastModified

            => GetHeaderField(HTTPResponseHeaderField.LastModified);

        #endregion

        #region Location

        public Location? Location

            => GetHeaderField(HTTPResponseHeaderField.Location);

        #endregion

        #region ProxyAuthenticate

        public String? ProxyAuthenticate

            => GetHeaderField(HTTPResponseHeaderField.ProxyAuthenticate);

        #endregion

        #region Retry-After

        /// <summary>
        /// Retry-After
        /// </summary>
        public String? RetryAfter

            => GetHeaderField(HTTPResponseHeaderField.RetryAfter);

        #endregion

        #region Alt-Svc

        /// <summary>
        /// The alternative services this response announces (RFC 7838,
        /// Section 3), or null when it announces none or nothing usable.
        /// </summary>
        /// <remarks>
        /// Alt-Svc is a list, so repeated field lines are one value joined by
        /// commas (RFC 9110, Section 5.3). The header section keeps them as an
        /// array, which the generic typed lookup cannot parse, so they are
        /// joined here first.
        /// </remarks>
        public AlternativeServices? AltSvc
        {
            get
            {

                if (!TryGetHeaderField(HTTPResponseHeaderField.AltSvc.Name, out var value))
                    return null;

                var text = value switch {
                               String   line   => line,
                               String[] lines  => String.Join(", ", lines),
                               _               => value.ToString()
                           };

                return text is not null && AlternativeServices.TryParse(text, out var alternativeServices)
                           ? alternativeServices
                           : null;

            }
        }

        #endregion

        #region Link

        /// <summary>
        /// The links this response carries (RFC 8288, Section 3), or null when
        /// it carries none, or nothing that is a link.
        /// </summary>
        /// <remarks>
        /// Link is a list, so repeated field lines are one value joined by
        /// commas, as for Alt-Svc above. Section 3.5 says the two forms are
        /// equivalent.
        /// </remarks>
        public HTTPLinks? Link
        {
            get
            {

                if (!TryGetHeaderField(HTTPResponseHeaderField.Link.Name, out var value))
                    return null;

                var text = value switch {
                               String   line   => line,
                               String[] lines  => String.Join(", ", lines),
                               _               => value.ToString()
                           };

                return text is not null && HTTPLinks.TryParse(text, out var links)
                           ? links
                           : null;

            }
        }

        #endregion

        #region Server

        /// <summary>
        /// Server
        /// </summary>
        public String? Server

            => GetHeaderField(HTTPResponseHeaderField.Server);

        #endregion

        #region Vary

        /// <summary>
        /// Vary
        /// </summary>
        public String? Vary

            => GetHeaderField(HTTPResponseHeaderField.Vary);

        #endregion

        #region WWW-Authenticate

        /// <summary>
        /// WWW-Authenticate: Basic realm="Access to the web sockets server",
        ///                   charset="UTF-8",
        ///                   Digest realm="Access to the web sockets server",
        ///                   domain="/",
        ///                   nonce="n9ivb628MTAuMTY4LjEuODQ=",
        ///                   algorithm=MD5,
        ///                   qop="auth"
        /// </summary>
        public WWWAuthenticate? WWWAuthenticate

            => GetHeaderFields<WWWAuthenticate>(HTTPResponseHeaderField.WWWAuthenticate);

        #endregion


        // WebSockets

        #region Sec-WebSocket-Accept

        /// <summary>
        /// Sec-WebSocket-Accept
        /// </summary>
        public String? SecWebSocketAccept

            => GetHeaderField(HTTPResponseHeaderField.SecWebSocketAccept);

        #endregion

        #region Sec-WebSocket-Protocol

        /// <summary>
        /// Sec-WebSocket-Protocol
        /// </summary>
        public String? SecWebSocketProtocol

            => GetHeaderField(HTTPHeaderField.SecWebSocketProtocol_Response);

        #endregion


        // CORS

        #region Access-Control-Allow-Origin

        /// <summary>
        /// Access-Control-Allow-Origin
        /// </summary>
        public String? AccessControlAllowOrigin

            => GetHeaderField(HTTPResponseHeaderField.AccessControlAllowOrigin);

        #endregion

        #region Access-Control-Allow-Methods

        /// <summary>
        /// Access-Control-Allow-Methods
        /// </summary>
        public IEnumerable<HTTPMethod> AccessControlAllowMethods

            => GetHeaderFields(HTTPResponseHeaderField.AccessControlAllowMethods) ?? Array.Empty<HTTPMethod>();

        #endregion

        #region Access-Control-Allow-Headers

        /// <summary>
        /// Access-Control-Allow-Headers
        /// </summary>
        public IEnumerable<String> AccessControlAllowHeaders

            => GetHeaderFields<IEnumerable<String>>(HTTPResponseHeaderField.AccessControlAllowHeaders) ?? Array.Empty<String>();

        #endregion

        #region Access-Control-Max-Age

        /// <summary>
        /// Access-Control-Max-Age
        /// </summary>
        public UInt64? AccessControlMaxAge

            => GetHeaderField(HTTPResponseHeaderField.AccessControlMaxAge);

        #endregion

        #endregion

        #region Non-standard response header fields

        /// <summary>
        /// The runtime of the HTTP request/response pair.
        /// </summary>
        public TimeSpan            Runtime                { get; internal set; }

        /// <summary>
        /// What became of the response's Content-Digest (RFC 9530), when the
        /// client's VerifyDigests is on: checked against the octets as they
        /// arrived, before any decoding. NotPresent while it is off, since then
        /// nothing was looked at, and Mismatch only on the ClientError a
        /// disagreeing response is replaced by.
        /// </summary>
        public HTTPDigestVerification DigestVerification  { get; internal set; }

        /// <summary>
        /// The number of retransmissions of this request.
        /// </summary>
        public Byte                NumberOfRetries        { get; }

        /// <summary>
        /// The optional HTTP sub protocol response, e.g. HTTP WebSocket.
        /// </summary>
        public Object?             SubprotocolResponse    { get; }

        /// <summary>
        /// HTTP client statistics.
        /// </summary>
        public HTTPClientTimings?  ClientTimings          { get; internal set; }

        /// <summary>
        /// The interim (1xx) responses the client received before this one, in
        /// order (RFC 9110, Section 15.2): a 100 Continue, or a 103 Early Hints
        /// whose Link fields name what this response will need (RFC 8297).
        /// Empty when none came. 101 is not among them, since it is not interim.
        /// </summary>
        /// <remarks>
        /// Their fields are theirs, not this response's: RFC 8297 does not let a
        /// 103's fields change how the final response is processed.
        /// </remarks>
        public IReadOnlyList<HTTPResponse>  InformationalResponses    { get; internal set; } = [];

        /// <summary>
        /// The targets the client followed to arrive at this response, in order,
        /// when its MaxRedirects let it follow any (RFC 9110, Section 15.4). Empty
        /// for a response that was not reached through a redirect.
        /// </summary>
        public IReadOnlyList<String>        RedirectChain             { get; internal set; } = [];

        /// <summary>
        /// Where the client's Cache took this response from (RFC 9111): a fresh
        /// or a stale stored response, one the origin confirmed with a 304, the
        /// origin itself, or the cache's own 504 for only-if-cached. Null when no
        /// cache handled the request.
        /// </summary>
        public HTTPCacheStatus?             CacheStatus               { get; internal set; }

        /// <summary>
        /// Why a body the client handed to a sink as it arrived broke off before
        /// its end, or null when it did not. Set by AHTTPClient for DownloadAsync,
        /// which resumes from where the body stopped.
        /// </summary>
        internal Exception?                 BodyInterruption          { get; set; }

        #endregion

        #region Constructor(s)

        #region (internal) HTTPResponse(Timestamp, HTTPSource, LocalSocket, RemoteSocket, HTTPHeader, ...)

        /// <summary>
        /// Parse the given HTTP response header.
        /// </summary>
        /// <param name="Timestamp">The timestamp of the response.</param>
        /// <param name="HTTPRequest">The HTTP request for this HTTP response.</param>
        /// <param name="HTTPSource">The remote TCP/IP socket.</param>
        /// <param name="LocalSocket">The local TCP/IP socket.</param>
        /// <param name="RemoteSocket">The remote TCP/IP socket.</param>
        /// <param name="HTTPHeader">A valid string representation of a http response header.</param>
        /// <param name="HTTPBody">The HTTP body as an array of bytes.</param>
        /// <param name="HTTPBodyStream">The HTTP body as an stream of bytes.</param>
        /// <param name="HTTPBodyReceiveBufferSize">The size of the HTTP body receive buffer.</param>
        /// <param name="SubprotocolResponse">An optional HTTP sub protocol response, e.g. HTTP WebSocket.</param>
        /// 
        /// <param name="EventTrackingId">An unique event tracking identification for correlating this request with other events.</param>
        /// <param name="Runtime">The runtime of the HTTP request/response pair.</param>
        /// <param name="NumberOfRetries">The number of retransmissions of this request.</param>
        /// <param name="CancellationToken">A token to cancel the HTTP response processing.</param>
        internal HTTPResponse(DateTimeOffset     Timestamp,
                              HTTPSource         HTTPSource,
                              IPSocket           LocalSocket,
                              IPSocket           RemoteSocket,
                              String             HTTPHeader,
                              HTTPRequest?       HTTPRequest                                 = null,
                              Byte[]?            HTTPBody                                    = null,
                              Stream?            HTTPBodyStream                              = null,
                              UInt32?            HTTPBodyReceiveBufferSize                   = DefaultHTTPBodyReceiveBufferSize,
                              Boolean?           ConsumeChunkedTransferEncodingImmediately   = true,
                              Object?            SubprotocolResponse                         = null,
                              AHTTPClient?       HTTPClient                                  = null,

                              EventTracking_Id?  EventTrackingId                             = null,
                              TimeSpan?          Runtime                                     = null,
                              Byte               NumberOfRetries                             = 0,
                              CancellationToken  CancellationToken                           = default)


            : base(Timestamp,
                   HTTPSource,
                   LocalSocket,
                   RemoteSocket,
                   HTTPHeader,
                   HTTPBody,
                   HTTPBodyStream,
                   HTTPBodyReceiveBufferSize,
                   ConsumeChunkedTransferEncodingImmediately,

                   EventTrackingId,
                   CancellationToken)

        {

            this.HTTPRequest          = HTTPRequest;

            var statusCodeLine        = FirstPDULine.Split([' '], 3);
            if (statusCodeLine.Length != 2 && statusCodeLine.Length != 3)
                throw new ArgumentException($"Invalid HTTP response status code line: '{FirstPDULine}'!");

            this.HTTPStatusCode       = HTTPStatusCode.ParseString(statusCodeLine[1]);
            this.NumberOfRetries      = NumberOfRetries;
            this.SubprotocolResponse  = SubprotocolResponse;
            this.Runtime              = Runtime ?? (HTTPRequest is not null
                                                        ? Timestamp - HTTPRequest.Timestamp
                                                        : TimeSpan.Zero);

            this.HTTPClient           = HTTPClient;

        }

        #endregion

        #region (internal) HTTPResponse(Response)

        /// <summary>
        /// Create a new HTTP response based on the given HTTP response.
        /// (e.g. upgrade a HTTPResponse to a HTTPResponse&lt;TContent&gt;)
        /// </summary>
        /// <param name="Response">An HTTP response.</param>
        internal HTTPResponse(HTTPResponse Response)

            : base(Response)

        {

            this.HTTPRequest     = Response.HTTPRequest;
            this.HTTPStatusCode  = Response.HTTPStatusCode;

        }

        #endregion

        #endregion


        #region (static) Parse(ResponseHeader,                     Request = null, SubprotocolResponse = null)

        /// <summary>
        /// Parse the HTTP response from its text representation and
        /// attach the given HTTP body.
        /// </summary>
        /// <param name="ResponseHeader">The HTTP header of the response.</param>
        /// <param name="Request">An optional HTTP request leading to this response.</param>
        /// <param name="SubprotocolResponse">An optional HTTP sub protocol response, e.g. HTTP WebSocket.</param>
        public static HTTPResponse Parse(String              ResponseHeader,
                                         HTTPRequest?        Request                                     = null,
                                         Boolean?            ConsumeChunkedTransferEncodingImmediately   = true,
                                         Object?             SubprotocolResponse                         = null,

                                         EventTracking_Id?   EventTrackingId                             = null,
                                         TimeSpan?           Runtime                                     = null,
                                         Byte                NumberOfRetries                             = 0,
                                         CancellationToken   CancellationToken                           = default)

            => new (Illias.Timestamp.Now,
                    new HTTPSource(IPSocket.LocalhostV4(IPPort.HTTPS)),
                    IPSocket.LocalhostV4(IPPort.HTTPS),
                    IPSocket.LocalhostV4(IPPort.HTTPS),
                    ResponseHeader,
                    Request,
                    null,
                    null,
                    null,
                    ConsumeChunkedTransferEncodingImmediately,
                    SubprotocolResponse,
                    null,

                    EventTrackingId,
                    Runtime,
                    NumberOfRetries,
                    CancellationToken);

        #endregion

        #region (static) Parse(Timestamp, Runtime, Request, HTTPClient, LocalSocket, RemoteSocket, HTTPSource, ResponseHeader, SubprotocolResponse = null)

        /// <summary>
        /// Parse the HTTP response from its text representation and
        /// attach the given HTTP body.
        /// </summary>
        /// <param name="ResponseHeader">The HTTP header of the response.</param>
        /// <param name="Request">An optional HTTP request leading to this response.</param>
        /// <param name="SubprotocolResponse">An optional HTTP sub protocol response, e.g. HTTP WebSocket.</param>
        public static HTTPResponse Parse(DateTimeOffset      Timestamp,
                                         TimeSpan            Runtime,
                                         HTTPRequest         Request,
                                         AHTTPClient     HTTPClient,
                                         IPSocket            LocalSocket,
                                         IPSocket            RemoteSocket,
                                         HTTPSource          HTTPSource,
                                         String              ResponseHeader,
                                         Boolean?            ConsumeChunkedTransferEncodingImmediately   = true,
                                         Object?             SubprotocolResponse                         = null,

                                         EventTracking_Id?   EventTrackingId                             = null,
                                         Byte                NumberOfRetries                             = 0,
                                         CancellationToken   CancellationToken                           = default)

            => new (Timestamp,
                    HTTPSource,
                    LocalSocket,
                    RemoteSocket,
                    ResponseHeader,
                    Request,
                    null,
                    null,
                    null,
                    ConsumeChunkedTransferEncodingImmediately,
                    SubprotocolResponse,
                    HTTPClient,

                    EventTrackingId,
                    Runtime,
                    NumberOfRetries,
                    CancellationToken);

        #endregion

        #region (static) Parse(ResponseHeader, ResponseBody,       Request = null, SubprotocolResponse = null)

        /// <summary>
        /// Parse the HTTP response from its text representation and
        /// attach the given HTTP body.
        /// </summary>
        /// <param name="ResponseHeader">The HTTP header of the response.</param>
        /// <param name="ResponseBody">The HTTP body of the response.</param>
        /// <param name="Request">An optional HTTP request leading to this response.</param>
        /// <param name="SubprotocolResponse">An optional HTTP sub protocol response, e.g. HTTP WebSocket.</param>
        public static HTTPResponse Parse(String              ResponseHeader,
                                         Byte[]              ResponseBody,
                                         HTTPRequest?        Request                                     = null,
                                         Boolean?            ConsumeChunkedTransferEncodingImmediately   = true,
                                         Object?             SubprotocolResponse                         = null,

                                         EventTracking_Id?   EventTrackingId                             = null,
                                         TimeSpan?           Runtime                                     = null,
                                         Byte                NumberOfRetries                             = 0,
                                         CancellationToken   CancellationToken                           = default)

            => new (Illias.Timestamp.Now,
                    Request?.HTTPSource  ?? new HTTPSource(IPSocket.LocalhostV4(IPPort.HTTPS)),
                    Request?.LocalSocket ?? IPSocket.LocalhostV4(IPPort.HTTPS),
                    Request?.LocalSocket ?? IPSocket.LocalhostV4(IPPort.HTTPS),
                    ResponseHeader,
                    Request,
                    ResponseBody,
                    null,
                    null,
                    ConsumeChunkedTransferEncodingImmediately,
                    SubprotocolResponse,
                    null,

                    EventTrackingId,
                    Runtime,
                    NumberOfRetries,
                    CancellationToken);

        #endregion

        #region (static) Parse(ResponseHeader, ResponseBodyStream, Request = null, SubprotocolResponse = null)

        /// <summary>
        /// Parse the HTTP response from its text representation and
        /// attach the given HTTP body.
        /// </summary>
        /// <param name="ResponseHeader">The HTTP header of the response.</param>
        /// <param name="ResponseBodyStream">The HTTP body of the response as stream of bytes.</param>
        /// <param name="Request">An optional HTTP request leading to this response.</param>
        /// <param name="SubprotocolResponse">An optional HTTP sub protocol response, e.g. HTTP WebSocket.</param>
        public static HTTPResponse Parse(String             ResponseHeader,
                                         Stream             ResponseBodyStream,
                                         HTTPRequest?       Request                                     = null,
                                         Boolean?           ConsumeChunkedTransferEncodingImmediately   = true,
                                         Object?            SubprotocolResponse                         = null,

                                         EventTracking_Id?  EventTrackingId                             = null,
                                         TimeSpan?          Runtime                                     = null,
                                         Byte               NumberOfRetries                             = 0,
                                         CancellationToken  CancellationToken                           = default)

            => new (Illias.Timestamp.Now,
                    Request?.HTTPSource  ?? new HTTPSource(IPSocket.LocalhostV4(IPPort.HTTPS)),
                    Request?.LocalSocket ?? IPSocket.LocalhostV4(IPPort.HTTPS),
                    Request?.LocalSocket ?? IPSocket.LocalhostV4(IPPort.HTTPS),
                    ResponseHeader,
                    Request,
                    null,
                    ResponseBodyStream,
                    null,
                    ConsumeChunkedTransferEncodingImmediately,
                    SubprotocolResponse,
                    null,

                    EventTrackingId,
                    Runtime,
                    NumberOfRetries,
                    CancellationToken);

        #endregion


        #region (static) TryParse(Text, Timestamp = null, HTTPSource = null, LocalSocket = null, EventTrackingId = null)

        /// <summary>
        /// Parse the given text as a HTTP response.
        /// </summary>
        /// <param name="Text">A text representation of a HTTP response.</param>
        /// <param name="Timestamp">The optional timestamp of the response.</param>
        /// <param name="HTTPSource">The optional remote TCP socket of the response.</param>
        /// <param name="LocalSocket">The optional local TCP socket of the response.</param>
        /// <param name="RemoteSocket">The optional remote TCP socket of the request.</param>
        /// <param name="EventTrackingId">The optional event tracking identification of the response.</param>
        /// <param name="Request">The HTTP request for this HTTP response.</param>
        public static Boolean TryParse(IEnumerable<String>  Text,
                                       out HTTPResponse?    HTTPResponse,
                                       DateTimeOffset?      Timestamp                                   = null,
                                       HTTPSource?          HTTPSource                                  = null,
                                       IPSocket?            LocalSocket                                 = null,
                                       IPSocket?            RemoteSocket                                = null,
                                       Boolean?             ConsumeChunkedTransferEncodingImmediately   = true,

                                       HTTPRequest?         Request                                     = null,

                                       EventTracking_Id?    EventTrackingId                             = null,
                                       TimeSpan?            Runtime                                     = null,
                                       Byte                 NumberOfRetries                             = 0,
                                       CancellationToken    CancellationToken                           = default)
        {

            try
            {

                Timestamp   ??= Illias.Timestamp.Now;

                var header    = Text.TakeWhile(line => line != "").        AggregateWith("\r\n");
                var body      = Text.SkipWhile(line => line != "").Skip(1).AggregateWith("\r\n");

                HTTPResponse  = new HTTPResponse(

                                    Timestamp    ?? Illias.Timestamp.Now,
                                    HTTPSource   ?? new HTTPSource(IPSocket.LocalhostV4(IPPort.HTTPS)),
                                    LocalSocket  ?? IPSocket.LocalhostV4(IPPort.HTTPS),
                                    RemoteSocket ?? IPSocket.LocalhostV4(IPPort.HTTPS),
                                    header,
                                    Request,
                                    body.ToUTF8Bytes(),

                                    null,
                                    null,
                                    ConsumeChunkedTransferEncodingImmediately,
                                    null,
                                    null,

                                    EventTrackingId,
                                    Runtime ?? (Request is not null
                                                    ? Timestamp - Request.Timestamp
                                                    : TimeSpan.Zero),
                                    NumberOfRetries,
                                    CancellationToken

                                );

                return true;

            }
            catch (Exception e)
            {
                DebugX.LogException(e);
                HTTPResponse = null;
            }

            return false;

        }

        #endregion


        #region (static) LoadHTTPResponseLogfile_old (FileName,               FromTimestamp = null, ToTimestamp = null, ...)

        public static IEnumerable<HTTPResponse> LoadHTTPResponseLogfile_old(String               FileName,
                                                                            DateTimeOffset?      FromTimestamp            = null,
                                                                            DateTimeOffset?      ToTimestamp              = null,
                                                                            Int32                MaxDegreeOfParallelism   = 1,
                                                                            CancellationToken    CancellationToken        = default)
        {

            var httpResponses = new ConcurrentBag<HTTPResponse>();

            try
            {

                var requestTimestamp    = Illias.Timestamp.Now;
                var responseTimestamp   = Illias.Timestamp.Now;
                var requestLines        = new List<String>();
                var responseLines       = new List<String>();
                var copy                = "none";
                var relativelinenumber  = 0;

                foreach (var line in File.ReadLines(FileName))
                {

                    try
                    {

                        if      (relativelinenumber == 1 && copy == "request")
                            requestTimestamp  = DateTimeOffset.Parse(line);

                        else if (relativelinenumber == 1 && copy == "response")
                            responseTimestamp = DateTimeOffset.Parse(line.Substring(0, line.IndexOf(" ")));

                        else if (line == ">>>>>>--Request----->>>>>>------>>>>>>------>>>>>>------>>>>>>------>>>>>>------")
                        {
                            copy = "request";
                            relativelinenumber = 0;
                        }

                        else if (line == "<<<<<<--Response----<<<<<<------<<<<<<------<<<<<<------<<<<<<------<<<<<<------")
                        {
                            copy = "response";
                            relativelinenumber = 0;
                        }

                        else if (line == "--------------------------------------------------------------------------------")
                        {

                            if ((FromTimestamp is null || responseTimestamp >= FromTimestamp.Value) &&
                                (  ToTimestamp is null || responseTimestamp <    ToTimestamp.Value))
                            {

                                if (HTTPRequest. TryParse(requestLines,
                                                          out var parsedHTTPRequest,
                                                          Timestamp:          requestTimestamp,
                                                          CancellationToken:  CancellationToken) &&

                                    HTTPResponse.TryParse(responseLines,
                                                          out var parsedHTTPResponse,
                                                          Timestamp:          responseTimestamp,
                                                          Request:            parsedHTTPRequest,
                                                          CancellationToken:  CancellationToken) &&

                                    parsedHTTPResponse is not null)
                                {
                                    httpResponses.Add(parsedHTTPResponse);
                                }

                                else
                                    DebugX.LogT("Could not parse reloaded HTTP request!");

                            }

                            copy       = "none";
                            requestLines   = [];
                            responseLines  = [];

                        }

                        else if (copy == "request")
                            requestLines. Add(line);

                        else if (copy == "response")
                            responseLines.Add(line);

                        relativelinenumber++;

                    }
                    catch (Exception e)
                    {
                        DebugX.Log(e.Message);
                    }

                }

            }
            catch (Exception e)
            {
                DebugX.Log(e.Message);
            }

            return httpResponses;

        }

        #endregion

        #region (static) LoadHTTPResponseLogfiles_old(FilePath,  FilePattern, FromTimestamp = null, ToTimestamp = null, ...)

        public static IEnumerable<HTTPResponse> LoadHTTPResponseLogfiles_old(String               FilePath,
                                                                             String               FilePattern,
                                                                             DateTimeOffset?      FromTimestamp            = null,
                                                                             DateTimeOffset?      ToTimestamp              = null,
                                                                             SearchOption         SearchOption             = SearchOption.TopDirectoryOnly,
                                                                             LogFileNamePatterns  LogFileNamePattern       = LogFileNamePatterns.None,
                                                                             Int32                MaxDegreeOfParallelism   = 1,
                                                                             CancellationToken    CancellationToken        = default)

            => LoadHTTPResponseLogfiles_old(
                   [ FilePath ],
                   FilePattern,
                   FromTimestamp,
                   ToTimestamp,
                   SearchOption,
                   LogFileNamePattern,
                   MaxDegreeOfParallelism,
                   CancellationToken
               );

        #endregion

        #region (static) LoadHTTPResponseLogfiles_old(FilePaths, FilePattern, FromTimestamp = null, ToTimestamp = null, ...)

        public static IEnumerable<HTTPResponse> LoadHTTPResponseLogfiles_old(IEnumerable<String>  FilePaths,
                                                                             String               FilePattern,
                                                                             DateTimeOffset?      FromTimestamp            = null,
                                                                             DateTimeOffset?      ToTimestamp              = null,
                                                                             SearchOption         SearchOption             = SearchOption.TopDirectoryOnly,
                                                                             LogFileNamePatterns  LogFileNamePattern       = LogFileNamePatterns.None,
                                                                             Int32                MaxDegreeOfParallelism   = 1,
                                                                             CancellationToken    CancellationToken        = default)
        {

            try
            {

                var fileNames      = FilePaths.
                                         SelectMany       (filePath => {

                                                               try
                                                               {
                                                                   return Directory.EnumerateFiles(
                                                                              filePath,
                                                                              FilePattern,
                                                                              SearchOption
                                                                          );
                                                               }
                                                               catch (Exception e) {
                                                                   DebugX.LogException(e);
                                                               }

                                                               return [];

                                                           }).
                                         Where            (fileName => {

                                             if (FromTimestamp is null && ToTimestamp is null)
                                                 return true;

                                             try
                                             {

                                                 switch (LogFileNamePattern)
                                                 {

                                                     //CPOClient_GetServiceAuthorisationResponse_2023-08.log
                                                     case LogFileNamePatterns.Monthly:
                                                         {

                                                             var a      = fileName.LastIndexOf('.');
                                                             var b      = fileName.LastIndexOf('-', a);
                                                             var c      = fileName.LastIndexOf('_', b);

                                                             var year   = fileName.Substring  (c + 1, b - c - 1);
                                                             var month  = fileName.Substring  (b + 1, a - b - 1);

                                                             if (FromTimestamp is not null && DateTimeOffset.Parse($"{year}-{month}", null, DateTimeStyles.AssumeUniversal)              < FromTimestamp.Value)
                                                                 return false;

                                                             if (ToTimestamp   is not null && DateTimeOffset.Parse($"{year}-{month}", null, DateTimeStyles.AssumeUniversal).AddMonths(1) > ToTimestamp.  Value)
                                                                 return false;

                                                         }
                                                         break;

                                                     //CPOClient_GetServiceAuthorisationResponse_2023-08-03.log
                                                     case LogFileNamePatterns.Daily:
                                                         {

                                                             var a      = fileName.LastIndexOf('.');
                                                             var b      = fileName.LastIndexOf('-', a);
                                                             var c      = fileName.LastIndexOf('-', b);
                                                             var d      = fileName.LastIndexOf('_', c);

                                                             var year   = fileName.Substring  (d + 1, b - d - 1);
                                                             var month  = fileName.Substring  (c + 1, b - c - 1);
                                                             var day    = fileName.Substring  (b + 1, a - b - 1);

                                                             if (FromTimestamp is not null && DateTimeOffset.Parse($"{year}-{month}-{day}", null, DateTimeStyles.AssumeUniversal)            < FromTimestamp.Value)
                                                                 return false;

                                                             if (ToTimestamp   is not null && DateTimeOffset.Parse($"{year}-{month}-{day}", null, DateTimeStyles.AssumeUniversal).AddDays(1) > ToTimestamp.  Value)
                                                                 return false;

                                                         }
                                                         break;

                                                 }

                                             }
                                             catch (Exception e)
                                             {
                                                 DebugX.LogException(e);
                                                 return false;
                                             }

                                             return true;

                                         }).
                                         OrderByDescending(fileName => fileName).
                                         ToArray();

                var httpResponses  = new ConcurrentBag<HTTPResponse>();

                Parallel.ForEach(fileNames,
                                 new ParallelOptions() {
                                     MaxDegreeOfParallelism = MaxDegreeOfParallelism
                                 },
                                 fileName => {

                                     foreach (var httpResponse in LoadHTTPResponseLogfile_old(
                                                                      fileName,
                                                                      FromTimestamp,
                                                                      ToTimestamp,
                                                                      MaxDegreeOfParallelism,
                                                                      CancellationToken
                                                                  ))
                                     {
                                         httpResponses.Add(httpResponse);
                                     }

                                 });

                return httpResponses.OrderBy(httpResponse => httpResponse.Timestamp);

            }
            catch (Exception e)
            {
                DebugX.Log(e.Message);
            }

            return [];

        }

        #endregion


        #region (static) LoadHTTPResponseLogfile (Filename,               FromTimestamp = null, ToTimestamp = null, ...)

        public static IEnumerable<HTTPResponse> LoadHTTPResponseLogfile(String             Filename,
                                                                        DateTimeOffset?    FromTimestamp       = null,
                                                                        DateTimeOffset?    ToTimestamp         = null,
                                                                        CancellationToken  CancellationToken   = default)
        {

            var httpRresponses      = new List<HTTPResponse>();
            var httpRequestLines    = new List<String>();
            var httpResponseLines   = new List<String>();
            var copy                = "none";
            var relativelinenumber  = 0;
            var httpSource          = new HTTPSource(IPSocket.LocalhostV4(IPPort.HTTPS));
            var requestTimestamp    = Illias.Timestamp.Now;
            var responseTimestamp   = Illias.Timestamp.Now;

            try
            {

                foreach (var line in File.ReadLines(Filename))
                {

                    try
                    {

                        if (relativelinenumber == 1 && copy == "request")
                            httpSource          = line.Contains("->")
                                                      ? new HTTPSource(IPSocket.Parse(line[..(line.IndexOf("->") - 1)]))
                                                      : new HTTPSource(IPSocket.Parse(line));

                        else if (relativelinenumber == 2 && copy == "request")
                            requestTimestamp    = DateTimeOffset.Parse(line, null, DateTimeStyles.AssumeUniversal);

                        else if (relativelinenumber == 1 && copy == "response")
                            responseTimestamp   = DateTimeOffset.Parse(line, null, DateTimeStyles.AssumeUniversal);//.Substring(0, line.IndexOf(" ")));

                        else if (line == RequestMarker)//">>>>>>--Request----->>>>>>------>>>>>>------>>>>>>------>>>>>>------>>>>>>------")
                        {
                            copy                = "request";
                            relativelinenumber  = 0;
                        }

                        else if (line == ResponseMarker)// "<<<<<<--Response----<<<<<<------<<<<<<------<<<<<<------<<<<<<------<<<<<<------")
                        {
                            copy                = "response";
                            relativelinenumber  = 0;
                        }

                        else if (line == EndMarker)// "--------------------------------------------------------------------------------")
                        {

                            if ((FromTimestamp is null || responseTimestamp >= FromTimestamp.Value) &&
                                (ToTimestamp   is null || responseTimestamp <  ToTimestamp.  Value))
                            {

                                if (HTTPRequest. TryParse(Lines:               httpRequestLines.Skip(1),
                                                          Request:             out var parsedHTTPRequest,
                                                          Timestamp:           requestTimestamp,
                                                          HTTPSource:          httpSource,
                                                          LocalSocket:         null,
                                                          RemoteSocket:        null,
                                                          HTTPServer:          null,
                                                          EventTrackingId:     httpRequestLines[0] != ""
                                                                                   ? EventTracking_Id.Parse(httpRequestLines[0])
                                                                                   : null,
                                                          CancellationToken:   CancellationToken) &&

                                    HTTPResponse.TryParse(Text:                httpResponseLines,
                                                          HTTPResponse:        out var parsedHTTPResponse,
                                                          Timestamp:           responseTimestamp,
                                                          HTTPSource:          httpSource,
                                                          LocalSocket:         null,
                                                          RemoteSocket:        null,
                                                          Request:             parsedHTTPRequest,
                                                          EventTrackingId:     null,
                                                          Runtime:             null,
                                                          NumberOfRetries:     0,
                                                          CancellationToken:   CancellationToken) &&

                                    parsedHTTPResponse is not null)
                                {

                                    httpRresponses.Add(parsedHTTPResponse);

                                }

                                else
                                    DebugX.LogT("Could not parse reloaded HTTP request!");

                            }

                            copy               = "none";
                            httpRequestLines   = [];
                            httpResponseLines  = [];

                        }

                        else if (copy == "request")
                            httpRequestLines.Add(line);

                        else if (copy == "response")
                            httpResponseLines.Add(line);

                        relativelinenumber++;

                    }
                    catch (Exception e)
                    {
                        DebugX.LogT("Could not parse reloaded HTTP response: " + e.Message);
                    }

                }

            }
            catch (Exception e)
            {
                DebugX.LogException(e);
            }

            return httpRresponses.OrderBy(httpResponse => httpResponse.Timestamp);

        }

        #endregion

        #region (static) LoadHTTPResponseLogfiles(FilePath,  FilePattern, FromTimestamp = null, ToTimestamp = null, ...)

        public static IEnumerable<HTTPResponse> LoadHTTPResponseLogfiles(String             FilePath,
                                                                         String             FilePattern,
                                                                         DateTimeOffset?    FromTimestamp       = null,
                                                                         DateTimeOffset?    ToTimestamp         = null,
                                                                         SearchOption       SearchOption        = SearchOption.TopDirectoryOnly,
                                                                         CancellationToken  CancellationToken   = default)
        {

            var httpRresponses  = new ConcurrentBag<HTTPResponse>();

            Parallel.ForEach(
                Directory.EnumerateFiles(
                    FilePath,
                    FilePattern,
                    SearchOption
                ).
                OrderByDescending(file => file),
                new ParallelOptions() {
                    MaxDegreeOfParallelism = 1
                },
                filename =>
            {

                foreach (var httpResponse in LoadHTTPResponseLogfile(
                                                 filename,
                                                 FromTimestamp,
                                                 ToTimestamp,
                                                 CancellationToken
                                             ))
                {
                    httpRresponses.Add(httpResponse);
                }

            });

            return httpRresponses.OrderBy(httpResponse => httpResponse.Timestamp);

        }

        #endregion

        #region (static) LoadHTTPResponseLogfiles(FilePaths, FilePattern, FromTimestamp = null, ToTimestamp = null, ...)

        public static IEnumerable<HTTPResponse> LoadHTTPResponseLogfiles(IEnumerable<String>  FilePaths,
                                                                         String               FilePattern,
                                                                         DateTimeOffset?      FromTimestamp            = null,
                                                                         DateTimeOffset?      ToTimestamp              = null,
                                                                         SearchOption         SearchOption             = SearchOption.TopDirectoryOnly,
                                                                         LogFileNamePatterns  LogFileNamePattern       = LogFileNamePatterns.None,
                                                                         Int32                MaxDegreeOfParallelism   = 1,
                                                                         CancellationToken    CancellationToken        = default)
        {

            try
            {

                var fileNames      = FilePaths.
                                         SelectMany       (filePath => {

                                                               try
                                                               {
                                                                   return Directory.EnumerateFiles(
                                                                              filePath,
                                                                              FilePattern,
                                                                              SearchOption
                                                                          );
                                                               }
                                                               catch (Exception e) {
                                                                   DebugX.LogException(e);
                                                               }

                                                               return Array.Empty<String>();

                                                           }).
                                         Where            (fileName => {

                                             if (FromTimestamp is null && ToTimestamp is null)
                                                 return true;

                                             try
                                             {

                                                 switch (LogFileNamePattern)
                                                 {

                                                     //CPOClient_GetServiceAuthorisationResponse_2023-08.log
                                                     case LogFileNamePatterns.Monthly:
                                                         {

                                                             var a      = fileName.LastIndexOf('.');
                                                             var b      = fileName.LastIndexOf('-', a);
                                                             var c      = fileName.LastIndexOf('_', b);

                                                             var year   = fileName.Substring  (c + 1, b - c - 1);
                                                             var month  = fileName.Substring  (b + 1, a - b - 1);

                                                             if (FromTimestamp is not null && DateTimeOffset.Parse($"{year}-{month}", null, DateTimeStyles.AssumeUniversal)              < FromTimestamp.Value)
                                                                 return false;

                                                             if (ToTimestamp   is not null && DateTimeOffset.Parse($"{year}-{month}", null, DateTimeStyles.AssumeUniversal).AddMonths(1) > ToTimestamp.  Value)
                                                                 return false;

                                                         }
                                                         break;

                                                     //CPOClient_GetServiceAuthorisationResponse_2023-08-03.log
                                                     case LogFileNamePatterns.Daily:
                                                         {

                                                             var a      = fileName.LastIndexOf('.');
                                                             var b      = fileName.LastIndexOf('-', a);
                                                             var c      = fileName.LastIndexOf('-', b);
                                                             var d      = fileName.LastIndexOf('_', c);

                                                             var year   = fileName.Substring  (d + 1, b - d - 1);
                                                             var month  = fileName.Substring  (c + 1, b - c - 1);
                                                             var day    = fileName.Substring  (b + 1, a - b - 1);

                                                             if (FromTimestamp is not null && DateTimeOffset.Parse($"{year}-{month}-{day}", null, DateTimeStyles.AssumeUniversal)            < FromTimestamp.Value)
                                                                 return false;

                                                             if (ToTimestamp   is not null && DateTimeOffset.Parse($"{year}-{month}-{day}", null, DateTimeStyles.AssumeUniversal).AddDays(1) > ToTimestamp.  Value)
                                                                 return false;

                                                         }
                                                         break;

                                                 }

                                             }
                                             catch (Exception e)
                                             {
                                                 DebugX.LogException(e);
                                                 return false;
                                             }

                                             return true;

                                         }).
                                         OrderByDescending(fileName => fileName).
                                         ToArray();

                var httpResponses  = new ConcurrentBag<HTTPResponse>();

                Parallel.ForEach(fileNames,
                                 new ParallelOptions() {
                                     MaxDegreeOfParallelism = MaxDegreeOfParallelism
                                 },
                                 fileName => {

                                     foreach (var httpResponse in LoadHTTPResponseLogfile_old(
                                                                      fileName,
                                                                      FromTimestamp,
                                                                      ToTimestamp,
                                                                      MaxDegreeOfParallelism,
                                                                      CancellationToken
                                                                  ))
                                     {
                                         httpResponses.Add(httpResponse);
                                     }

                                 });

                return httpResponses.OrderBy(httpResponse => httpResponse.Timestamp);

            }
            catch (Exception e)
            {
                DebugX.Log(e.Message);
            }

            return Array.Empty<HTTPResponse>();

        }

        #endregion


        #region (static) OK                (Request, Configurator = null)

        /// <summary>
        /// Create a new 200-OK HTTP response and apply the given delegate.
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="Configurator">A delegate to configure the HTTP response.</param>
        public static Builder OK(HTTPRequest      Request,
                                 Action<Builder>?  Configurator = null)

            => Builder.OK(Request, Configurator);


        /// <summary>
        /// Create a new 200-OK HTTP response and apply the given delegate.
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="Configurator">A delegate to configure the HTTP response.</param>
        public static Builder OK(HTTPRequest             Request,
                                 Func<Builder, Builder>  Configurator)

            => Builder.OK(Request, Configurator);

        #endregion

        #region (static) BadRequest        (Request, Configurator = null, CloseConnection = null)

        /// <summary>
        /// Create a new 400-BadRequest HTTP response and apply the given delegate.
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="Configurator">A delegate to configure the HTTP response.</param>
        /// <param name="CloseConnection">Whether to close to connection (default: true)</param>
        public static Builder BadRequest(HTTPRequest       Request,
                                         Action<Builder>?  Configurator      = null,
                                         Boolean?          CloseConnection   = null)

            => Builder.BadRequest(
                   Request,
                   Configurator,
                   CloseConnection
               );


        /// <summary>
        /// Create a new 400-BadRequest HTTP response and apply the given delegate.
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="Configurator">A delegate to configure the HTTP response.</param>
        /// <param name="CloseConnection">Whether to close to connection (default: true)</param>
        public static Builder BadRequest(HTTPRequest             Request,
                                         Func<Builder, Builder>  Configurator,
                                         Boolean?                CloseConnection   = null)

            => Builder.BadRequest(
                   Request,
                   Configurator,
                   CloseConnection
               );

        #endregion

        #region (static) ServiceUnavailable(Request, Configurator = null)

        /// <summary>
        /// Create a new 503-ServiceUnavailable HTTP response and apply the given delegate.
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="Configurator">A delegate to configure the HTTP response.</param>
        public static Builder ServiceUnavailable(HTTPRequest      Request,
                                                 Action<Builder>?  Configurator = null)

            => Builder.ServiceUnavailable(Request, Configurator);


        /// <summary>
        /// Create a new 503-ServiceUnavailable HTTP response and apply the given delegate.
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="Configurator">A delegate to configure the HTTP response.</param>
        public static Builder ServiceUnavailable(HTTPRequest             Request,
                                                 Func<Builder, Builder>  Configurator)

            => Builder.ServiceUnavailable(Request, Configurator);

        #endregion

        #region (static) FailedDependency  (Request, Configurator = null)

        /// <summary>
        /// Create a new 424-FailedDependency HTTP response and apply the given delegate.
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="Configurator">A delegate to configure the HTTP response.</param>
        public static Builder FailedDependency(HTTPRequest      Request,
                                               Action<Builder>?  Configurator  = null)

            => Builder.ServiceUnavailable(Request, Configurator);

        /// <summary>
        /// Create a new 424-FailedDependency HTTP response and apply the given delegate.
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="Configurator">A delegate to configure the HTTP response.</param>
        public static Builder FailedDependency(HTTPRequest             Request,
                                               Func<Builder, Builder>  Configurator)

            => Builder.ServiceUnavailable(Request, Configurator);

        #endregion

        #region (static) GatewayTimeout    (Request, Configurator = null)

        /// <summary>
        /// Create a new 504-GatewayTimeout HTTP response and apply the given delegate.
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="Configurator">A delegate to configure the HTTP response.</param>
        public static Builder GatewayTimeout(HTTPRequest      Request,
                                             Action<Builder>?  Configurator = null)

            => Builder.GatewayTimeout(Request, Configurator);


        /// <summary>
        /// Create a new 504-GatewayTimeout HTTP response and apply the given delegate.
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="Configurator">A delegate to configure the HTTP response.</param>
        public static Builder GatewayTimeout(HTTPRequest             Request,
                                             Func<Builder, Builder>  Configurator)

            => Builder.GatewayTimeout(Request, Configurator);

        #endregion

        #region (static) ClientError       (Request, Configurator = null)

        /// <summary>
        /// Create a new 0-ClientError HTTP response and apply the given delegate.
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="Configurator">A delegate to configure the HTTP response.</param>
        public static Builder ClientError(HTTPRequest      Request,
                                          Action<Builder>?  Configurator = null)

            => Builder.ClientError(Request, Configurator);

        /// <summary>
        /// Create a new 0-ClientError HTTP response and apply the given delegate.
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="Configurator">A delegate to configure the HTTP response.</param>
        public static Builder ClientError(HTTPRequest             Request,
                                          Func<Builder, Builder>  Configurator)

            => Builder.ClientError(Request, Configurator);

        #endregion



        public async Task<IEnumerable<(String, String)>>

            ReadAllChunks(Action<HTTPResponseChunk>  OnChunkReceived,
                          CancellationToken          CancellationToken   = default)

        {

            if (HTTPBodyStream is ChunkedTransferEncodingStream chunkedStream)
            {
                var trailers = await chunkedStream.ReadAllChunks(
                                         (timestamp, elapsed, counter, data) => OnChunkReceived(new HTTPResponseChunk(this, timestamp, elapsed, counter, data)),
                                         CancellationToken
                                     );

                SetTrailingHeaders(trailers);
                ChunkExtensions = chunkedStream.ChunkExtensions;

                return trailers;
            }

            return [];

        }

        public JObject ToJSON()
        {

            var json = JSONObject.Create();

            return json;

        }


        #region (internal) EnsurePrivateCacheControl()

        /// <summary>
        /// Enforce Section 6.4 of the TOTP HTTP Authentication specification on this
        /// response: ensures <c>Cache-Control</c> contains unqualified <c>private</c>
        /// or <c>no-store</c>, strips any <c>public</c> directive, and updates both
        /// the parsed header fields and <see cref="AHTTPPDU.RawHTTPHeader"/>.
        /// </summary>
        internal void EnsurePrivateCacheControl()
        {

            var current  = CacheControl;
            var ensured  = HTTPAuthenticator.EnsurePrivateCacheControl(current);

            var lines    = RawHTTPHeader.TrimEnd('\r', '\n').Split(["\r\n", "\n"], StringSplitOptions.None);
            var ccCount  = 0;

            for (var i = 1; i < lines.Length; i++)
            {
                if (lines[i].StartsWith("Cache-Control:", StringComparison.OrdinalIgnoreCase))
                    ccCount++;
            }

            if (ccCount == 1 && String.Equals(current, ensured, StringComparison.Ordinal))
                return;

            SetHeaderField(HTTPHeaderField.CacheControl, ensured);

            var updatedLines = new List<String>(lines.Length + 1);
            var replaced     = false;

            for (var i = 0; i < lines.Length; i++)
            {

                if (i > 0 && lines[i].StartsWith("Cache-Control:", StringComparison.OrdinalIgnoreCase))
                {
                    if (!replaced)
                    {
                        updatedLines.Add($"Cache-Control: {ensured}");
                        replaced = true;
                    }
                    continue;
                }

                updatedLines.Add(lines[i]);

            }

            if (!replaced)
                updatedLines.Add($"Cache-Control: {ensured}");

            RawHTTPHeader = String.Join("\r\n", updatedLines);

        }

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Returns a text representation of this object.
        /// </summary>
        /// <returns>A string representation of this object.</returns>
        public override String ToString()
            => EntirePDU;

        #endregion


    }

    #endregion

    #region HTTPResponse<TContent>

    /// <summary>
    /// A helper class to transport HTTP data and its metadata.
    /// </summary>
    /// <typeparam name="TContent">The type of the parsed data.</typeparam>
    public class HTTPResponse<TContent> : HTTPResponse
    {

        #region Data

        private readonly Boolean isFault;

        #endregion

        #region Properties

        /// <summary>
        /// The parsed content.
        /// </summary>
        public TContent?   Content      { get; }

        /// <summary>
        /// An exception during parsing.
        /// </summary>
        public Exception?  Exception    { get; }

        /// <summary>
        /// An error during parsing.
        /// </summary>
        public Boolean     HasErrors
            => Exception is not null && !isFault;

        #endregion

        #region Constructor(s)

        #region (private) HTTPResponse(Response, Content, IsFault = false, NumberOfTransmissionRetries = 0, Exception = null)

        private HTTPResponse(HTTPResponse  Response,
                             TContent?     Content,
                             Boolean?      IsFault     = false,
                             Exception?    Exception   = null)

            : base(Response)

        {

            this.Content    = Content;
            this.isFault    = IsFault ?? false;
            this.Exception  = Exception;

        }

        #endregion

        #region HTTPResponse(Response, Content)

        public HTTPResponse(HTTPResponse  Response,
                            TContent      Content)

            : this(Response,
                   Content,
                   null,
                   null)

        { }

        #endregion

        #region HTTPResponse(Response, IsFault)

        public HTTPResponse(HTTPResponse  Response,
                            Boolean       IsFault)

            : this(Response,
                   default,
                   IsFault)

        { }

        #endregion

        #region HTTPResponse(Response, Exception)

        public HTTPResponse(HTTPResponse  Response,
                            Exception     Exception)

            : this(Response,
                   default,
                   true,
                   Exception)

        { }

        #endregion


        #region (private) HTTPResponse(Content, Exception)

        private HTTPResponse(TContent   Content,
                             Exception  Exception)

            : base(NoResponse(HTTPStatusCode.ClientError))

        {

            this.Content    = Content;
            this.isFault    = true;
            this.Exception  = Exception;

        }

        #endregion


        #region HTTPResponse(Request, Content)

        private HTTPResponse(HTTPRequest  Request,
                             TContent     Content)

            : this(Builder.OK(Request),
                   Content,
                   false)

        { }

        #endregion

        #region HTTPResponse(Request, Exception)

        public HTTPResponse(HTTPRequest  Request,
                            Exception    Exception)

            : this(new Builder(Request) {
                       HTTPStatusCode = HTTPStatusCode.BadRequest
                   },
                   default,
                   true,
                   Exception)

        { }

        #endregion

        #endregion


        #region (private static) NoResponse(HTTPStatusCode)

        /// <summary>
        /// A stand-in for the received HTTP response the content and error
        /// factories below do not have: the base class must copy one.
        /// </summary>
        /// <param name="HTTPStatusCode">The HTTP status code of the stand-in.</param>
        private static HTTPResponse NoResponse(HTTPStatusCode HTTPStatusCode)

            => new Builder(
                   Illias.Timestamp.Now,
                   EventTracking_Id.New,
                   TimeSpan.Zero,

                   new HTTPSource(),
                   IPSocket.Zero,
                   IPSocket.Zero,
                   ConnectionType.Close,

                   HTTPStatusCode
               );

        #endregion


        #region ConvertContent<TResult>(ContentConverter)

        /// <summary>
        /// Convert the content of the HTTP response body via the given
        /// content converter delegate.
        /// </summary>
        /// <typeparam name="TResult">The type of the converted HTTP response body content.</typeparam>
        /// <param name="ContentConverter">A delegate to convert the given HTTP response content.</param>
        public HTTPResponse<TResult> ConvertContent<TResult>(Func<TContent?, TResult> ContentConverter)
        {

            if (ContentConverter is null)
                throw new ArgumentNullException(nameof(ContentConverter),  "The given content converter delegate must not be null!");

            return new HTTPResponse<TResult>(
                       this,
                       ContentConverter(this.Content)
                   );

        }

        #endregion

        #region ConvertContent<TResult>(ContentConverter, OnException = null)

        /// <summary>
        /// Convert the content of the HTTP response body via the given
        /// content converter delegate.
        /// </summary>
        /// <typeparam name="TResult">The type of the converted HTTP response body content.</typeparam>
        /// <param name="ContentConverter">A delegate to convert the given HTTP response content.</param>
        /// <param name="OnException">A delegate to call whenever an exception during the conversion occures.</param>
        public HTTPResponse<TResult> ConvertContent<TResult>(Func<TContent?, OnExceptionDelegate?, TResult>  ContentConverter,
                                                             OnExceptionDelegate?                            OnException   = null)
        {

            if (ContentConverter is null)
                throw new ArgumentNullException(nameof(ContentConverter), "The given content converter delegate must not be null!");

            return new HTTPResponse<TResult>(
                       this,
                       ContentConverter(
                           this.Content,
                           OnException
                       )
                   );

        }

        #endregion


        #region ConvertContent<TRequest, TResult>(Request, ContentConverter)

        /// <summary>
        /// Convert the content of the HTTP response body via the given
        /// content converter delegate.
        /// </summary>
        /// <typeparam name="TRequest">The type of the converted HTTP request body content.</typeparam>
        /// <typeparam name="TResult">The type of the converted HTTP response body content.</typeparam>
        /// <param name="Request">The request leading to this response.</param>
        /// <param name="ContentConverter">A delegate to convert the given HTTP response content.</param>
        public HTTPResponse<TResult> ConvertContent<TRequest, TResult>(TRequest                            Request,
                                                                       Func<TRequest, TContent?, TResult>  ContentConverter)
        {

            if (ContentConverter is null)
                throw new ArgumentNullException(nameof(ContentConverter), "The given content converter delegate must not be null!");

            return new HTTPResponse<TResult>(
                       this,
                       ContentConverter(
                           Request,
                           this.Content
                       )
                   );

        }

        #endregion

        #region ConvertContent<TRequest, TResult>(Request, ContentConverter, OnException = null)

        /// <summary>
        /// Convert the content of the HTTP response body via the given
        /// content converter delegate.
        /// </summary>
        /// <typeparam name="TRequest">The type of the converted HTTP request body content.</typeparam>
        /// <typeparam name="TResult">The type of the converted HTTP response body content.</typeparam>
        /// <param name="Request">The request leading to this response.</param>
        /// <param name="ContentConverter">A delegate to convert the given HTTP response content.</param>
        /// <param name="OnException">A delegate to call whenever an exception during the conversion occures.</param>
        public HTTPResponse<TResult> ConvertContent<TRequest, TResult>(TRequest                                                  Request,
                                                                       Func<TRequest, TContent?, OnExceptionDelegate?, TResult>  ContentConverter,
                                                                       OnExceptionDelegate?                                      OnException   = null)
        {

            if (ContentConverter is null)
                throw new ArgumentNullException(nameof(ContentConverter), "The given content converter delegate must not be null!");

            return new HTTPResponse<TResult>(
                       this,
                       ContentConverter(
                           Request,
                           this.Content,
                           OnException
                       )
                   );

        }

        #endregion

        #region ConvertContent<TRequest, TResult>(Request, ContentConverter, OnException = null)

        /// <summary>
        /// Convert the content of the HTTP response body via the given
        /// content converter delegate.
        /// </summary>
        /// <typeparam name="TRequest">The type of the converted HTTP request body content.</typeparam>
        /// <typeparam name="TResult">The type of the converted HTTP response body content.</typeparam>
        /// <param name="Request">The request leading to this response.</param>
        /// <param name="ContentConverter">A delegate to convert the given HTTP response content.</param>
        /// <param name="OnException">A delegate to call whenever an exception during the conversion occures.</param>
        public HTTPResponse<TResult> ConvertContent<TRequest, TResult>(TRequest                                                                Request,
                                                                       Func<TRequest, TContent?, HTTPResponse, OnExceptionDelegate?, TResult>  ContentConverter,
                                                                       OnExceptionDelegate?                                                    OnException   = null)
        {

            if (ContentConverter is null)
                throw new ArgumentNullException(nameof(ContentConverter), "The given content converter delegate must not be null!");

            return new HTTPResponse<TResult>(
                       this,
                       ContentConverter(
                           Request,
                           Content,
                           this,
                           OnException
                       )
                   );

        }

        #endregion



        public static HTTPResponse<TContent> OK(HTTPRequest  HTTPRequest,
                                                TContent     Content)

            => new (HTTPRequest,
                    Content);

        public static HTTPResponse<TContent> OK(TContent Content)

            => new (NoResponse(HTTPStatusCode.OK),
                    Content,
                    null,
                    null);

        public static HTTPResponse<TContent> FromError(HTTPResponse  Response,
                                                       TContent?     Content = default)

            => new (Response,
                    Content,
                    IsFault: true);

        public static HTTPResponse<TContent> FromClientError(TContent Content)

            => new (NoResponse(HTTPStatusCode.ClientError),
                    Content,
                    IsFault: true);

        public static HTTPResponse<TContent> FromException(HTTPResponse  Response,
                                                           Exception     Exception)

            => new (Response,
                    default,
                    IsFault: true,
                    Exception);

        public static HTTPResponse<TContent> ExceptionThrown(TContent   Content,
                                                             Exception  Exception)

            => new (Content,
                    Exception);


        #region (static) GatewayTimeout

        public static HTTPResponse<TContent> GatewayTimeout(HTTPRequest  HTTPRequest, TContent Content)

            => new (new Builder(HTTPRequest) {
                        HTTPStatusCode = HTTPStatusCode.GatewayTimeout
                    },
                    Content);

        #endregion


    }

    #endregion

}
