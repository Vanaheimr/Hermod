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

using System.Xml.Linq;
using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using Newtonsoft.Json.Linq;

using System.Globalization;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.TOTP;
using org.GraphDefined.Vanaheimr.Hermod.TCP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP
{

    /// <summary>
    /// Extension methods for HTTP requests.
    /// </summary>
    public static class HTTPRequestExtensions
    {

        #region GetRequestBodyAsUTF8String   (this Request, ExpectedContentType, AllowEmptyHTTPBody = false)

        /// <summary>
        /// Return the HTTP request body as an UTF8 string.
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="ExpectedContentType">The expected HTTP request content type.</param>
        /// <param name="AllowEmptyHTTPBody">Allow the HTTP request body to be empty!</param>
        public static HTTPResult<String> GetRequestBodyAsUTF8String(this HTTPRequest  Request,
                                                                    HTTPContentType   ExpectedContentType,
                                                                    Boolean           AllowEmptyHTTPBody   = false)
        {

            if (Request.ContentType is null ||
                Request.ContentType != ExpectedContentType)
            {
                return new HTTPResult<String>(Request, HTTPStatusCode.BadRequest);
            }

            if (!AllowEmptyHTTPBody)
            {

                if (Request.ContentLength == 0)
                    return new HTTPResult<String>(Request, HTTPStatusCode.BadRequest);

                if (!Request.TryReadHTTPBodyStream())
                    return new HTTPResult<String>(Request, HTTPStatusCode.BadRequest);

                if (Request.HTTPBody is null || Request.HTTPBody.Length == 0)
                    return new HTTPResult<String>(Request, HTTPStatusCode.BadRequest);

            }

            var requestBodyString = Request.HTTPBody?.ToUTF8String().Trim() ?? String.Empty;

            return requestBodyString.IsNullOrEmpty()
                       ? AllowEmptyHTTPBody
                             ? new HTTPResult<String>(Result:  String.Empty)
                             : new HTTPResult<String>(Request, HTTPStatusCode.BadRequest)
                       : new HTTPResult<String>(Result: requestBodyString);

        }

        #endregion

        #region TryParseUTF8StringRequestBody(this Request, ExpectedContentType, out Text, out HTTPResponse, AllowEmptyHTTPBody = false)

        /// <summary>
        /// Return the HTTP request body as an UTF8 string.
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="ExpectedContentType">The expected HTTP request content type.</param>
        /// <param name="Text">The HTTP request body as an UTF8 string.</param>
        /// <param name="HTTPResponse">An HTTP error response.</param>
        /// <param name="AllowEmptyHTTPBody">Allow the HTTP request body to be empty!</param>
        public static Boolean TryParseUTF8StringRequestBody(this HTTPRequest                        Request,
                                                            HTTPContentType                         ExpectedContentType,
                                                            [NotNullWhen(true)]  out String?        Text,
                                                            [NotNullWhen(false)] out HTTPResponse?  HTTPResponse,
                                                            Boolean                                 AllowEmptyHTTPBody   = false)
        {

            #region AllowEmptyHTTPBody

            Text          = null;
            HTTPResponse  = null;

            if (Request.ContentLength == 0 && AllowEmptyHTTPBody)
            {
                HTTPResponse = HTTPResponse.OK(Request);
                return false;
            }

            #endregion

            #region Get text body

            var requestBodyString = Request.GetRequestBodyAsUTF8String(ExpectedContentType,
                                                                       AllowEmptyHTTPBody);

            if (requestBodyString.HasErrors)
            {
                HTTPResponse = requestBodyString.Error;
                return false;
            }

            #endregion

            Text = requestBodyString.Data;

            return true;

        }

        #endregion


        #region TryParseUTF8StringRequestBody(this Request, out Text,                      out HTTPResponseBuilder, AllowEmptyHTTPBody = false)

        /// <summary>
        /// Return the HTTP request body as JSON object.
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="Text">The HTTP request body as a string.</param>
        /// <param name="HTTPResponseBuilder">An HTTP error response builder.</param>
        /// <param name="AllowEmptyHTTPBody">Allow the HTTP request body to be empty!</param>
        public static Boolean TryParseUTF8StringRequestBody(this HTTPRequest                                Request,
                                                            [NotNullWhen(true)]  out String?                Text,
                                                            [NotNullWhen(false)] out HTTPResponse.Builder?  HTTPResponseBuilder,
                                                            Boolean                                         AllowEmptyHTTPBody   = false)
        {

            #region AllowEmptyHTTPBody

            Text                 = String.Empty;
            HTTPResponseBuilder  = null;

            if (Request.ContentLength == 0 && AllowEmptyHTTPBody)
            {
                HTTPResponseBuilder = HTTPResponse.OK(Request);
                return false;
            }

            #endregion

            #region Get text body

            var requestBodyString = Request.GetRequestBodyAsUTF8String(HTTPContentType.Text.PLAIN,
                                                                       AllowEmptyHTTPBody);

            if (requestBodyString.HasErrors)
            {
                HTTPResponseBuilder = requestBodyString.Error;
                return false;
            }

            #endregion

            Text = requestBodyString.Data;

            return true;

        }

        #endregion

        #region TryParseJSONRequestBody      (this Request, out JSONArray, out JSONObject, out HTTPResponseBuilder, AllowEmptyHTTPBody = false, JSONLDContext = null)

        /// <summary>
        /// Return the HTTP request body as JSON array or object.
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="JSONArray">The HTTP request body as a JSON array.</param>
        /// <param name="JSONObject">The HTTP request body as a JSON object.</param>
        /// <param name="HTTPResponseBuilder">An HTTP error response builder.</param>
        /// <param name="AllowEmptyHTTPBody">Allow the HTTP request body to be empty!</param>
        /// <param name="JSONLDContext">An optional JSON-LD context for HTTP error responses.</param>
        public static Boolean TryParseJSONRequestBody(this HTTPRequest          Request,
                                                      out JArray?               JSONArray,
                                                      out JObject?              JSONObject,
                                                      ref HTTPResponse.Builder  HTTPResponseBuilder,
                                                      Boolean                   AllowEmptyHTTPBody   = false,
                                                      String?                   JSONLDContext        = null)
        {

            #region Allow empty HTTP body?

            JSONArray   = null;
            JSONObject  = null;

            if (Request.ContentLength == 0 && AllowEmptyHTTPBody)
                return true;

            #endregion

            #region Get text body

            var httpResult = Request.GetRequestBodyAsUTF8String(HTTPContentType.Application.JSON_UTF8,
                                                                AllowEmptyHTTPBody);

            if (httpResult.HasErrors    ||
                httpResult.Data is null ||
                httpResult.Data.IsNullOrEmpty())
            {
                return false;
            }

            #endregion

            #region Try to parse the JSON array or object

            try
            {

                var json = httpResult.Data.Trim();

                if (json.StartsWith('['))
                    JSONArray  = JArray. Parse(json);
                else
                    JSONObject = JObject.Parse(json);

            }
            catch (Exception e)
            {

                HTTPResponseBuilder.Content = Illias.JSONObject.Create(

                                                  JSONLDContext.IsNotNullOrEmpty()
                                                      ? new JProperty("context",      JSONLDContext?.ToString())
                                                      : null,

                                                        new JProperty("description",  "Invalid JSON in request body!"),
                                                        new JProperty("exception",    e.Message),
                                                        new JProperty("source",       httpResult.Data)

                                              ).ToUTF8Bytes();

                return false;

            }

            return true;

            #endregion

        }

        #endregion

        #region TryParseJSONArrayRequestBody (this Request, out JSONArray,                 out HTTPResponseBuilder, AllowEmptyHTTPBody = false, JSONLDContext = null)

        /// <summary>
        /// Return the HTTP request body as JSON array.
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="JSONArray">The HTTP request body as a JSON array.</param>
        /// <param name="HTTPResponseBuilder">An HTTP error response builder.</param>
        /// <param name="AllowEmptyHTTPBody">Allow the HTTP request body to be empty!</param>
        /// <param name="JSONLDContext">An optional JSON-LD context for HTTP error responses.</param>
        public static Boolean TryParseJSONArrayRequestBody(this HTTPRequest                                Request,
                                                           [NotNullWhen(true)]  out JArray?                JSONArray,
                                                           [NotNullWhen(false)] out HTTPResponse.Builder?  HTTPResponseBuilder,
                                                           Boolean                                         AllowEmptyHTTPBody   = false,
                                                           String?                                         JSONLDContext        = null)
        {

            #region Allow empty HTTP body?

            JSONArray            = null;
            HTTPResponseBuilder  = null;

            if (Request.ContentLength == 0 && AllowEmptyHTTPBody)
            {
                HTTPResponseBuilder = HTTPResponse.OK(Request);
                return false;
            }

            #endregion

            #region Get text body

            var httpResult = Request.GetRequestBodyAsUTF8String(HTTPContentType.Application.JSON_UTF8,
                                                                AllowEmptyHTTPBody);

            if (httpResult.HasErrors)
            {
                HTTPResponseBuilder = httpResult.Error;
                return false;
            }

            if (httpResult.Data.IsNullOrEmpty())
            {
                HTTPResponseBuilder = HTTPResponse.OK(Request);
                return false;
            }

            var json = httpResult.Data.Trim();

            #endregion

            #region Try to parse the JSON array

            try
            {

                JSONArray = JArray.Parse(json);

            }
            catch (Exception e)
            {

                HTTPResponseBuilder = new HTTPResponse.Builder(Request) {
                    HTTPStatusCode  = HTTPStatusCode.BadRequest,
                    ContentType     = HTTPContentType.Application.JSON_UTF8,
                    Content         = JSONObject.Create(
                                          JSONLDContext.IsNotNullOrEmpty()
                                              ? new JProperty("context",  JSONLDContext?.ToString())
                                              : null,
                                          new JProperty("description",  "Invalid JSON array in request body!"),
                                          new JProperty("exception",    e.Message)
                                      ).ToUTF8Bytes()
                };

                return false;

            }

            return true;

            #endregion

        }

        #endregion

        #region TryParseJSONObjectRequestBody(this Request,                out JSONObject, out HTTPResponseBuilder, AllowEmptyHTTPBody = false, JSONLDContext = null)

        /// <summary>
        /// Return the HTTP request body as JSON object.
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="JSONObject">The HTTP request body as a JSON object.</param>
        /// <param name="HTTPResponseBuilder">An HTTP error response builder.</param>
        /// <param name="AllowEmptyHTTPBody">Allow the HTTP request body to be empty!</param>
        /// <param name="JSONLDContext">An optional JSON-LD context for HTTP error responses.</param>
        public static Boolean TryParseJSONObjectRequestBody(this HTTPRequest                                Request,
                                                            [NotNullWhen(true)]  out JObject?               JSONObject,
                                                            [NotNullWhen(false)] out HTTPResponse.Builder?  HTTPResponseBuilder,
                                                            Boolean                                         AllowEmptyHTTPBody   = false,
                                                            String?                                         JSONLDContext        = null)
        {

            #region Allow empty HTTP body?

            JSONObject           = null;
            HTTPResponseBuilder  = null;

            if (Request.ContentLength == 0 && AllowEmptyHTTPBody)
            {
                HTTPResponseBuilder = HTTPResponse.OK(Request);
                return false;
            }

            #endregion

            #region Get text body

            var httpResult = Request.GetRequestBodyAsUTF8String(HTTPContentType.Application.JSON_UTF8,
                                                                AllowEmptyHTTPBody);

            if (httpResult.HasErrors)
            {
                HTTPResponseBuilder = httpResult.Error;
                return false;
            }

            if (httpResult.Data.IsNullOrEmpty())
            {
                HTTPResponseBuilder = HTTPResponse.OK(Request);
                return false;
            }

            var text = httpResult.Data.Trim();

            #endregion

            #region Try to parse the JSON object

            try
            {

                JSONObject = JObject.Parse(text);

            }
            catch (Exception e)
            {

                HTTPResponseBuilder  = new HTTPResponse.Builder(Request) {
                    HTTPStatusCode  = HTTPStatusCode.BadRequest,
                    ContentType     = HTTPContentType.Application.JSON_UTF8,
                    Content         = Illias.JSONObject.Create(
                                          JSONLDContext.IsNotNullOrEmpty()
                                              ? new JProperty("context",  JSONLDContext?.ToString())
                                              : null,
                                          new JProperty("description",  "Invalid JSON object in request body!"),
                                          new JProperty("exception",    e.Message),
                                          new JProperty("source",       httpResult.Data)
                                      ).ToUTF8Bytes()
                };

                return false;

            }

            return true;

            #endregion

        }


        /// <summary>
        /// Return the HTTP request body as JSON object.
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="JSONObject">The HTTP request body as a JSON object.</param>
        /// <param name="HTTPResponseBuilder">An HTTP error response builder.</param>
        /// <param name="AllowEmptyHTTPBody">Allow the HTTP request body to be empty!</param>
        /// <param name="JSONLDContext">An optional JSON-LD context for HTTP error responses.</param>
        public static Boolean TryParseJSONObjectRequestBody2(this HTTPRequest          Request,
                                                             out JObject               JSONObject,
                                                             ref HTTPResponse.Builder  HTTPResponseBuilder,
                                                             Boolean                   AllowEmptyHTTPBody   = false,
                                                             String?                   JSONLDContext        = null)
        {

            #region Allow empty HTTP body?

            if (Request.ContentLength == 0 && AllowEmptyHTTPBody)
            {
                JSONObject = [];
                return false;
            }

            #endregion

            #region Get text body

            var httpResult = Request.GetRequestBodyAsUTF8String(HTTPContentType.Application.JSON_UTF8,
                                                                AllowEmptyHTTPBody);

            if (httpResult.HasErrors    ||
                httpResult.Data is null ||
                httpResult.Data.IsNullOrEmpty())
            {
                JSONObject = [];
                return false;
            }

            #endregion

            #region Try to parse the JSON object

            try
            {

                JSONObject = JObject.Parse(httpResult.Data.Trim());

            }
            catch (Exception e)
            {

                HTTPResponseBuilder.Content = Illias.JSONObject.Create(

                                                  JSONLDContext.IsNotNullOrEmpty()
                                                      ? new JProperty("context",      JSONLDContext?.ToString())
                                                      : null,

                                                        new JProperty("description",  "Invalid JSON object in request body!"),
                                                        new JProperty("exception",    e.Message),
                                                        new JProperty("source",       httpResult.Data)

                                              ).ToUTF8Bytes();

                JSONObject = [];
                return false;

            }

            #endregion

            return true;

        }


        #endregion


        #region ParseXMLRequestBody(this Request, ContentType = null)

        public static HTTPResult<XDocument> ParseXMLRequestBody(this HTTPRequest  Request,
                                                                HTTPContentType?  ContentType   = null)
        {

            var requestBodyString = Request.GetRequestBodyAsUTF8String(ContentType ?? HTTPContentType.Text.XML_UTF8);
            if (requestBodyString.HasErrors)
                return new HTTPResult<XDocument>(
                           requestBodyString.Error
                       );

            try
            {

                return new HTTPResult<XDocument>(
                           XDocument.Parse(requestBodyString.Data)
                       );

            }
            catch (Exception e)
            {
                return new HTTPResult<XDocument>(
                           Request,
                           HTTPStatusCode.BadRequest,
                           e.Message
                       );
            }

        }

        #endregion

        #region TryParseXMLRequestBody(this Request, out XMLDocument, out HTTPResponseBuilder, ContentType = null, AllowEmptyHTTPBody = false)

        public static Boolean TryParseXMLRequestBody(this HTTPRequest                                Request,
                                                     [NotNullWhen(true)]  out XDocument?             XMLDocument,
                                                     [NotNullWhen(false)] out HTTPResponse.Builder?  HTTPResponseBuilder,
                                                     HTTPContentType?                                ContentType          = null,
                                                     Boolean                                         AllowEmptyHTTPBody   = false)
        {

            #region Allow empty HTTP body?

            XMLDocument          = null;
            HTTPResponseBuilder  = null;

            if (Request.ContentLength == 0 && AllowEmptyHTTPBody)
            {
                HTTPResponseBuilder = HTTPResponse.OK(Request);
                return false;
            }

            #endregion

            #region Get text body

            var httpResult = Request.GetRequestBodyAsUTF8String(ContentType ?? HTTPContentType.Application.XML_UTF8,
                                                                AllowEmptyHTTPBody);

            if (httpResult.HasErrors)
            {
                HTTPResponseBuilder = httpResult.Error;
                return false;
            }

            if (httpResult.Data.IsNullOrEmpty())
            {
                HTTPResponseBuilder = HTTPResponse.OK(Request);
                return false;
            }

            var text = httpResult.Data.Trim();

            #endregion

            #region Try to parse the XML document

            try
            {

                XMLDocument = XDocument.Parse(text);

            }
            catch (Exception e)
            {

                HTTPResponseBuilder = new HTTPResponse.Builder(Request) {
                    HTTPStatusCode  = HTTPStatusCode.BadRequest,
                    ContentType     = HTTPContentType.Application.JSON_UTF8,
                    Content         = JSONObject.Create(
                                          new JProperty("description",  "Invalid JSON object in request body!"),
                                          new JProperty("exception",    e.Message),
                                          new JProperty("source",       httpResult.Data)
                                      ).ToUTF8Bytes()
                };

                return false;

            }

            return true;

            #endregion

        }

        #endregion


        #region TryParseMultipartFormDataRequestBody(this Request, out FormData, out Response, MaxParts = ..., MaxPartHeaderSize = ...)

        /// <summary>
        /// Read the request's content as multipart/form-data (RFC 7578), the
        /// boundary taken from its Content-Type, and with any content coding it
        /// declares undone first (RFC 9110, Section 8.4). A request of another
        /// media type, or in a content coding this stack cannot undo, is
        /// answered 415 (RFC 9110, Section 15.5.16); one without a boundary, one
        /// whose coded content does not decode, and one whose content is not a
        /// well-formed body, 400.
        /// </summary>
        /// <param name="Request">The request.</param>
        /// <param name="FormData">The form data.</param>
        /// <param name="Response">The response to send instead, when there is none.</param>
        /// <param name="MaxParts">The number of parts read before the content is refused.</param>
        /// <param name="MaxPartHeaderSize">The size of a part's header section, in octets, before the content is refused.</param>
        public static Boolean TryParseMultipartFormDataRequestBody(this HTTPRequest                                Request,
                                                                   [NotNullWhen(true)]  out HTTPMultipartFormData?  FormData,
                                                                   [NotNullWhen(false)] out HTTPResponse?           Response,
                                                                   Int32                                           MaxParts            = HTTPMultipartFormData.DefaultMaxParts,
                                                                   Int32                                           MaxPartHeaderSize   = HTTPMultipartFormData.DefaultMaxPartHeaderSize)
        {

            FormData = null;

            if (Request.ContentType != HTTPContentType.Multipart.FORMDATA)
            {
                Response = new HTTPResponse.Builder(Request) {
                               HTTPStatusCode  = HTTPStatusCode.UnsupportedMediaType
                           }.AsImmutable;
                return false;
            }

            Byte[] body;

            try
            {
                body = Request.DecodeBody();
            }
            catch (NotSupportedException e)
            {
                Response = new HTTPResponse.Builder(Request) {
                               HTTPStatusCode  = HTTPStatusCode.UnsupportedMediaType,
                               ContentType     = HTTPContentType.Text.PLAIN,
                               Content         = e.Message.ToUTF8Bytes()
                           }.AsImmutable;
                return false;
            }
            catch (InvalidDataException e)
            {
                Response = HTTPResponse.BadRequest(Request,
                                                   builder => {
                                                       builder.ContentType  = HTTPContentType.Text.PLAIN;
                                                       builder.Content      = e.Message.ToUTF8Bytes();
                                                   });
                return false;
            }

            if (!HTTPMultipartFormData.TryParse(body,
                                                Request.ContentType.MIMEBoundary,
                                                out FormData,
                                                out var error,
                                                MaxParts,
                                                MaxPartHeaderSize))
            {
                Response = HTTPResponse.BadRequest(Request,
                                                   builder => {
                                                       builder.ContentType  = HTTPContentType.Text.PLAIN;
                                                       builder.Content      = error.ToUTF8Bytes();
                                                   });
                return false;
            }

            Response = null;
            return true;

        }

        #endregion

        #region TryParseI18NString(HTTPRequest, DescriptionJSON, out I18N, out HTTPResponse)

        public static Boolean TryParseI18NString(HTTPRequest                             HTTPRequest,
                                                 JObject                                 DescriptionJSON,
                                                 [NotNullWhen(true)]  out I18NString?    I18N,
                                                 [NotNullWhen(false)] out HTTPResponse?  HTTPResponse)
        {

            if (DescriptionJSON is null)
            {

                I18N          = null;

                HTTPResponse  = new HTTPResponse.Builder(HTTPRequest) {
                                    HTTPStatusCode  = HTTPStatusCode.BadRequest,
                                    ContentType     = HTTPContentType.Application.JSON_UTF8,
                                    Content         = new JObject(new JProperty("description", "Invalid roaming network description!")).ToUTF8Bytes()
                                }.AsImmutable;

                return false;

            }

            JValue? Text;
            I18N = I18NString.Empty;

            foreach (var Description in DescriptionJSON)
            {

                if (!Enum.TryParse(Description.Key, out Languages Language))
                {

                    I18N          = null;

                    HTTPResponse  = new HTTPResponse.Builder(HTTPRequest) {
                                        HTTPStatusCode  = HTTPStatusCode.BadRequest,
                                        ContentType     = HTTPContentType.Application.JSON_UTF8,
                                        Content         = new JObject(new JProperty("description", "Unknown or invalid language definition '" + Description.Key + "'!")).ToUTF8Bytes()
                                    }.AsImmutable;

                    return false;

                }

                Text = Description.Value as JValue;

                if (Text?.Value<String>() is not String descriptionText)
                {

                    I18N          = null;

                    HTTPResponse  = new HTTPResponse.Builder(HTTPRequest) {
                                        HTTPStatusCode  = HTTPStatusCode.BadRequest,
                                        ContentType     = HTTPContentType.Application.JSON_UTF8,
                                        Content         = new JObject(new JProperty("description", "Invalid description text!")).ToUTF8Bytes()
                                    }.AsImmutable;

                    return false;

                }

                I18N.Set(Language, descriptionText);

            }

            HTTPResponse = null;
            return true;

        }

        #endregion


        #region Reply(this HTTPRequest)

        /// <summary>
        /// Create a new HTTP response builder for the given request.
        /// </summary>
        /// <param name="HTTPRequest">An HTTP request.</param>
        public static HTTPResponse.Builder Reply(this HTTPRequest  HTTPRequest,
                                                 HTTPStatusCode?   HTTPStatusCode = null)

            => new (HTTPRequest) {
                       HTTPStatusCode = HTTPStatusCode
                   };

        #endregion

    }


    /// <summary>
    /// An HTTP request.
    /// </summary>
    public partial class HTTPRequest : AHTTPPDU
    {

        #region Properties

        /// <summary>
        /// The HTTP server of this request.
        /// </summary>
        public AHTTPServer?   HTTPServer                { get; }

        public X509Certificate2?  ServerCertificate         { get; }

        public X509Certificate2?  ClientCertificate         { get; }

        /// <summary>
        /// Add this prefix to the URL before sending the request.
        /// </summary>
        public String?            FakeURLPrefix             { get; internal set; }

        /// <summary>
        /// The best matching accept type.
        /// Set by the HTTP server.
        /// </summary>
        public HTTPContentType    BestMatchingAcceptType    { get; internal set; } = HTTPContentType.Application.OCTETSTREAM;


        public Object?            SubprotocolRequest        { get; set; }

        #endregion

        #region First request header line

        /// <summary>
        /// The HTTP method.
        /// </summary>
        public HTTPMethod                  HTTPMethod              { get; } = HTTPMethod.GET;

        /// <summary>
        /// The HTTP request-target.
        /// </summary>
        public String                      RequestTarget           { get; private set; }

        /// <summary>
        /// The scheme of a request-target in absolute form, "http" or "https" in
        /// lower case, and null for every other form, whose scheme is the
        /// connection's (RFC 9112, Section 3.3).
        /// </summary>
        public String?                     TargetScheme            { get; private set; }

        /// <summary>
        /// The request-target in origin form, query included: for one in absolute
        /// form its path and query, "/" when the path is empty (RFC 9112,
        /// Section 3.2.2); for every other form the request-target itself.
        /// </summary>
        public String                      OriginFormTarget

            => originFormTarget ?? RequestTarget;

        private String?                    originFormTarget;

        /// <summary>
        /// The HTTP path (the HTTP request-target without the query string).
        /// </summary>
        public HTTPPath                    Path                    { get; private set; }

        /// <summary>
        /// The parsed URL parameters of the best matching URL template.
        /// Set by the HTTP server.
        /// </summary>
        public String[]                    ParsedURLParameters     { get; internal set; } = [];
        public Dictionary<String, String>  ParsedURLParametersX    { get; internal set; } = [];

        /// <summary>
        /// The HTTP query string.
        /// </summary>
        public QueryString                 QueryString             { get; }

        /// <summary>
        /// The HTTP protocol name field.
        /// </summary>
        public String                      ProtocolName            { get; }

        /// <summary>
        /// The HTTP protocol version.
        /// </summary>
        public HTTPVersion                 ProtocolVersion         { get; }

        #endregion

        #region Standard     request header fields

        #region Accept

        /// <summary>
        /// The http content types accepted by the client.
        /// </summary>
        public AcceptTypes Accept

            => GetHeaderField(HTTPRequestHeaderField.Accept) ?? [];

        #endregion

        #region Accept-Charset

        public String? AcceptCharset

            => GetHeaderField(HTTPRequestHeaderField.AcceptCharset);

        #endregion

        #region Accept-Encoding

        public String? AcceptEncoding

            => GetHeaderField(HTTPRequestHeaderField.AcceptEncoding);

        #endregion

        #region Accept-Language

        public String? AcceptLanguage

            => GetHeaderField(HTTPRequestHeaderField.AcceptLanguage);

        #endregion

        #region Accept-Ranges

        [Obsolete("Accept-Ranges is a response field (RFC 9110, Section 14.3). Use HTTPResponse.Builder.AcceptRanges.")]
        public String? AcceptRanges

            => GetHeaderField(HTTPRequestHeaderField.AcceptRanges);

        #endregion

        #region Authorization

        /// <summary>
        /// The HTTP basic authentication.
        /// </summary>
        public IHTTPAuthentication? Authorization

            => GetHeaderField(HTTPRequestHeaderField.Authorization);

        #endregion

        #region Depth

        public String? Depth

            => GetHeaderField(HTTPRequestHeaderField.Depth);

        #endregion

        #region Destination

        public String? Destination

            => GetHeaderField(HTTPRequestHeaderField.Destination);

        #endregion

        #region Expect

        public String? Expect

            => GetHeaderField(HTTPRequestHeaderField.Expect);

        #endregion

        #region From

        public String? From

            => GetHeaderField(HTTPRequestHeaderField.From);

        #endregion

        #region Host

        public HTTPHostname Host

            => GetHeaderField(HTTPRequestHeaderField.Host);

        #endregion

        #region If

        public String? If

            => GetHeaderField(HTTPRequestHeaderField.If);

        #endregion

        #region If-Match

        public String? IfMatch

            => GetHeaderField(HTTPRequestHeaderField.IfMatch);

        #endregion

        #region If-Modified-Since

        public String? IfModifiedSince

            => GetHeaderField(HTTPRequestHeaderField.IfModifiedSince);

        #endregion

        #region If-None-Match

        public String? IfNoneMatch

            => GetHeaderField(HTTPRequestHeaderField.IfNoneMatch);

        #endregion

        #region If-Range

        public String? IfRange

            => GetHeaderField(HTTPRequestHeaderField.IfRange);

        #endregion

        #region If-Unmodified-Since

        public String? IfUnmodifiedSince

            => GetHeaderField(HTTPRequestHeaderField.IfUnmodifiedSince);

        #endregion

        #region Lock-Token

        public String? LockToken

            => GetHeaderField(HTTPRequestHeaderField.LockToken);

        #endregion

        #region MaxForwards

        public UInt64? MaxForwards

            => GetHeaderField(HTTPRequestHeaderField.MaxForwards);

        #endregion

        #region Overwrite

        public String? Overwrite

            => GetHeaderField(HTTPRequestHeaderField.Overwrite);

        #endregion

        #region Proxy-Authorization

        public String? ProxyAuthorization

            => GetHeaderField(HTTPRequestHeaderField.ProxyAuthorization);

        #endregion

        #region Range

        public String? Range

            => GetHeaderField(HTTPRequestHeaderField.Range);

        #endregion

        #region Referer

        public String? Referer

            => GetHeaderField(HTTPRequestHeaderField.Referer);

        #endregion

        #region TE

        public String? TE

            => GetHeaderField(HTTPRequestHeaderField.TE);

        #endregion

        #region Timeout

        public TimeSpan? Timeout

            => GetHeaderField(HTTPRequestHeaderField.Timeout);

        #endregion

        #region User-Agent

        public String? UserAgent

            => GetHeaderField(HTTPRequestHeaderField.UserAgent);

        #endregion

        #region Alt-Used

        /// <summary>
        /// The alternative service this request was sent to (RFC 7838, Section 5).
        /// </summary>
        public String? AltUsed

            => GetHeaderField(HTTPRequestHeaderField.AltUsed);

        #endregion

        #region Last-Event-Id

        public UInt64? LastEventId

            => GetHeaderField(HTTPRequestHeaderField.LastEventId);

        #endregion

        #region Cookie

        /// <summary>
        /// HTTP cookies.
        /// </summary>
        public HTTPCookies Cookies { get; }

        #endregion

        #region DNT

        /// <summary>
        /// Do Not Track
        /// </summary>
        public Boolean DNT

            => GetHeaderField(HTTPRequestHeaderField.DNT);

        #endregion

        #region SecWebSocketKey

        public String? SecWebSocketKey
            => GetHeaderField(HTTPHeaderField.SecWebSocketKey);

        #endregion

        #region Sec-WebSocket-Protocol

        /// <summary>
        /// Sec-WebSocket-Protocol
        /// </summary>
        public IEnumerable<String> SecWebSocketProtocol

            => GetHeaderFields(HTTPHeaderField.SecWebSocketProtocol_Request) ?? [];

        #endregion

        #endregion

        #region Non-standard request header fields

        #region X-Real-IP

        /// <summary>
        /// Intermediary HTTP proxies might include this field to
        /// indicate the real IP address of the HTTP client.
        /// </summary>
        /// <example>X-Real-IP: 95.91.73.30</example>
        public IPAddress? X_Real_IP

            => GetHeaderField(HTTPRequestHeaderField.X_Real_IP);

        #endregion

        #region X-Forwarded-For

        /// <summary>
        /// Intermediary HTTP proxies might include this field to
        /// indicate the real IP address of the HTTP client.
        /// </summary>
        /// <example>X-Forwarded-For: client, proxy1, proxy2</example>
        public IEnumerable<IPAddress> X_Forwarded_For

            => GetHeaderFields(HTTPRequestHeaderField.X_Forwarded_For) ?? [];

        #endregion

        #region Origin

        /// <summary>
        /// The origin this request was made from (WHATWG Fetch). Present on every
        /// cross-origin request a browser makes, and on every preflight.
        /// </summary>
        public String? Origin

            => GetHeaderField(HTTPRequestHeaderField.Origin);

        #endregion

        #region Access-Control-Request-Method

        /// <summary>
        /// The method a CORS preflight is asking about. Its presence on an
        /// OPTIONS request is what makes that request a preflight.
        /// </summary>
        public String? AccessControlRequestMethod

            => GetHeaderField(HTTPRequestHeaderField.AccessControlRequestMethod);

        #endregion

        #region Access-Control-Request-Headers

        /// <summary>
        /// The header field names a CORS preflight is asking about.
        /// </summary>
        public String? AccessControlRequestHeaders

            => GetHeaderField(HTTPRequestHeaderField.AccessControlRequestHeaders);

        #endregion

        #region IsCORSPreflight

        /// <summary>
        /// Whether this request is a CORS preflight: the exact three conditions
        /// WHATWG Fetch gives, and no policy of its own.
        ///
        /// It is a predicate rather than a judgement, so that a server which
        /// installs no CORS pipeline keeps treating a preflight as the ordinary
        /// OPTIONS request it also is.
        /// </summary>
        public Boolean IsCORSPreflight

            => HTTPMethod == HTTPMethod.OPTIONS &&
               Origin                      is not null &&
               AccessControlRequestMethod  is not null;

        #endregion

        #region Forwarded

        /// <summary>
        /// The forwarding chain as the proxies in front of us described it
        /// (RFC 7239), one element per hop and in the order they were
        /// traversed, so the first element is the one nearest the client.
        /// </summary>
        /// <example>Forwarded: for=192.0.2.43;proto=https;by=203.0.113.60</example>
        public IEnumerable<ForwardedElement> Forwarded

            => GetHeaderField(HTTPRequestHeaderField.Forwarded) ?? [];

        #endregion

        #region Client-Cert, Client-Cert-Chain

        private Tuple<X509Certificate2?, IReadOnlyList<X509Certificate2>>? forwardedClientCertificates;

        /// <summary>
        /// The certificate a TLS-terminating reverse proxy says the client
        /// authenticated with (RFC 9440, Client-Cert). Null when the field is
        /// absent, repeated, or not exactly one DER-encoded certificate.
        ///
        /// Not to be confused with <see cref="ClientCertificate"/>, which is what
        /// the peer of this connection proved. This one is what a header says, and
        /// anyone can send the header: "backend servers MUST only accept the
        /// Client-Cert and Client-Cert-Chain header fields from a trusted TTRP"
        /// (Section 4). Which peer is that proxy is the application's to know, so
        /// nothing in the stack reads this on its own.
        /// </summary>
        public X509Certificate2? ForwardedClientCertificate

            => LazyInitializer.EnsureInitialized(ref forwardedClientCertificates, ReadForwardedClientCertificates).Item1;

        /// <summary>
        /// The chain through which that proxy validated it (RFC 9440,
        /// Client-Cert-Chain), in TLS order, all of the field's lines in the order
        /// they came. Empty when the field is absent or not a list of DER-encoded
        /// certificates, and when there is no <see cref="ForwardedClientCertificate"/>:
        /// the chain "MUST NOT appear unless Client-Cert is also present"
        /// (Section 2.3), so one that does is not the chain of anything.
        /// </summary>
        public IReadOnlyList<X509Certificate2> ForwardedClientCertificateChain

            => LazyInitializer.EnsureInitialized(ref forwardedClientCertificates, ReadForwardedClientCertificates).Item2;

        private Tuple<X509Certificate2?, IReadOnlyList<X509Certificate2>> ReadForwardedClientCertificates()
        {

            // A repeated Client-Cert is refused by the server's parser, which joins
            // only the fields it knows to be lists. Wherever it got in as several
            // values, they join into a list, which is not the single item
            // RFC 9440 makes the field, so it is no certificate either.
            if (!HTTPClientCertificateFields.TryParse(JoinedFieldLines(HTTPRequestHeaderField.ClientCert.Name), out var certificate))
            {
                return new (null, []);
            }

            var chain = JoinedFieldLines(HTTPRequestHeaderField.ClientCertChain.Name);

            return new (certificate,
                        chain is not null && HTTPClientCertificateFields.TryParseChain(chain, out var certificates)
                            ? certificates
                            : []);

        }

        #endregion

        #region API-Key

        /// <summary>
        /// An optional API key for authentication.
        /// </summary>
        /// <example>API-Key: vfsf87wefh8743tzfgw9f489fh9fgs9z9z237hd208du79ehcv86egfsrf</example>
        public APIKey_Id? API_Key

            => GetHeaderField(HTTPRequestHeaderField.API_Key);

        #endregion

        #region X-Portal

        /// <summary>
        /// This is a non-standard HTTP header to idicate that the intended
        /// HTTP portal is calling. By this a special HTTP content type processing
        /// might be implemented, which is different from the processing of other
        /// HTTP client requests.
        /// </summary>
        /// <example>X-Portal: true</example>
        public Boolean X_Portal

            => GetHeaderField(HTTPRequestHeaderField.X_Portal);

        #endregion


        #region TOTP

        /// <summary>
        /// The Time-Based One-Time Password (TOTP).
        /// </summary>
        public TOTPHTTPHeader? TOTP
        {

            get
            {
                return GetHeaderField(HTTPRequestHeaderField.TOTP);
            }

            set
            {

                SetHeaderField(HTTPRequestHeaderField.TOTP, value);

                this.RawHTTPHeader = EntireRequestHeader;

            }

        }

        #endregion

        #endregion

        #region Internal     request header fields

        /// <summary>
        /// Construct the entire HTTP request header.
        /// </summary>
        public String                                                  EntireRequestHeader

            => $"{HTTPMethod} {FakeURLPrefix}{Path}{QueryString} {ProtocolName}/{ProtocolVersion}\r\n{ConstructedHTTPHeader}";

        public Stream?                                                 NetworkStream           { get; internal set; }

        /// <summary>
        /// The TCP connection this request arrived on, where the server that
        /// read it has one.
        /// </summary>
        /// <remarks>
        /// For whoever a connection is handed to after an upgrade - see
        /// WebSocketUpgrade - so that a WebSocket server lent to a path can ask
        /// about the connection what it would have asked about one it had
        /// accepted itself. Null where the stream did not come from a TCP
        /// server of this library's own, such as the HTTP/1.1 fallback of DNS
        /// over HTTP/2.
        /// </remarks>
        internal TCPConnection?                                        TCPConnection           { get; set; }

        /// <summary>
        /// Writes this request's interim responses while its handler runs, and
        /// refuses them once the server is about to send the final response.
        /// Null where no server of this library's own is answering the request.
        /// </summary>
        internal InformationalResponseWriter?                          InformationalResponses  { get; set; }

        public Func<HTTPRequest, ChunkedTransferEncodingStream, Task>  ChunkWorker             { get; set; } = (request, stream) => Task.CompletedTask;

        /// <summary>
        /// Whether the HTTP client shall invoke <see cref="ChunkWorker"/> to create the chunked request body.
        /// </summary>
        public Boolean                                                  UseChunkWorker         { get; set; }


        public volatile UInt32 KeepAliveMessageCount;

        /// <summary>
        /// This is an internal HTTP request field to indicate the HTTP user.
        /// </summary>
        public IUser? User { get; set; }

        /// <summary>
        /// The API key the user of this request was signed in by, if it was one: what the
        /// request may do is then for the access rights of the key to say as well.
        /// </summary>
        public APIKey? AuthenticatedByAPIKey { get; set; }

        /// <summary>
        /// Whether this request was authenticated via the standalone <c>TOTP</c>
        /// request header (Section 6 of the TOTP HTTP Authentication specification).
        /// When true, <see cref="HTTPServer"/> ensures the response carries
        /// <c>Cache-Control: private</c> or <c>Cache-Control: no-store</c> (§6.4).
        /// </summary>
        public Boolean AuthenticatedViaTOTPHeader { get; set; }

        #endregion

        #region Constructor(s)

        #region HTTPRequest(Timestamp, HTTPSource, LocalSocket, RemoteSocket, HTTPHeader, HTTPBody = null, HTTPBodyStream = null, HTTPServer = null, ...)

        /// <summary>
        /// Create a new http request header based on the given string representation.
        /// </summary>
        /// <param name="Timestamp">The timestamp of the request.</param>
        /// <param name="HTTPSource">The HTTP source.</param>
        /// <param name="LocalSocket">The local TCP/IP socket.</param>
        /// <param name="RemoteSocket">The remote TCP/IP socket.</param>
        /// <param name="HTTPHeader">A valid string representation of a http request header.</param>
        /// <param name="HTTPBody">The HTTP body as an array of bytes.</param>
        /// <param name="HTTPBodyStream">The HTTP body as an stream of bytes.</param>
        /// <param name="HTTPServer">An optional HTTP server that has received this request.</param>
        /// 
        /// <param name="HTTPBodyReceiveBufferSize">The size of the HTTP body receive buffer.</param>
        /// <param name="EventTrackingId">An unique event tracking identification for correlating this request with other events.</param>
        /// <param name="CancellationToken">A token to cancel the HTTP request processing.</param>
        public HTTPRequest(DateTimeOffset                         Timestamp,
                           HTTPSource                             HTTPSource,
                           IPSocket                               LocalSocket,
                           IPSocket                               RemoteSocket,

                           String                                 HTTPHeader,
                           HTTPMethod                             HTTPMethod,
                           HTTPPath                               Path,
                           String                                 ProtocolName,
                           HTTPVersion                            ProtocolVersion,
                           ConcurrentDictionary<String, Object?>  HTTPHeaderFields,

                           QueryString?                           QueryString                                 = null,
                           Byte[]?                                HTTPBody                                    = null,
                           Stream?                                HTTPBodyStream                              = null,
                           AHTTPServer?                       HTTPServer                                  = null,
                           X509Certificate2?                      ServerCertificate                           = null,
                           X509Certificate2?                      ClientCertificate                           = null,

                           UInt32                                 HTTPBodyReceiveBufferSize                   = DefaultHTTPBodyReceiveBufferSize,
                           Boolean?                               ConsumeChunkedTransferEncodingImmediately   = true,
                           EventTracking_Id?                      EventTrackingId                             = null,
                           CancellationToken                      CancellationToken                           = default)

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

            this.HTTPServer         = HTTPServer;
            this.ServerCertificate  = ServerCertificate;
            this.ClientCertificate  = ClientCertificate;
            this.MaxHTTPBodySize    = HTTPServer?.MaxHTTPBodySize ?? DefaultMaxHTTPBodySize;
            this.MaxBufferedHTTPBodySize = HTTPServer?.MaxBufferedHTTPBodySize ?? DefaultMaxBufferedHTTPBodySize;

            if (!TrySplitStrictHeaderLines(HTTPHeader, out _))
                throw new FormatException("Invalid HTTP request header line endings or empty field line.");

            this.HTTPMethod         = HTTPMethod;
            this.Path               = Path;
            this.ProtocolName       = ProtocolName;
            this.ProtocolVersion    = ProtocolVersion;
            this.QueryString        = QueryString ?? QueryString.Empty;
            this.RequestTarget      = $"{this.Path}{this.QueryString}";

            this.headerFields.Clear();
            foreach (var kvp in HTTPHeaderFields)
                this.headerFields.TryAdd(kvp.Key, kvp.Value);

            this.Cookies            = GetHeaderField(HTTPRequestHeaderField.Cookie) ?? new HTTPCookies();

        }

        #endregion

        #region (private)  HTTPRequest(Timestamp, HTTPSource, LocalSocket, RemoteSocket, HTTPHeader, FirstPDULine, ..., RequestTarget, HTTPHeaderFields, ...)

        /// <summary>
        /// Create a new HTTP request from what TryParse has checked and parsed
        /// already. Nothing is checked or parsed again, and the header fields
        /// are kept and not copied, which is why this is private.
        /// </summary>
        private HTTPRequest(DateTimeOffset                         Timestamp,
                            HTTPSource                             HTTPSource,
                            IPSocket                               LocalSocket,
                            IPSocket                               RemoteSocket,

                            String                                 HTTPHeader,
                            String                                 FirstPDULine,
                            HTTPMethod                             HTTPMethod,
                            String                                 RequestTarget,
                            HTTPPath                               Path,
                            QueryString                            QueryString,
                            String                                 ProtocolName,
                            HTTPVersion                            ProtocolVersion,
                            ConcurrentDictionary<String, Object?>  HTTPHeaderFields,

                            Byte[]?                                HTTPBody,
                            Stream?                                HTTPBodyStream,
                            AHTTPServer?                           HTTPServer,
                            X509Certificate2?                      ServerCertificate,
                            X509Certificate2?                      ClientCertificate,

                            EventTracking_Id                       EventTrackingId,
                            CancellationToken                      CancellationToken)

            : base(Timestamp,
                   HTTPSource,
                   LocalSocket,
                   RemoteSocket,
                   HTTPHeader,
                   FirstPDULine,
                   HTTPHeaderFields,
                   HTTPBody,
                   HTTPBodyStream,
                   DefaultHTTPBodyReceiveBufferSize,
                   true,

                   EventTrackingId,
                   CancellationToken)

        {

            this.HTTPServer               = HTTPServer;
            this.ServerCertificate        = ServerCertificate;
            this.ClientCertificate        = ClientCertificate;
            this.MaxHTTPBodySize          = HTTPServer?.MaxHTTPBodySize         ?? DefaultMaxHTTPBodySize;
            this.MaxBufferedHTTPBodySize  = HTTPServer?.MaxBufferedHTTPBodySize ?? DefaultMaxBufferedHTTPBodySize;

            this.HTTPMethod               = HTTPMethod;
            this.RequestTarget            = RequestTarget;
            this.Path                     = Path;
            this.QueryString              = QueryString;
            this.ProtocolName             = ProtocolName;
            this.ProtocolVersion          = ProtocolVersion;

            this.Cookies                  = GetHeaderField(HTTPRequestHeaderField.Cookie) ?? new HTTPCookies();

        }

        #endregion


        #region (internal) HTTPRequest(Timestamp, HTTPSource, LocalSocket, RemoteSocket, HTTPHeader, HTTPBody = null, HTTPBodyStream = null, HTTPServer = null, ...)

        /// <summary>
        /// Create a new http request header based on the given string representation.
        /// </summary>
        /// <param name="Timestamp">The timestamp of the request.</param>
        /// <param name="HTTPSource">The HTTP source.</param>
        /// <param name="LocalSocket">The local TCP/IP socket.</param>
        /// <param name="RemoteSocket">The remote TCP/IP socket.</param>
        /// <param name="HTTPHeader">A valid string representation of a http request header.</param>
        /// <param name="HTTPBody">The HTTP body as an array of bytes.</param>
        /// <param name="HTTPBodyStream">The HTTP body as an stream of bytes.</param>
        /// <param name="HTTPServer">An optional HTTP server that has received this request.</param>
        /// 
        /// <param name="HTTPBodyReceiveBufferSize">The size of the HTTP body receive buffer.</param>
        /// <param name="EventTrackingId">An unique event tracking identification for correlating this request with other events.</param>
        /// <param name="CancellationToken">A token to cancel the HTTP request processing.</param>
        internal HTTPRequest(DateTimeOffset     Timestamp,
                             HTTPSource         HTTPSource,
                             IPSocket           LocalSocket,
                             IPSocket           RemoteSocket,

                             String             HTTPHeader,
                             Byte[]?            HTTPBody                                    = null,
                             Stream?            HTTPBodyStream                              = null,
                             AHTTPServer?   HTTPServer                                  = null,
                             X509Certificate2?  ServerCertificate                           = null,
                             X509Certificate2?  ClientCertificate                           = null,

                             UInt32             HTTPBodyReceiveBufferSize                   = DefaultHTTPBodyReceiveBufferSize,
                             Boolean?           ConsumeChunkedTransferEncodingImmediately   = true,

                             EventTracking_Id?  EventTrackingId                             = null,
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

            this.HTTPServer         = HTTPServer;
            this.ServerCertificate  = ServerCertificate;
            this.ClientCertificate  = ClientCertificate;
            this.MaxHTTPBodySize    = HTTPServer?.MaxHTTPBodySize ?? DefaultMaxHTTPBodySize;
            this.MaxBufferedHTTPBodySize = HTTPServer?.MaxBufferedHTTPBodySize ?? DefaultMaxBufferedHTTPBodySize;


            // 1st line of the request

            #region Parse method

            if (!TrySplitStrictRequestLine(FirstPDULine, out var firstPDULine))
                throw new FormatException("Invalid HTTP request line.");

            // e.g: PROPFIND /file/file Name HTTP/1.1
            if (firstPDULine.Length != 3)
                throw new Exception("Invalid first HTTP PDU line!");

            // Parse HTTP method
            // Probably not useful to define here, as we can not send a response having an "Allow-header" here!
            this.HTTPMethod         = HTTPMethod.TryParse(firstPDULine[0]) ??
                                          throw new Exception("Invalid HTTP method!");

            #endregion

            #region Parse protocol name and -version

            var protocolArray       = firstPDULine[2].Split(
                                          slashSeparator,
                                          2,
                                          StringSplitOptions.RemoveEmptyEntries
                                      );

            this.ProtocolName       = protocolArray[0].ToUpper();

            if (!String.Equals(ProtocolName, "HTTP", StringComparison.CurrentCultureIgnoreCase))
                throw new Exception($"Invalid protocol '{ProtocolName}'!");

            if (HTTPVersion.TryParse(protocolArray[1], out var httpVersion))
                this.ProtocolVersion  = httpVersion;

            if (ProtocolVersion != HTTPVersion.HTTP_1_0 && ProtocolVersion != HTTPVersion.HTTP_1_1)
                throw new Exception($"HTTP version '{ProtocolVersion}' is not supported!");

            #endregion

            #region Parse Request-Target and Path

            RequestTarget   = firstPDULine[1].Trim();

            if (!TryValidateRequestTarget(
                     HTTPMethod,
                     RequestTarget,
                     HTTPServer,
                     out var normalizedPath,
                     out var targetScheme,
                     out var targetAuthority,
                     out originFormTarget,
                     out _,
                     out var requestTargetErrorDescription
                 ))
            {
                throw new Exception(requestTargetErrorDescription);
            }

            TargetScheme    = targetScheme;

            var parsedURL   = OriginFormTarget.Split(urlSeparator, 2, StringSplitOptions.None);
            this.Path       = HTTPPath.Parse(normalizedPath);

            if (Path == "")
                Path = HTTPPath.Root;

            #endregion

            #region Parse QueryString (optional)

            // Parse QueryString after '?'
            if (OriginFormTarget.IndexOf('?') > -1 && parsedURL[1].IsNeitherNullNorEmpty())
                QueryString = QueryString.Parse(parsedURL[1]);
            else
                QueryString = QueryString.Empty;

            #endregion


            // 2nd line of the request

            #region Check Host header

            // RFC 9110, Section 7.2: a client MUST send a Host header field in an
            // HTTP/1.1 request, and a server MUST respond with 400 (Bad Request) to
            // any HTTP/1.1 request message that lacks one, carries more than one, or
            // carries one whose field value is invalid.

            // That holds for a request-target in absolute form as well, whose
            // authority then replaces the field below.
            if (ProtocolVersion == HTTPVersion.HTTP_1_1 &&
                (!headerFields.TryGetValue(HTTPRequestHeaderField.Host.Name, out var hostHeaderRAW) ||
                 hostHeaderRAW is not String hostHeaderString ||
                 !IsValidRequestHostHeader(hostHeaderString)))
            {
                throw new Exception("The HTTP request must have have a valid HOST header!");
            }

            // RFC 9112, Section 3.2.2: an origin server receiving the absolute-form
            // "MUST ignore the received Host header field (if any) and instead use
            // the host information of the request-target".
            if (targetAuthority is not null)
                headerFields[HTTPRequestHeaderField.Host.Name] = targetAuthority;

            #endregion


            this.Cookies = GetHeaderField(HTTPRequestHeaderField.Cookie) ?? new HTTPCookies();

        }

        #endregion

        #region (internal) HTTPRequest(Request)

        /// <summary>
        /// Create a new HTTP request based on the given HTTP request.
        /// (e.g. upgrade a HTTPRequest to a HTTPRequest&lt;TContent&gt;)
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        internal HTTPRequest(HTTPRequest Request)

            : base(Request)

        {

            HTTPServer              = Request.HTTPServer;
            ServerCertificate       = Request.ServerCertificate;
            ClientCertificate       = Request.ClientCertificate;
            FakeURLPrefix           = Request.FakeURLPrefix;
            BestMatchingAcceptType  = Request.BestMatchingAcceptType;
            SubprotocolRequest      = Request.SubprotocolRequest;

            HTTPMethod              = Request.HTTPMethod;
            RequestTarget           = Request.RequestTarget;
            TargetScheme            = Request.TargetScheme;
            originFormTarget        = Request.originFormTarget;
            Path                    = Request.Path;
            ParsedURLParameters     = Request.ParsedURLParameters;
            ParsedURLParametersX    = Request.ParsedURLParametersX;
            QueryString             = Request.QueryString;
            ProtocolName            = Request.ProtocolName;
            ProtocolVersion         = Request.ProtocolVersion;

            NetworkStream           = Request.NetworkStream;
            TCPConnection           = Request.TCPConnection;
            InformationalResponses  = Request.InformationalResponses;
            ChunkWorker             = Request.ChunkWorker;
            UseChunkWorker          = Request.UseChunkWorker;
            User                    = Request.User;
            AuthenticatedByAPIKey   = Request.AuthenticatedByAPIKey;

            this.Cookies = GetHeaderField(HTTPRequestHeaderField.Cookie) ?? new HTTPCookies();

        }

        #endregion

        #region (internal) HTTPRequest(Request, CookieField)

        /// <summary>
        /// Create a new HTTP request as a copy of the given one with this Cookie
        /// header field: what a client sends for a request whose cookies are in
        /// its cookie jar.
        /// </summary>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="CookieField">The value of the Cookie header field.</param>
        internal HTTPRequest(HTTPRequest  Request,
                             String       CookieField)

            : this(Request)

        {

            SetHeaderField(HTTPRequestHeaderField.Cookie.Name, CookieField);
            headerFieldsParsed.TryRemove(HTTPRequestHeaderField.Cookie.Name, out _);

            SetTrailingHeaders(Request.TrailingHeaders.Select(trailer => (trailer.Key, trailer.Value)));

            this.Cookies        = GetHeaderField(HTTPRequestHeaderField.Cookie) ?? new HTTPCookies();
            this.RawHTTPHeader  = EntireRequestHeader;

        }

        #endregion

        #endregion


        #region TryGetURLParameter   (ParameterName)

        public String? TryGetURLParameter(String ParameterName)
        {

            if (ParsedURLParametersX.TryGetValue(ParameterName, out var value) &&
                value.IsNotNullOrEmpty())
            {
                return HTTPTools.URLDecode(value.Trim());
            }

            return default;

        }

        #endregion

        #region TryGetURLParameter   (ParameterName, out Value)

        public Boolean TryGetURLParameter(String                           ParameterName,
                                          [NotNullWhen(true)] out String?  Value)
        {

            if (ParsedURLParametersX.TryGetValue(ParameterName, out var value) &&
                value.IsNotNullOrEmpty())
            {
                Value = HTTPTools.URLDecode(value.Trim());
                return true;
            }

            Value = default;
            return false;

        }

        #endregion

        #region TryGetURLParameter   (ParameterName, out Value, out ErrorResponse)

        public Boolean TryGetURLParameter(String                            ParameterName,
                                          [NotNullWhen(true)]  out String?  Value,
                                          [NotNullWhen(false)] out String?  ErrorResponse)
        {

            ErrorResponse  = null;
            Value          = default;

            if (ParsedURLParametersX.TryGetValue(ParameterName, out var value) &&
                value.IsNotNullOrEmpty())
            {
                Value = HTTPTools.URLDecode(value.Trim());
                return true;
            }

            ErrorResponse  = $"The given URL parameter '{ParameterName}' does not exist!";
            return false;

        }

        #endregion


        #region TryParseURLParameter (ParameterName, TryParser)

        public T? TryParseURLParameter<T>(String        ParameterName,
                                          TryParser<T>  TryParser)
        {

            if (ParsedURLParametersX.TryGetValue(ParameterName, out var value) &&
                value.IsNotNullOrEmpty() &&
                TryParser(HTTPTools.URLDecode(value.Trim()), out var valueT))
            {
                return valueT;
            }

            return default;

        }

        #endregion

        #region TryParseURLParameter (ParameterName, TryParser, out Value)

        public Boolean TryParseURLParameter<T>(String                       ParameterName,
                                               TryParser<T>                 TryParser,
                                               [NotNullWhen(true)]  out T?  Value)
        {

            if (ParsedURLParametersX.TryGetValue(ParameterName, out var value) &&
                TryParser(HTTPTools.URLDecode(value.Trim()), out var valueT))
            {
                Value = valueT;
                return true;
            }

            Value = default;
            return false;

        }

        #endregion

        #region TryParseURLParameter (ParameterName, TryParser, out Value, out ErrorResponse)

        public Boolean TryParseURLParameter<T>(String                            ParameterName,
                                               TryParser2<T>                     TryParser,
                                               [NotNullWhen(true)]  out T?       Value,
                                               [NotNullWhen(false)] out String?  ErrorResponse)
        {

            ErrorResponse  = null;
            Value          = default;

            if (ParsedURLParametersX.TryGetValue(ParameterName, out var value))
            {

                if (TryParser(HTTPTools.URLDecode(value.Trim()), out var valueT, out var errorResponse) &&
                    value.IsNotNullOrEmpty())
                {
                    Value = valueT;
                    return true;
                }

                ErrorResponse = errorResponse ?? $"The given URL parameter '{ParameterName}' does not exist!";
                return false;

            }

            ErrorResponse  = $"The given URL parameter '{ParameterName}' does not exist!";
            return false;

        }

        #endregion



        public Task<IEnumerable<(String, String)>>

            ReadAllChunks(Action<HTTPRequestChunk>  OnChunkReceived,
                          CancellationToken         CancellationToken   = default)

        {

            if (HTTPBodyStream is ChunkedTransferEncodingStream chunkedStream)
                return chunkedStream.ReadAllChunks(
                           (timestamp, elapsed, counter, data) => OnChunkReceived(new HTTPRequestChunk(this, timestamp, elapsed, counter, data)),
                           CancellationToken
                       );

            return Task.FromResult<IEnumerable<(String, String)>>([]);

        }


        public static HTTPRequest ChangePath(HTTPRequest             Request,
                                             HTTPPath                NewPath,
                                             Tuple<String, Object>?  SetHeaderField = null)
        {

            var headerFields = Request.headerFields;

            if (SetHeaderField is not null)
                headerFields[SetHeaderField.Item1] = SetHeaderField.Item2;


            return new (Request.Timestamp,
                        Request.HTTPSource,
                        Request.LocalSocket,
                        Request.RemoteSocket,

                        Request.RawHTTPHeader,
                        Request.HTTPMethod,
                        NewPath,
                        Request.ProtocolName,
                        Request.ProtocolVersion,
                        headerFields,

                        Request.QueryString,
                        Request.HTTPBody,
                        Request.HTTPBodyStream,
                        //Request.HTTPServer,
                        Request.HTTPServer,
                        Request.ServerCertificate,
                        Request.ClientCertificate,

                        Request.HTTPBodyReceiveBufferSize,
                        Request.ConsumeChunkedTransferEncodingImmediately,

                        Request.EventTrackingId,
                        Request.CancellationToken);

        }


        #region SendInformationalResponse(StatusCode, HeaderFields = null, CancellationToken = default)

        /// <summary>
        /// Send an interim response ahead of the final one, while the handler is
        /// still working on that (RFC 9110, Section 15.2): a 103 Early Hints,
        /// say, or a 102 Processing.
        /// </summary>
        /// <remarks>
        /// True when it was written. False when nothing was sent, which is not an
        /// error, since an interim response is advisory:
        ///
        ///   * the request is HTTP/1.0, and Section 15.2 says a server MUST NOT
        ///     send a 1xx response to an HTTP/1.0 client;
        ///   * the handler has returned, so the final response is on its way and
        ///     nothing may come before it any more;
        ///   * no server of this library's own is answering the request;
        ///   * the connection failed.
        ///
        /// Throws for what a caller can get wrong: a status code that is not 1xx,
        /// or is 101, which switches protocols and is not interim; a field name
        /// that is not a token; a value that is not printable ASCII; and
        /// Content-Length or Transfer-Encoding, which a server MUST NOT send in a
        /// 1xx response (RFC 9110, Section 8.6; RFC 9112, Section 6.1).
        ///
        /// Whether to send one at all is the application's decision. RFC 8297's
        /// security considerations note that an HTTP/1.1 client which takes a 1xx
        /// for the final response misreads everything after it on the
        /// connection.
        /// </remarks>
        /// <param name="StatusCode">A 1xx status code other than 101.</param>
        /// <param name="HeaderFields">The header fields of the interim response, in order.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        public async Task<Boolean> SendInformationalResponse(HTTPStatusCode                              StatusCode,
                                                             IEnumerable<KeyValuePair<String, String>>?  HeaderFields        = null,
                                                             CancellationToken                           CancellationToken   = default)
        {

            if (StatusCode.Code is < 100 or >= 200 || StatusCode.Code == 101)
                throw new ArgumentException($"{StatusCode.Code} is not an interim status code (RFC 9110, Section 15.2).", nameof(StatusCode));

            var head = new StringBuilder($"HTTP/1.1 {StatusCode.Code} {StatusCode.Name}\r\n");

            foreach (var field in HeaderFields ?? [])
            {

                if (field.Key.Length == 0 || !field.Key.All(IsFieldNameCharacter))
                    throw new ArgumentException($"'{field.Key}' is not a field name.", nameof(HeaderFields));

                if (field.Key.Equals("Content-Length",    StringComparison.OrdinalIgnoreCase) ||
                    field.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase))
                {
                    throw new ArgumentException($"A 1xx response has no content, so it MUST NOT carry {field.Key}.", nameof(HeaderFields));
                }

                if (!field.Value.All(character => character is '\t' or >= ' ' and <= '~'))
                    throw new ArgumentException($"The value of '{field.Key}' is not printable ASCII.", nameof(HeaderFields));

                head.Append(field.Key).Append(": ").Append(field.Value).Append("\r\n");

            }

            head.Append("\r\n");

            if (ProtocolVersion != HTTPVersion.HTTP_1_1 || InformationalResponses is null)
                return false;

            return await InformationalResponses.Send(
                             Encoding.ASCII.GetBytes(head.ToString()),
                             CancellationToken
                         ).ConfigureAwait(false);

        }

        #endregion

        #region SendEarlyHints           (Links, CancellationToken = default)

        /// <summary>
        /// Send a 103 Early Hints (RFC 8297) with these links, typically
        /// rel="preload", so that a client can start fetching what the final
        /// response will need while the handler is still working on it.
        /// </summary>
        /// <remarks>
        /// The links are hints about the final response, not a part of it: put
        /// them on the final response as well where they belong there. True and
        /// false mean what they mean for <see cref="SendInformationalResponse"/>.
        /// </remarks>
        /// <param name="Links">The links to hint at.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        public Task<Boolean> SendEarlyHints(HTTPLinks          Links,
                                            CancellationToken  CancellationToken   = default)

            => SendInformationalResponse(
                   HTTPStatusCode.EarlyHints,
                   [ new (HTTPResponseHeaderField.Link.Name, Links.ToString()) ],
                   CancellationToken
               );

        #endregion

        #region (private static) IsFieldNameCharacter(Character)

        // tchar (RFC 9110, Section 5.6.2).
        private static Boolean IsFieldNameCharacter(Char Character)

            => Character is >= 'a' and <= 'z'
                         or >= 'A' and <= 'Z'
                         or >= '0' and <= '9'
                         or '!' or '#' or '$' or '%' or '&' or '\'' or '*' or '+'
                         or '-' or '.' or '^' or '_' or '`' or '|' or '~';

        #endregion


        #region TryValidateRequestTarget(HTTPMethod, RequestTarget, out ErrorStatusCode, out ErrorDescription)

        private static readonly UTF8Encoding strictUTF8Encoding = new (
                                                                        encoderShouldEmitUTF8Identifier: false,
                                                                        throwOnInvalidBytes:             true
                                                                    );

        private static Boolean IsTokenCharacter(Char Character)
            => Character is >= 'a' and <= 'z' or
                            >= 'A' and <= 'Z' or
                            >= '0' and <= '9' or
                            '!' or '#' or '$' or '%' or '&' or '\'' or '*' or '+' or '-' or '.' or
                            '^' or '_' or '`' or '|' or '~';

        private static Boolean IsValidHeaderFieldName(ReadOnlySpan<Char> FieldName)
        {

            foreach (var character in FieldName)
                if (!IsTokenCharacter(character))
                    return false;

            return FieldName.Length > 0;

        }

        private static Boolean IsValidHeaderFieldValue(ReadOnlySpan<Char> FieldValue)
        {

            foreach (var character in FieldValue)
                if (character is not ('\t' or
                                      >= ' '      and <= '~' or
                                      >= '\u0080' and <= '\u00FF'))
                    return false;

            return true;

        }

        private static Boolean IsValidRequestHostHeader(String HostHeader)
            => HostHeader.IsNotNullOrEmpty() &&
               HostHeader != "*" &&
               !HostHeader.EndsWith(":*", StringComparison.Ordinal) &&
               !HostHeader.Any(Char.IsWhiteSpace) &&
               !HostHeader.Contains('@') &&
               HTTPHostname.TryParse(HostHeader, out _);

        private static Boolean TrySplitStrictRequestLine(String                  RequestLine,
                                                         [NotNullWhen(true)] out String[]?  Parts)
        {

            Parts = null;

            var firstSpace  = RequestLine.IndexOf(' ');
            var secondSpace = firstSpace > 0
                                  ? RequestLine.IndexOf(' ', firstSpace + 1)
                                  : -1;

            if (firstSpace  <= 0 ||
                secondSpace <= firstSpace + 1 ||
                secondSpace == RequestLine.Length - 1 ||
                RequestLine.IndexOf(' ', secondSpace + 1) >= 0 ||
                RequestLine.Contains('\t'))
            {
                return false;
            }

            Parts = [
                        RequestLine[..firstSpace],
                        RequestLine[(firstSpace + 1)..secondSpace],
                        RequestLine[(secondSpace + 1)..]
                    ];

            return true;

        }

        private static Boolean TrySplitStrictHeaderLines(String                  HTTPHeader,
                                                          [NotNullWhen(true)] out String[]?  HeaderLines)
        {

            HeaderLines = null;

            for (var i = 0; i < HTTPHeader.Length; i++)
            {
                if (HTTPHeader[i] == '\r')
                {
                    if (i + 1 >= HTTPHeader.Length || HTTPHeader[i + 1] != '\n')
                        return false;

                    i++;
                }
                else if (HTTPHeader[i] == '\n')
                    return false;
            }

            var headerWithoutTrailingCRLF = HTTPHeader.EndsWith("\r\n", StringComparison.Ordinal)
                                                ? HTTPHeader[..^2]
                                                : HTTPHeader;

            HeaderLines = headerWithoutTrailingCRLF.Split(
                              [ "\r\n" ],
                              StringSplitOptions.None
                          );

            return HeaderLines.Length >= 1 &&
                   HeaderLines.All(line => line.Length > 0);

        }

        private static Boolean IsHexDigit(Char Character)
            => Character is >= '0' and <= '9' or
                            >= 'a' and <= 'f' or
                            >= 'A' and <= 'F';

        private static Byte HexValue(Char Character)
            => Character is >= '0' and <= '9'
                   ? (Byte) (Character - '0')
                   : Character is >= 'a' and <= 'f'
                         ? (Byte) (Character - 'a' + 10)
                         : (Byte) (Character - 'A' + 10);

        private static Boolean IsPathCharacter(Char Character)
            => Character is >= 'a' and <= 'z' or
                            >= 'A' and <= 'Z' or
                            >= '0' and <= '9' or
                            '-' or '.' or '_' or '~' or
                            '!' or '$' or '&' or '\'' or '(' or ')' or '*' or '+' or ',' or ';' or '=' or
                            ':' or '@';

        private static Boolean ContainsPercentTriplet(String Text)
        {

            for (var i = 0; i + 2 < Text.Length; i++)
            {
                if (Text[i]     == '%' &&
                    IsHexDigit(Text[i + 1]) &&
                    IsHexDigit(Text[i + 2]))
                {
                    return true;
                }
            }

            return false;

        }

        private static Boolean TryDecodeAndValidatePathSegment(String                              RawSegment,
                                                               Func<Boolean>                       MayContainPercentTriplets,
                                                               [NotNullWhen(true)]  out String?  DecodedSegment,
                                                               [NotNullWhen(false)] out String?  ErrorDescription)
        {

            DecodedSegment   = null;
            ErrorDescription = null;
            var bytes = new List<Byte>(RawSegment.Length);

            for (var i = 0; i < RawSegment.Length; i++)
            {
                var character = RawSegment[i];

                if (character == '%')
                {
                    if (i + 2 >= RawSegment.Length ||
                        !IsHexDigit(RawSegment[i + 1]) ||
                        !IsHexDigit(RawSegment[i + 2]))
                    {
                        ErrorDescription = "The request-target contains an invalid percent-encoding.";
                        return false;
                    }

                    bytes.Add((Byte) ((HexValue(RawSegment[i + 1]) << 4) |
                                       HexValue(RawSegment[i + 2])));
                    i += 2;
                }
                else
                {
                    if (character > '\u007F' || !IsPathCharacter(character))
                    {
                        ErrorDescription = "The request-target contains an invalid path character.";
                        return false;
                    }

                    bytes.Add((Byte) character);
                }
            }

            try
            {
                DecodedSegment = strictUTF8Encoding.GetString([.. bytes]).
                                                    Normalize(NormalizationForm.FormC);
            }
            catch (DecoderFallbackException)
            {
                ErrorDescription = "The request-target contains invalid UTF-8 percent-encoding.";
                return false;
            }

            if (DecodedSegment is "." or "..")
            {
                ErrorDescription = "Dot-segments are not accepted in request-target paths.";
                return false;
            }

            if (DecodedSegment.Contains('/') || DecodedSegment.Contains('\\'))
            {
                ErrorDescription = "Encoded path separators are not accepted in request-target paths.";
                return false;
            }

            if (DecodedSegment.Any(character => Char.IsControl(character)))
            {
                ErrorDescription = "Control characters are not accepted in request-target paths.";
                return false;
            }

            // RFC 3986, Section 2.4: "Implementations must not percent-encode or
            // decode the same string more than once". Whether one here does cannot
            // be seen from the path, so "%252F" is refused - unless the application
            // says that nothing decodes this path again. It is data then: the '%'
            // of a name, which Section 2.1 has encoded as "%25".
            if (ContainsPercentTriplet(DecodedSegment) && !MayContainPercentTriplets())
            {
                ErrorDescription = "Double-encoded request-target path data is not accepted.";
                return false;
            }

            return true;

        }

        private static Boolean TryNormalizeOriginFormPath(String                              RequestTarget,
                                                          AHTTPServer?                        HTTPServer,
                                                          [NotNullWhen(true)]  out String?  NormalizedPath,
                                                          [NotNullWhen(false)] out String?  ErrorDescription)
        {

            NormalizedPath   = null;
            ErrorDescription = null;

            var queryStart = RequestTarget.IndexOf('?');
            var rawPath    = queryStart >= 0
                                 ? RequestTarget[..queryStart]
                                 : RequestTarget;

            if (rawPath.Contains("//", StringComparison.Ordinal))
            {
                ErrorDescription = "Repeated path separators are not accepted.";
                return false;
            }

            if (rawPath.Contains('\\'))
            {
                ErrorDescription = "Backslashes are not accepted in request-target paths.";
                return false;
            }

            // Asked once for a path, and only for one it matters to.
            Boolean? mayContainPercentTriplets = null;

            Boolean MayContainPercentTriplets()
                => mayContainPercentTriplets ??= HTTPServer?.PercentTripletsAreServed(rawPath) ?? false;

            var decodedSegments = new List<String>();

            foreach (var segment in rawPath.Split('/', StringSplitOptions.None))
            {
                if (!TryDecodeAndValidatePathSegment(segment, MayContainPercentTriplets, out var decodedSegment, out ErrorDescription))
                    return false;

                decodedSegments.Add(decodedSegment);
            }

            NormalizedPath = String.Join('/', decodedSegments);

            return true;

        }

        /// <summary>
        /// Validate a request-target and return its path, normalised.
        /// </summary>
        /// <param name="HTTPServer">The HTTP server that received the request, whose <see cref="AHTTPServer.MayContainPercentTriplets"/> is asked; null for none.</param>
        /// <param name="TargetScheme">The scheme of an absolute-form target, in lower case; null for every other form.</param>
        /// <param name="TargetAuthority">The authority of an absolute-form target, which replaces the Host field; null for every other form.</param>
        /// <param name="OriginFormTarget">The path and query of an absolute-form target; null for every other form.</param>
        private static Boolean TryValidateRequestTarget(HTTPMethod                          HTTPMethod,
                                                        String                              RequestTarget,
                                                        AHTTPServer?                        HTTPServer,
                                                        [NotNullWhen(true)] out String?    NormalizedPath,
                                                        out String?                         TargetScheme,
                                                        out String?                         TargetAuthority,
                                                        out String?                         OriginFormTarget,
                                                        out HTTPStatusCode?                 ErrorStatusCode,
                                                        [NotNullWhen(false)] out String?  ErrorDescription)
        {

            NormalizedPath    = null;
            TargetScheme      = null;
            TargetAuthority   = null;
            OriginFormTarget  = null;
            ErrorStatusCode   = null;
            ErrorDescription  = null;

            // Hermod is an origin server and deliberately does not implement CONNECT tunnelling.
            if (HTTPMethod == HTTPMethod.CONNECT)
            {
                ErrorStatusCode   = HTTPStatusCode.NotImplemented;
                ErrorDescription  = "CONNECT tunnelling is not implemented.";
                return false;
            }

            if (RequestTarget == "*")
            {

                if (HTTPMethod == HTTPMethod.OPTIONS)
                {
                    NormalizedPath = "/";
                    return true;
                }

                ErrorStatusCode   = HTTPStatusCode.BadRequest;
                ErrorDescription  = "The asterisk-form request-target is only valid for OPTIONS.";
                return false;

            }

            // Fragments never belong in a request-target.
            if (RequestTarget.Contains('#'))
            {
                ErrorStatusCode   = HTTPStatusCode.BadRequest;
                ErrorDescription  = "Invalid HTTP request-target form.";
                return false;
            }

            var originForm = RequestTarget;

            // RFC 9112, Section 3.2.2: "A server MUST accept the absolute-form in
            // requests", although clients send it mostly to a proxy. Of the
            // schemes, only the two an HTTP server can be authoritative for. The
            // authority replaces the Host field (same section), and the path is
            // held to the rules of an origin-form one, so that both forms of the
            // same target reach the same resource.
            var schemeEnd  = RequestTarget.IndexOf("://", StringComparison.Ordinal);

            if (!RequestTarget.StartsWith('/') && schemeEnd > 0)
            {

                var scheme        = RequestTarget[..schemeEnd].ToLowerInvariant();

                if (scheme != "http" && scheme != "https")
                {
                    ErrorStatusCode   = HTTPStatusCode.BadRequest;
                    ErrorDescription  = "An absolute-form request-target must use the http or https scheme.";
                    return false;
                }

                var rest          = RequestTarget[(schemeEnd + 3)..];
                var authorityEnd  = rest.IndexOfAny([ '/', '?' ]);
                var authority     = authorityEnd < 0 ? rest : rest[..authorityEnd];

                originForm        = authorityEnd < 0 ? "/" : rest[authorityEnd..];

                if (originForm.StartsWith('?'))
                    originForm    = "/" + originForm;

                // RFC 9110, Section 4.2.1: a recipient "MUST reject" an http URI
                // with an empty host as invalid. Section 4.2.4: userinfo "SHOULD"
                // be treated as an error. The rest is what a Host field must be.
                if (!IsValidRequestHostHeader(authority))
                {
                    ErrorStatusCode   = HTTPStatusCode.BadRequest;
                    ErrorDescription  = "Invalid authority in the absolute-form request-target.";
                    return false;
                }

                TargetScheme      = scheme;
                TargetAuthority   = authority;
                OriginFormTarget  = originForm;

            }

            // Authority-form is CONNECT's, which is answered above. Every other
            // request must be in origin form by now.
            if (!originForm.StartsWith('/'))
            {
                ErrorStatusCode   = HTTPStatusCode.BadRequest;
                ErrorDescription  = "Invalid HTTP request-target form.";
                return false;
            }

            if (!TryNormalizeOriginFormPath(originForm, HTTPServer, out NormalizedPath, out ErrorDescription))
            {
                ErrorStatusCode = HTTPStatusCode.BadRequest;
                return false;
            }

            return true;

        }

        #endregion


        #region Parse(RequestTimestamp, HTTPSource, LocalSocket, RemoteSocket, HTTPHeader, HTTPBody = null, HTTPBodyStream = null, HTTPServer = null, ...)

        /// <summary>
        /// Create a new http request header based on the given string representation.
        /// </summary>
        /// <param name="RequestTimestamp">The timestamp of the request.</param>
        /// <param name="HTTPSource">The HTTP source.</param>
        /// <param name="LocalSocket">The local TCP/IP socket.</param>
        /// <param name="RemoteSocket">The remote TCP/IP socket.</param>
        /// <param name="HTTPHeader">A valid string representation of a http request header.</param>
        /// <param name="HTTPBody">The HTTP body as an array of bytes.</param>
        /// <param name="HTTPBodyStream">The HTTP body as an stream of bytes.</param>
        /// <param name="HTTPServer">An optional HTTP server that has received this request.</param>
        /// 
        /// <param name="HTTPBodyReceiveBufferSize">The size of the HTTP body receive buffer.</param>
        /// <param name="EventTrackingId">An unique event tracking identification for correlating this request with other events.</param>
        /// <param name="CancellationToken">A token to cancel the HTTP request processing.</param>
        public static Boolean TryParse(DateTimeOffset                          RequestTimestamp,
                                       HTTPSource                              HTTPSource,
                                       IPSocket                                LocalSocket,
                                       IPSocket                                RemoteSocket,

                                       String                                  HTTPHeader,

                                       [NotNullWhen(true)]  out HTTPRequest?   HTTPRequest,
                                       [NotNullWhen(false)] out HTTPResponse?  HTTPResponse,

                                       Byte[]?                                 HTTPBody                    = null,
                                       Stream?                                 HTTPBodyStream              = null,
                                       AHTTPServer?                        HTTPServer                  = null,
                                       X509Certificate2?                       ServerCertificate           = null,
                                       X509Certificate2?                       ClientCertificate           = null,

                                       UInt32                                  HTTPBodyReceiveBufferSize   = DefaultHTTPBodyReceiveBufferSize,
                                       EventTracking_Id?                       EventTrackingId             = null,
                                       CancellationToken                       CancellationToken           = default)
        {

            HTTPRequest   = null;
            HTTPResponse  = null;

            var eventTrackingId = EventTrackingId ?? EventTracking_Id.New;

            try
            {

                #region Process first line...

                if (!TrySplitStrictHeaderLines(HTTPHeader, out var allLines))
                {

                    HTTPResponse = new HTTPResponse.Builder(

                                       Illias.Timestamp.Now,
                                       eventTrackingId,
                                       TimeSpan.Zero,

                                       HTTPSource,
                                       LocalSocket,
                                       RemoteSocket,
                                       ConnectionType.Close,

                                       HTTPStatusCode.BadRequest,
                                       "Invalid HTTP header!",
                                       CancellationToken

                                   );

                    return false;

                }

                var firstPDULine = allLines.First();
                if (firstPDULine.IsNullOrEmpty())
                {

                    HTTPResponse = new HTTPResponse.Builder(

                                       Illias.Timestamp.Now,
                                       eventTrackingId,
                                       TimeSpan.Zero,

                                       HTTPSource,
                                       LocalSocket,
                                       RemoteSocket,
                                       ConnectionType.Close,

                                       HTTPStatusCode.BadRequest,
                                       "Invalid first HTTP PDU line!",
                                       CancellationToken

                                   );

                    return false;

                }

                #endregion

                #region ...process all other header lines

                var headerFields = NewHeaderFields();

                foreach (var headerLine in allLines.Skip(1))
                {

                    if (headerLine.IsNullOrEmpty())
                        break;

                    var colon = headerLine.IndexOf(':');

                    if (colon < 0 ||
                        !IsValidHeaderFieldName (headerLine.AsSpan(0, colon)) ||
                        !IsValidHeaderFieldValue(headerLine.AsSpan(colon + 1)))
                    {
                        throw new FormatException("Invalid HTTP header field line.");
                    }

                    else
                    {

                        var key   = headerLine[..colon];
                        var value = headerLine.AsSpan(colon + 1).Trim(" \t").ToString();

                        if (key.IsNotNullOrEmpty())
                        {

                            if (!headerFields.ContainsKey(key))
                                headerFields.TryAdd(key, value);

                            else
                            {

                                if (key.Equals(HTTPHeaderField.ContentLength.Name, StringComparison.OrdinalIgnoreCase))
                                    headerFields[key] = new[] { headerFields[key]?.ToString() ?? String.Empty, value };

                                else if (key.Equals(HTTPHeaderField.TransferEncoding.Name, StringComparison.OrdinalIgnoreCase))
                                {
                                    var existingValue = headerFields[key] switch
                                    {
                                        String   text   => text,
                                        String[] values => String.Join(", ", values),
                                        _               => headerFields[key]?.ToString() ?? String.Empty
                                    };

                                    headerFields[key] = $"{existingValue}, {value}";
                                }

                                else if (key.Equals("Host",                StringComparison.OrdinalIgnoreCase) ||
                                         key.Equals("Authorization",       StringComparison.OrdinalIgnoreCase) ||
                                         key.Equals("Proxy-Authorization", StringComparison.OrdinalIgnoreCase) ||
                                         key.Equals("Content-Type",        StringComparison.OrdinalIgnoreCase))
                                {
                                    throw new FormatException($"Duplicate {key} header field is not accepted.");
                                }

                                else if (key.Equals("Cookie", StringComparison.OrdinalIgnoreCase))
                                    headerFields[key] = $"{headerFields[key]}; {value}";

                                // A list on more than one line is one list (RFC 9110, Section 5.3).
                                // Any other field may not come twice: what its two values
                                // would mean, no definition says.
                                else if (HTTPHeaderField.IsListBasedField(key))
                                    headerFields[key] = $"{headerFields[key]}, {value}";

                                else
                                    throw new FormatException($"Duplicate {key} header field is not accepted.");

                            }

                        }

                    }

                }

                #endregion


                #region Validate HTTP message framing

                var framingError = default(String);

                if (headerFields.TryGetValue(HTTPHeaderField.ContentLength.Name, out var contentLengthValue) &&
                    (contentLengthValue is not String contentLengthText ||
                     contentLengthText.Contains(",")))
                {
                    framingError = "Duplicate or list-valued Content-Length is not accepted.";
                }

                if (framingError is null &&
                    headerFields.TryGetValue(HTTPHeaderField.ContentLength.Name, out contentLengthValue) &&
                    (contentLengthValue is not String validatedContentLengthText ||
                     validatedContentLengthText.IsNullOrEmpty() ||
                     !validatedContentLengthText.All(character => character >= '0' && character <= '9') ||
                     !UInt64.TryParse(validatedContentLengthText, out _)))
                {
                    framingError = "Content-Length must be a non-negative decimal integer.";
                }

                if (headerFields.ContainsKey(HTTPHeaderField.ContentLength.Name) &&
                    headerFields.ContainsKey(HTTPHeaderField.TransferEncoding.Name))
                {
                    framingError = "Content-Length and Transfer-Encoding must not be used together.";
                }

                if (headerFields.TryGetValue(HTTPHeaderField.TransferEncoding.Name, out var transferEncodingValue) &&
                    transferEncodingValue is String transferEncodingText)
                {
                    var transferCodings = transferEncodingText.Split(",", StringSplitOptions.TrimEntries);

                    if (transferCodings.Length == 0 ||
                        transferCodings.Any(String.IsNullOrEmpty) ||
                        !transferCodings[^1].Equals("chunked", StringComparison.OrdinalIgnoreCase))
                    {
                        framingError = "The final request transfer coding must be chunked.";
                    }

                    // Stricter than RFC 9112 requires, and deliberately so, which
                    // is why it is a check of its own with its own message rather
                    // than another clause above.
                    //
                    // Section 6.1 forbids a SENDER to apply the chunked coding more
                    // than once and states no matching recipient rule, and item 4
                    // of Section 6.3 does not fire because chunked IS the final
                    // coding here. So this is a choice, not a requirement. It is
                    // made because no conforming client can produce the message,
                    // because Go's net/http (501) and Node's node:http (400) both
                    // refuse it, and because a recipient that accepts it disagrees
                    // about where the body ends with every recipient that does not
                    // - which is the whole of what request smuggling is. Found by
                    // the A6 differential; filed as H-29.
                    else if (transferCodings.Count(coding => coding.Equals("chunked", StringComparison.OrdinalIgnoreCase)) > 1)
                    {
                        framingError = "The chunked transfer coding must not be applied more than once.";
                    }
                }

                if (framingError is not null)
                {
                    HTTPResponse = new HTTPResponse.Builder(

                                       Illias.Timestamp.Now,
                                       eventTrackingId,
                                       TimeSpan.Zero,

                                       HTTPSource,
                                       LocalSocket,
                                       RemoteSocket,
                                       ConnectionType.Close,

                                       HTTPStatusCode.BadRequest,
                                       framingError,
                                       CancellationToken

                                   );

                    return false;
                }

                // RFC 9112, Section 6.1: "A server that receives a request
                // message with a transfer coding it does not understand SHOULD
                // respond with 501 (Not Implemented)." The framing is sound -
                // chunked is final - but the octets under it are not the
                // content until the other codings are undone, and until
                // 2026-11-27 they were handed on as the content, whatever the
                // coding was called.
                if (transferEncodingValue is String transferCodingsText &&
                    !HTTPTransferCoding.TryGetCodingsToUndo(transferCodingsText.Split(",", StringSplitOptions.TrimEntries),
                                                            out _,
                                                            out var unsupportedTransferCoding))
                {

                    HTTPResponse = new HTTPResponse.Builder(

                                       Illias.Timestamp.Now,
                                       eventTrackingId,
                                       TimeSpan.Zero,

                                       HTTPSource,
                                       LocalSocket,
                                       RemoteSocket,
                                       ConnectionType.Close,

                                       HTTPStatusCode.NotImplemented,
                                       $"The transfer coding '{unsupportedTransferCoding}' is not implemented.",
                                       CancellationToken

                                   );

                    return false;

                }

                #endregion


                // 1st line of the request

                #region Parse method

                if (!TrySplitStrictRequestLine(firstPDULine, out var httpMethodHeader))
                {

                    HTTPResponse = new HTTPResponse.Builder(

                                       Illias.Timestamp.Now,
                                       eventTrackingId,
                                       TimeSpan.Zero,

                                       HTTPSource,
                                       LocalSocket,
                                       RemoteSocket,
                                       ConnectionType.Close,

                                       HTTPStatusCode.BadRequest,
                                       "Invalid HTTP request line!",
                                       CancellationToken

                                   );

                    return false;

                }

                // e.g: PROPFIND /file/file Name HTTP/1.1
                if (httpMethodHeader.Length != 3)
                {

                    HTTPResponse = new HTTPResponse.Builder(

                                       Illias.Timestamp.Now,
                                       eventTrackingId,
                                       TimeSpan.Zero,

                                       HTTPSource,
                                       LocalSocket,
                                       RemoteSocket,
                                       ConnectionType.Close,

                                       HTTPStatusCode.BadRequest,
                                       "Invalid first HTTP PDU line!",
                                       CancellationToken

                                   );

                    return false;

                }

                // Parse HTTP method
                // Probably not useful to define here, as we can not send a response having an "Allow-header" here!
                if (!HTTPMethod.TryParse(httpMethodHeader[0], out var httpMethod, out _))
                {

                    HTTPResponse = new HTTPResponse.Builder(

                                       Illias.Timestamp.Now,
                                       eventTrackingId,
                                       TimeSpan.Zero,

                                       HTTPSource,
                                       LocalSocket,
                                       RemoteSocket,
                                       ConnectionType.Close,

                                       HTTPStatusCode.BadRequest,
                                       "Invalid HTTP method!",
                                       CancellationToken

                                   );

                    return false;

                }

                #endregion

                #region Parse protocol name and -version

                var protocol          = httpMethodHeader[2];
                var slashIndex        = protocol.IndexOf('/');
                var protocolNameValid = slashIndex == 4 &&
                                         protocol.LastIndexOf('/') == slashIndex &&
                                         protocol.StartsWith("HTTP/", StringComparison.Ordinal);

                if (!protocolNameValid)
                {

                    HTTPResponse = new HTTPResponse.Builder(

                                       Illias.Timestamp.Now,
                                       eventTrackingId,
                                       TimeSpan.Zero,

                                       HTTPSource,
                                       LocalSocket,
                                       RemoteSocket,
                                       ConnectionType.Close,

                                       HTTPStatusCode.BadRequest,
                                       "Invalid protocol!",
                                       CancellationToken

                                   );

                    return false;

                }

                var versionValid = protocol.Length == 8 &&
                                   protocol[5] >= '0' && protocol[5] <= '9' &&
                                   protocol[6] == '.' &&
                                   protocol[7] >= '0' && protocol[7] <= '9';

                if (!versionValid ||
                    !HTTPVersion.TryParse(protocol[5..], out var httpProtocolVersion))
                {

                    HTTPResponse = new HTTPResponse.Builder(

                                       Illias.Timestamp.Now,
                                       eventTrackingId,
                                       TimeSpan.Zero,

                                       HTTPSource,
                                       LocalSocket,
                                       RemoteSocket,
                                       ConnectionType.Close,

                                       HTTPStatusCode.BadRequest,
                                       "Invalid HTTP version!",
                                       CancellationToken

                                   );

                    return false;

                }

                if (httpProtocolVersion != HTTPVersion.HTTP_1_0 && httpProtocolVersion != HTTPVersion.HTTP_1_1)
                {

                    HTTPResponse = new HTTPResponse.Builder(

                                       Illias.Timestamp.Now,
                                       eventTrackingId,
                                       TimeSpan.Zero,

                                       HTTPSource,
                                       LocalSocket,
                                       RemoteSocket,
                                       ConnectionType.Close,

                                       HTTPStatusCode.HTTPVersionNotSupported,
                                       null, //e.Message,
                                       CancellationToken

                                   );

                    return false;

                }

                #endregion

                #region Parse Path

                var rawURL     = httpMethodHeader[1];

                if (!TryValidateRequestTarget(
                         httpMethod,
                         rawURL,
                         HTTPServer,
                         out var normalizedPath,
                         out var targetScheme,
                         out var targetAuthority,
                         out var originFormTarget,
                         out var requestTargetErrorStatusCode,
                         out var requestTargetErrorDescription
                     ))
                {

                    HTTPResponse = new HTTPResponse.Builder(

                                       Illias.Timestamp.Now,
                                       eventTrackingId,
                                       TimeSpan.Zero,

                                       HTTPSource,
                                       LocalSocket,
                                       RemoteSocket,
                                       ConnectionType.Close,

                                       requestTargetErrorStatusCode!,
                                       requestTargetErrorDescription,
                                       CancellationToken

                                   );

                    return false;

                }

                var originForm = originFormTarget ?? rawURL;
                var parsedURL  = originForm.Split(urlSeparator, 2, StringSplitOptions.None);
                var path       = HTTPPath.Parse(normalizedPath);

                if (path == "")
                    path = HTTPPath.Root;

                #endregion

                #region Parse QueryString (optional)

                QueryString? queryString = null;

                // Parse QueryString after '?'
                if (originForm.IndexOf('?') > -1 && parsedURL[1].IsNeitherNullNorEmpty())
                    queryString = QueryString.Parse(parsedURL[1]);
                else
                    queryString = QueryString.Empty;

                #endregion


                // 2nd line of the request

                #region Check Host header

                // RFC 9110, Section 7.2: a client MUST send a Host header field in an
                // HTTP/1.1 request, and a server MUST respond with 400 (Bad Request) to
                // any HTTP/1.1 request message that lacks one, carries more than one, or
                // carries one whose field value is invalid.

                // That holds for a request-target in absolute form as well, whose
                // authority then replaces the field below.
                if (httpProtocolVersion == HTTPVersion.HTTP_1_1 &&
                    (!headerFields.TryGetValue(HTTPRequestHeaderField.Host.Name, out var hostHeaderRAW) ||
                     hostHeaderRAW is not String hostHeaderString ||
                     !IsValidRequestHostHeader(hostHeaderString)))
                {

                    HTTPResponse = new HTTPResponse.Builder(

                                       Illias.Timestamp.Now,
                                       eventTrackingId,
                                       TimeSpan.Zero,

                                       HTTPSource,
                                       LocalSocket,
                                       RemoteSocket,
                                       ConnectionType.Close,

                                       HTTPStatusCode.BadRequest,
                                       "The HTTP request must have have a valid HOST header!",
                                       CancellationToken

                                   );

                    return false;

                }

                // RFC 9112, Section 3.2.2: an origin server receiving the absolute-form
                // "MUST ignore the received Host header field (if any) and instead use
                // the host information of the request-target". So routing, the check
                // for misdirected requests and the handler all see the target's.
                if (targetAuthority is not null)
                    headerFields[HTTPRequestHeaderField.Host.Name] = targetAuthority;

                #endregion


                HTTPRequest = new HTTPRequest(

                                  RequestTimestamp,
                                  HTTPSource,
                                  LocalSocket,
                                  RemoteSocket,

                                  HTTPHeader,
                                  firstPDULine,
                                  httpMethod,
                                  rawURL,
                                  path,
                                  queryString,
                                  protocol[..slashIndex],
                                  httpProtocolVersion,
                                  headerFields,

                                  HTTPBody,
                                  HTTPBodyStream,
                                  HTTPServer,
                                  ServerCertificate,
                                  ClientCertificate,

                                  //HTTPBodyReceiveBufferSize,
                                  eventTrackingId,
                                  CancellationToken

                              );

                HTTPRequest.TargetScheme      = targetScheme;
                HTTPRequest.originFormTarget  = originFormTarget;

                #region Who is on the other side, according to the proxies in between

                // RFC 7239, Section 7.4: Forwarded is the standardised form of
                // the X-Forwarded-For family and is preferred where a proxy
                // sent both, because its grammar can say which hop each address
                // belongs to. Only "for" nodes that are addresses can be
                // recorded - "unknown" and obfuscated identifiers are exactly
                // the cases where a node declined to give one, and inventing an
                // address for them would be worse than having none.
                //
                // The socket stays the socket. All of this is hearsay from
                // whoever wrote it (Section 8.1) and trivially forged by the
                // client when no proxy strips it, so it is recorded *beside*
                // the peer address and never instead of it.
                var forwardedFor = HTTPRequest.Forwarded.
                                       Where (element => element.For?.IPAddress is not null).
                                       Select(element => element.For!.IPAddress!.Value).
                                       ToArray();

                if (forwardedFor.Length == 0)
                    forwardedFor = [.. HTTPRequest.X_Forwarded_For];

                if (forwardedFor.Length != 0)
                    HTTPRequest.HTTPSource = new HTTPSource(
                                                 HTTPRequest.RemoteSocket,
                                                 forwardedFor
                                             );

                #endregion

                return true;

            }
            catch (Exception e) {

                DebugX.LogT($"Could not parse HTTP request: {e.Message}");

                HTTPResponse = new HTTPResponse.Builder(

                                   Illias.Timestamp.Now,
                                   eventTrackingId,
                                   TimeSpan.Zero,

                                   HTTPSource,
                                   LocalSocket,
                                   RemoteSocket,
                                   ConnectionType.Close,

                                   HTTPStatusCode.BadRequest,
                                   e.Message,
                                   CancellationToken

                               );

            }

            return false;

        }

        #endregion


        #region (static) TryParse(Text,        out Request, Timestamp = null, HTTPSource = null, LocalSocket = null, HTTPServer = null, ...)

        /// <summary>
        /// Parse the given text as a HTTP request.
        /// </summary>
        /// <param name="Text">A text representation of a HTTP request.</param>
        /// <param name="Request">The parsed HTTP request.</param>
        /// 
        /// <param name="Timestamp">The optional timestamp of the request.</param>
        /// <param name="HTTPSource">The optional remote TCP socket of the request.</param>
        /// <param name="LocalSocket">The optional local TCP socket of the request.</param>
        /// <param name="RemoteSocket">The optional remote TCP socket of the request.</param>
        /// <param name="HTTPServer">The optional HTTP server who has received this request.</param>
        /// 
        /// <param name="EventTrackingId">The optional event tracking identification of the request.</param>
        /// <param name="CancellationToken">A token to cancel the HTTP request processing.</param>
        public static Boolean TryParse(String                                Text,
                                       [NotNullWhen(true)] out HTTPRequest?  Request,

                                       DateTimeOffset?                       Timestamp           = null,
                                       HTTPSource?                           HTTPSource          = null,
                                       IPSocket?                             LocalSocket         = null,
                                       IPSocket?                             RemoteSocket        = null,
                                       HTTPTestServer?                       HTTPServer          = null,

                                       EventTracking_Id?                     EventTrackingId     = null,
                                       CancellationToken                     CancellationToken   = default)
        {

            if (Text.IsNeitherNullNorEmpty())
            {

                try
                {

                    String? Header       = null;
                    Byte[]? Body         = null;
                    var     EndOfHeader  = Text.IndexOf("\r\n\r\n");

                    if (EndOfHeader == -1)
                        Header  = Text;

                    else
                    {

                        Header  = Text[..(EndOfHeader + 2)];

                        if (EndOfHeader + 4 < Text.Length)
                            Body  = Text[(EndOfHeader + 4)..].ToUTF8Bytes();

                    }


                    Request = new HTTPRequest(
                                  Timestamp    ?? Illias.Timestamp.Now,
                                  HTTPSource   ?? new HTTPSource(IPSocket.LocalhostV4(IPPort.HTTPS)),
                                  LocalSocket  ?? IPSocket.LocalhostV4(IPPort.HTTPS),
                                  RemoteSocket ?? IPSocket.LocalhostV4(IPPort.HTTPS),

                                  Header,
                                  Body,

                                  HTTPServer:        HTTPServer,
                                  EventTrackingId:    EventTrackingId,
                                  CancellationToken:  CancellationToken
                              );

                    var httpSources = Request.X_Forwarded_For;
                    if (httpSources.Any())
                    {
                        Request.HTTPSource = new HTTPSource(
                            Request.RemoteSocket,
                            httpSources.Skip(1)
                        );
                    }

                    return true;

                }
                catch (Exception e)
                {
                    DebugX.LogT("Could not parse HTTP request: " + e.Message);
                }

            }

            Request = null;
            return false;

        }

        #endregion

        #region (static) TryParse(Text,  Body, out Request, Timestamp = null, HTTPSource = null, LocalSocket = null, HTTPServer = null, ...)

        /// <summary>
        /// Parse the given text as a HTTP request.
        /// </summary>
        /// <param name="Text">A text representation of a HTTP request.</param>
        /// <param name="Body">The body of the HTTP request.</param>
        /// <param name="Request">The parsed HTTP request.</param>
        /// 
        /// <param name="Timestamp">The optional timestamp of the request.</param>
        /// <param name="HTTPSource">The optional remote TCP socket of the request.</param>
        /// <param name="LocalSocket">The optional local TCP socket of the request.</param>
        /// <param name="RemoteSocket">The optional remote TCP socket of the request.</param>
        /// <param name="HTTPServer">The optional HTTP server who has received this request.</param>
        /// 
        /// <param name="EventTrackingId">The optional event tracking identification of the request.</param>
        /// <param name="CancellationToken">A token to cancel the HTTP request processing.</param>
        public static Boolean TryParse(String                                Text,
                                       Byte[]                                Body,
                                       [NotNullWhen(true)] out HTTPRequest?  Request,

                                       DateTimeOffset?                       Timestamp           = null,
                                       HTTPSource?                           HTTPSource          = null,
                                       IPSocket?                             LocalSocket         = null,
                                       IPSocket?                             RemoteSocket        = null,
                                       HTTPTestServer?                       HTTPServer          = null,

                                       EventTracking_Id?                     EventTrackingId     = null,
                                       CancellationToken                     CancellationToken   = default)
        {

            if (Text.IsNeitherNullNorEmpty())
            {

                try
                {

                    var EndOfHeader = Text.IndexOf("\r\n\r\n");

                    Request = new HTTPRequest(
                                  Timestamp    ?? Illias.Timestamp.Now,
                                  HTTPSource   ?? new HTTPSource(IPSocket.LocalhostV4(IPPort.HTTPS)),
                                  LocalSocket  ?? IPSocket.LocalhostV4(IPPort.HTTPS),
                                  RemoteSocket ?? IPSocket.LocalhostV4(IPPort.HTTPS),

                                  EndOfHeader == -1 ? Text : Text[..(EndOfHeader + 2)],
                                  Body,

                                  HTTPServer:         HTTPServer,
                                  EventTrackingId:    EventTrackingId,
                                  CancellationToken:  CancellationToken
                              );

                    var httpSources = Request.X_Forwarded_For;
                    if (httpSources.Any())
                    {
                        Request.HTTPSource = new HTTPSource(
                            Request.RemoteSocket,
                            httpSources.Skip(1)
                        );
                    }

                    return true;

                }
                catch (Exception e)
                {
                    DebugX.LogT("Could not parse HTTP request: " + e.Message);
                }

            }

            Request = null;
            return false;

        }


        /// <summary>
        /// Parse the given text as a HTTP request.
        /// </summary>
        /// <param name="Text">A text representation of a HTTP request.</param>
        /// <param name="Body">The body of the HTTP request.</param>
        /// <param name="Request">The parsed HTTP request.</param>
        /// 
        /// <param name="Timestamp">The optional timestamp of the request.</param>
        /// <param name="HTTPSource">The optional remote TCP socket of the request.</param>
        /// <param name="LocalSocket">The optional local TCP socket of the request.</param>
        /// <param name="HTTPServer">The optional HTTP server who has received this request.</param>
        /// 
        /// <param name="EventTrackingId">The optional event tracking identification of the request.</param>
        /// <param name="CancellationToken">A token to cancel the HTTP request processing.</param>
        public static Boolean TryParse(String               Text,
                                       Stream               Body,
                                       out HTTPRequest?     Request,

                                       DateTimeOffset?      Timestamp           = null,
                                       HTTPSource?          HTTPSource          = null,
                                       IPSocket?            LocalSocket         = null,
                                       IPSocket?            RemoteSocket        = null,
                                       HTTPTestServer?      HTTPServer          = null,

                                       EventTracking_Id?    EventTrackingId     = null,
                                       CancellationToken    CancellationToken   = default)
        {

            if (Text.IsNeitherNullNorEmpty())
            {

                try
                {

                    var EndOfHeader = Text.IndexOf("\r\n\r\n");

                    Request = new HTTPRequest(
                                  Timestamp    ?? Illias.Timestamp.Now,
                                  HTTPSource   ?? new HTTPSource(IPSocket.LocalhostV4(IPPort.HTTPS)),
                                  LocalSocket  ?? IPSocket.LocalhostV4(IPPort.HTTPS),
                                  RemoteSocket ?? IPSocket.LocalhostV4(IPPort.HTTPS),

                                  EndOfHeader == -1 ? Text : Text[..(EndOfHeader + 2)],
                                  null,
                                  Body,

                                  HTTPServer:         HTTPServer,
                                  EventTrackingId:    EventTrackingId,
                                  CancellationToken:  CancellationToken
                              );

                    var httpSources = Request.X_Forwarded_For;
                    if (httpSources.Any())
                    {
                        Request.HTTPSource = new HTTPSource(
                            Request.RemoteSocket,
                            httpSources.Skip(1)
                        );
                    }

                    return true;

                }
                catch (Exception e)
                {
                    DebugX.LogT("Could not parse HTTP request: " + e.Message);
                }

            }

            Request = null;
            return false;

        }

        #endregion

        #region (static) TryParse(Lines,       out Request, Timestamp = null, HTTPSource = null, LocalSocket = null, HTTPServer = null, ...)

        /// <summary>
        /// Parse the given text as a HTTP request.
        /// </summary>
        /// <param name="Lines">The lines of the text representation of a HTTP request.</param>
        /// <param name="Request">The parsed HTTP request.</param>
        /// 
        /// <param name="Timestamp">The optional timestamp of the request.</param>
        /// <param name="HTTPSource">The optional remote TCP socket of the request.</param>
        /// <param name="LocalSocket">The optional local TCp socket of the request.</param>
        /// <param name="RemoteSocket">The optional remote TCP socket of the request.</param>
        /// <param name="HTTPServer">The optional HTTP server who has received this request.</param>
        /// 
        /// <param name="EventTrackingId">The optional event tracking identification of the request.</param>
        /// <param name="CancellationToken">A token to cancel the HTTP request processing.</param>
        public static Boolean TryParse(IEnumerable<String>                   Lines,
                                       [NotNullWhen(true)] out HTTPRequest?  Request,

                                       DateTimeOffset?                       Timestamp           = null,
                                       HTTPSource?                           HTTPSource          = null,
                                       IPSocket?                             LocalSocket         = null,
                                       IPSocket?                             RemoteSocket        = null,
                                       HTTPTestServer?                       HTTPServer          = null,

                                       EventTracking_Id?                     EventTrackingId     = null,
                                       CancellationToken                     CancellationToken   = default)
        {

            if (Lines.Any())
            {
                try
                {

                    Request = new HTTPRequest(
                                  Timestamp    ?? Illias.Timestamp.Now,
                                  HTTPSource   ?? new HTTPSource(IPSocket.LocalhostV4(IPPort.HTTPS)),
                                  LocalSocket  ?? IPSocket.LocalhostV4(IPPort.HTTPS),
                                  RemoteSocket ?? IPSocket.LocalhostV4(IPPort.HTTPS),

                                  Lines.TakeWhile(line => line != "").        AggregateWith("\r\n"),
                                  Lines.SkipWhile(line => line != "").Skip(1).AggregateWith("\r\n").ToUTF8Bytes(),

                                  HTTPServer:         HTTPServer,
                                  EventTrackingId:    EventTrackingId,
                                  CancellationToken:  CancellationToken
                              );

                    var httpSources = Request.X_Forwarded_For;
                    if (httpSources.Any())
                    {
                        Request.HTTPSource = new HTTPSource(
                            Request.RemoteSocket,
                            httpSources.Skip(1)
                        );
                    }

                    return true;

                }
                catch (Exception e)
                {
                    DebugX.LogT("Could not parse HTTP request lines: " + e.Message);
                }
            }

            Request = null;
            return false;

        }

        #endregion

        #region (static) TryParse(Lines, Body, out Request, Timestamp = null, HTTPSource = null, LocalSocket = null, HTTPServer = null, ...)

        /// <summary>
        /// Parse the given text as a HTTP request.
        /// </summary>
        /// <param name="Lines">The lines of the text representation of a HTTP request.</param>
        /// <param name="Body">The body of the HTTP request.</param>
        /// <param name="Request">The parsed HTTP request.</param>
        /// 
        /// <param name="Timestamp">The optional timestamp of the request.</param>
        /// <param name="HTTPSource">The optional remote TCP socket of the request.</param>
        /// <param name="LocalSocket">The optional local TCp socket of the request.</param>
        /// <param name="RemoteSocket">The optional remote TCP socket of the request.</param>
        /// <param name="HTTPServer">The optional HTTP server who has received this request.</param>
        /// 
        /// <param name="EventTrackingId">The optional event tracking identification of the request.</param>
        /// <param name="CancellationToken">A token to cancel the HTTP request processing.</param>
        public static Boolean TryParse(IEnumerable<String>                   Lines,
                                       Byte[]                                Body,
                                       [NotNullWhen(true)] out HTTPRequest?  Request,

                                       DateTimeOffset?                       Timestamp           = null,
                                       HTTPSource?                           HTTPSource          = null,
                                       IPSocket?                             LocalSocket         = null,
                                       IPSocket?                             RemoteSocket        = null,
                                       HTTPTestServer?                       HTTPServer          = null,

                                       EventTracking_Id?                     EventTrackingId     = null,
                                       CancellationToken                     CancellationToken   = default)

        {

            if (Lines.SafeAny())
            {
                try
                {

                    Request = new HTTPRequest(
                                  Timestamp    ?? Illias.Timestamp.Now,
                                  HTTPSource   ?? new HTTPSource(IPSocket.LocalhostV4(IPPort.HTTPS)),
                                  LocalSocket  ?? IPSocket.LocalhostV4(IPPort.HTTPS),
                                  RemoteSocket ?? IPSocket.LocalhostV4(IPPort.HTTPS),
                                  Lines.TakeWhile(line => line != "").AggregateWith("\r\n"),
                                  Body,

                                  HTTPServer:         HTTPServer,
                                  EventTrackingId:    EventTrackingId,
                                  CancellationToken:  CancellationToken
                              );

                    var httpSources = Request.X_Forwarded_For;
                    if (httpSources.Any())
                    {
                        Request.HTTPSource = new HTTPSource(
                            Request.RemoteSocket,
                            httpSources.Skip(1)
                        );
                    }

                    return true;

                }
                catch (Exception e)
                {
                    DebugX.LogT("Could not parse HTTP request lines: " + e.Message);
                }
            }

            Request = null;
            return false;

        }


        /// <summary>
        /// Parse the given text as a HTTP request.
        /// </summary>
        /// <param name="Lines">The lines of the text representation of a HTTP request.</param>
        /// <param name="Body">The body of the HTTP request.</param>
        /// <param name="Request">The parsed HTTP request.</param>
        /// 
        /// <param name="Timestamp">The optional timestamp of the request.</param>
        /// <param name="HTTPSource">The optional remote TCP socket of the request.</param>
        /// <param name="LocalSocket">The optional local TCp socket of the request.</param>
        /// <param name="RemoteSocket">The optional remote TCP socket of the request.</param>
        /// <param name="HTTPServer">The optional HTTP server who has received this request.</param>
        /// 
        /// <param name="EventTrackingId">The optional event tracking identification of the request.</param>
        /// <param name="CancellationToken">A token to cancel the HTTP request processing.</param>
        public static Boolean TryParse(IEnumerable<String>                   Lines,
                                       Stream                                Body,
                                       [NotNullWhen(true)] out HTTPRequest?  Request,

                                       DateTimeOffset?                       Timestamp           = null,
                                       HTTPSource?                           HTTPSource          = null,
                                       IPSocket?                             LocalSocket         = null,
                                       IPSocket?                             RemoteSocket        = null,
                                       HTTPTestServer?                       HTTPServer          = null,

                                       EventTracking_Id?                     EventTrackingId     = null,
                                       CancellationToken                     CancellationToken   = default)
        {

            if (Lines.SafeAny())
            {
                try
                {

                    Request = new HTTPRequest(
                                  Timestamp    ?? org.GraphDefined.Vanaheimr.Illias.Timestamp.Now,
                                  HTTPSource   ?? new HTTPSource(IPSocket.LocalhostV4(IPPort.HTTPS)),
                                  LocalSocket  ?? IPSocket.LocalhostV4(IPPort.HTTPS),
                                  RemoteSocket ?? IPSocket.LocalhostV4(IPPort.HTTPS),
                                  Lines.TakeWhile(line => line != "").AggregateWith("\r\n"),
                                  null,
                                  Body,

                                  HTTPServer:         HTTPServer,
                                  EventTrackingId:    EventTrackingId,
                                  CancellationToken:  CancellationToken
                              );

                    return true;

                }
                catch (Exception e)
                {
                    DebugX.LogT("Could not parse HTTP request lines: " + e.Message);
                }
            }

            Request = null;
            return false;

        }

        #endregion

        #region (static) TryParse(Bytes,       out Request, Timestamp = null, HTTPSource = null, LocalSocket = null, HTTPServer = null, ServerCertificate = null, ClientCertificate = null, ...)

        /// <summary>
        /// Parse the given text as a HTTP request.
        /// </summary>
        /// <param name="Bytes">The lines of the text representation of a HTTP request.</param>
        /// <param name="Request">The parsed HTTP request.</param>
        /// 
        /// <param name="Timestamp">The optional timestamp of the request.</param>
        /// <param name="HTTPSource">The optional remote TCP socket of the request.</param>
        /// <param name="LocalSocket">The optional local TCp socket of the request.</param>
        /// <param name="RemoteSocket">The optional remote TCP socket of the request.</param>
        /// <param name="HTTPServer">The optional HTTP server who has received this request.</param>
        /// <param name="ServerCertificate">The optional TLS certificate the server showed for the connection of the request.</param>
        /// <param name="ClientCertificate">The optional TLS certificate the client showed for the connection of the request.</param>
        /// 
        /// <param name="EventTrackingId">The optional event tracking identification of the request.</param>
        /// <param name="CancellationToken">A token to cancel the HTTP request processing.</param>
        public static Boolean TryParse(Byte[]                                Bytes,
                                       [NotNullWhen(true)] out HTTPRequest?  Request,

                                       DateTimeOffset?                       Timestamp           = null,
                                       HTTPSource?                           HTTPSource          = null,
                                       IPSocket?                             LocalSocket         = null,
                                       IPSocket?                             RemoteSocket        = null,
                                       HTTPTestServer?                       HTTPServer          = null,
                                       X509Certificate2?                     ServerCertificate   = null,
                                       X509Certificate2?                     ClientCertificate   = null,

                                       EventTracking_Id?                     EventTrackingId     = null,
                                       CancellationToken                     CancellationToken   = default)
        {

            if (Bytes.SafeAny())
            {
                try
                {

                    var header  = Bytes.ToUTF8String().
                                        Split([ "\r\n" ],
                                              StringSplitOptions.None).
                                        Where(line => line?.Trim().IsNotNullOrEmpty() == true).
                                        ToArray();

                    Request     = new HTTPRequest(
                                      Timestamp    ?? Illias.Timestamp.Now,
                                      HTTPSource   ?? new HTTPSource(IPSocket.LocalhostV4(IPPort.HTTPS)),
                                      LocalSocket  ?? IPSocket.LocalhostV4(IPPort.HTTPS),
                                      RemoteSocket ?? IPSocket.LocalhostV4(IPPort.HTTPS),
                                      header.        AggregateWith("\r\n"),
                                      [],

                                      HTTPServer:         HTTPServer,
                                      ServerCertificate:  ServerCertificate,
                                      ClientCertificate:  ClientCertificate,
                                      EventTrackingId:    EventTrackingId,
                                      CancellationToken:  CancellationToken
                                  );

                    var httpSources = Request.X_Forwarded_For;
                    if (httpSources.Any())
                    {
                        Request.HTTPSource = new HTTPSource(
                            Request.RemoteSocket,
                            httpSources.Skip(1)
                        );
                    }

                    return true;

                }
                catch (Exception e)
                {
                    DebugX.LogT("Could not parse HTTP request lines: " + e.Message);
                }
            }

            Request = null;
            return false;

        }

        #endregion


        public JObject ToJSON()
        {

            var json = JSONObject.Create();

            return json;

        }


        #region ConvertContent<TResult>(ContentConverter, OnException = null)

        /// <summary>
        /// Convert the content of the HTTP response body via the given
        /// content converter delegate.
        /// </summary>
        /// <typeparam name="TResult">The type of the converted HTTP response body content.</typeparam>
        /// <param name="ContentConverter">A delegate to convert the given HTTP response content.</param>
        /// <param name="OnException">A delegate to call whenever an exception during the conversion occures.</param>
        public HTTPRequest<TResult> ConvertContent<TResult>(Func<String?, OnExceptionDelegate?, TResult>  ContentConverter,
                                                            OnExceptionDelegate?                          OnException   = null)
        {

            if (ContentConverter is null)
                throw new ArgumentNullException(nameof(ContentConverter), "The given content converter delegate must not be null!");

            return new HTTPRequest<TResult>(
                       this,
                       ContentConverter(
                           HTTPBodyAsUTF8String,
                           OnException
                       )
                   );

        }


        /// <summary>
        /// Convert the content of the HTTP response body via the given
        /// content converter delegate.
        /// </summary>
        /// <typeparam name="TResult">The type of the converted HTTP response body content.</typeparam>
        /// <param name="ContentConverter">A delegate to convert the given HTTP response content.</param>
        /// <param name="OnException">A delegate to call whenever an exception during the conversion occures.</param>
        public HTTPRequest<TResult> ConvertContent<TResult>(Func<Byte[]?, OnExceptionDelegate?, TResult>  ContentConverter,
                                                            OnExceptionDelegate?                          OnException   = null)
        {

            if (ContentConverter is null)
                throw new ArgumentNullException(nameof(ContentConverter), "The given content converter delegate must not be null!");

            return new HTTPRequest<TResult>(
                       this,
                       ContentConverter(
                           HTTPBody,
                           OnException
                       )
                   );

        }


        /// <summary>
        /// Convert the content of the HTTP response body via the given
        /// content converter delegate.
        /// </summary>
        /// <typeparam name="TResult">The type of the converted HTTP response body content.</typeparam>
        /// <param name="ContentConverter">A delegate to convert the given HTTP response content.</param>
        /// <param name="OnException">A delegate to call whenever an exception during the conversion occures.</param>
        public HTTPRequest<TResult> ConvertContent<TResult>(Func<Stream?, OnExceptionDelegate?, TResult>  ContentConverter,
                                                            OnExceptionDelegate?                          OnException   = null)
        {

            if (ContentConverter is null)
                throw new ArgumentNullException(nameof(ContentConverter), "The given content converter delegate must not be null!");

            return new HTTPRequest<TResult>(
                       this,
                       ContentConverter(
                           HTTPBodyStream,
                           OnException
                       )
                   );

        }

        #endregion


        #region (static) LoadHTTPRequestLogfiles_old(FilePath, FilePattern, FromTimestamp = null, ToTimestamp = null)

        public static IEnumerable<HTTPRequest> LoadHTTPRequestLogfiles_old(String     FilePath,
                                                                           String     FilePattern,
                                                                           DateTimeOffset?  FromTimestamp  = null,
                                                                           DateTimeOffset?  ToTimestamp    = null)
        {

            var requests = new ConcurrentBag<HTTPRequest>();

            Parallel.ForEach(Directory.EnumerateFiles(Directory.GetCurrentDirectory() + System.IO.Path.DirectorySeparatorChar + FilePath,
                                                      FilePattern,
                                                      SearchOption.TopDirectoryOnly).
                                       OrderByDescending(file => file),
                             new ParallelOptions() { MaxDegreeOfParallelism = 1 },
                             file => {

                var requestLines        = new List<String>();
                var copy                = "none";
                var relativelinenumber  = 0;
                var RequestTimestamp    = Illias.Timestamp.Now;

                foreach (var line in File.ReadLines(file))
                {

                    try
                    {

                        if      (relativelinenumber == 1 && copy == "request")
                            RequestTimestamp  = DateTimeOffset.Parse(line, null, DateTimeStyles.AssumeUniversal);

                        else if (line == ">>>>>>--Request----->>>>>>------>>>>>>------>>>>>>------>>>>>>------>>>>>>------")
                        {
                            copy               = "request";
                            relativelinenumber = 0;
                        }

                        else if (line == "--------------------------------------------------------------------------------")
                        {

                            if ((FromTimestamp is null || RequestTimestamp >= FromTimestamp.Value) &&
                                (  ToTimestamp is null || RequestTimestamp <    ToTimestamp.Value))
                            {

                                if (TryParse(requestLines,
                                             out var parsedHTTPRequest,
                                             Timestamp:  RequestTimestamp))
                                {
                                    requests.Add(parsedHTTPRequest);
                                }

                                else
                                    DebugX.LogT("Could not parse reloaded HTTP request!");

                            }

                            copy          = "none";
                            requestLines  = [];

                        }

                        else if (copy == "request")
                            requestLines.Add(line);

                        relativelinenumber++;

                    }
                    catch (Exception e)
                    {
                        DebugX.LogT("Could not parse reloaded HTTP request: " + e.Message);
                    }

                }

            });

            return requests.OrderBy(request => request.Timestamp);

        }

        #endregion

        #region CreateLogEntry     (this Request)

        public String CreateLogEntry()

            => String.Concat(
                   HTTPResponse.RequestMarker,                              Environment.NewLine,
                   HTTPSource.ToString(), " -> ", RemoteSocket.ToString(),  Environment.NewLine,
                   Timestamp.ToISO8601(),                                   Environment.NewLine,
                   EventTrackingId,                                         Environment.NewLine,
                   EntirePDU,                                               Environment.NewLine,
                   //HTTPResponse.ResponseMarker,                             Environment.NewLine,
                   //Response.Timestamp.ToISO8601(),                          Environment.NewLine,
                   //Response.EntirePDU,                                      Environment.NewLine,
                   HTTPResponse.EndMarker,                                  Environment.NewLine
               );

        #endregion

        #region AppendToLogfile    (this Request, Logfilename)


        private static readonly SemaphoreSlim appendToLogfileSemaphore = new (1, 1);

        /// <summary>
        /// Append the given HTTP request to the given log file.
        /// </summary>
        /// <param name="Logfilename">The log file name, e.g. "HTTPRequests.log".</param>
        public async Task AppendToLogfile(String Logfilename)
        {

            await appendToLogfileSemaphore.WaitAsync(TimeSpan.FromSeconds(5));

            try
            {

                await File.AppendAllTextAsync(
                          Logfilename,
                          CreateLogEntry() + Environment.NewLine
                      );

            }
            catch (Exception e)
            {
                DebugX.LogException(e, $"{nameof(HTTPRequest)}.{nameof(AppendToLogfile)}({Logfilename}, ...)");
            }
            finally
            {
                appendToLogfileSemaphore.Release();
            }

        }

        #endregion


        #region GetSecurityTokenFromCookie(this Request, SessionCookieName)

        public SecurityToken_Id? GetSecurityTokenIdFromCookie(HTTPCookieName    SessionCookieName)
        {

            if (Cookies is not null &&
                Cookies.         TryGet  (SessionCookieName,           out var cookie) &&
                SecurityToken_Id.TryParse(cookie.FirstOrDefault().Key, out var securityTokenId))
            {
                return securityTokenId;
            }

            return null;

        }

        #endregion


        public Builder AsBuilder()
            => new (this);


        #region (internal) CloseConnectionAfterResponse

        /// <summary>
        /// Whether the connection ends after the response to this request: the
        /// server stopped reading a body its handler left unread, and what is
        /// left of it cannot be told from the next request.
        /// </summary>
        internal Boolean CloseConnectionAfterResponse { get; set; }

        #endregion

        #region (internal) NarrowBodyLimits(MaxHTTPBodySize, MaxBufferedHTTPBodySize)

        /// <summary>
        /// Hold this request's body to the given limits, where they are smaller
        /// than those it has from its HTTP server: what an HTTP API says of its
        /// own requests. A chunked body is held to the narrower limit as it is
        /// read; false where Content-Length says more already.
        /// </summary>
        /// <param name="MaxHTTPBodySize">The maximum body size streamed, or null.</param>
        /// <param name="MaxBufferedHTTPBodySize">The maximum body size held in memory, or null.</param>
        internal Boolean NarrowBodyLimits(UInt64?  MaxHTTPBodySize,
                                          UInt64?  MaxBufferedHTTPBodySize)
        {

            if (MaxBufferedHTTPBodySize is UInt64 buffered && buffered < this.MaxBufferedHTTPBodySize)
                this.MaxBufferedHTTPBodySize = buffered;

            if (MaxHTTPBodySize is not UInt64 maximum || maximum >= this.MaxHTTPBodySize)
                return true;

            this.MaxHTTPBodySize = maximum;

            if (ContentLength is UInt64 contentLength)
                return contentLength <= maximum;

            if (HTTPBodyStream is not null)
                HTTPBodyStream = new MaximumLengthStream(
                                     HTTPBodyStream,
                                     maximum,
                                     LeaveInnerStreamOpen: true
                                 );

            return true;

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


    #region HTTPRequest<TContent>

    /// <summary>
    /// A generic HTTP request.
    /// </summary>
    /// <typeparam name="TContent">The type of the HTTP body data.</typeparam>
    /// <param name="Request">The non-generic HTTP request.</param>
    /// <param name="Content">The generic HTTP body data.</param>
    /// <param name="IsFault">Whether there is an error.</param>
    /// <param name="Exception">An optional exception.</param>
    public class HTTPRequest<TContent>(HTTPRequest  Request,
                                       TContent     Content,
                                       Boolean      IsFault     = false,
                                       Exception?   Exception   = null) : HTTPRequest(Request)
    {

        #region Data

        private readonly Boolean isFault = IsFault;

        #endregion

        #region Properties

        /// <summary>
        /// The parsed content.
        /// </summary>
        public TContent    Content      { get; } = Content;

        /// <summary>
        /// An exception during parsing.
        /// </summary>
        public Exception?  Exception    { get; } = Exception;

        /// <summary>
        /// An error during parsing.
        /// </summary>
        public Boolean     HasErrors
            => Exception is not null && !isFault;

        #endregion


        #region ConvertContent<TResult>(ContentConverter, OnException = null)

        /// <summary>
        /// Convert the content of the HTTP response body via the given
        /// content converter delegate.
        /// </summary>
        /// <typeparam name="TResult">The type of the converted HTTP response body content.</typeparam>
        /// <param name="ContentConverter">A delegate to convert the given HTTP response content.</param>
        /// <param name="OnException">A delegate to call whenever an exception during the conversion occures.</param>
        public HTTPRequest<TResult> ConvertContent<TResult>(Func<TContent, OnExceptionDelegate?, TResult>  ContentConverter,
                                                            OnExceptionDelegate?                           OnException   = null)
        {

            if (ContentConverter is null)
                throw new ArgumentNullException(nameof(ContentConverter), "The given content converter delegate must not be null!");

            return new HTTPRequest<TResult>(
                       this,
                       ContentConverter(
                           Content,
                           OnException
                       )
                   );

        }

        #endregion


    }

    #endregion

}
