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
using System.Security.Authentication;
using System.Runtime.CompilerServices;
using System.Diagnostics.CodeAnalysis;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.TCP;
using org.GraphDefined.Vanaheimr.Hermod.Logging;

#endregion 

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP
{

    public static class HTTPAPIExtensions
    {

        #region StartServer(this HTTPAPI, ...)

        /// <summary>
        /// Add a method callback for the given URL template.
        /// </summary>
        /// <param name="HTTPAPI">An HTTP API.</param>
        public static HTTPServer

            StartServer(this HTTPAPI                                              HTTPAPI,
                        HTTPPath                                                  Path,
                        HTTPHostname?                                             Hostname                     = null,
                        I18NString?                                               Description                  = null,

                        IPAddress?                                               IPAddress                    = null,
                        IPPort?                                                   TCPPort                      = null,
                        String?                                                   HTTPServerName               = null,
                        UInt32?                                                   BufferSize                   = null,
                        TimeSpan?                                                 ReceiveTimeout               = null,
                        TimeSpan?                                                 SendTimeout                  = null,
                        TCPEchoLoggingDelegate?                                   LoggingHandler               = null,

                        ServerCertificateSelectorDelegate?                        ServerCertificateSelector    = null,
                        RemoteTLSClientCertificateValidationHandler<HTTPServer>?  ClientCertificateValidator   = null,
                        LocalCertificateSelectionHandler?                         LocalCertificateSelector     = null,
                        SslProtocols?                                             AllowedTLSProtocols          = null,
                        Boolean?                                                  ClientCertificateRequired    = null,
                        Boolean?                                                  CheckCertificateRevocation   = null,

                        ConnectionIdBuilder?                                      ConnectionIdBuilder          = null,
                        UInt32?                                                   MaxClientConnections         = null,
                        IDNSClient?                                               DNSClient                    = null,

                        Boolean?                                                  DisableMaintenanceTasks      = false,
                        TimeSpan?                                                 MaintenanceInitialDelay      = null,
                        TimeSpan?                                                 MaintenanceEvery             = null,

                        Boolean?                                                  DisableWardenTasks           = false,
                        TimeSpan?                                                 WardenInitialDelay           = null,
                        TimeSpan?                                                 WardenCheckEvery             = null)

        {

            var server = new HTTPServer(

                             IPAddress,
                             TCPPort,
                             HTTPServerName,
                             Description,

                             BufferSize,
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

                             HTTPAPI

                         );

            return server;

        }

        #endregion


        #region AddJSONEventSource(this HTTPAPI, EventSourceId, ...)

        public static HTTPEventSource<JObject>

            AddJSONEventSource(this HTTPAPI                          HTTPAPI,
                               HTTPEventSource_Id                     EventSourceId,
                               UInt32                                 MaxNumberOfCachedEvents      = 500,
                               TimeSpan?                              RetryInterval                = null,
                               Boolean                                EnableLogging                = true,
                               String?                                LogfilePath                  = null,
                               String?                                LogfilePrefix                = null,
                               Func<String, DateTimeOffset, String>?  LogfileName                  = null,
                               String?                                LogfileReloadSearchPattern   = null)


                => HTTPAPI.AddEventSource<JObject>(
                       EventSourceId:    EventSourceId,
                       MaxNumberOfCachedEvents:      MaxNumberOfCachedEvents,
                       RetryInterval:                RetryInterval,
                       DataSerializer:               json => json.ToString(Newtonsoft.Json.Formatting.None),
                       DataDeserializer:             null,
                       EnableLogging:                EnableLogging,
                       LogfilePath:                  LogfilePath,
                       LogfilePrefix:                LogfilePrefix,
                       LogfileName:                  LogfileName,
                       LogfileReloadSearchPattern:   LogfileReloadSearchPattern
                   );

        #endregion

        #region MapJSONEventSource(this HTTPAPI, EventSource, ...)

        public static Boolean

            MapJSONEventSource(this HTTPAPI                       HTTPAPI,
                               IHTTPEventSource                    EventSource,
                               HTTPPath                            URLTemplate,

                               Func<HTTPEvent<JObject>, Boolean>?  IncludeFilterAtRuntime     = null,

                               HTTPHostname?                       Hostname                   = null,
                               HTTPMethod?                         HttpMethod                 = null,
                               HTTPContentType?                    HTTPContentType            = null,

                               HTTPAuthentication?                 URLAuthentication          = null,
                               HTTPAuthentication?                 HTTPMethodAuthentication   = null,

                               HTTPDelegate?                       DefaultErrorHandler        = null)


                => HTTPAPI.MapEventSource<JObject>(

                       EventSource,
                       URLTemplate,

                       IncludeFilterAtRuntime,

                       Hostname,
                       HttpMethod,
                       HTTPContentType,

                       URLAuthentication,
                       HTTPMethodAuthentication,

                       DefaultErrorHandler

                   );

        #endregion


    }


    /// <summary>
    /// A URL node which stores some child nodes and a callback
    /// </summary>
    public class HTTPAPI : AHTTPAPIBase
    {

        #region Data

        /// <summary>
        /// The HTTP root for embedded resources.
        /// The files are embedded from HTTP/HTTPAPI/HTTPRoot without a LogicalName,
        /// so their manifest names carry that folder path, and so must this prefix.
        /// </summary>
        public    const    String                                                      HTTPRoot          = "org.GraphDefined.Vanaheimr.Hermod.HTTP.HTTPAPI.HTTPRoot.";

        private   readonly ConcurrentDictionary<String, PathNode>                      routeNodes        = [];
        private   readonly Object                                                       routeRegistrationLock = new ();
        protected readonly ConcurrentDictionary<HTTPEventSource_Id, IHTTPEventSource>  eventSources      = [];

        #endregion

        #region Events

        #region (protected internal) RestartRequest  (Request)

        /// <summary>
        /// An event sent whenever a restart request was received.
        /// </summary>
        public HTTPRequestLogEvent OnRestartHTTPRequest = new();

        /// <summary>
        /// An event sent whenever a restart request was received.
        /// </summary>
        /// <param name="Timestamp">The timestamp of the request.</param>
        /// <param name="HTTPAPI">The HTTP API.</param>
        /// <param name="Request">An HTTP request.</param>
        protected internal Task RestartRequest(DateTimeOffset     Timestamp,
                                               HTTPAPI            HTTPAPI,
                                               HTTPRequest        Request,
                                               CancellationToken  CancellationToken)

            => OnRestartHTTPRequest.WhenAll(
                   Timestamp,
                   HTTPAPI,
                   Request,
                   CancellationToken
               );

        #endregion

        #region (protected internal) RestartResponse (Response)

        /// <summary>
        /// An event sent whenever a restart response was sent.
        /// </summary>
        public HTTPResponseLogEvent OnRestartHTTPResponse = new();

        /// <summary>
        /// An event sent whenever a restart response was sent.
        /// </summary>
        /// <param name="Timestamp">The timestamp of the request.</param>
        /// <param name="HTTPAPI">The HTTP API.</param>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="Response">An HTTP response.</param>
        protected internal Task RestartResponse(DateTimeOffset     Timestamp,
                                                HTTPAPI            HTTPAPI,
                                                HTTPRequest        Request,
                                                HTTPResponse       Response,
                                                CancellationToken  CancellationToken)

            => OnRestartHTTPResponse.WhenAll(
                   Timestamp,
                   HTTPAPI,
                   Request,
                   Response,
                   CancellationToken
               );

        #endregion


        #region (protected internal) StopRequest  (Request)

        /// <summary>
        /// An event sent whenever a stop request was received.
        /// </summary>
        public HTTPRequestLogEvent OnStopHTTPRequest = new();

        /// <summary>
        /// An event sent whenever a stop request was received.
        /// </summary>
        /// <param name="Timestamp">The timestamp of the request.</param>
        /// <param name="HTTPAPI">The HTTP API.</param>
        /// <param name="Request">An HTTP request.</param>
        protected internal Task StopRequest(DateTimeOffset     Timestamp,
                                            HTTPAPI            HTTPAPI,
                                            HTTPRequest        Request,
                                            CancellationToken  CancellationToken)

            => OnStopHTTPRequest.WhenAll(
                   Timestamp,
                   HTTPAPI,
                   Request,
                   CancellationToken
               );

        #endregion

        #region (protected internal) StopResponse (Response)

        /// <summary>
        /// An event sent whenever a stop response was sent.
        /// </summary>
        public HTTPResponseLogEvent OnStopHTTPResponse = new();

        /// <summary>
        /// An event sent whenever a stop response was sent.
        /// </summary>
        /// <param name="Timestamp">The timestamp of the request.</param>
        /// <param name="HTTPAPI">The HTTP API.</param>
        /// <param name="Request">An HTTP request.</param>
        /// <param name="Response">An HTTP response.</param>
        protected internal Task StopResponse(DateTimeOffset     Timestamp,
                                             HTTPAPI            HTTPAPI,
                                             HTTPRequest        Request,
                                             HTTPResponse       Response,
                                             CancellationToken  CancellationToken)

            => OnStopHTTPResponse.WhenAll(
                   Timestamp,
                   HTTPAPI,
                   Request,
                   Response,
                   CancellationToken
               );

        #endregion

        #endregion

        #region Properties

        public HTTPServer                    HTTPServer                  { get; internal set; }

        /// <summary>
        /// The maximum request-body size of this HTTP API's requests, streamed
        /// by HTTPBodyStream: null for its HTTP server's. It only narrows that
        /// of the HTTP server - a larger one is refused by the server first.
        /// </summary>
        public UInt64?                       MaxHTTPBodySize             { get; set; }

        /// <summary>
        /// The maximum request-body size of this HTTP API's requests that
        /// HTTPBody holds in memory: null for its HTTP server's. It only narrows
        /// that of the HTTP server.
        /// </summary>
        public UInt64?                       MaxBufferedHTTPBodySize     { get; set; }

        /// <summary>
        /// The HTTP hostname of this HTTP API.
        /// </summary>
        public IEnumerable<HTTPHostname>     Hostnames                   { get; }

        /// <summary>
        /// The HTTP root path of this HTTP API.
        /// </summary>
        public HTTPPath                      RootPath
            => URLPathPrefix;


        /// <summary>
        /// The HTTP content types served by this HTTP API.
        /// </summary>
        public IEnumerable<HTTPContentType>  HTTPContentTypes            { get; }

        public ServiceCheckKeys?             ServiceCheckKeys            { get; }

        public System_Id?                    SystemId                    { get; set; }


        /// <summary>
        /// Whether the reload of the system is finished.
        /// </summary>
        public Boolean                       ReloadFinished              { get; protected set; }

        #endregion

        #region Constructor(s)

        public HTTPAPI(HTTPServer                     HTTPServer,
                       IEnumerable<HTTPHostname>?     Hostnames                 = null,
                       HTTPPath?                      RootPath                  = null,
                       IEnumerable<HTTPContentType>?  HTTPContentTypes          = null,
                       I18NString?                    Description               = null,

                       HTTPPath?                      BasePath                  = null,  // For URL prefixes in HTML!

                       String?                        ExternalDNSName           = null,
                       String?                        HTTPServerName            = null,
                       String?                        HTTPServiceName           = null,
                       String?                        APIVersionHash            = null,
                       JObject?                       APIVersionHashes          = null,

                       ServiceCheckKeys?              ServiceCheckKeys          = null,

                       Boolean?                       IsDevelopment             = null,
                       IEnumerable<String>?           DevelopmentServers        = null,
                       Boolean?                       DisableLogging            = null,
                       String?                        LoggingPath               = null,
                       String?                        LoggingContext            = null,
                       String?                        LogfileName               = null,
                       LogfileCreatorDelegate?        LogfileCreator            = null,
                       Boolean                        RegisterWithinHTTPServer  = true)

            : base(Description    ?? I18NString.Create(nameof(HTTPAPI)),
                   RootPath,
                   BasePath,

                   ExternalDNSName,
                   HTTPServerName,
                   HTTPServiceName,
                   APIVersionHash ?? APIVersionHashes?[nameof(HTTPAPI)]?.Value<String>()?.Trim(),
                   APIVersionHashes,

                   IsDevelopment,
                   DevelopmentServers,
                   DisableLogging,
                   LoggingPath,
                   LogfileName,
                   LogfileCreator)

        {

            this.HTTPServer        = HTTPServer;
            this.Hostnames         = Hostnames?.       Distinct() ?? [];
            this.HTTPContentTypes  = HTTPContentTypes?.Distinct() ?? [];

            this.ServiceCheckKeys  = ServiceCheckKeys;

            RegisterURLTemplates();

            // Register HTTP API within the HTTP server!
            // Not needed, when this HTTP API is constructed BY the HTTP server,
            // as HTTPServer.AddHTTPAPI(...) will do the registration itself!
            if (RegisterWithinHTTPServer)
                HTTPServer?.AddHTTPAPI(
                    this.RootPath,
                    HTTPHostname.Any,
                    (server, path) => this
                );

        }


        //internal HTTPAPIX(IEnumerable<HTTPHostname>?     Hostnames                 = null,
        //                  HTTPPath?                      RootPath                  = null,
        //                  IEnumerable<HTTPContentType>?  HTTPContentTypes          = null,
        //                  I18NString?                    Description               = null,
        //                  HTTPTestServerX?               HTTPServer                = null,

        //                  String?                        ExternalDNSName           = null,
        //                  HTTPPath?                      BasePath                  = null,

        //                  String?                        HTTPServerName            = null,
        //                  String?                        HTTPServiceName           = null,
        //                  String?                        APIVersionHash            = null,
        //                  JObject?                       APIVersionHashes          = null,

        //                  Boolean?                       DisableMaintenanceTasks   = false,
        //                  TimeSpan?                      MaintenanceInitialDelay   = null,
        //                  TimeSpan?                      MaintenanceEvery          = null,

        //                  Boolean?                       DisableWardenTasks        = false,
        //                  TimeSpan?                      WardenInitialDelay        = null,
        //                  TimeSpan?                      WardenCheckEvery          = null,

        //                  Boolean?                       IsDevelopment             = null,
        //                  IEnumerable<String>?           DevelopmentServers        = null,
        //                  Boolean?                       DisableLogging            = false,
        //                  String?                        LoggingPath               = DefaultHTTPAPI_LoggingPath,
        //                  String?                        LoggingContext            = DefaultLoggingContext,
        //                  String?                        LogfileName               = DefaultHTTPAPI_LogfileName,
        //                  LogfileCreatorDelegate?        LogfileCreator            = null)

        //    : base(HTTPServerName,
        //           HTTPServiceName,
        //           APIVersionHash ?? APIVersionHashes?[nameof(HTTPAPIX)]?.Value<String>()?.Trim(),
        //           APIVersionHashes,

        //           IsDevelopment,
        //           DevelopmentServers,
        //           DisableLogging,
        //           LoggingPath,
        //           LogfileName,
        //           LogfileCreator)

        //{

        //    this.Hostnames           = Hostnames?.       Distinct() ?? [];
        //    this.RootPath            = RootPath                     ?? HTTPPath.Root;
        //    this.HTTPContentTypes    = HTTPContentTypes?.Distinct() ?? [];
        //    this.Description         = Description                  ?? I18NString.Empty;
        //    this.HTTPServer          = HTTPServer;

        //    this.ExternalDNSName     = ExternalDNSName;
        //    this.BasePath            = BasePath;

        //    // Register HTTP API within the HTTP server!
        //    HTTPServer?.AddHTTPAPI(
        //        this.RootPath,
        //        HTTPHostname.Any,
        //        (server, path) => this
        //    );

        //    // Setup Maintenance Task
        //    this.DisableMaintenanceTasks  = DisableMaintenanceTasks ?? false;
        //    this.MaintenanceEvery         = MaintenanceEvery        ?? DefaultMaintenanceEvery;
        //    this.MaintenanceTimer         = new Timer(
        //                                        DoMaintenanceSync,
        //                                        this,
        //                                        MaintenanceInitialDelay ?? this.MaintenanceEvery,
        //                                        this.MaintenanceEvery
        //                                    );

        //    // Setup Warden
        //    this.Warden = new Warden.Warden(
        //                      WardenInitialDelay ?? TimeSpan.FromMinutes(3),
        //                      WardenCheckEvery   ?? TimeSpan.FromMinutes(1),
        //                      this.HTTPServer.DNSClient
        //                  );

        //}

        #endregion


        #region GetOrAddRouteNode(Siblings, Segment, Factory, URLTemplate)

        private PathNode GetOrAddRouteNode(ConcurrentDictionary<String, PathNode>  Siblings,
                                           String                                  Segment,
                                           Func<String, PathNode>                  Factory,
                                           HTTPPath                                URLTemplate)
        {

            lock (routeRegistrationLock)
            {

                if (Segment.StartsWith('{') && Segment.EndsWith('}') &&
                    !Siblings.ContainsKey(Segment))
                {

                    var existingParameter = Siblings.FirstOrDefault(entry => entry.Value.ParameterName is not null);

                    if (existingParameter.Value is not null)
                    {

                        var requestedCatchRest  = Segment.EndsWith("..}", StringComparison.Ordinal);
                        var requestedName       = Segment[1..^1];

                        if (requestedCatchRest)
                            requestedName = requestedName[..^2];

                        if (String.Equals(
                                existingParameter.Value.ParameterName,
                                requestedName,
                                StringComparison.OrdinalIgnoreCase
                            ) &&
                            existingParameter.Value.CatchRestOfPath2 == requestedCatchRest)
                        {
                            return existingParameter.Value;
                        }

                        throw new InvalidOperationException(
                                  $"Ambiguous parameter route template '{URLTemplate}': " +
                                  $"the sibling parameter route '{existingParameter.Value.FullPath}' already matches the same path segment."
                              );

                    }
                }

                return Siblings.GetOrAdd(
                           Segment,
                           Factory
                       );

            }

        }

        #endregion

        #region AddHandler(HTTPMethod, URLTemplate, HTTPDelegate, ...

        public void AddHandler(HTTPMethod                                 HTTPMethod,
                               HTTPPath                                   URLTemplate,
                               HTTPDelegate                               HTTPDelegate,

                               HTTPContentType?                           HTTPContentType             = null,

                               HTTPAuthentication?                        URLAuthentication           = null,
                               HTTPAuthentication?                        HTTPMethodAuthentication    = null,
                               HTTPAuthentication?                        ContentTypeAuthentication   = null,

                               OnHTTPRequestLogDelegate2?                 HTTPRequestLogger           = null,
                               OnHTTPResponseLogDelegate2?                HTTPResponseLogger          = null,

                               HTTPDelegate?                              DefaultErrorHandler         = null,
                               Dictionary<HTTPStatusCode, HTTPDelegate>?  ErrorHandlers               = null,
                               URLReplacement?                            AllowReplacement            = null)

            => AddHandler(
                   URLTemplate,
                   HTTPDelegate,

                   HTTPMethod,
                   HTTPContentType,

                   URLAuthentication,
                   HTTPMethodAuthentication,
                   ContentTypeAuthentication,

                   HTTPRequestLogger,
                   HTTPResponseLogger,

                   DefaultErrorHandler,
                   ErrorHandlers,
                   AllowReplacement
               );

        #endregion

        #region AddHandler(HTTPMethod, URLTemplate, HTTPContentType, HTTPDelegate, ...

        public void AddHandler(HTTPMethod                                 HTTPMethod,
                               HTTPPath                                   URLTemplate,
                               HTTPContentType                            HTTPContentType,
                               HTTPDelegate                               HTTPDelegate,

                               HTTPAuthentication?                        URLAuthentication           = null,
                               HTTPAuthentication?                        HTTPMethodAuthentication    = null,
                               HTTPAuthentication?                        ContentTypeAuthentication   = null,

                               OnHTTPRequestLogDelegate2?                  HTTPRequestLogger           = null,
                               OnHTTPResponseLogDelegate2?                 HTTPResponseLogger          = null,

                               HTTPDelegate?                              DefaultErrorHandler         = null,
                               Dictionary<HTTPStatusCode, HTTPDelegate>?  ErrorHandlers               = null,
                               URLReplacement?                            AllowReplacement            = null)

            => AddHandler(
                   URLTemplate,
                   HTTPDelegate,

                   HTTPMethod,
                   HTTPContentType,

                   URLAuthentication,
                   HTTPMethodAuthentication,
                   ContentTypeAuthentication,

                   HTTPRequestLogger,
                   HTTPResponseLogger,

                   DefaultErrorHandler,
                   ErrorHandlers,
                   AllowReplacement
               );

        #endregion

        #region AddHandler(URLTemplate, HTTPDelegate, HTTPMethod = null, ...)

        /// <summary>
        /// Add a method callback for the given URL template.
        /// </summary>
        /// <param name="HTTPDelegate">A delegate called for each incoming HTTP request.</param>
        /// <param name="Hostname">The HTTP hostname.</param>
        /// <param name="URLTemplate">The URL template.</param>
        /// <param name="HTTPMethod">The HTTP method.</param>
        /// <param name="HTTPContentType">The HTTP content type.</param>
        /// <param name="URLAuthentication">Whether this method needs explicit uri authentication or not.</param>
        /// <param name="HTTPMethodAuthentication">Whether this method needs explicit HTTP method authentication or not.</param>
        /// <param name="ContentTypeAuthentication">Whether this method needs explicit HTTP content type authentication or not.</param>
        /// <param name="HTTPRequestLogger">An HTTP request logger.</param>
        /// <param name="HTTPResponseLogger">An HTTP response logger.</param>
        /// <param name="DefaultErrorHandler">The default error handler.</param>
        public void AddHandler(HTTPPath                                   URLTemplate,
                               HTTPDelegate                               HTTPDelegate,

                               HTTPMethod?                                HTTPMethod                  = null,
                               HTTPContentType?                           HTTPContentType             = null,

                               HTTPAuthentication?                        URLAuthentication           = null,
                               HTTPAuthentication?                        HTTPMethodAuthentication    = null,
                               HTTPAuthentication?                        ContentTypeAuthentication   = null,

                               OnHTTPRequestLogDelegate2?                 HTTPRequestLogger           = null,
                               OnHTTPResponseLogDelegate2?                HTTPResponseLogger          = null,

                               HTTPDelegate?                              DefaultErrorHandler         = null,
                               Dictionary<HTTPStatusCode, HTTPDelegate>?  ErrorHandlers               = null,
                               URLReplacement?                            AllowReplacement            = null)

        {

            #region Initial Checks

            if (HTTPDelegate is null)
                throw new ArgumentNullException(nameof(HTTPDelegate), "The given parameter must not be null!");

            if (HTTPMethod is null && HTTPContentType is not null)
                throw new ArgumentException("If HTTPMethod is null the HTTPContentType must also be null!");

            #endregion

            var requestHandle = new HTTPRequestHandlers(
                                    this,
                                    HTTPDelegate,
                                    HTTPRequestLogger,
                                    HTTPResponseLogger,
                                    DefaultErrorHandler,
                                    ErrorHandlers
                                );

            var segments      = URLTemplate.ToString().Trim('/').Split('/');

            if (segments[0] == "")
                segments[0] = "/";

            var routeNode1    = GetOrAddRouteNode(
                                    routeNodes,
                                    segments[0],
                                    segment => {

                                        if (segment.StartsWith('{') && segment.EndsWith('}'))
                                        {

                                            var paramName = segment[1..^1];

                                            if (segment.EndsWith("..}") && ("/" + segment) == URLTemplate.ToString())
                                                return PathNode.ForCatchRestOfPath(
                                                           "/" + segment,
                                                           paramName[..^2],
                                                           AllowReplacement: AllowReplacement
                                                       );

                                            return PathNode.ForParameter(
                                                       "/" + segment,
                                                       paramName,
                                                       AllowReplacement: AllowReplacement
                                                   );

                                        }

                                        return PathNode.FromPath(
                                                   "/" + segments[0],
                                                   HTTPPath.Root.ToString()
                                               );

                                    },
                                    URLTemplate
                                );

            foreach (var segment in segments.Skip(1))
            {

                var routeNode2 = GetOrAddRouteNode(
                                     routeNode1.Children,
                                     segment,
                                     segment => {

                                         if (segment.StartsWith('{') && segment.EndsWith('}'))
                                         {

                                             var paramName = segment[1..^1];

                                             if (segment.EndsWith("..}") && $"{routeNode1.FullPath}/{segment}" == URLTemplate.ToString())
                                                 return PathNode.ForCatchRestOfPath(
                                                            routeNode1.FullPath + "/" + segment,
                                                            paramName[..^2],
                                                            AllowReplacement: AllowReplacement
                                                        );

                                             //if ((routeNode1.FullPath + "/" + segment) == URLTemplate.ToString())
                                             //{
                                             //    return PathNode.ForCatchRestOfPath(
                                             //               routeNode1.FullPath + "/" + segment,
                                             //               paramName,
                                             //               AllowReplacement: AllowReplacement
                                             //           );
                                             //}

                                             return PathNode.ForParameter(
                                                        routeNode1.FullPath + "/" + segment,
                                                        paramName,
                                                        AllowReplacement: AllowReplacement
                                                    );

                                         }

                                         return PathNode.FromPath(
                                                    routeNode1.FullPath + "/" + segment,
                                                    "/" + segment
                                                );

                                     },
                                     URLTemplate
                                 );

                routeNode1 = routeNode2;

            }


            if (HTTPMethod is null)
                routeNode1.RequestHandlers = requestHandle;

            else
            {

                var methodNode = routeNode1.Methods.GetOrAdd(
                                     HTTPMethod,
                                     new MethodNode(
                                         HTTPMethod,
                                         AllowReplacement: AllowReplacement
                                     )
                                 );

                if (HTTPContentType is null)
                    methodNode.RequestHandlers  = requestHandle;

                else
                    methodNode.AddContentType(
                        HTTPContentType,
                        requestHandle
                    );

            }

        }

        #endregion


        internal ParsedRequest2 GetRequestHandle(HTTPPath    Path,
                                                 HTTPMethod  Method)
        {

            var parsedRequest = GetRequestHandle(Path);

            if (parsedRequest.RouteNode?.Methods.ContainsKey(Method) == true)
                return ParsedRequest2.Parsed(parsedRequest.RouteNode, parsedRequest.Parameters);

            return ParsedRequest2.Error($"Unknown method {Method}!", parsedRequest.Parameters);

        }

        internal ParsedRequest2 GetRequestHandle(HTTPPath         Path,
                                                 HTTPMethod       Method,
                                                 HTTPContentType  ContentType)
        {

            var parsedRequest = GetRequestHandle(Path);

            if (parsedRequest.ErrorResponse is not null)
                return parsedRequest;

            if (parsedRequest.RouteNode?.Methods.TryGetValue(Method, out var methodNode) == true)
            {

                if (methodNode.ContentTypes.Any(a => a == ContentType))
                    return ParsedRequest2.Parsed(parsedRequest.RouteNode, parsedRequest.Parameters);

                return ParsedRequest2.Error($"Unknown content type {ContentType}!", parsedRequest.Parameters);

            }

            return ParsedRequest2.Error($"Unknown method {Method}!", parsedRequest.Parameters);

        }


        #region (internal) GetRequestHandle(Path)

        internal ParsedRequest2 GetRequestHandle(HTTPPath Path)
        {

            // HTTPRequest has already validated the raw origin-form, separated
            // its path segments and percent-decoded each segment exactly once.
            var segments     = Path.ToString().Trim   ('/').
                                               Split  ('/', StringSplitOptions.RemoveEmptyEntries).
                                               ToArray();

            var parameters   = new Dictionary<String, String>(StringComparer.OrdinalIgnoreCase);

            var pathSegment  = segments.Length > 0 && !segments[0].IsNullOrWhiteSpace()
                                   ? segments[0].Trim()
                                   : "/";

            if (!routeNodes.TryGetValue(pathSegment, out var routeNode))
            {

                var parameterCatcher = routeNodes.Values.FirstOrDefault(routeNode => routeNode.ParameterName is not null);
                if (parameterCatcher is not null && parameterCatcher.ParameterName is not null)
                {

                    parameters.Add(
                        parameterCatcher.ParameterName,
                        parameterCatcher.CatchRestOfPath2
                            ? Path.ToString().TrimStart('/')
                            : pathSegment
                    );

                    // The parameter route is the matched route node as well.
                    // Without assigning it here, a root-level single-segment
                    // parameter route gets its value parsed but is later
                    // reported as an unknown path.
                    routeNode = parameterCatcher;

                    if (parameterCatcher.CatchRestOfPath2)
                        return ParsedRequest2.Parsed(parameterCatcher, parameters);

                }
                else
                    return ParsedRequest2.Error(
                               $"Unknown path '{Path}'!",
                               parameters
                           );

            }
            else
            {
                if (routeNode.ParameterName is not null)
                {
                    parameters.Add(
                        routeNode.ParameterName,
                        routeNode.CatchRestOfPath2
                            ? segments.Skip(1).AggregateWith('/')
                            : segments[0]
                    );
                }
            }

            if (routeNode is not null && segments.Length > 1)
            {

                for (var i = 1; i < segments.Length; i++)
                {

                    if (!routeNode.Children.TryGetValue(segments[i], out var routeNode2))
                    {

                        var parameterCatcher = routeNode.Children.Values.FirstOrDefault(routeNode => routeNode.ParameterName is not null);
                        if (parameterCatcher is not null && parameterCatcher.ParameterName is not null)
                        {

                            if (parameterCatcher.CatchRestOfPath2 && i <= segments.Length-1)
                            {

                                parameters.Add(
                                    parameterCatcher.ParameterName,
                                    parameterCatcher.CatchRestOfPath2 && i <= segments.Length-1
                                        ? segments.Skip(i).AggregateWith('/')
                                        : segments[i]
                                );

                                return ParsedRequest2.Parsed(
                                           parameterCatcher,
                                           parameters
                                       );

                            }

                            parameters.Add(
                                parameterCatcher.ParameterName,
                                segments[i]
                            );

                        }
                        else
                            goto Error;
                            //return ParsedRequest2.Error(
                            //           $"Unknown path {Path}!",
                            //           parameters
                            //       );

                        routeNode = parameterCatcher;

                    }

                    else
                        routeNode = routeNode2;

                }

                if (routeNode.FullPath.EndsWith(routeNode.Path))
                    return ParsedRequest2.Parsed(
                               routeNode,
                               parameters
                           );

            }

            if (routeNode is not null)
                return ParsedRequest2.Parsed(
                    routeNode,
                    parameters
                );

Error:

            var parameterCatchers = routeNodes.Where(routeNode => routeNode.Value.ParameterName is not null &&
                                                                  routeNode.Value.CatchRestOfPath2).
                                               ToArray();

            if (parameterCatchers.Length > 0)
            {

                var parameterCatcher = parameterCatchers.First().Value;

                parameters.Add(
                    parameterCatcher.ParameterName!,
                    Path.ToString().Trim('/')
                );

                return ParsedRequest2.Parsed(parameterCatcher, parameters);

            }

            return ParsedRequest2.Error(
                       $"Unknown path {Path}!",
                       parameters
                   );

        }

        #endregion


        #region (private) RegisterURLTemplates()

        #region (protected virtual) GetResourceStream             (ResourceName, ResourceAssemblies)

        //protected virtual Stream? GetResourceStream(String ResourceName)

        //    => GetResourceStream(ResourceName,
        //                         new Tuple<String, Assembly>(HTTPAPI.HTTPRoot, typeof(HTTPAPI).Assembly));

        //protected virtual Stream? GetResourceStream(String                            ResourceName,
        //                                            params Tuple<String, Assembly>[]  ResourceAssemblies)
        //{

        //    foreach (var resourceAssembly in ResourceAssemblies)
        //    {
        //        try
        //        {

        //            var resourceStream = resourceAssembly.Item2.GetManifestResourceStream(resourceAssembly.Item1 + ResourceName);

        //            if (resourceStream is not null)
        //                return resourceStream;

        //        }
        //        catch
        //        { }
        //    }

        //    return null;

        //}

        #endregion

        #region (protected virtual) GetResourceMemoryStream       (ResourceName, ResourceAssemblies)

        //protected virtual MemoryStream? GetResourceMemoryStream(String ResourceName)

        //    => GetResourceMemoryStream(ResourceName,
        //                               new Tuple<String, Assembly>(HTTPAPI.HTTPRoot, typeof(HTTPAPI).Assembly));

        //protected virtual MemoryStream? GetResourceMemoryStream(String                            ResourceName,
        //                                                        params Tuple<String, Assembly>[]  ResourceAssemblies)
        //{

        //    try
        //    {

        //        var resourceStream = GetResourceStream(
        //                                 ResourceName,
        //                                 ResourceAssemblies
        //                             );

        //        if (resourceStream is not null)
        //        {

        //            var outputStream = new MemoryStream();
        //            resourceStream.CopyTo(outputStream);
        //            outputStream.Seek(0, SeekOrigin.Begin);

        //            return outputStream;

        //        }

        //    }
        //    catch
        //    { }

        //    return null;

        //}

        #endregion

        #region (protected virtual) GetResourceString             (ResourceName, ResourceAssemblies)

        //protected virtual String GetResourceString(String ResourceName)

        //    => GetResourceString(ResourceName,
        //                         new Tuple<String, Assembly>(HTTPAPI.HTTPRoot, typeof(HTTPAPI).Assembly));

        //protected virtual String GetResourceString(String                            ResourceName,
        //                                           params Tuple<String, Assembly>[]  ResourceAssemblies)

        //    => GetResourceMemoryStream(ResourceName, ResourceAssemblies)?.ToUTF8String() ?? String.Empty;

        #endregion

        #region (protected virtual) GetResourceBytes              (ResourceName, ResourceAssemblies)

        //protected virtual Byte[] GetResourceBytes(String ResourceName)

        //    => GetResourceBytes(ResourceName,
        //                        new Tuple<String, Assembly>(HTTPAPI.HTTPRoot, typeof(HTTPAPI).Assembly));

        //protected virtual Byte[] GetResourceBytes(String                            ResourceName,
        //                                          params Tuple<String, Assembly>[]  ResourceAssemblies)

        //    => GetResourceMemoryStream(ResourceName, ResourceAssemblies)?.ToArray() ?? [];

        #endregion


        #region (protected virtual) GetMergedResourceMemoryStream (ResourceName, ResourceAssemblies)

        //protected virtual MemoryStream? GetMergedResourceMemoryStream(String ResourceName)

        //    => GetMergedResourceMemoryStream(ResourceName,
        //                                     new Tuple<String, Assembly>(HTTPAPI.HTTPRoot, typeof(HTTPAPI).Assembly));

        //protected virtual MemoryStream? GetMergedResourceMemoryStream(String                            ResourceName,
        //                                                              params Tuple<String, Assembly>[]  ResourceAssemblies)
        //{

        //    try
        //    {

        //        var outputStream = new MemoryStream();
        //        var newLine      = "\r\n"u8.ToArray();

        //        foreach (var resourceAssembly in ResourceAssemblies)
        //        {
        //            try
        //            {

        //                var data = resourceAssembly.Item2.GetManifestResourceStream(resourceAssembly.Item1 + ResourceName);
        //                if (data is not null)
        //                {

        //                    data.CopyTo(outputStream);

        //                    outputStream.Write(newLine, 0, newLine.Length);

        //                }

        //            }
        //            catch
        //            { }
        //        }

        //        outputStream.Seek(0, SeekOrigin.Begin);

        //        return outputStream;

        //    }
        //    catch
        //    { }

        //    return null;

        //}

        #endregion

        #region (protected virtual) GetMergedResourceString       (ResourceName, ResourceAssemblies)

        //protected virtual String GetMergedResourceString(String ResourceName)

        //    => GetMergedResourceString(ResourceName,
        //                               new Tuple<String, Assembly>(HTTPAPI.HTTPRoot, typeof(HTTPAPI).Assembly));

        //protected virtual String GetMergedResourceString(String                            ResourceName,
        //                                                 params Tuple<String, Assembly>[]  ResourceAssemblies)

        //    => GetMergedResourceMemoryStream(ResourceName, ResourceAssemblies)?.ToUTF8String() ?? String.Empty;

        #endregion

        #region (protected virtual) GetMergedResourceBytes        (ResourceName, ResourceAssemblies)

        //protected virtual Byte[] GetMergedResourceBytes(String ResourceName)

        //    => GetMergedResourceBytes(ResourceName,
        //                              new Tuple<String, Assembly>(HTTPAPI.HTTPRoot, typeof(HTTPAPI).Assembly));

        //protected virtual Byte[] GetMergedResourceBytes(String                            ResourceName,
        //                                                params Tuple<String, Assembly>[]  ResourceAssemblies)

        //    => GetMergedResourceMemoryStream(ResourceName, ResourceAssemblies)?.ToArray() ?? [];

        #endregion


        private void RegisterURLTemplates()
        {

            #region GET   ~/serviceCheck

            // -----------------------------------------
            // curl http://127.0.0.1:2000/serviceCheck
            // -----------------------------------------
            AddHandler(
                HTTPMethod.GET,
                HTTPPath.Root + "serviceCheck",
                HTTPDelegate: request => {

                    var serviceCheckJSON  = JSONObject.Create(
                                                new JProperty("timestamp",   Timestamp.Now.ToISO8601()),
                                                new JProperty("service",     HTTPServer.HTTPServerName),
                                                new JProperty("instance",    Environment.MachineName),
                                                new JProperty("content",     RandomExtensions.RandomString(20))
                                            );

                    if (ServiceCheckKeys?.PublicKeyEC is not null)
                    {

                        serviceCheckJSON.Add("publicKey", ServiceCheckKeys.PublicKeyEC_HEX);

                        if (ServiceCheckKeys.PrivateKeyEC is not null)
                        {
                            serviceCheckJSON.Add(
                                "signature",
                                CanonicalJSON.Sign_ECDSA_SHA256(
                                    CanonicalJSON.Serialize(serviceCheckJSON),
                                    ServiceCheckKeys.PrivateKeyEC
                                ).ToHexString()
                            );
                        }

                    }

                    return Task.FromResult(
                               new HTTPResponse.Builder(request) {
                                   HTTPStatusCode             = HTTPStatusCode.OK,
                                   Server                     = HTTPServer?.HTTPServerName,
                                   Date                       = Timestamp.Now,
                                   AccessControlAllowOrigin   = "*",
                                   AccessControlAllowMethods  = [ HTTPMethod.POST ],
                                   AccessControlAllowHeaders  = [ "Content-Type", "Accept" ],
                                   ContentType                = HTTPContentType.Application.JSON_UTF8,
                                   Content                    = serviceCheckJSON.ToUTF8Bytes(),
                                   CacheControl               = "no-cache",
                                   Connection                 = ConnectionType.KeepAlive
                               }.AsImmutable);

                },
                AllowReplacement: URLReplacement.Allow
            );

            #endregion

            #region POST  ~/serviceCheck

            // -----------------------------------------------------------------------------------------------------------------
            // curl -X POST -H "Content-Type: application/json" -d "{\"content\": \"123\"}" http://127.0.0.1:2000/serviceCheck
            // -----------------------------------------------------------------------------------------------------------------
            AddHandler(
                HTTPMethod.POST,
                HTTPPath.Root + "serviceCheck",
                HTTPContentType.Application.JSON_UTF8,
                HTTPDelegate: request => {

                    var content = String.Empty;

                    #region Try to parse a text HTTP body...

                    HTTPResponse.Builder? httpResponse = null;

                    if (request.ContentType == HTTPContentType.Text.PLAIN &&
                        request.TryParseUTF8StringRequestBody(out content, out httpResponse))
                    {
                        
                    }

                    #endregion

                    #region ...or parse a JSON HTTP body

                    else if (request.ContentType == HTTPContentType.Application.JSON_UTF8 &&
                        request.TryParseJSONObjectRequestBody(out var jsonRequest, out httpResponse) &&
                        jsonRequest is not null)
                    {
                        content = jsonRequest["content"]?.Value<String>() ?? RandomExtensions.RandomString(20);
                    }

                    if (httpResponse is not null)
                        return Task.FromResult(httpResponse.AsImmutable);

                    #endregion


                    var serviceCheckJSON  = JSONObject.Create(
                                                new JProperty("timestamp",   Timestamp.Now.ToISO8601()),
                                                new JProperty("service",     HTTPServer.HTTPServerName),
                                                new JProperty("instance",    Environment.MachineName),
                                                new JProperty("content",     content?.Reverse() ?? "")
                                            );

                    if (ServiceCheckKeys?.PublicKeyEC is not null)
                    {

                        serviceCheckJSON.Add("publicKey", ServiceCheckKeys.PublicKeyEC_HEX);

                        if (ServiceCheckKeys.PrivateKeyEC is not null)
                        {
                            serviceCheckJSON.Add(
                                "signature",
                                CanonicalJSON.Sign_ECDSA_SHA256(
                                    CanonicalJSON.Serialize(serviceCheckJSON),
                                    ServiceCheckKeys.PrivateKeyEC
                                ).ToHexString()
                            );
                        }

                    }

                    return Task.FromResult(
                        new HTTPResponse.Builder(request) {
                            HTTPStatusCode             = HTTPStatusCode.OK,
                            Server                     = HTTPServer?.HTTPServerName,
                            Date                       = Timestamp.Now,
                            AccessControlAllowOrigin   = "*",
                            AccessControlAllowMethods  = [ HTTPMethod.POST ],
                            AccessControlAllowHeaders  = [ "Content-Type", "Accept" ],
                            ContentType                = HTTPContentType.Application.JSON_UTF8,
                            Content                    = serviceCheckJSON.ToUTF8Bytes(),
                            CacheControl               = "no-cache",
                            Connection                 = ConnectionType.KeepAlive
                        }.AsImmutable);

                },
                AllowReplacement: URLReplacement.Allow
            );

            #endregion

        }

        #endregion


        #region HTTP Server Sent Events

        #region AddEventSource      (EventSourceId, MaxNumberOfCachedEvents = 500, RetryInterval  = null, LogfileName = null)

        /// <summary>
        /// Add a HTTP Sever Sent Events source.
        /// </summary>
        /// <param name="EventSourceId">The unique identification of the event source.</param>
        /// <param name="MaxNumberOfCachedEvents">Maximum number of cached events.</param>
        /// <param name="RetryInterval ">The retry interval.</param>
        /// <param name="DataSerializer">A delegate to serialize the stored events.</param>
        /// <param name="DataDeserializer">A delegate to deserialize stored events.</param>
        /// <param name="EnableLogging">Whether to enable event logging.</param>
        /// <param name="LogfilePrefix">The prefix of the logfile names.</param>
        /// <param name="LogfileName">A delegate to create a filename for storing and reloading events.</param>
        /// <param name="LogfileReloadSearchPattern">The logfile search pattern for reloading events.</param>
        public HTTPEventSource<T> AddEventSource<T>(HTTPEventSource_Id                     EventSourceId,
                                                    UInt32                                 MaxNumberOfCachedEvents      = 500,
                                                    TimeSpan?                              RetryInterval                = null,
                                                    Func<T, String>?                       DataSerializer               = null,
                                                    Func<String, T>?                       DataDeserializer             = null,
                                                    Boolean                                EnableLogging                = true,
                                                    String?                                LogfilePath                  = null,
                                                    String?                                LogfilePrefix                = null,
                                                    Func<String, DateTimeOffset, String>?  LogfileName                  = null,
                                                    String?                                LogfileReloadSearchPattern   = null)

        {

            var result = eventSources.TryAdd(
                             EventSourceId,
                             new HTTPEventSource<T>(
                                 EventSourceId,
                                 this,
                                 MaxNumberOfCachedEvents,
                                 RetryInterval ,
                                 DataSerializer,
                                 DataDeserializer,
                                 EnableLogging,
                                 LogfilePath,
                                 EnableLogging || LogfileName is not null
                                     ? LogfileName ?? ((eventid, time) => String.Concat(LogfilePrefix ?? "",
                                                                                        eventid, "_",
                                                                                        time.Year, "-", time.Month.ToString("D2"),
                                                                                        ".log"))
                                     : null,
                                 LogfileReloadSearchPattern ?? String.Concat(EventSourceId, "_*.log")
                             )
                         );

            return (HTTPEventSource<T>) eventSources[EventSourceId];

        }

        #endregion

        #region MapEventSource      (EventSource, URLTemplate, RetryInterval  = null, ...)

        /// <summary>
        /// Add a HTTP Sever Sent Events source and a method call back for the given URL template.
        /// </summary>
        /// <param name="EventSource">The event source.</param>
        /// <param name="URLTemplate">The URL template.</param>
        /// 
        /// <param name="IncludeFilterAtRuntime">Include this events within the HTTP SSE output. Can e.g. be used to filter events by HTTP users.</param>
        /// 
        /// <param name="Hostname">The HTTP host.</param>
        /// <param name="HttpMethod">The HTTP method.</param>
        /// <param name="HTTPContentType">The HTTP content type.</param>
        /// 
        /// <param name="URLAuthentication">Whether this method needs explicit uri authentication or not.</param>
        /// <param name="HTTPMethodAuthentication">Whether this method needs explicit HTTP method authentication or not.</param>
        /// 
        /// <param name="DefaultErrorHandler">The default error handler.</param>
        /// <param name="Heartbeat">How long the stream may stay silent before a comment is sent down it: <see cref="HTTPEventSourceExtensions.DefaultHeartbeat"/> when not given, never when zero.</param>
        /// <remarks>
        /// Two things in here are for a proxy in front of this server, and both
        /// were learned from nginx as it comes: "X-Accel-Buffering: no", because
        /// nginx buffers what it proxies and a buffered event stream reaches the
        /// client as nothing at all - not even its header - until a buffer is
        /// full or nginx gives up on the upstream; and the heartbeat, because
        /// nginx gives up on an upstream that has sent nothing for 60 seconds,
        /// which an event source with nothing to say does all the time.
        ///
        /// The stream is open to everybody: this API knows no users. A HTTPExtAPI
        /// does, and overrides this: there the stream is for whoever is signed in,
        /// unless its own MapEventSource is told RequireAuthentication: false.
        /// </remarks>
        public virtual Boolean MapEventSource<T>(IHTTPEventSource              EventSource,
                                                 HTTPPath                      URLTemplate,

                                                 Func<HTTPEvent<T>, Boolean>?  IncludeFilterAtRuntime     = null,

                                                 HTTPHostname?                 Hostname                   = null,
                                                 HTTPMethod?                   HttpMethod                 = null,
                                                 HTTPContentType?              HTTPContentType            = null,

                                                 HTTPAuthentication?           URLAuthentication          = null,
                                                 HTTPAuthentication?           HTTPMethodAuthentication   = null,

                                                 HTTPDelegate?                 DefaultErrorHandler        = null,
                                                 TimeSpan?                     Heartbeat                  = null)

        {

            if (eventSources.TryGetValue(EventSource.Id, out var httpEventSource) &&
                httpEventSource is IHTTPEventSource<T> eventSource)
            {

                IncludeFilterAtRuntime ??= httpEvent => true;

                var heartbeat = Heartbeat ?? HTTPEventSourceExtensions.DefaultHeartbeat;

                AddHandler(

                    HttpMethod      ?? HTTPMethod.GET,
                    URLTemplate,
                    HTTPContentType ?? HTTPContentType.Text.EVENTSTREAM,

                    async request =>

                        new HTTPResponse.Builder(request) {

                            HTTPStatusCode            = HTTPStatusCode.OK,
                            Server                    = HTTPServer.HTTPServerName,
                            ContentType               = HTTPContentType.Text.EVENTSTREAM,
                            CacheControl              = "no-cache",
                            Connection                = ConnectionType.KeepAlive,
                            AccessControlAllowOrigin  = "*",
                            X_AccelBuffering          = "no",

                            // As it is an obsolete HTTP/1.0 header, we do not set the "Keep-Alive" header.
                            //KeepAlive                 = new KeepAliveType(TimeSpan.FromSeconds(2 * eventSource.RetryInterval.TotalSeconds)),

                            // We DO NOT follow the default behavior of the web server/framework for SSE streaming responses to
                            // enable "Transfer-Encoding: chunked" automagically, just because some old web servers/frameworks
                            // will buffer the whole response. If you experience such problems, please enable chunked transfer
                            // encoding or adapt your middleware to support streaming responses.
                            //TransferEncoding          = "chunked",

                            HTTPSSEWorker             = async (response, stream) => {

                                                            try
                                                            {

                                                                // A stream identification to allow server-side filtering of events for this stream.
                                                                // By default the remote socket is used as stream identification.
                                                                var streamId = request.QueryString.GetString("streamId")?.URLDecode();

                                                                await stream.WriteAsync("retry: ");
                                                                await stream.WriteAsync(((UInt32) eventSource.RetryInterval.TotalMilliseconds).ToString());
                                                                await stream.WriteAsync("\n\n");

                                                                // The preamble has to leave the buffer NOW, not with the first event.
                                                                // This StreamWriter has AutoFlush off, and the only other flush is
                                                                // inside the loop below - so on an event source with nothing new to
                                                                // send, the client would receive not one byte and sit there until
                                                                // its own read timeout expired. Silence is also how any failure
                                                                // between here and the first event presents itself: no data, no
                                                                // error, just a client waiting. Flushing here makes the stream
                                                                // start when we say it starts.
                                                                await stream.FlushAsync(request.CancellationToken);

                                                                await stream.WriteEvents(
                                                                          eventSource.GetAllEventsGreater(
                                                                              streamId ?? request.RemoteSocket.ToString(),
                                                                              request.GetHeaderField(HTTPRequestHeaderField.LastEventId),
                                                                              request.CancellationToken
                                                                          ).Where(IncludeFilterAtRuntime),
                                                                          heartbeat,
                                                                          request.CancellationToken
                                                                      );

                                                            }

                                                            // Connection might be closed by the client while waiting for new events,
                                                            // so we catch ObjectDisposedException here to unsubscribe the client.
                                                            catch (ObjectDisposedException) {
                                                                await eventSource.Unsubscribe(request.RemoteSocket.ToString());
                                                            }

                                                            // The server is stopping: its token ends the wait for the next event,
                                                            // see ATCPServer.Stop(), and that is no error. The subscription has
                                                            // gone with the events already.
                                                            catch (OperationCanceledException) when (request.CancellationToken.IsCancellationRequested)
                                                            { }

                                                            catch (Exception e) {
                                                                await HandleErrors(
                                                                    nameof(MapEventSource),
                                                                    e
                                                                );
                                                            }

                                                        }

                        }.AsImmutable

                );

                return true;

            }

            return false;

        }

        #endregion


        #region GetEventSource      (EventSourceId)

        /// <summary>
        /// Return the event source identified by the given event source identification.
        /// </summary>
        /// <param name="EventSourceId">A string to identify an event source.</param>
        public IHTTPEventSource? GetEventSource(HTTPEventSource_Id EventSourceId)
        {

            if (eventSources.TryGetValue(EventSourceId, out var httpEventSource))
                return httpEventSource;

            return null;

        }


        /// <summary>
        /// Return the event source identified by the given event source identification.
        /// </summary>
        /// <param name="EventSourceId">A string to identify an event source.</param>
        public IHTTPEventSource<TData>? GetEventSource<TData>(HTTPEventSource_Id EventSourceId)
        {

            if (eventSources.TryGetValue(EventSourceId, out var httpEventSource))
                return httpEventSource as IHTTPEventSource<TData>;

            return null;

        }

        #endregion

        #region TryGetEventSource   (EventSourceId, out EventSource)

        /// <summary>
        /// Return the event source identified by the given event source identification.
        /// </summary>
        /// <param name="EventSourceId">A string to identify an event source.</param>
        /// <param name="EventSource">The event source.</param>
        public Boolean TryGetEventSource(HTTPEventSource_Id                         EventSourceId,
                                         [NotNullWhen(true)] out IHTTPEventSource?  EventSource)

            => eventSources.TryGetValue(
                   EventSourceId,
                   out EventSource
               );

        #endregion

        #region TryGetEventSourceOf (EventSourceId, out EventSource)

        /// <summary>
        /// Return the event source identified by the given event source identification.
        /// </summary>
        /// <param name="EventSourceId">A string to identify an event source.</param>
        /// <param name="EventSource">The event source.</param>
        public Boolean TryGetEventSourceOf<TData>(HTTPEventSource_Id                                EventSourceId,
                                                  [NotNullWhen(true)] out IHTTPEventSource<TData>?  EventSource)
        {

            if (eventSources.TryGetValue(EventSourceId, out var eventSource) &&
                eventSource is IHTTPEventSource<TData> eventSourceTData)
            {
                EventSource = eventSourceTData;
                return true;
            }

            EventSource = null;
            return false;

        }

        #endregion

        #region EventSources        (IncludeEventSource = null)

        /// <summary>
        /// Return a filtered enumeration of all event sources.
        /// </summary>
        /// <param name="IncludeEventSource">An event source filter delegate.</param>
        public IEnumerable<IHTTPEventSource> EventSources(Func<IHTTPEventSource, Boolean>? IncludeEventSource = null)

            => IncludeEventSource is not null
                   ? eventSources.Values.Where(IncludeEventSource)
                   : eventSources.Values;

        #endregion

        #region EventSourcesOf      (IncludeEventSource = null)

        /// <summary>
        /// Return a filtered enumeration of all event sources of the given type.
        /// </summary>
        /// <param name="IncludeEventSource">An event source filter delegate.</param>
        public IEnumerable<IHTTPEventSource<TData>> EventSourcesOf<TData>(Func<IHTTPEventSource, Boolean>? IncludeEventSource = null)
        {

            var sources          = IncludeEventSource is not null
                                       ? eventSources.Values.Where(IncludeEventSource)
                                       : eventSources.Values;

            var filteredSources  = new List<IHTTPEventSource<TData>>();

            foreach (var eventSource in sources.Select(eventSource => eventSource as IHTTPEventSource<TData>))
            {

                if (eventSource is not null)
                    filteredSources.Add(eventSource);

            }

            return filteredSources;

        }

        #endregion

        #endregion


        #region (private)  LogEvent     (Logger, LogHandler, ...)

        private Task LogEvent<TDelegate>(TDelegate?                                         Logger,
                                         Func<TDelegate, Task>                              LogHandler,
                                         [CallerArgumentExpression(nameof(Logger))] String  EventName   = "",
                                         [CallerMemberName()]                       String  Command     = "")

            where TDelegate : Delegate

            => LogEvent(
                   nameof(HTTPAPI),
                   Logger,
                   LogHandler,
                   EventName,
                   Command
               );

        #endregion

        #region (private)  HandleErrors (Caller, ExceptionOccurred)

        private Task HandleErrors(String     Caller,
                                  Exception  ExceptionOccurred)

            => HandleErrors(
                   nameof(HTTPAPI),
                   Caller,
                   ExceptionOccurred
               );

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this object.
        /// </summary>
        public override String ToString()

            => String.Concat(

                   Hostnames.Any()
                       ? $" ({Hostnames.AggregateCSV()})"
                       : String.Empty,

                   RootPath,

                   HTTPContentTypes.Any()
                       ? $" ({HTTPContentTypes.AggregateCSV()})"
                       : String.Empty

               );

        #endregion

    }

}
