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

using System.Net.Security;
using System.Security.Authentication;
using System.Text.Json;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.Messaging;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH
{

    /// <summary>
    /// A WebSocket client for SSH over WebSocket: it offers the subprotocol
    /// <see cref="SshOverWebSocket.Subprotocol"/> and nothing else, never
    /// compresses, never reconnects, and hands the connection on as the pipe SSH
    /// runs on - for <c>SSHClient.Connect</c> where this end is the SSH client, or
    /// for <c>SshServer.ConnectOut</c> where it is the SSH server, as a charging
    /// station is that can only connect out.
    /// </summary>
    /// <remarks>
    /// Who this end is to the HTTP server is said as by any WebSocket client: HTTP
    /// Basic or any other HTTP authentication, a one-time password - bound to the TLS
    /// connection or not -, a client certificate. Who is who is said again by SSH.
    /// Through a forward proxy, the WebSocket is opened in a CONNECT tunnel, and who
    /// this end is to the proxy is said in Proxy-Authorization, in the same ways.
    /// </remarks>
    public class SshWebSocketClient : WebSocketClient
    {

        #region Data

        private readonly Lock                 bridging  = new ();
        private          WebSocketSshBridge?  bridge;

        #endregion

        #region Properties

        /// <summary>
        /// The most bytes of the SSH stream one binary message sent carries.
        /// </summary>
        public Int32  MessageSize    { get; init; } = SshOverWebSocket.DefaultMessageSize;

        /// <summary>
        /// How many received bytes SSH may leave unread before the connection is read no further.
        /// </summary>
        public Int64  ReceiveBuffer  { get; init; } = SshOverWebSocket.DefaultReceiveBuffer;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a WebSocket client for SSH over WebSocket to the given URL.
        /// </summary>
        /// <param name="URL">Where the endpoint is, as "wss://csms.example.org/ssh/CP001".</param>
        /// <param name="HTTPAuthentication">An optional HTTP authentication, e.g. HTTP Basic.</param>
        /// <param name="RemoteCertificateValidator">The validator of the server's TLS certificate.</param>
        /// <param name="ClientCertificates">Optional TLS client certificates.</param>
        /// <param name="TOTPConfig">An optional one-time password configuration, bound to the TLS connection where it says so.</param>
        /// <param name="TOTPLogin">The login the one-time password is sent for.</param>
        /// <param name="RequestTimeout">How long to wait for the answer to the upgrade.</param>
        /// <param name="DisableWebSocketPings">Whether to send no pings - SSH keepalives keep a proxy from cutting an idle connection as well.</param>
        /// <param name="WebSocketPingEvery">The ping interval.</param>
        /// <param name="ConnectTimeout">How long to wait for the TCP connection.</param>
        /// <param name="DNSClient">The DNS client to resolve the URL's host with.</param>
        /// <param name="Proxy">An optional forward proxy to open the WebSocket through, told who is connecting by any HTTP authentication or a one-time password.</param>
        /// <param name="TLSHostname">The name for SNI and the server's certificate, where it is not the URL's host.</param>
        /// <param name="LocalCertificateSelector">Selects the TLS client certificate to show.</param>
        /// <param name="ClientCertificateContext">The TLS client certificate with its intermediates.</param>
        /// <param name="ClientCertificateChain">The TLS client certificate chain.</param>
        /// <param name="TLSProtocols">The TLS versions to speak.</param>
        public SshWebSocketClient(URL                                                             URL,
                                  IHTTPAuthentication?                                            HTTPAuthentication           = null,
                                  RemoteTLSServerCertificateValidationHandler<IWebSocketClient>?  RemoteCertificateValidator   = null,
                                  IEnumerable<X509Certificate2>?                                  ClientCertificates           = null,
                                  TOTPConfig?                                                     TOTPConfig                   = null,
                                  String?                                                         TOTPLogin                    = null,
                                  TimeSpan?                                                       RequestTimeout               = null,
                                  Boolean                                                         DisableWebSocketPings        = false,
                                  TimeSpan?                                                       WebSocketPingEvery           = null,
                                  TimeSpan?                                                       ConnectTimeout               = null,
                                  IDNSClient?                                                     DNSClient                    = null,
                                  HTTPProxy?                                                      Proxy                        = null,
                                  String?                                                         TLSHostname                  = null,
                                  LocalCertificateSelectionHandler?                               LocalCertificateSelector     = null,
                                  SslStreamCertificateContext?                                    ClientCertificateContext     = null,
                                  IEnumerable<X509Certificate2>?                                  ClientCertificateChain       = null,
                                  SslProtocols?                                                   TLSProtocols                 = null)

            : base(URL,
                   HTTPAuthentication:          HTTPAuthentication,
                   SecWebSocketProtocols:       [ SshOverWebSocket.Subprotocol ],
                   RequestTimeout:              RequestTimeout,
                   DisableWebSocketPings:       DisableWebSocketPings,
                   WebSocketPingEvery:          WebSocketPingEvery,
                   TLSHostname:                 TLSHostname,
                   RemoteCertificateValidator:  RemoteCertificateValidator,
                   LocalCertificateSelector:    LocalCertificateSelector,
                   ClientCertificates:          ClientCertificates,
                   ClientCertificateContext:    ClientCertificateContext,
                   ClientCertificateChain:      ClientCertificateChain,
                   TLSProtocols:                TLSProtocols,
                   TOTPConfig:                  TOTPConfig,
                   TOTPLogin:                   TOTPLogin,
                   ConnectTimeout:              ConnectTimeout,
                   DNSClient:                   DNSClient)

        {

            EnablePerMessageDeflate  = false;
            ReconnectPolicy          = null;
            MaxBinaryMessageSizeIn   = SshOverWebSocket.MaxIncomingMessageSize;
            this.Proxy               = Proxy;

        }

        #endregion


        #region (static) Like (Template, URL)

        /// <summary>
        /// A client for SSH over WebSocket that goes where the given client goes, and
        /// as it goes: with its HTTP authentication or one-time password, its client
        /// certificates, its validator of the server's certificate and its key pins,
        /// its proxy and its timeouts. A charging station opens its tunnel so, to the
        /// server it speaks OCPP with.
        /// </summary>
        /// <remarks>
        /// Only to the same origin - scheme, host and port - as the template: what
        /// the template shows the server is shown to that server alone, and a URL
        /// that somebody else hands in leads nowhere else.
        /// </remarks>
        /// <param name="Template">The client whose server, and ways, to take.</param>
        /// <param name="URL">Where on the template's server the endpoint is.</param>
        /// <exception cref="ArgumentException">The URL is not of the template's origin.</exception>
        public static SshWebSocketClient Like(WebSocketClient  Template,
                                              URL              URL)
        {

            if (!SameOrigin(Template.RemoteURL, URL))
                throw new ArgumentException($"'{URL}' is not where '{Template.RemoteURL}' is: a client's credentials go to its own server alone.", nameof(URL));

            return new SshWebSocketClient(
                       URL,
                       HTTPAuthentication:          Template.HTTPAuthentication,
                       RemoteCertificateValidator:  Template.RemoteCertificateValidator,
                       ClientCertificates:          Template.ClientCertificates,
                       TOTPConfig:                  Template.TOTPConfig,
                       TOTPLogin:                   Template.TOTPLogin,
                       RequestTimeout:              Template.RequestTimeout,
                       ConnectTimeout:              Template.ConnectTimeout,
                       DNSClient:                   Template.DNSClient,
                       Proxy:                       Template.Proxy,
                       TLSHostname:                 Template.TLSHostname,
                       LocalCertificateSelector:    Template.LocalCertificateSelector,
                       ClientCertificateContext:    Template.ClientCertificateContext,
                       ClientCertificateChain:      Template.ClientCertificateChain,
                       TLSProtocols:                Template.TLSProtocols
                   ) {
                       ServerKeyPins            = Template.ServerKeyPins,
                       OnServerKeyPinValidated  = Template.OnServerKeyPinValidated
                   };

        }

        #endregion

        #region (static) SameOrigin (A, B)

        /// <summary>
        /// Whether two URLs are of the same origin: scheme, host and port, the port of
        /// the scheme where none is given.
        /// </summary>
        public static Boolean SameOrigin(URL A, URL B)
        {

            static IPPort PortOf(URL url)
                => url.Port ?? (url.Scheme == URIScheme.wss || url.Scheme == URIScheme.https ? IPPort.HTTPS : IPPort.HTTP);

            return A.Scheme == B.Scheme                                                                 &&
                   String.Equals(A.Host.ToString(), B.Host.ToString(), StringComparison.OrdinalIgnoreCase) &&
                   PortOf(A) == PortOf(B);

        }

        #endregion


        #region OpenAsync (CancellationToken = default)

        /// <summary>
        /// Open the WebSocket and give back the pipe SSH runs on - once: a second call
        /// is refused, as a closed connection is not opened again.
        /// </summary>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        /// <exception cref="SshWebSocketException">The server did not take the upgrade, or not with SSH over WebSocket.</exception>
        public async Task<DuplexPipe> OpenAsync(CancellationToken CancellationToken = default)
        {

            if (bridge is not null || Networking is not null)
                throw new InvalidOperationException("This client has been connected already; SSH over WebSocket opens one connection a client.");

            var (connection, response) = await Connect(CancellationToken: CancellationToken).ConfigureAwait(false);

            if (connection is null || response.HTTPStatusCode != HTTPStatusCode.SwitchingProtocols)
            {

                await Close().ConfigureAwait(false);

                // Turned away before the server was reached: the proxy's answer, as
                // it came - a 401 or 403 of a proxy is not one of the server's.
                if (ProxyFailure is HTTPProxyException proxyFailure)
                    throw new SshWebSocketException($"The proxy {Proxy} did not open a tunnel to the server: {proxyFailure.HTTPStatusCode?.ToString() ?? proxyFailure.Message}",
                                                    proxyFailure.HTTPStatusCode ?? response.HTTPStatusCode,
                                                    FromProxy:       true,
                                                    InnerException:  proxyFailure);

                // With the reason the answer gives: the server's text, or where the
                // client made the answer itself - the connection could not be made,
                // or failed before an answer came - what went wrong. A 400 alone said
                // nothing of either (a test under load, 2026-12-07).
                var reason = ReasonOf(response);

                throw new SshWebSocketException($"The server did not take the upgrade to SSH over WebSocket: {response.HTTPStatusCode}{(reason is null ? "" : $" - {reason.TrimEnd('.')}")}.", response.HTTPStatusCode);

            }

            if (connection.Subprotocol != SshOverWebSocket.Subprotocol)
            {
                await connection.Close(WebSocketFrame.ClosingStatusCode.ProtocolError, "SSH over WebSocket was not agreed on.").ConfigureAwait(false);
                await Close().ConfigureAwait(false);
                throw new SshWebSocketException($"The server agreed on '{connection.Subprotocol}' and not on '{SshOverWebSocket.Subprotocol}'.", response.HTTPStatusCode);
            }

            var made = BridgeFor(connection);

            // However the connection ends - a close frame, a lost TCP connection, a
            // close from here -, it ends what SSH reads.
            _ = Networking?.ContinueWith(_ => made.EndAsync(), TaskScheduler.Default);

            return made.Pipe;

        }

        #endregion

        #region (private) BridgeFor (Connection)

        // Made by whatever comes first: OpenAsync, or the first message - an SSH
        // server at the other end says who it is as soon as the 101 is out, and that
        // may be read before Connect() has come back.
        private WebSocketSshBridge BridgeFor(WebSocketClientConnection Connection)
        {
            lock (bridging)
            {

                if (bridge is null)
                {

                    Connection.MaxBinaryMessageSizeIn = SshOverWebSocket.MaxIncomingMessageSize;

                    bridge = new WebSocketSshBridge(Connection,
                                                    Connection.LocalSocket,
                                                    Connection.RemoteSocket,
                                                    MessageSize,
                                                    ReceiveBuffer);

                }

                return bridge;

            }
        }

        #endregion


        #region ProcessBinaryMessage (Timestamp, Connection, BinaryFrame, EventTrackingId, BinaryMessage, CancellationToken)

        /// <summary>
        /// Hand the bytes of a binary message to SSH - waited for, so that the
        /// connection is read no further while SSH has left too much unread.
        /// </summary>
        public override async Task ProcessBinaryMessage(DateTimeOffset             Timestamp,
                                                        WebSocketClientConnection  Connection,
                                                        WebSocketFrame             BinaryFrame,
                                                        EventTracking_Id           EventTrackingId,
                                                        Byte[]                     BinaryMessage,
                                                        CancellationToken          CancellationToken)
        {

            await base.ProcessBinaryMessage(Timestamp, Connection, BinaryFrame, EventTrackingId, BinaryMessage, CancellationToken).ConfigureAwait(false);

            await BridgeFor(Connection).ReceivedAsync(BinaryMessage, CancellationToken).ConfigureAwait(false);

        }

        #endregion

        #region (internal static) ReasonOf (Response)

        /// <summary>
        /// What an answer to the upgrade says of why it is no 101: the "message"
        /// of a JSON body - as the WebSocket client writes one where it answers
        /// itself -, or the text of the body, at most 300 characters; null for
        /// none.
        /// </summary>
        internal static String? ReasonOf(HTTPResponse Response)
        {

            String? body;

            try
            {
                body = Response.HTTPBodyAsUTF8String?.Trim();
            }
            catch (Exception)
            {
                return null;
            }

            if (body.IsNullOrEmpty())
                return null;

            if (body.StartsWith('{'))
            {
                try
                {

                    using var json = JsonDocument.Parse(body);

                    if (json.RootElement.ValueKind == JsonValueKind.Object &&
                        json.RootElement.TryGetProperty("message", out var message) &&
                        message.ValueKind == JsonValueKind.String &&
                        message.GetString() is String text &&
                        !String.IsNullOrWhiteSpace(text))
                    {
                        body = text.Trim();
                    }

                }
                catch (JsonException)
                { }
            }

            return body.Length > 300
                       ? body[..300] + "…"
                       : body;

        }

        #endregion

        #region ProcessTextMessage   (Timestamp, Connection, TextFrame,   EventTrackingId, TextMessage,   CancellationToken)

        /// <summary>
        /// A text message: SSH is carried in binary messages alone, and the connection is closed with 1003.
        /// </summary>
        public override async Task ProcessTextMessage(DateTimeOffset             Timestamp,
                                                      WebSocketClientConnection  Connection,
                                                      WebSocketFrame             TextFrame,
                                                      EventTracking_Id           EventTrackingId,
                                                      String                     TextMessage,
                                                      CancellationToken          CancellationToken)
        {

            await base.ProcessTextMessage(Timestamp, Connection, TextFrame, EventTrackingId, TextMessage, CancellationToken).ConfigureAwait(false);

            await BridgeFor(Connection).TextReceivedAsync(CancellationToken).ConfigureAwait(false);

        }

        #endregion

    }


    /// <summary>
    /// SSH over WebSocket could not be begun: the server did not take the upgrade,
    /// or took it without the subprotocol of SSH over WebSocket - or a forward proxy
    /// did not open a tunnel to the server.
    /// </summary>
    /// <param name="Message">What went wrong.</param>
    /// <param name="HTTPStatusCode">The HTTP status the server, or the proxy, answered with.</param>
    /// <param name="FromProxy">Whether the forward proxy answered, and the server was never reached.</param>
    /// <param name="InnerException">The proxy's refusal, where it was the proxy.</param>
    public sealed class SshWebSocketException(String          Message,
                                              HTTPStatusCode  HTTPStatusCode,
                                              Boolean         FromProxy        = false,
                                              Exception?      InnerException   = null) : IOException(Message, InnerException)
    {

        /// <summary>
        /// The HTTP status the server answered with - 401 where the HTTP
        /// authentication was not accepted, 400 where SSH over WebSocket is not
        /// spoken there -, or, where <see cref="FromProxy"/> is set, the status of
        /// the proxy as it sent it: 407 where it was not told who is connecting,
        /// and whatever else it answered (a 401 of a proxy that does not say 407,
        /// a 403 for a port it does not open); 502 where it was not reached as
        /// configured.
        /// </summary>
        public HTTPStatusCode  HTTPStatusCode    { get; } = HTTPStatusCode;

        /// <summary>
        /// Whether the forward proxy answered, and the server was never reached.
        /// </summary>
        public Boolean         FromProxy         { get; } = FromProxy;

    }

}
