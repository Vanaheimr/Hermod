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

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.ACME;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Sockets;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.TCP
{

    /// <summary>
    /// The common interface of all TCP servers.
    /// </summary>
    public interface ITCPServer
    {

        #region Properties

        /// <summary>
        /// The application protocols this server offers for ALPN (RFC 7301), in
        /// order of preference — or none, to take no part in the negotiation.
        /// </summary>
        /// <remarks>
        /// A default implementation rather than a member every implementor has
        /// to add, and the default is to offer nothing: a TCP server has no
        /// business claiming an application protocol it does not speak, and this
        /// interface is as much the Modbus and DNS-over-TLS frontends' as it is
        /// the HTTP server's. Overriding it is how a server says what it is.
        /// </remarks>
        public IEnumerable<SslApplicationProtocol>  TLSApplicationProtocols
            => [];

        /// <summary>
        /// The TLS protocols this server allows - or none given, for TLS 1.2
        /// and 1.3.
        /// </summary>
        /// <remarks>
        /// A default implementation, as TLSApplicationProtocols is: ATCPServer
        /// has kept the protocols it was given all along, and now says them
        /// here, where the TLS handshake of a connection asks for them.
        /// </remarks>
        public SslProtocols?                        AllowedTLSProtocols
            => null;

        /// <summary>
        /// Whether this server shows its key raw, without its certificate
        /// (RFC 7250): never, to a client that takes raw public keys, or to
        /// no other.
        /// </summary>
        /// <remarks>
        /// A default implementation, as TLSApplicationProtocols is, and the
        /// default is never: such a server speaks TLS by SslStream alone, as
        /// before. Where it is not Off, a client that offers raw public keys
        /// is answered by the TLS stack that speaks them
        /// (<see cref="BouncyCastleTLS"/>), and every other client by
        /// SslStream.
        /// </remarks>
        public RawPublicKeyMode                     RawPublicKeys
            => RawPublicKeyMode.Off;

        /// <summary>
        /// Whether a client's key may come raw (RFC 7250): never, where the
        /// client offers it, or in no other way. Only with a
        /// <see cref="ClientKeyValidator"/>, which is asked about such a key.
        /// </summary>
        public RawPublicKeyMode                     ClientRawPublicKeys
            => RawPublicKeyMode.Off;

        /// <summary>
        /// Asked whether the raw public key of a client is believed.
        /// </summary>
        public RemoteTLSClientKeyValidationHandler<ITCPServer>?  ClientKeyValidator
            => null;

        /// <summary>
        /// Who answers the tls-alpn-01 validations of an ACME certificate
        /// authority (RFC 8737) on this server's port, or nobody.
        /// </summary>
        /// <remarks>
        /// A default implementation, as TLSApplicationProtocols is, and the
        /// default is nobody: the ClientHello of a TLS connection is then not
        /// looked at before SslStream takes it, as before. Where it is set,
        /// a ClientHello that offers "acme-tls/1" is answered by the responder
        /// and the connection closed after the handshake; every other goes on
        /// as it would. Only a connection with a server certificate speaks
        /// TLS at all.
        /// </remarks>
        public TLSALPN01ChallengeResponder?  TLSALPN01Responder
            => null;

        /// <summary>
        /// Gets the IPAddress on which the TCP server listens.
        /// </summary>
        public IPAddress                        IPAddress                              { get; }

        /// <summary>
        /// Gets the port on which the TCP server listens.
        /// </summary>
        public IPPort                            TCPPort                                { get; }

        /// <summary>
        /// Gets the IP socket on which the TCP server listens.
        /// </summary>
        public IPSocket                          IPSocket                               { get; }

        /// <summary>
        /// An optional multilingual description of this TCP server.
        /// </summary>
        public I18NString                        Description                            { get; }

        /// <summary>
        /// The optional TLS certificate.
        /// </summary>
        //public X509Certificate2                  ServerCertificate                      { get; }

        /// <summary>
        /// An optional delegate naming the TLS certificate of this server
        /// together with the intermediate certificates that lead to it.
        /// </summary>
        /// <remarks>
        /// Where it is set it replaces the ServerCertificateSelector, which can
        /// only name the certificate itself - see
        /// <see cref="ServerCertificateChain"/> for why the difference matters.
        ///
        /// A default of null rather than a member every implementation has to
        /// carry: a TCP server that has no use for a chain should not have to
        /// say so.
        /// </remarks>
        public ServerCertificateChainSelectorDelegate?  ServerCertificateChainSelector  => null;

        /// <summary>
        /// Whether TLS client certification is required.
        /// </summary>
        public Boolean                           ClientCertificateRequired              { get; }

        /// <summary>
        /// Whether TLS client certificate revocation should be verified.
        /// </summary>
        public Boolean                           CheckCertificateRevocation             { get; }


        /// <summary>
        /// A delegate to build a connection identification based on IP socket information.
        /// </summary>
        public ConnectionIdBuilder               ConnectionIdBuilder                    { get; }

        /// <summary>
        /// The TCP client timeout for all incoming client connections.
        /// </summary>
        public TimeSpan                          ConnectionTimeout                      { get; set; }

        /// <summary>
        /// The maximum number of concurrent TCP client connections (default: 4096).
        /// </summary>
        public UInt32                            MaxClientConnections                   { get; }

        /// <summary>
        /// The current number of connected clients
        /// </summary>
        public UInt32                            NumberOfConnectedClients               { get; }

        /// <summary>
        /// Return an enumeration of sockets of all currently connected clients.
        /// </summary>
        public IEnumerable<IPSocket>             ClientSockets                          { get; }

        /// <summary>
        /// True while the TCPServer is listening for new clients
        /// </summary>
        public Boolean                           IsRunning                              { get; }

        /// <summary>
        /// The DNS client used.
        /// </summary>
        public IDNSClient                        DNSClient                              { get; }

        #endregion

        #region Events

        ///// <summary>
        ///// An event fired whenever the TCP servers instance was started.
        ///// </summary>
        //public event StartedEventHandler?                        OnStarted;

        ///// <summary>
        ///// An event fired whenever a new TCP connection was opened.
        ///// If this event closes the TCP connection the OnNotification event will never be fired!
        ///// Therefore you can use this event for filtering connection initiation requests.
        ///// </summary>
        //public event NewConnectionHandler?                       OnNewConnection;

        ///// <summary>
        ///// An event fired whenever a new TCP connection was opened.
        ///// </summary>
        //public event NotificationEventHandler<TCPConnection>?    OnNotification;

        ///// <summary>
        ///// An event fired whenever an exception occurred.
        ///// </summary>
        //public event ExceptionOccurredEventHandler?               OnExceptionOccurred;

        ///// <summary>
        ///// An event fired whenever a new TCP connection was closed.
        ///// </summary>
        //public event ConnectionClosedHandler?                    OnConnectionClosed;

        ///// <summary>
        ///// An event fired whenever the TCP servers instance was stopped.
        ///// </summary>
        //public event CompletedEventHandler?                      OnCompleted;

        #endregion


    }

}
