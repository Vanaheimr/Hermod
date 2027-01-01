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

using System.Net;
using System.Net.Sockets;
using System.Collections.Concurrent;
using System.Net.Security;
using System.Security.Authentication;
using System.Runtime.CompilerServices;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using org.GraphDefined.Vanaheimr.Styx;
using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.TCP;
using org.GraphDefined.Vanaheimr.Hermod.Sockets;
using org.GraphDefined.Vanaheimr.Warden;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod
{

    // DotNetty
    // https://github.com/chronoxor/NetCoreServer

    public delegate Task TCPEchoLoggingDelegate(String Message);

    /// <summary>
    /// An abstract TCP/TLS server.
    /// </summary>
    public abstract class ATCPServer : ITCPServer,
                                       IDisposable,
                                       IAsyncDisposable
    {

        #region Data

        public    static readonly  TimeSpan                                   DefaultReceiveTimeout         = TimeSpan.FromSeconds(30);
        public    static readonly  TimeSpan                                   DefaultSendTimeout            = TimeSpan.FromSeconds(30);
        public const               UInt32                                     DefaultMaxClientConnections   = 8192;

        /// <summary>
        /// The listeners, one for each socket this server's address needs. Not
        /// readonly, because Start() makes them again for a server that was
        /// stopped - see there.
        /// </summary>
        private                    LongQueueTcpListener?                      tcpListenerIPv6;
        private                    LongQueueTcpListener?                      tcpListenerIPv4;

        /// <summary>
        /// Whether the operating system chose this server's port rather than
        /// whoever made it - which decides what Start() does when that port is
        /// taken by the time it binds it again.
        /// </summary>
        private          readonly  Boolean                                    portChosenBySystem;

        /// <summary>
        /// Whether Stop() has let go of the listeners, so that Start() has to
        /// make them again.
        /// </summary>
        private                    Boolean                                    listenersStopped;

        /// <summary>
        /// A socket somebody else bound and made listen - systemd, handing it
        /// over at a start by socket activation - which this server accepts on
        /// instead of listeners of its own; null where it makes its own.
        /// </summary>
        private                    Socket?                                    listeningSocket;

        private          readonly  TCPEchoLoggingDelegate?                    loggingHandler;
        /// <summary>
        /// What stops the accept loop. Not readonly, because a server that was
        /// stopped can be started again and a cancelled
        /// <see cref="CancellationTokenSource"/> cannot be un-cancelled - see
        /// <see cref="Start"/>.
        /// </summary>
        private                     CancellationTokenSource                    cts;
        private                    Task?                                      serverTask;
        private          readonly  SemaphoreSlim                              connectionSlots;

        /// <summary>
        /// How many connections are open from each address, by
        /// <see cref="SourceAddress.KeyOf"/> - for <see cref="MaxConnectionsPerAddress"/>.
        /// Only connections accepted while there was such a limit are in it. Its own
        /// lock.
        /// </summary>
        private          readonly  Dictionary<String, UInt32>                 connectionsPerAddress         = [];

        protected        readonly  ConcurrentDictionary<TCPConnection, Task>  activeClients                 = [];

        /// <summary>
        /// Clients that have been accepted and handed to the thread pool, but whose
        /// <see cref="TCPConnection"/> does not exist yet - the window between the
        /// accept loop letting go of a client and that client appearing in
        /// <see cref="activeClients"/>. A concurrent set: only the keys are read.
        /// </summary>
        /// <remarks>
        /// <see cref="Stop"/> waits for these before it drains
        /// <see cref="activeClients"/>, because a client accepted inside that window
        /// is otherwise one it neither closes nor waits for. The accept loop cannot
        /// hold the window shut itself: holding it shut means doing the connection's
        /// own work - the certificate selectors, the SslStream, the certificate
        /// context - on the one thread that has to stay free to accept.
        /// </remarks>
        private          readonly  ConcurrentDictionary<Task, Byte>            pendingClients                = [];


        /// <summary>
        /// The default maintenance interval.
        /// </summary>
        public           readonly  TimeSpan                                   DefaultMaintenanceEvery       = TimeSpan.FromMinutes(1);

        private          readonly  Timer                                      maintenanceTimer;

        protected static readonly  SemaphoreSlim                              MaintenanceSemaphore          = new (1, 1);


        /// <summary>
        /// The default warden check interval.
        /// </summary>
        public           readonly  TimeSpan                                   DefaultWardenCheckEvery       = TimeSpan.FromSeconds(30);


        protected static readonly  TimeSpan                                   SemaphoreSlimTimeout          = TimeSpan.FromSeconds(5);

        public           volatile  Boolean                                    ReloadFinished                = false;

        protected readonly         ILogger<ATCPServer>                        logger;
        protected readonly         ILoggerFactory                             loggerFactory;

        /// <summary>
        /// Whether this server made its DNS client itself, and so is the one
        /// to dispose of it. One that was handed in belongs to whoever handed
        /// it in, and may be serving others as well.
        /// </summary>
        private          readonly  Boolean                                    ownsDNSClient;

        /// <summary>
        /// Whether DisposeAsync() has run: a second call would cancel a token
        /// source the first one disposed of, which throws.
        /// </summary>
        private                    Int32                                      disposed;

        #endregion

        #region Properties

        /// <summary>
        /// The IP address this TCP EchoTest server is listening on.
        /// </summary>
        public IPAddress   IPAddress         { get; private set; }

        /// <summary>
        /// The TCP port this TCP EchoTest server is listening on.
        /// </summary>
        /// <remarks>
        /// The port that was actually bound, which is only different from the
        /// one that was asked for in one case: port 0, where the operating
        /// system chooses. <see cref="Start"/> writes the assignment back here,
        /// so a caller that passed 0 can learn what it got.
        ///
        /// That case is worth supporting rather than leaving to callers,
        /// because the obvious workaround is a race. "Bind port 0, read the
        /// number, close the socket, hand the number on" leaves a window in
        /// which anybody may take the port, and whoever binds it for real then
        /// fails with AddressAlreadyInUse - rarely, and more often on Linux,
        /// where the ephemeral range cycles faster. Letting the server keep the
        /// socket it was given closes the window instead of narrowing it.
        ///
        /// A server that is stopped and started again keeps its port - unless
        /// somebody else took it in between and it was the system's choice to
        /// begin with. Then the system chooses again, and this says so.
        /// </remarks>
        public IPPort       TCPPort           { get; private set; }

        /// <summary>
        /// The IP socket this TCP EchoTest server is listening on.
        /// </summary>
        public IPSocket     IPSocket          { get; private set; }

        /// <summary>
        /// The optional multilingual description of this TCP EchoTest server.
        /// </summary>
        public I18NString   Description       { get; }

        /// <summary>
        /// The receive timeout for the TCP stream.
        /// </summary>
        public TimeSpan     ReceiveTimeout    { get; }

        /// <summary>
        /// The send timeout for the TCP stream.
        /// </summary>
        public TimeSpan     SendTimeout       { get; }


        public ServerCertificateSelectorDelegate?                        ServerCertificateSelector     { get; }

        /// <summary>
        /// Names the TLS certificate of this server together with the
        /// intermediates that lead to it, and replaces
        /// <see cref="ServerCertificateSelector"/> where it is set.
        /// </summary>
        /// <remarks>
        /// Settable rather than a constructor parameter, and read afresh for
        /// every accepted connection: a chain is not something a server is born
        /// with but something that is renewed under it, and threading it
        /// through the constructors of every server built on this one would buy
        /// nothing for it.
        /// </remarks>
        public ServerCertificateChainSelectorDelegate?                   ServerCertificateChainSelector { get; set; }

        public RemoteTLSClientCertificateValidationHandler<ITCPServer>?  ClientCertificateValidator    { get; set; }

        /// <summary>
        /// Whether this server shows its key raw, without its certificate
        /// (RFC 7250). Set before the server starts.
        /// </summary>
        public RawPublicKeyMode                                          RawPublicKeys                 { get; set; } = RawPublicKeyMode.Off;

        /// <summary>
        /// Whether a client's key may come raw (RFC 7250). Only with a
        /// ClientKeyValidator. Set before the server starts.
        /// </summary>
        public RawPublicKeyMode                                          ClientRawPublicKeys           { get; set; } = RawPublicKeyMode.Off;

        /// <summary>
        /// Asked whether the raw public key of a client is believed.
        /// </summary>
        public RemoteTLSClientKeyValidationHandler<ITCPServer>?          ClientKeyValidator            { get; set; }

        /// <summary>
        /// Who answers the tls-alpn-01 validations of an ACME certificate
        /// authority (RFC 8737) on this server's port: a responder made by
        /// <see cref="ACME.TLSALPN01ChallengeResponder.WithoutListener"/>, which
        /// the ACME client is given as well. Asked by every connection
        /// accepted after it was set.
        /// </summary>
        public ACME.TLSALPN01ChallengeResponder?                         TLSALPN01Responder            { get; set; }
        public LocalCertificateSelectionHandler?                         LocalCertificateSelector      { get; }
        public SslProtocols?                                             AllowedTLSProtocols           { get; }

        /// <summary>
        /// The application protocols this server offers for ALPN (RFC 7301).
        /// Nothing, for a TCP server as such: claiming an application protocol
        /// is for whatever speaks one, and AHTTPServer overrides this.
        /// </summary>
        public virtual IEnumerable<SslApplicationProtocol>               TLSApplicationProtocols
            => [];
        public Boolean                                                   ClientCertificateRequired     { get; }
        public Boolean                                                   CheckCertificateRevocation    { get; }


        /// <summary>
        /// A delegate to build a connection identification based on IP socket information.
        /// </summary>
        public ConnectionIdBuilder               ConnectionIdBuilder                    { get; }

        /// <summary>
        /// The TCP client timeout for all incoming client connections.
        /// </summary>
        public TimeSpan                          ConnectionTimeout                      { get; set; }

        /// <summary>
        /// The maximum number of concurrent TCP client connections. As many may wait to
        /// be accepted, where the operating system allows it.
        /// </summary>
        public UInt32                            MaxClientConnections                   { get; }

        /// <summary>
        /// The maximum number of concurrent TCP client connections from one address,
        /// or null for none but <see cref="MaxClientConnections"/> (the default). An
        /// IPv6 address is counted by its /64, see <see cref="SourceAddress.KeyOf"/>.
        /// One connection more is closed as soon as it is accepted, as one past
        /// <see cref="MaxClientConnections"/> is - so that one address cannot hold
        /// every connection there is and lock everybody else out.
        /// </summary>
        /// <remarks>
        /// May be changed while the server runs: it applies to the connections
        /// accepted from then on, and a connection accepted while there was no limit
        /// is not counted at all.
        /// </remarks>
        public UInt32?                           MaxConnectionsPerAddress               { get; set; }


        public Boolean                           IsRunning
            => serverTask is not null && !serverTask.IsCompleted && !cts.IsCancellationRequested;


        /// <summary>
        /// The number of currently connected clients.
        /// </summary>
        public UInt32                            NumberOfConnectedClients
            => (UInt32) activeClients.Count;

        /// <summary>
        /// Return an enumeration of the TCP sockets of all currently connected clients.
        /// </summary>
        public IEnumerable<IPSocket>             ClientSockets
            => activeClients.Keys.Select(static tcpConnection => tcpConnection.RemoteSocket);

        /// <summary>
        /// Return an enumeration of the TCP connections of all currently connected clients.
        /// </summary>
        public IEnumerable<TCPConnection>        ClientConnections
            => activeClients.Keys;

        /// <summary>
        /// The DNS client used.
        /// </summary>
        public IDNSClient                        DNSClient                              { get; }



        /// <summary>
        /// Whether to disable all maintenance tasks.
        /// </summary>
        public Boolean                           DisableMaintenanceTasks                { get; set; }

        /// <summary>
        /// The initial delay of the maintenance tasks.
        /// </summary>
        public TimeSpan                          MaintenanceInitialDelay                { get; }

        /// <summary>
        /// The maintenance interval.
        /// </summary>
        public TimeSpan                          MaintenanceEvery                       { get; }



        /// <summary>
        /// Whether to disable all warden tasks.
        /// </summary>
        public Boolean                           DisableWardenTasks                     { get; set; }

        /// <summary>
        /// The initial delay of the warden tasks.
        /// </summary>
        public TimeSpan                          WardenInitialDelay                     { get; }

        /// <summary>
        /// The warden check interval.
        /// </summary>
        public TimeSpan                          WardenCheckEvery                       { get; }

        public Warden.Warden                     Warden                                 { get; }

        #endregion

        #region Events

        /// <summary>
        /// An event fired whenever the TCP EchoTest server started.
        /// </summary>
        public event TCPServerStartedDelegate?           OnTCPServerStarted;

        /// <summary>
        /// An event fired whenever a new TCP connection was rejected.
        /// </summary>
        public event NewTCPConnectionRejectedDelegate?   OnNewTCPConnectionRejected;

        /// <summary>
        /// An event fired whenever a new TCP connection was opened.
        /// </summary>
        public event NewTCPConnectionDelegate?           OnNewTCPConnection;

        /// <summary>
        /// An event fired for every connection this server took on - once,
        /// when it is done with it and has closed it - with who closed it, and
        /// with the event tracking identification of the connection's other
        /// events.
        /// </summary>
        public event ConnectionClosedDelegate?           OnTCPConnectionClosed;

        /// <summary>
        /// A connection that could not be handled at all and was therefore
        /// dropped - which the other end sees as a bare TCP reset.
        /// </summary>
        public event TCPConnectionFailedDelegate?        OnTCPConnectionFailed;

        /// <summary>
        /// An event fired whenever the TCP EchoTest server stopped.
        /// </summary>
        public event TCPServerStoppedDelegate?           OnTCPServerStopped;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a new abstract TCP/TLS server that listens on the specified IP address and TCP port.
        /// </summary>
        /// <param name="IPAddress">The IP address to listen on. If null, the loopback address will be used.</param>
        /// <param name="TCPPort">The TCP port to listen on. If 0, a random TCP port will be assigned.</param>
        /// <param name="Description">An optional multilingual description of this TCP server.</param>
        /// 
        /// <param name="ReceiveTimeout">An optional receive timeout for the TCP stream. If null, the default receive timeout will be used.</param>
        /// <param name="SendTimeout">An optional send timeout for the TCP stream. If null, the default send timeout will be used.</param>
        /// <param name="LoggingHandler">An optional logging handler that will be called for each log message.</param>
        /// 
        /// <param name="ServerCertificateSelector"></param>
        /// <param name="ClientCertificateValidator"></param>
        /// <param name="LocalCertificateSelector"></param>
        /// <param name="AllowedTLSProtocols"></param>
        /// <param name="ClientCertificateRequired"></param>
        /// <param name="CheckCertificateRevocation"></param>
        /// 
        /// <param name="ConnectionIdBuilder">An optional delegate to build a connection identification based on IP socket information. If null, the default connection identification will be used.</param>
        /// <param name="MaxClientConnections">An optional maximum number of concurrent TCP client connections. If null, the default maximum number of concurrent TCP client connections will be used.</param>
        /// <param name="DNSClient">The DNS client to use for the warden and other DNS lookups.</param>
        /// 
        /// <param name="DisableMaintenanceTasks">Whether to disable all maintenance tasks.</param>
        /// <param name="MaintenanceInitialDelay">The initial delay of the maintenance tasks.</param>
        /// <param name="MaintenanceEvery">The maintenance interval.</param>
        /// 
        /// <param name="DisableWardenTasks">Whether to disable all warden tasks.</param>
        /// <param name="WardenInitialDelay">The initial delay of the warden tasks.</param>
        /// <param name="WardenCheckEvery">The warden check interval.</param>
        /// 
        /// <param name="AutoStart">Whether to automatically start the TCP server.</param>

        public ATCPServer(IPAddress?                                               IPAddress                    = null,
                          IPPort?                                                   TCPPort                      = null,
                          I18NString?                                               Description                  = null,
                          TimeSpan?                                                 ReceiveTimeout               = null,
                          TimeSpan?                                                 SendTimeout                  = null,
                          TCPEchoLoggingDelegate?                                   LoggingHandler               = null,

                          ServerCertificateSelectorDelegate?                        ServerCertificateSelector    = null,
                          RemoteTLSClientCertificateValidationHandler<ITCPServer>?  ClientCertificateValidator   = null,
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
                          TimeSpan?                                                 WardenCheckEvery             = null,

                          //ILogger<ATCPServer>?                                      Logger                       = null,
                          ILoggerFactory?                                           LoggerFactory                = null,
                          Boolean?                                                  AutoStart                    = false)

        {

            if (ReceiveTimeout.HasValue && ReceiveTimeout.Value.TotalMilliseconds > Int32.MaxValue)
                throw new ArgumentOutOfRangeException(nameof(ReceiveTimeout), "Timeout too large for socket.");

            if (SendTimeout.   HasValue && SendTimeout.   Value.TotalMilliseconds > Int32.MaxValue)
                throw new ArgumentOutOfRangeException(nameof(SendTimeout),    "Timeout too large for socket.");

            this.IPAddress                   = IPAddress ?? IPvXAddress.Localhost; // IPv4/6 localhost
            this.TCPPort                     = TCPPort   ?? IPPort.Zero;           // Zero => Random TCP port selection!
            this.MaxClientConnections        = MaxClientConnections ?? DefaultMaxClientConnections;

            if (this.MaxClientConnections == 0)
                throw new ArgumentOutOfRangeException(nameof(MaxClientConnections), "The maximum number of client connections must be greater than zero.");

            if (this.MaxClientConnections > Int32.MaxValue)
                throw new ArgumentOutOfRangeException(nameof(MaxClientConnections), "The maximum number of client connections must not exceed Int32.MaxValue.");

            this.connectionSlots             = new SemaphoreSlim(
                                                   (Int32) this.MaxClientConnections,
                                                   (Int32) this.MaxClientConnections
                                               );

            // Whether the port is the operating system's choice rather than the
            // caller's. Noted before MakeListeners() overwrites TCPPort with
            // what it was given: afterwards "is it zero" answers a different
            // question than "was it zero" - and Start() needs the answer to
            // the second, for a port that was taken while the server was
            // stopped.
            this.portChosenBySystem          = this.TCPPort.IsZero;

            MakeListeners();


            this.IPSocket                    = new IPSocket(
                                                   this.IPAddress,
                                                   this.TCPPort
                                               );

            this.Description                 = Description                 ?? I18NString.Empty;
            this.ReceiveTimeout              = ReceiveTimeout              ?? DefaultReceiveTimeout;
            this.SendTimeout                 = SendTimeout                 ?? DefaultSendTimeout;
            this.ConnectionIdBuilder         = ConnectionIdBuilder         ?? ((sender, timestamp, localSocket, remoteSocket) => $"{remoteSocket} -> {localSocket}");
            this.loggingHandler              = LoggingHandler;
            this.cts                         = new CancellationTokenSource();

            this.ServerCertificateSelector   = ServerCertificateSelector;
            this.ClientCertificateValidator  = ClientCertificateValidator;
            this.LocalCertificateSelector    = LocalCertificateSelector;
            this.AllowedTLSProtocols         = AllowedTLSProtocols;
            this.ClientCertificateRequired   = ClientCertificateRequired   ?? false;
            this.CheckCertificateRevocation  = CheckCertificateRevocation  ?? false;
            this.loggerFactory               = LoggerFactory               ?? NullLoggerFactory.Instance;
            this.logger                      = loggerFactory.CreateLogger<ATCPServer>();  //NullLogger<ATCPServer>.Instance;
            this.ownsDNSClient               = DNSClient is null;
            this.DNSClient                   = DNSClient                   ?? new DNSClient(Logger: loggerFactory.CreateLogger<IDNSClient>());


            // Setup Maintenance Task
            this.DisableMaintenanceTasks     = DisableMaintenanceTasks     ?? false;
            this.MaintenanceInitialDelay     = MaintenanceInitialDelay     ?? DefaultMaintenanceEvery;
            this.MaintenanceEvery            = MaintenanceEvery            ?? DefaultMaintenanceEvery;
            this.maintenanceTimer            = new Timer(
                                                   DoMaintenanceSync,
                                                   this,
                                                   MaintenanceInitialDelay ?? this.MaintenanceEvery,
                                                   this.MaintenanceEvery
                                               );

            // Setup Warden
            this.DisableWardenTasks          = DisableWardenTasks          ?? false;
            this.WardenInitialDelay          = WardenInitialDelay          ?? DefaultWardenCheckEvery;
            this.WardenCheckEvery            = WardenCheckEvery            ?? DefaultWardenCheckEvery;
            // The two lines above have already resolved the defaults. Resolving them
            // a second time here, against the *parameters* and against different
            // numbers, is how WardenCheckEvery came to say 30 seconds while the
            // Warden ticked once a minute, and WardenInitialDelay 30 seconds while
            // the first tick was three minutes away. The properties are public and
            // documented; they are what the Warden gets.
            this.Warden                      = new Warden.Warden(
                                                   $"TCP Server {IPSocket}",
                                                   this.WardenInitialDelay,
                                                   this.WardenCheckEvery,
                                                   this.DNSClient
                                               );


            #region Warden: Check active TCP-clients...

            // Every Warden tick, which is WardenCheckEvery. Not EveryMinutes(1,...):
            // that reads like "once a minute" and is two things instead. Its
            // predicate is `Minute % 1 == 0`, which is true always, so the schedule
            // came entirely from the one-minute SleepTime it passes — a debounce
            // that no constructor argument can reach. A caller asking for a
            // five-second Warden got a Warden ticking every five seconds and a
            // connection check still running once a minute, which is exactly what
            // reproducing H-25 ran into.
            this.Warden.Check(
                (timestamp, properties) => true,
                TimeSpan.Zero,
                activeClients,
                async (timestamp, tcpClients, ct) => {

                    logger.LogTrace("TCP Server {IPSocket} Warden: Checking active TCP clients ({ActiveClientCount})...", IPSocket, activeClients.Count);
                    await Log($"TCP Server {IPSocket} Warden: Checking active TCP clients ({activeClients.Count})...");

                    // Reap the connections whose HANDLER has finished — not the ones
                    // whose socket merely looks quiet.
                    //
                    // This used to ask TCPConnection.IsConnectionClosed(), which is
                    //
                    //     socket.Poll(0, SelectMode.SelectRead) && socket.Available == 0
                    //
                    // and that is a race against the connection's own reader.
                    // Poll(SelectRead) is true when the socket is readable, which means
                    // data has arrived OR the peer closed; Available == 0 is what
                    // separates the two. Between those two statements the handler's read
                    // loop drains the socket, so this saw "readable, nothing available",
                    // concluded the peer was gone, and called Close() on a live
                    // connection — disposing the NetworkStream under an in-flight read.
                    //
                    // It was not theoretical. HTTP1ConformanceTests finding H-25: the
                    // Autobahn nightly dropped cases 12.4.18 and 12.5.15 mid-transfer
                    // with no close handshake, about one run in four, and the demo host's
                    // log named it exactly — an ObjectDisposedException inside
                    // AWebSocketServer's read loop, and twelve milliseconds later
                    // "Cleaned up stale client" on the same socket.
                    //
                    // The handler task is the answer that does not race, and this loop
                    // already had it in hand: it awaits the task two lines down. A
                    // completed handler means the connection is finished and its entry
                    // can go; a running handler means the connection is owned, and its
                    // owner — not a timer that cannot see the protocol — is what notices
                    // a peer that went away. Both servers built on this class already do
                    // that: AWebSocketServer pings and tears down a silent peer after
                    // MaxOutstandingPings intervals (RFC 6455 Section 7.4.1), and
                    // AHTTPServer carries its own idle and Slowloris deadlines.
                    //
                    // The trade is deliberate and in the safe direction: a half-open
                    // connection whose handler never times out is now held until it does,
                    // instead of a live connection being killed while it works.
                    foreach (var (tcpConnection, handler) in tcpClients.ToArray())
                    {
                        try
                        {
                            if (handler.IsCompleted)
                            {
                                if (activeClients.TryRemove(tcpConnection, out var task))
                                {
                                    try
                                    {
                                        tcpConnection.TCPClient.Close();
                                        await task;
                                        logger.LogDebug("Cleaned up finished client {RemoteSocket}.", tcpConnection.RemoteSocket);
                                        await Log($"Cleaned up finished client '{tcpConnection.RemoteSocket}'!");
                                    }
                                    catch (Exception e)
                                    {
                                        logger.LogWarning(e, "Error cleaning up stale client {RemoteSocket}.", tcpConnection.RemoteSocket);
                                        await Log($"Error cleaning up stale client '{tcpConnection.RemoteSocket}': {e.Message}");
                                    }
                                }
                            }
                        }
                        catch (Exception e)
                        {
                            logger.LogWarning(e, "Error checking connection state for client {RemoteSocket}.", tcpConnection.RemoteSocket);
                            await Log($"Error checking ConnectionClosed for client '{tcpConnection.RemoteSocket}': {e.Message}");
                        }
                    }
                    //await Task.Delay(TimeSpan.FromSeconds(30), token);
                }
            );

            #endregion


            if (AutoStart ?? false)
                Start().GetAwaiter().GetResult();

        }

        #endregion


        #region (private) MakeListeners()

        /// <summary>
        /// Make the listeners this server's IP address needs, at its TCP port -
        /// and when that port is 0, bind them there and then, so that the port
        /// the operating system chooses is one that every one of them can have.
        /// </summary>
        /// <remarks>
        /// The constructor's work, and Start()'s once more for a server that was
        /// stopped - see there.
        /// </remarks>
        private void MakeListeners()
        {

            // Whether the operating system is to choose the port, here and now:
            // for a server that asked for port 0, when it is made, and for one
            // whose port was taken while it was stopped. Noted before the IPv6
            // block below overwrites TCPPort with what it was given: afterwards
            // "is it zero" answers a different question than "was it zero".
            var choosing                     = this.TCPPort.IsZero;

            // The listeners there were, if any: stopped already, when a server
            // that was stopped is started again, or one of them bound and the
            // other not, when that failed and the port is chosen anew. Of no
            // use either way - and below, a listener that is there is one that
            // was bound in here.
            tcpListenerIPv6?.Stop();
            tcpListenerIPv4?.Stop();

            this.tcpListenerIPv6             = null;
            this.tcpListenerIPv4             = null;

            // How often to ask for another one when the number the IPv6 socket
            // was given turns out to be taken on IPv4. Small, because each
            // attempt is a bind and the collision is uncommon; more than one,
            // because the whole point is that a single attempt is not reliable.
            const Int32 portAttempts         = 16;

            for (var attempt = 1; ; attempt++)
            {

                #region Listen on IPv6 or dual mode, ...

                if (this.IPAddress.IsIPv6)
                {

                    this.tcpListenerIPv6     = new LongQueueTcpListener(
                                                   this.IPAddress.ToDotNet(),
                                                   choosing ? (UInt16) 0 : this.TCPPort.ToUInt16()
                                               );

                    // Dual mode on ANY address!
                    if (this.IPAddress.IsAny && this.IPAddress.IsIPv4)
                        tcpListenerIPv6.Server.DualMode = true;

                    if (choosing)
                        tcpListenerIPv6.Listen((Int32) this.MaxClientConnections);

                    // When the TCP port was == 0, then IPv6 will choose a random port!
                    this.TCPPort             = IPPort.Parse(tcpListenerIPv6.BoundTo.Port);

                }

                #endregion

                // Only the two-socket case can disagree with itself, and only
                // when the number came from the system. Everything else is
                // settled by the block above.
                if (!choosing ||
                    !(this.IPAddress.IsIPv4 && this.IPAddress.IsLocalhost))
                    break;

                // The number the IPv6 socket was given says nothing about IPv4.
                // They are separate spaces: an outgoing connection from this
                // machine may already hold 127.0.0.1 on that very port while
                // [::1] was free, which is how a server "asking for any free
                // port" ends up demanding one that is taken. Binding it here
                // rather than in Start() is not enough on its own - it only
                // moves the failure earlier - so a number that does not work
                // for both is dropped and another asked for.
                try
                {

                    this.tcpListenerIPv4     = new LongQueueTcpListener(
                                                   IPv4Address.Localhost,
                                                   this.TCPPort.ToUInt16()
                                               );

                    tcpListenerIPv4.Listen((Int32) this.MaxClientConnections);

                    // On 127.0.0.1 alone there was no IPv6 socket to choose the
                    // port, and it is this one that did. Beside an IPv6 socket
                    // this is the number it was given, and nothing changes.
                    this.TCPPort             = IPPort.Parse(tcpListenerIPv4.BoundTo.Port);

                    break;

                }
                catch (SocketException e) when (e.SocketErrorCode == SocketError.AddressAlreadyInUse &&
                                                attempt < portAttempts)
                {

                    // Both go, and the IPv6 one especially: holding it would
                    // keep the operating system from ever offering that number
                    // again, so the next attempt would walk up the ephemeral
                    // range one socket at a time.
                    try { tcpListenerIPv4?.Stop(); } catch { }
                    try { tcpListenerIPv6?.Stop(); } catch { }

                    this.tcpListenerIPv4     = null;
                    this.tcpListenerIPv6     = null;
                    this.TCPPort             = IPPort.Zero;

                }

            }

            #region ..., or listening on ::1 and 127.0.0.1 as this will require two sockets!

            // When port == 0, then IPv6 will choose a random port, and IPv4 will try to bind to the same port!
            //
            // Already done for the case where the port came from the system -
            // the loop above had to bind it there, because agreeing on a number
            // that works for both sockets is exactly what it retries. What is
            // left here is a port that was named - by the caller, or by the
            // server itself, started again on the port it had: nothing to
            // agree about, and the bind stays in Start() as it always did.
            if (this.IPAddress.IsIPv4 && this.IPAddress.IsLocalhost && tcpListenerIPv4 is null)
            {

                this.tcpListenerIPv4         = new LongQueueTcpListener(
                                                   IPv4Address.Localhost,
                                                   this.TCPPort.ToUInt16()
                                               );

            }

            #endregion

            #region Or just listen on IPv4 (not localhost! && not dual mode ANY!)

            if (this.IPAddress.IsIPv4      &&
               !this.IPAddress.IsIPv6      &&
               !this.IPAddress.IsLocalhost)
            {

                this.tcpListenerIPv4         = new LongQueueTcpListener(
                                                   this.IPAddress.ToDotNet(),
                                                   this.TCPPort.ToUInt16()
                                               );

                // When the TCP port is still == 0, then IPv4 will choose a random port!
                if (this.TCPPort.IsZero)
                {

                    tcpListenerIPv4.Listen((Int32) this.MaxClientConnections);

                    this.TCPPort             = IPPort.Parse(tcpListenerIPv4.BoundTo.Port);

                }

            }

            #endregion

        }

        #endregion


        #region (private) Log(Message)

        private Task Log(String Message)
        {

            if (loggingHandler is not null)
            {
                try
                {
                    return loggingHandler(Message);
                }
                catch (Exception e)
                {
                    logger.LogWarning(e, "Error in TCP logging handler.");
                }
            }

            return Task.CompletedTask;

        }

        #endregion


        #region ListenOn  (ListeningSocket)

        /// <summary>
        /// Accept on the given socket from the next start on, rather than on
        /// listeners of this server's own: a socket somebody else bound and
        /// made listen - systemd, which hands a service the sockets of its
        /// .socket unit when it starts it (socket activation).
        /// </summary>
        /// <remarks>
        /// <para>
        /// The address and port of this server become those the socket is bound
        /// to, whatever it was made with: the socket is where clients reach it.
        /// A listener the constructor had bound already - for a port of the
        /// system's choosing - is let go of.
        /// </para>
        /// <para>
        /// The socket stays its giver's. Stop() stops accepting on it and leaves
        /// it open, so that a server started again accepts on it again, and
        /// nothing here ever closes it: under systemd it is one of the sockets
        /// of the unit, which outlive the process.
        /// </para>
        /// </remarks>
        /// <param name="ListeningSocket">A TCP socket, bound and listening.</param>
        /// <exception cref="ArgumentException">Where it is not a TCP socket that is bound to an IP address and listening.</exception>
        /// <exception cref="InvalidOperationException">Where this server is running.</exception>
        public void ListenOn(Socket ListeningSocket)
        {

            ArgumentNullException.ThrowIfNull(ListeningSocket);

            if (IsRunning)
                throw new InvalidOperationException($"The TCP server on {IPSocket} is running: stop it before it is given a socket to accept on.");

            if (ListeningSocket.SocketType != SocketType.Stream ||
                ListeningSocket.LocalEndPoint is not IPEndPoint localEndPoint)
            {
                throw new ArgumentException("Not a TCP socket bound to an IP address.", nameof(ListeningSocket));
            }

            if (!IsListening(ListeningSocket))
                throw new ArgumentException($"The socket on {localEndPoint} is not listening.", nameof(ListeningSocket));

            try { tcpListenerIPv6?.Stop(); } catch { }
            try { tcpListenerIPv4?.Stop(); } catch { }

            tcpListenerIPv6   = null;
            tcpListenerIPv4   = null;

            listeningSocket   = ListeningSocket;

            var bound         = IPSocket.FromIPEndPoint(localEndPoint);

            IPAddress         = bound.IPAddress;
            TCPPort           = bound.Port;
            IPSocket          = bound;

        }

        /// <summary>
        /// Whether the given socket listens (SO_ACCEPTCONN), where the operating
        /// system says; true where it does not.
        /// </summary>
        private static Boolean IsListening(Socket Socket)
        {
            try
            {
                return Socket.GetSocketOption(SocketOptionLevel.Socket, SocketOptionName.AcceptConnection) is Int32 accepting
                           ? accepting != 0
                           : true;
            }
            catch (SocketException)
            {
                return true;
            }
        }

        #endregion

        #region Start     (EventTrackingId = null)

        /// <summary>
        /// Start the ATCPTestServer and begin accepting incoming TCP connections.
        /// </summary>
        /// <param name="EventTrackingId">An optional event tracking identification for correlating this request with other events.</param>
        public async Task Start(EventTracking_Id? EventTrackingId = null)
        {

            var eventTrackingId = EventTrackingId ?? EventTracking_Id.New;

            #region A server that was stopped can be started again

            // Stop() cancels the token, and a cancelled one stays cancelled -
            // so without this the listener below would bind its socket and the
            // accept loop would leave again on its first line, giving a server
            // that holds a port and answers nothing. Replaced rather than
            // reset, because that is the only way a CancellationTokenSource
            // goes back to not being cancelled.
            if (cts.IsCancellationRequested)
            {
                var spent = cts;
                cts = new CancellationTokenSource();
                spent.Dispose();
            }

            #endregion

            #region A started server is a warm server

            // The first TLS certificate context built in a process costs
            // 62 - 109 ms of CPU and, where the certificate comes from an
            // authority this machine does not know, 13 - 20 ms of waiting
            // besides - and without this it is the first client's own handshake
            // that pays all of it. Those two figures were 0.55 - 0.73 s and
            // 0.35 - 5.2 s on the same machine before 3,825 leftover test
            // certificates were cleared out of its CA store, so what this is
            // worth depends on the machine rather than on the code. See
            // TCPConnection.WarmUpCertificateContexts() for the measurements
            // and for why a certificate made up on the spot is enough to take
            // them.
            //
            // Asked only of a server that may do TLS as it starts. A plain TCP
            // server has no handshake to make faster, and this is not free. A server given a ServerCertificateChainSelector after
            // Start() - the property is settable, and a chain is something that
            // is renewed under a running server - is not covered, and warms on
            // its first connection as it always did.
            //
            // On the thread pool, and nothing waits for it. Start() is awaited
            // by whoever is about to take connections, so holding it for the
            // half second would move the delay rather than remove it. A client
            // that arrives first simply builds the context itself: this fills a
            // cache early, it is not a step the handshake waits on.
            if (ServerCertificateSelector      is not null ||
                ServerCertificateChainSelector is not null)
            {
                _ = Task.Run(TCPConnection.WarmUpCertificateContexts);
            }

            #endregion

            try
            {

                #region ...and listens where it listened before

                // Stop() stops the listeners, and a TcpListener that is started
                // again binds a new socket to the endpoint it was made with -
                // nothing that was set on the old socket comes along. That is
                // not where this server was. For a port of the system's
                // choosing, the endpoint of the listener that chose it says
                // port 0: the dual-stack default came back on two ports, a new
                // one for [::1] and the old one for 127.0.0.1, and TCPPort
                // below named the IPv6 one. A listener on [::] came back
                // without dual mode, and took IPv4 connections no more.
                //
                // So they are made again, the way the constructor made them, at
                // the port this server names: the one it had, where whoever was
                // told it will look for it.
                if (listenersStopped && listeningSocket is null)
                    MakeListeners();

                // A socket handed over is listening already: nothing to bind.
                if (listeningSocket is null)
                try
                {

                    if (IPAddress.IsIPv6)
                    {
                        if (tcpListenerIPv6 is null)
                            throw new InvalidOperationException("Cannot start TCP Server on IPv6, because the IPv6 listener is null!");
                        tcpListenerIPv6.Listen((Int32) MaxClientConnections);
                    }

                    if (IPAddress.IsIPv4 && tcpListenerIPv4 is not null)
                    {
                        tcpListenerIPv4.Listen((Int32) MaxClientConnections);
                    }

                }
                catch (SocketException e) when (e.SocketErrorCode == SocketError.AddressAlreadyInUse &&
                                                portChosenBySystem)
                {

                    // Somebody else took the port while this server was
                    // stopped. It was the system's choice to begin with, so
                    // another does as well - chosen the way the constructor
                    // chose it, for both sockets together, and bound in doing
                    // so.
                    TCPPort = IPPort.Zero;
                    MakeListeners();

                }

                listenersStopped = false;

                #endregion

                // Port 0 means "whichever is free", and the choice is only made
                // here, by the operating system, at the moment of the bind. Read
                // it back so that whoever asked for 0 can find out what they
                // got - otherwise the only way to learn it is to bind a
                // throwaway socket first, note the number and close it, which
                // is a race: between the closing and the real bind the port is
                // free for anybody.
                //
                // Written unconditionally rather than only for 0. For any other
                // port this assigns the same value it already had, and a branch
                // would be a claim that the two can differ.
                //
                // IPv6 first, because on a dual-mode socket that is the one
                // that was bound and the IPv4 listener is not separately
                // started.
                var bound = (listeningSocket?.LocalEndPoint ??
                             (IPAddress.IsIPv6 ? tcpListenerIPv6 : tcpListenerIPv4)?.BoundTo)
                                as System.Net.IPEndPoint;

                // IPSocket too, and not only TCPPort: it is built from the port
                // in the constructor, so leaving it behind would give two
                // properties of the same object that disagree about which port
                // this server is on - and the one nobody updated is the one
                // somebody logs.
                if (bound is not null)
                {
                    TCPPort   = IPPort.Parse(bound.Port);
                    IPSocket  = new IPSocket(IPAddress, TCPPort);
                }

                serverTask = Task.Factory.StartNew(async () => {

                    var ipAddress = IPAddress.ToString();

                    if (IPAddress.IsLocalhost)
                    {

                        if (IPAddress.IsIPv4 && !IPAddress.IsIPv6)
                            ipAddress = "127.0.0.1";

                        if (IPAddress.IsIPv6 && !IPAddress.IsIPv4)
                            ipAddress = "[::1]";

                    }

                    await LogEvent(
                        OnTCPServerStarted,
                        loggingDelegate => loggingDelegate.Invoke(
                            this,
                            Timestamp.Now,
                            eventTrackingId,
                            $"TCP Server started on {ipAddress}:{TCPPort} with ReceiveTimeout: {ReceiveTimeout}, SendTimeout: {SendTimeout}!"
                        )
                    );

                    // Each accept in a call of its own, and the loop only calls.
                    // Hermod is built with runtime-async, and a method suspended
                    // at an await keeps what it needs afterwards in one
                    // continuation object, for as long as it runs. Unoptimised,
                    // as in a Debug build, that is every local, the dead ones
                    // included: the loop, waiting for its next client, still held
                    // the last one it had accepted, long after that connection
                    // had ended and its TcpClient had been disposed. On Linux a
                    // disposed client still reaches its connection's token source,
                    // through its socket's cached receive operation, and
                    // WebSocketConnectionTokenTests found the last of 25 ended
                    // connections reachable. A frame per accept ends with it.
                    async Task AcceptClientsAsync(Func<CancellationToken, ValueTask<TcpClient>> Accept)
                    {

                        while (!cts.IsCancellationRequested)
                            await AcceptClientAsync(Accept);

                    }

                    async Task AcceptClientAsync(Func<CancellationToken, ValueTask<TcpClient>> Accept)
                    {

                        var     connectionSlotAcquired  = false;
                        String? addressCounted          = null;

                        try
                        {

                            var client = await Accept(cts.Token);

                            #region Check MaxClientConnections

                            if (!await connectionSlots.WaitAsync(0, cts.Token).ConfigureAwait(false))
                            {

                                var remoteIPEndPoint  = (client.Client.RemoteEndPoint as IPEndPoint)!;
                                var remoteSocket      = IPSocket.FromAcceptedEndPoint(remoteIPEndPoint);

                                // This will/might cause a TCP RST (Reset) packet being send!
                                client.LingerState    = new LingerOption(false, 0);

                                client.Close();

                                logger.LogWarning("Rejected TCP client {RemoteSocket}: maximum of {MaxClientConnections} concurrent connections reached.",
                                                  remoteSocket,
                                                  MaxClientConnections);

                                await LogEvent(
                                          OnNewTCPConnectionRejected,
                                          loggingDelegate => loggingDelegate.Invoke(
                                              this,
                                              Timestamp.Now,
                                              eventTrackingId,
                                              remoteSocket,
                                              ConnectionIdBuilder(this, Timestamp.Now, IPSocket, remoteSocket),
                                              I18NString.Create($"Rejected new client connection due to maximum of {MaxClientConnections} concurrent connections reached!")
                                          )
                                      );

                                return;

                            }

                            connectionSlotAcquired = true;

                            #endregion

                            #region Check MaxConnectionsPerAddress

                            if (MaxConnectionsPerAddress is UInt32 maxPerAddress &&
                                client.Client.RemoteEndPoint is IPEndPoint fromEndPoint)
                            {

                                var addressKey = SourceAddress.KeyOf(fromEndPoint.Address);

                                if (!CountIn(addressKey, maxPerAddress))
                                {

                                    var remoteSocket      = IPSocket.FromAcceptedEndPoint(fromEndPoint);

                                    // This will/might cause a TCP RST (Reset) packet being send!
                                    client.LingerState    = new LingerOption(false, 0);

                                    client.Close();

                                    logger.LogWarning("Rejected TCP client {RemoteSocket}: maximum of {MaxConnectionsPerAddress} concurrent connections from {Address} reached.",
                                                      remoteSocket,
                                                      maxPerAddress,
                                                      addressKey);

                                    await LogEvent(
                                              OnNewTCPConnectionRejected,
                                              loggingDelegate => loggingDelegate.Invoke(
                                                  this,
                                                  Timestamp.Now,
                                                  eventTrackingId,
                                                  remoteSocket,
                                                  ConnectionIdBuilder(this, Timestamp.Now, IPSocket, remoteSocket),
                                                  I18NString.Create($"Rejected new client connection due to maximum of {maxPerAddress} concurrent connections from {addressKey} reached!")
                                              )
                                          );

                                    return;

                                }

                                addressCounted = addressKey;

                            }

                            #endregion

                            // Nagle's algorithm off: HTTP writes a header and then a
                            // body, a WebSocket frame its header and then its payload,
                            // and with Nagle on the second write waited until the first
                            // was acknowledged - which the other end, waiting for the
                            // rest of the message with nothing to say, delays by 40 ms
                            // on Linux. Every response with a body took that long more
                            // there; Windows acknowledges at once on loopback and did
                            // not show it.
                            client.NoDelay = true;

                            // Everything this connection needs doing goes to the thread
                            // pool, and this loop goes straight back to accepting. An
                            // async method runs on its caller's thread until its first
                            // await that does not complete at once, so building the
                            // connection and calling the handler here ran the whole
                            // synchronous prefix of both on the accept loop - as far as
                            // AuthenticateAsServer's first await.
                            //
                            // That prefix contains the TLS certificate context, and
                            // building one is a certificate-chain build: native
                            // CertGetCertificateChain, measured at 578 - 2621 ms on the
                            // first connection of a process, with the thread pool idle
                            // (PendingWorkItemCount = 0 - it was never a starvation).
                            // For that long the loop did not reach AcceptTcpClientAsync
                            // again and every other client sat in the listen backlog
                            // behind it, which is the one thing AuthenticateAsServer's
                            // own summary says must not happen. The prefix also contains
                            // consumer code - ServerCertificateSelector,
                            // ServerCertificateChainSelector, ConnectionIdBuilder - and
                            // how long that takes is not ours to bound at all.
                            var registered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

                            // Before the work starts, not after: a Stop() that comes
                            // between this accept and the activeClients entry has to
                            // find something to wait for.
                            pendingClients.TryAdd(registered.Task, 0);

                            // Not cts.Token: a cancelled token would stop the work from
                            // running at all, and then nobody releases the connection
                            // slot or closes this socket. The work asks cts itself.
                            var counted = addressCounted;

                            _ = Task.Run(
                                    () => HandleAcceptedTCPClientAsync(client, registered, counted),
                                    CancellationToken.None
                                );

                            // The slot travels with the connection: the dispatched work
                            // releases it, in HandleNewTCPClientAsync's finally or in its
                            // own, so the finally below must not. The same for the
                            // count of its address.
                            connectionSlotAcquired = false;
                            addressCounted         = null;

                        }
                        catch (OperationCanceledException) {
                            // Graceful exit on cancel
                        }
                        catch (ObjectDisposedException) {
                            // Expected when listener is stopped
                        }
                        catch (SocketException se) {
                            await Log($"Socket error accepting client: {se.Message}");
                        }
                        catch (Exception e)
                        {
                            await Log($"Error accepting client: {e.Message}");
                        }
                        finally
                        {

                            if (addressCounted is not null)
                                CountOut(addressCounted);

                            if (connectionSlotAcquired)
                                connectionSlots.Release();

                        }

                    }

                    var listenerTasks = new List<Task>();

                    if (listeningSocket is Socket handedOver)
                        listenerTasks.Add(AcceptClientsAsync(async cancellationToken => (await handedOver.AcceptAsync(cancellationToken)).AsTcpClient()));

                    else
                    {

                        if (IPAddress.IsIPv6 && tcpListenerIPv6 is LongQueueTcpListener ipv6)
                            listenerTasks.Add(AcceptClientsAsync(ipv6.Accept));

                        if (IPAddress.IsIPv4 && tcpListenerIPv4 is LongQueueTcpListener ipv4)
                            listenerTasks.Add(AcceptClientsAsync(ipv4.Accept));

                    }

                    if (listenerTasks.Count == 0)
                        throw new InvalidOperationException("No TCP listener available for accepting clients!");

                    await Task.WhenAll(listenerTasks);

                },
                // Not cts.Token, although that is what stops this loop: the
                // loop asks cts itself before every accept, and a cancellation
                // there is the graceful stop that Stop() waits for. Handed to
                // StartNew, the token decided something else as well - whether
                // the loop ran at all. A Stop() that came before the new thread
                // had got going, as when a server is started and disposed at
                // once on a busy machine, cancelled the task before its first
                // line: OnTCPServerStarted was never raised, Unwrap() passed
                // the cancellation on, and Stop() threw TaskCanceledException
                // from its await instead of stopping. Without the token the
                // loop always runs, and one that finds cts cancelled ends at
                // once.
                CancellationToken.None,
                TaskCreationOptions.LongRunning,
                TaskScheduler.Default).Unwrap();

            }
            catch (Exception e)
            {
                await Log($"Error starting ATCPTestServer: {e.Message}");
                throw;
            }

        }

        #endregion

        #region (private) HandleAcceptedTCPClientAsync(Client, Registered)

        /// <summary>
        /// Build an accepted TCP client's connection, register it and hand it to the
        /// connection handler - on the thread pool, never on the accept loop.
        /// </summary>
        /// <param name="Client">The accepted TCP client.</param>
        /// <param name="Registered">Completed once this client is in <see cref="activeClients"/>, or once it never will be. Both are answers <see cref="Stop"/> can act on; without one it would wait for ever.</param>
        /// <param name="AddressCounted">The address this client is counted against for <see cref="MaxConnectionsPerAddress"/>, or null where it is not counted.</param>
        /// <remarks>
        /// Its own method, dispatched rather than called, so that none of this runs on
        /// the accept loop - see the comment at its call site for what that cost. The
        /// connection slot is already acquired when this is called, and is released
        /// here on every path that does not reach
        /// <see cref="HandleNewTCPClientAsync"/>, which releases it in its own finally.
        /// </remarks>
        private async Task HandleAcceptedTCPClientAsync(TcpClient             Client,
                                                        TaskCompletionSource  Registered,
                                                        String?               AddressCounted)
        {

            try
            {

                TCPConnection tcpConnection;

                try
                {

                    // Accepted just as the server is stopping: dropped here, rather than
                    // taken through a TLS handshake on a token that is cancelled already.
                    cts.Token.ThrowIfCancellationRequested();

                    tcpConnection  = new TCPConnection(
                                         TCPServer:                    this,
                                         TCPClient:                    Client,
                                         ServerCertificateSelector:    ServerCertificateSelector,
                                         ClientCertificateValidator:   ClientCertificateValidator,
                                         LocalCertificateSelector:     LocalCertificateSelector,
                                         SSLStream:                    null,
                                         ReadTimeout:                  ReceiveTimeout,
                                         WriteTimeout:                 SendTimeout,
                                         Logger:                       loggerFactory.CreateLogger<TCPConnection>()
                                      );

                }
                catch (Exception e)
                {

                    // There is no connection, so HandleNewTCPClientAsync - which is what
                    // releases the slot, in its finally - is never reached. Released here
                    // or it is gone for the lifetime of the server, and the same for the
                    // socket, which nothing else now holds.
                    ReleaseConnection(AddressCounted);

                    try
                    {
                        Client.Close();
                    }
                    catch (Exception)
                    { }

                    if (e is not OperationCanceledException)
                        await Log($"Error preparing accepted client: {e.Message}");

                    return;

                }

                // Entered before its handler starts, so that a handler which
                // finishes at once finds its entry to remove - but under a
                // placeholder that is NOT finished. The real task takes the
                // entry only when HandleNewTCPClientAsync returns, at its
                // first await that does not complete at once, and the Warden
                // reaps an entry whose task has completed. Task.CompletedTask
                // told it that a connection was done while its handler was
                // still on its way there - accepting TLS, validating, or on a
                // fresh process being compiled on its first request - and it
                // closed the connection under the handler.
                //
                // The placeholder finishes with the handler, so that whoever
                // took it in the meantime - the Warden's snapshot, a Stop()
                // that awaits every client - learns from it what the handler
                // did rather than waiting for ever.
                var placeholder = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

                activeClients.TryAdd(
                    tcpConnection,
                    placeholder.Task
                );

                // The entry exists, so a Stop() has it. Said here rather than left to the
                // finally below, which is reached only once the handler has run its own
                // synchronous prefix - the certificate context - and there is no reason to
                // make a Stop() wait for that twice.
                Registered.TrySetResult();

                var clientTask = HandleNewTCPClientAsync(tcpConnection, AddressCounted);

                activeClients.TryUpdate(
                    tcpConnection,
                    clientTask,
                    placeholder.Task
                );

                _ = clientTask.ContinueWith(
                        static (_, state) => ((TaskCompletionSource) state!).TrySetResult(),
                        placeholder,
                        CancellationToken.None,
                        TaskContinuationOptions.ExecuteSynchronously,
                        TaskScheduler.Default
                    );

            }
            catch (Exception e)
            {
                // Nobody awaits this task - it is discarded at its call site - so an
                // exception that got out of here would be an unobserved one, and the
                // connection would be gone without a word.
                await Log($"Error dispatching accepted client: {e.Message}");
            }
            finally
            {
                Registered.TrySetResult();
                pendingClients.TryRemove(Registered.Task, out _);
            }

        }

        #endregion

        #region (private) HandleNewTCPClientAsync(Connection)

        private async Task HandleNewTCPClientAsync(TCPConnection  Connection,
                                                   String?        AddressCounted)
        {

            var eventTrackingId2  = EventTracking_Id.New;

            // The connection's own, built from the same RemoteEndPoint in its
            // constructor. Read from the socket a second time here, this method could
            // throw before its try block - on a socket the peer had reset in the
            // meantime - and then nothing released the connection slot, and the
            // activeClients entry kept a placeholder task that Stop() waits for.
            var remoteSocket      = Connection.RemoteSocket;

            try
            {

                Connection.TCPClient.ReceiveTimeout  = (Int32) ReceiveTimeout.TotalMilliseconds;
                Connection.TCPClient.SendTimeout     = (Int32) SendTimeout.   TotalMilliseconds;
                Connection.TCPClient.LingerState     = new LingerOption(true, 1);

                await Connection.AuthenticateAsServer(
                          this,
                          ReceiveTimeout,
                          cts.Token
                      );

                // An ACME certificate authority's tls-alpn-01 validation: its
                // handshake was all there is to it (RFC 8737, section 4), and
                // nothing of this server's own protocol is for it.
                if (Connection.IsTLSALPN01Validation)
                    return;

                #region Validate connection

                var status = await ValidateConnection(
                                       Timestamp.Now,
                                       this,
                                       Connection,
                                       eventTrackingId2,
                                       cts.Token
                                   );

                #endregion

                #region Rejected connection...

                if (status.Result == ConnectionFilterResult.Rejected)
                {

                    Connection.RecordClosedBy(ConnectionClosedBy.FilterRule);

                    // This will/might cause a TCP RST (Reset) packet being send!
                    Connection.TCPClient.LingerState = new LingerOption(false, 0);

                    await LogEvent(
                              OnNewTCPConnectionRejected,
                              loggingDelegate => loggingDelegate.Invoke(
                                  this,
                                  Timestamp.Now,
                                  eventTrackingId2,
                                  remoteSocket,
                                  Connection.ConnectionId,
                                  status.Reason
                              )
                          );

                }

                #endregion

                else
                {

                    await LogEvent(
                              OnNewTCPConnection,
                              loggingDelegate => loggingDelegate.Invoke(
                                  this,
                                  Timestamp.Now,
                                  eventTrackingId2,
                                  remoteSocket,
                                  Connection.ConnectionId,
                                  Connection
                              )
                          );

                    await HandleConnection(
                              Connection,
                              cts.Token
                          ).ConfigureAwait(false);

                }

            }
            catch (OperationCanceledException)
            {
                // Graceful shutdown
            }
            catch (IOException ex)
            {
                // Connection closed or reset
                await Log($"TCP stream closed: {ex.Message}");
            }
            catch (ObjectDisposedException)
            {
                // Stream closed on other side
            }
            catch (Exception ex)
            {
                // Raised as well as logged: the logging handler is optional and is
                // null unless somebody passed one, so a server that only logged this
                // would drop the connection and leave no trace anywhere. From the
                // other end this is a bare reset, and the reason is the only thing
                // that makes it fixable.
                await LogEvent(
                          OnTCPConnectionFailed,
                          loggingDelegate => loggingDelegate.Invoke(
                              this,
                              Timestamp.Now,
                              eventTrackingId2,
                              remoteSocket,
                              Connection.ConnectionId,
                              ex
                          )
                      );

                await Log($"Unhandled error in client handler: {ex.Message}");
            }
            finally
            {

                // Off the list, where it still is. Stop() takes a connection
                // off before it closes it, and AHTTPServer lists one of its own
                // in its place and takes that off when it is done with it.
                activeClients.TryRemove(Connection, out _);

                // Who closed it: whoever closed it said so; otherwise whoever
                // hung up first. Asked before the server shuts its side down:
                // on Linux that alone makes a socket look as though its client
                // had hung up.
                var closedBy = Connection.RecordClosedBy(
                                   Connection.ClientHasHungUp()
                                       ? ConnectionClosedBy.Client
                                       : ConnectionClosedBy.Server
                               );

                try
                {
                    if (Connection.TCPClient.Client?.Connected == true)
                        Connection.TCPClient.Client.Shutdown(SocketShutdown.Both);
                }
                catch (Exception)
                { }

                try
                {
                    Connection.Dispose();
                }
                catch (Exception)
                { }

                // Free again before it is reported closed, not after: whoever learns
                // from the report that a connection is gone may connect again at
                // once, and must not find its slot, or its address's, still taken.
                ReleaseConnection(AddressCounted);

                // Reported here, and nowhere else: once for every connection
                // this server took on - refused, failed or handled, closed by
                // its handler, by Stop() or by its client - and only once the
                // server is done with it. TCPConnection.Close() and Dispose()
                // used to report it as well, so most connections were reported
                // twice, the second time as closed by the client, whoever had
                // closed it.
                await LogEvent(
                          OnTCPConnectionClosed,
                          loggingDelegate => loggingDelegate.Invoke(
                              this,
                              Timestamp.Now,
                              eventTrackingId2,
                              remoteSocket,
                              Connection.ConnectionId,
                              closedBy
                          )
                      );

            }
        }

        #endregion


        #region (private) CountIn(AddressKey, Max) / CountOut(AddressKey) / ReleaseConnection(AddressCounted)

        /// <summary>
        /// Count one more connection from the given address in - or false, and nothing
        /// counted, where <paramref name="Max"/> are open from there already.
        /// </summary>
        private Boolean CountIn(String  AddressKey,
                                UInt32  Max)
        {
            lock (connectionsPerAddress)
            {

                var open = connectionsPerAddress.GetValueOrDefault(AddressKey);

                if (open >= Max)
                    return false;

                connectionsPerAddress[AddressKey] = open + 1;
                return true;

            }
        }

        /// <summary>
        /// One connection from the given address less. An address without any is
        /// forgotten, so that the table holds only those that are connected.
        /// </summary>
        private void CountOut(String AddressKey)
        {
            lock (connectionsPerAddress)
            {

                var left = connectionsPerAddress.GetValueOrDefault(AddressKey);

                if (left > 1)
                    connectionsPerAddress[AddressKey] = left - 1;
                else
                    connectionsPerAddress.Remove(AddressKey);

            }
        }

        /// <summary>
        /// A connection is over: its slot of <see cref="MaxClientConnections"/> is free
        /// again, and its address has one less.
        /// </summary>
        private void ReleaseConnection(String? AddressCounted)
        {

            if (AddressCounted is not null)
                CountOut(AddressCounted);

            connectionSlots.Release();

        }

        #endregion

        protected abstract Task HandleConnection(TCPConnection      Connection,
                                                 CancellationToken  Token);


        #region (virtual) ValidateConnection(Timestamp, Server, Connection, EventTrackingId, CancellationToken)

        /// <summary>
        /// Validate a new TCP connection. Maybe filter it based on remote IP address, port, etc.
        /// </summary>
        /// <param name="Timestamp">The timestamp of the validation.</param>
        /// <param name="Server">The TCP server that is validating the connection.</param>
        /// <param name="Connection">The TCP connection to validate.</param>
        /// <param name="EventTrackingId">An unique event tracking identification for correlating this request with other events.</param>
        /// <param name="CancellationToken">A cancellation token to cancel the validation.</param>
        public virtual Task<ConnectionFilterResponse> ValidateConnection(DateTimeOffset     Timestamp,
                                                                         ITCPServer         Server,
                                                                         TCPConnection      Connection,
                                                                         EventTracking_Id   EventTrackingId,
                                                                         CancellationToken  CancellationToken)
        {
            return Task.FromResult(ConnectionFilterResponse.Accepted());
        }

        #endregion



        #region Stop (EventTrackingId = null, Message = null)

        /// <summary>
        /// Stop the ATCPTestServer and close all active client connections.
        /// </summary>
        /// <remarks>
        /// Returns once the handler of every connection has finished, as it
        /// always did - but the handlers are no longer waited for one after
        /// another, and the server's token is cancelled before they are waited
        /// for rather than after.
        ///
        /// Every connection is closed first, and the token cancelled only then.
        /// A handler that is told to stop while its connection is still open
        /// may answer on it: a WebSocket loop that ends after its 101 closes
        /// with 1002, protocol error, so one ended by the token would send that
        /// to a client that did nothing wrong. A connection that is closed first
        /// carries nothing more, which is what a Stop() has always done to its
        /// clients. Whoever wants them told calls AWebSocketServer.Shutdown(),
        /// which sends its close frames before it gets here.
        ///
        /// The token then, because a closed connection ends only the handlers
        /// that read from it or write to it. An event stream waits for its next
        /// event or its next heartbeat instead, and finds out that its client
        /// has gone only when it next writes - up to fifteen seconds later. Each
        /// handler used to be waited for before the next connection was closed,
        /// and the token was cancelled after the last: a server with N open
        /// streams took up to N times fifteen seconds to stop.
        ///
        /// The handlers are waited for together, last of all, so that the wait
        /// lasts as long as the slowest of them. That includes the connections
        /// the accept loop took in while this ran. They are looked for again once
        /// the loop has ended - but the loop ending is no longer enough on its
        /// own to say that they are all on the list, because the loop hands each
        /// connection it accepts to the thread pool instead of listing it itself.
        /// So the ones still on their way there are waited for first, between the
        /// loop ending and that second look; see <see cref="pendingClients"/>.
        /// After that no more can come.
        /// </remarks>
        /// <param name="EventTrackingId">An optional event tracking identification for correlating this request with other events.</param>
        /// <param name="Message">An optional message to include in the TCP server stopped event.</param>
        public async Task Stop(EventTracking_Id?  EventTrackingId   = null,
                               String?            Message           = null)
        {

            var eventTrackingId  = EventTrackingId ?? EventTracking_Id.New;
            var handlers         = new List<Task>();

            // Every connection still listed is closed and taken off the list,
            // and its handler kept for the wait at the end.
            async Task CloseConnections()
            {
                foreach (var client in activeClients.Keys)
                {
                    try
                    {
                        if (activeClients.TryRemove(client, out var task))
                        {
                            handlers.Add(task);
                            client.Close();
                        }
                    }
                    catch (Exception ex)
                    {
                        await Log($"Error stopping client: {ex.Message}");
                    }
                }
            }

            await CloseConnections();

            cts.Cancel();
            tcpListenerIPv6?.Stop();
            tcpListenerIPv4?.Stop();

            // Started again, they would bind sockets of their own making -
            // Start() makes them anew instead, see there.
            listenersStopped = true;

            if (serverTask is not null)
                await serverTask;

            // Clients the accept loop had handed to the thread pool but which were
            // not listed yet. Waited for here, between the loop ending and the second
            // look, which is the one place where waiting for them is complete: the
            // loop has ended, so no new one can arrive, and the look below is still to
            // come, so whatever registers in the meantime is still found. The loop
            // cannot hold that window shut itself - see pendingClients - and with the
            // token already cancelled above, each of these either bails in its
            // constructor or registers at once, so this costs nothing.
            foreach (var pendingClient in pendingClients.Keys)
            {
                try
                {
                    await pendingClient;
                }
                catch (Exception ex)
                {
                    await Log($"Error waiting for a pending client: {ex.Message}");
                }
            }

            // Those the accept loop took in after the first look. It has ended and
            // everything it handed on is listed by now, so these are the last.
            await CloseConnections();

            foreach (var handler in handlers)
            {
                try
                {
                    await handler;
                }
                catch (Exception ex)
                {
                    await Log($"Error stopping client: {ex.Message}");
                }
            }

            await LogEvent(
                      OnTCPServerStopped,
                      loggingDelegate => loggingDelegate.Invoke(
                          this,
                          Timestamp.Now,
                          eventTrackingId,
                          Message ?? $"Server on {IPAddress}:{TCPPort} stopped!"
                      )
                  );

        }

        #endregion


        #region (protected) SendNewTCPConnectionRejected(Timestamp, EventTrackingId, RemoteSocket, ConnectionId, Reason = null)

        /// <summary>
        /// Send a "new TCP connection rejected" event for a connection this
        /// server was handed rather than one it accepted itself.
        /// </summary>
        /// <remarks>
        /// Only the class that declares an event can raise it, and a WebSocket
        /// server lent to an HTTP path refuses connections that the HTTP server
        /// accepted - so it needs this to say so on its own event, the one that
        /// its handlers of OnValidateTCPConnection are refusing through.
        /// </remarks>
        /// <param name="Timestamp">The timestamp of the refusal.</param>
        /// <param name="EventTrackingId">A unique event tracking identification for correlating this request with other events.</param>
        /// <param name="RemoteSocket">The remote socket of the refused connection.</param>
        /// <param name="ConnectionId">The internal connection identification.</param>
        /// <param name="Reason">Why the connection was refused.</param>
        protected Task SendNewTCPConnectionRejected(DateTimeOffset    Timestamp,
                                                    EventTracking_Id  EventTrackingId,
                                                    IPSocket          RemoteSocket,
                                                    String            ConnectionId,
                                                    I18NString?       Reason   = null)

            => LogEvent(
                   OnNewTCPConnectionRejected,
                   loggingDelegate => loggingDelegate.Invoke(
                       this,
                       Timestamp,
                       EventTrackingId,
                       RemoteSocket,
                       ConnectionId,
                       Reason
                   )
               );

        #endregion



        #region (Timer) DoMaintenance(State)

        private void DoMaintenanceSync(Object? State)
        {
            if (ReloadFinished && !DisableMaintenanceTasks)
                DoMaintenanceAsync(State).ConfigureAwait(false);
        }

        protected internal virtual Task DoMaintenance(Object? State)
            => Task.CompletedTask;

        private async Task DoMaintenanceAsync(Object? State)
        {

            if (await MaintenanceSemaphore.
                          WaitAsync(SemaphoreSlimTimeout).
                          ConfigureAwait(false))
            {
                try
                {

                    await DoMaintenance(State);

                }
                catch (Exception e)
                {

                    while (e.InnerException is not null)
                        e = e.InnerException;

                    logger.LogError(e, "Maintenance task failed.");

                }
                finally
                {
                    MaintenanceSemaphore.Release();
                }
            }
            else
                logger.LogWarning("Could not acquire the maintenance tasks lock.");

        }

        #endregion


        #region (protected) LogEvent     (Module, Logger, LogHandler, ...)

        /// <remarks>
        /// <c>EventName</c> is passed on rather than left to the compiler a
        /// second time: down there the call site is this method, so
        /// <c>CallerArgumentExpression</c> would fill in "Logger" for every
        /// event there is.
        /// </remarks>
        protected Task LogEvent<TDelegate>(String                                             Module,
                                           TDelegate?                                         Logger,
                                           Func<TDelegate, Task>                              LogHandler,
                                           [CallerArgumentExpression(nameof(Logger))] String  EventName   = "",
                                           [CallerMemberName()]                       String  Command     = "")

            where TDelegate : Delegate

            => Logger.InvokeAllAsync(
                   LogHandler,
                   (exception, eventName) => HandleErrors(Module, $"{Command}.{eventName}", exception),
                   EventName
               );

        #endregion

        #region (virtual)   HandleErrors (Module, Caller, ErrorResponse)

        public virtual Task HandleErrors(String  Module,
                                         String  Caller,
                                         String  ErrorResponse)
        {

            logger.LogError("{Module}.{Caller}: {ErrorResponse}", Module, Caller, ErrorResponse);

            return Task.CompletedTask;

        }

        #endregion

        #region (virtual)   HandleErrors (Module, Caller, ExceptionOccurred)

        public virtual Task HandleErrors(String     Module,
                                         String     Caller,
                                         Exception  ExceptionOccurred)
        {

            logger.LogError(ExceptionOccurred, "{Module}.{Caller} failed.", Module, Caller);

            return Task.CompletedTask;

        }

        #endregion


        #region (private)   LogEvent     (Logger, LogHandler, ...)

        private Task LogEvent<TDelegate>(TDelegate?                                         Logger,
                                         Func<TDelegate, Task>                              LogHandler,
                                         [CallerArgumentExpression(nameof(Logger))] String  EventName     = "",
                                         [CallerMemberName()]                       String  OICPCommand   = "")

            where TDelegate : Delegate

            => LogEvent(
                   nameof(ATCPServer),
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

            => $"{nameof(ATCPServer)}: {IPAddress}:{TCPPort} (ReceiveTimeout: {ReceiveTimeout}, SendTimeout: {SendTimeout})";

        #endregion

        #region Dispose/Async()

        public virtual async ValueTask DisposeAsync()
        {

            if (Interlocked.Exchange(ref disposed, 1) == 1)
                return;

            await Stop();
            maintenanceTimer?.Dispose();
            await Warden.DisposeAsync();

            // The Warden is lent the DNS client and leaves it alone; it is this
            // server's to dispose of where this server made it, and only there.
            if (ownsDNSClient)
                await DNSClient.DisposeAsync();

            cts.Dispose();
            GC.SuppressFinalize(this);

        }

        public void Dispose()
        {
            DisposeAsync().AsTask().GetAwaiter().GetResult();
            GC.SuppressFinalize(this);
        }

        #endregion

    }

}
