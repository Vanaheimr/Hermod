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

using System.Buffers;
using System.Collections.Concurrent;
using System.Buffers.Binary;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Authentication;

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.TCP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    public delegate Task OnDNSServerStartedDelegate               (DateTimeOffset     Timestamp,
                                                                   DNSServer          Server,
                                                                   CancellationToken  CancellationToken);

    public delegate Task OnDNSUDPUnicastListenerStartedDelegate   (DateTimeOffset     Timestamp,
                                                                   DNSServer          Server,
                                                                   IPSocket           LocalSocket,
                                                                   CancellationToken  CancellationToken);

    public delegate Task OnDNSUDPMulticastListenerStartedDelegate (DateTimeOffset     Timestamp,
                                                                   DNSServer          Server,
                                                                   IPSocket           LocalSocket,
                                                                   String             MCAddr,
                                                                   CancellationToken  CancellationToken);

    public delegate Task OnDNSTCPUnicastListenerStartedDelegate   (DateTimeOffset     Timestamp,
                                                                   DNSServer          Server,
                                                                   IPSocket           LocalSocket,
                                                                   CancellationToken  CancellationToken);

    public delegate Task OnDNSTLSUnicastListenerStartedDelegate   (DateTimeOffset     Timestamp,
                                                                   DNSServer          Server,
                                                                   IPSocket           LocalSocket,
                                                                   CancellationToken  CancellationToken);

    public delegate Task OnDNSHTTPSUnicastListenerStartedDelegate (DateTimeOffset     Timestamp,
                                                                   DNSServer          Server,
                                                                   IPSocket           LocalSocket,
                                                                   HTTPPath           DNSQueryPath,
                                                                   CancellationToken  CancellationToken);

    public delegate Task OnDNSHTTP2UnicastListenerStartedDelegate (DateTimeOffset     Timestamp,
                                                                   DNSServer          Server,
                                                                   IPSocket           LocalSocket,
                                                                   HTTPPath           DNSQueryPath,
                                                                   CancellationToken  CancellationToken);

    public delegate Task OnDNSServerStoppedDelegate               (DateTimeOffset     Timestamp,
                                                                   DNSServer          Server,
                                                                   CancellationToken  CancellationToken);


    public delegate Task OnDNSRequestReceivedDelegate             (DateTimeOffset     Timestamp,
                                                                   DNSServer          Server,
                                                                   String             ServerType,
                                                                   DNSPacket          Request,
                                                                   CancellationToken  CancellationToken);

    public delegate Task OnDNSResponseSentDelegate                (DateTimeOffset     Timestamp,
                                                                   DNSServer          Server,
                                                                   String             ServerType,
                                                                   DNSPacket          Response,
                                                                   CancellationToken  CancellationToken);


    public class DNSServer
    {

        #region Data

        private readonly         DNSMessagePipeline        pipeline;
        private readonly         List<Task>                listenerTasks           = [];
        private readonly         ILogger<DNSServer>        logger;
        private readonly         ILoggerFactory            loggerFactory;

        private                  UdpClient?                udpUnicastListener;

        /// <summary>
        /// Every UDP unicast listener, which is two when the bind address is the
        /// wildcard and one otherwise. <see cref="udpUnicastListener"/> is the
        /// first of them and stays for the callers that only ever wanted a port.
        /// </summary>
        private readonly         List<UdpClient>           udpUnicastListeners = [];

        private readonly         List<Socket>              tcpUnicastListeners = [];
        private                  UdpClient?                udpMulticastListener;
        private                  Socket?                   tcpUnicastListener;
        private                  TcpListener?              tlsUnicastListener;
        private                  DNSOverHTTPSServer?       httpsUnicastListener;
        private                  DNSOverHTTP2Server?       http2UnicastListener;

        private                  Int32                     activeStreamConnections;
        private                  Int64                     rejectedStreamConnections;

        private                  CancellationTokenSource?  cancellationTokenSource;

        /// <summary>
        /// Every connection that carries DNS as a byte stream right now: TCP, TLS,
        /// a DNS-over-SSH channel. <see cref="Stop"/> sends a Retry Delay to those
        /// with a DSO session (RFC 8490 §6.6.1).
        /// </summary>
        private readonly         ConcurrentDictionary<DNSStreamSession, Byte>  streamSessions = new();

        #endregion

        #region Events

        public event OnDNSServerStartedDelegate?                OnDNSServerStarted;
        public event OnDNSUDPUnicastListenerStartedDelegate?    OnDNSUDPUnicastListenerStarted;
        public event OnDNSUDPMulticastListenerStartedDelegate?  OnDNSUDPMulticastListenerStarted;
        public event OnDNSTCPUnicastListenerStartedDelegate?    OnDNSTCPUnicastListenerStarted;
        public event OnDNSTLSUnicastListenerStartedDelegate?    OnDNSTLSUnicastListenerStarted;
        public event OnDNSHTTPSUnicastListenerStartedDelegate?  OnDNSHTTPSUnicastListenerStarted;
        public event OnDNSHTTP2UnicastListenerStartedDelegate?  OnDNSHTTP2UnicastListenerStarted;
        public event OnDNSServerStoppedDelegate?                OnDNSServerStopped;

        public event OnDNSRequestReceivedDelegate?              OnDNSRequestReceived;
        public event OnDNSResponseSentDelegate?                 OnDNSResponseSent;
        public event Action<String, IPSocket>?                  OnDNSStreamConnectionRejected;

        /// <summary>
        /// A SUBSCRIBE of DNS Push Notifications was answered: NOERROR, or the error it
        /// was refused with, and why.
        /// </summary>
        public event OnDNSPushSubscribeDelegate?                OnDNSPushSubscribe;

        /// <summary>
        /// A subscription to DNS Push Notifications that was answered NOERROR ended.
        /// </summary>
        public event OnDNSPushSubscriptionEndedDelegate?        OnDNSPushSubscriptionEnded;

        #endregion

        #region Properties

        public DNSServerOptions  Options                  { get; }

        public ILogger<DNSServer>  Logger                 => logger;

        public ILoggerFactory      LoggerFactory          => loggerFactory;

        public IPSocket?         ActiveUDPUnicastSocket   { get; private set; }

        public IPSocket?         ActiveUDPMulticastSocket { get; private set; }

        public IPSocket?         ActiveTCPUnicastSocket   { get; private set; }

        public IPSocket?         ActiveTLSUnicastSocket   { get; private set; }

        public IPSocket?         ActiveHTTPSUnicastSocket { get; private set; }

        public IPSocket?         ActiveHTTP2UnicastSocket { get; private set; }

        /// <summary>
        /// The RFC 8484 listener speaking HTTP/1.1, while one is running.
        /// </summary>
        public DNSOverHTTPSServer?  HTTPSUnicastListener
            => httpsUnicastListener;

        /// <summary>
        /// The RFC 8484 listener speaking HTTP/2, while one is running.
        /// </summary>
        public DNSOverHTTP2Server?  HTTP2UnicastListener
            => http2UnicastListener;

        public Boolean           IsRunning
            => cancellationTokenSource is not null &&
              !cancellationTokenSource.IsCancellationRequested;

        /// <summary>
        /// Currently open incoming TCP and DoT stream connections.
        /// </summary>
        public Int32             ActiveStreamConnections
            => Volatile.Read(ref activeStreamConnections);

        /// <summary>
        /// Incoming TCP and DoT stream connections closed immediately because
        /// <see cref="DNSServerOptions.MaxConcurrentStreams"/> was reached.
        /// </summary>
        public Int64             RejectedStreamConnections
            => Interlocked.Read(ref rejectedStreamConnections);

        /// <summary>
        /// Currently established DNS Stateful Operations (RFC 8490) sessions
        /// across TCP, DoT and DNS-over-SSH streams.
        /// </summary>
        public Int32             ActiveDSOSessions
            => streamSessions.Keys.Count(session => session.IsEstablished);

        /// <summary>
        /// Currently active DNS Push Notifications (RFC 8765) subscriptions
        /// across all established DSO sessions.
        /// </summary>
        public Int32             ActiveDNSPushSubscriptions
            => streamSessions.Keys.Sum(session => session.ActivePushSubscriptions);

        #endregion

        #region Constructor(s)

        public DNSServer(IDNSRequestHandler?    RequestHandler   = null,
                         DNSServerOptions?      Options          = null,
                         ILogger<DNSServer>?    Logger           = null,
                         ILoggerFactory?        LoggerFactory    = null)
        {

            this.Options        = Options        ?? new DNSServerOptions();
            this.loggerFactory  = LoggerFactory  ?? NullLoggerFactory.Instance;
            this.logger         = Logger         ?? this.loggerFactory.CreateLogger<DNSServer>();
            this.pipeline       = new DNSMessagePipeline(
                                      RequestHandler,
                                      this.Options,
                                      this.logger
                                  );

        }

        #endregion


        #region (private static) BindEndpointsOf(Socket)

        /// <summary>
        /// The endpoints a configured unicast socket actually has to be bound to:
        /// two when the address is the wildcard, one otherwise.
        /// </summary>
        /// <remarks>
        /// <para>
        /// A socket bound to <c>[::]</c> does not answer on 127.0.0.1, and one
        /// bound to <c>0.0.0.0</c> does not answer on ::1 — measured, on Windows,
        /// as a full query timeout in each direction rather than a refusal. The
        /// default bind address is the wildcard and resolves to <c>[::]</c>, so a
        /// server started with default options was reachable over IPv6 only.
        /// </para>
        /// <para>
        /// The other way to fix that is one socket with <c>DualMode</c> enabled,
        /// and it is one line. It is not what this does, because a dual-mode
        /// socket hands every IPv4 client to the application as
        /// <c>::ffff:a.b.c.d</c> — and RFC 7873 §5.2.1 derives a server cookie
        /// from the client's IP address. Changing what that address looks like
        /// would silently invalidate every cookie an IPv4 client holds, and would
        /// do it inside a mechanism whose whole job is to be hard to forge. Two
        /// listeners keep each request in the family it arrived on.
        /// </para>
        /// <para>
        /// IPv6 is bound first and IPv4 second, so that an ephemeral port chosen
        /// by the first can be reused by the second: both families have to answer
        /// on the same port or a client that fell back from UDP to TCP would find
        /// nothing there.
        /// </para>
        /// </remarks>
        private static List<System.Net.IPEndPoint> BindEndpointsOf(IPSocket Socket)
        {

            if (!Socket.IPAddress.IsAny)
                return [ Socket.ToIPEndPoint() ];

            return [
                       new (System.Net.IPAddress.IPv6Any, Socket.Port.ToUInt16()),
                       new (System.Net.IPAddress.Any,     Socket.Port.ToUInt16())
                   ];

        }

        #endregion

        #region (private) BindBothFamilies(LocalSocket, Bind, Release, EndPointOf, What)

        /// <summary>
        /// Bind every endpoint a configured socket means, on one port, retrying
        /// with a different port when a system-chosen one turns out to be taken
        /// in the other family.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The retry is the part that is easy to leave out and expensive to
        /// leave out. An ephemeral port the operating system hands out for
        /// <c>[::]</c> says nothing about whether the same number is free for
        /// <c>0.0.0.0</c>: they are separate spaces, and an outgoing connection
        /// from this machine may already hold it. Without the retry, a server
        /// asking for "any free port" occasionally gets one it cannot bind in
        /// both families, and the natural thing to write there — log a warning
        /// and carry on — puts it back to serving a single family, which is the
        /// defect this whole routine exists to remove.
        /// </para>
        /// <para>
        /// Both listeners are released before each retry. Holding the one that
        /// worked would stop the operating system from offering that number
        /// again, so the next attempt would walk up the ephemeral range one
        /// socket at a time. <c>ATCPServer</c> met all of this first; the
        /// sixteen attempts are its number.
        /// </para>
        /// <para>
        /// A family that is simply not on this host — <c>AddressFamilyNotSupported</c>,
        /// <c>AddressNotAvailable</c> — is not an error: a machine with IPv6
        /// switched off is an ordinary machine, and serving the other family is
        /// the right answer. A port that is *taken* on a fixed port number is a
        /// different thing, and throws, because quietly answering on half of
        /// what was asked for is how this started.
        /// </para>
        /// </remarks>
        private List<T> BindBothFamilies<T>(IPSocket                              LocalSocket,
                                            Func<System.Net.IPEndPoint, T>        Bind,
                                            Action<T>                             Release,
                                            Func<T, System.Net.IPEndPoint?>       EndPointOf,
                                            String                                What)
        {

            const Int32 attempts   = 16;

            var endPoints          = BindEndpointsOf(LocalSocket);
            var portChosenBySystem = LocalSocket.Port.ToUInt16() == 0;

            for (var attempt = 1; ; attempt++)
            {

                var bound  = new List<T>();
                var port   = LocalSocket.Port;
                var retry  = false;

                foreach (var endPoint in endPoints)
                {

                    var target = new System.Net.IPEndPoint(endPoint.Address, port.ToInt32());

                    try
                    {

                        var listener = Bind(target);
                        bound.Add(listener);

                        // Whatever the first one actually got is what the rest
                        // have to use: two families on two ports would be two
                        // servers, and a client falling back from UDP to TCP
                        // (RFC 7766 §5) would find nothing at the second.
                        if (port.IsZero)
                            port = IPPort.Parse((UInt16) (EndPointOf(listener)?.Port ?? 0));

                    }
                    catch (SocketException e) when (e.SocketErrorCode == SocketError.AddressFamilyNotSupported ||
                                                    e.SocketErrorCode == SocketError.AddressNotAvailable)
                    {

                        logger.LogDebug(
                            "The {What} listener has no {Family} on this host ({Error}); serving the other family only",
                            What,
                            target.AddressFamily,
                            e.SocketErrorCode
                        );

                    }
                    catch (SocketException e) when (e.SaysPortIsTaken() &&
                                                    portChosenBySystem &&
                                                    attempt < attempts)
                    {

                        logger.LogDebug(
                            "Port {Port} was free for one family and taken for {Family}; asking for another",
                            port,
                            target.AddressFamily
                        );

                        retry = true;
                        break;

                    }
                    catch (SocketException e)
                    {

                        // A fixed port that is taken in one family, or a
                        // system-chosen one still taken after every attempt.
                        // Whatever was bound so far has to go: leaving it would
                        // hold a port for a server that is not going to run, and
                        // the caller would be told nothing — this method runs
                        // inside a background listener task, where an escaping
                        // exception is nobody's.
                        foreach (var listener in bound)
                        {
                            try { Release(listener); } catch { }
                        }

                        throw new InvalidOperationException(
                                  $"The {What} listener could not be bound to {target}: {e.SocketErrorCode}. " +
                                   "Serving only the other address family would answer half the clients and " +
                                   "look healthy doing it.",
                                  e
                              );

                    }

                }

                if (!retry)
                {

                    if (bound.Count == 0)
                        throw new InvalidOperationException(
                                  $"The {What} listener could not be bound to any of {endPoints.Count} endpoint(s)!");

                    if (bound.Count < endPoints.Count && !portChosenBySystem)
                        logger.LogWarning(
                            "The {What} listener was asked for {Wanted} endpoint(s) and got {Got}",
                            What, endPoints.Count, bound.Count
                        );

                    return bound;

                }

                foreach (var listener in bound)
                {
                    try { Release(listener); } catch { }
                }

            }

        }

        #endregion

        #region (private static) Unmapped(RemoteEndPoint)

        /// <summary>
        /// Where a request came from, as the client is: an IPv4 client that
        /// reached an IPv6 socket of both families - one systemd handed over
        /// for ListenDatagram=53 with BindIPv6Only=both - is seen as
        /// ::ffff:192.0.2.53, and a zone that is transferred to 192.0.2.53, or
        /// a DNS cookie of its address (RFC 7873), would not know it as itself.
        /// The answer is sent back where the request came from, as it came.
        /// </summary>
        /// <param name="RemoteEndPoint">The endpoint as the socket says it.</param>
        private static IPSocket Unmapped(System.Net.EndPoint? RemoteEndPoint)

            => RemoteEndPoint is System.Net.IPEndPoint { Address.IsIPv4MappedToIPv6: true } mapped
                   ? IPSocket.FromIPEndPoint(new System.Net.IPEndPoint(mapped.Address.MapToIPv4(), mapped.Port))
                   : IPSocket.FromIPEndPoint(RemoteEndPoint) ?? IPSocket.Zero;

        private Boolean TryEnterStreamSlot(String    ServerType,
                                           IPSocket  RemoteSocket)
        {

            var current = Interlocked.Increment(ref activeStreamConnections);

            if (Options.MaxConcurrentStreams > 0 && current > Options.MaxConcurrentStreams)
            {

                Interlocked.Decrement(ref activeStreamConnections);
                Interlocked.Increment(ref rejectedStreamConnections);

                logger.LogWarning(
                    "Closing {ServerType} connection from {RemoteSocket}: concurrency limit ({Limit}) reached",
                    ServerType,
                    RemoteSocket,
                    Options.MaxConcurrentStreams
                );

                OnDNSStreamConnectionRejected?.Invoke(ServerType, RemoteSocket);

                return false;

            }

            return true;

        }

        #endregion

        #region (private) ListenUDPUnicastAsync   (CancellationToken token)

        private async Task ListenUDPUnicastAsync(CancellationToken CancellationToken)
        {

            var localSocket  = Options.UDPUnicastSocket;
            var loops        = new List<Task>();

            udpUnicastListeners.AddRange(
                Options.InheritedUDPUnicastSockets.Count > 0
                    ? Options.InheritedUDPUnicastSockets.Select(Wrap)
                    : BindBothFamilies(
                          localSocket,
                          endPoint => {

                              // Constructed for the family and then bound, rather than
                              // built around a socket assigned afterwards: a UdpClient
                              // tracks its own address family, and handing it a socket
                              // of a family it does not believe it has makes
                              // ReceiveAsync wait for a datagram that can never arrive.
                              var listener = new UdpClient(endPoint.AddressFamily);

                              // Belt beside braces, and honestly labelled as such:
                              // with the IPv4 listener below actually bound, this flag
                              // is never consulted — IPv4 datagrams go to the IPv4
                              // socket, and a mutation turning it back on changes
                              // nothing any test can see. It states the intent and
                              // guards the degraded case where the second bind is ever
                              // removed; it is not what keeps a client's address
                              // unmapped. The second listener is.
                              if (endPoint.AddressFamily == AddressFamily.InterNetworkV6)
                                  listener.Client.DualMode = false;

                              listener.Client.KeepPortToItself();
                              listener.Client.Bind(endPoint);

                              return listener;

                          },
                          listener => listener.Dispose(),
                          listener => listener.Client.LocalEndPoint as System.Net.IPEndPoint,
                          "UDP unicast"
                      )
            );

            // A socket that was handed over, around a UdpClient of its family
            // for the same reason as above. The socket the client made for
            // itself is closed first rather than left for the finalizer.
            static UdpClient Wrap(Socket Inherited)
            {

                var listener = new UdpClient(Inherited.AddressFamily);

                listener.Client.Dispose();
                listener.Client = Inherited;

                return listener;

            }

            udpUnicastListener      = udpUnicastListeners[0];
            ActiveUDPUnicastSocket  = IPSocket.FromIPEndPoint(udpUnicastListener.Client.LocalEndPoint) ?? localSocket;

            // Every bind happens above, before the first await. Start() does not
            // wait for this method — it returns the moment this method yields —
            // so anything bound after an await would not be there yet when the
            // caller asks for a port and starts sending to it.
            foreach (var listener in udpUnicastListeners)
            {

                await LogEvent(
                          OnDNSUDPUnicastListenerStarted,
                          async loggingDelegate => await loggingDelegate.Invoke(
                              Timestamp.Now,
                              this,
                              IPSocket.FromIPEndPoint(listener.Client.LocalEndPoint) ?? localSocket,
                              CancellationToken
                          ).ConfigureAwait(false),
                          nameof(OnDNSUDPUnicastListenerStarted)
                      ).ConfigureAwait(false);

                loops.Add(ReceiveUDPUnicastAsync(listener, localSocket, CancellationToken));

            }

            await Task.WhenAll(loops).ConfigureAwait(false);

        }

        #endregion

        #region (private) ReceiveUDPUnicastAsync  (Listener, LocalSocket, CancellationToken)

        /// <summary>
        /// One receive loop, for one listener. Everything it needs is a parameter
        /// rather than a field, because there is now more than one of them.
        /// </summary>
        private async Task ReceiveUDPUnicastAsync(UdpClient          udpUnicastListener,
                                                  IPSocket           localSocket,
                                                  CancellationToken  CancellationToken)
        {

            var boundSocket = IPSocket.FromIPEndPoint(udpUnicastListener.Client.LocalEndPoint) ?? localSocket;

            while (!CancellationToken.IsCancellationRequested)
            {
                try
                {

                    var dnsPacket = await udpUnicastListener.ReceiveAsync(CancellationToken).ConfigureAwait(false);

                    if (!pipeline.AcceptSignedRequest(dnsPacket.Buffer, out var udpBody, out var tsigContext, out var tsigError))
                    {

                        if (tsigError is not null)
                            await udpUnicastListener.SendAsync(
                                      new ReadOnlyMemory<Byte>(tsigError),
                                      dnsPacket.RemoteEndPoint,
                                      CancellationToken
                                  ).ConfigureAwait(false);

                        continue;

                    }

                    DNSPacket dnsRequest;

                    try
                    {
                        dnsRequest = DNSPacket.Parse(
                                         boundSocket,
                                         Unmapped(dnsPacket.RemoteEndPoint),
                                         new MemoryStream(udpBody)
                                     );
                    }
                    catch (Exception parseException)
                    {

                        logger.LogDebug(
                            parseException,
                            "Could not parse a DNS request from {RemoteEndPoint}; answering FORMERR",
                            dnsPacket.RemoteEndPoint
                        );

                        var formatError = DNSMessagePipeline.BuildFormatErrorResponse(dnsPacket.Buffer);

                        if (formatError is not null)
                            await udpUnicastListener.SendAsync(
                                      new ReadOnlyMemory<Byte>(formatError),
                                      dnsPacket.RemoteEndPoint,
                                      CancellationToken
                                  ).ConfigureAwait(false);

                        continue;

                    }

                    dnsRequest.TSIGKeyName = tsigContext?.TSIGKey?.Name;

                    await LogEvent(
                        OnDNSRequestReceived,
                        async loggingDelegate => await loggingDelegate.Invoke(
                            Timestamp.Now,
                            this,
                            "UDP Unicast",
                            dnsRequest,
                            CancellationToken
                        ).ConfigureAwait(false),
                        nameof(OnDNSRequestReceived)
                    ).ConfigureAwait(false);

                    var dnsResponse = await ProcessDNSRequest(dnsRequest, CancellationToken).
                                            ConfigureAwait(false);
                    if (dnsResponse is not null)
                    {

                        await udpUnicastListener.SendAsync(
                                  new ReadOnlyMemory<Byte>(DNSMessagePipeline.SignIfRequested(pipeline.SerializeDatagramResponse(dnsResponse, dnsRequest), tsigContext)),
                                  dnsPacket.RemoteEndPoint,
                                  CancellationToken
                              ).ConfigureAwait(false);

                        await LogEvent(
                                  OnDNSResponseSent,
                                  async loggingDelegate => await loggingDelegate.Invoke(
                                      Timestamp.Now,
                                      this,
                                      "UDP Unicast",
                                      dnsResponse,
                                      CancellationToken
                                  ).ConfigureAwait(false),
                                  nameof(OnDNSResponseSent)
                              ).ConfigureAwait(false);

                    }

                }
                catch (OperationCanceledException)
                { }
                catch (Exception ex)
                {
                    logger.LogError(ex, "Error within UDP unicast listener");
                }
            }

        }

        #endregion

        #region (private) ListenUDPMulticastAsync (CancellationToken token)

        private async Task ListenUDPMulticastAsync(CancellationToken CancellationToken)
        {

            var localSocket       = Options.UDPMulticastSocket;

            udpMulticastListener  = new UdpClient {
                                        ExclusiveAddressUse = false
                                    };
            udpMulticastListener.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            udpMulticastListener.Client.Bind           (localSocket.ToIPEndPoint());

            ActiveUDPMulticastSocket = IPSocket.FromIPEndPoint(udpMulticastListener.Client.LocalEndPoint) ?? localSocket;

            var multicastAddress = System.Net.IPAddress.Parse(Options.MulticastGroupAddress);
            udpMulticastListener.JoinMulticastGroup(multicastAddress);

            await LogEvent(
                      OnDNSUDPMulticastListenerStarted,
                      async loggingDelegate => await loggingDelegate.Invoke(
                          Timestamp.Now,
                          this,
                          ActiveUDPMulticastSocket ?? localSocket,
                          Options.MulticastGroupAddress,
                          CancellationToken
                      ).ConfigureAwait(false),
                      nameof(OnDNSUDPMulticastListenerStarted)
                  ).ConfigureAwait(false);


            while (!CancellationToken.IsCancellationRequested)
            {
                try
                {

                    var dnsPacket   = await udpMulticastListener.ReceiveAsync(CancellationToken).ConfigureAwait(false);

                    var dnsRequest  = DNSPacket.Parse(
                                          ActiveUDPMulticastSocket ?? localSocket,
                                          IPSocket.FromIPEndPoint(dnsPacket.RemoteEndPoint),
                                          new MemoryStream(dnsPacket.Buffer)
                                      );

                    // A .local name asked by multicast is what link-local names are for; RFC 6762 §22.1,
                    // item 5, is about the unicast queries an authoritative server receives.
                    dnsRequest.ReceivedViaMulticast = true;

                    await LogEvent(
                        OnDNSRequestReceived,
                        async loggingDelegate => await loggingDelegate.Invoke(
                            Timestamp.Now,
                            this,
                            "UDP Multicast",
                            dnsRequest,
                            CancellationToken
                        ).ConfigureAwait(false),
                        nameof(OnDNSRequestReceived)
                    ).ConfigureAwait(false);

                    var dnsResponse = await ProcessDNSRequest(dnsRequest, CancellationToken).
                                            ConfigureAwait(false);
                    if (dnsResponse is not null)
                    {

                        // Multicast response via unicast back to the sender!
                        await udpMulticastListener.SendAsync(
                                  new ReadOnlyMemory<Byte>(pipeline.SerializeDatagramResponse(dnsResponse, dnsRequest)),
                                  dnsResponse.RemoteSocket.ToIPEndPoint(),
                                  CancellationToken
                              ).ConfigureAwait(false);

                        await LogEvent(
                                  OnDNSResponseSent,
                                  async loggingDelegate => await loggingDelegate.Invoke(
                                      Timestamp.Now,
                                      this,
                                      "UDP Multicast",
                                      dnsResponse,
                                      CancellationToken
                                  ).ConfigureAwait(false),
                                  nameof(OnDNSResponseSent)
                              ).ConfigureAwait(false);

                    }

                }
                catch (OperationCanceledException)
                { }
                catch (Exception ex)
                {
                    logger.LogError(ex, "Error within UDP multicast listener");
                }
            }

            try
            {
                udpMulticastListener.DropMulticastGroup(multicastAddress);
            }
            catch (ObjectDisposedException)
            { }
            catch (Exception e)
            {
                logger.LogError(e, "Error dropping multicast group");
            }

        }

        #endregion

        #region (private) ListenTCPUnicastAsync   (CancellationToken token)

        private async Task ListenTCPUnicastAsync(CancellationToken CancellationToken)
        {

            var localSocket  = Options.TCPUnicastSocket;
            var loops        = new List<Task>();

            // Every bind before the first await, for the same reason as UDP:
            // Start() returns as soon as this method yields, and a caller that
            // has a port is entitled to expect something listening on it.
            try
            {

                // Sockets rather than TcpListeners: a TcpListener cannot be
                // built around a socket that is listening already, and one that
                // was handed over is just that.
                tcpUnicastListeners.AddRange(
                    Options.InheritedTCPUnicastSockets.Count > 0
                        ? Options.InheritedTCPUnicastSockets
                        : BindBothFamilies(
                              localSocket,
                              endPoint => {

                                  var tcpListener = new Socket(endPoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);

                                  try
                                  {

                                      // As on the UDP side: unobservable while the IPv4
                                      // listener exists, kept for intent and for the
                                      // degraded case.
                                      if (endPoint.AddressFamily == AddressFamily.InterNetworkV6)
                                          tcpListener.DualMode = false;

                                      tcpListener.KeepPortToItself();
                                      tcpListener.Bind(endPoint);
                                      tcpListener.Listen(Options.TCPBacklog);

                                  }
                                  catch
                                  {
                                      tcpListener.Dispose();
                                      throw;
                                  }

                                  return tcpListener;

                              },
                              tcpListener => tcpListener.Dispose(),
                              tcpListener => tcpListener.LocalEndPoint as System.Net.IPEndPoint,
                              "TCP unicast"
                          )
                );

            }
            catch (Exception e)
            {
                logger.LogError(e, "Error starting TCP listener");
                return;
            }

            tcpUnicastListener      = tcpUnicastListeners[0];
            ActiveTCPUnicastSocket  = IPSocket.FromIPEndPoint(tcpUnicastListener.LocalEndPoint) ?? localSocket;

            foreach (var tcpListener in tcpUnicastListeners)
            {

                await LogEvent(
                      OnDNSTCPUnicastListenerStarted,
                      async loggingDelegate => await loggingDelegate.Invoke(
                          Timestamp.Now,
                          this,
                          IPSocket.FromIPEndPoint(tcpListener.LocalEndPoint) ?? localSocket,
                          CancellationToken
                      ).ConfigureAwait(false),
                      nameof(OnDNSTCPUnicastListenerStarted)
                  ).ConfigureAwait(false);

                loops.Add(AcceptTCPUnicastAsync(tcpListener, localSocket, CancellationToken));

            }

            await Task.WhenAll(loops).ConfigureAwait(false);

        }

        /// <summary>
        /// One accept loop, for one listener.
        /// </summary>
        /// <remarks>
        /// The local socket handed to each connection is this listener's own
        /// rather than whichever one happened to be bound first. A DNS cookie is
        /// derived from the client's address (RFC 7873 §5.2.1), and a connection
        /// reported against the wrong local endpoint is the same class of mistake
        /// as reporting the wrong remote one.
        /// </remarks>
        private async Task AcceptTCPUnicastAsync(Socket             tcpListener,
                                                 IPSocket           localSocket,
                                                 CancellationToken  CancellationToken)
        {

            var boundSocket = IPSocket.FromIPEndPoint(tcpListener.LocalEndPoint) ?? localSocket;

            try
            {

                while (!CancellationToken.IsCancellationRequested)
                {
                    try
                    {

                        var tcpClient = await tcpListener.AcceptAsync(CancellationToken).ConfigureAwait(false);

                        if (!TryEnterStreamSlot("TCP Unicast", Unmapped(tcpClient.RemoteEndPoint)))
                        {
                            tcpClient.Dispose();
                            continue;
                        }

                        logger.LogDebug(
                            "New TCP connection from {RemoteEndPoint} accepted on {LocalSocket}",
                            tcpClient.RemoteEndPoint,
                            boundSocket
                        );

                        _ = Task.Run(
                                async () => {
                                    try
                                    {
                                        await HandleTCPClientAsync(
                                                  tcpClient,
                                                  boundSocket,
                                                  CancellationToken
                                              ).ConfigureAwait(false);
                                    }
                                    finally
                                    {
                                        Interlocked.Decrement(ref activeStreamConnections);
                                    }
                                },
                                CancellationToken.None
                            );

                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                    catch (Exception ex)
                    {
                        logger.LogError(ex, "Error accepting TCP client");
                    }
                }

            }
            catch (Exception e)
            {
                logger.LogError(e, "Error within TCP listener");
            }
            finally
            {

                // One that was handed over stays open: it is its owner's, and a
                // later Start() answers on it again.
                if (!Options.InheritedTCPUnicastSockets.Contains(tcpListener))
                    tcpListener.Dispose();

                if (ReferenceEquals(tcpUnicastListener, tcpListener))
                    tcpUnicastListener = null;

            }

        }

        private async Task HandleTCPClientAsync(Socket             TCPClient,
                                                IPSocket           LocalSocket,
                                                CancellationToken  CancellationToken   = default)
        {
            try
            {

                using (TCPClient)
                {

                    var stream        = new NetworkStream(TCPClient, ownsSocket: true);
                    var remoteSocket  = Unmapped(TCPClient.RemoteEndPoint);

                    try
                    {

                        logger.LogDebug(
                            "New TCP connection from {RemoteEndPoint}",
                            TCPClient.RemoteEndPoint
                        );

                        await HandleFramedDNSStreamAsync(
                                  stream,
                                  LocalSocket,
                                  remoteSocket,
                                  "TCP Unicast",
                                  CancellationToken,
                                  Secure: false
                              ).ConfigureAwait(false);

                    }
                    catch (DSOSessionAbortedException e)
                    {

                        // RFC 8490 §5.3: to forcibly abort is "sending a TCP RST".
                        Reset(TCPClient);

                        logger.LogDebug("Aborted the TCP connection of {RemoteEndPoint}: {Message}", TCPClient.RemoteEndPoint, e.Message);

                    }
                    catch (OperationCanceledException)
                    { }
                    catch (Exception ex)
                    {
                        logger.LogError(ex, "Error handling TCP connection");
                    }
                    finally
                    {
                        stream.Close();
                    }

                }

            }
            catch (Exception e)
            {
                logger.LogError(e, "Error handling TCP client");
            }

        }

        #endregion

        #region (private static) Reset(Socket)

        /// <summary>
        /// Close a connection with a TCP RST rather than a FIN. Closing the socket
        /// itself, with a linger time of zero: the stream around it would shut it
        /// down first, and a shutdown sends the FIN.
        /// </summary>
        private static void Reset(Socket Socket)
        {
            try
            {
                Socket.LingerState = new LingerOption(true, 0);
                Socket.Dispose();
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            { }
        }

        #endregion

        #region (private) ListenTLSUnicastAsync   (CancellationToken token)

        private async Task ListenTLSUnicastAsync(CancellationToken CancellationToken)
        {

            try
            {

                if (Options.TLSServerCertificate is null)
                    throw new InvalidOperationException("A TLS server certificate is required for the DNS TLS listener.");

                var localSocket  = Options.TLSUnicastSocket;
                var tlsListener  = new TcpListener(localSocket.ToIPEndPoint());
                if (localSocket.IPAddress is IPvXAddress && tlsListener.Server.AddressFamily == AddressFamily.InterNetworkV6)
                    tlsListener.Server.DualMode = true;
                tlsListener.Server.KeepPortToItself();
                tlsUnicastListener = tlsListener;

                try
                {

                    tlsListener.Start(Options.TCPBacklog);
                    ActiveTLSUnicastSocket = IPSocket.FromIPEndPoint(tlsListener.LocalEndpoint) ?? localSocket;

                    await LogEvent(
                          OnDNSTLSUnicastListenerStarted,
                          async loggingDelegate => await loggingDelegate.Invoke(
                              Timestamp.Now,
                              this,
                              ActiveTLSUnicastSocket ?? localSocket,
                              CancellationToken
                          ).ConfigureAwait(false),
                          nameof(OnDNSTLSUnicastListenerStarted)
                      ).ConfigureAwait(false);

                    while (!CancellationToken.IsCancellationRequested)
                    {
                        try
                        {

                            var tcpClient = await tlsListener.AcceptTcpClientAsync(CancellationToken).ConfigureAwait(false);

                            if (!TryEnterStreamSlot("TLS Unicast", Unmapped(tcpClient.Client.RemoteEndPoint)))
                            {
                                tcpClient.Dispose();
                                continue;
                            }

                            logger.LogDebug(
                                "New TLS connection from {RemoteEndPoint} accepted on {LocalSocket}",
                                tcpClient.Client.RemoteEndPoint,
                                localSocket
                            );

                            _ = Task.Run(
                                    async () => {
                                        try
                                        {
                                            await HandleTLSClientAsync(
                                                      tcpClient,
                                                      ActiveTLSUnicastSocket ?? localSocket,
                                                      CancellationToken
                                                  ).ConfigureAwait(false);
                                        }
                                        finally
                                        {
                                            Interlocked.Decrement(ref activeStreamConnections);
                                        }
                                    },
                                    CancellationToken.None
                                );

                        }
                        catch (OperationCanceledException)
                        {
                            break;
                        }
                        catch (Exception ex)
                        {
                            logger.LogError(ex, "Error accepting TLS client");
                        }
                    }

                }
                catch (Exception e)
                {
                    logger.LogError(e, "Error within TLS listener");
                }
                finally
                {
                    tlsListener.Stop();
                    if (ReferenceEquals(tlsUnicastListener, tlsListener))
                        tlsUnicastListener = null;
                }

            }
            catch (Exception e)
            {
                logger.LogError(e, "Error starting TLS listener");
            }

        }

        private async Task HandleTLSClientAsync(TcpClient          TCPClient,
                                                IPSocket           LocalSocket,
                                                CancellationToken  CancellationToken = default)
        {
            try
            {

                using (TCPClient)
                {

                    var remoteSocket = Unmapped(TCPClient.Client.RemoteEndPoint);

                    var sslStream = new SslStream(
                                        TCPClient.GetStream(),
                                        leaveInnerStreamOpen: false,
                                        Options.TLSClientCertificateValidator
                                    );
                    await using var sslStreamScope = sslStream.ConfigureAwait(false);
                    var authenticationOptions = new SslServerAuthenticationOptions {
                        ServerCertificate              = Options.TLSServerCertificate,
                        ClientCertificateRequired       = Options.TLSClientCertificateRequired,
                        EnabledSslProtocols             = Options.TLSProtocols,
                        CertificateRevocationCheckMode  = Options.TLSCertificateRevocationCheckMode,
                        EncryptionPolicy                = EncryptionPolicy.RequireEncryption
                    };

                    // Who connects and then says nothing would keep the connection, and
                    // its place among the MaxConcurrentStreams, for ever.
                    using (var handshakeTimeout = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken))
                    {

                        if (Options.TCPReadTimeout > TimeSpan.Zero)
                            handshakeTimeout.CancelAfter(Options.TCPReadTimeout);

                        await sslStream.AuthenticateAsServerAsync(
                                            authenticationOptions,
                                            handshakeTimeout.Token
                                        ).ConfigureAwait(false);

                    }

                    try
                    {

                        await HandleFramedDNSStreamAsync(
                                  sslStream,
                                  LocalSocket,
                                  remoteSocket,
                                  "TLS Unicast",
                                  CancellationToken,
                                  Secure: true
                              ).ConfigureAwait(false);

                    }
                    catch (DSOSessionAbortedException e)
                    {

                        // RFC 8490 §5.3: to forcibly abort is "sending a TCP RST" -
                        // and no close_notify before it.
                        Reset(TCPClient.Client);

                        logger.LogDebug("Aborted the TLS connection of {RemoteSocket}: {Message}", remoteSocket, e.Message);

                    }

                }

            }
            catch (OperationCanceledException)
            { }
            catch (Exception e)
            {
                logger.LogError(e, "Error handling TLS client");
            }

        }

        #endregion

        #region ServeFramedStreamAsync(Stream, LocalSocket, RemoteSocket, Transport, ClientIdentity = null, ...)

        /// <summary>
        /// Serve DNS on a byte stream somebody else made: a two-octet length and a DNS message, in both
        /// directions, as over TCP (RFC 1035 §4.2.2, RFC 7766) and inside TLS (RFC 7858) - through the
        /// one handler that serves this server's own TCP and TLS listeners, with its zones, its request
        /// handlers, TSIG, SIG(0) and padding.
        /// </summary>
        /// <remarks>
        /// For a transport this server has no listener for: a channel of an SSH connection, say, see
        /// <see cref="ServeSSHSubsystemAsync"/>. It returns when the other side ends the stream, when
        /// nothing was read for <see cref="DNSServerOptions.TCPReadTimeout"/> (an
        /// <see cref="OperationCanceledException"/>), or when the token fires. Once the client has
        /// established a DNS Stateful Operations session on it (RFC 8490), the timers of that session
        /// take the place of the read timeout, and a session that has to be forcibly aborted ends with a
        /// <see cref="DSOSessionAbortedException"/>. The stream stays the caller's to close.
        /// </remarks>
        /// <param name="Stream">The stream.</param>
        /// <param name="LocalSocket">Where the client connected to.</param>
        /// <param name="RemoteSocket">Where it connected from.</param>
        /// <param name="Transport">What the transport is called in the log and in the events of this server: "SSH".</param>
        /// <param name="ClientIdentity">Who the transport knows the client as, where it does: <see cref="DNSPacket.ClientIdentity"/> of every request.</param>
        /// <param name="EndOnProtocolError">Whether a length of 0 and a message too short for a DNS header end the stream with an <see cref="InvalidDataException"/>, instead of being skipped as over TCP.</param>
        /// <param name="Secure">Whether the transport is encrypted and authenticated, as TLS and SSH are: DNS Push Notifications are served on such a stream only, unless <see cref="DNSServerOptions.DNSPushOverTCP"/> (RFC 8765 §5).</param>
        /// <param name="CancellationToken">Ends it.</param>
        public Task ServeFramedStreamAsync(Stream             Stream,
                                           IPSocket           LocalSocket,
                                           IPSocket           RemoteSocket,
                                           String             Transport,
                                           String?            ClientIdentity       = null,
                                           Boolean            EndOnProtocolError   = false,
                                           Boolean            Secure               = false,
                                           CancellationToken  CancellationToken    = default)

            => HandleFramedDNSStreamAsync(Stream, LocalSocket, RemoteSocket, Transport, CancellationToken, ClientIdentity, EndOnProtocolError, Secure);

        #endregion

        #region OpenDelegatedDSOSession(Push, LocalSocket, RemoteSocket, Transport, ClientIdentity = null, MaxBatchSize = 16)

        /// <summary>
        /// The server half of a DSO session that a protocol of its own carries, message by message:
        /// OCPP's SubscribeDNS and PushDNS of the white paper "DNS Push for OCPP" (section 4.3). One
        /// per connection of that protocol; dispose of it when the connection ends.
        /// </summary>
        /// <remarks>
        /// Its messages are served as those of a DNS-over-TLS connection are, with this server's
        /// zones, push proxy, limits per client and events, and without the timers of a session: the
        /// connection is kept by its own protocol.
        /// </remarks>
        /// <param name="Push">Sends what the server pushes to the client.</param>
        /// <param name="LocalSocket">Where the client connected to, in the log and the events.</param>
        /// <param name="RemoteSocket">Where it connected from.</param>
        /// <param name="Transport">What the transport is called in the log and in the events of this server: "OCPP".</param>
        /// <param name="ClientIdentity">Who the transport knows the client as: what its subscriptions are counted by.</param>
        /// <param name="MaxBatchSize">The most messages in one batch of the push sender.</param>
        /// <param name="AdmitSubscription">Whether the client may subscribe to a name and type - as it may resolve it -: a SUBSCRIBE of one it may not is REFUSED. Every one where null.</param>
        public DNSDelegatedDSOSession OpenDelegatedDSOSession(DNSDSOPushSender       Push,
                                                              IPSocket               LocalSocket,
                                                              IPSocket               RemoteSocket,
                                                              String                 Transport,
                                                              String?                ClientIdentity      = null,
                                                              Byte                   MaxBatchSize        = DNSDelegatedDSOSession.DefaultMaxBatchSize,
                                                              DNSQuestionAdmission?  AdmitSubscription   = null)

            => new (ClientIdentity ?? RemoteSocket.ToString(),
                    (stream, cancellationToken) => HandleFramedDNSStreamAsync(
                                                       stream,
                                                       LocalSocket,
                                                       RemoteSocket,
                                                       Transport,
                                                       cancellationToken,
                                                       ClientIdentity,
                                                       EndOnProtocolError:  true,
                                                       Secure:              true,
                                                       Carried:             true,
                                                       AdmitSubscription:   AdmitSubscription
                                                   ),
                    Push,
                    MaxBatchSize,
                    logger);

        #endregion

        #region ServeSSHSubsystemAsync(Context, CancellationToken)

        /// <summary>
        /// The name of the SSH subsystem of DNS-over-SSH.
        /// </summary>
        public const String SSHSubsystemName = "dns@open.charging.cloud";

        /// <summary>
        /// What the events of this server call a request that came over SSH.
        /// </summary>
        public const String SSHServerType    = "SSH";

        /// <summary>
        /// Serve DNS-over-SSH on a channel of somebody's SSH server: the subsystem
        /// <see cref="SSHSubsystemName"/> of the white paper "DNS-over-SSH", which carries the byte
        /// stream of DNS over TCP unchanged. An <see cref="SshSubsystemHandler"/>.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The SSH server authenticated the client and decided that it may have the subsystem; this
        /// server answers, and knows the client by its login: <see cref="DNSPacket.ClientIdentity"/>.
        /// </para>
        /// <para>
        /// The end of the channel (section 3.5 of the white paper): the exit status 0 after the
        /// client's EOF, an idle timeout or a server that stops, 1 after a protocol error - a length
        /// of 0, a message too short for a DNS header, a stream that ends within a message. The
        /// channel ends, never the connection, which may carry OCPP and other channels.
        /// </para>
        /// </remarks>
        /// <param name="Context">Who asked, and on which channel.</param>
        /// <param name="CancellationToken">Fires when the channel is closed, the server stops, or the connection ends.</param>
        public async ValueTask ServeSSHSubsystemAsync(SshSubsystemContext  Context,
                                                      CancellationToken    CancellationToken)
        {

            var exitStatus = 0U;

            try
            {

                await HandleFramedDNSStreamAsync(
                          Context.Channel.AsStream(),
                          Context.Session.Local ?? IPSocket.Zero,
                          Context.Session.Peer  ?? IPSocket.Zero,
                          SSHServerType,
                          CancellationToken,
                          Context.Session.Username.ToString(),
                          EndOnProtocolError: true,
                          Secure:             true
                      ).ConfigureAwait(false);

            }
            catch (OperationCanceledException)
            {
                // Idle for too long, or the server stops, or the channel went.
            }
            catch (Exception e) when (e is InvalidDataException or EndOfStreamException or DSOSessionAbortedException)
            {
                exitStatus = 1;
                logger.LogDebug("DNS-over-SSH for '{Login}' ended after a protocol error: {Message}", Context.Session.Username, e.Message);
            }
            catch (Exception e)
            {
                exitStatus = 1;
                logger.LogError(e, "Error handling DNS-over-SSH for '{Login}'", Context.Session.Username);
            }

            try
            {
                await Context.Channel.SendExitStatusAsync(exitStatus, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception)
            {
                // The channel is gone, and so is whoever would have read it.
            }

        }

        #endregion

        #region (private) HandleFramedDNSStreamAsync(Stream, LocalSocket, RemoteSocket, ServerType, CancellationToken, ...)

        private async Task HandleFramedDNSStreamAsync(Stream             Stream,
                                                      IPSocket           LocalSocket,
                                                      IPSocket           RemoteSocket,
                                                      String             ServerType,
                                                      CancellationToken  CancellationToken,
                                                      String?            ClientIdentity       = null,
                                                      Boolean            EndOnProtocolError   = false,
                                                      Boolean            Secure               = false,
                                                      Boolean            Carried              = false,
                                                      DNSQuestionAdmission? AdmitSubscription = null)
        {

            var sharedBuffer = ArrayPool<Byte>.Shared.Rent(UInt16.MaxValue);

            // Every write of this connection goes through it, and so do the timers
            // of a DSO session once the client establishes one (RFC 8490). It ends
            // before the caller closes the stream, and waits for the write that
            // still runs on it, so that the stream never goes under a write.
            var session = new DNSStreamSession(Stream, RemoteSocket, Options, logger, CancellationToken, PushSourceFor(Secure), ClientIdentity, Carried, AdmitSubscription);
            await using var sessionScope = session.ConfigureAwait(false);

            streamSessions.TryAdd(session, 0);

            try
            {

                while (!session.Token.IsCancellationRequested)
                {

                    var lengthBuffer  = new Byte[2];
                    var lengthBytes   = await ReadTCPBytesAsync(Stream, lengthBuffer, session.ReadTimeout, session).
                                            ConfigureAwait(false);

                    if (lengthBytes == 0)
                        break;

                    if (lengthBytes != 2)
                        throw new EndOfStreamException("Incomplete DNS stream length prefix.");

                    var length        = (UInt16) ((lengthBuffer[0] << 8) | lengthBuffer[1]);
                    logger.LogDebug(
                        "Received {ServerType} DNS request with length {Length}",
                        ServerType,
                        length
                    );

                    if (length == 0)
                    {

                        if (EndOnProtocolError)
                            throw new InvalidDataException("A DNS stream length of 0.");

                        continue;

                    }

                    if (EndOnProtocolError && length < 12)
                        throw new InvalidDataException($"A DNS message of {length} octets cannot hold a DNS header.");

                    if (length > sharedBuffer.Length)
                        throw new InvalidDataException($"DNS request length {length} exceeds the maximum message size.");

                    var bytesRead     = await ReadTCPBytesAsync(Stream,
                                                                sharedBuffer.AsMemory(0, length),
                                                                Options.TCPReadTimeout > TimeSpan.Zero ? Options.TCPReadTimeout : null,
                                                                session).
                                            ConfigureAwait(false);

                    if (bytesRead != length)
                        throw new EndOfStreamException("Incomplete DNS stream request payload.");

                    var keepalive     = false;

                    session.MessageBegins();

                    try
                    {

                        // RFC 8490 §6.6.1.1: after a Retry Delay "the server MUST silently
                        // ignore such incoming requests and MUST NOT generate any response
                        // messages for them" - read only, until the client closes.
                        if (session.RetryDelaySent)
                            continue;

                        if (Options.EnableDSO && DSOMessage.IsDSO(sharedBuffer.AsSpan(0, bytesRead)))
                        {
                            keepalive = await session.ProcessDSOAsync(sharedBuffer.AsMemory(0, bytesRead)).ConfigureAwait(false);
                            continue;
                        }

                        if (!pipeline.AcceptSignedRequest(sharedBuffer[..bytesRead], out var streamBody, out var tsigContext, out var tsigError))
                        {

                            if (tsigError is not null)
                                await session.WriteAsync(tsigError).ConfigureAwait(false);

                            continue;

                        }

                        DNSPacket dnsRequest;

                        try
                        {
                            dnsRequest = DNSPacket.Parse(
                                             LocalSocket,
                                             RemoteSocket,
                                             new MemoryStream(streamBody)
                                         );
                        }
                        catch (Exception parseException)
                        {

                            // As the datagram path answers it. The length said where the
                            // message ends, so the stream is still aligned and the next
                            // query can follow: an unreadable message is no reason to end a
                            // connection - or a channel - that may hold queries of others
                            // (the white paper "DNS-over-SSH", §3.5: "A message whose header
                            // can be read but whose rest cannot is answered with FORMERR").
                            logger.LogDebug(
                                parseException,
                                "Could not parse a {ServerType} DNS request from {RemoteSocket}; answering FORMERR",
                                ServerType,
                                RemoteSocket
                            );

                            var formatError = DNSMessagePipeline.BuildFormatErrorResponse(streamBody);

                            if (formatError is not null)
                                await session.WriteAsync(formatError).ConfigureAwait(false);

                            continue;

                        }

                        session.CheckOrdinaryRequest(dnsRequest);

                        dnsRequest.ClientIdentity  = ClientIdentity;
                        dnsRequest.OverStream      = true;
                        dnsRequest.TSIGKeyName     = tsigContext?.TSIGKey?.Name;

                        await LogEvent(
                            OnDNSRequestReceived,
                            async loggingDelegate => await loggingDelegate.Invoke(
                                Timestamp.Now,
                                this,
                                ServerType,
                                dnsRequest,
                                session.Token
                            ).ConfigureAwait(false),
                            nameof(OnDNSRequestReceived)
                        ).ConfigureAwait(false);

                        var dnsResponse = await ProcessDNSRequest(dnsRequest, session.Token).
                                                ConfigureAwait(false);

                        if (dnsResponse is not null)
                        {

                            var responses = pipeline.SerializeMessageResponses(dnsResponse, dnsRequest, tsigContext);

                            // Length and message in one write. RFC 7766 §8 asks for it over TCP,
                            // where two writes may leave as two segments; and on a channel of an
                            // SSH connection one write is what keeps a message whole between
                            // those of another writer (the white paper "DNS-over-SSH", §3.2).
                            foreach (var (packet, responseBytes) in responses)
                            {

                                await session.WriteAsync(responseBytes).ConfigureAwait(false);

                                await LogEvent(
                                    OnDNSResponseSent,
                                    async loggingDelegate => await loggingDelegate.Invoke(
                                        Timestamp.Now,
                                        this,
                                        ServerType,
                                        packet,
                                        session.Token
                                    ).ConfigureAwait(false),
                                    nameof(OnDNSResponseSent)
                                ).ConfigureAwait(false);

                            }

                        }

                    }
                    finally
                    {
                        session.MessageEnds(keepalive);
                    }

                }

                // An abort that came after the last message was done with ends the
                // loop above without an exception, and would close the connection
                // gracefully: it still has to be forcible (RFC 8490 §5.3).
                session.ThrowIfAborted();

            }
            catch (OperationCanceledException)
            {

                // Cancelled because the watchdog aborted the session, or because
                // the server stops or the transport went: only the first is an
                // abort.
                session.ThrowIfAborted();
                throw;

            }
            finally
            {
                streamSessions.TryRemove(session, out _);
                ArrayPool<Byte>.Shared.Return(sharedBuffer);
            }

        }

        #endregion

        #region (private) PushSourceFor(Secure)

        /// <summary>
        /// What a stream may subscribe to (RFC 8765): the server's own zone - that
        /// of its authoritative request handler, or of the local handler of its
        /// forwarding one -, and the names of its push proxy. Null when every
        /// SUBSCRIBE on it is to be refused: on plain TCP unless
        /// <see cref="DNSServerOptions.DNSPushOverTCP"/> (§5: "TLS is REQUIRED"),
        /// and without a zone that can say what changes in it or a push proxy.
        /// </summary>
        private DNSPushSource? PushSourceFor(Boolean Secure)
        {

            if (!Options.EnableDSO || !Options.EnableDNSPush || !(Secure || Options.DNSPushOverTCP))
                return null;

            var zone = Options.DNSPushZoneStore ?? pipeline.RequestHandler switch {
                           AuthoritativeDNSRequestHandler                                       authoritative  => authoritative.ZoneStore,
                           ForwardingDNSRequestHandler { Local: AuthoritativeDNSRequestHandler  authoritative } => authoritative.ZoneStore,
                           _                                                                                    => null
                       };

            var notifier = zone as IDNSZoneChangeNotifier;

            return notifier is not null || Options.DNSPushProxy is not null
                       ? new DNSPushSource(zone, notifier, Options.DNSPushProxy, PushClients)
                       : null;

        }

        #endregion

        #region DNS Push: the subscriptions of the clients

        private DNSPushClients? pushClients;

        /// <summary>
        /// Counts the subscriptions of the clients of this server, over all their sessions.
        /// </summary>
        private DNSPushClients PushClients

            => LazyInitializer.EnsureInitialized(ref pushClients,
                                                 () => new DNSPushClients(this, Options.DNSPushMaxSubscriptionsPerClient));

        /// <summary>
        /// How many DNS Push subscriptions a client known by its identity - the login of
        /// a DNS-over-SSH channel - holds at this server now, over all its sessions.
        /// </summary>
        /// <param name="ClientIdentity">Its identity.</param>
        public Int32 DNSPushSubscriptionsOf(String ClientIdentity)

            => pushClients?.CountOf(ClientIdentity) ?? 0;

        internal Task PushSubscribeAnswered(DNSPushSubscriptionInfo  Subscription,
                                            DNSResponseCodes         ResponseCode,
                                            String?                  Refusal)

            => LogEvent(
                   OnDNSPushSubscribe,
                   loggingDelegate => loggingDelegate.Invoke(
                                          Timestamp.Now,
                                          this,
                                          Subscription,
                                          ResponseCode,
                                          Refusal,
                                          CancellationToken.None
                                      ),
                   nameof(OnDNSPushSubscribe)
               );

        internal Task PushSubscriptionEnded(DNSPushSubscriptionInfo        Subscription,
                                            DNSPushSubscriptionEndReasons  Reason)

            => LogEvent(
                   OnDNSPushSubscriptionEnded,
                   loggingDelegate => loggingDelegate.Invoke(
                                          Timestamp.Now,
                                          this,
                                          Subscription,
                                          Reason,
                                          CancellationToken.None
                                      ),
                   nameof(OnDNSPushSubscriptionEnded)
               );

        #endregion

        #region (private static) FramedDNSMessage(Message)

        /// <summary>
        /// A DNS message as a stream carries it: its two-octet length and the message, as one array
        /// for one write (RFC 1035 §4.2.2, RFC 7766 §8).
        /// </summary>
        internal static Byte[] FramedDNSMessage(Byte[] Message)
        {

            var framed = new Byte[Message.Length + 2];

            framed[0] = (Byte) (Message.Length >> 8);
            framed[1] = (Byte)  Message.Length;

            Buffer.BlockCopy(Message, 0, framed, 2, Message.Length);

            return framed;

        }

        #endregion

        #region (private) ReadTCPBytesAsync(Stream, Buffer, Timeout, Session)

        /// <summary>
        /// Read until the buffer is full or the stream ends, within the given time
        /// (none for null), and as long as the session is neither stopped nor aborted.
        /// </summary>
        private static async Task<Int32> ReadTCPBytesAsync(Stream             Stream,
                                                           Memory<Byte>       Buffer,
                                                           TimeSpan?          Timeout,
                                                           DNSStreamSession   Session)
        {

            using var timeoutCancellationTokenSource = CancellationTokenSource.CreateLinkedTokenSource(Session.Token);

            if (Timeout.HasValue)
                timeoutCancellationTokenSource.CancelAfter(Timeout.Value);

            var bytesRead = 0;

            while (bytesRead < Buffer.Length)
            {

                var read = await Stream.ReadAsync(
                               Buffer[bytesRead..],
                               timeoutCancellationTokenSource.Token
                           ).ConfigureAwait(false);

                if (read == 0)
                    break;

                bytesRead += read;

            }

            return bytesRead;

        }

        #endregion


        private Task<DNSResponse?> ProcessDNSRequest(DNSPacket          Request,
                                                     CancellationToken  CancellationToken = default)

            => pipeline.ProcessRequest(
                   Request,
                   CancellationToken
               );



        #region (private) StartHTTPSUnicastAsync  (CancellationToken token)

        /// <summary>
        /// Bring up the RFC 8484 listener as a fifth transport on the same zone.
        /// </summary>
        /// <remarks>
        /// Unlike the other four this one is not a loop of its own: an
        /// <see cref="DNSOverHTTPSServer"/> is a TCP server already and runs its
        /// own accept loop, so all there is to do here is start it and forward
        /// what it sees to this server's events, so a listener writing them out
        /// sees DoH exchanges alongside the rest instead of having to subscribe
        /// somewhere else for them.
        /// </remarks>
        private async Task StartHTTPSUnicastAsync(CancellationToken CancellationToken)
        {

            try
            {

                var dohServer = new DNSOverHTTPSServer(
                                    DNSServerOptions:  Options,
                                    IPAddress:         Options.HTTPSUnicastSocket.IPAddress,
                                    TCPPort:           Options.HTTPSUnicastSocket.Port,
                                    DNSQueryPath:      Options.HTTPSPath,
                                    Pipeline:          pipeline,
                                    LoggerFactory:     loggerFactory
                                );

                dohServer.OnDoHQueryReceived += (timestamp, server, request, cancellationToken)
                    => LogEvent(
                           OnDNSRequestReceived,
                           loggingDelegate => loggingDelegate.Invoke(
                               timestamp,
                               this,
                               "HTTPS Unicast",
                               request,
                               cancellationToken
                           ),
                           nameof(OnDNSRequestReceived)
                       );

                dohServer.OnDoHResponseSent += (timestamp, server, response, cancellationToken)
                    => LogEvent(
                           OnDNSResponseSent,
                           loggingDelegate => loggingDelegate.Invoke(
                               timestamp,
                               this,
                               "HTTPS Unicast",
                               response,
                               cancellationToken
                           ),
                           nameof(OnDNSResponseSent)
                       );

                httpsUnicastListener = dohServer;

                await dohServer.Start().ConfigureAwait(false);

                var localSocket = new IPSocket(
                                      dohServer.IPAddress,
                                      dohServer.TCPPort
                                  );

                ActiveHTTPSUnicastSocket = localSocket;

                await LogEvent(
                          OnDNSHTTPSUnicastListenerStarted,
                          async loggingDelegate => await loggingDelegate.Invoke(
                              Timestamp.Now,
                              this,
                              localSocket,
                              dohServer.DNSQueryPath,
                              CancellationToken
                          ).ConfigureAwait(false),
                          nameof(OnDNSHTTPSUnicastListenerStarted)
                      ).ConfigureAwait(false);

            }
            catch (Exception e)
            {
                logger.LogError(e, "Error starting HTTPS listener");
            }

        }

        #endregion

        #region (private) StartHTTP2UnicastAsync  (CancellationToken token)

        /// <summary>
        /// Bring up the RFC 8484 listener again, this time over the version §5.2
        /// recommends.
        /// </summary>
        /// <remarks>
        /// The same resource, the same pipeline and the same zone as the HTTP/1.1
        /// listener beside it — only the framing differs, which is exactly what
        /// §5.2 is about: "Earlier versions of HTTP are capable of conveying the
        /// semantic requirements of DoH but may result in very poor performance."
        /// </remarks>
        private async Task StartHTTP2UnicastAsync(CancellationToken CancellationToken)
        {

            try
            {

                var doh2Server = new DNSOverHTTP2Server(
                                     DNSServerOptions:  Options,
                                     IPAddress:         Options.HTTP2UnicastSocket.IPAddress,
                                     TCPPort:           Options.HTTP2UnicastSocket.Port,
                                     DNSQueryPath:      Options.HTTPSPath,
                                     Pipeline:          pipeline,
                                     LoggerFactory:     loggerFactory
                                 );

                doh2Server.OnDoHQueryReceived += (timestamp, server, request, cancellationToken)
                    => LogEvent(
                           OnDNSRequestReceived,
                           loggingDelegate => loggingDelegate.Invoke(
                               timestamp,
                               this,
                               "HTTP/2 Unicast",
                               request,
                               cancellationToken
                           ),
                           nameof(OnDNSRequestReceived)
                       );

                doh2Server.OnDoHResponseSent += (timestamp, server, response, cancellationToken)
                    => LogEvent(
                           OnDNSResponseSent,
                           loggingDelegate => loggingDelegate.Invoke(
                               timestamp,
                               this,
                               "HTTP/2 Unicast",
                               response,
                               cancellationToken
                           ),
                           nameof(OnDNSResponseSent)
                       );

                http2UnicastListener = doh2Server;

                await doh2Server.Start().ConfigureAwait(false);

                var localSocket = new IPSocket(
                                      doh2Server.IPAddress,
                                      doh2Server.TCPPort
                                  );

                ActiveHTTP2UnicastSocket = localSocket;

                await LogEvent(
                          OnDNSHTTP2UnicastListenerStarted,
                          async loggingDelegate => await loggingDelegate.Invoke(
                              Timestamp.Now,
                              this,
                              localSocket,
                              doh2Server.DNSQueryPath,
                              CancellationToken
                          ).ConfigureAwait(false),
                          nameof(OnDNSHTTP2UnicastListenerStarted)
                      ).ConfigureAwait(false);

            }
            catch (Exception e)
            {
                logger.LogError(e, "Error starting HTTP/2 listener");
            }

        }

        #endregion


        #region Start()

        public async Task Start()
        {

            if (IsRunning)
                return;

            if (Options.EnableTLSUnicast && Options.TLSServerCertificate is null)
                throw new InvalidOperationException("A TLS server certificate is required for the DNS TLS listener.");

            // RFC 8484 §5: "This protocol MUST be used with the https URI scheme."
            // A DNSOverHTTPSServer started on its own may run in cleartext, for a
            // TLS-terminating proxy or a test; a listener this server calls HTTPS
            // may not.
            if (Options.EnableHTTPSUnicast && (Options.DoHServerCertificate ?? Options.TLSServerCertificate) is null)
                throw new InvalidOperationException("A TLS server certificate is required for the DNS HTTPS listener.");

            if (Options.EnableHTTP2Unicast && (Options.DoHServerCertificate ?? Options.TLSServerCertificate) is null)
                throw new InvalidOperationException("A TLS server certificate is required for the DNS HTTP/2 listener.");

            // Both DoH listeners default to 443, and two listeners cannot have it.
            // ALPN is what lets one port carry both versions, and this server
            // cannot do that yet — so say which port the second one should take
            // rather than letting the bind fail somewhere inside a listener task.
            if (Options.EnableHTTPSUnicast &&
                Options.EnableHTTP2Unicast &&
                Options.HTTPSUnicastSocket.Port == Options.HTTP2UnicastSocket.Port &&
                Options.HTTPSUnicastSocket.Port != IPPort.Zero)
            {
                throw new InvalidOperationException(
                          $"The HTTP/1.1 and HTTP/2 DoH listeners cannot share port {Options.HTTPSUnicastSocket.Port}. " +
                           "Give HTTP2UnicastSocket a port of its own, or enable only one of them."
                      );
            }

            // RFC 8490 §6.5.2: "The keepalive interval MUST NOT be less than ten
            // seconds". The inactivity timeout may be anything, zero included.
            if (Options.DSOKeepaliveInterval != Timeout.InfiniteTimeSpan &&
                Options.DSOKeepaliveInterval <  DSOKeepaliveTLV.MinimumKeepaliveInterval)
            {
                throw new InvalidOperationException($"The DSO keepalive interval must be {DSOKeepaliveTLV.MinimumKeepaliveInterval.TotalSeconds} seconds at least (RFC 8490 §6.5.2), not {Options.DSOKeepaliveInterval}.");
            }

            if (Options.DSOInactivityTimeout != Timeout.InfiniteTimeSpan &&
                Options.DSOInactivityTimeout <  TimeSpan.Zero)
            {
                throw new InvalidOperationException($"The DSO inactivity timeout cannot be negative, but is {Options.DSOInactivityTimeout}.");
            }

            if (Options.DSORetryDelayOnStop < TimeSpan.Zero ||
                Options.DSOStopGracePeriod  < TimeSpan.Zero)
            {
                throw new InvalidOperationException("Neither the DSO retry delay nor the grace period of a stop can be negative.");
            }

            cancellationTokenSource = new CancellationTokenSource();
            listenerTasks.Clear();

            if (Options.EnableUDPUnicast)
                listenerTasks.Add(ListenUDPUnicastAsync(cancellationTokenSource.Token));

            if (Options.EnableUDPMulticast)
                listenerTasks.Add(ListenUDPMulticastAsync(cancellationTokenSource.Token));

            if (Options.EnableTCPUnicast)
                listenerTasks.Add(ListenTCPUnicastAsync(cancellationTokenSource.Token));

            if (Options.EnableTLSUnicast)
                listenerTasks.Add(ListenTLSUnicastAsync(cancellationTokenSource.Token));

            // Awaited rather than added to listenerTasks: this one *returns* once
            // the listener is up, where the other four only return once it is
            // down. Awaiting it also means the caller has a bound port to talk to
            // by the time Start() comes back.
            if (Options.EnableHTTPSUnicast)
                await StartHTTPSUnicastAsync(cancellationTokenSource.Token).ConfigureAwait(false);

            if (Options.EnableHTTP2Unicast)
                await StartHTTP2UnicastAsync(cancellationTokenSource.Token).ConfigureAwait(false);

            await LogEvent(
                      OnDNSServerStarted,
                      async loggingDelegate => await loggingDelegate.Invoke(
                          Timestamp.Now,
                          this,
                          cancellationTokenSource?.Token ?? CancellationToken.None
                      ).ConfigureAwait(false),
                      nameof(OnDNSServerStarted)
                  ).ConfigureAwait(false);

        }

        #endregion

        #region Stop()

        public async Task Stop()
        {

            var cancellationTokenSource = this.cancellationTokenSource;
            if (cancellationTokenSource is null)
                return;

            await LogEvent(
                      OnDNSServerStopped,
                      async loggingDelegate => await loggingDelegate.Invoke(
                          Timestamp.Now,
                          this,
                          cancellationTokenSource.Token
                      ).ConfigureAwait(false),
                      nameof(OnDNSServerStopped)
                  ).ConfigureAwait(false);

            await EndDSOSessionsAsync().ConfigureAwait(false);

            cancellationTokenSource?.Cancel();

            // What was bound here is closed; what was handed over is only no
            // longer read - its loop ends with the token -, and stays open for
            // the next Start().
            foreach (var listener in udpUnicastListeners)
                if (!Options.InheritedUDPUnicastSockets.Contains(listener.Client))
                    listener.Dispose();

            udpMulticastListener?.Dispose();

            foreach (var listener in tcpUnicastListeners)
                if (!Options.InheritedTCPUnicastSockets.Contains(listener))
                    listener.Dispose();

            tlsUnicastListener?.  Stop();

            // Disposed of rather than only stopped: both are let go of below,
            // and Start() makes new ones. A stopped TCP server runs its timers
            // on, and they kept every listener of every start alive.
            if (httpsUnicastListener is not null)
            {
                try
                {
                    await httpsUnicastListener.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception e)
                {
                    logger.LogError(e, "Error stopping HTTPS listener");
                }
            }

            if (http2UnicastListener is not null)
            {
                try
                {
                    await http2UnicastListener.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception e)
                {
                    logger.LogError(e, "Error stopping HTTP/2 listener");
                }
            }

            try
            {
                await Task.WhenAll(listenerTasks).
                           ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            { }
            catch (ObjectDisposedException)
            { }
            finally
            {
                udpUnicastListener        = null;
                udpMulticastListener      = null;
                tcpUnicastListener        = null;
                tlsUnicastListener        = null;
                httpsUnicastListener      = null;
                http2UnicastListener      = null;
                ActiveUDPUnicastSocket    = null;
                ActiveUDPMulticastSocket  = null;
                ActiveTCPUnicastSocket    = null;
                ActiveTLSUnicastSocket    = null;
                ActiveHTTPSUnicastSocket  = null;
                ActiveHTTP2UnicastSocket  = null;
                listenerTasks.Clear();

                // Or a second Start() would find the listeners of the first
                // still in the lists, beside its own.
                udpUnicastListeners.Clear();
                tcpUnicastListeners.Clear();

                cancellationTokenSource?.Dispose();
                this.cancellationTokenSource = null;
            }

        }

        #endregion



        #region EndDSOSessionsAsync()

        /// <summary>
        /// Before the connections go: send every established DSO session a Retry
        /// Delay - RCODE NOERROR, "a routine shutdown or restart" (RFC 8490
        /// §7.2.1) - and give their clients <see cref="DNSServerOptions.DSOStopGracePeriod"/>
        /// to close them gracefully (§6.6.1). One that does not is aborted.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Waits only when there are DSO sessions: a server whose clients never
        /// established one stops as fast as before.
        /// </para>
        /// <para>
        /// <see cref="Stop"/> does it. A server that serves SSH channels alone, and
        /// is never started, calls it when it is replaced by another one: its
        /// clients open their channel again, and subscribe at the new one, rather
        /// than keep subscriptions that nobody serves any more.
        /// </para>
        /// </remarks>
        public async Task EndDSOSessionsAsync()
        {

            var dsoSessions = streamSessions.Keys.Where(session => session.IsEstablished).ToArray();

            if (dsoSessions.Length == 0)
                return;

            // What goes wrong with one connection is that connection's, and does
            // not keep Stop from stopping the listeners after it.
            await Task.WhenAll(
                      dsoSessions.Select(async session => {
                          try
                          {
                              await session.SendRetryDelayAsync(
                                        Options.DSORetryDelayOnStop,
                                        DNSResponseCodes.NoError
                                    ).ConfigureAwait(false);
                          }
                          catch (Exception e)
                          {
                              logger.LogWarning(e, "Could not send a Retry Delay while stopping");
                          }
                      })
                  ).ConfigureAwait(false);

            await Task.WhenAny(
                      Task.WhenAll(dsoSessions.Select(session => session.Ended)),
                      Task.Delay(Options.DSOStopGracePeriod)
                  ).ConfigureAwait(false);

            // The watchdog of each would abort it at about this time as well. Said
            // here, before the server's token ends the rest, so that a client that
            // stayed sees an abort and not a graceful close (§6.6.1: "SHOULD
            // forcibly abort").
            foreach (var session in dsoSessions)
                if (!session.Ended.IsCompleted)
                    session.Abort("the client did not close the connection after a Retry Delay (RFC 8490 §6.6.1)");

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

            logger.LogError(
                "{Module}.{Caller}: {ErrorResponse}",
                Module,
                Caller,
                ErrorResponse
            );

            return Task.CompletedTask;

        }

        #endregion

        #region (virtual)   HandleErrors (Module, Caller, ExceptionOccurred)

        public virtual Task HandleErrors(String     Module,
                                         String     Caller,
                                         Exception  ExceptionOccurred)
        {

            logger.LogError(
                ExceptionOccurred,
                "{Module}.{Caller}",
                Module,
                Caller
            );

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

            => $"{nameof(DNSServer)}: UDP/UC:{Options.UDPUnicastSocket}, UDP/MC:{Options.UDPMulticastSocket}, TCP:{Options.TCPUnicastSocket}, TLS:{Options.TLSUnicastSocket}";

        #endregion


    }

}
