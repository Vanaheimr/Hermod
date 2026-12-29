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
using System.Net.Sockets;
using System.Runtime.CompilerServices;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH
{

    using IPAddress = System.Net.IPAddress;

    /// <summary>
    /// Remote (<c>ssh -R</c>) port forwarding over the connection multiplexer — the feature that needs true
    /// channel multiplexing (a listener plus one <c>forwarded-tcpip</c> channel per accepted connection, all
    /// concurrent with the rest of the session). The client asks the server to listen with a
    /// <c>tcpip-forward</c> global request and relays each resulting channel to a local target; the server
    /// (gated by a <see cref="ForwardingPolicy"/>) listens and opens a <c>forwarded-tcpip</c> channel back per
    /// inbound connection.
    /// </summary>
    public static class SshRemoteForwarding
    {

        #region ServeRemoteForwards(Mux, Policy, CancellationToken)

        /// <summary>
        /// Wire the server side: answer <c>tcpip-forward</c> requests (gated by <paramref name="Policy"/>) by
        /// binding a TCP listener and opening a <c>forwarded-tcpip</c> channel back to the client per inbound
        /// connection, relaying the bytes, and <c>cancel-tcpip-forward</c> by closing that listener again.
        /// Wiring is synchronous; the listeners run in the background until they are cancelled or
        /// <paramref name="CancellationToken"/> ends the connection.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The bind address is taken the way OpenSSH clients send it, not only as an IP literal: a plain
        /// <c>ssh -R 8080:host:80</c> asks for <c>"localhost"</c>, which binds the IPv4 and IPv6 loopback
        /// addresses, and <c>""</c> or <c>"*"</c> ask for every address (RFC 4254 §7.1), which the policy
        /// then has to permit as the wildcard address. Any other name is refused rather than resolved:
        /// what a name points to is not the client's to decide on the server.
        /// </para>
        /// <para>
        /// Port 0 asks the server to choose. The reply carries the port it bound (RFC 4254 §7.1), and every
        /// <c>forwarded-tcpip</c> channel names that port together with the address exactly as the client
        /// spelled it — OpenSSH accepts only channels that match a forward it asked for.
        /// </para>
        /// <para>
        /// Installed as the multiplexer's <see cref="SshChannelMultiplexer.GlobalRequestResponder"/>, since
        /// the reply to port 0 carries data. Every other request is passed on to the responder that was
        /// installed before, so this composes with the host-key proofs in either order.
        /// </para>
        /// </remarks>
        public static void ServeRemoteForwards(SshChannelMultiplexer Mux, ForwardingPolicy Policy, CancellationToken CancellationToken = default)

            => ServeRemoteForwards(Mux,
                                   Policy,
                                   AuditSink:          null,
                                   Permitted:          true,
                                   CancellationToken:  CancellationToken);


        /// <summary>
        /// As above, and record what is listened on (<see cref="RemoteForwardOpenedEvent"/>), until when
        /// (<see cref="RemoteForwardClosedEvent"/>), and what was refused and why (<see cref="PolicyDeniedEvent"/>).
        /// </summary>
        /// <param name="Mux">The connection.</param>
        /// <param name="Policy">What may be listened on.</param>
        /// <param name="AuditSink">Where it is recorded. A forward it fails to record is refused.</param>
        /// <param name="Permitted">Whether the credential the client signed in with may forward at all.</param>
        /// <param name="CancellationToken">Ends every forward, as the connection ends.</param>
        public static void ServeRemoteForwards(SshChannelMultiplexer  Mux,
                                               ForwardingPolicy       Policy,
                                               ISshAuditSink?         AuditSink,
                                               Boolean                Permitted           = true,
                                               CancellationToken      CancellationToken   = default)
        {

            var forwards = new ConcurrentDictionary<(String Address, IPPort Port), RemoteForwardListener>();
            var previous = Mux.GlobalRequestResponder;

            // A connection that ends takes its listeners with it.
            CancellationToken.Register(() => {
                foreach (var forward in forwards.Keys)
                    _ = EndAsync(forwards, forward, AuditSink);
            });

            Mux.GlobalRequestResponder = info => info.Name switch {
                "tcpip-forward"         => ListenAsync(Mux, Policy, AuditSink, Permitted, forwards, info.Data, CancellationToken),
                "cancel-tcpip-forward"  => CancelAsync(forwards, AuditSink, info.Data),
                _                       => previous?.Invoke(info) ?? ValueTask.FromResult<SshGlobalRequestReply?>(null)
            };

        }

        #endregion

        #region (private) Listen / Cancel

        private static async ValueTask<SshGlobalRequestReply?> ListenAsync(SshChannelMultiplexer                                                       Mux,
                                                                           ForwardingPolicy                                                            Policy,
                                                                           ISshAuditSink?                                                              AuditSink,
                                                                           Boolean                                                                     Permitted,
                                                                           ConcurrentDictionary<(String Address, IPPort Port), RemoteForwardListener>  Forwards,
                                                                           Byte[]                                                                      Data,
                                                                           CancellationToken                                                           CancellationToken)
        {

            // The client is told no more than that it is refused (RFC 4254 §7.1 has no room for a reason);
            // the audit is.
            async ValueTask<SshGlobalRequestReply?> Refused(String Target, String Reason)
            {
                await SshAudit.RecordAsync(AuditSink, new PolicyDeniedEvent(DateTimeOffset.UtcNow, "tcpip-forward", Target, Reason), CancellationToken).ConfigureAwait(false);
                return SshGlobalRequestReply.Failed;
            }

            if (!TryReadAddressAndPort(Data, out var bindAddress, out var requestedPort))
                return await Refused("", "the request cannot be read").ConfigureAwait(false);

            var target = TargetOf(bindAddress, requestedPort);

            if (!Permitted)
                return await Refused(target, "no port forwarding for this credential").ConfigureAwait(false);

            if (Policy.TcpIpForward is null)
                return await Refused(target, "forwarding is off").ConfigureAwait(false);

            var addresses = BindAddresses(bindAddress);
            if (addresses.Count == 0)
                return await Refused(target, "not an address to listen on").ConfigureAwait(false);

            // A named port is checked before anything is bound; a chosen one can only be checked after.
            if (!requestedPort.IsZero && !addresses.All(address => Policy.TcpIpForward.Allows(address, requestedPort)))
                return await Refused(target, "not allowed by the forwarding policy").ConfigureAwait(false);

            // "localhost" and the wildcard are two addresses. Bind what can be bound, on one port: the first
            // listener decides the port when the client left it to us, the others follow it. One address
            // that cannot be bound (say, IPv6 switched off) does not void the rest, as with sshd.
            var listeners = new List<TcpListener>();
            var port      = requestedPort;
            var unbound   = SocketError.Success;

            foreach (var address in addresses)
            {

                var listener = new TcpListener(address, port.ToInt32());

                try
                {
                    listener.Start();
                }
                catch (SocketException exception)
                {
                    unbound = exception.SocketErrorCode;
                    continue;
                }

                listeners.Add(listener);

                if (port.IsZero)
                    port = IPPort.Parse(((System.Net.IPEndPoint) listener.LocalEndpoint).Port);

            }

            if (listeners.Count == 0)
                return await Refused(target, $"cannot be listened on: {unbound}").ConfigureAwait(false);

            target        = TargetOf(bindAddress, port);

            var bound     = listeners.Select(listener => (System.Net.IPEndPoint) listener.LocalEndpoint).ToArray();
            var forward   = new RemoteForwardListener(listeners, CancellationToken);

            if (!bound.All(endpoint => Policy.TcpIpForward.Allows(endpoint.Address, port)))
            {
                forward.StopAndDispose();
                return await Refused(target, "not allowed by the forwarding policy").ConfigureAwait(false);
            }

            // "localhost" of which one address was taken may be asked for again, once that one is free. Requests
            // are answered one after the other, so none can add it between here and below.
            if (Forwards.ContainsKey((bindAddress, port)))
            {
                forward.StopAndDispose();
                return await Refused(target, "forwarded already").ConfigureAwait(false);
            }

            // Recorded while nobody is let in yet: what cannot be recorded, or not before the connection
            // ends, is not listened on.
            var recorded  = false;

            try
            {
                recorded  = await SshAudit.GrantAsync(AuditSink,
                                                      new RemoteForwardOpenedEvent(DateTimeOffset.UtcNow, bindAddress, port, [.. bound.Select(IPSocket.FromIPEndPoint)]),
                                                      "tcpip-forward",
                                                      target,
                                                      CancellationToken).ConfigureAwait(false) is null;
            }
            finally
            {
                if (!recorded)
                    forward.StopAndDispose();
            }

            if (!recorded)
                return SshGlobalRequestReply.Failed;

            foreach (var listener in listeners)
                forward.Runs(AcceptLoopAsync(Mux, listener, bindAddress, port, forward.Token));

            Forwards[(bindAddress, port)] = forward;

            // The connection ended while this was under way, and what ends its forwards did not see this one.
            if (CancellationToken.IsCancellationRequested)
                await EndAsync(Forwards, (bindAddress, port), AuditSink).ConfigureAwait(false);

            if (!requestedPort.IsZero)
                return SshGlobalRequestReply.Ok;

            var abw = new ArrayBufferWriter<Byte>();
            new SshPacketWriter(abw).WriteUInt32(port.ToUInt16());
            return SshGlobalRequestReply.WithData(abw.WrittenSpan.ToArray());

        }

        /// <summary>
        /// End a forward and record that it ended - once, whoever comes first: the client that cancels it, or
        /// the end of the connection.
        /// </summary>
        private static async Task EndAsync(ConcurrentDictionary<(String Address, IPPort Port), RemoteForwardListener>  Forwards,
                                           (String Address, IPPort Port)                                               Forward,
                                           ISshAuditSink?                                                              AuditSink)
        {

            if (!Forwards.TryRemove(Forward, out var forward))
                return;

            forward.StopAndDispose();

            await SshAudit.RecordAsync(AuditSink, new RemoteForwardClosedEvent(DateTimeOffset.UtcNow, Forward.Address, Forward.Port)).ConfigureAwait(false);

        }

        private static async ValueTask<SshGlobalRequestReply?> CancelAsync(ConcurrentDictionary<(String Address, IPPort Port), RemoteForwardListener>  Forwards,
                                                                           ISshAuditSink?                                                              AuditSink,
                                                                           Byte[]                                                                      Data)
        {

            if (!TryReadAddressAndPort(Data, out var bindAddress, out var port) ||
                !Forwards.TryRemove((bindAddress, port), out var forward))
                return SshGlobalRequestReply.Failed;

            // The answer says the port is free again, and a client may ask for it at once. A listener
            // stopped while it waits for a connection lets go of its port only when that wait has ended:
            // on Linux, later, on another thread. So answer once the accept loops are over.
            forward.Stop();
            try
            {
                await forward.StoppedAsync(StopWait).ConfigureAwait(false);
            }
            finally
            {
                forward.Dispose();
            }

            await SshAudit.RecordAsync(AuditSink, new RemoteForwardClosedEvent(DateTimeOffset.UtcNow, bindAddress, port)).ConfigureAwait(false);

            return SshGlobalRequestReply.Ok;

        }

        /// <summary>
        /// How long a cancel waits for the listeners of a forward to let go of their port before it
        /// answers anyway.
        /// </summary>
        private static readonly TimeSpan StopWait = TimeSpan.FromSeconds(1);

        private static Boolean TryReadAddressAndPort(Byte[] Data, out String Address, out IPPort Port)
        {

            Address = "";
            Port    = IPPort.Zero;

            try
            {

                var reader = new SshPacketReader(Data);
                Address    = reader.ReadString();
                var port   = reader.ReadUInt32();

                if (port > UInt16.MaxValue)
                    return false;

                Port = IPPort.Parse((UInt16) port);
                return true;

            }
            catch (SshWireException)
            {
                return false;
            }

        }

        /// <summary>
        /// An address and a port for the audit log: the address as the client spelled it, "*" for all of them.
        /// </summary>
        private static String TargetOf(String BindAddress, IPPort Port)

            => BindAddress.Length == 0
                   ? $"*:{Port}"
                   : BindAddress.Contains(':')
                         ? $"[{BindAddress}]:{Port}"
                         : $"{BindAddress}:{Port}";

        private static IReadOnlyList<IPAddress> BindAddresses(String BindAddress)
        {

            if (BindAddress.Length == 0 || BindAddress == "*")
                return Socket.OSSupportsIPv6 ? [ IPAddress.Any, IPAddress.IPv6Any ] : [ IPAddress.Any ];

            if (String.Equals(BindAddress, "localhost", StringComparison.OrdinalIgnoreCase))
                return Socket.OSSupportsIPv6 ? [ IPAddress.Loopback, IPAddress.IPv6Loopback ] : [ IPAddress.Loopback ];

            return IPAddress.TryParse(BindAddress, out var address)
                       ? [ address ]
                       : [];

        }

        private static async Task AcceptLoopAsync(SshChannelMultiplexer Mux, TcpListener Listener, String BindAddress, IPPort Port, CancellationToken CancellationToken)
        {
            try
            {
                while (!CancellationToken.IsCancellationRequested)
                {
                    TcpClient socket;
                    try
                    {
                        socket = await Listener.AcceptTcpClientAsync(CancellationToken).ConfigureAwait(false);
                    }
                    catch (SocketException) when (!CancellationToken.IsCancellationRequested)
                    {
                        await Task.Delay(50, CancellationToken).ConfigureAwait(false);
                        continue;
                    }

                    SshTcp.ConfigureConnectedSocket(socket.Client);
                    // Do not pass CancellationToken to Task.Run so an accepted socket is always disposed.
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            var origin = (System.Net.IPEndPoint) socket.Client.RemoteEndPoint!;
                            var ch     = await Mux.OpenChannelAsync("forwarded-tcpip",
                                                                   ForwardedTcpIp(BindAddress, Port, origin.Address.ToString(), IPPort.Parse(origin.Port)),
                                                                   CancellationToken).ConfigureAwait(false);
                            await SshTcpRelay.RelayAsync(ch, socket.Client, CancellationToken).ConfigureAwait(false);
                        }
                        catch { socket.Dispose(); }
                    });
                }
            }
            catch { }
            finally { Listener.Stop(); }
        }

        #endregion

        #region RequestRemoteForwardAsync(Mux, BindHost, BindPort, LocalHost, LocalPort)

        private static readonly ConditionalWeakTable<SshChannelMultiplexer, ConcurrentDictionary<(String Address, IPPort Port), SshRemoteForward>> clientForwards = new ();

        /// <summary>
        /// Request the client side (<c>ssh -R</c>): ask the server to listen on <paramref name="BindHost"/>:
        /// <paramref name="BindPort"/> and relay every resulting <c>forwarded-tcpip</c> channel to
        /// <paramref name="LocalHost"/>:<paramref name="LocalPort"/>. Port 0 lets the server choose, and
        /// <see cref="SshRemoteForward.BoundPort"/> says which it chose. Cancelling or disposing the forward
        /// asks the server to stop listening (<c>cancel-tcpip-forward</c>).
        /// </summary>
        /// <remarks>
        /// Only a <c>forwarded-tcpip</c> channel that names a forward this connection asked for - its
        /// address exactly as asked for and its bound port - is accepted, as OpenSSH's client does: the
        /// server cannot reach a local target nobody forwarded to, and several forwards on one connection
        /// each get their own channels. Any other channel is left to the multiplexer's
        /// <see cref="SshChannelMultiplexer.ChannelAcceptor"/>.
        /// </remarks>
        /// <exception cref="SshForwardingException">The server refused, or did not say which port it chose.</exception>
        /// <param name="DNSClient">The DNS client <paramref name="LocalHost"/> is resolved with, where it is a host name; without one only an IP address or "localhost" is reached.</param>
        public static async ValueTask<SshRemoteForward> RequestRemoteForward(SshChannelMultiplexer  Mux,
                                                                             String                 BindHost,
                                                                             IPPort                 BindPort,
                                                                             String                 LocalHost,
                                                                             IPPort                 LocalPort,
                                                                             CancellationToken      CancellationToken   = default,
                                                                             DNS.IDNSClient?        DNSClient           = null)
        {

            var forwards = ClientForwards(Mux);

            // A named port is known before the server answers, and is taken before it is asked for: the
            // server may open a channel for it before its reply has been read here.
            SshRemoteForward? forward = null;

            if (!BindPort.IsZero)
            {
                forward = new SshRemoteForward(Mux, forwards, BindHost, BindPort, LocalHost, LocalPort, DNSClient);
                if (!forwards.TryAdd((BindHost, BindPort), forward))
                    throw new SshForwardingException($"This connection already forwards {BindHost}:{BindPort}.");
            }

            SshGlobalRequestReply reply;

            try
            {
                reply = await Mux.SendGlobalRequestWithReplyAsync("tcpip-forward", true, AddressAndPort(BindHost, BindPort), CancellationToken).ConfigureAwait(false);
            }
            catch
            {
                forward?.Forget();
                throw;
            }

            if (!reply.Success)
            {
                forward?.Forget();
                throw new SshForwardingException($"The server refused the remote forward on {BindHost}:{BindPort}.");
            }

            if (forward is not null)
                return forward;

            // Port 0: the reply says which port the server chose (RFC 4254 §7.1).
            var chosen = 0u;

            try
            {
                chosen = new SshPacketReader(reply.Data).ReadUInt32();
            }
            catch (SshWireException)
            { }

            if (chosen is 0 or > UInt16.MaxValue)
                throw new SshForwardingException($"The server accepted the remote forward on {BindHost}:0, but did not say which port it chose.");

            forward = new SshRemoteForward(Mux, forwards, BindHost, IPPort.Parse((UInt16) chosen), LocalHost, LocalPort, DNSClient);

            if (!forwards.TryAdd((BindHost, forward.BoundPort), forward))
                throw new SshForwardingException($"The server chose {BindHost}:{chosen}, which this connection already forwards.");

            return forward;

        }

        #endregion

        #region (private) ClientForwards(Mux)

        /// <summary>
        /// The forwards this connection asked for - and, once per connection, the responder that hands
        /// each of their channels to its relay.
        /// </summary>
        private static ConcurrentDictionary<(String Address, IPPort Port), SshRemoteForward> ClientForwards(SshChannelMultiplexer Mux)
        {
            lock (clientForwards)
            {

                if (clientForwards.TryGetValue(Mux, out var existing))
                    return existing;

                var forwards = new ConcurrentDictionary<(String Address, IPPort Port), SshRemoteForward>();
                var previous = Mux.ChannelResponder;

                Mux.ChannelResponder = info =>
                    info.ChannelType == "forwarded-tcpip"                               &&
                    TryReadAddressAndPort(info.TypeData, out var address, out var port) &&
                    forwards.TryGetValue((address, port), out var forward)
                        ? ValueTask.FromResult<Func<SshMuxChannel, Task>?>(channel => forward.RelayAsync(channel))
                        : previous?.Invoke(info) ?? ValueTask.FromResult<Func<SshMuxChannel, Task>?>(null);

                clientForwards.Add(Mux, forwards);
                return forwards;

            }
        }

        #endregion

        #region (internal) ConnectAndRelayAsync(Channel, LocalHost, LocalPort, CancellationToken)

        /// <summary>
        /// Connect to the local target of a remote forward and relay one forwarded channel to it.
        /// </summary>
        internal static async Task ConnectAndRelayAsync(SshMuxChannel Channel, String LocalHost, IPPort LocalPort, DNS.IDNSClient? DNSClient, CancellationToken CancellationToken)
        {

            // Resolved as every host is here: never by the operating system.
            IReadOnlyList<IPAddress> addresses;

            try
            {
                addresses = await SshTcp.ResolveAsync(LocalHost, DNSClient, CancellationToken).ConfigureAwait(false);
            }
            catch
            {
                await Channel.CloseAsync(CancellationToken).ConfigureAwait(false);
                throw;
            }

            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);

            try
            {
                await socket.ConnectAsync([.. addresses], LocalPort.ToUInt16(), CancellationToken).ConfigureAwait(false);
            }
            catch
            {
                socket.Dispose();
                throw;
            }

            await SshTcpRelay.RelayAsync(Channel, socket, CancellationToken).ConfigureAwait(false);

        }

        #endregion

        #region (internal) AddressAndPort(Address, Port)

        /// <summary>
        /// The body of <c>tcpip-forward</c> and <c>cancel-tcpip-forward</c>.
        /// </summary>
        internal static Byte[] AddressAndPort(String Address, IPPort Port)
        {
            var abw = new ArrayBufferWriter<Byte>(); var w = new SshPacketWriter(abw);
            w.WriteString(Address); w.WriteUInt32(Port.ToUInt16());
            return abw.WrittenSpan.ToArray();
        }

        #endregion


        #region (private) ForwardedTcpIp / RemoteForwardListener

        private static Byte[] ForwardedTcpIp(String ConnectedAddress, IPPort ConnectedPort, String OriginAddress, IPPort OriginPort)
        {
            var abw = new ArrayBufferWriter<Byte>(); var w = new SshPacketWriter(abw);
            w.WriteString(ConnectedAddress); w.WriteUInt32(ConnectedPort.ToUInt16());
            w.WriteString(OriginAddress);    w.WriteUInt32(OriginPort.   ToUInt16());
            return abw.WrittenSpan.ToArray();
        }

        private sealed class RemoteForwardListener : IDisposable
        {

            private readonly IReadOnlyList<TcpListener>  listeners;
            private readonly CancellationTokenSource     cts;
            private readonly List<Task>                  loops = [];
            private          Int32                       disposed;

            public RemoteForwardListener(IReadOnlyList<TcpListener> Listeners, CancellationToken Connection)
            {
                listeners = Listeners;
                cts       = CancellationTokenSource.CreateLinkedTokenSource(Connection);
            }

            public CancellationToken Token => cts.Token;

            /// <summary>
            /// Keep an accept loop of this forward, to wait for it when the forward is stopped.
            /// </summary>
            public void Runs(Task Loop)
            {
                lock (loops)
                    loops.Add(Loop);
            }

            /// <summary>
            /// Wait until every accept loop of this forward has ended and stopped its listener, so that
            /// the port is free, but no longer than the given time.
            /// </summary>
            public async ValueTask StoppedAsync(TimeSpan Timeout)
            {

                Task[] running;

                lock (loops)
                    running = [.. loops];

                try
                {
                    await Task.WhenAll(running).WaitAsync(Timeout).ConfigureAwait(false);
                }
                catch (TimeoutException)
                { }

            }

            public void Stop()
            {
                try { cts.Cancel(); } catch (ObjectDisposedException) { }
                foreach (var listener in listeners)
                    try { listener.Stop(); } catch { }
            }

            public void StopAndDispose()
            {
                Stop();
                Dispose();
            }

            public void Dispose()
            {
                if (Interlocked.Exchange(ref disposed, 1) == 0)
                    cts.Dispose();
            }

        }

        #endregion

    }

}
