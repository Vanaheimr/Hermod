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
using System.Security.Cryptography.X509Certificates;

using Microsoft.Extensions.Logging;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.Channels;
using org.GraphDefined.Vanaheimr.Hermod.Messaging;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH
{

    #region SshChannelShape

    /// <summary>
    /// Which SSH connection a channel of a channel session goes on (white paper "EVQI Transport",
    /// section 4.9) - chosen per channel.
    /// </summary>
    public enum SshChannelShape
    {

        /// <summary>
        /// The connection of its login, shared by every channel of that login: one key exchange and one
        /// authentication - and a lost connection takes all of them with it, as with HTTP/2.
        /// </summary>
        Shared,

        /// <summary>
        /// A connection of its own, as with HTTP/1.x: nothing another channel loses disturbs it.
        /// </summary>
        OwnConnection

    }

    #endregion

    #region SshChannelBindingOptions

    /// <summary>
    /// Where and how the channels of a channel session go over SSH.
    /// </summary>
    public sealed record SshChannelBindingOptions
    {

        /// <summary>
        /// The server's host name or address.
        /// </summary>
        public required String                                  Host               { get; init; }

        /// <summary>
        /// The server's SSH port.
        /// </summary>
        public IPPort                                           Port               { get; init; } = IPPort.SSH;

        /// <summary>
        /// The SSH login of a channel's role (<see cref="ChannelOptions.Role"/>): null for the
        /// session's own. Every role has its connection to share; a privileged channel needs a login of
        /// its own anyway (white paper "EVQI Transport", section 0, decision 3).
        /// </summary>
        public required Func<String?, SSHClientOptions>         Login              { get; init; }

        /// <summary>
        /// The subsystem. Default: "ocpp@open.charging.cloud".
        /// </summary>
        public String                                           Subsystem          { get; init; } = "ocpp@open.charging.cloud";

        /// <summary>
        /// The subprotocols the control channel offers, by preference. Every further channel offers
        /// the one the control channel agreed on (white paper "EVQI Transport", section 4.6).
        /// </summary>
        public IReadOnlyList<String>                            Subprotocols       { get; init; } = [];

        /// <summary>
        /// Which connection a channel goes on. Default: a realtime or privileged channel on one of its
        /// own, every other on the connection of its login - see <see cref="DefaultShapeOf"/>.
        /// </summary>
        public Func<ChannelOptions, SshChannelShape>            ShapeOf            { get; init; } = DefaultShapeOf;

        /// <summary>
        /// What every HELLO says besides, e.g. a "networkingNodeId".
        /// </summary>
        public JObject?                                         HelloProperties    { get; init; }

        /// <summary>
        /// How long a channel waits for its WELCOME.
        /// </summary>
        public TimeSpan                                         WelcomeTimeout     { get; init; } = TimeSpan.FromSeconds(10);

        /// <summary>
        /// How often a channel PINGs the other end, to tell that it still reads: null for never.
        /// </summary>
        public TimeSpan?                                        PingEvery          { get; init; }

        /// <summary>
        /// How long closing a channel waits for another end that takes nothing more.
        /// </summary>
        public TimeSpan                                         CloseTimeout       { get; init; } = SshMessageConnection.DefaultCloseTimeout;

        /// <summary>
        /// Where the channels' message clients log.
        /// </summary>
        public ILogger?                                         Logger             { get; init; }


        /// <summary>
        /// A realtime or privileged channel on a connection of its own, every other on the connection of
        /// its login.
        /// </summary>
        /// <remarks>
        /// A privileged channel needs a login of its own anyway. A realtime channel on the shared
        /// connection waits behind whatever a bulk channel has in the connection's buffers, and behind
        /// every lost segment of it: at 1 % loss, 569 ms against 34 ms on a connection of its own
        /// (white paper "EVQI Transport", section 4.9; SshChannelShapeLatencyTests). The control and
        /// the bulk channels share the connection of their login: one key exchange and one
        /// authentication for both.
        /// </remarks>
        /// <param name="Options">The channel.</param>
        public static SshChannelShape DefaultShapeOf(ChannelOptions Options)

            => Options.Class is ChannelClass.Realtime or ChannelClass.Privileged
                   ? SshChannelShape.OwnConnection
                   : SshChannelShape.Shared;

    }

    #endregion

    #region SshChannelBinding

    /// <summary>
    /// The SSH binding of a channel session (white paper "EVQI Transport", section 4.9): every channel
    /// is an <see cref="SshMessageClient"/> of the subsystem - on the connection its login shares with
    /// the other channels of that login, or on one of its own, as <see cref="SshChannelBindingOptions.ShapeOf"/>
    /// says. A further channel's HELLO carries "evqiChannel", "evqiSession" and, where privileged,
    /// "evqiTicket" (<see cref="SshChannelHello"/>).
    /// </summary>
    /// <remarks>
    /// A channel does not reconnect by itself: the session opens its control channel again, and the
    /// application - or the policy of its class - every other.
    /// </remarks>
    public sealed class SshChannelBinding : IChannelBinding, IAsyncDisposable
    {

        #region Data

        private readonly ConcurrentDictionary<String, SshSharedConnection>  shared  = new (StringComparer.Ordinal);
        private volatile String?                                            agreedSubprotocol;
        private          Int32                                              disposed;

        #endregion

        #region Properties

        /// <summary>
        /// Where and how the channels go.
        /// </summary>
        public SshChannelBindingOptions  Options    { get; }

        /// <inheritdoc/>
        public TransportBinding          Binding
            => TransportBinding.SSH;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// The SSH binding of the given options.
        /// </summary>
        /// <param name="Options">Where and how the channels go.</param>
        public SshChannelBinding(SshChannelBindingOptions Options)
        {

            ArgumentNullException.ThrowIfNull(Options);
            ArgumentNullException.ThrowIfNull(Options.Login);

            this.Options = Options;

        }

        #endregion


        #region SharedConnectionOf(Role)

        /// <summary>
        /// The connection the channels of the given role share: made when the first of them is opened,
        /// and again after it was lost.
        /// </summary>
        /// <param name="Role">The role; null for the session's own.</param>
        public SshSharedConnection SharedConnectionOf(String? Role)
        {

            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);

            return shared.GetOrAdd(Role ?? "",
                                   _ => new SshSharedConnection(Options.Host, Options.Port, Options.Login(Role)));

        }

        #endregion

        #region OpenAsync(Opening, CancellationToken = default)

        /// <inheritdoc/>
        /// <exception cref="ChannelRefusedException">
        /// The server answered REFUSED - final where it gave no retryAfter - or took none of the login's
        /// credentials, which is final.
        /// </exception>
        public async Task<IChannelTransport> OpenAsync(ChannelOpening     Opening,
                                                       CancellationToken  CancellationToken   = default)
        {

            ArgumentNullException.ThrowIfNull(Opening);
            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);

            var shape         = Options.ShapeOf(Opening.Options);
            var role          = Opening.Options.Role;
            var viaShared     = shape == SshChannelShape.Shared
                                    ? SharedConnectionOf(role)
                                    : null;

            // A further channel speaks what the control channel agreed on.
            var subprotocols  = !Opening.IsControl && agreedSubprotocol is String agreed
                                    ? [ agreed ]
                                    : Options.Subprotocols;

            var client        = new SshMessageClient(new SshMessageClientOptions {
                                    Host             = Options.Host,
                                    Port             = Options.Port,
                                    Ssh              = viaShared is null ? Options.Login(role) : null,
                                    Connection       = viaShared is null ? null : viaShared.GetAsync,
                                    Subsystem        = Options.Subsystem,
                                    Subprotocols     = subprotocols,
                                    HelloProperties  = SshChannelHello.For(Opening)?.AddTo(Options.HelloProperties) ?? Options.HelloProperties,
                                    WelcomeTimeout   = Options.WelcomeTimeout,
                                    PingEvery        = Options.PingEvery,
                                    CloseTimeout     = Options.CloseTimeout
                                }) {
                                    Logger           = Options.Logger
                                };

            var transport     = new SshChannelTransport(client, Opening, shape);

            try
            {

                var connection = await client.ConnectAsync(CancellationToken).ConfigureAwait(false);

                transport.Connected(connection, client.Ssh);

                if (Opening.IsControl)
                    agreedSubprotocol = connection.Subprotocol;

                return transport;

            }
            catch (SshMessageRefusedException refused)
            {
                await transport.DisposeAsync().ConfigureAwait(false);
                throw new ChannelRefusedException(refused.Message, refused.RetryAfter, Final: refused.RetryAfter is null, refused.Code, refused);
            }
            catch (SshAuthenticationException unauthenticated)
            {
                await transport.DisposeAsync().ConfigureAwait(false);
                throw new ChannelRefusedException(unauthenticated.Message, Final: true, Code: "authentication", InnerException: unauthenticated);
            }
            catch
            {
                await transport.DisposeAsync().ConfigureAwait(false);
                throw;
            }

        }

        #endregion

        #region DisposeAsync()

        /// <summary>
        /// Close the shared connections, and every channel on them.
        /// </summary>
        public async ValueTask DisposeAsync()
        {

            if (Interlocked.Exchange(ref disposed, 1) != 0)
                return;

            foreach (var connection in shared.Values)
                await connection.DisposeAsync().ConfigureAwait(false);

            shared.Clear();

        }

        #endregion

    }

    #endregion


    #region SshChannelSecurity

    /// <summary>
    /// Who is at either end of a channel over SSH: the server proven by its host key or SSH host
    /// certificate - so there is no X.509 certificate - and this end by its login.
    /// </summary>
    /// <param name="LocalRole">The role this end signed in for.</param>
    /// <param name="ServerHostKey">The server's host key, as it showed it.</param>
    /// <param name="Exporter">The keying material exporter of the connection (white paper "SSH Keying Material Exporter").</param>
    public sealed class SshChannelSecurity(String?        LocalRole,
                                           Byte[]?        ServerHostKey,
                                           SshExporter?   Exporter) : IChannelSecurity
    {

        /// <inheritdoc/>
        public String?            LocalRole          { get; } = LocalRole;

        /// <summary>
        /// Which role an SSH login or user certificate carries is open (white paper "EVQI Transport",
        /// section 15): null.
        /// </summary>
        public String?            PeerRole           => null;

        /// <summary>
        /// Always null: over SSH the server is proven by <see cref="ServerHostKey"/>.
        /// </summary>
        public X509Certificate2?  PeerCertificate    => null;

        /// <summary>
        /// The server's host key, as it showed it.
        /// </summary>
        public Byte[]?            ServerHostKey      { get; } = ServerHostKey;

        /// <summary>
        /// The keying material exporter of the connection the channel is on. Its exports take a nonce
        /// that keeps each apart from every other of the connection, which a label and a length alone
        /// do not give: use it, rather than <see cref="ExportKeyingMaterial"/>.
        /// </summary>
        public SshExporter?       Exporter           { get; } = Exporter;

        /// <summary>
        /// Null: an SSH export needs a nonce as well - see <see cref="Exporter"/>.
        /// </summary>
        public Byte[]?            ExportKeyingMaterial(String  Label,
                                                       Int32   Length)
            => null;

    }

    #endregion

    #region (internal) SshChannelTransport

    /// <summary>
    /// One channel over SSH: a message client of the subsystem, as a channel session's transport.
    /// </summary>
    internal sealed class SshChannelTransport : IChannelTransport
    {

        #region Data

        /// <summary>
        /// How long a channel that ended without a CLOSE waits to see whether its connection went with it.
        /// </summary>
        private static readonly TimeSpan  ConnectionGraceTime = TimeSpan.FromMilliseconds(500);

        private readonly SshMessageClient                                     client;
        private readonly ChannelOpening                                       opening;
        private readonly System.Threading.Channels.Channel<ChannelMessage>   inbox       = System.Threading.Channels.Channel.CreateUnbounded<ChannelMessage>(new () { SingleReader = false, SingleWriter = true });
        private readonly TaskCompletionSource<ChannelCloseInfo>              completion  = new (TaskCreationOptions.RunContinuationsAsynchronously);
        private          SshMessageConnection?                               connection;
        private          SSHClient?                                          ssh;
        private          IChannelSecurity                                    security    = ChannelSecurity.None;
        private          Int32                                               disposed;

        #endregion

        #region Properties

        public SshChannelShape         Shape             { get; }
        public TransportBinding        Binding           => TransportBinding.SSH;
        public String                  SubProtocol       => connection?.Subprotocol ?? "";
        public String                  Representation    => opening.Options.Representation;
        public IChannelSecurity        Security          => security;
        public Task<ChannelCloseInfo>  Completion        => completion.Task;

        #endregion

        #region Constructor(s)

        public SshChannelTransport(SshMessageClient  Client,
                                   ChannelOpening    Opening,
                                   SshChannelShape   Shape)
        {

            this.client   = Client;
            this.opening  = Opening;
            this.Shape    = Shape;

            // Before the WELCOME, so that nothing that follows it is missed.
            client.OnTextMessageReceived   += (timestamp, sender, connection, text,  cancellationToken) => Deliver(ChannelMessage.FromText  (text));
            client.OnBinaryMessageReceived += (timestamp, sender, connection, bytes, cancellationToken) => Deliver(ChannelMessage.FromBinary(bytes));
            client.OnConnectionClosed      += (timestamp, sender, connection, close, cancellationToken) => Ended(close);

        }

        #endregion


        #region (internal) Connected(Connection, Ssh)

        internal void Connected(SshMessageConnection  Connection,
                                SSHClient?            Ssh)
        {

            this.connection  = Connection;
            this.ssh         = Ssh;
            this.security    = new SshChannelSecurity(opening.Options.Role, Connection.ServerHostKey, Ssh?.Exporter);

        }

        #endregion


        #region UpdatePriorityAsync(Priority, CancellationToken = default)

        /// <summary>
        /// Nothing to do: over SSH, the channel multiplexer sends in the order it is given.
        /// </summary>
        public Task UpdatePriorityAsync(ChannelPriority    Priority,
                                        CancellationToken  CancellationToken   = default)

            => Task.CompletedTask;

        #endregion

        #region SendTextAsync  (Text, CancellationToken = default)

        public async Task SendTextAsync(String             Text,
                                        CancellationToken  CancellationToken   = default)
        {

            var status = await Connection().SendTextMessage(Text, CancellationToken).ConfigureAwait(false);

            if (status != SentStatus.Success)
                throw new InvalidOperationException($"The text message was not sent on the channel '{opening.Options.Name}': {status}.");

        }

        #endregion

        #region SendBinaryAsync(Data, CancellationToken = default)

        public async Task SendBinaryAsync(ReadOnlyMemory<Byte>  Data,
                                          CancellationToken     CancellationToken   = default)
        {

            var status = await Connection().SendBinaryMessage(Data.ToArray(), CancellationToken).ConfigureAwait(false);

            if (status != SentStatus.Success)
                throw new InvalidOperationException($"The binary message was not sent on the channel '{opening.Options.Name}': {status}.");

        }

        #endregion

        #region ReceiveAsync(CancellationToken = default)

        public async Task<ChannelMessage?> ReceiveAsync(CancellationToken CancellationToken = default)
        {

            while (await inbox.Reader.WaitToReadAsync(CancellationToken).ConfigureAwait(false))
                if (inbox.Reader.TryRead(out var message))
                    return message;

            return null;

        }

        #endregion

        #region CloseAsync(Code, Reason, CancellationToken = default)

        public async Task CloseAsync(UInt16             Code,
                                     String             Reason,
                                     CancellationToken  CancellationToken   = default)
        {

            completion.TrySetResult(new ChannelCloseInfo(Code, Reason, ChannelCloseScope.Channel, ClosedByPeer: false));

            await client.Close((MessageCloseCode) Code, Reason).ConfigureAwait(false);

            inbox.Writer.TryComplete();

        }

        #endregion

        #region DisposeAsync()

        public async ValueTask DisposeAsync()
        {

            if (Interlocked.Exchange(ref disposed, 1) != 0)
                return;

            completion.TrySetResult(new ChannelCloseInfo((UInt16) MessageCloseCode.GoingAway, "Disposed.", ChannelCloseScope.Channel, ClosedByPeer: false));

            await client.DisposeAsync().ConfigureAwait(false);

            inbox.Writer.TryComplete();

        }

        #endregion


        #region (private) Connection()

        private SshMessageConnection Connection()

            => connection is SshMessageConnection connected && !completion.Task.IsCompleted
                   ? connected
                   : throw new InvalidOperationException($"The channel '{opening.Options.Name}' is closed.");

        #endregion

        #region (private) Deliver(Message)

        private Task Deliver(ChannelMessage Message)
        {
            inbox.Writer.TryWrite(Message);
            return Task.CompletedTask;
        }

        #endregion

        #region (private) Ended(Close)

        /// <summary>
        /// The message connection ended: with a CLOSE, the channel alone; without one, the channel - or
        /// the SSH connection, and every channel of it.
        /// </summary>
        private async Task Ended(SshMessageCloseInfo Close)
        {

            var scope = ChannelCloseScope.Channel;

            if (Close.Code is null && ssh is SSHClient connectedOver)
            {

                // The channel's end and its connection's are told apart by a moment.
                await Task.WhenAny(connectedOver.Closed, Task.Delay(ConnectionGraceTime)).ConfigureAwait(false);

                if (connectedOver.Closed.IsCompleted)
                    scope = ChannelCloseScope.Connection;

            }

            // A lost connection is never this end's doing, whoever noticed first.
            completion.TrySetResult(new ChannelCloseInfo((UInt16) (Close.Code ?? (MessageCloseCode) 1006),
                                                         Close.Reason,
                                                         scope,
                                                         Close.ByPeer || scope == ChannelCloseScope.Connection));

            inbox.Writer.TryComplete();

        }

        #endregion

    }

    #endregion

}
