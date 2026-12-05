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

using System.Security.Cryptography.X509Certificates;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Channels
{

    #region IChannelSecurity

    /// <summary>
    /// Who is at either end of a channel, as far as its binding can tell.
    /// </summary>
    public interface IChannelSecurity
    {

        /// <summary>
        /// The role this end is in, if any.
        /// </summary>
        String?            LocalRole          { get; }

        /// <summary>
        /// The role of the other end, from its certificate, if any.
        /// </summary>
        String?            PeerRole           { get; }

        /// <summary>
        /// The other end's X.509 certificate, if it showed one. Over SSH the other end is proven by
        /// its host key or SSH host certificate instead, and this stays empty.
        /// </summary>
        X509Certificate2?  PeerCertificate    { get; }

        /// <summary>
        /// Keying material exported from the connection the channel is on, where its stack offers it
        /// (RFC 5705 / RFC 8446 for TLS; the SSH Keying Material Exporter) - or null.
        /// </summary>
        /// <param name="Label">The exporter label.</param>
        /// <param name="Length">How many bytes.</param>
        Byte[]?            ExportKeyingMaterial(String  Label,
                                                Int32   Length);

    }

    #endregion

    #region ChannelSecurity

    /// <summary>
    /// What a binding that knows nothing about who is at either end says: nothing.
    /// </summary>
    public sealed class ChannelSecurity : IChannelSecurity
    {

        /// <summary>
        /// Nothing known.
        /// </summary>
        public static readonly ChannelSecurity None = new ();

        private ChannelSecurity()
        { }

        /// <inheritdoc/>
        public String?            LocalRole          => null;

        /// <inheritdoc/>
        public String?            PeerRole           => null;

        /// <inheritdoc/>
        public X509Certificate2?  PeerCertificate    => null;

        /// <inheritdoc/>
        public Byte[]?            ExportKeyingMaterial(String  Label,
                                                       Int32   Length)
            => null;

    }

    #endregion


    #region IChannel

    /// <summary>
    /// A named, bidirectional, message-oriented channel of a channel session (white paper "EVQI
    /// Transport", section 4.3): ordered and reliable within itself, with no order across channels,
    /// and an OCPP CALL slot of its own.
    /// </summary>
    /// <remarks>
    /// Pull-based: <see cref="ReceiveAsync"/> gives one message at a time, and null once the channel
    /// is closed. <see cref="ChannelEventAdapter"/> raises events instead, for an application built
    /// on them.
    /// </remarks>
    public interface IChannel : IAsyncDisposable
    {

        /// <summary>
        /// The channel's name, unique within its session.
        /// </summary>
        String                  Name              { get; }

        /// <summary>
        /// The channel's class.
        /// </summary>
        ChannelClass            Class             { get; }

        /// <summary>
        /// What carries the channel.
        /// </summary>
        TransportBinding        Binding           { get; }

        /// <summary>
        /// The subprotocol both ends agreed on, e.g. "ocpp2.1".
        /// </summary>
        String                  SubProtocol       { get; }

        /// <summary>
        /// How the channel's messages are represented: "json" or "cbor".
        /// </summary>
        String                  Representation    { get; }

        /// <summary>
        /// How urgent the channel's messages are, as last asked for.
        /// </summary>
        ChannelPriority         Priority          { get; }

        /// <summary>
        /// Who is at either end of the channel.
        /// </summary>
        IChannelSecurity        Security          { get; }

        /// <summary>
        /// Ask for another priority. Always possible; how much it does is the binding's.
        /// </summary>
        /// <param name="Priority">The new priority.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        Task                    UpdatePriorityAsync(ChannelPriority       Priority,
                                                    CancellationToken     CancellationToken   = default);

        /// <summary>
        /// Send a text message: done once the transport took it.
        /// </summary>
        /// <param name="Text">The text.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        Task                    SendTextAsync      (String                Text,
                                                    CancellationToken     CancellationToken   = default);

        /// <summary>
        /// Send a binary message: done once the transport took it.
        /// </summary>
        /// <param name="Data">The bytes.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        Task                    SendBinaryAsync    (ReadOnlyMemory<Byte>  Data,
                                                    CancellationToken     CancellationToken   = default);

        /// <summary>
        /// The next message received, or null once the channel is closed.
        /// </summary>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        Task<ChannelMessage?>   ReceiveAsync       (CancellationToken     CancellationToken   = default);

        /// <summary>
        /// Close the channel, telling the other end why.
        /// </summary>
        /// <param name="Code">Why: a close code of RFC 6455.</param>
        /// <param name="Reason">What to say about it.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        Task                    CloseAsync         (UInt16                Code,
                                                    String                Reason,
                                                    CancellationToken     CancellationToken   = default);

        /// <summary>
        /// How the channel closed, once it did.
        /// </summary>
        Task<ChannelCloseInfo>  Completion        { get; }

    }

    #endregion

    #region IChannelSession

    /// <summary>
    /// The association of one station identity with one CSMS endpoint, over one or more transport
    /// connections (white paper "EVQI Transport", section 4.3), with a lifecycle (section 4.7) and a
    /// control channel it lives and dies with.
    /// </summary>
    public interface IChannelSession : IAsyncDisposable
    {

        /// <summary>
        /// This session's own identification, for logs.
        /// </summary>
        String                          SessionId       { get; }

        /// <summary>
        /// The identity the session is of: the station's OCPP identity.
        /// </summary>
        String                          PeerIdentity    { get; }

        /// <summary>
        /// Where the session is in its life.
        /// </summary>
        ChannelSessionState             State           { get; }

        /// <summary>
        /// The channels open now, the control channel among them.
        /// </summary>
        IReadOnlyCollection<IChannel>   Channels        { get; }

        /// <summary>
        /// Open a further channel of the session.
        /// </summary>
        /// <param name="Options">What the channel is.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        Task<IChannel>                  OpenChannelAsync   (ChannelOptions     Options,
                                                            CancellationToken  CancellationToken   = default);

        /// <summary>
        /// The channels the other end opens: a server's; a client's only with WebTransport.
        /// </summary>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        IAsyncEnumerable<IChannel>      AcceptChannelsAsync(CancellationToken  CancellationToken   = default);

        /// <summary>
        /// Close the session and every channel of it.
        /// </summary>
        /// <param name="Code">Why: a close code of RFC 6455.</param>
        /// <param name="Reason">What to say about it.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        Task                            CloseAsync         (UInt16             Code,
                                                            String             Reason,
                                                            CancellationToken  CancellationToken   = default);

        /// <summary>
        /// How the session closed, once it did.
        /// </summary>
        Task<ChannelCloseInfo>          Completion      { get; }

    }

    #endregion

}
