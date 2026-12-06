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

namespace org.GraphDefined.Vanaheimr.Hermod.Channels
{

    #region ChannelOpening

    /// <summary>
    /// What a binding is asked to open: a channel of the given session.
    /// </summary>
    /// <param name="PeerIdentity">The identity the session is of: the station's OCPP identity.</param>
    /// <param name="SessionToken">The token that assigns a further channel to its session (white paper "EVQI Transport", section 4.6) - null for the control channel, and where the negotiation gave none.</param>
    /// <param name="Options">What the channel is.</param>
    /// <param name="IsControl">Whether it is the session's control channel.</param>
    public sealed record ChannelOpening(String          PeerIdentity,
                                        String?         SessionToken,
                                        ChannelOptions  Options,
                                        Boolean         IsControl);

    #endregion

    #region ChannelRefusedException

    /// <summary>
    /// The other end refused to open a channel: an HTTP status other than 101, a REFUSED over SSH.
    /// </summary>
    /// <param name="Message">Why, as far as it said.</param>
    /// <param name="RetryAfter">How long it asked to be left alone, if it said: a Retry-After, a REFUSED's retryAfter.</param>
    /// <param name="Final">Whether asking again is pointless - credentials refused, a protocol nobody speaks - rather than worth another attempt.</param>
    /// <param name="Code">Why, as the other end's code says it, where it gave one: a REFUSED's code over SSH ("connection-exists", for one), an HTTP status.</param>
    /// <param name="InnerException">The binding's own exception.</param>
    public sealed class ChannelRefusedException(String      Message,
                                                TimeSpan?   RetryAfter       = null,
                                                Boolean     Final            = false,
                                                String?     Code             = null,
                                                Exception?  InnerException   = null) : Exception(Message, InnerException)
    {

        /// <summary>
        /// Why, as the other end's code says it, where it gave one.
        /// </summary>
        public String?    Code          { get; } = Code;

        /// <summary>
        /// How long the other end asked to be left alone, if it said.
        /// </summary>
        public TimeSpan?  RetryAfter    { get; } = RetryAfter;

        /// <summary>
        /// Whether asking again is pointless.
        /// </summary>
        public Boolean    Final         { get; } = Final;

    }

    #endregion


    #region IChannelTransport

    /// <summary>
    /// One channel as its binding carries it: a WebSocket, an extended CONNECT stream, an SSH
    /// subsystem channel. The session gives it its name and its class (<see cref="IChannel"/>).
    /// </summary>
    /// <remarks>
    /// <see cref="Completion"/> says what went down with the channel: a binding whose channels share
    /// a connection completes every one of them with <see cref="ChannelCloseScope.Connection"/>
    /// when the connection is lost.
    /// </remarks>
    public interface IChannelTransport : IAsyncDisposable
    {

        /// <summary>
        /// What carries the channel.
        /// </summary>
        TransportBinding        Binding           { get; }

        /// <summary>
        /// The subprotocol both ends agreed on.
        /// </summary>
        String                  SubProtocol       { get; }

        /// <summary>
        /// How the channel's messages are represented: "json" or "cbor".
        /// </summary>
        String                  Representation    { get; }

        /// <summary>
        /// Who is at either end of the channel.
        /// </summary>
        IChannelSecurity        Security          { get; }

        /// <summary>
        /// Ask for another priority.
        /// </summary>
        Task                    UpdatePriorityAsync(ChannelPriority       Priority,
                                                    CancellationToken     CancellationToken   = default);

        /// <summary>
        /// Send a text message.
        /// </summary>
        Task                    SendTextAsync      (String                Text,
                                                    CancellationToken     CancellationToken   = default);

        /// <summary>
        /// Send a binary message.
        /// </summary>
        Task                    SendBinaryAsync    (ReadOnlyMemory<Byte>  Data,
                                                    CancellationToken     CancellationToken   = default);

        /// <summary>
        /// The next message received, or null once the channel is closed.
        /// </summary>
        Task<ChannelMessage?>   ReceiveAsync       (CancellationToken     CancellationToken   = default);

        /// <summary>
        /// Close the channel, telling the other end why.
        /// </summary>
        Task                    CloseAsync         (UInt16                Code,
                                                    String                Reason,
                                                    CancellationToken     CancellationToken   = default);

        /// <summary>
        /// How the channel closed, once it did.
        /// </summary>
        Task<ChannelCloseInfo>  Completion        { get; }

    }

    #endregion

    #region IChannelBinding

    /// <summary>
    /// What opens the channels of a channel session over one kind of transport: HTTP/1.x, HTTP/2,
    /// HTTP/3, SSH. Which connection a channel goes on - one of its own, or one shared by its
    /// certificate domain - is the binding's to decide.
    /// </summary>
    public interface IChannelBinding
    {

        /// <summary>
        /// What carries the channels.
        /// </summary>
        TransportBinding  Binding    { get; }

        /// <summary>
        /// Open a channel.
        /// </summary>
        /// <param name="Opening">What to open, of which session.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        /// <exception cref="ChannelRefusedException">The other end refused.</exception>
        Task<IChannelTransport> OpenAsync(ChannelOpening     Opening,
                                          CancellationToken  CancellationToken   = default);

    }

    #endregion

}
