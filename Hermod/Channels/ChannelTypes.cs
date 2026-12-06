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

using System.Text;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Channels
{

    #region ChannelClass

    /// <summary>
    /// What a channel of a channel session is for (white paper "EVQI Transport", section 4.2): it
    /// decides the channel's priority, its lifetime, its role and how it comes back once lost.
    /// </summary>
    public enum ChannelClass
    {

        /// <summary>
        /// Today's OCPP-J traffic - boot, heartbeat, status, transactions, remote control, charging
        /// profiles. Permanent; the session's first channel, and the one it lives and dies with.
        /// </summary>
        Control,

        /// <summary>
        /// Periodic event streams, live power for load management, a display. Permanent or on demand,
        /// and the most urgent.
        /// </summary>
        Realtime,

        /// <summary>
        /// Log uploads, large reports, local authorization lists. On demand, with an idle timeout, and
        /// the least urgent.
        /// </summary>
        Bulk,

        /// <summary>
        /// Firmware, security configuration, certificates, metrological parameters. Explicit and
        /// time-limited, with a role of its own - and never opened again by itself.
        /// </summary>
        Privileged

    }

    #endregion

    #region TransportBinding

    /// <summary>
    /// What carries the channels of a channel session (white paper "EVQI Transport", section 4.4).
    /// </summary>
    public enum TransportBinding
    {

        /// <summary>
        /// HTTP/1.x with the Upgrade of RFC 6455: a TCP connection per channel.
        /// </summary>
        HTTP1,

        /// <summary>
        /// HTTP/2 with the extended CONNECT of RFC 8441: streams of one connection per certificate domain.
        /// </summary>
        HTTP2,

        /// <summary>
        /// HTTP/3 with the extended CONNECT of RFC 9220: QUIC streams of one connection per certificate domain.
        /// </summary>
        HTTP3,

        /// <summary>
        /// SSH: a subsystem channel of a connection shared per login, or of a connection of its own.
        /// </summary>
        SSH,

        /// <summary>
        /// WebTransport: streams of a WebTransport session. Later.
        /// </summary>
        WebTransport

    }

    #endregion

    #region ChannelCloseScope

    /// <summary>
    /// What went down with a channel that closed: the application has to be able to tell the three
    /// apart (white paper "EVQI Transport", section 4.3).
    /// </summary>
    public enum ChannelCloseScope
    {

        /// <summary>
        /// This channel alone.
        /// </summary>
        Channel,

        /// <summary>
        /// The transport connection it was on, and every channel of that connection with it.
        /// </summary>
        Connection,

        /// <summary>
        /// The channel session, and every channel of it.
        /// </summary>
        Session

    }

    #endregion

    #region ChannelSessionState

    /// <summary>
    /// Where a channel session is in its life (white paper "EVQI Transport", section 4.7).
    /// </summary>
    public enum ChannelSessionState
    {

        /// <summary>
        /// Opening its control channel, and negotiating over it.
        /// </summary>
        Connecting,

        /// <summary>
        /// The control channel is up and negotiated, and no other channel was lost.
        /// </summary>
        Established,

        /// <summary>
        /// The control channel is up, and another channel was lost and is neither open again nor
        /// given up.
        /// </summary>
        Degraded,

        /// <summary>
        /// The control channel was lost, or could not be opened: every other channel is closed, and
        /// the next attempt waits for its back-off.
        /// </summary>
        Reconnecting,

        /// <summary>
        /// Closed for good: by the application, or because there is to be no further attempt.
        /// </summary>
        Closed

    }

    #endregion

    #region ChannelMessageKind

    /// <summary>
    /// Whether a channel message is text or binary.
    /// </summary>
    public enum ChannelMessageKind
    {

        /// <summary>
        /// UTF-8 text: OCPP-J as JSON.
        /// </summary>
        Text,

        /// <summary>
        /// Bytes: OCPP-J as CBOR, for one.
        /// </summary>
        Binary

    }

    #endregion


    #region ChannelPriority

    /// <summary>
    /// How urgent a channel's messages are, as RFC 9218 says it: an urgency from 0 (highest) to 7
    /// (lowest), 3 where nothing is said, and whether they may be sent interleaved with others of the
    /// same urgency. A hint: every binding maps it as well as it can.
    /// </summary>
    public readonly record struct ChannelPriority
    {

        #region Properties

        /// <summary>
        /// The urgency, from 0 (highest) to 7 (lowest).
        /// </summary>
        public Byte     Urgency        { get; }

        /// <summary>
        /// Whether the messages may be interleaved with others of the same urgency.
        /// </summary>
        public Boolean  Incremental    { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// A priority of the given urgency.
        /// </summary>
        /// <param name="Urgency">The urgency, from 0 (highest) to 7 (lowest).</param>
        /// <param name="Incremental">Whether the messages may be interleaved with others of the same urgency.</param>
        public ChannelPriority(Byte     Urgency,
                               Boolean  Incremental   = false)
        {

            if (Urgency > 7)
                throw new ArgumentOutOfRangeException(nameof(Urgency), Urgency, "RFC 9218 knows urgencies from 0 to 7.");

            this.Urgency      = Urgency;
            this.Incremental  = Incremental;

        }

        #endregion


        #region (static) Default

        /// <summary>
        /// The priority of RFC 9218 where nothing is said: urgency 3, not incremental.
        /// </summary>
        public static ChannelPriority Default
            => new (3);

        #endregion

        #region (static) For(Class)

        /// <summary>
        /// The priority a channel of the given class has unless it says otherwise (white paper
        /// "EVQI Transport", section 4.2).
        /// </summary>
        /// <param name="Class">The channel class.</param>
        public static ChannelPriority For(ChannelClass Class)

            => Class switch {
                   ChannelClass.Control     => new (1),
                   ChannelClass.Realtime    => new (0),
                   ChannelClass.Bulk        => new (6, Incremental: true),
                   _                        => new (3)
               };

        #endregion

        #region ToString()

        /// <summary>
        /// As the Priority header field of RFC 9218 says it.
        /// </summary>
        public override String ToString()

            => Incremental
                   ? $"u={Urgency}, i"
                   : $"u={Urgency}";

        #endregion

    }

    #endregion

    #region ChannelOptions

    /// <summary>
    /// What a channel to be opened is: its name, its class, and what goes with them.
    /// </summary>
    /// <param name="Name">The channel's name, unique within its session.</param>
    /// <param name="Class">The channel's class.</param>
    public sealed record ChannelOptions(String        Name,
                                        ChannelClass  Class)
    {

        #region Properties

        /// <summary>
        /// The channel's name, unique within its session.
        /// </summary>
        public String           Name              { get; init; } = !String.IsNullOrWhiteSpace(Name)
                                                                       ? Name
                                                                       : throw new ArgumentException("A channel has a name.", nameof(Name));

        /// <summary>
        /// How urgent the channel's messages are: by default as its class says.
        /// </summary>
        public ChannelPriority  Priority          { get; init; } = ChannelPriority.For(Class);

        /// <summary>
        /// The role the channel is opened in, which selects its certificate domain - the client
        /// certificate, or over SSH the login - or null for the session's own.
        /// </summary>
        public String?          Role              { get; init; }

        /// <summary>
        /// How the channel's messages are represented: "json" in text messages, or "cbor" in binary
        /// ones (white paper "EVQI Transport", chapter 7).
        /// </summary>
        public String           Representation    { get; init; } = "json";

        /// <summary>
        /// The ticket of a privileged channel (white paper "EVQI Transport", section 6.5).
        /// </summary>
        public String?          Ticket            { get; init; }

        /// <summary>
        /// How long the channel may go without a message sent or received before the session closes it,
        /// with 1000: a bulk channel whose transfer is done (white paper "EVQI Transport", section 4.2).
        /// Null: for as long as it is open. Never for a control channel.
        /// </summary>
        public TimeSpan?        IdleTimeout       { get; init; }

        /// <summary>
        /// How long the channel may be open at all before the session closes it, with 1000: a privileged
        /// channel, which is time-limited (section 4.2). Null: for as long as it is open. Never for a
        /// control channel.
        /// </summary>
        public TimeSpan?        MaxLifetime       { get; init; }

        #endregion


        #region (static) ForControl(Name = "control")

        /// <summary>
        /// The options of a session's control channel.
        /// </summary>
        /// <param name="Name">The control channel's name.</param>
        public static ChannelOptions ForControl(String Name = "control")
            => new (Name, ChannelClass.Control);

        #endregion

    }

    #endregion

    #region ChannelCloseInfo

    /// <summary>
    /// How a channel closed.
    /// </summary>
    /// <param name="Code">Why: a close code of RFC 6455 (section 7.4.1), or one of its private range.</param>
    /// <param name="Reason">What was said about it, if anything.</param>
    /// <param name="Scope">What went down with the channel: itself alone, its connection, or its session.</param>
    /// <param name="ClosedByPeer">Whether the other end closed it, or the connection was lost - rather than this end.</param>
    /// <param name="RetryAfter">How long the other end asked to be left alone, if it said.</param>
    public sealed record ChannelCloseInfo(UInt16             Code,
                                          String?            Reason,
                                          ChannelCloseScope  Scope,
                                          Boolean            ClosedByPeer,
                                          TimeSpan?          RetryAfter   = null);

    #endregion

    #region ChannelMessage

    /// <summary>
    /// A whole message received on a channel.
    /// </summary>
    /// <param name="Kind">Whether it is text or binary.</param>
    /// <param name="Payload">Its bytes; UTF-8 for text.</param>
    public sealed record ChannelMessage(ChannelMessageKind    Kind,
                                        ReadOnlyMemory<Byte>  Payload)
    {

        /// <summary>
        /// The text of a text message, or null for a binary one.
        /// </summary>
        public String? Text
            => Kind == ChannelMessageKind.Text
                   ? Encoding.UTF8.GetString(Payload.Span)
                   : null;

        /// <summary>
        /// A text message.
        /// </summary>
        /// <param name="Text">Its text.</param>
        public static ChannelMessage FromText(String Text)
            => new (ChannelMessageKind.Text, Encoding.UTF8.GetBytes(Text));

        /// <summary>
        /// A binary message.
        /// </summary>
        /// <param name="Bytes">Its bytes.</param>
        public static ChannelMessage FromBinary(ReadOnlyMemory<Byte> Bytes)
            => new (ChannelMessageKind.Binary, Bytes);

    }

    #endregion

}
