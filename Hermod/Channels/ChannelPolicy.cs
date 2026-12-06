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

using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Channels
{

    #region ChannelReopenPolicy

    /// <summary>
    /// Whether, when and how often a session opens a lost further channel again by itself (white paper
    /// "EVQI Transport", section 8.2). The control channel is not: it comes back with the session, by
    /// <see cref="ChannelSessionOptions.Reconnect"/>.
    /// </summary>
    /// <remarks>
    /// A channel is lost where the other end closed it or its connection went (<see cref="ChannelSession.LostChannels"/>).
    /// A lost channel the policy reopens is tried again while it is lost: until it is open again, until
    /// the application forgets it or opens it itself, until a refusal is final, or until the back-off
    /// gives up. One the policy does not reopen stays lost until the application does either.
    /// </remarks>
    /// <param name="Reopen">Whether the session opens the channel again by itself at all.</param>
    /// <param name="MaxInitialDelay">Up to how long, chosen at random, the session waits before its first attempt, so that the stations of a restarted server do not all come back at once.</param>
    /// <param name="Backoff">How long the session waits after each failed attempt, and how many it makes: null for the session's own <see cref="ChannelSessionOptions.Reconnect"/>, and where that is null, one attempt only.</param>
    /// <param name="OnlyWithPendingWork">Whether the channel is opened again only while <see cref="ChannelSessionOptions.PendingWork"/> says it has work pending: a bulk transfer to resume.</param>
    public sealed record ChannelReopenPolicy(Boolean                          Reopen,
                                             TimeSpan                         MaxInitialDelay       = default,
                                             WebSocketClientReconnectPolicy?  Backoff               = null,
                                             Boolean                          OnlyWithPendingWork   = false)
    {

        /// <summary>
        /// Never by itself: the application opens the channel again, if it wants it.
        /// </summary>
        public static ChannelReopenPolicy Never { get; } = new (Reopen: false);

        /// <summary>
        /// What section 8.2 says of each class:
        /// <list type="bullet">
        /// <item>Realtime: always, after a random delay of up to 5 seconds, then with the session's back-off.</item>
        /// <item>Bulk: only while a transfer is pending, with the session's back-off.</item>
        /// <item>Privileged: never - a new ticket is the application's to get.</item>
        /// </list>
        /// </summary>
        /// <param name="Options">The channel's options.</param>
        public static ChannelReopenPolicy ForClass(ChannelOptions Options)

            => Options.Class switch {
                   ChannelClass.Realtime  => new (Reopen: true, MaxInitialDelay: TimeSpan.FromSeconds(5)),
                   ChannelClass.Bulk      => new (Reopen: true, OnlyWithPendingWork: true),
                   _                      => Never
               };

    }

    #endregion

    #region ChannelSessionLimits

    /// <summary>
    /// What a session of a station may open (white paper "EVQI Transport", section 9.2). Every limit left
    /// null holds nothing back: <see cref="None"/> by default, <see cref="Station"/> as section 9.2 says.
    /// </summary>
    public sealed record ChannelSessionLimits
    {

        /// <summary>
        /// How many channels the session may have open at once, its control channel included.
        /// </summary>
        public UInt32?    MaxChannels           { get; init; }

        /// <summary>
        /// How many bulk channels the session may have open at once.
        /// </summary>
        public UInt32?    MaxBulkChannels       { get; init; }

        /// <summary>
        /// How long the session waits at least between opening two further channels - the application's
        /// and its own reopening alike. An opening that comes sooner waits for its turn.
        /// </summary>
        public TimeSpan?  MinOpenInterval       { get; init; }

        /// <summary>
        /// Whether further channels are opened only after a negotiation on the control channel: no
        /// speculative extra channels.
        /// </summary>
        public Boolean    RequireNegotiation    { get; init; }

        /// <summary>
        /// Whether a privileged channel is opened only with a ticket.
        /// </summary>
        public Boolean    RequireTicket         { get; init; }


        /// <summary>
        /// No limits.
        /// </summary>
        public static ChannelSessionLimits None { get; } = new ();

        /// <summary>
        /// The limits of section 9.2: at most 4 channels (control, realtime, bulk, privileged), at most 1
        /// bulk channel, at most 1 new channel per 10 seconds, no channel without a negotiation, and no
        /// privileged one without a ticket.
        /// </summary>
        public static ChannelSessionLimits Station { get; } = new () {
                                                                   MaxChannels         = 4,
                                                                   MaxBulkChannels     = 1,
                                                                   MinOpenInterval     = TimeSpan.FromSeconds(10),
                                                                   RequireNegotiation  = true,
                                                                   RequireTicket       = true
                                                               };

    }

    #endregion

    #region ChannelLimitException

    /// <summary>
    /// A channel the session's <see cref="ChannelSessionLimits"/> do not let it open.
    /// </summary>
    /// <param name="Message">Which limit.</param>
    public sealed class ChannelLimitException(String Message) : InvalidOperationException(Message);

    #endregion

}
