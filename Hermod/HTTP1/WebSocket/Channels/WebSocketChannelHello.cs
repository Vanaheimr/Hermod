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

using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.Channels;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.WebSocket
{

    /// <summary>
    /// What the upgrade request of a further channel of a channel session says (white paper "EVQI
    /// Transport", section 4.6) - where the SSH binding sends the HELLO properties of section 4.9:
    /// <code>
    /// EVQI-Session: &lt;token&gt;
    /// EVQI-Channel: logs; class=bulk; repr=json
    /// EVQI-Ticket:  &lt;ticket&gt;
    /// </code>
    /// The control channel's request carries none of them: a request with an EVQI-Channel is a further
    /// channel, one without it the control channel - or a peer that knows nothing of channel sessions.
    /// </summary>
    /// <param name="Name">The channel's name, unique within its session.</param>
    /// <param name="Class">The channel's class; never <see cref="ChannelClass.Control"/>.</param>
    /// <param name="Representation">"json" or "cbor".</param>
    /// <param name="Session">The session token from the negotiation, for correlation only: every channel authenticates by itself.</param>
    /// <param name="Ticket">The ticket of a privileged channel.</param>
    public sealed record WebSocketChannelHello(String         Name,
                                               ChannelClass   Class,
                                               String         Representation,
                                               String?        Session   = null,
                                               String?        Ticket    = null)
    {

        #region Names

        /// <summary>
        /// The header of the session token.
        /// </summary>
        public const String SessionHeader  = "EVQI-Session";

        /// <summary>
        /// The header that names the channel, its class and its representation.
        /// </summary>
        public const String ChannelHeader  = "EVQI-Channel";

        /// <summary>
        /// The header of a privileged channel's ticket.
        /// </summary>
        public const String TicketHeader   = "EVQI-Ticket";

        #endregion


        #region (static) For(Opening)

        /// <summary>
        /// What the upgrade request of the given channel says: null for a control channel, whose request
        /// says nothing of channel sessions.
        /// </summary>
        /// <param name="Opening">The channel to be opened.</param>
        public static WebSocketChannelHello? For(ChannelOpening Opening)

            => Opening.IsControl
                   ? null
                   : new WebSocketChannelHello(Opening.Options.Name,
                                               Opening.Options.Class,
                                               Opening.Options.Representation,
                                               Opening.SessionToken,
                                               Opening.Options.Class == ChannelClass.Privileged
                                                   ? Opening.Options.Ticket
                                                   : null);

        #endregion

        #region ChannelValue

        /// <summary>
        /// The value of the EVQI-Channel header: "logs; class=bulk; repr=json".
        /// </summary>
        public String ChannelValue

            => $"{Name}; class={ChannelWire.NameOf(Class)}; repr={Representation}";

        #endregion

        #region AddTo(Request)

        /// <summary>
        /// Put this channel's headers on the given upgrade request.
        /// </summary>
        /// <param name="Request">An upgrade request being built.</param>
        public void AddTo(HTTPRequest.Builder Request)
        {

            Request.SetHeaderField(ChannelHeader, ChannelValue);

            if (Session is not null)
                Request.SetHeaderField(SessionHeader, Session);

            if (Ticket is not null)
                Request.SetHeaderField(TicketHeader, Ticket);

        }

        #endregion

        #region (static) Read(Request)

        /// <summary>
        /// What the given upgrade request says of a further channel: null where it has no EVQI-Channel - a
        /// control channel's.
        /// </summary>
        /// <param name="Request">A client's upgrade request.</param>
        /// <exception cref="FormatException">An EVQI-Channel, EVQI-Session or EVQI-Ticket that is not as section 4.6 says.</exception>
        public static WebSocketChannelHello? Read(HTTPRequest Request)

            => Read(Request.GetHeaderField(ChannelHeader),
                    Request.GetHeaderField(SessionHeader),
                    Request.GetHeaderField(TicketHeader));


        /// <summary>
        /// What the given header values say of a further channel: null where there is no EVQI-Channel - a
        /// control channel's.
        /// </summary>
        /// <param name="Channel">The value of the EVQI-Channel header, if there was one.</param>
        /// <param name="Session">The value of the EVQI-Session header, if there was one.</param>
        /// <param name="Ticket">The value of the EVQI-Ticket header, if there was one.</param>
        /// <exception cref="FormatException">A value that is not as section 4.6 says.</exception>
        public static WebSocketChannelHello? Read(String?  Channel,
                                                  String?  Session,
                                                  String?  Ticket)
        {

            if (Channel is null)
                return null;

            var parts           = Channel.Split(';');
            var name            = parts[0].Trim();

            if (!ChannelWire.IsValidName(name))
                throw new FormatException($"The channel name '{name}' is not 1 to 64 letters, digits, '.', '_' or '-'.");

            String? className       = null;
            String? representation  = null;

            foreach (var part in parts.Skip(1))
            {

                var parameter = part.Trim();

                if (parameter.Length == 0)
                    continue;

                var equals = parameter.IndexOf('=');

                if (equals <= 0)
                    throw new FormatException($"The {ChannelHeader} parameter '{parameter}' has no value.");

                var key   = parameter[..equals].Trim().ToLowerInvariant();
                var value = parameter[(equals + 1)..].Trim();

                switch (key)
                {

                    case "class":
                        if (className is not null)
                            throw new FormatException($"The {ChannelHeader} header says 'class' twice.");
                        className = value;
                        break;

                    case "repr":
                        if (representation is not null)
                            throw new FormatException($"The {ChannelHeader} header says 'repr' twice.");
                        representation = value;
                        break;

                    // What a later version adds is no reason to refuse the channel.
                    default:
                        break;

                }

            }

            if (className is null)
                throw new FormatException($"The {ChannelHeader} header has no 'class'.");

            if (!ChannelWire.TryParseClass(className, out var @class))
                throw new FormatException($"The channel class '{className}' is none of 'realtime', 'bulk' and 'privileged'.");

            if (@class == ChannelClass.Control)
                throw new FormatException($"A control channel's request has no {ChannelHeader}.");

            representation ??= ChannelWire.JSON;

            if (!ChannelWire.IsRepresentation(representation))
                throw new FormatException($"The representation '{representation}' is neither 'json' nor 'cbor'.");

            var session = Token(Session, SessionHeader);
            var ticket  = Token(Ticket,  TicketHeader);

            if (ticket is not null && @class != ChannelClass.Privileged)
                throw new FormatException($"Only a privileged channel's request has an {TicketHeader}.");

            return new WebSocketChannelHello(name, @class, representation, session, ticket);

        }

        #endregion


        #region (private static) Token(Value, Header)

        /// <summary>
        /// A session token or a ticket: 1 to <see cref="ChannelWire.MaxTokenLength"/> visible ASCII characters.
        /// </summary>
        private static String? Token(String?  Value,
                                     String   Header)
        {

            if (Value is null)
                return null;

            var token = Value.Trim();

            if (token.Length is 0 || token.Length > ChannelWire.MaxTokenLength || !token.All(c => c is > ' ' and <= '~'))
                throw new FormatException($"The {Header} header is not 1 to {ChannelWire.MaxTokenLength} visible ASCII characters.");

            return token;

        }

        #endregion

    }

}
