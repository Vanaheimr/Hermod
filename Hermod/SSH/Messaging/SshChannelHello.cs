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

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.Channels;
using org.GraphDefined.Vanaheimr.Hermod.Messaging;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH
{

    /// <summary>
    /// What the HELLO of a further channel of a channel session says over SSH (white paper "EVQI
    /// Transport", section 4.9) - where the HTTP bindings send the headers EVQI-Session, EVQI-Channel
    /// and EVQI-Ticket:
    /// <code>
    /// "evqiSession": "&lt;token&gt;",
    /// "evqiChannel": { "name": "logs", "class": "bulk", "repr": "json" },
    /// "evqiTicket":  "&lt;ticket&gt;"
    /// </code>
    /// The control channel's HELLO carries none of them: a HELLO with an "evqiChannel" is a further
    /// channel, one without it the control channel - or a peer that knows nothing of channel sessions.
    /// </summary>
    /// <param name="Name">The channel's name, unique within its session.</param>
    /// <param name="Class">The channel's class; never <see cref="ChannelClass.Control"/>.</param>
    /// <param name="Representation">"json" or "cbor".</param>
    /// <param name="Session">The session token from the negotiation, for correlation only: every channel signs in by itself.</param>
    /// <param name="Ticket">The ticket of a privileged channel.</param>
    public sealed record SshChannelHello(String         Name,
                                         ChannelClass   Class,
                                         String         Representation,
                                         String?        Session   = null,
                                         String?        Ticket    = null)
    {

        #region Names

        /// <summary>
        /// The HELLO property of the session token.
        /// </summary>
        public const String SessionProperty  = "evqiSession";

        /// <summary>
        /// The HELLO property that names the channel, its class and its representation.
        /// </summary>
        public const String ChannelProperty  = "evqiChannel";

        /// <summary>
        /// The HELLO property of a privileged channel's ticket.
        /// </summary>
        public const String TicketProperty   = "evqiTicket";

        /// <summary>
        /// How long a channel name, a session token or a ticket may be.
        /// </summary>
        public const Int32  MaxLength        = 1024;

        #endregion


        #region (static) For(Opening)

        /// <summary>
        /// What the HELLO of the given channel says: null for a control channel, whose HELLO says nothing
        /// of channel sessions.
        /// </summary>
        /// <param name="Opening">The channel to be opened.</param>
        public static SshChannelHello? For(ChannelOpening Opening)

            => Opening.IsControl
                   ? null
                   : new SshChannelHello(Opening.Options.Name,
                                         Opening.Options.Class,
                                         Opening.Options.Representation,
                                         Opening.SessionToken,
                                         Opening.Options.Class == ChannelClass.Privileged
                                             ? Opening.Options.Ticket
                                             : null);

        #endregion

        #region AddTo(Properties)

        /// <summary>
        /// The given HELLO properties, with this channel's added.
        /// </summary>
        /// <param name="Properties">The HELLO properties besides, e.g. a "networkingNodeId"; not changed.</param>
        public JObject AddTo(JObject? Properties)
        {

            var json = (JObject?) Properties?.DeepClone() ?? [];

            json[ChannelProperty] = new JObject {
                                        ["name"]   = Name,
                                        ["class"]  = NameOf(Class),
                                        ["repr"]   = Representation
                                    };

            if (Session is not null)
                json[SessionProperty] = Session;
            else
                json.Remove(SessionProperty);

            if (Ticket is not null)
                json[TicketProperty] = Ticket;
            else
                json.Remove(TicketProperty);

            return json;

        }

        #endregion

        #region (static) Read(Hello)

        /// <summary>
        /// What the given HELLO says of a further channel: null where it has no "evqiChannel" - a control
        /// channel's.
        /// </summary>
        /// <param name="Hello">A client's HELLO.</param>
        /// <exception cref="SshMessageProtocolException">An "evqiChannel", "evqiSession" or "evqiTicket" that is not as section 4.9 says.</exception>
        public static SshChannelHello? Read(SshMessageHello Hello)
        {

            var json = Hello.JSON;

            if (!json.TryGetValue(ChannelProperty, out var channelToken) || channelToken.Type == JTokenType.Null)
                return null;

            if (channelToken is not JObject channel)
                throw Invalid($"The HELLO's '{ChannelProperty}' is not an object.");

            var name           = StringOf(channel, "name",  ChannelProperty + ".name")
                                     ?? throw Invalid($"The HELLO's '{ChannelProperty}' has no 'name'.");

            if (!IsValidName(name))
                throw Invalid($"The channel name '{name}' is not 1 to 64 letters, digits, '.', '_' or '-'.");

            var className      = StringOf(channel, "class", ChannelProperty + ".class")
                                     ?? throw Invalid($"The HELLO's '{ChannelProperty}' has no 'class'.");

            if (!TryParseClass(className, out var @class))
                throw Invalid($"The channel class '{className}' is none of 'realtime', 'bulk' and 'privileged'.");

            if (@class == ChannelClass.Control)
                throw Invalid($"A control channel's HELLO has no '{ChannelProperty}'.");

            var representation = StringOf(channel, "repr",  ChannelProperty + ".repr") ?? "json";

            if (representation is not "json" and not "cbor")
                throw Invalid($"The representation '{representation}' is neither 'json' nor 'cbor'.");

            var session        = StringOf(json, SessionProperty, SessionProperty);
            var ticket         = StringOf(json, TicketProperty,  TicketProperty);

            if (ticket is not null && @class != ChannelClass.Privileged)
                throw Invalid($"Only a privileged channel's HELLO has an '{TicketProperty}'.");

            return new SshChannelHello(name, @class, representation, session, ticket);

        }

        #endregion


        #region (static) IsValidName(Name)

        /// <summary>
        /// Whether the given text is a channel name the HELLO may carry: 1 to 64 ASCII letters, digits,
        /// '.', '_' or '-'.
        /// </summary>
        /// <param name="Name">A channel name.</param>
        public static Boolean IsValidName(String? Name)

            => Name is { Length: > 0 and <= 64 } &&
               Name.All(c => c is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '.' or '_' or '-');

        #endregion

        #region (static) NameOf(Class) / TryParseClass(Text, out Class)

        /// <summary>
        /// The name of a channel class on the wire: "control", "realtime", "bulk", "privileged".
        /// </summary>
        /// <param name="Class">A channel class.</param>
        public static String NameOf(ChannelClass Class)

            => Class switch {
                   ChannelClass.Control     => "control",
                   ChannelClass.Realtime    => "realtime",
                   ChannelClass.Bulk        => "bulk",
                   ChannelClass.Privileged  => "privileged",
                   _                        => throw new ArgumentOutOfRangeException(nameof(Class), Class, "Not a channel class.")
               };

        /// <summary>
        /// The channel class of the given name on the wire.
        /// </summary>
        /// <param name="Text">"control", "realtime", "bulk" or "privileged".</param>
        /// <param name="Class">The channel class.</param>
        public static Boolean TryParseClass(String Text, out ChannelClass Class)
        {

            switch (Text)
            {
                case "control":     Class = ChannelClass.Control;     return true;
                case "realtime":    Class = ChannelClass.Realtime;    return true;
                case "bulk":        Class = ChannelClass.Bulk;        return true;
                case "privileged":  Class = ChannelClass.Privileged;  return true;
                default:            Class = default;                  return false;
            }

        }

        #endregion


        #region (private static) StringOf(JSON, Property, Path)

        private static String? StringOf(JObject  JSON,
                                        String   Property,
                                        String   Path)
        {

            if (!JSON.TryGetValue(Property, out var token) || token.Type == JTokenType.Null)
                return null;

            if (token.Type != JTokenType.String || token.Value<String>() is not String text || text.Length == 0 || text.Length > MaxLength)
                throw Invalid($"The HELLO's '{Path}' is not a string of 1 to {MaxLength} characters.");

            return text;

        }

        #endregion

        #region (private static) Invalid(Message)

        private static SshMessageProtocolException Invalid(String Message)
            => new (MessageCloseCode.ProtocolError, Message);

        #endregion

    }

}
