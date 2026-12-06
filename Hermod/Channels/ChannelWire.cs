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

using System.Diagnostics.CodeAnalysis;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Channels
{

    /// <summary>
    /// How a further channel says what it is on the wire, in every binding (white paper "EVQI Transport",
    /// sections 4.6 and 4.9): its name, its class and its representation - in the EVQI-Channel header over
    /// HTTP, in the HELLO's "evqiChannel" over SSH.
    /// </summary>
    public static class ChannelWire
    {

        #region Data

        /// <summary>
        /// How long a session token or a ticket may be.
        /// </summary>
        public const Int32   MaxTokenLength  = 1024;

        /// <summary>
        /// The representation of a channel that does not say: JSON.
        /// </summary>
        public const String  JSON            = "json";

        /// <summary>
        /// The binary representation of a channel (chapter 7): CBOR.
        /// </summary>
        public const String  CBOR            = "cbor";

        #endregion


        #region IsValidName(Name)

        /// <summary>
        /// Whether the given text is a channel name the wire may carry: 1 to 64 ASCII letters, digits,
        /// '.', '_' or '-'.
        /// </summary>
        /// <param name="Name">A channel name.</param>
        public static Boolean IsValidName([NotNullWhen(true)] String? Name)

            => Name is { Length: > 0 and <= 64 } &&
               Name.All(c => c is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '.' or '_' or '-');

        #endregion

        #region IsRepresentation(Text)

        /// <summary>
        /// Whether the given text is a representation a channel may have: "json" or "cbor".
        /// </summary>
        /// <param name="Text">A representation.</param>
        public static Boolean IsRepresentation([NotNullWhen(true)] String? Text)

            => Text is JSON or CBOR;

        #endregion

        #region NameOf(Class) / TryParseClass(Text, out Class)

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
        public static Boolean TryParseClass(String? Text, out ChannelClass Class)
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

        #region BooksOf(Identity, Channel)

        /// <summary>
        /// The key a server keeps a further channel's connections under: its identity and its name, so that
        /// a further channel is no second connection of its control channel, nor of another channel.
        /// </summary>
        /// <remarks>
        /// Joined by U+001F, which neither a channel name nor, as a rule, an identity has.
        /// </remarks>
        /// <param name="Identity">Whom the channel is of.</param>
        /// <param name="Channel">The channel's name, or null for the control channel.</param>
        public static String BooksOf(String   Identity,
                                     String?  Channel)

            => Channel is null
                   ? Identity
                   : $"{Identity}\u001f{Channel}";

        #endregion

    }

}
