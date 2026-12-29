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

using org.GraphDefined.Vanaheimr.Hermod.Quic.Core.Buffers;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP3
{

    /// <summary>
    /// The SETTINGS a server sent in the connection a ticket comes from, as far as 0-RTT depends on them
    /// (RFC 9114 §7.2.4.2). A client keeps to them in its 0-RTT data. A server that accepts it must not
    /// have lowered or left out any since: the server asks that before it accepts, the client once the
    /// new SETTINGS are in.
    /// </summary>
    /// <remarks>
    /// The settings of the RFCs only. Those of the WebTransport drafts are left out, as our client opens
    /// no session before the new SETTINGS are in.
    /// </remarks>
    internal sealed class Http3RememberedSettings
    {
        private readonly Dictionary<ulong, ulong> _values;

        private Http3RememberedSettings(Dictionary<ulong, ulong> values) => _values = values;

        /// <summary>
        /// Reads the payload of a SETTINGS frame; <c>null</c> where it is none.
        /// </summary>
        public static Http3RememberedSettings? Parse(ReadOnlySpan<byte> payload)
        {
            var reader = new BufferReader(payload);
            var values = new Dictionary<ulong, ulong>();
            while (reader.Remaining > 0)
            {
                if (!reader.TryReadVarInt(out ulong id) || !reader.TryReadVarInt(out ulong value))
                    return null;
                values[id] = value;
            }
            return new Http3RememberedSettings(values);
        }

        /// <summary>
        /// SETTINGS_MAX_FIELD_SECTION_SIZE; <c>null</c> = unlimited, as is a server that does not send it.
        /// </summary>
        public ulong? MaxFieldSectionSize
            => _values.TryGetValue(Http3Setting.MaxFieldSectionSize, out ulong value) ? value : null;

        private ulong Value(ulong id) => _values.GetValueOrDefault(id);

        /// <summary>
        /// How the <paramref name="current"/> SETTINGS break what these promised: the connection error for
        /// it, or <c>null</c> where they do not.
        /// </summary>
        public (ulong ErrorCode, string Reason)? BrokenBy(Http3RememberedSettings current)
        {
            // RFC 9204 §3.2.3: a capacity other than 0 has to stay the very same.
            if (Value(Http3Setting.QpackMaxTableCapacity) is var capacity and not 0 &&
                current.Value(Http3Setting.QpackMaxTableCapacity) != capacity)
                return (Http3Error.QpackDecoderStreamError, "0-RTT accepted, but the QPACK table capacity changed");

            // Without a value the size is unlimited, so sending one now lowers it. Leaving one out would
            // raise it, and is an error all the same: a setting that was sent has to be sent again.
            if (MaxFieldSectionSize is { } size
                    ? current.MaxFieldSectionSize is not { } now || now < size
                    : current.MaxFieldSectionSize is not null)
                return (Http3Error.SettingsError, "0-RTT accepted, but MAX_FIELD_SECTION_SIZE lowered or left out");

            foreach ((ulong id, string name) in Promises)
                if (current.Value(id) < Value(id))
                    return (Http3Error.SettingsError, $"0-RTT accepted, but {name} lowered or left out");
            return null;
        }

        private static readonly (ulong Id, string Name)[] Promises =
        [
            (Http3Setting.QpackBlockedStreams,   "QPACK_BLOCKED_STREAMS"),
            (Http3Setting.EnableConnectProtocol, "ENABLE_CONNECT_PROTOCOL"), // RFC 8441 §3
            (Http3Setting.H3Datagram,            "H3_DATAGRAM"),             // RFC 9297 §2.1.1
        ];
    }

}
