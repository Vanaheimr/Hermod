/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

namespace org.GraphDefined.Vanaheimr.Hermod.Quic.Tls
{

    /// <summary>
    /// A client-side stored session ticket (RFC 8446 §2.2/§4.6.1) for later resumption (PSK).
    /// Contains the resumption PSK derived from the NewSessionTicket, the ticket identity,
    /// the obfuscation offset for the ticket age, the cipher suite (the PSK is bound to its hash)
    /// and the time of receipt. <see cref="MaxEarlyDataSize"/> and <see cref="PeerTransportParameters"/>
    /// are only needed for 0-RTT (phase B).
    /// </summary>
    public sealed class ResumptionTicket
    {
        public byte[] Psk { get; }
        public byte[] Identity { get; }
        public uint AgeAdd { get; }
        public CipherSuite CipherSuite { get; }
        public DateTimeOffset ReceivedAt { get; }
        public uint LifetimeSeconds { get; }
        public string ServerName { get; }
        public uint MaxEarlyDataSize { get; }
        public byte[] PeerTransportParameters { get; }

        /// <summary>
        /// What the application protocol has to remember for 0-RTT with this ticket, as HTTP/3 the
        /// server's SETTINGS (RFC 9114 §7.2.4.2); <c>null</c> where it noted nothing down.
        /// </summary>
        public byte[]? ApplicationState { get; set; }

        /// <summary>
        /// The key pin of the key the server showed in the handshake this ticket comes from - or, for
        /// a ticket of a resumed handshake, the pin of the ticket before it. A key-pinned endpoint
        /// offers a ticket only while this pin is among its pins: a resumption shows no key, and
        /// would otherwise go on trusting one that was removed. <c>null</c> for a ticket of unknown
        /// origin, which a key-pinned endpoint does not offer.
        /// </summary>
        public KeyPin? ServerKeyPin { get; }

        public ResumptionTicket(
            byte[] psk,
            byte[] identity,
            uint ageAdd,
            CipherSuite cipherSuite,
            string serverName,
            uint lifetimeSeconds,
            uint maxEarlyDataSize,
            byte[] peerTransportParameters,
            DateTimeOffset? receivedAt = null,
            KeyPin? serverKeyPin = null)
        {
            ServerKeyPin = serverKeyPin;
            Psk = psk;
            Identity = identity;
            AgeAdd = ageAdd;
            CipherSuite = cipherSuite;
            ServerName = serverName;
            LifetimeSeconds = lifetimeSeconds;
            MaxEarlyDataSize = maxEarlyDataSize;
            PeerTransportParameters = peerTransportParameters;
            ReceivedAt = receivedAt ?? DateTimeOffset.UtcNow;
        }

        /// <summary>
        /// <c>true</c> when 0-RTT data is permitted with this ticket (the server announced max_early_data_size).
        /// </summary>
        public bool AllowsEarlyData => MaxEarlyDataSize > 0;

        /// <summary>
        /// The longest a ticket may be kept, whatever lifetime the server gave it (RFC 8446 §4.6.1): 7 days.
        /// </summary>
        private const uint MaxLifetimeSeconds = 604800;

        /// <summary>
        /// Whether the ticket may still be used: its lifetime counts from when it was issued, and is
        /// 7 days at most (RFC 8446 §4.6.1).
        /// </summary>
        public bool IsExpired(DateTimeOffset now)
            => now - ReceivedAt >= TimeSpan.FromSeconds(Math.Min(LifetimeSeconds, MaxLifetimeSeconds));

        /// <summary>
        /// The obfuscated ticket age (RFC 8446 §4.2.11.1): <c>(elapsed ms + age_add) mod 2^32</c>.
        /// The server subtracts the <see cref="AgeAdd"/> again and checks the age against the lifetime.
        /// </summary>
        public uint ObfuscatedTicketAge(DateTimeOffset now)
        {
            long elapsedMs = (long)(now - ReceivedAt).TotalMilliseconds;
            if (elapsedMs < 0)
                elapsedMs = 0;
            return unchecked((uint)elapsedMs + AgeAdd);
        }
    }

}
