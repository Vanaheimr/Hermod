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

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// The DSO-TYPE of a DNS Stateful Operations TLV, from the IANA "DSO Type
    /// Codes" registry (RFC 8490 §10.3, RFC 8765 §8).
    /// </summary>
    /// <remarks>
    /// A TLV of a type not listed here is still read and kept: its value is
    /// simply a number this enumeration has no name for.
    /// </remarks>
    public enum DSOType : UInt16
    {

        /// <summary>
        /// Keepalive (RFC 8490 §7.1): the inactivity timeout and the keepalive
        /// interval of a DSO session. Sending one as a request is how a client
        /// establishes the session.
        /// </summary>
        Keepalive          = 0x0001,

        /// <summary>
        /// Retry Delay (RFC 8490 §7.2): the server asks the client to close the
        /// session and to wait this long before it reconnects - or, as a
        /// Response Additional TLV, before it repeats the failed operation.
        /// </summary>
        RetryDelay         = 0x0002,

        /// <summary>
        /// Encryption Padding (RFC 8490 §7.3): octets that hide the length of a
        /// message on an encrypted connection.
        /// </summary>
        EncryptionPadding  = 0x0003,

        /// <summary>
        /// SUBSCRIBE (RFC 8765 §6.2): a client asks to be told about changes to
        /// one name, type and class.
        /// </summary>
        Subscribe          = 0x0040,

        /// <summary>
        /// PUSH (RFC 8765 §6.3): a server tells a client what was added and
        /// removed.
        /// </summary>
        Push               = 0x0041,

        /// <summary>
        /// UNSUBSCRIBE (RFC 8765 §6.4): a client ends a subscription.
        /// </summary>
        Unsubscribe        = 0x0042,

        /// <summary>
        /// RECONFIRM (RFC 8765 §6.5): a client tells a server that a record it
        /// was pushed may no longer be true.
        /// </summary>
        Reconfirm          = 0x0043

    }

}
