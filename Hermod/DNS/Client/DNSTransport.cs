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

    public enum DNSTransport
    {

        /// <summary>
        /// Normal binary transport over UDP.
        /// </summary>
        UDP,


        /// <summary>
        /// Normal binary transport over TCP.
        /// </summary>
        TCP,

        /// <summary>
        /// Encrypted binary transport over TLS.
        /// </summary>
        TLS,


        /// <summary>
        /// DNS-over-HTTP without encryption.
        /// </summary>
        HTTP,

        /// <summary>
        /// DNS-over-HTTP (DoH) without encryption and with binary payloads.
        /// </summary>
        HTTP_Binary,

        /// <summary>
        /// DNS-over-HTTP (DoH) without encryption and with JSON payloads.
        /// </summary>
        HTTP_JSON,


        /// <summary>
        /// DNS-over-HTTPS (DoH)
        /// </summary>
        HTTPS,

        /// <summary>
        /// DNS-over-HTTPS (DoH) with binary payloads.
        /// </summary>
        HTTPS_Binary,

        /// <summary>
        /// DNS-over-HTTPS (DoH) with JSON payloads.
        /// </summary>
        HTTPS_JSON,

        /// <summary>
        /// DNS-over-HTTPS (DoH) using HTTP GET with base64url-encoded query (RFC 8484 Section 4.1).
        /// </summary>
        HTTPS_GET,


        /// <summary>
        /// DNS-over-SSH: the byte stream of DNS over TCP in a channel of an SSH connection, as the
        /// subsystem "dns@open.charging.cloud" (the white paper "DNS-over-SSH"). Encrypted, and the
        /// server knows the client by its SSH login.
        /// </summary>
        /// <remarks>
        /// The last value, so that the numbers of the others stay what they were. An address and a
        /// port do not make a client for it: it needs a login, credentials and a rule for the
        /// server's host key - or an SSH connection that exists already. See <see cref="DNSSSHClient"/>.
        /// </remarks>
        SSH,


        /// <summary>
        /// The queries are handed to a delegate, in batches, and their answers taken back from it:
        /// for a protocol that carries DNS messages as messages of its own - DNS over OCPP, whose
        /// message ResolveDNS takes up to 16 queries (the white paper "DNS over OCPP").
        /// </summary>
        /// <remarks>
        /// After SSH, so that the numbers of the others stay what they were. The server has neither
        /// an address nor a port: it is named by <see cref="DNSServerDelegate.Name"/>, and is as
        /// authentic and as encrypted as whatever carries the messages. See
        /// <see cref="DNSDelegatedClient"/> and <see cref="DNSServerConfig.Delegated(DNSServerDelegate, TimeSpan?)"/>.
        /// </remarks>
        Delegated

    }

}
