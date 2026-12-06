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
    /// Where a client's DNS Stateful Operations session stands (RFC 8490 §5.1).
    /// </summary>
    public enum DSOSessionStates
    {

        /// <summary>
        /// No session: none was asked for, or the last one has ended.
        /// </summary>
        None,

        /// <summary>
        /// A Keepalive has been sent to establish a session, and its response
        /// has not arrived.
        /// </summary>
        Establishing,

        /// <summary>
        /// The server answered the Keepalive with NOERROR: its session timeouts
        /// are in force.
        /// </summary>
        Established

    }


    /// <summary>
    /// How an attempt to establish a DSO session came out.
    /// </summary>
    public enum DSOEstablishmentResults
    {

        /// <summary>
        /// The server answered the Keepalive with NOERROR (RFC 8490 §5.1.2).
        /// </summary>
        Established,

        /// <summary>
        /// The server answered with another RCODE - NOTIMP from a server that
        /// does not know the DSO opcode, DSOTYPENI, or any other (§5.1.1). Plain
        /// DNS goes on on the connection; DSO is not tried with this server for
        /// a while.
        /// </summary>
        NotSupported,

        /// <summary>
        /// The server is known not to support DSO from an attempt not long ago,
        /// and nothing was sent (§6.6.3.3).
        /// </summary>
        KnownNotToSupport,

        /// <summary>
        /// The server did not answer the Keepalive in time. Its state is unknown,
        /// so the connection was forcibly aborted (§5.1.1).
        /// </summary>
        NoResponse,

        /// <summary>
        /// The server dropped the connection rather than answer (§5.1.1).
        /// </summary>
        ConnectionDropped,

        /// <summary>
        /// No connection to the server could be made, or the Keepalive could not
        /// be written to it.
        /// </summary>
        ConnectionFailed,

        /// <summary>
        /// The server ended an earlier session with a Retry Delay that has not
        /// passed yet: the client does not connect to it before then (§6.6.3).
        /// </summary>
        RetryDelay,

        /// <summary>
        /// The server sent something a compliant server never sends, and the
        /// connection was forcibly aborted (§5.3.1, §6.6.3.1).
        /// </summary>
        ProtocolError

    }


    /// <summary>
    /// How an attempt to establish a DSO session came out, and what it left.
    /// </summary>
    /// <param name="Result">How it came out.</param>
    /// <param name="ResponseCode">The RCODE of the server's response to the Keepalive, if one arrived.</param>
    /// <param name="InactivityTimeout">The inactivity timeout the server granted; <see cref="Timeout.InfiniteTimeSpan"/> for infinity.</param>
    /// <param name="KeepaliveInterval">The keepalive interval the server granted; <see cref="Timeout.InfiniteTimeSpan"/> for infinity.</param>
    /// <param name="Until">For a server that does not support DSO, or that asked for a Retry Delay: until when the client leaves it be.</param>
    public sealed record DSOEstablishment(DSOEstablishmentResults  Result,
                                          DNSResponseCodes?        ResponseCode        = null,
                                          TimeSpan?                InactivityTimeout   = null,
                                          TimeSpan?                KeepaliveInterval   = null,
                                          DateTimeOffset?          Until               = null)
    {

        /// <summary>
        /// Whether the session is established.
        /// </summary>
        public Boolean IsEstablished
            => Result == DSOEstablishmentResults.Established;

    }

}
