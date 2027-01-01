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

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// What a DNS Push client needs of the DSO session it subscribes in (RFC 8490):
    /// the session of a connection - TCP, TLS, an SSH channel - in
    /// <see cref="DNSStreamDSO"/>, or the session that a protocol of its own carries
    /// message by message in <see cref="DNSDelegatedDSO"/>, as OCPP does
    /// (white paper "DNS Push for OCPP", section 4.3).
    /// </summary>
    internal interface IDNSDSOChannel
    {

        /// <summary>
        /// Takes every unidirectional message from the server that the session does not
        /// take itself - a PUSH -, with the connection it came on and its wire format.
        /// A text says why it was a fatal error (RFC 8490 §5.4.5); null where it was not.
        /// </summary>
        Func<Int32, DSOMessage, Byte[], String?>?  OnUnidirectional    { get; set; }

        /// <summary>
        /// The session of the given connection is over.
        /// </summary>
        event Action<Int32>?                        SessionEnded;

        /// <summary>
        /// The connection whose session is established, if one is.
        /// </summary>
        Int32?                                      EstablishedConnection   { get; }

        /// <summary>
        /// Until when a Retry Delay keeps the client away from the server.
        /// </summary>
        DateTimeOffset?                             RetryNotBefore          { get; }

        /// <summary>
        /// Until when the server is known not to do DSO.
        /// </summary>
        DateTimeOffset?                             NotSupportedUntil       { get; }

        /// <summary>
        /// The SUBSCRIBEs the server turned down, whose retry delay holds back every further
        /// SUBSCRIBE to it (RFC 8765 §6.2.2).
        /// </summary>
        DNSSubscribeHold                            SubscribeHold           { get; }

        /// <summary>
        /// Send a DSO request on the established session and wait for its response; null
        /// where there is no session, the request did not go out, or no response came.
        /// A SUBSCRIBE given up on while its response is still to come is unsubscribed
        /// (RFC 8765 §6.4.1), before the cancellation is thrown.
        /// </summary>
        Task<(Int32 Connection, DSOMessage Response)?> RequestAsync(DSOTLV             PrimaryTLV,
                                                                   Boolean            StartsLongLived,
                                                                   CancellationToken  CancellationToken);

        /// <summary>
        /// Send a DSO unidirectional message on the established session of the given
        /// connection, or of whichever is established for null.
        /// </summary>
        Task<Boolean> SendUnidirectionalAsync(DSOTLV             PrimaryTLV,
                                              Int32?             Connection,
                                              CancellationToken  CancellationToken);

        /// <summary>
        /// A long-lived operation on the session of the given connection has ended.
        /// </summary>
        void EndLongLived(Int32 Connection);

    }

}
