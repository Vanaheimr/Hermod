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

using System.Security.Cryptography;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.WebSocket
{

    /// <summary>
    /// The continuity token of a WebSocket connection (white paper "EVQI Transport", section 12.5; decision
    /// 22): with its 101, the server gives every connection of an identity a fresh random token, which the
    /// client presents on its next connection. A newcomer that presents the token of the identity's current
    /// connection is that connection's client coming back - its old socket still open at the server - and
    /// replaces it at once, without a probe. A probe cannot tell it from another client with the same
    /// credentials; the token can, as nobody who never saw that TLS session has it.
    /// </summary>
    /// <remarks>
    /// The token is no credential: the newcomer authenticates as any other. It is sent over TLS only, both
    /// ways. Each connection gets a new one, so that a token works once.
    /// </remarks>
    public static class WebSocketContinuity
    {

        /// <summary>
        /// The response header of the 101 that carries the connection's token.
        /// </summary>
        public const String TokenHeader              = "OCPP-Connection-Token";

        /// <summary>
        /// The request header of an upgrade that presents the token of the client's previous connection.
        /// </summary>
        public const String PreviousConnectionHeader = "OCPP-Previous-Connection";

        /// <summary>
        /// How long a server remembers the token of a connection that ended (TokenGrace): a newcomer that
        /// presents it while another client holds the identity is its previous holder coming back.
        /// </summary>
        public static readonly TimeSpan DefaultGrace = TimeSpan.FromHours(24);

        /// <summary>
        /// The length of a token as text: 128 bit, base64url without padding.
        /// </summary>
        public const Int32 TokenLength = 22;

        /// <summary>
        /// A fresh token: 128 random bits, base64url without padding.
        /// </summary>
        public static String NewToken()

            => Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)).
                   TrimEnd('=').
                   Replace('+', '-').
                   Replace('/', '_');

        /// <summary>
        /// Whether the given text is a token as this side makes them: anything else that is presented is not
        /// looked up at all.
        /// </summary>
        /// <param name="Text">What a header said.</param>
        public static Boolean IsWellFormed(String? Text)

            => Text is not null &&
               Text.Length == TokenLength &&
               Text.All(c => c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_');

    }

}
