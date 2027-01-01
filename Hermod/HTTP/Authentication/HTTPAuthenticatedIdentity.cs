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

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP
{

    /// <summary>
    /// Handler shape for a request that has already been authenticated — the same
    /// as the transport's own request-handler delegate, but with the caller's
    /// identity threaded in. The HTTP/2 stack produces one for you through
    /// <c>HTTPAuthentication.RequireAuthentication</c>.
    /// </summary>
    public delegate Task<(List<(string Name, string Value)> ResponseHeaders, byte[]? ResponseBody)>
        HTTPAuthenticatedRequestHandler(
            HTTPAuthenticatedIdentity         Identity,
            UInt32                            StreamId,
            List<(string Name, string Value)> RequestHeaders,
            byte[]?                           RequestBody,
            CancellationToken                 CancellationToken
        );


    /// <summary>
    /// The outcome of a successful authentication: who the caller is, plus any
    /// scheme-specific claims an app wants to carry forward (e.g. scopes from a
    /// bearer token). Deliberately minimal — this framework authenticates
    /// (proves identity), it doesn't authorize (decide permissions); that's the
    /// app's job with the identity in hand.
    /// </summary>
    public sealed class HTTPAuthenticatedIdentity
    {
        public required string                              Name                       { get; init; }
        public          IReadOnlyDictionary<string, string> Claims                     { get; init; } = new Dictionary<string, string>();

        /// <summary>
        /// Whether this request was authenticated via the standalone <c>TOTP</c>
        /// request header (Section 6 of the TOTP HTTP Authentication specification),
        /// rather than via <c>Authorization</c>. Responses to such requests MUST
        /// carry <c>Cache-Control: private</c> or <c>Cache-Control: no-store</c>
        /// (Section 6.4).
        /// </summary>
        public          bool                                AuthenticatedViaTOTPHeader { get; init; }
    }

}
