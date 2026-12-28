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

using org.GraphDefined.Vanaheimr.TOTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP
{

    /// <summary>
    /// Validates a standalone <c>TOTP</c> request header (Section 6 of the TOTP HTTP
    /// Authentication specification) when no <c>Authorization</c> header is present.
    /// </summary>
    public delegate Task<HTTPAuthenticatedIdentity?> TOTPHeaderAuthenticator(
        TOTPHTTPHeader                    TOTPHeader,
        List<(string Name, string Value)> RequestHeaders,
        CancellationToken                 CancellationToken
    );

    /// <summary>
    /// The generic RFC 9110 Section 11 authentication framework — the scheme-agnostic
    /// plumbing that sits in front of application logic: it reads the request's
    /// <c>Authorization</c> header, dispatches to whichever registered
    /// <see cref="IHTTPAuthenticationScheme"/> matches, and — when no credentials
    /// are present or none validate — answers <c>401 Unauthorized</c> with a
    /// <c>WWW-Authenticate</c> challenge for every registered scheme (RFC 9110,
    /// Sections 11.6.1 / 15.5.2). It never validates credentials itself; each
    /// scheme defers that to an app callback, so `Core` stays BCL-only and free of
    /// any credential store.
    ///
    /// Optionally, an <see cref="HTTPAuthenticator"/> may also be configured with a
    /// <see cref="TOTPHeaderAuthenticator"/> for the standalone <c>TOTP</c> request
    /// header (Section 6 of the TOTP HTTP Authentication specification). Per
    /// Section 6.3, when any <c>Authorization</c> header field is present, it is
    /// evaluated alone and the authenticator never falls back to <c>TOTP</c>.
    ///
    /// This is version-independent (RFC 9110), so it lives in the shared library
    /// and is reusable in front of any transport. It composes with a semantics
    /// layer by wrapping that transport's final request-handler delegate.
    ///
    /// The sentence above was true of the design and not of the file until
    /// 2026-09-24: this type, the scheme interface, the four schemes, the
    /// credential parser and the identity all sat under <c>HTTP2/</c>, which is
    /// what made RFC 7616 Digest unreachable from HTTP/1.x (finding H-3 of the
    /// HTTP/1.1 conformance suite). Moving them changed no behaviour.
    /// </summary>
    public sealed class HTTPAuthenticator
    {

        private readonly string                                   realm;
        private readonly IReadOnlyList<IHTTPAuthenticationScheme> schemes;
        private readonly TOTPHeaderAuthenticator?                 totpHeaderAuthenticator;

        /// <param name="Realm">The protection space (RFC 9110, Section 11.5) named in every challenge.</param>
        /// <param name="Schemes">The accepted schemes, in the order they'll be advertised in the challenge.</param>
        public HTTPAuthenticator(string Realm, params IHTTPAuthenticationScheme[] Schemes)
        {
            if (Schemes.Length == 0)
                throw new ArgumentException("At least one authentication scheme is required", nameof(Schemes));

            realm   = Realm;
            schemes = Schemes;
        }

        /// <param name="Realm">The protection space (RFC 9110, Section 11.5) named in every challenge.</param>
        /// <param name="TOTPHeaderAuthenticator">
        /// Optional validator for the standalone <c>TOTP</c> request header (Section 6).
        /// Only invoked when no <c>Authorization</c> header field is present (Section 6.3).
        /// </param>
        /// <param name="Schemes">The accepted <c>Authorization</c> schemes, in the order they'll be advertised in the challenge.</param>
        public HTTPAuthenticator(string                              Realm,
                                 TOTPHeaderAuthenticator?            TOTPHeaderAuthenticator,
                                 params IHTTPAuthenticationScheme[]  Schemes)
        {
            if (Schemes.Length == 0 && TOTPHeaderAuthenticator is null)
                throw new ArgumentException("At least one authentication scheme or a TOTP header authenticator is required", nameof(Schemes));

            realm                   = Realm;
            totpHeaderAuthenticator = TOTPHeaderAuthenticator;
            schemes                 = Schemes;
        }

        /// <summary>
        /// Attempt to authenticate a request from its headers. Returns the identity
        /// if a registered scheme (or, when no <c>Authorization</c> header is present,
        /// the configured <see cref="TOTPHeaderAuthenticator"/>) validated the credentials,
        /// or null if there were no credentials, the scheme is unsupported, or validation
        /// failed — in which case the caller should reply with <see cref="BuildChallengeHeaders"/>.
        /// </summary>
        public async Task<HTTPAuthenticatedIdentity?> AuthenticateAsync(
            List<(string Name, string Value)> RequestHeaders,
            CancellationToken                 CancellationToken)
        {

            var     hasAuthorizationHeader = false;
            string? authorization          = null;

            foreach (var header in RequestHeaders)
            {
                if (string.Equals(header.Name, "authorization", StringComparison.OrdinalIgnoreCase))
                {
                    hasAuthorizationHeader = true;
                    authorization ??= header.Value;
                }
            }

            if (hasAuthorizationHeader)
            {

                // Section 6.3 Precedence: When ANY Authorization header is present,
                // evaluate Authorization alone — never fall back to the TOTP header,
                // even if Authorization is empty, malformed, or uses another scheme.
                if (string.IsNullOrEmpty(authorization))
                    return null;

                // "auth-scheme SP credentials" (RFC 9110, Section 11.6.2).
                var space       = authorization.IndexOf(' ');
                var schemeName  = space < 0 ? authorization : authorization[..space];
                var credentials = space < 0 ? ""            : authorization[(space + 1)..];

                var scheme = schemes.FirstOrDefault(s => string.Equals(s.SchemeName, schemeName, StringComparison.OrdinalIgnoreCase));

                if (scheme is null)
                    return null;   // Unsupported scheme — challenge with what we do support.

                // The request's method + target, which a challenge-binding scheme (Digest)
                // folds into its hash; Basic/Bearer/TOTP ignore them.
                var method = HTTPMethod.TryParse(RequestHeaders.FirstOrDefault(h => h.Name == ":method").Value) ?? HTTPMethod.GET;
                var target = RequestHeaders.FirstOrDefault(h => h.Name == ":path").Value   ?? "/";

                return await scheme.AuthenticateAsync(credentials, method, target, CancellationToken);

            }

            if (totpHeaderAuthenticator is not null)
            {

                string? totpValue = null;
                var     totpCount = 0;

                foreach (var header in RequestHeaders)
                {
                    if (string.Equals(header.Name, "totp", StringComparison.OrdinalIgnoreCase))
                    {
                        totpValue = header.Value;
                        totpCount++;
                    }
                }

                // Reject missing or duplicate TOTP headers.
                if (totpCount != 1 || string.IsNullOrEmpty(totpValue))
                    return null;

                if (!TOTPHTTPHeader.TryParse(totpValue, out var parsedTOTPHeader, out _) ||
                    parsedTOTPHeader is null)
                {
                    return null;
                }

                var identity = await totpHeaderAuthenticator(parsedTOTPHeader, RequestHeaders, CancellationToken);

                if (identity is null)
                    return null;

                return identity.AuthenticatedViaTOTPHeader
                           ? identity
                           : new HTTPAuthenticatedIdentity {
                                 Name                       = identity.Name,
                                 Claims                     = identity.Claims,
                                 AuthenticatedViaTOTPHeader = true
                             };

            }

            return null;

        }

        /// <summary>
        /// The <c>WWW-Authenticate</c> response header fields for a 401 — one per
        /// registered scheme (RFC 9110, Section 11.6.1 permits, and this uses,
        /// multiple challenges so the client can pick a scheme it supports).
        /// </summary>
        public List<(string Name, string Value)> BuildChallengeHeaders()
            => schemes.Select(s => ("www-authenticate", s.BuildChallenge(realm))).ToList();

        /// <summary>
        /// Enforce Section 6.4 of the TOTP HTTP Authentication specification on a
        /// <c>Cache-Control</c> response header value: responses authenticated via the
        /// standalone <c>TOTP</c> request header MUST carry unqualified <c>private</c>
        /// or <c>no-store</c>, and MUST NOT carry <c>public</c>.
        /// </summary>
        public static string EnsurePrivateCacheControl(string? ExistingCacheControl)
        {

            if (string.IsNullOrWhiteSpace(ExistingCacheControl))
                return "private";

            var directives           = SplitCacheControlDirectives(ExistingCacheControl);
            var filtered             = new List<string>(directives.Count + 1);
            var hasPrivateOrNoStore  = false;

            foreach (var directive in directives)
            {

                var equalsIndex = directive.IndexOf('=');
                var name        = (equalsIndex < 0 ? directive : directive[..equalsIndex]).Trim();

                if (string.Equals(name, "public", StringComparison.OrdinalIgnoreCase))
                    continue;

                // Only unqualified "private" (not private="field") or "no-store"
                // prevents shared caches from storing the entire response (RFC 9111 §5.2.2).
                if (equalsIndex < 0 &&
                    (string.Equals(name, "private",  StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(name, "no-store", StringComparison.OrdinalIgnoreCase)))
                {
                    hasPrivateOrNoStore = true;
                }

                filtered.Add(directive);

            }

            if (!hasPrivateOrNoStore)
                filtered.Insert(0, "private");

            return string.Join(", ", filtered);

        }

        private static List<string> SplitCacheControlDirectives(string Value)
        {

            var result   = new List<string>();
            var start    = 0;
            var inQuotes = false;
            var escaped  = false;

            for (var i = 0; i < Value.Length; i++)
            {

                var ch = Value[i];

                if (escaped)
                {
                    escaped = false;
                    continue;
                }

                if (inQuotes && ch == '\\')
                {
                    escaped = true;
                    continue;
                }

                if (ch == '"')
                {
                    inQuotes = !inQuotes;
                    continue;
                }

                if (!inQuotes && ch == ',')
                {
                    var segment = Value[start..i].Trim();
                    if (segment.Length > 0)
                        result.Add(segment);
                    start = i + 1;
                }

            }

            if (start <= Value.Length)
            {
                var tail = Value[start..].Trim();
                if (tail.Length > 0)
                    result.Add(tail);
            }

            return result;

        }

    }

}
