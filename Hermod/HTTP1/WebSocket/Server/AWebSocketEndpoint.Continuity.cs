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

using System.Collections.Concurrent;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.WebSocket
{

    /// <summary>
    /// What the token a newcomer presented names (white paper "EVQI Transport", section 12.5).
    /// </summary>
    public enum WebSocketContinuityProof
    {

        /// <summary>
        /// It presented none, one this server does not know, one of another identity, or one that was used
        /// already - or not over TLS: it is judged as any newcomer.
        /// </summary>
        None,

        /// <summary>
        /// The token of a connection of its identity that is still on the books: that connection's client,
        /// coming back. It replaces that connection at once, under every policy.
        /// </summary>
        CurrentConnection,

        /// <summary>
        /// The token of a connection of its identity that ended within <see cref="AWebSocketEndpoint.TokenGrace"/>:
        /// the previous holder of the identity, coming back. Where another client holds the identity now, it
        /// changed hands while its holder was away (T3) - an alarm, and only with
        /// <see cref="AWebSocketEndpoint.PreferPreviousHolder"/> does the previous holder displace it.
        /// </summary>
        PreviousHolder

    }


    public abstract partial class AWebSocketEndpoint
    {

        #region (class) TokenOnBooks

        /// <summary>
        /// A token this server gave, the books of the identity it is of, and its connection while that is on
        /// them - or when it ended.
        /// </summary>
        private sealed class TokenOnBooks(String                     Books,
                                          WebSocketServerConnection  Connection)
        {

            public String                      Books       { get; }      = Books;

            public WebSocketServerConnection?  Connection  { get; set; } = Connection;

            public DateTimeOffset?             EndedAt     { get; set; }

        }

        #endregion

        #region Data

        private readonly ConcurrentDictionary<String, TokenOnBooks>               continuityTokens  = new (StringComparer.Ordinal);
        private readonly ConcurrentDictionary<WebSocketServerConnection, String>  tokenOf           = new (ReferenceEqualityComparer.Instance);

        #endregion

        #region Properties

        /// <summary>
        /// Whether this server gives its connections continuity tokens, and honours them (white paper "EVQI
        /// Transport", section 12.5): over TLS, for the connections <see cref="DuplicateIdentityOf"/> names an
        /// identity of. On by default; a client that knows nothing of them sends none and is probed as before.
        /// </summary>
        public Boolean       ContinuityTokens        { get; set; } = true;

        /// <summary>
        /// How long the token of a connection that ended is remembered (TokenGrace, 24 h by default).
        /// </summary>
        public TimeSpan      TokenGrace              { get; set; } = WebSocketContinuity.DefaultGrace;

        /// <summary>
        /// Whether the previous holder of an identity, coming back with its token within
        /// <see cref="TokenGrace"/>, displaces the client that holds the identity now - instead of being judged
        /// as any newcomer, with an alarm either way (section 12.5, T3). Off by default.
        /// </summary>
        public Boolean       PreferPreviousHolder    { get; set; }

        /// <summary>
        /// The clock <see cref="TokenGrace"/> is counted by.
        /// </summary>
        public TimeProvider  ContinuityClock         { get; set; } = TimeProvider.System;

        /// <summary>
        /// How many tokens this server remembers: of the connections on its books, and of those that ended
        /// within <see cref="TokenGrace"/>.
        /// </summary>
        public Int32         RememberedTokens
            => continuityTokens.Count;

        #endregion


        #region ContinuityTokenOf(Connection)

        /// <summary>
        /// The token the given connection was given with its 101, or null where it was given none.
        /// </summary>
        /// <param name="Connection">A connection of this server.</param>
        public String? ContinuityTokenOf(WebSocketServerConnection Connection)

            => tokenOf.TryGetValue(Connection, out var token)
                   ? token
                   : null;

        #endregion

        #region (private) PresentedProof(Connection, Request, Books, out Token)

        /// <summary>
        /// What the token the newcomer presented names, for the given books - and the token, where it names
        /// anything.
        /// </summary>
        private WebSocketContinuityProof PresentedProof(WebSocketServerConnection  Connection,
                                                        HTTPRequest                Request,
                                                        String                     Books,
                                                        out String?                Token)
        {

            Token = null;

            if (!ContinuityTokens || !OverTLS(Connection))
                return WebSocketContinuityProof.None;

            PruneTokens();

            var presented = Request.GetHeaderField(WebSocketContinuity.PreviousConnectionHeader)?.Trim();

            if (!WebSocketContinuity.IsWellFormed(presented) ||
                !continuityTokens.TryGetValue(presented!, out var onBooks) ||
                 onBooks.Books != Books)
            {
                return WebSocketContinuityProof.None;
            }

            Token = presented;

            if (onBooks.Connection is WebSocketServerConnection current && !current.IsClosed)
                return WebSocketContinuityProof.CurrentConnection;

            return onBooks.EndedAt is DateTimeOffset endedAt && ContinuityClock.GetUtcNow() - endedAt <= TokenGrace
                       ? WebSocketContinuityProof.PreviousHolder
                       : WebSocketContinuityProof.None;

        }

        #endregion

        #region (private) ConnectionOfToken(Token)

        /// <summary>
        /// The connection a token names, while it is on the books.
        /// </summary>
        private WebSocketServerConnection? ConnectionOfToken(String Token)

            => continuityTokens.TryGetValue(Token, out var onBooks)
                   ? onBooks.Connection
                   : null;

        #endregion

        #region (private) UseToken(Token)

        /// <summary>
        /// A token works once: forgotten as it is used.
        /// </summary>
        private void UseToken(String? Token)
        {

            if (Token is null || !continuityTokens.TryRemove(Token, out var onBooks))
                return;

            if (onBooks.Connection is WebSocketServerConnection connection)
                tokenOf.TryRemove(KeyValuePair.Create(connection, Token));

        }

        #endregion

        #region (private) GiveToken(Books, Connection)

        /// <summary>
        /// A fresh token for a newcomer let in under the given books - over TLS, and where tokens are given.
        /// </summary>
        private void GiveToken(String                     Books,
                               WebSocketServerConnection  Connection)
        {

            if (!ContinuityTokens || !OverTLS(Connection))
                return;

            var token = WebSocketContinuity.NewToken();

            continuityTokens[token] = new TokenOnBooks(Books, Connection);
            tokenOf[Connection]     = token;

        }

        #endregion

        #region (private) TokenEnded(Connection)

        /// <summary>
        /// The connection left the books: its token is remembered for <see cref="TokenGrace"/>, as the one of
        /// the identity's previous holder.
        /// </summary>
        private void TokenEnded(WebSocketServerConnection Connection)
        {

            if (!tokenOf.TryRemove(Connection, out var token) ||
                !continuityTokens.TryGetValue(token, out var onBooks))
            {
                return;
            }

            onBooks.Connection = null;
            onBooks.EndedAt    = ContinuityClock.GetUtcNow();

        }

        #endregion

        #region (private) PruneTokens()

        /// <summary>
        /// Forget the tokens of connections that ended longer than <see cref="TokenGrace"/> ago.
        /// </summary>
        private void PruneTokens()
        {

            var now = ContinuityClock.GetUtcNow();

            foreach (var (token, onBooks) in continuityTokens)
                if (onBooks.EndedAt is DateTimeOffset endedAt && now - endedAt > TokenGrace)
                    continuityTokens.TryRemove(KeyValuePair.Create(token, onBooks));

        }

        #endregion

        #region (private static) OverTLS(Connection)

        /// <summary>
        /// Whether the connection runs over TLS: a token goes nowhere else, both ways.
        /// </summary>
        private static Boolean OverTLS(WebSocketServerConnection Connection)

            => Connection.IsOverTLS;

        #endregion

        #region (private static) WithContinuityToken(Response, Token)

        /// <summary>
        /// The given 101 with the connection's token in <see cref="WebSocketContinuity.TokenHeader"/>.
        /// </summary>
        private static HTTPResponse WithContinuityToken(HTTPResponse  Response,
                                                        String        Token)
        {

            var headerLines = new List<String> { Response.FirstPDULine };

            foreach (var line in Response.RawHTTPHeader.Split('\n').Skip(1))
            {

                var headerLine = line.TrimEnd('\r');

                if (headerLine.Length > 0 &&
                   !headerLine.StartsWith(WebSocketContinuity.TokenHeader + ":", StringComparison.OrdinalIgnoreCase))
                {
                    headerLines.Add(headerLine);
                }

            }

            headerLines.Add($"{WebSocketContinuity.TokenHeader}: {Token}");

            return new HTTPResponse(
                       Response.Timestamp,
                       Response.HTTPSource,
                       Response.LocalSocket,
                       Response.RemoteSocket,
                       String.Join("\r\n", headerLines),
                       Response.HTTPRequest,
                       Response.HTTPBody,
                       SubprotocolResponse:  Response.SubprotocolResponse,
                       EventTrackingId:      Response.EventTrackingId,
                       Runtime:              Response.Runtime,
                       CancellationToken:    Response.CancellationToken
                   );

        }

        #endregion

    }

}
