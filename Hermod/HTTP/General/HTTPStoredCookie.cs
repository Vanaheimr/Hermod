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

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP
{

    /// <summary>
    /// A cookie as an <see cref="HTTPCookieJar"/> keeps it: what the server sent,
    /// and what only the request it answered could say about it — the domain and
    /// the path it goes back to, and when it expires
    /// (draft-ietf-httpbis-rfc6265bis-22, Section 5.7).
    /// </summary>
    public sealed class HTTPStoredCookie
    {

        #region Properties

        /// <summary>
        /// The cookie as the server sent it.
        /// </summary>
        public HTTPCookie       Cookie      { get; }

        /// <summary>
        /// The host the cookie goes back to, or the domain, in lower case and
        /// with its internationalized labels as A-labels.
        /// </summary>
        public String           Domain      { get; }

        /// <summary>
        /// Whether the cookie goes back to <see cref="Domain"/> alone, and not
        /// to the hosts below it.
        /// </summary>
        public Boolean          HostOnly    { get; }

        /// <summary>
        /// The path the cookie goes back to, and to what is below it.
        /// </summary>
        public String           Path        { get; }

        /// <summary>
        /// When the cookie was stored first. A cookie that replaces another
        /// keeps the time of the one before.
        /// </summary>
        public DateTimeOffset   Created     { get; }

        /// <summary>
        /// When the cookie expires, or null for one that ends with the session.
        /// </summary>
        public DateTimeOffset?  Expires     { get; }

        /// <summary>
        /// The place of the first cookie of this name, domain and path among all
        /// the jar has stored: the order of their creation, where the clock
        /// gives two the same time.
        /// </summary>
        internal Int64          Sequence    { get; }

        /// <summary>
        /// The jar's count of uses when this cookie was stored or sent last.
        /// </summary>
        internal Int64          LastAccess  { get; set; }

        #endregion

        #region Constructor(s)

        internal HTTPStoredCookie(HTTPCookie       Cookie,
                                  String           Domain,
                                  Boolean          HostOnly,
                                  String           Path,
                                  DateTimeOffset   Created,
                                  DateTimeOffset?  Expires,
                                  Int64            Sequence,
                                  Int64            LastAccess)
        {

            this.Cookie      = Cookie;
            this.Domain      = Domain;
            this.HostOnly    = HostOnly;
            this.Path        = Path;
            this.Created     = Created;
            this.Expires     = Expires;
            this.Sequence    = Sequence;
            this.LastAccess  = LastAccess;

        }

        #endregion


        #region (override) ToString()

        /// <summary>
        /// The cookie without its value, which is a secret more often than not.
        /// </summary>
        public override String ToString()

            => $"{Cookie.Name} for {(HostOnly ? "" : "*.")}{Domain}{Path}";

        #endregion

    }

}
