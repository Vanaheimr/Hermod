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

using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP
{

    /// <summary>
    /// The cookie store of an HTTP client: it keeps the cookies servers set, and
    /// says which of them a request carries (draft-ietf-httpbis-rfc6265bis-22,
    /// Sections 5.7 and 5.8). It knows no HTTP version and no connection, so
    /// clients of several versions and to several servers can share one.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Safe to use from several threads at once. The cookies are held in memory
    /// only: they are credentials, and where to keep them is the application's
    /// decision. The jar is the session: <see cref="EndSession"/> removes the
    /// cookies that end with it.
    /// </para>
    /// <para>
    /// Only "https" and "wss" are a secure connection here, "localhost" over
    /// plain "http" is not. A request has no site it comes from, as one a user
    /// types into a browser has none, so SameSite is kept and restricts
    /// nothing (Section 5.2).
    /// </para>
    /// <para>
    /// A cookie beyond US-ASCII, which a server must not send, is held as a
    /// character per octet. The clients convert where they read a field as UTF-8.
    /// </para>
    /// </remarks>
    public sealed class HTTPCookieJar
    {

        #region Data

        /// <summary>
        /// The most cookies of one domain by default, the least Section 6.1 asks for.
        /// </summary>
        public const           Int32     DefaultMaxCookiesPerDomain  = 50;

        /// <summary>
        /// The most cookies in all by default, the least Section 6.1 asks for.
        /// </summary>
        public const           Int32     DefaultMaxCookies           = 3000;

        /// <summary>
        /// The longest a cookie is kept, whatever its server asks for (Sections 5.6.1 and 5.6.2).
        /// </summary>
        public static readonly TimeSpan  MaxLifetime                 = TimeSpan.FromDays(400);

        private static readonly IdnMapping                                    idn      = new();

        private        readonly Lock                                          jarLock  = new();

        /// <summary>
        /// The cookies by their domain, so that a request looks at those of its
        /// host and of the domains above it alone.
        /// </summary>
        private        readonly Dictionary<String, List<HTTPStoredCookie>>    cookies  = new (StringComparer.Ordinal);

        private        readonly TimeProvider                                  timeProvider;

        private                 Int32                                         count;
        private                 Int64                                         stored;
        private                 Int64                                         uses;

        #endregion

        #region Properties

        /// <summary>
        /// The most cookies kept of one domain. One more, and the one used
        /// longest ago goes, those without Secure first.
        /// </summary>
        public Int32  MaxCookiesPerDomain    { get; }

        /// <summary>
        /// The most cookies kept in all. One more, and the one used longest ago goes.
        /// </summary>
        public Int32  MaxCookies             { get; }

        /// <summary>
        /// The cookies in the jar, in the order of their creation.
        /// </summary>
        public IReadOnlyList<HTTPStoredCookie> Cookies
        {
            get
            {
                lock (jarLock)
                {
                    RemoveExpired(timeProvider.GetUtcNow());
                    return [.. cookies.Values.SelectMany(cookie => cookie).OrderBy(cookie => cookie.Sequence)];
                }
            }
        }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a cookie jar.
        /// </summary>
        /// <param name="MaxCookiesPerDomain">The most cookies kept of one domain.</param>
        /// <param name="MaxCookies">The most cookies kept in all.</param>
        /// <param name="TimeProvider">The clock cookies expire by.</param>
        public HTTPCookieJar(Int32          MaxCookiesPerDomain   = DefaultMaxCookiesPerDomain,
                             Int32          MaxCookies            = DefaultMaxCookies,
                             TimeProvider?  TimeProvider          = null)
        {

            ArgumentOutOfRangeException.ThrowIfLessThan(MaxCookiesPerDomain, 1);
            ArgumentOutOfRangeException.ThrowIfLessThan(MaxCookies,          1);

            this.MaxCookiesPerDomain  = MaxCookiesPerDomain;
            this.MaxCookies           = MaxCookies;
            this.timeProvider         = TimeProvider ?? System.TimeProvider.System;

        }

        #endregion


        #region Store     (Scheme, Authority, Path, SetCookieLines)

        /// <summary>
        /// Store the cookies of a response. A line that is no cookie, or one this
        /// host may not set, is skipped, as every user agent does.
        /// </summary>
        /// <param name="Scheme">The scheme of the request that was answered.</param>
        /// <param name="Authority">The authority of that request, e.g. "example.com:8443".</param>
        /// <param name="Path">The path of that request, with or without a query.</param>
        /// <param name="SetCookieLines">The values of the Set-Cookie header fields, one cookie each.</param>
        /// <returns>How many of them were stored, or removed a cookie by having expired.</returns>
        public Int32 Store(URIScheme            Scheme,
                           String               Authority,
                           String               Path,
                           IEnumerable<String>  SetCookieLines)
        {

            var accepted = 0;

            foreach (var line in SetCookieLines)
            {
                if (HTTPCookie.TryParse(line, out var cookie) &&
                    Store(Scheme, Authority, Path, cookie))
                {
                    accepted++;
                }
            }

            return accepted;

        }

        #endregion

        #region Store     (Scheme, Authority, Path, Cookie)

        /// <summary>
        /// Store a cookie as if the response to a request had set it (Section 5.7).
        /// </summary>
        /// <param name="Scheme">The scheme of the request.</param>
        /// <param name="Authority">The authority of the request, e.g. "example.com:8443".</param>
        /// <param name="Path">The path of the request, with or without a query.</param>
        /// <param name="Cookie">The cookie.</param>
        /// <returns>False for a cookie this host may not set, or not over this scheme.</returns>
        public Boolean Store(URIScheme   Scheme,
                             String      Authority,
                             String      Path,
                             HTTPCookie  Cookie)
        {

            if (!TryCanonicalize(Authority, out var host, out var isIPAddress))
                return false;

            var secure  = IsSecure(Scheme);
            var domain  = Cookie.Domain;

            // Step 9: "co.uk" is nobody's to set cookies for, or shop.co.uk could
            // set those of bank.co.uk. A host that is a public suffix itself, as
            // "localhost" is by the rule that every top-level domain is one, may
            // still have a cookie of its own.
            if (domain is not null &&
                !isIPAddress       &&
                PublicSuffixList.GetRegistrableDomain(domain) is null)
            {

                if (domain != host)
                    return false;

                domain = null;

            }

            // Step 10.
            if (domain is not null && !DomainMatches(host, domain, isIPAddress))
                return false;

            // Step 13.
            if (Cookie.Secure && !secure)
                return false;

            var cookieDomain  = domain ?? host;
            var hostOnly      = domain is null;
            var path          = Cookie.Path ?? DefaultPath(Path);
            var name          = Cookie.Name.ToString();

            lock (jarLock)
            {

                var now = timeProvider.GetUtcNow();

                // Before anything is compared with them: an expired cookie is not
                // there any more, and must not keep another from being stored.
                RemoveExpired(now);

                // Step 16: over plain "http" anyone on the path can set a cookie,
                // and must not put one before, or in place of, a Secure one.
                if (!Cookie.Secure && !secure && HidesSecureCookie(name, cookieDomain, path))
                    return false;

                // Step 23: at most one of a name, domain, host-only-flag and path.
                if (!cookies.TryGetValue(cookieDomain, out var ofDomain))
                    cookies[cookieDomain] = ofDomain = [];

                var old = ofDomain.Find(cookie => cookie.HostOnly == hostOnly &&
                                                  cookie.Path     == path     &&
                                                  cookie.Cookie.Name.ToString() == name);

                if (old is not null)
                    Remove(ofDomain, old);

                var expires = ExpiryOf(Cookie, now);

                // A server removes a cookie by setting it expired.
                if (expires is null || expires > now)
                {

                    ofDomain.Add(new HTTPStoredCookie(
                                     Cookie,
                                     cookieDomain,
                                     hostOnly,
                                     path,
                                     old?.Created  ?? now,
                                     expires,
                                     old?.Sequence ?? ++stored,
                                     ++uses
                                 ));

                    count++;

                }

                RemoveExcess(cookieDomain, ofDomain);

            }

            return true;

        }

        #endregion

        #region CookiesFor(Scheme, Authority, Path)

        /// <summary>
        /// The value of the Cookie header field of a request, or null when the
        /// jar has no cookie for it (Section 5.8.3): "a=1; b=2", the cookie with
        /// the longest path first, and of two with paths of one length the older.
        /// </summary>
        /// <param name="Scheme">The scheme of the request.</param>
        /// <param name="Authority">The authority of the request, e.g. "example.com:8443".</param>
        /// <param name="Path">The path of the request, with or without a query.</param>
        public String? CookiesFor(URIScheme  Scheme,
                                  String     Authority,
                                  String     Path)
        {

            if (!TryCanonicalize(Authority, out var host, out var isIPAddress))
                return null;

            var secure   = IsSecure(Scheme);
            var path     = PathOf  (Path);
            var matches  = new List<HTTPStoredCookie>();

            lock (jarLock)
            {

                if (count == 0)
                    return null;

                var now = timeProvider.GetUtcNow();

                foreach (var domain in isIPAddress ? [ host ] : DomainsOf(host))
                {

                    if (!cookies.TryGetValue(domain, out var ofDomain))
                        continue;

                    foreach (var cookie in ofDomain)
                    {
                        if ((!cookie.HostOnly      || domain == host) &&
                            (!cookie.Cookie.Secure || secure)         &&
                            (cookie.Expires is null || cookie.Expires > now) &&
                            PathMatches(path, cookie.Path))
                        {
                            matches.Add(cookie);
                        }
                    }

                }

                if (matches.Count == 0)
                    return null;

                uses++;

                foreach (var cookie in matches)
                    cookie.LastAccess = uses;

            }

            return String.Join(
                       "; ",
                       matches.OrderByDescending(cookie => cookie.Path.Length).
                               ThenBy           (cookie => cookie.Sequence).
                               Select           (cookie => $"{cookie.Cookie.Name}={cookie.Cookie.Value}")
                   );

        }

        #endregion

        #region EndSession()

        /// <summary>
        /// Remove the cookies that end with the session: those set without
        /// Max-Age and Expires.
        /// </summary>
        public void EndSession()
        {
            lock (jarLock)
                RemoveAll(cookie => cookie.Expires is null);
        }

        #endregion

        #region Clear()

        /// <summary>
        /// Remove all cookies.
        /// </summary>
        public void Clear()
        {
            lock (jarLock)
                RemoveAll(_ => true);
        }

        #endregion


        #region (private) Removing

        private void Remove(List<HTTPStoredCookie>  OfDomain,
                            HTTPStoredCookie        Cookie)
        {
            if (OfDomain.Remove(Cookie))
                count--;
        }

        private void RemoveAll(Predicate<HTTPStoredCookie> Which)
        {
            foreach (var (domain, ofDomain) in cookies)
            {

                count -= ofDomain.RemoveAll(Which);

                // Removing while enumerating is something a Dictionary allows.
                if (ofDomain.Count == 0)
                    cookies.Remove(domain);

            }
        }

        private void RemoveExpired(DateTimeOffset Now)

            => RemoveAll(cookie => cookie.Expires is not null && cookie.Expires <= Now);

        /// <summary>
        /// Keep the limits, in the order Section 5.7 asks for: of a domain with
        /// too many cookies those without Secure first, then any, and of all
        /// cookies the one used longest ago.
        /// </summary>
        private void RemoveExcess(String                  Domain,
                                  List<HTTPStoredCookie>  OfDomain)
        {

            while (OfDomain.Count > MaxCookiesPerDomain)
                Remove(OfDomain, OfDomain.OrderBy(cookie => cookie.Cookie.Secure).
                                          ThenBy (cookie => cookie.LastAccess).
                                          First());

            if (OfDomain.Count == 0)
                cookies.Remove(Domain);

            while (count > MaxCookies)
            {

                var oldest    = cookies.Values.SelectMany(cookie => cookie).MinBy(cookie => cookie.LastAccess)!;
                var ofOldest  = cookies[oldest.Domain];

                Remove(ofOldest, oldest);

                if (ofOldest.Count == 0)
                    cookies.Remove(oldest.Domain);

            }

        }

        #endregion

        #region (private) Matching

        /// <summary>
        /// Whether a cookie without Secure would be sent beside or instead of a
        /// Secure one of its name (Section 5.7, step 16).
        /// </summary>
        private Boolean HidesSecureCookie(String  Name,
                                          String  Domain,
                                          String  Path)

            => cookies.Any(ofDomain => (DomainMatches(ofDomain.Key, Domain,       IPAddress.TryParse(ofDomain.Key, out _)) ||
                                        DomainMatches(Domain,       ofDomain.Key, IPAddress.TryParse(Domain,       out _))) &&
                                       ofDomain.Value.Any(cookie => cookie.Cookie.Secure                    &&
                                                                    cookie.Cookie.Name.ToString() == Name   &&
                                                                    PathMatches(Path, cookie.Path)));

        /// <summary>
        /// Section 5.1.3.
        /// </summary>
        private static Boolean DomainMatches(String   Host,
                                             String   Domain,
                                             Boolean  HostIsIPAddress)

            => Host == Domain ||
               (!HostIsIPAddress                                    &&
                 Host.Length > Domain.Length                        &&
                 Host[Host.Length - Domain.Length - 1] == '.'       &&
                 Host.EndsWith(Domain, StringComparison.Ordinal));

        /// <summary>
        /// Section 5.1.4: "/a" is the path of "/a" and "/a/b", not of "/ab".
        /// </summary>
        private static Boolean PathMatches(String  RequestPath,
                                           String  CookiePath)

            => RequestPath.StartsWith(CookiePath, StringComparison.Ordinal) &&
               (RequestPath.Length == CookiePath.Length ||
                CookiePath.EndsWith('/')                ||
                RequestPath[CookiePath.Length] == '/');

        /// <summary>
        /// "a.example.com", then "example.com", then "com".
        /// </summary>
        private static IEnumerable<String> DomainsOf(String Host)
        {

            yield return Host;

            for (var dot = Host.IndexOf('.'); dot >= 0; dot = Host.IndexOf('.', dot + 1))
                yield return Host[(dot + 1)..];

        }

        #endregion

        #region (private) What the request says

        private static Boolean IsSecure(URIScheme Scheme)

            => Scheme == URIScheme.https ||
               Scheme == URIScheme.wss;

        /// <summary>
        /// The host of an authority as cookies are compared by it (Section
        /// 5.1.2): in lower case, with its U-labels as A-labels.
        /// </summary>
        private static Boolean TryCanonicalize(String                           Authority,
                                               [NotNullWhen(true)] out String?  Host,
                                               out Boolean                      IsIPAddress)
        {

            Host         = HTTPAuthority.HostOf(Authority).ToLowerInvariant();
            IsIPAddress  = IPAddress.TryParse(Host, out _);

            if (IsIPAddress || Host.All(Char.IsAscii))
                return Host.Length > 0;

            try
            {
                Host = idn.GetAscii(Host);
                return true;
            }
            catch (ArgumentException)
            {
                Host = null;
                return false;
            }

        }

        /// <summary>
        /// The path without its query. That of "OPTIONS *", and none at all, is "/".
        /// </summary>
        private static String PathOf(String Path)
        {

            var end   = Path.AsSpan().IndexOfAny('?', '#');
            var path  = end < 0 ? Path : Path[..end];

            return path.StartsWith('/') ? path : "/";

        }

        /// <summary>
        /// The path of a cookie that names none: that of the request, up to its
        /// last "/" (Section 5.1.4).
        /// </summary>
        private static String DefaultPath(String Path)
        {

            var path       = PathOf(Path);
            var lastSlash  = path.LastIndexOf('/');

            return lastSlash == 0 ? "/" : path[..lastSlash];

        }

        /// <summary>
        /// Section 5.7, step 6: Max-Age before Expires, no later than <see cref="MaxLifetime"/>
        /// from now, and null for a cookie that ends with the session.
        /// </summary>
        private static DateTimeOffset? ExpiryOf(HTTPCookie      Cookie,
                                                DateTimeOffset  Now)
        {

            var latest = Now + MaxLifetime;

            if (Cookie.MaxAge is { } maxAge)
                return maxAge <= 0
                           ? DateTimeOffset.MinValue
                           : maxAge >= (Int64) MaxLifetime.TotalSeconds
                                 ? latest
                                 : Now.AddSeconds(maxAge);

            return Cookie.Expires is { } expires && expires > latest
                       ? latest
                       : Cookie.Expires;

        }

        #endregion

    }

}
