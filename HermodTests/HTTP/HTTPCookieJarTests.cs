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

using System.Net;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP
{

    /// <summary>
    /// The cookie store of a client: which cookies it takes, which of them a
    /// request carries, and when they go (draft-ietf-httpbis-rfc6265bis-22,
    /// Sections 5.1, 5.7 and 5.8).
    /// </summary>
    [TestFixture]
    public class HTTPCookieJarTests
    {

        #region Helpers

        private static (URIScheme Scheme, String Authority, String Path) Split(String URL)
        {
            var scheme = URL[..URL.IndexOf("://")];
            var rest   = URL[(scheme.Length + 3)..];
            var slash  = rest.IndexOf('/');
            return (URIScheme.Parse(scheme), slash < 0 ? rest : rest[..slash], slash < 0 ? "/" : rest[slash..]);
        }

        private static Int32 Set(HTTPCookieJar Jar, String URL, params String[] SetCookies)
        {
            var (scheme, authority, path) = Split(URL);
            return Jar.Store(scheme, authority, path, SetCookies);
        }

        private static String? Get(HTTPCookieJar Jar, String URL)
        {
            var (scheme, authority, path) = Split(URL);
            return Jar.CookiesFor(scheme, authority, path);
        }

        #endregion


        #region TheExamplesOfTheSpecification()

        /// <summary>
        /// The conversations of Section 3.1.
        /// </summary>
        [Test]
        public void TheExamplesOfTheSpecification()
        {

            var jar = new HTTPCookieJar();

            Set(jar, "https://www.site.example/", "SID=31d4d96e407aad42");
            Assert.That(Get(jar, "https://www.site.example/"), Is.EqualTo("SID=31d4d96e407aad42"));

            jar.Clear();
            Set(jar, "https://www.site.example/", "SID=31d4d96e407aad42; Path=/; Domain=site.example");
            Assert.That(Get(jar, "https://site.example/"), Is.EqualTo("SID=31d4d96e407aad42"), "with a Domain, to all its hosts");

            jar.Clear();
            Set(jar, "https://www.site.example/", "SID=31d4d96e407aad42; Path=/; Secure; HttpOnly",
                                                  "lang=en-US; Path=/; Domain=site.example");
            Assert.That(Get(jar, "https://www.site.example/"), Is.EqualTo("SID=31d4d96e407aad42; lang=en-US"));

            Set(jar, "https://www.site.example/", "lang=; Expires=Sun, 06 Nov 1994 08:49:37 GMT; Path=/; Domain=site.example");
            Assert.That(Get(jar, "https://www.site.example/"), Is.EqualTo("SID=31d4d96e407aad42"), "removed by its server");

        }

        #endregion

        #region ACookie_GoesBackWhereItBelongs(...)

        [TestCase("a=1",                             "https://example.com/",         "https://example.com/",          true,  TestName = "Jar: the same host")]
        [TestCase("a=1",                             "https://example.com/",         "https://EXAMPLE.com:8443/x?y",  true,  TestName = "Jar: cookies know no port, and a host no case")]
        [TestCase("a=1",                             "https://example.com/",         "https://www.example.com/",      false, TestName = "Jar: without Domain to its host alone")]
        [TestCase("a=1; Domain=example.com",         "https://www.example.com/",     "https://example.com/",          true,  TestName = "Jar: Domain, the domain itself")]
        [TestCase("a=1; Domain=.example.com",        "https://www.example.com/",     "https://x.y.example.com/",      true,  TestName = "Jar: Domain with a dot, a host below")]
        [TestCase("a=1; Domain=example.com",         "https://www.example.com/",     "https://badexample.com/",       false, TestName = "Jar: a longer name is no subdomain")]
        [TestCase("a=1; Domain=www.example.com",     "https://example.com/",         "https://www.example.com/",      false, TestName = "Jar: no cookie for a host below")]
        [TestCase("a=1; Domain=other.com",           "https://example.com/",         "https://other.com/",            false, TestName = "Jar: no cookie for another site")]
        [TestCase("a=1; Domain=co.uk",               "https://shop.co.uk/",          "https://bank.co.uk/",           false, TestName = "Jar: no cookie for a public suffix")]
        [TestCase("a=1; Domain=com",                 "https://example.com/",         "https://example.com/",          false, TestName = "Jar: no cookie for a top-level domain")]
        [TestCase("a=1; Domain=github.io",           "https://me.github.io/",        "https://you.github.io/",        false, TestName = "Jar: no cookie for a private public suffix")]
        [TestCase("a=1; Domain=github.io",           "https://github.io/",           "https://github.io/",            true,  TestName = "Jar: a public suffix has cookies of its own")]
        [TestCase("a=1; Domain=github.io",           "https://github.io/",           "https://me.github.io/",         false, TestName = "Jar: and of its own alone")]
        [TestCase("a=1; Domain=localhost",           "https://localhost:8443/",      "https://localhost/",            true,  TestName = "Jar: localhost names itself")]
        [TestCase("a=1",                             "https://127.0.0.1/",           "https://127.0.0.1/",            true,  TestName = "Jar: an IPv4 address")]
        [TestCase("a=1; Domain=127.0.0.1",           "https://127.0.0.1/",           "https://127.0.0.1/",            true,  TestName = "Jar: an IPv4 address names itself")]
        [TestCase("a=1; Domain=0.0.1",               "https://127.0.0.1/",           "https://127.0.0.1/",            false, TestName = "Jar: an address has no parent domain")]
        [TestCase("a=1",                             "https://[::1]:8443/",          "https://[::1]/",                true,  TestName = "Jar: an IPv6 address")]
        [TestCase("a=1; Domain=xn--mnchen-3ya.de",   "https://www.m\u00FCnchen.de/", "https://xn--mnchen-3ya.de/",    true,  TestName = "Jar: a U-label is its A-label")]
        [TestCase("a=1; Path=/a",                    "https://example.com/",         "https://example.com/a",         true,  TestName = "Jar: the path itself")]
        [TestCase("a=1; Path=/a",                    "https://example.com/",         "https://example.com/a/b",       true,  TestName = "Jar: a path below")]
        [TestCase("a=1; Path=/a",                    "https://example.com/",         "https://example.com/a?b/c",     true,  TestName = "Jar: a query is no path")]
        [TestCase("a=1; Path=/a",                    "https://example.com/",         "https://example.com/ab",        false, TestName = "Jar: a longer path is not below")]
        [TestCase("a=1; Path=/a",                    "https://example.com/",         "https://example.com/A",         false, TestName = "Jar: a path has a case")]
        [TestCase("a=1; Path=/a/",                   "https://example.com/",         "https://example.com/a",         false, TestName = "Jar: a path with a slash")]
        [TestCase("a=1",                             "https://example.com/x/y",      "https://example.com/x/z",       true,  TestName = "Jar: the default-path")]
        [TestCase("a=1",                             "https://example.com/x/y",      "https://example.com/z",         false, TestName = "Jar: the default-path is not the root")]
        [TestCase("a=1",                             "https://example.com/x?/y/z",   "https://example.com/z",         true,  TestName = "Jar: the default-path ends before the query")]
        [TestCase("a=1; Path=relative",              "https://example.com/x/y",      "https://example.com/x/",        true,  TestName = "Jar: a relative Path is the default-path")]
        [TestCase("a=1; Secure",                     "https://example.com/",         "https://example.com/",          true,  TestName = "Jar: Secure over https")]
        [TestCase("a=1; Secure",                     "https://example.com/",         "http://example.com/",           false, TestName = "Jar: Secure does not go out over http")]
        [TestCase("a=1; Secure",                     "https://example.com/",         "wss://example.com/",            true,  TestName = "Jar: wss is secure")]
        [TestCase("a=1; Secure",                     "http://example.com/",          "https://example.com/",          false, TestName = "Jar: Secure does not come in over http")]
        [TestCase("a=1; HttpOnly; SameSite=Strict",  "https://example.com/",         "https://example.com/",          true,  TestName = "Jar: HttpOnly and SameSite restrict no request of ours")]
        [TestCase("__Host-a=1; Secure; Path=/",      "https://example.com/",         "https://example.com/",          true,  TestName = "Jar: __Host-")]
        [TestCase("__Host-a=1; Secure",              "https://example.com/",         "https://example.com/",          false, TestName = "Jar: __Host- without Path")]
        [TestCase("no cookie\u0001=1",               "https://example.com/",         "https://example.com/",          false, TestName = "Jar: no cookie at all")]
        public void ACookie_GoesBackWhereItBelongs(String SetCookie, String From, String To, Boolean Sent)
        {

            var jar = new HTTPCookieJar();
            Set(jar, From, SetCookie);

            Assert.That(Get(jar, To), Sent ? Is.EqualTo(SetCookie.Split(';')[0]) : Is.Null);

        }

        #endregion

        #region AndDotNetAgrees(...)

        /// <summary>
        /// The same conversations with .NET's CookieContainer, where the two follow
        /// the same rule. They do not on public suffixes, on a "Secure" cookie set
        /// over "http", on "a=1" for "/x/y", which .NET keeps for that path alone,
        /// and on a path that ends within a segment, which .NET sends to.
        /// </summary>
        [TestCase("a=1",                          "https://example.com/",      "https://example.com:8443/x")]
        [TestCase("a=1",                          "https://example.com/",      "https://www.example.com/")]
        [TestCase("a=1; Domain=example.com",      "https://www.example.com/",  "https://example.com/")]
        [TestCase("a=1; Domain=.example.com",     "https://www.example.com/",  "https://x.example.com/")]
        [TestCase("a=1; Domain=example.com",      "https://www.example.com/",  "https://badexample.com/")]
        [TestCase("a=1; Domain=other.com",        "https://example.com/",      "https://other.com/")]
        [TestCase("a=1; Path=/a",                 "https://example.com/a/",    "https://example.com/a/b")]
        [TestCase("a=1; Path=/a",                 "https://example.com/a/",    "https://example.com/b")]
        [TestCase("a=1; Secure",                  "https://example.com/",      "http://example.com/")]
        [TestCase("a=1; Max-Age=0",               "https://example.com/",      "https://example.com/")]
        [TestCase("a=1; Max-Age=100",             "https://example.com/",      "https://example.com/")]
        [TestCase("a=\"x y\"",                    "https://example.com/",      "https://example.com/")]
        public void AndDotNetAgrees(String SetCookie, String From, String To)
        {

            var container = new CookieContainer();

            try
            {
                container.SetCookies(new Uri(From), SetCookie);
            }
            catch (CookieException)
            { }   // its way to say that this host may not set it

            var theirs  = container.GetCookieHeader(new Uri(To));

            var jar     = new HTTPCookieJar();
            Set(jar, From, SetCookie);

            Assert.That(Get(jar, To) ?? "", Is.EqualTo(theirs));

        }

        #endregion

        #region TheOrder_IsTheLongestPathThenTheOldest()

        [Test]
        public void TheOrder_IsTheLongestPathThenTheOldest()
        {

            var jar = new HTTPCookieJar(TimeProvider: new FakeTimeProvider());

            Set(jar, "https://example.com/", "one=1; Path=/", "two=2; Path=/a/b", "three=3; Path=/", "four=4; Path=/a");

            // Its creation-time stays that of the cookie it replaces (Section 5.7, step 23).
            Set(jar, "https://example.com/", "one=new; Path=/");

            Assert.That(Get(jar, "https://example.com/a/b"), Is.EqualTo("two=2; four=4; one=new; three=3"));

        }

        #endregion

        #region OneCookie_PerNameDomainAndPath()

        [Test]
        public void OneCookie_PerNameDomainAndPath()
        {

            var jar = new HTTPCookieJar();

            Set(jar, "https://www.example.com/", "a=1; Path=/", "a=2; Path=/", "A=3; Path=/", "a=4; Path=/x", "a=5; Path=/; Domain=www.example.com");

            Assert.Multiple(() =>
            {
                Assert.That(jar.Cookies, Has.Count.EqualTo(4), "the second a took the place of the first, and nothing else did");
                Assert.That(Get(jar, "https://www.example.com/x"), Is.EqualTo("a=4; a=2; A=3; a=5"));
            });

        }

        #endregion

        #region ASecureCookie_IsNotHiddenByAnInsecureOne()

        /// <summary>
        /// Section 5.7, step 16, with the example of its note.
        /// </summary>
        [Test]
        public void ASecureCookie_IsNotHiddenByAnInsecureOne()
        {

            var jar = new HTTPCookieJar();
            Set(jar, "https://www.example.com/", "a=secret; Secure; Path=/login");

            Assert.Multiple(() =>
            {

                Assert.That(Set(jar, "http://www.example.com/",     "a=evil; Path=/login"),                         Is.Zero, "in its place");
                Assert.That(Set(jar, "http://www.example.com/",     "a=evil; Path=/login/en"),                      Is.Zero, "before it");
                Assert.That(Set(jar, "http://www.example.com/",     "a=evil; Path=/login; Domain=example.com"),     Is.Zero, "from the domain above");
                Assert.That(Set(jar, "http://x.www.example.com/",   "a=evil; Path=/login; Domain=www.example.com"), Is.Zero, "from a host below");
                Assert.That(Set(jar, "http://www.example.com/",     "a=evil; Path=/login; Max-Age=0"),              Is.Zero, "removing it");

                Assert.That(Set(jar, "http://www.example.com/",     "a=fine; Path=/"),                              Is.EqualTo(1), "a path above");
                Assert.That(Set(jar, "http://www.example.com/",     "b=fine; Path=/login"),                         Is.EqualTo(1), "another name");
                Assert.That(Set(jar, "http://other.example.com/",   "a=fine; Path=/login"),                         Is.EqualTo(1), "a host beside");

                Assert.That(Get(jar, "https://www.example.com/login"), Is.EqualTo("a=secret; b=fine; a=fine"));

            });

        }

        #endregion

        #region ACookie_Expires()

        [Test]
        public void ACookie_Expires()
        {

            var clock = new FakeTimeProvider();
            var jar   = new HTTPCookieJar(TimeProvider: clock);
            var in90s = clock.GetUtcNow().AddSeconds(90).ToString("r");

            Set(jar, "https://example.com/",
                     "session=1",
                     "age=1; Max-Age=60",
                     $"date=1; Expires={in90s}",
                     $"both=1; Max-Age=30; Expires={in90s}",
                     "never=1; Max-Age=-1",
                     "long=1; Max-Age=9223372036854775807",
                     "far=1; Expires=Fri, 31 Dec 9999 23:59:59 GMT");

            Assert.That(Get(jar, "https://example.com/"), Is.EqualTo("session=1; age=1; date=1; both=1; long=1; far=1"));

            clock.Advance(TimeSpan.FromSeconds(30));
            Assert.That(Get(jar, "https://example.com/"), Is.EqualTo("session=1; age=1; date=1; long=1; far=1"), "Max-Age before Expires");

            clock.Advance(TimeSpan.FromSeconds(30));
            Assert.That(Get(jar, "https://example.com/"), Is.EqualTo("session=1; date=1; long=1; far=1"));

            clock.Advance(TimeSpan.FromSeconds(30));
            Assert.That(Get(jar, "https://example.com/"), Is.EqualTo("session=1; long=1; far=1"));
            Assert.That(jar.Cookies, Has.Count.EqualTo(3), "and they are gone, not only withheld");

            clock.Advance(HTTPCookieJar.MaxLifetime);
            Assert.That(Get(jar, "https://example.com/"), Is.EqualTo("session=1"), "none is kept longer than 400 days");

        }

        #endregion

        #region AnExpiredSecureCookie_IsNotInTheWay()

        [Test]
        public void AnExpiredSecureCookie_IsNotInTheWay()
        {

            var clock = new FakeTimeProvider();
            var jar   = new HTTPCookieJar(TimeProvider: clock);

            Set(jar, "https://example.com/", "a=old; Secure; Max-Age=10");
            clock.Advance(TimeSpan.FromSeconds(10));

            Assert.That(Set(jar, "http://example.com/", "a=new"), Is.EqualTo(1));
            Assert.That(Get(jar, "https://example.com/"),         Is.EqualTo("a=new"));

        }

        #endregion

        #region TheEndOfTheSession_LeavesWhatHasADate()

        [Test]
        public void TheEndOfTheSession_LeavesWhatHasADate()
        {

            var jar = new HTTPCookieJar();
            Set(jar, "https://example.com/", "session=1", "kept=1; Max-Age=60");

            jar.EndSession();
            Assert.That(Get(jar, "https://example.com/"), Is.EqualTo("kept=1"));

            jar.Clear();
            Assert.That(jar.Cookies, Is.Empty);

        }

        #endregion

        #region ADomain_HasNoMoreThanItsShare()

        /// <summary>
        /// Section 5.7: of a domain with too many cookies those without Secure
        /// go first, and among equals the one used longest ago.
        /// </summary>
        [Test]
        public void ADomain_HasNoMoreThanItsShare()
        {

            var jar = new HTTPCookieJar(MaxCookiesPerDomain: 3);

            Set(jar, "https://example.com/", "secure=1; Secure; Path=/s", "b=1; Path=/b", "c=1; Path=/c");
            Get(jar, "https://example.com/b");

            Set(jar, "https://example.com/", "d=1; Path=/d");
            Assert.That(jar.Cookies.Select(cookie => cookie.Cookie.Name.ToString()), Is.EqualTo(new[] { "secure", "b", "d" }), "c was used longest ago");

            Set(jar, "https://example.com/", "e=1; Secure", "f=1; Secure", "g=1");
            Assert.That(jar.Cookies.Select(cookie => cookie.Cookie.Name.ToString()), Is.EqualTo(new[] { "secure", "e", "f" }), "none without Secure is kept before one with it");

        }

        #endregion

        #region TheJar_HasALimit()

        [Test]
        public void TheJar_HasALimit()
        {

            var jar = new HTTPCookieJar(MaxCookies: 100);

            for (var i = 0; i < 1000; i++)
                Set(jar, $"https://host{i}.example/", $"n={i}");

            Assert.Multiple(() =>
            {
                Assert.That(jar.Cookies,                            Has.Count.EqualTo(100));
                Assert.That(Get(jar, "https://host999.example/"),   Is.EqualTo("n=999"));
                Assert.That(Get(jar, "https://host900.example/"),   Is.EqualTo("n=900"));
                Assert.That(Get(jar, "https://host899.example/"),   Is.Null);
            });

        }

        #endregion

        #region NoHost_NoCookie()

        /// <summary>
        /// Whatever an authority or a cookie looks like: no exception, since the
        /// read loop of a connection is what calls the jar.
        /// </summary>
        [Test]
        public void NoHost_NoCookie()
        {

            var jar    = new HTTPCookieJar();
            var random = new Random(20261231);

            foreach (var authority in new[] { "", ":443", ".", "..", "[", "[]", "a..b", "\u00FC..\u00FC", "\uD800", new String('\u00FC', 300), "user@" })
            {
                foreach (var cookie in new[] { "a=1", "a=1; Domain=.", "a=1; Domain=..", "a=1; Domain=a..b", "a=1; Path=" })
                {
                    Assert.That(() => jar.Store(URIScheme.https, authority, "/", [ cookie ]), Throws.Nothing, $"{authority} {cookie}");
                    Assert.That(() => jar.CookiesFor(URIScheme.https, authority, ""),         Throws.Nothing, authority);
                }
            }

            for (var i = 0; i < 20000; i++)
            {
                var line = new String([.. Enumerable.Range(0, random.Next(40)).Select(_ => "a=;.,/ -\"\t0Domain\u00FFPathMx"[random.Next(24)])]);
                jar.Store(URIScheme.http, "www.example.com", "/a/b", [ $"a=1; Domain={line}", $"b=1; Path={line}", line ]);
            }

            Assert.That(jar.Cookies.Count, Is.LessThanOrEqualTo(2 * HTTPCookieJar.DefaultMaxCookiesPerDomain));

        }

        #endregion

        #region ManyThreads_OneJar()

        [Test]
        public void ManyThreads_OneJar()
        {

            var jar = new HTTPCookieJar(MaxCookiesPerDomain: 20, MaxCookies: 60);

            Parallel.For(0, 20000, i =>
            {
                Set(jar, $"https://h{i % 7}.example.com/", $"n{i % 50}={i}; Max-Age={i % 3}", $"d{i % 30}={i}; Domain=example.com");
                Get(jar, $"https://h{i % 7}.example.com/");
                if (i % 500 == 0)
                    jar.EndSession();
            });

            Assert.That(jar.Cookies.Count, Is.LessThanOrEqualTo(60));

            jar.Clear();
            Set(jar, "https://example.com/", "a=1");
            Assert.That(jar.Cookies, Has.Count.EqualTo(1), "and its count is still right");

        }

        #endregion

        #region AStoredCookie_DoesNotSayItsValue()

        [Test]
        public void AStoredCookie_DoesNotSayItsValue()
        {

            var jar = new HTTPCookieJar();
            Set(jar, "https://www.example.com/x/y", "session=secret; Domain=example.com");

            var stored = jar.Cookies.Single();

            Assert.Multiple(() =>
            {
                Assert.That(stored.ToString(),   Is.EqualTo("session for *.example.com/x"));
                Assert.That(stored.Cookie.Value, Is.EqualTo("secret"));
                Assert.That(stored.HostOnly,     Is.False);
                Assert.That(stored.Expires,      Is.Null);
            });

        }

        #endregion

    }

}
