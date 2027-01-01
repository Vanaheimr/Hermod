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

#region Usings

using System.Text;
using System.Collections.Concurrent;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.HTTP2;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP2
{

    /// <summary>
    /// <see cref="HTTP2ClientOptions.CookieJar"/>: every request of the client takes
    /// part, a caller's own cookie field stays what it is, and a cache in front
    /// of the client answers nobody with the response to somebody else's cookies.
    /// The rules of the jar itself are in HTTPCookieJarTests.
    /// </summary>
    [TestFixture]
    public class ClientCookieJarTests
    {

        #region Data / server

        private readonly ConcurrentQueue<(String Request, String? Cookie)> seen = new();

        private TestH2Server srv = null!;

        private String Authority
            => $"localhost:{srv.Port}";

        private Task<(List<(String, String)>, Byte[]?)> Handle(UInt32                             streamId,
                                                               List<(String Name, String Value)>  headers,
                                                               Byte[]?                            body,
                                                               CancellationToken                  ct)
        {

            var path    = headers.First(h => h.Name == ":path").Value;
            var cookie  = headers.FirstOrDefault(h => h.Name == "cookie").Value;

            seen.Enqueue((path, cookie));

            List<(String, String)> Answer(Int32 Status, params (String, String)[] Fields)
                => [(":status", Status.ToString()), ("date", DateTimeOffset.UtcNow.ToString("r")), .. Fields];

            (List<(String, String)>, Byte[]?) Page(params (String, String)[] Fields)
                => (Answer(200, Fields), Encoding.UTF8.GetBytes($"for {cookie ?? "nobody"}"));

            return Task.FromResult(path switch {

                "/login"        => (Answer(302, ("location", "/home"), ("set-cookie", "session=alice; Path=/; Secure; HttpOnly"), ("set-cookie", "theme=dark; Path=/")), null),
                "/login?bob"    => (Answer(204, ("set-cookie", "session=bob; Path=/; Secure; HttpOnly")), null),
                "/logout"       => (Answer(204, ("set-cookie", "session=; Path=/; Max-Age=0")), null),
                "/latin"        => (Answer(204, ("set-cookie", "name=J\u00F6rg; Path=/")), null),

                "/secret"       => headers.Any(h => h.Name == "authorization")
                                       ? Page()
                                       : (Answer(401, ("www-authenticate", "Basic realm=\"x\""), ("set-cookie", "challenge=1; Path=/")), null),

                "/vary"         => Page(("cache-control", "max-age=60"), ("vary", "cookie")),
                "/vary-stale"   => Page(("cache-control", "max-age=0"),  ("vary", "cookie"), ("etag", $"\"{cookie}\"")),
                "/cached-set"   => Page(("cache-control", "max-age=60"), ("set-cookie", "counted=1; Path=/")),

                "/start"        => cookie is null
                                       ? (Answer(302, ("location", "/please-log-in"), ("cache-control", "no-store")), null)
                                       : Page(("cache-control", "no-store")),
                "/please-log-in"
                                => (Answer(200, ("cache-control", "max-age=60")), Encoding.UTF8.GetBytes("please log in")),

                _               => Page()

            });

        }

        private static Task<HTTP2ConnectResult> Connect(UInt32 sid, List<(String Name, String Value)> headers, CancellationToken ct)

            => Task.FromResult(new HTTP2ConnectResult {
                   StatusCode    = 200,
                   ExtraHeaders  = [("set-cookie", "tunnel=1; Path=/")],
                   RunAsync      = async (tunnel, ct2) =>
                   {

                       var cookie = Encoding.UTF8.GetBytes(headers.FirstOrDefault(h => h.Name == "cookie").Value ?? "none");

                       if (headers.Any(h => h.Name == ":protocol"))
                           await new WebSocketConnection(tunnel, WebSocketRole.Server).SendBinaryAsync(cookie, ct2);
                       else
                           await tunnel.WriteAsync(cookie, ct2);

                   }
               });

        [OneTimeSetUp]
        public async Task StartServer()
            => srv = await TestH2Server.StartAsync(Handle, ConnectHandler: Connect);

        [OneTimeTearDown]
        public async Task StopServer()
            => await srv.DisposeAsync();

        [SetUp]
        public void Forget()
            => seen.Clear();

        private Task<HTTP2ClientConnection> ClientWith(HTTPCookieJar?          Jar,
                                                       Byte                    MaxRedirects   = 0,
                                                       HTTPClientCredentials?  Credentials    = null)

            => HTTP2Client.ConnectAsync("localhost", srv.Port, H2.AcceptAnyServerCert,
                                        Options: new HTTP2ClientOptions {
                                                     CookieJar     = Jar,
                                                     MaxRedirects  = MaxRedirects,
                                                     Credentials   = Credentials
                                                 });

        private async Task<String> Get(HTTP2ClientConnection Client, String Path, params (String, String)[] Fields)
            => Encoding.UTF8.GetString((await Client.SendRequestAsync(HTTPMethod.GET, URIScheme.https, Authority, Path, [.. Fields])).Body);

        private async Task<String> Get(HTTP2CachingClient Client, String Path, params (String, String)[] Fields)
            => Encoding.UTF8.GetString((await Client.GetAsync(Path, [.. Fields])).Body);

        #endregion


        #region WithoutAJar_NothingIsKept()

        [Test]
        public async Task WithoutAJar_NothingIsKept()
        {

            var client = await ClientWith(null, MaxRedirects: 3);

            Assert.That(await Get(client, "/login"), Is.EqualTo("for nobody"));

            await client.CloseAsync();

        }

        #endregion

        #region ALogin_IsRememberedFromTheRedirectOn()

        [Test]
        public async Task ALogin_IsRememberedFromTheRedirectOn()
        {

            var client = await ClientWith(new HTTPCookieJar(), MaxRedirects: 3);

            Assert.Multiple(async () =>
            {

                Assert.That(await Get(client, "/login"),   Is.EqualTo("for session=alice; theme=dark"), "the redirect's next hop has the cookies of the redirect");
                Assert.That(await Get(client, "/page"),    Is.EqualTo("for session=alice; theme=dark"));

                await Get(client, "/login?bob");
                Assert.That(await Get(client, "/page"),    Is.EqualTo("for session=bob; theme=dark"));

                await Get(client, "/logout");
                Assert.That(await Get(client, "/page"),    Is.EqualTo("for theme=dark"));

            });

            await client.CloseAsync();

        }

        #endregion

        #region TheAnswerToA401_HasItsCookies()

        [Test]
        public async Task TheAnswerToA401_HasItsCookies()
        {

            var client = await ClientWith(new HTTPCookieJar(), Credentials: HTTPClientCredentials.UserNameAndPassword("alice", "secret"));

            Assert.That(await Get(client, "/secret"), Is.EqualTo("for challenge=1"));

            await client.CloseAsync();

        }

        #endregion

        #region ACallersOwnCookies_StayAsTheyAre()

        [Test]
        public async Task ACallersOwnCookies_StayAsTheyAre()
        {

            var jar     = new HTTPCookieJar();
            var client  = await ClientWith(jar);

            await Get(client, "/login");

            Assert.Multiple(async () =>
            {

                Assert.That(await Get(client, "/page",       ("cookie", "mine=1")),  Is.EqualTo("for mine=1"));

                await Get(client, "/login?bob", ("cookie", "mine=1"));
                Assert.That(await Get(client, "/page"), Is.EqualTo("for session=bob; theme=dark"), "what such a request is answered with is stored");

            });

            await client.CloseAsync();

        }

        #endregion

        #region ATRACE_CarriesNoCookies()

        /// <summary>
        /// Its response echoes the request (RFC 9110, Section 9.3.8).
        /// </summary>
        [Test]
        public async Task ATRACE_CarriesNoCookies()
        {

            var client = await ClientWith(new HTTPCookieJar());

            await Get(client, "/login");
            await client.SendRequestAsync(HTTPMethod.TRACE, URIScheme.https, Authority, "/page");

            Assert.That(seen.Last(), Is.EqualTo(("/page", (String?) null)));

            await client.CloseAsync();

        }

        #endregion

        #region AStreamedRequest_TakesPart()

        [Test]
        public async Task AStreamedRequest_TakesPart()
        {

            var jar     = new HTTPCookieJar();
            var client  = await ClientWith(jar);

            await using (var login = await client.StartStreamingRequestAsync(HTTPMethod.GET, URIScheme.https, Authority, "/login"))
            {
                await login.CompleteRequestAsync();
                await login.GetResponseAsync();
                Assert.That(jar.Cookies, Has.Count.EqualTo(2), "stored by the time the response's head is there");
            }

            using var file = new MemoryStream();
            await client.DownloadAsync(URIScheme.https, Authority, "/page", file);
            Assert.That(Encoding.UTF8.GetString(file.ToArray()), Is.EqualTo("for session=alice; theme=dark"));

            await client.CloseAsync();

        }

        #endregion

        #region AWebSocket_TakesPart_AndAPlainCONNECTDoesNot()

        [Test]
        public async Task AWebSocket_TakesPart_AndAPlainCONNECTDoesNot()
        {

            var jar     = new HTTPCookieJar();
            var client  = await ClientWith(jar);

            await Get(client, "/login?bob");

            var tunnel  = await client.OpenTunnelAsync(Authority);
            Assert.That(Encoding.UTF8.GetString(await tunnel.ReadAsync(CancellationToken.None) ?? []),        Is.EqualTo("none"));
            Assert.That(jar.Cookies.Select(cookie => cookie.Cookie.Name.ToString()),                          Is.EqualTo(new[] { "session" }));

            var ws      = await client.OpenWebSocketAsync(Authority, URIScheme.https, "/ws");
            Assert.That(Encoding.UTF8.GetString((await ws.ReceiveAsync(CancellationToken.None))!.Payload),    Is.EqualTo("session=bob"));
            Assert.That(jar.Cookies.Select(cookie => cookie.Cookie.Name.ToString()),                          Is.EqualTo(new[] { "session", "tunnel" }));

            await client.CloseAsync();

        }

        #endregion

        #region AnOctetBeyondASCII_ComesBackAsItWas()

        /// <summary>
        /// A server must not send one, and many do. The decoder reads a field's
        /// octets as Latin-1; the encoder wrote ASCII, and the cookie went back as "J?rg".
        /// </summary>
        [Test]
        public async Task AnOctetBeyondASCII_ComesBackAsItWas()
        {

            var client = await ClientWith(new HTTPCookieJar());

            await Get(client, "/latin");
            await Get(client, "/page");

            Assert.That(seen.Last().Cookie, Is.EqualTo("name=J\u00F6rg"));

            await client.CloseAsync();

        }

        #endregion

        #region TheConnectionsOfAPool_ShareTheJar()

        [Test]
        public async Task TheConnectionsOfAPool_ShareTheJar()
        {

            var jar = new HTTPCookieJar();

            await using var pool = await HTTP2ClientPool.ConnectAsync("localhost", srv.Port, H2.AcceptAnyServerCert,
                                                                      Options: new HTTP2ClientOptions { CookieJar = jar }, MaxConnections: 3);

            await pool.SendRequestAsync(HTTPMethod.GET, URIScheme.https, Authority, "/login?bob");

            var pages = await Task.WhenAll(Enumerable.Range(0, 30).Select(_ => pool.SendRequestAsync(HTTPMethod.GET, URIScheme.https, Authority, "/page")));

            Assert.That(pages.Select(page => Encoding.UTF8.GetString(page.Body)), Is.All.EqualTo("for session=bob"));

        }

        #endregion


        #region ACache_KnowsTheCookiesOfTheJar(Path)

        /// <summary>
        /// The jar's cookies are added below the cache. One that did not know of
        /// them took the page of the user before for that of the user now.
        /// </summary>
        [TestCase("/vary")]
        [TestCase("/vary-stale")]
        public async Task ACache_KnowsTheCookiesOfTheJar(String Path)
        {

            var client  = await ClientWith(new HTTPCookieJar());
            var cache   = new HTTP2CachingClient(client, URIScheme.https, Authority);

            await Get(client, "/login");
            Assert.That(await Get(cache, Path), Is.EqualTo("for session=alice; theme=dark"));
            Assert.That(await Get(cache, Path), Is.EqualTo("for session=alice; theme=dark"));

            await Get(client, "/login?bob");
            Assert.That(await Get(cache, Path), Is.EqualTo("for session=bob; theme=dark"));

            Assert.That(await Get(cache, Path, ("cookie", "mine=1")), Is.EqualTo("for mine=1"), "the caller's own are known as well");

            await Get(client, "/login");
            Assert.That(await Get(cache, Path), Is.EqualTo("for session=alice; theme=dark"));

            if (Path == "/vary")
                Assert.That(seen.Count(request => request.Request == Path), Is.EqualTo(3), "one request per user, and the first one's page is still there");

            await client.CloseAsync();

        }

        #endregion

        #region AStoredResponse_SetsItsCookiesOnce()

        /// <summary>
        /// A response from the store sets nothing: its cookies were set when it
        /// came, and may have been removed since.
        /// </summary>
        [Test]
        public async Task AStoredResponse_SetsItsCookiesOnce()
        {

            var jar     = new HTTPCookieJar();
            var client  = await ClientWith(jar);
            var cache   = new HTTP2CachingClient(client, URIScheme.https, Authority);

            await cache.GetAsync("/cached-set");
            Assert.That(jar.Cookies, Has.Count.EqualTo(1));

            jar.Clear();
            await cache.GetAsync("/cached-set");
            Assert.That(cache.Hits,  Is.EqualTo(1));
            Assert.That(jar.Cookies, Is.Empty);

            await client.CloseAsync();

        }

        #endregion

        #region TheEndOfARedirect_IsNotStoredAsItsBeginning()

        /// <summary>
        /// "/start" leads to a login page without a cookie, and is a page of its own
        /// with one. The login page may be stored, but it is not "/start".
        /// </summary>
        [Test]
        public async Task TheEndOfARedirect_IsNotStoredAsItsBeginning()
        {

            var client  = await ClientWith(new HTTPCookieJar(), MaxRedirects: 3);
            var cache   = new HTTP2CachingClient(client, URIScheme.https, Authority);

            Assert.That(await Get(cache, "/start"), Is.EqualTo("please log in"));

            await Get(client, "/login?bob");
            Assert.That(await Get(cache, "/start"), Is.EqualTo("for session=bob"));

            await client.CloseAsync();

        }

        #endregion


        #region Kestrel_SetsAndReadsTheCookies()

        /// <summary>
        /// Kestrel writes the cookies and reads them back: an independent reading
        /// of what our client sends.
        /// </summary>
        [Test]
        public async Task Kestrel_SetsAndReadsTheCookies()
        {

            await using var kestrel = await KestrelH2Server.StartAsync(app =>
            {

                app.MapGet("/set", context =>
                {
                    context.Response.Cookies.Append("session", "a b;c=\u00FC", new CookieOptions { Secure = true, HttpOnly = true, SameSite = SameSiteMode.Strict, Path = "/" });
                    context.Response.Cookies.Append("deep",    "1",            new CookieOptions { Path   = "/deep", MaxAge = TimeSpan.FromHours(1) });
                    context.Response.Cookies.Append("gone",    "1",            new CookieOptions { Expires = DateTimeOffset.UnixEpoch });
                    return Task.CompletedTask;
                });

                app.MapGet("/unset", context =>
                {
                    context.Response.Cookies.Delete("session", new CookieOptions { Secure = true });
                    return Task.CompletedTask;
                });

                app.MapGet("/{**path}", context => context.Response.WriteAsync(
                                                       String.Join("|", context.Request.Cookies.Select(cookie => $"{cookie.Key}={cookie.Value}"))));

            });

            var client     = await HTTP2Client.ConnectAsync("localhost", kestrel.Port, H2.AcceptAnyServerCert,
                                                            Options: new HTTP2ClientOptions { CookieJar = new HTTPCookieJar() });
            var authority  = $"localhost:{kestrel.Port}";

            async Task<String> Page(String Path)
                => Encoding.UTF8.GetString((await client.SendRequestAsync(HTTPMethod.GET, URIScheme.https, authority, Path)).Body);

            await Page("/set");
            Assert.That(await Page("/page"),      Is.EqualTo("session=a b;c=\u00FC"));
            Assert.That(await Page("/deep/page"), Is.EqualTo("deep=1|session=a b;c=\u00FC"));

            await Page("/unset");
            Assert.That(await Page("/page"),      Is.EqualTo(""));

            await client.CloseAsync();

        }

        #endregion

    }

}
