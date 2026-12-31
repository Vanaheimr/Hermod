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
using System.Net.Sockets;
using System.Text;

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.HTTP2;
using org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP2;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP
{

    /// <summary>
    /// The HTTP/1.x client's cookie jar, AHTTPClient.CookieJar: every request takes
    /// part, a caller's own Cookie field stays what it is, and the client's cache
    /// answers nobody with the response to somebody else's cookies. The rules
    /// of the jar itself are in HTTPCookieJarTests, and the HTTP/2 client's use
    /// of it in ClientCookieJarTests.
    ///
    /// The server is a raw listener, since what matters is the octets of the
    /// requests, and some of the responses are ones no server of ours sends.
    /// </summary>
    [TestFixture]
    public class HTTPClientCookieJarTests
    {

        #region (private) RawServer

        /// <summary>
        /// Records every request, a character per octet, and answers it.
        /// </summary>
        private sealed class RawServer : IDisposable
        {

            private readonly TcpListener              listener  = new (System.Net.IPAddress.Loopback, 0);
            private readonly CancellationTokenSource  cts       = new ();
            private readonly List<String>             requests  = [];

            public Func<String, String?, String>      Answer    { get; set; } = Site;

            public URL URL
                => URL.Parse($"http://127.0.0.1:{Port}");

            public Int32 Port
                => ((IPEndPoint) listener.LocalEndpoint).Port;

            public IReadOnlyList<String> Requests
            {
                get
                {
                    lock (requests)
                        return [.. requests];
                }
            }

            public Int32 Count(String Path)
                => Requests.Count(request => request.Split(' ')[1] == Path);

            public RawServer()
            {
                listener.Start();
                _ = Task.Run(async () => {
                        try
                        {
                            while (true)
                                _ = Serve(await listener.AcceptTcpClientAsync(cts.Token));
                        }
                        catch (Exception)
                        { }
                    });
            }

            private async Task Serve(TcpClient Client)
            {
                try
                {

                    using var tcp    = Client;
                    var       stream = tcp.GetStream();
                    var       one    = new Byte[1];

                    while (true)
                    {

                        var request = new StringBuilder();

                        async Task<Boolean> ReadTo(String End)
                        {
                            do
                            {
                                if (await stream.ReadAsync(one, cts.Token) == 0)
                                    return false;
                                request.Append((Char) one[0]);
                            }
                            while (request.Length < End.Length || request.ToString(request.Length - End.Length, End.Length) != End);
                            return true;
                        }

                        if (!await ReadTo("\r\n\r\n"))
                            return;

                        if (request.ToString().Contains("chunked", StringComparison.OrdinalIgnoreCase) && !await ReadTo("\r\n\r\n"))
                            return;

                        var text = request.ToString();

                        lock (requests)
                            requests.Add(text);

                        var answer = Answer(text.Split(' ')[1], CookieOf(text));

                        await stream.WriteAsync(Encoding.Latin1.GetBytes(answer), cts.Token);

                        if (answer.Contains("Connection: close"))
                            return;

                    }

                }
                catch (Exception)
                { }
            }

            public void Dispose()
            {
                cts.     Cancel();
                listener.Dispose();
                cts.     Dispose();
            }

        }

        #endregion

        #region (private) Helpers

        private static readonly TimeSpan patience = TimeSpan.FromSeconds(30);

        private static String? CookieOf(String Request)
            => Request.Split("\r\n").
                       Where (line => line.StartsWith("Cookie: ", StringComparison.OrdinalIgnoreCase)).
                       Select(line => line[8..]).
                       SingleOrDefault();

        private static String Response(String Status, String Body, params String[] Fields)
            => $"HTTP/1.1 {Status}\r\nDate: {DateTimeOffset.UtcNow:r}\r\nContent-Length: {Body.Length}\r\n" +
               String.Concat(Fields.Select(field => field + "\r\n")) + "\r\n" + Body;

        /// <summary>
        /// A site with a login, whose pages say whom they are for.
        /// </summary>
        private static String Site(String Path, String? Cookie)
        {

            var page = $"for {Cookie ?? "nobody"}";

            return Path switch {
                       "/login"          => Response("302 Found",        "",              "Location: /home", "Set-Cookie: session=alice; Path=/; HttpOnly", "Set-Cookie: theme=dark; Path=/"),
                       "/login-bob"      => Response("200 OK",           "",              "Set-Cookie: session=bob; Path=/"),
                       "/logout"         => Response("200 OK",           "",              "Set-Cookie: session=; Path=/; Max-Age=0"),
                       "/secret"         => Response("401 Unauthorized", "",              "WWW-Authenticate: Basic realm=\"x\"", "Set-Cookie: challenge=1; Path=/"),
                       "/vary"           => Response("200 OK",           page,            "Cache-Control: max-age=60", "Vary: Cookie"),
                       "/vary-stale"     => Response("200 OK",           page,            "Cache-Control: max-age=0",  "Vary: Cookie", $"ETag: \"{Cookie}\""),
                       "/cached-set"     => Response("200 OK",           page,            "Cache-Control: max-age=60", "Set-Cookie: counted=1; Path=/"),
                       "/start"          => Cookie is null
                                                ? Response("302 Found",  "",              "Cache-Control: no-store", "Location: /please-log-in")
                                                : Response("200 OK",     page,            "Cache-Control: no-store"),
                       "/please-log-in"  => Response("200 OK",           "please log in", "Cache-Control: max-age=60"),
                       _                 => Response("200 OK",           page)
                   };

        }

        private static HTTPClient ClientOf(RawServer Server, HTTPCookieJar? Jar, Byte MaxRedirects = 0, HTTPClientCache? Cache = null)

            => new (Server.URL) {
                   CookieJar     = Jar,
                   MaxRedirects  = MaxRedirects,
                   Cache         = Cache
               };

        private static async Task<String> Get(HTTPClient Client, String Path, String? Cookie = null)

            => (await Client.RunRequest(
                          HTTPMethod.GET,
                          HTTPPath.Parse(Path),
                          RequestBuilder: builder => {
                              if (Cookie is not null)
                                  builder.SetHeaderField("Cookie", Cookie);
                          },
                          RequestTimeout: patience
                      )).HTTPBodyAsUTF8String ?? "";

        #endregion


        #region WithoutAJar_NothingIsKept()

        [Test]
        public async Task WithoutAJar_NothingIsKept()
        {

            using var server = new RawServer();
            using var client = ClientOf(server, null, MaxRedirects: 3);

            Assert.That(await Get(client, "/login"), Is.EqualTo("for nobody"));

        }

        #endregion

        #region ALogin_IsRememberedFromTheRedirectOn()

        [Test]
        public async Task ALogin_IsRememberedFromTheRedirectOn()
        {

            using var server = new RawServer();
            using var client = ClientOf(server, new HTTPCookieJar(), MaxRedirects: 3);

            Assert.That(await Get(client, "/login"), Is.EqualTo("for session=alice; theme=dark"), "the redirect's next hop has the cookies of the redirect");
            Assert.That(await Get(client, "/page"),  Is.EqualTo("for session=alice; theme=dark"));

            await Get(client, "/login-bob");
            Assert.That(await Get(client, "/page"),  Is.EqualTo("for session=bob; theme=dark"));

            await Get(client, "/logout");
            Assert.That(await Get(client, "/page"),  Is.EqualTo("for theme=dark"));

        }

        #endregion

        #region TheAnswerToA401_HasItsCookies()

        [Test]
        public async Task TheAnswerToA401_HasItsCookies()
        {

            using var server = new RawServer();
            using var client = ClientOf(server, new HTTPCookieJar());

            client.Credentials = HTTPClientCredentials.UserNameAndPassword("alice", "secret");

            await Get(client, "/secret");

            Assert.That(server.Requests.Select(CookieOf), Is.EqualTo(new[] { null, "challenge=1" }));
            Assert.That(server.Requests[1],               Does.Contain("Authorization: Basic "));

        }

        #endregion

        #region ACallersOwnCookies_StayAsTheyAre()

        [Test]
        public async Task ACallersOwnCookies_StayAsTheyAre()
        {

            using var server = new RawServer();
            using var client = ClientOf(server, new HTTPCookieJar());

            await Get(client, "/login");
            Assert.That(await Get(client, "/page", "mine=1"), Is.EqualTo("for mine=1"));

            await Get(client, "/login-bob", "mine=1");
            Assert.That(await Get(client, "/page"),           Is.EqualTo("for session=bob; theme=dark"), "what such a request is answered with is stored");

        }

        #endregion

        #region OneRequestObject_SentTwice_HasTheCookiesOfItsTime()

        /// <summary>
        /// The cookies go into a copy. In the caller's request they would be the
        /// caller's own from the second time on, and never change again.
        /// </summary>
        [Test]
        public async Task OneRequestObject_SentTwice_HasTheCookiesOfItsTime()
        {

            using var server = new RawServer();
            using var client = ClientOf(server, new HTTPCookieJar());

            var request = client.CreateRequest(HTTPMethod.GET, HTTPPath.Parse("/page")).AsImmutable;

            await Get(client, "/login");
            var first   = await client.SendRequest(request, RequestTimeout: patience);

            await Get(client, "/login-bob");
            var second  = await client.SendRequest(request, RequestTimeout: patience);

            Assert.Multiple(() =>
            {
                Assert.That(first. HTTPBodyAsUTF8String,                  Is.EqualTo("for session=alice; theme=dark"));
                Assert.That(second.HTTPBodyAsUTF8String,                  Is.EqualTo("for session=bob; theme=dark"));
                Assert.That(request.EntireRequestHeader,                  Does.Not.Contain("Cookie"));
                Assert.That(second.HTTPRequest!.EntireRequestHeader,      Does.Contain("Cookie: session=bob; theme=dark"), "the response has the request that was sent");
                Assert.That(second.HTTPRequest!.Cookies.Count(),          Is.EqualTo(2));
            });

        }

        #endregion

        #region AStreamedBody_IsSentWithTheCookies()

        /// <summary>
        /// The copy is the whole request: the chunk worker, the trailers and the
        /// query as it was written.
        /// </summary>
        [Test]
        public async Task AStreamedBody_IsSentWithTheCookies()
        {

            using var server = new RawServer();
            using var client = ClientOf(server, new HTTPCookieJar());

            HTTPRequest Upload()
            {

                var request = client.CreateRequest(
                                  HTTPMethod.POST,
                                  HTTPPath.Parse("/upload"),
                                  Hermod.HTTP.QueryString.Parse("b=2&a&c=%7E"),
                                  RequestBuilder: builder => {
                                      builder.TransferEncoding  = "chunked";
                                      builder.UseChunkWorker    = true;
                                      builder.ChunkWorker       = async (_, stream) => await stream.WriteAsync("hello".ToUTF8Bytes(), null);
                                  }
                              ).AsImmutable;

                request.TrailingHeaders["x-checksum"] = "42";

                return request;

            }

            await client.SendRequest(Upload(), RequestTimeout: patience);
            await Get(client, "/login-bob");
            await client.SendRequest(Upload(), RequestTimeout: patience);

            var without  = server.Requests[0];
            var with     = server.Requests[2];

            Assert.That(CookieOf(with),                                       Is.EqualTo("session=bob"));
            Assert.That(with,                                                 Does.EndWith("5\r\nhello\r\n0\r\nx-checksum: 42\r\n\r\n"));
            Assert.That(with.Split("\r\n").Order().Where(line => !line.StartsWith("Cookie")),
                        Is.EqualTo(without.Split("\r\n").Order()),            "nothing else is different");

        }

        #endregion

        #region ATRACE_CarriesNoCookies()

        /// <summary>
        /// Its response echoes the request (RFC 9110, Section 9.3.8).
        /// </summary>
        [Test]
        public async Task ATRACE_CarriesNoCookies()
        {

            using var server = new RawServer();
            using var client = ClientOf(server, new HTTPCookieJar());

            await Get(client, "/login-bob");
            await client.RunRequest(HTTPMethod.TRACE, HTTPPath.Parse("/page"), RequestTimeout: patience);

            Assert.That(server.Requests[^1], Does.StartWith("TRACE /page "));
            Assert.That(server.Requests[^1], Does.Not.Contain("session"));

        }

        #endregion

        #region ADownload_TakesPart_AndSoDoesItsResume()

        [Test]
        public async Task ADownload_TakesPart_AndSoDoesItsResume()
        {

            using var server = new RawServer {
                                   Answer = (path, cookie) => cookie is null
                                                ? "HTTP/1.1 200 OK\r\nETag: \"1\"\r\nSet-Cookie: part=1\r\nContent-Length: 10\r\nConnection: close\r\n\r\n01234"
                                                : "HTTP/1.1 206 Partial Content\r\nETag: \"1\"\r\nContent-Range: bytes 5-9/10\r\nContent-Length: 5\r\n\r\n56789"
                               };

            using var client = ClientOf(server, new HTTPCookieJar());
            using var file   = new MemoryStream();

            var result = await client.DownloadAsync(HTTPPath.Parse("/file"), file, RequestTimeout: patience);

            Assert.That(result.IsComplete,                            Is.True, result.Error);
            Assert.That(Encoding.ASCII.GetString(file.ToArray()),     Is.EqualTo("0123456789"));
            Assert.That(server.Requests.Select(CookieOf),             Is.EqualTo(new[] { null, "part=1" }));

        }

        #endregion

        #region AnInterimResponse_SetsNothing()

        [Test]
        public async Task AnInterimResponse_SetsNothing()
        {

            using var server = new RawServer {
                                   Answer = (_, _) => "HTTP/1.1 103 Early Hints\r\nSet-Cookie: early=1\r\n\r\n" + Response("200 OK", "", "Set-Cookie: final=1")
                               };

            var       jar    = new HTTPCookieJar();
            using var client = ClientOf(server, jar);

            await Get(client, "/");

            Assert.That(jar.Cookies.Select(cookie => cookie.Cookie.Name.ToString()), Is.EqualTo(new[] { "final" }));

        }

        #endregion

        #region TheClientsOfAPool_ShareTheJar()

        [Test]
        public async Task TheClientsOfAPool_ShareTheJar()
        {

            using var server = new RawServer();
            var       pool   = new HTTPClientPool(server.URL) {
                                   CookieJar = new HTTPCookieJar()
                               };

            await pool.GET(HTTPPath.Parse("/login-bob"));

            var pages = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => pool.GET(HTTPPath.Parse("/page"))));

            Assert.That(pages.Select(page => page.HTTPBodyAsUTF8String), Is.All.EqualTo("for session=bob"));

        }

        #endregion


        #region ACache_KnowsTheCookiesOfTheJar(Path)

        [TestCase("/vary")]
        [TestCase("/vary-stale")]
        public async Task ACache_KnowsTheCookiesOfTheJar(String Path)
        {

            using var server = new RawServer();
            using var client = ClientOf(server, new HTTPCookieJar(), Cache: new HTTPClientCache());

            await Get(client, "/login");
            Assert.That(await Get(client, Path),           Is.EqualTo("for session=alice; theme=dark"));
            Assert.That(await Get(client, Path),           Is.EqualTo("for session=alice; theme=dark"));

            await Get(client, "/login-bob");
            Assert.That(await Get(client, Path),           Is.EqualTo("for session=bob; theme=dark"));
            Assert.That(await Get(client, Path, "mine=1"), Is.EqualTo("for mine=1"), "the caller's own are known as well");

            await Get(client, "/login");
            Assert.That(await Get(client, Path),           Is.EqualTo("for session=alice; theme=dark"));

            if (Path == "/vary")
                Assert.That(server.Count(Path), Is.EqualTo(3), "one request per user, and the first one's page is still there");

        }

        #endregion

        #region AStoredResponse_SetsItsCookiesOnce()

        [Test]
        public async Task AStoredResponse_SetsItsCookiesOnce()
        {

            var       jar    = new HTTPCookieJar();
            var       cache  = new HTTPClientCache();
            using var server = new RawServer();
            using var client = ClientOf(server, jar, Cache: cache);

            await Get(client, "/cached-set");
            Assert.That(jar.Cookies, Has.Count.EqualTo(1));

            jar.Clear();
            await Get(client, "/cached-set");

            Assert.That(cache.Hits,  Is.EqualTo(1));
            Assert.That(jar.Cookies, Is.Empty);

        }

        #endregion

        #region TheEndOfARedirect_IsNotStoredAsItsBeginning()

        /// <summary>
        /// The HTTP/2 client's cache did that, sitting above the redirects. This
        /// one sits below them, and sees each hop as a request of its own.
        /// </summary>
        [Test]
        public async Task TheEndOfARedirect_IsNotStoredAsItsBeginning()
        {

            using var server = new RawServer();
            using var client = ClientOf(server, new HTTPCookieJar(), MaxRedirects: 3, Cache: new HTTPClientCache());

            Assert.That(await Get(client, "/start"), Is.EqualTo("please log in"));

            await Get(client, "/login-bob");
            Assert.That(await Get(client, "/start"), Is.EqualTo("for session=bob"));

        }

        #endregion


        #region OctetsBeyondASCII_AreTheSame_WhateverTheVersion()

        /// <summary>
        /// This client reads a field as UTF-8 and the HTTP/2 client as Latin-1, and
        /// both may use one jar. The octets C3 96 are one character to the one
        /// and two to the other, and they have to go back as C3 96 from both.
        /// </summary>
        [Test]
        public async Task OctetsBeyondASCII_AreTheSame_WhateverTheVersion()
        {

            const String octets = "name=\u00C3\u0096";

            var       jar     = new HTTPCookieJar();
            using var server  = new RawServer {
                                    Answer = (path, _) => Response("200 OK", "", path == "/set" ? [ $"Set-Cookie: {octets}" ] : [])
                                };
            using var client  = ClientOf(server, jar);

            await Get(client, "/set");
            await Get(client, "/page");
            Assert.That(CookieOf(server.Requests[^1]), Is.EqualTo(octets));

            String? seen = null;

            await using var server2 = await TestH2Server.StartAsync((_, headers, _, _) => {
                                                seen = headers.FirstOrDefault(header => header.Name == "cookie").Value;
                                                return Task.FromResult<(List<(String, String)>, Byte[]?)>(([(":status", "204")], null));
                                            });

            var client2 = await HTTP2Client.ConnectAsync("localhost", server2.Port, H2.AcceptAnyServerCert,
                                                         Options: new HTTP2ClientOptions { CookieJar = jar });

            await client2.SendRequestAsync(HTTPMethod.GET, URIScheme.https, $"127.0.0.1:{server2.Port}", "/");
            await client2.CloseAsync();

            Assert.That(seen, Is.EqualTo(octets));

            // Not UTF-8, so from the HTTP/2 client: this one cannot write the octet, but no U+FFFD either.
            jar.Store(URIScheme.http, "127.0.0.1", "/", [ "name=\u00D6" ]);
            await Get(client, "/page");
            Assert.That(CookieOf(server.Requests[^1]), Is.EqualTo(octets));

        }

        #endregion

        #region Kestrel_SetsAndReadsTheCookies(...)

        /// <summary>
        /// Kestrel writes the cookies and reads them back: an independent reading
        /// of what this client sends, and over TLS the Secure ones as well.
        /// </summary>
        [TestCase(true)]
        [TestCase(false)]
        public async Task Kestrel_SetsAndReadsTheCookies(Boolean TLS)
        {

            await using var kestrel = await KestrelH2Server.StartAsync(app =>
            {

                app.MapGet("/set", context =>
                {
                    context.Response.Cookies.Append("session", "a b;c=\u00FC", new CookieOptions { HttpOnly = true, SameSite = SameSiteMode.Strict, Path = "/" });
                    context.Response.Cookies.Append("secure",  "1",            new CookieOptions { Secure   = true });
                    context.Response.Cookies.Append("deep",    "1",            new CookieOptions { Path     = "/deep", MaxAge = TimeSpan.FromHours(1) });
                    context.Response.Cookies.Append("gone",    "1",            new CookieOptions { Expires  = DateTimeOffset.UnixEpoch });
                    return Task.CompletedTask;
                });

                app.MapGet("/unset", context =>
                {
                    context.Response.Cookies.Delete("session");
                    return Task.CompletedTask;
                });

                app.MapGet("/{**path}", context => context.Response.WriteAsync(
                                                       String.Join("|", context.Request.Cookies.Select(cookie => $"{cookie.Key}={cookie.Value}"))));

            }, Cleartext: !TLS, Protocols: HttpProtocols.Http1);

            using var client = new HTTPClient(
                                   URL.Parse($"{(TLS ? "https" : "http")}://localhost:{kestrel.Port}"),
                                   RemoteCertificateValidator: (_, _, _, _, _) => TLSValidationResult.Success()
                               ) {
                                   CookieJar = new HTTPCookieJar()
                               };

            var secure = TLS ? "|secure=1" : "";

            await Get(client, "/set");
            Assert.That(await Get(client, "/page"),      Is.EqualTo($"session=a b;c=\u00FC{secure}"));
            Assert.That(await Get(client, "/deep/page"), Is.EqualTo($"deep=1|session=a b;c=\u00FC{secure}"));

            await Get(client, "/unset");
            Assert.That(await Get(client, "/page"),      Is.EqualTo(secure.TrimStart('|')));

        }

        #endregion

    }

}
