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
using System.Text;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.TOTP;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.HTTP2;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP2;

using TOTPGenerator = org.GraphDefined.Vanaheimr.Hermod.TOTPGenerator;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.TOTP
{

    /// <summary>
    /// Tests for TOTP HTTP authentication on Hermod's RFC 9110 authentication framework
    /// (<see cref="TOTPAuthenticationScheme"/>, <see cref="HTTPAuthenticator"/>, HTTP/2
    /// <see cref="HTTPAuthentication.RequireAuthentication"/>) and plain HTTP/1.1 server
    /// (<see cref="HTTPExtAPI"/>, <see cref="HTTPAuthPipeline"/>, <see cref="HTTPServer"/>):
    /// Section 4 Basic Auth TOTP migration, Section 5 <c>Authorization: TOTP</c>, and
    /// Section 6 standalone <c>TOTP</c> request header including Section 6.3 precedence
    /// and Section 6.4 <c>Cache-Control: private</c> / <c>no-store</c>.
    /// </summary>
    [TestFixture]
    [NonParallelizable]
    public class HTTPPlainServerTOTPTests
    {

        private static readonly TimeSpan   ValidityTime   = TimeSpan.FromSeconds(30);
        private static readonly TOTPConfig RawConfig      = new (
                                                                SharedSecret:      "plain-http-raw-secret-0123456789",
                                                                ValidityTime:      ValidityTime,
                                                                Length:            12,
                                                                Alphabet:          org.GraphDefined.Vanaheimr.TOTP.TOTPGenerator.DefaultAlphabet,
                                                                TLSChannelBinding: false
                                                            );
        private static readonly TOTPConfig BoundConfig    = new (
                                                                SharedSecret:      "plain-http-bound-secret-9876543210",
                                                                ValidityTime:      ValidityTime,
                                                                Length:            12,
                                                                Alphabet:          org.GraphDefined.Vanaheimr.TOTP.TOTPGenerator.DefaultAlphabet,
                                                                TLSChannelBinding: true
                                                            );
        private static readonly Byte[]     ExporterBytes  = "0123456789abcdef0123456789abcdef"u8.ToArray();

        [TearDown]
        public void TearDown()
        {
            Timestamp.Reset();
        }


        #region Section 6.4 EnsurePrivateCacheControl unit tests

        [TestCase(null,                                     "private")]
        [TestCase("",                                       "private")]
        [TestCase("   ",                                    "private")]
        [TestCase("private",                                "private")]
        [TestCase("no-store",                               "no-store")]
        [TestCase("no-cache, no-store, must-revalidate",    "no-cache, no-store, must-revalidate")]
        [TestCase("max-age=60",                             "private, max-age=60")]
        [TestCase("public",                                 "private")]
        [TestCase("public, max-age=300",                    "private, max-age=300")]
        [TestCase("PUBLIC, no-store",                       "no-store")]
        [TestCase("public, private, max-age=60",            "private, max-age=60")]
        [TestCase("private=\"Set-Cookie\", max-age=60",     "private, private=\"Set-Cookie\", max-age=60")]
        [TestCase("private=\"a, b\", public, max-age=60",   "private, private=\"a, b\", max-age=60")]
        public void EnsurePrivateCacheControl_NormalizesDirectives(String? Input, String Expected)
        {
            Assert.That(HTTPAuthenticator.EnsurePrivateCacheControl(Input), Is.EqualTo(Expected));
        }

        #endregion

        #region TOTPAuthenticationScheme unit tests

        [Test]
        public async Task TOTPAuthenticationScheme_Callback_ParsesAndRejectsMalformed()
        {

            var scheme = new TOTPAuthenticationScheme(
                             (login, totp, _) => Task.FromResult<HTTPAuthenticatedIdentity?>(
                                 login == "alice" && totp == "123456789012"
                                     ? new HTTPAuthenticatedIdentity { Name = login }
                                     : null
                             )
                         );

            Assert.That(scheme.SchemeName,              Is.EqualTo("TOTP"));
            Assert.That(scheme.BuildChallenge("demo"),  Is.EqualTo("TOTP realm=\"demo\""));

            static String TOTPCreds(String Login, String Token)
                => TOTPAuthorization.Format(Login, Token)[5..];

            var ok = await scheme.AuthenticateAsync(TOTPCreds("alice", "123456789012"), HTTPMethod.GET, "/", CancellationToken.None);
            Assert.That(ok?.Name, Is.EqualTo("alice"));

            foreach (var bad in new[] { "", "nocolon", "login=\"\", totp=\"MTIzNDU2Nzg5MDEy\"", "login=\"YWxpY2U=\", totp=\"\"", "login=\"YWxpY2U=\"", "totp=\"MTIzNDU2Nzg5MDEy\"", "login=\"YWxpY2U=\", login=\"Ym9i\", totp=\"MTIzNDU2Nzg5MDEy\"" })
            {
                var rejected = await scheme.AuthenticateAsync(bad, HTTPMethod.GET, "/", CancellationToken.None);
                Assert.That(rejected, Is.Null, $"Malformed credentials '{bad}' must be rejected.");
            }

        }

        [Test]
        public async Task TOTPAuthenticationScheme_ConfigLookup_SupportsSlotsAndTLSBinding()
        {

            var fixedTime = new DateTimeOffset(2026, 6, 15, 12, 0, 15, TimeSpan.Zero);
            var configs   = new Dictionary<String, TOTPConfig>(StringComparer.Ordinal) {
                                ["alice"] = RawConfig,
                                ["bob"]   = BoundConfig
                            };

            Byte[]? currentExporter = null;

            var scheme = new TOTPAuthenticationScheme(
                             (login, _) => Task.FromResult(configs.TryGetValue(login, out var cfg) ? cfg : null),
                             _ => currentExporter,
                             () => fixedTime
                         );

            var (prevRaw, currRaw, nextRaw, _, _) = TOTPGenerator.GenerateTOTPs(
                                                        RawConfig.SharedSecret,
                                                        RawConfig.ValidityTime,
                                                        RawConfig.Length,
                                                        RawConfig.Alphabet,
                                                        fixedTime
                                                    );
            var (_, expiredRaw, _, _, _)          = TOTPGenerator.GenerateTOTPs(
                                                        RawConfig.SharedSecret,
                                                        RawConfig.ValidityTime,
                                                        RawConfig.Length,
                                                        RawConfig.Alphabet,
                                                        fixedTime - TimeSpan.FromSeconds(90)
                                                    );

            static String TOTPCreds(String Login, String Token)
                => TOTPAuthorization.Format(Login, Token)[5..];

            Assert.That((await scheme.AuthenticateAsync(TOTPCreds("alice",   prevRaw),    HTTPMethod.GET, "/", CancellationToken.None))?.Name, Is.EqualTo("alice"));
            Assert.That((await scheme.AuthenticateAsync(TOTPCreds("alice",   currRaw),    HTTPMethod.GET, "/", CancellationToken.None))?.Name, Is.EqualTo("alice"));
            Assert.That((await scheme.AuthenticateAsync(TOTPCreds("alice",   nextRaw),    HTTPMethod.GET, "/", CancellationToken.None))?.Name, Is.EqualTo("alice"));
            Assert.That( await scheme.AuthenticateAsync(TOTPCreds("alice",   expiredRaw), HTTPMethod.GET, "/", CancellationToken.None),        Is.Null);
            Assert.That( await scheme.AuthenticateAsync(TOTPCreds("unknown", currRaw),    HTTPMethod.GET, "/", CancellationToken.None),        Is.Null);

            // Channel-bound config without exporter material -> fail-closed.
            var (_, bobRaw, _, _, _)   = TOTPGenerator.GenerateTOTPs(BoundConfig.SharedSecret, BoundConfig.ValidityTime, BoundConfig.Length, BoundConfig.Alphabet, fixedTime);
            var (_, bobBound, _, _, _) = TOTPGenerator.GenerateTOTPs(BoundConfig.SharedSecret, BoundConfig.ValidityTime, BoundConfig.Length, BoundConfig.Alphabet, fixedTime, ExporterBytes);

            Assert.That(await scheme.AuthenticateAsync(TOTPCreds("bob", bobRaw),   HTTPMethod.GET, "/", CancellationToken.None), Is.Null);
            Assert.That(await scheme.AuthenticateAsync(TOTPCreds("bob", bobBound), HTTPMethod.GET, "/", CancellationToken.None), Is.Null);

            // With exporter material: bound token succeeds, raw token is still rejected.
            currentExporter = ExporterBytes;
            Assert.That( await scheme.AuthenticateAsync(TOTPCreds("bob", bobRaw),   HTTPMethod.GET, "/", CancellationToken.None),        Is.Null);
            Assert.That((await scheme.AuthenticateAsync(TOTPCreds("bob", bobBound), HTTPMethod.GET, "/", CancellationToken.None))?.Name, Is.EqualTo("bob"));

        }

        #endregion

        #region HTTPAuthenticator + HTTP/2 RequireAuthentication end-to-end tests

        [Test]
        public async Task HTTP2_Authenticator_TOTPAuth_TOTPHeader_Precedence_And_CacheControl()
        {

            var fixedTime = new DateTimeOffset(2026, 6, 15, 12, 0, 15, TimeSpan.Zero);
            var configs   = new Dictionary<String, TOTPConfig>(StringComparer.Ordinal) {
                                ["alice"] = RawConfig,
                                ["bob"]   = BoundConfig
                            };

            var totpScheme = new TOTPAuthenticationScheme(
                                 (login, _) => Task.FromResult(configs.TryGetValue(login, out var cfg) ? cfg : null),
                                 TimestampProvider: () => fixedTime
                             );

            var authenticator = new HTTPAuthenticator(
                                    "totp-demo",
                                    (totpHeader, requestHeaders, _) =>
                                    {
                                        // Identify caller from a simulated mTLS/app header in this test.
                                        var caller = requestHeaders.FirstOrDefault(h => h.Name.Equals("x-client-id", StringComparison.OrdinalIgnoreCase)).Value;
                                        if (String.IsNullOrEmpty(caller) || !configs.TryGetValue(caller, out var cfg))
                                            return Task.FromResult<HTTPAuthenticatedIdentity?>(null);

                                        return Task.FromResult<HTTPAuthenticatedIdentity?>(
                                            TOTPAuthenticationScheme.VerifyTOTP(cfg, totpHeader.Value, totpHeader.Type, null, fixedTime)
                                                ? new HTTPAuthenticatedIdentity { Name = caller }
                                                : null
                                        );
                                    },
                                    totpScheme
                                );

            var handler = Hermod.HTTP2.HTTPAuthentication.RequireAuthentication(
                              authenticator,
                              (identity, sid, reqHeaders, reqBody, ct) =>
                              {
                                  var path         = reqHeaders.FirstOrDefault(h => h.Name == ":path").Value ?? "/";
                                  var body         = Encoding.UTF8.GetBytes($"user={identity.Name};viaHeader={identity.AuthenticatedViaTOTPHeader}");
                                  var respHeaders  = new List<(String Name, String Value)> {
                                                         (":status",        "200"),
                                                         ("content-type",   "text/plain"),
                                                         ("content-length", body.Length.ToString())
                                                     };

                                  if (path == "/public")
                                      respHeaders.Add(("cache-control", "public, max-age=300"));
                                  else if (path == "/nostore")
                                      respHeaders.Add(("cache-control", "no-store"));

                                  return Task.FromResult<(List<(String, String)>, Byte[]?)>((respHeaders, body));
                              }
                          );

            await using var srv  = await TestH2Server.StartAsync(handler);
            using       var http = H2.MakeHttpClient();

            var (_, aliceCurr, _, _, _) = TOTPGenerator.GenerateTOTPs(RawConfig.SharedSecret, RawConfig.ValidityTime, RawConfig.Length, RawConfig.Alphabet, fixedTime);
            var (_, bobRaw,    _, _, _) = TOTPGenerator.GenerateTOTPs(BoundConfig.SharedSecret, BoundConfig.ValidityTime, BoundConfig.Length, BoundConfig.Alphabet, fixedTime);

            async Task<HttpResponseMessage> Send(String Path, params (String Name, String Value)[] ExtraHeaders)
            {
                var req = new HttpRequestMessage(HttpMethod.Get, $"https://127.0.0.1:{srv.Port}{Path}") {
                              Version       = HttpVersion.Version20,
                              VersionPolicy = HttpVersionPolicy.RequestVersionExact
                          };
                foreach (var (name, value) in ExtraHeaders)
                    req.Headers.TryAddWithoutValidation(name, value);
                return await http.SendAsync(req);
            }

            // 1. Unauthenticated -> 401 with WWW-Authenticate: TOTP realm="totp-demo".
            var anon = await Send("/default");
            Assert.That(anon.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));
            Assert.That(anon.Headers.WwwAuthenticate.Select(h => h.ToString()), Has.Some.EqualTo("TOTP realm=\"totp-demo\""));

            // 2. Valid Authorization: TOTP -> 200, AuthenticatedViaTOTPHeader == false, handler's public Cache-Control untouched.
            var authOk = await Send("/public", ("Authorization", TOTPAuthorization.Format("alice", aliceCurr)));
            Assert.That(authOk.StatusCode,                            Is.EqualTo(HttpStatusCode.OK));
            Assert.That(await authOk.Content.ReadAsStringAsync(),     Is.EqualTo("user=alice;viaHeader=False"));
            Assert.That(authOk.Headers.CacheControl?.Public,          Is.True);

            // 3. Channel-bound login over Authorization: TOTP without exporter -> 401.
            Assert.That((await Send("/default", ("Authorization", TOTPAuthorization.Format("bob", bobRaw)))).StatusCode,
                        Is.EqualTo(HttpStatusCode.Unauthorized));

            // 4. Section 6 standalone TOTP header (no Cache-Control set by handler) -> 200 + Cache-Control: private.
            var headerDefault = await Send("/default", ("X-Client-Id", "alice"), ("TOTP", $"0 {aliceCurr}"));
            Assert.That(headerDefault.StatusCode,                         Is.EqualTo(HttpStatusCode.OK));
            Assert.That(await headerDefault.Content.ReadAsStringAsync(),  Is.EqualTo("user=alice;viaHeader=True"));
            Assert.That(headerDefault.Headers.CacheControl?.Private,      Is.True);
            Assert.That(headerDefault.Headers.CacheControl?.Public,       Is.False);

            // 5. Section 6.4: handler sets "public, max-age=300" -> rewritten to "private, max-age=300".
            var headerPublic = await Send("/public", ("X-Client-Id", "alice"), ("TOTP", $"0 {aliceCurr}"));
            Assert.That(headerPublic.StatusCode,                          Is.EqualTo(HttpStatusCode.OK));
            Assert.That(headerPublic.Headers.CacheControl?.Private,       Is.True);
            Assert.That(headerPublic.Headers.CacheControl?.Public,        Is.False);
            Assert.That(headerPublic.Headers.CacheControl?.MaxAge,        Is.EqualTo(TimeSpan.FromSeconds(300)));

            // 6. Section 6.4: handler sets "no-store" -> preserved.
            var headerNoStore = await Send("/nostore", ("X-Client-Id", "alice"), ("TOTP", $"0 {aliceCurr}"));
            Assert.That(headerNoStore.StatusCode,                         Is.EqualTo(HttpStatusCode.OK));
            Assert.That(headerNoStore.Headers.CacheControl?.NoStore,      Is.True);

            // 7. Section 6.3 Precedence: invalid or unknown Authorization MUST NOT fall back to valid TOTP header.
            Assert.That((await Send("/default",
                                    ("X-Client-Id",   "alice"),
                                    ("Authorization", TOTPAuthorization.Format("alice", "wrongtoken00")),
                                    ("TOTP",          $"0 {aliceCurr}"))).StatusCode,
                        Is.EqualTo(HttpStatusCode.Unauthorized),
                        "Invalid Authorization: TOTP must not fall back to TOTP header (§6.3).");

            Assert.That((await Send("/default",
                                    ("X-Client-Id",   "alice"),
                                    ("Authorization", "Bearer unknown-token"),
                                    ("TOTP",          $"0 {aliceCurr}"))).StatusCode,
                        Is.EqualTo(HttpStatusCode.Unauthorized),
                        "Unknown Authorization scheme must not fall back to TOTP header (§6.3).");

            Assert.That((await Send("/default",
                                    ("X-Client-Id",   "alice"),
                                    ("Authorization", "MalformedHeaderWithoutSpace"),
                                    ("TOTP",          $"0 {aliceCurr}"))).StatusCode,
                        Is.EqualTo(HttpStatusCode.Unauthorized),
                        "Malformed Authorization header must not fall back to TOTP header (§6.3).");

        }

        #endregion

        #region Plain HTTP/1.1 HTTPServer + HTTPExtAPI end-to-end tests

        private static async Task<(HTTPServer Server, HTTPExtAPI API, HttpClient Client, String Directory)> StartPlainHTTPServerAsync(Boolean WithAuthPipeline)
        {

            var directory = Path.Combine(Path.GetTempPath(), $"hermod-totp-http-{Guid.NewGuid():N}") + Path.DirectorySeparatorChar;
            var server    = await HTTPServer.StartNew();

            var api       = new HTTPExtAPI(
                                server,
                                RootPath:              HTTPPath.Parse("/accounts"),
                                SkipURLTemplates:      true,
                                DisableNotifications:  true,
                                LoggingPath:           directory,
                                MinUserIdLength:       3,
                                MinUserNameLength:     1,
                                HTTPCookiePath:        "/",
                                UseSecureCookies:      false
                            );

            await api.LoadDatabase();

            if (WithAuthPipeline)
                api.AddHTTPAuthPipeline();

            // Register users: alice (raw TOTP), bob (TLS-channel-bound TOTP), eve (disabled + raw TOTP).
            var pastEula = Timestamp.Now - TimeSpan.FromMinutes(10);

            await api.CreateUser(
                User_Id.Parse("alice"),
                I18NString.Create("Alice"),
                SimpleEMailAddress.Parse("alice@example.org"),
                Password:     "AliceStaticPassword!123",
                AcceptedEULA: pastEula
            );
            api.UserTOTPConfigs[User_Id.Parse("alice")] = RawConfig;

            await api.CreateUser(
                User_Id.Parse("bob"),
                I18NString.Create("Bob"),
                SimpleEMailAddress.Parse("bob@example.org"),
                Password:     "BobStaticPassword!123",
                AcceptedEULA: pastEula
            );
            api.UserTOTPConfigs[User_Id.Parse("bob")] = BoundConfig;

            await api.CreateUser(
                User_Id.Parse("eve"),
                I18NString.Create("Eve"),
                SimpleEMailAddress.Parse("eve@example.org"),
                AcceptedEULA: pastEula,
                IsDisabled:   true
            );
            api.UserTOTPConfigs[User_Id.Parse("eve")] = RawConfig;

            // Test endpoint authenticating via api.TryGetHTTPUser and returning Cache-Control variants.
            server.AddMethodCallback(
                HTTPHostname.Any,
                HTTPMethod.GET,
                HTTPPath.Parse("/totp-test"),
                HTTPDelegate: request =>
                {

                    if (!api.TryGetHTTPUser(request, out var user) || user is null)
                    {
                        return Task.FromResult(
                            new HTTPResponse.Builder(request) {
                                HTTPStatusCode  = HTTPStatusCode.Unauthorized,
                                ContentType     = HTTPContentType.Text.PLAIN,
                                Content         = "unauthorized".ToUTF8Bytes()
                            }.AsImmutable
                        );
                    }

                    var ccMode  = request.QueryString.GetString("cc");
                    var builder = new HTTPResponse.Builder(request) {
                                      HTTPStatusCode  = HTTPStatusCode.OK,
                                      ContentType     = HTTPContentType.Text.PLAIN,
                                      Content         = $"{user.Id}".ToUTF8Bytes()
                                  };

                    if (ccMode == "public")
                        builder.CacheControl = "public, max-age=300";
                    else if (ccMode == "nostore")
                        builder.CacheControl = "no-store";

                    return Task.FromResult(builder.AsImmutable);

                }
            );

            var client = new HttpClient(new HttpClientHandler { UseCookies = false }) {
                             BaseAddress = new Uri($"http://127.0.0.1:{server.TCPPort}/")
                         };

            return (server, api, client, directory);

        }

        private static void CleanupDirectory(String Directory)
        {
            try
            {
                if (System.IO.Directory.Exists(Directory))
                    System.IO.Directory.Delete(Directory, recursive: true);
            }
            catch { }
        }

        private static String BasicHeader(String Username, String Password)
            => "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"{Username}:{Password}"));

        private static Task<HttpResponseMessage> SendHTTP1(HttpClient Client, String Path, params (String Name, String Value)[] Headers)
        {
            var req = new HttpRequestMessage(HttpMethod.Get, Path);
            foreach (var (name, value) in Headers)
                req.Headers.TryAddWithoutValidation(name, value);
            return Client.SendAsync(req);
        }


        [TestCase(false)]
        [TestCase(true)]
        public async Task PlainHTTP1_BasicAuth_TOTP_Migration_And_NoCaching(Boolean WithAuthPipeline)
        {

            var (server, api, client, directory) = await StartPlainHTTPServerAsync(WithAuthPipeline);

            try
            {

                var (_, aliceCurr, _, _, _) = TOTPGenerator.GenerateTOTPs(RawConfig.SharedSecret, RawConfig.ValidityTime, RawConfig.Length, RawConfig.Alphabet, Timestamp.Now);
                var (_, bobRaw,    _, _, _) = TOTPGenerator.GenerateTOTPs(BoundConfig.SharedSecret, BoundConfig.ValidityTime, BoundConfig.Length, BoundConfig.Alphabet, Timestamp.Now);

                // 1. Valid raw TOTP as Basic Auth password -> 200 OK.
                var ok = await SendHTTP1(client, "/totp-test", ("Authorization", BasicHeader("alice", aliceCurr)));
                Assert.That(ok.StatusCode,                        Is.EqualTo(HttpStatusCode.OK));
                Assert.That(await ok.Content.ReadAsStringAsync(), Is.EqualTo("alice"));

                // 2. Wrong TOTP -> 401.
                var bad = await SendHTTP1(client, "/totp-test", ("Authorization", BasicHeader("alice", "WrongTOTP000")));
                Assert.That(bad.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));

                // 3. Channel-bound login over Basic Auth -> MUST be rejected (401).
                var boundRejected = await SendHTTP1(client, "/totp-test", ("Authorization", BasicHeader("bob", bobRaw)));
                Assert.That(boundRejected.StatusCode, Is.EqualTo(HttpStatusCode.Unauthorized));

                // 4. Advance clock past the next slot: the previously accepted Basic Auth TOTP MUST NOT be cached!
                Timestamp.TravelForwardInTime(TimeSpan.FromSeconds(95));
                var expired = await SendHTTP1(client, "/totp-test", ("Authorization", BasicHeader("alice", aliceCurr)));
                Assert.That(expired.StatusCode,
                            Is.EqualTo(HttpStatusCode.Unauthorized),
                            "TOTP-verified Basic Auth login must NOT be cached in RememberBasicAuth past its validity window.");

            }
            finally
            {
                client.Dispose();
                await server.DisposeAsync();
                CleanupDirectory(directory);
            }

        }

        [TestCase(false)]
        [TestCase(true)]
        public async Task PlainHTTP1_AuthorizationTOTP_Binding(Boolean WithAuthPipeline)
        {

            var (server, api, client, directory) = await StartPlainHTTPServerAsync(WithAuthPipeline);

            try
            {

                var (alicePrev, aliceCurr, aliceNext, _, _) = TOTPGenerator.GenerateTOTPs(RawConfig.SharedSecret, RawConfig.ValidityTime, RawConfig.Length, RawConfig.Alphabet, Timestamp.Now);
                var (_,         aliceOld,  _,         _, _) = TOTPGenerator.GenerateTOTPs(RawConfig.SharedSecret, RawConfig.ValidityTime, RawConfig.Length, RawConfig.Alphabet, Timestamp.Now - TimeSpan.FromSeconds(90));
                var (_,         bobRaw,    _,         _, _) = TOTPGenerator.GenerateTOTPs(BoundConfig.SharedSecret, BoundConfig.ValidityTime, BoundConfig.Length, BoundConfig.Alphabet, Timestamp.Now);

                // 1. Previous, current, next slots all accepted.
                foreach (var token in new[] { alicePrev, aliceCurr, aliceNext })
                {
                    var resp = await SendHTTP1(client, "/totp-test?cc=public", ("Authorization", TOTPAuthorization.Format("alice", token)));
                    Assert.That(resp.StatusCode,                        Is.EqualTo(HttpStatusCode.OK));
                    Assert.That(await resp.Content.ReadAsStringAsync(), Is.EqualTo("alice"));
                    // Authorization: TOTP is not the §6 TOTP header, so public Cache-Control stays intact.
                    Assert.That(resp.Headers.CacheControl?.Public,      Is.True);
                }

                // 2. Expired slot, wrong token, unknown login, malformed header -> 401.
                Assert.That((await SendHTTP1(client, "/totp-test", ("Authorization", TOTPAuthorization.Format("alice", aliceOld)))).StatusCode,        Is.EqualTo(HttpStatusCode.Unauthorized));
                Assert.That((await SendHTTP1(client, "/totp-test", ("Authorization", TOTPAuthorization.Format("alice", "WrongToken00")))).StatusCode,  Is.EqualTo(HttpStatusCode.Unauthorized));
                Assert.That((await SendHTTP1(client, "/totp-test", ("Authorization", TOTPAuthorization.Format("ghost", aliceCurr)))).StatusCode,       Is.EqualTo(HttpStatusCode.Unauthorized));
                Assert.That((await SendHTTP1(client, "/totp-test", ("Authorization", "TOTP not-a-pair"))).StatusCode,                                  Is.EqualTo(HttpStatusCode.Unauthorized));

                // 3. Channel-bound login over plain HTTP/1.1 -> fail-closed (401).
                Assert.That((await SendHTTP1(client, "/totp-test", ("Authorization", TOTPAuthorization.Format("bob", bobRaw)))).StatusCode,            Is.EqualTo(HttpStatusCode.Unauthorized));

                // 4. Disabled user with valid TOTP -> 401 (CanAuthenticate still enforced).
                Assert.That((await SendHTTP1(client, "/totp-test", ("Authorization", TOTPAuthorization.Format("eve", aliceCurr)))).StatusCode,         Is.EqualTo(HttpStatusCode.Unauthorized));

            }
            finally
            {
                client.Dispose();
                await server.DisposeAsync();
                CleanupDirectory(directory);
            }

        }

        [TestCase(false)]
        [TestCase(true)]
        public async Task PlainHTTP1_StandaloneTOTPHeader_Precedence_And_CacheControl(Boolean WithAuthPipeline)
        {

            var (server, api, client, directory) = await StartPlainHTTPServerAsync(WithAuthPipeline);

            try
            {

                var (_, aliceCurr, _, _, _) = TOTPGenerator.GenerateTOTPs(RawConfig.SharedSecret, RawConfig.ValidityTime, RawConfig.Length, RawConfig.Alphabet, Timestamp.Now);
                var (_, bobRaw,    _, _, _) = TOTPGenerator.GenerateTOTPs(BoundConfig.SharedSecret, BoundConfig.ValidityTime, BoundConfig.Length, BoundConfig.Alphabet, Timestamp.Now);

                // 1. Default TOTPUserOfARequest == null -> fail-closed (401).
                Assert.That((await SendHTTP1(client, "/totp-test", ("TOTP", $"0 {aliceCurr}"))).StatusCode,
                            Is.EqualTo(HttpStatusCode.Unauthorized),
                            "TOTP header must not authenticate anyone when TOTPUserOfARequest is unset.");

                // Configure caller resolver (simulating mTLS / connection identity).
                api.TOTPUserOfARequest = req =>
                    req.GetHeaderField("X-Client-Id") is String id && User_Id.TryParse(id, out var userId)
                        ? userId
                        : null;

                // 2. Valid TOTP: 0 <token>, handler omits Cache-Control -> 200 OK + Cache-Control: private (§6.4).
                var okDefault = await SendHTTP1(client, "/totp-test", ("X-Client-Id", "alice"), ("TOTP", $"0 {aliceCurr}"));
                Assert.That(okDefault.StatusCode,                        Is.EqualTo(HttpStatusCode.OK));
                Assert.That(await okDefault.Content.ReadAsStringAsync(), Is.EqualTo("alice"));
                Assert.That(okDefault.Headers.CacheControl?.Private,     Is.True,  "§6.4 requires Cache-Control: private when omitted.");
                Assert.That(okDefault.Headers.CacheControl?.Public,      Is.False);

                // 3. Handler sets Cache-Control: public, max-age=300 -> rewritten to private, max-age=300 (§6.4).
                var okPublic = await SendHTTP1(client, "/totp-test?cc=public", ("X-Client-Id", "alice"), ("TOTP", $"0 {aliceCurr}"));
                Assert.That(okPublic.StatusCode,                         Is.EqualTo(HttpStatusCode.OK));
                Assert.That(okPublic.Headers.CacheControl?.Private,      Is.True,  "§6.4 must override public with private.");
                Assert.That(okPublic.Headers.CacheControl?.Public,       Is.False, "§6.4 must strip public directive.");
                Assert.That(okPublic.Headers.CacheControl?.MaxAge,       Is.EqualTo(TimeSpan.FromSeconds(300)));

                // 4. Handler sets Cache-Control: no-store -> preserved (§6.4).
                var okNoStore = await SendHTTP1(client, "/totp-test?cc=nostore", ("X-Client-Id", "alice"), ("TOTP", $"0 {aliceCurr}"));
                Assert.That(okNoStore.StatusCode,                        Is.EqualTo(HttpStatusCode.OK));
                Assert.That(okNoStore.Headers.CacheControl?.NoStore,     Is.True,  "§6.4 preserves no-store.");

                // 5. Type 1 (TLSChannelBinding) over plain HTTP/1.1 -> fail-closed (401).
                Assert.That((await SendHTTP1(client, "/totp-test", ("X-Client-Id", "alice"), ("TOTP", $"1 {aliceCurr}"))).StatusCode,
                            Is.EqualTo(HttpStatusCode.Unauthorized));

                // 6. Channel-bound user config with type 0 raw token -> rejected (401).
                Assert.That((await SendHTTP1(client, "/totp-test", ("X-Client-Id", "bob"), ("TOTP", $"0 {bobRaw}"))).StatusCode,
                            Is.EqualTo(HttpStatusCode.Unauthorized));

                // 7. Section 6.3 Precedence: ANY Authorization header present prevents fallback to TOTP header!
                foreach (var authValue in new[] {
                                              BasicHeader("alice", "WrongPassword"),
                                              TOTPAuthorization.Format("alice", "WrongToken00"),
                                              "Bearer some-unknown-token",
                                              "MalformedHeaderWithoutSpace"
                                          })
                {
                    var resp = await SendHTTP1(
                                   client,
                                   "/totp-test",
                                   ("X-Client-Id",   "alice"),
                                   ("Authorization", authValue),
                                   ("TOTP",          $"0 {aliceCurr}")
                               );
                    Assert.That(resp.StatusCode,
                                Is.EqualTo(HttpStatusCode.Unauthorized),
                                $"§6.3 precedence failed: Authorization '{authValue}' fell back to TOTP header.");
                }

            }
            finally
            {
                client.Dispose();
                await server.DisposeAsync();
                CleanupDirectory(directory);
            }

        }

        #endregion

    }

}
