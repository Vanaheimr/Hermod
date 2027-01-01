/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Hermod <https://www.github.com/Vanaheimr/Hermod>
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
using System.Net.Http.Headers;
using System.Reflection;
using System.Diagnostics;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.HTTP.Notifications;
using org.GraphDefined.Vanaheimr.Hermod.Passkeys;
using org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP.Passkeys;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP
{

    /// <summary>
    /// The JSON account routes of the HTTPExtAPI over a real HTTP server:
    /// self sign-up, sign-in and sign-out with the session cookies, the
    /// signed-in account, its password and display name.
    /// </summary>
    [TestFixture]
    public class HTTPExtAPIAuthTests
    {

        #region (private class) Browser

        /// <summary>
        /// A JSON client with a cookie jar: what a single-page application does.
        /// </summary>
        private sealed class Browser(HttpClient Client)
        {

            public Dictionary<String, String> Cookies { get; } = [];

            /// <summary>
            /// The body of the last response, for failure messages.
            /// </summary>
            public String LastBody { get; private set; } = "";

            public Boolean HasSession
                => Cookies.Keys.Any(name => name.EndsWith("Session", StringComparison.Ordinal));

            public async Task<(HttpStatusCode Status, JObject? JSON)> Call(HttpMethod  Method,
                                                                          String      Path,
                                                                          Object?     Body = null)
            {

                var request = new HttpRequestMessage(Method, Path);
                request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

                if (Body is not null)
                    request.Content = new StringContent(JsonConvert.SerializeObject(Body), Encoding.UTF8, "application/json");

                if (Cookies.Count > 0)
                    request.Headers.Add("Cookie", String.Join("; ", Cookies.Select(cookie => $"{cookie.Key}={cookie.Value}")));

                var response = await Client.SendAsync(request);

                if (response.Headers.TryGetValues("Set-Cookie", out var setCookies))
                {
                    foreach (var setCookie in setCookies)
                    {

                        var pair    = setCookie.Split(';')[0];
                        var equals  = pair.IndexOf('=');
                        var name    = pair[..equals];
                        var value   = pair[(equals + 1)..];
                        var expired = setCookie.Contains("Expires=Thu, 01 Jan 1970", StringComparison.OrdinalIgnoreCase);

                        if (value.Length == 0 || expired)
                            Cookies.Remove(name);
                        else
                            Cookies[name] = value;

                    }
                }

                var text = await response.Content.ReadAsStringAsync();
                LastBody = text;

                JObject? json = null;

                try
                {
                    if (text.Length > 0)
                        json = JObject.Parse(text);
                }
                catch (JsonException)
                { }

                return (response.StatusCode, json);

            }

        }

        #endregion

        #region (private) StartAsync()

        private static async Task<(HTTPServer Server, HTTPExtAPI API, HttpClient Client, String Directory)> StartAsync(Boolean                            WithTemplates         = false,
                                                                                                                       SelfSignUpAPI.OnSignedUpDelegate?  OnSignedUp            = null,
                                                                                                                       PasswordQualityCheckDelegate?      PasswordQualityCheck  = null,
                                                                                                                       Boolean                            PasskeysWithPassword  = false)
        {

            var directory  = Path.Combine(Path.GetTempPath(), $"hermod-auth-{Guid.NewGuid():N}") + Path.DirectorySeparatorChar;
            var server     = await HTTPServer.StartNew();
            var origin     = $"http://localhost:{server.TCPPort}";

            var api        = new HTTPExtAPI(
                                 server,
                                 RootPath:              HTTPPath.Parse("/accounts"),
                                 SkipURLTemplates:      !WithTemplates,
                                 DisableNotifications:  true,
                                 LoggingPath:           directory,
                                 PasswordQualityCheck:  PasswordQualityCheck,
                                 MinUserIdLength:       3,
                                 MinUserNameLength:     1,
                                 HTTPCookiePath:        "/",
                                 UseSecureCookies:      false,
                                 WebAuthnSettings:      new WebAuthnSettings("localhost", "Hermod Tests", [ origin ], ConfirmWithPassword: PasskeysWithPassword)
                             );

            await api.LoadDatabase();

            _ = new SelfSignUpAPI(api, OnSignedUp: OnSignedUp);

            // No automatic cookie jar: the Browser class above sends the cookies deliberately.
            var client = new HttpClient(new HttpClientHandler { UseCookies = false }) {
                             BaseAddress = new Uri($"http://127.0.0.1:{server.TCPPort}/")
                         };

            return (server, api, client, directory);

        }

        /// <summary>
        /// The rations of password guesses refill by a clock that stands still
        /// from now on: a ration a test has spent is still spent when it asks
        /// again. By the system's clock one guess came back every six seconds,
        /// and on a slow runner the ten guesses before took that long - the right
        /// password then got through where the test said it must not.
        /// </summary>
        private static void HoldTheRationsStill(HTTPExtAPI API)
        {
            API.RationClock = new FakeTimeProvider();
        }

        private static async Task StopAsync(HTTPServer Server, HttpClient Client, String DataDirectory)
        {

            Client.Dispose();
            await Server.DisposeAsync();

            if (Directory.Exists(DataDirectory))
                Directory.Delete(DataDirectory, recursive: true);

        }

        private static IUser UserOf(HTTPExtAPI  API,
                                    User_Id     Username)

            => API.TryGetUser(Username, out var user) && user is not null
                   ? user
                   : throw new InvalidOperationException($"Unknown user '{Username}'!");

        private static Task<(HttpStatusCode Status, JObject? JSON)> SignUp(Browser  Browser,
                                                                          String   Username,
                                                                          String   Password     = "Correct-Horse-1",
                                                                          String?  DisplayName  = null)

            => Browser.Call(HttpMethod.Post, "accounts/auth/signup", new {
                   username     = Username,
                   email        = $"{Username}@example.test",
                   password     = Password,
                   displayName  = DisplayName
               });

        /// <summary>
        /// An account the sign-in form lets in: the form wants it to be in an
        /// organization, which auth/login does not ask.
        /// </summary>
        private static async Task AUserWhoSignsInAtTheForm(HTTPExtAPI  API,
                                                           User_Id     Username,
                                                           String      Password)
        {

            var user = await API.CreateUserIfNotExists(
                                 Username,
                                 I18NString.Create(Username.ToString()),
                                 SimpleEMailAddress.Parse($"{Username}@example.test"),
                                 Password:                  Password,
                                 IsAuthenticated:           true,
                                 AcceptedEULA:              DateTimeOffset.UtcNow.AddDays(-1),
                                 SkipNewUserEMail:          true,
                                 SkipNewUserNotifications:  true,
                                 SkipDefaultNotifications:  true
                             ) ?? throw new InvalidOperationException($"'{Username}' was not created!");

            var team = await API.CreateOrganizationIfNotExists(Organization_Id.Parse("form-team"), I18NString.Create("Form Team"))
                           ?? throw new InvalidOperationException("The organization was not created!");

            Assert.That((await API.AddUserToOrganization(user, User2OrganizationEdgeLabel.IsMember, team)).IsSuccess,  Is.True);

        }

        /// <summary>
        /// One sign-in at the form, as a browser posts it: form-urlencoded, with
        /// the fields "login" and "password". The form is one of the URL
        /// templates, so the API has to be started with them.
        /// </summary>
        private static async Task<HttpStatusCode> AtTheForm(HttpClient  Client,
                                                            String      Login,
                                                            String      Password)
        {

            using var response = await Client.PostAsync("accounts/login",
                                                         new FormUrlEncodedContent([
                                                             new KeyValuePair<String, String>("login",     Login),
                                                             new KeyValuePair<String, String>("password",  Password)
                                                         ]));

            return response.StatusCode;

        }

        /// <summary>
        /// The same sign-in at the form, and what the answer said.
        /// </summary>
        private static async Task<(HttpStatusCode Status, String Text)> AnswerAtTheForm(HttpClient  Client,
                                                                                       String      Login,
                                                                                       String      Password)
        {

            using var response = await Client.PostAsync("accounts/login",
                                                         new FormUrlEncodedContent([
                                                             new KeyValuePair<String, String>("login",     Login),
                                                             new KeyValuePair<String, String>("password",  Password)
                                                         ]));

            return (response.StatusCode, await response.Content.ReadAsStringAsync());

        }

        /// <summary>
        /// One sign-in through AUTH ~/users/{UserId}, the other door among the
        /// URL templates: the login in the path, the password in a JSON body.
        /// </summary>
        private static async Task<(HttpStatusCode Status, String Text)> AtAuthUsers(HttpClient  Client,
                                                                                   String      Login,
                                                                                   String      Password)
        {

            using var request  = new HttpRequestMessage(new HttpMethod("AUTH"), $"accounts/users/{Uri.EscapeDataString(Login)}") {
                                     Content = new StringContent(JsonConvert.SerializeObject(new { password = Password }), Encoding.UTF8, "application/json")
                                 };

            using var response = await Client.SendAsync(request);

            return (response.StatusCode, await response.Content.ReadAsStringAsync());

        }

        /// <summary>
        /// Every turn at verifying a password taken, as by sign-ins in the middle
        /// of their hashes: the number taken, to give back.
        /// </summary>
        private static Int32 TakeEveryTurn(HTTPExtAPI API, out SemaphoreSlim Verifiers)
        {

            Verifiers  = typeof(HTTPExtAPI).GetField("passwordVerifiers", BindingFlags.NonPublic | BindingFlags.Instance)?.GetValue(API) as SemaphoreSlim
                             ?? throw new InvalidOperationException("The ceiling of password verifications is not where this test looks for it!");

            var taken  = 0;

            while (Verifiers.Wait(0))
                taken++;

            return taken;

        }

        #endregion


        #region SignUp_SignsIn_And_Refuses_Duplicates()

        [Test]
        public async Task SignUp_SignsIn_And_Refuses_Duplicates()
        {

            var (server, api, client, directory) = await StartAsync();

            try
            {

                var browser = new Browser(client);

                var (status, json) = await SignUp(browser, "alice", DisplayName: "Alice");

                Assert.That(status,                               Is.EqualTo(HttpStatusCode.Created));
                Assert.That(json?["user"]?["id"]?.ToString(),     Is.EqualTo("alice"));
                Assert.That(json?["user"]?["displayName"]?.ToString(),  Is.EqualTo("Alice"));
                Assert.That(json?["session"]?["expiresAt"],       Is.Not.Null);
                Assert.That(browser.HasSession,                   Is.True,  "the sign-up sets the session cookie");
                Assert.That(api.Sessions.CountForUser(User_Id.Parse("alice")),  Is.EqualTo(1));

                (status, json) = await browser.Call(HttpMethod.Get, "accounts/auth/me");

                Assert.That(status,                                    Is.EqualTo(HttpStatusCode.OK));
                Assert.That(json?["user"]?["username"]?.ToString(),    Is.EqualTo("alice"));
                Assert.That(json?["user"]?["email"]?.ToString(),       Is.EqualTo("alice@example.test"));
                Assert.That(json?["user"]?["passkeys"]?.Value<Int32>(), Is.EqualTo(0));
                Assert.That(json?["activeSessions"]?.Value<Int32>(),   Is.EqualTo(1));

                // The username is unique ignoring case, so is the e-mail address.
                var other = new Browser(client);

                (status, json) = await other.Call(HttpMethod.Post, "accounts/auth/signup", new { username = "ALICE", email = "other@example.test", password = "Correct-Horse-1" });
                Assert.That(status,  Is.EqualTo(HttpStatusCode.Conflict));

                (status, json) = await other.Call(HttpMethod.Post, "accounts/auth/signup", new { username = "alice2", email = "Alice@example.test", password = "Correct-Horse-1" });
                Assert.That(status,  Is.EqualTo(HttpStatusCode.Conflict));

                (status, json) = await other.Call(HttpMethod.Post, "accounts/auth/signup", new { username = "bad name", email = "bad@example.test", password = "Correct-Horse-1" });
                Assert.That(status,  Is.EqualTo(HttpStatusCode.BadRequest));
                Assert.That(json?["description"]?.ToString(),  Does.Contain("username"));

                (status, json) = await other.Call(HttpMethod.Post, "accounts/auth/signup", new { username = "weak", email = "weak@example.test", password = "short" });
                Assert.That(status,  Is.EqualTo(HttpStatusCode.BadRequest));
                Assert.That(json?["description"]?.ToString(),  Does.Contain("password"));

                Assert.That(other.HasSession,  Is.False);

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region SignUp_Hands_The_Account_To_OnSignedUp_Before_Signing_It_In()

        /// <summary>
        /// The API owner decides where an account goes: the delegate runs
        /// after the account exists and before the session is handed out, so
        /// that "who am I" a moment later already sees the organization. And
        /// when the owner cannot set the account up, nobody is signed in.
        /// </summary>
        [Test]
        public async Task SignUp_Hands_The_Account_To_OnSignedUp_Before_Signing_It_In()
        {

            IUser?         signedUp  = null;
            IOrganization? drivers   = null;
            HTTPExtAPI?    extAPI    = null;

            var (server, api, client, directory) = await StartAsync(OnSignedUp: async (user, request) => {

                signedUp = user;

                if (user.Id.ToString() == "mallory")
                    return "The account was made, but there is no room for it. Ask the operator.";

                drivers ??= await extAPI!.CreateOrganizationIfNotExists(Organization_Id.Parse("drivers"), I18NString.Create("Drivers"));

                var joined = await extAPI!.AddUserToOrganization(user, User2OrganizationEdgeLabel.IsMember, drivers!);

                return joined.IsSuccess ? null : "The account could not be put into the organization.";

            });

            extAPI = api;

            try
            {

                var browser        = new Browser(client);
                var (status, json) = await SignUp(browser, "alice");

                Assert.That(status,                          Is.EqualTo(HttpStatusCode.Created));
                Assert.That(signedUp?.Id.ToString(),         Is.EqualTo("alice"));
                Assert.That(browser.HasSession,              Is.True);
                Assert.That(UserOf(api, User_Id.Parse("alice")).User2Organization_OutEdges.Count(),  Is.EqualTo(1),
                            "the delegate ran before the answer, and the account is in its organization");

                // A refusal is a 500 that says what the delegate said, with an
                // account that exists and a browser that is not signed in.
                var other = new Browser(client);

                (status, json) = await SignUp(other, "mallory");

                Assert.That(status,                                       Is.EqualTo(HttpStatusCode.InternalServerError));
                Assert.That(json?["description"]?.ToString(),             Does.Contain("no room"));
                Assert.That(other.HasSession,                             Is.False);
                Assert.That(api.TryGetUser(User_Id.Parse("mallory"), out _),  Is.True);
                Assert.That(api.Sessions.CountForUser(User_Id.Parse("mallory")),  Is.EqualTo(0));

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region Login_And_Logout_With_The_Session_Cookies()

        [Test]
        public async Task Login_And_Logout_With_The_Session_Cookies()
        {

            var (server, api, client, directory) = await StartAsync();

            try
            {

                Assert.That((await SignUp(new Browser(client), "bob")).Status,  Is.EqualTo(HttpStatusCode.Created));

                var browser = new Browser(client);

                var (status, json) = await browser.Call(HttpMethod.Post, "accounts/auth/login", new { login = "bob", password = "Wrong-Horse-1" });
                Assert.That(status,                             Is.EqualTo(HttpStatusCode.Unauthorized));
                Assert.That(json?["description"]?.ToString(),   Is.EqualTo("Unknown login or wrong password."));
                Assert.That(browser.HasSession,                 Is.False);

                (status, json) = await browser.Call(HttpMethod.Post, "accounts/auth/login", new { login = "nobody", password = "Correct-Horse-1" });
                Assert.That(status,  Is.EqualTo(HttpStatusCode.Unauthorized));

                (status, json) = await browser.Call(HttpMethod.Get, "accounts/auth/me");
                Assert.That(status,                             Is.EqualTo(HttpStatusCode.Unauthorized));
                Assert.That(json?["description"]?.ToString(),   Is.EqualTo("Sign in required."));

                // The e-mail address works as login too, ignoring case.
                (status, json) = await browser.Call(HttpMethod.Post, "accounts/auth/login", new { login = "Bob@Example.test", password = "Correct-Horse-1" });
                Assert.That(status,                                     Is.EqualTo(HttpStatusCode.OK));
                Assert.That(json?["user"]?["id"]?.ToString(),           Is.EqualTo("bob"));
                Assert.That(json?["user"]?["lastLoginAt"]?.Type,        Is.Not.EqualTo(JTokenType.Null));
                Assert.That(browser.HasSession,                         Is.True);
                Assert.That(browser.Cookies,                            Has.Count.EqualTo(2),  "the account data cookie and the session cookie");

                (status, json) = await browser.Call(HttpMethod.Get, "accounts/auth/me");
                Assert.That(status,  Is.EqualTo(HttpStatusCode.OK));

                (status, _) = await browser.Call(HttpMethod.Post, "accounts/auth/logout");
                Assert.That(status,              Is.EqualTo(HttpStatusCode.NoContent));
                Assert.That(browser.HasSession,  Is.False,  "the sign-out expires the cookies");
                Assert.That(api.Sessions.CountForUser(User_Id.Parse("bob")),  Is.EqualTo(1),  "the session of the sign-up remains");

                (status, _) = await browser.Call(HttpMethod.Get, "accounts/auth/me");
                Assert.That(status,  Is.EqualTo(HttpStatusCode.Unauthorized));

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region PasswordChange_Ends_The_Other_Sessions()

        [Test]
        public async Task PasswordChange_Ends_The_Other_Sessions()
        {

            var (server, api, client, directory) = await StartAsync();

            try
            {

                var laptop = new Browser(client);
                var phone  = new Browser(client);

                Assert.That((await SignUp(laptop, "carol")).Status,  Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await phone.Call(HttpMethod.Post, "accounts/auth/login", new { login = "carol", password = "Correct-Horse-1" })).Status,  Is.EqualTo(HttpStatusCode.OK));
                Assert.That(api.Sessions.CountForUser(User_Id.Parse("carol")),  Is.EqualTo(2));

                var (status, json) = await laptop.Call(HttpMethod.Post, "accounts/auth/password", new { currentPassword = "Wrong-Horse-1", newPassword = "Correct-Horse-2" });
                Assert.That(status,  Is.EqualTo(HttpStatusCode.Forbidden));

                (status, json) = await laptop.Call(HttpMethod.Post, "accounts/auth/password", new { currentPassword = "Correct-Horse-1", newPassword = "short" });
                Assert.That(status,                             Is.EqualTo(HttpStatusCode.BadRequest));
                Assert.That(json?["description"]?.ToString(),   Does.Contain("password"));

                (status, _) = await laptop.Call(HttpMethod.Post, "accounts/auth/password", new { currentPassword = "Correct-Horse-1", newPassword = "Correct-Horse-2" });
                Assert.That(status,  Is.EqualTo(HttpStatusCode.NoContent));

                Assert.That((await laptop.Call(HttpMethod.Get, "accounts/auth/me")).Status,  Is.EqualTo(HttpStatusCode.OK),            "the session that changed the password stays");
                Assert.That((await phone. Call(HttpMethod.Get, "accounts/auth/me")).Status,  Is.EqualTo(HttpStatusCode.Unauthorized),  "every other session is gone");

                Assert.That((await phone.Call(HttpMethod.Post, "accounts/auth/login", new { login = "carol", password = "Correct-Horse-1" })).Status,  Is.EqualTo(HttpStatusCode.Unauthorized));
                Assert.That((await phone.Call(HttpMethod.Post, "accounts/auth/login", new { login = "carol", password = "Correct-Horse-2" })).Status,  Is.EqualTo(HttpStatusCode.OK));

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region DisplayName_Can_Be_Changed()

        [Test]
        public async Task DisplayName_Can_Be_Changed()
        {

            var (server, api, client, directory) = await StartAsync();

            try
            {

                var browser = new Browser(client);

                Assert.That((await SignUp(browser, "dave")).Status,  Is.EqualTo(HttpStatusCode.Created));

                var (status, json) = await browser.Call(HttpMethod.Put, "accounts/auth/me", new { displayName = "Dave L." });
                Assert.That(status,                                        Is.EqualTo(HttpStatusCode.OK));
                Assert.That(json?["user"]?["displayName"]?.ToString(),     Is.EqualTo("Dave L."));

                Assert.That(api.TryGetUser(User_Id.Parse("dave"), out var user),  Is.True);
                Assert.That(user!.Name.FirstText(),                                Is.EqualTo("Dave L."));

                (status, json) = await browser.Call(HttpMethod.Put, "accounts/auth/me", new { displayName = new String('x', HTTPExtAPI.MaxUserNameLength + 1) });
                Assert.That(status,  Is.EqualTo(HttpStatusCode.BadRequest));

                // Without a display name the account shows its username.
                (status, json) = await browser.Call(HttpMethod.Put, "accounts/auth/me", new { displayName = "" });
                Assert.That(status,                                        Is.EqualTo(HttpStatusCode.OK));
                Assert.That(json?["user"]?["displayName"]?.ToString(),     Is.EqualTo("dave"));

                Assert.That((await new Browser(client).Call(HttpMethod.Put, "accounts/auth/me", new { displayName = "Eve" })).Status,  Is.EqualTo(HttpStatusCode.Unauthorized));

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region BasicAuth_IsRationedLikeTheSignInRoute()

        /// <summary>
        /// An "Authorization: Basic" header is reached from TryGetSignedInUser,
        /// which every guarded route calls - so it used to buy a full password
        /// verification on ANY route, as often as anybody cared to ask, while
        /// auth/login next door counted every attempt.
        /// </summary>
        /// <remarks>
        /// 600 000 rounds of PBKDF2 per request and an oracle that says whether
        /// a guess was right: the careful limiters were sidestepped by moving
        /// the credentials out of the body and into a header.
        ///
        /// What this asserts is behaviour and not a stopwatch: once the ration
        /// is spent, even the RIGHT credentials are refused. Before the fix that
        /// last request succeeded, which is the whole finding in one line.
        /// </remarks>
        [Test]
        public async Task BasicAuth_IsRationedLikeTheSignInRoute()
        {

            var (server, api, client, directory) = await StartAsync();
            HoldTheRationsStill(api);

            try
            {

                await api.CreateUserIfNotExists(
                          User_Id.Parse("erin"),
                          I18NString.Create("Erin"),
                          SimpleEMailAddress.Parse("erin@example.test"),
                          Password:                  "Correct-Horse-7",
                          IsAuthenticated:           true,
                          // Basic auth wants one; without it this user could not
                          // sign in that way at all and the last assertion below
                          // would pass while proving nothing. Found by removing
                          // the ration and watching the test stay green.
                          AcceptedEULA:              DateTimeOffset.UtcNow.AddDays(-1),
                          SkipNewUserEMail:          true,
                          SkipNewUserNotifications:  true,
                          SkipDefaultNotifications:  true
                      );

                async Task<HttpStatusCode> WithBasicAuth(String Password)
                {

                    using var request = new HttpRequestMessage(HttpMethod.Get, "accounts/auth/me");

                    request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue(
                                                        "Basic",
                                                        Convert.ToBase64String(Encoding.UTF8.GetBytes($"erin:{Password}"))
                                                    );

                    using var response = await client.SendAsync(request);

                    return response.StatusCode;

                }

                // The ration is ten a minute, and it is the same bucket the
                // sign-in route uses: guessing is guessing, whichever door.
                for (var attempt = 1; attempt <= 10; attempt++)
                    Assert.That(await WithBasicAuth("Wrong-Horse-" + attempt),
                                Is.EqualTo(HttpStatusCode.Unauthorized),
                                $"attempt {attempt}");

                Assert.That(await WithBasicAuth("Correct-Horse-7"),
                            Is.EqualTo(HttpStatusCode.Unauthorized),
                            "and once the ration is spent the right password does not get through either - which is what proves no hash was computed");

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region BasicAuth_TheRightPasswordIsVerifiedOnceAndNotRationedAgain()

        /// <summary>
        /// A client that knows the password and sends it with every request is
        /// not somebody guessing it: its credentials are verified once and
        /// remembered, and the ration is left to the guesses.
        /// </summary>
        /// <remarks>
        /// Before, every request with Basic Auth was verified again and drew on
        /// the ration of the sign-in route, so the eleventh in a minute came back
        /// 401 with the right password - measured against an application on this
        /// API: 200 ten times, then 401, then one 200 every six seconds. Fifteen
        /// here, and every one of them gets through.
        ///
        /// And the guesses are still rationed, as BasicAuth_IsRationedLikeTheSignInRoute
        /// says: once they have spent the ration, the right password in a form
        /// that was never verified - the e-mail address for the username - is
        /// refused like any guess, while the credentials that were verified go
        /// on being believed.
        /// </remarks>
        [Test]
        public async Task BasicAuth_TheRightPasswordIsVerifiedOnceAndNotRationedAgain()
        {

            var (server, api, client, directory) = await StartAsync();
            HoldTheRationsStill(api);

            try
            {

                await api.CreateUserIfNotExists(
                          User_Id.Parse("frank"),
                          I18NString.Create("Frank"),
                          SimpleEMailAddress.Parse("frank@example.test"),
                          Password:                  "Correct-Horse-8",
                          IsAuthenticated:           true,
                          AcceptedEULA:              DateTimeOffset.UtcNow.AddDays(-1),
                          SkipNewUserEMail:          true,
                          SkipNewUserNotifications:  true,
                          SkipDefaultNotifications:  true
                      );

                async Task<HttpStatusCode> WithBasicAuth(String Username, String Password)
                {

                    using var request = new HttpRequestMessage(HttpMethod.Get, "accounts/auth/me");

                    request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue(
                                                        "Basic",
                                                        Convert.ToBase64String(Encoding.UTF8.GetBytes($"{Username}:{Password}"))
                                                    );

                    using var response = await client.SendAsync(request);

                    return response.StatusCode;

                }

                for (var request = 1; request <= 15; request++)
                    Assert.That(await WithBasicAuth("frank", "Correct-Horse-8"),
                                Is.EqualTo(HttpStatusCode.OK),
                                $"request {request} with the right password");

                for (var attempt = 1; attempt <= 10; attempt++)
                    Assert.That(await WithBasicAuth("frank", "Wrong-Horse-" + attempt),
                                Is.EqualTo(HttpStatusCode.Unauthorized),
                                $"guess {attempt}");

                var byEMail = await WithBasicAuth("frank@example.test", "Correct-Horse-8");
                var byName  = await WithBasicAuth("frank",              "Correct-Horse-8");

                Assert.Multiple(() => {

                    Assert.That(byEMail,
                                Is.EqualTo(HttpStatusCode.Unauthorized),
                                "the right password, but never verified in this form: rationed like a guess, and the guesses spent the ration");

                    Assert.That(byName,
                                Is.EqualTo(HttpStatusCode.OK),
                                "while what was verified goes on being believed");

                });

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region BasicAuth_ARememberedPasswordGoesWithAPasswordChange()

        /// <summary>
        /// Credentials that were verified are believed only for as long as the
        /// password they were verified against is the account's: after a change
        /// the old password is refused at once, not when it would have been
        /// forgotten anyway.
        /// </summary>
        [Test]
        public async Task BasicAuth_ARememberedPasswordGoesWithAPasswordChange()
        {

            var (server, api, client, directory) = await StartAsync();

            try
            {

                var created = await api.CreateUserIfNotExists(
                                        User_Id.Parse("grace"),
                                        I18NString.Create("Grace"),
                                        SimpleEMailAddress.Parse("grace@example.test"),
                                        Password:                  "Correct-Horse-9",
                                        IsAuthenticated:           true,
                                        AcceptedEULA:              DateTimeOffset.UtcNow.AddDays(-1),
                                        SkipNewUserEMail:          true,
                                        SkipNewUserNotifications:  true,
                                        SkipDefaultNotifications:  true
                                    );

                Assert.That(created, Is.Not.Null);

                async Task<HttpStatusCode> WithBasicAuth(String Password)
                {

                    using var request = new HttpRequestMessage(HttpMethod.Get, "accounts/auth/me");

                    request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue(
                                                        "Basic",
                                                        Convert.ToBase64String(Encoding.UTF8.GetBytes($"grace:{Password}"))
                                                    );

                    using var response = await client.SendAsync(request);

                    return response.StatusCode;

                }

                Assert.That(await WithBasicAuth("Correct-Horse-9"),  Is.EqualTo(HttpStatusCode.OK),  "verified, and remembered from now on");

                var changed = await api.ChangePassword(created!, "Staple-Battery-9", CurrentPassword: "Correct-Horse-9");

                Assert.That(changed.Result, Is.EqualTo(CommandResult.Success), changed.Description.FirstText());

                var withTheOld = await WithBasicAuth("Correct-Horse-9");
                var withTheNew = await WithBasicAuth("Staple-Battery-9");

                Assert.Multiple(() => {
                    Assert.That(withTheOld,  Is.EqualTo(HttpStatusCode.Unauthorized),  "the old password, remembered a moment ago, is let go of with the change");
                    Assert.That(withTheNew,  Is.EqualTo(HttpStatusCode.OK),            "and the new one is verified");
                });

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region SignInForm_IsRationedLikeTheSignInRoute()

        /// <summary>
        /// The form a browser posts its sign-in to - ~/login, form-urlencoded -
        /// verified every password it was sent, as fast as they came, while
        /// auth/login next door counted every attempt.
        /// </summary>
        /// <remarks>
        /// Measured against a charging station on this API, whose web interface
        /// signs in at this form: fifteen wrong passwords in three seconds, each
        /// one verified and answered "Invalid password!" - and still verified
        /// after auth/login had begun to answer 429.
        ///
        /// As for Basic Auth, what this asserts is behaviour and not a
        /// stopwatch: once the ration is spent, the RIGHT password is refused
        /// too. Before, it signed in.
        /// </remarks>
        [Test]
        public async Task SignInForm_IsRationedLikeTheSignInRoute()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);
            HoldTheRationsStill(api);

            try
            {

                await AUserWhoSignsInAtTheForm(api, User_Id.Parse("judy"), "Correct-Horse-11");

                for (var attempt = 1; attempt <= 10; attempt++)
                    Assert.That(await AtTheForm(client, "judy", "Wrong-Horse-" + attempt),
                                Is.EqualTo(HttpStatusCode.Unauthorized),
                                $"attempt {attempt}");

                Assert.That(await AtTheForm(client, "judy", "Correct-Horse-11"),
                            Is.EqualTo(HttpStatusCode.TooManyRequests),
                            "and once the ration is spent the right password does not get through either - which is what proves no hash was computed");

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region SignInForm_AndTheJSONSignIn_ShareOneRation()

        /// <summary>
        /// Guessing a password is guessing a password, whichever door it comes
        /// through: the form and auth/login draw on one ration, so that two doors
        /// with ten attempts each are not twenty.
        /// </summary>
        [Test]
        public async Task SignInForm_AndTheJSONSignIn_ShareOneRation()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);
            HoldTheRationsStill(api);

            try
            {

                await AUserWhoSignsInAtTheForm(api, User_Id.Parse("kate"), "Correct-Horse-12");

                var browser = new Browser(client);

                for (var attempt = 1; attempt <= 5; attempt++)
                {

                    Assert.That(await AtTheForm(client, "kate", "Wrong-Horse-" + attempt),
                                Is.EqualTo(HttpStatusCode.Unauthorized),
                                $"guess {attempt} at the form");

                    Assert.That((await browser.Call(HttpMethod.Post, "accounts/auth/login", new { login = "kate", password = "Wrong-Horse-" + attempt })).Status,
                                Is.EqualTo(HttpStatusCode.Unauthorized),
                                $"guess {attempt} at auth/login");

                }

                var atTheForm  = await AtTheForm(client, "kate", "Correct-Horse-12");
                var atTheJSON  = (await browser.Call(HttpMethod.Post, "accounts/auth/login", new { login = "kate", password = "Correct-Horse-12" })).Status;

                Assert.Multiple(() => {
                    Assert.That(atTheForm,  Is.EqualTo(HttpStatusCode.TooManyRequests),  "the form, after ten guesses between the two doors");
                    Assert.That(atTheJSON,  Is.EqualTo(HttpStatusCode.TooManyRequests),  "and auth/login, after the same ten");
                });

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region SignInForm_VerifiesOnlyInItsTurn()

        /// <summary>
        /// How many passwords are verified at the same time is one ceiling for
        /// every route together, and the form verifies in its turn as auth/login
        /// does: a sign-in that gets no turn in time is told the server is busy,
        /// rather than making it busier.
        /// </summary>
        /// <remarks>
        /// Every turn is taken here, as by sign-ins in the middle of their
        /// hashes. The form used to verify regardless; it waits now for as long
        /// as auth/login waits, and then answers 503.
        /// </remarks>
        [Test]
        public async Task SignInForm_VerifiesOnlyInItsTurn()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            var verifiers  = typeof(HTTPExtAPI).GetField("passwordVerifiers", BindingFlags.NonPublic | BindingFlags.Instance)?.GetValue(api) as SemaphoreSlim
                                 ?? throw new InvalidOperationException("The ceiling of password verifications is not where this test looks for it!");
            var taken      = 0;

            try
            {

                await AUserWhoSignsInAtTheForm(api, User_Id.Parse("liam"), "Correct-Horse-13");

                while (verifiers.Wait(0))
                    taken++;

                Assert.That(taken, Is.EqualTo(HTTPExtAPI.DefaultPasswordVerifiers));

                Assert.That(await AtTheForm(client, "liam", "Correct-Horse-13"),
                            Is.EqualTo(HttpStatusCode.ServiceUnavailable),
                            "no turn came in time, so nothing was verified");

            }
            finally
            {

                if (taken > 0)
                    verifiers.Release(taken);

                await StopAsync(server, client, directory);

            }

        }

        #endregion

        #region AuthUsers_IsRationedLikeTheSignInRoute()

        /// <summary>
        /// AUTH ~/users/{UserId} is a sign-in as well - the login in the path,
        /// the password in a JSON body, a session at the end - and it verified
        /// every password it was sent, as fast as they came, as the form did.
        /// </summary>
        /// <remarks>
        /// Once the ration is spent, the right password is refused too. Before,
        /// it signed in.
        /// </remarks>
        [Test]
        public async Task AuthUsers_IsRationedLikeTheSignInRoute()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);
            HoldTheRationsStill(api);

            try
            {

                await AUserWhoSignsInAtTheForm(api, User_Id.Parse("nina"), "Correct-Horse-15");

                for (var attempt = 1; attempt <= 10; attempt++)
                    Assert.That((await AtAuthUsers(client, "nina", "Wrong-Horse-" + attempt)).Status,
                                Is.Not.EqualTo(HttpStatusCode.TooManyRequests).And.Not.EqualTo(HttpStatusCode.Created),
                                $"attempt {attempt}");

                var right = await AtAuthUsers(client, "nina", "Correct-Horse-15");

                Assert.That(right.Status,
                            Is.EqualTo(HttpStatusCode.TooManyRequests),
                            "and once the ration is spent the right password does not get through either: " + right.Text);

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region AuthUsers_VerifiesOnlyInItsTurn()

        /// <summary>
        /// AUTH ~/users/{UserId} verifies in its turn, under the one ceiling of
        /// password verifications, as the form and auth/login do.
        /// </summary>
        [Test]
        public async Task AuthUsers_VerifiesOnlyInItsTurn()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            SemaphoreSlim? verifiers = null;
            var taken = 0;

            try
            {

                await AUserWhoSignsInAtTheForm(api, User_Id.Parse("olga"), "Correct-Horse-16");

                taken = TakeEveryTurn(api, out verifiers);

                Assert.That(taken, Is.EqualTo(HTTPExtAPI.DefaultPasswordVerifiers));

                var answer = await AtAuthUsers(client, "olga", "Correct-Horse-16");

                Assert.That(answer.Status,
                            Is.EqualTo(HttpStatusCode.ServiceUnavailable),
                            "no turn came in time, so nothing was verified: " + answer.Text);

            }
            finally
            {

                if (taken > 0)
                    verifiers!.Release(taken);

                await StopAsync(server, client, directory);

            }

        }

        #endregion

        #region SignInForm_AnswersAnUnknownLoginAsAWrongPassword() / AuthUsers_AnswersAnUnknownLoginAsAWrongPassword()

        /// <summary>
        /// Whether an account exists is not told to somebody who does not know
        /// its password: at the form, a login nobody has is answered as a wrong
        /// password is, word for word.
        /// </summary>
        /// <remarks>
        /// The form answered 404 "Unknown login!" for the one and 401 "Invalid
        /// password!" for the other. auth/login has said one sentence for both
        /// all along.
        /// </remarks>
        [Test]
        public async Task SignInForm_AnswersAnUnknownLoginAsAWrongPassword()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                await AUserWhoSignsInAtTheForm(api, User_Id.Parse("paul"), "Correct-Horse-17");

                var unknown  = await AnswerAtTheForm(client, "nobody-here", "Wrong-Horse-1");
                var wrong    = await AnswerAtTheForm(client, "paul",        "Wrong-Horse-1");

                Assert.Multiple(() => {
                    Assert.That(unknown.Status,  Is.EqualTo(HttpStatusCode.Unauthorized));
                    Assert.That(unknown.Status,  Is.EqualTo(wrong.Status),  "the same status");
                    Assert.That(unknown.Text,    Is.EqualTo(wrong.Text),    "and the same words");
                });

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        /// <summary>
        /// The same at AUTH ~/users/{UserId}, which answered 404 for both and
        /// said "Unknown login!" for the one and "Invalid password!" for the
        /// other.
        /// </summary>
        [Test]
        public async Task AuthUsers_AnswersAnUnknownLoginAsAWrongPassword()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                await AUserWhoSignsInAtTheForm(api, User_Id.Parse("quinn"), "Correct-Horse-18");

                var unknown  = await AtAuthUsers(client, "nobody-here", "Wrong-Horse-1");
                var wrong    = await AtAuthUsers(client, "quinn",       "Wrong-Horse-1");

                Assert.Multiple(() => {
                    Assert.That(unknown.Status,  Is.EqualTo(wrong.Status),  "the same status");
                    Assert.That(unknown.Text,    Is.EqualTo(wrong.Text),    "and the same words");
                });

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region SignInForm_AnswersAShortPasswordAsAWrongPassword() / AuthUsers_AnswersAShortPasswordAsAWrongPassword()

        /// <summary>
        /// The quality of a password is a rule for choosing one, not for
        /// checking one: at the form, a wrong password below the bar is
        /// answered as any other wrong password is, word for word.
        /// </summary>
        /// <remarks>
        /// Measured on a running node, whose web interface signs in at this
        /// form: the wrong password "not-it" was answered 400 "The password
        /// does not match the password quality criteria!", before the ration
        /// and before any hash, where auth/login answered it 401 "Unknown
        /// login or wrong password.". Whoever mistyped a short password was
        /// told something about password quality that was not true of theirs.
        /// </remarks>
        [Test]
        public async Task SignInForm_AnswersAShortPasswordAsAWrongPassword()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                await AUserWhoSignsInAtTheForm(api, User_Id.Parse("tina"), "Correct-Horse-21");

                Assert.That(api.PasswordQualityCheck("not-it"),  Is.LessThan(1.0f),  "below the bar");

                var belowTheBar  = await AnswerAtTheForm(client, "tina", "not-it");
                var wrong        = await AnswerAtTheForm(client, "tina", "Wrong-Horse-1");

                Assert.Multiple(() => {
                    Assert.That(belowTheBar.Status,  Is.EqualTo(HttpStatusCode.Unauthorized),  belowTheBar.Text);
                    Assert.That(belowTheBar.Status,  Is.EqualTo(wrong.Status),                 "the same status");
                    Assert.That(belowTheBar.Text,    Is.EqualTo(wrong.Text),                   "and the same words");
                });

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        /// <summary>
        /// The same at AUTH ~/users/{UserId}, which gave the same 400 in the
        /// same words.
        /// </summary>
        [Test]
        public async Task AuthUsers_AnswersAShortPasswordAsAWrongPassword()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                await AUserWhoSignsInAtTheForm(api, User_Id.Parse("uwe"), "Correct-Horse-22");

                Assert.That(api.PasswordQualityCheck("not-it"),  Is.LessThan(1.0f),  "below the bar");

                var belowTheBar  = await AtAuthUsers(client, "uwe", "not-it");
                var wrong        = await AtAuthUsers(client, "uwe", "Wrong-Horse-1");

                Assert.Multiple(() => {
                    Assert.That(belowTheBar.Status,  Is.EqualTo(wrong.Status),  "the same status");
                    Assert.That(belowTheBar.Text,    Is.EqualTo(wrong.Text),    "and the same words");
                });

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region SignInForm_AnswersAShortLoginAsAWrongPassword() / AuthUsers_AnswersAShortLoginAsAWrongPassword()

        /// <summary>
        /// Nor is the length of a login a rule for checking one: at the form, a
        /// login shorter than MinUserIdLength is answered as a wrong password
        /// is, word for word.
        /// </summary>
        /// <remarks>
        /// The form answered 400 "The login is too short!" at once. An account
        /// made before MinUserIdLength was raised could no longer sign in at
        /// the form, while auth/login let it in.
        /// </remarks>
        [Test]
        public async Task SignInForm_AnswersAShortLoginAsAWrongPassword()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                await AUserWhoSignsInAtTheForm(api, User_Id.Parse("vera"), "Correct-Horse-23");

                Assert.That("ab".Length,  Is.LessThan(api.MinUserIdLength),  "too short");

                var tooShort  = await AnswerAtTheForm(client, "ab",   "Wrong-Horse-1");
                var wrong     = await AnswerAtTheForm(client, "vera", "Wrong-Horse-1");

                Assert.Multiple(() => {
                    Assert.That(tooShort.Status,  Is.EqualTo(HttpStatusCode.Unauthorized),  tooShort.Text);
                    Assert.That(tooShort.Status,  Is.EqualTo(wrong.Status),                 "the same status");
                    Assert.That(tooShort.Text,    Is.EqualTo(wrong.Text),                   "and the same words");
                });

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        /// <summary>
        /// The same at AUTH ~/users/{UserId}, which gave the same 400 in the
        /// same words.
        /// </summary>
        [Test]
        public async Task AuthUsers_AnswersAShortLoginAsAWrongPassword()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                await AUserWhoSignsInAtTheForm(api, User_Id.Parse("walt"), "Correct-Horse-24");

                Assert.That("ab".Length,  Is.LessThan(api.MinUserIdLength),  "too short");

                var tooShort  = await AtAuthUsers(client, "ab",   "Wrong-Horse-1");
                var wrong     = await AtAuthUsers(client, "walt", "Wrong-Horse-1");

                Assert.Multiple(() => {
                    Assert.That(tooShort.Status,  Is.EqualTo(wrong.Status),  "the same status");
                    Assert.That(tooShort.Text,    Is.EqualTo(wrong.Text),    "and the same words");
                });

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region SignInForm_VerifiesAShortLoginAndAShortPasswordInTheirTurn() / AuthUsers_VerifiesAShortLoginAndAShortPasswordInTheirTurn()

        /// <summary>
        /// A login too short and a password below the bar are verified in
        /// their turn like any other, not answered on sight in the right
        /// words: an answer that comes sooner says what the words do not.
        /// </summary>
        /// <remarks>
        /// With every turn taken, both wait and are told the server is busy,
        /// as any other sign-in is. Both used to be answered 400 at once. The
        /// two are asked side by side, so that their two waits are one.
        /// </remarks>
        [Test]
        public async Task SignInForm_VerifiesAShortLoginAndAShortPasswordInTheirTurn()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            SemaphoreSlim? verifiers = null;
            var taken = 0;

            try
            {

                await AUserWhoSignsInAtTheForm(api, User_Id.Parse("xena"), "Correct-Horse-25");

                taken = TakeEveryTurn(api, out verifiers);

                var answers = await Task.WhenAll(
                                        AtTheForm(client, "ab",   "Wrong-Horse-1"),
                                        AtTheForm(client, "xena", "not-it")
                                    );

                Assert.Multiple(() => {
                    Assert.That(answers[0],  Is.EqualTo(HttpStatusCode.ServiceUnavailable),  "a login too short waited for a turn");
                    Assert.That(answers[1],  Is.EqualTo(HttpStatusCode.ServiceUnavailable),  "and so did a password below the bar");
                });

            }
            finally
            {

                if (taken > 0)
                    verifiers!.Release(taken);

                await StopAsync(server, client, directory);

            }

        }

        /// <summary>
        /// The same at AUTH ~/users/{UserId}.
        /// </summary>
        [Test]
        public async Task AuthUsers_VerifiesAShortLoginAndAShortPasswordInTheirTurn()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            SemaphoreSlim? verifiers = null;
            var taken = 0;

            try
            {

                await AUserWhoSignsInAtTheForm(api, User_Id.Parse("yuri"), "Correct-Horse-26");

                taken = TakeEveryTurn(api, out verifiers);

                var answers = await Task.WhenAll(
                                        AtAuthUsers(client, "ab",   "Wrong-Horse-1"),
                                        AtAuthUsers(client, "yuri", "not-it")
                                    );

                Assert.Multiple(() => {
                    Assert.That(answers[0].Status,  Is.EqualTo(HttpStatusCode.ServiceUnavailable),  "a login too short waited for a turn: "  + answers[0].Text);
                    Assert.That(answers[1].Status,  Is.EqualTo(HttpStatusCode.ServiceUnavailable),  "and so did a password below the bar: "  + answers[1].Text);
                });

            }
            finally
            {

                if (taken > 0)
                    verifiers!.Release(taken);

                await StopAsync(server, client, directory);

            }

        }

        #endregion

        #region SignInForm_LetsInAPasswordBelowARaisedBar() / AuthUsers_LetsInAPasswordBelowARaisedBar()

        /// <summary>
        /// A password that met the bar when it was chosen still opens its
        /// account after the bar has been raised: the bar is for choosing the
        /// next one.
        /// </summary>
        /// <remarks>
        /// The form refused such a password with 400 before it verified it,
        /// while auth/login let the same account in. The bar is raised here
        /// while the API runs, through the delegate it was given, which comes
        /// to the same as starting it again with a stricter one.
        /// </remarks>
        [Test]
        public async Task SignInForm_LetsInAPasswordBelowARaisedBar()
        {

            var bar = 8;

            var (server, api, client, directory) = await StartAsync(WithTemplates:         true,
                                                                    PasswordQualityCheck:  password => password.Length >= bar ? 1f : 0f);

            try
            {

                await AUserWhoSignsInAtTheForm(api, User_Id.Parse("zack"), "Correct-Horse-27");

                bar = 20;

                Assert.That(api.PasswordQualityCheck("Correct-Horse-27"),  Is.LessThan(1.0f),  "below the bar now");

                var answer = await AnswerAtTheForm(client, "zack", "Correct-Horse-27");

                Assert.Multiple(() => {
                    Assert.That(answer.Status,                                     Is.EqualTo(HttpStatusCode.Created),  answer.Text);
                    Assert.That(api.Sessions.CountForUser(User_Id.Parse("zack")),  Is.EqualTo(1),                       "signed in");
                });

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        /// <summary>
        /// The same at AUTH ~/users/{UserId}.
        /// </summary>
        [Test]
        public async Task AuthUsers_LetsInAPasswordBelowARaisedBar()
        {

            var bar = 8;

            var (server, api, client, directory) = await StartAsync(WithTemplates:         true,
                                                                    PasswordQualityCheck:  password => password.Length >= bar ? 1f : 0f);

            try
            {

                await AUserWhoSignsInAtTheForm(api, User_Id.Parse("zora"), "Correct-Horse-28");

                bar = 20;

                Assert.That(api.PasswordQualityCheck("Correct-Horse-28"),  Is.LessThan(1.0f),  "below the bar now");

                var answer = await AtAuthUsers(client, "zora", "Correct-Horse-28");

                Assert.Multiple(() => {
                    Assert.That(answer.Status,                                     Is.EqualTo(HttpStatusCode.Created),  answer.Text);
                    Assert.That(api.Sessions.CountForUser(User_Id.Parse("zora")),  Is.EqualTo(1),                       "signed in");
                });

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region SignInForm_TakesAsLongOverAnUnknownLogin() / AuthUsers_TakesAsLongOverAnUnknownLogin()

        /// <summary>
        /// How long an answer takes over a login nobody has, against how long
        /// it takes over a wrong password: the quickest of three of each, after
        /// one of each to warm up - eight attempts, within the ration of ten.
        /// </summary>
        private static async Task<(TimeSpan Unknown, TimeSpan Wrong)> Timed(Func<String, String, Task> SignIn,
                                                                           String                     Known)
        {

            await SignIn(Known,         "Wrong-Horse-0");
            await SignIn("nobody-here", "Wrong-Horse-0");

            var unknown  = new List<TimeSpan>();
            var wrong    = new List<TimeSpan>();
            var watch    = new Stopwatch();

            for (var attempt = 1; attempt <= 3; attempt++)
            {

                watch.Restart();
                await SignIn(Known, "Wrong-Horse-" + attempt);
                wrong.Add(watch.Elapsed);

                watch.Restart();
                await SignIn("nobody-here", "Wrong-Horse-" + attempt);
                unknown.Add(watch.Elapsed);

            }

            return (unknown.Min(), wrong.Min());

        }

        /// <summary>
        /// A login nobody has costs the hash a wrong password costs, so that the
        /// time the answer takes does not tell the one from the other.
        /// </summary>
        /// <remarks>
        /// The one assertion about sign-ins here that is a stopwatch, because
        /// time is what it is about - and so a generous one. A hash is 600 000
        /// rounds of PBKDF2, tens of milliseconds at the least, and an answer
        /// without one takes about one: an unknown login has to take at least a
        /// quarter of what a wrong password takes, which it cannot without the
        /// hash and does with it, on any machine these tests run on.
        /// </remarks>
        [Test]
        public async Task SignInForm_TakesAsLongOverAnUnknownLogin()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                await AUserWhoSignsInAtTheForm(api, User_Id.Parse("rosa"), "Correct-Horse-19");

                var (unknown, wrong) = await Timed((login, password) => AtTheForm(client, login, password), "rosa");

                Assert.That(unknown, Is.GreaterThanOrEqualTo(wrong / 4),
                            $"an unknown login took {unknown.TotalMilliseconds:F1} ms, a wrong password {wrong.TotalMilliseconds:F1} ms");

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        /// <summary>
        /// The same at AUTH ~/users/{UserId}.
        /// </summary>
        [Test]
        public async Task AuthUsers_TakesAsLongOverAnUnknownLogin()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                await AUserWhoSignsInAtTheForm(api, User_Id.Parse("sven"), "Correct-Horse-20");

                var (unknown, wrong) = await Timed((login, password) => AtAuthUsers(client, login, password), "sven");

                Assert.That(unknown, Is.GreaterThanOrEqualTo(wrong / 4),
                            $"an unknown login took {unknown.TotalMilliseconds:F1} ms, a wrong password {wrong.TotalMilliseconds:F1} ms");

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region SignInForm_VerifiesAnUnknownLoginInItsTurn() / AuthUsers_VerifiesAnUnknownLoginInItsTurn()

        /// <summary>
        /// A login nobody has is verified against a password nobody has, in its
        /// turn like any other, so that the time an answer takes does not say
        /// whether the account exists either.
        /// </summary>
        /// <remarks>
        /// Behaviour and not a stopwatch, as for the ceiling itself: with every
        /// turn taken, an unknown login waits and is told the server is busy,
        /// as a known one is. It used to be answered at once, without a hash.
        /// </remarks>
        [Test]
        public async Task SignInForm_VerifiesAnUnknownLoginInItsTurn()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            SemaphoreSlim? verifiers = null;
            var taken = 0;

            try
            {

                taken = TakeEveryTurn(api, out verifiers);

                Assert.That(await AtTheForm(client, "nobody-here", "Wrong-Horse-1"),
                            Is.EqualTo(HttpStatusCode.ServiceUnavailable),
                            "an unknown login waited for a turn, as a known one does");

            }
            finally
            {

                if (taken > 0)
                    verifiers!.Release(taken);

                await StopAsync(server, client, directory);

            }

        }

        /// <summary>
        /// The same at AUTH ~/users/{UserId}.
        /// </summary>
        [Test]
        public async Task AuthUsers_VerifiesAnUnknownLoginInItsTurn()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            SemaphoreSlim? verifiers = null;
            var taken = 0;

            try
            {

                taken = TakeEveryTurn(api, out verifiers);

                var answer = await AtAuthUsers(client, "nobody-here", "Wrong-Horse-1");

                Assert.That(answer.Status,
                            Is.EqualTo(HttpStatusCode.ServiceUnavailable),
                            "an unknown login waited for a turn, as a known one does: " + answer.Text);

            }
            finally
            {

                if (taken > 0)
                    verifiers!.Release(taken);

                await StopAsync(server, client, directory);

            }

        }

        #endregion

        #region AUserCreatedInCode_IsEnabledAndCanSignIn()

        /// <summary>
        /// A user made by CreateUserIfNotExists, rather than by signing up over
        /// HTTP, has to be the user that was asked for.
        /// </summary>
        /// <remarks>
        /// The two Booleans were handed to User's constructor in the wrong
        /// order - it takes IsDisabled first and IsAuthenticated second, and
        /// they were passed the other way round - so every user created as
        /// authenticated came out disabled instead and could not sign in. Both
        /// are Booleans, so nothing complained; the first sign-in simply said
        /// "Unknown login or wrong password", which is what it says for a user
        /// who is not there at all.
        ///
        /// The sign-in at the end is the point of the test. Asserting the two
        /// flags alone would pass again the day somebody swaps them back and
        /// also swaps what the assertion reads.
        /// </remarks>
        [Test]
        public async Task AUserCreatedInCode_IsEnabledAndCanSignIn()
        {

            var (server, api, client, directory) = await StartAsync();

            try
            {

                var created = await api.CreateUserIfNotExists(
                                        User_Id.Parse("dora"),
                                        I18NString.Create("Dora"),
                                        SimpleEMailAddress.Parse("dora@example.test"),
                                        Password:                  "Correct-Horse-9",
                                        IsAuthenticated:           true,
                                        SkipNewUserEMail:          true,
                                        SkipNewUserNotifications:  true,
                                        SkipDefaultNotifications:  true
                                    );

                Assert.That(created, Is.Not.Null);

                Assert.Multiple(() =>
                {
                    Assert.That(created!.IsDisabled,       Is.False, "asked for an enabled user and got one");
                    Assert.That(created!.IsAuthenticated,  Is.True,  "asked for an authenticated user and got one");
                });

                var browser         = new Browser(client);
                var (status, json)  = await browser.Call(HttpMethod.Post, "accounts/auth/login",
                                                         new { login = "dora", password = "Correct-Horse-9" });

                Assert.Multiple(() =>
                {
                    Assert.That(status,                          Is.EqualTo(HttpStatusCode.OK), "and can sign in, which is what the flags are for");
                    Assert.That(json?["user"]?["id"]?.ToString(), Is.EqualTo("dora"));
                    Assert.That(browser.HasSession,              Is.True);
                });

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region Passkeys_Register_And_SignIn_Over_HTTP()

        [Test]
        public async Task Passkeys_Register_And_SignIn_Over_HTTP()
        {

            var (server, api, client, directory) = await StartAsync();

            try
            {

                using var authenticator = new WebAuthnTests.SoftwareAuthenticator();

                var origin   = $"http://localhost:{server.TCPPort}";
                var browser  = new Browser(client);
                var erin     = User_Id.Parse("erin");

                Assert.That((await SignUp(browser, "erin")).Status,  Is.EqualTo(HttpStatusCode.Created));

                // Registration: options for the signed-in account, then the answer of the authenticator.
                var (status, json) = await browser.Call(HttpMethod.Post, "accounts/auth/passkeys/register/options", new { });
                Assert.That(status,                                              Is.EqualTo(HttpStatusCode.OK));
                Assert.That(json?["publicKey"]?["rp"]?["id"]?.ToString(),        Is.EqualTo("localhost"));
                Assert.That(json?["publicKey"]?["user"]?["name"]?.ToString(),    Is.EqualTo("erin"));

                var ceremonyId  = json?["ceremonyId"]?.ToString();
                var challenge   = json?["publicKey"]?["challenge"]?.ToString();

                (status, json) = await browser.Call(HttpMethod.Post, "accounts/auth/passkeys/register", new {
                                     ceremonyId,
                                     name        = "Test key",
                                     credential  = authenticator.Register(challenge!, Origin: origin)
                                 });
                Assert.That(status,                                    Is.EqualTo(HttpStatusCode.Created));
                Assert.That(json?["passkey"]?["id"]?.ToString(),       Is.EqualTo(authenticator.CredentialIdText));
                Assert.That(json?["passkeys"]?.Count(),                Is.EqualTo(1));

                // A ceremony is used once.
                (status, _) = await browser.Call(HttpMethod.Post, "accounts/auth/passkeys/register", new {
                                  ceremonyId,
                                  name        = "Again",
                                  credential  = authenticator.Register(challenge!, Origin: origin)
                              });
                Assert.That(status,  Is.EqualTo(HttpStatusCode.BadRequest));

                (status, json) = await browser.Call(HttpMethod.Put, $"accounts/auth/passkeys/{authenticator.CredentialIdText}", new { name = "Renamed" });
                Assert.That(status,                                          Is.EqualTo(HttpStatusCode.OK));
                Assert.That(json?["passkeys"]?[0]?["name"]?.ToString(),      Is.EqualTo("Renamed"));

                Assert.That((await browser.Call(HttpMethod.Post, "accounts/auth/logout")).Status,  Is.EqualTo(HttpStatusCode.NoContent));
                Assert.That((await browser.Call(HttpMethod.Get,  "accounts/auth/me")).Status,      Is.EqualTo(HttpStatusCode.Unauthorized));

                // Sign-in with the passkey: discoverable, so no login is needed.
                (status, json) = await browser.Call(HttpMethod.Post, "accounts/auth/passkeys/login/options", new { });
                Assert.That(status,  Is.EqualTo(HttpStatusCode.OK));

                ceremonyId  = json?["ceremonyId"]?.ToString();
                challenge   = json?["publicKey"]?["challenge"]?.ToString();

                (status, json) = await browser.Call(HttpMethod.Post, "accounts/auth/passkeys/login", new {
                                     ceremonyId,
                                     credential = authenticator.Authenticate(challenge!, erin, Origin: origin)
                                 });
                Assert.That(status,                                       Is.EqualTo(HttpStatusCode.OK));
                Assert.That(json?["user"]?["id"]?.ToString(),             Is.EqualTo("erin"));
                Assert.That(json?["user"]?["passkeys"]?.Value<Int32>(),   Is.EqualTo(1));
                Assert.That(browser.HasSession,                           Is.True);

                (status, json) = await browser.Call(HttpMethod.Get, "accounts/auth/passkeys");
                Assert.That(json?["passkeys"]?[0]?["signCount"]?.Value<Int32>(),   Is.EqualTo(1));
                Assert.That(json?["passkeys"]?[0]?["lastUsedAt"]?.Type,            Is.Not.EqualTo(JTokenType.Null));

                // A cloned authenticator with a stuck signature counter is refused.
                (status, json) = await browser.Call(HttpMethod.Post, "accounts/auth/passkeys/login/options", new { });
                ceremonyId  = json?["ceremonyId"]?.ToString();
                challenge   = json?["publicKey"]?["challenge"]?.ToString();
                authenticator.Counter = 0;

                (status, json) = await browser.Call(HttpMethod.Post, "accounts/auth/passkeys/login", new {
                                     ceremonyId,
                                     credential = authenticator.Authenticate(challenge!, erin, BumpCounter: false, Origin: origin)
                                 });
                Assert.That(status,                             Is.EqualTo(HttpStatusCode.Unauthorized));
                Assert.That(json?["description"]?.ToString(),   Does.Contain("counter"));

                (status, _) = await browser.Call(HttpMethod.Delete, $"accounts/auth/passkeys/{authenticator.CredentialIdText}");
                Assert.That(status,                     Is.EqualTo(HttpStatusCode.NoContent));
                Assert.That(api.GetPasskeys(erin),      Is.Empty);

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region Passkeys_Need_The_Password_Where_The_Settings_Say_So()

        /// <summary>
        /// With ConfirmWithPassword a session alone adds no passkey: the register
        /// options want the account's password - behind the sign-in's rate limits.
        /// </summary>
        [Test]
        public async Task Passkeys_Need_The_Password_Where_The_Settings_Say_So()
        {

            var (server, api, client, directory) = await StartAsync(PasskeysWithPassword: true);
            HoldTheRationsStill(api);

            try
            {

                using var authenticator = new WebAuthnTests.SoftwareAuthenticator();

                var origin   = $"http://localhost:{server.TCPPort}";
                var browser  = new Browser(client);
                var erin     = User_Id.Parse("erin");

                Assert.That((await SignUp(browser, "erin")).Status,  Is.EqualTo(HttpStatusCode.Created));

                // The session alone, or a wrong password: no ceremony.
                var (status, json) = await browser.Call(HttpMethod.Post, "accounts/auth/passkeys/register/options", new { });
                Assert.That(status,                                     Is.EqualTo(HttpStatusCode.Forbidden));
                Assert.That(json?["ceremonyId"],                        Is.Null);

                (status, _) = await browser.Call(HttpMethod.Post, "accounts/auth/passkeys/register/options", new { password = "Correct-Horse-2" });
                Assert.That(status,                                     Is.EqualTo(HttpStatusCode.Forbidden));

                // With it: as before.
                (status, json) = await browser.Call(HttpMethod.Post, "accounts/auth/passkeys/register/options", new { password = "Correct-Horse-1" });
                Assert.That(status,                                     Is.EqualTo(HttpStatusCode.OK));

                (status, _) = await browser.Call(HttpMethod.Post, "accounts/auth/passkeys/register", new {
                                  ceremonyId  = json?["ceremonyId"]?.ToString(),
                                  name        = "Test key",
                                  credential  = authenticator.Register(json?["publicKey"]?["challenge"]?.ToString()!, Origin: origin)
                              });
                Assert.That(status,                                     Is.EqualTo(HttpStatusCode.Created));
                Assert.That(api.GetPasskeys(erin).Count(),              Is.EqualTo(1));

                // Guessing it from an open session runs into the sign-in's limits - and then the right one waits too.
                var limited = false;

                for (var i = 0; i < 15 && !limited; i++)
                    limited = (await browser.Call(HttpMethod.Post, "accounts/auth/passkeys/register/options", new { password = $"guess-{i}" })).Status == HttpStatusCode.TooManyRequests;

                Assert.That(limited,                                    Is.True);
                Assert.That((await browser.Call(HttpMethod.Post, "accounts/auth/passkeys/register/options", new { password = "Correct-Horse-1" })).Status,
                            Is.EqualTo(HttpStatusCode.TooManyRequests));

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region ConfirmPassword_Is_A_Door_Of_Its_Own_With_The_SignIns_Limits()

        /// <summary>
        /// ConfirmPassword for a step of an application's own - a device password, say:
        /// the right password confirms, a wrong or empty one is 403, and guessing runs
        /// into the sign-in's limits for the step, after which the right one waits too.
        /// </summary>
        [Test]
        public async Task ConfirmPassword_Is_A_Door_Of_Its_Own_With_The_SignIns_Limits()
        {

            var (server, api, client, directory) = await StartAsync();
            HoldTheRationsStill(api);

            try
            {

                api.AddHandler(HTTPPath.Root + "confirm",
                               async request => {

                                   if (!api.TryGetSignedInUser(request, out var user, out _, out var unauthorized) || user is null)
                                       return unauthorized ?? HTTPExtAPI.AuthError(request, HTTPStatusCode.Unauthorized, "Sign in.");

                                   var json = JObject.Parse(request.HTTPBodyAsUTF8String ?? "{}");

                                   return await api.ConfirmPassword(request, user, json.Value<String>("password") ?? "", "test/confirm")
                                              ?? HTTPExtAPI.AuthError(request, HTTPStatusCode.OK, "Confirmed.");

                               },
                               HTTPMethod.POST);

                var browser = new Browser(client);

                Assert.That((await SignUp(browser, "fred")).Status,                                                         Is.EqualTo(HttpStatusCode.Created));

                Assert.That((await browser.Call(HttpMethod.Post, "accounts/confirm", new { password = "Correct-Horse-1" })).Status,  Is.EqualTo(HttpStatusCode.OK));
                Assert.That((await browser.Call(HttpMethod.Post, "accounts/confirm", new { password = "Correct-Horse-2" })).Status,  Is.EqualTo(HttpStatusCode.Forbidden));
                Assert.That((await browser.Call(HttpMethod.Post, "accounts/confirm", new { password = "" })).Status,                 Is.EqualTo(HttpStatusCode.Forbidden));

                var limited = false;

                for (var i = 0; i < 15 && !limited; i++)
                    limited = (await browser.Call(HttpMethod.Post, "accounts/confirm", new { password = $"guess-{i}" })).Status == HttpStatusCode.TooManyRequests;

                Assert.That(limited,                                                                                        Is.True);
                Assert.That((await browser.Call(HttpMethod.Post, "accounts/confirm", new { password = "Correct-Horse-1" })).Status,  Is.EqualTo(HttpStatusCode.TooManyRequests));

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region Unknown_Paths_Answer_404()

        [Test]
        public async Task Unknown_Paths_Answer_404()
        {

            var (server, api, client, directory) = await StartAsync();

            try
            {

                var browser = new Browser(client);

                // The API root without a route, an unknown route below it, a path
                // outside every API: all 404, none of them a server error.
                Assert.That((await browser.Call(HttpMethod.Get,  "accounts/")).Status,             Is.EqualTo(HttpStatusCode.NotFound));
                Assert.That((await browser.Call(HttpMethod.Get,  "accounts")).Status,              Is.EqualTo(HttpStatusCode.NotFound));
                Assert.That((await browser.Call(HttpMethod.Get,  "accounts/auth/nothing")).Status, Is.EqualTo(HttpStatusCode.NotFound));
                Assert.That((await browser.Call(HttpMethod.Post, "accounts/nothing")).Status,      Is.EqualTo(HttpStatusCode.NotFound));
                Assert.That((await browser.Call(HttpMethod.Get,  "nothing")).Status,               Is.EqualTo(HttpStatusCode.NotFound));

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region SET_Password_Ends_The_Other_Sessions()

        [Test]
        public async Task SET_Password_Ends_The_Other_Sessions()
        {

            // The management route of the HTML templates behaves like POST auth/password.
            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                var laptop = new Browser(client);
                var phone  = new Browser(client);

                Assert.That((await SignUp(laptop, "hank")).Status,  Is.EqualTo(HttpStatusCode.Created));

                Assert.That(api.TryGetUser(User_Id.Parse("hank"), out var hank),  Is.True);

                var acme = new Organization(Organization_Id.Parse("acme"), I18NString.Create("ACME"));

                Assert.That((await api.AddOrganization(acme)).Result,                                                       Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddUserToOrganization(hank!, User2OrganizationEdgeLabel.IsMember, acme)).IsSuccess,  Is.True);
                Assert.That((await phone.Call(HttpMethod.Post, "accounts/auth/login", new { login = "hank", password = "Correct-Horse-1" })).Status,  Is.EqualTo(HttpStatusCode.OK));
                Assert.That(api.Sessions.CountForUser(User_Id.Parse("hank")),  Is.EqualTo(2));

                var (status, setJSON) = await laptop.Call(new HttpMethod("SET"), "accounts/users/hank/password", new { currentPassword = "Correct-Horse-1", newPassword = "Correct-Horse-2" });
                Assert.That(status,  Is.EqualTo(HttpStatusCode.OK),  laptop.LastBody);

                Assert.That((await laptop.Call(HttpMethod.Get, "accounts/auth/me")).Status,  Is.EqualTo(HttpStatusCode.OK),            "the session that changed the password stays");
                Assert.That((await phone. Call(HttpMethod.Get, "accounts/auth/me")).Status,  Is.EqualTo(HttpStatusCode.Unauthorized),  "every other session is gone");
                Assert.That((await phone.Call(HttpMethod.Post, "accounts/auth/login", new { login = "hank", password = "Correct-Horse-2" })).Status,  Is.EqualTo(HttpStatusCode.OK));

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region API_Keys_Are_Deleted_By_The_Named_APIKeyId()

        [Test]
        public async Task API_Keys_Are_Deleted_By_The_Named_APIKeyId()
        {

            // The management routes read their URL parameters by the names of the
            // template parameters: here the API key id, not the user id in front of it.
            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                var browser = new Browser(client);

                Assert.That((await SignUp(browser, "hank")).Status,  Is.EqualTo(HttpStatusCode.Created));

                var acme = new Organization(Organization_Id.Parse("acme"), I18NString.Create("ACME"));

                Assert.That((await api.AddOrganization(acme)).Result,                                                                    Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("hank")), User2OrganizationEdgeLabel.IsMember, acme)).IsSuccess,  Is.True);

                var keyId = APIKey_Id.Parse("hanks-first-key-0123456789abcdef");

                Assert.That((await api.AddAPIKey(new APIKey(keyId, User_Id.Parse("hank")).AsKept())).Result,  Is.EqualTo(CommandResult.Success));
                Assert.That(api.TryGetAPIKey(APIKey_Id.Of(keyId), out _),  Is.True);

                Assert.That((await browser.Call(HttpMethod.Delete, "accounts/users/hank/APIKeys/no-such-key")).Status,              Is.EqualTo(HttpStatusCode.NotFound),  browser.LastBody);
                Assert.That((await browser.Call(HttpMethod.Delete, $"accounts/users/hank/APIKeys/{APIKey_Id.Of(keyId)}")).Status,  Is.EqualTo(HttpStatusCode.OK),        browser.LastBody);
                Assert.That(api.TryGetAPIKey(APIKey_Id.Of(keyId), out _),  Is.False);

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region Organization_Members_Are_Added_By_The_Named_UserId()

        [Test]
        public async Task Organization_Members_Are_Added_By_The_Named_UserId()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                var hank   = new Browser(client);
                var paula  = new Browser(client);

                Assert.That((await SignUp(hank,  "hank")).Status,   Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(paula, "paula")).Status,  Is.EqualTo(HttpStatusCode.Created));

                // Only an organization admin may add members.
                var acme = new Organization(Organization_Id.Parse("acme"), I18NString.Create("ACME"));

                Assert.That((await api.AddOrganization(acme)).Result,                                                                   Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("hank")), User2OrganizationEdgeLabel.IsAdmin, acme)).IsSuccess,  Is.True);

                Assert.That((await hank.Call(new HttpMethod("ADD"), "accounts/organizations/acme/members/paula")).Status,   Is.EqualTo(HttpStatusCode.OK),        hank.LastBody);
                Assert.That((await hank.Call(new HttpMethod("ADD"), "accounts/organizations/acme/members/nobody")).Status,  Is.EqualTo(HttpStatusCode.NotFound),  hank.LastBody);

                Assert.That(api.TryGetOrganization(Organization_Id.Parse("acme"), out var organization),  Is.True);
                Assert.That(organization?.Members.Select(member => member.Id.ToString()),                  Does.Contain("paula"));

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region An_Organization_Is_Deleted_By_Its_Admins_Only()

        /// <summary>
        /// A member may write to its organization and to those below it, but
        /// deleting one is for the admins of it, or of one above it.
        /// </summary>
        [Test]
        public async Task An_Organization_Is_Deleted_By_Its_Admins_Only()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                var hank   = new Browser(client);
                var paula  = new Browser(client);

                Assert.That((await SignUp(hank,  "hank")).Status,   Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(paula, "paula")).Status,  Is.EqualTo(HttpStatusCode.Created));

                var acme  = new Organization(Organization_Id.Parse("acme"),     I18NString.Create("ACME"));
                var lab   = new Organization(Organization_Id.Parse("acme-lab"), I18NString.Create("ACME Lab"));

                Assert.That((await api.AddOrganization(acme)).Result,       Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddOrganization(lab, acme)).Result,  Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("hank")),  User2OrganizationEdgeLabel.IsMember, acme)).IsSuccess,  Is.True);
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("paula")), User2OrganizationEdgeLabel.IsAdmin,  acme)).IsSuccess,  Is.True);

                Assert.That((await hank. Call(HttpMethod.Delete, "accounts/organizations/acme-lab")).Status,  Is.EqualTo(HttpStatusCode.Forbidden),  hank.LastBody);
                Assert.That(api.TryGetOrganization(lab.Id, out _),                                            Is.True);

                Assert.That((await paula.Call(HttpMethod.Delete, "accounts/organizations/acme-lab")).Status,  Is.EqualTo(HttpStatusCode.OK),         paula.LastBody);
                Assert.That(api.TryGetOrganization(lab.Id, out _),                                            Is.False);

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region Who_Is_In_An_Organization_Is_For_Its_Own_Admins_To_Say()

        /// <summary>
        /// Being the admin of some organization gives no say in another one:
        /// neither to make oneself its admin, nor to throw its own out.
        /// </summary>
        [Test]
        public async Task Who_Is_In_An_Organization_Is_For_Its_Own_Admins_To_Say()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                var mallory  = new Browser(client);
                var paula    = new Browser(client);

                Assert.That((await SignUp(mallory, "mallory")).Status,  Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(paula,   "paula")).Status,    Is.EqualTo(HttpStatusCode.Created));

                var acme     = new Organization(Organization_Id.Parse("acme"),     I18NString.Create("ACME"));
                var lab      = new Organization(Organization_Id.Parse("acme-lab"), I18NString.Create("ACME Lab"));
                var other    = new Organization(Organization_Id.Parse("other"),    I18NString.Create("Other"));

                Assert.That((await api.AddOrganization(acme)).Result,       Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddOrganization(lab, acme)).Result,  Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddOrganization(other)).Result,      Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("paula")),   User2OrganizationEdgeLabel.IsAdmin, acme)). IsSuccess,  Is.True);
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("mallory")), User2OrganizationEdgeLabel.IsAdmin, other)).IsSuccess,  Is.True);

                foreach (var (method, path) in new[] {
                                                   ("ADD",    "admins/mallory"),
                                                   ("ADD",    "members/mallory"),
                                                   ("ADD",    "guests/mallory"),
                                                   ("DELETE", "admins/paula"),
                                                   ("DELETE", "members/paula"),
                                                   ("DELETE", "guests/paula"),
                                                   ("DELETE", "_all/paula")
                                               })
                {
                    Assert.That((await mallory.Call(new HttpMethod(method), $"accounts/organizations/acme/{path}")).Status,  Is.EqualTo(HttpStatusCode.Forbidden),  $"{method} {path}: {mallory.LastBody}");
                }

                Assert.That(api.TryGetOrganization(acme.Id, out var organization),       Is.True);
                Assert.That(organization?.Admins. Select(admin  => admin. Id.ToString()),  Is.EqualTo(new[] { "paula" }));
                Assert.That(organization?.Members.Select(member => member.Id.ToString()),  Has.None.EqualTo("mallory"));

                // Her own organization, and the one below it, are hers to say.
                Assert.That((await paula.Call(new HttpMethod("ADD"),    "accounts/organizations/acme/guests/mallory")).    Status,  Is.EqualTo(HttpStatusCode.OK),  paula.LastBody);
                Assert.That((await paula.Call(new HttpMethod("DELETE"), "accounts/organizations/acme/guests/mallory")).    Status,  Is.EqualTo(HttpStatusCode.OK),  paula.LastBody);
                Assert.That((await paula.Call(new HttpMethod("ADD"),    "accounts/organizations/acme-lab/admins/mallory")).Status,  Is.EqualTo(HttpStatusCode.OK),  paula.LastBody);

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region The_Admins_Of_The_API_Have_A_Say_In_Every_Organization()

        /// <summary>
        /// The admins of the admins' organization run the API: they may say who
        /// is in an organization they are not in themselves.
        /// </summary>
        [Test]
        public async Task The_Admins_Of_The_API_Have_A_Say_In_Every_Organization()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                var root = new Browser(client);

                Assert.That((await SignUp(root,                "root1")).Status,  Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(new Browser(client), "paula")).Status,  Is.EqualTo(HttpStatusCode.Created));

                var admins  = await api.CreateOrganizationIfNotExists(api.AdminOrganizationId, I18NString.Create("Admins"))
                                  ?? throw new InvalidOperationException("The admins' organization was not created!");
                var acme    = new Organization(Organization_Id.Parse("acme"), I18NString.Create("ACME"));

                Assert.That((await api.AddOrganization(acme)).Result,                                                                                      Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("root1")), User2OrganizationEdgeLabel.IsAdmin, admins)).IsSuccess,  Is.True);

                Assert.That((await root.Call(new HttpMethod("ADD"), "accounts/organizations/acme/admins/paula")).Status,  Is.EqualTo(HttpStatusCode.OK),  root.LastBody);

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region The_Notifications_Of_An_Organization_Are_For_Its_Members()

        /// <summary>
        /// Whom an organization notifies, and where, is for its members and those
        /// of one above it to read: not for everybody who is in some other one,
        /// and not for its guests, as the URL of a webhook is often all it takes
        /// to write there.
        /// </summary>
        [Test]
        public async Task The_Notifications_Of_An_Organization_Are_For_Its_Members()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                var mallory  = new Browser(client);
                var hank     = new Browser(client);
                var gustav   = new Browser(client);

                Assert.That((await SignUp(mallory, "mallory")).Status,  Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(hank,    "hank")).   Status,  Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(gustav,  "gustav")). Status,  Is.EqualTo(HttpStatusCode.Created));

                var acme     = new Organization(Organization_Id.Parse("acme"),     I18NString.Create("ACME"));
                var lab      = new Organization(Organization_Id.Parse("acme-lab"), I18NString.Create("ACME Lab"));
                var other    = new Organization(Organization_Id.Parse("other"),    I18NString.Create("Other"));

                Assert.That((await api.AddOrganization(acme)).Result,       Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddOrganization(lab, acme)).Result,  Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddOrganization(other)).Result,      Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("mallory")), User2OrganizationEdgeLabel.IsAdmin,  other)).IsSuccess,  Is.True);
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("hank")),    User2OrganizationEdgeLabel.IsMember, acme)). IsSuccess,  Is.True);
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("gustav")),  User2OrganizationEdgeLabel.IsGuest,  lab)).  IsSuccess,  Is.True);

                await api.AddNotification(lab, new EMailNotification(
                                                   new EMailAddress(SimpleEMailAddress.Parse("night-shift@acme.test")),
                                                   [ NotificationMessageType.Parse("alarm") ]
                                               ));

                await api.AddNotification(lab, new HTTPSNotification(
                                                   URL.Parse("https://hooks.acme.test/T0P-S3CR3T"),
                                                   [ NotificationMessageType.Parse("alarm") ]
                                               ));

                const String path = "accounts/organizations/acme-lab/notifications";

                Assert.That((await mallory.Call(HttpMethod.Get, path)).Status,  Is.EqualTo(HttpStatusCode.Forbidden),  mallory.LastBody);
                Assert.That(mallory.LastBody,                                   Does.Not.Contain("night-shift@acme.test"));

                Assert.That((await hank.   Call(HttpMethod.Get, path)).Status,  Is.EqualTo(HttpStatusCode.OK),         hank.LastBody);
                Assert.That(hank.LastBody,                                      Does.Contain("night-shift@acme.test"),  "a member of the organization above");
                Assert.That(hank.LastBody,                                      Does.Contain("T0P-S3CR3T"),             "a member of the organization above");

                Assert.That((await gustav. Call(HttpMethod.Get, path)).Status,  Is.EqualTo(HttpStatusCode.Forbidden),  gustav.LastBody);
                Assert.That(gustav.LastBody,                                    Does.Not.Contain("T0P-S3CR3T"),         "a guest of the organization");

                // A guest here, and an admin elsewhere: what counts is what somebody is here.
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("mallory")), User2OrganizationEdgeLabel.IsGuest,  lab)).  IsSuccess,  Is.True);
                Assert.That((await mallory.Call(HttpMethod.Get, path)).Status,  Is.EqualTo(HttpStatusCode.Forbidden),  mallory.LastBody);
                Assert.That(mallory.LastBody,                                   Does.Not.Contain("T0P-S3CR3T"),         "a guest here, and an admin elsewhere");

                // And a guest who becomes a member may read it.
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("gustav")),  User2OrganizationEdgeLabel.IsMember, lab)).  IsSuccess,  Is.True);
                Assert.That((await gustav. Call(HttpMethod.Get, path)).Status,  Is.EqualTo(HttpStatusCode.OK),         gustav.LastBody);
                Assert.That(gustav.LastBody,                                    Does.Contain("T0P-S3CR3T"),             "a member of the organization");

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region Who_Is_Signed_In_And_May_Not_Is_Forbidden_Not_Unauthorized()

        /// <summary>
        /// 401 is for nobody signed in, and shows the way to the login. Somebody
        /// signed in who has no organization, or not the role it takes in any,
        /// is told 403: the login would not change that, and a page told 401
        /// takes its session for gone.
        /// </summary>
        /// <remarks>
        /// One route for each of the three ways the API asks who it is, and the
        /// two that ask for the organization themselves.
        /// </remarks>
        [Test]
        public async Task Who_Is_Signed_In_And_May_Not_Is_Forbidden_Not_Unauthorized()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                var nobody   = new Browser(client);
                var norbert  = new Browser(client);
                var gustav   = new Browser(client);
                var mallory  = new Browser(client);

                Assert.That((await SignUp(norbert, "norbert")).Status,  Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(gustav,  "gustav")). Status,  Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(mallory, "mallory")).Status,  Is.EqualTo(HttpStatusCode.Created));

                var acme     = new Organization(Organization_Id.Parse("acme"),   I18NString.Create("ACME"));
                var other    = new Organization(Organization_Id.Parse("other"),  I18NString.Create("Other"));

                Assert.That((await api.AddOrganization(acme)). Result,  Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddOrganization(other)).Result,  Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("gustav")),  User2OrganizationEdgeLabel.IsGuest,  acme)). IsSuccess,  Is.True);
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("mallory")), User2OrganizationEdgeLabel.IsAdmin,  other)).IsSuccess,  Is.True);

                var get      = HttpMethod.Get;
                var set      = new HttpMethod("SET");
                var add      = new HttpMethod("ADD");

                const String organizations  = "accounts/organizations";
                const String users          = "accounts/users";
                const String anOrganization = "accounts/organizations/acme";
                const String notifications  = "accounts/organizations/acme/notifications";
                const String anAdmin        = "accounts/organizations/acme/admins/gustav";

                async Task Expect(Browser Browser, HttpMethod Method, String Path, HttpStatusCode Status, String Who)

                    => Assert.That((await Browser.Call(Method, Path, Method == get || Method == HttpMethod.Delete ? null : new { })).Status,
                                   Is.EqualTo(Status),
                                   $"{Who}: {Method} {Path} {Browser.LastBody}");

                using (Assert.EnterMultipleScope())
                {

                    foreach (var (method, path) in new[] {
                                                       (get,                organizations),
                                                       (get,                users),
                                                       (get,                anOrganization),
                                                       (HttpMethod.Delete,  anOrganization),
                                                       (get,                notifications),
                                                       (set,                notifications),
                                                       (add,                anAdmin)
                                                   })
                    {
                        await Expect(nobody,   method, path, HttpStatusCode.Unauthorized,  "nobody signed in");
                        await Expect(norbert,  method, path, HttpStatusCode.Forbidden,     "somebody without an organization");
                    }

                    // A guest may look, and nothing else.
                    await Expect(gustav,   get,                organizations,   HttpStatusCode.OK,         "a guest");
                    await Expect(gustav,   get,                users,           HttpStatusCode.OK,         "a guest");
                    await Expect(gustav,   get,                anOrganization,  HttpStatusCode.OK,         "a guest");
                    await Expect(gustav,   HttpMethod.Delete,  anOrganization,  HttpStatusCode.Forbidden,  "a guest");
                    await Expect(gustav,   get,                notifications,   HttpStatusCode.Forbidden,  "a guest");
                    await Expect(gustav,   set,                notifications,   HttpStatusCode.Forbidden,  "a guest");
                    await Expect(gustav,   add,                anAdmin,         HttpStatusCode.Forbidden,  "a guest");

                    // The admin of another organization is nobody special in this one.
                    await Expect(mallory,  get,                anOrganization,  HttpStatusCode.Forbidden,  "the admin of another organization");
                    await Expect(mallory,  HttpMethod.Delete,  anOrganization,  HttpStatusCode.Forbidden,  "the admin of another organization");

                    // And nobody of them has lost the session over it.
                    await Expect(norbert,  get,  "accounts/auth/me",  HttpStatusCode.OK,  "somebody without an organization");
                    await Expect(gustav,   get,  "accounts/auth/me",  HttpStatusCode.OK,  "a guest");

                }

                // The way to the login is shown to who is not signed in, and to nobody else.
                var toLogin  = await client.GetAsync(organizations);
                Assert.That(toLogin.Headers.Contains("X-LocationAfterAuth"),  Is.True);

                var signedIn = new HttpRequestMessage(get, organizations);
                signedIn.Headers.Add("Cookie", String.Join("; ", norbert.Cookies.Select(cookie => $"{cookie.Key}={cookie.Value}")));

                var refused  = await client.SendAsync(signedIn);
                Assert.That(refused.StatusCode,                               Is.EqualTo(HttpStatusCode.Forbidden));
                Assert.That(refused.Headers.Location,                         Is.Null);
                Assert.That(refused.Headers.Contains("X-LocationAfterAuth"),  Is.False);

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region Which_Other_Organizations_There_Are_Is_Not_Told()

        /// <summary>
        /// Somebody in another organization gets the same answer for an
        /// organization there is as for one there is not, from every route that
        /// names one. Its own people, and the admins of the API, are told.
        /// </summary>
        /// <remarks>
        /// EXISTS said 200 to anybody in some organization, and every other route
        /// 403 for the one and 404 for the other, which says as much.
        /// </remarks>
        [Test]
        public async Task Which_Other_Organizations_There_Are_Is_Not_Told()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                var mallory  = new Browser(client);
                var gustav   = new Browser(client);
                var root     = new Browser(client);

                Assert.That((await SignUp(mallory, "mallory")).Status,  Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(gustav,  "gustav")). Status,  Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(root,    "root")).   Status,  Is.EqualTo(HttpStatusCode.Created));

                var acme     = new Organization(Organization_Id.Parse("acme"),   I18NString.Create("ACME"));
                var other    = new Organization(Organization_Id.Parse("other"),  I18NString.Create("Other"));

                Assert.That((await api.AddOrganization(acme)). Result,  Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddOrganization(other)).Result,  Is.EqualTo(CommandResult.Success));

                if (!api.TryGetOrganization(api.AdminOrganizationId, out var admins))
                {
                    var newAdmins = new Organization(api.AdminOrganizationId, I18NString.Create("Admins"));
                    Assert.That((await api.AddOrganization(newAdmins)).Result,  Is.EqualTo(CommandResult.Success));
                    admins = newAdmins;
                }

                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("mallory")), User2OrganizationEdgeLabel.IsAdmin, other)). IsSuccess,  Is.True);
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("gustav")),  User2OrganizationEdgeLabel.IsGuest, acme)).  IsSuccess,  Is.True);
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("root")),    User2OrganizationEdgeLabel.IsAdmin, admins)).IsSuccess,  Is.True);

                using (Assert.EnterMultipleScope())
                {

                    foreach (var (method, path, body) in new (String, String, Object?)[] {
                                                             ("GET",     "",                 null),
                                                             ("EXISTS",  "",                 null),
                                                             ("SET",     "",                 new { }),
                                                             ("DELETE",  "",                 null),
                                                             ("ADD",     "/admins/mallory",   null),
                                                             ("ADD",     "/members/mallory",  null),
                                                             ("ADD",     "/guests/mallory",   null),
                                                             ("DELETE",  "/_all/gustav",      null),
                                                             ("DELETE",  "/admins/gustav",    null),
                                                             ("DELETE",  "/members/gustav",   null),
                                                             ("DELETE",  "/guests/gustav",    null),
                                                             ("GET",     "/notifications",    null),
                                                             ("SET",     "/notifications",    Array.Empty<Object>()),
                                                             ("DELETE",  "/notifications",    Array.Empty<Object>())
                                                         })
                    {

                        var there     = (await mallory.Call(new HttpMethod(method), $"accounts/organizations/acme{path}",     body)).Status;
                        var thereBody = mallory.LastBody;
                        var nowhere   = (await mallory.Call(new HttpMethod(method), $"accounts/organizations/nowhere{path}",  body)).Status;

                        Assert.That(there,             Is.EqualTo(HttpStatusCode.Forbidden),  $"{method} {path} of an organization there is: {thereBody}");
                        Assert.That(nowhere,           Is.EqualTo(HttpStatusCode.Forbidden),  $"{method} {path} of an organization there is not: {mallory.LastBody}");
                        Assert.That(mallory.LastBody,  Is.EqualTo(thereBody),                 $"{method} {path}");

                        // An admin of the API may know.
                        Assert.That((await root.Call(new HttpMethod(method), $"accounts/organizations/nowhere{path}", body)).Status,
                                    Is.EqualTo(HttpStatusCode.NotFound),
                                    $"{method} {path}, an admin of the API: {root.LastBody}");

                    }

                    var exists = new HttpMethod("EXISTS");

                    Assert.That((await gustav. Call(exists, "accounts/organizations/acme")). Status,  Is.EqualTo(HttpStatusCode.OK),  "a guest of the organization");
                    Assert.That((await mallory.Call(exists, "accounts/organizations/other")).Status,  Is.EqualTo(HttpStatusCode.OK),  "an admin of the organization");
                    Assert.That((await root.   Call(exists, "accounts/organizations/acme")). Status,  Is.EqualTo(HttpStatusCode.OK),  "an admin of the API");

                }

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region Only_An_Organization_That_Was_Added_Is_Created()

        /// <summary>
        /// ADD ~/organizations/{OrganizationId} was a 201 whatever had come of it.
        /// It is one when there is the organization, below its parent and with its
        /// admins, and says why when there is not - but not whether somebody
        /// else's parent organization exists.
        /// </summary>
        [Test]
        public async Task Only_An_Organization_That_Was_Added_Is_Created()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                var paula  = new Browser(client);
                var root   = new Browser(client);

                Assert.That((await SignUp(paula,               "paula")).Status,  Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(root,                "root1")).Status,  Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(new Browser(client), "hank")). Status,  Is.EqualTo(HttpStatusCode.Created));

                var admins = await api.CreateOrganizationIfNotExists(api.AdminOrganizationId, I18NString.Create("Admins"))
                                 ?? throw new InvalidOperationException("The admins' organization was not created!");
                var acme   = new Organization(Organization_Id.Parse("acme"),  I18NString.Create("ACME"));
                var other  = new Organization(Organization_Id.Parse("other"), I18NString.Create("Other"));

                Assert.That((await api.AddOrganization(acme)). Result,  Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddOrganization(other)).Result,  Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("paula")), User2OrganizationEdgeLabel.IsAdmin, acme)).  IsSuccess,  Is.True);
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("root1")), User2OrganizationEdgeLabel.IsAdmin, admins)).IsSuccess,  Is.True);

                static Dictionary<String, Object> Lab(String Id, String Parent, params String[] Admins)

                    => new() {
                           [ "@id"                ] = Id,
                           [ "@context"           ] = Organization.DefaultJSONLDContext.ToString(),
                           [ "name"               ] = new { en = "A Lab" },
                           [ "parentOrganization" ] = Parent,
                           [ "admins"             ] = Admins.Select(admin => new Dictionary<String, Object> { [ "@id" ] = admin }).ToArray()
                       };

                async Task<HttpStatusCode> Add(Browser Browser, String Id, String Parent, params String[] Admins)

                    => (await Browser.Call(new HttpMethod("ADD"), $"accounts/organizations/{Id}", Lab(Id, Parent, Admins))).Status;


                using (Assert.EnterMultipleScope())
                {

                    // Several: when the 201 comes, everything is there.
                    for (var i = 1; i <= 10; i++)
                    {

                        var id = $"acme-lab{i}";

                        Assert.That(await Add(paula, id, "acme", "hank", "hank"),                          Is.EqualTo(HttpStatusCode.Created),  paula.LastBody);
                        Assert.That(api.TryGetOrganization(Organization_Id.Parse(id), out var lab),        Is.True,                             id);
                        Assert.That(lab?.Admins.Select(admin => admin.Id.ToString()),                      Is.EqualTo(new[] { "hank" }),        id);
                        Assert.That((await paula.Call(HttpMethod.Get, $"accounts/organizations/{id}")).Status,  Is.EqualTo(HttpStatusCode.OK),       id);

                    }

                    Assert.That(await Add(paula, "acme-lab1", "acme", "paula"),   Is.EqualTo(HttpStatusCode.Conflict),  paula.LastBody);
                    Assert.That(paula.LastBody,                                   Does.Contain("exists already"));
                    Assert.That(api.TryGetOrganization(Organization_Id.Parse("acme-lab1"), out var lab1),  Is.True);
                    Assert.That(lab1?.Admins.Select(admin => admin.Id.ToString()),                         Is.EqualTo(new[] { "hank" }));

                    // Somebody else's, and none: the same, for both ways to add one.
                    Assert.That(await Add(paula, "other-lab", "other",   "paula"),  Is.EqualTo(HttpStatusCode.Forbidden),  paula.LastBody);
                    var foreign = paula.LastBody;
                    Assert.That(await Add(paula, "other-lab", "nowhere", "paula"),  Is.EqualTo(HttpStatusCode.Forbidden),  paula.LastBody);
                    Assert.That(paula.LastBody,                                     Is.EqualTo(foreign));

                    foreach (var parent in new[] { "other", "nowhere" })
                    {

                        var lab  = Lab("other-lab", parent);
                        lab.Remove("@id");

                        Assert.That((await paula.Call(new HttpMethod("ADD"), "accounts/organizations", lab)).Status,  Is.EqualTo(HttpStatusCode.Forbidden),  paula.LastBody);
                        Assert.That(paula.LastBody,                                                                   Is.EqualTo(foreign),                   parent);

                    }

                    Assert.That(api.TryGetOrganization(Organization_Id.Parse("other-lab"), out _),  Is.False);

                    // The admins of the API may know.
                    Assert.That(await Add(root, "other-lab", "nowhere", "root1"),  Is.EqualTo(HttpStatusCode.BadRequest),  root.LastBody);
                    Assert.That(root.LastBody,                                     Does.Contain("nowhere"));

                }

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region A_Membership_That_Does_Not_Change_Is_No_Lost_Session()

        /// <summary>
        /// Adding somebody who is in the organization already, and removing
        /// somebody who is not, is told as what it is: 424 and why. It was 401,
        /// which a page takes for the end of its session.
        /// </summary>
        [Test]
        public async Task A_Membership_That_Does_Not_Change_Is_No_Lost_Session()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                var paula  = new Browser(client);
                var hank   = new Browser(client);

                Assert.That((await SignUp(paula, "paula")).Status,  Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(hank,  "hank")). Status,  Is.EqualTo(HttpStatusCode.Created));

                var acme   = new Organization(Organization_Id.Parse("acme"), I18NString.Create("ACME"));

                Assert.That((await api.AddOrganization(acme)).Result,  Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("paula")), User2OrganizationEdgeLabel.IsAdmin, acme)).IsSuccess,  Is.True);

                async Task Expect(String Method, String Path, HttpStatusCode Status, String? Why = null)
                {

                    Assert.That((await paula.Call(new HttpMethod(Method), $"accounts/organizations/acme/{Path}")).Status,
                                Is.EqualTo(Status),
                                $"{Method} {Path}: {paula.LastBody}");

                    if (Why is not null)
                        Assert.That(paula.LastBody,  Does.Contain(Why),  $"{Method} {Path}");

                }

                using (Assert.EnterMultipleScope())
                {

                    foreach (var role in new[] { "admins", "members", "guests" })
                    {
                        await Expect("DELETE",  $"{role}/hank",  HttpStatusCode.FailedDependency,  "not found");
                        await Expect("ADD",     $"{role}/hank",  HttpStatusCode.OK);
                        await Expect("ADD",     $"{role}/hank",  HttpStatusCode.FailedDependency,  "already exists");
                        await Expect("DELETE",  $"{role}/hank",  HttpStatusCode.OK);
                    }

                    await Expect("DELETE",  "_all/hank",  HttpStatusCode.FailedDependency,  "description");

                    Assert.That((await paula.Call(HttpMethod.Get, "accounts/auth/me")).Status,  Is.EqualTo(HttpStatusCode.OK));

                }

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region An_Event_Source_Knows_Who_Is_Signed_In()

        /// <summary>
        /// An event source that requires authentication opens for whoever is
        /// signed in, by a session or by an API key, and for nobody else - with
        /// the authentication pipeline and without it.
        /// </summary>
        /// <remarks>
        /// It asked Request.User, which only the pipeline sets: without one
        /// everybody was told 401.
        /// </remarks>
        [Test]
        public async Task An_Event_Source_Knows_Who_Is_Signed_In()
        {

            var (server, api, client, directory) = await StartAsync();

            try
            {

                var alice   = new Browser(client);

                Assert.That((await SignUp(alice, "alice")).Status,  Is.EqualTo(HttpStatusCode.Created));

                var key     = APIKey_Id.Parse("alices-key-0123456789abcdef");

                Assert.That((await api.AddAPIKey(new APIKey(key, User_Id.Parse("alice")).AsKept())).Result,  Is.EqualTo(CommandResult.Success));

                var events  = api.AddEventSource<JObject>(HTTPEventSource_Id.Parse("quiet"), EnableLogging: false);

                Assert.That(api.MapEventSource<JObject>(events, HTTPPath.Parse("/quiet"),  RequireAuthentication: true),   Is.True);
                Assert.That(api.MapEventSource<JObject>(events, HTTPPath.Parse("/public"), RequireAuthentication: false),  Is.True);

                // The stream does not end: its header is all there is to wait for.
                async Task<HttpStatusCode> Open(String Path, String? HeaderName = null, String? HeaderValue = null)
                {

                    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                    using var request = new HttpRequestMessage(HttpMethod.Get, $"accounts/{Path}");

                    request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));

                    if (HeaderName is not null)
                        request.Headers.Add(HeaderName, HeaderValue);

                    using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);

                    return response.StatusCode;

                }

                var cookie = String.Join("; ", alice.Cookies.Select(pair => $"{pair.Key}={pair.Value}"));

                foreach (var withPipeline in new[] { false, true })
                {

                    if (withPipeline)
                        api.AddHTTPAuthPipeline();

                    var how = withPipeline ? "with the pipeline" : "without the pipeline";

                    using (Assert.EnterMultipleScope())
                    {
                        Assert.That(await Open("quiet"),                                            Is.EqualTo(HttpStatusCode.Unauthorized),  $"nobody signed in, {how}");
                        Assert.That(await Open("quiet",  "API-Key", "nobodys-key-0123456789abc"),   Is.EqualTo(HttpStatusCode.Unauthorized),  $"an unknown API key, {how}");
                        Assert.That(await Open("quiet",  "Cookie",  cookie),                        Is.EqualTo(HttpStatusCode.OK),            $"a session, {how}");
                        Assert.That(await Open("quiet",  "API-Key", key.ToString()),                Is.EqualTo(HttpStatusCode.OK),            $"an API key, {how}");
                        Assert.That(await Open("public"),                                           Is.EqualTo(HttpStatusCode.OK),            $"no authentication required, {how}");
                    }

                }

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region An_Event_Source_Is_For_Who_Is_Signed_In_Unless_Told_Otherwise()

        /// <summary>
        /// An event source of a HTTPExtAPI that says nothing about authentication
        /// requires it, whichever way it was mapped.
        /// </summary>
        /// <remarks>
        /// Without RequireAuthentication the method of HTTPAPI was taken, which
        /// knows no users, and the stream was open to everybody.
        /// </remarks>
        [Test]
        public async Task An_Event_Source_Is_For_Who_Is_Signed_In_Unless_Told_Otherwise()
        {

            var (server, api, client, directory) = await StartAsync();

            try
            {

                var alice     = new Browser(client);

                Assert.That((await SignUp(alice, "alice")).Status,  Is.EqualTo(HttpStatusCode.Created));

                var events    = api.AddEventSource<JObject>(HTTPEventSource_Id.Parse("quiet"), EnableLogging: false);
                HTTPAPI plain = api;

                using (Assert.EnterMultipleScope())
                {
                    Assert.That(api.  MapEventSource<JObject>(events, HTTPPath.Parse("/left-out")),                  Is.True);
                    Assert.That(api.  MapEventSource<JObject>(events, HTTPPath.Parse("/filter"), httpEvent => true),  Is.True);
                    Assert.That(api.  MapJSONEventSource     (events, HTTPPath.Parse("/json")),                      Is.True);
                    Assert.That(plain.MapEventSource<JObject>(events, HTTPPath.Parse("/plain")),                     Is.True);
                    Assert.That(plain.MapJSONEventSource     (events, HTTPPath.Parse("/plain-json")),                Is.True);
                    Assert.That(api.  MapJSONEventSource     (events, HTTPPath.Parse("/public"), false),             Is.True);
                }

                // The stream does not end: its header is all there is to wait for.
                async Task<HttpStatusCode> Open(String Path, String? Cookie = null)
                {

                    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                    using var request = new HttpRequestMessage(HttpMethod.Get, $"accounts/{Path}");

                    request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));

                    if (Cookie is not null)
                        request.Headers.Add("Cookie", Cookie);

                    using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);

                    return response.StatusCode;

                }

                var cookie = String.Join("; ", alice.Cookies.Select(pair => $"{pair.Key}={pair.Value}"));

                using (Assert.EnterMultipleScope())
                {

                    foreach (var path in new[] { "left-out", "filter", "json", "plain", "plain-json" })
                    {
                        Assert.That(await Open(path),          Is.EqualTo(HttpStatusCode.Unauthorized),  $"{path}, nobody signed in");
                        Assert.That(await Open(path, cookie),  Is.EqualTo(HttpStatusCode.OK),            $"{path}, a session");
                    }

                    Assert.That(await Open("public"),          Is.EqualTo(HttpStatusCode.OK),            "public, nobody signed in");

                }

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region What_Is_The_Users_Own_Needs_No_Organization()

        /// <summary>
        /// Somebody without an organization reaches their own account, API keys,
        /// SSH keys and notifications, and changes their own password, and so
        /// does a guest. They reach nobody else's, and are not told whether there
        /// is such an account.
        /// </summary>
        /// <remarks>
        /// Everything below ~/users/{UserId} asked for an organization first, and
        /// only then whose account it was. Two routes still do, on purpose: the one
        /// that takes the whole account, and the one that takes addresses this API
        /// would write to.
        /// </remarks>
        [Test]
        public async Task What_Is_The_Users_Own_Needs_No_Organization()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                var nobody   = new Browser(client);
                var norbert  = new Browser(client);
                var gustav   = new Browser(client);
                var victor   = new Browser(client);

                Assert.That((await SignUp(norbert, "norbert")).Status,  Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(gustav,  "gustav")). Status,  Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(victor,  "victor")). Status,  Is.EqualTo(HttpStatusCode.Created));

                var acme     = new Organization(Organization_Id.Parse("acme"), I18NString.Create("ACME"));

                Assert.That((await api.AddOrganization(acme)).Result,  Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("gustav")), User2OrganizationEdgeLabel.IsGuest,  acme)).IsSuccess,  Is.True);
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("victor")), User2OrganizationEdgeLabel.IsMember, acme)).IsSuccess,  Is.True);

                var get      = HttpMethod.Get;
                var delete   = HttpMethod.Delete;
                var set      = new HttpMethod("SET");
                var add      = new HttpMethod("ADD");

                async Task Expect(Browser Browser, HttpMethod Method, String Path, Object? Body, HttpStatusCode Status, String Who)

                    => Assert.That((await Browser.Call(Method, $"accounts/users/{Path}", Body)).Status,
                                   Is.EqualTo(Status),
                                   $"{Who}: {Method} {Path} {Browser.LastBody}");

                using (Assert.EnterMultipleScope())
                {

                    foreach (var (browser, name, who) in new[] {
                                                             (norbert,  "norbert",  "somebody without an organization"),
                                                             (gustav,   "gustav",   "a guest")
                                                         })
                    {

                        #region Their own

                        await Expect(browser, get,     name,                                  null,  HttpStatusCode.OK,  who);
                        Assert.That(browser.LastBody,  Does.Contain($"{name}@example.test"),  who);
                        Assert.That(browser.LastBody,  Does.Not.Contain("youCanEdit"),        $"{who}: SET would not let them");

                        await Expect(browser, get,     $"{name}/organizations",               null,  HttpStatusCode.OK,  who);
                        if (name == "norbert")
                            Assert.That(browser.LastBody.Trim(),  Is.EqualTo("[]"),           $"{who} is not told of any");

                        await Expect(browser, get,     $"{name}/notifications",               null,  HttpStatusCode.OK,  who);
                        await Expect(browser, delete,  $"{name}/notifications",  Array.Empty<Object>(),  HttpStatusCode.OK,  who);

                        var key    = $"{name}s-own-key-0123456789abcdefghijk";
                        var keyId  = APIKey_Id.Of(APIKey_Id.Parse(key));

                        await Expect(browser, add,     $"{name}/APIKeys",
                                     JObject.Parse(new APIKey(APIKey_Id.Parse(key), User_Id.Parse(name)).ToJSON().ToString()),
                                     HttpStatusCode.OK,  who);
                        await Expect(browser, get,     $"{name}/APIKeys",                     null,  HttpStatusCode.OK,  who);
                        Assert.That(browser.LastBody,  Does.Contain(keyId.ToString()),        who);
                        await Expect(browser, set,     $"{name}/APIKeys/{keyId}",  new { isDisabled = true },  HttpStatusCode.OK,  who);
                        await Expect(browser, delete,  $"{name}/APIKeys/{keyId}",             null,  HttpStatusCode.OK,  who);
                        Assert.That(api.TryGetAPIKey(keyId, out _),  Is.False,                who);

                        await Expect(browser, get,     $"{name}/SSHKeys",                     null,  HttpStatusCode.OK,  who);

                        await Expect(browser, set,     $"{name}/password",
                                     new { currentPassword = "Wrong-Horse-1",    newPassword = "Correct-Horse-2" },  HttpStatusCode.Forbidden,  who);
                        await Expect(browser, set,     $"{name}/password",
                                     new { currentPassword = "Correct-Horse-1",  newPassword = "Correct-Horse-2" },  HttpStatusCode.OK,         who);
                        Assert.That((await new Browser(client).Call(HttpMethod.Post, "accounts/auth/login", new { login = name, password = "Correct-Horse-2" })).Status,
                                    Is.EqualTo(HttpStatusCode.OK),  who);

                        #endregion

                        #region Somebody else's

                        foreach (var (method, path, body) in new (HttpMethod, String, Object?)[] {
                                                                 (get,     "",               null),
                                                                 (get,     "/APIKeys",       null),
                                                                 (get,     "/SSHKeys",       null),
                                                                 (delete,  "/notifications", Array.Empty<Object>()),
                                                                 (set,     "/password",      new { currentPassword = "Correct-Horse-1", newPassword = "Correct-Horse-3" })
                                                             })
                        {
                            await Expect(browser, method, "victor" + path, body, HttpStatusCode.Forbidden,     who);
                            await Expect(nobody,  method, name     + path, body, HttpStatusCode.Unauthorized,  "nobody signed in");
                        }

                        #endregion

                        // Whoever is let into the route is still told 403 for what is not theirs to say.
                        await Expect(browser, add,     $"{name}/APIKeys",
                                     JObject.Parse(new APIKey(APIKey_Id.Parse("victors-key-0123456789abcdefghijkl"), User_Id.Parse("victor")).ToJSON().ToString()),
                                     HttpStatusCode.Forbidden,  who);

                        // The whole account is not theirs to set.
                        await Expect(browser, set,     name,  new { },  HttpStatusCode.Forbidden,  who);

                    }

                    // Without an organization there is no telling who else is here.
                    foreach (var path in new[] { "", "/APIKeys", "/SSHKeys", "/organizations", "/notifications" })
                    {
                        await Expect(norbert,  get,  "victor"  + path,  null,  HttpStatusCode.Forbidden,  "an account there is");
                        await Expect(norbert,  get,  "nowhere" + path,  null,  HttpStatusCode.Forbidden,  "an account there is not");
                    }

                    // Nor has this API to write to any address somebody without one names.
                    await Expect(norbert,  set,  "norbert/notifications",  Array.Empty<Object>(),  HttpStatusCode.Forbidden,  "somebody without an organization");

                    // A member may set their account, and is told so.
                    await Expect(victor,   get,  "victor",  null,  HttpStatusCode.OK,  "a member");
                    Assert.That(victor.LastBody,  Does.Contain("youCanEdit"));

                }

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region Whoever_Is_In_No_Organization_May_Delete_Their_Own_Account()

        /// <summary>
        /// Somebody without an organization deletes their own account, and nobody
        /// else's. Whoever is in an organization has to leave it first.
        /// </summary>
        [Test]
        public async Task Whoever_Is_In_No_Organization_May_Delete_Their_Own_Account()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                var nobody   = new Browser(client);
                var norbert  = new Browser(client);
                var olga     = new Browser(client);
                var gustav   = new Browser(client);
                var victor   = new Browser(client);

                Assert.That((await SignUp(norbert, "norbert")).Status,  Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(olga,    "olga")).   Status,  Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(gustav,  "gustav")). Status,  Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(victor,  "victor")). Status,  Is.EqualTo(HttpStatusCode.Created));

                var acme     = new Organization(Organization_Id.Parse("acme"), I18NString.Create("ACME"));

                Assert.That((await api.AddOrganization(acme)).Result,  Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("gustav")), User2OrganizationEdgeLabel.IsGuest,  acme)).IsSuccess,  Is.True);
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("victor")), User2OrganizationEdgeLabel.IsMember, acme)).IsSuccess,  Is.True);

                async Task Expect(Browser Browser, String Name, HttpStatusCode Status, String Who)

                    => Assert.That((await Browser.Call(HttpMethod.Delete, $"accounts/users/{Name}")).Status,
                                   Is.EqualTo(Status),
                                   $"{Who}: DELETE {Name} {Browser.LastBody}");

                using (Assert.EnterMultipleScope())
                {

                    // Nobody else's, whether there is such an account or not.
                    await Expect(nobody,   "norbert",  HttpStatusCode.Unauthorized,      "nobody signed in");
                    await Expect(norbert,  "olga",     HttpStatusCode.Forbidden,         "somebody without an organization");
                    await Expect(norbert,  "victor",   HttpStatusCode.Forbidden,         "somebody without an organization");
                    await Expect(norbert,  "nowhere",  HttpStatusCode.Forbidden,         "somebody without an organization");
                    await Expect(victor,   "gustav",   HttpStatusCode.Forbidden,         "a member");

                    // Not while they are in an organization.
                    await Expect(gustav,   "gustav",   HttpStatusCode.FailedDependency,  "a guest");
                    await Expect(victor,   "victor",   HttpStatusCode.FailedDependency,  "a member");

                    foreach (var name in new[] { "norbert", "olga", "gustav", "victor" })
                        Assert.That(api.TryGetUser(User_Id.Parse(name), out _),  Is.True,  $"{name} is still there");

                    // Their own.
                    await Expect(norbert,  "norbert",  HttpStatusCode.OK,                "somebody without an organization");
                    Assert.That(api.TryGetUser(User_Id.Parse("norbert"), out _),  Is.False,  "norbert is gone");
                    Assert.That(api.TryGetUser(User_Id.Parse("olga"),    out _),  Is.True,   "olga is not");

                    // The session went with the account, and the password too.
                    await Expect(norbert,  "norbert",  HttpStatusCode.Unauthorized,      "the session of the deleted account");
                    Assert.That((await new Browser(client).Call(HttpMethod.Post, "accounts/auth/login", new { login = "norbert", password = "Correct-Horse-1" })).Status,
                                Is.Not.EqualTo(HttpStatusCode.OK).And.Not.EqualTo(HttpStatusCode.Created),  "the password of the deleted account");

                }

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region The_Administrative_Routes_Are_For_The_Root_Group()

        /// <summary>
        /// The administrative routes tell nobody signed in 401, somebody signed
        /// in who is not in the root group 403, and let those of the root group
        /// in - with the authentication pipeline and without it.
        /// </summary>
        /// <remarks>
        /// They asked Request.User, which only the pipeline sets. Without it
        /// those of the root group were told 401 as well. ~/createGCDump is only
        /// asked by those it refuses: it walks the whole heap. ~/monitoring said
        /// 500 to those it let in, on a Windows without wmic.
        /// </remarks>
        [Test]
        public async Task The_Administrative_Routes_Are_For_The_Root_Group()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                var nobody   = new Browser(client);
                var norbert  = new Browser(client);
                var ruth     = new Browser(client);

                Assert.That((await SignUp(norbert, "norbert")).Status,  Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(ruth,    "ruth")).   Status,  Is.EqualTo(HttpStatusCode.Created));

                Assert.That((await api.AddUserGroup(new UserGroup(HTTPExtAPI.rootGroupId, I18NString.Create("Root")))).Result,  Is.EqualTo(CommandResult.Success));
                Assert.That(api.TryGetUserGroup(HTTPExtAPI.rootGroupId, out var root),  Is.True);
                Assert.That((await api.AddUserToUserGroup((User) UserOf(api, User_Id.Parse("ruth")), User2UserGroupEdgeLabel.IsMember, (UserGroup) root!)).IsSuccess,  Is.True);

                foreach (var withPipeline in new[] { false, true })
                {

                    if (withPipeline)
                        api.AddHTTPAuthPipeline();

                    var how = withPipeline ? "with the pipeline" : "without the pipeline";

                    using (Assert.EnterMultipleScope())
                    {

                        foreach (var (method, path) in new[] {
                                                           (HttpMethod.Get,   "accounts/monitoring"),
                                                           (HttpMethod.Post,  "accounts/monitoring"),
                                                           (HttpMethod.Post,  "accounts/createGCDump"),
                                                           (HttpMethod.Post,  "accounts/restart"),
                                                           (HttpMethod.Post,  "accounts/stop")
                                                       })
                        {

                            var body = method == HttpMethod.Post ? new { content = "123" } : null;

                            Assert.That((await nobody. Call(method, path, body)).Status,  Is.EqualTo(HttpStatusCode.Unauthorized),  $"nobody signed in, {how}: {method} {path}");
                            Assert.That((await norbert.Call(method, path, body)).Status,  Is.EqualTo(HttpStatusCode.Forbidden),     $"not in the root group, {how}: {method} {path}");

                            if (path.EndsWith("createGCDump"))
                                continue;

                            Assert.That((await ruth.Call(method, path, body)).Status,
                                        Is.EqualTo(HttpStatusCode.OK),
                                        $"in the root group, {how}: {method} {path} {ruth.LastBody}");

                        }

                    }

                }

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region The_Last_Of_The_Root_Group_Cannot_Delete_Their_Own_Account()

        /// <summary>
        /// DELETE ~/users/{UserId} of the own account is for everybody, those of
        /// the root group included - but not for the last of them.
        /// </summary>
        [Test]
        public async Task The_Last_Of_The_Root_Group_Cannot_Delete_Their_Own_Account()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                var rita  = new Browser(client);
                var ruth  = new Browser(client);

                Assert.That((await SignUp(rita, "rita")).Status,  Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(ruth, "ruth")).Status,  Is.EqualTo(HttpStatusCode.Created));

                Assert.That((await api.AddUserGroup(new UserGroup(HTTPExtAPI.rootGroupId, I18NString.Create("Root")))).Result,  Is.EqualTo(CommandResult.Success));
                Assert.That(api.TryGetUserGroup(HTTPExtAPI.rootGroupId, out var root),  Is.True);

                foreach (var name in new[] { "rita", "ruth" })
                    Assert.That((await api.AddUserToUserGroup((User) UserOf(api, User_Id.Parse(name)), User2UserGroupEdgeLabel.IsMember, (UserGroup) root!)).IsSuccess,  Is.True);

                using (Assert.EnterMultipleScope())
                {

                    Assert.That((await rita.Call(HttpMethod.Delete, "accounts/users/rita")).Status,  Is.EqualTo(HttpStatusCode.OK),                rita.LastBody);
                    Assert.That((await ruth.Call(HttpMethod.Delete, "accounts/users/ruth")).Status,  Is.EqualTo(HttpStatusCode.FailedDependency),  ruth.LastBody);

                    Assert.That(ruth.LastBody,                                                       Does.Contain("root group"));
                    Assert.That((await ruth.Call(HttpMethod.Get,    "accounts/users/ruth")).Status,  Is.EqualTo(HttpStatusCode.OK),                "refused, and signed out all the same");

                }

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region Disabling_An_Account_Closes_Every_Door()

        /// <summary>
        /// A disabled account cannot sign in, cannot go on using the session it
        /// signed in with earlier, cannot come back through HTTP Basic Auth, and
        /// cannot be reached through one of its API keys.
        /// </summary>
        /// <remarks>
        /// Every door is opened first and closed afterwards in the same test,
        /// with the same credentials. A test that only checked the refusals
        /// would pass just as happily if the account had never been able to get
        /// in at all - which is the way a test about being shut out fools you.
        ///
        /// The session is the interesting one. It is minted while the account is
        /// still enabled, so nothing about the cookie changes when the account is
        /// disabled; what changes is that the account behind it no longer counts.
        ///
        /// Four password attempts in total, and the ration is ten a minute -
        /// close enough to be worth saying out loud.
        /// </remarks>
        [Test]
        public async Task Disabling_An_Account_Closes_Every_Door()
        {

            var (server, api, client, directory) = await StartAsync();

            try
            {

                #region An account that can use all four doors

                var created = await api.CreateUserIfNotExists(
                                        User_Id.Parse("ivan"),
                                        I18NString.Create("Ivan"),
                                        SimpleEMailAddress.Parse("ivan@example.test"),
                                        Password:                  "Correct-Horse-4",
                                        IsAuthenticated:           true,
                                        // HTTP Basic Auth insists on one.
                                        AcceptedEULA:              DateTimeOffset.UtcNow.AddDays(-1),
                                        SkipNewUserEMail:          true,
                                        SkipNewUserNotifications:  true,
                                        SkipDefaultNotifications:  true
                                    );

                Assert.That(created,              Is.Not.Null);
                Assert.That(created!.IsDisabled,  Is.False);

                var keyId = APIKey_Id.Parse("ivans-only-key-0123456789abcdef");

                Assert.That((await api.AddAPIKey(new APIKey(keyId, User_Id.Parse("ivan")).AsKept())).Result,  Is.EqualTo(CommandResult.Success));

                async Task<HttpStatusCode> WithBasicAuth()
                {

                    using var request = new HttpRequestMessage(HttpMethod.Get, "accounts/auth/me");

                    request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue(
                                                        "Basic",
                                                        Convert.ToBase64String(Encoding.UTF8.GetBytes("ivan:Correct-Horse-4"))
                                                    );

                    using var response = await client.SendAsync(request);

                    return response.StatusCode;

                }

                async Task<HttpStatusCode> WithAPIKey()
                {

                    using var request = new HttpRequestMessage(HttpMethod.Get, "accounts/auth/me");

                    request.Headers.Add("API-Key", keyId.ToString());

                    using var response = await client.SendAsync(request);

                    return response.StatusCode;

                }

                #endregion

                #region All four are open

                var browser         = new Browser(client);
                var (status, json)  = await browser.Call(HttpMethod.Post, "accounts/auth/login",
                                                         new { login = "ivan", password = "Correct-Horse-4" });

                Assert.Multiple(() =>
                {
                    Assert.That(status,              Is.EqualTo(HttpStatusCode.OK),  browser.LastBody);
                    Assert.That(browser.HasSession,  Is.True);
                });

                Assert.That((await browser.Call(HttpMethod.Get, "accounts/auth/me")).Status,  Is.EqualTo(HttpStatusCode.OK),  "the session");
                Assert.That(await WithBasicAuth(),                                            Is.EqualTo(HttpStatusCode.OK),  "HTTP Basic Auth");
                Assert.That(await WithAPIKey(),                                               Is.EqualTo(HttpStatusCode.OK),  "the API key");

                #endregion

                #region Disable it, and all four are shut

                Assert.That(api.TryGetUser(User_Id.Parse("ivan"), out var ivan),  Is.True);

                var disabled = await api.UpdateUser(
                                         ivan!,
                                         builder => builder.IsDisabled = true,
                                         SkipUserUpdatedNotifications:  true
                                     );

                Assert.That(disabled.Result,  Is.EqualTo(CommandResult.Success),  disabled.Description.FirstText());

                // The same cookie jar, holding the same session as a moment ago.
                // Gathered, so that neutralising the check reports all three doors
                // at once rather than stopping at whichever one is asked first.
                var session  = (await browser.Call(HttpMethod.Get, "accounts/auth/me")).Status;
                var basic    = await WithBasicAuth();
                var apiKey   = await WithAPIKey();

                // And it cannot sign in again to get a fresh session. Forbidden
                // rather than Unauthorized: the password was right, the account
                // is not.
                var again = new Browser(client);

                (status, json) = await again.Call(HttpMethod.Post, "accounts/auth/login",
                                                  new { login = "ivan", password = "Correct-Horse-4" });

                // Every door reported together. Asserting them one after another
                // would stop at whichever is asked first, and a check that only
                // ever proves one door is a check that lets the others rot.
                Assert.Multiple(() =>
                {
                    Assert.That(session,                                           Is.EqualTo(HttpStatusCode.Unauthorized),  "the session it already had");
                    Assert.That(basic,                                             Is.EqualTo(HttpStatusCode.Unauthorized),  "HTTP Basic Auth");
                    Assert.That(apiKey,                                            Is.EqualTo(HttpStatusCode.Unauthorized),  "the API key");
                    Assert.That(status,                                            Is.EqualTo(HttpStatusCode.Forbidden),     "signing in again: " + again.LastBody);
                    Assert.That(again.HasSession,                                  Is.False,                                 "and no session was handed out");
                    Assert.That(api.Sessions.CountForUser(User_Id.Parse("ivan")),  Is.EqualTo(1),                            "still only the one it had before");
                });

                #endregion

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region Disabling_The_Last_Of_The_Root_Group_Answers_409()

        /// <summary>
        /// As for the last administrator of an organization, see
        /// Disabling_The_Last_Administrator_Answers_409().
        /// </summary>
        [Test]
        public async Task Disabling_The_Last_Of_The_Root_Group_Answers_409()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                var browser = new Browser(client);

                Assert.That((await SignUp(browser,             "alice")).Status,  Is.EqualTo(HttpStatusCode.Created));
                Assert.That((await SignUp(new Browser(client), "bernd")).Status,  Is.EqualTo(HttpStatusCode.Created));

                // Two administrators, so that the organization is not what it is refused for.
                var acme = new Organization(Organization_Id.Parse("acme"), I18NString.Create("ACME"));

                Assert.That((await api.AddOrganization(acme)).Result,  Is.EqualTo(CommandResult.Success));

                foreach (var name in new[] { "alice", "bernd" })
                    Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse(name)), User2OrganizationEdgeLabel.IsAdmin, acme)).IsSuccess,  Is.True);

                Assert.That((await api.AddUserGroup(new UserGroup(HTTPExtAPI.rootGroupId, I18NString.Create("Root")))).Result,  Is.EqualTo(CommandResult.Success));
                Assert.That(api.TryGetUserGroup(HTTPExtAPI.rootGroupId, out var root),  Is.True);
                Assert.That((await api.AddUserToUserGroup((User) UserOf(api, User_Id.Parse("alice")), User2UserGroupEdgeLabel.IsMember, (UserGroup) root!)).IsSuccess,  Is.True);

                var body = new JObject(
                               new JProperty("@id",         "alice"),
                               new JProperty("@context",    "https://opendata.social/contexts/UsersAPI/user"),
                               new JProperty("name",        new JObject(new JProperty("en", "alice"))),
                               new JProperty("email",       "alice@example.test"),
                               new JProperty("isDisabled",  true)
                           );

                var (status, json) = await browser.Call(new HttpMethod("SET"), "accounts/users/alice", body);

                using (Assert.EnterMultipleScope())
                {
                    Assert.That(status,                                                          Is.EqualTo(HttpStatusCode.Conflict),  browser.LastBody);
                    Assert.That(json?["description"]?.ToString(),                                Does.Contain("root group"));
                    Assert.That(UserOf(api, User_Id.Parse("alice")).IsDisabled,                  Is.False);
                    Assert.That((await browser.Call(HttpMethod.Get, "accounts/auth/me")).Status, Is.EqualTo(HttpStatusCode.OK));
                }

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

        #region Disabling_The_Last_Administrator_Answers_409()

        /// <summary>
        /// Over HTTP, the refusal to leave an organization without an enabled
        /// administrator is a conflict rather than a bad request.
        /// </summary>
        /// <remarks>
        /// The distinction is worth a test because the two are easy to confuse
        /// and only one of them is honest: 400 tells a client that it sent
        /// something wrong and should fix its request, which invites it to try
        /// again with a tidier body forever. Nothing about this body is wrong.
        /// The API will not go to the state it asks for, and that is 409.
        ///
        /// The refusal also names the organization, because "no" without a
        /// reason is the kind of answer somebody debugs for an hour.
        /// </remarks>
        [Test]
        public async Task Disabling_The_Last_Administrator_Answers_409()
        {

            var (server, api, client, directory) = await StartAsync(WithTemplates: true);

            try
            {

                var browser = new Browser(client);

                Assert.That((await SignUp(browser, "alice")).Status,  Is.EqualTo(HttpStatusCode.Created));

                var acme = new Organization(Organization_Id.Parse("acme"), I18NString.Create("ACME"));

                Assert.That((await api.AddOrganization(acme)).Result,                                                                     Is.EqualTo(CommandResult.Success));
                Assert.That((await api.AddUserToOrganization(UserOf(api, User_Id.Parse("alice")), User2OrganizationEdgeLabel.IsAdmin, acme)).IsSuccess,   Is.True);

                var body = new JObject(
                               new JProperty("@id",         "alice"),
                               new JProperty("@context",    "https://opendata.social/contexts/UsersAPI/user"),
                               new JProperty("name",        new JObject(new JProperty("en", "alice"))),
                               new JProperty("email",       "alice@example.test"),
                               new JProperty("isDisabled",  true)
                           );

                var (status, json) = await browser.Call(new HttpMethod("SET"), "accounts/users/alice", body);

                Assert.Multiple(() =>
                {
                    Assert.That(status,                                Is.EqualTo(HttpStatusCode.Conflict),  browser.LastBody);
                    Assert.That(json?["description"]?.ToString(),      Does.Contain("acme"),                 "the refusal names the organization");
                });

                // Nothing was written, and the account carries on as before.
                var stillSignedIn = (await browser.Call(HttpMethod.Get, "accounts/auth/me")).Status;

                Assert.Multiple(() =>
                {
                    Assert.That(UserOf(api, User_Id.Parse("alice")).IsDisabled,  Is.False);
                    Assert.That(stillSignedIn,                    Is.EqualTo(HttpStatusCode.OK));
                });

            }
            finally
            {
                await StopAsync(server, client, directory);
            }

        }

        #endregion

    }

}
