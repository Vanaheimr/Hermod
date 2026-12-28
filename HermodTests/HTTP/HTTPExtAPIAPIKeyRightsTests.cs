/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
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
using System.Net.Http.Headers;
using System.Text;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP
{

    /// <summary>
    /// An API key does what its access rights say, and no more: one for reading
    /// only reads, one for reading and writing adds no further keys, and only
    /// the third adds those as well.
    /// </summary>
    /// <remarks>
    /// The access rights were kept and shown, but nobody asked them: every key
    /// did what its user may do, the deletion of the account included.
    ///
    /// With the authentication pipeline and without it, as each had a way of its
    /// own to look up an API key.
    /// </remarks>
    [TestFixture(false)]
    [TestFixture(true)]
    public class HTTPExtAPIAPIKeyRightsTests(Boolean WithPipeline)
    {

        #region Data

        private const String Password   = "Correct-Horse-1";
        private const String UnknownKey = "nobodys-key-0123456789abcdef";

        private static readonly HttpMethod  Set  = new ("SET");
        private static readonly HttpMethod  Add  = new ("ADD");

        private String       directory  = "";
        private HTTPServer?  server;
        private HTTPExtAPI?  api;
        private HttpClient?  client;

        #endregion

        #region SetUp / TearDown

        [SetUp]
        public async Task SetUp()
        {

            directory  = Path.Combine(Path.GetTempPath(), $"hermod-keyrights-{Guid.NewGuid():N}") + Path.DirectorySeparatorChar;
            server     = await HTTPServer.StartNew();

            api        = new HTTPExtAPI(
                             server,
                             RootPath:              HTTPPath.Parse("/accounts"),
                             DisableNotifications:  true,
                             LoggingPath:           directory,
                             MinUserIdLength:       3,
                             MinUserNameLength:     1,
                             HTTPCookiePath:        "/",
                             UseSecureCookies:      false
                         );

            await api.LoadDatabase();

            if (WithPipeline)
                api.AddHTTPAuthPipeline();

            client     = new HttpClient(new HttpClientHandler { UseCookies = false }) {
                             BaseAddress = new Uri($"http://127.0.0.1:{server.TCPPort}/")
                         };

        }

        [TearDown]
        public async Task TearDown()
        {

            client?.Dispose();

            if (server is not null)
                await server.DisposeAsync();

            if (Directory.Exists(directory))
                Directory.Delete(directory, recursive: true);

        }

        #endregion


        #region (private) NewUser(UserId)

        private async Task NewUser(String UserId)
        {

            var user = await api!.CreateUserIfNotExists(
                                 User_Id.Parse(UserId),
                                 I18NString.Create(UserId),
                                 SimpleEMailAddress.Parse($"{UserId}@example.test"),
                                 Password:                  Password,
                                 IsAuthenticated:           true,
                                 AcceptedEULA:              DateTimeOffset.UtcNow.AddDays(-1),
                                 SkipNewUserEMail:          true,
                                 SkipNewUserNotifications:  true,
                                 SkipDefaultNotifications:  true
                             );

            Assert.That(user,  Is.Not.Null);

        }

        #endregion

        #region (private) NewKey (UserId, AccessRights, IsDisabled = false)

        /// <summary>
        /// A key of the given user, and the text a client sends for it.
        /// </summary>
        private async Task<String> NewKey(String         UserId,
                                          APIKeyRights?  AccessRights,
                                          Boolean        IsDisabled   = false)
        {

            var key    = $"{UserId}-{AccessRights?.ToString() ?? "default"}-{IsDisabled}-0123456789abcdef";
            var id     = APIKey_Id.  Parse(key);
            var owner  = User_Id.    Parse(UserId);

            var added  = await api!.AddAPIKey((AccessRights.HasValue
                                                   ? new APIKey(id, owner, AccessRights: AccessRights.Value, IsDisabled: IsDisabled)
                                                   : new APIKey(id, owner,                                   IsDisabled: IsDisabled)).AsKept());

            Assert.That(added.Result,  Is.EqualTo(CommandResult.Success),  added.Description.FirstText());

            return key;

        }

        #endregion

        #region (private) Send   (Method, Path, Key, Body = null, Cookie = null)

        private async Task<(HttpStatusCode Status, String Body, String? Cookie)> Send(HttpMethod  Method,
                                                                                      String      Path,
                                                                                      String?     Key,
                                                                                      JToken?     Body     = null,
                                                                                      String?     Cookie   = null)
        {

            using var request = new HttpRequestMessage(Method, $"accounts/{Path}");

            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            if (Key is not null)
                request.Headers.Add("API-Key", Key);

            if (Cookie is not null)
                request.Headers.Add("Cookie", Cookie);

            if (Body is not null)
                request.Content = new StringContent(Body.ToString(), Encoding.UTF8, "application/json");

            using var response = await client!.SendAsync(request);

            return (response.StatusCode,
                    await response.Content.ReadAsStringAsync(),
                    response.Headers.TryGetValues("Set-Cookie", out var cookies)
                        ? String.Join("; ", cookies.Select(cookie => cookie.Split(';')[0]))
                        : null);

        }

        #endregion

        #region (private) Expect (Status, Method, Path, Key, Body = null, Cookie = null)

        private async Task Expect(HttpStatusCode  Status,
                                  HttpMethod      Method,
                                  String          Path,
                                  String?         Key,
                                  JToken?         Body     = null,
                                  String?         Cookie   = null)
        {

            var answer = await Send(Method, Path, Key, Body, Cookie);

            Assert.That(answer.Status,  Is.EqualTo(Status),  $"{Method} {Path} with '{Key}': {answer.Body}");

        }

        /// <summary>
        /// Refused for the access rights of the key, and told so.
        /// </summary>
        private async Task ExpectNoRight(HttpMethod  Method,
                                         String      Path,
                                         String      Key,
                                         JToken?     Body   = null)
        {

            var answer = await Send(Method, Path, Key, Body);

            Assert.That(answer.Status,  Is.EqualTo(HttpStatusCode.Forbidden),  $"{Method} {Path} with '{Key}': {answer.Body}");
            Assert.That(answer.Body,    Does.Contain("access rights"),         $"{Method} {Path} with '{Key}'");

        }

        #endregion

        #region (private) AnotherKey(UserId, Name)

        private static JObject AnotherKey(String UserId, String Name)

            => JObject.Parse(new APIKey(
                                 APIKey_Id.Parse($"{Name}-another-key-0123456789abcdef"),
                                 User_Id.  Parse(UserId),
                                 AccessRights: APIKeyRights.ReadWriteNew
                             ).ToJSON().ToString());

        #endregion


        #region A_Key_For_Reading_Only_Reads()

        /// <summary>
        /// Which is what a key is that was made without saying.
        /// </summary>
        [Test]
        public async Task A_Key_For_Reading_Only_Reads()
        {

            await NewUser("alice");

            var other = await NewKey("alice", APIKeyRights.ReadWrite);

            using (Assert.EnterMultipleScope())
            {
                foreach (var key in new[] {
                                        await NewKey("alice", APIKeyRights.ReadOnly),
                                        await NewKey("alice", null)
                                    })
                {

                    await Expect(HttpStatusCode.OK,  HttpMethod.Get,     "auth/me",              key);
                    await Expect(HttpStatusCode.OK,  HttpMethod.Get,     "users/alice",          key);
                    await Expect(HttpStatusCode.OK,  HttpMethod.Get,     "users/alice/APIKeys",  key);

                    await ExpectNoRight(HttpMethod.Put,     "auth/me",                 key,  new JObject(new JProperty("displayName", "Mallory")));
                    await ExpectNoRight(Set,                "users/alice/password",    key,  new JObject(new JProperty("currentPassword", Password), new JProperty("newPassword", "Staple-Battery-2")));
                    await ExpectNoRight(Add,                "users/alice/APIKeys",     key,  AnotherKey("alice", "readers"));
                    await ExpectNoRight(Set,                $"users/alice/APIKeys/{APIKey_Id.Of(APIKey_Id.Parse(other))}",  key,  new JObject(new JProperty("isDisabled", true)));
                    await ExpectNoRight(HttpMethod.Delete,  $"users/alice/APIKeys/{APIKey_Id.Of(APIKey_Id.Parse(other))}",  key);
                    await ExpectNoRight(HttpMethod.Delete,  "users/alice/notifications",  key,  new JArray());
                    await ExpectNoRight(Add,                "users",                   key,  new JArray());
                    await ExpectNoRight(HttpMethod.Delete,  "users/alice",             key);

                }

                Assert.That(api!.VerifyPassword(User_Id.Parse("alice"), Password),        Is.True,           "the password was changed");
                Assert.That(api.GetAPIKeysForUser(api.GetUser(User_Id.Parse("alice"))!).Count(),  Is.EqualTo(3),    "a key was added or deleted");
                Assert.That(api.TryGetUser(User_Id.Parse("alice"), out var alice),        Is.True,           "the account was deleted");
                Assert.That(alice?.Name.FirstText(),                                      Is.EqualTo("alice"));

            }

        }

        #endregion

        #region A_Key_For_Writing_Adds_No_Keys()

        [Test]
        public async Task A_Key_For_Writing_Adds_No_Keys()
        {

            await NewUser("alice");

            var key    = await NewKey("alice", APIKeyRights.ReadWrite);
            var other  = await NewKey("alice", APIKeyRights.ReadOnly);

            using (Assert.EnterMultipleScope())
            {

                await Expect(HttpStatusCode.OK,  HttpMethod.Get,  "users/alice",  key);
                await Expect(HttpStatusCode.OK,  HttpMethod.Put,  "auth/me",      key,  new JObject(new JProperty("displayName", "Alice A.")));
                await Expect(HttpStatusCode.OK,  Set,             $"users/alice/APIKeys/{APIKey_Id.Of(APIKey_Id.Parse(other))}",  key,  new JObject(new JProperty("isDisabled", true)));

                await ExpectNoRight(Add,         "users/alice/APIKeys",  key,  AnotherKey("alice", "writers"));

                Assert.That(api!.GetAPIKeysForUser(api.GetUser(User_Id.Parse("alice"))!).Count(),  Is.EqualTo(2),  "a key was added");

                await Expect(HttpStatusCode.OK,  HttpMethod.Delete,  "users/alice",  key);

                Assert.That(api.TryGetUser(User_Id.Parse("alice"), out _),  Is.False);

            }

        }

        #endregion

        #region A_Key_For_New_Keys_Adds_Them()

        [Test]
        public async Task A_Key_For_New_Keys_Adds_Them()
        {

            await NewUser("alice");

            var key = await NewKey("alice", APIKeyRights.ReadWriteNew);

            using (Assert.EnterMultipleScope())
            {

                await Expect(HttpStatusCode.OK,  HttpMethod.Get,     "users/alice",          key);
                await Expect(HttpStatusCode.OK,  Add,                "users/alice/APIKeys",  key,  AnotherKey("alice", "new"));
                await Expect(HttpStatusCode.OK,  HttpMethod.Get,     "users/alice",          "new-another-key-0123456789abcdef");
                await Expect(HttpStatusCode.OK,  HttpMethod.Delete,  "users/alice",          key);

            }

        }

        #endregion

        #region A_Session_Is_Not_Held_To_The_Key_Next_To_It()

        /// <summary>
        /// Whoever is signed in by a session may do what they may do, whatever
        /// key the request carries as well.
        /// </summary>
        [Test]
        public async Task A_Session_Is_Not_Held_To_The_Key_Next_To_It()
        {

            await NewUser("alice");

            var key     = await NewKey("alice", APIKeyRights.ReadOnly);
            var signIn  = await Send(HttpMethod.Post, "auth/login", null, new JObject(new JProperty("login", "alice"), new JProperty("password", Password)));

            Assert.That(signIn.Status,  Is.EqualTo(HttpStatusCode.OK),  signIn.Body);
            Assert.That(signIn.Cookie,  Is.Not.Null);

            using (Assert.EnterMultipleScope())
            {
                await Expect(HttpStatusCode.OK,  HttpMethod.Put,     "auth/me",              key,   new JObject(new JProperty("displayName", "Alice A.")),  signIn.Cookie);
                await Expect(HttpStatusCode.OK,  Add,                "users/alice/APIKeys",  key,   AnotherKey("alice", "with"),                            signIn.Cookie);
                await Expect(HttpStatusCode.OK,  Add,                "users/alice/APIKeys",  null,  AnotherKey("alice", "without"),                         signIn.Cookie);
            }

        }

        #endregion

        #region A_Key_That_Is_None_Is_Still_Told_To_Sign_In()

        /// <summary>
        /// 403 is for a key there is: one there is not, a disabled one, and that
        /// of a disabled account are nobody, and 401 as before.
        /// </summary>
        [Test]
        public async Task A_Key_That_Is_None_Is_Still_Told_To_Sign_In()
        {

            await NewUser("alice");
            await NewUser("bob");

            var disabled  = await NewKey("alice", APIKeyRights.ReadOnly, IsDisabled: true);
            var bobs      = await NewKey("bob",   APIKeyRights.ReadOnly);

            Assert.That((await api!.UpdateUser(api.GetUser(User_Id.Parse("bob"))!,
                                               builder => builder.IsDisabled = true,
                                               SkipUserUpdatedNotifications: true)).Result,
                        Is.EqualTo(CommandResult.Success));

            using (Assert.EnterMultipleScope())
            {
                foreach (var key in new[] { null, UnknownKey, disabled, bobs })
                {
                    await Expect(HttpStatusCode.Unauthorized,  HttpMethod.Get,     "users/alice",  key);
                    await Expect(HttpStatusCode.Unauthorized,  HttpMethod.Delete,  "users/alice",  key);
                    await Expect(HttpStatusCode.Unauthorized,  HttpMethod.Put,     "auth/me",      key,  new JObject(new JProperty("displayName", "Mallory")));
                }
            }

        }

        #endregion

        #region The_Administrative_Routes_Ask_The_Key_As_Well()

        [Test]
        public async Task The_Administrative_Routes_Ask_The_Key_As_Well()
        {

            await NewUser("ruth");

            Assert.That((await api!.AddUserGroup(new UserGroup(HTTPExtAPI.rootGroupId, I18NString.Create("Root")))).Result,  Is.EqualTo(CommandResult.Success));
            Assert.That(api.TryGetUserGroup(HTTPExtAPI.rootGroupId, out var root),  Is.True);
            Assert.That((await api.AddUserToUserGroup((User) api.GetUser(User_Id.Parse("ruth"))!, User2UserGroupEdgeLabel.IsMember, (UserGroup) root!)).IsSuccess,  Is.True);

            var reading  = await NewKey("ruth", APIKeyRights.ReadOnly);
            var writing  = await NewKey("ruth", APIKeyRights.ReadWrite);
            var body     = new JObject(new JProperty("content", "123"));

            using (Assert.EnterMultipleScope())
            {
                await Expect(HttpStatusCode.OK,         HttpMethod.Get,   "monitoring",  reading);
                await Expect(HttpStatusCode.Forbidden,  HttpMethod.Post,  "monitoring",  reading,  body);
                await Expect(HttpStatusCode.OK,         HttpMethod.Post,  "monitoring",  writing,  body);
            }

        }

        #endregion

        #region Only_The_Safe_Methods_Are_For_Reading()

        [Test]
        public void Only_The_Safe_Methods_Are_For_Reading()
        {
            using (Assert.EnterMultipleScope())
            {

                foreach (var method in new[] { HTTPMethod.GET, HTTPMethod.HEAD, HTTPMethod.OPTIONS, HTTPMethod.EXISTS, HTTPMethod.COUNT })
                    Assert.That(APIKeyRights.ReadOnly.Allows(method),  Is.True,   method.ToString());

                foreach (var method in new[] { HTTPMethod.POST, HTTPMethod.PUT, HTTPMethod.PATCH, HTTPMethod.DELETE, HTTPMethod.ADD, HTTPMethod.SET, HTTPMethod.CREATE })
                {
                    Assert.That(APIKeyRights.ReadOnly.    Allows(method),  Is.False,  method.ToString());
                    Assert.That(APIKeyRights.ReadWrite.   Allows(method),  Is.True,   method.ToString());
                    Assert.That(APIKeyRights.ReadWriteNew.Allows(method),  Is.True,   method.ToString());
                }

                // One nobody has said anything about is not taken to be harmless.
                Assert.That(APIKeyRights.ReadOnly.Allows(HTTPMethod.Parse("FROBNICATE")),  Is.False);

            }
        }

        #endregion

    }

}
