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

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP
{

    /// <summary>
    /// A deleted user takes its password and its memberships with it: an
    /// account created again under the same id starts with neither - before a
    /// restart and after it, whichever comes first.
    /// </summary>
    /// <remarks>
    /// Both stayed behind. The password is kept by login, so the old one
    /// signed the new account in, and the single-user ChangePassword would not
    /// give it another without knowing the old one. And a group finds its
    /// members by their id, so the new account was at once in every group the
    /// old one had been in - an administrators group, say. Found by the energy
    /// meter, which worked around both.
    /// </remarks>
    [TestFixture]
    public class HTTPExtAPIDeleteUserTests
    {

        #region Data

        private const String OldPassword  = "Correct-Horse-1";
        private const String NewPassword  = "Staple-Battery-2";

        private String directory = "";

        /// <summary>
        /// The servers this test made. Dropped without being disposed of,
        /// each kept its timers running for the rest of the test run.
        /// </summary>
        private readonly List<HTTPServer> servers = [];

        #endregion

        #region SetUp / TearDown

        [SetUp]
        public void SetUp()
        {
            directory = Path.Combine(Path.GetTempPath(), $"hermod-deleted-{Guid.NewGuid():N}") + Path.DirectorySeparatorChar;
        }

        [TearDown]
        public async Task TearDown()
        {

            foreach (var server in servers)
                await server.DisposeAsync();

            servers.Clear();

            if (Directory.Exists(directory))
                Directory.Delete(directory, recursive: true);

        }

        #endregion


        #region The_Old_Password_Does_Not_Sign_In_The_Account_Made_Again()

        [Test]
        public async Task The_Old_Password_Does_Not_Sign_In_The_Account_Made_Again()
        {

            var api    = await StartAPI();
            var alice  = await NewUser(api, User_Id.Parse("alice"), OldPassword);

            Assert.That(api.VerifyPassword(alice.Id, OldPassword), Is.True);

            await Delete(api, alice);

            var again  = await NewUser(api, User_Id.Parse("alice"));

            Assert.That(api.VerifyPassword(again.Id, OldPassword), Is.False, "the deleted account's password signs the new one in");

            // The single-user overload, which wants the current password when
            // there is one - and there must not be one.
            var changed = await api.ChangePassword(again, NewPassword);

            Assert.Multiple(() => {
                Assert.That(changed.Result,                               Is.EqualTo(CommandResult.Success),  changed.Description.FirstText());
                Assert.That(api.VerifyPassword(again.Id, NewPassword),    Is.True);
                Assert.That(api.VerifyPassword(again.Id, OldPassword),    Is.False);
            });

            Assert.That(CommandsIn(HTTPExtAPI.DefaultPasswordFile),
                        Is.EqualTo(new[] { "addPassword", "removePassword", "addPassword" }),
                        "the password file says what happened, in order");

            var restarted = await StartAPI();

            Assert.Multiple(() => {
                Assert.That(restarted.VerifyPassword(again.Id, OldPassword),  Is.False,  "the next start gave the old password back");
                Assert.That(restarted.VerifyPassword(again.Id, NewPassword),  Is.True,   "the next start lost the new one");
            });

        }

        #endregion

        #region The_Old_Password_Does_Not_Come_Back_With_A_Restart()

        /// <summary>
        /// Deleted, restarted, and only then created again: what the replay
        /// makes of the password file is all there is.
        /// </summary>
        [Test]
        public async Task The_Old_Password_Does_Not_Come_Back_With_A_Restart()
        {

            var api    = await StartAPI();
            var alice  = await NewUser(api, User_Id.Parse("alice"), OldPassword);

            await Delete(api, alice);

            var restarted  = await StartAPI();

            Assert.That(restarted.TryGetUser(alice.Id, out _), Is.False, "the deleted account came back");

            var again      = await NewUser(restarted, User_Id.Parse("alice"));

            Assert.That(restarted.VerifyPassword(again.Id, OldPassword), Is.False, "the next start gave the old password back");

            var changed    = await restarted.ChangePassword(again, NewPassword);

            Assert.Multiple(() => {
                Assert.That(changed.Result,                                   Is.EqualTo(CommandResult.Success),  changed.Description.FirstText());
                Assert.That(restarted.VerifyPassword(again.Id, NewPassword),  Is.True);
            });

            var once_more  = await StartAPI();

            Assert.Multiple(() => {
                Assert.That(once_more.VerifyPassword(again.Id, OldPassword),  Is.False);
                Assert.That(once_more.VerifyPassword(again.Id, NewPassword),  Is.True);
            });

        }

        #endregion

        #region The_Account_Made_Again_With_A_Password_Has_That_One()

        /// <summary>
        /// Created again with a password of its own, as CreateUser does it: the
        /// new password takes, and the replay does not refuse it for the login
        /// having had one before.
        /// </summary>
        [Test]
        public async Task The_Account_Made_Again_With_A_Password_Has_That_One()
        {

            var api    = await StartAPI();
            var alice  = await NewUser(api, User_Id.Parse("alice"), OldPassword);

            await Delete(api, alice);

            var again  = await NewUser(api, User_Id.Parse("alice"), NewPassword);

            Assert.Multiple(() => {
                Assert.That(api.VerifyPassword(again.Id, NewPassword),  Is.True,   "the new account's own password did not take");
                Assert.That(api.VerifyPassword(again.Id, OldPassword),  Is.False,  "the deleted account's password signs the new one in");
            });

            var restarted = await StartAPI();

            Assert.Multiple(() => {
                Assert.That(restarted.VerifyPassword(again.Id, NewPassword),  Is.True);
                Assert.That(restarted.VerifyPassword(again.Id, OldPassword),  Is.False);
            });

        }

        #endregion


        #region The_Account_Made_Again_Is_In_None_Of_The_Old_Ones_Groups()

        [Test]
        public async Task The_Account_Made_Again_Is_In_None_Of_The_Old_Ones_Groups()
        {

            var api     = await StartAPI();
            var admins  = await NewGroup(api, "admins");
            var viewer  = await NewGroup(api, "viewer");
            var alice   = await NewUser (api, User_Id.Parse("alice"), OldPassword);
            var bob     = await NewUser (api, User_Id.Parse("bob"));

            Assert.That((await api.AddUserToUserGroup(alice, User2UserGroupEdgeLabel.IsAdmin,  admins)).IsSuccess,  Is.True);
            Assert.That((await api.AddUserToUserGroup(alice, User2UserGroupEdgeLabel.IsMember, viewer)).IsSuccess,  Is.True);
            Assert.That((await api.AddUserToUserGroup(bob,   User2UserGroupEdgeLabel.IsAdmin,  admins)).IsSuccess,  Is.True);

            await Delete(api, alice);

            Assert.Multiple(() => {
                Assert.That(admins.Edges(alice),              Is.Empty,  "the group still holds the deleted account");
                Assert.That(alice.User2Group_OutEdges,        Is.Empty,  "the deleted account still holds its groups");
                Assert.That(api.IsMember(bob, admins.Id),     Is.True,   "and nobody else goes with it");
            });

            var again = await NewUser(api, User_Id.Parse("alice"));

            Assert.Multiple(() => {
                Assert.That(api.IsMember(again, admins.Id),   Is.False,  "the new account is an administrator at once");
                Assert.That(api.IsMember(again, viewer.Id),   Is.False);
                Assert.That(viewer.Edges(again),              Is.Empty);
            });

            // A line for each membership, and before the deletion's own: the
            // replay has to find the user to take it out of anything.
            var commands = CommandsIn(HTTPExtAPI.DefaultHTTPExtAPI_DatabaseFileName).ToList();

            Assert.Multiple(() => {
                Assert.That(commands.Count(command => command == "removeUserFromUserGroup"),  Is.EqualTo(2));
                Assert.That(commands.LastIndexOf("removeUserFromUserGroup"),                  Is.LessThan(commands.IndexOf("deleteUser")));
            });

            // Given a group of its own, it is in that one and in no other.
            Assert.That((await api.AddUserToUserGroup(again, User2UserGroupEdgeLabel.IsMember, viewer)).IsSuccess,  Is.True);

            var restarted = await StartAPI();

            Assert.Multiple(() => {
                Assert.That(restarted.IsMember(UserOf(restarted, User_Id.Parse("alice")), admins.Id),  Is.False,  "the next start made the new account an administrator");
                Assert.That(restarted.IsMember(UserOf(restarted, User_Id.Parse("alice")), viewer.Id),  Is.True,   "the next start lost the group it was given");
                Assert.That(restarted.IsMember(UserOf(restarted, User_Id.Parse("bob")),   admins.Id),  Is.True);
            });

        }

        #endregion

        #region The_Account_Made_Again_After_A_Restart_Is_In_None_Either()

        /// <summary>
        /// Deleted, restarted, and only then created again: the groups as the
        /// replay leaves them.
        /// </summary>
        [Test]
        public async Task The_Account_Made_Again_After_A_Restart_Is_In_None_Either()
        {

            var api     = await StartAPI();
            var admins  = await NewGroup(api, "admins");
            var alice   = await NewUser (api, User_Id.Parse("alice"), OldPassword);

            await api.AddUserToUserGroup(alice, User2UserGroupEdgeLabel.IsAdmin, admins);

            await Delete(api, alice);

            var restarted  = await StartAPI();
            var again      = await NewUser(restarted, User_Id.Parse("alice"));

            Assert.That(restarted.IsMember(again, admins.Id), Is.False, "the next start gave the new account the old one's groups");

            var once_more  = await StartAPI();

            Assert.That(once_more.IsMember(UserOf(once_more, User_Id.Parse("alice")), admins.Id), Is.False);

        }

        #endregion

        #region A_Database_From_Before_This_Hands_On_No_Groups_Either()

        /// <summary>
        /// A database written while a deletion still left the memberships
        /// behind has no line taking them away; the replay of the deletion
        /// takes them away itself.
        /// </summary>
        [Test]
        public async Task A_Database_From_Before_This_Hands_On_No_Groups_Either()
        {

            var api     = await StartAPI();
            var admins  = await NewGroup(api, "admins");
            var alice   = await NewUser (api, User_Id.Parse("alice"));

            await api.AddUserToUserGroup(alice, User2UserGroupEdgeLabel.IsAdmin, admins);

            await Delete(api, alice);
            await NewUser(api, User_Id.Parse("alice"));

            // As it would have been written before: without the lines.
            var databaseFile = Path.Combine(directory, "UsersAPI", HTTPExtAPI.DefaultHTTPExtAPI_DatabaseFileName);

            File.WriteAllLines(databaseFile,
                               File.ReadAllLines(databaseFile).
                                    Where(line => !line.StartsWith("{\"removeUserFromUserGroup\"")).
                                    ToArray());

            Assert.That(CommandsIn(HTTPExtAPI.DefaultHTTPExtAPI_DatabaseFileName), Does.Not.Contain("removeUserFromUserGroup"));

            var restarted = await StartAPI();

            Assert.That(restarted.IsMember(UserOf(restarted, User_Id.Parse("alice")), admins.Id), Is.False, "the next start gave the new account the old one's groups");

        }

        #endregion


        #region The_Account_Made_Again_Is_In_None_Of_The_Old_Ones_Organizations()

        /// <summary>
        /// Hermod refuses to delete a user who is still in an organization, and
        /// an API built on it may allow it: then the organizations let go of the
        /// user too.
        /// </summary>
        [Test]
        public async Task The_Account_Made_Again_Is_In_None_Of_The_Old_Ones_Organizations()
        {

            var api    = await StartAPI(MembersMayBeDeleted: true);
            var acme   = await NewOrganization(api, "acme");
            var alice  = await NewUser(api, User_Id.Parse("alice"), OldPassword);
            var bob    = await NewUser(api, User_Id.Parse("bob"));

            Assert.That((await api.AddUserToOrganization(alice, User2OrganizationEdgeLabel.IsAdmin, acme)).IsSuccess,  Is.True);
            Assert.That((await api.AddUserToOrganization(bob,   User2OrganizationEdgeLabel.IsAdmin, acme)).IsSuccess,  Is.True);

            await Delete(api, alice);

            Assert.Multiple(() => {
                Assert.That(acme.User2OrganizationInEdges(alice),                     Is.Empty,  "the organization still holds the deleted account");
                Assert.That(alice.User2Organization_OutEdges,                         Is.Empty,  "the deleted account still holds its organization");
                Assert.That(acme.Admins.Select(admin => admin.Id.ToString()),         Is.EqualTo(new[] { "bob" }));
            });

            Assert.That(CommandsIn(HTTPExtAPI.DefaultHTTPExtAPI_DatabaseFileName).Count(command => command == "removeUserFromOrganization"),  Is.EqualTo(1));

            var again = await NewUser(api, User_Id.Parse("alice"));

            Assert.Multiple(() => {
                Assert.That(acme.User2OrganizationInEdges(again),                     Is.Empty,  "the new account is an administrator of the organization at once");
                Assert.That(again.User2Organization_OutEdges,                         Is.Empty);
            });

            var restarted = await StartAPI(MembersMayBeDeleted: true);

            Assert.That(restarted.TryGetOrganization(acme.Id, out var reloaded), Is.True);

            Assert.Multiple(() => {
                Assert.That(reloaded!.User2OrganizationInEdges(UserOf(restarted, User_Id.Parse("alice"))),  Is.Empty);
                Assert.That(reloaded. Admins.Select(admin => admin.Id.ToString()),           Is.EqualTo(new[] { "bob" }));
            });

        }

        #endregion


        #region The_Last_Of_The_Root_Group_Stays()

        /// <summary>
        /// Somebody in the root group may be deleted as long as somebody else is
        /// left in it. The last one is not: nobody would be let in to the
        /// administrative routes any more, and nobody could change that.
        /// </summary>
        /// <param name="MembersMayBeDeleted">Whether the API overrides canDeleteUser(...), which must not open this as well.</param>
        [TestCase(false)]
        [TestCase(true)]
        public async Task The_Last_Of_The_Root_Group_Stays(Boolean MembersMayBeDeleted)
        {

            var api    = await StartAPI(MembersMayBeDeleted);
            var root   = await NewGroup(api, HTTPExtAPI.rootGroupId.ToString());
            var alice  = await NewUser (api, User_Id.Parse("alice"), OldPassword);
            var bob    = await NewUser (api, User_Id.Parse("bob"));
            var carol  = await NewUser (api, User_Id.Parse("carol"));
            var dave   = await NewUser (api, User_Id.Parse("dave"));

            Assert.That((await api.AddUserToUserGroup(alice, User2UserGroupEdgeLabel.IsAdmin,  root)).IsSuccess,  Is.True);
            Assert.That((await api.AddUserToUserGroup(bob,   User2UserGroupEdgeLabel.IsMember, root)).IsSuccess,  Is.True);
            Assert.That((await api.AddUserToUserGroup(carol, User2UserGroupEdgeLabel.IsGuest,  root)).IsSuccess,  Is.True);

            // Alice is left.
            await Delete(api, bob);

            // Carol is a guest of the group only, and Dave is not in it.
            var refused = await api.DeleteUser(alice, SkipUserDeletedNotifications: true);

            Assert.Multiple(() => {
                Assert.That(refused.Result,                              Is.EqualTo(CommandResult.CanNotBeRemoved));
                Assert.That(refused.Description.FirstText(),             Does.Contain("root"));
                Assert.That(api.TryGetUser(alice.Id, out _),             Is.True);
                Assert.That(api.IsMember(alice, root.Id),                Is.True,  "refused, and out of the group all the same");
                Assert.That(api.VerifyPassword(alice.Id, OldPassword),   Is.True);
            });

            // Those who are not in it are none of its business.
            await Delete(api, carol);

            var restarted  = await StartAPI(MembersMayBeDeleted);

            Assert.That((await restarted.DeleteUser(UserOf(restarted, alice.Id), SkipUserDeletedNotifications: true)).Result,
                        Is.EqualTo(CommandResult.CanNotBeRemoved),
                        "after a restart");

            // With somebody else in it Alice may go, and then that one is the last.
            Assert.That(restarted.TryGetUserGroup(root.Id, out var reloaded),  Is.True);
            Assert.That((await restarted.AddUserToUserGroup(UserOf(restarted, dave.Id), User2UserGroupEdgeLabel.IsAdmin, (UserGroup) reloaded!)).IsSuccess,  Is.True);

            await Delete(restarted, UserOf(restarted, alice.Id));

            Assert.That((await restarted.DeleteUser(UserOf(restarted, dave.Id), SkipUserDeletedNotifications: true)).Result,
                        Is.EqualTo(CommandResult.CanNotBeRemoved));

        }

        #endregion

        #region Of_Two_Of_The_Root_Group_Deleted_At_Once_One_Stays()

        [Test]
        public async Task Of_Two_Of_The_Root_Group_Deleted_At_Once_One_Stays()
        {

            var api    = await StartAPI();
            var root   = await NewGroup(api, HTTPExtAPI.rootGroupId.ToString());
            var alice  = await NewUser (api, User_Id.Parse("alice"));
            var bob    = await NewUser (api, User_Id.Parse("bob"));

            Assert.That((await api.AddUserToUserGroup(alice, User2UserGroupEdgeLabel.IsAdmin, root)).IsSuccess,  Is.True);
            Assert.That((await api.AddUserToUserGroup(bob,   User2UserGroupEdgeLabel.IsAdmin, root)).IsSuccess,  Is.True);

            var results = await Task.WhenAll(
                                    Task.Run(() => api.DeleteUser(alice, SkipUserDeletedNotifications: true)),
                                    Task.Run(() => api.DeleteUser(bob,   SkipUserDeletedNotifications: true))
                                );

            Assert.That(results.Select(result => result.Result),
                        Is.EquivalentTo(new[] { CommandResult.Success, CommandResult.CanNotBeRemoved }));

        }

        #endregion

        #region The_Last_Of_The_Root_Group_Is_Not_Disabled()

        /// <summary>
        /// Disabled is as good as deleted: the last one of the root group stays
        /// enabled, whichever way it is asked for.
        /// </summary>
        [Test]
        public async Task The_Last_Of_The_Root_Group_Is_Not_Disabled()
        {

            var api    = await StartAPI();
            var root   = await NewGroup(api, HTTPExtAPI.rootGroupId.ToString());
            var alice  = await NewUser (api, User_Id.Parse("alice"));
            var bob    = await NewUser (api, User_Id.Parse("bob"));
            var carol  = await NewUser (api, User_Id.Parse("carol"));

            Assert.That((await api.AddUserToUserGroup(alice, User2UserGroupEdgeLabel.IsAdmin,  root)).IsSuccess,  Is.True);
            Assert.That((await api.AddUserToUserGroup(bob,   User2UserGroupEdgeLabel.IsMember, root)).IsSuccess,  Is.True);
            Assert.That((await api.AddUserToUserGroup(carol, User2UserGroupEdgeLabel.IsGuest,  root)).IsSuccess,  Is.True);

            User Disabled(User User)
            {
                var builder = User.ToBuilder();
                builder.IsDisabled = true;
                return builder.ToImmutable;
            }

            // Alice is left, and Carol is a guest of the group only.
            foreach (var user in new[] { bob, carol })
            {

                var allowed = await api.UpdateUser(UserOf(api, user.Id), builder => builder.IsDisabled = true, SkipUserUpdatedNotifications: true);

                Assert.That(allowed.Result,                          Is.EqualTo(CommandResult.Success),  allowed.Description.FirstText());
                Assert.That(UserOf(api, user.Id).IsDisabled,         Is.True);

            }

            var byDelegate     = await api.UpdateUser     (UserOf(api, alice.Id), builder => builder.IsDisabled = true, SkipUserUpdatedNotifications: true);
            var byUser         = await api.UpdateUser     (Disabled(UserOf(api, alice.Id)),                             SkipUserUpdatedNotifications: true);
            var byAddOrUpdate  = await api.AddOrUpdateUser(Disabled(UserOf(api, alice.Id)));

            Assert.Multiple(() => {
                Assert.That(byDelegate.   Result,                    Is.Not.EqualTo(CommandResult.Success),  "UpdateUser(User, UpdateDelegate)");
                Assert.That(byUser.       Result,                    Is.Not.EqualTo(CommandResult.Success),  "UpdateUser(User)");
                Assert.That(byAddOrUpdate.Result,                    Is.Not.EqualTo(CommandResult.Success),  "AddOrUpdateUser(User)");
                Assert.That(byDelegate.   Description.FirstText(),   Does.Contain("root group"));
                Assert.That(byUser.       Description.FirstText(),   Does.Contain("root group"));
                Assert.That(byAddOrUpdate.Description.FirstText(),   Does.Contain("root group"));
                Assert.That(UserOf(api, alice.Id).IsDisabled,        Is.False);
                Assert.That(api.IsMember(alice, root.Id),            Is.True);
            });

            // What else there is to change of it can be changed.
            var renamed = await api.UpdateUser(UserOf(api, alice.Id), builder => builder.Name = I18NString.Create("Alice"), SkipUserUpdatedNotifications: true);

            Assert.That(renamed.Result,  Is.EqualTo(CommandResult.Success),  renamed.Description.FirstText());

        }

        #endregion

        #region Of_Two_Of_The_Root_Group_One_Deleted_And_One_Disabled_At_Once_One_Stays()

        [Test]
        public async Task Of_Two_Of_The_Root_Group_One_Deleted_And_One_Disabled_At_Once_One_Stays()
        {

            var api    = await StartAPI();
            var root   = await NewGroup(api, HTTPExtAPI.rootGroupId.ToString());
            var alice  = await NewUser (api, User_Id.Parse("alice"));
            var bob    = await NewUser (api, User_Id.Parse("bob"));

            Assert.That((await api.AddUserToUserGroup(alice, User2UserGroupEdgeLabel.IsAdmin, root)).IsSuccess,  Is.True);
            Assert.That((await api.AddUserToUserGroup(bob,   User2UserGroupEdgeLabel.IsAdmin, root)).IsSuccess,  Is.True);

            var deleting   = Task.Run(() => api.DeleteUser(alice, SkipUserDeletedNotifications: true));
            var disabling  = Task.Run(() => api.UpdateUser(bob, builder => builder.IsDisabled = true, SkipUserUpdatedNotifications: true));

            await Task.WhenAll(deleting, disabling);

            Assert.That(deleting.Result.Result == CommandResult.Success,
                        Is.Not.EqualTo(disabling.Result.Result == CommandResult.Success),
                        $"deleted: {deleting.Result.Result}, disabled: {disabling.Result.Result}");

        }

        #endregion

        #region A_Disabled_Account_Does_Not_Keep_The_Root_Group()

        /// <summary>
        /// Somebody left in the root group who cannot sign in is nobody left.
        /// </summary>
        [Test]
        public async Task A_Disabled_Account_Does_Not_Keep_The_Root_Group()
        {

            var api    = await StartAPI();
            var root   = await NewGroup(api, HTTPExtAPI.rootGroupId.ToString());
            var alice  = await NewUser (api, User_Id.Parse("alice"));
            var bob    = await NewUser (api, User_Id.Parse("bob"));

            Assert.That((await api.AddUserToUserGroup(alice, User2UserGroupEdgeLabel.IsAdmin, root)).IsSuccess,  Is.True);
            Assert.That((await api.AddUserToUserGroup(bob,   User2UserGroupEdgeLabel.IsAdmin, root)).IsSuccess,  Is.True);

            Assert.That((await api.UpdateUser(bob, user => user.IsDisabled = true, SkipUserUpdatedNotifications: true)).Result,
                        Is.EqualTo(CommandResult.Success));

            Assert.That((await api.DeleteUser(UserOf(api, alice.Id), SkipUserDeletedNotifications: true)).Result,
                        Is.EqualTo(CommandResult.CanNotBeRemoved));

            // The disabled one may go: Alice is left.
            await Delete(api, UserOf(api, bob.Id));

        }

        #endregion


        #region (private) Helpers

        /// <summary>
        /// An API that lets a user who is still in an organization be deleted,
        /// as a subclass may: Hermod's own refuses.
        /// </summary>
        private sealed class MembersMayBeDeletedAPI(HTTPServer  HTTPServer,
                                                    String      LoggingPath)

            : HTTPExtAPI(HTTPServer,
                         RootPath:              HTTPPath.Parse("/accounts"),
                         SkipURLTemplates:      true,
                         DisableNotifications:  true,
                         LoggingPath:           LoggingPath,
                         MinUserIdLength:       3,
                         MinUserGroupIdLength:  3)

        {

            protected internal override I18NString? canDeleteUser(IUser User)
                => null;

        }

        /// <summary>
        /// A headless HTTPExtAPI on this test's directory, with whatever its
        /// database files hold read back - a first start or a restart.
        /// </summary>
        private async Task<HTTPExtAPI> StartAPI(Boolean MembersMayBeDeleted = false)
        {

            var server = new HTTPServer(
                             IPAddress:  IPv4Address.Localhost,
                             TCPPort:    IPPort.Zero,
                             AutoStart:  false
                         );

            servers.Add(server);

            var api    = MembersMayBeDeleted

                             ? new MembersMayBeDeletedAPI(server, directory)

                             : new HTTPExtAPI(
                                   server,
                                   RootPath:              HTTPPath.Parse("/accounts"),
                                   SkipURLTemplates:      true,
                                   DisableNotifications:  true,
                                   LoggingPath:           directory,
                                   MinUserIdLength:       3,
                                   MinUserGroupIdLength:  3
                               );

            await api.LoadDatabase();

            return api;

        }

        private static async Task<User> NewUser(HTTPExtAPI  API,
                                                User_Id     Name,
                                                String?     Password   = null)
        {

            var user = await API.CreateUser(
                                 Name,
                                 I18NString.Create(Name.ToString()),
                                 SimpleEMailAddress.Parse($"{Name}@example.test"),
                                 Password,
                                 SkipDefaultNotifications:  true,
                                 SkipNewUserEMail:          true,
                                 SkipNewUserNotifications:  true
                             );

            Assert.That(user, Is.Not.Null, $"'{Name}' could not be created");

            return UserOf(API, Name);

        }

        private static User UserOf(HTTPExtAPI  API,
                                   User_Id     Name)
        {

            Assert.That(API.TryGetUser(Name, out var user) && user is User, Is.True, $"There is no user '{Name}'.");

            return (User) user!;

        }

        private static async Task Delete(HTTPExtAPI  API,
                                         IUser       User)
        {

            var deleted = await API.DeleteUser(User, SkipUserDeletedNotifications: true);

            Assert.That(deleted.Result, Is.EqualTo(CommandResult.Success), deleted.Description.FirstText());

        }

        private static async Task<UserGroup> NewGroup(HTTPExtAPI  API,
                                                      String      Name)
        {

            var added = await API.AddUserGroup(
                                  new UserGroup(
                                      UserGroup_Id.Parse(Name),
                                      I18NString.Create(Languages.en, Name)
                                  )
                              );

            Assert.That(added.Result, Is.EqualTo(CommandResult.Success), added.Description.FirstText());
            Assert.That(API.TryGetUserGroup(UserGroup_Id.Parse(Name), out var group) && group is UserGroup, Is.True);

            return (UserGroup) group!;

        }

        private static async Task<IOrganization> NewOrganization(HTTPExtAPI  API,
                                                                 String      Name)
        {

            var organization = await API.CreateOrganizationIfNotExists(
                                         Organization_Id.Parse(Name),
                                         I18NString.Create(Name)
                                     );

            Assert.That(organization, Is.Not.Null, $"'{Name}' could not be created");

            return organization!;

        }

        /// <summary>
        /// The commands in the given database file of this test, in the order
        /// they were written.
        /// </summary>
        private IEnumerable<String> CommandsIn(String FileName)

            => File.ReadLines(Path.Combine(directory, "UsersAPI", FileName)).
                    Where (line => line.StartsWith('{')).
                    Select(line => ((JProperty) JObject.Parse(line).First!).Name).
                    ToArray();

        #endregion

    }

}
