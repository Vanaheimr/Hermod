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

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP
{

    /// <summary>
    /// AddOrganization, AddOrganizationIfNotExists and AddOrUpdateOrganization
    /// say that an organization was added below its parent when it is below its
    /// parent, and not before; and they say so when that failed.
    /// </summary>
    /// <remarks>
    /// The link to the parent was made in an async delegate that was handed
    /// over as an Action. Nobody could wait for it: the methods returned, and
    /// let go of their lock on the organizations, while it was still at work;
    /// and what it threw was thrown at the thread pool, which ends the process.
    /// </remarks>
    [TestFixture]
    public class HTTPExtAPIOrganizationLinkTests
    {

        #region Data

        private String directory = "";

        private readonly List<HTTPServer> servers = [];

        #endregion

        #region SetUp / TearDown

        [SetUp]
        public void SetUp()
        {
            directory = Path.Combine(Path.GetTempPath(), $"hermod-organizations-{Guid.NewGuid():N}") + Path.DirectorySeparatorChar;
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


        #region An_Added_Organization_Is_Linked_To_Its_Parent_When_The_Method_Returns(Method)

        /// <summary>
        /// The lock on the database files is held by somebody else when the link
        /// to the parent is to be written: the method waits for it.
        /// </summary>
        [TestCase("AddOrganization")]
        [TestCase("AddOrganizationIfNotExists")]
        [TestCase("AddOrUpdateOrganization")]
        public async Task An_Added_Organization_Is_Linked_To_Its_Parent_When_The_Method_Returns(String Method)
        {

            var api           = await StartAPI();
            var acme          = await AddParent(api);
            var lockReleased  = Task.CompletedTask;
            var asked         = 0;

            // Asked for its edges for the first time when it is about to be linked.
            var lab           = new WatchedOrganization(
                                    Organization_Id.Parse("acme-lab"),
                                    I18NString.Create("ACME Lab"),
                                    () => {
                                        if (Interlocked.Increment(ref asked) == 1)
                                            lockReleased = LinkAPI.HoldTheDatabaseFileLock(TimeSpan.FromMilliseconds(300));
                                    }
                                );

            var linkedFirst   = false;

            var result        = await Add(api, Method, lab, acme,
                                          (organization, eventTrackingId) => linkedFirst = IsBelow(lab, acme));

            var linked        = IsBelow(lab, acme);

            await lockReleased;

            using (Assert.EnterMultipleScope())
            {
                Assert.That(asked,        Is.GreaterThan(0),                  "The lock was never held: this test did not test anything.");
                Assert.That(result,       Is.EqualTo(CommandResult.Success));
                Assert.That(linked,       Is.True,                            $"{Method} returned before the organization was linked to its parent.");
                Assert.That(linkedFirst,  Is.True,                            "OnAdded was run before the organization was linked to its parent.");
            }

        }

        #endregion

        #region What_OnAdded_Throws_Is_The_Result(Method)

        /// <summary>
        /// What is thrown while the organization is linked, here by the OnAdded
        /// of the caller that runs after it, is the result of the method.
        /// </summary>
        [TestCase("AddOrganization")]
        [TestCase("AddOrganizationIfNotExists")]
        [TestCase("AddOrUpdateOrganization")]
        public async Task What_OnAdded_Throws_Is_The_Result(String Method)
        {

            var api     = await StartAPI();
            var acme    = await AddParent(api);
            var lab     = new Organization(Organization_Id.Parse("acme-lab"), I18NString.Create("ACME Lab"));

            var result  = await Add(api, Method, lab, acme,
                                    (organization, eventTrackingId) => throw new InvalidOperationException("This delegate failed."));

            using (Assert.EnterMultipleScope())
            {

                Assert.That(result,              Is.EqualTo(CommandResult.Error));

                // The lock on the organizations was let go of.
                Assert.That((await api.AddOrganization(new Organization(Organization_Id.Parse("other"), I18NString.Create("Other")))).Result,
                            Is.EqualTo(CommandResult.Success));

            }

        }

        #endregion

        #region AddOrUpdateOrganization_Without_A_Parent_Runs_The_Delegates()

        /// <summary>
        /// Without a parent there is nothing to link, and OnAdded and OnUpdated
        /// are run as before: the one or the other.
        /// </summary>
        [Test]
        public async Task AddOrUpdateOrganization_Without_A_Parent_Runs_The_Delegates()
        {

            var api   = await StartAPI();
            var runs  = new List<String>();

            async Task<CommandResult> AddOrUpdate(String Name)

                => (await api.AddOrUpdateOrganization(
                              new Organization(Organization_Id.Parse("acme"), I18NString.Create(Name)),
                              OnAdded:    (organization, eventTrackingId) => runs.Add($"added {organization.Name.FirstText()}"),
                              OnUpdated:  (organization, eventTrackingId) => runs.Add($"updated {organization.Name.FirstText()}")
                          )).Result;

            using (Assert.EnterMultipleScope())
            {
                Assert.That(await AddOrUpdate("ACME"),      Is.EqualTo(CommandResult.Success));
                Assert.That(await AddOrUpdate("ACME Inc"),  Is.EqualTo(CommandResult.Success));
                Assert.That(runs,                           Is.EqualTo(new[] { "added ACME", "updated ACME Inc" }));
            }

        }

        #endregion


        #region (private) Helpers

        /// <summary>
        /// An organization that tells when somebody asks for its edges by way of
        /// IOrganization, as HTTPExtAPI does right before it writes the link.
        /// </summary>
        private sealed class WatchedOrganization(Organization_Id  Id,
                                                 I18NString       Name,
                                                 Action           OnOutEdges)

            : Organization(Id, Name),
              IOrganization

        {

            IEnumerable<Organization2OrganizationEdge> IOrganization.Organization2OrganizationOutEdges
            {
                get
                {
                    OnOutEdges();
                    return Organization2OrganizationOutEdges;
                }
            }

        }

        /// <summary>
        /// A headless HTTPExtAPI.
        /// </summary>
        private sealed class LinkAPI(HTTPServer  HTTPServer,
                                     String      LoggingPath)

            : HTTPExtAPI(HTTPServer,
                         RootPath:              HTTPPath.Parse("/accounts"),
                         SkipURLTemplates:      true,
                         DisableNotifications:  true,
                         LoggingPath:           LoggingPath)

        {

            /// <summary>
            /// Take the lock on the database files, which every HTTPExtAPI of
            /// the process shares, and let go of it after the given time. It is
            /// held by the time this returns.
            /// </summary>
            public static async Task HoldTheDatabaseFileLock(TimeSpan Duration)
            {

                LogFileSemaphore.Wait();

                try
                {
                    await Task.Delay(Duration).ConfigureAwait(false);
                }
                finally
                {
                    LogFileSemaphore.Release();
                }

            }

        }

        private async Task<LinkAPI> StartAPI()
        {

            var api = new LinkAPI(
                          new HTTPServer(
                              IPAddress:  IPv4Address.Localhost,
                              TCPPort:    IPPort.Zero,
                              AutoStart:  false
                          ),
                          directory
                      );

            servers.Add(api.HTTPServer);

            await api.LoadDatabase();

            return api;

        }

        private static async Task<Organization> AddParent(HTTPExtAPI API)
        {

            var acme = new Organization(Organization_Id.Parse("acme"), I18NString.Create("ACME"));

            Assert.That((await API.AddOrganization(acme)).Result,  Is.EqualTo(CommandResult.Success));

            return acme;

        }

        private static async Task<CommandResult> Add(HTTPExtAPI                               API,
                                                     String                                   Method,
                                                     Organization                             Organization,
                                                     Organization                             Parent,
                                                     Action<IOrganization, EventTracking_Id>  OnAdded)

            => Method switch {
                   "AddOrganization"             => (await API.AddOrganization           (Organization, Parent, OnAdded)).Result,
                   "AddOrganizationIfNotExists"  => (await API.AddOrganizationIfNotExists(Organization, Parent, OnAdded)).Result,
                   "AddOrUpdateOrganization"     => (await API.AddOrUpdateOrganization   (Organization, Parent, OnAdded)).Result,
                   _                             => throw new ArgumentException($"Unknown method '{Method}'!", nameof(Method))
               };

        private static Boolean IsBelow(Organization  Organization,
                                       Organization  Parent)

            => Organization.Organization2OrganizationOutEdges.
                   Any(edge => edge.EdgeLabel == Organization2OrganizationEdgeLabel.IsChildOf &&
                               edge.Target.Id == Parent.Id);

        #endregion

    }

}
