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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Tests
{

    /// <summary>
    /// A tunnel (<c>direct-tcpip</c>) the server refuses is in the audit, with where it was to go and why.
    /// Before, only a server with forwarding off said so: a client trying one target after the other
    /// against a policy left no trace.
    /// </summary>
    [TestFixture]
    [Category("Security")]
    public class RefusedTunnelAuditTests
    {

        #region ATargetThePolicyForbids_IsAudited

        [Test]
        [CancelAfter(20000)]
        public async Task ATargetThePolicyForbids_IsAudited(CancellationToken CancellationToken)
        {

            var denied = await RefusedAsync("192.0.2.1", null, null, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(denied.Target,  Is.EqualTo("192.0.2.1:80"));
                Assert.That(denied.Reason,  Is.EqualTo("not allowed by the forwarding policy"));
            });

        }

        #endregion

        #region ANameThatDoesNotResolve_IsAudited

        [Test]
        [CancelAfter(20000)]
        public async Task ANameThatDoesNotResolve_IsAudited(CancellationToken CancellationToken)
        {

            var denied = await RefusedAsync("nowhere.example",
                                            null,
                                            (host, ct) => throw new SshNameResolutionException(host, $"'{host}' has no address."),
                                            CancellationToken);

            Assert.Multiple(() => {
                Assert.That(denied.Target,  Is.EqualTo("nowhere.example:80"));
                Assert.That(denied.Reason,  Is.EqualTo("'nowhere.example' has no address."));
            });

        }

        #endregion

        #region ACredentialWithoutPortForwarding_IsAudited

        [Test]
        [CancelAfter(20000)]
        public async Task ACredentialWithoutPortForwarding_IsAudited(CancellationToken CancellationToken)
        {

            var denied = await RefusedAsync("127.0.0.1", "no-port-forwarding", null, CancellationToken);

            Assert.Multiple(() => {
                Assert.That(denied.Target,  Is.EqualTo("127.0.0.1:80"));
                Assert.That(denied.Reason,  Is.EqualTo("no port forwarding for this credential"));
            });

        }

        #endregion

        #region ANameThatRebinds_IsAudited

        /// <summary>
        /// Allowed when the channel was opened, forbidden when connecting: a name that does this is worth
        /// knowing about more than any other.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task ANameThatRebinds_IsAudited(CancellationToken CancellationToken)
        {

            var calls  = 0;

            var denied = await RefusedAsync("rebind.example",
                                            null,
                                            (host, ct) => ValueTask.FromResult<IReadOnlyList<System.Net.IPAddress>>(
                                                              [ System.Net.IPAddress.Parse(Interlocked.Increment(ref calls) == 1 ? "127.0.0.1" : "192.0.2.1") ]),
                                            CancellationToken);

            Assert.Multiple(() => {
                Assert.That(denied.Target,  Is.EqualTo("rebind.example:80"));
                Assert.That(denied.Reason,  Does.EndWith("as the name resolved when connecting"));
            });

        }

        #endregion

        #region AnAuditSinkThatFailsLater_DoesNotEndTheConnection

        /// <summary>
        /// A sink that fails after it was asked - a disk, a SIEM - fails the event and not the connection
        /// the event is about.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task AnAuditSinkThatFailsLater_DoesNotEndTheConnection(CancellationToken CancellationToken)
        {

            var sink = new DelegateAuditSink(async (auditEvent, ct) => {
                           await Task.Yield();
                           if (auditEvent is PolicyDeniedEvent)
                               throw new IOException("the disk is full");
                       });

            var (server, client) = await StartAsync(null, null, sink, CancellationToken);

            await using var serverScope = server;
            await using var clientScope = client;

            await Assert.ThatAsync(async () => await client.OpenTCPStream("192.0.2.1", IPPort.Parse(80), CancellationToken),
                                   Throws.InstanceOf<SshChannelOpenException>());

            Assert.That((await client.Execute("still there?", CancellationToken)).ExitCode, Is.Zero);

        }

        #endregion


        #region (private) helpers

        /// <summary>
        /// Open a tunnel to port 80 of a host the server refuses, and return what the audit says of it.
        /// </summary>
        private static async Task<PolicyDeniedEvent> RefusedAsync(String               Host,
                                                                  String?              KeyOptions,
                                                                  SshAddressResolver?  Resolver,
                                                                  CancellationToken    CancellationToken)
        {

            var audit            = new CollectingAuditSink();
            var (server, client) = await StartAsync(KeyOptions, Resolver, audit, CancellationToken);

            await using var serverScope = server;
            await using var clientScope = client;

            try
            {
                await using var tunnel = await client.OpenTCPStream(Host, IPPort.Parse(80), CancellationToken);
                Assert.That(await tunnel.ReadAsync(new Byte[1], CancellationToken), Is.Zero, "nothing comes out of a refused tunnel");
            }
            catch (SshChannelOpenException)
            { }

            var denied = audit.Events.OfType<PolicyDeniedEvent>().ToArray();

            Assert.That(denied,                Has.Length.EqualTo(1));
            Assert.That(denied[0].PolicyType,  Is.EqualTo("direct-tcpip"));

            return denied[0];

        }

        /// <summary>
        /// A server that forwards to the loopback alone, and a client signed in to it.
        /// </summary>
        private static async Task<(SshServer Server, SSHClient Client)> StartAsync(String?              KeyOptions,
                                                                                   SshAddressResolver?  Resolver,
                                                                                   ISshAuditSink        AuditSink,
                                                                                   CancellationToken    CancellationToken)
        {

            var userKey  = SshHostKey.GenerateEd25519();
            var line     = $"{KeyOptions} {SshPublicKey.FromHostKey(userKey, "device").ToAuthorizedKeyLine()}".Trim();

            var server   = new SshServer(new SshServerOptions {
                               HostKeys          = [ SshHostKey.GenerateEd25519() ],
                               Authenticator     = SshUserAuthenticator.ForAuthorizedKeys(AuthorizedKeysFile.Parse(line)),
                               ExecHandler       = (context, ct) => ValueTask.FromResult(0),
                               ForwardingPolicy  = ForwardingPolicy.LoopbackOnly,
                               AddressResolver   = Resolver,
                               AuditSink         = AuditSink
                           });

            await server.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto), CancellationToken);

            var client   = await SSHClient.Connect("127.0.0.1", server.LocalEndPoint.Port, new SSHClientOptions {
                               Username       = User_Id.Parse("achim"),
                               VerifyHostKey  = SshHostKeyVerification.AcceptAnyUnsafe,
                               Credentials    = [ userKey ]
                           }, CancellationToken);

            return (server, client);

        }

        #endregion

    }

}
