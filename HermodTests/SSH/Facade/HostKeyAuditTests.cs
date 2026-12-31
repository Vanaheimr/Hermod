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
    /// Which host key a client met, whether it trusted it and on what grounds is in the client's audit -
    /// before it signs in, and also where it does not.
    /// </summary>
    [TestFixture]
    [Category("Security")]
    public class HostKeyAuditTests
    {

        #region Data

        private static readonly ISshHostKey HostKey      = SshHostKey.GenerateEd25519();
        private static readonly ISshHostKey AnotherKey   = SshHostKey.GenerateEd25519();
        private static readonly ISshHostKey CA           = SshHostKey.GenerateEd25519();
        private static readonly ISshHostKey UserKey      = SshHostKey.GenerateEd25519();

        private static readonly String      Fingerprint  = SshFingerprint.Sha256(HostKey.PublicKeyBlob);

        #endregion


        #region AnAcceptedHostKey_IsRecordedWithWhatTheTrustRestsOn(Grounds, TrustSource)

        [TestCase("pin",          "pin")]
        [TestCase("known_hosts",  "known_hosts")]
        [TestCase("tofu",         "trust on first use")]
        [TestCase("own source",   "inventory")]
        [TestCase("callback",     "callback")]
        [TestCase("unsafe",       "not verified")]
        [CancelAfter(20000)]
        public async Task AnAcceptedHostKey_IsRecordedWithWhatTheTrustRestsOn(String Grounds, String TrustSource, CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);

            var port    = server.LocalEndPoint.Port;
            var policy  = HostKeyPolicy.Pin("SHA256:somebody-else");

            Func<Byte[], Boolean> verify = Grounds switch {
                "pin"          => HostKeyPolicy.Pin(Fingerprint).OrKnownHosts(KnownHosts(port, AnotherKey)).ForHost("127.0.0.1", port),
                "known_hosts"  => policy.OrKnownHosts(KnownHosts(port, HostKey)).   ForHost("127.0.0.1", port),
                "tofu"         => policy.OrInteractiveTofu(_ => true).              ForHost("127.0.0.1", port),
                "own source"   => policy.Or(_ => HostKeyVerdict.Accept, "inventory").ForHost("127.0.0.1", port),
                "callback"     => blob => blob.AsSpan().SequenceEqual(HostKey.PublicKeyBlob),
                _              => SshHostKeyVerification.AcceptAnyUnsafe
            };

            var audit = new CollectingAuditSink();

            await using var client = await ConnectAsync(port, verify, audit, CancellationToken);

            var accepted = audit.Events.Single() as HostKeyAcceptedEvent;

            Assert.Multiple(() => {
                Assert.That(accepted,                        Is.Not.Null, audit.Events.Single().ToString());
                Assert.That(accepted!.TrustSource,           Is.EqualTo(TrustSource));
                Assert.That(accepted. Fingerprint,           Is.EqualTo(Fingerprint));
                Assert.That(accepted. CertificateAuthority,  Is.Null);
                Assert.That(accepted. Role,                  Is.EqualTo(SshRole.Client));
                Assert.That(accepted. PeerEndpoint,          Is.EqualTo($"127.0.0.1:{port}"));
                Assert.That(accepted. ConnectionId,          Is.Not.Null.And.Not.Empty);
            });

        }

        #endregion

        #region ARejectedHostKey_IsRecordedWithTheReason(Grounds, Reason)

        /// <summary>
        /// The client is told no more than that its policy did not take the key; the audit says why.
        /// </summary>
        [TestCase("changed",   "known_hosts: the host is known by another key")]
        [TestCase("revoked",   "known_hosts: the key is revoked")]
        [TestCase("declined",  "trust on first use: declined")]
        [TestCase("nobody",    "no source vouched for the key")]
        [TestCase("callback",  "callback: rejected")]
        [TestCase("failing",   "the check failed: IOException: known_hosts is gone")]
        [CancelAfter(20000)]
        public async Task ARejectedHostKey_IsRecordedWithTheReason(String Grounds, String Reason, CancellationToken CancellationToken)
        {

            var signIns = new CollectingAuditSink();

            await using var server = await StartAsync(CancellationToken, signIns);

            var port    = server.LocalEndPoint.Port;
            var policy  = HostKeyPolicy.Pin("SHA256:somebody-else");

            Func<Byte[], Boolean> verify = Grounds switch {
                "changed"   => policy.OrKnownHosts(KnownHosts(port, AnotherKey)).            ForHost("127.0.0.1", port),
                "revoked"   => policy.OrKnownHosts(KnownHosts(port, HostKey, "@revoked ")).  ForHost("127.0.0.1", port),
                "declined"  => policy.OrInteractiveTofu(_ => false).                         ForHost("127.0.0.1", port),
                "nobody"    => policy.                                                       ForHost("127.0.0.1", port),
                "callback"  => _ => false,
                _           => _ => throw new IOException("known_hosts is gone")
            };

            var audit = new CollectingAuditSink();

            await Assert.ThatAsync(async () => await ConnectAsync(port, verify, audit, CancellationToken),
                                   Grounds == "failing"
                                       ? Throws.TypeOf<IOException>()
                                       : Throws.TypeOf<SshHostKeyRejectedException>());

            var rejected = audit.Events.Single() as HostKeyRejectedEvent;

            Assert.Multiple(() => {
                Assert.That(rejected,                Is.Not.Null, audit.Events.Single().ToString());
                Assert.That(rejected!.Reason,        Is.EqualTo(Reason));
                Assert.That(rejected. Fingerprint,   Is.EqualTo(Fingerprint));
                Assert.That(rejected. PeerEndpoint,  Is.EqualTo($"127.0.0.1:{port}"));
                Assert.That(signIns.Events.OfType<AuthMethodSucceededEvent>(), Is.Empty);
            });

        }

        #endregion

        #region AHostCertificate_IsRecordedAsTheKeyItCertifies_AndItsCA(Trusts)

        /// <summary>
        /// The certificate is asked about first and then, where it is not trusted, its key alone: one event,
        /// for what came of both.
        /// </summary>
        [TestCase("the CA")]
        [TestCase("the key")]
        [TestCase("neither")]
        [CancelAfter(20000)]
        public async Task AHostCertificate_IsRecordedAsTheKeyItCertifies_AndItsCA(String Trusts, CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken, WithCertificate: true);

            var port    = server.LocalEndPoint.Port;
            var audit   = new CollectingAuditSink();
            var policy  = HostKeyPolicy.HostCertificate(new SshCertificateAuthorityTrust().TrustCA(Trusts == "the CA" ? CA : AnotherKey));

            if (Trusts == "the key")
                policy.OrKnownHosts(KnownHosts(port, HostKey));

            var authority = SshFingerprint.Sha256(CA.PublicKeyBlob);

            if (Trusts == "neither")
            {

                await Assert.ThatAsync(async () => await ConnectAsync(port, policy.ForHost("127.0.0.1", port), audit, CancellationToken),
                                       Throws.TypeOf<SshHostKeyRejectedException>());

                var rejected = (HostKeyRejectedEvent) audit.Events.Single();

                Assert.Multiple(() => {
                    Assert.That(rejected.Reason,                Is.EqualTo("host certificate: the signing CA is not trusted; its key alone: no source vouched for the key"));
                    Assert.That(rejected.Fingerprint,           Is.EqualTo(Fingerprint));
                    Assert.That(rejected.CertificateAuthority,  Is.EqualTo(authority));
                });

                return;

            }

            await using var client = await ConnectAsync(port, policy.ForHost("127.0.0.1", port), audit, CancellationToken);

            var accepted = (HostKeyAcceptedEvent) audit.Events.Single();

            Assert.Multiple(() => {
                Assert.That(accepted.TrustSource,           Is.EqualTo(Trusts == "the CA" ? "host certificate" : "known_hosts"));
                Assert.That(accepted.Fingerprint,           Is.EqualTo(Fingerprint));
                Assert.That(accepted.CertificateAuthority,  Is.EqualTo(Trusts == "the CA" ? authority : null), "the CA only where the trust rests on it");
            });

        }

        #endregion

        #region AnAcceptedHostKeyThatIsNotRecorded_IsNotSignedInTo

        [Test]
        [CancelAfter(20000)]
        public async Task AnAcceptedHostKeyThatIsNotRecorded_IsNotSignedInTo(CancellationToken CancellationToken)
        {

            var signIns = new CollectingAuditSink();

            await using var server = await StartAsync(CancellationToken, signIns);

            var port      = server.LocalEndPoint.Port;
            var recorded  = new CollectingAuditSink();
            var full      = true;
            var audit     = new DelegateAuditSink((auditEvent, ct) => full && auditEvent is HostKeyAcceptedEvent
                                                                          ? throw new IOException("the disk is full")
                                                                          : recorded.WriteAsync(auditEvent, ct));

            var failure = await Assert.ThrowsAsync<SshAuditException>(async () => await ConnectAsync(port, SshHostKeyVerification.AcceptAnyUnsafe, audit, CancellationToken));

            while (!signIns.Events.OfType<ConnectionClosedEvent>().Any())
                await Task.Delay(10, CancellationToken);

            var denied = (PolicyDeniedEvent) recorded.Events.Single();

            Assert.Multiple(() => {
                Assert.That(failure!.InnerException,                            Is.TypeOf<IOException>());
                Assert.That(failure. Message,                                   Does.Contain($"127.0.0.1:{port}"));
                Assert.That(denied.PolicyType,                                  Is.EqualTo("host key"));
                Assert.That(denied.Target,                                      Is.EqualTo($"127.0.0.1:{port}"));
                Assert.That(signIns.Events.OfType<AuthMethodSucceededEvent>(),  Is.Empty, "nothing was sent to sign in with");
            });

            full = false;

            await using var client = await ConnectAsync(port, SshHostKeyVerification.AcceptAnyUnsafe, audit, CancellationToken);
            Assert.That(recorded.Events[^1], Is.TypeOf<HostKeyAcceptedEvent>());

        }

        #endregion

        #region ARejectedHostKeyThatIsNotRecorded_IsStillARejectedHostKey

        [Test]
        [CancelAfter(20000)]
        public async Task ARejectedHostKeyThatIsNotRecorded_IsStillARejectedHostKey(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);

            await Assert.ThatAsync(async () => await ConnectAsync(server.LocalEndPoint.Port,
                                                                  _ => false,
                                                                  new DelegateAuditSink((_, _) => throw new IOException("the disk is full")),
                                                                  CancellationToken),
                                   Throws.TypeOf<SshHostKeyRejectedException>());

        }

        #endregion

        #region AHostKeyAcceptedBeforeTheHandshakeFailed_IsRecorded

        /// <summary>
        /// The key was trusted, and then nothing came of the connection: the caller gave up meanwhile. That
        /// does not cancel the record, which the sink here would not write then.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task AHostKeyAcceptedBeforeTheHandshakeFailed_IsRecorded(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);

            using var givingUp = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);

            var audit = new CollectingAuditSink();
            var sink  = new DelegateAuditSink((auditEvent, ct) => {
                                                  ct.ThrowIfCancellationRequested();
                                                  return audit.WriteAsync(auditEvent, ct);
                                              });

            await Assert.ThatAsync(async () => await ConnectAsync(server.LocalEndPoint.Port,
                                                                  _ => { givingUp.Cancel(); return true; },
                                                                  sink,
                                                                  givingUp.Token),
                                   Throws.InstanceOf<OperationCanceledException>());

            Assert.That(audit.Events.Single(), Is.TypeOf<HostKeyAcceptedEvent>());

        }

        #endregion

        #region TheHostKeysOfJumpHosts_AreRecordedToo(WithOptionsOfTheirOwn)

        /// <summary>
        /// Also where the jump host's own options name no sink.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task TheHostKeysOfJumpHosts_AreRecordedToo([Values] Boolean   WithOptionsOfTheirOwn,
                                                                CancellationToken  CancellationToken)
        {

            await using var jumpHost  = await StartAsync(CancellationToken);
            await using var server    = await StartAsync(CancellationToken);

            var audit = new CollectingAuditSink();

            await using var client = await SSHClient.Connect("127.0.0.1", server.LocalEndPoint.Port, new SSHClientOptions {
                                               Username         = User_Id.Parse("achim"),
                                               VerifyHostKey    = HostKeyPolicy.Pin(Fingerprint).ForHost("127.0.0.1", server.LocalEndPoint.Port),
                                               Credentials      = [ UserKey ],
                                               AuditSink        = audit,
                                               ProxyJump        = [ new SSHJumpHost("127.0.0.1", jumpHost.LocalEndPoint.Port) ],
                                               JumpHostOptions  = WithOptionsOfTheirOwn
                                                                      ? _ => new SSHClientOptions {
                                                                                 Username       = User_Id.Parse("jumper"),
                                                                                 VerifyHostKey  = SshHostKeyVerification.AcceptAnyUnsafe,
                                                                                 Credentials    = [ UserKey ]
                                                                             }
                                                                      : null
                                           }, CancellationToken);

            var accepted = audit.Events.Cast<HostKeyAcceptedEvent>().ToArray();

            Assert.Multiple(() => {
                Assert.That(accepted.Select(auditEvent => auditEvent.PeerEndpoint),             Is.EqualTo(new[] { $"127.0.0.1:{jumpHost.LocalEndPoint.Port}", $"127.0.0.1:{server.LocalEndPoint.Port}" }));
                Assert.That(accepted.Select(auditEvent => auditEvent.TrustSource),              Is.EqualTo(new[] { WithOptionsOfTheirOwn ? "not verified" : "pin", "pin" }));
                Assert.That(accepted.Select(auditEvent => auditEvent.ConnectionId).Distinct(),  Has.Exactly(2).Items);
            });

        }

        #endregion


        #region (private) helpers

        private static KnownHostsFile KnownHosts(IPPort Port, ISshHostKey Key, String Marker = "")
            => KnownHostsFile.Parse($"{Marker}[127.0.0.1]:{Port} {SshPublicKey.FromHostKey(Key).ToAuthorizedKeyLine()}\n");

        private static ValueTask<SSHClient> ConnectAsync(IPPort Port, Func<Byte[], Boolean> VerifyHostKey, ISshAuditSink AuditSink, CancellationToken CancellationToken)

            => SSHClient.Connect("127.0.0.1", Port, new SSHClientOptions {
                                     Username       = User_Id.Parse("achim"),
                                     VerifyHostKey  = VerifyHostKey,
                                     Credentials    = [ UserKey ],
                                     AuditSink      = AuditSink
                                 }, CancellationToken);

        private static async Task<SshServer> StartAsync(CancellationToken CancellationToken, ISshAuditSink? AuditSink = null, Boolean WithCertificate = false)
        {

            var certificate = new OpenSshCertificateBuilder {
                                  Serial       = 1,
                                  Type         = SshCertType.Host,
                                  KeyId        = "host",
                                  Principals   = [ "127.0.0.1" ],
                                  ValidAfter   = TimeProvider.System.GetUtcNow().AddHours(-1),
                                  ValidBefore  = TimeProvider.System.GetUtcNow().AddHours(1)
                              }.Sign(HostKey.PublicKeyBlob, CA);

            var server = new SshServer(new SshServerOptions {
                             HostKeys          = WithCertificate ? [ HostKey, new CertifiedKey(HostKey, certificate) ] : [ HostKey ],
                             Authenticator     = SshUserAuthenticator.ForAuthorizedKeys(UserKey.PublicKeyBlob),
                             ForwardingPolicy  = ForwardingPolicy.LoopbackOnly,
                             AuditSink         = AuditSink
                         });

            await server.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto), CancellationToken);

            return server;

        }

        #endregion

    }

}
