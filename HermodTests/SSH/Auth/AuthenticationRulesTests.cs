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

using System.Buffers;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Tests
{

    /// <summary>
    /// The authentication protocol (RFC 4252, 4256 and 8308) with requests the test writes itself, and
    /// what an authenticated credential confines its session to.
    /// </summary>
    [TestFixture]
    [Category("Unit")]
    public class AuthenticationRulesTests
    {

        #region (private) helpers

        private static async Task<(SshTransport Client, SshTransport Server)> ConnectedPairAsync(CancellationToken CancellationToken)
        {

            var (clientPipe, serverPipe) = DuplexPipe.CreateConnectedPair();
            var hostKey = Ed25519KeyPair.Generate();

            var clientTask = SshTransport.ClientHandshakeAsync(clientPipe, VerifyHostKey: SshHostKeyVerification.AcceptAnyUnsafe, CancellationToken: CancellationToken);
            var serverTask = SshTransport.ServerHandshakeAsync(serverPipe, hostKey, CancellationToken: CancellationToken);

            var client = await clientTask;
            var server = await serverTask;

            Assert.That(client.TryHandleExtInfo(await client.ReceivePacketAsync(CancellationToken)), Is.True);

            return (client, server);

        }

        private delegate void Body(ref SshPacketWriter Writer);

        private static Byte[] Packet(SshMessageNumber Message, Body Body)
        {
            var abw = new ArrayBufferWriter<Byte>();
            var w   = new SshPacketWriter(abw);
            w.WriteByte((Byte) Message);
            Body(ref w);
            return abw.WrittenSpan.ToArray();
        }

        private static Byte[] ServiceRequest()
            => Packet(SshMessageNumber.ServiceRequest, (ref SshPacketWriter w) => w.WriteString("ssh-userauth"));

        private static Byte[] None(String User = "achim")
            => Packet(SshMessageNumber.UserAuthRequest, (ref SshPacketWriter w) => {
                   w.WriteString(User); w.WriteString("ssh-connection"); w.WriteString("none");
               });

        private static Byte[] Password(String Password, String Service = "ssh-connection", String? NewPassword = null)
            => Packet(SshMessageNumber.UserAuthRequest, (ref SshPacketWriter w) => {
                   w.WriteString("achim"); w.WriteString(Service); w.WriteString("password");
                   w.WriteBoolean(NewPassword is not null);
                   w.WriteString(Password);
                   if (NewPassword is not null)
                       w.WriteString(NewPassword);
               });

        private static Byte[] KeyboardInteractive()
            => Packet(SshMessageNumber.UserAuthRequest, (ref SshPacketWriter w) => {
                   w.WriteString("achim"); w.WriteString("ssh-connection"); w.WriteString("keyboard-interactive");
                   w.WriteString(""); w.WriteString("");
               });

        private static Byte[] InfoResponse(params String[] Responses)
            => Packet(SshMessageNumber.UserAuthInfoResponse, (ref SshPacketWriter w) => {
                   w.WriteUInt32((UInt32) Responses.Length);
                   foreach (var response in Responses)
                       w.WriteString(response);
               });

        /// <summary>
        /// Asks for two things and takes whatever it is given - a count that is not two included.
        /// </summary>
        private sealed class TwoQuestions : ISshKeyboardInteractiveFactor
        {

            public Int32                     Asked          { get; private set; }

            public String                    Name           => "";
            public String                    Instruction    => "";
            public IReadOnlyList<SshPrompt>  Prompts        => [ new SshPrompt("one: ", false), new SshPrompt("two: ", false) ];

            public ValueTask<Boolean> ValidateAsync(IReadOnlyList<String> Responses, CancellationToken CancellationToken = default)
            {
                Asked++;
                return ValueTask.FromResult(true);
            }

        }

        private static SshAuthenticationPolicy TakesTheSecret()
            => new SshAuthenticationPolicy().WithPassword((user, password, _) => ValueTask.FromResult(password == "secret"));

        private static async Task<Byte[]> AskAsync(SshTransport Client, Byte[] Request, CancellationToken CancellationToken)
        {
            await Client.SendPacketAsync(Request, CancellationToken);
            return await Client.ReceivePacketAsync(CancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(3), CancellationToken);
        }

        private static String KeyLine(out ISshHostKey Key)
        {
            Key = SshHostKey.GenerateEd25519();
            return $"ssh-ed25519 {Convert.ToBase64String(Key.PublicKeyBlob)} achim@test";
        }

        #endregion


        #region AnotherService_IsNotLetIn

        /// <summary>
        /// RFC 4252, section 5: the server checks the service name in every request. What a login is for was
        /// not looked at, so one for a service nobody has was let in to ours.
        /// </summary>
        [Test]
        [CancelAfter(10000)]
        public async Task AnotherService_IsNotLetIn(CancellationToken CancellationToken)
        {

            var (client, server) = await ConnectedPairAsync(CancellationToken);

            using (client)
            using (server)
            {

                var authentication = UserAuthentication.ServerAuthenticateAsync(server, TakesTheSecret(), CancellationToken: CancellationToken).AsTask();

                await client.SendPacketAsync(ServiceRequest(), CancellationToken);
                await client.ReceivePacketAsync(CancellationToken);
                await client.SendPacketAsync(Password("secret", Service: "ssh-time-machine"), CancellationToken);

                Assert.That(async () => await authentication.WaitAsync(TimeSpan.FromSeconds(3), CancellationToken),
                            Throws.InstanceOf<SshWireException>().With.Message.Contains("ssh-time-machine"));

            }

        }

        #endregion

        #region APasswordThatIsToBeChanged_IsNotTakenAsALogin

        /// <summary>
        /// A request to change the password (RFC 4252, section 8) carries the old one and the new one. We
        /// change none - and letting the user in on the old one told them that we had.
        /// </summary>
        [Test]
        [CancelAfter(10000)]
        public async Task APasswordThatIsToBeChanged_IsNotTakenAsALogin(CancellationToken CancellationToken)
        {

            var (client, server) = await ConnectedPairAsync(CancellationToken);

            using (client)
            using (server)
            {

                var authentication = UserAuthentication.ServerAuthenticateAsync(server, TakesTheSecret(), CancellationToken: CancellationToken).AsTask();

                await client.SendPacketAsync(ServiceRequest(), CancellationToken);
                await client.ReceivePacketAsync(CancellationToken);

                var change  = await AskAsync(client, Password("secret", NewPassword: "better secret"), CancellationToken);
                Assert.That(change[0], Is.EqualTo((Byte) SshMessageNumber.UserAuthFailure));

                var login   = await AskAsync(client, Password("secret"), CancellationToken);
                Assert.That(login[0],  Is.EqualTo((Byte) SshMessageNumber.UserAuthSuccess));

                await authentication;

            }

        }

        #endregion

        #region AskingForTheMethods_IsFreeOnce

        /// <summary>
        /// The "none" request asks what may be tried. Asked for ever, it kept a connection that never tried
        /// anything out of the count of its attempts.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task AskingForTheMethods_IsFreeOnce(CancellationToken CancellationToken)
        {

            var (client, server) = await ConnectedPairAsync(CancellationToken);

            using (client)
            using (server)
            {

                var authentication = UserAuthentication.ServerAuthenticateAsync(server, TakesTheSecret(), MaxAuthTries: 3, CancellationToken: CancellationToken).AsTask();

                await client.SendPacketAsync(ServiceRequest(), CancellationToken);

                for (var i = 0; i < 4; i++)
                    await client.SendPacketAsync(None(), CancellationToken);

                Assert.That(async () => await authentication.WaitAsync(TimeSpan.FromSeconds(3), CancellationToken),
                            Throws.InstanceOf<SshAuthenticationException>());

            }

        }

        #endregion

        #region AnotherRequest_EndsTheQuestions

        /// <summary>
        /// RFC 4256, section 3: a client may drop a keyboard-interactive exchange and make another request
        /// instead - PuTTY does when the questions are cancelled. It used to end the connection.
        /// </summary>
        [Test]
        [CancelAfter(10000)]
        public async Task AnotherRequest_EndsTheQuestions(CancellationToken CancellationToken)
        {

            var (client, server) = await ConnectedPairAsync(CancellationToken);

            using (client)
            using (server)
            {

                var questions      = new TwoQuestions();
                var authentication = UserAuthentication.ServerAuthenticateAsync(server, TakesTheSecret().WithKeyboardInteractive(_ => questions), CancellationToken: CancellationToken).AsTask();

                await client.SendPacketAsync(ServiceRequest(), CancellationToken);
                await client.ReceivePacketAsync(CancellationToken);

                var asked   = await AskAsync(client, KeyboardInteractive(), CancellationToken);
                Assert.That(asked[0], Is.EqualTo((Byte) SshMessageNumber.UserAuth60));

                var login   = await AskAsync(client, Password("secret"), CancellationToken);

                Assert.Multiple(() => {
                    Assert.That(login[0],        Is.EqualTo((Byte) SshMessageNumber.UserAuthSuccess));
                    Assert.That(questions.Asked, Is.Zero, "nobody answered them");
                });

                await authentication;

            }

        }

        #endregion

        #region TheWrongNumberOfAnswers_IsAFailure

        /// <summary>
        /// RFC 4256, section 3.4: as many responses as there were prompts, or the server MUST fail it -
        /// not leave it to each factor to count.
        /// </summary>
        [TestCase(0)]
        [TestCase(1)]
        [TestCase(3)]
        [CancelAfter(10000)]
        public async Task TheWrongNumberOfAnswers_IsAFailure(Int32 Answers, CancellationToken CancellationToken)
        {

            var (client, server) = await ConnectedPairAsync(CancellationToken);

            using (client)
            using (server)
            {

                var questions  = new TwoQuestions();
                _              = UserAuthentication.ServerAuthenticateAsync(server, new SshAuthenticationPolicy().WithKeyboardInteractive(_ => questions), CancellationToken: CancellationToken).AsTask();

                await client.SendPacketAsync(ServiceRequest(), CancellationToken);
                await client.ReceivePacketAsync(CancellationToken);
                await AskAsync(client, KeyboardInteractive(), CancellationToken);

                var answer     = await AskAsync(client, InfoResponse([.. Enumerable.Repeat("x", Answers)]), CancellationToken);

                Assert.Multiple(() => {
                    Assert.That(answer[0],       Is.EqualTo((Byte) SshMessageNumber.UserAuthFailure));
                    Assert.That(questions.Asked, Is.Zero);
                });

            }

        }

        #endregion

        #region AfterOneFactor_OnlyTheOtherIsOffered

        /// <summary>
        /// Key and code are both asked for, the key is given, the code is wrong: what can continue is the
        /// code, not the key again.
        /// </summary>
        [Test]
        [CancelAfter(10000)]
        public async Task AfterOneFactor_OnlyTheOtherIsOffered(CancellationToken CancellationToken)
        {

            var (client, server) = await ConnectedPairAsync(CancellationToken);

            using (client)
            using (server)
            {

                var line   = KeyLine(out var key);
                var policy = new SshAuthenticationPolicy().
                                 WithAuthorizedKeys(AuthorizedKeysFile.Parse(line)).
                                 WithSecondFactor  (_ => new TotpKeyboardInteractive(new Totp("12345678901234567890"u8.ToArray())));

                _ = UserAuthentication.ServerAuthenticateAsync(server, policy, CancellationToken: CancellationToken).AsTask();

                Assert.That(await UserAuthentication.ClientPublicKeyAuthenticateAsync(client, User_Id.Parse("achim"), key, CancellationToken: CancellationToken), Is.False);

                await AskAsync(client, KeyboardInteractive(), CancellationToken);
                var failure = await AskAsync(client, InfoResponse("no code"), CancellationToken);

                var reader  = new SshPacketReader(failure);
                Assert.That(reader.ReadByte(), Is.EqualTo((Byte) SshMessageNumber.UserAuthFailure));
                Assert.That(reader.ReadNameList(), Is.EqualTo(new[] { "keyboard-interactive" }));

            }

        }

        #endregion

        #region ExtensionsBeforeTheSuccess_AreTaken

        /// <summary>
        /// RFC 8308, section 2.4: a server may send a second SSH_MSG_EXT_INFO right before
        /// SSH_MSG_USERAUTH_SUCCESS. The login failed over it.
        /// </summary>
        [Test]
        [CancelAfter(10000)]
        public async Task ExtensionsBeforeTheSuccess_AreTaken(CancellationToken CancellationToken)
        {

            var (client, server) = await ConnectedPairAsync(CancellationToken);

            using (client)
            using (server)
            {

                var login  = UserAuthentication.ClientPasswordAuthenticateAsync(client, User_Id.Parse("achim"), "secret", CancellationToken: CancellationToken).AsTask();

                await server.ReceivePacketAsync(CancellationToken);
                await server.SendPacketAsync(Packet(SshMessageNumber.ServiceAccept, (ref SshPacketWriter w) => w.WriteString("ssh-userauth")), CancellationToken);
                await server.ReceivePacketAsync(CancellationToken);
                await server.SendPacketAsync(new ExtInfoMessage(("ping@openssh.com", "0")).Encode(),        CancellationToken);
                await server.SendPacketAsync(new Byte[] { (Byte) SshMessageNumber.UserAuthSuccess },        CancellationToken);

                Assert.That(await login, Is.True);
                Assert.That(client.PeerExtensions, Does.ContainKey("ping@openssh.com"));

            }

        }

        #endregion


        #region APolicysAuthorizedKeys_ConfineTheirSessions

        /// <summary>
        /// The options of an authorized_keys line - command=, from=, restrict - came into force through
        /// SshUserAuthenticator alone. The policy read them, let the key in, and forgot them.
        /// </summary>
        [Test]
        [CancelAfter(10000)]
        public async Task APolicysAuthorizedKeys_ConfineTheirSessions(CancellationToken CancellationToken)
        {

            var (client, server) = await ConnectedPairAsync(CancellationToken);

            using (client)
            using (server)
            {

                var line            = KeyLine(out var key);
                var policy          = new SshAuthenticationPolicy().WithAuthorizedKeys(AuthorizedKeysFile.Parse("restrict,command=\"backup\",from=\"192.0.2.0/24\" " + line));
                var authentication  = UserAuthentication.ServerAuthenticateAsync(server, policy, CancellationToken: CancellationToken).AsTask();

                Assert.That(await UserAuthentication.ClientPublicKeyAuthenticateAsync(client, User_Id.Parse("achim"), key, CancellationToken: CancellationToken), Is.True);

                var restrictions    = (await authentication).Restrictions;

                Assert.Multiple(() => {
                    Assert.That(restrictions.ForcedCommand,                                Is.EqualTo("backup"));
                    Assert.That(restrictions.AllowPty,                                     Is.False);
                    Assert.That(restrictions.AllowPortForwarding,                          Is.False);
                    Assert.That(restrictions.AllowsSource(System.Net.IPAddress.Parse("192.0.2.7")),   Is.True);
                    Assert.That(restrictions.AllowsSource(System.Net.IPAddress.Parse("203.0.113.7")), Is.False);
                });

            }

        }

        #endregion

        #region TwoSources_LeaveWhatBothPermit

        /// <summary>
        /// Two lists of addresses, one from a certificate and one from an authorized_keys line, say. What
        /// was left was what stood in both word for word - and where nothing was left, no list at all: every
        /// address was let in.
        /// </summary>
        [TestCase("10.0.0.0/8",      "192.168.0.0/16",            "10.1.2.3",    false)]
        [TestCase("10.0.0.0/8",      "192.168.0.0/16",            "192.168.1.1", false)]
        [TestCase("10.0.0.0/8",      "192.168.0.0/16",            "203.0.113.7", false)]
        [TestCase("10.0.0.0/8",      "10.1.0.0/16",               "10.1.2.3",    true)]
        [TestCase("10.0.0.0/8",      "10.1.0.0/16",               "10.2.2.3",    false)]
        [TestCase("10.1.0.0/16",     "10.0.0.0/8,2001:db8::/32",  "10.1.2.3",    true)]
        [TestCase("10.1.0.0/16",     "10.0.0.0/8,2001:db8::/32",  "2001:db8::1", false)]
        [TestCase("192.0.2.1/32",    "192.0.2.1/32",              "192.0.2.1",   true)]
        public void TwoSources_LeaveWhatBothPermit(String One, String Other, String Client, Boolean Allowed)
        {

            static SshSessionRestrictions From(String List)
                => new (SourceAddresses: [.. List.Split(',').Select(IpCidr.Parse)]);

            Assert.Multiple(() => {
                Assert.That(From(One).  And(From(Other)).AllowsSource(System.Net.IPAddress.Parse(Client)), Is.EqualTo(Allowed));
                Assert.That(From(Other).And(From(One)).  AllowsSource(System.Net.IPAddress.Parse(Client)), Is.EqualTo(Allowed));
            });

        }

        #endregion

        #region AnEmptyList_LetsNobodyIn

        /// <summary>
        /// from="" names nobody, and that is who it lets in.
        /// </summary>
        [Test]
        public void AnEmptyList_LetsNobodyIn()
        {

            var line  = KeyLine(out _);

            Assert.That(AuthorizedKeysFile.TryParseLine("from=\"\" " + line, out var entry, out _), Is.True);

            Assert.Multiple(() => {
                Assert.That(entry!.Restrictions.IsRestricted,                                Is.True);
                Assert.That(entry!.Restrictions.AllowsSource(System.Net.IPAddress.Parse("192.0.2.1")),  Is.False);
            });

        }

        #endregion

        #region AQuoteInsideACommand_IsPartOfIt

        /// <summary>
        /// sshd takes \" inside an option for a quote. Here it ended the option: the line was refused, or the
        /// command ran with the backslashes in it.
        /// </summary>
        [TestCase("command=\"echo \\\"hi there\\\" && ls\"",    "echo \"hi there\" && ls")]
        [TestCase("command=\"echo \\\"hi\\\"\"",                "echo \"hi\"")]
        [TestCase("command=\"echo \\\"a,b\\\"\",no-pty",        "echo \"a,b\"")]
        [TestCase("command=\"dir C:\\temp\"",                   "dir C:\\temp")]
        public void AQuoteInsideACommand_IsPartOfIt(String Options, String Command)
        {

            var line  = KeyLine(out _);

            Assert.That(AuthorizedKeysFile.TryParseLine($"{Options} {line}", out var entry, out var refused), Is.True, refused);
            Assert.That(entry!.ForcedCommand, Is.EqualTo(Command));

        }

        #endregion

        #region AnOptionGivenTwice_IsRefused

        /// <summary>
        /// Of two from= or command= the last one held, and the other - written down by somebody to take
        /// access away - did not. sshd refuses such a line.
        /// </summary>
        [TestCase("from=\"192.0.2.1\",from=\"0.0.0.0/0\"")]
        [TestCase("command=\"backup\",command=\"sh\"")]
        [TestCase("principals=\"achim\",principals=\"root\"")]
        public void AnOptionGivenTwice_IsRefused(String Options)
        {

            var line  = KeyLine(out _);

            Assert.That(AuthorizedKeysFile.TryParseLine($"{Options} {line}", out _, out var refused), Is.False);
            Assert.That(refused, Does.Contain("twice"));

        }

        #endregion

        #region OfSeveralTimes_TheNarrowestHolds

        /// <summary>
        /// A line may say several times until when it holds, and sshd takes the earliest.
        /// </summary>
        [Test]
        public void OfSeveralTimes_TheNarrowestHolds()
        {

            var line  = KeyLine(out _);

            Assert.That(AuthorizedKeysFile.TryParseLine("expiry-time=\"20200101Z\",expiry-time=\"20990101Z\",not-before=\"20190101Z\",not-before=\"20180101Z\" " + line, out var entry, out var refused), Is.True, refused);

            Assert.Multiple(() => {
                Assert.That(entry!.NotAfter,   Is.EqualTo(new DateTimeOffset(2020, 1, 1, 0, 0, 0, TimeSpan.Zero)));
                Assert.That(entry!.NotBefore,  Is.EqualTo(new DateTimeOffset(2019, 1, 1, 0, 0, 0, TimeSpan.Zero)));
            });

        }

        #endregion

        #region ACertificateThatNamesNoSource_LetsNobodyIn

        /// <summary>
        /// A certificate confined to no address at all, or to a command it does not name: read as no
        /// confinement, until now.
        /// </summary>
        [Test]
        public void ACertificateThatNamesNoSource_LetsNobodyIn()
        {

            static SshCertificate Confined(String Option)
            {

                var caKey    = SshHostKey.GenerateEd25519();
                var userKey  = SshHostKey.GenerateEd25519();
                var builder  = new OpenSshCertificateBuilder {
                                   Type         = SshCertType.User,
                                   KeyId        = "nobody",
                                   Principals   = [ "achim" ],
                                   ValidAfter   = DateTimeOffset.UtcNow.AddDays(-1),
                                   ValidBefore  = DateTimeOffset.UtcNow.AddDays( 1)
                               };

                builder.CriticalOptions.Add(new KeyValuePair<String, Byte[]>(Option, [ 0, 0, 0, 0 ]));

                return builder.Sign(userKey.PublicKeyBlob, caKey);

            }

            Assert.Multiple(() => {
                Assert.That(SshCertificateRestrictions.FromCertificate(Confined("source-address")).AllowsSource(System.Net.IPAddress.Parse("192.0.2.1")), Is.False);
                Assert.That(() => SshCertificateRestrictions.FromCertificate(Confined("force-command")), Throws.InstanceOf<SshWireException>());
            });

        }

        #endregion

        #region ARequestForAKey_IsNotAnsweredForEver

        /// <summary>
        /// Whether a key would do costs no attempt, and could be asked for as long as somebody liked.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task ARequestForAKey_IsNotAnsweredForEver(CancellationToken CancellationToken)
        {

            var (client, server) = await ConnectedPairAsync(CancellationToken);

            using (client)
            using (server)
            {

                var policy          = new SshAuthenticationPolicy().WithAuthorizedKeys(AuthorizedKeysFile.Parse(KeyLine(out var key)));
                var authentication  = UserAuthentication.ServerAuthenticateAsync(server, policy, CancellationToken: CancellationToken).AsTask();

                await client.SendPacketAsync(ServiceRequest(), CancellationToken);
                await client.ReceivePacketAsync(CancellationToken);

                var probe           = Packet(SshMessageNumber.UserAuthRequest, (ref SshPacketWriter w) => {
                                          w.WriteString("achim"); w.WriteString("ssh-connection"); w.WriteString("publickey");
                                          w.WriteBoolean(false); w.WriteString("ssh-ed25519"); w.WriteBinaryString(key.PublicKeyBlob);
                                      });

                for (var i = 0; i < 1024; i++)
                    Assert.That((await AskAsync(client, probe, CancellationToken))[0], Is.EqualTo((Byte) SshMessageNumber.UserAuth60));

                await client.SendPacketAsync(probe, CancellationToken);

                Assert.That(async () => await authentication.WaitAsync(TimeSpan.FromSeconds(3), CancellationToken),
                            Throws.InstanceOf<SshAuthenticationException>());

            }

        }

        #endregion

        #region ACertificateOfAnRSAKey_SignsAsTheServerTakesIt

        /// <summary>
        /// A server names what it verifies, and not the certificates made with it. An RSA certificate was
        /// offered with SHA-512 to one that takes SHA-256 only.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task ACertificateOfAnRSAKey_SignsAsTheServerTakesIt(CancellationToken CancellationToken)
        {

            var (client, server) = await ConnectedPairAsync(CancellationToken);

            using (client)
            using (server)
            {

                var userKey  = SshHostKey.GenerateRsa(2048);
                var builder  = new OpenSshCertificateBuilder {
                                   Type         = SshCertType.User,
                                   KeyId        = "rsa",
                                   Principals   = [ "achim" ],
                                   ValidAfter   = DateTimeOffset.UtcNow.AddDays(-1),
                                   ValidBefore  = DateTimeOffset.UtcNow.AddDays( 1)
                               };

                var login    = UserAuthentication.ClientPublicKeyAuthenticateAsync(client,
                                                                                   User_Id.Parse("achim"),
                                                                                   new CertifiedKey(userKey, builder.Sign(userKey.PublicKeyBlob, SshHostKey.GenerateEd25519())),
                                                                                   CancellationToken: CancellationToken).AsTask();

                await server.ReceivePacketAsync(CancellationToken);
                await server.SendPacketAsync(new ExtInfoMessage(("server-sig-algs", "ssh-ed25519,rsa-sha2-256")).Encode(), CancellationToken);
                await server.SendPacketAsync(Packet(SshMessageNumber.ServiceAccept, (ref SshPacketWriter w) => w.WriteString("ssh-userauth")), CancellationToken);

                String Offered(Byte[] Request)
                {
                    var reader = new SshPacketReader(Request);
                    reader.ReadByte(); reader.ReadString(); reader.ReadString(); reader.ReadString(); reader.ReadBoolean();
                    return reader.ReadString();
                }

                Assert.That(Offered(await server.ReceivePacketAsync(CancellationToken)), Is.EqualTo("rsa-sha2-256-cert-v01@openssh.com"));

                await server.SendPacketAsync(Packet(SshMessageNumber.UserAuthFailure, (ref SshPacketWriter w) => { w.WriteString(""); w.WriteBoolean(false); }), CancellationToken);

                Assert.That(await login, Is.False);

            }

        }

        #endregion

        #region AClientThatSaysGoodbye_HasLeft

        /// <summary>
        /// A client whose user gave up at the password prompt says so with a DISCONNECT. That is no error of
        /// the protocol, and the audit does not call it one.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task AClientThatSaysGoodbye_HasLeft(CancellationToken CancellationToken)
        {

            var (clientPipe, serverPipe)  = DuplexPipe.CreateConnectedPair();
            var sink                      = new CollectingAuditSink();

            await using var server        = new SshServer(new SshServerOptions {
                                                HostKeys       = [ SshHostKey.GenerateEd25519() ],
                                                Authenticator  = TakesTheSecret(),
                                                AuditSink      = sink
                                            });

            var served                    = server.ServeAsync(serverPipe, CancellationToken: CancellationToken);

            using var client              = await SshTransport.ClientHandshakeAsync(clientPipe, VerifyHostKey: SshHostKeyVerification.AcceptAnyUnsafe, CancellationToken: CancellationToken);

            await client.SendPacketAsync(Packet(SshMessageNumber.Disconnect, (ref SshPacketWriter w) => {
                                             w.WriteUInt32((UInt32) DisconnectReason.AuthCancelledByUser); w.WriteString("the user gave up"); w.WriteString("");
                                         }), CancellationToken);

            await served.WaitAsync(TimeSpan.FromSeconds(5), CancellationToken);

            var left                      = sink.Events.OfType<DisconnectedEvent>().Single();

            Assert.Multiple(() => {
                Assert.That(left.Code,         Is.EqualTo((UInt32) DisconnectReason.ConnectionLost));
                Assert.That(left.Description,  Does.Contain("the user gave up"));
            });

        }

        #endregion

        #region TwoForcedCommands_LetNobodyIn

        /// <summary>
        /// A certificate confined to one command, and an entry for it that forces another: both cannot be
        /// kept, and sshd lets such a login fail. Here the certificate's was run and the other forgotten.
        /// </summary>
        [Test]
        [CancelAfter(10000)]
        public async Task TwoForcedCommands_LetNobodyIn(CancellationToken CancellationToken)
        {

            var (client, server) = await ConnectedPairAsync(CancellationToken);

            using (client)
            using (server)
            {

                var policy  = new SshAuthenticationPolicy().
                                  WithAuthorizedKeys(AuthorizedKeysFile.Parse("command=\"one\" " + KeyLine(out var key))).
                                  WithPassword      ((_, password, _) => ValueTask.FromResult(password == "secret"));

                var chain   = new KeyAndPassword(policy, new SshSessionRestrictions(ForcedCommand: "another"));

                var authentication = UserAuthentication.ServerAuthenticateAsync(server, chain, MaxAuthTries: 1, CancellationToken: CancellationToken).AsTask();

                Assert.That(await UserAuthentication.ClientPublicKeyAuthenticateAsync(client, User_Id.Parse("achim"), key, CancellationToken: CancellationToken), Is.False);

                var answer  = await AskAsync(client, Password("secret"), CancellationToken);

                Assert.That(answer[0], Is.EqualTo((Byte) SshMessageNumber.UserAuthFailure));
                Assert.That(async () => await authentication, Throws.InstanceOf<SshAuthenticationException>());

            }

        }

        /// <summary>
        /// Key, then password, each with restrictions of its own.
        /// </summary>
        private sealed class KeyAndPassword(SshAuthenticationPolicy Policy, SshSessionRestrictions OfThePassword) : ISshUserAuthenticator
        {

            public IReadOnlyList<String> OfferedMethods => Policy.OfferedMethods;

            public ValueTask<Boolean> AuthorizePublicKeyAsync(SshPublicKeyAuthRequest Request, CancellationToken CancellationToken = default)
                => Policy.AuthorizePublicKeyAsync(Request, CancellationToken);

            public ValueTask<Boolean> AuthorizePasswordAsync(User_Id Username, String Password, CancellationToken CancellationToken = default)
                => Policy.AuthorizePasswordAsync(Username, Password, CancellationToken);

            public ValueTask<SshSessionRestrictions> GetRestrictionsAsync(SshPublicKeyAuthRequest Request, CancellationToken CancellationToken = default)
                => ((ISshUserAuthenticator) Policy).GetRestrictionsAsync(Request, CancellationToken);

            public ValueTask<SshSessionRestrictions> GetRestrictionsAsync(User_Id Username, String Method, CancellationToken CancellationToken = default)
                => ValueTask.FromResult(OfThePassword);

            public IReadOnlyList<String> RemainingMethods(User_Id Username, IReadOnlySet<String> CompletedMethods)
                => [.. new[] { "publickey", "password" }.Where(method => !CompletedMethods.Contains(method))];

        }

        #endregion

    }

}
