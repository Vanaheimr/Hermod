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
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SSH;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Tests
{

    /// <summary>
    /// What a key is trusted for, and what becomes of one that is damaged, revoked, or of a kind nobody here
    /// knows: known_hosts, SSHFP, host key rotation, signatures, private key files and the agent.
    /// </summary>
    [TestFixture]
    [Category("Unit")]
    public class KeyRulesTests
    {

        #region (private) helpers

        private const String Host = "srv.example.org";

        private static String LineOf(ISshHostKey Key)
            => new SshPublicKey(Key.PublicKeyBlob).ToAuthorizedKeyLine();

        private static SshCertificate HostCertificate(ISshHostKey Key, ISshHostKey CA, String Principal = Host)
            => new OpenSshCertificateBuilder {
                   Type         = SshCertType.Host,
                   KeyId        = "a host",
                   Principals   = [ Principal ],
                   ValidAfter   = DateTimeOffset.UtcNow - TimeSpan.FromHours(1),
                   ValidBefore  = DateTimeOffset.UtcNow + TimeSpan.FromHours(1)
               }.Sign(Key.PublicKeyBlob, CA);

        private static HostKeyDecision Decide(String KnownHosts, Byte[] HostKeyBlob, String Host = Host)
            => HostKeyPolicy.Pin().OrKnownHosts(KnownHostsFile.Parse(KnownHosts)).Decide(Host, IPPort.SSH, HostKeyBlob);

        private delegate void Writing(ref SshPacketWriter Writer);

        private static Byte[] Blob(Writing Write)
        {
            var abw    = new ArrayBufferWriter<Byte>();
            var writer = new SshPacketWriter(abw);
            Write(ref writer);
            return abw.WrittenSpan.ToArray();
        }

        private static async Task<(Stream Ours, Stream Agents)> StreamsAsync(CancellationToken CancellationToken)
        {
            var listener = new TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();
            var client   = new TcpClient();
            await client.ConnectAsync((System.Net.IPEndPoint) listener.LocalEndpoint, CancellationToken);
            var server   = await listener.AcceptTcpClientAsync(CancellationToken);
            listener.Stop();
            return (client.GetStream(), server.GetStream());
        }

        private static async Task ReadRequestAsync(Stream Stream, CancellationToken CancellationToken)
        {
            var length = new Byte[4];
            await Stream.ReadExactlyAsync(length, CancellationToken);
            await Stream.ReadExactlyAsync(new Byte[System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(length)], CancellationToken);
        }

        private static async Task<(SshChannelMultiplexer Client, SshChannelMultiplexer Server)> ConnectedAsync(IReadOnlyList<ISshHostKey>  HostKeys,
                                                                                                                 String[]?                   Algorithms,
                                                                                                                 CancellationToken           CancellationToken)
        {
            var (clientPipe, serverPipe) = DuplexPipe.CreateConnectedPair();
            var server = SshTransport.ServerHandshakeAsync(serverPipe, HostKeys, CancellationToken: CancellationToken).AsTask();
            var client = await SshTransport.ClientHandshakeAsync(clientPipe, VerifyHostKey: SshHostKeyVerification.AcceptAnyUnsafe, HostKeyAlgorithms: Algorithms, CancellationToken: CancellationToken);
            return (new SshChannelMultiplexer(client).Start(), new SshChannelMultiplexer(await server).Start());
        }

        #endregion


        #region ARevokedKey_TakesItsCertificatesWithIt (OfTheCA)

        /// <summary>
        /// "@revoked" holds for a certificate too, whether it names the key that is certified or the CA that
        /// certified it, as with OpenSSH. Only plain keys were looked up: whoever had stolen a host's key, or
        /// its CA's, went on being that host by showing the certificate.
        /// </summary>
        [TestCase(false)]
        [TestCase(true)]
        public void ARevokedKey_TakesItsCertificatesWithIt(Boolean OfTheCA)
        {

            var ca          = SshHostKey.GenerateEd25519();
            var hostKey     = SshHostKey.GenerateEd25519();
            var certificate = HostCertificate(hostKey, ca);
            var trusted     = $"@cert-authority *.example.org {LineOf(ca)}\n";
            var revoked     = $"@revoked * {LineOf(OfTheCA ? ca : hostKey)}\n";

            Assert.Multiple(() => {
                Assert.That(Decide(trusted,           certificate.Blob).Accepted,  Is.True,  "trusted while nobody revoked it");
                Assert.That(Decide(trusted + revoked, certificate.Blob).Accepted,  Is.False, "revoked");
                Assert.That(Decide(revoked + trusted, certificate.Blob).Accepted,  Is.False, "revoked, in whatever order");
                Assert.That(Decide(trusted + revoked, certificate.Blob).Reason,    Does.Contain("revoked"));
                Assert.That(Decide(revoked,           certificate.Blob).Reason,    Does.Contain("revoked"), "and where no CA is trusted at all");
            });

        }

        #endregion

        #region AMarkerNobodyKnows_MakesNoTrustedKey

        /// <summary>
        /// A line with a marker that is not known says something about a key that is not understood. It was
        /// read as if it had none, and the key was trusted.
        /// </summary>
        [Test]
        public void AMarkerNobodyKnows_MakesNoTrustedKey()
        {

            var hostKey = SshHostKey.GenerateEd25519();

            Assert.That(Decide($"@distrusted {Host} {LineOf(hostKey)}\n", hostKey.PublicKeyBlob).Accepted,  Is.False);
            Assert.That(Decide($"{Host} {LineOf(hostKey)}\n",             hostKey.PublicKeyBlob).Accepted,  Is.True);

        }

        #endregion

        #region AHashedLineThatIsDamaged_CostsThatLineAlone

        /// <summary>
        /// One hashed name that is no base64 made every look into the file fail, for every host.
        /// </summary>
        [TestCase("|1|%%%|c2FsdA==")]
        [TestCase("|1|c2FsdA==|%%%")]
        public void AHashedLineThatIsDamaged_CostsThatLineAlone(String Damaged)
        {

            var hostKey = SshHostKey.GenerateEd25519();

            Assert.That(Decide($"{Damaged} {LineOf(hostKey)}\n{Host} {LineOf(hostKey)}\n", hostKey.PublicKeyBlob).Accepted,  Is.True);

        }

        #endregion

        #region AHashedName_IsFoundHoweverItIsSpelled

        /// <summary>
        /// ssh hashes names in lower case. A name in capitals was not found - and a host that suddenly shows
        /// another key was a new host, and no warning.
        /// </summary>
        [Test]
        public void AHashedName_IsFoundHoweverItIsSpelled()
        {

            var salt    = RandomNumberGenerator.GetBytes(20);
            var hash    = HMACSHA1.HashData(salt, Encoding.UTF8.GetBytes(Host));
            var hostKey = SshHostKey.GenerateEd25519();
            var line    = $"|1|{Convert.ToBase64String(salt)}|{Convert.ToBase64String(hash)} {LineOf(hostKey)}\n";

            Assert.Multiple(() => {
                Assert.That(Decide(line, hostKey.PublicKeyBlob,                         "SRV.Example.org").Accepted,  Is.True);
                Assert.That(Decide(line, SshHostKey.GenerateEd25519().PublicKeyBlob,    "SRV.Example.org").Reason,    Does.Contain("another key"));
            });

        }

        #endregion

        #region AHostCertificate_IsForTheNameHoweverItIsSpelled

        /// <summary>
        /// Host names know no case, and neither does the principal of a host certificate.
        /// </summary>
        [Test]
        public void AHostCertificate_IsForTheNameHoweverItIsSpelled()
        {

            var ca          = SshHostKey.GenerateEd25519();
            var certificate = HostCertificate(SshHostKey.GenerateEd25519(), ca);
            var trusted     = $"@cert-authority *.example.org {LineOf(ca)}\n";

            Assert.Multiple(() => {
                Assert.That(Decide(trusted, certificate.Blob, "Srv.Example.ORG").  Accepted,  Is.True);
                Assert.That(Decide(trusted, certificate.Blob, "other.example.org").Accepted,  Is.False);
            });

        }

        #endregion


        #region TheFingerprintsOfAnotherName_AreNotTheHosts

        /// <summary>
        /// An answer may hold records of any name, each of them signed by the zone it is from. Those of the
        /// host are the ones it was asked for, and those of the name that is an alias of - not those somebody
        /// put in beside them, for a name of their own.
        /// </summary>
        [Test]
        public void TheFingerprintsOfAnotherName_AreNotTheHosts()
        {

            static SSHFP Of(String Name, Byte First)
                => new (DomainName.Parse(Name), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), (SSHFP_Algorithm) 4, (SSHFP_FingerprintType) 2, [ First, .. new Byte[31] ]);

            static CNAME Alias(String Name, String Target)
                => new (DomainName.Parse(Name), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), DomainName.Parse(Target));

            static Byte[] Firsts(IEnumerable<IDNSResourceRecord> Answers)
                => [.. HermodSshfpResolver.RecordsOf(DomainName.Parse("srv.example.org."), Answers).Select(record => record.Fingerprint[0]) ];

            Assert.Multiple(() => {
                Assert.That(Firsts([ Of("SRV.example.org.", 1), Of("attacker.example.", 2) ]),                                         Is.EqualTo(new Byte[] { 1 }));
                Assert.That(Firsts([ Of("host7.example.net.", 3), Alias("srv.example.org.", "host7.example.net."), Of("x.example.", 4) ]),  Is.EqualTo(new Byte[] { 3 }));
                Assert.That(Firsts([ Alias("srv.example.org.", "b.example."), Alias("b.example.", "srv.example.org."), Of("x.example.", 5) ]),  Is.Empty, "a circle ends");
            });

        }

        #endregion


        #region AKeyOfAKindNobodyKnows_DoesNotSpoilTheOthers

        /// <summary>
        /// A server may hold a key of a kind this side cannot verify. It is not asked to prove that one: one
        /// proof that could not be checked voided all of them, and the client learned of no key at all.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task AKeyOfAKindNobodyKnows_DoesNotSpoilTheOthers(CancellationToken CancellationToken)
        {

            ISshHostKey[] hostKeys = [ SshHostKey.GenerateEd25519(), SshHostKey.GenerateEcdsa("ecdsa-sha2-nistp256") ];
            var stranger           = Blob((ref SshPacketWriter w) => { w.WriteString("ssh-tomorrow"); w.WriteBinaryString([ 1, 2, 3 ]); });

            var (client, server)   = await ConnectedAsync(hostKeys, [ "ssh-ed25519" ], CancellationToken);
            await using var _      = client;
            await using var __     = server;

            SshHostKeyRotation.ServeHostKeyProofs(server, hostKeys);

            var update = await SshHostKeyRotation.HandleAnnouncementAsync(client,
                                                                          SshHostKeyRotation.EncodeKeyList([ hostKeys[0].PublicKeyBlob, stranger, hostKeys[1].PublicKeyBlob ]),
                                                                          hostKeys[0].PublicKeyBlob,
                                                                          CancellationToken);

            Assert.Multiple(() => {
                Assert.That(update.AnnouncedKeys,  Has.Count.EqualTo(3));
                Assert.That(update.ProvenKeys,     Is.EqualTo(new[] { hostKeys[0].PublicKeyBlob, hostKeys[1].PublicKeyBlob }));
            });

        }

        #endregion

        #region AnRSAKeyIsProven_TheWayItWasNegotiated

        /// <summary>
        /// OpenSSH checks the proof of an RSA key with the signature algorithm of the key exchange, and no
        /// other: a connection made with rsa-sha2-256 was sent rsa-sha2-512, and the key not learned.
        /// </summary>
        [TestCase("rsa-sha2-256")]
        [TestCase("rsa-sha2-512")]
        [CancelAfter(20000)]
        public async Task AnRSAKeyIsProven_TheWayItWasNegotiated(String Algorithm, CancellationToken CancellationToken)
        {

            ISshHostKey[] hostKeys = [ SshHostKey.GenerateRsa(2048) ];

            var (client, server)   = await ConnectedAsync(hostKeys, [ Algorithm ], CancellationToken);
            await using var _      = client;
            await using var __     = server;

            SshHostKeyRotation.ServeHostKeyProofs(server, hostKeys);

            var reply = await client.SendGlobalRequestWithReplyAsync(SshHostKeyRotation.ProveRequestName, true, SshHostKeyRotation.EncodeKeyList([ hostKeys[0].PublicKeyBlob ]), CancellationToken);

            Assert.That(reply.Success, Is.True);
            Assert.That(new SshPacketReader(SshHostKeyRotation.DecodeKeyList(reply.Data)[0]).ReadString(), Is.EqualTo(Algorithm));

        }

        #endregion


        #region ASignatureThatIsNone_IsFalse

        /// <summary>
        /// Numbers that are negative, and points that are on no curve: no signature, and no exception that
        /// whoever asked would have to know of either.
        /// </summary>
        [Test]
        public void ASignatureThatIsNone_IsFalse()
        {

            var data      = "signed"u8.ToArray();
            var ecdsa     = SshHostKey.GenerateEcdsa("ecdsa-sha2-nistp256");
            var negative  = Blob((ref SshPacketWriter w) => { w.WriteString("ecdsa-sha2-nistp256");
                                                              w.WriteBinaryString(Blob((ref SshPacketWriter i) => { i.WriteMPInt(new BigInteger(-5)); i.WriteMPInt(new BigInteger(7)); })); });
            var offCurve  = Blob((ref SshPacketWriter w) => { w.WriteString("ecdsa-sha2-nistp256"); w.WriteString("nistp256"); w.WriteBinaryString(Enumerable.Repeat((Byte) 4, 65).ToArray()); });
            var negativeE = Blob((ref SshPacketWriter w) => { w.WriteString("ssh-rsa"); w.WriteMPInt(new BigInteger(-3)); w.WriteMPInt(new BigInteger(-1) << 2047); });
            var rsaProof  = SshHostKey.GenerateRsa(2048).Sign("rsa-sha2-256", data);

            Assert.Multiple(() => {
                Assert.That(SshSignature.Verify(ecdsa.PublicKeyBlob,  data, negative),                                     Is.False, "a negative r");
                Assert.That(SshSignature.Verify(offCurve,             data, ecdsa.Sign("ecdsa-sha2-nistp256", data)),      Is.False, "a point beside the curve");
                Assert.That(SshSignature.Verify(negativeE,            data, rsaProof),                                     Is.False, "a negative exponent");
            });

        }

        #endregion

        #region AShortRSAKey_ProvesNothing

        /// <summary>
        /// An RSA key below 1024 bits is factored on a desk. OpenSSH takes none; here one of 512 was as good
        /// as any, for a host as for a user.
        /// </summary>
        [Test]
        public void AShortRSAKey_ProvesNothing()
        {

            static Boolean Proves(Int32 Bits)
            {

                using var rsa  = RSA.Create(Bits);
                var parameters = rsa.ExportParameters(false);
                var data       = "signed"u8.ToArray();
                var key        = Blob((ref SshPacketWriter w) => { w.WriteString("ssh-rsa");
                                                                   w.WriteMPInt(new BigInteger(parameters.Exponent!, isUnsigned: true, isBigEndian: true));
                                                                   w.WriteMPInt(new BigInteger(parameters.Modulus!,  isUnsigned: true, isBigEndian: true)); });
                var signature  = Blob((ref SshPacketWriter w) => { w.WriteString("rsa-sha2-256");
                                                                   w.WriteBinaryString(rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)); });

                return SshSignature.Verify(key, data, signature);

            }

            Assert.That(Proves(1024), Is.True);

            try
            {
                Assert.That(Proves(768), Is.False);
            }
            catch (CryptographicException)
            {
                Assert.Ignore("No key that short can be made on this system.");
            }

        }

        #endregion


        #region ADamagedKeyFile_IsSaidToBeOne

        /// <summary>
        /// A key file that was damaged is said to be damaged, whatever in it is - and not by whichever
        /// exception the first thing that did not fit happened to throw.
        /// </summary>
        [TestCase("-----BEGIN OPENSSH PRIVATE KEY-----\n%%%%\n-----END OPENSSH PRIVATE KEY-----\n")]
        [TestCase(null)]
        public void ADamagedKeyFile_IsSaidToBeOne(String? Text)
        {

            // An Ed25519 key whose seed is a few bytes short.
            Text ??= "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
                     Convert.ToBase64String([ .. "openssh-key-v1\0"u8, .. Blob((ref SshPacketWriter w) => {
                         w.WriteString("none"); w.WriteString("none"); w.WriteBinaryString([]); w.WriteUInt32(1); w.WriteBinaryString([]);
                         w.WriteBinaryString(Blob((ref SshPacketWriter i) => {
                             i.WriteUInt32(7); i.WriteUInt32(7); i.WriteString("ssh-ed25519"); i.WriteBinaryString(new Byte[32]); i.WriteBinaryString(new Byte[9]); i.WriteString(""); }));
                     }) ]) +
                     "\n-----END OPENSSH PRIVATE KEY-----\n";

            Assert.Throws<SshWireException>(() => OpenSshPrivateKey.Parse(Text));

        }

        #endregion

        #region AJumpHost_IsReadAsSshReadsIt

        /// <summary>
        /// The user's name may hold an @, the host's may not: the last one divides them. And what cannot be
        /// read is said to be wrong, rather than read in part.
        /// </summary>
        [Test]
        public void AJumpHost_IsReadAsSshReadsIt()
        {

            var jumpHost = SSHJumpHost.Parse("alice@corp.example@jump.example:2222");

            Assert.Multiple(() => {

                Assert.That(jumpHost.Username?.ToString(),  Is.EqualTo("alice@corp.example"));
                Assert.That(jumpHost.Host,                  Is.EqualTo("jump.example"));
                Assert.That(jumpHost.Port.ToUInt16(),       Is.EqualTo(2222));

                foreach (var wrong in new[] { "[::1", "jump.example:ssh", "jump.example:99999", "jump.example:0", "@jump.example", "alice@", "", "[::1]22" })
                    Assert.Throws<FormatException>(() => SSHJumpHost.Parse(wrong), wrong);

            });

        }

        #endregion


        #region AnAgentLeftInTheMiddle_AnswersNothingElse

        /// <summary>
        /// The agent numbers no answers: the next one is the answer to the last question. Where somebody
        /// stopped waiting for one, whoever asked next was given it - a signature over something else.
        /// </summary>
        [Test]
        [CancelAfter(10000)]
        public async Task AnAgentLeftInTheMiddle_AnswersNothingElse(CancellationToken CancellationToken)
        {

            var (ours, agents)   = await StreamsAsync(CancellationToken);
            await using var agent = new SshAgentClient(ours);

            using var impatient  = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            var first            = agent.SignAsync([ 1 ], "first"u8.ToArray(), 0, impatient.Token).AsTask();

            await ReadRequestAsync(agents, CancellationToken);
            await impatient.CancelAsync();
            await Assert.CatchAsync<OperationCanceledException>(() => first);

            // The answer to the first, late; the second question is never answered.
            await agents.WriteAsync(new Byte[] { 0, 0, 0, 10, 14, 0, 0, 0, 5, (Byte) 'f', (Byte) 'i', (Byte) 'r', (Byte) 's', (Byte) 't' }, CancellationToken);

            await Assert.ThrowsAsync<SshAgentException>(async () => await agent.SignAsync([ 1 ], "second"u8.ToArray(), 0, CancellationToken));

        }

        #endregion

        #region AnAgentsAnswer_IsOfAReasonableLength (Answer)

        /// <summary>
        /// Four bytes of length are no reason to set two gigabytes aside, and neither is a number of keys.
        /// </summary>
        [TestCase("7FFFFFC70C")]
        [TestCase("000000050C7FFFFFFF")]
        [CancelAfter(10000)]
        public async Task AnAgentsAnswer_IsOfAReasonableLength(String Answer, CancellationToken CancellationToken)
        {

            var (ours, agents)   = await StreamsAsync(CancellationToken);
            await using var agent = new SshAgentClient(ours);

            var listing          = agent.ListIdentitiesAsync(CancellationToken).AsTask();

            await ReadRequestAsync(agents, CancellationToken);
            await agents.WriteAsync(Convert.FromHexString(Answer), CancellationToken);

            await Assert.ThrowsAsync<SshAgentException>(() => listing.WaitAsync(TimeSpan.FromSeconds(5), CancellationToken));

        }

        #endregion

        #region AnRSACertificateInTheAgent_IsOfferedWithSHA2

        /// <summary>
        /// ssh-add loads a certificate beside its key. One of an RSA key was offered as ssh-rsa-cert-v01,
        /// which is SHA-1 and taken by nobody, and would have been signed for accordingly.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task AnRSACertificateInTheAgent_IsOfferedWithSHA2(CancellationToken CancellationToken)
        {

            var certificate      = HostCertificate(SshHostKey.GenerateRsa(2048), SshHostKey.GenerateEd25519());
            var (ours, agents)   = await StreamsAsync(CancellationToken);
            await using var agent = new SshAgentClient(ours);
            var key              = agent.GetKey(certificate.Blob);

            Assert.That(key.AlgorithmNames, Is.EqualTo(new[] { "rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-256-cert-v01@openssh.com" }));

            var signing          = Task.Run(() => key.Sign("rsa-sha2-256-cert-v01@openssh.com", "data"u8), CancellationToken);
            var request          = new Byte[4 + 1 + 4 + certificate.Blob.Length + 4 + 4 + 4];
            await agents.ReadExactlyAsync(request, CancellationToken);
            await agents.WriteAsync(new Byte[] { 0, 0, 0, 5, 14, 0, 0, 0, 0 }, CancellationToken);
            await signing;

            Assert.That(request[^1], Is.EqualTo(SshAgentClient.FlagRsaSha2_256));

        }

        #endregion

    }

}
