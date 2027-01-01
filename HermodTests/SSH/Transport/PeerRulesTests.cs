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

using System.Buffers;
using System.Buffers.Binary;
using System.IO.Pipelines;
using System.Text;

using NUnit.Framework;

using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.SSH;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Tests
{

    /// <summary>
    /// What RFC 4253 asks of a peer before and between its messages, and what comes of a peer that does
    /// not keep to it: whole blocks, a first line, a message in every packet - and a reason that is heard.
    /// </summary>
    [TestFixture]
    [Category("Unit")]
    public class PeerRulesTests
    {

        #region (private) helpers

        private static async Task<(SshTransport Client, SshTransport Server)> ConnectedPairAsync(CancellationToken CancellationToken)
        {

            var (clientPipe, serverPipe) = DuplexPipe.CreateConnectedPair();
            var hostKey = Ed25519KeyPair.Generate();

            var clientTask = SshTransport.ClientHandshakeAsync(clientPipe, VerifyHostKey: SshHostKeyVerification.AcceptAnyUnsafe, CancellationToken: CancellationToken);
            var serverTask = SshTransport.ServerHandshakeAsync(serverPipe, hostKey, CancellationToken: CancellationToken);

            return (await clientTask, await serverTask);

        }

        private static Byte[] Disconnect(DisconnectReason Reason, String Description)
        {
            var abw = new ArrayBufferWriter<Byte>();
            var w   = new SshPacketWriter(abw);
            w.WriteByte  ((Byte)   SshMessageNumber.Disconnect);
            w.WriteUInt32((UInt32) Reason);
            w.WriteString(Description);
            w.WriteString("");
            return abw.WrittenSpan.ToArray();
        }

        // packet_length counts padding_length, payload and padding: 13 with the 4 of the length field is no
        // multiple of 8, and nor is 13 without them.
        private static Byte[] PlaintextOf13Bytes()
            => [ 4, 42, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4 ];

        #endregion


        #region APacketInTheClear_IsAWholeNumberOfBlocks

        /// <summary>
        /// RFC 4253, section 6: packet_length, padding_length, payload and padding together are a multiple
        /// of 8 bytes, "even when using stream ciphers".
        /// </summary>
        [Test]
        [CancelAfter(5000)]
        public async Task APacketInTheClear_IsAWholeNumberOfBlocks(CancellationToken CancellationToken)
        {

            var pipe = new Pipe();
            await pipe.Writer.WriteAsync(new Byte[] { 0, 0, 0, 13 }, CancellationToken);
            await pipe.Writer.WriteAsync(PlaintextOf13Bytes(),       CancellationToken);

            Assert.That(async () => await SshPacketFraming.ReadPacketAsync(pipe.Reader, NullTransportCipher.Instance, CancellationToken: CancellationToken),
                        Throws.InstanceOf<SshWireException>().With.Message.Contains("multiple"));

        }

        #endregion

        #region AChaChaPacket_IsAWholeNumberOfBlocks

        /// <summary>
        /// chacha20-poly1305@openssh.com pads to 8 bytes as well, without the length field. OpenSSH refuses
        /// any other length before it looks at the tag - a length that was tampered with mostly ends there.
        /// </summary>
        [Test]
        [CancelAfter(5000)]
        public async Task AChaChaPacket_IsAWholeNumberOfBlocks(CancellationToken CancellationToken)
        {

            var key        = Enumerable.Range(0, ChaCha20Poly1305Cipher.KeyLength).Select(i => (Byte) i).ToArray();
            var nonce      = new Byte[8];
            var plaintext  = PlaintextOf13Bytes();
            var packet     = new Byte[4 + 13 + 16];

            ChaCha20.Xor(key.AsSpan(32), nonce, 0, new Byte[] { 0, 0, 0, 13 }, packet.AsSpan(0, 4));
            ChaCha20.Xor(key.AsSpan(0, 32), nonce, 1, plaintext, packet.AsSpan(4, 13));

            var block      = new Byte[64];
            ChaCha20.Keystream(key.AsSpan(0, 32), nonce, 0, block);

            var poly       = new Poly1305();
            poly.Init(new KeyParameter(block, 0, 32));
            poly.BlockUpdate(packet, 0, 17);
            poly.DoFinal(packet, 17);

            var pipe       = new Pipe();
            await pipe.Writer.WriteAsync(packet, CancellationToken);

            using var cipher = new ChaCha20Poly1305Cipher(key);

            Assert.That(async () => await SshPacketFraming.ReadPacketAsync(pipe.Reader, cipher, CancellationToken: CancellationToken),
                        Throws.InstanceOf<SshWireException>().With.Message.Contains("multiple"));

        }

        #endregion

        #region AnEmptyPacket_IsRefused

        /// <summary>
        /// A packet without even a message number is nobody's message. It used to reach whoever read next,
        /// as an array with no first byte.
        /// </summary>
        [Test]
        [CancelAfter(10000)]
        public async Task AnEmptyPacket_IsRefused(CancellationToken CancellationToken)
        {

            var (client, server) = await ConnectedPairAsync(CancellationToken);

            using (client)
            using (server)
            {

                await client.SendPacketAsync(Array.Empty<Byte>(), CancellationToken);

                Assert.That(async () => await server.ReceivePacketAsync(CancellationToken),
                            Throws.InstanceOf<SshWireException>().With.Message.Contains("empty"));

            }

        }

        #endregion

        #region AServer_TakesNoLineBeforeTheClientsIdentification

        /// <summary>
        /// RFC 4253, section 4.2 lets the <i>server</i> send lines before its identification. A client
        /// starts with it - and who does not is no SSH client, however long one listens to it.
        /// </summary>
        [Test]
        [CancelAfter(10000)]
        public async Task AServer_TakesNoLineBeforeTheClientsIdentification(CancellationToken CancellationToken)
        {

            var (clientPipe, serverPipe) = DuplexPipe.CreateConnectedPair();

            var handshake = SshTransport.ServerHandshakeAsync(serverPipe, Ed25519KeyPair.Generate(), CancellationToken: CancellationToken).AsTask();

            await clientPipe.Output.WriteAsync(Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"), CancellationToken);

            Assert.That(async () => await handshake.WaitAsync(TimeSpan.FromSeconds(3), CancellationToken),
                        Throws.InstanceOf<SshWireException>());

        }

        #endregion

        #region AClient_StillTakesTheServersLines

        /// <summary>
        /// The lines before a server's identification stay allowed.
        /// </summary>
        [Test]
        [CancelAfter(10000)]
        public async Task AClient_StillTakesTheServersLines(CancellationToken CancellationToken)
        {

            var pipe = new Pipe();
            await pipe.Writer.WriteAsync(Encoding.ASCII.GetBytes("Welcome!\r\nNo entry.\r\nSSH-2.0-Peer_1\r\n"), CancellationToken);

            var remote = await SshVersionExchange.ReadAsync(pipe.Reader, CancellationToken);

            Assert.That(remote.Identification.SoftwareVersion, Is.EqualTo("Peer_1"));

        }

        #endregion

        #region AReasonGivenDuringTheKeyExchange_ReachesTheCaller

        /// <summary>
        /// A server that cannot agree on the algorithms says so and goes. Its words, not "expected
        /// SSH_MSG_KEX_ECDH_REPLY", are what whoever reads the error needs.
        /// </summary>
        [TestCase(false)]
        [TestCase(true)]
        [CancelAfter(10000)]
        public async Task AReasonGivenDuringTheKeyExchange_ReachesTheCaller(Boolean AfterItsKexInit, CancellationToken CancellationToken)
        {

            var (clientPipe, serverPipe) = DuplexPipe.CreateConnectedPair();

            var handshake = SshTransport.ClientHandshakeAsync(clientPipe, VerifyHostKey: SshHostKeyVerification.AcceptAnyUnsafe, CancellationToken: CancellationToken).AsTask();

            await SshVersionExchange.WriteAsync(serverPipe.Output, SshIdentificationString.Default, CancellationToken);
            await SshVersionExchange.ReadAsync (serverPipe.Input,  CancellationToken);

            if (AfterItsKexInit)
                SshPacketFraming.WritePacket(serverPipe.Output, NullTransportCipher.Instance, KexInitMessage.CreateLocal(IsServer: true).Encode());

            SshPacketFraming.WritePacket(serverPipe.Output, NullTransportCipher.Instance, Disconnect(DisconnectReason.KeyExchangeFailed, "no cipher you would like"));
            await serverPipe.Output.FlushAsync(CancellationToken);

            Assert.That(async () => await handshake,
                        Throws.InstanceOf<SshWireException>().With.Message.Contains("no cipher you would like"));

        }

        #endregion

        #region AReasonGivenDuringAuthentication_ReachesTheCaller

        /// <summary>
        /// OpenSSH ends a login with "Too many authentication failures" that way.
        /// </summary>
        [Test]
        [CancelAfter(10000)]
        public async Task AReasonGivenDuringAuthentication_ReachesTheCaller(CancellationToken CancellationToken)
        {

            var (client, server) = await ConnectedPairAsync(CancellationToken);

            using (client)
            using (server)
            {

                await server.SendPacketAsync(Disconnect(DisconnectReason.NoMoreAuthMethodsAvailable, "Too many authentication failures"), CancellationToken);

                Assert.That(async () => await UserAuthentication.ClientPasswordAuthenticateAsync(client, User_Id.Parse("achim"), "secret", CancellationToken: CancellationToken),
                            Throws.InstanceOf<SshWireException>().With.Message.Contains("Too many authentication failures"));

            }

        }

        #endregion

    }

}
