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
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.SSH;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Tests
{

    /// <summary>
    /// The multiplexer against a peer whose every packet the test writes itself: what RFC 4254 says about
    /// the order of messages, kept by our side and enforced on the other.
    /// </summary>
    [TestFixture]
    [Category("Unit")]
    public class ChannelRulesTests
    {

        #region (private) helpers

        /// <summary>
        /// Our multiplexer on one end, a bare transport on the other, and a channel between them: 99 on the
        /// peer's side, with the given window for what we send.
        /// </summary>
        private sealed class Peer : IAsyncDisposable
        {

            public required SshTransport           Bare     { get; init; }
            public required SshTransport           Ours     { get; init; }
            public required SshChannelMultiplexer  Mux      { get; init; }

            public static async Task<Peer> ConnectAsync(CancellationToken CancellationToken)
            {

                var (ourPipe, peerPipe) = DuplexPipe.CreateConnectedPair();

                var oursTask = SshTransport.ServerHandshakeAsync(ourPipe, Ed25519KeyPair.Generate(), CancellationToken: CancellationToken);
                var bareTask = SshTransport.ClientHandshakeAsync(peerPipe, VerifyHostKey: SshHostKeyVerification.AcceptAnyUnsafe, CancellationToken: CancellationToken);

                var bare     = await bareTask;
                var ours     = await oursTask;

                Assert.That(bare.TryHandleExtInfo(await bare.ReceivePacketAsync(CancellationToken)), Is.True);

                return new Peer {
                           Bare  = bare,
                           Ours  = ours,
                           Mux   = new SshChannelMultiplexer(ours) { RekeyLimits = null }.Start()
                       };

            }

            public async Task<(SshMuxChannel Channel, UInt32 Id)> OpenAsync(UInt32 RemoteId, UInt32 Window, CancellationToken CancellationToken)
            {

                var opening  = Mux.OpenChannelAsync("session", CancellationToken: CancellationToken).AsTask();
                var open     = await Bare.ReceivePacketAsync(CancellationToken);
                var id       = SenderOf(open);

                await Bare.SendPacketAsync(SshChannelWire.ChannelOpenConfirmation(id, RemoteId, Window, 32768), CancellationToken);

                return (await opening, id);

            }

            private static UInt32 SenderOf(Byte[] Open)
            {
                var reader = new SshPacketReader(Open);
                Assert.That(reader.ReadByte(), Is.EqualTo((Byte) SshMessageNumber.ChannelOpen));
                reader.ReadString();
                return reader.ReadUInt32();
            }

            public async ValueTask DisposeAsync()
            {
                await Mux.DisposeAsync();
                Ours.Dispose();
                Bare.Dispose();
            }

        }

        private static Byte[] Eof(UInt32 Id) => SshChannelWire.Eof(Id);

        #endregion


        #region DataAfterTheEof_CostsThePeerThatDataAlone

        /// <summary>
        /// "No more data" and then more: the channel's reader has seen its end, and what comes after it is
        /// dropped, as OpenSSH drops it. It used to end the whole connection, and every channel on it.
        /// </summary>
        [Test]
        [CancelAfter(10000)]
        public async Task DataAfterTheEof_CostsThePeerThatDataAlone(CancellationToken CancellationToken)
        {

            await using var peer    = await Peer.ConnectAsync(CancellationToken);
            var (first,  firstId)   = await peer.OpenAsync(1, 65536, CancellationToken);
            var (second, secondId)  = await peer.OpenAsync(2, 65536, CancellationToken);

            await peer.Bare.SendPacketAsync(SshChannelWire.ChannelData        (firstId, "before"u8),                     CancellationToken);
            await peer.Bare.SendPacketAsync(Eof                               (firstId),                                 CancellationToken);
            await peer.Bare.SendPacketAsync(SshChannelWire.ChannelData        (firstId, "after"u8),                      CancellationToken);
            await peer.Bare.SendPacketAsync(SshChannelWire.ChannelExtendedData(firstId, 1, "after"u8),                   CancellationToken);
            await peer.Bare.SendPacketAsync(SshChannelWire.ChannelData        (secondId, "still here"u8),                CancellationToken);
            await peer.Bare.SendPacketAsync(Eof                               (secondId),                                CancellationToken);

            Assert.Multiple(async () => {
                Assert.That(await new StreamReader(first. Input).ReadToEndAsync(CancellationToken), Is.EqualTo("before"));
                Assert.That(await new StreamReader(second.Input).ReadToEndAsync(CancellationToken), Is.EqualTo("still here"));
                Assert.That(peer.Mux.EndReason, Is.Null);
            });

        }

        #endregion

        #region AnOpenChannel_IsNotAnsweredTwice

        /// <summary>
        /// A second answer to one CHANNEL_OPEN. A confirmation would redirect what we send to another of the
        /// peer's channels; a failure took an open channel off the list, and its reader waited for ever.
        /// </summary>
        [TestCase(false)]
        [TestCase(true)]
        [CancelAfter(10000)]
        public async Task AnOpenChannel_IsNotAnsweredTwice(Boolean WithAFailure, CancellationToken CancellationToken)
        {

            await using var peer  = await Peer.ConnectAsync(CancellationToken);
            var (channel, id)     = await peer.OpenAsync(1, 65536, CancellationToken);

            await peer.Bare.SendPacketAsync(WithAFailure
                                                ? SshChannelWire.ChannelOpenFailure     (id, 1, "on second thought")
                                                : SshChannelWire.ChannelOpenConfirmation(id, 2, 65536, 32768),
                                            CancellationToken);

            Assert.That(async () => await channel.Input.ReadAsync(new Byte[16], CancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(3), CancellationToken),
                        Throws.InstanceOf<SshWireException>());

        }

        #endregion

        #region NothingFollowsTheClose_ThoughAnExchangeHeldItBack

        /// <summary>
        /// Data waits for a running key exchange to end, a CLOSE is queued and goes out first after it. What
        /// then followed for a closed channel made OpenSSH drop the connection: "packet referred to
        /// nonexistent channel".
        /// </summary>
        [Test]
        [CancelAfter(15000)]
        public async Task NothingFollowsTheClose_ThoughAnExchangeHeldItBack(CancellationToken CancellationToken)
        {

            await using var peer  = await Peer.ConnectAsync(CancellationToken);
            var (channel, _)      = await peer.OpenAsync(1, 65536, CancellationToken);

            Assert.That(await peer.Ours.StartRekeyAsync(CancellationToken), Is.True);

            var sending           = channel.SendDataAsync("too late"u8.ToArray(), CancellationToken).AsTask();
            Assert.That(sending.IsCompleted, Is.False, "the data waits for the exchange");

            await channel.CloseAsync(CancellationToken);

            var kexInit           = await peer.Bare.ReceivePacketAsync(CancellationToken);
            Assert.That(kexInit[0], Is.EqualTo((Byte) SshMessageNumber.KexInit));
            await peer.Bare.RespondToRekeyAsync(kexInit, CancellationToken);

            Assert.That(async () => await sending, Throws.InstanceOf<SshChannelClosedException>());

            // Something after it all, to read up to.
            await peer.Mux.SendGlobalRequestAsync("the-end@example.org", false, [], CancellationToken);

            var received          = new List<SshMessageNumber>();
            do received.Add((SshMessageNumber) (await peer.Bare.ReceivePacketAsync(CancellationToken))[0]);
            while (received[^1] != SshMessageNumber.GlobalRequest);

            Assert.That(received, Is.EqualTo(new[] { SshMessageNumber.ChannelEof, SshMessageNumber.ChannelClose, SshMessageNumber.GlobalRequest }));

        }

        #endregion

        #region AWriteThatWasCancelled_GivesItsWindowBack

        /// <summary>
        /// The window a write takes before it waits for its turn: cancelled while waiting, it has sent
        /// nothing, and the peer will never adjust the window for it.
        /// </summary>
        [Test]
        [CancelAfter(15000)]
        public async Task AWriteThatWasCancelled_GivesItsWindowBack(CancellationToken CancellationToken)
        {

            await using var peer  = await Peer.ConnectAsync(CancellationToken);
            var (channel, _)      = await peer.OpenAsync(1, 100, CancellationToken);

            Assert.That(await peer.Ours.StartRekeyAsync(CancellationToken), Is.True);

            using var giveUp      = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            var sending           = channel.SendDataAsync(new Byte[100], giveUp.Token).AsTask();
            await giveUp.CancelAsync();
            Assert.That(async () => await sending, Throws.InstanceOf<OperationCanceledException>());

            await peer.Bare.RespondToRekeyAsync(await peer.Bare.ReceivePacketAsync(CancellationToken), CancellationToken);

            await channel.SendDataAsync(new Byte[100], CancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(3), CancellationToken);

            var data              = await peer.Bare.ReceivePacketAsync(CancellationToken);

            Assert.Multiple(() => {
                Assert.That(data[0],     Is.EqualTo((Byte) SshMessageNumber.ChannelData));
                Assert.That(data.Length, Is.EqualTo(1 + 4 + 4 + 100));
            });

        }

        #endregion

        #region TheReasonOfADisconnect_ReachesWhoeverWaits

        /// <summary>
        /// The peer says why it goes: a limit, an idle timeout, a shutdown. Whoever waits on the connection
        /// is told that, not merely that a channel was closed.
        /// </summary>
        [Test]
        [CancelAfter(10000)]
        public async Task TheReasonOfADisconnect_ReachesWhoeverWaits(CancellationToken CancellationToken)
        {

            await using var peer  = await Peer.ConnectAsync(CancellationToken);
            var (channel, _)      = await peer.OpenAsync(1, 65536, CancellationToken);

            var reading           = channel.Input.ReadAsync(new Byte[16], CancellationToken).AsTask();
            var asking            = peer.Mux.SendGlobalRequestAsync("anybody@example.org", true, [], CancellationToken).AsTask();

            var abw               = new ArrayBufferWriter<Byte>();
            var w                 = new SshPacketWriter(abw);
            w.WriteByte  ((Byte)   SshMessageNumber.Disconnect);
            w.WriteUInt32((UInt32) DisconnectReason.ByApplication);
            w.WriteString("maintenance at noon");
            w.WriteString("");
            await peer.Bare.SendPacketAsync(abw.WrittenSpan.ToArray(), CancellationToken);

            Assert.Multiple(() => {
                Assert.That(async () => await reading, Throws.InstanceOf<SshChannelClosedException>().With.Message.Contains("maintenance at noon"));
                Assert.That(async () => await asking,  Throws.InstanceOf<SshChannelClosedException>().With.Message.Contains("maintenance at noon"));
            });

            await peer.Mux.Completion;
            Assert.That(peer.Mux.EndReason?.Message, Does.Contain("maintenance at noon"));

        }

        #endregion

        #region WhatIsNotKnown_IsAnsweredSo

        /// <summary>
        /// RFC 4253, section 11.4: an unrecognised message MUST be answered with SSH_MSG_UNIMPLEMENTED and the
        /// sequence number of its packet. What is known and has nothing to say here is not.
        /// </summary>
        [Test]
        [CancelAfter(10000)]
        public async Task WhatIsNotKnown_IsAnsweredSo(CancellationToken CancellationToken)
        {

            await using var peer   = await Peer.ConnectAsync(CancellationToken);

            var notKnown           = new List<UInt32>();
            peer.Bare.PeerDidNotKnow = notKnown.Add;

            // With strict KEX the count starts at 0 after the NEWKEYS.
            await peer.Bare.SendPacketAsync(new Byte[] { 150, 1, 2, 3 },                            CancellationToken);   // 0
            await peer.Bare.SendPacketAsync(new Byte[] { (Byte) SshMessageNumber.UserAuthRequest }, CancellationToken);   // 1
            await peer.Bare.SendPacketAsync(new Byte[] { (Byte) SshMessageNumber.Pong, 0, 0, 0, 0}, CancellationToken);   // 2
            await peer.Bare.SendPacketAsync(new Byte[] { 77 },                                      CancellationToken);   // 3
            await peer.Bare.SendPacketAsync(new Byte[] { 250 },                                     CancellationToken);   // 4
            await peer.Bare.SendPacketAsync(SshChannelWire.GlobalRequest("the-end@example.org", true, []), CancellationToken);

            var answer             = await peer.Bare.ReceivePacketAsync(CancellationToken);

            Assert.Multiple(() => {
                Assert.That(answer[0], Is.EqualTo((Byte) SshMessageNumber.RequestFailure));
                Assert.That(notKnown,  Is.EqualTo(new UInt32[] { 0, 4 }));
            });

        }

        #endregion

        #region DisposingTwice_IsDisposingOnce

        /// <summary>
        /// A second DisposeAsync has nothing left to do - and no reason to throw.
        /// </summary>
        [Test]
        [CancelAfter(10000)]
        public async Task DisposingTwice_IsDisposingOnce(CancellationToken CancellationToken)
        {

            await using var peer = await Peer.ConnectAsync(CancellationToken);

            await peer.Mux.DisposeAsync();

            Assert.That(async () => await peer.Mux.DisposeAsync(), Throws.Nothing);

        }

        #endregion

    }

}
