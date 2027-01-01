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

using org.GraphDefined.Vanaheimr.Hermod.Tests.QUIC;

using org.GraphDefined.Vanaheimr.Hermod.Quic;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Connection;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Frames;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Handshake;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Messages;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.QUIC.Connection
{

    [TestFixture]
    public class HandshakeReassemblyTests
    {
        [Test]
        public void CryptoAssembler_OutOfOrder_ProducesContiguousPrefix()
        {
            var a = new CryptoStreamAssembler();
            a.Add(4, [0x44, 0x55]);      // arrives first, but at offset 4
            a.Add(0, [0x00, 0x11, 0x22, 0x33]); // closes the gap from 0

            Assert.That(a.ReadAvailable(), Is.EqualTo(new byte[] { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 }));
        }

        [Test]
        public void CryptoAssembler_StopsAtGap()
        {
            var a = new CryptoStreamAssembler();
            a.Add(0, [1, 2]);
            a.Add(5, [9, 9]); // gap at 2..5 -> prefix ends after 2 bytes

            Assert.That(a.ReadAvailable(), Is.EqualTo(new byte[] { 1, 2 }));
        }

        [Test]
        public void CryptoAssembler_Duplicates_AreIdempotent()
        {
            var a = new CryptoStreamAssembler();
            a.Add(0, [1, 2, 3]);
            a.Add(0, [1, 2, 3]); // retransmit of the same fragment

            Assert.That(a.ReadAvailable(), Is.EqualTo(new byte[] { 1, 2, 3 }));
        }

        [Test]
        public void CryptoAssembler_OverlappingFragment_AppendsOnlyNewBytes()
        {
            var a = new CryptoStreamAssembler();
            a.Add(0, [1, 2, 3]);
            a.Add(2, [3, 4, 5]); // overlaps at offset 2

            Assert.That(a.ReadAvailable(), Is.EqualTo(new byte[] { 1, 2, 3, 4, 5 }));
        }

        /// <summary>
        /// Until 2026-12-29 the shorter fragment took the place of the longer one with the same offset,
        /// and the handshake then waited for bytes that had arrived.
        /// </summary>
        [Test]
        public void CryptoAssembler_AShorterRetransmission_DoesNotTakeWhatHasArrived()
        {
            var a = new CryptoStreamAssembler();
            a.Add(2, [3, 4, 5, 6]);
            a.Add(2, [3, 4]);
            a.Add(0, [1, 2]);

            Assert.That(a.ReadAvailable(), Is.EqualTo(new byte[] { 1, 2, 3, 4, 5, 6 }));
        }

        [Test]
        public void CryptoAssembler_HandsOutEveryByteOnce()
        {
            var a = new CryptoStreamAssembler();
            a.Add(0, [1, 2, 3]);
            Assert.That(a.ReadAvailable(), Is.EqualTo(new byte[] { 1, 2, 3 }));

            a.Add(0, [1, 2, 3]);       // all of it handed out
            Assert.That(a.ReadAvailable(), Is.Empty);

            a.Add(1, [2, 3, 4, 5]);    // some of it
            Assert.That(a.ReadAvailable(), Is.EqualTo(new byte[] { 4, 5 }));
            Assert.That(a.ContiguousLength, Is.EqualTo(5));
        }

        /// <summary>
        /// Fragments of a stream cut, repeated and shuffled at random must give the stream again.
        /// </summary>
        [Test]
        public void CryptoAssembler_ShuffledOverlappingFragments_GiveTheStream()
        {
            for (int seed = 0; seed < 50; seed++)
            {
                var random = new Random(seed);
                byte[] stream = new byte[20_000];
                random.NextBytes(stream);

                var fragments = new List<(int Offset, int Length)>();
                for (int at = 0; at < stream.Length;)
                {
                    int length = Math.Min(random.Next(1, 1200), stream.Length - at);
                    fragments.Add((at, length));
                    int again = random.Next(stream.Length);
                    fragments.Add((again, random.Next(Math.Min(700, stream.Length - again) + 1)));
                    at += length;
                }
                (int Offset, int Length)[] shuffled = [.. fragments];
                random.Shuffle(shuffled);

                var a = new CryptoStreamAssembler();
                var got = new List<byte>();
                foreach ((int offset, int length) in shuffled)
                {
                    Assert.That(a.Add((ulong)offset, stream.AsSpan(offset, length)), Is.True);
                    if (random.Next(3) > 0)
                        got.AddRange(a.ReadAvailable());
                }
                got.AddRange(a.ReadAvailable());
                Assert.That(got.ToArray(), Is.EqualTo(stream), $"seed {seed}");
            }
        }

        [Test]
        public void CryptoAssembler_TakesNothingTooFarAhead()
        {
            var a = new CryptoStreamAssembler();
            Assert.That(a.Add(CryptoStreamAssembler.MaxBuffered - 1, [1]), Is.True);
            Assert.That(a.Add(CryptoStreamAssembler.MaxBuffered, [1]), Is.False);

            // Measured from the reader, not from the start of the stream.
            Assert.That(a.Add(0, [1, 2]), Is.True);
            a.ReadAvailable();
            Assert.That(a.Add(CryptoStreamAssembler.MaxBuffered, [1]), Is.True);
        }

        [Test]
        public void CryptoAssembler_TakesOnlySoManyPieces()
        {
            var a = new CryptoStreamAssembler();
            for (int i = 0; i < CryptoStreamAssembler.MaxPieces; i++)
                Assert.That(a.Add((ulong)(2 * i + 1), [1]), Is.True);

            Assert.That(a.Add(2 * CryptoStreamAssembler.MaxPieces + 1, [1]), Is.False);
            Assert.That(a.Add(0, [1]), Is.True, "One that closes a gap is no further piece.");
            Assert.That(a.ReadAvailable().Length, Is.EqualTo(2));
        }

        [Test]
        public void HandshakeMessages_TakeComplete_LeavesTheBeginningOfTheNext()
        {
            var buffer = new List<byte>(Hex.Parse("08000002aabb" + "14000001cc" + "0b00000aff"));

            Assert.That(HandshakeMessages.TakeComplete(buffer).Select(m => m.Type),
                        Is.EqualTo(new[] { HandshakeType.EncryptedExtensions, HandshakeType.Finished }));
            Assert.That(buffer, Is.EqualTo(Hex.Parse("0b00000aff")));
            Assert.That(HandshakeMessages.TakeComplete(buffer), Is.Empty);
        }

        [Test]
        public void HandshakeMessages_TakeComplete_RefusesAMessageTooLong_BeforeItIsCollected()
        {
            var buffer = new List<byte>(Hex.Parse("0bffffff"));

            Assert.That(() => HandshakeMessages.TakeComplete(buffer),
                        Throws.TypeOf<TlsHandshakeException>().With.Property("Alert").EqualTo(TlsAlert.IllegalParameter));
        }

        /// <summary>
        /// RFC 9000 §7.5: an endpoint that cannot hold the CRYPTO data closes with CRYPTO_BUFFER_EXCEEDED.
        /// </summary>
        [Test]
        public void TooMuchCryptoDataOutOfOrder_ClosesTheConnection()
        {
            using var cert   = ServerCertificate.CreateSelfSigned("localhost");
            using var client = new QuicClientConnection("localhost", certificateValidation: new CertificateValidationOptions { CustomTrustRoots = [cert.Certificate] });
            using var server = new QuicServerConnection(cert);
            client.Start();
            for (int round = 0; round < 20 && !client.HandshakeConfirmed; round++)
                Exchange();
            Assert.That(client.HandshakeConfirmed, Is.True);

            client.SendApplicationFrameForTest(new CryptoFrame(CryptoStreamAssembler.MaxBuffered, new byte[] { 1 }));
            Exchange();

            Assert.That(server.LocalCloseErrorCode, Is.EqualTo((ulong)TransportError.CryptoBufferExceeded));

            void Exchange()
            {
                foreach (byte[] datagram in client.GetDatagramsToSend())
                    server.ProcessDatagram(datagram);
                foreach (byte[] datagram in server.GetDatagramsToSend())
                    client.ProcessDatagram(datagram);
            }
        }

        [Test]
        public void HandshakeMessages_ParsesMultiple_AndReportsPartialTail()
        {
            // EncryptedExtensions (type 08, length 2, body aabb) + Finished (type 14, length 1, body cc)
            // + a started third message (type 0b, length 10, but only 1 byte present).
            byte[] buffer = Hex.Parse("08000002aabb" + "14000001cc" + "0b0000 0a ff".Replace(" ", ""));

            Assert.That(HandshakeMessages.TryReadAll(buffer, out var messages, out int consumed), Is.True);
            Assert.That(messages.Count, Is.EqualTo(2));
            Assert.That(messages[0].Type, Is.EqualTo(HandshakeType.EncryptedExtensions));
            Assert.That(messages[1].Type, Is.EqualTo(HandshakeType.Finished));
            Assert.That(messages[0].Body.ToArray(), Is.EqualTo(new byte[] { 0xaa, 0xbb }));
            Assert.That(consumed, Is.EqualTo(6 + 5)); // the third, incomplete message remains unread
        }
    }

}
