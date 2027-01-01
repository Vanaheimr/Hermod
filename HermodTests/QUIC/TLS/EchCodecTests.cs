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

using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Crypto;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Ech;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Messages;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.QUIC.TLS
{

    /// <summary>
    /// The EncodedClientHelloInner (RFC 9849 §5.1): what the client leaves out of it and takes from
    /// the ClientHelloOuter, how it is padded (§6.1.3), and each rule a server rebuilding the inner
    /// holds it to.
    /// </summary>
    [TestFixture]
    public class EchCodecTests
    {

        private static readonly ushort[] FromOuter =
        [
            (ushort)ExtensionType.SupportedGroups,
            (ushort)ExtensionType.SignatureAlgorithms,
            (ushort)ExtensionType.SupportedVersions,
            (ushort)ExtensionType.KeyShare,
        ];

        /// <summary>
        /// An inner and an outer ClientHello as the client builds them: the same key share, the
        /// inner with the secret name and the inner extension, the outer with the public name.
        /// </summary>
        private static (byte[] Inner, byte[] Outer, ClientHelloLayout OuterLayout) Hellos(string name = "secret.example")
        {
            using IKeyExchange kex = KeyExchange.Create(NamedGroup.X25519);
            KeyShareEntry[] shares = [new(NamedGroup.X25519, kex.PublicKey)];

            byte[] inner = ClientHello.Build(new ClientHelloOptions
            {
                ServerName = name,
                KeyShares = shares,
                QuicTransportParameters = new byte[] { 0x0f, 0x00 },
                EncryptedClientHello = EchClientHelloExtension.InnerPayload,
            });
            byte[] outer = ClientHello.Build(new ClientHelloOptions
            {
                ServerName = "public.example",
                KeyShares = shares,
                QuicTransportParameters = new byte[] { 0x0f, 0x00 },
                EncryptedClientHello = EchClientHelloExtension.Outer(new(HpkeKdfId.HkdfSha256, HpkeAeadId.Aes128Gcm), 1, new byte[32], new byte[100]),
            });
            Assert.That(ClientHelloLayout.TryReadMessage(outer, out ClientHelloLayout? layout), Is.True);
            return (inner, outer, layout!);
        }

        /// <summary>
        /// The offset of the list of ech_outer_extensions in an EncodedClientHelloInner.
        /// </summary>
        private static int OuterExtensionsList(byte[] encoded)
        {
            Assert.That(ClientHelloLayout.TryRead(encoded, 0, out ClientHelloLayout? layout), Is.True);
            TlsExtensionPosition position = layout!.Find((ushort)ExtensionType.EchOuterExtensions)
                                            ?? throw new AssertionException("No ech_outer_extensions.");
            return position.DataStart + 1;
        }

        private static TlsAlert AlertOf(byte[] encoded, byte[] outer, ClientHelloLayout layout)
            => Assert.Throws<TlsHandshakeException>(() => EchCodec.DecodeInner(encoded, outer, layout))!.Alert;

        #region Encode and decode

        [Test]
        public void TheInner_IsRebuiltExactly_FromItsEncodingAndTheOuter()
        {
            var (inner, outer, layout) = Hellos();
            byte[] encoded = EchCodec.EncodeInner(inner, FromOuter, maximumNameLength: 0);

            Assert.That(EchCodec.DecodeInner(encoded, outer, layout), Is.EqualTo(inner));
        }

        [Test]
        public void TheKeyShares_AreTakenFromTheOuter_NotSentTwice()
        {
            var (inner, outer, layout) = Hellos();
            byte[] encoded = EchCodec.EncodeInner(inner, FromOuter, maximumNameLength: 0);

            Assert.That(ClientHelloLayout.TryReadMessage(inner, out ClientHelloLayout? innerLayout), Is.True);
            TlsExtensionPosition keyShare = innerLayout!.Find((ushort)ExtensionType.KeyShare)!.Value;
            byte[] share = inner.AsSpan(keyShare.DataStart, keyShare.DataLength).ToArray();

            Assert.That(encoded.AsSpan().IndexOf(share), Is.EqualTo(-1));
            Assert.That(encoded.Length, Is.LessThan(inner.Length));
        }

        [TestCase(0)]
        [TestCase(32)]
        [TestCase(255)]
        public void TheEncoding_IsPaddedToAMultipleOf32(int maximumNameLength)
        {
            foreach (string name in new[] { "a.example", "secret.example", "a-rather-longer-name-than-the-others.example" })
            {
                var (inner, outer, layout) = Hellos(name);
                byte[] encoded = EchCodec.EncodeInner(inner, FromOuter, (byte)maximumNameLength);
                Assert.That(encoded.Length % 32, Is.Zero, name);
                Assert.That(EchCodec.DecodeInner(encoded, outer, layout), Is.EqualTo(inner), name);
            }
        }

        [Test]
        public void ExtensionsThatDoNotStandTogether_CannotBeTakenFromTheOuter()
            => Assert.Throws<ArgumentException>(
                   () => EchCodec.EncodeInner(Hellos().Inner,
                                              [(ushort)ExtensionType.ServerName, (ushort)ExtensionType.KeyShare], 0));

        #endregion

        #region What a server refuses (§5.1)

        [Test]
        public void PaddingThatIsNotZeros_IsIllegalParameter()
        {
            var (inner, outer, layout) = Hellos();
            byte[] encoded = EchCodec.EncodeInner(inner, FromOuter, 0);
            encoded[^1] = 0x01;

            Assert.That(AlertOf(encoded, outer, layout), Is.EqualTo(TlsAlert.IllegalParameter));
        }

        [Test]
        public void AnExtensionNamedOutOfTheOutersOrder_IsIllegalParameter()
        {
            var (inner, outer, layout) = Hellos();
            byte[] encoded = EchCodec.EncodeInner(inner, FromOuter, 0);
            int list = OuterExtensionsList(encoded);
            (encoded[list + 1], encoded[list + 3]) = (encoded[list + 3], encoded[list + 1]);   // supported_groups ↔ signature_algorithms

            Assert.That(AlertOf(encoded, outer, layout), Is.EqualTo(TlsAlert.IllegalParameter));
        }

        [Test]
        public void AnExtensionNamedTwice_IsIllegalParameter()
        {
            var (inner, outer, layout) = Hellos();
            byte[] encoded = EchCodec.EncodeInner(inner, FromOuter, 0);
            int list = OuterExtensionsList(encoded);
            encoded[list + 3] = encoded[list + 1];                                              // supported_groups twice

            Assert.That(AlertOf(encoded, outer, layout), Is.EqualTo(TlsAlert.IllegalParameter));
        }

        [Test]
        public void AnExtensionTheOuterDoesNotHave_IsIllegalParameter()
        {
            var (inner, outer, layout) = Hellos();
            byte[] encoded = EchCodec.EncodeInner(inner, FromOuter, 0);
            int list = OuterExtensionsList(encoded);
            encoded[list] = 0x00; encoded[list + 1] = (byte)ExtensionType.EarlyData;            // the outer has no early_data

            Assert.That(AlertOf(encoded, outer, layout), Is.EqualTo(TlsAlert.IllegalParameter));
        }

        [Test]
        public void EncryptedClientHello_NamedFromTheOuter_IsIllegalParameter()
        {
            var (inner, outer, layout) = Hellos();
            byte[] encoded = EchCodec.EncodeInner(inner, FromOuter, 0);
            int list = OuterExtensionsList(encoded);
            encoded[list] = 0xfe; encoded[list + 1] = 0x0d;

            Assert.That(AlertOf(encoded, outer, layout), Is.EqualTo(TlsAlert.IllegalParameter));
        }

        [Test]
        public void AnExtensionTheInnerHasItself_TakenFromTheOuterAsWell_IsIllegalParameter()
        {
            // server_name is in the inner, and named from the outer: the rebuilt inner has it twice.
            var (inner, outer, layout) = Hellos();
            byte[] encoded = EchCodec.EncodeInner(inner, FromOuter, 0);
            int list = OuterExtensionsList(encoded);
            encoded[list] = 0x00; encoded[list + 1] = (byte)ExtensionType.ServerName;

            Assert.That(AlertOf(encoded, outer, layout), Is.EqualTo(TlsAlert.IllegalParameter));
        }

        [Test]
        public void AnEncodingThatDoesNotParse_IsDecodeError()
        {
            var (inner, outer, layout) = Hellos();
            byte[] encoded = EchCodec.EncodeInner(inner, FromOuter, 0);

            Assert.That(AlertOf(encoded[..40], outer, layout), Is.EqualTo(TlsAlert.DecodeError));
        }

        #endregion

    }

}
