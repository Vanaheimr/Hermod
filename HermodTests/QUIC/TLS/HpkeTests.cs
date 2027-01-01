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

using System.Security.Cryptography;

using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Ech;

#endregion

#pragma warning disable SYSLIB5009 // HPKE in .NET 11 is experimental

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.QUIC.TLS
{

    /// <summary>
    /// The HPKE (RFC 9180) that ECH encrypts with is the one of .NET 11; Hermod only maps the code
    /// points of an ECH configuration onto it. Checked here: that the mapping lands on the right suite,
    /// byte for byte against the test vectors of RFC 9180 Appendix A for the two suites with
    /// DHKEM(X25519, HKDF-SHA256) - and that the platform has HPKE at all, which on Linux depends on
    /// the OpenSSL underneath.
    /// </summary>
    [TestFixture]
    public class HpkeTests
    {

        #region Test vectors

        /// <summary>
        /// One base-mode vector of RFC 9180 Appendix A, as far as a recipient can check it: the sender's
        /// ephemeral key is drawn inside .NET and cannot be fixed, so the vector's ciphertexts are
        /// opened rather than sealed.
        /// </summary>
        public sealed record Vector(string                                    Name,
                                    HpkeSymmetricCipherSuite                  Suite,
                                    string                                    Info,
                                    string                                    IkmE,
                                    string                                    PkEm,
                                    string                                    IkmR,
                                    string                                    PkRm,
                                    string                                    SkRm,
                                    string                                    Enc,
                                    (string Aad, string Ct)[]                 Encryptions,
                                    (string Context, string Value)[]          Exports)
        {
            public override string ToString() => Name;
        }

        // Both vectors encrypt the same plaintext: "Beauty is truth, truth beauty".
        private const string Plaintext = "4265617574792069732074727574682c20747275746820626561757479";

        // Sequence numbers 0, 1 and 2 of each vector; the later ones (4, 255, 256) need the messages
        // before them to have been opened, and the vector gives no ciphertext for those.
        public static readonly Vector[] Vectors =
        [
            new("A.1.1 AES-128-GCM",
                new HpkeSymmetricCipherSuite(HpkeKdfId.HkdfSha256, HpkeAeadId.Aes128Gcm),
                Info: "4f6465206f6e2061204772656369616e2055726e",
                IkmE: "7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234",
                PkEm: "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
                IkmR: "6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037",
                PkRm: "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
                SkRm: "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
                Enc:  "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
                Encryptions:
                [
                    ("436f756e742d30", "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a"),
                    ("436f756e742d31", "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84"),
                    ("436f756e742d32", "498dfcabd92e8acedc281e85af1cb4e3e31c7dc394a1ca20e173cb72516491588d96a19ad4a683518973dcc180"),
                ],
                Exports:
                [
                    ("",                       "3853fe2b4035195a573ffc53856e77058e15d9ea064de3e59f4961d0095250ee"),
                    ("00",                     "2e8f0b54673c7029649d4eb9d5e33bf1872cf76d623ff164ac185da9e88c21a5"),
                    ("54657374436f6e74657874", "e9e43065102c3836401bed8c3c3c75ae46be1639869391d62c61f1ec7af54931"),
                ]),

            new("A.2.1 ChaCha20-Poly1305",
                new HpkeSymmetricCipherSuite(HpkeKdfId.HkdfSha256, HpkeAeadId.ChaCha20Poly1305),
                Info: "4f6465206f6e2061204772656369616e2055726e",
                IkmE: "909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b",
                PkEm: "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
                IkmR: "1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df",
                PkRm: "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a",
                SkRm: "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb",
                Enc:  "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
                Encryptions:
                [
                    ("436f756e742d30", "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28"),
                    ("436f756e742d31", "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c"),
                    ("436f756e742d32", "71146bd6795ccc9c49ce25dda112a48f202ad220559502cef1f34271e0cb4b02b4f10ecac6f48c32f878fae86b"),
                ],
                Exports:
                [
                    ("",                       "4bbd6243b8bb54cec311fac9df81841b6fd61f56538a775e7c80a9f40160606e"),
                    ("00",                     "8c1df14732580e5501b00f82b10a1647b40713191b7c1240ac80e2b68808ba69"),
                    ("54657374436f6e74657874", "5acb09211139c43b3090489a9da433e8a30ee7188ba8b0a9a1ccf0c229283e53"),
                ]),
        ];

        private static HpkeSuite SuiteOf(Vector v)
        {
            Assert.That(HpkeSuites.TryCreate(HpkeKemId.DhKemX25519HkdfSha256, v.Suite, out HpkeSuite? suite), Is.True,
                        $"This platform has no HPKE for {v.Name}.");
            return suite!;
        }

        #endregion

        #region Against RFC 9180 Appendix A

        [TestCaseSource(nameof(Vectors))]
        public void TheMappedSuite_DerivesTheKeysOfTheVector(Vector v)
        {
            HpkeSuite suite = SuiteOf(v);

            using Hpke recipient = Hpke.DeriveKey(suite, Hex.Parse(v.IkmR));
            using Hpke ephemeral = Hpke.DeriveKey(suite, Hex.Parse(v.IkmE));

            Assert.That(Hex.ToHex(recipient.ExportDecapsulationKey()), Is.EqualTo(v.SkRm));
            Assert.That(Hex.ToHex(recipient.ExportEncapsulationKey()), Is.EqualTo(v.PkRm));
            Assert.That(Hex.ToHex(ephemeral.ExportEncapsulationKey()), Is.EqualTo(v.PkEm));
            Assert.That(v.Enc, Is.EqualTo(v.PkEm), "DHKEM's enc is the ephemeral public key.");
        }

        [TestCaseSource(nameof(Vectors))]
        public void TheMappedSuite_OpensTheCiphertextsOfTheVector_InTheirOrder(Vector v)
        {
            HpkeSuite suite = SuiteOf(v);

            using Hpke key = Hpke.ImportDecapsulationKey(suite, Hex.Parse(v.SkRm));
            using HpkeRecipient recipient = key.CreateRecipient(Hex.Parse(v.Enc), Hex.Parse(v.Info));

            foreach ((string aad, string ct) in v.Encryptions)
                Assert.That(Hex.ToHex(recipient.Open(Hex.Parse(ct), Hex.Parse(aad))), Is.EqualTo(Plaintext));
        }

        [TestCaseSource(nameof(Vectors))]
        public void TheMappedSuite_ExportsTheValuesOfTheVector(Vector v)
        {
            HpkeSuite suite = SuiteOf(v);

            using Hpke key = Hpke.ImportDecapsulationKey(suite, Hex.Parse(v.SkRm));
            using HpkeRecipient recipient = key.CreateRecipient(Hex.Parse(v.Enc), Hex.Parse(v.Info));

            foreach ((string context, string value) in v.Exports)
                Assert.That(Hex.ToHex(recipient.Export(Hex.Parse(context), 32)), Is.EqualTo(value));
        }

        #endregion

        #region The mapping

        public static IEnumerable<HpkeSymmetricCipherSuite> SymmetricSuites()
        {
            foreach (HpkeKdfId kdf in Enum.GetValues<HpkeKdfId>())
                foreach (HpkeAeadId aead in new[] { HpkeAeadId.Aes128Gcm, HpkeAeadId.Aes256Gcm, HpkeAeadId.ChaCha20Poly1305 })
                    yield return new HpkeSymmetricCipherSuite(kdf, aead);
        }

        [TestCaseSource(nameof(SymmetricSuites))]
        public void EverySuiteWithX25519_IsSupported_AndRoundTrips(HpkeSymmetricCipherSuite symmetric)
        {
            // What Cloudflare, Chrome and the ECH drafts' test servers publish is X25519 with one of
            // these; all of them must work, on every platform the tests run on.
            Assert.That(HpkeSuites.IsSupported(HpkeKemId.DhKemX25519HkdfSha256, symmetric), Is.True);
            Assert.That(HpkeSuites.TryCreate(HpkeKemId.DhKemX25519HkdfSha256, symmetric, out HpkeSuite? suite), Is.True);

            using Hpke key = Hpke.GenerateKey(suite!);
            using Hpke publicKey = Hpke.ImportEncapsulationKey(suite!, key.ExportEncapsulationKey());
            using HpkeSender sender = publicKey.CreateSender(out byte[] enc, "tls ech\0"u8);
            using HpkeRecipient recipient = key.CreateRecipient(enc, "tls ech\0"u8);

            for (int i = 0; i < 3; i++)
            {
                byte[] message = [.. "ClientHelloInner "u8, (byte)('0' + i)];
                byte[] aad = [(byte)i];
                Assert.That(recipient.Open(sender.Seal(message, aad), aad), Is.EqualTo(message));
            }
        }

        [Test]
        public void AnUnknownCodePoint_IsUnsupported_AndThrowsNothing()
        {
            // A configuration from the network can carry any value: .NET throws for an enum value it
            // does not know, the mapping must answer "no" instead.
            var aes128 = new HpkeSymmetricCipherSuite(HpkeKdfId.HkdfSha256, HpkeAeadId.Aes128Gcm);

            Assert.That(HpkeSuites.IsSupported((HpkeKemId)0x7777, aes128), Is.False);
            Assert.That(HpkeSuites.IsSupported(HpkeKemId.DhKemX25519HkdfSha256, new((HpkeKdfId)0x7777, HpkeAeadId.Aes128Gcm)), Is.False);
            Assert.That(HpkeSuites.IsSupported(HpkeKemId.DhKemX25519HkdfSha256, new(HpkeKdfId.HkdfSha256, (HpkeAeadId)0x7777)), Is.False);
            Assert.That(HpkeSuites.IsSupported(HpkeKemId.DhKemX25519HkdfSha256, new(HpkeKdfId.HkdfSha256, HpkeAeadId.ExportOnly)), Is.False,
                        "Export-only encrypts nothing.");
            Assert.That(HpkeSuites.TryGetPublicKeyLength((HpkeKemId)0x7777, out _), Is.False);
        }

        [Test]
        public void ThePublicKeyLength_IsTheKems()
        {
            Assert.That(HpkeSuites.TryGetPublicKeyLength(HpkeKemId.DhKemX25519HkdfSha256, out int x25519), Is.True);
            Assert.That(x25519, Is.EqualTo(32));

            if (HpkeSuites.TryGetPublicKeyLength(HpkeKemId.DhKemP256HkdfSha256, out int p256))
                Assert.That(p256, Is.EqualTo(65), "An uncompressed P-256 point (RFC 9180 §7.1.1).");
        }

        [Test]
        public void TheWrongAad_IsRefused()
        {
            Vector v = Vectors[0];
            HpkeSuite suite = SuiteOf(v);
            using Hpke key = Hpke.ImportDecapsulationKey(suite, Hex.Parse(v.SkRm));
            using HpkeRecipient recipient = key.CreateRecipient(Hex.Parse(v.Enc), Hex.Parse(v.Info));

            Assert.Throws(Is.InstanceOf<CryptographicException>(),
                          () => recipient.Open(Hex.Parse(v.Encryptions[0].Ct), "Count-1"u8.ToArray()));
            Assert.That(Hex.ToHex(recipient.Open(Hex.Parse(v.Encryptions[0].Ct), Hex.Parse(v.Encryptions[0].Aad))),
                        Is.EqualTo(Plaintext), "A failed Open must not use up the sequence number.");
        }

        [Test]
        public void ASmallOrderEnc_IsRefused()
        {
            // RFC 9180 §7.1.4: X25519 with a point of small order gives the all-zero value, and DH must
            // fail on it. A server decrypting ECH sees enc from anybody.
            HpkeSuite suite = SuiteOf(Vectors[0]);
            using Hpke key = Hpke.GenerateKey(suite);

            Assert.Throws(Is.InstanceOf<CryptographicException>(), () => key.CreateRecipient(new byte[32], "tls ech\0"u8));
        }

        #endregion

    }

}
