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

using System.Security.Cryptography;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DNSSEC
{

    [TestFixture]
    public class DNSSECSigningKeyImportExport_Tests
    {

        [TestCase((Byte) 8,  true)]
        [TestCase((Byte) 10, false)]
        [TestCase((Byte) 13, true)]
        [TestCase((Byte) 14, false)]
        [TestCase((Byte) 15, true)]
        [TestCase((Byte) 16, false)]
        public void ExportAndImport_PreservesDNSKEYKeyTagDSAndValidSignatures(Byte    Algorithm,
                                                                            Boolean KeySigningKey)
        {

            var zone = DomainName.Parse("example.org.");
            var data = "dnssec-roundtrip-payload"u8.ToArray();

            using var original = DNSSECSigningKey.Generate(zone, Algorithm, KeySigningKey: KeySigningKey);
            var       exported = original.ExportPrivateKeyBase64();
            var       dsBefore = original.DelegationSigner(2);

            using var restored = DNSSECSigningKey.ImportBase64(zone, Algorithm, exported, KeySigningKey: KeySigningKey);
            var       sig      = restored.Sign(data);

            Assert.Multiple(() => {
                Assert.That(restored.KeyTag,          Is.EqualTo(original.KeyTag));
                Assert.That(restored.Algorithm,       Is.EqualTo(original.Algorithm));
                Assert.That(restored.IsKeySigningKey, Is.EqualTo(original.IsKeySigningKey));
                Assert.That(restored.DNSKEY.PublicKey, Is.EqualTo(original.DNSKEY.PublicKey));
                Assert.That(DNSSECValidator.VerifyDS(restored.DNSKEY, dsBefore), Is.True);
                Assert.That(DNSSECValidator.VerifySignature(Algorithm, original.DNSKEY.PublicKey, data, sig), Is.True);
            });

        }

        [Test]
        public void AKeyOfTheWrongKind_IsNamedByItsKindAndSizeOrCurve_NotByItsPlatformClass()
        {

            var data = "dnssec-wrong-key"u8.ToArray();

            using var rsa2048 = RSA.Create(2048);
            using var p256    = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var p521    = ECDsa.Create(ECCurve.NamedCurves.nistP521);
            using var ecdh384 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);

            Assert.Multiple(() => {

                Assert.That(() => DNSSECSigning.Sign(13, rsa2048, data),
                            Throws.ArgumentException.With.Message.StartsWith("DNSSEC algorithm 13 needs an ECDSA key, not an RSA key of 2048 bits."));

                Assert.That(() => DNSSECSigning.Sign(8, p256, data),
                            Throws.ArgumentException.With.Message.StartsWith("DNSSEC algorithm 8 needs an RSA key, not an ECDSA key of P-256."));

                Assert.That(() => DNSSECSigning.EncodePublicKey(10, p521),
                            Throws.ArgumentException.With.Message.StartsWith("DNSSEC algorithm 10 needs an RSA key, not an ECDSA key of P-521."));

                Assert.That(() => DNSSECSigning.EncodePublicKey(14, ecdh384),
                            Throws.ArgumentException.With.Message.StartsWith("DNSSEC algorithm 14 needs an ECDSA key, not an ECDH key of P-384."));

            });

        }

        [Test]
        public void TryParseSigningAlgorithm_AcceptsNumbersAndMnemonics_RejectsSHA1()
        {

            Assert.Multiple(() => {
                Assert.That(DNSSECSigning.TryParseSigningAlgorithm("13",              out var a13) && a13 == 13, Is.True);
                Assert.That(DNSSECSigning.TryParseSigningAlgorithm("ECDSAP256SHA256", out var m13) && m13 == 13, Is.True);
                Assert.That(DNSSECSigning.TryParseSigningAlgorithm("ed25519",         out var m15) && m15 == 15, Is.True);
                Assert.That(DNSSECSigning.TryParseSigningAlgorithm("RSASHA256",       out var m8)  && m8  == 8,  Is.True);
                Assert.That(DNSSECSigning.TryParseSigningAlgorithm("5",               out _),                    Is.False);
                Assert.That(DNSSECSigning.TryParseSigningAlgorithm("7",               out _),                    Is.False);
            });

        }

    }

}
