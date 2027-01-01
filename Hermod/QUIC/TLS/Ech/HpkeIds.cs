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

#endregion

// HPKE in .NET 11 is experimental (SYSLIB5009). Only this file and the ECH code that encrypts and
// decrypts touch it; the public types of Hermod name algorithms by their code points instead, so
// nothing experimental reaches the API.
#pragma warning disable SYSLIB5009

namespace org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Ech
{

    /// <summary>
    /// HPKE KEM identifiers, by their code points in the IANA registry (RFC 9180 §7.1).
    /// </summary>
    public enum HpkeKemId : ushort
    {
        DhKemP256HkdfSha256   = 0x0010,
        DhKemP384HkdfSha384   = 0x0011,
        DhKemP521HkdfSha512   = 0x0012,
        DhKemX25519HkdfSha256 = 0x0020,
        DhKemX448HkdfSha512   = 0x0021,
    }

    /// <summary>
    /// HPKE KDF identifiers (RFC 9180 §7.2).
    /// </summary>
    public enum HpkeKdfId : ushort
    {
        HkdfSha256 = 0x0001,
        HkdfSha384 = 0x0002,
        HkdfSha512 = 0x0003,
    }

    /// <summary>
    /// HPKE AEAD identifiers (RFC 9180 §7.3). Export-only (0xFFFF) encrypts nothing, so ECH cannot use it.
    /// </summary>
    public enum HpkeAeadId : ushort
    {
        Aes128Gcm        = 0x0001,
        Aes256Gcm        = 0x0002,
        ChaCha20Poly1305 = 0x0003,
        ExportOnly       = 0xffff,
    }

    /// <summary>
    /// A KDF and an AEAD, as an ECH configuration lists them (HpkeSymmetricCipherSuite, RFC 9849 §4).
    /// </summary>
    public readonly record struct HpkeSymmetricCipherSuite(HpkeKdfId Kdf, HpkeAeadId Aead);

    /// <summary>
    /// Which HPKE suites ECH can use here: those the HPKE of .NET supports on this platform. .NET names
    /// KEMs, KDFs and AEADs by the same code points, but throws for one it does not know; a peer's
    /// configuration can carry any value, so every value is checked before it becomes an HpkeSuite.
    /// </summary>
    internal static class HpkeSuites
    {

        /// <summary>
        /// The HPKE suite of the three code points, where this platform supports it.
        /// </summary>
        public static bool TryCreate(HpkeKemId kem, HpkeSymmetricCipherSuite symmetric, out HpkeSuite? suite)
        {
            suite = null;
            if (!Enum.IsDefined((HpkeKem)(ushort)kem) ||
                !Enum.IsDefined((HpkeKdf)(ushort)symmetric.Kdf) ||
                !Enum.IsDefined((HpkeAead)(ushort)symmetric.Aead))
                return false;

            try
            {
                var candidate = new HpkeSuite((HpkeKem)(ushort)kem, (HpkeKdf)(ushort)symmetric.Kdf, (HpkeAead)(ushort)symmetric.Aead);
                if (!Hpke.IsSupported(candidate))
                    return false;
                suite = candidate;
                return true;
            }
            catch (Exception e) when (e is ArgumentException or PlatformNotSupportedException or CryptographicException)
            {
                return false;
            }
        }

        /// <summary>
        /// Whether this platform can encrypt with the KEM and the cipher suite.
        /// </summary>
        public static bool IsSupported(HpkeKemId kem, HpkeSymmetricCipherSuite symmetric)
            => symmetric.Aead != HpkeAeadId.ExportOnly && TryCreate(kem, symmetric, out _);

        /// <summary>
        /// The length of a public key of the KEM (Npk, RFC 9180 §7.1), where this platform knows it.
        /// </summary>
        public static bool TryGetPublicKeyLength(HpkeKemId kem, out int length)
        {
            // The key length is the KEM's alone; any KDF/AEAD this platform has will do to ask for it.
            foreach (HpkeSymmetricCipherSuite symmetric in Probes)
            {
                if (TryCreate(kem, symmetric, out HpkeSuite? suite))
                {
                    length = suite!.EncapsulationKeySizeInBytes;
                    return true;
                }
            }
            length = 0;
            return false;
        }

        private static readonly HpkeSymmetricCipherSuite[] Probes =
        [
            new(HpkeKdfId.HkdfSha256, HpkeAeadId.Aes128Gcm),
            new(HpkeKdfId.HkdfSha256, HpkeAeadId.ChaCha20Poly1305),
            new(HpkeKdfId.HkdfSha384, HpkeAeadId.Aes256Gcm),
        ];

    }

}
