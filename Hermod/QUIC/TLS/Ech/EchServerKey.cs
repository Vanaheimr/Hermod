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

#endregion

#pragma warning disable SYSLIB5009 // HPKE in .NET 11 is experimental: see HpkeIds.cs

namespace org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Ech
{

    /// <summary>
    /// An ECH configuration together with the private key a client-facing server decrypts with
    /// (RFC 9849 §7.1).
    /// </summary>
    public sealed class EchServerKey
    {

        private readonly byte[] _privateKey;

        /// <summary>
        /// The configuration, as it is published.
        /// </summary>
        public EchConfig Config { get; }

        private EchServerKey(EchConfig config, byte[] privateKey)
        {
            Config      = config;
            _privateKey = privateKey;
        }

        /// <summary>
        /// A new key of DHKEM(X25519, HKDF-SHA256) - the KEM every ECH implementation has (§9) - and
        /// its configuration. Without <paramref name="cipherSuites"/> it offers HKDF-SHA256 with
        /// AES-128-GCM, which §9 makes mandatory, and with ChaCha20-Poly1305.
        /// </summary>
        public static EchServerKey Generate(byte configId, string publicName,
                                            IReadOnlyList<HpkeSymmetricCipherSuite>? cipherSuites = null,
                                            byte maximumNameLength = 0,
                                            IReadOnlyList<EchConfigExtension>? extensions = null)
        {
            cipherSuites ??= [new(HpkeKdfId.HkdfSha256, HpkeAeadId.Aes128Gcm),
                              new(HpkeKdfId.HkdfSha256, HpkeAeadId.ChaCha20Poly1305)];

            const HpkeKemId kem = HpkeKemId.DhKemX25519HkdfSha256;
            if (cipherSuites.Count == 0 || !HpkeSuites.TryCreate(kem, cipherSuites[0], out HpkeSuite? suite))
                throw new NotSupportedException("HPKE with X25519 is not supported here.");

            using Hpke key = Hpke.GenerateKey(suite!);
            EchConfig config = EchConfig.Create(configId, kem, key.ExportEncapsulationKey(), cipherSuites,
                                                publicName, maximumNameLength, extensions);
            return new EchServerKey(config, key.ExportDecapsulationKey());
        }

        /// <summary>
        /// A configuration and the private key that belongs to it, as kept from an earlier
        /// <see cref="Generate"/> (<see cref="ExportPrivateKey"/>). The key has to be the one of
        /// the configuration's public key.
        /// </summary>
        public static EchServerKey FromPrivateKey(EchConfig config, ReadOnlySpan<byte> privateKey)
        {
            ArgumentNullException.ThrowIfNull(config);

            if (config.CipherSuites.Count == 0 || !HpkeSuites.TryCreate(config.KemId, config.CipherSuites[0], out HpkeSuite? suite))
                throw new NotSupportedException($"HPKE KEM 0x{(ushort)config.KemId:x4} is not supported here.");

            try
            {
                using Hpke key = Hpke.ImportDecapsulationKey(suite!, privateKey);
                if (!key.ExportEncapsulationKey().AsSpan().SequenceEqual(config.PublicKey.Span))
                    throw new ArgumentException("The private key does not belong to the configuration's public key.", nameof(privateKey));
            }
            catch (CryptographicException e)
            {
                throw new ArgumentException("Not a private key of the configuration's KEM.", nameof(privateKey), e);
            }

            return new EchServerKey(config, privateKey.ToArray());
        }

        /// <summary>
        /// The private key, to be kept as safely as the private key of a certificate.
        /// </summary>
        public byte[] ExportPrivateKey()
            => (byte[])_privateKey.Clone();

        internal ReadOnlySpan<byte> PrivateKey
            => _privateKey;

    }

    /// <summary>
    /// ECH on a server that is client-facing and backend in one (shared mode, RFC 9849 §3.1): the
    /// keys it decrypts with, and the configurations it hands a client whose ClientHelloInner it
    /// could not decrypt.
    /// </summary>
    public sealed class EchServerOptions
    {

        /// <summary>
        /// The keys a ClientHelloInner may be encrypted for. A key that is no longer published can
        /// stay here a while, for clients that still have its configuration (§8.1).
        /// </summary>
        public required IReadOnlyList<EchServerKey> Keys { get; init; }

        /// <summary>
        /// The <c>retry_configs</c> (§7.1): the configurations, newest first, a client gets when its
        /// ClientHelloInner could not be decrypted. Without them: the configurations of all
        /// <see cref="Keys"/>.
        /// </summary>
        public IReadOnlyList<EchConfig>? RetryConfigs { get; init; }

        internal IReadOnlyList<EchConfig> EffectiveRetryConfigs
            => RetryConfigs is { Count: > 0 } configs ? configs : [.. Keys.Select(key => key.Config)];

        /// <summary>
        /// The ECHConfigList of the retry configurations, as it is also published in the HTTPS record
        /// of the server.
        /// </summary>
        public byte[] EncodeConfigList()
            => EchConfigList.Encode(EffectiveRetryConfigs);

    }

    /// <summary>
    /// What became of ECH in a client's handshake (RFC 9849 §6.1).
    /// </summary>
    public enum EchStatus
    {
        /// <summary>
        /// The client had no configuration it could use, and sent its ClientHello as it is.
        /// </summary>
        NotOffered,

        /// <summary>
        /// The ClientHelloInner is on its way; the server has not answered yet.
        /// </summary>
        Offered,

        /// <summary>
        /// The server decrypted the ClientHelloInner, and the handshake runs on it.
        /// </summary>
        Accepted,

        /// <summary>
        /// The server did not, and the handshake ran on the ClientHelloOuter: the client ends it with
        /// ech_required once the server is authenticated for the public name.
        /// </summary>
        Rejected,
    }

}
