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

namespace org.GraphDefined.Vanaheimr.Hermod.Quic.Crypto
{

    /// <summary>
    /// How far an AEAD may be used (RFC 9001 §6.6).
    /// </summary>
    /// <param name="Confidentiality">Packets protected with one key: past it, the key has to be updated.</param>
    /// <param name="Integrity">Received packets that failed authentication, with all keys of the
    /// connection together: past it, the connection has to end.</param>
    public readonly record struct AeadLimits(ulong Confidentiality, ulong Integrity)
    {
        /// <summary>
        /// AEAD_AES_128_GCM and AEAD_AES_256_GCM: 2^23 packets, 2^52 forgeries.
        /// </summary>
        public static readonly AeadLimits AesGcm           = new(1UL << 23, 1UL << 52);

        /// <summary>
        /// AEAD_CHACHA20_POLY1305: more packets than a connection has numbers for, 2^36 forgeries.
        /// </summary>
        public static readonly AeadLimits ChaCha20Poly1305 = new(ulong.MaxValue, 1UL << 36);

        public static AeadLimits For(AeadAlgorithm aead)
            => aead == AeadAlgorithm.ChaCha20Poly1305 ? ChaCha20Poly1305 : AesGcm;
    }

}
