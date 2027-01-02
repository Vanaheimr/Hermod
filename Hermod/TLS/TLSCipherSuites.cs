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

using System.Net.Security;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod
{

    /// <summary>
    /// What a cipher suite is worth that the platform has agreed on.
    /// </summary>
    internal static class TLSCipherSuites
    {

        /// <summary>
        /// Whether a session with this cipher suite is one RFC 9325 advises against. §4.1:
        /// "Implementations SHOULD NOT negotiate cipher suites based on RSA key transport, a.k.a.
        /// "static RSA"" - who gets the key of the certificate one day reads every session recorded
        /// before; no NULL encryption, no RC4, nothing of less than 128 bits, and no finite-field
        /// Diffie-Hellman. §4.2: CBC "SHOULD NOT be used unless the encrypt_then_mac extension
        /// [RFC7366] is also successfully negotiated".
        /// </summary>
        /// <remarks>
        /// .NET's default on OpenSSL leaves all of them out, but for CBC, which OpenSSL runs with
        /// encrypt-then-MAC where the peer can. SChannel agrees to them, knows no encrypt-then-MAC,
        /// and .NET has no CipherSuitesPolicy for it: there the suite is looked at after the
        /// handshake.
        /// </remarks>
        /// <param name="Suite">The cipher suite of the session.</param>
        /// <param name="EncryptThenMAC">Whether CBC may have encrypt-then-MAC: everywhere but on Windows.</param>
        internal static Boolean IsWeak(TlsCipherSuite  Suite,
                                       Boolean         EncryptThenMAC)
        {

            var name = Enum.GetName(Suite);

            // One .NET does not know by name: nothing can be said of it.
            if (name is null)
                return false;

            // TLS 1.3 has authenticated encryption and forward secrecy alone.
            if (name.StartsWith("TLS_AES_",      StringComparison.Ordinal) ||
                name.StartsWith("TLS_CHACHA20_", StringComparison.Ordinal))
                return false;

            if (!name.StartsWith("TLS_ECDHE_",   StringComparison.Ordinal))
                return true;

            if (name.Contains("_GCM_", StringComparison.Ordinal) ||
                name.Contains("_CCM",  StringComparison.Ordinal) ||
                name.Contains("_CHACHA20_POLY1305_", StringComparison.Ordinal))
                return false;

            return !EncryptThenMAC ||
                   !name.Contains("_CBC_", StringComparison.Ordinal) ||
                    name.Contains("_3DES_", StringComparison.Ordinal);

        }

        /// <summary>
        /// Whether a session with this cipher suite is one RFC 9325 advises against, on this platform.
        /// </summary>
        /// <param name="Suite">The cipher suite of the session.</param>
        internal static Boolean IsWeak(TlsCipherSuite Suite)
            => IsWeak(Suite, EncryptThenMAC: !OperatingSystem.IsWindows());

    }

}
