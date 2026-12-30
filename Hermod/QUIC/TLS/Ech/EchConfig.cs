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

using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.Quic.Core.Buffers;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Ech
{

    /// <summary>
    /// An extension of an ECH configuration (RFC 9849 §4.2). A type with the high bit set is
    /// mandatory: a client that does not know it must not use the configuration.
    /// </summary>
    public readonly record struct EchConfigExtension(ushort Type, ReadOnlyMemory<byte> Data)
    {
        public bool IsMandatory => (Type & 0x8000) != 0;
    }

    /// <summary>
    /// An ECH configuration of version 0xfe0d (RFC 9849 §4): the client-facing server's HPKE key,
    /// the cipher suites it takes, and the public name it authenticates as when it rejects ECH.
    /// </summary>
    public sealed class EchConfig
    {

        /// <summary>
        /// The version of ECH this implements; also the code point of the encrypted_client_hello
        /// extension (RFC 9849 §4).
        /// </summary>
        public const ushort Version = 0xfe0d;

        private EchConfig(byte configId, HpkeKemId kemId, byte[] publicKey, IReadOnlyList<HpkeSymmetricCipherSuite> cipherSuites,
                          byte maximumNameLength, string publicName, IReadOnlyList<EchConfigExtension> extensions,
                          bool hasDuplicateExtensions, byte[] encoded)
        {
            ConfigId               = configId;
            KemId                  = kemId;
            PublicKey              = publicKey;
            CipherSuites           = cipherSuites;
            MaximumNameLength      = maximumNameLength;
            PublicName             = publicName;
            Extensions             = extensions;
            HasDuplicateExtensions = hasDuplicateExtensions;
            Encoded                = encoded;
        }

        /// <summary>
        /// The one-byte identifier by which the client names the key it encrypted to (§4.1).
        /// </summary>
        public byte ConfigId { get; }

        /// <summary>
        /// The KEM of <see cref="PublicKey"/>. A value this implementation does not know is kept as it
        /// came, and the configuration is then not usable.
        /// </summary>
        public HpkeKemId KemId { get; }

        /// <summary>
        /// The HPKE public key the client encrypts the inner ClientHello to.
        /// </summary>
        public ReadOnlyMemory<byte> PublicKey { get; }

        /// <summary>
        /// The KDF/AEAD pairs the client may choose from, in the server's order.
        /// </summary>
        public IReadOnlyList<HpkeSymmetricCipherSuite> CipherSuites { get; }

        /// <summary>
        /// The longest name of a backend server, if known, else 0; for padding only (§6.1.3).
        /// </summary>
        public byte MaximumNameLength { get; }

        /// <summary>
        /// The DNS name of the client-facing server, which the client authenticates when ECH is rejected
        /// (§6.1.7).
        /// </summary>
        public string PublicName { get; }

        /// <summary>
        /// The configuration's extensions.
        /// </summary>
        public IReadOnlyList<EchConfigExtension> Extensions { get; }

        /// <summary>
        /// Whether an extension type occurs twice, which §4.2 forbids.
        /// </summary>
        public bool HasDuplicateExtensions { get; }

        /// <summary>
        /// The whole ECHConfig as it is on the wire, version and length included: the client puts it
        /// into the HPKE info ("tls ech" ‖ 0x00 ‖ ECHConfig, §6.1), so it must be the exact bytes.
        /// </summary>
        public ReadOnlyMemory<byte> Encoded { get; }

        /// <summary>
        /// Whether an extension is mandatory (§4.2). No ECHConfig extension is implemented here, so any
        /// mandatory one is one this client does not support.
        /// </summary>
        public bool HasMandatoryExtension
            => Extensions.Any(extension => extension.IsMandatory);

        /// <summary>
        /// Whether <see cref="PublicName"/> is a valid host name and can be no IPv4 address (§6.1.7).
        /// </summary>
        public bool HasValidPublicName
            => IsValidPublicName(PublicName);

        /// <summary>
        /// Whether a client may encrypt to this configuration (§4, §4.2, §6.1, §6.1.7): a KEM and at
        /// least one cipher suite this platform supports, a key of the KEM's length, a valid public
        /// name, no unsupported mandatory extension, and no extension twice.
        /// </summary>
        public bool IsUsable
            => HpkeSuites.TryGetPublicKeyLength(KemId, out int keyLength) &&
               PublicKey.Length == keyLength &&
               CipherSuites.Any(suite => HpkeSuites.IsSupported(KemId, suite)) &&
               HasValidPublicName &&
               !HasMandatoryExtension &&
               !HasDuplicateExtensions;

        /// <summary>
        /// The first cipher suite of the server's list that this implementation supports (§6.1: the
        /// client must not choose one the configuration does not advertise).
        /// </summary>
        public bool TrySelectCipherSuite(out HpkeSymmetricCipherSuite suite)
        {
            foreach (HpkeSymmetricCipherSuite candidate in CipherSuites)
            {
                if (HpkeSuites.IsSupported(KemId, candidate))
                {
                    suite = candidate;
                    return true;
                }
            }
            suite = default;
            return false;
        }

        #region Create

        /// <summary>
        /// A configuration as a client-facing server publishes it.
        /// </summary>
        public static EchConfig Create(byte configId, HpkeKemId kemId, ReadOnlySpan<byte> publicKey,
                                       IReadOnlyList<HpkeSymmetricCipherSuite> cipherSuites, string publicName,
                                       byte maximumNameLength = 0, IReadOnlyList<EchConfigExtension>? extensions = null)
        {
            ArgumentNullException.ThrowIfNull(cipherSuites);
            ArgumentNullException.ThrowIfNull(publicName);
            extensions ??= [];

            if (!HpkeSuites.TryGetPublicKeyLength(kemId, out int keyLength))
                throw new NotSupportedException($"HPKE KEM 0x{(ushort)kemId:x4} is not supported here.");
            if (publicKey.Length != keyLength)
                throw new ArgumentException($"A public key of KEM 0x{(ushort)kemId:x4} is {keyLength} bytes long.", nameof(publicKey));
            if (cipherSuites.Count == 0)
                throw new ArgumentException("An ECH configuration names at least one cipher suite.", nameof(cipherSuites));
            // The server that publishes the configuration has to decrypt with every suite it offers.
            foreach (HpkeSymmetricCipherSuite suite in cipherSuites)
                if (!HpkeSuites.IsSupported(kemId, suite))
                    throw new NotSupportedException($"HPKE KDF 0x{(ushort)suite.Kdf:x4} with AEAD 0x{(ushort)suite.Aead:x4} is not supported here.");
            if (!IsValidPublicName(publicName))
                throw new ArgumentException($"'{publicName}' is not a valid public name (RFC 9849 §6.1.7).", nameof(publicName));
            if (extensions.Select(extension => extension.Type).Distinct().Count() != extensions.Count)
                throw new ArgumentException("An extension type may occur once (RFC 9849 §4.2).", nameof(extensions));

            var w = new BufferWriter(128);
            try
            {
                w.WriteUInt16(Version);
                int contents = TlsWriter.BeginVector(ref w, 2);

                w.WriteByte(configId);
                w.WriteUInt16((ushort)kemId);
                int key = TlsWriter.BeginVector(ref w, 2);
                w.WriteBytes(publicKey);
                TlsWriter.EndVector(ref w, key, 2);
                int suites = TlsWriter.BeginVector(ref w, 2);
                foreach (HpkeSymmetricCipherSuite suite in cipherSuites)
                {
                    w.WriteUInt16((ushort)suite.Kdf);
                    w.WriteUInt16((ushort)suite.Aead);
                }
                TlsWriter.EndVector(ref w, suites, 2);

                w.WriteByte(maximumNameLength);
                int name = TlsWriter.BeginVector(ref w, 1);
                w.WriteBytes(Encoding.ASCII.GetBytes(publicName));
                TlsWriter.EndVector(ref w, name, 1);

                int extensionList = TlsWriter.BeginVector(ref w, 2);
                foreach (EchConfigExtension extension in extensions)
                {
                    w.WriteUInt16(extension.Type);
                    int data = TlsWriter.BeginVector(ref w, 2);
                    w.WriteBytes(extension.Data.Span);
                    TlsWriter.EndVector(ref w, data, 2);
                }
                TlsWriter.EndVector(ref w, extensionList, 2);

                TlsWriter.EndVector(ref w, contents, 2);

                byte[] encoded = w.WrittenSpan.ToArray();
                return new EchConfig(configId, kemId, publicKey.ToArray(), [.. cipherSuites], maximumNameLength, publicName,
                                     [.. extensions], hasDuplicateExtensions: false, encoded);
            }
            finally
            {
                w.Dispose();
            }
        }

        #endregion

        #region Parse

        /// <summary>
        /// Parses the contents of an ECHConfig of version 0xfe0d (ECHConfigContents, §4), which must
        /// fill <paramref name="contents"/> exactly. <paramref name="encoded"/> is the whole ECHConfig,
        /// kept for the HPKE info.
        /// </summary>
        internal static bool TryParseContents(ReadOnlySpan<byte> contents, ReadOnlySpan<byte> encoded, out EchConfig? config)
        {
            config = null;
            var r = new BufferReader(contents);

            if (!r.TryReadByte(out byte configId) ||
                !r.TryReadUInt16(out ushort kemId) ||
                !TryReadVector2(ref r, out ReadOnlySpan<byte> publicKey) || publicKey.IsEmpty ||
                !TryReadVector2(ref r, out ReadOnlySpan<byte> suites) || suites.Length < 4 || suites.Length % 4 != 0 ||
                !r.TryReadByte(out byte maximumNameLength) ||
                !r.TryReadByte(out byte nameLength) || nameLength == 0 ||
                !r.TryReadBytes(nameLength, out ReadOnlySpan<byte> name) ||
                !TryReadVector2(ref r, out ReadOnlySpan<byte> extensionBytes) ||
                !r.IsEmpty)
                return false;

            var cipherSuites = new List<HpkeSymmetricCipherSuite>(suites.Length / 4);
            var suiteReader = new BufferReader(suites);
            while (!suiteReader.IsEmpty)
                cipherSuites.Add(new HpkeSymmetricCipherSuite((HpkeKdfId)suiteReader.ReadUInt16(), (HpkeAeadId)suiteReader.ReadUInt16()));

            var extensions = new List<EchConfigExtension>();
            var types = new HashSet<ushort>();
            bool duplicates = false;
            var extensionReader = new BufferReader(extensionBytes);
            while (!extensionReader.IsEmpty)
            {
                if (!extensionReader.TryReadUInt16(out ushort type) ||
                    !TryReadVector2(ref extensionReader, out ReadOnlySpan<byte> data))
                    return false;
                duplicates |= !types.Add(type);
                extensions.Add(new EchConfigExtension(type, data.ToArray()));
            }

            // A name that is not ASCII is kept as Latin-1 would show it: it can never pass
            // IsValidPublicName, so the configuration is not usable, but it can still be shown.
            string publicName = Encoding.Latin1.GetString(name);

            config = new EchConfig(configId, (HpkeKemId)kemId, publicKey.ToArray(), cipherSuites, maximumNameLength,
                                   publicName, extensions, duplicates, encoded.ToArray());
            return true;
        }

        private static bool TryReadVector2(ref BufferReader r, out ReadOnlySpan<byte> value)
        {
            value = default;
            return r.TryReadUInt16(out ushort length) && r.TryReadBytes(length, out value);
        }

        #endregion

        #region Public name

        /// <summary>
        /// RFC 9849 §6.1.7: a host name in preferred name syntax — dot-separated LDH labels, neither
        /// leading nor trailing dot, no label longer than 63 octets — whose last label is not all
        /// digits and not "0x"/"0X" followed by hex digits, so it cannot be read as an IPv4 address.
        /// </summary>
        public static bool IsValidPublicName(string name)
        {
            if (string.IsNullOrEmpty(name) || name.Length > 255)
                return false;

            string[] labels = name.Split('.');
            foreach (string label in labels)
            {
                if (label.Length is 0 or > 63)
                    return false;
                if (label[0] == '-' || label[^1] == '-')
                    return false;
                foreach (char c in label)
                    if (!(char.IsAsciiLetterOrDigit(c) || c == '-'))
                        return false;
            }

            string last = labels[^1];
            if (last.All(char.IsAsciiDigit))
                return false;
            if (last.Length >= 2 && last[0] == '0' && (last[1] is 'x' or 'X') && last[2..].All(char.IsAsciiHexDigit))
                return false;

            return true;
        }

        #endregion

        public override string ToString()
            => $"ECHConfig {ConfigId} for {PublicName} (KEM 0x{(ushort)KemId:x4}, {CipherSuites.Count} cipher suite(s))";

    }

    /// <summary>
    /// A list of ECH configurations, the server's most preferred first (ECHConfigList, RFC 9849 §4):
    /// what the "ech" SvcParam of an HTTPS record carries and what a server sends back as
    /// retry_configs.
    /// </summary>
    public static class EchConfigList
    {

        /// <summary>
        /// Parses an ECHConfigList. Configurations of another version are skipped, as §4 requires, and
        /// so is one of version 0xfe0d whose contents do not parse: the length of each lets the rest of
        /// the list be read all the same. False where the list itself is malformed — its length, or
        /// the length of an entry, does not fit — or empty.
        /// </summary>
        public static bool TryParse(ReadOnlySpan<byte> list, out List<EchConfig> configs)
        {
            configs = [];
            var r = new BufferReader(list);

            if (!r.TryReadUInt16(out ushort listLength) || listLength != r.Remaining || listLength < 4)
                return false;

            while (!r.IsEmpty)
            {
                int start = r.Position;
                if (!r.TryReadUInt16(out ushort version) ||
                    !r.TryReadUInt16(out ushort length) ||
                    !r.TryReadBytes(length, out ReadOnlySpan<byte> contents))
                {
                    configs = [];
                    return false;
                }

                if (version != EchConfig.Version)
                    continue;

                ReadOnlySpan<byte> encoded = list.Slice(start, 4 + length);
                if (EchConfig.TryParseContents(contents, encoded, out EchConfig? config))
                    configs.Add(config!);
            }
            return true;
        }

        /// <summary>
        /// The configurations, in the given order, as an ECHConfigList.
        /// </summary>
        public static byte[] Encode(IEnumerable<EchConfig> configs)
        {
            ArgumentNullException.ThrowIfNull(configs);

            var w = new BufferWriter(256);
            try
            {
                int list = TlsWriter.BeginVector(ref w, 2);
                foreach (EchConfig config in configs)
                    w.WriteBytes(config.Encoded.Span);
                if (w.Length == list + 2)
                    throw new ArgumentException("An ECHConfigList holds at least one configuration.", nameof(configs));
                TlsWriter.EndVector(ref w, list, 2);
                return w.WrittenSpan.ToArray();
            }
            finally
            {
                w.Dispose();
            }
        }

        /// <summary>
        /// The first configuration a client can use (§6.1), or null where there is none; the client
        /// then proceeds without ECH, or with GREASE ECH (§6.2).
        /// </summary>
        public static EchConfig? SelectUsable(IEnumerable<EchConfig> configs)
            => configs.FirstOrDefault(config => config.IsUsable);

    }

}
