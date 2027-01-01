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

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.QUIC.TLS
{

    /// <summary>
    /// ECHConfig and ECHConfigList (RFC 9849 §4): the wire format, which configurations a client may
    /// use (§4.2, §6.1, §6.1.7), and a list as a real client-facing server publishes it.
    /// </summary>
    [TestFixture]
    public class EchConfigTests
    {

        /// <summary>
        /// The ECHConfigList of the "ech" SvcParam in the HTTPS record of crypto.cloudflare.com, as
        /// Cloudflare's resolver answered on 2026-12-15 (base64:
        /// AEX+DQBBwgAgACBiuUVtakdkQL/BbwW3wtre2wppEOiEL/RXUzVxwHMHLwAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA=).
        /// Cloudflare rotates the key; the bytes stay a valid configuration of another implementation.
        /// </summary>
        private const string CloudflareList =
            "0045fe0d0041c20020002062b9456d6a476440bfc16f05b7c2dadedb0a6910e8842ff457533571c073072f" +
            "0004000100010012636c6f7564666c6172652d6563682e636f6d0000";

        private static readonly HpkeSymmetricCipherSuite Aes128 = new(HpkeKdfId.HkdfSha256, HpkeAeadId.Aes128Gcm);

        // Any 32 bytes are an X25519 public key (RFC 7748 §5); what is tested here is the format.
        private static byte[] X25519PublicKey()
            => RandomNumberGenerator.GetBytes(32);

        private static EchConfig NewConfig(string publicName = "public.example", byte configId = 7,
                                           IReadOnlyList<HpkeSymmetricCipherSuite>? suites = null,
                                           IReadOnlyList<EchConfigExtension>? extensions = null)
            => EchConfig.Create(configId, HpkeKemId.DhKemX25519HkdfSha256,
                                X25519PublicKey(),
                                suites ?? [Aes128], publicName, maximumNameLength: 32, extensions);

        /// <summary>
        /// An ECHConfig of any version with any contents, framed as version ‖ length ‖ contents.
        /// </summary>
        private static byte[] Framed(ushort version, byte[] contents)
            => [(byte)(version >> 8), (byte)version, (byte)(contents.Length >> 8), (byte)contents.Length, .. contents];

        /// <summary>
        /// ECHConfigContents put together field by field, for configurations Create would refuse.
        /// </summary>
        private static byte[] Contents(ushort kem = 0x0020, byte[]? key = null, byte[]? suites = null,
                                       string name = "public.example", byte[]? extensions = null)
        {
            key        ??= X25519PublicKey();
            suites     ??= [0x00, 0x01, 0x00, 0x01];
            extensions ??= [];
            byte[] nameBytes = System.Text.Encoding.UTF8.GetBytes(name);
            return [0x07, (byte)(kem >> 8), (byte)kem,
                    (byte)(key.Length >> 8), (byte)key.Length, .. key,
                    (byte)(suites.Length >> 8), (byte)suites.Length, .. suites,
                    0x00, (byte)nameBytes.Length, .. nameBytes,
                    (byte)(extensions.Length >> 8), (byte)extensions.Length, .. extensions];
        }

        private static byte[] List(params byte[][] configs)
        {
            byte[] body = [.. configs.SelectMany(config => config)];
            return [(byte)(body.Length >> 8), (byte)body.Length, .. body];
        }

        #region A list from the wild

        [Test]
        public void CloudflaresList_Parses_AndIsUsable()
        {
            byte[] list = Hex.Parse(CloudflareList);

            Assert.That(EchConfigList.TryParse(list, out List<EchConfig> configs), Is.True);
            Assert.That(configs, Has.Count.EqualTo(1));

            EchConfig config = configs[0];
            Assert.That(config.ConfigId,          Is.EqualTo(0xc2));
            Assert.That(config.KemId,             Is.EqualTo(HpkeKemId.DhKemX25519HkdfSha256));
            Assert.That(Hex.ToHex(config.PublicKey.Span),
                        Is.EqualTo("62b9456d6a476440bfc16f05b7c2dadedb0a6910e8842ff457533571c073072f"));
            Assert.That(config.CipherSuites,      Is.EqualTo(new[] { Aes128 }));
            Assert.That(config.MaximumNameLength, Is.Zero);
            Assert.That(config.PublicName,        Is.EqualTo("cloudflare-ech.com"));
            Assert.That(config.Extensions,        Is.Empty);
            Assert.That(config.IsUsable,          Is.True);
            Assert.That(config.TrySelectCipherSuite(out HpkeSymmetricCipherSuite suite), Is.True);
            Assert.That(suite, Is.EqualTo(Aes128));

            Assert.That(Hex.ToHex(config.Encoded.Span), Is.EqualTo(CloudflareList[4..]),
                        "The HPKE info takes the ECHConfig exactly as it came, version and length included.");
            Assert.That(Hex.ToHex(EchConfigList.Encode(configs)), Is.EqualTo(CloudflareList));
        }

        #endregion

        #region Round trips

        [Test]
        public void ACreatedConfig_RoundTrips_WithItsExtensions()
        {
            EchConfigExtension extension = new(0x1234, new byte[] { 1, 2, 3 });
            EchConfig created = NewConfig(extensions: [extension],
                                          suites: [Aes128, new(HpkeKdfId.HkdfSha384, HpkeAeadId.Aes256Gcm)]);

            byte[] list = EchConfigList.Encode([created, NewConfig("other.example", configId: 8)]);
            Assert.That(EchConfigList.TryParse(list, out List<EchConfig> parsed), Is.True);
            Assert.That(parsed, Has.Count.EqualTo(2));

            EchConfig config = parsed[0];
            Assert.That(config.ConfigId,          Is.EqualTo(created.ConfigId));
            Assert.That(config.PublicKey.ToArray(), Is.EqualTo(created.PublicKey.ToArray()));
            Assert.That(config.CipherSuites,      Is.EqualTo(created.CipherSuites));
            Assert.That(config.MaximumNameLength, Is.EqualTo(32));
            Assert.That(config.PublicName,        Is.EqualTo("public.example"));
            Assert.That(config.Extensions,        Has.Count.EqualTo(1));
            Assert.That(config.Extensions[0].Type, Is.EqualTo(0x1234));
            Assert.That(config.Extensions[0].Data.ToArray(), Is.EqualTo(new byte[] { 1, 2, 3 }));
            Assert.That(config.Encoded.ToArray(), Is.EqualTo(created.Encoded.ToArray()));
            Assert.That(config.IsUsable,          Is.True, "A non-mandatory extension the client does not know is ignored.");
            Assert.That(parsed[1].PublicName,     Is.EqualTo("other.example"), "The list keeps the server's order.");
        }

        #endregion

        #region What a client must skip

        [Test]
        public void AnotherVersion_IsSkipped_AndTheRestOfTheListRead()
        {
            // §4: "Clients MUST ignore any ECHConfig structure with a version they do not support" - its
            // length is what lets them step over it.
            EchConfig config = NewConfig();
            byte[] list = List(Framed(0xfe0c, [0xde, 0xad, 0xbe, 0xef, 0x00]), config.Encoded.ToArray());

            Assert.That(EchConfigList.TryParse(list, out List<EchConfig> configs), Is.True);
            Assert.That(configs, Has.Count.EqualTo(1));
            Assert.That(configs[0].Encoded.ToArray(), Is.EqualTo(config.Encoded.ToArray()));
        }

        [Test]
        public void AConfigWhoseContentsDoNotParse_IsSkipped_AndTheRestOfTheListRead()
        {
            EchConfig config = NewConfig();
            byte[] trailing = Framed(EchConfig.Version, [.. Contents(), 0x00]); // one byte too many
            byte[] noSuites = Framed(EchConfig.Version, Contents(suites: []));  // cipher_suites<4..2^16-4>
            byte[] noName   = Framed(EchConfig.Version, Contents(name: ""));    // public_name<1..255>

            Assert.That(EchConfigList.TryParse(List(trailing, noSuites, noName, config.Encoded.ToArray()), out List<EchConfig> configs), Is.True);
            Assert.That(configs, Has.Count.EqualTo(1));
            Assert.That(configs[0].Encoded.ToArray(), Is.EqualTo(config.Encoded.ToArray()));
        }

        [Test]
        public void AMandatoryExtension_MakesTheConfigUnusable()
        {
            // §4.2: "If an unsupported mandatory extension is present, clients MUST ignore the ECHConfig."
            EchConfig mandatory = NewConfig(extensions: [new EchConfigExtension(0x8001, Array.Empty<byte>())]);
            EchConfig plain = NewConfig("plain.example");

            Assert.That(mandatory.HasMandatoryExtension, Is.True);
            Assert.That(mandatory.IsUsable, Is.False);
            Assert.That(EchConfigList.SelectUsable([mandatory, plain]), Is.SameAs(plain));
        }

        [Test]
        public void AnExtensionTypeTwice_MakesTheConfigUnusable_AndCannotBeCreated()
        {
            // §4.2: "there MUST NOT be more than one extension of the same type".
            byte[] twice = Contents(extensions: [0x12, 0x34, 0x00, 0x00, 0x12, 0x34, 0x00, 0x00]);

            Assert.That(EchConfigList.TryParse(List(Framed(EchConfig.Version, twice)), out List<EchConfig> configs), Is.True);
            Assert.That(configs[0].HasDuplicateExtensions, Is.True);
            Assert.That(configs[0].IsUsable, Is.False);
            Assert.Throws<ArgumentException>(() => NewConfig(extensions: [new(0x1234, Array.Empty<byte>()), new(0x1234, new byte[] { 1 })]));
        }

        [Test]
        public void AnUnknownKem_OrNoSupportedSuite_OrAKeyOfTheWrongLength_MakesTheConfigUnusable()
        {
            byte[] unknownKem   = Contents(kem: 0x0010);                        // DHKEM(P-256)
            byte[] unknownSuite = Contents(suites: [0x00, 0x04, 0x00, 0x01]);   // KDF 0x0004
            byte[] shortKey     = Contents(key: new byte[31]);

            Assert.That(EchConfigList.TryParse(List(Framed(EchConfig.Version, unknownKem),
                                                    Framed(EchConfig.Version, unknownSuite),
                                                    Framed(EchConfig.Version, shortKey)), out List<EchConfig> configs), Is.True);
            Assert.That(configs, Has.Count.EqualTo(3));
            Assert.That(configs.Select(c => c.IsUsable), Is.All.False);
            Assert.That(EchConfigList.SelectUsable(configs), Is.Null, "Nothing to encrypt to: the client goes on without ECH (§6.1).");
        }

        [Test]
        public void TheFirstSupportedSuite_IsChosen()
        {
            // §6.1: the client "MUST NOT choose a cipher suite ... not advertised by the configuration";
            // of those advertised, it takes the first it can use: here not KDF 0x0004, but AES-256-GCM.
            byte[] suites = [0x00, 0x04, 0x00, 0x01,  0x00, 0x01, 0x00, 0x02,  0x00, 0x01, 0x00, 0x01];
            Assert.That(EchConfigList.TryParse(List(Framed(EchConfig.Version, Contents(suites: suites))), out List<EchConfig> configs), Is.True);

            Assert.That(configs[0].IsUsable, Is.True, "One usable suite is enough.");
            Assert.That(configs[0].TrySelectCipherSuite(out HpkeSymmetricCipherSuite suite), Is.True);
            Assert.That(suite, Is.EqualTo(new HpkeSymmetricCipherSuite(HpkeKdfId.HkdfSha256, HpkeAeadId.Aes256Gcm)));
        }

        [Test]
        public void AServer_CannotPublishASuiteItCannotDecrypt()
        {
            Assert.Throws<NotSupportedException>(() => NewConfig(suites: [Aes128, new((HpkeKdfId)0x0004, HpkeAeadId.Aes128Gcm)]));
            Assert.Throws<NotSupportedException>(() => EchConfig.Create(1, (HpkeKemId)0x7777, X25519PublicKey(), [Aes128], "public.example"));
            Assert.Throws<ArgumentException>(() => EchConfig.Create(1, HpkeKemId.DhKemX25519HkdfSha256, new byte[31], [Aes128], "public.example"));
            Assert.Throws<ArgumentException>(() => EchConfig.Create(1, HpkeKemId.DhKemX25519HkdfSha256, X25519PublicKey(), [], "public.example"));
        }

        #endregion

        #region Malformed lists

        [Test]
        public void AMalformedList_DoesNotParse()
        {
            byte[] config = NewConfig().Encoded.ToArray();
            byte[] good = List(config);

            Assert.That(EchConfigList.TryParse([], out _), Is.False, "No length at all.");
            Assert.That(EchConfigList.TryParse([0x00, 0x00], out _), Is.False, "ECHConfigList<4..2^16-1>: empty is too short.");
            Assert.That(EchConfigList.TryParse([.. good, 0x00], out _), Is.False, "A byte after the list.");
            Assert.That(EchConfigList.TryParse(good[..^1], out _), Is.False, "The list is shorter than it says.");

            // Whole entries, but a list length that covers only the first of them: the second is not
            // part of the list, and what follows a list is no ECHConfig.
            byte[] two = List(config, config);
            byte[] shortLength = [.. two];
            shortLength[0] = (byte)(config.Length >> 8); shortLength[1] = (byte)config.Length;
            Assert.That(EchConfigList.TryParse(shortLength, out _), Is.False, "The list length must cover exactly what follows.");

            byte[] overrun = [.. good];
            overrun[5] += 1;                                                     // the entry claims one byte more than there is
            Assert.That(EchConfigList.TryParse(overrun, out List<EchConfig> configs), Is.False);
            Assert.That(configs, Is.Empty);
        }

        [Test]
        public void AnEmptyList_CannotBeEncoded()
            => Assert.Throws<ArgumentException>(() => EchConfigList.Encode([]));

        #endregion

        #region Public name (§6.1.7)

        [TestCase("cloudflare-ech.com")]
        [TestCase("a.b")]
        [TestCase("localhost")]
        [TestCase("xn--bcher-kva.example")]
        [TestCase("example.0xg", Description = "Not hex after 0x: no IPv4 address.")]
        [TestCase("1.2.3.example")]
        public void AValidPublicName_IsAccepted(string name)
            => Assert.That(EchConfig.IsValidPublicName(name), Is.True);

        [TestCase("")]
        [TestCase(".example")]
        [TestCase("example.")]
        [TestCase("a..b")]
        [TestCase("-a.example")]
        [TestCase("a-.example")]
        [TestCase("a_b.example")]
        [TestCase("bücher.example")]
        [TestCase("192.168.0.1",   Description = "All digits in the last label: an IPv4 address.")]
        [TestCase("example.123")]
        [TestCase("example.0x1f",  Description = "0x and hex digits: an IPv4 address to some parsers.")]
        [TestCase("example.0X")]
        [TestCase("0x")]
        public void AnInvalidPublicName_IsRefused(string name)
            => Assert.That(EchConfig.IsValidPublicName(name), Is.False);

        [Test]
        public void ALabelOf63Octets_IsAccepted_AndOneOf64Refused()
        {
            Assert.That(EchConfig.IsValidPublicName(new string('a', 63) + ".example"), Is.True);
            Assert.That(EchConfig.IsValidPublicName(new string('a', 64) + ".example"), Is.False);
        }

        [Test]
        public void AConfigWithAnIPv4AddressAsItsPublicName_IsUnusable_AndCannotBeCreated()
        {
            byte[] ipv4 = Framed(EchConfig.Version, Contents(name: "10.0.0.1"));

            Assert.That(EchConfigList.TryParse(List(ipv4), out List<EchConfig> configs), Is.True);
            Assert.That(configs[0].PublicName, Is.EqualTo("10.0.0.1"));
            Assert.That(configs[0].IsUsable, Is.False);
            Assert.Throws<ArgumentException>(() => NewConfig("10.0.0.1"));
        }

        #endregion

    }

}
