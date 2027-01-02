/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Hermod <https://www.github.com/Vanaheimr/Hermod>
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
using System.Text.RegularExpressions;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The DKIM keys Hermod makes and signs with: at least 1024 bits (RFC 8301 §3.2), and the
    /// key record written in character-strings of at most 255 octets (RFC 1035 §3.3, RFC 6376
    /// §3.6.2.2). The findings P-2 and P-3 of SMTPConformanceTests.
    /// </summary>
    [TestFixture]
    public class DkimKeyTests
    {

        private sealed class QuietLogger : ILogger
        {
            public void Log(LogLevel level, String message) { }
        }

        private const String Letter = "From: <news@hermod.example>\r\n" +
                                      "To: <you@client.example>\r\n" +
                                      "Subject: key size\r\n" +
                                      "\r\n" +
                                      "Hello.\r\n";

        private static DkimConfig ConfigWith(Int32 Bits)
        {
            using var rsa = RSAKeys.CreateOrIgnore(Bits);
            return new DkimConfig { Domain = "hermod.example", Selector = "test", PrivateKeyPem = rsa.ExportPkcs8PrivateKeyPem() };
        }


        [TestCase( 512)]
        [TestCase(1023)]
        public void The_key_generators_refuse_a_key_under_1024_bits(Int32 Bits)
        {
            Assert.Multiple(() => {
                Assert.That(() => DkimKeyGenerator.GenerateKeyPair("hermod.example", "test", Bits), Throws.InstanceOf<ArgumentOutOfRangeException>());
                Assert.That(() => DkimKeyMaterial.NewRsaPem(Bits),                                   Throws.InstanceOf<ArgumentOutOfRangeException>());
            });
        }

        [TestCase(1024)]
        [TestCase(2048)]
        public void The_key_generators_make_a_key_of_the_size_asked_for(Int32 Bits)
        {

            using var generated = RSA.Create();
            generated.ImportFromPem(DkimKeyGenerator.GenerateKeyPair("hermod.example", "test", Bits).PrivateKeyPem);

            using var made = RSA.Create();
            made.ImportFromPem(DkimKeyMaterial.NewRsaPem(Bits));

            Assert.Multiple(() => {
                Assert.That(generated.KeySize, Is.EqualTo(Bits));
                Assert.That(made.KeySize,      Is.EqualTo(Bits));
            });

        }

        [Test(Description = "RFC 8301 §3.2: \"Signers MUST use RSA keys of at least 1024 bits for all keys\"")]
        public void The_signer_refuses_a_key_of_512_bits()
        {
            // Outside of the assertion, as it ignores the test where there is no such key.
            var config = ConfigWith(512);
            Assert.That(() => new DkimSigner(config, new QuietLogger()), Throws.InstanceOf<ArgumentException>());
        }

        [Test(Description = "RFC 8301 §3.2: a key of 1024 bits signs")]
        public void The_signer_signs_with_a_key_of_1024_bits()
        {
            Assert.That(new DkimSigner(ConfigWith(1024), new QuietLogger()).SignMessage(Letter), Does.StartWith("DKIM-Signature:"));
        }

        [TestCase(1024)]
        [TestCase(2048)]
        [TestCase(4096)]
        public void The_key_record_is_written_in_strings_of_at_most_255_octets(Int32 Bits)
        {

            var (privateKey, _, line) = DkimKeyGenerator.GenerateKeyPair("hermod.example", "test", Bits);

            using var rsa = RSA.Create();
            rsa.ImportFromPem(privateKey);

            var strings = Regex.Matches(line, "\"((?:[^\"\\\\]|\\\\.)*)\"").Select(match => match.Groups[1].Value).ToList();

            Assert.Multiple(() => {
                Assert.That(line,                                   Does.StartWith("test._domainkey.hermod.example. IN TXT \""));
                Assert.That(strings.Select(text => text.Length),    Has.All.LessThanOrEqualTo(255));
                Assert.That(String.Concat(strings),                 Is.EqualTo($"v=DKIM1; k=rsa; p={Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo())}"));
            });

        }

        [TestCase("bücher.test",         "s1",       "s1._domainkey.xn--bcher-kva.test. ",      TestName = "V-52: the key record of a domain in U-labels has its name in A-labels")]
        [TestCase("hermod.test",         "prüfung",  "xn--prfung-4ya._domainkey.hermod.test. ", TestName = "V-52: the key record of a selector in U-labels has its name in A-labels")]
        [TestCase("xn--bcher-kva.test",  "2027.mx",  "2027.mx._domainkey.xn--bcher-kva.test. ", TestName = "V-52: the key record of a domain in A-labels has its name as it is (a guard)")]
        [Description("V-52 - RFC 6376 §3.5: \"Internationalized domain names MUST be encoded as A-labels\", \"Internationalized selector names MUST be encoded as A-labels\"")]
        public void The_key_record_has_its_name_in_A_labels(String Domain, String Selector, String Name)
            => Assert.That(DkimKeyGenerator.GenerateKeyPair(Domain, Selector).DnsRecord, Does.StartWith(Name));


        [Test(Description = "V-53 - a private key that is there is not written over, not by one of another domain either: it cannot be had again. RFC 6376 §3.1: \"A better strategy is to assign new keys to new selectors\"")]
        public void A_key_is_not_saved_over_another_one()
        {

            var directory = Directory.CreateTempSubdirectory("hermod-dkim-").FullName;

            try
            {

                DkimKeyGenerator.SaveKeyPair(directory, "hermod.test", "mail");

                var files = Directory.GetFiles(directory).Order().ToArray();
                var first = files.Select(File.ReadAllText).ToArray();

                Assert.That(files,                                                                     Has.Length.EqualTo(3));
                Assert.That(() => DkimKeyGenerator.SaveKeyPair(directory, "other.test",  "mail"),       Throws.InstanceOf<IOException>());
                Assert.That(() => DkimKeyGenerator.SaveKeyPair(directory, "hermod.test", "mail"),       Throws.InstanceOf<IOException>());
                Assert.That(files.Select(File.ReadAllText).SequenceEqual(first),                        Is.True, "the files are as they were");

                DkimKeyGenerator.SaveKeyPair(directory, "hermod.test", "mail2");
                Assert.That(Directory.GetFiles(directory),                                              Has.Length.EqualTo(6));

            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }

        }


        [Test(Description = "V-53 - the file of a private key is its owner's alone")]
        [Platform(Exclude = "Win", Reason = "A file has an access control list there, and no mode.")]
        public void A_private_key_is_saved_for_its_owner_alone()
        {

            if (OperatingSystem.IsWindows())
                return;

            var directory = Directory.CreateTempSubdirectory("hermod-dkim-").FullName;

            try
            {
                DkimKeyGenerator.SaveKeyPair(directory, "hermod.test", "mail");
                Assert.That(File.GetUnixFileMode(Path.Combine(directory, "dkim_mail.private.pem")), Is.EqualTo(UnixFileMode.UserRead | UnixFileMode.UserWrite));
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }

        }


        [TestCase(false)]
        [TestCase(true)]
        [Description("V-62 - RFC 6376 §3.6.1: \"an ASN.1 DER-encoded [ITU-X660-1997] RSAPublicKey (see [RFC3447], Sections 3.1 and A.1.1) is being used in the \"p=\" tag\" - that, and the SubjectPublicKeyInfo nearly everybody publishes")]
        public void A_key_of_either_form_is_read(Boolean AsRSAPublicKey)
        {

            using var rsa    = System.Security.Cryptography.RSA.Create(1024);
            using var read   = System.Security.Cryptography.RSA.Create();

            DkimKeyMaterial.ImportPublicKey(read, AsRSAPublicKey ? rsa.ExportRSAPublicKey() : rsa.ExportSubjectPublicKeyInfo());

            Assert.That(read.ExportParameters(false).Modulus, Is.EqualTo(rsa.ExportParameters(false).Modulus));

        }

        [Test(Description = "V-62 - what is neither is no key (a guard)")]
        public void What_is_no_key_is_not_read()
        {

            using var read = System.Security.Cryptography.RSA.Create();

            Assert.That(() => DkimKeyMaterial.ImportPublicKey(read, "no key"u8), Throws.InstanceOf<System.Security.Cryptography.CryptographicException>());

        }

    }

}
