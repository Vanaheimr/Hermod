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
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// Which TLSA records of an RRset authenticate the next hop: of several digests of one usage and
    /// selector the strongest (RFC 7671 §9), and none that is malformed (RFC 6698 §4.1). The
    /// findings N-11 and N-12 of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        #region (private) helpers

        /// <summary>
        /// The association data of a certificate for a selector and a matching type (RFC 6698 §2.1).
        /// </summary>
        private static Byte[] Association(X509Certificate2 Certificate, Int32 Selector, Int32 MatchingType)
        {

            var selected = Selector == 0
                               ? Certificate.RawData
                               : Certificate.PublicKey.ExportSubjectPublicKeyInfo();

            return MatchingType switch {
                       0 => selected,
                       1 => SHA256.HashData(selected),
                       _ => SHA512.HashData(selected)
                   };

        }

        private static TLSA TlsaRecord(IPPort Port, Int32 Usage, Int32 Selector, Int32 MatchingType, Byte[] Data)
            => new (DomainName.ParseLenient($"_{Port}._tcp.localhost"), DNSQueryClasses.IN, TimeSpan.FromHours(1),
                    (Byte) Usage, (Byte) Selector, (Byte) MatchingType, Data);

        /// <summary>
        /// A record as RFC 7671 writes it - "3 1 1" - for the certificate of the next hop, or with
        /// "!" before it for another one.
        /// </summary>
        private static TLSA TlsaRecord(IPPort Port, String Text, X509Certificate2 NextHop, X509Certificate2 Another)
        {
            var numbers = Text.TrimStart('!').Split(' ').Select(Int32.Parse).ToArray();
            return TlsaRecord(Port, numbers[0], numbers[1], numbers[2], Association(Text.StartsWith('!') ? Another : NextHop, numbers[1], numbers[2]));
        }

        private static async Task<(SendResult Result, Boolean Delivered, Boolean Tls)> SendWithRecords(X509Certificate2? Certificate, Func<IPPort, TLSA[]> Records)
        {

            using var nextHop = new NextHop(Certificate: Certificate);
            using var dns     = new SignedDns();
            dns.Answer($"_{nextHop.Port}._tcp.localhost", DNSResourceRecordTypes.TLSA, true, Records(nextHop.Port));

            var result = await SendWithDane(nextHop, dns);

            return (result, Delivered(nextHop), nextHop.TlsUsed);

        }

        #endregion


        #region N-11: the strongest digest of a usage and selector

        [TestCase("3 1 1, !3 1 2", false, TestName = "N-11: a key that matches only the SHA-256 record beside one in SHA-512 is not accepted")]
        [TestCase("!3 1 2, 3 1 1", false, TestName = "N-11: a key that matches only the SHA-256 record after one in SHA-512 is not accepted")]
        [TestCase("3 0 1, !3 0 2", false, TestName = "N-11: a certificate that matches only the SHA-256 record beside one in SHA-512 is not accepted")]
        [TestCase("!3 1 1, 3 1 2", true,  TestName = "N-11: a key that matches the SHA-512 record is accepted")]
        [TestCase("3 1 0, !3 1 2", true,  TestName = "N-11: a key that matches the full record is accepted")]
        [TestCase("3 1 1, !3 0 2", true,  TestName = "N-11: the digests of another selector do not count")]
        [TestCase("3 1 1, !2 1 2", true,  TestName = "N-11: the digests of another usage do not count")]
        [TestCase("!3 1 1, 3 1 1", true,  TestName = "N-11: of two records with one digest, either will do")]
        [Description("N-11 - RFC 7672 §5, RFC 7671 §9: of the usable records of one usage and selector the client processes those with the strongest digest, and those with the full data")]
        public async Task The_strongest_digest_of_a_usage_and_selector_authenticates(String Records, Boolean Accepted)
        {

            var (_, server)  = IssuedBy("whatever.example");
            var (_, another) = IssuedBy("whatever.example");

            var (result, delivered, _) = await SendWithRecords(server, port => [ .. Records.Split(", ").Select(record => TlsaRecord(port, record, server, another)) ]);

            Assert.Multiple(() => {
                Assert.That(result.Status,  Is.EqualTo(Accepted ? SendStatus.Success : SendStatus.TempFail), result.ResponseText);
                Assert.That(delivered,      Is.EqualTo(Accepted));
            });

        }


        [Test(Description = "N-11 - RFC 7671 §9: \"Algorithm agility is to be applied after first discarding any unusable or malformed records\"")]
        public async Task A_malformed_record_with_a_stronger_digest_puts_no_other_aside()
        {

            var (_, server) = IssuedBy("whatever.example");

            var (result, _, _) = await SendWithRecords(server, port => [ TlsaRecord(port, 3, 1, 1, Association(server, 1, 1)),
                                                                         TlsaRecord(port, 3, 1, 2, new Byte[20]) ]);

            Assert.That(result.Status, Is.EqualTo(SendStatus.Success), result.ResponseText);

        }

        #endregion

        #region N-12: association data that is malformed

        [TestCase(3, 1, 1, 20, TestName = "N-12: a SHA-256 record of 20 octets is unusable")]
        [TestCase(3, 1, 1, 64, TestName = "N-12: a SHA-256 record of 64 octets is unusable")]
        [TestCase(3, 1, 2, 32, TestName = "N-12: a SHA-512 record of 32 octets is unusable")]
        [TestCase(2, 1, 1, 31, TestName = "N-12: a DANE-TA record in SHA-256 of 31 octets is unusable")]
        [TestCase(3, 1, 0, 32, TestName = "N-12: a full record of a public key whose data is none is unusable")]
        [TestCase(3, 0, 0, 32, TestName = "N-12: a full record of a certificate whose data is none is unusable")]
        [Description("N-12 - RFC 6698 §4.1: \"If the comparison data for a certificate is malformed, the certificate association MUST be considered unusable\"; RFC 7672 §2.2: with unusable records alone, over TLS and without authentication")]
        public async Task With_malformed_TLSA_records_alone_mail_goes_over_TLS(Int32 Usage, Int32 Selector, Int32 MatchingType, Int32 Octets)
        {

            var (_, server) = IssuedBy("whatever.example");

            var (result, _, tls) = await SendWithRecords(server, port => [ TlsaRecord(port, Usage, Selector, MatchingType, [ .. Enumerable.Range(1, Octets).Select(i => (Byte) i) ]) ]);

            Assert.Multiple(() => {
                Assert.That(result.Status,  Is.EqualTo(SendStatus.Success), result.ResponseText);
                Assert.That(tls,            Is.True);
            });

        }


        [TestCase(true,  TestName = "N-12: a malformed TLSA record beside one that does not match sets it not aside")]
        [TestCase(false, TestName = "N-12: with a malformed TLSA record, no mail without TLS")]
        [Description("N-12 - RFC 7672 §2.2.3: secure TLSA records, usable or not, ask for TLS; the usable ones authenticate (guards)")]
        public async Task A_malformed_TLSA_record_sets_nothing_else_aside(Boolean OffersTls)
        {

            var (_, server)  = IssuedBy("whatever.example");
            var (_, another) = IssuedBy("another.example");

            var (result, delivered, _) = await SendWithRecords(OffersTls ? server : null,
                                                               port => OffersTls
                                                                           ? [ TlsaRecord(port, 3, 1, 1, new Byte[20]), TlsaRecord(port, 3, 1, 1, Association(another, 1, 1)) ]
                                                                           : [ TlsaRecord(port, 3, 1, 1, new Byte[20]) ]);

            Assert.Multiple(() => {
                Assert.That(result.Status,  Is.EqualTo(SendStatus.TempFail), result.ResponseText);
                Assert.That(delivered,      Is.False);
            });

        }

        #endregion

    }

}
