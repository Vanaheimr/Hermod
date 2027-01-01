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

using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// DANE-TA(2) as a certification path from the trust anchor (RFC 6698 §2.1.1), and an MX lookup
    /// whose answer does not validate (RFC 7672 §2.1.2). The findings N-8 and N-9 of
    /// SMTPConformanceTests.
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        /// <summary>
        /// A certificate: an authority (basic constraints cA TRUE), an end entity that says it is
        /// none (basic constraints cA FALSE), or a server certificate for "localhost" (no basic
        /// constraints) - issued by <paramref name="Issuer"/>, or self-signed, and signed by
        /// <paramref name="Signer"/> when given, whatever the issuer named, and with the
        /// extended key usages <paramref name="Purposes"/>. With key identifiers, as
        /// real certificates have them: without, the platform matches issuers by name alone.
        /// </summary>
        private static X509Certificate2 Certificate(String             Subject,
                                                    X509Certificate2?  Issuer,
                                                    Boolean            Authority    = false,
                                                    Boolean            NoAuthority  = false,
                                                    DateTimeOffset?    NotBefore    = null,
                                                    DateTimeOffset?    NotAfter     = null,
                                                    RSA?               Signer       = null,
                                                    String[]?          Purposes     = null)
        {

            using var key = RSA.Create(2048);
            var request   = new CertificateRequest(Subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            if (Authority)
            {
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            }
            else if (NoAuthority)
            {
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyCertSign, true));
            }
            else
            {
                var names = new SubjectAlternativeNameBuilder();
                names.AddDnsName("localhost");
                request.CertificateExtensions.Add(names.Build());
            }

            if (Purposes is not null)
                request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ .. Purposes.Select(purpose => new Oid(purpose)) ], false));

            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

            if (Issuer is not null)
                request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(Issuer, true, false));

            var notBefore = NotBefore ?? DateTimeOffset.UtcNow.AddDays(-1);
            var notAfter  = NotAfter  ?? DateTimeOffset.UtcNow.AddDays(7);

            using var certificate = Issuer is null
                                        ? request.CreateSelfSigned(notBefore, notAfter)
                                        : request.Create(Issuer.SubjectName,
                                                         X509SignatureGenerator.CreateForRSA(Signer ?? Issuer.GetRSAPrivateKey()!, RSASignaturePadding.Pkcs1),
                                                         notBefore, notAfter, RandomNumberGenerator.GetBytes(8));

            using var withKey = certificate.HasPrivateKey ? X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable)
                                                          : certificate.CopyWithPrivateKey(key);

            return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);

        }

        /// <summary>
        /// A root that is never sent, and the trust anchor it issued - an intermediate, as a public
        /// CA's is.
        /// </summary>
        private static (X509Certificate2 Root, X509Certificate2 Anchor) AnchorUnderRoot()
        {
            var unique = Guid.NewGuid().ToString("N")[..12];
            var root   = Certificate($"CN=DANE path root {unique}",   null, Authority: true, NotBefore: DateTimeOffset.UtcNow.AddDays(-30), NotAfter: DateTimeOffset.UtcNow.AddDays(10));
            var anchor = Certificate($"CN=DANE path anchor {unique}", root, Authority: true, NotBefore: DateTimeOffset.UtcNow.AddDays(-29), NotAfter: DateTimeOffset.UtcNow.AddDays(9));
            return (root, anchor);
        }

        private static X509Certificate2 Sent(X509Certificate2 Certificate)
            => X509CertificateLoader.LoadCertificate(Certificate.RawData);

        /// <summary>
        /// A message through the smart host "localhost", whose DANE-TA(2) record is <paramref name="Anchor"/>:
        /// the next hop presents <paramref name="Server"/> and sends <paramref name="Chain"/> along.
        /// </summary>
        private static async Task<(SendResult Result, Boolean Delivered)> SendUnderAnchor(X509Certificate2           Anchor,
                                                                                          X509Certificate2           Server,
                                                                                          params X509Certificate2[]  Chain)
        {
            using var nextHop = new NextHop(Certificate: Server, Chain: [ .. Array.ConvertAll(Chain, Sent) ]);
            using var dns     = new SignedDns();
            dns.Answer($"_{nextHop.Port}._tcp.localhost", DNSResourceRecordTypes.TLSA, true, Tlsa(nextHop.Port, TLSA_CertificateUsage.DANE_TA, Anchor));
            var result = await SendWithDane(nextHop, dns);
            return (result, Delivered(nextHop));
        }


        #region N-8: DANE-TA is a certification path from the anchor (RFC 6698 §2.1.1)

        [Test(Description = "RFC 6698 §2.1.1: \"The target certificate MUST pass PKIX certification path validation, with any certificate matching the TLSA record considered to be a trust anchor\" - a certificate that names the anchor as its issuer, with its key identifier, but is signed with another key; the anchor sent along")]
        public async Task N8_DANE_TA_refuses_a_certificate_the_anchor_did_not_sign()
        {

            var (_, anchor) = AnchorUnderRoot();
            using var forger = RSA.Create(2048);
            var forged      = Certificate("CN=localhost", anchor, Signer: forger);

            var (result, delivered) = await SendUnderAnchor(anchor, forged, anchor);

            Assert.Multiple(() => {
                Assert.That(result.Status,  Is.EqualTo(SendStatus.TempFail), result.ResponseText);
                Assert.That(delivered,      Is.False);
            });

        }


        [Test(Description = "RFC 6698 §2.1.1, RFC 7672 §3.1.1: the expiration date is set aside for DANE-EE(3) alone - a certificate of the anchor's that expired yesterday")]
        public async Task N8_DANE_TA_refuses_an_expired_certificate()
        {

            var (_, anchor) = AnchorUnderRoot();
            var expired     = Certificate("CN=localhost", anchor, NotBefore: DateTimeOffset.UtcNow.AddDays(-10), NotAfter: DateTimeOffset.UtcNow.AddDays(-1));

            var (result, delivered) = await SendUnderAnchor(anchor, expired, anchor);

            Assert.Multiple(() => {
                Assert.That(result.Status,  Is.EqualTo(SendStatus.TempFail), result.ResponseText);
                Assert.That(delivered,      Is.False);
            });

        }


        [Test(Description = "RFC 6698 §2.1.1, RFC 5280 §6.1.4 (k): every issuer of the path is an authority - a certificate issued by an end entity of the anchor's, basic constraints cA FALSE")]
        public async Task N8_DANE_TA_refuses_a_path_through_a_certificate_that_is_no_authority()
        {

            var (_, anchor) = AnchorUnderRoot();
            var endEntity   = Certificate($"CN=DANE path end entity {Guid.NewGuid():N}", anchor, NoAuthority: true);
            var server      = Certificate("CN=localhost", endEntity);

            var (result, delivered) = await SendUnderAnchor(anchor, server, endEntity, anchor);

            Assert.Multiple(() => {
                Assert.That(result.Status,  Is.EqualTo(SendStatus.TempFail), result.ResponseText);
                Assert.That(delivered,      Is.False);
            });

        }


        [Test(Description = "RFC 6698 §2.1.1: a path through an authority the anchor issued is accepted (a guard for N-8)")]
        public async Task N8_DANE_TA_accepts_a_path_through_an_authority_under_the_anchor()
        {

            var (_, anchor) = AnchorUnderRoot();
            var authority   = Certificate($"CN=DANE path authority {Guid.NewGuid():N}", anchor, Authority: true);
            var server      = Certificate("CN=localhost", authority);

            var (result, delivered) = await SendUnderAnchor(anchor, server, authority, anchor);

            Assert.Multiple(() => {
                Assert.That(result.Status,  Is.EqualTo(SendStatus.Success), result.ResponseText);
                Assert.That(delivered,      Is.True);
            });

        }


        /// <remarks>
        /// Against the authenticator itself, with the chain the client would have built from what
        /// the server sent: a NextHop cannot send a self-signed root, on Linux at least -
        /// SslStreamCertificateContext leaves it out of the chain it sends.
        /// </remarks>
        [Test(Description = "RFC 7672 §3.1.2: the TA certificate is sent \"even when it is a self-signed root certificate\" - a certificate of a self-signed root that is the anchor is accepted (a guard for N-8)")]
        public void N8_DANE_TA_accepts_a_certificate_of_a_self_signed_root_as_the_anchor()
        {

            var root   = Certificate($"CN=DANE path self-signed anchor {Guid.NewGuid():N}", null, Authority: true);
            var server = Sent(Certificate("CN=localhost", root));

            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode               = X509RevocationMode.NoCheck;
            chain.ChainPolicy.DisableCertificateDownloads  = true;
            chain.ChainPolicy.ExtraStore.Add(Sent(root));
            chain.Build(server);

            Assert.That(DaneAuthenticator.Matches([ Tlsa(IPPort.Parse(25), TLSA_CertificateUsage.DANE_TA, root) ], server, chain, [ "localhost" ], new QuietLogger()),
                        Is.True);

        }


        [Test(Description = "RFC 6698 §2.1.1: a certificate of another authority is refused, the anchor sent along all the same (a guard for N-8)")]
        public async Task N8_DANE_TA_refuses_a_certificate_of_another_authority_with_the_anchor_sent_along()
        {

            var (_, anchor) = AnchorUnderRoot();
            var (_, other)  = AnchorUnderRoot();
            var server      = Certificate("CN=localhost", other);

            var (result, delivered) = await SendUnderAnchor(anchor, server, anchor, other);

            Assert.Multiple(() => {
                Assert.That(result.Status,  Is.EqualTo(SendStatus.TempFail), result.ResponseText);
                Assert.That(delivered,      Is.False);
            });

        }

        #endregion

        #region N-9: a bogus MX lookup delays delivery (RFC 7672 §2.1.2)

        /// <summary>
        /// An MX record of <paramref name="Domain"/> in the signed zone, pointing to mx.localhost,
        /// with the signature of another MX record of the domain: "bogus" (RFC 4035 §5.5).
        /// </summary>
        private static IDNSResourceRecord[] BogusMx(SignedDns Dns, String Domain)
        {
            var record = new MX(DomainName.Parse(Domain), DNSQueryClasses.IN, TimeSpan.FromHours(1), 10, DomainName.Parse("mx.localhost"));
            var other  = new MX(DomainName.Parse(Domain), DNSQueryClasses.IN, TimeSpan.FromHours(1), 10, DomainName.Parse("elsewhere.localhost"));
            return [ record, DNSSECZoneSigner.SignRRSet([ other ], Dns.Key, DateTime.UtcNow.AddHours(-1), DateTime.UtcNow.AddDays(1)) ];
        }

        [Test(Description = "RFC 7672 §2.1.2: \"When a DNS lookup failure (an error, \"bogus\", or \"indeterminate\", as defined above) prevents an SMTP client from determining which SMTP server or servers it should connect to, message delivery MUST be delayed. This naturally includes, for example, the case when a \"bogus\" or \"indeterminate\" response is encountered during MX resolution\"")]
        public async Task N9_A_bogus_MX_lookup_delays_delivery()
        {

            using var nextHop = new NextHop();
            using var dns     = new SignedDns();
            dns.Answer("mx.localhost", DNSResourceRecordTypes.A, true, new A(DomainName.Parse("mx.localhost"), DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Parse("127.0.0.1")));
            dns.NoSuchName($"_{nextHop.Port}._tcp.mx.localhost", DNSResourceRecordTypes.TLSA);

            var result = await SendToMxWithDane(nextHop, dns, "next.localhost", MxAnswer: BogusMx(dns, "next.localhost"));

            Assert.Multiple(() => {
                Assert.That(result.Status,       Is.EqualTo(SendStatus.TempFail), result.ResponseText);
                Assert.That(result.ResponseText, Does.Contain("did not validate"));
                Assert.That(nextHop.Commands,    Is.Empty, "no connection to the host the MX record names");
            });

        }


        [Test(Description = "RFC 8689 §3: \"TLS-Required: No\" asks the client to ignore \"policy-based mechanisms (including MTA-STS and DANE)\" - with DANE set aside, a bogus MX lookup no longer delays the message (a guard for N-9)")]
        public async Task N9_A_bogus_MX_lookup_does_not_delay_a_message_with_TLS_Required_No()
        {

            using var nextHop = new NextHop();
            using var dns     = new SignedDns();
            dns.Answer("mx.localhost", DNSResourceRecordTypes.A, true, new A(DomainName.Parse("mx.localhost"), DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Parse("127.0.0.1")));

            var result = await SendToMxWithDane(nextHop, dns, "next.localhost", MxAnswer: BogusMx(dns, "next.localhost"), Header: "TLS-Required: No\r\n");

            Assert.That(result.Status, Is.EqualTo(SendStatus.Success), result.ResponseText);

        }


        [Test(Description = "RFC 7672 §2.2.1: \"If the MX RRset is \"insecure\" and DANE TLS is not mandatory, the SMTP client is free to use pre-DANE opportunistic TLS\" - an unsigned MX record outside the signed zone, and an MX host without TLSA records (a guard for N-9)")]
        public async Task N9_An_insecure_MX_lookup_does_not_delay_delivery()
        {

            using var nextHop = new NextHop();
            using var dns     = new SignedDns();
            dns.Answer("mx.localhost", DNSResourceRecordTypes.A, true, new A(DomainName.Parse("mx.localhost"), DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Parse("127.0.0.1")));
            dns.NoSuchName($"_{nextHop.Port}._tcp.mx.localhost", DNSResourceRecordTypes.TLSA);

            var result = await SendToMxWithDane(nextHop, dns, "next.example");

            Assert.That(result.Status, Is.EqualTo(SendStatus.Success), result.ResponseText);

        }

        #endregion


        #region N-14: a trust anchor that is in the DNS alone (RFC 7671 §5.2.2, §5.2.3)

        /// <summary>
        /// A message through the smart host "localhost", whose record is DANE-TA(2) with the anchor's
        /// certificate (Selector 0) or public key (1) as it is; the next hop sends no anchor.
        /// </summary>
        private static async Task<(SendResult Result, Boolean Delivered)> SendUnderPublishedAnchor(X509Certificate2           Anchor,
                                                                                                   TLSA_Selector              Selector,
                                                                                                   X509Certificate2           Server,
                                                                                                   params X509Certificate2[]  Chain)
        {
            using var nextHop = new NextHop(Certificate: Server, Chain: [ .. Array.ConvertAll(Chain, Sent) ]);
            using var dns     = new SignedDns();
            var owner         = $"_{nextHop.Port}._tcp.localhost";
            dns.Answer(owner, DNSResourceRecordTypes.TLSA, true,
                       new TLSA(DomainName.ParseLenient(owner), DNSQueryClasses.IN, TimeSpan.FromHours(1),
                                (Byte) TLSA_CertificateUsage.DANE_TA, (Byte) Selector, (Byte) TLSA_MatchingType.Full,
                                Selector == TLSA_Selector.FullCertificate ? Anchor.RawData : Anchor.PublicKey.ExportSubjectPublicKeyInfo()));
            var result = await SendWithDane(nextHop, dns);
            return (result, Delivered(nextHop));
        }


        [TestCase(TLSA_Selector.FullCertificate,       false)]
        [TestCase(TLSA_Selector.FullCertificate,       true)]
        [TestCase(TLSA_Selector.SubjectPublicKeyInfo,  false)]
        [TestCase(TLSA_Selector.SubjectPublicKeyInfo,  true)]
        [Test(Description = "RFC 7671 §5.2.2: of a \"DANE-TA(2) Cert(0) Full(0)\" record \"the client MUST be able to verify the server's certificate chain even if the TA certificate appears only in DNS\"; §5.2.3: with SPKI(1) Full(0) \"it is RECOMMENDED that clients check to see whether or not the topmost certificate in the chain is signed by the provided public key\"")]
        public async Task N14_DANE_TA_takes_the_anchor_from_the_record(TLSA_Selector Selector, Boolean Authority)
        {

            var (_, anchor) = AnchorUnderRoot();
            var middle      = Authority ? Certificate($"CN=DANE path authority {Guid.NewGuid():N}", anchor, Authority: true) : null;
            var server      = Certificate("CN=localhost", middle ?? anchor);

            var (result, delivered) = await SendUnderPublishedAnchor(anchor, Selector, server, middle is null ? [] : [ middle ]);

            Assert.Multiple(() => {
                Assert.That(result.Status,  Is.EqualTo(SendStatus.Success), result.ResponseText);
                Assert.That(delivered,      Is.True);
            });

        }


        [TestCase(TLSA_Selector.FullCertificate,       "issuer")]
        [TestCase(TLSA_Selector.FullCertificate,       "forged")]
        [TestCase(TLSA_Selector.FullCertificate,       "expired")]
        [TestCase(TLSA_Selector.SubjectPublicKeyInfo,  "issuer")]
        [TestCase(TLSA_Selector.SubjectPublicKeyInfo,  "forged")]
        [TestCase(TLSA_Selector.SubjectPublicKeyInfo,  "expired")]
        [Test(Description = "RFC 6698 §2.1.1: \"The target certificate MUST pass PKIX certification path validation\" - the anchor in the record certifies what it signed, and no longer than that is valid")]
        public async Task N14_DANE_TA_with_the_anchor_in_the_record_refuses(TLSA_Selector Selector, String Why)
        {

            var (_, anchor)  = AnchorUnderRoot();
            var (_, other)   = AnchorUnderRoot();
            using var forger = RSA.Create(2048);
            var server       = Certificate("CN=localhost",
                                           Why == "issuer" ? other : anchor,
                                           Signer:    Why == "forged"  ? forger                            : null,
                                           NotBefore: Why == "expired" ? DateTimeOffset.UtcNow.AddDays(-10) : null,
                                           NotAfter:  Why == "expired" ? DateTimeOffset.UtcNow.AddDays(-1)  : null);

            var (result, delivered) = await SendUnderPublishedAnchor(anchor, Selector, server);

            Assert.Multiple(() => {
                Assert.That(result.Status,  Is.EqualTo(SendStatus.TempFail), result.ResponseText);
                Assert.That(delivered,      Is.False);
            });

        }

        #endregion

    }

}
