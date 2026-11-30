/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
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
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// A recipient at an address literal (RFC 5321 §4.1.3) - you@[192.0.2.1], you@[IPv6:::1] - as
    /// the relay delivers it: what is no address literal names no host, the TLS name of the host
    /// of one is its address (RFC 6066 §3, RFC 9525 §6.2), and the policies of a domain - DANE
    /// (RFC 7672 §2.2), MTA-STS (RFC 8461 §3.4) - apply to none. The findings O-34, O-35, O-36,
    /// N-10 and M-8 of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        #region Setup

        /// <summary>
        /// A DNS client that knows nothing, and keeps the names it was asked for.
        /// </summary>
        private sealed class AskedDns : IDNSClient
        {

            private static readonly DNSServerConfig origin = new (IPv4Address.Localhost, IPPort.Parse(53));

            public readonly ConcurrentQueue<String> Asked = new();

            private Task<DNSInfo> Answer(String Name, IEnumerable<DNSResourceRecordTypes> Types)
            {

                foreach (var type in Types)
                    Asked.Enqueue($"{Name} {type}");

                return Task.FromResult(new DNSInfo(origin, 0, true, false, true, false, DNSResponseCodes.NoError,
                                                   [], [], [], true, false, TimeSpan.FromSeconds(1), TimeSpan.Zero));

            }

            public Task<DNSInfo> Query(DomainName DomainName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                       Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
                => Answer(DomainName.FullName, ResourceRecordTypes);

            public Task<DNSInfo> Query(DNSServiceName DNSServiceName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                       Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
                => Answer(DNSServiceName.FullName, ResourceRecordTypes);

            public void Dispose() { }

            public ValueTask DisposeAsync()
                => ValueTask.CompletedTask;

            public override String ToString()
                => String.Join(", ", Asked);

        }

        /// <summary>
        /// Whether ::1 can be bound here: a container may have IPv6 and no IPv6 loopback.
        /// </summary>
        private static Boolean CanListenOnIPv6Loopback()
        {
            try
            {
                using var socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
                socket.Bind(new System.Net.IPEndPoint(System.Net.IPAddress.IPv6Loopback, 0));
                return true;
            }
            catch (SocketException)
            {
                return false;
            }
        }

        /// <summary>
        /// The address of the host of an address literal: ::1 for an IPv6 one - when there is an
        /// IPv6 loopback here -, 127.0.0.1 otherwise.
        /// </summary>
        private static System.Net.IPAddress HostOf(String Literal)
        {

            if (!Literal.StartsWith("[IPv6:", StringComparison.OrdinalIgnoreCase))
                return System.Net.IPAddress.Loopback;

            Assume.That(CanListenOnIPv6Loopback(), "no IPv6 loopback on this host");

            return System.Net.IPAddress.IPv6Loopback;

        }

        /// <summary>
        /// A certificate for the addresses 127.0.0.1 and ::1 - iPAddress entries of
        /// subjectAltName (RFC 5280 §4.2.1.6), and no name at all.
        /// </summary>
        private static X509Certificate2 CertificateForTheLoopbackAddresses()
        {

            using var rsa = RSA.Create(2048);

            var request = new CertificateRequest("CN=loopback addresses", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.1") ], false));

            var names = new SubjectAlternativeNameBuilder();
            names.AddIpAddress(System.Net.IPAddress.Loopback);
            names.AddIpAddress(System.Net.IPAddress.IPv6Loopback);
            request.CertificateExtensions.Add(names.Build());

            using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));

            return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null);

        }

        /// <summary>
        /// A message to you@<paramref name="Literal"/>, the next hop as the host of the literal.
        /// </summary>
        private static async Task<SendResult> SendToLiteral(String              Literal,
                                                             NextHop             NextHop,
                                                             IDNSClient          DNS,
                                                             Boolean             RequireValidCertificate  = false,
                                                             Boolean             Dane                     = false,
                                                             DS?                 TrustAnchor              = null)
        {

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));

            var client = new SMTPOutboundClient(new SmtpOutboundConfig {
                                                    LocalHostname               = "relay.hermod.test",
                                                    MxPort                      = NextHop.Port,
                                                    ConnectTimeoutMs            = 3_000,
                                                    ReadTimeoutMs               = 10_000,
                                                    WriteTimeoutMs              = 3_000,
                                                    RequireStartTls             = RequireValidCertificate,
                                                    RequireValidCertificate     = RequireValidCertificate,
                                                    EnableDane                  = Dane,
                                                    DnssecTrustAnchors          = TrustAnchor is not null ? [ TrustAnchor ] : [],
                                                    // The certificate is self-signed: the chain is set aside, the name
                                                    // is what the platform found it to be.
                                                    RemoteCertificateValidator  = RequireValidCertificate
                                                                                      ? (_, _, _, errors) => (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None
                                                                                      : (_, _, _, _) => true
                                                },
                                                null,
                                                DNS,
                                                new QuietLogger());

            var result = await client.SendAsync(Literal, "sender@client.example", [ $"you@{Literal}" ], "Subject: literal\r\n\r\nhello\r\n", ct: cts.Token);

            await Task.Delay(100);
            return result;

        }

        #endregion


        #region O-34: what is no address literal names no host

        [TestCase("[127.1]")]
        [TestCase("[2130706433]")]
        [TestCase("[0x7f.0.0.1]")]
        [TestCase("[IPv6:127.0.0.1]")]
        [TestCase("[::1]")]
        [TestCase("[300.1.1.1]")]
        [TestCase("[foo:bar]")]
        [Description("RFC 5321 §4.1.3: \"IPv4-address-literal = Snum 3(\".\"  Snum)\", \"IPv6-address-literal = \"IPv6:\" IPv6-addr\" - what the platform reads as an address and the grammar does not have names no host: 553 5.1.3 (RFC 3463 X.1.3), nothing sent")]
        public async Task O34_What_is_no_address_literal_is_not_delivered_to(String Literal)
        {

            using var nextHop = new NextHop();

            var result = await SendToLiteral(Literal, nextHop, new AskedDns());

            Assert.Multiple(() => {
                Assert.That(result.Status,       Is.EqualTo(SendStatus.PermFail), $"{result.ResponseCode} {result.ResponseText}");
                Assert.That(result.ResponseText, Does.StartWith("5.1.3"));
                Assert.That(nextHop.Commands,    Is.Empty,                        "no connection to the next hop");
            });

        }

        [TestCase("[127.0.0.1]")]
        [TestCase("[IPv6:::1]")]
        [TestCase("[IPv6:0:0:0:0:0:0:0:1]")]
        [TestCase("[ipv6:::1]")]
        [Description("RFC 5321 §4.1.3: an address literal names the host itself - delivered to, without an MX lookup (a guard for O-34)")]
        public async Task O34_An_address_literal_is_delivered_to(String Literal)
        {

            using var nextHop = new NextHop(Address: HostOf(Literal));
            var dns = new AskedDns();

            var result = await SendToLiteral(Literal, nextHop, dns);

            Assert.Multiple(() => {
                Assert.That(result.Status,     Is.EqualTo(SendStatus.Success), $"{result.ResponseCode} {result.ResponseText}");
                Assert.That(nextHop.DataLines, Has.Some.EqualTo("hello"));
                Assert.That(dns.Asked,         Has.None.EndsWith(" MX"),       "no MX lookup");
            });

        }

        #endregion

        #region O-35, O-36: the TLS name of the host of an address literal

        [TestCase("[127.0.0.1]")]
        [TestCase("[IPv6:::1]")]
        [Description("RFC 6066 §3: \"Literal IPv4 and IPv6 addresses are not permitted in \"HostName\"\" - the host of an address literal is sent no SNI, and not the text of the literal as a name")]
        public async Task O35_No_SNI_is_sent_to_the_host_of_an_address_literal(String Literal)
        {

            using var nextHop = new NextHop(Address: HostOf(Literal), Certificate: CertificateForTheLoopbackAddresses());

            var result = await SendToLiteral(Literal, nextHop, new AskedDns());

            Assert.Multiple(() => {
                Assert.That(result.Status,       Is.EqualTo(SendStatus.Success), $"{result.ResponseCode} {result.ResponseText}");
                Assert.That(nextHop.TlsUsed,     Is.True);
                Assert.That(nextHop.ServerNames, Is.EqualTo(new[] { "" }));
            });

        }

        [TestCase("[127.0.0.1]")]
        [TestCase("[IPv6:::1]")]
        [Description("RFC 9525 §6.2: \"If the reference identifier produces an IP address, the client MUST match the IP address\" - a certificate for the address of an address literal, an iPAddress entry of it, is valid for its host")]
        public async Task O36_A_certificate_for_the_address_of_an_address_literal_is_valid_for_its_host(String Literal)
        {

            using var nextHop = new NextHop(Address: HostOf(Literal), Certificate: CertificateForTheLoopbackAddresses());

            var result = await SendToLiteral(Literal, nextHop, new AskedDns(), RequireValidCertificate: true);

            Assert.Multiple(() => {
                Assert.That(result.Status,     Is.EqualTo(SendStatus.Success), $"{result.ResponseCode} {result.ResponseText}");
                Assert.That(nextHop.TlsUsed,   Is.True);
                Assert.That(nextHop.DataLines, Has.Some.EqualTo("hello"));
            });

        }

        [Test(Description = "RFC 9525 §6.2: the address is matched against the iPAddress entries - a certificate for a name only is not valid for the host of an address literal (a guard for O-36)")]
        public async Task O36_A_certificate_for_a_name_only_is_not_valid_for_the_host_of_an_address_literal()
        {

            var (_, server) = IssuedBy("mx.localhost");
            using var nextHop = new NextHop(Certificate: server);

            var result = await SendToLiteral("[127.0.0.1]", nextHop, new AskedDns(), RequireValidCertificate: true);

            Assert.Multiple(() => {
                Assert.That(result.Status,     Is.Not.EqualTo(SendStatus.Success), $"{result.ResponseCode} {result.ResponseText}");
                Assert.That(nextHop.DataLines, Is.Empty);
            });

        }

        #endregion

        #region N-10, M-8: no DANE, no MTA-STS for an address literal

        [TestCase("[127.0.0.1]")]
        [TestCase("[IPv6:::1]")]
        [Description("RFC 7672 §2.2: \"When the original next-hop destination is an address literal rather than a DNS domain, DANE TLS does not apply\" - an IPv6 literal as well: no TLSA lookup of \"[ipv6:::1]\" that fails, and delays the message")]
        public async Task N10_With_DANE_on_an_address_literal_is_delivered_to(String Literal)
        {

            using var dns     = new SignedDns();
            using var nextHop = new NextHop(Address: HostOf(Literal));

            var result = await SendToLiteral(Literal, nextHop, dns, Dane: true, TrustAnchor: dns.TrustAnchor);

            Assert.Multiple(() => {
                Assert.That(result.Status,     Is.EqualTo(SendStatus.Success), $"{result.ResponseCode} {result.ResponseText}");
                Assert.That(nextHop.DataLines, Has.Some.EqualTo("hello"));
            });

        }

        [TestCase("[127.0.0.1]")]
        [TestCase("[IPv6:::1]")]
        [Description("RFC 8461 §3.4: \"This specification does not provide a means of associating policies with email addresses that employ Address Literals\" - no _mta-sts record is asked for, of an IPv6 literal either")]
        public async Task M8_No_MTA_STS_policy_is_looked_for_at_an_address_literal(String Literal)
        {

            using var nextHop = new NextHop(Address: HostOf(Literal));
            var dns = new AskedDns();

            var result = await SendToLiteral(Literal, nextHop, dns);

            Assert.Multiple(() => {
                Assert.That(result.Status, Is.EqualTo(SendStatus.Success), $"{result.ResponseCode} {result.ResponseText}");
                Assert.That(dns.Asked,     Has.None.Contains("_mta-sts"),  dns.ToString());
            });

        }

        #endregion

    }

}
