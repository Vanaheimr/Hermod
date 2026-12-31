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
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod.HTTP3;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Handshake;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP3.Api
{

    /// <summary>
    /// The :authority of the requests <see cref="Http3Client"/> builds itself: the name the server is
    /// asked for, not the address it is found at. A client given an address and a server name sent
    /// the address, and a server that is not reached by its address - Cloudflare: 403 - refused it.
    /// </summary>
    [TestFixture]
    public class Http3ClientAuthorityTests
    {

        private const string ServerName = "app.example";

        [Test]
        public async Task AClientReachingTheServerByItsAddress_AsksForTheServerName()
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest($"CN={ServerName}", key, HashAlgorithmName.SHA256);
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName(ServerName);
            request.CertificateExtensions.Add(san.Build());
            DateTimeOffset now = DateTimeOffset.UtcNow;
            using ServerCertificate certificate = ServerCertificate.From(request.CreateSelfSigned(now.AddDays(-1), now.AddDays(30)));

            var authorities = new List<string>();
            await using var server = new Http3Server(certificate, received =>
            {
                lock (authorities)
                    authorities.Add(received.Authority);
                return new Http3Response { Status = 200 };
            }, port: IPPort.Zero);
            server.Start();

            await using var client = new Http3Client("127.0.0.1", server.Port,
                                                     new CertificateValidationOptions { CustomTrustRoots = [certificate.Certificate] },
                                                     serverName: ServerName);
            await client.ConnectAsync(TestPatience.ForAnAnswer);
            Http3Response get  = await client.GetAsync("/").WaitAsync(TestPatience.ForAnAnswer);
            Http3Response post = await client.PostAsync("/", [1, 2, 3]).WaitAsync(TestPatience.ForAnAnswer);

            Assert.That(get.Status,  Is.EqualTo(200));
            Assert.That(post.Status, Is.EqualTo(200));
            lock (authorities)
                Assert.That(authorities, Is.EqualTo(new[] { $"{ServerName}:{server.Port.ToInt32()}", $"{ServerName}:{server.Port.ToInt32()}" }));
        }

        [TestCase("example.org",  443,  "example.org")]
        [TestCase("example.org",  8443, "example.org:8443")]
        [TestCase("192.0.2.1",    443,  "192.0.2.1")]
        [TestCase("2001:db8::1",  443,  "[2001:db8::1]")]
        [TestCase("2001:db8::1",  8443, "[2001:db8::1]:8443")]
        [TestCase("[2001:db8::1]", 443, "[2001:db8::1]")]
        public void TheAuthority_CarriesThePortOnlyWhereItIsNotTheDefault(string name, int port, string expected)
            => Assert.That(Http3Client.Authority(name, IPPort.Parse((ushort)port)), Is.EqualTo(expected));

    }

}
