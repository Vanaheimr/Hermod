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
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;
using org.GraphDefined.Vanaheimr.Hermod.TCP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.TCP
{

    /// <summary>
    /// TLS contexts are kept by the thumbprint of their certificate, longer
    /// than the certificate they were first asked for may live: issue 463.
    /// </summary>
    [TestFixture]
    public class CertificateContextCacheTests
    {

        #region (private) helpers

        /// <summary>
        /// A certificate and its key as a file would have them, to be loaded as
        /// often as a test wants. New for every test, as the contexts are kept
        /// for the whole process.
        /// </summary>
        private static Byte[] NewPKCS12()
        {

            using var key          = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var       request      = new CertificateRequest(
                                         $"CN=Hermod context cache {Guid.NewGuid().ToString("N")[..8]}",
                                         key,
                                         HashAlgorithmName.SHA256
                                     );

            using var certificate  = request.CreateSelfSigned(
                                         DateTimeOffset.UtcNow.AddHours(-1),
                                         DateTimeOffset.UtcNow.AddHours( 1)
                                     );

            return certificate.Export(X509ContentType.Pkcs12);

        }

        private static X509Certificate2 Load(Byte[] PKCS12)
            => X509CertificateLoader.LoadPkcs12(PKCS12, null);

        private static Task<HTTPServer> StartServer(X509Certificate2 Certificate)
            => HTTPServer.StartNew(ServerCertificateSelector: (tcpServer, tcpClient) => Certificate);

        /// <summary>
        /// Whether a new TLS connection to the server comes about. What the
        /// server answers in it does not matter here.
        /// </summary>
        private static async Task<Boolean> TLSWorks(HTTPServer Server)
        {

            using var client = new System.Net.Http.HttpClient(
                                   new HttpClientHandler {
                                       ServerCertificateCustomValidationCallback = (request, certificate, chain, errors) => true
                                   }
                               ) {
                                   Timeout = TimeSpan.FromSeconds(20)
                               };

            try
            {
                using var response = await client.GetAsync($"https://127.0.0.1:{Server.TCPPort}/");
                return true;
            }
            catch (HttpRequestException)
            {
                return false;
            }

        }

        #endregion


        #region AServerStartedAgain_WithItsCertificateLoadedAgain_CanBeReached()

        [Test]
        public async Task AServerStartedAgain_WithItsCertificateLoadedAgain_CanBeReached()
        {

            var file = NewPKCS12();

            for (var start = 1; start <= 3; start++)
            {

                using var certificate   = Load(file);
                await using var server  = await StartServer(certificate);

                Assert.That(await TLSWorks(server), Is.True, $"start {start}");

            }

        }

        #endregion

        #region AServer_OutlivesTheCertificateOfAnother()

        [Test]
        public async Task AServer_OutlivesTheCertificateOfAnother()
        {

            var file                     = NewPKCS12();

            var       firstCertificate   = Load(file);
            using var secondCertificate  = Load(file);

            await using var firstServer  = await StartServer(firstCertificate);
            await using var secondServer = await StartServer(secondCertificate);

            Assert.That(await TLSWorks(firstServer),   Is.True);
            Assert.That(await TLSWorks(secondServer),  Is.True);

            firstCertificate.Dispose();

            Assert.That(await TLSWorks(secondServer),  Is.True, "after the certificate of the other server was disposed");

        }

        #endregion

        #region TheSMTPServer_GoesOnAfterItsCertificateWasLoadedAgain()

        [Test]
        public void TheSMTPServer_GoesOnAfterItsCertificateWasLoadedAgain()
        {

            var file          = NewPKCS12();
            var certificate   = Load(file);
            var certificates  = new SMTPServerCertificates(serverName => new ServerCertificateChain(certificate));

            Assert.That(certificates.ContextFor(null),  Is.Not.Null);

            certificate.Dispose();
            certificate       = Load(file);

            using var key     = certificates.ContextFor(null)!.TargetCertificate.GetECDsaPrivateKey();

            Assert.That(key?.SignData([ 1, 2, 3 ], HashAlgorithmName.SHA256),  Is.Not.Null);

            certificate.Dispose();

        }

        #endregion

    }

}
