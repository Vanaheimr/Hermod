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

using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTPS
{

    /// <summary>
    /// Tests between Hermod HTTPS clients and Hermod HTTPS servers.
    /// </summary>
    [TestFixture]
    public class HTTPSClientTests : AHTTPSServerTests
    {

        #region Data

        public static readonly IPPort HTTPSPort = IPPort.Parse(4083);

        #endregion

        #region Constructor(s)

        public HTTPSClientTests()
            : base(IPPort.Zero)
        { }

        #endregion

        #region Test_001()

        [Test]
        public async Task Test_001()
        {

            await using var httpsClient    = new HTTPClient(
                                     URL.Parse($"https://127.0.0.1:{httpsServer.TCPPort}"),
                                     RemoteCertificateValidator: (sender, certificate, chain, server, policyErrors) => {

                                         // Certificate verification
                                         if (certificate is null ||
                                             certificate.Subject != "CN=AHTTPSServerTests Server Certificate" ||  // OU=GraphDefined PKI Services, O=GraphDefined GmbH, 
                                             certificate.Issuer  != "CN=AHTTPSServerTests Server CA"          ||  // OU=GraphDefined PKI Services, O=GraphDefined GmbH, 
                                             certificate.NotBefore.ToUniversalTime() > Timestamp.Now ||
                                             certificate.NotAfter. ToUniversalTime() < Timestamp.Now ||
                                             certificate.GetSerialNumberString().IsNullOrEmpty())
                                         {
                                             return TLSValidationResult.Failed("Is not: 'OU=GraphDefined PKI Services, O=GraphDefined GmbH, CN=AHTTPSServerTests Server Certificate'!");
                                         }

                                         // Trust chain verification. The root is what is trusted, rather
                                         // than one more certificate and an unknown authority tolerated:
                                         // macOS builds no chain up to a root nobody trusts.
                                         var certificateChain = new X509Chain();
                                         certificateChain.ChainPolicy.TrustMode         = X509ChainTrustMode.CustomRootTrust;
                                         certificateChain.ChainPolicy.CustomTrustStore.Add(rootCA);
                                         certificateChain.ChainPolicy.ExtraStore.      Add(serverCA);
                                         certificateChain.ChainPolicy.RevocationMode    = X509RevocationMode.   NoCheck;

                                         if (certificateChain.Build(certificate)      &&
                                             certificateChain.ChainElements.Count > 0 &&
                                             certificateChain.ChainElements[^1].Certificate.Thumbprint == rootCA.Thumbprint)
                                         {
                                             return TLSValidationResult.Success();
                                         }

                                         // Collect status errors
                                         var errors = new List<Error>();
                                         errors.AddRange(Errors.From(certificateChain.ChainStatus.Select(status => $"{status.Status} => '{status.StatusInformation}'!")));

                                         foreach (var chainElement in certificateChain.ChainElements)
                                         {
                                             foreach (var chainStatus in chainElement.ChainElementStatus)
                                                 errors.AddRange(Error.Create($"{chainElement.Certificate.SubjectName} => '{chainStatus.StatusInformation}'!"));
                                         }

                                         return TLSValidationResult.Failed(errors);

                                     }
                                 );
            var httpsResponse  = await httpsClient.GET(HTTPPath.Root).
                                                   ConfigureAwait(false);

            var request       = httpsResponse.HTTPRequest?.EntirePDU ?? "";

            // GET / HTTP/1.1
            // Host: 127.0.0.1:82

            // HTTP requests should not have a "Date"-header!
            Assert.That(request.Contains("Date:"),            Is.False, request);
            Assert.That(request.Contains("GET / HTTP/1.1"),   Is.True,  request);
            Assert.That(request.Contains("Host: 127.0.0.1"),  Is.True,  request);

            var response      = httpsResponse.EntirePDU;
            var httpsBody     = httpsResponse.HTTPBodyAsUTF8String;

            // HTTP/1.1 200 OK
            // Date:                          Wed, 19 Jul 2023 14:54:44 GMT
            // Server:                        Hermod Test Server
            // Access-Control-Allow-Origin:   *
            // Access-Control-Allow-Methods:  GET
            // Content-Type:                  text/plain; charset=utf-8
            // Content-Length:                12
            // Connection:                    close
            // 
            // Hello World!

            Assert.That(response.Contains("HTTP/1.1 200 OK"), Is.True, response);
            Assert.That(response.Contains("Hello World!"), Is.True, response);

            Assert.That(httpsBody, Is.EqualTo("Hello World!"));

            Assert.That(httpsResponse.Server, Is.EqualTo("Hermod Test Server"));
            Assert.That(httpsResponse.ContentLength, Is.EqualTo("Hello World!".Length));

        }

        #endregion

    }

}
