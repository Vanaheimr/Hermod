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

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Org.BouncyCastle.Crypto;

using org.GraphDefined.Vanaheimr.Hermod.PKI;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.PKI
{

    /// <summary>
    /// Whether the platform follows a chain of three certificates - a server's, its
    /// CA's and the root's - by the kind of signature that holds it together.
    ///
    /// The PKIFactory signs with RSASSA-PSS wherever the key is an RSA key. macOS
    /// found no issuer for such a certificate, and did for one signed with ECDSA:
    /// these tests tell whether that is PSS as such, or the way Bouncy Castle writes
    /// its parameters - with a NULL beside each hash, where .NET leaves it out.
    /// </summary>
    [TestFixture]
    public class ChainsBySignature_Tests
    {

        #region (private static) ValidateFactoryChain(NewKeyPair)

        private static ChainReport ValidateFactoryChain(Func<AsymmetricCipherKeyPair> NewKeyPair)
        {

            // Names of their own: Windows' chain engine caches CAs by name.
            var name               = $"ChainsBySignature {Guid.NewGuid():N}";

            var rootCAKeyPair      = NewKeyPair();
            var rootCA             = PKIFactory.CreateRootCACertificate(
                                         $"{name} Root CA",
                                         rootCAKeyPair
                                     );

            var serverCAKeyPair    = NewKeyPair();
            var serverCA           = PKIFactory.CreateIntermediateCA(
                                         $"{name} Server CA",
                                         serverCAKeyPair.Public,
                                         rootCAKeyPair.Private,
                                         rootCA
                                     );

            var serverCertificate  = PKIFactory.SignServerCertificate(
                                         $"{name} Server",
                                         null,
                                         NewKeyPair().Public,
                                         serverCAKeyPair.Private,
                                         serverCA
                                     );

            return PKIFactory.ValidateServerChain(
                       serverCertificate.ToDotNet()!,
                       serverCA.         ToDotNet()!,
                       rootCA.           ToDotNet()!
                   );

        }

        #endregion

        #region (private static) ValidateDotNetChain(Padding)

        /// <summary>
        /// The same chain, with nothing of Bouncy Castle's in it.
        /// </summary>
        private static ChainReport ValidateDotNetChain(RSASignaturePadding Padding)
        {

            var name             = $"ChainsBySignature {Guid.NewGuid():N}";
            var notBefore        = DateTimeOffset.UtcNow.AddMinutes(-5);
            var notAfter         = notBefore.AddDays(30);

            using var rootKey    = RSA.Create(2048);
            using var caKey      = RSA.Create(2048);
            using var serverKey  = RSA.Create(2048);

            CertificateRequest RequestFor(String Role, RSA Key, Boolean IsCA)
            {

                var request = new CertificateRequest($"CN={name} {Role}", Key, HashAlgorithmName.SHA256, Padding);

                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(IsCA, false, 0, true));
                request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
                request.CertificateExtensions.Add(new X509KeyUsageExtension(
                                                      IsCA
                                                          ? X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign
                                                          : X509KeyUsageFlags.DigitalSignature,
                                                      true
                                                  ));

                if (!IsCA)
                    request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.1") ], false));

                return request;

            }

            using var root       = RequestFor("Root CA",   rootKey,   true). CreateSelfSigned(notBefore, notAfter);
            using var ca         = RequestFor("Server CA", caKey,     true). Create(root,      notBefore, notAfter, [ 1, 2, 3, 5, 7, 11, 13 ]);
            using var caWithKey  = ca.CopyWithPrivateKey(caKey);
            using var server     = RequestFor("Server",    serverKey, false).Create(caWithKey, notBefore, notAfter, [ 1, 1, 2, 6, 12, 60 ]);

            return PKIFactory.ValidateServerChain(server, ca, root);

        }

        #endregion

        #region (private static) Told(Report)

        private static String Told(ChainReport Report)

            => $"{Report.Elements.Length} of 3 certificates found; " +
               String.Join(", ", Report.Status.Select(status => $"{status.Status}: {status.StatusInformation.Trim()}"));

        #endregion


        #region AChainOfECDSASignatures_IsFollowed()

        [Test]
        public void AChainOfECDSASignatures_IsFollowed()
        {

            var report = ValidateFactoryChain(() => PKIFactory.GenerateECCKeyPair());

            Assert.That(report.IsValid,          Is.True,        Told(report));
            Assert.That(report.Elements.Length,  Is.EqualTo(3),  Told(report));

        }

        #endregion

        #region AChainOfPKCS1Signatures_IsFollowed()

        [Test]
        public void AChainOfPKCS1Signatures_IsFollowed()
        {

            var report = ValidateDotNetChain(RSASignaturePadding.Pkcs1);

            Assert.That(report.IsValid,          Is.True,        Told(report));
            Assert.That(report.Elements.Length,  Is.EqualTo(3),  Told(report));

        }

        #endregion

        #region AChainOfPSSSignatures_IsFollowed(MadeBy, NumberOfBits)

        /// <summary>
        /// On macOS a chain that is not followed is told of, and is no failure: it is
        /// the system's to decide, and nothing here could make it decide otherwise.
        /// </summary>
        [TestCase("Bouncy Castle", 2048)]
        [TestCase("Bouncy Castle", 3072)]
        [TestCase(".NET",          2048)]
        public void AChainOfPSSSignatures_IsFollowed(String MadeBy, Int32 NumberOfBits)
        {

            var report = MadeBy == ".NET"
                             ? ValidateDotNetChain (RSASignaturePadding.Pss)
                             : ValidateFactoryChain(() => PKIFactory.GenerateRSAKeyPair((UInt16) NumberOfBits));

            if (OperatingSystem.IsMacOS() && !report.IsValid)
                Assert.Ignore($"macOS does not follow this chain: {Told(report)}");

            Assert.That(report.IsValid,          Is.True,        Told(report));
            Assert.That(report.Elements.Length,  Is.EqualTo(3),  Told(report));

        }

        #endregion

    }

}
