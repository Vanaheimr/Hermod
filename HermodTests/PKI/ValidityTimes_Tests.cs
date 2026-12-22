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
using org.GraphDefined.Vanaheimr.Hermod.PKI;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.PKI
{

    /// <summary>
    /// From when until when a certificate is valid, and at what time a chain is asked
    /// about. Both were off by the machine's distance from UTC, by the same amount and
    /// in the same direction, so that the factory's own certificates looked right to
    /// it: in Berlin a certificate was accepted for one or two hours after it had
    /// expired. On a machine whose clock is set to UTC these tests cannot fail.
    /// </summary>
    [TestFixture]
    public class ValidityTimes_Tests
    {

        #region Data

        private static readonly TimeSpan lifeTime = TimeSpan.FromDays(30);

        private X509Certificate2  rootCA             = null!;
        private X509Certificate2  serverCA           = null!;
        private X509Certificate2  serverCertificate  = null!;
        private DateTimeOffset    before;
        private DateTimeOffset    after;

        #endregion

        #region MakeTheChain()

        [OneTimeSetUp]
        public void MakeTheChain()
        {

            var name             = $"ValidityTimes {Guid.NewGuid():N}";
            var rootCAKeyPair    = PKIFactory.GenerateECCKeyPair();
            var serverCAKeyPair  = PKIFactory.GenerateECCKeyPair();

            // A certificate counts in whole seconds.
            before               = Timestamp.Now.AddSeconds(-1);

            var root             = PKIFactory.CreateRootCACertificate($"{name} Root CA", rootCAKeyPair);
            var ca               = PKIFactory.CreateIntermediateCA   ($"{name} Server CA",
                                                                      serverCAKeyPair.Public,
                                                                      rootCAKeyPair.Private,
                                                                      root);
            var server           = PKIFactory.SignServerCertificate  ($"{name} Server",
                                                                      null,
                                                                      PKIFactory.GenerateECCKeyPair().Public,
                                                                      serverCAKeyPair.Private,
                                                                      ca,
                                                                      LifeTime: lifeTime);

            after                = Timestamp.Now;

            rootCA               = root.  ToDotNet()!;
            serverCA             = ca.    ToDotNet()!;
            serverCertificate    = server.ToDotNet()!;

        }

        #endregion

        #region (private) IsValidAt(Time)

        private Boolean IsValidAt(DateTimeOffset Time)

            => PKIFactory.ValidateServerChain(
                   serverCertificate,
                   serverCA,
                   rootCA,
                   Time
               ).IsValid;

        #endregion


        #region ACertificate_IsValidFromFiveMinutesAgo_ForItsLifeTime()

        [Test]
        public void ACertificate_IsValidFromFiveMinutesAgo_ForItsLifeTime()
        {

            var notBefore  = new DateTimeOffset(serverCertificate.NotBefore.ToUniversalTime());
            var notAfter   = new DateTimeOffset(serverCertificate.NotAfter. ToUniversalTime());

            Assert.Multiple(() => {
                Assert.That(notBefore,  Is.InRange(before.AddMinutes(-5),  after.AddMinutes(-5)));
                Assert.That(notAfter,   Is.InRange(before.Add(lifeTime),   after.Add(lifeTime)));
            });

        }

        #endregion

        #region AChain_IsValidWithinTheTimesOfItsCertificate_AndNotBeyond()

        [Test]
        public void AChain_IsValidWithinTheTimesOfItsCertificate_AndNotBeyond()
        {

            // The CAs are as old as the certificate, and live longer.
            var notBefore  = new DateTimeOffset(serverCertificate.NotBefore.ToUniversalTime());
            var notAfter   = new DateTimeOffset(serverCertificate.NotAfter. ToUniversalTime());

            Assert.Multiple(() => {
                Assert.That(IsValidAt(notBefore.AddMinutes(-10)),  Is.False,  "ten minutes before it begins");
                Assert.That(IsValidAt(notBefore.AddMinutes(  1)),  Is.True,   "a minute after it began");
                Assert.That(IsValidAt(notAfter. AddMinutes(-10)),  Is.True,   "ten minutes before it expires");
                Assert.That(IsValidAt(notAfter. AddMinutes( 10)),  Is.False,  "ten minutes after it expired");
            });

        }

        #endregion

        #region TheSameMoment_IsTheSame_HoweverItIsWritten()

        [Test]
        public void TheSameMoment_IsTheSame_HoweverItIsWritten()
        {

            var expired = new DateTimeOffset(serverCertificate.NotAfter.ToUniversalTime()).AddMinutes(10);

            Assert.Multiple(() => {
                foreach (var hours in new[] { -8, 0, 1, 2, 9 })
                    Assert.That(IsValidAt(expired.ToOffset(TimeSpan.FromHours(hours))),  Is.False,  $"at UTC{hours:+0;-0;+0}");
            });

        }

        #endregion

    }

}
