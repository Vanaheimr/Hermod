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

using System.Security.Authentication;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.TLS
{

    /// <summary>
    /// What a TLS client offers that was not told which TLS protocols to speak.
    /// </summary>
    [TestFixture]
    public class TLSDefaultsTests
    {

        #region OnlyOnMacOSTLS12IsOfferedToo()

        /// <summary>
        /// SslStream has no TLS 1.3 on macOS, and a client that asked for it
        /// alone connected to nobody there. Nowhere else is TLS 1.2 offered by
        /// itself.
        /// </summary>
        [Test]
        public void OnlyOnMacOSTLS12IsOfferedToo()
        {
            Assert.Multiple(() => {
                Assert.That(TLSDefaults.ClientProtocolsOn(MacOS: false),  Is.EqualTo(SslProtocols.Tls13));
                Assert.That(TLSDefaults.ClientProtocolsOn(MacOS: true),   Is.EqualTo(SslProtocols.Tls12 | SslProtocols.Tls13));
                Assert.That(TLSDefaults.ClientProtocols,                  Is.EqualTo(TLSDefaults.ClientProtocolsOn(OperatingSystem.IsMacOS())));
            });
        }

        #endregion

        #region AClientTakesTheDefault_AndKeepsWhatItIsTold()

        /// <summary>
        /// The default is for a client that was told nothing. One that was told
        /// to speak TLS 1.3 alone is not given TLS 1.2, on macOS neither.
        /// </summary>
        [Test]
        public void AClientTakesTheDefault_AndKeepsWhatItIsTold()
        {

            var url = URL.Parse("https://127.0.0.1:1");

            using var untold  = new HTTPSClient(url, (_, _, _, _, _) => TLSValidationResult.Success());
            using var told    = new HTTPSClient(url, (_, _, _, _, _) => TLSValidationResult.Success(), TLSProtocols: SslProtocols.Tls13);

            Assert.Multiple(() => {
                Assert.That(untold.TLSProtocols,  Is.EqualTo(TLSDefaults.ClientProtocols));
                Assert.That(told.  TLSProtocols,  Is.EqualTo(SslProtocols.Tls13));
            });

        }

        #endregion

    }

}
