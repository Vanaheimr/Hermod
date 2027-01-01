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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    // DANE-TA(2), and what the certificate of the server is for.
    public partial class SMTPOutboundClientTests
    {

        [TestCase("1.3.6.1.5.5.7.3.2",                    false,  TestName = "DANE-TA refuses a certificate for TLS clients only")]
        [TestCase("1.3.6.1.5.5.7.3.3",                    false,  TestName = "DANE-TA refuses a certificate for code signing only")]
        [TestCase("1.3.6.1.5.5.7.3.1",                    true,   TestName = "DANE-TA accepts a certificate for TLS servers")]
        [TestCase("1.3.6.1.5.5.7.3.2,1.3.6.1.5.5.7.3.1",  true,   TestName = "DANE-TA accepts a certificate for TLS clients and servers")]
        [TestCase("2.5.29.37.0",                          true,   TestName = "DANE-TA accepts a certificate for any purpose")]
        [TestCase(null,                                   true,   TestName = "DANE-TA accepts a certificate that names no purpose")]
        [Description("RFC 5280 §4.2.1.12: \"If the extension is present, then the certificate MUST only be used for one of the purposes indicated\"; RFC 6698 §2.1.1: the certificate \"MUST pass PKIX certification path validation\" to the trust anchor")]
        public async Task The_certificate_of_a_server_is_one_for_servers(String? Purposes, Boolean Accepted)
        {

            var (root, anchor)       = AnchorUnderRoot();
            using var server         = Certificate("CN=localhost", anchor, Purposes: Purposes?.Split(','));

            var (result, delivered)  = await SendUnderAnchor(anchor, server, anchor);

            root.  Dispose();
            anchor.Dispose();

            Assert.Multiple(() => {
                Assert.That(result.Status,  Is.EqualTo(Accepted ? SendStatus.Success : SendStatus.TempFail),  result.ResponseText);
                Assert.That(delivered,      Is.EqualTo(Accepted));
            });

        }

    }

}
