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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    // The user names of PLAIN and LOGIN, prepared with SASLprep as SCRAM prepares them.
    public partial class SMTPSessionWireTests
    {

        private sealed class OneUser(String Name, String Password) : IUserStore
        {

            public readonly List<String> Asked = [];

            public Task<UserCredentials?> GetUserAsync(String username, CancellationToken ct = default)
                => Task.FromResult<UserCredentials?>(null);

            public Task<UserCredentials?> GetUserByCertificateAsync(System.Security.Cryptography.X509Certificates.X509Certificate2 cert, CancellationToken ct = default)
                => Task.FromResult<UserCredentials?>(null);

            public Task<Boolean> ValidatePasswordAsync(String username, String password, CancellationToken ct = default)
            {
                Asked.Add(username);
                return Task.FromResult(username == Name && password == Password);
            }

        }


        [TestCase("PLAIN",  "ju\u0308rgen",  235,  TestName = "PLAIN: u and a COMBINING DIAERESIS are the account jürgen")]
        [TestCase("LOGIN",  "ju\u0308rgen",  235,  TestName = "LOGIN: u and a COMBINING DIAERESIS are the account jürgen")]
        [TestCase("PLAIN",  "j\u00ADürgen",  235,  TestName = "PLAIN: a SOFT HYPHEN is mapped to nothing")]
        [TestCase("PLAIN",  "jürgen",        235,  TestName = "PLAIN: the name as it is prepared")]
        [TestCase("LOGIN",  "jürgen",        235,  TestName = "LOGIN: the name as it is prepared")]
        [TestCase("PLAIN",  "jurgen",        535,  TestName = "PLAIN: another name")]
        [TestCase("PLAIN",  "jürgen\u0007",  535,  TestName = "PLAIN: a name that cannot be prepared")]
        [TestCase("LOGIN",  "jürgen\u0007",  535,  TestName = "LOGIN: a name that cannot be prepared")]
        [TestCase("LOGIN",  "\u00AD",        535,  TestName = "LOGIN: a name of which nothing is left")]
        [Description("RFC 4616 §2: the authentication identity is \"to be prepared before being used in the verification process\" with SASLprep, and \"if preparation fails or results in an empty string, verification SHALL fail\"")]
        public async Task The_user_name_is_prepared(String Mechanism, String Name, Int32 Code)
        {

            const String password = "correct horse battery staple";

            await using var server = new Server(Configure: WithServerCertificate, UserStore: new OneUser("jürgen", password));
            using var wire = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"), Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("STARTTLS"),            Is.EqualTo(220));
            (await wire.StartTlsAsync())?.Dispose();
            Assert.That(await wire.CommandAsync("EHLO client.example"), Is.EqualTo(250));

            if (Mechanism == "PLAIN")
            {
                Assert.That(await wire.CommandAsync("AUTH PLAIN " + Base64($"\0{Name}\0{password}")), Is.EqualTo(Code));
                return;
            }

            Assert.That(await wire.CommandAsync("AUTH LOGIN"),     Is.EqualTo(334));
            Assert.That(await wire.CommandAsync(Base64(Name)),     Is.EqualTo(334));
            Assert.That(await wire.CommandAsync(Base64(password)), Is.EqualTo(Code));

        }


        [TestCase("ju\u0308rgen",  "jürgen",        235,  TestName = "PLAIN: an authorization identity that is the name, decomposed")]
        [TestCase("jürgen",        "ju\u0308rgen",  235,  TestName = "PLAIN: an authorization identity that is the name, composed")]
        [TestCase("jürgen",        "jürgen",        235,  TestName = "PLAIN: an authorization identity that is the name")]
        [TestCase("anna",          "jürgen",        535,  TestName = "PLAIN: an authorization identity of somebody else")]
        [TestCase("\u00AD",        "jürgen",        535,  TestName = "PLAIN: an authorization identity of which nothing is left")]
        [TestCase("jürgen\u0007",  "jürgen",        535,  TestName = "PLAIN: an authorization identity that cannot be prepared")]
        [Description("RFC 4954 §4: \"both client and server SHOULD (*) use the [SASLprep] profile of the [StringPrep] algorithm to prepare these names for transmission or comparison. If preparation of the authorization identity fails or results in an empty string (unless it was transmitted as the empty string), the server MUST fail the authentication\"")]
        public async Task The_authorization_identity_is_prepared(String ActAs, String Name, Int32 Code)
        {

            const String password = "correct horse battery staple";

            await using var server = new Server(Configure: WithServerCertificate, UserStore: new OneUser("jürgen", password));
            using var wire = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"), Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("STARTTLS"),            Is.EqualTo(220));
            (await wire.StartTlsAsync())?.Dispose();
            Assert.That(await wire.CommandAsync("EHLO client.example"), Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("AUTH PLAIN " + Base64($"{ActAs}\0{Name}\0{password}")), Is.EqualTo(Code));

        }

    }

}
