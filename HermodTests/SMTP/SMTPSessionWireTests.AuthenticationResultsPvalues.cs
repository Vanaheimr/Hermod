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

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The pvalues of the server's own Authentication-Results field (RFC 8601 §2.2): pvalue =
    /// [CFWS] ( value / [ [ local-part ] "@" ] domain-name ) [CFWS], the domain-name of RFC 6376
    /// §3.5 "excluding address-literal". What is no domain-name - an address literal, a d= with
    /// white space, "(" or DQUOTE in it - is left out, and the result stands without it.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        [TestCase("client.example",                                "client.example")]
        [TestCase("mail.bücher.test",                              "mail.bücher.test")]
        [TestCase("xn--bcher-kva.test",                            "xn--bcher-kva.test")]
        [TestCase("[127.0.0.1]",                                   null)]
        [TestCase("[IPv6:::1]",                                    null)]
        [TestCase("workstation",                                   "workstation")]
        [TestCase("evil..example",                                 null)]
        [TestCase("-evil.example",                                 null)]
        [TestCase("evil.example dkim=pass header.d=bank.example",  null)]
        [TestCase("evil.example(",                                 null)]
        [TestCase("evil.example\"",                                null)]
        [TestCase("",                                              null)]
        [TestCase(null,                                            null)]
        public void A_domain_is_a_pvalue_when_it_is_a_domain_name(String? Domain, String? Pvalue)
            => Assert.That(AuthenticationResultsFields.DomainPvalue(Domain), Is.EqualTo(Pvalue));


        /// <summary>
        /// The Authentication-Results field of the one message stored, up to the Received field.
        /// </summary>
        private static String OwnAuthenticationResults(Server Server)
        {
            var message = Server.Storage.Messages.Single();
            var start   = message.IndexOf("Authentication-Results:", StringComparison.Ordinal);
            return start < 0 ? "" : message[start..message.IndexOf("Received:", StringComparison.Ordinal)];
        }


        [Test(Description = "RFC 8601 §2.2: a pvalue is a domain-name \"excluding address-literal\" (RFC 6376 §3.5), or a token or a quoted-string of RFC 2045 §5.1, where \"[\" and \"]\" are tspecials - a reverse-path of an address literal is not named in smtp.mailfrom")]
        public async Task An_address_literal_of_the_reverse_path_is_no_pvalue()
        {

            await using var server = new Server(DNS: new TxtDNS());

            var reply   = await Send(server, "news@[127.0.0.1]", "From: news@client.example\r\n");
            var results = OwnAuthenticationResults(server);

            Assert.Multiple(() => {
                Assert.That(reply.Code, Is.EqualTo(250), reply.Text);
                Assert.That(results,    Does.Contain("spf=none").And.Not.Contain("[127.0.0.1]").And.Not.Contain("smtp.mailfrom"));
                Assert.That(results,    Does.Contain("header.from=client.example"));
            });

        }


        [Test(Description = "RFC 8601 §2.2, RFC 7489 §11.1: header.from is \"the domain portion of the RFC5322.From field\", and an address literal is no domain-name - an author at one is not named in header.from")]
        public async Task An_address_literal_of_From_is_no_pvalue()
        {

            await using var server = new Server(DNS: new TxtDNS());

            var reply   = await Send(server, "news@client.example", "From: ceo@[127.0.0.1]\r\n");
            var results = OwnAuthenticationResults(server);

            Assert.Multiple(() => {
                Assert.That(reply.Code, Is.EqualTo(250), reply.Text);
                Assert.That(results,    Does.Contain("dmarc=none").And.Not.Contain("[127.0.0.1]").And.Not.Contain("header.from"));
                Assert.That(results,    Does.Contain("smtp.mailfrom=client.example"));
            });

        }


        /// <summary>
        /// A DKIM-Signature with the given d=, that does not verify: no key, a b= of nothing.
        /// </summary>
        private static String UnverifiableSignature(String D)

            => $"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d={D}; s=sel; h=from:subject;\r\n" +
               "\tbh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=AAAA\r\n";


        [TestCase("evil.example dkim=pass header.d=bank.example")]
        [TestCase("evil.example(")]
        [TestCase("evil.example\"")]
        [Description("RFC 6376 §3.5: sig-d-tag = %x64 [FWS] \"=\" [FWS] domain-name; §3.2: a tag value may hold white space, \"(\" and DQUOTE - RFC 8601 §2.2: such a d= is no pvalue, and is not written as header.d, where it would end the propspec and write a result of the signer's choosing, or begin a comment or a quoted-string")]
        public async Task A_d_tag_that_is_no_domain_name_is_no_header_d(String D)
        {

            await using var server = new Server(DNS: new TxtDNS());

            var reply   = await Send(server, "news@client.example", UnverifiableSignature(D) + "From: ceo@bank.example\r\n");
            var results = OwnAuthenticationResults(server);

            Assert.Multiple(() => {
                Assert.That(reply.Code, Is.EqualTo(250), reply.Text);
                Assert.That(results,    Does.Not.Contain("header.d=").And.Not.Contain("dkim=pass").And.Not.Contain("(").And.Not.Contain("\""));
                Assert.That(results,    Does.Contain("dkim=permerror;").Or.Contain("dkim=fail;").Or.Contain("dkim=temperror;"));
                Assert.That(results,    Does.Contain("dmarc=none header.from=bank.example"), "the rest of the field is still there");
            });

        }


        [Test(Description = "RFC 8601 §2.7.1: header.d \"refers to the content of the \"d\" (signing domain) tag\" - a signature of a d= that is a domain-name and that does not verify is still named by it")]
        public async Task A_signature_that_does_not_verify_is_still_named_by_its_d_tag()
        {

            await using var server = new Server(DNS: new TxtDNS());

            var reply   = await Send(server, "news@client.example", UnverifiableSignature("evil.example") + "From: ceo@bank.example\r\n");
            var results = OwnAuthenticationResults(server);

            Assert.Multiple(() => {
                Assert.That(reply.Code, Is.EqualTo(250), reply.Text);
                Assert.That(results,    Does.Contain("header.d=evil.example;").And.Not.Contain("dkim=pass"));
            });

        }

    }

}
