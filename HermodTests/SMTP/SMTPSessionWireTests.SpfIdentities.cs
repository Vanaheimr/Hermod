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

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The identities SPF checks (RFC 7208 §2.3, §2.4, §4.3): the reverse-path, the HELO
    /// identity beside it, and neither where it is a single label. The findings V-39 and V-40
    /// of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        private static Int32 SpfResults(String AuthenticationResults)

            => AuthenticationResults.Split("spf=").Length - 1;


        [Test(Description = "RFC 7208 §2.3: \"It is RECOMMENDED that SPF verifiers not only check the \"MAIL FROM\" identity but also separately check the \"HELO\" identity\" - RFC 8601 §2.7.2: the result names \"either \"mailfrom\" or \"helo\"\"")]
        public async Task The_HELO_identity_is_checked_beside_the_reverse_path()
        {

            // The reverse-path's domain authorizes everybody, the name the client gave nobody.
            await using var server = new Server(DNS: new TxtDNS(("client.example",   "v=spf1 +all"),
                                                                ("forged-helo.test", "v=spf1 -all")));

            var reply   = await Send(server, "sender@client.example", "From: sender@client.example\r\n", Helo: "forged-helo.test");
            var results = AuthenticationResults(server);

            Assert.Multiple(() => {
                Assert.That(reply.Code, Is.EqualTo(250), "reported, not enforced: the reverse-path passes, and DMARC aligns on it alone");
                Assert.That(results,    Does.Contain("spf=pass smtp.mailfrom=client.example"));
                Assert.That(results,    Does.Contain("spf=fail smtp.helo=forged-helo.test"));
            });

        }


        [TestCase("[127.0.0.1]")]
        [TestCase("workstation")]
        public async Task A_HELO_that_is_no_multi_label_domain_name_is_not_checked(String Helo)
        {

            // RFC 7208 §2.3: "This SPF check can only be performed when the "HELO" string is a
            // valid, multi-label domain name."
            await using var server = new Server(DNS: new TxtDNS(("client.example", "v=spf1 +all"),
                                                                ("workstation",    "v=spf1 -all")));

            var reply   = await Send(server, "sender@client.example", "From: sender@client.example\r\n", Helo: Helo);
            var results = AuthenticationResults(server);

            Assert.Multiple(() => {
                Assert.That(reply.Code,          Is.EqualTo(250));
                Assert.That(SpfResults(results), Is.EqualTo(1), results);
                Assert.That(results,             Does.Contain("spf=pass smtp.mailfrom=client.example"));
            });

        }


        [Test(Description = "RFC 7208 §2.4: for a null reverse-path the HELO identity is the one checked - once")]
        public async Task A_null_reverse_path_has_one_SPF_result_the_HELO_identitys()
        {

            await using var server = new Server(DNS: new TxtDNS(("client.example", "v=spf1 +all")));

            var reply   = await Send(server, "", "From: sender@client.example\r\n");
            var results = AuthenticationResults(server);

            Assert.Multiple(() => {
                Assert.That(reply.Code,          Is.EqualTo(250));
                Assert.That(SpfResults(results), Is.EqualTo(1), results);
                Assert.That(results,             Does.Contain("spf=pass smtp.helo=client.example"));
            });

        }


        [Test(Description = "RFC 7208 §4.3: a <domain> that \"is not a multi-label domain name\" - check_host() \"immediately returns the result \"none\"\"")]
        public async Task A_sender_of_a_single_label_domain_is_not_judged_by_SPF()
        {

            await using var server = new Server(DNS: new TxtDNS(("workstation", "v=spf1 -all")));

            var reply   = await Send(server, "news@workstation", "From: sender@client.example\r\n");
            var results = AuthenticationResults(server);

            Assert.Multiple(() => {
                Assert.That(reply.Code, Is.EqualTo(250), reply.Text);
                Assert.That(results,    Does.Contain("spf=none smtp.mailfrom=workstation"));
            });

        }

    }

}
