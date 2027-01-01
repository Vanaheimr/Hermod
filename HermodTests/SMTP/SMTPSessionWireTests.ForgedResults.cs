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
using System.Text;
using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    // Authentication-Results: fields that claim to be this server's, and one result for each signature.
    public partial class SMTPSessionWireTests
    {

        [TestCase("mx.hermod.test dmarc=pass header.from=bank.example",                      true)]
        [TestCase("mx.hermod.test 1 dmarc=pass header.from=bank.example",                    true)]
        [TestCase("mx.hermod.test v1; dmarc=pass header.from=bank.example",                  true)]
        [TestCase("mx.hermod.test, dmarc=pass header.from=bank.example",                     true)]
        [TestCase("mx.hermod.test(x) dmarc=pass header.from=bank.example",                   true)]
        [TestCase("\"mx.hermod.test\" dmarc=pass header.from=bank.example",                  true)]
        [TestCase("mx.hermod.test; dmarc=pass header.from=bank.example",                     true)]
        [TestCase("mx.elsewhere.example 2; dmarc=pass header.from=bank.example",             true)]
        [TestCase("mx.elsewhere.example dmarc=pass header.from=bank.example",                false)]
        [TestCase("mx.elsewhere.example; dmarc=pass header.from=bank.example",               false)]
        [TestCase("mx.hermod.test.elsewhere.example; dmarc=pass header.from=bank.example",   false)]
        [Description("RFC 8601 §5: an MTA \"MUST delete any discovered instance of this header field that claims, by virtue of its authentication service identifier, to have been added within its trust boundary\" - well-formed behind the identifier or not; one of a version it does not know as well, and no other")]
        public async Task A_field_that_claims_to_be_of_this_server_is_removed(String Field, Boolean Removed)
        {

            await using var server = new Server(DNS: new TxtDNS());

            var reply   = await Send(server, "sender@client.example", $"Authentication-Results: {Field}\r\nFrom: sender@client.example\r\n");
            var message = server.Storage.Messages.Single();

            Assert.Multiple(() => {
                Assert.That(reply.Code,                        Is.EqualTo(250),      reply.Text);
                Assert.That(message.Contains("dmarc=pass"),    Is.EqualTo(!Removed),  message);
            });

        }


        [Test(Description = "RFC 8601 §2.7.1, RFC 6008 §4: of two signatures each has a result, and header.b - \"at least the first eight characters of the digital signature\" - to tell it from the other")]
        public async Task Each_signature_has_a_result_of_its_own()
        {

            using var key = RSA.Create(2048);
            var record    = $"v=DKIM1; k=rsa; p={Convert.ToBase64String(key.ExportSubjectPublicKeyInfo())}";

            DkimSigner Signer(String Domain)
                => new (new DkimConfig { Domain = Domain, Selector = "test", PrivateKeyPem = key.ExportPkcs8PrivateKeyPem() }, new QuietLogger());

            // The author signed it, a list put its footer below and signed what it sends.
            var message   = Signer("list.example").SignMessage(
                                Signer("client.example").SignMessage("From: <sender@client.example>\r\nSubject: two signatures\r\n\r\nHello.\r\n").
                                                         Replace("Hello.\r\n", "Hello.\r\n-- \r\nThe list\r\n"));

            await using var server = new Server(DNS: new TxtDNS(("test._domainkey.client.example", record),
                                                                ("test._domainkey.list.example",   record)));

            using var wire = await server.ConnectAsync();
            await OpenTransaction(wire);
            Assert.That(await wire.CommandAsync("DATA"), Is.EqualTo(354));
            await wire.SendAsync(message + ".\r\n");
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250));

            var results   = Regex.Replace(AuthenticationResults(server), @"\s+", " ");
            var values    = Regex.Matches(message.Replace("\r\n", ""), @"; b=\s*([A-Za-z0-9+/= \t]+?)(?=[A-Z][A-Za-z-]+: )").Select(match => Regex.Replace(match.Groups[1].Value, @"\s", "")).ToArray();

            Assert.Multiple(() => {
                Assert.That(Regex.Matches(results, "dkim=").Count,  Is.EqualTo(2),                                                               results);
                Assert.That(results,                                Does.Match(@"dkim=pass header\.d=list\.example header\.b=(""[^""]{8,}""|[^"";\s]{8,})"),    results);
                Assert.That(results,                                Does.Match(@"dkim=fail header\.d=client\.example header\.b=(""[^""]{8,}""|[^"";\s]{8,})"),  results);
                Assert.That(values,                                 Has.Length.EqualTo(2),                                                       message);
                foreach (var value in values)
                    Assert.That(results,                            Does.Contain(value[..8]),                                                    value);
            });

        }


        [Test(Description = "RFC 8601 §2.7.1: one signature has one result")]
        public async Task One_signature_has_one_result()
        {

            await using var server = new Server(DNS: new TxtDNS());

            await Send(server, "news@client.example", UnverifiableSignature("client.example") + "From: news@client.example\r\n");

            var results = AuthenticationResults(server);

            Assert.That(results.Split("dkim=").Length - 1, Is.EqualTo(1), results);

        }


        private static DkimSignatureOutcome Signature(String? Value)
            => new ("client.example", null, null, DkimResult.Pass, Signature: Value);

        [TestCase("abcdefghij",  new[] { "zyxwvutsrq" },                "abcdefgh",        Description = "eight characters")]
        [TestCase("abcdefghij",  new[] { "abcdefghkl" },                "abcdefghi",       Description = "\"long enough to be unique among the results being reported\"")]
        [TestCase("abcdefghij",  new[] { "abcdefghij" },                "abcdefghij",      Description = "the same twice: all of it")]
        [TestCase("abc",         new[] { "zyx" },                       "abc",             Description = "\"fewer than eight characters, the entire signature\"")]
        [TestCase("abc/efghij",  new[] { "zyxwvutsrq" },                "\"abc/efgh\"",    Description = "\"/\" is no character of a token")]
        [TestCase("abc\"; x=y",  new[] { "zyxwvutsrq" },                null,              Description = "no base64, and no pvalue")]
        [TestCase(null,          new[] { "zyxwvutsrq" },                null)]
        [TestCase("",            new[] { "zyxwvutsrq" },                null)]
        [Test]
        public void The_header_b_of_a_signature(String? Value, String[] Others, String? Expected)
        {

            var signature = Signature(Value);

            Assert.That(AuthenticationResultsFields.SignaturePvalue(signature, [ signature, .. Others.Select(Signature) ]), Is.EqualTo(Expected));

        }

    }

}
