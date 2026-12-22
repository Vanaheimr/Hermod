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

using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// A message that begins with an empty line: the body "is separated from the header section by
    /// an empty line (i.e., a line with nothing preceding the CRLF)" (RFC 5322 §2.1), so it has no
    /// header fields - no author, no signature, no trace -, whatever its body reads like. The
    /// finding S-92 of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        #region DKIM and DMARC

        [Test(Description = "RFC 8601 §2.7.1: dkim=none - \"The message was not signed\": a message its author signed, an empty line put in front of it, has the signature and the From in its body")]
        public async Task A_signature_below_an_empty_first_line_is_none()
        {

            var key                = DkimKey.Make("client.example");
            await using var server = new Server(DNS: new TxtDNS(DmarcReject, key.Record));

            var message            = "\r\n" + key.Signer.SignMessage(Letter());
            var reply              = await SendAsIs(server, message);

            Assert.That(reply.Code, Is.EqualTo(250), reply.Text);

            var results            = AuthenticationResults(server);

            Assert.Multiple(() => {
                Assert.That(results,                           Does.Contain("dkim=none").And.Contain("dmarc=none"));
                Assert.That(results,                           Does.Not.Contain("header.from").And.Not.Contain("header.d"));
                Assert.That(server.Storage.Messages.Single(),  Does.EndWith("+0000\r\n" + message), "every octet as it came");
            });

        }


        [Test(Description = "RFC 7489 §6.6.1: \"The domain in the RFC5322.From field is extracted as the domain to be evaluated by DMARC\" - a line of the body is no From, whatever SPF says of the envelope's domain")]
        public async Task DMARC_does_not_pass_on_a_line_below_an_empty_first_line()
        {

            await using var server = new Server(DNS: new TxtDNS(DmarcReject, ("client.example", "v=spf1 ip4:127.0.0.1 ip6:::1 -all")));

            var reply              = await SendAsIs(server, "\r\n" + Letter());

            Assert.That(reply.Code, Is.EqualTo(250), reply.Text);

            var results            = AuthenticationResults(server);

            Assert.That(results, Does.Contain("spf=pass").And.Contain("dmarc=none"));
            Assert.That(results, Does.Not.Contain("header.from"));

        }

        #endregion

        #region Fields that are none

        [Test(Description = "RFC 5322 §3.6: From - Max number 1: two lines of a body that read like From fields are none")]
        public async Task Two_From_lines_below_an_empty_first_line_are_not_two_authors()
        {

            await using var server = new Server();

            Assert.That((await SendTraced(server, "\r\nFrom: <one@client.example>\r\nFrom: <two@client.example>\r\n\r\nbody\r\n")).Code, Is.EqualTo(250));

        }


        [Test(Description = "RFC 5321 §6.3: the Received header fields are counted - those a body quotes are none")]
        public async Task Received_lines_below_an_empty_first_line_are_no_hops()
        {

            await using var server = new Server(Configure: config => config with { MaxReceivedFields = 10 });

            Assert.That((await SendTraced(server,          WithHops(11))).Code, Is.EqualTo(554), "a loop");
            Assert.That((await SendTraced(server, "\r\n" + WithHops(11))).Code, Is.EqualTo(250), "text about one");

        }

        #endregion

        #region Submission

        [TestCase("\r\n",       "",                                                                                 TestName = "A submission that begins with an empty line has no From and is 554")]
        [TestCase("\r\n\r\n",   "",                                                                                 TestName = "A submission that begins with two empty lines has no From and is 554")]
        [TestCase("\r\n",       SubmittedDate + "\r\nMessage-ID: <given@client.example>\r\n",                       TestName = "A submission that begins with an empty line, a Date and a Message-ID below it, is 554")]
        public async Task A_submission_that_begins_with_an_empty_line_is_554(String First, String Fields)
        {

            await using var server = SubmissionAgent();

            var reply              = await SubmitAsync(server, $"{First}From: <alice@hermod.test>\r\n{Fields}");

            Assert.That(reply.Code,              Is.EqualTo(554));
            Assert.That(reply.Text,              Does.StartWith("5.6.0 ").And.Contain("From:"));
            Assert.That(server.Storage.Messages, Is.Empty);

        }


        [Test]
        public async Task A_submission_whose_body_begins_with_lines_that_read_like_fields_goes_on_as_it_is()
        {

            await using var server = SubmissionAgent();

            Assert.That((await SubmitAsync(server, $"From: <alice@hermod.test>\r\n{SubmittedDate}\r\n\r\n\r\nFrom: <carol@elsewhere.example>\r\nTo: bob@\r\n")).Code, Is.EqualTo(250));

            var stored             = server.Storage.Messages.Single();

            Assert.That(FieldsOf(stored, "From"), Is.EqualTo(new[] { "<alice@hermod.test>" }));
            Assert.That(stored,                   Does.Contain("\r\n\r\n\r\nFrom: <carol@elsewhere.example>\r\nTo: bob@\r\n"));

        }

        #endregion

        #region EMailMessage.Parse, DkimCanonicalization.Split

        [TestCase("\r\nFrom: a@b.example\r\n\r\ntext\r\n",       "From: a@b.example\r\n\r\ntext\r\n",         TestName = "Header and body: an empty first line")]
        [TestCase("\r\n\r\nFrom: a@b.example\r\n",               "\r\nFrom: a@b.example\r\n",                 TestName = "Header and body: two empty first lines")]
        [TestCase("\r\nFrom: a@b.example\r\n",                   "From: a@b.example\r\n",                     TestName = "Header and body: an empty first line and no other")]
        [TestCase("\r\n",                                        "",                                          TestName = "Header and body: an empty line alone")]
        public void A_message_that_begins_with_an_empty_line_has_no_header_fields(String Message, String Body)
        {

            var parsed = EMailMessage.Parse(Encoding.ASCII.GetBytes(Message));

            Assert.Multiple(() => {
                Assert.That(parsed.Headers,                       Is.Empty);
                Assert.That(parsed.From,                          Is.Null);
                Assert.That(parsed.Body,                          Is.EqualTo(Body));
                Assert.That(DkimCanonicalization.Split(Message),  Is.EqualTo(("", Body)));
            });

        }


        [Test]
        public void A_message_that_begins_with_a_field_has_header_and_body()
        {

            const String message = "From: a@b.example\r\nSubject: s\r\n\r\n\r\nTo: text\r\n";

            var parsed = EMailMessage.Parse(Encoding.ASCII.GetBytes(message));

            Assert.Multiple(() => {
                Assert.That(parsed.Headers.Select(header => header.Key),  Is.EqualTo(new[] { "From", "Subject" }));
                Assert.That(parsed.Body,                                  Is.EqualTo("\r\nTo: text\r\n"));
                Assert.That(DkimCanonicalization.Split(message),          Is.EqualTo(("From: a@b.example\r\nSubject: s", "\r\nTo: text\r\n")));
            });

        }

        #endregion

    }

}
