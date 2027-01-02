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
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// SMTPServerConfig.VerifySpf, VerifyDkim and VerifyDmarc: a check that is switched
    /// off neither rejects a message nor appears in its Authentication-Results.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        /// <summary>
        /// TXT records by owner name; every other query has no answer.
        /// </summary>
        private sealed class TxtDNS(params (String Name, String Text)[] Records) : IDNSClient
        {

            private static readonly DNSServerConfig origin = new (IPv4Address.Localhost, IPPort.Parse(53));

            private Task<DNSInfo> Answer(String Name, IEnumerable<DNSResourceRecordTypes> Types)
            {

                var name    = Name.TrimEnd('.').ToLowerInvariant();
                var answers = Types.Contains(DNSResourceRecordTypes.TXT)
                                  ? Records.Where (record => record.Name == name).
                                            Select(record => (IDNSResourceRecord) new TXT(DNSServiceName.Parse(name), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), record.Text)).
                                            ToArray()
                                  : [];

                return Task.FromResult(new DNSInfo(origin, 0, true, false, true, false, DNSResponseCodes.NoError,
                                                   answers, [], [], true, false, TimeSpan.FromSeconds(1), TimeSpan.Zero));

            }

            public Task<DNSInfo> Query(DomainName DomainName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                       Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
                => Answer(DomainName.FullName, ResourceRecordTypes);

            public Task<DNSInfo> Query(DNSServiceName DNSServiceName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                       Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
                => Answer(DNSServiceName.FullName, ResourceRecordTypes);

            public void Dispose() { }

            public ValueTask DisposeAsync()
                => ValueTask.CompletedTask;

            public override String ToString()
                => "TXT records";

        }

        private static readonly (String, String) SpfHardFail  = ("client.example",        "v=spf1 -all");
        private static readonly (String, String) DmarcReject  = ("_dmarc.client.example", "v=DMARC1; p=reject");

        /// <summary>
        /// An operator who has every message refused that fails DMARC under p=reject.
        /// </summary>
        private static SMTPServerConfig Refusing(SMTPServerConfig Config)
            => Config with { RejectOnDmarcPolicy = (_, _) => true };


        /// <summary>
        /// Send one message from sender@client.example; the reply to its end of data.
        /// </summary>
        private static async Task<(Int32 Code, String Text)> SendFromClientExample(Server Server)
        {

            using var wire = await Server.ConnectAsync();

            await OpenTransaction(wire);
            Assert.That(await wire.CommandAsync("DATA"), Is.EqualTo(354));
            await wire.SendAsync("From: sender@client.example\r\nSubject: checked\r\n\r\nbody\r\n.\r\n");

            return await wire.ReplyAsync();

        }

        private static String AuthenticationResults(Server Server)
        {
            // Below the Return-Path of the delivery (RFC 5321 §4.4), above this hop's Received field.
            var message = Server.Storage.Messages.Single();
            var start   = message.IndexOf("Authentication-Results:", StringComparison.Ordinal);
            return start < 0 ? "" : message[start..message.IndexOf("Received:", StringComparison.Ordinal)];
        }


        [Test]
        public async Task An_SPF_hard_fail_is_rejected_while_VerifySpf_is_on()
        {

            await using var server = new Server(DNS: new TxtDNS(SpfHardFail));

            var reply = await SendFromClientExample(server);

            Assert.That(reply.Code, Is.EqualTo(550));
            Assert.That(reply.Text, Does.StartWith("5.7.23 "));

        }


        [Test]
        public async Task VerifySpf_off_neither_rejects_nor_reports_SPF()
        {

            await using var server = new Server(DNS: new TxtDNS(SpfHardFail), Configure: config => config with { VerifySpf = false });

            Assert.That((await SendFromClientExample(server)).Code, Is.EqualTo(250));

            var results = AuthenticationResults(server);
            Assert.That(results, Does.Not.Contain("spf="));
            Assert.That(results, Does.Contain("dkim=none").And.Contain("dmarc=none"), "the other checks still ran");

        }


        [Test(Description = "RFC 9989 §7.4: \"Mail Receivers MUST NOT reject incoming messages solely on the basis of a \"p=reject\" policy by the sending domain\", and without other knowledge treat it \"as if the policy were \"p=quarantine\" rather than \"p=reject\"\"")]
        public async Task A_DMARC_reject_policy_alone_marks_a_message_and_does_not_refuse_it()
        {

            await using var server = new Server(DNS: new TxtDNS(DmarcReject));

            var reply = await SendFromClientExample(server);

            Assert.Multiple(() => {
                Assert.That(reply.Code,                        Is.EqualTo(250), reply.Text);
                Assert.That(server.Storage.Messages.Single(),  Does.Contain("X-DMARC-Quarantine: true"));
                Assert.That(AuthenticationResults(server),     Does.Contain("dmarc=fail header.from=client.example policy.dmarc=reject"));
            });

        }


        [TestCase(true,  TestName = "What the operator knows decides on p=reject: refused")]
        [TestCase(false, TestName = "What the operator knows decides on p=reject: taken and marked")]
        public async Task RejectOnDmarcPolicy_is_asked_with_the_result_and_the_client(Boolean Refuse)
        {

            var asked              = new List<(DmarcDisposition?, System.Net.IPAddress)>();
            await using var server = new Server(DNS:        new TxtDNS(DmarcReject),
                                                Configure:  config => config with {
                                                                RejectOnDmarcPolicy = (result, client) => {
                                                                    asked.Add((result.DmarcDetail?.Disposition, client));
                                                                    return Refuse;
                                                                }
                                                            });

            var reply = await SendFromClientExample(server);

            Assert.Multiple(() => {
                Assert.That(asked,                    Is.EqualTo(new[] { ((DmarcDisposition?) DmarcDisposition.Reject, System.Net.IPAddress.Loopback) }));
                Assert.That(reply.Code,               Is.EqualTo(Refuse ? 550 : 250), reply.Text);
                Assert.That(server.Storage.Messages,  Has.Count.EqualTo(Refuse ? 0 : 1));
            });

        }


        [Test(Description = "The operator is asked for messages that fail under p=reject alone")]
        public async Task RejectOnDmarcPolicy_is_not_asked_under_p_quarantine()
        {

            await using var server = new Server(DNS:        new TxtDNS(("_dmarc.client.example", "v=DMARC1; p=quarantine")),
                                                Configure:  Refusing);

            Assert.That((await SendFromClientExample(server)).Code, Is.EqualTo(250));

        }


        [Test]
        public async Task A_DMARC_reject_policy_is_enforced_when_the_operator_has_it_so()
        {

            await using var server = new Server(DNS: new TxtDNS(DmarcReject), Configure: Refusing);

            var reply = await SendFromClientExample(server);

            Assert.That(reply.Code, Is.EqualTo(550));
            Assert.That(reply.Text, Does.Contain("DMARC"));

        }


        [Test]
        public async Task VerifyDmarc_off_neither_enforces_nor_reports_DMARC()
        {

            await using var server = new Server(DNS: new TxtDNS(DmarcReject), Configure: config => config with { VerifyDmarc = false });

            Assert.That((await SendFromClientExample(server)).Code, Is.EqualTo(250));

            var results = AuthenticationResults(server);
            Assert.That(results, Does.Not.Contain("dmarc="));
            Assert.That(results, Does.Contain("spf=none").And.Contain("dkim=none"), "the other checks still ran");

        }


        [Test(Description = "RFC 9989 §4.7: \"if the policy is \"reject\" and the value of the \"t\" tag is \"y\", a policy of \"quarantine\" will be applied to failing messages\" - whatever the operator does under p=reject")]
        public async Task Under_p_reject_with_t_y_a_failing_message_is_quarantined()
        {

            await using var server = new Server(DNS: new TxtDNS(("_dmarc.client.example", "v=DMARC1; p=reject; t=y")), Configure: Refusing);

            var reply = await SendFromClientExample(server);

            Assert.Multiple(() => {
                Assert.That(reply.Code,                        Is.EqualTo(250), reply.Text);
                Assert.That(server.Storage.Messages.Single(),  Does.Contain("X-DMARC-Quarantine: true"), "not quarantined, as if p=none");
            });

        }


        [Test(Description = "RFC 9989 §4.7: \"if the policy is \"quarantine\" and the value of the \"t\" tag is \"y\", a policy of \"none\" will be applied to failing messages\"")]
        public async Task Under_p_quarantine_with_t_y_a_failing_message_is_not_quarantined()
        {

            await using var server = new Server(DNS: new TxtDNS(("_dmarc.client.example", "v=DMARC1; p=quarantine; t=y")));

            var reply = await SendFromClientExample(server);

            Assert.Multiple(() => {
                Assert.That(reply.Code,                        Is.EqualTo(250), reply.Text);
                Assert.That(server.Storage.Messages.Single(),  Does.Not.Contain("X-DMARC-Quarantine"));
            });

        }


        /// <summary>
        /// Send one message with the given envelope sender and header; the reply to its end of data.
        /// </summary>
        private static async Task<(Int32 Code, String Text)> Send(Server Server, String MailFrom, String Header, String Helo = "client.example")
        {

            using var wire = await Server.ConnectAsync();

            Assert.That(await wire.CommandAsync($"EHLO {Helo}"),                Is.EqualTo(250));
            Assert.That(await wire.CommandAsync($"MAIL FROM:<{MailFrom}>"),     Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test>"), Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("DATA"),                        Is.EqualTo(354));
            await wire.SendAsync(Header + "Subject: checked\r\n\r\nbody\r\n.\r\n");

            return await wire.ReplyAsync();

        }


        [Test]
        public async Task A_message_naming_more_than_one_author_is_rejected()
        {

            // DMARC passes on whichever From: it reads; the reader is shown the other.
            await using var server = new Server(DNS: new TxtDNS());

            var twoFields     = await Send(server, "sender@client.example", "From: Chef <ceo@victim.example>\r\nFrom: sender@client.example\r\n");
            var twoAddresses  = await Send(server, "sender@client.example", "From: ceo@victim.example, sender@client.example\r\n");
            var one           = await Send(server, "sender@client.example", "From: Sender <sender@client.example>\r\n");
            var none          = await Send(server, "sender@client.example", "");

            Assert.Multiple(() => {
                Assert.That(twoFields.Code,    Is.EqualTo(550));
                Assert.That(twoFields.Text,    Does.StartWith("5.7.1 ").And.Contain("one From: address"));
                Assert.That(twoAddresses.Code, Is.EqualTo(550));
                Assert.That(one.Code,          Is.EqualTo(250));
                Assert.That(none.Code,         Is.EqualTo(250), "no author names nobody: nothing for DMARC to pass on");
            });

        }


        [Test]
        public async Task A_null_sender_is_checked_on_its_From_and_its_HELO()
        {

            // A "bounce" in the name of a domain with p=reject; another from a HELO whose SPF says -all.
            await using var rejecting = new Server(DNS: new TxtDNS(DmarcReject), Configure: Refusing);
            await using var hardFail  = new Server(DNS: new TxtDNS(SpfHardFail));
            await using var watching  = new Server(DNS: new TxtDNS(("_dmarc.client.example", "v=DMARC1; p=none")));

            var forged   = await Send(rejecting, "", "From: sender@client.example\r\n");
            var helo     = await Send(hardFail,  "", "From: someone@elsewhere.example\r\n");
            var bare     = await Send(watching,  "", "From: sender@client.example\r\n", Helo: "[192.0.2.1]");

            Assert.Multiple(() => {

                Assert.That(forged.Code,  Is.EqualTo(550), "DMARC of the From: domain, as for any other message");
                Assert.That(forged.Text,  Does.Contain("DMARC"));

                Assert.That(helo.Code,    Is.EqualTo(550), "SPF of the HELO identity (RFC 7208 §2.4)");
                Assert.That(helo.Text,    Does.StartWith("5.7.23 "));

                Assert.That(bare.Code,    Is.EqualTo(250));
                Assert.That(AuthenticationResults(watching), Does.Contain("spf=none").And.Contain("dmarc=fail"), "checked, and said so - not left without a word");

            });

        }


        [Test]
        public async Task The_SPF_result_names_the_identity_SPF_checked()
        {

            // RFC 7208 §2.4: for a null reverse-path, the "MAIL FROM" identity is "postmaster"
            // at the HELO identity; RFC 8601 §2.7.2: the property of an SPF result "is either
            // "mailfrom" or "helo", since those values are the ones SPF can evaluate".
            await using var server = new Server(DNS: new TxtDNS(("client.example", "v=spf1 ip4:127.0.0.1 ip6:::1 -all")));

            var bounce   = await Send(server, "",                      "From: mailer-daemon@client.example\r\n");
            var letter   = await Send(server, "sender@client.example", "From: sender@client.example\r\n");
            var literal  = await Send(server, "",                      "From: mailer-daemon@client.example\r\n", Helo: "[127.0.0.1]");

            String Results(Int32 Index)
            {
                // Between the Return-Path of the delivery - "<>" for a bounce - and the Received field.
                var message = server.Storage.Messages.ElementAt(Index);
                var start   = message.IndexOf("Authentication-Results:", StringComparison.Ordinal);
                return message[start..message.IndexOf("Received:", StringComparison.Ordinal)];
            }

            Assert.Multiple(() => {

                Assert.That(bounce.Code,   Is.EqualTo(250), bounce.Text);
                Assert.That(Results(0),    Does.Contain("spf=pass smtp.helo=client.example").And.Not.Contain("<>"));

                Assert.That(letter.Code,   Is.EqualTo(250), letter.Text);
                Assert.That(Results(1),    Does.Contain("spf=pass smtp.mailfrom=client.example;"), "the domain SPF authenticated, not the local-part (RFC 8601 §2.7.2)");

                Assert.That(literal.Code,  Is.EqualTo(250), literal.Text);
                Assert.That(Results(2),    Does.Contain("spf=none;").And.Not.Contain("smtp.mailfrom").And.Not.Contain("smtp.helo"),
                                           "no domain to check, and none named");

            });

        }


        [Test]
        public async Task With_every_check_off_Authentication_Results_says_none()
        {

            await using var server = new Server(DNS:       new TxtDNS(SpfHardFail, DmarcReject),
                                                Configure: config => config with { VerifySpf = false, VerifyDkim = false, VerifyDmarc = false });

            Assert.That((await SendFromClientExample(server)).Code, Is.EqualTo(250));

            Assert.That(AuthenticationResults(server), Is.EqualTo("Authentication-Results: mx.hermod.test; none\r\n"));

        }


        #region Forwarded mail: SPF fails, the author's DKIM signature holds

        /// <summary>
        /// A DKIM key of a domain - its signer and its record in DNS.
        /// </summary>
        private sealed record DkimKey(DkimSigner Signer, (String Name, String Text) Record)
        {

            public static DkimKey Make(String Domain)
            {

                using var rsa = RSA.Create(2048);

                var config = new DkimConfig {
                                 Domain         = Domain,
                                 Selector       = "test",
                                 PrivateKeyPem  = rsa.ExportPkcs8PrivateKeyPem(),
                                 SignedHeaders  = "from:to:subject:date:message-id"
                             };

                return new DkimKey(new DkimSigner(config, new QuietLogger()),
                                   ($"test._domainkey.{Domain}", $"v=DKIM1; k=rsa; p={Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo())}"));

            }

        }

        private static String Letter()

            => "From: Sender <sender@client.example>\r\n" +
               "To: alice@hermod.test\r\n" +
               "Subject: forwarded\r\n" +
               "Date: Sat, 17 Oct 2026 20:00:00 +0200\r\n" +
               $"Message-ID: <{Guid.NewGuid():N}@client.example>\r\n" +
               "\r\n" +
               "body\r\n";

        /// <summary>
        /// Send a message as it is, from sender@client.example as before it was forwarded;
        /// the reply to its end of data.
        /// </summary>
        private static async Task<(Int32 Code, String Text)> SendAsIs(Server Server, String Message)
        {

            using var wire = await Server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO forwarder.example"),           Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test>"),       Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("DATA"),                              Is.EqualTo(354));
            await wire.SendAsync(Message + ".\r\n");

            return await wire.ReplyAsync();

        }


        [Test]
        public async Task A_forwarded_message_its_author_signed_is_not_rejected_for_failing_SPF()
        {

            // Another server forwards it: SPF of client.example says -all for that server,
            // but client.example's own signature holds - with p=reject and without DMARC.
            var key            = DkimKey.Make("client.example");
            await using var withDmarc     = new Server(DNS: new TxtDNS(SpfHardFail, DmarcReject, key.Record));
            await using var withoutDmarc  = new Server(DNS: new TxtDNS(SpfHardFail, key.Record));

            var dmarc          = await SendAsIs(withDmarc,    key.Signer.SignMessage(Letter()));
            var noDmarc        = await SendAsIs(withoutDmarc, key.Signer.SignMessage(Letter()));

            Assert.Multiple(() => {

                Assert.That(dmarc.Code,                            Is.EqualTo(250), dmarc.Text);
                Assert.That(AuthenticationResults(withDmarc),      Does.Contain("spf=fail").And.Contain("dkim=pass header.d=client.example").And.Contain("dmarc=pass"),
                                                                   "SPF failed, and says so");

                Assert.That(noDmarc.Code,                          Is.EqualTo(250), noDmarc.Text);
                Assert.That(AuthenticationResults(withoutDmarc),   Does.Contain("spf=fail").And.Contain("dkim=pass header.d=client.example").And.Contain("dmarc=none"));

            });

        }


        [Test]
        public async Task An_SPF_hard_fail_is_still_rejected_when_the_author_did_not_sign()
        {

            // Signed by a mail service alone, or by the author before somebody changed it.
            var author         = DkimKey.Make("client.example");
            var mailer         = DkimKey.Make("mailer.example");
            await using var server = new Server(DNS: new TxtDNS(SpfHardFail, author.Record, mailer.Record));

            var otherDomain    = await SendAsIs(server, mailer.Signer.SignMessage(Letter()));
            var changed        = await SendAsIs(server, author.Signer.SignMessage(Letter()).Replace("body", "bodY"));

            Assert.Multiple(() => {
                Assert.That(otherDomain.Code,  Is.EqualTo(550));
                Assert.That(otherDomain.Text,  Does.StartWith("5.7.23 "));
                Assert.That(changed.Code,      Is.EqualTo(550));
                Assert.That(changed.Text,      Does.StartWith("5.7.26 "), "S-113 - RFC 7372 §4: \"the SMTP server SHOULD use the code that indicates multiple methods failed rather than only reporting the first one that failed\"");
                Assert.That(server.Storage.Messages, Is.Empty);
            });

        }


        [Test]
        public async Task DMARC_passes_on_the_authors_signature_behind_a_mail_services()
        {

            // The mail service signs last, so its signature comes first; DMARC passes on
            // any signature that holds and is aligned (RFC 7489 §4.2), not on the first alone.
            var author         = DkimKey.Make("client.example");
            var mailer         = DkimKey.Make("mailer.example");
            await using var server = new Server(DNS: new TxtDNS(DmarcReject, author.Record, mailer.Record));

            var reply          = await SendAsIs(server, mailer.Signer.SignMessage(author.Signer.SignMessage(Letter())));

            Assert.Multiple(() => {
                Assert.That(reply.Code,                     Is.EqualTo(250), reply.Text);
                Assert.That(AuthenticationResults(server),  Does.Contain("dkim=pass header.d=client.example").And.Contain("dmarc=pass"),
                                                            "the author's signature is the one named");
            });

        }

        #endregion


        #region Failure reports (RFC 7489 §6.3, §7.3)

        [Test(Description = "RFC 7489 §6.3: fo=1 - \"Generate a DMARC failure report if any underlying authentication mechanism produced something other than an aligned \"pass\" result\" - DMARC passed on DKIM, SPF did not")]
        public async Task With_fo_1_the_server_reports_a_message_that_passed_DMARC_on_DKIM_alone()
        {

            var key = DkimKey.Make("client.example");

            // client.example has no SPF record: SPF says none, DMARC passes on the signature.
            await using var server = new Server(DNS:       new TxtDNS(("_dmarc.client.example", "v=DMARC1; p=reject; ruf=mailto:ruf@client.example; fo=1"), key.Record),
                                                WithQueue: true,
                                                Configure: config => config with { EnableDmarcReporting = true, EnableDmarcForensic = true });

            var reply = await SendAsIs(server, key.Signer.SignMessage(Letter()));

            // The report is queued in the background.
            IReadOnlyList<QueuedMail> queued = [];
            for (var attempt = 0; attempt < 50 && queued.Count == 0; attempt++)
            {
                await Task.Delay(100);
                queued = await server.Queue!.GetWaitingAsync();
            }

            Assert.Multiple(() => {
                Assert.That(reply.Code,                                  Is.EqualTo(250), reply.Text);
                Assert.That(queued.SelectMany(mail => mail.EnvelopeTo),  Is.EqualTo(new[] { "ruf@client.example" }), "a failure report");
                Assert.That(queued.FirstOrDefault()?.MessageContent,     Does.Contain("Auth-Failure: dmarc").And.Contain("Identity-Alignment: dkim"));
            });

        }

        #endregion


        #region The DKIM key record (RFC 6376 §3.6.1)

        [Test]
        public async Task A_key_record_without_its_optional_version_tag_verifies()
        {

            // "v= Version of the DKIM key record (plain-text; RECOMMENDED, default is "DKIM1")" -
            // and with p=reject, a signature that fails for want of it refuses the mail.
            var key            = DkimKey.Make("client.example");
            var withoutV       = (key.Record.Name, key.Record.Text.Replace("v=DKIM1; ", ""));
            await using var server = new Server(DNS: new TxtDNS(DmarcReject, withoutV));

            Assert.That(withoutV.Item2, Does.StartWith("k=rsa; p="));

            var reply          = await SendAsIs(server, key.Signer.SignMessage(Letter()));

            Assert.Multiple(() => {
                Assert.That(reply.Code,                     Is.EqualTo(250), reply.Text);
                Assert.That(AuthenticationResults(server),  Does.Contain("dkim=pass header.d=client.example").And.Contain("dmarc=pass"));
            });

        }


        [Test]
        public async Task A_key_record_of_another_version_is_discarded()
        {

            // "Records beginning with a "v=" tag with any other value MUST be discarded."
            var key            = DkimKey.Make("client.example");
            await using var server = new Server(DNS: new TxtDNS((key.Record.Name, key.Record.Text.Replace("v=DKIM1", "v=DKIM2"))));

            var reply          = await SendAsIs(server, key.Signer.SignMessage(Letter()));

            Assert.Multiple(() => {
                Assert.That(reply.Code,                     Is.EqualTo(250), reply.Text);
                Assert.That(AuthenticationResults(server),  Does.Not.Contain("dkim=pass"));
            });

        }


        [TestCase("v=DKIM1; k=rsa; p=AQAB",   true)]
        [TestCase("k=rsa; p=AQAB",            true,  Description = "no version tag: DKIM1 by default")]
        [TestCase("p=AQAB",                   true)]
        [TestCase(" v = DKIM1 ; p=AQAB",      true,  Description = "whitespace around the = of a tag")]
        [TestCase("v=DKIM1.0; p=AQAB",        false, Description = "a string comparison: DKIM1.0 is not DKIM1")]
        [TestCase("v=DKIM2; p=AQAB",          false)]
        [TestCase("v=spf1 -all",              false)]
        [TestCase("",                         false)]
        public void Which_TXT_records_are_DKIM_key_records(String Record, Boolean IsKeyRecord)
        {
            Assert.That(DNSVerifier.IsDkimKeyRecord(Record), Is.EqualTo(IsKeyRecord));
        }

        #endregion


        #region The signature algorithm (RFC 8301 §3.1)

        /// <summary>
        /// A DKIM signature of client.example made by hand, relaxed/relaxed over From, To and
        /// Subject - with any a=, hashed with SHA-256 where a= names it and SHA-1 otherwise, and
        /// b= first or last. And the key record of its key.
        /// </summary>
        private static (String Message, (String Name, String Text) Record) SignByHand(String   Message,
                                                                                    String   Algorithm,
                                                                                    Boolean  SignatureFirst = false)
        {

            using var rsa    = RSA.Create(2048);

            var (head, body) = DkimCanonicalization.Split(Message);
            var fields       = DkimCanonicalization.ParseFields(head);
            var hash         = Algorithm.Contains("sha256") ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA1;
            var bodyOctets   = Encoding.UTF8.GetBytes(DkimCanonicalization.CanonicalizeBody(body, "relaxed"));
            var bh           = Convert.ToBase64String(hash == HashAlgorithmName.SHA1 ? SHA1.HashData(bodyOctets) : SHA256.HashData(bodyOctets));
            var tags         = $"v=1; a={Algorithm}; c=relaxed/relaxed; d=client.example; s=test; h=from:to:subject; bh={bh}";

            String Place(String Signature)
                => SignatureFirst ? $"b={Signature}; {tags}" : $"{tags}; b={Signature}";

            // RFC 6376 §3.7: the signed header fields, then the DKIM-Signature with b= empty
            // and without its final CRLF.
            var input        = new StringBuilder();

            foreach (var name in new[] { "from", "to", "subject" })
                input.Append(DkimCanonicalization.CanonicalizeHeader(fields.Last(field => field.Name.Equals(name, StringComparison.OrdinalIgnoreCase)), "relaxed")).Append("\r\n");

            input.Append(DkimCanonicalization.CanonicalizeHeader(new DkimHeaderField("DKIM-Signature", " " + Place(""), "DKIM-Signature: " + Place("")), "relaxed"));

            var signature    = Convert.ToBase64String(rsa.SignData(Encoding.UTF8.GetBytes(input.ToString()), hash, RSASignaturePadding.Pkcs1));

            return ($"DKIM-Signature: {Place(signature)}\r\n{Message}",
                    ("test._domainkey.client.example", $"v=DKIM1; k=rsa; p={Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo())}"));

        }

        private static readonly (String, String) DmarcNone = ("_dmarc.client.example", "v=DMARC1; p=none");


        [Test(Description = "RFC 8301 §3.1: \"Verifiers MUST be able to verify using rsa-sha256\" - a guard for the signature made by hand")]
        public async Task A_signature_with_rsa_sha256_made_by_hand_passes()
        {

            var (message, record) = SignByHand(Letter(), "rsa-sha256");
            await using var server = new Server(DNS: new TxtDNS(DmarcNone, record));

            var reply              = await SendAsIs(server, message);

            Assert.Multiple(() => {
                Assert.That(reply.Code,                     Is.EqualTo(250), reply.Text);
                Assert.That(AuthenticationResults(server),  Does.Contain("dkim=pass header.d=client.example").And.Contain("dmarc=pass"));
            });

        }

        [Test(Description = "RFC 8301 §3.1: \"rsa-sha1 MUST NOT be used for signing or verifying\" - signatures with it \"have permanently failed evaluation\"; and an algorithm not known is not verified with SHA-1 either")]
        [TestCase("rsa-sha1")]
        [TestCase("rsa-sha0")]
        public async Task A_signature_with_rsa_sha1_or_an_unknown_algorithm_does_not_pass(String Algorithm)
        {

            var (message, record) = SignByHand(Letter(), Algorithm);
            await using var server = new Server(DNS: new TxtDNS(DmarcNone, record));

            var reply              = await SendAsIs(server, message);

            Assert.Multiple(() => {
                Assert.That(reply.Code,                     Is.EqualTo(250), reply.Text);
                Assert.That(AuthenticationResults(server),  Does.Not.Contain("dkim=pass").And.Not.Contain("dmarc=pass"));
            });

        }

        #endregion


        #region The b= tag wherever it stands (RFC 6376 §3.2, §3.7)

        [Test(Description = "RFC 6376 §3.2: the tags of a tag-list come in any order; §3.7: the signature is computed \"with the value of the \"b=\" tag (including all surrounding whitespace) deleted\" - b= as the first tag verifies")]
        public async Task A_signature_whose_b_tag_comes_first_verifies()
        {

            var (message, record) = SignByHand(Letter(), "rsa-sha256", SignatureFirst: true);
            await using var server = new Server(DNS: new TxtDNS(DmarcNone, record));

            Assert.That(message, Does.StartWith("DKIM-Signature: b="));

            var reply              = await SendAsIs(server, message);

            Assert.Multiple(() => {
                Assert.That(reply.Code,                     Is.EqualTo(250), reply.Text);
                Assert.That(AuthenticationResults(server),  Does.Contain("dkim=pass header.d=client.example").And.Contain("dmarc=pass"));
            });

        }

        [Test(Description = "RFC 6376 §3.7: the b= value is deleted wherever b= stands - first, last, folded - and bh= is left as it is")]
        [TestCase("DKIM-Signature: b=c2ln; bh=Ym9keQ==; d=client.example",           "DKIM-Signature: b=; bh=Ym9keQ==; d=client.example")]
        [TestCase("DKIM-Signature:b=c2ln;bh=Ym9keQ==",                               "DKIM-Signature:b=;bh=Ym9keQ==")]
        [TestCase("DKIM-Signature: bh=Ym9keQ==; d=client.example; b=c2ln",           "DKIM-Signature: bh=Ym9keQ==; d=client.example; b=")]
        [TestCase("DKIM-Signature: d=client.example; b = c2\r\n\tln ; bh=Ym9keQ==",  "DKIM-Signature: d=client.example; b =; bh=Ym9keQ==")]
        [TestCase("DKIM-Signature:\r\n\tb=c2\r\n\tln; bh=Ym9keQ==",                  "DKIM-Signature:\r\n\tb=; bh=Ym9keQ==")]
        public void The_b_value_is_removed_wherever_b_stands(String Field, String Expected)
        {

            var removed = DkimCanonicalization.RemoveSignatureValue(DkimCanonicalization.ParseFields(Field).Single());

            Assert.Multiple(() => {
                Assert.That(removed.RawField,  Is.EqualTo(Expected));
                Assert.That(removed.RawValue,  Is.EqualTo(Expected[(Expected.IndexOf(':') + 1)..]));
            });

        }

        #endregion

    }

}
