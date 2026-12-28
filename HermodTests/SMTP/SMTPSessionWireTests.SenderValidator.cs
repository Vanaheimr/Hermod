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

using System.Collections.Concurrent;

using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// Submission rights (RFC 6409 §6.1): which addresses a signed-in client may send as, in the
    /// envelope and in the message, when an <see cref="ISenderValidator"/> decides.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        /// <summary>
        /// Everybody has the address of their name, alice sales@ as well; remembers what it was
        /// asked.
        /// </summary>
        private sealed class OwnAddresses : ISenderValidator
        {

            public readonly ConcurrentQueue<(String User, String Address)> Asked = new();

            public Exception?    Failure;
            public SenderCheck?  Answer;

            public Task<SenderCheck> CheckAsync(String user, String address, CancellationToken ct = default)
            {

                Asked.Enqueue((user, address));

                if (Failure is not null)
                    throw Failure;

                return Task.FromResult(Answer ??
                                       (address.Equals($"{user}@hermod.test", StringComparison.OrdinalIgnoreCase) ||
                                        user == "alice" && address == "sales@hermod.test"
                                            ? SenderCheck.Accept
                                            : SenderCheck.NotAllowed));

            }

        }

        private static async Task<Wire> SignedInAsync(Server Server)
        {

            var (wire, _) = await SecureAsync(Server, Server.SubmissionPort);

            Assert.That(await wire.CommandAsync("AUTH PLAIN " + Plain("", "alice", "secret")), Is.EqualTo(235));

            return wire;

        }

        // A message with the given header fields, from alice's own reverse-path unless said
        // otherwise: the reply to its end of data.
        private static async Task<(Int32 Code, String Text)> SendAsAsync(Wire Wire, String Headers, String ReversePath = "alice@hermod.test")
        {
            Assert.That(await Wire.CommandAsync($"MAIL FROM:<{ReversePath}>"),  Is.EqualTo(250));
            Assert.That(await Wire.CommandAsync("RCPT TO:<bob@hermod.test>"),   Is.EqualTo(250));
            Assert.That(await Wire.CommandAsync("DATA"),                        Is.EqualTo(354));
            await Wire.SendAsync($"{Headers}\r\nSubject: rights\r\n\r\nbody\r\n.\r\n");
            return await Wire.ReplyAsync();
        }


        [Test]
        public async Task A_signed_in_client_sends_from_its_own_addresses_alone()
        {

            var addresses = new OwnAddresses();

            await using var server = new Server(Configure: SubmissionOnly, UserStore: new Passwords(("alice", "secret")), SenderValidator: addresses);

            using var wire = await SignedInAsync(server);

            var boss       = await wire.CommandLinesAsync("MAIL FROM:<boss@hermod.test>");
            var elsewhere  = await wire.CommandLinesAsync("MAIL FROM:<alice@elsewhere.example>");

            // The refusal leaves the session as it was: her own address goes through.
            var own        = await SendAsAsync(wire, "From: Alice <Alice@hermod.test>");
            var other      = await SendAsAsync(wire, "From: Alice <sales@hermod.test>");

            Assert.Multiple(() => {

                Assert.That(boss.Code,                Is.EqualTo(550));
                Assert.That(boss.Lines.Single(),      Does.StartWith("5.7.1 ").And.Contain("boss@hermod.test"));
                Assert.That(elsewhere.Code,           Is.EqualTo(550));

                Assert.That(own.  Code,               Is.EqualTo(250), own.  Text);
                Assert.That(other.Code,               Is.EqualTo(250), other.Text);
                Assert.That(server.Storage.Messages,  Has.Count.EqualTo(2));

                Assert.That(addresses.Asked,          Has.All.Matches<(String User, String Address)>(asked => asked.User == "alice"));

            });

        }


        /// <summary>
        /// The reverse-path is alice's own; what the reader would be shown is not. A display name
        /// that looks like an address of hers is none.
        /// </summary>
        [TestCase("From: The Boss <boss@hermod.test>",                                                       TestName = "Another's From")]
        [TestCase("From: \"alice@hermod.test\" <boss@hermod.test>",                                          TestName = "Another's From behind a display name of one's own")]
        [TestCase("From: boss@hermod.test (alice@hermod.test)",                                              TestName = "Another's From beside a comment of one's own")]
        [TestCase("From: The Boss\r\n <boss@hermod.test>",                                                   TestName = "Another's From, folded")]
        [TestCase("From: alice@hermod.test, boss@hermod.test\r\nSender: alice@hermod.test",                  TestName = "Another's mailbox beside one's own")]
        [TestCase("From: alice@hermod.test\r\nSender: boss@hermod.test",                                     TestName = "Another's Sender")]
        [TestCase("From: Us: alice@hermod.test, boss@hermod.test;\r\nSender: alice@hermod.test",             TestName = "Another's mailbox in a group")]
        public async Task A_message_that_says_it_is_from_another_is_refused_at_the_end_of_data(String Headers)
        {

            await using var server = new Server(Configure: SubmissionOnly, UserStore: new Passwords(("alice", "secret")), SenderValidator: new OwnAddresses());

            using var wire = await SignedInAsync(server);

            var refused  = await SendAsAsync(wire, Headers);
            var next     = await SendAsAsync(wire, "From: alice@hermod.test");

            Assert.Multiple(() => {
                Assert.That(refused.Code,             Is.EqualTo(550));
                Assert.That(refused.Text,             Does.StartWith("5.7.1 ").And.Contain("boss@hermod.test"));
                Assert.That(next.Code,                Is.EqualTo(250), next.Text);
                Assert.That(server.Storage.Messages,  Has.Count.EqualTo(1));
            });

        }


        /// <summary>
        /// A receipt has a null reverse-path (RFC 8098 §3), which is nobody's: its From decides.
        /// </summary>
        [Test]
        public async Task A_null_reverse_path_is_not_asked_about_but_the_From_of_its_message_is()
        {

            await using var server = new Server(Configure: SubmissionOnly, UserStore: new Passwords(("alice", "secret")), SenderValidator: new OwnAddresses());

            using var wire = await SignedInAsync(server);

            var receipt = await SendAsAsync(wire, "From: alice@hermod.test", ReversePath: "");
            var another = await SendAsAsync(wire, "From: boss@hermod.test",  ReversePath: "");

            Assert.That((receipt.Code, another.Code), Is.EqualTo((250, 550)));

        }


        [Test]
        public async Task A_sender_that_cannot_be_checked_is_to_try_again_later()
        {

            var addresses = new OwnAddresses { Failure = new IOException("no directory service") };

            await using var server = new Server(Configure: SubmissionOnly, UserStore: new Passwords(("alice", "secret")), SenderValidator: addresses);

            using var wire = await SignedInAsync(server);

            var failing  = await wire.CommandLinesAsync("MAIL FROM:<alice@hermod.test>");

            addresses.Failure = null;
            addresses.Answer  = SenderCheck.TryLater;
            var later    = await wire.CommandLinesAsync("MAIL FROM:<alice@hermod.test>");

            addresses.Answer  = null;
            var again    = await SendAsAsync(wire, "From: alice@hermod.test");

            Assert.Multiple(() => {
                Assert.That(failing.Code,            Is.EqualTo(451));
                Assert.That(failing.Lines.Single(),  Does.StartWith("4.3.0 ").And.Not.Contain("directory service"));
                Assert.That(later.Code,              Is.EqualTo(451));
                Assert.That(again.Code,              Is.EqualTo(250), again.Text);
            });

        }


        [Test]
        public async Task Mail_from_other_servers_is_not_asked_about()
        {

            var addresses = new OwnAddresses { Answer = SenderCheck.NotAllowed };

            await using var server = new Server(SenderValidator: addresses);

            using var wire = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"), Is.EqualTo(250));

            var delivered = await SendAsAsync(wire, "From: carol@elsewhere.example", ReversePath: "carol@elsewhere.example");

            Assert.That(delivered.Code,   Is.EqualTo(250), delivered.Text);
            Assert.That(addresses.Asked,  Is.Empty);

        }


        [Test]
        public async Task An_application_that_takes_the_message_decides_about_its_sender_itself()
        {

            var addresses   = new OwnAddresses { Answer = SenderCheck.NotAllowed };
            var application = new Application();

            await using var server = new Server(Configure: SubmissionOnly, UserStore: new Passwords(("alice", "secret")), Submission: application, SenderValidator: addresses);

            using var wire = await SignedInAsync(server);

            Assert.That((await SendOneAsync(wire)).Code,  Is.EqualTo(250));
            Assert.That(addresses.Asked,                  Is.Empty);
            Assert.That(application.Submitted,            Has.Count.EqualTo(1));

        }

    }

}
