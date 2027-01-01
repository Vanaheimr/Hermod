/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// What the server hands to the mail store, and what it answers when the store or the
    /// recipients cannot take a message: the octets as they arrived, 550 5.1.1 at RCPT for a
    /// local mailbox that does not exist, and 451 for a store that fails.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        #region Test doubles

        /// <summary>
        /// The mailboxes of hermod.test: a list of addresses that exist, one that is busy and
        /// one whose directory is unreachable. Remembers what it was asked about.
        /// </summary>
        private sealed class Mailboxes(params String[] Known) : IRecipientValidator
        {

            public readonly ConcurrentQueue<String> Asked = new();

            public Task<RecipientCheck> CheckAsync(String recipient, CancellationToken ct = default)
            {

                Asked.Enqueue(recipient);

                if (recipient.StartsWith("broken@", StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("The directory is unreachable.");

                if (recipient.StartsWith("busy@", StringComparison.OrdinalIgnoreCase))
                    return Task.FromResult(RecipientCheck.TryLater);

                if (recipient.StartsWith("full@", StringComparison.OrdinalIgnoreCase))
                    return Task.FromResult(RecipientCheck.Full);

                return Task.FromResult(Known.Contains(recipient, StringComparer.OrdinalIgnoreCase)
                                           ? RecipientCheck.Accept
                                           : RecipientCheck.Unknown);

            }

        }

        /// <summary>
        /// A message whose header and body are ISO-8859-1, sent as 8-bit: "Grüße" in the subject
        /// and "Schöne Grüße" in the body, as single octets 0xFC, 0xDF and 0xF6 that are not UTF-8.
        /// </summary>
        private static Byte[] Latin1Message()
            => Encoding.Latin1.GetBytes("From: sender@client.example\r\n" +
                                        "To: alice@hermod.test\r\n" +
                                        "Subject: Grüße\r\n" +
                                        "Content-Type: text/plain; charset=iso-8859-1\r\n" +
                                        "Content-Transfer-Encoding: 8bit\r\n" +
                                        "\r\n" +
                                        "Schöne Grüße\r\n");

        private static Byte[] Concat(params Byte[][] Parts)
            => [.. Parts.SelectMany(part => part)];

        #endregion


        #region The octets as they arrived

        [Test]
        public async Task An_8bit_message_that_is_not_UTF8_is_stored_as_the_octets_that_arrived_with_DATA()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            await OpenTransaction(wire);
            Assert.That(await wire.CommandAsync("DATA"), Is.EqualTo(354));

            var message = Latin1Message();

            await wire.SendAsync(Concat(message, ".\r\n"u8.ToArray()));
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250));

            var stored = server.Storage.RawBytes.Single();

            Assert.That(stored, Is.Not.Null);

            // The trace headers of this hop in front, and then every octet as it was sent: the
            // 0xFC of "Grüße" is still 0xFC, not the three octets of U+FFFD.
            Assert.That(stored!.AsSpan().EndsWith(message), Is.True, "the message after the trace headers is the message that arrived");
            Assert.That(Encoding.ASCII.GetString(stored, 0, stored.Length - message.Length), Does.Contain("Received: ").And.EndWith("\r\n"));

        }

        [Test]
        public async Task An_8bit_message_that_is_not_UTF8_is_stored_as_the_octets_that_arrived_with_BDAT()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            await OpenTransaction(wire);

            var message = Latin1Message();

            await wire.SendAsync(Concat(Encoding.ASCII.GetBytes($"BDAT {message.Length} LAST\r\n"), message));
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250));

            Assert.That(server.Storage.RawBytes.Single()!.AsSpan().EndsWith(message), Is.True);

        }

        [Test]
        public async Task The_file_store_writes_the_octets_that_arrived()
        {

            var directory = Directory.CreateTempSubdirectory("hermod-filestore-").FullName;

            try
            {

                var message = Latin1Message();
                var path    = await new FileMailStorage(directory, new QuietLogger()).
                                        StoreAsync(EMailMessage.Parse(message), "sender@client.example", [ "alice@hermod.test" ]);

                var written = await File.ReadAllBytesAsync(path);

                Assert.Multiple(() =>
                {
                    Assert.That(written.AsSpan().EndsWith(message),                          Is.True, "after the X-Envelope headers, the message as it arrived");
                    Assert.That(Encoding.UTF8.GetString(written),                            Does.StartWith("X-Envelope-From: sender@client.example\r\n"));
                    Assert.That(written.AsSpan().IndexOf(Encoding.UTF8.GetBytes("�")), Is.EqualTo(-1), "no octet was replaced");
                });

            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }

        }

        [Test(Description = "RFC 8098 §2.3: the copies of one message for recipients with different ORCPTs are stored one after the other, often in the same millisecond - none overwrites another")]
        public async Task The_file_store_keeps_every_copy_of_a_message()
        {

            var directory = Directory.CreateTempSubdirectory("hermod-filestore-").FullName;

            try
            {

                // Twenty at once, so that some share a millisecond whatever the disk.
                var store      = new FileMailStorage(directory, new QuietLogger());
                var originals  = Enumerable.Range(1, 20).Select(number => $"alias{number}").ToArray();

                var paths      = await Task.WhenAll(originals.Select(original =>
                                     store.StoreAsync(EMailMessage.Parse($"Original-Recipient: rfc822;{original}@hermod.test\r\nMessage-ID: <same@client.example>\r\nSubject: Copies\r\n\r\nHello.\r\n"),
                                                      "sender@client.example",
                                                      [ $"{original}@hermod.test" ])));

                Assert.That(paths.Distinct().Count(),        Is.EqualTo(20), String.Join("\n", paths));
                Assert.That(Directory.GetFiles(directory),   Has.Length.EqualTo(20));
                Assert.That(paths.Zip(originals).All(stored => File.ReadAllText(stored.First).Contains($"\r\nOriginal-Recipient: rfc822;{stored.Second}@hermod.test\r\n")),
                            Is.True, "each path names its own copy");

            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }

        }

        [Test(Description = "Copies that want the same name at the same time each get one: a name may be asked for while another copy takes it, and its reservation be gone the moment after")]
        public void The_file_store_finds_a_name_while_others_take_theirs()
        {

            const Int32 rounds  = 60;
            const Int32 copies  = 32;

            var directory = Directory.CreateTempSubdirectory("hermod-filestore-").FullName;

            try
            {

                var paths = new ConcurrentBag<String>();

                // The names alone, for the message is on the disk by then: whoever waits for
                // the disk does not meet the others.
                for (var round = 0; round < rounds; round++)
                {

                    var name         = $"same{round}";
                    var temporaries  = Enumerable.Range(0, copies).Select(copy => Path.Combine(directory, $".{round}-{copy}.tmp")).ToArray();

                    foreach (var temporary in temporaries)
                        File.WriteAllText(temporary, temporary);

                    Parallel.ForEach(temporaries,
                                     new ParallelOptions { MaxDegreeOfParallelism = copies },
                                     temporary => {
                                         var path = FileMailStorage.MoveIntoStore(temporary, directory, name);
                                         if (File.ReadAllText(path) == temporary)
                                             paths.Add(path);
                                     });

                }

                Assert.That(paths.Distinct().Count(),        Is.EqualTo(rounds * copies), "each path names its own copy");
                Assert.That(Directory.GetFiles(directory),   Has.Length.EqualTo(rounds * copies), "and no reservation is left");

            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }

        }

        #endregion

        #region Recipients that do not exist

        [Test]
        public async Task An_unknown_local_recipient_is_refused_at_RCPT_and_the_known_one_gets_the_message()
        {

            var mailboxes          = new Mailboxes("alice@hermod.test");

            await using var server = new Server(RecipientValidator: mailboxes);
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),               Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));

            await wire.SendAsync("RCPT TO:<nobody@hermod.test>\r\n");
            var refused = await wire.ReplyAsync();

            Assert.That(refused.Code, Is.EqualTo(550));
            Assert.That(refused.Text, Does.StartWith("5.1.1 "), "RFC 3463: bad destination mailbox address");

            Assert.That(await wire.CommandAsync("RCPT TO:<ALICE@hermod.test>"),       Is.EqualTo(250), "the check is the validator's, case and all");
            Assert.That(await wire.CommandAsync("DATA"),                              Is.EqualTo(354));

            await wire.SendAsync("Subject: hello\r\n\r\nhi\r\n.\r\n");
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250));

            Assert.That(server.Storage.Envelopes.Single().To, Is.EqualTo(new[] { "ALICE@hermod.test" }), "only the accepted recipient is delivered to");

        }

        [TestCase("postmaster")]
        [TestCase("Postmaster")]
        [TestCase("postmaster@hermod.test")]
        [TestCase("POSTMASTER@hermod.test")]
        public async Task Postmaster_is_accepted_without_asking(String Recipient)
        {

            // Nobody exists - and postmaster still does (RFC 5321 §4.5.1).
            var mailboxes          = new Mailboxes();

            await using var server = new Server(RecipientValidator: mailboxes);
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),               Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));
            Assert.That(await wire.CommandAsync($"RCPT TO:<{Recipient}>"),            Is.EqualTo(250));

            Assert.That(mailboxes.Asked, Is.Empty);

        }

        /// <summary>
        /// RFC 5321 §4.1.2: "all quoted forms MUST be treated as equivalent" - the postmaster
        /// quoted, in part or whole, is the postmaster still, and nobody is asked about it (S-85).
        /// </summary>
        [TestCase("\"postmaster\"@hermod.test")]
        [TestCase("\"PostMaster\"@hermod.test")]
        [TestCase("\"post\\master\"@hermod.test")]
        [TestCase("\"\\p\\o\\s\\t\\m\\a\\s\\t\\e\\r\"@hermod.test")]
        public async Task The_postmaster_in_a_quoted_form_is_accepted_without_asking(String Recipient)
        {

            var mailboxes          = new Mailboxes();

            await using var server = new Server(RecipientValidator: mailboxes);
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),               Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));
            Assert.That(await wire.CommandAsync($"RCPT TO:<{Recipient}>"),            Is.EqualTo(250), "RFC 5321 §4.5.1: the postmaster exists");
            Assert.That(await wire.CommandAsync("DATA"),                              Is.EqualTo(354));

            await wire.SendAsync("Subject: hello\r\n\r\nhi\r\n.\r\n");
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250));

            Assert.Multiple(() => {
                Assert.That(mailboxes.Asked,                      Is.Empty);
                Assert.That(server.Storage.Envelopes.Single().To, Is.EqualTo(new[] { Recipient }), "delivered to as it was given");
            });

        }

        /// <summary>
        /// A guard for S-85: a quoted local part that names another mailbox - a space in it, a
        /// dot after it, a backslash quoted - is no postmaster, and the directory is asked.
        /// </summary>
        [TestCase("\"post master\"@hermod.test")]
        [TestCase("\"postmaster \"@hermod.test")]
        [TestCase("\"postmaster.\"@hermod.test")]
        [TestCase("\"post\\\\master\"@hermod.test")]
        public async Task A_quoted_local_part_that_is_not_the_postmaster_is_asked_about(String Recipient)
        {

            var mailboxes          = new Mailboxes();

            await using var server = new Server(RecipientValidator: mailboxes);
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),               Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));

            await wire.SendAsync($"RCPT TO:<{Recipient}>\r\n");
            var refused = await wire.ReplyAsync();

            Assert.Multiple(() => {
                Assert.That(refused.Code,    Is.EqualTo(550));
                Assert.That(refused.Text,    Does.StartWith("5.1.1 "));
                Assert.That(mailboxes.Asked, Is.EqualTo(new[] { Recipient }));
            });

        }

        [Test]
        public async Task A_full_mailbox_is_refused_for_now_and_the_others_are_not()
        {

            await using var server = new Server(RecipientValidator: new Mailboxes("alice@hermod.test"));
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),               Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));

            await wire.SendAsync("RCPT TO:<full@hermod.test>\r\n");
            var full  = await wire.ReplyAsync();
            var alice = await wire.CommandAsync("RCPT TO:<alice@hermod.test>");

            Assert.Multiple(() => {
                Assert.That(full.Code,  Is.EqualTo(452), "temporary: the sender tries again, by then there may be room (RFC 5321 §4.5.3.1.10)");
                Assert.That(full.Text,  Does.StartWith("4.2.2 ").And.Contain("full@hermod.test"));
                Assert.That(alice,      Is.EqualTo(250), "the transaction goes on");
            });

        }

        [Test]
        public async Task A_relayed_recipient_is_none_of_the_validators_business()
        {

            var mailboxes          = new Mailboxes();

            await using var server = new Server(RecipientValidator: mailboxes);
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),               Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));

            await wire.SendAsync("RCPT TO:<someone@elsewhere.example>\r\n");
            var refused = await wire.ReplyAsync();

            // Refused by the relay rules, as before, and not as an unknown mailbox.
            Assert.That(refused.Code,     Is.EqualTo(550));
            Assert.That(refused.Text,     Does.StartWith("5.7.1 "));
            Assert.That(mailboxes.Asked,  Is.Empty);

        }

        [Test]
        public async Task A_domain_added_while_the_server_runs_is_local_from_the_next_RCPT_on()
        {

            var domains            = new ConcurrentDictionary<String, Byte>(StringComparer.OrdinalIgnoreCase);
            domains["hermod.test"] = 0;

            await using var server = new Server(Configure: config => config with {
                                                    LocalDomainCheck = domain => domains.ContainsKey(domain)
                                                });
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),               Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<bob@new.example>"),         Is.EqualTo(550), "not ours yet: a relay, and refused");

            domains["new.example"] = 0;

            Assert.That(await wire.CommandAsync("RCPT TO:<bob@NEW.example>"),         Is.EqualTo(250), "ours now, in the same session");

        }

        [TestCase("busy@hermod.test")]
        [TestCase("broken@hermod.test")]
        public async Task A_recipient_that_cannot_be_checked_now_is_deferred(String Recipient)
        {

            await using var server = new Server(RecipientValidator: new Mailboxes());
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),               Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));

            await wire.SendAsync($"RCPT TO:<{Recipient}>\r\n");
            var deferred = await wire.ReplyAsync();

            Assert.That(deferred.Code, Is.EqualTo(451));
            Assert.That(deferred.Text, Does.StartWith("4.3.0 "));

            // The session goes on.
            Assert.That(await wire.CommandAsync("NOOP"), Is.EqualTo(250));

        }

        #endregion

        #region A store that fails

        [Test]
        public async Task A_store_that_fails_is_a_451_and_the_session_goes_on()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            server.Storage.Failure = new IOException("There is not enough space on the disk.");

            await OpenTransaction(wire);
            Assert.That(await wire.CommandAsync("DATA"), Is.EqualTo(354));

            await wire.SendAsync("Subject: first try\r\n\r\nhi\r\n.\r\n");
            var failed = await wire.ReplyAsync();

            // A temporary failure the client can act on - it tries again later - and not a
            // connection that just goes away.
            Assert.That(failed.Code, Is.EqualTo(451));
            Assert.That(failed.Text, Does.StartWith("4.3.0 "));
            Assert.That(server.Storage.Messages, Is.Empty);

            // The same connection, the next transaction: the store works again.
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250), "the failed transaction was reset");
            Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test>"),       Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("DATA"),                              Is.EqualTo(354));

            await wire.SendAsync("Subject: second try\r\n\r\nhi\r\n.\r\n");
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250));

            Assert.That(server.Storage.Messages.Single(), Does.Contain("Subject: second try"));

        }


        /// <summary>
        /// One transaction to alice (ORCPT team), bob (ORCPT sales) and carol (none) - a copy
        /// each, stored in that order (RFC 8098 §2.3) - whose store fails for bob's copy, the
        /// second. Returns the reply to the end of data.
        /// </summary>
        private static async Task<Int32> DeliverWithTheSecondCopyFailing(Server Server)
        {

            Server.Storage.FailFor = "Original-Recipient: rfc822;sales@hermod.test";

            using var wire = await Server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),                                          Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"),                            Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test> ORCPT=rfc822;team@hermod.test"),    Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<bob@hermod.test> ORCPT=rfc822;sales@hermod.test"),     Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<carol@hermod.test>"),                                  Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("DATA"),                                                         Is.EqualTo(354));

            await wire.SendAsync("From: sender@client.example\r\nTo: team@hermod.test\r\nSubject: Partly stored\r\n\r\nHello.\r\n.\r\n");

            return (await wire.ReplyAsync()).Code;

        }


        [Test(Description = "RFC 5321 §4.2.5: after 4yz at the end of data the client \"retains responsibility for the delivery of that message\" and sends it again - so a store that fails after a copy is stored takes the message, 250, and the copies not stored go to the queue for another try (S-80)")]
        public async Task A_store_that_fails_after_a_copy_is_stored_takes_the_message_and_queues_the_rest()
        {

            await using var server = new Server(WithQueue: true);

            Assert.That(await DeliverWithTheSecondCopyFailing(server), Is.EqualTo(250));

            // alice's copy is stored, once; bob's and carol's wait in the queue, a copy each, for
            // the queue's local delivery to store - bob's with its Original-Recipient in front.
            Assert.That(server.Storage.Envelopes.Select(envelope => envelope.To), Is.EqualTo(new[] { new[] { "alice@hermod.test" } }));

            var queued = (await server.Queue!.GetWaitingAsync()).ToDictionary(mail => String.Join(", ", mail.EnvelopeTo));

            Assert.That(queued.Keys,                                   Is.EquivalentTo(new[] { "bob@hermod.test", "carol@hermod.test" }));
            Assert.That(queued.Values.Select(mail => mail.TargetDomain), Is.All.EqualTo("hermod.test"));
            Assert.That(queued.Values.Select(mail => mail.EnvelopeFrom), Is.All.EqualTo("sender@client.example"));

            var bob   = Encoding.UTF8.GetString(queued["bob@hermod.test"].  MessageOctets!);
            var carol = Encoding.UTF8.GetString(queued["carol@hermod.test"].MessageOctets!);

            // The message as it arrived and was stamped - bob's with its field in front.
            Assert.That(carol, Does.Contain("Subject: Partly stored"));
            Assert.That(bob,   Is.EqualTo("Original-Recipient: rfc822;sales@hermod.test\r\n" + carol));

        }


        [Test(Description = "RFC 5321 §6.1: without a queue there is nowhere to keep the copies not stored - 451, and the client's retry gives alice a copy twice rather than bob none (S-80)")]
        public async Task A_store_that_fails_after_a_copy_is_stored_without_a_queue_is_a_451()
        {

            await using var server = new Server();

            Assert.That(await DeliverWithTheSecondCopyFailing(server), Is.EqualTo(451));
            Assert.That(server.Storage.Envelopes.Select(envelope => envelope.To), Is.EqualTo(new[] { new[] { "alice@hermod.test" } }));

        }


        [Test(Description = "RFC 5321 §4.2.5 (S-80): a store that fails for the first copy has stored nothing - 451, and nothing is queued: the client's retry duplicates nothing")]
        public async Task A_store_that_fails_for_the_first_copy_is_a_451_and_queues_nothing()
        {

            await using var server = new Server(WithQueue: true);

            server.Storage.FailFor = "Original-Recipient: rfc822;team@hermod.test";

            using var wire = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),                                          Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"),                            Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test> ORCPT=rfc822;team@hermod.test"),    Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<bob@hermod.test> ORCPT=rfc822;sales@hermod.test"),     Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("DATA"),                                                         Is.EqualTo(354));

            await wire.SendAsync("From: sender@client.example\r\nSubject: Not stored\r\n\r\nHello.\r\n.\r\n");

            Assert.That((await wire.ReplyAsync()).Code,      Is.EqualTo(451));
            Assert.That(server.Storage.Messages,             Is.Empty);
            Assert.That(await server.Queue!.GetWaitingAsync(), Is.Empty);

        }

        #endregion

        #region A queue that fails

        /// <summary>
        /// One transaction to the given recipients; returns the reply to the end of data.
        /// </summary>
        private static async Task<Int32> SendTo(Wire Wire, params String[] Rcpts)
        {

            Assert.That(await Wire.CommandAsync("EHLO client.example"),               Is.EqualTo(250));
            Assert.That(await Wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));

            foreach (var rcpt in Rcpts)
                Assert.That(await Wire.CommandAsync($"RCPT TO:<{rcpt}>"),             Is.EqualTo(250), rcpt);

            Assert.That(await Wire.CommandAsync("DATA"),                              Is.EqualTo(354));

            await Wire.SendAsync("From: sender@client.example\r\nSubject: Queued or not\r\n\r\nHello.\r\n.\r\n");

            return (await Wire.ReplyAsync()).Code;

        }


        [Test(Description = "RFC 5321 §3.8: \"An SMTP server MUST NOT intentionally close the connection under normal operational circumstances\" - a queue that fails is a temporary failure of the server, 451, as a store that fails is; and the session goes on (S-81)")]
        public async Task A_queue_that_fails_is_a_451_and_the_session_goes_on()
        {

            await using var server = RelayingServer();

            server.QueueFailsFor = _ => true;

            using var wire = await server.ConnectAsync();

            Assert.That(await SendTo(wire, "bob@first.example"),  Is.EqualTo(451));
            Assert.That(await wire.CommandAsync("NOOP"),          Is.EqualTo(250));
            Assert.That(await server.Queue!.GetWaitingAsync(),    Is.Empty);

        }


        [Test(Description = "RFC 5321 §4.2.5: after 4yz \"The SMTP client retains responsibility for the delivery of that message\" and sends it again, to every recipient - so a queue that fails for the second domain takes the copy for the first back (S-81)")]
        public async Task A_queue_that_fails_for_the_second_domain_takes_the_copy_for_the_first_back()
        {

            await using var server = RelayingServer();

            server.QueueFailsFor = mail => mail.TargetDomain == "second.example";

            using var wire = await server.ConnectAsync();

            Assert.That(await SendTo(wire, "bob@first.example", "carol@second.example"), Is.EqualTo(451));
            Assert.That(await server.Queue!.GetWaitingAsync(),                            Is.Empty);

        }


        [Test(Description = "RFC 5321 §4.2.5 (S-81): the copies for the relay are queued before the local ones are stored - a copy in the queue can be taken back, one in a mailbox cannot - so a queue that fails leaves no local copy behind its 451")]
        public async Task A_queue_that_fails_leaves_no_local_copy_behind_its_451()
        {

            await using var server = RelayingServer();

            server.QueueFailsFor = _ => true;

            using var wire = await server.ConnectAsync();

            Assert.That(await SendTo(wire, "alice@hermod.test", "carol@second.example"), Is.EqualTo(451));
            Assert.That(server.Storage.Messages,                                          Is.Empty);

        }


        [Test(Description = "RFC 5321 §4.2.5 (S-80, S-81): a store that fails after a copy is queued for the relay - which the queue may have begun to deliver - takes the message, 250, and queues the local copy for another try")]
        public async Task A_store_that_fails_after_a_copy_is_queued_for_the_relay_takes_the_message()
        {

            await using var server = RelayingServer();

            server.Storage.Failure = new IOException("There is not enough space on the disk.");

            using var wire = await server.ConnectAsync();

            Assert.That(await SendTo(wire, "carol@second.example", "alice@hermod.test"), Is.EqualTo(250));
            Assert.That(server.Storage.Messages,                                          Is.Empty);
            Assert.That((await server.Queue!.GetWaitingAsync()).Select(mail => (mail.TargetDomain, String.Join(", ", mail.EnvelopeTo))),
                        Is.EquivalentTo(new[] { ("second.example", "carol@second.example"), ("hermod.test", "alice@hermod.test") }));

        }


        [Test(Description = "RFC 3461 §5.2.3 (S-81): a queue that fails for the \"delivered\" report of a message stored already loses the report - and the message is taken, 250: the client sending it again would deliver it twice")]
        public async Task A_queue_that_fails_for_the_delivered_report_takes_the_message_all_the_same()
        {

            await using var server = RelayingServer();

            server.QueueFailsFor = _ => true;

            using var wire = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),                       Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"),         Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test> NOTIFY=SUCCESS"), Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("DATA"),                                      Is.EqualTo(354));

            await wire.SendAsync("From: sender@client.example\r\nSubject: Delivered\r\n\r\nHello.\r\n.\r\n");

            Assert.That((await wire.ReplyAsync()).Code,      Is.EqualTo(250));
            Assert.That(server.Storage.Messages,             Has.Count.EqualTo(1));
            Assert.That(await wire.CommandAsync("NOOP"),     Is.EqualTo(250));

        }

        #endregion


        #region Original-Recipient from ORCPT (RFC 8098 §2.3)

        /// <summary>
        /// A delivered message after its first line, the Return-Path of sender@client.example
        /// (RFC 5321 §4.4): the Original-Recipient comes next (RFC 8098 §2.3, "along with the
        /// Return-Path header field").
        /// </summary>
        private static String AfterReturnPath(String Delivered)
        {
            Assert.That(Delivered, Does.StartWith("Return-Path: <sender@client.example>\r\n"));
            return Delivered[(Delivered.IndexOf('\n') + 1)..];
        }

        /// <summary>
        /// One transaction from sender@client.example with the given RCPT TO lines - path and
        /// parameters; asserts that the message was taken.
        /// </summary>
        private static async Task DeliverTo(Server Server, params String[] RcptTo)
        {

            using var wire = await Server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),               Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));

            foreach (var rcpt in RcptTo)
                Assert.That(await wire.CommandAsync("RCPT TO:" + rcpt),               Is.EqualTo(250), rcpt);

            Assert.That(await wire.CommandAsync("DATA"),                              Is.EqualTo(354));

            await wire.SendAsync("From: sender@client.example\r\nTo: team@hermod.test\r\nSubject: Alias\r\n\r\nHello.\r\n.\r\n");
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250));

        }


        [Test(Description = "RFC 8098 §2.3: \"if the ORCPT information is available, the delivering MTA SHOULD insert an Original-Recipient header field at the beginning of the message\"")]
        public async Task The_delivering_server_writes_Original_Recipient_from_ORCPT()
        {

            await using var server = new Server();

            await DeliverTo(server, "<alice@hermod.test> ORCPT=rfc822;team@hermod.test");

            Assert.That(AfterReturnPath(server.Storage.Messages.Single()), Does.StartWith("Original-Recipient: rfc822;team@hermod.test\r\n"));

        }


        [Test(Description = "RFC 8098 §2.3 with RFC 3461 §4: ORCPT is xtext - \"+2B\" is the \"+\" of the address")]
        public async Task Original_Recipient_is_the_ORCPT_xtext_decoded()
        {

            await using var server = new Server();

            await DeliverTo(server, "<alice@hermod.test> ORCPT=rfc822;team+2Bsales@hermod.test");

            Assert.That(AfterReturnPath(server.Storage.Messages.Single()), Does.StartWith("Original-Recipient: rfc822;team+sales@hermod.test\r\n"));

        }


        [Test(Description = "RFC 8098 §2.3: Original-Recipient names one recipient's original address - each recipient's copy has its own, one without ORCPT none")]
        public async Task Each_recipient_gets_its_own_Original_Recipient()
        {

            await using var server = new Server();

            await DeliverTo(server, "<alice@hermod.test> ORCPT=rfc822;team@hermod.test",
                                    "<bob@hermod.test> ORCPT=rfc822;sales@hermod.test",
                                    "<carol@hermod.test>");

            var stored = server.Storage.Envelopes.Zip(server.Storage.Messages).
                                ToDictionary(store => String.Join(", ", store.First.To),
                                             store => AfterReturnPath(store.Second) is var copy && copy.StartsWith("Original-Recipient:") ? copy[..copy.IndexOf('\r')] : "(none)");

            Assert.That(stored, Is.EquivalentTo(new Dictionary<String, String> {
                                    { "alice@hermod.test", "Original-Recipient: rfc822;team@hermod.test"  },
                                    { "bob@hermod.test",   "Original-Recipient: rfc822;sales@hermod.test" },
                                    { "carol@hermod.test", "(none)"                                       }
                                }));

        }


        [Test(Description = "RFC 5321 §3.3: one transaction, one message - an ORCPT that is the recipient's own address, as Postfix sends with every RCPT, names no other original recipient and splits nothing")]
        public async Task An_ORCPT_of_the_recipients_own_address_stores_one_copy()
        {

            await using var server = new Server();

            await DeliverTo(server, "<bob@hermod.test> ORCPT=rfc822;bob@hermod.test",
                                    "<carol@hermod.test> ORCPT=rfc822;carol@HERMOD.test",
                                    "<dave@hermod.test>");

            Assert.That(server.Storage.Envelopes.Select(envelope => envelope.To),
                        Is.EqualTo(new[] { new[] { "bob@hermod.test", "carol@hermod.test", "dave@hermod.test" } }));

            Assert.That(server.Storage.Messages.Single(), Does.Not.Contain("Original-Recipient"));

        }


        [Test(Description = "RFC 5321 §2.4: the local-part \"MUST be treated as case sensitive\" - an ORCPT that differs from the recipient only in the case of its local-part names another mailbox")]
        public async Task An_ORCPT_whose_local_part_differs_in_case_is_written()
        {

            await using var server = new Server();

            await DeliverTo(server, "<bob@hermod.test> ORCPT=rfc822;Bob@hermod.test");

            Assert.That(AfterReturnPath(server.Storage.Messages.Single()), Does.StartWith("Original-Recipient: rfc822;Bob@hermod.test\r\n"));

        }


        [Test(Description = "RFC 3461 §4.2, §5.1: an ORCPT whose xtext hides a CR LF stands for characters it may not have - the RCPT is refused, and the message of the transaction writes no header field of the client's choosing (RFC 5322 §2.2)")]
        public async Task An_ORCPT_with_a_line_break_is_refused_and_writes_no_header_field()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"),                                                  Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"),                                    Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test> ORCPT=rfc822;team@hermod.test+0D+0AX-Injected:+20yes"), Is.EqualTo(501));
            Assert.That(await wire.CommandAsync("RCPT TO:<alice@hermod.test>"),                                          Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("DATA"),                                                                 Is.EqualTo(354));

            await wire.SendAsync("From: sender@client.example\r\nTo: alice@hermod.test\r\nSubject: Alias\r\n\r\nHello.\r\n.\r\n");
            Assert.That((await wire.ReplyAsync()).Code, Is.EqualTo(250));

            Assert.That(AfterReturnPath(server.Storage.Messages.Single()), Does.Not.Contain("X-Injected").And.Not.StartWith("Original-Recipient"));

        }

        #endregion

    }

}
