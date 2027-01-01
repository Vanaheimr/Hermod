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
using System.Text.RegularExpressions;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The default store, as it writes a message: the fields of its own a message (RFC 5322
    /// §2.2, §2.1.1) behind its Return-Path (RFC 5321 §4.4), and a file for every valid message,
    /// whatever its Message-ID (RFC 5322 §3.6.4).
    /// </summary>
    [TestFixture]
    public class FileMailStorageTests
    {

        private sealed class QuietLogger : ILogger
        {
            public void Log(LogLevel level, String message) { }
        }

        private String directory = null!;

        [SetUp]
        public void MakeDirectory()
            => directory = Directory.CreateTempSubdirectory("hermod-filestore-").FullName;

        [TearDown]
        public void RemoveDirectory()
            => Directory.Delete(directory, recursive: true);


        private async Task<String> Store(String Message, String? SpfRecord = null)
        {

            var message = EMailMessage.Parse(Message);

            if (SpfRecord is not null)
                message.Verification = new DnsVerificationResult(SPFResult.PermError, SpfRecord, DkimResult.None, null, DmarcResult.None, null, []);

            var path = await new FileMailStorage(directory, new QuietLogger()).StoreAsync(message, "sender@client.example", [ "alice@hermod.test" ]);

            return Encoding.UTF8.GetString(await File.ReadAllBytesAsync(path));

        }

        private static String Header(String Stored)
            => Stored[..(Stored.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 2)];

        private const String Message = "Return-Path: <sender@client.example>\r\n" +
                                       "Received: from client.example\r\n" +
                                       "\tby mx.hermod.test; Wed, 25 Nov 2026 12:00:00 +0000\r\n" +
                                       "From: <sender@client.example>\r\n" +
                                       "Subject: stored\r\n" +
                                       "Message-ID: <stored@client.example>\r\n" +
                                       "\r\n" +
                                       "hello\r\n";


        #region What DNS says, in the header

        [TestCase("\r\n")]
        [TestCase("\n")]
        [TestCase("\r")]
        [TestCase("\r\n\r\n")]
        [TestCase("\u0085")]
        public async Task A_line_break_in_a_DNS_record_makes_no_field_of_its_own(String LineBreak)
        {

            var stored = await Store(Message, $"v=spf1 -all{LineBreak}X-DMARC-Result: Pass");
            var header = Header(stored);

            Assert.That(header,                                 Does.Contain("\r\nX-SPF-Record: v=spf1 -all X-DMARC-Result: Pass\r\n"));
            Assert.That(Regex.Split(header, "\r\n|\r|\n|\u0085"), Has.None.EqualTo("X-DMARC-Result: Pass"));
            Assert.That(header,                                 Does.Contain("\r\nSubject: stored\r\n"), "the message's own fields are in the header");

        }


        [Test]
        public void A_long_value_is_folded_and_unfolds_to_itself()
        {

            var value = String.Join(" ", Enumerable.Range(0, 300).Select(number => $"ip4:192.0.2.{number % 256}"));
            var field = HeaderField.Of("X-SPF-Record", value);

            Assert.That(field.Split("\r\n").Where(line => line.Length > 0), Has.All.Matches<String>(line => line is not null && Encoding.UTF8.GetByteCount(line) <= 998));
            Assert.That(field.Split("\r\n").Skip(1).Where(line => line.Length > 0), Has.All.StartWith(" "), "folded before white space");
            Assert.That(field.Replace("\r\n", ""), Is.EqualTo("X-SPF-Record: " + value + ""));

        }


        [Test]
        public void A_value_of_the_usual_kind_goes_as_it_is()

            => Assert.That(HeaderField.Of("X-SPF-Record", "v=spf1 ip4:192.0.2.0/24\t-all"),
                           Is.EqualTo("X-SPF-Record: v=spf1 ip4:192.0.2.0/24\t-all\r\n"));

        #endregion

        #region The Return-Path first

        [Test]
        public async Task A_stored_message_begins_with_its_Return_Path()
        {

            var stored = await Store(Message);

            Assert.That(stored, Does.StartWith("Return-Path: <sender@client.example>\r\nX-Envelope-From: sender@client.example\r\n"));
            Assert.That(stored, Does.EndWith(Message[Message.IndexOf("Received:", StringComparison.Ordinal)..]), "the message behind the store's fields as it came");

        }


        [Test]
        public async Task A_folded_Return_Path_stays_whole()
        {

            var stored = await Store("Return-Path:\r\n <sender@client.example>\r\nSubject: folded\r\n\r\nhello\r\n");

            Assert.That(stored, Does.StartWith("Return-Path:\r\n <sender@client.example>\r\nX-Envelope-From: "));

        }


        [Test]
        public async Task A_message_without_a_Return_Path_begins_with_the_stores_fields()

            => Assert.That(await Store("Subject: none\r\n\r\nhello\r\n"), Does.StartWith("X-Envelope-From: sender@client.example\r\n"));

        #endregion

        #region A file for every message

        [TestCase(300)]
        [TestCase(900)]
        public async Task A_message_with_a_long_Message_ID_is_stored(Int32 Length)
        {

            var stored = await Store($"Subject: long\r\nMessage-ID: <{new String('m', Length)}@client.example>\r\n\r\nhello\r\n");

            Assert.That(stored,                              Does.Contain("\r\nSubject: long\r\n"));
            Assert.That(Directory.GetFiles(directory).Single(), Has.Length.LessThan(directory.Length + 1 + 255));

        }


        [Test]
        public void Long_Message_IDs_that_begin_alike_get_names_of_their_own()
        {

            var one    = FileMailStorage.FileNameOf(new String('m', 300) + "1@client.example");
            var other  = FileMailStorage.FileNameOf(new String('m', 300) + "2@client.example");

            Assert.That(one,                              Is.Not.EqualTo(other));
            Assert.That(Encoding.UTF8.GetByteCount(one),  Is.LessThanOrEqualTo(FileMailStorage.MaxMessageIdOctetsInFileName));

        }


        [Test]
        public void A_long_Message_ID_in_UTF8_is_cut_by_its_octets()
        {

            var name = FileMailStorage.FileNameOf(new String('ü', 200) + "😀😀@client.example");

            Assert.That(Encoding.UTF8.GetByteCount(name), Is.LessThanOrEqualTo(FileMailStorage.MaxMessageIdOctetsInFileName));
            Assert.That(name,                             Does.Not.Contain("\uFFFD"));

        }


        [Test]
        public void A_Message_ID_of_the_usual_kind_names_the_file_as_it_is()

            => Assert.That(FileMailStorage.FileNameOf("0123456789abcdef@client.example"), Is.EqualTo("0123456789abcdef@client.example"));

        #endregion

        #region S-99: a message is in the mailbox as a whole, or not at all

        [Test(Description = "S-99 - RFC 5321 §6.1, §4.2.5: until the 250 the client has the message, and sends it again - a storing that was broken off leaves nothing behind")]
        public void A_message_that_was_not_stored_leaves_no_file_behind()
        {

            using var cts = new CancellationTokenSource();
            cts.Cancel();

            Assert.Multiple(() => {
                Assert.That(async () => await new FileMailStorage(directory, new QuietLogger()).StoreAsync(EMailMessage.Parse(Message), "sender@client.example", [ "alice@hermod.test" ], cts.Token),
                            Throws.InstanceOf<OperationCanceledException>());
                Assert.That(Directory.GetFileSystemEntries(directory), Is.Empty);
            });

        }


        [Test(Description = "S-99 - whoever looks into the mailbox while messages are stored finds each of them whole, and no other file when all are")]
        public async Task A_message_is_in_the_mailbox_as_a_whole_or_not_at_all()
        {

            var storage  = new FileMailStorage(directory, new QuietLogger());
            var message  = Message + String.Concat(Enumerable.Repeat(new String('x', 76) + "\r\n", 200_000)) + "the end\r\n";
            var partial  = new List<String>();
            var done     = false;

            var looking  = Task.Run(() => {
                while (!Volatile.Read(ref done))
                    foreach (var file in Directory.GetFiles(directory, "*.eml"))
                    {
                        using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                        if (stream.Length < message.Length)
                            partial.Add($"{Path.GetFileName(file)}: {stream.Length} octets");
                    }
            });

            for (var i = 0; i < 5; i++)
                await storage.StoreAsync(EMailMessage.Parse(message), "sender@client.example", [ "alice@hermod.test" ]);

            Volatile.Write(ref done, true);
            await looking;

            Assert.Multiple(() => {
                Assert.That(partial.Distinct(),                                                      Is.Empty);
                Assert.That(Directory.GetFileSystemEntries(directory).Select(Path.GetExtension),     Is.EqualTo(Enumerable.Repeat(".eml", 5)));
            });

        }

        #endregion

        #region S-100: the blind copies in the stored message

        private const String Letter = "Return-Path: <mary@example.net>\r\nFrom: mary@example.net\r\nTo: john@example.org\r\nMessage-ID: <1@example.net>\r\nSubject: Hello\r\n\r\nHello.\r\n";

        private static String HeaderOf(String File)
            => System.IO.File.ReadAllText(File).Split("\r\n\r\n")[0].Replace("\r\n ", " ");

        [TestCase("bcc@example.org", TestName = "A stored message names a blind recipient to nobody else: one")]
        [TestCase("bcc@example.org hidden@example.org", TestName = "A stored message names a blind recipient to nobody else: two")]
        [Description("RFC 5321 §7.2: \"Especially when more than one RCPT command is present, and in order to avoid defeating some of the purpose of these mechanisms, SMTP clients and servers SHOULD NOT copy the full set of RCPT command arguments into the header section, either as part of trace header fields or as informational or private-extension header fields\" - a SHOULD NOT. Whoever the message is for reads its header: a file that names a blind recipient names no other one")]
        public async Task A_stored_message_names_a_blind_recipient_to_nobody_else(String Blind)
        {

            var blind       = Blind.Split(' ');
            var recipients  = blind.Prepend("john@example.org").ToArray();

            await new FileMailStorage(directory, new QuietLogger()).StoreAsync(EMailMessage.Parse(Letter), "mary@example.net", recipients);

            var stored      = Directory.GetFiles(directory).Select(HeaderOf).ToArray();

            Assert.That(stored, Is.Not.Empty);
            Assert.Multiple(() => {
                foreach (var header in stored)
                {
                    // The To of the message names john@example.org to everybody, and is the sender's.
                    var fields = header.Split("\r\n").Where(line => !line.StartsWith("To:")).ToArray();
                    var named  = recipients.Where(recipient => fields.Any(line => line.Contains(recipient))).ToArray();
                    Assert.That(named.Length > 1 && named.Any(blind.Contains), Is.False, header);
                }
            });

        }

        [TestCase("john@example.org",                    TestName = "A stored message says whom it is for: the recipient of its To (a guard)")]
        [TestCase("bcc@example.org",                     TestName = "A stored message says whom it is for: a blind one alone (a guard)")]
        [TestCase("john@example.org bcc@example.org",    TestName = "A stored message says whom it is for: both (a guard)")]
        [Description("No requirement: for a recipient whom no field of the message names, the store's own field is all that says whose mailbox the message belongs in")]
        public async Task A_stored_message_says_whom_it_is_for(String Recipients)
        {

            await new FileMailStorage(directory, new QuietLogger()).StoreAsync(EMailMessage.Parse(Letter), "mary@example.net", Recipients.Split(' '));

            var stored = Directory.GetFiles(directory).Select(HeaderOf).ToArray();

            Assert.Multiple(() => {
                foreach (var recipient in Recipients.Split(' '))
                    Assert.That(stored.Any(header => header.Split("\r\n").Any(line => line.StartsWith("X-Envelope-To:") && line.Contains(recipient))), Is.True, recipient);
            });

        }


        [Test(Description = "S-100 - the recipients that To and Cc name know of each other, and share one file; the domain is the same in any case, the local-part is not")]
        public async Task The_recipients_a_message_names_share_one_file()
        {

            var letter = Letter.Replace("To: john@example.org", "To: John <john@example.org>\r\nCc: staff: mary@example.org, \"O'Neill, Pat\" <pat@Example.ORG>;");

            await new FileMailStorage(directory, new QuietLogger()).StoreAsync(EMailMessage.Parse(letter), "mary@example.net",
                                                                               [ "john@example.org", "mary@EXAMPLE.org", "pat@example.org", "John@example.org" ]);

            Assert.That(Directory.GetFiles(directory).Select(HeaderOf).Select(header => header.Split("\r\n").Single(line => line.StartsWith("X-Envelope-To:"))),
                        Is.EquivalentTo(new[] { "X-Envelope-To: john@example.org, mary@EXAMPLE.org, pat@example.org", "X-Envelope-To: John@example.org" }));

        }

        #endregion

    }

}
