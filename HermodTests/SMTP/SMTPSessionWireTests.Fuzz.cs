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

using System.Collections.Concurrent;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// Dialogues that are right but for a few changes, on a running server: whatever comes, every
    /// line of a reply is one of RFC 5321 §4.2, a session ends with a 221 or a 421 (§3.8: the
    /// server "MUST NOT intentionally close the connection" but after QUIT, or with a 421), and no
    /// exception ends it.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        #region (private) helpers

        private static Int32 FuzzedSessions
            => Int32.TryParse(Environment.GetEnvironmentVariable("HERMOD_FUZZ_ITERATIONS"), out var configured) && configured > 0
                   ? configured
                   : 300;

        /// <summary>
        /// Keeps what a session reports as an error, and what it said and heard last.
        /// </summary>
        private sealed class SessionErrors : ILogger
        {

            public readonly ConcurrentQueue<String> Errors = new();
            public readonly ConcurrentQueue<String> Last   = new();

            public void Log(LogLevel level, String message)
            {

                Last.Enqueue(message.Length > 100 ? message[..100] : message);
                while (Last.Count > 30)
                    Last.TryDequeue(out _);

                if (level == LogLevel.Error)
                    Errors.Enqueue(message);
            }

        }

        private static readonly String[] Dialogue = [
            "EHLO client.example\r\n", "HELO client.example\r\n", "EHLO [192.0.2.1]\r\n", "NOOP\r\n", "RSET\r\n", "HELP\r\n", "VRFY alice\r\n", "EXPN list\r\n",
            "MAIL FROM:<sender@client.example>\r\n", "MAIL FROM:<sender@client.example> SIZE=100 BODY=8BITMIME RET=HDRS ENVID=x\r\n", "MAIL FROM:<> SMTPUTF8\r\n", "MAIL FROM:<alice@hermod.test>\r\n",
            "RCPT TO:<alice@hermod.test>\r\n", "RCPT TO:<\"a b\"@hermod.test> NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;a@b\r\n", "RCPT TO:<Postmaster>\r\n", "RCPT TO:<bob@elsewhere.example>\r\n",
            "DATA\r\nFrom: Alice <alice@hermod.test>\r\nTo: bob@hermod.test\r\nDate: Tue, 29 Dec 2026 10:00:00 +0000 (x)\r\nMessage-ID: <1@hermod.test>\r\nSubject: x\r\n\r\ntext\r\n..\r\n.\r\n",
            "BDAT 14\r\nSubject: a\r\n\r\n", "BDAT 6 LAST\r\ntext\r\n", "BDAT 0 LAST\r\n", "BDAT 5000 LAST\r\n", "BDAT -1\r\n",
            "AUTH PLAIN AGFsaWNlAHNlY3JldA==\r\n", "AUTH PLAIN\r\nAGFsaWNlAHdyb25n\r\n", "AUTH LOGIN\r\nYWxpY2U=\r\nc2VjcmV0\r\n", "AUTH SCRAM-SHA-256 biwsbj1hbGljZSxyPWFiYw==\r\nYz1iaXdzLHI9YWJj\r\n", "AUTH LOGIN\r\n*\r\n"
        ];

        private static readonly String[] DialogueFragments = [
            "<", ">", "@", ":", ";", ",", "=", "+", "\"", "\\", "[", "]", " ", "\t", "\r\n", "\r", "\n", "\0", ".", "\r\n.\r\n", "-1", "0", "9", "\u00C3\u00A4", "\u00FF", "*", "LAST", "SIZE=", "xn--", "FROM:", "TO:", "(", ")", "aaaaaaaaaaaaaaaaaaaa"
        ];

        private static String FuzzedDialogue(Int32 Seed)
        {

            var random = new Random(Seed);
            var text   = new StringBuilder("EHLO client.example\r\n");

            // Mostly in the order that gets a message through.
            for (var lines = random.Next(3, 14); lines > 0; lines--)
                text.Append(Dialogue[random.Next(Dialogue.Length)]);

            for (var changes = random.Next(0, 7); changes > 0; changes--)
            {

                var at = random.Next(text.Length);

                switch (random.Next(5))
                {
                    case 0:  text.Insert(at, DialogueFragments[random.Next(DialogueFragments.Length)]);                                     break;
                    case 1:  text.Insert(at, Dialogue[random.Next(Dialogue.Length)]);                                                       break;
                    case 2:  text.Remove(at, Math.Min(text.Length - at, random.Next(1, 8)));                                                break;
                    case 3:  text.Insert(at, new StringBuilder().Insert(0, DialogueFragments[random.Next(DialogueFragments.Length)], random.Next(2, 700)).ToString()); break;
                    default: text[at] = (Char) random.Next(256);                                                                            break;
                }

            }

            return text.ToString();

        }

        /// <summary>
        /// The end of every dialogue: what completes a chunk that still waits for octets, the text
        /// of a message, and an exchange of AUTH - and then a QUIT, with nothing after it: octets
        /// a server has not read when it closes reset the connection, and its last replies go too.
        /// </summary>
        private static readonly String EndOfDialogue
            = "\r\n" + new String('x', 12_000) + "\r\n.\r\n*\r\nQUIT\r\n";

        private static async Task Converse(Wire Wire, Int32 Seed, SessionErrors Errors)
        {

            var dialogue = FuzzedDialogue(Seed);
            var codes    = new List<Int32>();

            try
            {

                await Wire.SendAsync(Encoding.Latin1.GetBytes(dialogue + EndOfDialogue));

                // Wire reads the three digits of every reply, and throws where there are none.
                while (await Wire.TryReplyAsync(TimeSpan.FromSeconds(60)) is { } reply)
                {

                    codes.Add(reply.Code);

                    if (reply.Code is < 200 or > 559 || reply.Text.Any(character => character is < ' ' and not '\t' or '\u007F'))
                        Assert.Fail($"seed {Seed}: the reply {reply.Code} {System.Text.Json.JsonSerializer.Serialize(reply.Text)}");

                    if (reply.Code is 221 or 421)
                        break;

                }

            }
            catch (Exception e) when (e is not AssertionException)
            {
                Assert.Fail($"seed {Seed}: {e.GetType().Name}: {e.Message} after {String.Join(' ', codes)}{Environment.NewLine}{String.Join(Environment.NewLine, Errors.Last)}{Environment.NewLine}{System.Text.Json.JsonSerializer.Serialize(dialogue)}");
            }

            if (codes.Count == 0 || codes[^1] is not (221 or 421) || !Errors.Errors.IsEmpty)
                Assert.Fail($"seed {Seed}: {String.Join(' ', codes)}; {String.Join("; ", Errors.Errors)}{Environment.NewLine}{String.Join(Environment.NewLine, Errors.Last)}{Environment.NewLine}{System.Text.Json.JsonSerializer.Serialize(dialogue)}");

        }

        private static readonly RateLimitConfig NoLimits = new () { AuthFailDelayMs = 0, MaxInvalidCommands = 1000 };

        #endregion


        [Test]
        public async Task A_reply_does_not_repeat_control_characters()
        {

            await using var server = new Server();
            using var wire         = await server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"), Is.EqualTo(250));

            await wire.SendAsync("MAIL FROM:<sender@client.example> BO\0D\u001B[2JY=8BITMIME\r\n");
            var (code, text) = await wire.ReplyAsync();

            Assert.That(code, Is.EqualTo(501));
            Assert.That(text, Does.Contain("BO?D?[2JY").And.Not.Contain('\0').And.Not.Contain('\u001B'));

        }


        [Test]
        public async Task Changed_dialogues_are_answered_to_their_end()
        {

            var errors             = new SessionErrors();
            await using var server = new Server(MaxMessageSize: 4096, RateLimits: NoLimits, UserStore: new Passwords(("alice", "secret")), Logger: errors);

            for (var seed = 0; seed < FuzzedSessions; seed++)
            {
                using var wire = await server.ConnectAsync();
                await Converse(wire, seed, errors);
            }

            // And it still is a server.
            using var last = await server.ConnectAsync();
            await OpenTransaction(last);

        }


        [Test]
        public async Task Changed_dialogues_of_who_signed_in_are_answered_to_their_end()
        {

            var errors             = new SessionErrors();
            await using var server = new Server(MaxMessageSize:  4096,
                                                RateLimits:      NoLimits,
                                                Configure:       SubmissionOnly,
                                                UserStore:       new Passwords(("alice", "secret")),
                                                WithQueue:       true,
                                                Logger:          errors);

            for (var seed = 0; seed < FuzzedSessions; seed++)
            {

                Wire wire;

                try
                {
                    (wire, _) = await SecureAsync(server, server.SubmissionPort);
                }
                catch (Exception e)
                {
                    throw new InvalidOperationException($"no session for seed {seed}: {String.Join("; ", errors.Last)}", e);
                }

                using (wire)
                {
                    Assert.That(await wire.CommandAsync("AUTH PLAIN " + Plain("", "alice", "secret")), Is.EqualTo(235));
                    await Converse(wire, seed, errors);
                }

            }

        }

    }

}
