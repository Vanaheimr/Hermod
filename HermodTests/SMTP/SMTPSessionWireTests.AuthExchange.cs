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
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The AUTH exchange in its details (RFC 4954 §4, §6): how long a response may be - RFC 4616
    /// §2 has PLAIN take 255 octets of authzid, authcid and passwd each -, the base64 it is
    /// written in, the end of an exchange that got a line too long, a PLAIN message of more than
    /// three parts, the first challenge of LOGIN, an empty response to the empty challenge, a
    /// response the line reader refuses, and a user store that cannot be asked.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        private static readonly String LongIdentity  = new String('u', 255 - "@hermod.test".Length) + "@hermod.test";
        private static readonly String LongPassword  = String.Concat(Enumerable.Range(0, 255).Select(i => (Char) ('a' + i % 26)));

        /// <summary>
        /// A user store whose database cannot be reached.
        /// </summary>
        private sealed class Unreachable : IUserStore
        {

            private static Exception Down
                => new IOException("The user database cannot be reached.");

            public Task<UserCredentials?> GetUserAsync(String username, CancellationToken ct = default)
                => Task.FromException<UserCredentials?>(Down);

            public Task<UserCredentials?> GetUserByCertificateAsync(X509Certificate2 cert, CancellationToken ct = default)
                => Task.FromException<UserCredentials?>(Down);

            public Task<Boolean> ValidatePasswordAsync(String username, String password, CancellationToken ct = default)
                => Task.FromException<Boolean>(Down);

        }

        /// <summary>
        /// EHLO, STARTTLS, EHLO: ready for AUTH.
        /// </summary>
        private static async Task<Wire> ReadyForAuth(Server Server)
        {

            var wire = await Server.ConnectAsync();

            Assert.That(await wire.CommandAsync("EHLO client.example"), Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("STARTTLS"),            Is.EqualTo(220));
            await wire.StartTlsAsync();
            Assert.That(await wire.CommandAsync("EHLO client.example"), Is.EqualTo(250));

            return wire;

        }


        #region The length of a response (RFC 4954 §4, RFC 4616 §2)

        [Test]
        public async Task The_longest_PLAIN_initial_response_signs_in()
        {

            await using var server = new Server(Configure: WithServerCertificate, UserStore: new Passwords((LongIdentity, LongPassword)));
            using var wire         = await ReadyForAuth(server);

            var response = Base64($"{LongIdentity}\0{LongIdentity}\0{LongPassword}");
            Assert.That(response, Has.Length.EqualTo(1024));

            Assert.That(await wire.CommandAsync("AUTH PLAIN " + response), Is.EqualTo(235));

        }


        [Test]
        public async Task The_longest_PLAIN_response_after_the_challenge_signs_in()
        {

            await using var server = new Server(Configure: WithServerCertificate, UserStore: new Passwords((LongIdentity, LongPassword)));
            using var wire         = await ReadyForAuth(server);

            Assert.That(await wire.CommandAsync("AUTH PLAIN"),                                                    Is.EqualTo(334));
            Assert.That(await wire.CommandAsync(Base64($"{LongIdentity}\0{LongIdentity}\0{LongPassword}")),       Is.EqualTo(235));

        }


        [Test]
        public async Task A_command_line_is_still_held_to_its_own_limit()
        {

            await using var server = new Server(Configure: WithServerCertificate);
            using var wire         = await ReadyForAuth(server);

            // Longer than the 2048 octets of a command line, shorter than an AUTH line may be.
            await wire.SendAsync("NOOP " + new String('x', 4000) + "\r\n");
            var reply = await wire.ReplyAsync();

            // A syntax error (RFC 3463 §3.6: X.5.2), not a failed authentication exchange
            // (RFC 4954 §6: X.5.6) - no exchange was under way.
            Assert.That(reply.Code, Is.EqualTo(500));
            Assert.That(reply.Text, Does.StartWith("5.5.2 "));
            Assert.That(await wire.CommandAsync("NOOP"), Is.EqualTo(250));

        }


        [Test]
        public async Task A_line_too_long_in_the_exchange_ends_it()
        {

            await using var server = new Server(Configure: WithServerCertificate);
            using var wire         = await ReadyForAuth(server);

            Assert.That(await wire.CommandAsync("AUTH PLAIN"), Is.EqualTo(334));

            await wire.SendAsync(new String('A', 20_000) + "\r\n");
            var reply = await wire.ReplyAsync();

            Assert.That(reply.Code, Is.EqualTo(500));
            Assert.That(reply.Text, Does.StartWith("5.5.6 "));

            // The AUTH command failed: NOOP is a command, not a response read as base64.
            Assert.That(await wire.CommandAsync("NOOP"),                                         Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("AUTH PLAIN " + Base64("\0nobody\0nothing")),    Is.EqualTo(535), "and AUTH may be tried again");

        }

        #endregion


        #region Base64 and nothing else (RFC 4954 §4)

        public static IEnumerable<TestCaseData> ResponsesThatAreNoBase64()
        {

            var response = Base64("\0nobody\0nothing");

            TestCaseData Case(String Name, params String[] Lines)
                => new TestCaseData((Object) Lines).SetName($"Not base64 is 501 5.5.2: {Name}");

            yield return Case("a space inside the initial response",  "AUTH PLAIN " + response.Insert(4, " "));
            yield return Case("a space inside the response",          "AUTH PLAIN", response.Insert(4, " "));
            yield return Case("a tab inside the response",            "AUTH PLAIN", response.Insert(4, "\t"));
            yield return Case("a space after the response",           "AUTH PLAIN", response + " ");
            yield return Case("a space inside the LOGIN user name",   "AUTH LOGIN", Base64("nobody").Insert(4, " "));
            yield return Case("a pad character inside the response",  "AUTH PLAIN", response.Insert(4, "="));
            yield return Case("the response without its padding",     "AUTH PLAIN", Base64("\0nobody\0nothings").TrimEnd('='));

        }


        [TestCaseSource(nameof(ResponsesThatAreNoBase64))]
        public async Task A_response_that_is_no_base64_is_refused(String[] Lines)
        {

            await using var server = new Server(Configure: WithServerCertificate);
            using var wire         = await ReadyForAuth(server);

            foreach (var line in Lines[..^1])
                Assert.That(await wire.CommandAsync(line), Is.EqualTo(334), $"\"{line}\" continues the exchange");

            await wire.SendAsync(Lines[^1] + "\r\n");
            var reply = await wire.ReplyAsync();

            Assert.That(reply.Code, Is.EqualTo(501));
            Assert.That(reply.Text, Does.StartWith("5.5.2 "), $"reply text was \"{reply.Text}\"");
            Assert.That(await wire.CommandAsync("NOOP"), Is.EqualTo(250));

        }


        [Test]
        public async Task Base64_as_it_should_be_signs_in()
        {

            await using var server = new Server(Configure: WithServerCertificate, UserStore: new Passwords(("alice", "secret")));
            using var wire         = await ReadyForAuth(server);

            Assert.That(await wire.CommandAsync("AUTH PLAIN"),                   Is.EqualTo(334));
            Assert.That(await wire.CommandAsync(Base64("\0alice\0secret")),      Is.EqualTo(235));

        }

        #endregion


        #region Three parts, two NULs (RFC 4616 §2, S-73)

        [TestCase("\0",          TestName = "A PLAIN message with a third NUL is refused: the password and a NUL")]
        [TestCase("\0tail",      TestName = "A PLAIN message with a third NUL is refused: the password, a NUL and more")]
        [TestCase("\0alice\0x",  TestName = "A PLAIN message with a third NUL is refused: the password, then a second message")]
        [Test(Description = "RFC 4616 §2: message = [authzid] UTF8NUL authcid UTF8NUL passwd, passwd = 1*SAFE, SAFE is \"any UTF-8 encoded Unicode character except NUL\", and \"the NUL (U+0000) character MUST NOT appear in authzid, authcid, or passwd productions\". The finding S-73 of SMTPConformanceTests")]
        public async Task A_PLAIN_message_with_a_third_NUL_is_refused(String After)
        {

            await using var server = new Server(Configure: WithServerCertificate, UserStore: new Passwords(("alice", "secret")));
            using var wire         = await ReadyForAuth(server);

            Assert.That(await wire.CommandAsync("AUTH PLAIN " + Base64("\0alice\0secret" + After)),  Is.EqualTo(535));
            Assert.That(await wire.CommandAsync("AUTH PLAIN " + Base64("\0alice\0secret")),          Is.EqualTo(235), "the same password without the NUL");

        }


        [Test(Description = "RFC 4616 §2: passwd = 1*SAFE - a space, \":\", \",\", \"=\" and an \"ä\" are all of them the password")]
        public async Task A_password_of_any_characters_but_NUL_signs_in()
        {

            await using var server = new Server(Configure: WithServerCertificate, UserStore: new Passwords(("dora", "päss w:rd,=")));
            using var wire         = await ReadyForAuth(server);

            Assert.That(await wire.CommandAsync("AUTH PLAIN " + Base64("dora\0dora\0päss w:rd,=")),  Is.EqualTo(235));

        }

        #endregion


        #region The first challenge (draft-murchison-sasl-login §2.2, RFC 4422 §3, S-74)

        private static String Unbase64(String Text)
            => Encoding.UTF8.GetString(Convert.FromBase64String(Text));


        [Test(Description = "draft-murchison-sasl-login §2.2: \"The server issues the string \"User Name\" in challenge\" - or \"Username:\", which \"at least one widely deployed client\" requires -, then \"Password\"; RFC 4954 §4: the 334 carries \"the [BASE64] encoded string supplied by the SASL mechanism\". The finding S-74 of SMTPConformanceTests")]
        public async Task AUTH_LOGIN_asks_for_the_user_name_then_for_the_password()
        {

            await using var server = new Server(Configure: WithServerCertificate, UserStore: new Passwords(("alice", "secret")));
            using var wire         = await ReadyForAuth(server);

            await wire.SendAsync("AUTH LOGIN\r\n");
            var userName = await wire.ReplyAsync();

            Assert.That(userName.Code,            Is.EqualTo(334));
            Assert.That(Unbase64(userName.Text),  Is.EqualTo("Username:"), $"challenge was \"{userName.Text}\"");

            await wire.SendAsync(Base64("alice") + "\r\n");
            var password = await wire.ReplyAsync();

            Assert.That(password.Code,            Is.EqualTo(334));
            Assert.That(Unbase64(password.Text),  Is.EqualTo("Password:"), $"challenge was \"{password.Text}\"");

            Assert.That(await wire.CommandAsync(Base64("secret")),  Is.EqualTo(235));

        }


        [TestCase("PLAIN",          TestName = "A mechanism in which the client begins gets an empty challenge: PLAIN")]
        [TestCase("SCRAM-SHA-256",  TestName = "A mechanism in which the client begins gets an empty challenge: SCRAM-SHA-256")]
        [Test(Description = "RFC 4422 §3: \"Where the mechanism specifies that the first data sent in the exchange is from the client to the server and this field is unavailable or unused, the client request is followed by an empty challenge\"; RFC 4954 §4: \"the complete response line is \"334 \"\"")]
        public async Task A_mechanism_in_which_the_client_begins_gets_an_empty_challenge(String Mechanism)
        {

            await using var server = new Server(Configure: WithServerCertificate, UserStore: new Passwords(("alice", "secret")));
            using var wire         = await ReadyForAuth(server);

            await wire.SendAsync($"AUTH {Mechanism}\r\n");
            var challenge = await wire.ReplyAsync();

            Assert.That(challenge.Code,  Is.EqualTo(334));
            Assert.That(challenge.Text,  Is.Empty, $"challenge was \"{challenge.Text}\"");

        }


        [Test(Description = "An initial response with AUTH LOGIN is the user name, as deployed servers take it: the next challenge asks for the password")]
        public async Task A_LOGIN_initial_response_is_the_user_name()
        {

            await using var server = new Server(Configure: WithServerCertificate, UserStore: new Passwords(("alice", "secret")));
            using var wire         = await ReadyForAuth(server);

            await wire.SendAsync("AUTH LOGIN " + Base64("alice") + "\r\n");
            var password = await wire.ReplyAsync();

            Assert.That(password.Code,            Is.EqualTo(334));
            Assert.That(Unbase64(password.Text),  Is.EqualTo("Password:"), $"challenge was \"{password.Text}\"");

            Assert.That(await wire.CommandAsync(Base64("secret")),  Is.EqualTo(235));

        }


        [Test(Description = "draft-murchison-sasl-login §2.2: the response to the first challenge \"is recorded as the authorization identity\" - an empty one too, which names no account")]
        public async Task An_empty_LOGIN_user_name_names_no_account()
        {

            await using var server = new Server(Configure: WithServerCertificate, UserStore: new Passwords(("alice", "secret")));
            using var wire         = await ReadyForAuth(server);

            Assert.That(await wire.CommandAsync("AUTH LOGIN"),      Is.EqualTo(334));

            await wire.SendAsync("\r\n");
            var password = await wire.ReplyAsync();

            Assert.That(password.Code,            Is.EqualTo(334));
            Assert.That(Unbase64(password.Text),  Is.EqualTo("Password:"), $"challenge was \"{password.Text}\"");

            Assert.That(await wire.CommandAsync(Base64("secret")),  Is.EqualTo(535));

        }

        #endregion


        #region An empty response to the empty challenge (RFC 4422 §3, S-75)

        [TestCase("PLAIN",          TestName = "An empty response to the empty challenge ends the exchange: PLAIN")]
        [TestCase("SCRAM-SHA-256",  TestName = "An empty response to the empty challenge ends the exchange: SCRAM-SHA-256")]
        [Test(Description = "RFC 4422 §3: a request, \"one or more pairs of challenges from the server and responses from the client, followed by a message from the server indicating the outcome\"; RFC 4616 §2: \"The mechanism consists of a single message\", never empty; RFC 5802 §7: client-first-message = gs2-header client-first-message-bare, never empty either. The finding S-75 of SMTPConformanceTests")]
        public async Task An_empty_response_to_the_empty_challenge_ends_the_exchange(String Mechanism)
        {

            await using var server = new Server(Configure: WithServerCertificate, UserStore: new Passwords(("alice", "secret")));
            using var wire         = await ReadyForAuth(server);

            await wire.SendAsync($"AUTH {Mechanism}\r\n");
            var challenge = await wire.ReplyAsync();

            Assert.That(challenge.Code,  Is.EqualTo(334));
            Assert.That(challenge.Text,  Is.Empty, $"challenge was \"{challenge.Text}\"");

            await wire.SendAsync("\r\n");
            var reply = await wire.ReplyAsync();

            Assert.That(reply.Code,  Is.EqualTo(535));
            Assert.That(reply.Text,  Does.StartWith("5.7.8 "), $"reply text was \"{reply.Text}\"");

            // The exchange is over: what follows is a command, and AUTH may be tried again.
            Assert.That(await wire.CommandAsync("NOOP"),                Is.EqualTo(250));
            Assert.That(await wire.CommandAsync($"AUTH {Mechanism}"),  Is.EqualTo(334));

        }


        [TestCase("PLAIN",          TestName = "An empty initial response ends the exchange: PLAIN")]
        [TestCase("SCRAM-SHA-256",  TestName = "An empty initial response ends the exchange: SCRAM-SHA-256")]
        [Test(Description = "RFC 4954 §4: an initial response of zero length is \"a single equals sign (\"=\")\" - the same empty message, answered with the outcome as well")]
        public async Task An_empty_initial_response_ends_the_exchange(String Mechanism)
        {

            await using var server = new Server(Configure: WithServerCertificate, UserStore: new Passwords(("alice", "secret")));
            using var wire         = await ReadyForAuth(server);

            Assert.That(await wire.CommandAsync($"AUTH {Mechanism} ="),  Is.EqualTo(535));
            Assert.That(await wire.CommandAsync("NOOP"),                  Is.EqualTo(250));

        }

        #endregion


        #region A response the line reader refuses (RFC 4954 §4, RFC 5321 §2.3.8, S-77)

        public static IEnumerable<TestCaseData> ResponsesTheLineReaderRefuses()
        {

            var response = Encoding.ASCII.GetBytes(Base64("\0nobody\0nothing"));

            TestCaseData Case(String Name, Byte Inserted)
            {
                Byte[] line = [ .. response[..8], Inserted, .. response[8..], .. "\r\n"u8.ToArray() ];
                return new TestCaseData((Object) line).SetName($"A response the line reader refuses ends the exchange: {Name}");
            }

            yield return Case("a bare LF",                   (Byte) '\n');
            yield return Case("a bare CR",                   (Byte) '\r');
            // 0xFF never occurs in UTF-8.
            yield return Case("an octet that is no UTF-8",   0xFF);

        }


        [TestCaseSource(nameof(ResponsesTheLineReaderRefuses))]
        [Description("RFC 4954 §4: \"If the server cannot [BASE64] decode any client response, it MUST reject the AUTH command with a 501 reply (and an enhanced status code of 5.5.2)\" - a bare CR or LF is no line end (RFC 5321 §2.3.8) but part of the response, and no more base64 than an octet that is no UTF-8. The finding S-77 of SMTPConformanceTests")]
        public async Task A_response_the_line_reader_refuses_ends_the_exchange(Byte[] Line)
        {

            await using var server = new Server(Configure: WithServerCertificate, UserStore: new Passwords(("alice", "secret")));
            using var wire         = await ReadyForAuth(server);

            Assert.That(await wire.CommandAsync("AUTH PLAIN"), Is.EqualTo(334));

            await wire.SendAsync(Line);
            var reply = await wire.ReplyAsync();

            Assert.That(reply.Code, Is.EqualTo(501));
            Assert.That(reply.Text, Does.StartWith("5.5.2 "), $"reply text was \"{reply.Text}\"");

            // The AUTH command is over: NOOP is a command, not a response read as base64, and
            // AUTH may be tried again.
            Assert.That(await wire.CommandAsync("NOOP"),                                     Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("AUTH PLAIN " + Base64("\0alice\0secret")),  Is.EqualTo(235));

        }


        [Test(Description = "No exchange is under way: a bare LF in the AUTH command line makes it an invalid command (RFC 5321 §2.3.8), and no exchange begins")]
        public async Task An_AUTH_command_with_a_bare_LF_begins_no_exchange()
        {

            await using var server = new Server(Configure: WithServerCertificate, UserStore: new Passwords(("alice", "secret")));
            using var wire         = await ReadyForAuth(server);

            await wire.SendAsync("AUTH PLAIN " + Base64("\0alice\0secret").Insert(8, "\n") + "\r\n");
            var reply = await wire.ReplyAsync();

            Assert.That(reply.Code, Is.EqualTo(500));
            Assert.That(reply.Text, Does.StartWith("5.5.2 "), $"reply text was \"{reply.Text}\"");
            Assert.That(await wire.CommandAsync("NOOP"), Is.EqualTo(250));

        }

        #endregion


        #region A user store that cannot be asked (RFC 4954 §6)

        public static IEnumerable<TestCaseData> AuthWithAnUnreachableStore()
        {

            TestCaseData Case(String Name, params String[] Lines)
                => new TestCaseData((Object) Lines).SetName($"A user store that is down is 454 4.7.0: {Name}");

            yield return Case("PLAIN",  "AUTH PLAIN " + Base64("\0alice\0secret"));
            yield return Case("LOGIN",  "AUTH LOGIN", Base64("alice"), Base64("secret"));
            yield return Case("SCRAM-SHA-256", "AUTH SCRAM-SHA-256 " + Base64("n,,n=alice,r=fyko+d2lbbFgONRv9qkxdawL"));

        }


        [TestCaseSource(nameof(AuthWithAnUnreachableStore))]
        public async Task A_user_store_that_is_down_is_a_temporary_failure(String[] Lines)
        {

            await using var server = new Server(Configure: WithServerCertificate, UserStore: new Unreachable());
            using var wire         = await ReadyForAuth(server);

            foreach (var line in Lines[..^1])
                Assert.That(await wire.CommandAsync(line), Is.EqualTo(334), $"\"{line}\" continues the exchange");

            await wire.SendAsync(Lines[^1] + "\r\n");
            var reply = await wire.ReplyAsync();

            Assert.That(reply.Code, Is.EqualTo(454));
            Assert.That(reply.Text, Does.StartWith("4.7.0 "), $"reply text was \"{reply.Text}\"");

            // The exchange is over; AUTH may be tried again.
            Assert.That(await wire.CommandAsync("NOOP"),        Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("AUTH PLAIN"),  Is.EqualTo(334));

        }

        #endregion

    }

}
