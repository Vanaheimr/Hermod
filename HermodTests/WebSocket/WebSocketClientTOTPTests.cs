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

using System.Net;
using System.Net.Sockets;
using System.Collections.Concurrent;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.TOTP;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

using TOTPGenerator = org.GraphDefined.Vanaheimr.Hermod.TOTPGenerator;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP.WebSockets
{

    /// <summary>
    /// A WebSocket client that is given a time-based one-time password sends
    /// it - the current one, at every attempt - and refuses to send one that
    /// would be weaker than it was configured to be.
    /// </summary>
    /// <remarks>
    /// The client kept its TOTPConfig and sent nothing of it: a connection
    /// configured with nothing but a one-time password went out without any
    /// credentials, and was answered 401. With a TOTP login, the token goes in
    /// "Authorization: TOTP", which is what the WebSocket server verifies;
    /// without one, in the "TOTP" request header, as the HTTP client sends it.
    /// </remarks>
    [TestFixture]
    public class WebSocketClientTOTPTests
    {

        #region Data

        private const String Secret = "abcdefghijklmnop";

        private static TOTPConfig Raw(TimeSpan? Validity = null)
            => new (Secret, Validity, TLSChannelBinding: false);

        private static TOTPConfig BoundToTLS
            => new (Secret, TLSChannelBinding: true);

        /// <summary>
        /// Reconnect attempts close together, so that a test does not wait on
        /// the default second.
        /// </summary>
        private static WebSocketClientReconnectPolicy Quickly
            => new (InitialDelay: TimeSpan.FromMilliseconds(200),
                    MaxDelay:     TimeSpan.FromMilliseconds(500));

        private WebSocketServer?  server;
        private WebSocketClient?  client;

        #endregion

        #region TearDown()

        [TearDown]
        public async Task TearDown()
        {

            if (client is not null)
                await client.DisposeAsync();

            if (server is not null)
            {
                await server.Shutdown(Wait: true);
                await server.DisposeAsync();
            }

            client  = null;
            server  = null;

        }

        #endregion

        #region (private static) AcceptedLogins(Server)

        // The Login of every connection the server accepts. Accepted comes
        // before the 101 goes out, so it is in here once Connect has its answer.
        private static ConcurrentQueue<String?> AcceptedLogins(AWebSocketServer Server)
        {

            var logins = new ConcurrentQueue<String?>();

            Server.OnWebSocketConnectionAccepted += (timestamp, webSocketServer, connection, sharedSubprotocols,
                                                     selectedSubprotocol, eventTrackingId, cancellationToken) => {
                logins.Enqueue(connection.Login);
                return Task.CompletedTask;
            };

            return logins;

        }

        #endregion

        #region (private static) Matches(Token, Validity)

        /// <summary>
        /// Whether the token is one a verifier takes now: the previous, the
        /// current or the next of the secret.
        /// </summary>
        private static Boolean Matches(String Token, TimeSpan? Validity = null)
        {

            var (previous, current, next, _, _) = TOTPGenerator.GenerateTOTPs(Secret, Validity);

            return Token == previous || Token == current || Token == next;

        }

        #endregion


        #region AClientWithATOTPLoginIsLetIn()

        /// <summary>
        /// Login and one-time password, and nothing else: the server that knows
        /// the login lets the client in under it.
        /// </summary>
        [Test]
        public async Task AClientWithATOTPLoginIsLetIn()
        {

            server = new WebSocketServer(HTTPPort: IPPort.Zero, AutoStart: true);
            server.ClientTOTPConfig["station"] = Raw();

            var logins = AcceptedLogins(server);

            client = new WebSocketClient(
                         URL.Parse($"ws://127.0.0.1:{server.IPPort}"),
                         TOTPConfig:  Raw(),
                         TOTPLogin:   "station"
                     );

            var (_, response) = await client.Connect();

            Assert.Multiple(() => {

                Assert.That(response.HTTPStatusCode.Code, Is.EqualTo(101),
                            "A client with a TOTP login and a TOTP configuration was not let in.");

                Assert.That(logins, Is.EqualTo(new String?[] { "station" }),
                            "The server did not take the client for the login it named.");

            });

        }

        #endregion

        #region AClientThatComesBackLaterIsLetInAgain()

        /// <summary>
        /// A reconnect long after the first connection sends a token of its own
        /// moment, not the one the client started with.
        /// </summary>
        /// <remarks>
        /// The server takes the previous, the current and the next token, so a
        /// token is good until the end of the period after its own: for at least
        /// one validity and at most two after it was made. The server is away
        /// for longer than two, so a client that sent its first token again
        /// would be answered 401 - which is final, and it would not come back
        /// at all. That the token is a new one is asked of the tokens sent, which
        /// no load changes.
        /// <para>
        /// The server that comes back is configured before it listens. Started
        /// first, it took the client in - trying every 200 to 500 ms all the
        /// while - before it knew the login, at 100 % CPU with four test processes
        /// at once: answered 401, the client did not come back.
        /// </para>
        /// </remarks>
        [Test]
        public async Task AClientThatComesBackLaterIsLetInAgain()
        {

            var validity = TimeSpan.FromSeconds(1);

            using var port = new ClosedPort();

            port.HandOver();

            server = new WebSocketServer(HTTPPort: port.Number, AutoStart: true);
            server.ClientTOTPConfig["station"] = Raw(validity);

            client = new WebSocketClient(
                         URL.Parse($"ws://127.0.0.1:{port}"),
                         TOTPConfig:  Raw(validity),
                         TOTPLogin:   "station"
                     ) {
                         ReconnectPolicy = Quickly
                     };

            // The token of every attempt, and what it was answered. An attempt
            // that got no connection has no request, and the client answers it
            // 400 itself.
            var attempts = new ConcurrentQueue<(String? Token, String Answer)>();

            client.ResponseLogDelegate += (timestamp, webSocketClient, request, response) => {
                attempts.Enqueue(((request?.Authorization as HTTPTOTPAuthentication)?.TOTP,
                                  request is null ? "no connection" : response.HTTPStatusCode.Code.ToString()));
                return Task.CompletedTask;
            };

            var (_, first) = await client.Connect();

            Assert.That(first.HTTPStatusCode.Code, Is.EqualTo(101),
                        "The client was not let in to begin with.");

            await server.Shutdown("Back in a few seconds.", Wait: true);
            await server.DisposeAsync();

            port.TakeBack();

            // Longer than the two validities the first token could be taken for.
            await Task.Delay(validity * 2 + TimeSpan.FromSeconds(1));

            port.HandOver();

            // Configured before it listens: the client is trying all the while,
            // and a server that took it in before it knew the login answered
            // 401 - final - and an acceptance before anybody counted was lost.
            var back   = new WebSocketServer(HTTPPort: port.Number, AutoStart: false);
            back.ClientTOTPConfig["station"] = Raw(validity);

            var logins = AcceptedLogins(back);

            server     = back;

            await back.Start();

            var giveUp = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(10);

            while (DateTimeOffset.UtcNow < giveUp && logins.IsEmpty)
                await Task.Delay(50);

            var sent   = attempts.ToArray();
            var later  = sent.Skip(1).ToArray();

            Assert.Multiple(() => {

                Assert.That(sent.First().Token, Is.Not.Null,
                            "The first attempt carried no TOTP.");

                Assert.That(later.Select(attempt => attempt.Token), Has.None.EqualTo(sent.First().Token),
                            "The client came back with the token it started with.");

                Assert.That(logins, Is.EqualTo(new String?[] { "station" }),
                            $"The client did not come back. The attempts after the first were answered: {(later.Length > 0 ? String.Join(", ", later.Select(attempt => attempt.Answer)) : "none")}.");

            });

        }

        #endregion

        #region AClientWithoutATOTPLoginSendsTheTOTPHeader()

        /// <summary>
        /// A one-time password without a login goes in the "TOTP" request
        /// header, as the HTTP client sends it: for a server that knows who is
        /// calling by other means - the path, a client certificate.
        /// </summary>
        [Test]
        public async Task AClientWithoutATOTPLoginSendsTheTOTPHeader()
        {

            server = new WebSocketServer(HTTPPort: IPPort.Zero, RequireAuthentication: false, AutoStart: true);

            HTTPRequest? sent = null;

            client = new WebSocketClient(
                         URL.Parse($"ws://127.0.0.1:{server.IPPort}"),
                         TOTPConfig: Raw()
                     );

            client.RequestLogDelegate += (timestamp, webSocketClient, request) => {
                sent = request;
                return Task.CompletedTask;
            };

            var (_, response) = await client.Connect();

            Assert.Multiple(() => {

                Assert.That(response.HTTPStatusCode.Code, Is.EqualTo(101));

                Assert.That(sent?.TOTP, Is.Not.Null,
                            "The upgrade request carried no TOTP header.");

                Assert.That(sent?.TOTP?.Type, Is.EqualTo(TOTPHTTPHeaderType.RAW));

                Assert.That(Matches(sent?.TOTP?.Value ?? ""), Is.True,
                            "The TOTP header did not carry a current token of the secret.");

                Assert.That(sent?.Authorization, Is.Null,
                            "Without a TOTP login, nothing should have gone into the Authorization header.");

            });

        }

        #endregion


        #region ATOTPBoundToTLSIsRefusedBeforeAnythingIsSent()

        /// <summary>
        /// Asked to bind the token to the TLS session, the client cannot: its TLS
        /// exports no keying material. It sends nothing rather than a token that
        /// is weaker than it was configured to be - neither under a login nor in
        /// the TOTP header.
        /// </summary>
        [Test]
        public async Task ATOTPBoundToTLSIsRefusedBeforeAnythingIsSent([Values] Boolean WithALogin)
        {

            using var listener = new TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();

            var port      = IPPort.Parse(((IPEndPoint) listener.LocalEndpoint).Port);
            var accepted  = listener.AcceptTcpClientAsync();

            client = new WebSocketClient(
                         URL.Parse($"ws://127.0.0.1:{port}"),
                         TOTPConfig:  BoundToTLS,
                         TOTPLogin:   WithALogin ? "station" : null
                     );

            var refused = await Assert.ThrowsAsync<InvalidOperationException>(async () => await client.Connect(),
                                                                         "A client asked to bind its TOTP to TLS connected anyway.");

            await Task.Delay(200);

            Assert.Multiple(() => {

                Assert.That(refused?.Message, Does.Contain("TLS channel binding"),
                            "The refusal does not say what was asked for.");

                // The client may have been going to open its WebSocket over
                // HTTP/3, where there is no SslStream to blame.
                Assert.That(refused?.Message, Does.Contain("HTTP/1.1 and HTTP/2").And.Contain("HTTP/3"),
                            "The refusal speaks of one TLS only, and the client has two.");

                Assert.That(accepted.IsCompleted, Is.False,
                            "The client opened a connection before refusing.");

            });

        }

        #endregion

        #region ATOTPLoginWithoutATOTPConfigIsRefused()

        /// <summary>
        /// A login with nothing to make a password from: not sent as though it
        /// were a client without credentials.
        /// </summary>
        [Test]
        public async Task ATOTPLoginWithoutATOTPConfigIsRefused()
        {

            client = new WebSocketClient(
                         URL.Parse("ws://127.0.0.1:9"),
                         TOTPLogin: "station"
                     );

            var refused = await Assert.ThrowsAsync<InvalidOperationException>(async () => await client.Connect());

            Assert.That(refused?.Message, Does.Contain("TOTP login"));

        }

        #endregion

        #region ATOTPLoginThatIsNoneIsRefused(TOTPLogin)

        /// <summary>
        /// An empty login, and one with a character in it that only some
        /// languages trim (U+0085, U+FEFF): refused before anything is sent,
        /// and not sent without that character.
        /// </summary>
        [Test]
        public async Task ATOTPLoginThatIsNoneIsRefused([Values("  ", "station\u0085", "\uFEFFstation")] String TOTPLogin)
        {

            client = new WebSocketClient(
                         URL.Parse("ws://127.0.0.1:9"),
                         TOTPConfig:  new TOTPConfig("secure!Charging!"),
                         TOTPLogin:   TOTPLogin
                     );

            var refused = await Assert.ThrowsAsync<InvalidOperationException>(async () => await client.Connect());

            Assert.That(refused?.Message, Does.Contain("TOTP login"));

        }

        #endregion

        #region ATOTPLoginBesideAnotherAuthenticationIsRefused()

        /// <summary>
        /// An upgrade request has one Authorization header. Two ways to fill it
        /// is a configuration that does not say which one it means.
        /// </summary>
        [Test]
        public async Task ATOTPLoginBesideAnotherAuthenticationIsRefused()
        {

            client = new WebSocketClient(
                         URL.Parse("ws://127.0.0.1:9"),
                         HTTPAuthentication:  HTTPBasicAuthentication.Create("station", "a-password"),
                         TOTPConfig:          Raw(),
                         TOTPLogin:           "station"
                     );

            var refused = await Assert.ThrowsAsync<InvalidOperationException>(async () => await client.Connect());

            Assert.That(refused?.Message, Does.Contain("Authorization"));

        }

        #endregion


        #region AOneTimePasswordAsABasicPasswordIsLetIn()

        /// <summary>
        /// A client that knows nothing but HTTP Basic Authentication, with a
        /// one-time password of its login in the place of the password: let
        /// in under its login - with the previous, the current and the next
        /// one, and with none further.
        /// </summary>
        [Test]
        public async Task AOneTimePasswordAsABasicPasswordIsLetIn()
        {

            server = new WebSocketServer(HTTPPort: IPPort.Zero, AutoStart: true);
            var validity = TimeSpan.FromSeconds(30);

            server.ClientTOTPConfig["station"] = Raw(validity);

            var logins = AcceptedLogins(server);

            async Task<HTTPResponse> ComesWith(String Login, String Password)
            {

                await using var basicClient = new WebSocketClient(
                                                  URL.Parse($"ws://127.0.0.1:{server.IPPort}"),
                                                  HTTPAuthentication: HTTPBasicAuthentication.Create(Login, Password)
                                              );

                var (_, response) = await basicClient.Connect();

                return response;

            }

            // Of the middle of a slot, so that none of the three is left behind
            // by the time the server looks at it.
            while (true)
            {
                var (_, _, _, remaining, _) = TOTPGenerator.GenerateTOTPs(Secret, validity);
                if (remaining > TimeSpan.FromSeconds(5))
                    break;
                await Task.Delay(500);
            }

            var now             = Timestamp.Now;
            var (previous, current, next, _, _) = TOTPGenerator.GenerateTOTPs(Secret, validity, TOTPTimestamp: now);
            var twoSlotsAgo     = TOTPGenerator.GenerateTOTPs(Secret, validity, TOTPTimestamp: now - 2 * validity).Current;
            var inTwoSlots      = TOTPGenerator.GenerateTOTPs(Secret, validity, TOTPTimestamp: now + 2 * validity).Current;

            var withCurrent     = await ComesWith("station", current);
            var withPrevious    = await ComesWith("station", previous);
            var withNext        = await ComesWith("station", next);
            var tooOld          = await ComesWith("station", twoSlotsAgo);
            var tooEarly        = await ComesWith("station", inTwoSlots);
            var wrong           = await ComesWith("station", "not-a-one-time-password");
            var somebodyElse    = await ComesWith("another", current);

            Assert.Multiple(() => {

                Assert.That(withCurrent. HTTPStatusCode.Code, Is.EqualTo(101), "The current one-time password as a Basic password was not let in.");
                Assert.That(withPrevious.HTTPStatusCode.Code, Is.EqualTo(101), "The previous one-time password as a Basic password was not let in.");
                Assert.That(withNext.    HTTPStatusCode.Code, Is.EqualTo(101), "The next one-time password as a Basic password was not let in.");

                Assert.That(tooOld.      HTTPStatusCode.Code, Is.EqualTo(401), "A one-time password of two slots ago was let in.");
                Assert.That(tooEarly.    HTTPStatusCode.Code, Is.EqualTo(401), "A one-time password of two slots ahead was let in.");
                Assert.That(wrong.       HTTPStatusCode.Code, Is.EqualTo(401), "A wrong password was let in.");
                Assert.That(somebodyElse.HTTPStatusCode.Code, Is.EqualTo(401), "A login the server does not know was let in.");

                Assert.That(logins, Is.EqualTo(new String?[] { "station", "station", "station" }),
                            "The server did not take the client for the login it named.");

                // A client that knows nothing but Basic is told that it may come with it.
                Assert.That(wrong.WWWAuthenticate?.Challenges.Select(one => one.Method), Is.EqualTo(new[] { "Basic", "TOTP" }),
                            "The refusal does not name Basic beside TOTP.");

            });

        }

        #endregion

        #region ABasicPasswordIsNeverAOneTimePasswordBoundToTLS()

        /// <summary>
        /// HTTP Basic Authentication cannot say that its password is bound
        /// to the TLS session: a login whose configuration asks for the
        /// binding is not let in by a raw one-time password this way either,
        /// and is not told that it might.
        /// </summary>
        [Test]
        public async Task ABasicPasswordIsNeverAOneTimePasswordBoundToTLS()
        {

            server = new WebSocketServer(HTTPPort: IPPort.Zero, AutoStart: true);
            server.ClientTOTPConfig["station"] = BoundToTLS;

            client = new WebSocketClient(
                         URL.Parse($"ws://127.0.0.1:{server.IPPort}"),
                         HTTPAuthentication: HTTPBasicAuthentication.Create("station", TOTPGenerator.GenerateTOTPs(Secret).Current)
                     );

            var (_, response) = await client.Connect();

            Assert.Multiple(() => {

                Assert.That(response.HTTPStatusCode.Code, Is.EqualTo(401),
                            "A raw one-time password as a Basic password let in a login that asks for the binding.");

                Assert.That(response.WWWAuthenticate?.Challenges.Select(one => one.Method), Is.EqualTo(new[] { "TOTP" }),
                            "The refusal names Basic, which this server takes from nobody.");

            });

        }

        #endregion

        #region ALoginWithAPasswordAndAOneTimePasswordIsLetInByEither()

        /// <summary>
        /// A login in transition has both: its password still lets it in,
        /// and so does its one-time password in the place of it.
        /// </summary>
        [Test]
        public async Task ALoginWithAPasswordAndAOneTimePasswordIsLetInByEither()
        {

            server = new WebSocketServer(HTTPPort: IPPort.Zero, AutoStart: true);
            server.AddOrUpdateHTTPBasicAuth("station", "a-password-of-some-length");
            server.ClientTOTPConfig["station"] = Raw();

            await using var withPassword = new WebSocketClient(
                                               URL.Parse($"ws://127.0.0.1:{server.IPPort}"),
                                               HTTPAuthentication: HTTPBasicAuthentication.Create("station", "a-password-of-some-length")
                                           );

            await using var withTOTP     = new WebSocketClient(
                                               URL.Parse($"ws://127.0.0.1:{server.IPPort}"),
                                               HTTPAuthentication: HTTPBasicAuthentication.Create("station", TOTPGenerator.GenerateTOTPs(Secret).Current)
                                           );

            var (_, byPassword) = await withPassword.Connect();
            var (_, byTOTP)     = await withTOTP.    Connect();

            Assert.Multiple(() => {
                Assert.That(byPassword.HTTPStatusCode.Code, Is.EqualTo(101), "The password of the login no longer lets it in.");
                Assert.That(byTOTP.    HTTPStatusCode.Code, Is.EqualTo(101), "The one-time password of the login as its Basic password was not let in.");
            });

        }

        #endregion


        #region AnHTTPClientRefusesATOTPBoundToTLS()

        /// <summary>
        /// The HTTP client the same: it used to compute the token without
        /// keying material and send it labelled as bound to the TLS session.
        /// </summary>
        [Test]
        public async Task AnHTTPClientRefusesATOTPBoundToTLS()
        {

            using var listener = new TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();

            var port      = IPPort.Parse(((IPEndPoint) listener.LocalEndpoint).Port);
            var accepted  = listener.AcceptTcpClientAsync();

            using var httpClient = new HTTPClient(URL.Parse($"http://127.0.0.1:{port}")) {
                                       TOTPConfig = BoundToTLS
                                   };

            var response = await httpClient.GET(HTTPPath.Root, RequestTimeout: TimeSpan.FromSeconds(5));

            await Task.Delay(200);

            Assert.Multiple(() => {

                Assert.That(response.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.ClientError));

                Assert.That(response.HTTPBodyAsUTF8String, Does.Contain("TLS channel binding"),
                            "The refusal does not say what was asked for.");

                Assert.That(accepted.IsCompleted, Is.False,
                            "The HTTP client sent the request before refusing.");

            });

        }

        #endregion

    }

}
