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
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.PKI;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP.WebSockets
{

    /// <summary>
    /// The continuity token (white paper "EVQI Transport", section 12.5): given with every 101 over TLS,
    /// presented on the next connection, it lets the client whose old connection the server still holds open
    /// replace that connection at once - where a newcomer without it is probed and refused while the old one
    /// answers. A token works once, and the token of a connection that ended tells the identity's previous
    /// holder coming back (T3).
    /// </summary>
    [TestFixture]
    public class WebSocketContinuityTokenTests
    {

        #region (private class) ByPathServer

        /// <summary>
        /// A server over TLS whose connections are of the identity the last segment of their path names.
        /// </summary>
        private sealed class ByPathServer(X509Certificate2  Certificate,
                                          Boolean           OverTLS) : WebSocketServer(HTTPPort:                   IPPort.Zero,
                                                                                     RequireAuthentication:      false,
                                                                                     ServerCertificateSelector:  OverTLS
                                                                                                                     ? (tcpServer, tcpClient) => Certificate
                                                                                                                     : null,
                                                                                     AutoStart:                  true)
        {

            protected override WebSocketDuplicateIdentity? DuplicateIdentityOf(WebSocketServerConnection  Connection,
                                                                               HTTPRequest                Request)
            {

                var path = Request.Path.ToString();
                var last = path[(path.LastIndexOf('/') + 1)..];

                return last.Length > 0
                           ? new WebSocketDuplicateIdentity(last)
                           : null;

            }

        }

        #endregion

        #region (private class) ManualClock

        private sealed class ManualClock : TimeProvider
        {

            public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;

            public override DateTimeOffset GetUtcNow()
                => Now;

        }

        #endregion

        #region Data

        private X509Certificate2?                                       certificate;
        private ByPathServer?                                           server;
        private readonly ConcurrentQueue<WebSocketDuplicateConnection>  duplicates  = new ();
        private readonly List<WebSocketClient>                          clients     = [];

        #endregion

        #region Certificate()

        [OneTimeSetUp]
        public void Certificate()
        {

            var rootKeys  = PKIFactory.GenerateRSAKeyPair(2048);
            var root      = PKIFactory.CreateRootCACertificate("WebSocketContinuityTokenTests Root CA", rootKeys);
            var keys      = PKIFactory.GenerateRSAKeyPair(2048);

            certificate   = PKIFactory.SignServerCertificate(
                                "WebSocketContinuityTokenTests Server",
                                [],
                                keys.Public,
                                rootKeys.Private,
                                root
                            ).ToDotNet(keys.Private);

        }

        #endregion

        #region DisposeCertificate()

        [OneTimeTearDown]
        public void DisposeCertificate()
        {
            certificate?.Dispose();
        }

        #endregion

        #region Shutdown()

        [TearDown]
        public async Task Shutdown()
        {

            foreach (var client in clients)
                await client.DisposeAsync();

            if (server is not null)
            {
                await server.Shutdown(Wait: true);
                await server.DisposeAsync();
            }

            server = null;
            clients.   Clear();
            duplicates.Clear();

        }

        #endregion


        #region (private) Serve(OverTLS = true, Configure = null)

        private ByPathServer Serve(Boolean                 OverTLS     = true,
                                   Action<ByPathServer>?   Configure   = null)
        {

            var byPath = new ByPathServer(certificate!, OverTLS);

            byPath.OnDuplicateConnection += (timestamp, sender, duplicate, ct) => {
                duplicates.Enqueue(duplicate);
                return Task.CompletedTask;
            };

            Configure?.Invoke(byPath);

            server = byPath;

            return byPath;

        }

        #endregion

        #region (private) Dial(Identity, Token = null, OverTLS = true)

        /// <summary>
        /// A WebSocket client of Hermod's own, which answers every ping, presenting the given token: the
        /// client, its connection and the server's answer.
        /// </summary>
        private async Task<(WebSocketClient Client, WebSocketClientConnection? Connection, HTTPResponse Response)>

            Dial(String   Identity,
                 String?  Token     = null,
                 Boolean  OverTLS   = true)

        {

            var client = new WebSocketClient(
                             URL.Parse($"{(OverTLS ? "wss" : "ws")}://127.0.0.1:{server!.IPPort}/{Identity}"),
                             RemoteCertificateValidator: (sender, serverCertificate, chain, tlsClient, policyErrors) =>
                                 serverCertificate is not null && serverCertificate.Thumbprint == certificate!.Thumbprint
                                     ? TLSValidationResult.Success()
                                     : TLSValidationResult.Failed("Unexpected server certificate!")
                         ) {
                             ContinuityToken = Token
                         };

            clients.Add(client);

            var (connection, response) = await client.Connect().WaitAsync(TimeSpan.FromSeconds(20));

            return (client, connection, response);

        }

        #endregion

        #region (private) Until(Condition)

        private static async Task Until(Func<Boolean> Condition, String What)
        {

            var until = DateTime.UtcNow + TimeSpan.FromSeconds(10);

            while (!Condition())
            {

                if (DateTime.UtcNow > until)
                    Assert.Fail($"Not within 10 s: {What}");

                await Task.Delay(20);

            }

        }

        #endregion


        #region TheServer_GivesEveryConnectionAToken_WithIts101_OverTLS()

        [Test]
        public async Task TheServer_GivesEveryConnectionAToken_WithIts101_OverTLS()
        {

            var byPath = Serve();

            var (client, connection, response) = await Dial("cp1");

            Assert.That(response.HTTPStatusCode,                                              Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
            Assert.That(response.GetHeaderField(WebSocketContinuity.TokenHeader),             Is.Not.Null);
            Assert.That(client.ContinuityToken,                                               Is.EqualTo(response.GetHeaderField(WebSocketContinuity.TokenHeader)));
            Assert.That(WebSocketContinuity.IsWellFormed(client.ContinuityToken),             Is.True);
            Assert.That(byPath.ContinuityTokenOf(byPath.ConnectionsOf("cp1").Single()),       Is.EqualTo(client.ContinuityToken));

            // Another connection, another token.
            var (other, _, _) = await Dial("cp2");

            Assert.That(other.ContinuityToken,                                                Is.Not.EqualTo(client.ContinuityToken));

        }

        #endregion

        #region NoToken_OverPlainWebSockets()

        [Test]
        public async Task NoToken_OverPlainWebSockets()
        {

            var byPath = Serve(OverTLS: false);

            var (client, connection, response) = await Dial("cp1", Token: WebSocketContinuity.NewToken(), OverTLS: false);

            Assert.That(response.HTTPStatusCode,                                         Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
            Assert.That(response.GetHeaderField(WebSocketContinuity.TokenHeader),        Is.Null);
            Assert.That(response.HTTPRequest?.GetHeaderField(WebSocketContinuity.PreviousConnectionHeader),
                                                                                         Is.Null,
                                                                                         "A token goes over TLS only.");
            Assert.That(client.ContinuityToken,                                          Is.Null);
            Assert.That(byPath.RememberedTokens,                                         Is.Zero);

        }

        #endregion

        #region WithoutTheToken_ANewcomer_IsRefusedWhileTheOldConnectionAnswers()

        [Test]
        public async Task WithoutTheToken_ANewcomer_IsRefusedWhileTheOldConnectionAnswers()
        {

            Serve();

            var (first, _, _)            = await Dial("cp1");
            var (_, _, newcomerResponse) = await Dial("cp1");

            Assert.That(newcomerResponse.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.Conflict));
            Assert.That(duplicates.Single().Decision,     Is.EqualTo(WebSocketDuplicateDecision.Refused));
            Assert.That(duplicates.Single().Proof,        Is.EqualTo(WebSocketContinuityProof.None));

        }

        #endregion

        #region TheTokenOfTheCurrentConnection_ReplacesItAtOnce()

        [Test]
        public async Task TheTokenOfTheCurrentConnection_ReplacesItAtOnce()
        {

            var byPath  = Serve();

            var (first, _, _) = await Dial("cp1");
            var signals       = new ConcurrentQueue<WebSocketDuplicateSignal>();

            first.OnDuplicateSignal += (timestamp, sender, signal, refusalsInARow, nextAttemptIn, ct) => {
                signals.Enqueue(signal);
                return Task.CompletedTask;
            };

            var firstToken = first.ContinuityToken;

            var (newcomer, newcomerConnection, newcomerResponse) = await Dial("cp1", firstToken);

            Assert.That(newcomerResponse.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
            Assert.That(duplicates.Single().Decision,     Is.EqualTo(WebSocketDuplicateDecision.ReplacedByContinuity));
            Assert.That(duplicates.Single().Proof,        Is.EqualTo(WebSocketContinuityProof.CurrentConnection));
            Assert.That(newcomer.ContinuityToken,         Is.Not.Null.And.Not.EqualTo(firstToken));

            // The old connection is told it was superseded.
            await Until(() => signals.Contains(WebSocketDuplicateSignal.Superseded), "the old client is told 4000");

            Assert.That(byPath.ConnectionsOf("cp1"),      Has.Count.EqualTo(1));

        }

        #endregion

        #region AToken_WorksOnce()

        [Test]
        public async Task AToken_WorksOnce()
        {

            Serve();

            var (first, _, _) = await Dial("cp1");
            var firstToken    = first.ContinuityToken;

            var (_, _, second) = await Dial("cp1", firstToken);
            var (_, _, third)  = await Dial("cp1", firstToken);

            Assert.That(second.HTTPStatusCode,                           Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
            Assert.That(third. HTTPStatusCode,                           Is.EqualTo(HTTPStatusCode.Conflict));
            Assert.That(duplicates.Select(duplicate => duplicate.Proof), Is.EqualTo(new[] { WebSocketContinuityProof.CurrentConnection, WebSocketContinuityProof.None }));

        }

        #endregion

        #region AToken_OfAnotherIdentity_ProvesNothing()

        [Test]
        public async Task AToken_OfAnotherIdentity_ProvesNothing()
        {

            Serve();

            var (cp1, _, _)    = await Dial("cp1");
            var (cp2, _, _)    = await Dial("cp2");

            var (_, _, answer) = await Dial("cp1", cp2.ContinuityToken);

            Assert.That(answer.HTTPStatusCode,         Is.EqualTo(HTTPStatusCode.Conflict));
            Assert.That(duplicates.Single().Proof,     Is.EqualTo(WebSocketContinuityProof.None));

        }

        #endregion

        #region ThePreviousHolder_ComingBack_RaisesTheAlarm_AndIsRefused()

        [Test]
        public async Task ThePreviousHolder_ComingBack_RaisesTheAlarm_AndIsRefused()
        {

            var byPath = Serve();

            var (holder, _, _) = await Dial("cp1");
            var holderToken    = holder.ContinuityToken;

            await holder.Close();
            await Until(() => byPath.ConnectionsOf("cp1").Count == 0, "the holder's connection is off the books");

            // Somebody else takes the identity while its holder is away...
            var (_, _, other)  = await Dial("cp1");

            Assert.That(other.HTTPStatusCode,                Is.EqualTo(HTTPStatusCode.SwitchingProtocols));

            // ...and the holder comes back with its token.
            var (_, _, back)   = await Dial("cp1", holderToken);

            Assert.That(back.HTTPStatusCode,                 Is.EqualTo(HTTPStatusCode.Conflict));
            Assert.That(duplicates.Single().Proof,           Is.EqualTo(WebSocketContinuityProof.PreviousHolder));
            Assert.That(duplicates.Single().ChangedHandsWhileAway, Is.True);

        }

        #endregion

        #region ThePreviousHolder_Displaces_WhereTheSitePrefersIt()

        [Test]
        public async Task ThePreviousHolder_Displaces_WhereTheSitePrefersIt()
        {

            var byPath = Serve(Configure: server => server.PreferPreviousHolder = true);

            var (holder, _, _) = await Dial("cp1");
            var holderToken    = holder.ContinuityToken;

            await holder.Close();
            await Until(() => byPath.ConnectionsOf("cp1").Count == 0, "the holder's connection is off the books");

            await Dial("cp1");

            var (_, _, back)   = await Dial("cp1", holderToken);

            Assert.That(back.HTTPStatusCode,                 Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
            Assert.That(duplicates.Single().Decision,        Is.EqualTo(WebSocketDuplicateDecision.ReplacedByPreviousHolder));
            Assert.That(duplicates.Single().ChangedHandsWhileAway, Is.True);

        }

        #endregion

        #region TheHolder_ComingBack_ToItsIdentityAlone_IsLetInQuietly()

        [Test]
        public async Task TheHolder_ComingBack_ToItsIdentityAlone_IsLetInQuietly()
        {

            var byPath = Serve();

            var (holder, _, _) = await Dial("cp1");
            var holderToken    = holder.ContinuityToken;

            await holder.Close();
            await Until(() => byPath.ConnectionsOf("cp1").Count == 0, "the holder's connection is off the books");

            var (back, _, answer) = await Dial("cp1", holderToken);

            Assert.That(answer.HTTPStatusCode,   Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
            Assert.That(duplicates,              Is.Empty);
            Assert.That(back.ContinuityToken,    Is.Not.EqualTo(holderToken));
            Assert.That(byPath.RememberedTokens, Is.EqualTo(1), "the used token is gone, the new one is remembered");

        }

        #endregion

        #region TheTokenOfAConnectionThatEnded_IsForgottenAfterTheGrace()

        [Test]
        public async Task TheTokenOfAConnectionThatEnded_IsForgottenAfterTheGrace()
        {

            var clock  = new ManualClock();
            var byPath = Serve(Configure: server => server.ContinuityClock = clock);

            var (holder, _, _) = await Dial("cp1");
            var holderToken    = holder.ContinuityToken;

            await holder.Close();
            await Until(() => byPath.ConnectionsOf("cp1").Count == 0, "the holder's connection is off the books");

            await Dial("cp1");

            clock.Now += byPath.TokenGrace + TimeSpan.FromMinutes(1);

            var (_, _, back) = await Dial("cp1", holderToken);

            Assert.That(back.HTTPStatusCode,          Is.EqualTo(HTTPStatusCode.Conflict));
            Assert.That(duplicates.Single().Proof,    Is.EqualTo(WebSocketContinuityProof.None), "past TokenGrace, no alarm");
            Assert.That(byPath.RememberedTokens,      Is.EqualTo(1));

        }

        #endregion

        #region UnderReplace_ATokenDecidesNothing()

        [Test]
        public async Task UnderReplace_ATokenDecidesNothing()
        {

            Serve(Configure: server => server.DuplicatePolicy = WebSocketDuplicatePolicy.Replace);

            var (first, _, _)  = await Dial("cp1");
            var (_, _, second) = await Dial("cp1", first.ContinuityToken);

            Assert.That(second.HTTPStatusCode,         Is.EqualTo(HTTPStatusCode.SwitchingProtocols));
            Assert.That(duplicates.Single().Decision,  Is.EqualTo(WebSocketDuplicateDecision.Replaced));
            Assert.That(duplicates.Single().Proof,     Is.EqualTo(WebSocketContinuityProof.None));

        }

        #endregion

    }

}
