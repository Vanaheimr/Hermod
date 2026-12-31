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

using org.GraphDefined.Vanaheimr.Hermod.HTTP3;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Handshake;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP3.Api
{

    /// <summary>
    /// Several clients against ONE server — a path nothing else in this suite covered. Every other
    /// real-socket test opens a single <see cref="Http3Client"/>, so "the server serves a second
    /// client" was never actually asserted.
    /// </summary>
    [TestFixture]
    [NonParallelizable] // A closed connection goes after 3·PTO, and an in-process RTT sample is handshake CPU time: beside other fixtures, 11-13 s.
    public class Http3MultipleClientsTests
    {

        private static readonly TimeSpan ConnectTimeout = TestPatience.ForAnAnswer;
        private static readonly TimeSpan RequestTimeout = TestPatience.ForAnAnswer;

        // How long the tests below wait for closed connections to leave the server; only a guard against
        // waiting forever. Whether the close took a connection, and not the idle timeout of 30 s, is read
        // from the connection itself (AssertAllGoneByTheirClose), not from how long it took: the draining
        // period of 3·PTO grows with the load of the whole machine, since PTO in-process is the
        // handshake's own CPU time. On 2026-12-05, at 99-100 % CPU, a bound of 20 s failed for both tests,
        // and a bound much closer to the idle timeout could no longer tell the two apart.
        private static readonly TimeSpan GoneWithin = TimeSpan.FromMinutes(2);

        // A draining period that comes near the idle timeout of 30 s ends with it, and the connection then
        // says both of itself: that it is closed, and that it was idle for too long. Seen with ten busy
        // processes on the one core of the test. Up to half of it the two are told apart.
        private static readonly TimeSpan ToldApartUpTo = TimeSpan.FromSeconds(15);

        private static Http3Server StartServer(ServerCertificate cert)
        {
            var server = new Http3Server(cert, _ => new Http3Response { Status = 200, Body = "ok"u8.ToArray() }, port: IPPort.Zero);
            server.Start();
            return server;
        }

        /// <summary>
        /// As <see cref="StartServer(ServerCertificate)"/>, but every connection the server makes is also
        /// put into <paramref name="made"/>, so a test can ask it afterwards how it ended.
        /// </summary>
        private static Http3Server StartServer(ServerCertificate cert, ConcurrentQueue<Http3ServerConnection> made)
        {
            var server = new Http3Server(IPPort.Zero, retry =>
            {
                var connection = new Http3ServerConnection(cert, _ => new Http3Response { Status = 200, Body = "ok"u8.ToArray() },
                                                           validatedRetry: retry);
                made.Enqueue(connection);
                return connection;
            });
            server.Start();
            return server;
        }

        /// <summary>
        /// Waits for the server to let go of all its connections, and asserts that each went because the
        /// client closed it. Only the close leads to the Closed state, after the draining period
        /// (RFC 9000 §10.2); the idle timeout discards a connection without it (§10.1). A server that
        /// kept closed connections until their idle timeout would let them reach Closed as well, so the
        /// idle timeout must not have struck either: once removed, a connection is not checked again.
        /// </summary>
        private static async Task AssertAllGoneByTheirClose(Http3Server server, ConcurrentQueue<Http3ServerConnection> made,
                                                           string because)
        {
            var deadline = DateTimeOffset.UtcNow + GoneWithin;
            while (server.ConnectionCount > 0 && DateTimeOffset.UtcNow < deadline)
                await Task.Delay(20);

            Assert.That(server.ConnectionCount, Is.Zero, because);
            Assert.That(made, Is.Not.Empty, "The server must have made the connections in the first place.");
            foreach (Http3ServerConnection connection in made)
            {
                Assert.That(connection.PeerCloseFrame, Is.Not.Null,
                            "The client must say goodbye with CONNECTION_CLOSE (RFC 9000 §10.2) instead of vanishing.");
                Assert.That(connection.IsClosed, Is.True, "The close must have run its course: draining, then Closed.");
                if (connection.Quic.CloseTimeoutForTest < ToldApartUpTo)
                    Assert.That(connection.IsIdleTimedOut, Is.False,
                                "The server must let a closed connection go after its draining period, not after the idle timeout.");
            }
        }

        private static async Task<int> RequestAsync(IPPort port, CertificateValidationOptions validation)
        {
            await using var client = new Http3Client("localhost", port, validation);
            await client.ConnectAsync(ConnectTimeout);
            Http3Response response = await client.GetAsync("/").WaitAsync(RequestTimeout);
            return response.Status;
        }

        [Test]
        public async Task TwoClientsOneAfterTheOther_BothGetServed()
        {
            using var cert = ServerCertificate.CreateSelfSigned("localhost");
            var validation = new CertificateValidationOptions { CustomTrustRoots = [cert.Certificate] };
            await using Http3Server server = StartServer(cert);

            Assert.That(await RequestAsync(server.Port, validation), Is.EqualTo(200), "First client.");
            Assert.That(await RequestAsync(server.Port, validation), Is.EqualTo(200),
                        "Second client — the one the scratch probe could not get through.");
        }

        [Test]
        public async Task FiveClientsOneAfterTheOther_AllGetServed()
        {
            using var cert = ServerCertificate.CreateSelfSigned("localhost");
            var validation = new CertificateValidationOptions { CustomTrustRoots = [cert.Certificate] };
            await using Http3Server server = StartServer(cert);

            for (int i = 0; i < 5; i++)
                Assert.That(await RequestAsync(server.Port, validation), Is.EqualTo(200), $"Client {i + 1}.");

            Assert.That(server.ConnectionsRefused, Is.Zero);
        }

        [Test]
        public async Task FourConcurrentClients_AllGetServed()
        {
            using var cert = ServerCertificate.CreateSelfSigned("localhost");
            var validation = new CertificateValidationOptions { CustomTrustRoots = [cert.Certificate] };
            await using Http3Server server = StartServer(cert);

            int[] statuses = await Task.WhenAll(Enumerable.Range(0, 4)
                                                          .Select(_ => RequestAsync(server.Port, validation)));

            Assert.That(statuses, Is.All.EqualTo(200));
            Assert.That(server.ConnectionsRefused, Is.Zero);
        }

        [Test]
        public async Task DisposingAClient_ReleasesTheServerConnection_LongBeforeTheIdleTimeout()
        {
            // The client sends CONNECTION_CLOSE on dispose (RFC 9000 §10.2) instead of vanishing, and
            // the server drops the connection once the close is done. Without either half the server
            // would hold the streams and flow-control state for the full idle timeout — 30 s by default.
            using var cert = ServerCertificate.CreateSelfSigned("localhost");
            var validation = new CertificateValidationOptions { CustomTrustRoots = [cert.Certificate] };
            var made = new ConcurrentQueue<Http3ServerConnection>();
            await using Http3Server server = StartServer(cert, made);

            var client = new Http3Client("localhost", server.Port, validation);
            await client.ConnectAsync(ConnectTimeout);
            Assert.That((await client.GetAsync("/").WaitAsync(RequestTimeout)).Status, Is.EqualTo(200));
            Assert.That(server.ConnectionCount, Is.EqualTo(1));

            await client.DisposeAsync();

            await AssertAllGoneByTheirClose(server, made, "A closed connection must not stay on the server.");
        }

        [Test]
        public async Task ManyShortLivedClients_DoNotAccumulateOnTheServer()
        {
            using var cert = ServerCertificate.CreateSelfSigned("localhost");
            var validation = new CertificateValidationOptions { CustomTrustRoots = [cert.Certificate] };
            var made = new ConcurrentQueue<Http3ServerConnection>();
            await using Http3Server server = StartServer(cert, made);

            for (int i = 0; i < 10; i++)
                Assert.That(await RequestAsync(server.Port, validation), Is.EqualTo(200), $"Client {i + 1}.");

            await AssertAllGoneByTheirClose(server, made, "Ten clients came and went; none may be left behind.");
            Assert.That(made, Has.Count.EqualTo(10), "One connection per client.");
            Assert.That(server.ConnectionsRefused, Is.Zero);
        }

        [Test]
        public async Task EightConcurrentClients_EachGetTheirOwnMegabyteIntact()
        {
            // The load case the parallel receive pass exists for: connections are processed on
            // different threads, so anything shared between them would show up here as a wrong or
            // truncated body rather than as a crash.
            const int size = 1_000_000;
            using var cert = ServerCertificate.CreateSelfSigned("localhost");
            var validation = new CertificateValidationOptions { CustomTrustRoots = [cert.Certificate] };

            // Each client asks for its own filler byte, so a body that came from the wrong connection
            // cannot pass as correct.
            await using var server = new Http3Server(cert, request =>
            {
                byte fill = byte.Parse(request.Path.TrimStart('/'));
                byte[] body = new byte[size];
                Array.Fill(body, fill);
                return new Http3Response { Status = 200, Body = body };
            }, port: IPPort.Zero);
            server.Start();

            async Task<(int Fill, byte[] Body)> Fetch(int fill)
            {
                await using var client = new Http3Client("localhost", server.Port, validation);
                await client.ConnectAsync(ConnectTimeout);
                Http3Response response = await client.GetAsync($"/{fill}").WaitAsync(RequestTimeout);
                return (fill, response.Body);
            }

            (int Fill, byte[] Body)[] results = await Task.WhenAll(Enumerable.Range(1, 8).Select(Fetch));

            foreach ((int fill, byte[] body) in results)
            {
                Assert.That(body, Has.Length.EqualTo(size), $"Client {fill} got a truncated body.");
                Assert.That(Array.TrueForAll(body, b => b == fill), Is.True,
                            $"Client {fill} got bytes belonging to another connection.");
            }
        }

        [Test]
        public async Task TwoClientsAtOnce_StayIndependent()
        {
            // Both connections are live at the same time and interleave their requests — the demux by
            // connection ID has to keep them apart rather than routing one client's packets into the
            // other's connection.
            using var cert = ServerCertificate.CreateSelfSigned("localhost");
            var validation = new CertificateValidationOptions { CustomTrustRoots = [cert.Certificate] };

            await using var server = new Http3Server(cert,
                request => new Http3Response { Status = 200, Body = System.Text.Encoding.UTF8.GetBytes(request.Path) },
                port: IPPort.Zero);
            server.Start();

            await using var a = new Http3Client("localhost", server.Port, validation);
            await using var b = new Http3Client("localhost", server.Port, validation);
            await a.ConnectAsync(ConnectTimeout);
            await b.ConnectAsync(ConnectTimeout);

            for (int round = 0; round < 3; round++)
            {
                Http3Response fromA = await a.GetAsync($"/a{round}").WaitAsync(RequestTimeout);
                Http3Response fromB = await b.GetAsync($"/b{round}").WaitAsync(RequestTimeout);
                Assert.That(System.Text.Encoding.UTF8.GetString(fromA.Body), Is.EqualTo($"/a{round}"));
                Assert.That(System.Text.Encoding.UTF8.GetString(fromB.Body), Is.EqualTo($"/b{round}"));
            }
        }

    }

}
