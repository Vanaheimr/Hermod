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
using System.Diagnostics;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;
using org.GraphDefined.Vanaheimr.Hermod.Messaging;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Tests
{

    /// <summary>
    /// The client's side of a second connection of its identity (white paper "EVQI Transport", section
    /// 12.6): a HELLO refused with "connection-exists" is tried again after its retryAfter, a connection
    /// closed with 4000 stays away for the policy's SupersededBackOff, one closed with 4001 comes back at
    /// its usual pace - and each is told by <see cref="SshMessageClient.OnDuplicateSignal"/>.
    /// </summary>
    [TestFixture]
    public class SshMessageClientDuplicateSignalTests
    {

        #region (private) Fixture

        private const String OCPP = "ocpp@open.charging.cloud";

        private readonly ISshHostKey  hostKey     = SshHostKey.GenerateEd25519();
        private readonly ISshHostKey  stationKey  = SshHostKey.GenerateEd25519();

        private sealed record Running(SshServer Server, IPPort Port, SshMessageServer Messages, ConcurrentQueue<SshDuplicateConnection> Duplicates) : IAsyncDisposable
        {
            public ValueTask DisposeAsync() => Server.DisposeAsync();
        }

        private sealed record Told(DateTimeOffset Timestamp, WebSocketDuplicateSignal Signal, UInt32 RefusalsInARow, TimeSpan? NextAttemptIn);

        private async Task<Running> StartAsync(CancellationToken                                        CancellationToken,
                                               Func<SshMessageServerOptions, SshMessageServerOptions>?  Configure  = null)
        {

            var duplicates = new ConcurrentQueue<SshDuplicateConnection>();

            var messages   = new SshMessageServer((Configure ?? (o => o))(new SshMessageServerOptions {
                                                      Subsystem     = OCPP,
                                                      Subprotocols  = [ "ocpp2.1" ],
                                                      ProbeTimeout  = TimeSpan.FromSeconds(1)
                                                  }));

            messages.OnDuplicateConnection += (timestamp, sender, duplicate, ct) => {
                                                  duplicates.Enqueue(duplicate);
                                                  return Task.CompletedTask;
                                              };

            var server     = new SshServer(new SshServerOptions {
                                 HostKeys       = [ hostKey ],
                                 Authenticator  = SshUserAuthenticator.ForAuthorizedKeys(stationKey.PublicKeyBlob),
                                 Subsystems     = (session, name, ct) => ValueTask.FromResult<SshSubsystemHandler?>(name == OCPP ? messages.Handler : null)
                             });

            await server.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto), CancellationToken);

            return new Running(server, server.LocalEndPoint.Port, messages, duplicates);

        }

        /// <summary>
        /// A client of "cs001", with the given reconnect policy - or none - telling what it hears into the given queue.
        /// </summary>
        private SshMessageClient Client(Running                          Running,
                                        WebSocketClientReconnectPolicy?  Reconnect  = null,
                                        ConcurrentQueue<Told>?           Told       = null)
        {

            var client = new SshMessageClient(new SshMessageClientOptions {
                             Host          = "127.0.0.1",
                             Port          = Running.Port,
                             Ssh           = new SSHClientOptions {
                                                 Username       = User_Id.Parse("cs001"),
                                                 VerifyHostKey  = blob => blob.AsSpan().SequenceEqual(hostKey.PublicKeyBlob),
                                                 Credentials    = [ stationKey ]
                                             },
                             Subsystem     = OCPP,
                             Subprotocols  = [ "ocpp2.1" ],
                             Reconnect     = Reconnect
                         });

            if (Told is not null)
                client.OnDuplicateSignal += (timestamp, sender, signal, refusalsInARow, nextAttemptIn, ct) => {
                                                Told.Enqueue(new Told(timestamp, signal, refusalsInARow, nextAttemptIn));
                                                return Task.CompletedTask;
                                            };

            return client;

        }

        /// <summary>
        /// Back within a fifth of a second after a loss - and after the given time, where it was superseded.
        /// </summary>
        private static WebSocketClientReconnectPolicy Quickly(TimeSpan SupersededBackOff)

            => new (InitialDelay:       TimeSpan.FromMilliseconds(100),
                    MaxDelay:           TimeSpan.FromMilliseconds(200),
                    SupersededBackOff:  SupersededBackOff);

        private static async Task Eventually(Func<Boolean> Condition, String What, Int32 Seconds = 10)
        {
            var until = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(Seconds);
            while (!Condition())
            {
                if (DateTimeOffset.UtcNow > until)
                    Assert.Fail($"{What} did not happen within {Seconds} s.");
                await Task.Delay(20);
            }
        }

        /// <summary>
        /// The one connection of the given identity the server serves, once it is on its books. The server
        /// sends its WELCOME first and puts the connection on the books of its identity after, so a client
        /// that was welcomed - whose ConnectAsync has returned - may ask a moment before the server lists it.
        /// </summary>
        private static async Task<SshMessageConnection> ServedOf(Running Running, String Identity = "cs001")
        {
            await Eventually(() => Running.Messages.ConnectionsOf(Identity).Count == 1, $"The server serving one connection of '{Identity}'");
            return Running.Messages.ConnectionsOf(Identity).Single();
        }

        #endregion


        #region ARefusedClient_TriesAgainAfterTheRetryAfter_AndGetsInOnceTheOtherIsGone

        /// <summary>
        /// The station lost its connection, and another of its identity got in before it came back: the
        /// station is refused with "connection-exists" again and again, tries again no sooner than the
        /// retryAfter says, never takes the live one's place - and gets in once that is gone.
        /// </summary>
        [Test]
        [CancelAfter(60000)]
        public async Task ARefusedClient_TriesAgainAfterTheRetryAfter_AndGetsInOnceTheOtherIsGone(CancellationToken CancellationToken)
        {

            await using var running  = await StartAsync(CancellationToken, o => o with { DuplicateRetryAfter = TimeSpan.FromSeconds(1) });

            var told = new ConcurrentQueue<Told>();

            // Back after a second: time enough for the other to get in first.
            await using var station  = Client(running, new WebSocketClientReconnectPolicy(InitialDelay: TimeSpan.FromSeconds(1), MaxDelay: TimeSpan.FromSeconds(1)), told);
            await using var other    = Client(running);

            var first = await station.ConnectAsync(CancellationToken);

            await (await ServedOf(running)).Close(MessageCloseCode.GoingAway);
            await Eventually(() => first.Ended.IsCancellationRequested, "The end of the station's connection");

            await other.ConnectAsync(CancellationToken);

            await Eventually(() => told.Count >= 3, "The third refusal", 30);

            var refusals = told.ToArray();

            Assert.Multiple(() => {

                Assert.That(refusals.Select(t => t.Signal),          Is.All.EqualTo(WebSocketDuplicateSignal.Refused));
                Assert.That(refusals.Select(t => t.RefusalsInARow),  Is.EqualTo(Enumerable.Range(1, refusals.Length).Select(n => (UInt32) n)));

                // The server says 1 to 2 s; the policy alone would come back after one.
                Assert.That(refusals.Select(t => t.NextAttemptIn),   Is.All.GreaterThanOrEqualTo(TimeSpan.FromSeconds(1)));

                for (var i = 1; i < refusals.Length; i++)
                    Assert.That(refusals[i].Timestamp - refusals[i - 1].Timestamp, Is.GreaterThanOrEqualTo(TimeSpan.FromMilliseconds(950)),
                                $"Refusal {i + 1} came {(refusals[i].Timestamp - refusals[i - 1].Timestamp).TotalMilliseconds:F0} ms after the one before.");

                Assert.That(station.IsConnected,                     Is.False, "the station took the live one's place");
                Assert.That(other.  IsConnected,                     Is.True,  "the live one was disturbed");

            });

            await other.Close();

            await Eventually(() => station.IsConnected, "The station's connection, once the other was gone", 30);

            Assert.That(station.DuplicateRefusalsInARow, Is.Zero, "the refusals are counted from the last connection on");

        }

        #endregion

        #region TwoClientsOfOneIdentity_NoLongerAlternate_UnderReplace

        /// <summary>
        /// Under "Replace", two clients of one identity used to take each other's place every second for as
        /// long as both ran. Now the one superseded stays away for its SupersededBackOff.
        /// </summary>
        [Test]
        [CancelAfter(60000)]
        public async Task TwoClientsOfOneIdentity_NoLongerAlternate_UnderReplace(CancellationToken CancellationToken)
        {

            await using var running  = await StartAsync(CancellationToken, o => o with { DuplicatePolicy = SshDuplicatePolicy.Replace });

            var told = new ConcurrentQueue<Told>();

            await using var first    = Client(running, Quickly(TimeSpan.FromSeconds(2)), told);
            await using var second   = Client(running, Quickly(TimeSpan.FromSeconds(2)));

            await first. ConnectAsync(CancellationToken);
            await second.ConnectAsync(CancellationToken);

            await Eventually(() => !told.IsEmpty, "The first client hearing that it was superseded");

            // Three seconds: the first comes back after two (and a little jitter), and takes the second's
            // place, which stays away for two more. Back within a fifth of a second, there were a dozen.
            await Task.Delay(TimeSpan.FromSeconds(3), CancellationToken);

            var takeovers = running.Duplicates.Count(duplicate => duplicate.Decision == SshDuplicateDecision.Replaced);

            Assert.Multiple(() => {
                Assert.That(told.First().Signal,         Is.EqualTo(WebSocketDuplicateSignal.Superseded));
                Assert.That(told.First().NextAttemptIn,  Is.GreaterThanOrEqualTo(TimeSpan.FromSeconds(2)));
                Assert.That(takeovers,                   Is.InRange(1, 2), $"{takeovers} takeovers in three seconds");
            });

        }

        #endregion

        #region AClientClosedAsUnresponsive_ComesBackAtItsUsualPace

        /// <summary>
        /// 4001 says the connection did not answer the server's probe: most likely the network. The client
        /// is told, and comes back as after any other loss - not after its SupersededBackOff.
        /// </summary>
        [Test]
        [CancelAfter(30000)]
        public async Task AClientClosedAsUnresponsive_ComesBackAtItsUsualPace(CancellationToken CancellationToken)
        {

            await using var running  = await StartAsync(CancellationToken);

            var told = new ConcurrentQueue<Told>();

            await using var station  = Client(running, Quickly(TimeSpan.FromSeconds(30)), told);

            var first = await station.ConnectAsync(CancellationToken);
            var clock = Stopwatch.StartNew();

            await (await ServedOf(running)).Close(MessageCloseCode.Unresponsive);

            await Eventually(() => station.IsConnected && !ReferenceEquals(station.Connection, first), "The station's next connection");

            Assert.Multiple(() => {
                Assert.That(clock.Elapsed,               Is.LessThan(TimeSpan.FromSeconds(5)));
                Assert.That(told.Single().Signal,        Is.EqualTo(WebSocketDuplicateSignal.Unresponsive));
                Assert.That(told.Single().NextAttemptIn, Is.LessThan(TimeSpan.FromSeconds(1)));
            });

        }

        #endregion

        #region AClientWithoutAPolicy_IsToldItWasSuperseded_AndStaysAway

        /// <summary>
        /// Without a reconnect policy, a client closed with 4000 is told so all the same - that no attempt
        /// follows.
        /// </summary>
        [Test]
        [CancelAfter(30000)]
        public async Task AClientWithoutAPolicy_IsToldItWasSuperseded_AndStaysAway(CancellationToken CancellationToken)
        {

            await using var running  = await StartAsync(CancellationToken);

            var told = new ConcurrentQueue<Told>();

            await using var station  = Client(running, null, told);

            await station.ConnectAsync(CancellationToken);

            await (await ServedOf(running)).Close(MessageCloseCode.Superseded);

            await Eventually(() => !told.IsEmpty, "The station hearing that it was superseded");

            await Task.Delay(TimeSpan.FromMilliseconds(500), CancellationToken);

            Assert.Multiple(() => {
                Assert.That(told.Single().Signal,         Is.EqualTo(WebSocketDuplicateSignal.Superseded));
                Assert.That(told.Single().NextAttemptIn,  Is.Null);
                Assert.That(station.IsConnected,          Is.False);
            });

        }

        #endregion

    }

}
