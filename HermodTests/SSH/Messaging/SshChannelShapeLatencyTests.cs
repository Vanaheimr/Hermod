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

using System.Diagnostics;
using System.Collections.Concurrent;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.Tests;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;
using org.GraphDefined.Vanaheimr.Hermod.Channels;
using org.GraphDefined.Vanaheimr.Hermod.Messaging;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Tests
{

    /// <summary>
    /// Gap H-11 of the white paper "EVQI Transport" (section 13.2) and the acceptance of its work
    /// package B4: a realtime channel on an SSH connection of its own stays on time during a bulk
    /// transfer over a lossy link, and one on the connection it shares with the bulk channel does not.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The channels of one SSH connection take turns at its send lock, one packet of at most 32 KiB
    /// each: the multiplexer has no priorities, and a realtime message waits for at most one bulk
    /// packet there. What it waits for after that is the connection: the bulk data already in the
    /// socket's buffers and in front of the bottleneck, and every segment of it that was lost and is
    /// sent again, because TCP delivers in order. A connection of its own shares only the bottleneck
    /// with the bulk transfer.
    /// </para>
    /// <para>
    /// The link is <see cref="TcpLinkEmulator"/>: 10 Mbit/s, 25 ms one way, a queue of 50 ms at the
    /// bottleneck, a congestion window per connection as TCP Reno keeps it, and a lost segment sent
    /// again one round trip later, as a fast retransmit would.
    /// The station sends 64 KiB bulk messages as fast as the link takes them, and a realtime message
    /// every 50 ms; the time from sending to the server's receiving is the latency measured.
    /// </para>
    /// <para>
    /// Not parallelizable: it measures latencies of tens of milliseconds, which a busy thread pool
    /// beside it would make longer.
    /// </para>
    /// </remarks>
    [TestFixture]
    [Category("Loopback")]
    [Category("Slow")]
    [NonParallelizable]
    public class SshChannelShapeLatencyTests
    {

        #region Data

        private const String  OCPP      = "ocpp@open.charging.cloud";
        private const String  Station   = "cs001";

        private static readonly Double    Rate       = 10_000_000 / 8.0;
        private static readonly TimeSpan  Delay      = TimeSpan.FromMilliseconds(25);
        private static readonly TimeSpan  QueueTime  = TimeSpan.FromMilliseconds(50);
        private static readonly TimeSpan  Recovery   = 2 * Delay;
        private static readonly TimeSpan  Interval   = TimeSpan.FromMilliseconds(50);
        private static readonly Int32     BulkSize   = 64 * 1024;

        private readonly ISshHostKey  hostKey     = SshHostKey.GenerateEd25519();
        private readonly ISshHostKey  stationKey  = SshHostKey.GenerateEd25519();

        #endregion

        #region (private) Measurement

        /// <summary>
        /// The latencies of the realtime messages of one run, and what else went on meanwhile.
        /// </summary>
        private sealed record Measurement(SshChannelShape  Shape,
                                          Double           LossRate,
                                          TimeSpan[]       Latencies,
                                          Int32            Sent,
                                          Double           BulkBytesPerSecond,
                                          Int32            Connections,
                                          Int64            LostSegments)
        {

            public TimeSpan Percentile(Double P)
            {

                if (Latencies.Length == 0)
                    return TimeSpan.MaxValue;

                var sorted = Latencies.Order().ToArray();

                return sorted[Math.Min(sorted.Length - 1, (Int32) Math.Ceiling(P * sorted.Length) - 1)];

            }

            public TimeSpan  Median  => Percentile(0.5);
            public TimeSpan  P90     => Percentile(0.9);
            public TimeSpan  Max     => Percentile(1.0);

            public override String ToString()

                => $"{Shape,-13} loss {LossRate,6:P1}: median {Median.TotalMilliseconds,6:F0} ms, " +
                   $"p90 {P90.TotalMilliseconds,6:F0} ms, max {Max.TotalMilliseconds,6:F0} ms " +
                   $"({Latencies.Length}/{Sent} messages), bulk {BulkBytesPerSecond * 8 / 1_000_000,5:F2} Mbit/s, " +
                   $"{Connections} connection(s), {LostSegments} segments lost";

        }

        #endregion

        #region (private) MeasureAsync(RealtimeShape, LossRate, Duration, CancellationToken)

        /// <summary>
        /// Run a bulk transfer and realtime messages beside it over an emulated link, the realtime
        /// channel in the given shape, and measure how long its messages take.
        /// </summary>
        private async Task<Measurement> MeasureAsync(SshChannelShape    RealtimeShape,
                                                     Double             LossRate,
                                                     TimeSpan           Duration,
                                                     CancellationToken  CancellationToken)
        {

            var clock      = Stopwatch.StartNew();
            var received   = new ConcurrentDictionary<Int32, TimeSpan>();
            var bulkBytes  = 0L;

            var messages   = new SshMessageServer(new SshMessageServerOptions {
                                 Subsystem     = OCPP,
                                 Subprotocols  = [ "ocpp2.1" ]
                             }) {
                                 ValidateHello = (server, context, hello, subprotocol, ct) => ValueTask.FromResult(SshHelloVerdict.Accept(Identity: Station))
                             };

            messages.OnTextMessageReceived   += (timestamp, sender, connection, text, ct) => {
                                                    if (text.StartsWith("rt:", StringComparison.Ordinal))
                                                        received[Int32.Parse(text[3..])] = clock.Elapsed;
                                                    return Task.CompletedTask;
                                                };

            messages.OnBinaryMessageReceived += (timestamp, sender, connection, bytes, ct) => {
                                                    Interlocked.Add(ref bulkBytes, bytes.Length);
                                                    return Task.CompletedTask;
                                                };

            await using var server = new SshServer(new SshServerOptions {
                                         HostKeys       = [ hostKey ],
                                         Authenticator  = SshUserAuthenticator.ForAuthorizedKeys(stationKey.PublicKeyBlob),
                                         Subsystems     = (session, name, ct) => ValueTask.FromResult<SshSubsystemHandler?>(name == OCPP ? messages.Handler : null)
                                     });

            await server.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto), CancellationToken);

            var direction  = new LinkDirection(Rate, Delay, QueueTime, LossRate, Recovery);

            await using var link     = TcpLinkEmulator.Start(server.LocalEndPoint.Port, direction, direction);

            await using var binding  = new SshChannelBinding(new SshChannelBindingOptions {
                                           Host          = "127.0.0.1",
                                           Port          = link.Port,
                                           Subprotocols  = [ "ocpp2.1" ],
                                           ShapeOf       = options => options.Class == ChannelClass.Realtime
                                                                          ? RealtimeShape
                                                                          : SshChannelBindingOptions.DefaultShapeOf(options),
                                           Login         = role => new SSHClientOptions {
                                                                       Username       = User_Id.Parse(Station),
                                                                       VerifyHostKey  = blob => blob.AsSpan().SequenceEqual(hostKey.PublicKeyBlob),
                                                                       Credentials    = [ stationKey ]
                                                                   }
                                       });

            await using var session  = new ChannelSession(new ChannelSessionOptions {
                                           PeerIdentity  = Station,
                                           Binding       = binding,
                                           Negotiate     = (control, ct) => Task.FromResult<String?>("tok-1")
                                       });

            await session.StartAsync(CancellationToken);

            var logs     = await session.OpenChannelAsync(new ChannelOptions("logs",  ChannelClass.Bulk),     CancellationToken);
            var meter    = await session.OpenChannelAsync(new ChannelOptions("meter", ChannelClass.Realtime), CancellationToken);

            // The bulk transfer runs until the realtime messages are done.
            using var bulkDone  = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            var chunk           = new Byte[BulkSize];

            var bulk = Task.Run(async () => {
                           try
                           {
                               while (true)
                                   await logs.SendBinaryAsync(chunk, bulkDone.Token);
                           }
                           // Cut off in the middle of a message, the binding says it was not sent.
                           catch (Exception) when (bulkDone.IsCancellationRequested) { }
                       }, CancellationToken);

            // Long enough for the transfer to fill the link and the buffers in front of it.
            await Task.Delay(TimeSpan.FromMilliseconds(1000), CancellationToken);

            var bulkFrom  = Interlocked.Read(ref bulkBytes);
            var from      = clock.Elapsed;
            var sent      = new Dictionary<Int32, TimeSpan>();
            var count     = (Int32) (Duration / Interval);

            for (var i = 0; i < count; i++)
            {
                sent[i] = clock.Elapsed;
                await meter.SendTextAsync($"rt:{i}", CancellationToken);
                await Task.Delay(Interval, CancellationToken);
            }

            var bulkRate  = (Interlocked.Read(ref bulkBytes) - bulkFrom) / (clock.Elapsed - from).TotalSeconds;

            // The stragglers, behind whatever is still queued.
            var waited = Stopwatch.StartNew();

            while (received.Count < count && waited.Elapsed < TimeSpan.FromSeconds(15))
                await Task.Delay(20, CancellationToken);

            await bulkDone.CancelAsync();
            await bulk.WaitAsync(CancellationToken);

            var latencies = sent.Where (message => received.ContainsKey(message.Key)).
                                 Select(message => received[message.Key] - message.Value).
                                 ToArray();

            return new Measurement(RealtimeShape,
                                   LossRate,
                                   latencies,
                                   count,
                                   bulkRate,
                                   link.Connections,
                                   link.LostUpstream + link.LostDownstream);

        }

        #endregion


        #region ARealtimeChannelOfItsOwn_StaysOnTime_DuringABulkTransferWithLoss_OneOnTheSharedConnectionDoesNot

        [Test]
        [CancelAfter(120000)]
        public async Task ARealtimeChannelOfItsOwn_StaysOnTime_DuringABulkTransferWithLoss_OneOnTheSharedConnectionDoesNot(CancellationToken CancellationToken)
        {

            var shared  = await MeasureAsync(SshChannelShape.Shared,        0.01, TimeSpan.FromSeconds(4), CancellationToken);
            var own     = await MeasureAsync(SshChannelShape.OwnConnection, 0.01, TimeSpan.FromSeconds(4), CancellationToken);

            TestContext.Out.WriteLine(shared);
            TestContext.Out.WriteLine(own);

            Assert.Multiple(() => {

                Assert.That(shared.Latencies,           Has.Length.EqualTo(shared.Sent),  "Every realtime message arrived over the shared connection.");
                Assert.That(own.Latencies,              Has.Length.EqualTo(own.Sent),     "Every realtime message arrived over its own connection.");
                Assert.That(shared.Connections,         Is.EqualTo(1),                   "Every channel on one connection.");
                Assert.That(own.Connections,            Is.EqualTo(2),                   "The realtime channel on a connection of its own.");
                Assert.That(shared.LostSegments,        Is.GreaterThan(0),               "The link lost segments.");
                Assert.That(shared.BulkBytesPerSecond,  Is.GreaterThan(Rate / 20),       "The bulk transfer ran beside the shared realtime channel.");
                Assert.That(own.BulkBytesPerSecond,     Is.GreaterThan(Rate / 20),       "The bulk transfer ran beside the realtime channel of its own.");

                Assert.That(own.P90,                    Is.LessThan(TimeSpan.FromMilliseconds(250)),  "On its own connection, the realtime channel stays on time.");
                Assert.That(shared.Median,              Is.GreaterThan(own.P90),                      "On the shared connection, it does not.");

            });

        }

        #endregion

        #region TheShapes_Measured

        /// <summary>
        /// The table behind H-11: the latencies of both shapes at several loss rates. Run it by name.
        /// </summary>
        [Test]
        [Explicit("A measurement of about a minute, for the white paper's table; the test above is its acceptance.")]
        [CancelAfter(600000)]
        public async Task TheShapes_Measured(CancellationToken CancellationToken)
        {

            foreach (var lossRate in new[] { 0.0, 0.005, 0.01, 0.02 })
                foreach (var shape in new[] { SshChannelShape.Shared, SshChannelShape.OwnConnection })
                    TestContext.Out.WriteLine(await MeasureAsync(shape, lossRate, TimeSpan.FromSeconds(5), CancellationToken));

        }

        #endregion

    }

}
