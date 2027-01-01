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

using System.Diagnostics;
using System.Net.Sockets;
using System.Threading.Channels;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests
{

    /// <summary>
    /// One direction of an emulated link: its bottleneck, its delay and its losses.
    /// </summary>
    /// <param name="BytesPerSecond">The rate of the bottleneck, shared by every connection over the link.</param>
    /// <param name="Delay">The one-way delay of a segment, once it has left the bottleneck.</param>
    /// <param name="QueueTime">How much the bottleneck's queue holds, as the time it takes to send it all.</param>
    /// <param name="LossRate">The probability that a segment is lost on the way, beside the ones the full queue drops.</param>
    /// <param name="Recovery">How much later a lost segment arrives, retransmitted.</param>
    /// <param name="SegmentSize">The most a segment carries.</param>
    /// <param name="MaxWindow">The most one connection has on its way, whatever its congestion window: its receive window.</param>
    internal sealed record LinkDirection(Double    BytesPerSecond,
                                         TimeSpan  Delay,
                                         TimeSpan  QueueTime,
                                         Double    LossRate     = 0,
                                         TimeSpan  Recovery     = default,
                                         Int32     SegmentSize  = 1448,
                                         Int32     MaxWindow    = 1024 * 1024);


    /// <summary>
    /// A link between a client and a server, emulated in the process: a TCP proxy on the loopback
    /// interface that passes every connection through a bottleneck of its own rate, a delay, and
    /// losses.
    /// </summary>
    /// <remarks>
    /// It models what TCP makes of a lossy path, not the packets themselves:
    /// <list type="bullet">
    ///   <item>Every connection's segments leave through one bottleneck per direction, one after the
    ///   other at its rate, as through the queue of a router. A segment that finds the queue holding
    ///   more than <see cref="LinkDirection.QueueTime"/> is dropped (drop-tail), and so is one in
    ///   <see cref="LinkDirection.LossRate"/> on the way.</item>
    ///   <item>A lost segment arrives <see cref="LinkDirection.Recovery"/> later, as its
    ///   retransmission would, and every later segment of its connection waits for it, because TCP
    ///   delivers in order: head-of-line blocking. The other connections are not held up.</item>
    ///   <item>Every connection has a congestion window as TCP Reno has: it starts at ten segments,
    ///   doubles every round trip in slow start, then grows by a segment every round trip, and is
    ///   halved on a loss, once per round trip. What a connection has on its way never exceeds it,
    ///   nor <see cref="LinkDirection.MaxWindow"/>; the rest waits in the sender's socket buffers.
    ///   The window grows as segments arrive, not as their acknowledgements would come back.</item>
    /// </list>
    /// Arrival times are kept to within the granularity of the system's timers, 15.6 ms on Windows
    /// by default.
    /// </remarks>
    internal sealed class TcpLinkEmulator : IAsyncDisposable
    {

        #region (private) Bottleneck

        /// <summary>
        /// The bottleneck of one direction, which every connection's segments pass in turn.
        /// </summary>
        private sealed class Bottleneck(LinkDirection Direction)
        {

            private readonly Object  sync = new();
            private TimeSpan         free;

            /// <summary>
            /// Queue a segment: when it will have left the bottleneck, and whether the queue was too
            /// full to take it. A dropped segment takes no place in the queue; it leaves when the queue
            /// as it is has left, and its retransmission is the caller's to add.
            /// </summary>
            public (TimeSpan Departure, Boolean Dropped) Enqueue(TimeSpan Now, Int32 Bytes)
            {
                lock (sync)
                {

                    var start = free > Now ? free : Now;

                    if (start - Now > Direction.QueueTime)
                        return (start, true);

                    free = start + TimeSpan.FromSeconds(Bytes / Direction.BytesPerSecond);

                    return (free, false);

                }
            }

        }

        #endregion

        #region (private) CongestionWindow

        /// <summary>
        /// The congestion window of one direction of one connection, as TCP Reno keeps it.
        /// </summary>
        private sealed class CongestionWindow(LinkDirection Direction)
        {

            private readonly Object         sync      = new();
            private readonly SemaphoreSlim  room      = new (0);
            private readonly TimeSpan       roundTrip = Direction.Delay * 2;
            private          Double         window    = 10 * Direction.SegmentSize;
            private          Double         threshold = Double.MaxValue;
            private          Int64          onTheWay;
            private          TimeSpan?      lastCut;

            /// <summary>
            /// Wait until another segment fits into the window.
            /// </summary>
            public async Task WaitForRoomAsync(CancellationToken CancellationToken)
            {
                while (true)
                {

                    lock (sync)
                        if (onTheWay + Direction.SegmentSize <= Math.Min(window, Direction.MaxWindow))
                            return;

                    await room.WaitAsync(CancellationToken).ConfigureAwait(false);

                }
            }

            /// <summary>
            /// Nobody waits for room any more: there is nobody left to send to.
            /// </summary>
            public void Open()
            {

                lock (sync)
                    onTheWay = Int64.MinValue / 2;

                room.Release();

            }

            public void OnSent(Int32 Bytes)
            {
                lock (sync)
                    onTheWay += Bytes;
            }

            /// <summary>
            /// A segment arrived: it is no longer on its way, and the window grows - by the segment in
            /// slow start, by a segment per window after.
            /// </summary>
            public void OnDelivered(Int32 Bytes)
            {

                lock (sync)
                {

                    onTheWay -= Bytes;

                    window   += window < threshold
                                    ? Bytes
                                    : (Double) Direction.SegmentSize * Bytes / window;

                }

                room.Release();

            }

            /// <summary>
            /// A segment was lost: the window is halved, once per round trip.
            /// </summary>
            public void OnLoss(TimeSpan Now)
            {
                lock (sync)
                {

                    if (lastCut is TimeSpan cut && Now - cut < roundTrip)
                        return;

                    threshold  = Math.Max(window / 2, 2 * Direction.SegmentSize);
                    window     = threshold;
                    lastCut    = Now;

                }
            }

        }

        #endregion

        #region Data

        private readonly Stopwatch                clock         = Stopwatch.StartNew();
        private readonly TcpListener              listener;
        private readonly System.Net.IPEndPoint    target;
        private readonly LinkDirection            upstream;
        private readonly LinkDirection            downstream;
        private readonly Bottleneck               up;
        private readonly Bottleneck               down;
        private readonly Int32                    seed;
        private readonly CancellationTokenSource  stopping      = new ();
        private readonly List<Task>               connections   = [];
        private readonly List<Socket>             sockets       = [];
        private readonly Object                   sync          = new ();
        private readonly TaskCompletionSource     standing      = new (TaskCreationOptions.RunContinuationsAsynchronously);
        private          Task?                    accepting;
        private volatile Boolean                  stands;
        private          Int32                    accepted;
        private          Int64                    lostUp;
        private          Int64                    lostDown;

        #endregion

        #region Properties

        /// <summary>
        /// The port the link listens on: connect here instead of to the server.
        /// </summary>
        public IPPort  Port         { get; }

        /// <summary>
        /// How many connections went over the link.
        /// </summary>
        public Int32   Connections  => Volatile.Read(ref accepted);

        /// <summary>
        /// How many segments were lost from the client to the server, dropped by the full queue or on the way.
        /// </summary>
        public Int64   LostUpstream    => Interlocked.Read(ref lostUp);

        /// <summary>
        /// How many segments were lost from the server to the client, dropped by the full queue or on the way.
        /// </summary>
        public Int64   LostDownstream  => Interlocked.Read(ref lostDown);

        #endregion

        #region Constructor(s)

        private TcpLinkEmulator(IPPort         Target,
                                LinkDirection  Upstream,
                                LinkDirection  Downstream,
                                Int32          Seed)
        {

            this.target      = new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, Target.ToInt32());
            this.upstream    = Upstream;
            this.downstream  = Downstream;
            this.up          = new Bottleneck(Upstream);
            this.down        = new Bottleneck(Downstream);
            this.seed        = Seed;

            this.listener    = new TcpListener(System.Net.IPAddress.Loopback, 0);
            this.listener.Start();

            this.Port        = IPPort.Parse(((System.Net.IPEndPoint) listener.LocalEndpoint).Port.ToString());

        }

        #endregion


        #region (static) Start(Target, Upstream, Downstream, Seed = 1)

        /// <summary>
        /// Start a link to the server on the given loopback port.
        /// </summary>
        /// <param name="Target">The port of the server on the loopback interface.</param>
        /// <param name="Upstream">The direction from the client to the server.</param>
        /// <param name="Downstream">The direction from the server to the client.</param>
        /// <param name="Seed">The seed of the losses, so that a run can be repeated.</param>
        public static TcpLinkEmulator Start(IPPort         Target,
                                            LinkDirection  Upstream,
                                            LinkDirection  Downstream,
                                            Int32          Seed = 1)
        {

            var link = new TcpLinkEmulator(Target, Upstream, Downstream, Seed);

            link.accepting = link.AcceptAsync(link.stopping.Token);

            return link;

        }

        #endregion


        #region Stand()

        /// <summary>
        /// From here on nothing arrives any more, in either direction, and no connection is closed: a
        /// link that was cut somewhere on the way. What is sent fills the sender's buffers.
        /// </summary>
        public void Stand()
            => stands = true;

        #endregion


        #region (private) AcceptAsync(CancellationToken)

        private async Task AcceptAsync(CancellationToken CancellationToken)
        {
            try
            {
                while (true)
                {

                    var client  = await listener.AcceptSocketAsync(CancellationToken).ConfigureAwait(false);
                    var number  = Interlocked.Increment(ref accepted);
                    var server  = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };

                    client.NoDelay = true;

                    lock (sync)
                    {
                        sockets.Add(client);
                        sockets.Add(server);
                    }

                    await server.ConnectAsync(target, CancellationToken).ConfigureAwait(false);

                    var connection = Task.WhenAll(PumpAsync(client, server, up,   upstream,   new Random(seed * 7919 + number * 2),     () => Interlocked.Increment(ref lostUp),   CancellationToken),
                                                  PumpAsync(server, client, down, downstream, new Random(seed * 7919 + number * 2 + 1), () => Interlocked.Increment(ref lostDown), CancellationToken));

                    lock (sync)
                        connections.Add(connection);

                }
            }
            catch (OperationCanceledException) { }
            catch (SocketException)            { }
            catch (ObjectDisposedException)    { }

            // Stopped between two accepts: "Not listening".
            catch (InvalidOperationException) when (CancellationToken.IsCancellationRequested) { }
        }

        #endregion

        #region (private) PumpAsync(From, To, Bottleneck, Direction, Random, Lost, CancellationToken)

        /// <summary>
        /// Carry one direction of one connection: read its segments as its congestion window allows,
        /// queue them at the bottleneck, and hand each to the other end once it has arrived - in order.
        /// </summary>
        private async Task PumpAsync(Socket             From,
                                     Socket             To,
                                     Bottleneck         Bottleneck,
                                     LinkDirection      Direction,
                                     Random             Random,
                                     Action             Lost,
                                     CancellationToken  CancellationToken)
        {

            var window    = new CongestionWindow(Direction);
            var segments  = Channel.CreateUnbounded<(TimeSpan Arrival, Byte[] Data)>(new UnboundedChannelOptions { SingleReader = true, SingleWriter = true });
            var delivery  = DeliverAsync(segments.Reader, From, To, window, CancellationToken);
            var last      = TimeSpan.Zero;
            var buffer    = new Byte[Direction.SegmentSize];

            try
            {
                while (!delivery.IsCompleted)
                {

                    await window.WaitForRoomAsync(CancellationToken).ConfigureAwait(false);

                    var read = await From.ReceiveAsync(buffer, SocketFlags.None, CancellationToken).ConfigureAwait(false);

                    if (read == 0)
                        break;

                    var now                   = clock.Elapsed;
                    var (departure, dropped)  = Bottleneck.Enqueue(now, read);
                    var arrival               = departure + Direction.Delay;

                    if (dropped || (Direction.LossRate > 0 && Random.NextDouble() < Direction.LossRate))
                    {
                        arrival += Direction.Recovery;
                        window.OnLoss(now);
                        Lost();
                    }

                    // In order: nothing overtakes a segment that is still on its way.
                    if (arrival < last)
                        arrival = last;

                    last = arrival;

                    window.OnSent(read);
                    segments.Writer.TryWrite((arrival, buffer[..read]));

                }
            }
            catch (OperationCanceledException) { }
            catch (SocketException)            { }
            catch (ObjectDisposedException)    { }
            finally
            {
                segments.Writer.TryComplete();
            }

            await delivery.ConfigureAwait(false);

            try
            {
                To.Shutdown(SocketShutdown.Send);
            }
            catch (SocketException)         { }
            catch (ObjectDisposedException) { }

        }

        #endregion

        #region (private) DeliverAsync(Segments, From, To, Window, CancellationToken)

        private async Task DeliverAsync(ChannelReader<(TimeSpan Arrival, Byte[] Data)>  Segments,
                                        Socket                                           From,
                                        Socket                                           To,
                                        CongestionWindow                                 Window,
                                        CancellationToken                                CancellationToken)
        {
            try
            {
                await foreach (var (arrival, data) in Segments.ReadAllAsync(CancellationToken).ConfigureAwait(false))
                {

                    var wait = arrival - clock.Elapsed;

                    if (wait > TimeSpan.Zero)
                        await Task.Delay(wait, CancellationToken).ConfigureAwait(false);

                    if (stands)
                        await standing.Task.WaitAsync(CancellationToken).ConfigureAwait(false);

                    await To.SendAsync(data, SocketFlags.None, CancellationToken).ConfigureAwait(false);

                    Window.OnDelivered(data.Length);

                }
            }
            catch (OperationCanceledException) { }

            // The other end is gone. The sender is told so, as TCP would with a reset: read no further
            // and left open, its connection stood, and whoever closed it waited for it to take the rest.
            catch (Exception exception) when (exception is SocketException or ObjectDisposedException)
            {
                From.Dispose();
                Window.Open();
            }
        }

        #endregion


        #region DisposeAsync()

        public async ValueTask DisposeAsync()
        {

            stopping.Cancel();
            listener.Stop();

            Socket[]  open;
            Task[]    running;

            lock (sync)
            {
                open     = [.. sockets];
                running  = [.. connections];
            }

            foreach (var socket in open)
                socket.Dispose();

            if (accepting is not null)
                await accepting.ConfigureAwait(false);

            await Task.WhenAll(running).ConfigureAwait(false);

            stopping.Dispose();

        }

        #endregion

    }

}
