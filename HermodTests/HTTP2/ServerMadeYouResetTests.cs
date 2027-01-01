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

using System.Buffers.Binary;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.HTTP2;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP2
{

    /// <summary>
    /// What a client gets the server to do without paying for it: requests whose
    /// streams are reset while their handlers run.
    ///
    /// "MadeYouReset" (CVE-2025-8671): the client opens a request, and then sends
    /// a frame on its stream that is a stream error, so that the server resets it.
    /// A stream that was reset does not count against MAX_CONCURRENT_STREAMS, but
    /// its handler may run on. The guard against Rapid Reset (CVE-2023-44487)
    /// counted the client's own RST_STREAMs only: 5000 handlers ran at once on
    /// one connection, where the limit is 100 streams.
    ///
    /// Now a reset the client made the server send counts like the client's own,
    /// and a new stream is refused once twice MAX_CONCURRENT_STREAMS handlers run,
    /// whatever has become of their streams.
    ///
    /// A refused request leaves the connection as it was: its header block is
    /// decoded, and what the client had sent after it is discarded.
    /// </summary>
    [TestFixture]
    public class ServerMadeYouResetTests
    {

        #region (helpers)

        /// <summary>
        /// The server's MAX_CONCURRENT_STREAMS.
        /// </summary>
        private const Int32 MaxConcurrentStreams = 100;

        /// <summary>
        /// Handlers of "/stuck" that run until <see cref="Release"/>, whatever
        /// becomes of their stream: not every handler can stop at once, or looks
        /// at its token. Any other path is answered "other".
        /// </summary>
        private sealed class StuckHandlers
        {

            private readonly TaskCompletionSource  release = new(TaskCreationOptions.RunContinuationsAsynchronously);
            private          Int32                 started;
            private          Int32                 ended;

            public Int32 Started
                => Volatile.Read(ref started);

            public Int32 Ended
                => Volatile.Read(ref ended);

            public void Release()
                => release.TrySetResult();

            private async Task RunAsync()
            {
                Interlocked.Increment(ref started);
                await release.Task;
                Interlocked.Increment(ref ended);
            }

            public async Task<(List<(String Name, String Value)> ResponseHeaders, Byte[]? ResponseBody)>

                Buffered(UInt32                             StreamId,
                         List<(String Name, String Value)>  Headers,
                         Byte[]?                            Body,
                         CancellationToken                  CancellationToken)

            {

                if (PathOf(Headers) == "/stuck")
                    await RunAsync();

                return ([(":status", "200")], Encoding.ASCII.GetBytes(Headers.FirstOrDefault(header => header.Name == "x-marker").Value ?? "other"));

            }

            public async Task Streaming(IHTTP2RequestStream   Request,
                                        IHTTP2ResponseStream  Response,
                                        CancellationToken     CancellationToken)
            {

                if (PathOf(Request.Headers) == "/stuck")
                    await RunAsync();

                await Response.WriteHeadersAsync([(":status", "200")], CancellationToken);
                await Response.CompleteAsync();

            }

            private static String PathOf(IEnumerable<(String Name, String Value)> Headers)
                => Headers.First(header => header.Name == ":path").Value;

        }

        private static Task<PipedH2ServerConnection> StartAsync(StuckHandlers Handlers, Boolean Streaming = false)

            => PipedH2ServerConnection.StartAsync(Handlers.Buffered,
                                                  Streaming ? Handlers.Streaming : null);

        /// <summary>
        /// The code of the GOAWAY the server ended the connection with, or null if
        /// it still answers a ping.
        /// </summary>
        private static async Task<HTTP2ErrorCode?> GoAwayAsync(PipedH2ServerConnection Peer)
        {

            try
            {
                await Peer.PingAsync();
                return null;
            }
            catch (Exception e) when (e is EndOfStreamException or IOException or InvalidOperationException)
            { }

            var goAway = Peer.FramesOn(0).First(frame => frame.Frame.Type == HTTP2FrameType.GOAWAY).Frame;

            return (HTTP2ErrorCode) BinaryPrimitives.ReadUInt32BigEndian(goAway.Payload.AsSpan(4, 4));

        }

        /// <summary>
        /// A frame that is a stream error on the stream of a request.
        /// </summary>
        private static HTTP2Frame Offence(String Kind, UInt32 StreamId)

            => Kind switch {

                   "WINDOW_UPDATE of 0"              => HTTP2Frame.CreateWindowUpdate(StreamId, 0),

                   "WINDOW_UPDATE past 2^31-1"       => HTTP2Frame.CreateWindowUpdate(StreamId, 0x7FFFFFFF),

                   "DATA after END_STREAM"           => HTTP2Frame.CreateData(StreamId, [1]),

                   "PRIORITY of the wrong length"    => new HTTP2Frame {
                                                            Type      = HTTP2FrameType.PRIORITY,
                                                            StreamId  = StreamId,
                                                            Length    = 4,
                                                            Payload   = new Byte[4]
                                                        },

                   "PRIORITY depending on itself"    => new HTTP2Frame {
                                                            Type      = HTTP2FrameType.PRIORITY,
                                                            StreamId  = StreamId,
                                                            Length    = 5,
                                                            Payload   = [0, 0, (Byte) (StreamId >> 8), (Byte) StreamId, 16]
                                                        },

                   _                                 => throw new ArgumentException(Kind, nameof(Kind))

               };

        #endregion


        #region ResetsTheClientProvokes_EndTheConnection(Offence, Streaming)

        /// <summary>
        /// Requests, each followed by a frame that makes the server reset it: the
        /// connection ends with ENHANCE_YOUR_CALM as early as it does for a client
        /// that resets them itself, and no more handlers were started.
        /// </summary>
        [Test]
        public async Task ResetsTheClientProvokes_EndTheConnection([Values("WINDOW_UPDATE of 0",
                                                                           "WINDOW_UPDATE past 2^31-1",
                                                                           "DATA after END_STREAM",
                                                                           "PRIORITY of the wrong length",
                                                                           "PRIORITY depending on itself")]  String   Kind,
                                                                   [Values]                                  Boolean  Streaming)
        {

            var handlers = new StuckHandlers();

            await using var peer = await StartAsync(handlers, Streaming);

            try
            {

                try
                {
                    for (var i = 0; i < 60; i++)
                    {
                        var streamId = (UInt32) (2 * i + 1);
                        await peer.RequestAsync(streamId, "/stuck");
                        await peer.SendAsync   (Offence(Kind, streamId));
                    }
                }
                catch (Exception e) when (e is IOException or InvalidOperationException)
                {
                    // The server has ended the connection already.
                }

                var goAway = await GoAwayAsync(peer);

                Assert.Multiple(() =>
                {
                    Assert.That(goAway,            Is.EqualTo(HTTP2ErrorCode.ENHANCE_YOUR_CALM),  "how the server ended the connection");
                    Assert.That(handlers.Started,  Is.LessThanOrEqualTo(20),                      "handlers started");
                });

            }
            finally
            {
                handlers.Release();
            }

        }

        #endregion

        #region AFewStreamErrors_ConnectionGoesOn()

        /// <summary>
        /// A client some of whose requests are stream errors, one in four, is no
        /// attacker: each is reset, and the connection goes on.
        /// </summary>
        [Test]
        public async Task AFewStreamErrors_ConnectionGoesOn()
        {

            var handlers = new StuckHandlers();

            await using var peer = await StartAsync(handlers);

            try
            {

                for (var i = 0; i < 60; i++)
                {

                    var streamId = (UInt32) (2 * i + 1);

                    if (i % 4 == 3)
                    {
                        await peer.RequestAsync(streamId, "/stuck");
                        await peer.SendAsync   (Offence("WINDOW_UPDATE of 0", streamId));
                        Assert.That(await peer.ReadToResetAsync(streamId),  Is.EqualTo(HTTP2ErrorCode.PROTOCOL_ERROR),  $"reset of stream {streamId}");
                    }
                    else
                    {
                        await peer.RequestAsync(streamId, "/other");
                        Assert.That((await peer.TryResponseAsync(streamId, PipedH2ServerConnection.StepTimeout))?.Status,  Is.EqualTo("200"),  $"response on stream {streamId}");
                    }

                }

                Assert.That(await GoAwayAsync(peer),  Is.Null,  "how the server ended the connection");

            }
            finally
            {
                handlers.Release();
            }

        }

        #endregion

        #region HandlersThatOutliveTheirStreams_AreBounded(Streaming)

        /// <summary>
        /// A client resets every other request, which the guard on the ratio lets
        /// pass, and the handlers of those run on. A new stream is refused once
        /// twice MAX_CONCURRENT_STREAMS handlers run. REFUSED_STREAM says that the
        /// request was not processed, so the client may repeat it (RFC 9113,
        /// Section 8.7), and once the handlers have ended, it is served.
        /// </summary>
        [Test]
        public async Task HandlersThatOutliveTheirStreams_AreBounded([Values] Boolean Streaming)
        {

            var handlers = new StuckHandlers();

            await using var peer = await StartAsync(handlers, Streaming);

            try
            {

                // As many answered requests as may be reset later, all of them first.
                // The handler of an answered request counts until its task has ended,
                // a little after its response. With one before each "/stuck", as it
                // was here, that handler could hold the last place under load, and the
                // request was refused with 199 stuck.
                var streamId = 1U;
                var answered = 0;
                var accepted = 0;
                var refused  = 0;
                var bounded  = false;

                while (answered < 3 * MaxConcurrentStreams && refused < 250)
                {

                    await peer.RequestAsync(streamId, "/other");

                    if (await peer.TryResponseAsync(streamId, PipedH2ServerConnection.StepTimeout) is not null)
                        answered++;

                    else
                    {
                        refused++;
                        await Task.Delay(20);
                    }

                    streamId += 2;

                }

                while (accepted < 3 * MaxConcurrentStreams && refused < 250 && !bounded)
                {

                    await peer.RequestAsync(streamId, "/stuck");
                    await peer.PingAsync();

                    if (!peer.FramesOn(streamId).Any(frame => frame.Frame.Type == HTTP2FrameType.RST_STREAM))
                    {
                        await peer.SendAsync(HTTP2Frame.CreateRstStream(streamId, HTTP2ErrorCode.CANCEL));
                        accepted++;
                    }

                    // The bound, unless a handler of the requests above has not quite
                    // ended, or the last one stuck has not begun: the server counts a
                    // handler before its task runs. Then the request is repeated, as a
                    // client may after REFUSED_STREAM.
                    else
                    {

                        refused++;
                        bounded = handlers.Started >= 2 * MaxConcurrentStreams;

                        if (!bounded)
                            await Task.Delay(20);

                    }

                    streamId += 2;

                }

                var goAway  = await GoAwayAsync(peer);
                var reset   = peer.FramesOn(streamId - 2).FirstOrDefault(frame => frame.Frame.Type == HTTP2FrameType.RST_STREAM)?.ToString();

                Assert.Multiple(() =>
                {
                    Assert.That(goAway,            Is.Null,                                    "how the server ended the connection");
                    Assert.That(handlers.Started,  Is.EqualTo(2 * MaxConcurrentStreams),       "handlers running at once");
                    Assert.That(reset,             Is.EqualTo("RST_STREAM REFUSED_STREAM"),    "the answer to the request past them");
                });

                handlers.Release();

                // A handler is counted until its task has ended, a little after
                // it has said so itself.
                Assert.That(await H2.EventuallyAsync(() => handlers.Ended == 2 * MaxConcurrentStreams),  Is.True,  "the handlers ended");

                PipedH2ServerConnection.Response? served = null;

                for (var i = 0; i < 100 && served is null; i++)
                {

                    await peer.RequestAsync(streamId, "/other");
                    served    = await peer.TryResponseAsync(streamId, PipedH2ServerConnection.StepTimeout);
                    streamId += 2;

                    if (served is null)
                        await Task.Delay(20);

                }

                Assert.That(served?.Status,  Is.EqualTo("200"),  "the response, once the handlers had ended");

            }
            finally
            {
                handlers.Release();
            }

        }

        #endregion

        #region RefusedRequest_LeavesTheConnectionAsItWas(FragmentSize)

        /// <summary>
        /// A request past MAX_CONCURRENT_STREAMS, with a field the client's encoder
        /// adds to its dynamic table, and a body sent before the client could read
        /// the RST_STREAM. The header block is decoded, or the two tables would
        /// differ from then on; the body and the trailers are discarded, not taken
        /// for frames on an idle stream. A later request that refers to the field
        /// gets it, and none of the connection's window is held back.
        /// </summary>
        [Test]
        public async Task RefusedRequest_LeavesTheConnectionAsItWas([Values(null, 8)] Int32? FragmentSize)
        {

            var handlers = new StuckHandlers();

            await using var peer = await StartAsync(handlers);

            try
            {

                for (var i = 0; i < MaxConcurrentStreams; i++)
                    await peer.RequestAsync((UInt32) (2 * i + 1), "/stuck");

                var refused  = (UInt32) (2 * MaxConcurrentStreams + 1);

                List<(String Name, String Value)> Fields(String Method)
                    => [(":method", Method), (":scheme", "http"), (":authority", "localhost"), (":path", "/other"), ("x-marker", "kept in step")];

                await peer.SendHeadersAsync(refused, Fields("POST"), EndStream: false, FragmentSize: FragmentSize);
                await peer.SendAsync       (HTTP2Frame.CreateData(refused, "a body"u8.ToArray()));
                await peer.SendHeadersAsync(refused, [("x-checksum", "0123456789")], EndStream: true);

                var goAway   = await GoAwayAsync(peer);

                Assert.Multiple(() =>
                {

                    Assert.That(goAway,                           Is.Null,       "how the server ended the connection");

                    Assert.That(peer.FramesOn(refused).Select(frame => frame.ToString()),
                                                                  Is.EqualTo(new[] { "RST_STREAM REFUSED_STREAM" }),
                                                                                 "what the server sent on the refused stream");

                    Assert.That(peer.ConnectionWindowHeldBack(),  Is.EqualTo(0),  "connection window held back for the discarded body");

                });

                handlers.Release();

                Assert.That(await peer.TryResponseAsync(1, PipedH2ServerConnection.StepTimeout),  Is.Not.Null,  "the first response");

                await peer.SendHeadersAsync(refused + 2, Fields("GET"), EndStream: true);

                var next = await peer.TryResponseAsync(refused + 2, PipedH2ServerConnection.StepTimeout);

                Assert.Multiple(() =>
                {
                    Assert.That(next?.Status,  Is.EqualTo("200"),           "status of the next response");
                    Assert.That(next?.Body,    Is.EqualTo("kept in step"),  "the field, as the next request's handler got it");
                });

            }
            finally
            {
                handlers.Release();
            }

        }

        #endregion

    }

}
