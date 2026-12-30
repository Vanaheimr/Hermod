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

using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP
{

    /// <summary>
    /// A response body that the client holds in memory is bounded by
    /// AHTTPClient.MaxResponseBodySize, as the HTTP/2 client's is by its option
    /// of the same name. It was bounded by nothing, whether it was chunked, had a
    /// Content-Length or went on to the end of the connection, so a server could
    /// make the client hold as much as the server cared to send.
    /// MaxDecodedBodySize did not bound it either: it bounds what decoding makes
    /// of a body.
    ///
    /// Nor may a body take longer than the RequestTimeout, which a chunked one
    /// did: a server that stopped in the middle of it held the client for ever.
    ///
    /// The server is a raw listener, because the point is what a server sends
    /// that means no good.
    /// </summary>
    [TestFixture]
    public class HTTPClientResponseLimitTests
    {

        #region (helpers)

        private const           Int32     Limit        = 1000;

        private static readonly TimeSpan  StepTimeout  = TimeSpan.FromSeconds(30);

        /// <summary>
        /// The ways a body is delimited (RFC 9112, Section 6.3).
        /// </summary>
        public enum Framing
        {
            Chunked,
            ContentLength,
            EndOfConnection
        }

        /// <summary>
        /// Answers every request with the same octets, and counts them.
        /// </summary>
        private sealed class RawServer : IDisposable
        {

            private readonly TcpListener              listener  = new (System.Net.IPAddress.Loopback, 0);
            private readonly CancellationTokenSource  cts       = new ();
            private readonly Byte[]                   answer;
            private readonly Boolean                  close;
            private          Int32                    requests;

            public Int32 Requests
                => Volatile.Read(ref requests);

            public URL URL
                => URL.Parse($"http://127.0.0.1:{((IPEndPoint) listener.LocalEndpoint).Port}");

            /// <param name="Answer">What to answer.</param>
            /// <param name="Close">Whether the connection ends after it. It is held open otherwise, whatever the answer still owes.</param>
            public RawServer(Byte[]   Answer,
                             Boolean  Close   = false)
            {
                answer  = Answer;
                close   = Close;
                listener.Start();
                _ = Task.Run(Accept);
            }

            private async Task Accept()
            {
                try
                {
                    while (true)
                        _ = Serve(await listener.AcceptTcpClientAsync(cts.Token));
                }
                catch (Exception e) when (e is OperationCanceledException or SocketException or ObjectDisposedException)
                { }
            }

            private async Task Serve(TcpClient TCP)
            {

                using var tcp = TCP;

                try
                {

                    var stream = tcp.GetStream();
                    var one    = new Byte[1];
                    var head   = new StringBuilder();

                    while (await stream.ReadAsync(one, cts.Token) == 1)
                    {

                        if (!head.Append((Char) one[0]).ToString().EndsWith("\r\n\r\n"))
                            continue;

                        head.Clear();
                        Interlocked.Increment(ref requests);

                        await stream.WriteAsync(answer, cts.Token);

                        if (close)
                            return;

                    }

                }
                catch (Exception e) when (e is OperationCanceledException or IOException or ObjectDisposedException)
                { }

            }

            public void Dispose()
            {
                cts.Cancel();
                listener.Stop();
            }

        }

        private static Byte[] Body(Int32 Length)

            => [.. Enumerable.Range(0, Length).Select(i => (Byte) (i * 7919 >> 3))];

        /// <summary>
        /// A 200 with the given body, its chunks of 300 octets.
        /// </summary>
        private static Byte[] Answer(Framing Framing, Byte[] Body, String? Fields = null)
        {

            using var answer = new MemoryStream();

            void Text(String Text)
                => answer.Write(Encoding.ASCII.GetBytes(Text));

            Text("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n" + Fields);

            switch (Framing)
            {

                case Framing.Chunked:
                    Text("Transfer-Encoding: chunked\r\n\r\n");
                    foreach (var chunk in Body.Chunk(300))
                    {
                        Text($"{chunk.Length:x}\r\n");
                        answer.Write(chunk);
                        Text("\r\n");
                    }
                    Text("0\r\nX-Trailer: here\r\n\r\n");
                    break;

                case Framing.ContentLength:
                    Text($"Content-Length: {Body.Length}\r\n\r\n");
                    answer.Write(Body);
                    break;

                default:
                    Text("Connection: close\r\n\r\n");
                    answer.Write(Body);
                    break;

            }

            return answer.ToArray();

        }

        private static Byte[] GZip(Byte[] Content)
        {

            using var encoded = new MemoryStream();

            using (var gzip = new GZipStream(encoded, CompressionLevel.Fastest, leaveOpen: true))
                gzip.Write(Content);

            return encoded.ToArray();

        }

        private static void AssertRefused(HTTPResponse Response, RawServer Server, UInt64 Maximum = Limit)
        {

            var text = Encoding.UTF8.GetString(Response.HTTPBody ?? []);

            Assert.Multiple(() => {
                Assert.That(Response.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.ClientError), "no server can have said this");
                Assert.That(text,                     Does.Contain($"maximum of {Maximum} bytes"));
                Assert.That(text,                     Does.Contain(nameof(AHTTPClient.MaxResponseBodySize)), "the caller is told what to change");
                Assert.That(Server.Requests,          Is.EqualTo(1), "the same request would bring the same body, so it is not sent again");
            });

        }

        #endregion


        #region ABodyOfTheLimitIsHandedOver(Framing)

        [TestCase(Framing.Chunked)]
        [TestCase(Framing.ContentLength)]
        [TestCase(Framing.EndOfConnection)]
        public async Task ABodyOfTheLimitIsHandedOver(Framing Framing)
        {

            var body          = Body(Limit);

            using var server  = new RawServer(Answer(Framing, body), Close: Framing == Framing.EndOfConnection);
            using var client  = new HTTPClient(server.URL) { MaxResponseBodySize = Limit };

            var response      = await client.GET(HTTPPath.Root, RequestTimeout: StepTimeout);

            Assert.Multiple(() => {
                Assert.That(response.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.OK));
                Assert.That(response.HTTPBody,        Is.EqualTo(body));
                if (Framing == Framing.Chunked)
                    Assert.That(response.TrailingHeaders["X-Trailer"], Is.EqualTo("here"));
            });

        }

        #endregion

        #region AnOctetMoreIsRefused(Framing)

        [TestCase(Framing.Chunked)]
        [TestCase(Framing.ContentLength)]
        [TestCase(Framing.EndOfConnection)]
        public async Task AnOctetMoreIsRefused(Framing Framing)
        {

            using var server  = new RawServer(Answer(Framing, Body(Limit + 1)), Close: Framing == Framing.EndOfConnection);
            using var client  = new HTTPClient(server.URL) { MaxResponseBodySize = Limit };

            AssertRefused(await client.GET(HTTPPath.Root, RequestTimeout: StepTimeout), server);

            // The client goes on, over a connection without the rest of that body.
            client.MaxResponseBodySize = Limit + 1;

            var response = await client.GET(HTTPPath.Root, RequestTimeout: StepTimeout);

            Assert.That(response.HTTPBody, Is.EqualTo(Body(Limit + 1)));

        }

        #endregion

        #region ADeclaredLengthIsRefusedBeforeTheBody()

        /// <summary>
        /// The server never sends a single octet of the body.
        /// </summary>
        [Test]
        public async Task ADeclaredLengthIsRefusedBeforeTheBody()
        {

            using var server  = new RawServer("HTTP/1.1 200 OK\r\nContent-Length: 1099511627776\r\n\r\n"u8.ToArray());
            using var client  = new HTTPClient(server.URL);

            AssertRefused(
                await client.GET(HTTPPath.Root, RequestTimeout: StepTimeout),
                server,
                AHTTPPDU.DefaultMaxResponseBodySize
            );

        }

        #endregion

        #region AChunkIsRefusedBeforeItsEnd()

        /// <summary>
        /// One chunk of a GByte, of which the server sends no more than an octet
        /// over the limit: a chunk is not collected first and counted afterwards.
        /// </summary>
        [Test]
        public async Task AChunkIsRefusedBeforeItsEnd()
        {

            using var server  = new RawServer([.. "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n40000000\r\n"u8, .. Body(Limit + 1)]);
            using var client  = new HTTPClient(server.URL) { MaxResponseBodySize = Limit };

            AssertRefused(await client.GET(HTTPPath.Root, RequestTimeout: StepTimeout).WaitAsync(StepTimeout), server);

        }

        #endregion

        #region TheAnswerToAHEADHasNoBodyToRefuse()

        /// <summary>
        /// Its Content-Length is that of the answer to a GET (RFC 9110, Section 8.6).
        /// </summary>
        [Test]
        public async Task TheAnswerToAHEADHasNoBodyToRefuse()
        {

            using var server  = new RawServer("HTTP/1.1 200 OK\r\nContent-Length: 1099511627776\r\n\r\n"u8.ToArray());
            using var client  = new HTTPClient(server.URL) { MaxResponseBodySize = Limit };

            var response      = await client.RunRequest(HTTPMethod.HEAD, HTTPPath.Root, RequestTimeout: StepTimeout);

            Assert.Multiple(() => {
                Assert.That(response.HTTPStatusCode,  Is.EqualTo(HTTPStatusCode.OK));
                Assert.That(response.ContentLength,   Is.EqualTo(1099511627776UL));
            });

        }

        #endregion

        #region ADownloadIsNotBound(Framing)

        [TestCase(Framing.Chunked)]
        [TestCase(Framing.ContentLength)]
        [TestCase(Framing.EndOfConnection)]
        public async Task ADownloadIsNotBound(Framing Framing)
        {

            var body               = Body(5 * Limit);

            using var server       = new RawServer(Answer(Framing, body), Close: Framing == Framing.EndOfConnection);
            using var client       = new HTTPClient(server.URL) { MaxResponseBodySize = Limit };
            using var destination  = new MemoryStream();

            var result             = await client.DownloadAsync(HTTPPath.Root, destination, RequestTimeout: StepTimeout);

            Assert.Multiple(() => {
                Assert.That(result.IsComplete,      Is.True, result.Error);
                Assert.That(destination.ToArray(),  Is.EqualTo(body));
            });

        }

        #endregion

        #region ABodyDecodedAsItArrivesIsBoundByWhatComesOut()

        /// <summary>
        /// Such a body is never held as it came, so its MaxDecodedBodySize is the
        /// only limit it has.
        /// </summary>
        [Test]
        public async Task ABodyDecodedAsItArrivesIsBoundByWhatComesOut()
        {

            var body          = Body(5 * Limit);

            using var server  = new RawServer(Answer(Framing.ContentLength, GZip(body), "Content-Encoding: gzip\r\n"));
            using var client  = new HTTPClient(server.URL) {
                                    AutomaticDecompression  = true,
                                    MaxResponseBodySize     = 10
                                };

            var decoded       = await client.GET(HTTPPath.Root, RequestTimeout: StepTimeout);

            Assert.That(decoded.HTTPBody, Is.EqualTo(body));

            client.MaxDecodedBodySize = Limit;

            var refused       = await client.GET(HTTPPath.Root, RequestTimeout: StepTimeout);

            Assert.Multiple(() => {
                Assert.That(refused.HTTPStatusCode,                           Is.EqualTo(HTTPStatusCode.ClientError));
                Assert.That(Encoding.UTF8.GetString(refused.HTTPBody ?? []),  Does.Contain($"maximum of {Limit} bytes"));
                Assert.That(server.Requests,                                  Is.EqualTo(2), "not sent again");
            });

        }

        #endregion

        #region ABodyReadBeforeItIsDecodedIsBoundAsItArrives(Framing, VerifyDigests)

        /// <summary>
        /// A chunked body, and one whose digest is to be checked, are held as they
        /// came before they are decoded.
        /// </summary>
        [TestCase(Framing.Chunked,        false)]
        [TestCase(Framing.ContentLength,  true)]
        public async Task ABodyReadBeforeItIsDecodedIsBoundAsItArrives(Framing Framing, Boolean VerifyDigests)
        {

            using var server  = new RawServer(Answer(Framing, GZip(Body(5 * Limit)), "Content-Encoding: gzip\r\n"));
            using var client  = new HTTPClient(server.URL) {
                                    AutomaticDecompression  = true,
                                    VerifyDigests           = VerifyDigests,
                                    MaxResponseBodySize     = 10
                                };

            AssertRefused(await client.GET(HTTPPath.Root, RequestTimeout: StepTimeout), server, 10);

        }

        #endregion

        #region ABodyThatStopsEndsWithTheRequestTimeout(Framing)

        /// <summary>
        /// Half of the body arrives, and then nothing more, while the connection
        /// stays open.
        /// </summary>
        [TestCase(Framing.Chunked)]
        [TestCase(Framing.ContentLength)]
        [TestCase(Framing.EndOfConnection)]
        public async Task ABodyThatStopsEndsWithTheRequestTimeout(Framing Framing)
        {

            using var server  = new RawServer(Framing switch {
                                                  Framing.Chunked        => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\nHello"u8.ToArray(),
                                                  Framing.ContentLength  => "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nHello"u8.ToArray(),
                                                  _                      => "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nHello"u8.ToArray()
                                              });
            using var client  = new HTTPClient(server.URL);

            var response      = await client.GET(HTTPPath.Root, RequestTimeout: TimeSpan.FromSeconds(1)).WaitAsync(StepTimeout);

            Assert.That(response.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.ClientError), "half a body is not a response");

        }

        #endregion

        #region ThePoolPassesItsLimitOn()

        [Test]
        public async Task ThePoolPassesItsLimitOn()
        {

            var body          = Body(Limit + 1);

            using var server  = new RawServer(Answer(Framing.ContentLength, body));
            var       pool    = new HTTPClientPool(server.URL);

            Assert.That(pool.MaxResponseBodySize, Is.EqualTo(64UL * 1024 * 1024));

            Assert.That((await pool.GET(HTTPPath.Root)).HTTPBody, Is.EqualTo(body));

            // From the next request on, a client that is there already included.
            pool.MaxResponseBodySize = Limit;

            Assert.That((await pool.GET(HTTPPath.Root)).HTTPStatusCode, Is.EqualTo(HTTPStatusCode.ClientError));

        }

        #endregion

    }

}
