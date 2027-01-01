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

using System.Net.Sockets;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP
{

    /// <summary>
    /// The two limits of a request body: MaxHTTPBodySize, of 64 bits and 4 GByte
    /// by default, for what is streamed by HTTPBodyStream, and
    /// MaxBufferedHTTPBodySize, 8 MByte by default, for what HTTPBody holds in
    /// memory - each said by the HTTP server and narrowed by an HTTP API for its
    /// own requests. Content-Length may be any number of 64 bits (RFC 9110,
    /// Section 8.6); a body larger than the limit is answered with 413 (RFC
    /// 9110, Section 15.5.14).
    /// </summary>
    [TestFixture]
    public class HTTPBodyLimitsTests
    {

        #region Data

        private HTTPServer? server;

        private UInt64?     contentLengthSeen;

        #endregion

        #region TearDown()

        [TearDown]
        public async Task TearDown()
        {

            if (server is not null)
                await server.DisposeAsync();

            server             = null;
            contentLengthSeen  = null;

        }

        #endregion


        #region (private) Start(MaxHTTPBodySize, MaxBufferedHTTPBodySize, Configure)

        /// <summary>
        /// A server with /echo, which answers with what HTTPBody holds, and
        /// /count, which reads HTTPBodyStream to its end and answers with how
        /// many bytes it read - at the root, and below /small, an HTTP API of
        /// its own that the given delegate may give limits of its own.
        /// </summary>
        private HTTPServer Start(UInt64?           MaxHTTPBodySize           = null,
                                 UInt64?           MaxBufferedHTTPBodySize   = null,
                                 Action<HTTPAPI>?  ConfigureSmall            = null,
                                 UInt64?           MaxDiscardedHTTPBodySize  = null,
                                 TimeSpan?         ReceiveTimeout            = null,
                                 TimeSpan?         BodyReadTimeout           = null)
        {

            server = new HTTPServer(
                         IPAddress:                 IPv4Address.Localhost,
                         TCPPort:                   IPPort.Zero,
                         AutoStart:                 true,
                         ReceiveTimeout:            ReceiveTimeout,
                         MaxHTTPBodySize:           MaxHTTPBodySize,
                         MaxBufferedHTTPBodySize:   MaxBufferedHTTPBodySize,
                         BodyReadTimeout:           BodyReadTimeout,
                         MaxDiscardedHTTPBodySize:  MaxDiscardedHTTPBodySize
                     );

            server.AddHTTPAPI();

            // A handler that never reads the body, and would keep the connection.
            server.AddMethodCallback(
                HTTPHostname.Any,
                HTTPMethod.POST,
                HTTPPath.Parse("/ignore"),
                HTTPDelegate: request => Task.FromResult(
                                  new HTTPResponse.Builder(request) {
                                      HTTPStatusCode  = HTTPStatusCode.NoContent
                                  }.AsImmutable
                              )
            );

            var small = server.AddHTTPAPI(HTTPPath.Parse("/small"));
            ConfigureSmall?.Invoke(small);

            foreach (var prefix in new[] { "", "/small" })
            {

                server.AddMethodCallback(
                    HTTPHostname.Any,
                    HTTPMethod.POST,
                    HTTPPath.Parse(prefix + "/echo"),
                    HTTPDelegate: request => Task.FromResult(
                                      new HTTPResponse.Builder(request) {
                                          HTTPStatusCode  = HTTPStatusCode.OK,
                                          ContentType     = HTTPContentType.Application.OCTETSTREAM,
                                          Content         = request.HTTPBody ?? [],
                                          Connection      = ConnectionType.Close
                                      }.AsImmutable
                                  )
                );

                server.AddMethodCallback(
                    HTTPHostname.Any,
                    HTTPMethod.POST,
                    HTTPPath.Parse(prefix + "/count"),
                    HTTPDelegate: async request => {

                                      contentLengthSeen = request.ContentLength;

                                      // What a streaming handler does: read what
                                      // there is, and nothing of it kept.
                                      if (request.ContentLength > 1024 * 1024)
                                          return new HTTPResponse.Builder(request) {
                                                     HTTPStatusCode  = HTTPStatusCode.Accepted,
                                                     Connection      = ConnectionType.Close
                                                 }.AsImmutable;

                                      var    buffer = new Byte[4096];
                                      UInt64 count  = 0;
                                      Int32  read;

                                      while (request.HTTPBodyStream is not null &&
                                             (read = await request.HTTPBodyStream.ReadAsync(buffer)) > 0)
                                          count += (UInt64) read;

                                      return new HTTPResponse.Builder(request) {
                                                 HTTPStatusCode  = HTTPStatusCode.OK,
                                                 ContentType     = HTTPContentType.Text.PLAIN,
                                                 Content         = count.ToString().ToUTF8Bytes(),
                                                 Connection      = ConnectionType.Close
                                             }.AsImmutable;

                                  }
                );

            }

            return server;

        }

        #endregion

        #region (private static) Send(Port, Path, Body, Chunked) / SendHead(Port, Head)

        /// <summary>
        /// POST the given body, with a Content-Length or in one chunk, and the
        /// answer: its head as text and its body as text.
        /// </summary>
        private static Task<(String Head, String Body)> Send(IPPort   Port,
                                                             String   Path,
                                                             Byte[]   Body,
                                                             Boolean  Chunked = false)

            => Exchange(Port,
                        [.. Encoding.ASCII.GetBytes($"POST {Path} HTTP/1.1\r\nHost: localhost\r\n" +
                                                    (Chunked
                                                         ? "Transfer-Encoding: chunked\r\n\r\n" + $"{Body.Length:x}\r\n"
                                                         : $"Content-Length: {Body.Length}\r\n\r\n")),
                         .. Body,
                         .. (Chunked ? "\r\n0\r\n\r\n"u8.ToArray() : [])],
                        CloseAfterSending: false);

        private static async Task<(String Head, String Body)> Exchange(IPPort             Port,
                                                                       Byte[]             Request,
                                                                       Boolean            CloseAfterSending,
                                                                       CancellationToken  CancellationToken = default)
        {

            using var client = new TcpClient(AddressFamily.InterNetwork);
            await client.ConnectAsync(System.Net.IPAddress.Loopback, Port.ToInt32(), CancellationToken);

            await using var stream = client.GetStream();
            await stream.WriteAsync(Request, CancellationToken);

            if (CloseAfterSending)
                client.Client.Shutdown(SocketShutdown.Send);

            using var received = new MemoryStream();
            using var timeout  = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));

            var buffer = new Byte[8192];

            try
            {
                Int32 read;
                while ((read = await stream.ReadAsync(buffer, timeout.Token)) > 0)
                    received.Write(buffer, 0, read);
            }
            catch (OperationCanceledException) when (!CancellationToken.IsCancellationRequested)
            { }
            catch (IOException)
            { }

            var all  = received.ToArray();
            var end  = all.AsSpan().IndexOf("\r\n\r\n"u8);

            return end < 0
                       ? (Encoding.ASCII.GetString(all), "")
                       : (Encoding.ASCII.GetString(all, 0, end), Encoding.UTF8.GetString(all[(end + 4)..]));

        }

        private static Byte[] Bytes(Int32 Count)
            => [.. Enumerable.Repeat((Byte) 'x', Count)];

        #endregion


        #region The_Defaults_Are_Four_GByte_Streamed_And_Eight_MByte_Buffered()

        [Test]
        public void The_Defaults_Are_Four_GByte_Streamed_And_Eight_MByte_Buffered()
        {

            var defaults = new HTTPServer(IPAddress: IPv4Address.Localhost, TCPPort: IPPort.Zero);

            Assert.Multiple(() => {
                Assert.That(defaults.MaxHTTPBodySize,          Is.EqualTo(4UL * 1024 * 1024 * 1024));
                Assert.That(defaults.MaxBufferedHTTPBodySize,  Is.EqualTo(8UL * 1024 * 1024));
            });

        }

        #endregion

        #region Any_Number_Of_64_Bits_Is_A_Limit_And_A_Buffer_No_Larger_Than_An_Array()

        [Test]
        public void Any_Number_Of_64_Bits_Is_A_Limit_And_A_Buffer_No_Larger_Than_An_Array()
        {

            Assert.Multiple(() => {

                Assert.That(new HTTPServer(IPAddress: IPv4Address.Localhost, TCPPort: IPPort.Zero, MaxHTTPBodySize: UInt64.MaxValue).MaxHTTPBodySize,
                            Is.EqualTo(UInt64.MaxValue));

                Assert.That(new HTTPServer(IPAddress: IPv4Address.Localhost, TCPPort: IPPort.Zero, MaxBufferedHTTPBodySize: (UInt64) Array.MaxLength).MaxBufferedHTTPBodySize,
                            Is.EqualTo((UInt64) Array.MaxLength));

                Assert.That(() => new HTTPServer(IPAddress: IPv4Address.Localhost, TCPPort: IPPort.Zero, MaxHTTPBodySize: 0),
                            Throws.TypeOf<ArgumentOutOfRangeException>());

                Assert.That(() => new HTTPServer(IPAddress: IPv4Address.Localhost, TCPPort: IPPort.Zero, MaxBufferedHTTPBodySize: 0),
                            Throws.TypeOf<ArgumentOutOfRangeException>());

                Assert.That(() => new HTTPServer(IPAddress: IPv4Address.Localhost, TCPPort: IPPort.Zero, MaxBufferedHTTPBodySize: (UInt64) Array.MaxLength + 1),
                            Throws.TypeOf<ArgumentOutOfRangeException>());

            });

        }

        #endregion

        #region A_Content_Length_Beyond_Four_GByte_Is_Taken_Where_The_Server_Says_So()

        /// <summary>
        /// Content-Length 5 GByte: refused with 413 at the default, and handed
        /// to the handler where the server takes 6 GByte - which Int32 could
        /// not say.
        /// </summary>
        [Test]
        public async Task A_Content_Length_Beyond_Four_GByte_Is_Taken_Where_The_Server_Says_So()
        {

            var fiveGByte = 5UL * 1024 * 1024 * 1024;
            var head      = Encoding.ASCII.GetBytes($"POST /count HTTP/1.1\r\nHost: localhost\r\nContent-Length: {fiveGByte}\r\n\r\nxyz");

            var atDefault = Start();
            var refused   = await Exchange(atDefault.TCPPort, head, CloseAfterSending: true);

            Assert.Multiple(() => {
                Assert.That(refused.Head,       Does.StartWith("HTTP/1.1 413"), refused.Head);
                Assert.That(refused.Body,       Does.Contain("4294967296"));
                Assert.That(contentLengthSeen,  Is.Null, "the handler is not asked");
            });

            await TearDown();

            var larger    = Start(MaxHTTPBodySize: 6UL * 1024 * 1024 * 1024);
            var taken     = await Exchange(larger.TCPPort, head, CloseAfterSending: true);

            Assert.Multiple(() => {
                Assert.That(taken.Head,         Does.Not.StartWith("HTTP/1.1 413"), taken.Head);
                Assert.That(contentLengthSeen,  Is.EqualTo(fiveGByte));
            });

        }

        #endregion

        #region A_Buffered_Body_Is_Held_To_Its_Own_Limit_And_A_Streamed_One_Is_Not()

        [TestCase(false)]
        [TestCase(true)]
        public async Task A_Buffered_Body_Is_Held_To_Its_Own_Limit_And_A_Streamed_One_Is_Not(Boolean Chunked)
        {

            var started   = Start(MaxBufferedHTTPBodySize: 16);

            var buffered  = await Send(started.TCPPort, "/echo",  Bytes(17), Chunked);
            var streamed  = await Send(started.TCPPort, "/count", Bytes(17), Chunked);
            var fits      = await Send(started.TCPPort, "/echo",  Bytes(16), Chunked);

            Assert.Multiple(() => {
                Assert.That(buffered.Head,  Does.StartWith("HTTP/1.1 413"), buffered.Head);
                Assert.That(buffered.Body,  Does.Contain("\"maximumBytes\": 16").Or.Contain("\"maximumBytes\":16"));
                Assert.That(streamed.Head,  Does.StartWith("HTTP/1.1 200"), streamed.Head);
                Assert.That(streamed.Body,  Is.EqualTo("17"));
                Assert.That(fits.Head,      Does.StartWith("HTTP/1.1 200"), fits.Head);
                Assert.That(fits.Body,      Has.Length.EqualTo(16));
            });

        }

        #endregion

        #region An_HTTP_API_Narrows_The_Limits_For_Its_Own_Requests()

        [TestCase(false)]
        [TestCase(true)]
        public async Task An_HTTP_API_Narrows_The_Limits_For_Its_Own_Requests(Boolean Chunked)
        {

            var started   = Start(ConfigureSmall: small => {
                                small.MaxHTTPBodySize          = 10;
                                small.MaxBufferedHTTPBodySize  = 5;
                            });

            var streamed  = await Send(started.TCPPort, "/small/count", Bytes(11), Chunked);
            var buffered  = await Send(started.TCPPort, "/small/echo",  Bytes(6),  Chunked);
            var fits      = await Send(started.TCPPort, "/small/count", Bytes(10), Chunked);
            var elsewhere = await Send(started.TCPPort, "/count",       Bytes(11), Chunked);

            Assert.Multiple(() => {
                Assert.That(streamed.Head,   Does.StartWith("HTTP/1.1 413"), streamed.Head);
                Assert.That(buffered.Head,   Does.StartWith("HTTP/1.1 413"), buffered.Head);
                Assert.That(fits.Head,       Does.StartWith("HTTP/1.1 200"), fits.Head);
                Assert.That(fits.Body,       Is.EqualTo("10"));
                Assert.That(elsewhere.Head,  Does.StartWith("HTTP/1.1 200"), elsewhere.Head);
                Assert.That(elsewhere.Body,  Is.EqualTo("11"));
            });

        }

        #endregion

        #region A_Small_Body_Left_Unread_Keeps_The_Connection()

        /// <summary>
        /// Two requests one after the other on one connection, each with a body
        /// of a kilobyte its handler does not read: the server reads and throws
        /// away what is left of the first, and answers the second as well.
        /// </summary>
        [Test]
        public async Task A_Small_Body_Left_Unread_Keeps_The_Connection()
        {

            var started  = Start();
            var one      = $"POST /ignore HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1024\r\n\r\n{new String('x', 1024)}";

            var answer   = await Exchange(started.TCPPort, Encoding.ASCII.GetBytes(one + one), CloseAfterSending: true);
            var all      = answer.Head + "\r\n\r\n" + answer.Body;

            Assert.That(all.Split("HTTP/1.1 204").Length - 1, Is.EqualTo(2), all);

        }

        #endregion

        #region A_Large_Body_Left_Unread_Ends_The_Connection_Without_Waiting_For_It()

        /// <summary>
        /// Content-Length 100 MByte, a handler that reads none of it, and a
        /// client that sends two kilobytes and waits: the server reads no more
        /// than it throws away for a connection - a kilobyte here -, answers with
        /// "Connection: close" and closes the connection, rather than waiting
        /// for the rest of a body nobody wants (RFC 9112, Section 9.6).
        /// </summary>
        [Test]
        public async Task A_Large_Body_Left_Unread_Ends_The_Connection_Without_Waiting_For_It()
        {

            var started  = Start(MaxDiscardedHTTPBodySize: 1024);
            var watch    = System.Diagnostics.Stopwatch.StartNew();

            var answer   = await Exchange(started.TCPPort,
                                          Encoding.ASCII.GetBytes($"POST /ignore HTTP/1.1\r\nHost: localhost\r\nContent-Length: {100 * 1024 * 1024}\r\n\r\n{new String('x', 2048)}"),
                                          CloseAfterSending: false);

            Assert.Multiple(() => {
                Assert.That(answer.Head,     Does.StartWith("HTTP/1.1 204"), answer.Head);
                Assert.That(answer.Head,     Does.Contain("Connection: close").IgnoreCase);
                Assert.That(watch.Elapsed,   Is.LessThan(TimeSpan.FromSeconds(5)), "the connection ended at once, not after the read timeout");
                Assert.That(started.MaxDiscardedHTTPBodySize, Is.EqualTo(1024));
            });

        }

        #endregion

        #region A_Body_Left_Unread_Is_Not_Waited_For_Longer_Than_The_Receive_Timeout()

        /// <summary>
        /// A body that would be thrown away to keep the connection - a kilobyte -,
        /// a server that gives a body an hour, as one for uploads does, and a
        /// client that sends ten bytes of it and stops: the answer comes once the
        /// receive timeout is up, with "Connection: close", not in an hour. A
        /// client that trickles a body nobody reads holds the connection no longer.
        /// </summary>
        [Test]
        [CancelAfter(30000)]
        public async Task A_Body_Left_Unread_Is_Not_Waited_For_Longer_Than_The_Receive_Timeout(CancellationToken CancellationToken)
        {

            var started  = Start(ReceiveTimeout:   TimeSpan.FromSeconds(1),
                                 BodyReadTimeout:  TimeSpan.FromHours(1));

            var watch    = System.Diagnostics.Stopwatch.StartNew();

            var answer   = await Exchange(started.TCPPort,
                                          Encoding.ASCII.GetBytes($"POST /ignore HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1024\r\n\r\n{new String('x', 10)}"),
                                          CloseAfterSending: false,
                                          CancellationToken: CancellationToken);

            Assert.Multiple(() => {
                Assert.That(answer.Head,             Does.StartWith("HTTP/1.1 204"), answer.Head);
                Assert.That(answer.Head,             Does.Contain("Connection: close").IgnoreCase);
                Assert.That(watch.Elapsed,           Is.LessThan(TimeSpan.FromSeconds(10)), "waited for the rest of the body");
                Assert.That(started.DiscardTimeout,  Is.EqualTo(TimeSpan.FromSeconds(1)));
            });

        }

        #endregion

        #region The_DiscardTimeout_Is_The_Shorter_Of_Receive_And_Body_Timeout()

        [TestCase(30,   null, 30)]
        [TestCase(30,   3600, 30)]
        [TestCase(30,   5,    5)]
        [TestCase(-1,   3600, 3600)]
        [TestCase(30,   -1,   30)]
        public void The_DiscardTimeout_Is_The_Shorter_Of_Receive_And_Body_Timeout(Int32 Receive, Int32? Body, Int32 Expected)
        {

            static TimeSpan Seconds(Int32 Value)
                => Value < 0 ? Timeout.InfiniteTimeSpan : TimeSpan.FromSeconds(Value);

            var httpServer = new HTTPServer(IPAddress:        IPv4Address.Localhost,
                                            TCPPort:          IPPort.Zero,
                                            ReceiveTimeout:   Seconds(Receive),
                                            BodyReadTimeout:  Body is Int32 body ? Seconds(body) : null);

            Assert.That(httpServer.DiscardTimeout, Is.EqualTo(Seconds(Expected)));

        }

        #endregion

        #region The_Default_Throws_Away_A_MByte()

        [Test]
        public void The_Default_Throws_Away_A_MByte()

            => Assert.That(new HTTPServer(IPAddress: IPv4Address.Localhost, TCPPort: IPPort.Zero).MaxDiscardedHTTPBodySize,
                           Is.EqualTo(1024UL * 1024));

        #endregion

        #region An_HTTP_API_Cannot_Widen_The_Servers_Limits()

        [Test]
        public async Task An_HTTP_API_Cannot_Widen_The_Servers_Limits()
        {

            var started   = Start(MaxHTTPBodySize:          10,
                                  MaxBufferedHTTPBodySize:  5,
                                  ConfigureSmall:           small => {
                                      small.MaxHTTPBodySize          = 1000;
                                      small.MaxBufferedHTTPBodySize  = 1000;
                                  });

            var streamed  = await Send(started.TCPPort, "/small/count", Bytes(11));
            var buffered  = await Send(started.TCPPort, "/small/echo",  Bytes(6));

            Assert.Multiple(() => {
                Assert.That(streamed.Head,  Does.StartWith("HTTP/1.1 413"), streamed.Head);
                Assert.That(buffered.Head,  Does.StartWith("HTTP/1.1 413"), buffered.Head);
            });

        }

        #endregion

    }

}
