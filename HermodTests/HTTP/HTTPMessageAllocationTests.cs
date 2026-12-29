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

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP
{

    /// <summary>
    /// What an HTTP message costs in memory.
    ///
    /// A message holds several ConcurrentDictionaries, and one made without a
    /// concurrency level has a lock for every processor of the machine: about
    /// 1 KB each on 16 processors and 3 KB on 64, whether it holds anything or
    /// not. So a request and its response cost more the larger the server was.
    ///
    /// The bound is for any machine. It lies between what the messages cost now,
    /// about 5.5 KB in a Debug build whatever the processors, and what they cost
    /// before on two of them, 7.0 and 8.3 KB.
    /// </summary>
    [TestFixture]
    public class HTTPMessageAllocationTests
    {

        #region (private) BytesPerCall(Work)

        private static Int64 BytesPerCall(Action Work)
        {

            for (var i = 0; i < 100; i++)
                Work();

            var before = GC.GetAllocatedBytesForCurrentThread();

            for (var i = 0; i < 1000; i++)
                Work();

            return (GC.GetAllocatedBytesForCurrentThread() - before) / 1000;

        }

        #endregion

        #region (private) Parse(MoreFields = "")

        private static HTTPRequest Parse(String MoreFields = "")
        {

            var socket = IPSocket.LocalhostV4(IPPort.Parse(80));

            Assert.That(HTTPRequest.TryParse(
                            DateTimeOffset.UtcNow,
                            new HTTPSource(socket),
                            socket,
                            socket,
                            $"GET / HTTP/1.1\r\nHost: localhost{MoreFields}",
                            out var request,
                            out _
                        ),
                        Is.True);

            return request!;

        }

        #endregion


        #region ASmallRequestDoesNotCostALockPerProcessor()

        [Test]
        public void ASmallRequestDoesNotCostALockPerProcessor()

            => Assert.That(BytesPerCall(() => Parse()),
                           Is.LessThan(6200),
                           $"bytes per request, on {Environment.ProcessorCount} processors");

        #endregion

        #region AHeaderFieldIsParsedOnce()

        /// <summary>
        /// What ten more fields cost, for each. The server's parser checked and
        /// split a header section, and the constructor it handed the result to
        /// split it twice more and filled a dictionary of its own, which it then
        /// cleared for the one it had been given: 1338 bytes for each of these in
        /// a Debug build, and 442 since.
        /// </summary>
        [Test]
        public void AHeaderFieldIsParsedOnce()
        {

            var fields  = String.Concat(Enumerable.Range(0, 10).Select(i => $"\r\nX-Field-{i}: {new String('v', 40)}"));
            var few     = BytesPerCall(() => Parse());
            var many    = BytesPerCall(() => Parse(fields));

            Assert.That((many - few) / 10,
                        Is.LessThan(800),
                        "bytes per header field");

        }

        #endregion

        #region (private) ReadBody(Announced, Body)

        /// <summary>
        /// Read a request's body into memory, as HTTPBody does, and say how many
        /// bytes that allocated.
        /// </summary>
        private static Int64 ReadBody(Int32 Announced, Byte[] Body, out Byte[]? Read)
        {

            var socket = IPSocket.LocalhostV4(IPPort.Parse(80));

            Assert.That(HTTPRequest.TryParse(
                            DateTimeOffset.UtcNow,
                            new HTTPSource(socket),
                            socket,
                            socket,
                            $"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {Announced}",
                            out var request,
                            out _,
                            HTTPBodyStream: new MemoryStream(Body)
                        ),
                        Is.True);

            var before = GC.GetAllocatedBytesForCurrentThread();

            Read = request!.HTTPBody;

            return GC.GetAllocatedBytesForCurrentThread() - before;

        }

        #endregion

        #region ABodyHeldInMemoryIsAllocatedOnce()

        /// <summary>
        /// The octets were collected in a MemoryStream, which made arrays for
        /// three times the body. The best of ten, because the pool the segments
        /// are borrowed from may be empty, and is by the first of them.
        /// </summary>
        [Test]
        public void ABodyHeldInMemoryIsAllocatedOnce()
        {

            var body  = new Byte[1024 * 1024 + 5];
            new Random(1).NextBytes(body);

            var best  = Int64.MaxValue;

            for (var i = 0; i < 10; i++)
            {
                best = Math.Min(best, ReadBody(body.Length, body, out var read));
                Assert.That(read.AsSpan().SequenceEqual(body), Is.True, "the body read is the body sent");
            }

            Assert.That(best,
                        Is.LessThan(body.Length * 3L / 2),
                        $"bytes for a body of {body.Length}");

        }

        #endregion

        #region AnAnnouncedLengthAllocatesNothing()

        /// <summary>
        /// Content-Length is what the peer says, and costs it a few digits. Eight
        /// megabytes announced and five octets sent are five octets, and one
        /// segment of 16 KB to read them into.
        /// </summary>
        [Test]
        public void AnAnnouncedLengthAllocatesNothing()

            => Assert.That(ReadBody(8 * 1024 * 1024, "Hello".ToUTF8Bytes(), out _),
                           Is.LessThan(64 * 1024));

        #endregion

        #region ASmallResponseDoesNotCostALockPerProcessor()

        [Test]
        public void ASmallResponseDoesNotCostALockPerProcessor()
        {

            var request  = Parse();
            var content  = "pong".ToUTF8Bytes();

            Assert.That(BytesPerCall(() => _ = new HTTPResponse.Builder(request) {
                                                   HTTPStatusCode  = HTTPStatusCode.OK,
                                                   ContentType     = HTTPContentType.Text.PLAIN,
                                                   Content         = content
                                               }.AsImmutable),
                        Is.LessThan(6200),
                        $"bytes per response, on {Environment.ProcessorCount} processors");

        }

        #endregion

    }

}
