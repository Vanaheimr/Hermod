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
    /// What a small HTTP message costs in memory.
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

        #region (private) Parse()

        private static HTTPRequest Parse()
        {

            var socket = IPSocket.LocalhostV4(IPPort.Parse(80));

            Assert.That(HTTPRequest.TryParse(
                            DateTimeOffset.UtcNow,
                            new HTTPSource(socket),
                            socket,
                            socket,
                            "GET / HTTP/1.1\r\nHost: localhost",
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
