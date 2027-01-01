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

using BenchmarkDotNet.Attributes;

using org.GraphDefined.Vanaheimr.Hermod.HTTP3.Qpack;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Benchmarks
{

    [MemoryDiagnoser]
    public class QpackBenchmarks
    {

        private HeaderField[] requestHeaders  = [];
        private HeaderField[] responseHeaders = [];
        private Byte[]        encodedRequest  = [];
        private Byte[]        encodedResponse = [];

        [GlobalSetup]
        public void Setup()
        {

            requestHeaders = [
                new HeaderField(":method",         "GET"),
                new HeaderField(":scheme",         "https"),
                new HeaderField(":authority",      "api.example.org"),
                new HeaderField(":path",           "/api/v1/stations/DE-ABC-001/status"),
                new HeaderField("accept",          "application/json"),
                new HeaderField("accept-encoding", "gzip, deflate, br"),
                new HeaderField("user-agent",      "Hermod-HTTP3/1.0"),
                new HeaderField("x-trace-id",      "0194f0a17c2b70008000000000000001")
            ];

            responseHeaders = [
                new HeaderField(":status",         "200"),
                new HeaderField("content-type",    "application/json; charset=utf-8"),
                new HeaderField("cache-control",   "no-cache"),
                new HeaderField("content-length",  "1284"),
                new HeaderField("server",          "Hermod/HTTP3")
            ];

            encodedRequest  = QpackEncoder.Encode(requestHeaders);
            encodedResponse = QpackEncoder.Encode(responseHeaders);

        }

        [Benchmark]
        public Byte[] EncodeRequestHeaders()
            => QpackEncoder.Encode(requestHeaders);

        [Benchmark]
        public QpackResult DecodeRequestHeaders()
            => QpackDecoder.Decode(encodedRequest, out _);

        [Benchmark]
        public Byte[] EncodeResponseHeaders()
            => QpackEncoder.Encode(responseHeaders);

        [Benchmark]
        public QpackResult DecodeResponseHeaders()
            => QpackDecoder.Decode(encodedResponse, out _);

    }

}
