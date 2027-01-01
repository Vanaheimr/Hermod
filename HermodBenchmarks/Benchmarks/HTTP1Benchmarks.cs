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

using System.Text;

using BenchmarkDotNet.Attributes;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Benchmarks
{

    [MemoryDiagnoser]
    public class HTTP1Benchmarks
    {

        private Byte[] getRequestBytes  = [];
        private Byte[] postRequestBytes = [];

        [GlobalSetup]
        public void Setup()
        {

            getRequestBytes = Encoding.UTF8.GetBytes(
                "GET /api/v1/stations/DE-ABC-001/status?verbose=true HTTP/1.1\r\n" +
                "Host: api.example.org\r\n" +
                "User-Agent: HermodBenchmark/1.0\r\n" +
                "Accept: application/json\r\n" +
                "Accept-Encoding: br, gzip\r\n" +
                "Connection: keep-alive\r\n" +
                "\r\n"
            );

            postRequestBytes = Encoding.UTF8.GetBytes(
                "POST /api/v1/sessions/start HTTP/1.1\r\n" +
                "Host: api.example.org\r\n" +
                "User-Agent: HermodBenchmark/1.0\r\n" +
                "Content-Type: application/json; charset=utf-8\r\n" +
                "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig\r\n" +
                "X-Request-Id: 0194f0a1-7c2b-7000-8000-000000000001\r\n" +
                "Content-Length: 42\r\n" +
                "Connection: keep-alive\r\n" +
                "\r\n"
            );

        }

        [Benchmark(Baseline = true)]
        public Boolean ParseGetRequest()
            => HTTPRequest.TryParse(getRequestBytes, out _);

        [Benchmark]
        public Boolean ParsePostRequestHeaders()
            => HTTPRequest.TryParse(postRequestBytes, out _);

    }

}
