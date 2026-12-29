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

using BenchmarkDotNet.Attributes;

using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Benchmarks
{

    [MemoryDiagnoser]
    public class WebSocketFrameBenchmarks
    {

        private Byte[] smallPayload       = [];
        private Byte[] mediumPayload      = [];
        private Byte[] maskingKey         = [ 0x37, 0xFA, 0x21, 0x3D ];
        private Byte[] smallMaskedWire    = [];
        private Byte[] mediumUnmaskedWire = [];
        private Byte[] mediumMaskedWire   = [];

        [GlobalSetup]
        public void Setup()
        {

            smallPayload  = new Byte[64];
            mediumPayload = new Byte[4096];

            new Random(42).NextBytes(smallPayload);
            new Random(43).NextBytes(mediumPayload);

            smallMaskedWire = WebSocketFrame.Binary(
                                  smallPayload,
                                  WebSocketFrame.Fin.Final,
                                  WebSocketFrame.MaskStatus.On,
                                  maskingKey
                              ).ToByteArray();

            mediumUnmaskedWire = WebSocketFrame.Binary(
                                     mediumPayload,
                                     WebSocketFrame.Fin.Final,
                                     WebSocketFrame.MaskStatus.Off
                                 ).ToByteArray();

            mediumMaskedWire = WebSocketFrame.Binary(
                                   mediumPayload,
                                   WebSocketFrame.Fin.Final,
                                   WebSocketFrame.MaskStatus.On,
                                   maskingKey
                               ).ToByteArray();

        }

        [Benchmark]
        public Byte[] EncodeSmallMasked64B()
            => WebSocketFrame.Binary(
                   smallPayload,
                   WebSocketFrame.Fin.Final,
                   WebSocketFrame.MaskStatus.On,
                   maskingKey
               ).ToByteArray();

        [Benchmark]
        public Byte[] EncodeMediumMasked4KB()
            => WebSocketFrame.Binary(
                   mediumPayload,
                   WebSocketFrame.Fin.Final,
                   WebSocketFrame.MaskStatus.On,
                   maskingKey
               ).ToByteArray();

        [Benchmark]
        public Boolean ParseSmallMasked64B()
            => WebSocketFrame.TryParse(smallMaskedWire, out _, out _, out _);

        [Benchmark]
        public Boolean ParseMediumUnmasked4KB()
            => WebSocketFrame.TryParse(mediumUnmaskedWire, out _, out _, out _);

        [Benchmark]
        public Boolean ParseMediumMasked4KB()
            => WebSocketFrame.TryParse(mediumMaskedWire, out _, out _, out _);

    }

}
