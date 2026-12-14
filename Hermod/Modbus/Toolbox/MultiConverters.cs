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

using System.Buffers.Binary;

namespace org.GraphDefined.Vanaheimr.Hermod.Modbus.Toolbox
{

    public static class MultiConverters
    {

        public static Int16[] NetworkBytesToHostInt16(Byte[] networkBytes)
        {

            ArgumentNullException.ThrowIfNull(networkBytes);

            var span   = networkBytes.AsSpan();
            var result = new Int16[span.Length / 2];

            for (var i = 0; i < result.Length; i++)
                result[i] = BinaryPrimitives.ReadInt16BigEndian(span.Slice(i * 2, 2));

            return result;

        }

        public static UInt16[] NetworkBytesToHostUInt16(Byte[] networkBytes)
        {

            ArgumentNullException.ThrowIfNull(networkBytes);

            var span   = networkBytes.AsSpan();
            var result = new UInt16[span.Length / 2];

            for (var i = 0; i < result.Length; i++)
                result[i] = BinaryPrimitives.ReadUInt16BigEndian(span.Slice(i * 2, 2));

            return result;

        }

        public static Single[] NetworkBytesToHostSingle(Byte[] networkBytes)
        {

            ArgumentNullException.ThrowIfNull(networkBytes);

            var span   = networkBytes.AsSpan();
            var result = new Single[span.Length / 4];

            for (var i = 0; i < result.Length; i++)
                result[i] = BinaryPrimitives.ReadSingleBigEndian(span.Slice(i * 4, 4));

            return result;

        }

        public static UInt32[] NetworkBytesToHostUInt32(Byte[] networkBytes)
        {

            ArgumentNullException.ThrowIfNull(networkBytes);

            var span   = networkBytes.AsSpan();
            var result = new UInt32[span.Length / 4];

            for (var i = 0; i < result.Length; i++)
                result[i] = BinaryPrimitives.ReadUInt32BigEndian(span.Slice(i * 4, 4));

            return result;

        }

        public static Int32[] NetworkBytesToHostInt32(Byte[] networkBytes)
        {

            ArgumentNullException.ThrowIfNull(networkBytes);

            var span   = networkBytes.AsSpan();
            var result = new Int32[span.Length / 4];

            for (var i = 0; i < result.Length; i++)
                result[i] = BinaryPrimitives.ReadInt32BigEndian(span.Slice(i * 4, 4));

            return result;

        }

    }

}
