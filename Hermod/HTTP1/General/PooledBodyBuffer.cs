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

using System.Buffers;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP
{

    /// <summary>
    /// Collects a body whose size nobody can be trusted about, and gives it back
    /// as one array.
    /// </summary>
    /// <remarks>
    /// The octets are read into segments borrowed from the array pool, each as
    /// large as all before it together, within the limits below. So while a body
    /// arrives, no more than twice of what is there is held, or one segment of
    /// the smallest size, whatever a Content-Length says. The only array made
    /// for a body is the one it ends up in. A MemoryStream, which copies itself
    /// into a larger array whenever it is full, and once more at the end, makes
    /// arrays for three times the body.
    ///
    /// Not thread-safe. Do not dispose it while a read into GetMemory() is
    /// still running: the segment would be somebody else's by then.
    /// </remarks>
    internal sealed class PooledBodyBuffer : IDisposable
    {

        #region Data

        /// <summary>
        /// The size of the first segment.
        /// </summary>
        public const Int32 MinSegmentSize = 16 * 1024;

        /// <summary>
        /// The size no segment exceeds.
        /// </summary>
        public const Int32 MaxSegmentSize = 1024 * 1024;

        private readonly List<Byte[]> segments = [];

        /// <summary>
        /// How much of the last segment is used. All before it are full.
        /// </summary>
        private Int32 used;

        #endregion

        #region Properties

        /// <summary>
        /// The number of octets collected.
        /// </summary>
        public Int64 Length { get; private set; }

        #endregion


        #region GetMemory()

        /// <summary>
        /// Free memory to read the next octets into, never empty.
        /// </summary>
        public Memory<Byte> GetMemory()
        {

            if (segments.Count == 0 || used == segments[^1].Length)
            {

                segments.Add(ArrayPool<Byte>.Shared.Rent(
                                 (Int32) Math.Clamp(Length, MinSegmentSize, MaxSegmentSize)
                             ));

                used = 0;

            }

            return segments[^1].AsMemory(used);

        }

        #endregion

        #region Advance(Count)

        /// <summary>
        /// Keep the given number of octets, which were read into GetMemory().
        /// </summary>
        /// <param name="Count">The number of octets.</param>
        public void Advance(Int32 Count)
        {

            ArgumentOutOfRangeException.ThrowIfNegative(Count);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(Count, segments.Count == 0 ? 0 : segments[^1].Length - used);

            used    += Count;
            Length  += Count;

        }

        #endregion

        #region ToArray()

        /// <summary>
        /// All octets collected, in an array of their own.
        /// </summary>
        public Byte[] ToArray()
        {

            if (Length == 0)
                return [];

            var array   = GC.AllocateUninitializedArray<Byte>(checked((Int32) Length));
            var offset  = 0;

            for (var i = 0; i < segments.Count; i++)
            {

                var length = i < segments.Count - 1
                                 ? segments[i].Length
                                 : used;

                segments[i].AsSpan(0, length).CopyTo(array.AsSpan(offset));
                offset += length;

            }

            return array;

        }

        #endregion

        #region Dispose()

        /// <summary>
        /// Give the segments back.
        /// </summary>
        public void Dispose()
        {

            foreach (var segment in segments)
                ArrayPool<Byte>.Shared.Return(segment);

            segments.Clear();

            used    = 0;
            Length  = 0;

        }

        #endregion

    }

}
