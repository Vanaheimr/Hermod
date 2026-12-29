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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP
{

    /// <summary>
    /// The buffer a body held in memory is collected in: what goes in comes out,
    /// wherever a segment ends.
    /// </summary>
    [TestFixture]
    public class PooledBodyBufferTests
    {

        #region WhatWasReadIsWhatComesOut(Length, ReadSize)

        /// <summary>
        /// The lengths lie on, before and after the ends of segments: the first
        /// ends at 16 KB, the next ones where the sum has doubled, and from 2 MB
        /// on each has 1 MB.
        /// </summary>
        [Test]
        public void WhatWasReadIsWhatComesOut([Values(0, 1, 16383, 16384, 16385, 32768, 32769, 1048576, 2097152, 2097153, 5000000)]  Int32  Length,
                                              [Values(1000, 16384, Int32.MaxValue)]                                                  Int32  ReadSize)
        {

            var body = new Byte[Length];
            new Random(Length).NextBytes(body);

            using var buffer  = new PooledBodyBuffer();
            var       offset  = 0;

            while (offset < Length)
            {

                var memory  = buffer.GetMemory();
                Assert.That(memory.Length, Is.GreaterThan(0), "a read into no memory would look like the end of the body");

                var read    = Math.Min(Math.Min(memory.Length, ReadSize), Length - offset);
                body.AsSpan(offset, read).CopyTo(memory.Span);
                buffer.Advance(read);
                offset     += read;

            }

            Assert.That(buffer.Length,                                 Is.EqualTo(Length));
            Assert.That(buffer.ToArray().AsSpan().SequenceEqual(body), Is.True);

        }

        #endregion

        #region NoSegmentIsLargerThanWhatIsThereAlready()

        /// <summary>
        /// Memory grows with what has arrived: beyond the first segment none is
        /// larger than all octets before it, and none larger than 1 MB.
        /// </summary>
        [Test]
        public void NoSegmentIsLargerThanWhatIsThereAlready()
        {

            using var buffer = new PooledBodyBuffer();

            for (var i = 0; i < 12; i++)
            {

                var memory = buffer.GetMemory();

                Assert.That(memory.Length,
                            Is.LessThanOrEqualTo(Math.Clamp(buffer.Length, PooledBodyBuffer.MinSegmentSize, PooledBodyBuffer.MaxSegmentSize)));

                buffer.Advance(memory.Length);

            }

        }

        #endregion

        #region MoreThanThereWasRoomForIsRefused()

        [Test]
        public void MoreThanThereWasRoomForIsRefused()
        {

            using var buffer  = new PooledBodyBuffer();
            var       room    = buffer.GetMemory().Length;

            Assert.That(() => buffer.Advance(room + 1),  Throws.InstanceOf<ArgumentOutOfRangeException>());
            Assert.That(() => buffer.Advance(-1),        Throws.InstanceOf<ArgumentOutOfRangeException>());
            Assert.That(buffer.Length,                   Is.Zero);

        }

        #endregion

    }

}
