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

namespace org.GraphDefined.Vanaheimr.Hermod.Tests
{

    /// <summary>
    /// A stream whose writes stop on demand, as those to a connection whose buffers are full and whose
    /// other end takes nothing more: from then on a write ends only with its token, or with the stream.
    /// </summary>
    /// <param name="Inner">The stream it is until then.</param>
    internal sealed class StandingStream(Stream Inner) : Stream
    {

        private readonly TaskCompletionSource  closed  = new (TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource  stuck   = new (TaskCreationOptions.RunContinuationsAsynchronously);
        private volatile Boolean               stands;

        /// <summary>
        /// Completes once a write waits.
        /// </summary>
        public Task Stuck
            => stuck.Task;

        /// <summary>
        /// No write gets away any more.
        /// </summary>
        public void Stand()
            => stands = true;

        public override async ValueTask WriteAsync(ReadOnlyMemory<Byte> Buffer, CancellationToken CancellationToken = default)
        {

            if (stands)
            {
                stuck.TrySetResult();
                await closed.Task.WaitAsync(CancellationToken).ConfigureAwait(false);
                throw new IOException("The stream is closed.");
            }

            await Inner.WriteAsync(Buffer, CancellationToken).ConfigureAwait(false);

        }

        public override Task WriteAsync(Byte[] Buffer, Int32 Offset, Int32 Count, CancellationToken CancellationToken)
            => WriteAsync(Buffer.AsMemory(Offset, Count), CancellationToken).AsTask();

        public override ValueTask<Int32> ReadAsync(Memory<Byte> Buffer, CancellationToken CancellationToken = default)
            => Inner.ReadAsync(Buffer, CancellationToken);

        public override Task<Int32> ReadAsync(Byte[] Buffer, Int32 Offset, Int32 Count, CancellationToken CancellationToken)
            => Inner.ReadAsync(Buffer, Offset, Count, CancellationToken);

        public override Task FlushAsync(CancellationToken CancellationToken)
            => Inner.FlushAsync(CancellationToken);

        protected override void Dispose(Boolean Disposing)
        {

            if (Disposing)
            {
                closed.TrySetResult();
                Inner.Dispose();
            }

            base.Dispose(Disposing);

        }

        public override Boolean  CanRead   => true;
        public override Boolean  CanWrite  => true;
        public override Boolean  CanSeek   => false;
        public override Int64    Length    => throw new NotSupportedException();
        public override Int64    Position  { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void   Flush    ()                                        => Inner.Flush();
        public override Int32  Read     (Byte[] Buffer, Int32 Offset, Int32 Count) => Inner.Read(Buffer, Offset, Count);
        public override void   Write    (Byte[] Buffer, Int32 Offset, Int32 Count) => throw new NotSupportedException();
        public override Int64  Seek     (Int64 Offset, SeekOrigin Origin)          => throw new NotSupportedException();
        public override void   SetLength(Int64 Value)                              => throw new NotSupportedException();

    }

}
