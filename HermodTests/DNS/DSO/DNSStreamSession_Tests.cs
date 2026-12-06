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

using System.Collections.Concurrent;

using Microsoft.Extensions.Logging.Abstractions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DSO
{

    /// <summary>
    /// The session of one DNS stream connection against what Stop does at the
    /// same time: a session counts as established while the response that
    /// establishes it is written, so that a Retry Delay follows that response;
    /// and when the session ends, the stream goes only once no write is
    /// running on it.
    /// </summary>
    /// <remarks>
    /// The server lets go of the session first and closes the stream right
    /// after. A Retry Delay that Stop sends meanwhile ran on: an SslStream that
    /// is disposed under a running write throws what it happens upon -
    /// InvalidOperationException, "only allowed using a successfully
    /// authenticated context" -, and that came out of DNSServer.Stop() in a
    /// Debian under load (2026-12-06). A stream that holds its writes until it
    /// is told, and fails a held write when it is disposed, makes that race the
    /// only way the test can go.
    /// </remarks>
    [TestFixture]
    public class DNSStreamSession_Tests
    {

        #region (private) HeldStream

        /// <summary>
        /// Takes every write at once, until <see cref="HoldWrites"/>: from then
        /// on a write waits until the stream is disposed or the write cancelled.
        /// Disposed under a write, it fails that write as an SslStream does.
        /// </summary>
        /// <remarks>
        /// A cancelled write ends a little after the cancel, as on a socket,
        /// which learns of it from the operating system - not within the cancel,
        /// as an awaited task would.
        /// </remarks>
        private sealed class HeldStream : Stream
        {

            private static readonly TimeSpan       UnwindingACancelledWrite = TimeSpan.FromMilliseconds(200);

            private readonly TaskCompletionSource  released  = new (TaskCreationOptions.RunContinuationsAsynchronously);
            private volatile Boolean               holding;
            private volatile Boolean               disposed;
            private          Int32                 writing;

            public TaskCompletionSource     AWriteIsHeld          { get; } = new (TaskCreationOptions.RunContinuationsAsynchronously);
            public Boolean                  DisposedUnderAWrite   { get; private set; }

            /// <summary>
            /// The messages written to the end, in their order, without their
            /// length prefix.
            /// </summary>
            public ConcurrentQueue<Byte[]>  Written               { get; } = new ();

            public void HoldWrites()
                => holding = true;

            public void ReleaseWrites()
                => released.TrySetResult();

            public override async ValueTask WriteAsync(ReadOnlyMemory<Byte> Buffer, CancellationToken CancellationToken = default)
            {

                ObjectDisposedException.ThrowIf(disposed, this);

                if (!holding)
                {
                    Written.Enqueue(Buffer[2..].ToArray());
                    return;
                }

                Interlocked.Increment(ref writing);

                try
                {

                    AWriteIsHeld.TrySetResult();

                    try
                    {
                        await released.Task.WaitAsync(CancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        await Task.Delay(UnwindingACancelledWrite, CancellationToken.None).ConfigureAwait(false);
                        throw;
                    }

                    if (disposed)
                        throw new InvalidOperationException("This operation is only allowed using a successfully authenticated context.");

                    Written.Enqueue(Buffer[2..].ToArray());

                }
                finally
                {
                    Interlocked.Decrement(ref writing);
                }

            }

            public override Task FlushAsync(CancellationToken CancellationToken)
                => Task.CompletedTask;

            protected override void Dispose(Boolean Disposing)
            {

                if (Volatile.Read(ref writing) > 0)
                    DisposedUnderAWrite = true;

                disposed = true;
                released.TrySetResult();

                base.Dispose(Disposing);

            }

            public override Boolean  CanRead   => false;
            public override Boolean  CanSeek   => false;
            public override Boolean  CanWrite  => true;
            public override Int64    Length    => throw new NotSupportedException();
            public override Int64    Position  { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

            public override void   Flush() { }
            public override Int32  Read (Byte[] Buffer, Int32 Offset, Int32 Count) => throw new NotSupportedException();
            public override Int64  Seek (Int64 Offset, SeekOrigin Origin)           => throw new NotSupportedException();
            public override void   SetLength(Int64 Value)                           => throw new NotSupportedException();
            public override void   Write(Byte[] Buffer, Int32 Offset, Int32 Count)  => throw new NotSupportedException();

        }

        #endregion

        #region (private static) NewSession(Stream) / EstablishedSession(Stream)

        private static readonly Byte[] Keepalive = DSOMessage.Request(0x0D50, new DSOKeepaliveTLV(TimeSpan.FromSeconds(15), TimeSpan.FromHours(1))).ToByteArray();

        private static DNSStreamSession NewSession(Stream Stream)

            => new (Stream,
                    new IPSocket(IPvXAddress.Any, IPPort.Parse(53)),
                    new DNSServerOptions(),
                    NullLogger.Instance,
                    CancellationToken.None);

        private static async Task<DNSStreamSession> EstablishedSession(Stream Stream)
        {

            var session = NewSession(Stream);

            await session.ProcessDSOAsync(Keepalive);

            Assert.That(session.IsEstablished, Is.True, "a DSO session established by a Keepalive");

            return session;

        }

        private static DSOMessage Parsed(Byte[] Message)
        {

            Assert.That(DSOMessage.TryParse(Message, out var message, out var failure), Is.True, failure?.ToString());

            return message!;

        }

        #endregion


        #region ARetryDelay_FollowsTheResponseThatEstablishesTheSession()

        /// <summary>
        /// Stop comes while the response to the Keepalive that establishes the
        /// session is being written. The session is established already - a
        /// client that has its response would otherwise find a server that
        /// skips it, and gets no Retry Delay at all -, and the Retry Delay goes
        /// out after the response, not before it.
        /// </summary>
        [Test]
        public async Task ARetryDelay_FollowsTheResponseThatEstablishesTheSession()
        {

            var stream   = new HeldStream();
            var session  = NewSession(stream);

            stream.HoldWrites();

            var establishing = session.ProcessDSOAsync(Keepalive);

            await stream.AWriteIsHeld.Task.WaitAsync(TimeSpan.FromSeconds(10));

            Assert.That(session.IsEstablished, Is.True, "established while its response is written");

            var retryDelay = session.SendRetryDelayAsync(TimeSpan.FromSeconds(5), DNSResponseCodes.NoError);

            stream.ReleaseWrites();

            await establishing.WaitAsync(TimeSpan.FromSeconds(10));
            await retryDelay.  WaitAsync(TimeSpan.FromSeconds(10));

            var written = stream.Written.Select(Parsed).ToArray();

            Assert.That(written.Select(message => (message.Kind, message.TLVs.FirstOrDefault()?.Type)),
                        Is.EqualTo(new (DSOMessageKind, DSOType?)[] {
                            (DSOMessageKind.Response,       DSOType.Keepalive),
                            (DSOMessageKind.Unidirectional, DSOType.RetryDelay)
                        }),
                        "the Keepalive response, then the Retry Delay");

            await session.DisposeAsync();

        }

        #endregion


        #region ARetryDelayBeingWritten_EndsBeforeTheStreamGoes()

        /// <summary>
        /// The client goes while Stop writes it a Retry Delay: the session ends,
        /// then the stream is closed, as in DNSServer.HandleFramedDNSStreamAsync
        /// and its callers - and the Retry Delay neither fails nor runs on into
        /// the closing of the stream.
        /// </summary>
        [Test]
        public async Task ARetryDelayBeingWritten_EndsBeforeTheStreamGoes()
        {

            var stream   = new HeldStream();
            var session  = await EstablishedSession(stream);

            stream.HoldWrites();

            var retryDelay = session.SendRetryDelayAsync(TimeSpan.FromSeconds(5), DNSResponseCodes.NoError);

            await stream.AWriteIsHeld.Task.WaitAsync(TimeSpan.FromSeconds(10));

            // The connection ends: first the session, then the stream.
            await session.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10));
            stream.Dispose();

            Assert.Multiple(() => {

                Assert.That(async () => await retryDelay.WaitAsync(TimeSpan.FromSeconds(10)), Throws.Nothing, "the Retry Delay that Stop sends");
                Assert.That(stream.DisposedUnderAWrite,                                       Is.False,       "the stream was closed while a write ran on it");
                Assert.That(session.Ended.IsCompleted,                                        Is.True,        "the session has ended");

            });

        }

        #endregion

    }

}
