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

using System.Buffers.Binary;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod
{

    /// <summary>
    /// What a TLS server said first: its ServerHello, or the alert it sent
    /// instead of one. Both travel in the clear, and they say what an exception
    /// of the TLS stack does not say in the same words on every platform: whether
    /// the two could not agree on a version of TLS, or on a cipher suite.
    /// </summary>
    /// <param name="Version">The version of TLS its ServerHello has chosen, e.g. 0x0303 for TLS 1.2 - and for TLS 1.3, which hides behind it.</param>
    /// <param name="CipherSuite">The cipher suite its ServerHello has chosen.</param>
    /// <param name="Alert">The description of the alert it sent instead, e.g. 40 for "handshake_failure".</param>
    public sealed record TLSServerAnswer(UInt16?  Version,
                                         UInt16?  CipherSuite,
                                         Byte?    Alert)
    {

        /// <summary>
        /// The server speaks older versions of TLS only: it has chosen one
        /// before TLS 1.2, or refused all that were offered ("protocol_version").
        /// </summary>
        public Boolean  WantsAnOlderVersion

            => Version < 0x0303 || Alert == 70;

        /// <summary>
        /// The server found no cipher suite it could agree to
        /// ("handshake_failure", "insufficient_security").
        /// </summary>
        public Boolean  FoundNoCipherSuite

            => Alert is 40 or 71;

    }


    /// <summary>
    /// The transport of a TLS client that takes note of what the server says
    /// first. It changes nothing, and stops looking after that.
    /// </summary>
    internal sealed class TLSServerAnswerStream(Stream Transport) : Stream
    {

        // A ServerHello up to its cipher suite: a record header of 5 octets, a message header
        // of 4, version (2), random (32), and a session identification of at most 1 + 32.
        private const    Int32   enough   = 5 + 4 + 2 + 32 + 33 + 2;

        private readonly Byte[]  first    = new Byte[enough];
        private          Int32   length;
        private          Boolean isOver;

        /// <summary>
        /// What the server said first, or null when that was nothing, or no TLS.
        /// </summary>
        public TLSServerAnswer?  Answer    { get; private set; }

        #region (private) Look(Received)

        private void Look(ReadOnlySpan<Byte> Received)
        {

            if (isOver)
                return;

            var some  = Received[..Math.Min(Received.Length, enough - length)];

            some.CopyTo(first.AsSpan(length));
            length   += some.Length;

            var seen  = first.AsSpan(0, length);

            if (length < 7)
                return;

            // An alert: its level, and its description.
            if (seen[0] == 21)
                Answer = new TLSServerAnswer(null, null, seen[6]);

            // A handshake message, and it is a ServerHello.
            else if (seen[0] == 22 && seen[5] == 2)
            {

                if (length < 44 || length < 44 + seen[43] + 2)
                {
                    isOver = length == enough;
                    return;
                }

                Answer = new TLSServerAnswer(
                             BinaryPrimitives.ReadUInt16BigEndian(seen[9..]),
                             BinaryPrimitives.ReadUInt16BigEndian(seen[(44 + seen[43])..]),
                             null
                         );

            }

            isOver = true;

        }

        #endregion


        public override Boolean  CanRead         => Transport.CanRead;
        public override Boolean  CanSeek         => false;
        public override Boolean  CanWrite        => Transport.CanWrite;
        public override Boolean  CanTimeout      => Transport.CanTimeout;
        public override Int64    Length          => throw new NotSupportedException();

        public override Int64    Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override Int32    ReadTimeout
        {
            get => Transport.ReadTimeout;
            set => Transport.ReadTimeout = value;
        }

        public override Int32    WriteTimeout
        {
            get => Transport.WriteTimeout;
            set => Transport.WriteTimeout = value;
        }

        public override Int32 Read(Byte[] Buffer, Int32 Offset, Int32 Count)
            => Read(Buffer.AsSpan(Offset, Count));

        public override Int32 Read(Span<Byte> Buffer)
        {
            var read = Transport.Read(Buffer);
            Look(Buffer[..read]);
            return read;
        }

        public override Task<Int32> ReadAsync(Byte[] Buffer, Int32 Offset, Int32 Count, CancellationToken CancellationToken)
            => ReadAsync(Buffer.AsMemory(Offset, Count), CancellationToken).AsTask();

        public override ValueTask<Int32> ReadAsync(Memory<Byte> Buffer, CancellationToken CancellationToken = default)

            // Once it has seen enough it is not even in the way.
            => isOver
                   ? Transport.ReadAsync(Buffer, CancellationToken)
                   : ReadAndLook(Buffer, CancellationToken);

        private async ValueTask<Int32> ReadAndLook(Memory<Byte> Buffer, CancellationToken CancellationToken)
        {
            var read = await Transport.ReadAsync(Buffer, CancellationToken).ConfigureAwait(false);
            Look(Buffer.Span[..read]);
            return read;
        }

        public override void Write(Byte[] Buffer, Int32 Offset, Int32 Count)
            => Transport.Write(Buffer, Offset, Count);

        public override void Write(ReadOnlySpan<Byte> Buffer)
            => Transport.Write(Buffer);

        public override Task WriteAsync(Byte[] Buffer, Int32 Offset, Int32 Count, CancellationToken CancellationToken)
            => Transport.WriteAsync(Buffer, Offset, Count, CancellationToken);

        public override ValueTask WriteAsync(ReadOnlyMemory<Byte> Buffer, CancellationToken CancellationToken = default)
            => Transport.WriteAsync(Buffer, CancellationToken);

        public override void Flush()
            => Transport.Flush();

        public override Task FlushAsync(CancellationToken CancellationToken)
            => Transport.FlushAsync(CancellationToken);

        public override Int64 Seek(Int64 Offset, SeekOrigin Origin)
            => throw new NotSupportedException();

        public override void SetLength(Int64 Value)
            => throw new NotSupportedException();

        protected override void Dispose(Boolean Disposing)
        {

            if (Disposing)
                Transport.Dispose();

            base.Dispose(Disposing);

        }

        public override async ValueTask DisposeAsync()
        {
            await Transport.DisposeAsync().ConfigureAwait(false);
            await base.DisposeAsync().ConfigureAwait(false);
        }

    }

}
