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

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// A stream between a TLS stream and its socket, which notes the TLS records that are read through
    /// it: an SslStream does not say whether the peer ended TLS, or just the connection.
    /// </summary>
    internal sealed class TlsRecordTap(Stream Inner) : Stream
    {

        private readonly Byte[]  header   = new Byte[5];
        private          Int32   inHeader;
        private          Int32   inRecord;
        private volatile Boolean alert;

        /// <summary>
        /// Whether the last record was an alert. In TLS 1.3 an alert is an application_data record on
        /// the outside (RFC 8446 §5.2), of 19 octets: the alert, its type, and the tag of the cipher.
        /// </summary>
        public Boolean EndsWithAnAlert
            => alert;

        private void Note(ReadOnlySpan<Byte> Octets)
        {
            foreach (var octet in Octets)
            {

                if (inRecord > 0)
                {
                    inRecord--;
                    continue;
                }

                header[inHeader++] = octet;

                if (inHeader == header.Length)
                {
                    inHeader  = 0;
                    inRecord  = header[3] << 8 | header[4];
                    alert     = header[0] == 21 || header[0] == 23 && inRecord == 19;
                }

            }
        }

        public override Int32 Read(Byte[] Buffer, Int32 Offset, Int32 Count)
        {
            var read = Inner.Read(Buffer, Offset, Count);
            Note(Buffer.AsSpan(Offset, read));
            return read;
        }

        public override async ValueTask<Int32> ReadAsync(Memory<Byte> Buffer, CancellationToken CancellationToken = default)
        {
            var read = await Inner.ReadAsync(Buffer, CancellationToken);
            Note(Buffer.Span[..read]);
            return read;
        }

        public override Task<Int32> ReadAsync(Byte[] Buffer, Int32 Offset, Int32 Count, CancellationToken CancellationToken)
            => ReadAsync(Buffer.AsMemory(Offset, Count), CancellationToken).AsTask();

        public override void Write(Byte[] Buffer, Int32 Offset, Int32 Count)
            => Inner.Write(Buffer, Offset, Count);

        public override ValueTask WriteAsync(ReadOnlyMemory<Byte> Buffer, CancellationToken CancellationToken = default)
            => Inner.WriteAsync(Buffer, CancellationToken);

        public override Task WriteAsync(Byte[] Buffer, Int32 Offset, Int32 Count, CancellationToken CancellationToken)
            => Inner.WriteAsync(Buffer, Offset, Count, CancellationToken);

        public override void Flush()
            => Inner.Flush();

        public override Task FlushAsync(CancellationToken CancellationToken)
            => Inner.FlushAsync(CancellationToken);

        public override Boolean  CanRead    => true;
        public override Boolean  CanWrite   => true;
        public override Boolean  CanSeek    => false;
        public override Int64    Length     => throw new NotSupportedException();
        public override Int64    Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override Int64 Seek(Int64 Offset, SeekOrigin Origin)
            => throw new NotSupportedException();

        public override void SetLength(Int64 Value)
            => throw new NotSupportedException();

        protected override void Dispose(Boolean Disposing)
        {
            if (Disposing)
                Inner.Dispose();
            base.Dispose(Disposing);
        }

    }

}
