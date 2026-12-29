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

namespace org.GraphDefined.Vanaheimr.Hermod.Quic
{

    /// <summary>
    /// Reassembles the CRYPTO byte stream of an encryption level from (possibly unordered,
    /// cross-packet) fragments (RFC 9000 §19.6, §7.5). Each encryption level has its own CRYPTO
    /// stream starting at offset 0. Duplicates and overlaps are handled idempotently.
    /// </summary>
    /// <remarks>
    /// CRYPTO data has no flow control of its own, so the bound has to be here: what lies further than
    /// <see cref="MaxBuffered"/> ahead of the reader, or comes in more than <see cref="MaxPieces"/>
    /// separate pieces, is refused, and the connection ends with CRYPTO_BUFFER_EXCEEDED (§7.5).
    ///
    /// Until 2026-12-29 the fragments were kept by their offset, all of them and for good. There was no
    /// bound, every CRYPTO frame rebuilt the whole stream from its start, and a retransmission that
    /// started where an earlier fragment did but was shorter took its place, and with it what only the
    /// longer one had (as stream data once did, #129).
    /// </remarks>
    public sealed class CryptoStreamAssembler
    {
        /// <summary>
        /// How far ahead of the reader data is still taken. §7.5 asks for 4096 bytes at least; this
        /// leaves room for a long certificate chain with post-quantum signatures whose first packet
        /// was lost.
        /// </summary>
        public const int MaxBuffered = 128 * 1024;

        /// <summary>
        /// How many separate pieces may wait for what is missing between them. Clients do shuffle their
        /// ClientHello, but into a few dozen at most.
        /// </summary>
        public const int MaxPieces = 1024;

        private byte[] _window = [];   // what has arrived, from _windowStart on
        private ulong  _windowStart;
        private ulong  _read;          // everything below has been handed out

        // What has arrived from _read on, as [Start, End): in order, and neither overlapping nor touching.
        private readonly List<(ulong Start, ulong End)> _received = [];

        /// <summary>
        /// Adds a fragment starting at <paramref name="offset"/>. Returns <c>false</c>, and takes
        /// nothing, when that would exceed what is buffered at most.
        /// </summary>
        public bool Add(ulong offset, ReadOnlySpan<byte> data)
        {
            ulong end = offset + (ulong)data.Length;
            if (data.IsEmpty || end <= _read)
                return true; // nothing, or handed out already
            if (end - _read > MaxBuffered)
                return false;

            if (offset < _read)
            {
                data   = data[(int)(_read - offset)..];
                offset = _read;
            }

            // The pieces this one overlaps or touches become one with it.
            int   first = FirstEndingAtOrAfter(offset);
            int   next  = first;
            ulong start = offset, stop = end;
            while (next < _received.Count && _received[next].Start <= end)
            {
                start = Math.Min(start, _received[next].Start);
                stop  = Math.Max(stop,  _received[next].End);
                next++;
            }
            if (next == first && _received.Count >= MaxPieces)
                return false;

            MakeRoomUpTo(end);
            data.CopyTo(_window.AsSpan((int)(offset - _windowStart)));

            if (next == first)
                _received.Insert(first, (start, stop));
            else
            {
                _received[first] = (start, stop);
                _received.RemoveRange(first + 1, next - first - 1);
            }
            return true;
        }

        private int FirstEndingAtOrAfter(ulong offset)
        {
            int low = 0, high = _received.Count;
            while (low < high)
            {
                int middle = (low + high) / 2;
                if (_received[middle].End < offset)
                    low = middle + 1;
                else
                    high = middle;
            }
            return low;
        }

        /// <summary>
        /// Makes the window reach up to <paramref name="end"/>. What was handed out makes room first,
        /// but only once it is half of the window: so no byte is moved more than once on average.
        /// </summary>
        private void MakeRoomUpTo(ulong end)
        {
            if (_received.Count == 0)
                _windowStart = _read;
            if (end - _windowStart <= (ulong)_window.Length)
                return;

            int done = (int)(_read - _windowStart);
            int held = _received.Count > 0 ? (int)(_received[^1].End - _read) : 0;
            int need = (int)(end - _read);

            byte[] target = done >= _window.Length / 2 && need <= _window.Length
                                ? _window
                                : new byte[Math.Max(need, 2 * _window.Length)];
            if (held > 0)
                _window.AsSpan(done, held).CopyTo(target);
            _window      = target;
            _windowStart = _read;
        }

        /// <summary>
        /// Hands out what has arrived without a gap since the last read, and lets go of it.
        /// </summary>
        public byte[] ReadAvailable()
        {
            if (_received.Count == 0 || _received[0].Start > _read)
                return []; // nothing, or a gap right at the start

            ulong  end    = _received[0].End;
            byte[] result = _window.AsSpan((int)(_read - _windowStart), (int)(end - _read)).ToArray();
            _read = end;
            _received.RemoveAt(0);
            if (_received.Count == 0)
                _window = [];
            return result;
        }

        /// <summary>
        /// How much of the stream has arrived without a gap from offset 0, handed out or not.
        /// </summary>
        public ulong ContiguousLength
            => _received.Count > 0 && _received[0].Start == _read ? _received[0].End : _read;
    }

}
