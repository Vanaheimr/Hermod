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

using org.GraphDefined.Vanaheimr.Hermod.Quic.Core.Buffers;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Frames;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Quic.Streams
{

    /// <summary>
    /// Send side of a stream (RFC 9000 §3.1): buffers bytes to send and produces STREAM frames from
    /// them, limited by the peer's flow-control window (max_stream_data) and the maximum frame size.
    /// Tracks the send offset and the FIN.
    /// </summary>
    public sealed class StreamSendBuffer(ulong streamId)
    {
        // Zero-alloc path: O(1) consume instead of List<byte> shifting. Pooled, and released once the
        // send side is done: a stream used to keep its backing store for the life of the connection,
        // and so did the connection keep its streams. A 300 KB response left a 512 KB array behind, and
        // HTTP3ConformanceTests' demo host grew by ~80 MB per hundred such responses on one connection.
        // NextFrame copies out what it takes, so nothing outlives a release.
        private readonly ByteQueue _pending = new(pooled: true);
        private ulong _sentOffset;
        private bool _finQueued;
        private bool _finSent;

        public StreamId StreamId { get; } = new(streamId);

        /// <summary>
        /// Send limit granted by the peer (max_stream_data). Grows via MAX_STREAM_DATA.
        /// </summary>
        public ulong MaxData { get; set; }

        /// <summary>
        /// Amount of bytes already emitted in frames (send offset).
        /// </summary>
        public ulong SentOffset => _sentOffset;

        /// <summary>
        /// The send side was aborted via RESET_STREAM (RFC 9000 §19.4).
        /// </summary>
        public bool IsReset { get; private set; }

        /// <summary>
        /// The error code of the abort (valid when <see cref="IsReset"/>).
        /// </summary>
        public ulong ResetErrorCode { get; private set; }

        /// <summary>
        /// The final size communicated in the RESET_STREAM (RFC 9000 §4.5): what was sent, and with a
        /// RESET_STREAM_AT what will still be.
        /// </summary>
        public ulong ResetFinalSize { get; private set; }

        /// <summary>
        /// A RESET_STREAM frame is waiting to be emitted (picked up by the endpoint). It leaves after
        /// the bytes a <see cref="ResetAt"/> promises: its final size counts against the peer's
        /// flow-control limits as they do, and must not get ahead of them.
        /// </summary>
        public bool ResetPending => _resetQueued && _pending.Count == 0;
        private bool _resetQueued;

        /// <summary>
        /// The abort happened via RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset) with guaranteed
        /// partial delivery up to <see cref="ReliableSize"/>.
        /// </summary>
        public bool IsResetAt { get; private set; }

        /// <summary>
        /// With a RESET_STREAM_AT, the amount of bytes to deliver reliably; STREAM frames below this
        /// offset keep being retransmitted on loss (draft §5).
        /// </summary>
        public ulong ReliableSize { get; private set; }

        /// <summary>
        /// So many bytes at the start of the stream are delivered in any case: whatever resets it, a
        /// <see cref="Reset"/> or the peer's STOP_SENDING included, becomes a RESET_STREAM_AT of at
        /// least this size. For a header the peer has to see, as that of a WebTransport stream.
        /// </summary>
        public ulong ReliablePrefix { get; set; }

        /// <summary>
        /// Bytes written but not yet emitted in frames. The backpressure signal for a streaming
        /// producer: keep filling only while this stays below a watermark, otherwise a fast producer
        /// would buffer the whole body in memory and defeat the point of streaming.
        /// </summary>
        public int PendingBytes => _pending.Count;

        /// <summary>
        /// There is still unemitted data or a pending FIN — after a reset, what of the bytes it
        /// promises to deliver has not gone out yet.
        /// </summary>
        public bool HasPending => _pending.Count > 0 || (_finQueued && !_finSent && !IsReset);

        /// <summary>
        /// The sender is blocked by the flow-control window (data present, but no credit).
        /// </summary>
        public bool IsBlocked => !IsReset && _pending.Count > 0 && _sentOffset >= MaxData;

        /// <summary>
        /// Nothing more will ever be sent on this stream: either it was reset, or the FIN has gone out,
        /// and no data is waiting.
        /// </summary>
        /// <remarks>
        /// Deliberately not "and everything was acknowledged". This drives stream-credit accounting
        /// (RFC 9000 §4.6), where being early is harmless — the credit is handed to the peer, not taken
        /// from it — while being late stalls the peer for a round trip it did not need to wait.
        /// Note the asymmetry with <see cref="HasPending"/>: a stream on which the application has
        /// written nothing and called nothing has no pending data either, but it is not complete.
        /// </remarks>
        public bool IsComplete => _pending.Count == 0 && (IsReset || (_finQueued && _finSent));

        public void Write(ReadOnlySpan<byte> data)
        {
            if (IsReset)
                return; // no more data is accepted after the reset
            _pending.Append(data);
        }

        /// <summary>
        /// Marks the end of the stream; the next frame that drains the remaining data carries the FIN.
        /// </summary>
        public void Finish() => _finQueued = true;

        /// <summary>
        /// Aborts the send side abruptly (RFC 9000 §19.4): discards unsent data, records the final size
        /// (= bytes sent, §4.5) and lets the endpoint emit a RESET_STREAM. After the abort, STREAM frames
        /// of this stream are neither sent nor retransmitted. Idempotent.
        /// </summary>
        public void Reset(ulong errorCode)
        {
            if (IsReset)
                return;
            if (ReliablePrefix > 0)
            {
                ResetAt(errorCode, ReliablePrefix);
                return;
            }
            IsReset = true;
            _resetQueued = true;
            ResetErrorCode = errorCode;
            ResetFinalSize = _sentOffset;
            _pending.Release();
        }

        /// <summary>
        /// Aborts the send side but guarantees reliable delivery of the first
        /// <paramref name="reliableSize"/> bytes (draft-ietf-quic-reliable-stream-reset §5), as far as
        /// that many were written. What of them has not been sent yet still goes out, ahead of the
        /// RESET_STREAM_AT; the rest is discarded as with an ordinary reset. Idempotent.
        /// </summary>
        public void ResetAt(ulong errorCode, ulong reliableSize)
        {
            if (IsReset)
                return;
            IsReset = true;
            IsResetAt = true;
            _resetQueued = true;
            ResetErrorCode = errorCode;
            ReliableSize = Math.Min(Math.Max(reliableSize, ReliablePrefix), _sentOffset + (ulong)_pending.Count);
            ResetFinalSize = Math.Max(_sentOffset, ReliableSize);

            byte[] promised = _pending.Span[..(int)(ResetFinalSize - _sentOffset)].ToArray();
            _pending.Release();
            _pending.Append(promised);
        }

        /// <summary>
        /// Takes back everything sent so far, as if none of it had been: <paramref name="sent"/> are the
        /// STREAM frames it went out in. For early data the server did not take (RFC 9001 §4.6.2), or
        /// that a Retry passed over (RFC 9000 §17.2.3). It is cut into frames anew, by the limits then
        /// in force. A reset stream keeps to what its reset still promises to deliver.
        /// </summary>
        internal void TakeBack(IEnumerable<StreamFrame> sent)
        {
            byte[] all = new byte[_sentOffset + (ulong)_pending.Count];
            foreach (StreamFrame frame in sent)
                frame.Data.Span.CopyTo(all.AsSpan((int)frame.Offset));
            _pending.Span.CopyTo(all.AsSpan((int)_sentOffset));

            if (IsReset)
            {
                ResetFinalSize = IsResetAt ? ReliableSize : 0;
                all = all[..(int)ResetFinalSize];
            }
            _pending.Release();
            _pending.Append(all);
            _sentOffset = 0;
            _finSent = false;
        }

        /// <summary>
        /// Fetches the RESET_STREAM or RESET_STREAM_AT frame to send (once; loss repetition is handled by
        /// loss recovery). A RESET_STREAM_AT is only produced when the peer announced the extension
        /// (<paramref name="peerSupportsResetAt"/>) — otherwise the abort degrades to an ordinary
        /// RESET_STREAM (without a delivery guarantee).
        /// </summary>
        public Frame? TakeResetFrame(bool peerSupportsResetAt)
        {
            if (!ResetPending)
                return null;
            _resetQueued = false;
            return IsResetAt && peerSupportsResetAt
                ? new ResetStreamAtFrame(StreamId.Value, ResetErrorCode, ResetFinalSize, ReliableSize)
                : new ResetStreamFrame(StreamId.Value, ResetErrorCode, ResetFinalSize);
        }

        /// <summary>
        /// Produces the next STREAM frame (up to <paramref name="maxPayload"/> bytes, within the
        /// flow-control window) or <c>null</c> when there is nothing to send.
        /// </summary>
        public StreamFrame? NextFrame(int maxPayload)
        {
            if (_finSent || (IsReset && _pending.Count == 0))
                return null;

            ulong window = _sentOffset < MaxData ? MaxData - _sentOffset : 0;
            int count = (int)Math.Min(Math.Min((ulong)_pending.Count, (ulong)maxPayload), window);

            // Send a pure FIN frame (without data) only when no data remains outstanding.
            bool fin = _finQueued && !IsReset && _pending.Count == count;
            if (count == 0 && !fin)
                return null;

            // ONE copy per frame is necessary: the frame keeps the bytes for possible retransmissions.
            byte[] data = count > 0 ? _pending.Span[..count].ToArray() : [];
            _pending.Consume(count);

            var frame = new StreamFrame(StreamId.Value, _sentOffset, data, fin);
            _sentOffset += (ulong)count;
            if (fin)
            {
                _finSent = true;
                _pending.Release(); // nothing can be written after the FIN
            }
            return frame;
        }
    }

}
