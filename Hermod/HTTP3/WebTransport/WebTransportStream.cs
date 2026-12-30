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
using org.GraphDefined.Vanaheimr.Hermod.Quic.Streams;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP3.WebTransport
{

    /// <summary>
    /// A WebTransport data stream (draft-ietf-webtrans-http3 §4.2/§4.3): a native QUIC stream whose
    /// header (uni type 0x54 or WT_STREAM signal 0x41, each followed by the session ID) has already been
    /// stripped — <see cref="Read"/>/<see cref="Write"/> operate on the pure payload.
    /// Reset/StopSending map 32-bit app error codes into the WT_APPLICATION_ERROR range (§4.4).
    /// </summary>
    public sealed class WebTransportStream
    {
        private readonly WebTransportSession _session;
        private readonly QuicStream _stream;
        private readonly bool _canSend;    // send direction present (bidi or locally opened uni)
        private readonly bool _canReceive; // receive direction present (bidi or incoming uni)
        private readonly ulong _headerSent;     // length of the header we sent, 0 on the peer's streams
        private readonly ulong _headerReceived; // length of the header we received, 0 on our own
        private byte[] _leftover; // payload read together with the header, returned first

        // The session's data limit (§5.4): what it does not let out yet waits here.
        private readonly ByteQueue _blocked = new();
        private bool _finishQueued;
        private ulong _written;   // payload given to QUIC, and so counted against the limit
        private bool _sendSettled;

        internal WebTransportStream(WebTransportSession session, QuicStream stream, bool bidirectional, bool openedByPeer,
                                    ulong headerLength, byte[]? leftover = null)
        {
            _session = session;
            _stream = stream;
            IsBidirectional = bidirectional;
            OpenedByPeer = openedByPeer;
            _canSend = bidirectional || !openedByPeer;
            _canReceive = bidirectional || openedByPeer;
            _headerSent = openedByPeer ? 0 : headerLength;
            _headerReceived = openedByPeer ? headerLength : 0;
            _leftover = leftover ?? [];
        }

        /// <summary>
        /// <c>true</c> = bidirectional WebTransport stream, <c>false</c> = unidirectional.
        /// </summary>
        public bool IsBidirectional { get; }

        /// <summary>
        /// The peer opened this stream.
        /// </summary>
        public bool OpenedByPeer { get; }

        /// <summary>
        /// The underlying QUIC stream ID.
        /// </summary>
        public ulong StreamId => _stream.Id.Value;

        /// <summary>
        /// Reads the next contiguous payload section (header already stripped).
        /// </summary>
        public byte[] Read()
        {
            byte[] fresh = _stream.Read();
            if (_leftover.Length == 0)
                return fresh;
            byte[] combined = [.. _leftover, .. fresh]; // prepend the header remainder once
            _leftover = [];
            return combined;
        }

        /// <summary>
        /// Writes payload (only meaningful on bidi or locally initiated uni streams). What the session's
        /// data limit (§5.4) does not let out yet is kept, and follows as the peer raises it.
        /// </summary>
        public void Write(ReadOnlySpan<byte> data)
        {
            if (!_canSend || _finishQueued || _stream.Send.IsReset || data.IsEmpty)
                return;

            int now = _blocked.Count > 0 ? 0 : _session.TakeSendCredit(data.Length);
            _stream.Write(data[..now]);
            _written += (ulong)now;

            if (now < data.Length)
            {
                _blocked.Append(data[now..]);
                _session.OnBlocked(this);
            }
        }

        /// <summary>
        /// How many bytes wait for the peer to raise the session's data limit (§5.4).
        /// </summary>
        public int BlockedBytes => _blocked.Count;

        /// <summary>
        /// Sends what the limit lets out by now. <c>true</c> once nothing waits any more.
        /// </summary>
        internal bool SendBlocked()
        {
            if (_stream.Send.IsReset)
                _blocked.Release();
            if (_blocked.Count == 0)
                return true;

            int now = _session.TakeSendCredit(_blocked.Count);
            _stream.Write(_blocked.Span[..now]);
            _written += (ulong)now;
            _blocked.Consume(now);
            if (_blocked.Count > 0)
                return false;

            _blocked.Release();
            if (_finishQueued)
                _stream.Finish();
            return true;
        }

        /// <summary>
        /// Ends the send direction (FIN), after what still waits.
        /// </summary>
        public void Finish()
        {
            _finishQueued = true;
            if (_blocked.Count == 0)
                _stream.Finish();
        }

        /// <summary>
        /// The peer has ended its send direction (FIN) and everything has been read.
        /// </summary>
        public bool IsReceiveComplete => _leftover.Length == 0 && _stream.IsReceiveComplete;

        /// <summary>
        /// Aborts the send direction; <paramref name="applicationErrorCode"/> is a 32-bit WebTransport
        /// error and is mapped into the WT_APPLICATION_ERROR range (§4.4). The peer still gets the first
        /// <paramref name="reliableSize"/> bytes of what was written, if it supports that, and in any
        /// case learns which session the stream was of: a RESET_STREAM_AT covers the header.
        /// </summary>
        public void Reset(uint applicationErrorCode, ulong reliableSize = 0)
        {
            if (_canSend)
                ResetSending(WebTransportConstants.ApplicationErrorToHttp(applicationErrorCode), reliableSize);
        }

        private void ResetSending(ulong errorCode, ulong reliableSize)
        {
            _blocked.Release();
            ulong promised = _headerSent + Math.Min(reliableSize, _written);
            if (promised > 0)
                _stream.ResetAt(errorCode, promised);
            else
                _stream.Reset(errorCode);
        }

        /// <summary>
        /// Aborts reading (STOP_SENDING), with the code mapped into the WT_APPLICATION_ERROR range.
        /// </summary>
        public void StopSending(uint applicationErrorCode)
        {
            if (_canReceive)
                _stream.AbortRead(WebTransportConstants.ApplicationErrorToHttp(applicationErrorCode));
        }

        /// <summary>
        /// The peer reset this stream side (RESET_STREAM or RESET_STREAM_AT). What it promised to deliver
        /// all the same can still be read.
        /// </summary>
        public bool IsResetByPeer => _stream.IsResetByPeer;

        /// <summary>
        /// The (back-computed) WebTransport application error code of a peer reset, when in the
        /// WT_APPLICATION_ERROR range; otherwise <c>null</c>.
        /// </summary>
        public uint? PeerResetErrorCode
            => _stream.PeerResetErrorCode is { } http ? WebTransportConstants.HttpToApplicationError(http) : null;

        /// <summary>
        /// Called by the session management when the session ends (§6): abort both directions with
        /// WT_SESSION_GONE.
        /// </summary>
        internal void AbortForSessionGone()
        {
            // Abort only the direction(s) actually present — otherwise STREAM_STATE_ERROR
            // (STOP_SENDING on a send-only uni or RESET_STREAM on a receive-only uni).
            if (_canSend)
                ResetSending(WebTransportConstants.SessionGone, reliableSize: 0);
            if (_canReceive)
                _stream.AbortRead(WebTransportConstants.SessionGone);
        }

        /// <summary>
        /// Both directions are over, as far as this stream has them: ours finished or reset, the peer's
        /// read up to its end. The session then lets go of the stream. Where we no longer read, the
        /// peer's end has to be known, as what it sent counts against the session's limit — unless the
        /// session is over itself.
        /// </summary>
        internal bool IsOver
            => (!_canSend || (_stream.Send.IsComplete && _blocked.Count == 0)) &&
               (!_canReceive || IsReceiveComplete || _stream.IsResetAndRead ||
                (_stream.Receive.ReadingAborted &&
                 (_session.IsClosed || _stream.Receive.FinReceived || _stream.Receive.ResetReceived)));

        /// <summary>
        /// The payload the peer has sent so far, or at least claims to have: up to the final size once
        /// it reset the stream (§5.4). The header does not count.
        /// </summary>
        internal ulong PayloadReceived
            => _canReceive && _stream.Receive.HighestReceivedOffset > _headerReceived
                   ? _stream.Receive.HighestReceivedOffset - _headerReceived
                   : 0;

        /// <summary>
        /// How much of <see cref="PayloadReceived"/> is off our hands: read, or never to be read.
        /// </summary>
        internal ulong PayloadConsumed
            => !_canReceive ? 0
             : _stream.Receive.ReadingAborted || _stream.Receive.ResetReceived ? PayloadReceived
             : _stream.Receive.ReadOffset - _headerReceived - (ulong)_leftover.Length;

        /// <summary>
        /// What of the session's credit a reset gave back: payload QUIC had taken, but had not sent. The
        /// peer counts the final size (§5.4), so we have to as well.
        /// </summary>
        internal ulong TakeReturnedCredit()
        {
            if (_sendSettled || !_canSend || !_stream.Send.IsReset)
                return 0;
            _sendSettled = true;
            ulong sent = _stream.Send.ResetFinalSize > _headerSent ? _stream.Send.ResetFinalSize - _headerSent : 0;
            return _written - sent;
        }
    }

}
