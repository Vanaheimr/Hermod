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

using System.Buffers.Binary;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.Quic.Core.Buffers;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Streams;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP3.WebTransport
{

    /// <summary>
    /// The services a <see cref="WebTransportSession"/> needs from its HTTP/3 connection: opening
    /// streams, sending WT datagrams, writing capsules on the CONNECT stream and ending that stream.
    /// </summary>
    internal interface IWebTransportHost
    {
        QuicStream OpenStream(bool bidirectional);
        bool SendWebTransportDatagram(ulong sessionId, byte[] payload);
        void WriteConnectStreamData(ulong sessionId, byte[] data);
        void FinishConnectStream(ulong sessionId);

        /// <summary>
        /// Ends the CONNECT stream abruptly, in both directions.
        /// </summary>
        void ResetConnectStream(ulong sessionId, ulong errorCode);

        /// <summary>
        /// Reports an HTTP/3 connection error (RFC 9114 §8).
        /// </summary>
        void CloseConnection(ulong errorCode, string reason);

        /// <summary>
        /// The session is done with a stream: QUIC closes it once nothing is left on it
        /// (<see cref="Quic.Connection.QuicEndpoint.ReleaseStream"/>).
        /// </summary>
        void ReleaseStream(ulong streamId);

        /// <summary>
        /// QUIC has closed the stream: it existed and is gone, and will not open again.
        /// </summary>
        bool IsStreamClosed(ulong streamId);

        /// <summary>
        /// The peer has sent a GOAWAY (RFC 9114 §5.2).
        /// </summary>
        bool PeerIsGoingAway { get; }

        ulong LocalMaxSessions { get; }
        ulong LocalInitialMaxStreamsUni { get; }
        ulong LocalInitialMaxStreamsBidi { get; }
        ulong LocalInitialMaxData { get; }
        ulong PeerMaxSessions { get; }
        ulong PeerInitialMaxStreamsUni { get; }
        ulong PeerInitialMaxStreamsBidi { get; }
        ulong PeerInitialMaxData { get; }

        /// <summary>
        /// TLS keying-material exporter of the underlying QUIC connection (RFC 8446 §7.5).
        /// </summary>
        byte[] ExportKeyingMaterial(string label, ReadOnlySpan<byte> context, int length);
    }

    /// <summary>
    /// A WebTransport session over HTTP/3 (draft-ietf-webtrans-http3-17): runs over an
    /// Extended-CONNECT stream (<c>:protocol = webtransport-h3</c>) and multiplexes over it uni-/
    /// bidirectional WebTransport streams (§4.2/§4.3), unreliable datagrams (§4.5) and session
    /// control/flow control via capsules (§5.6, §6). The session ID is the stream ID of the
    /// CONNECT stream.
    /// </summary>
    public sealed class WebTransportSession
    {
        private const int MaxQueuedDatagrams = 1024; // beyond that the oldest is dropped

        private readonly IWebTransportHost _host;

        private readonly Queue<WebTransportStream> _incomingUni = new();
        private readonly Queue<WebTransportStream> _incomingBidi = new();
        private readonly Queue<byte[]> _datagrams = new();
        private readonly List<WebTransportStream> _allStreams = []; // every stream not let go yet
        private readonly List<WebTransportStream> _blockedStreams = []; // waiting for WT_MAX_DATA, in order

        // Flow control (§5). All counts are cumulative over the session.
        private ulong _peerMaxStreamsUni, _peerMaxStreamsBidi, _peerMaxData;    // granted by the peer
        private ulong _localMaxStreamsUni, _localMaxStreamsBidi, _localMaxData; // granted by us
        private ulong _openedUni, _openedBidi;     // streams opened by us
        private ulong _acceptedUni, _acceptedBidi; // streams opened by the peer …
        private ulong _overUni, _overBidi;         // … and let go of
        private ulong _dataSent;
        private ulong _dataReceivedOnGone;         // payload of the streams let go of
        private ulong? _blockedSaidUni, _blockedSaidBidi, _blockedSaidData; // the limit each *_BLOCKED was sent for

        // Reading the CONNECT stream: capsules in DATA frames, both split up as they please.
        private ulong _frameLeft;     // payload still to come of the current frame …
        private bool _frameIsData;    // … which is a DATA frame
        private ulong _capsuleToSkip; // value still to come of a capsule we do not know
        private readonly ByteQueue _capsules = new();
        private bool _closeReceived, _drainSent, _drainReceived;

        internal WebTransportSession(ulong sessionId, IWebTransportHost host, WebTransportVersion version)
        {
            SessionId = sessionId;
            Version = version;
            FlowControlEnabled = WebTransportManager.FlowControlAgreed(host, version);
            _host = host;
            _peerMaxStreamsUni = host.PeerInitialMaxStreamsUni;
            _peerMaxStreamsBidi = host.PeerInitialMaxStreamsBidi;
            _peerMaxData = host.PeerInitialMaxData;
            _localMaxStreamsUni = host.LocalInitialMaxStreamsUni;
            _localMaxStreamsBidi = host.LocalInitialMaxStreamsBidi;
            _localMaxData = host.LocalInitialMaxData;
        }

        /// <summary>
        /// The session ID = stream ID of the CONNECT stream (§4).
        /// </summary>
        public ulong SessionId { get; }

        /// <summary>
        /// The draft both sides agreed on (§7.1).
        /// </summary>
        public WebTransportVersion Version { get; }

        /// <summary>
        /// The session has ended (§6: CONNECT stream closed or WT_CLOSE_SESSION), or its HTTP/3
        /// connection has — closed by either side, timed out or disposed.
        /// </summary>
        public bool IsClosed { get; private set; }

        /// <summary>
        /// Error code/message of a received (or implicit) WT_CLOSE_SESSION.
        /// </summary>
        public uint? CloseErrorCode { get; private set; }
        public string? CloseReason { get; private set; }

        /// <summary>
        /// The HTTP/3 error code the CONNECT stream was reset with, by either side; <c>null</c> where
        /// the session ended in order.
        /// </summary>
        public ulong? SessionErrorCode { get; private set; }

        /// <summary>
        /// The peer asks to wind the session up (WT_DRAIN_SESSION, or a GOAWAY for its connection,
        /// §4.7). Everything still works; it is for the application to finish and <see cref="Close"/>.
        /// </summary>
        public bool IsDraining => _drainReceived || _host.PeerIsGoingAway;

        /// <summary>
        /// The session's streams and their data are limited (§5.1): both sides announced a limit.
        /// </summary>
        public bool FlowControlEnabled { get; }

        /// <summary>
        /// The application protocol negotiated via WT-Available-Protocols/WT-Protocol (draft §3.3,
        /// ALPN-like); <c>null</c> when none was offered or the server picked none.
        /// </summary>
        public string? NegotiatedProtocol { get; internal set; }

        /// <summary>
        /// Session-bound keying-material exporter (draft §4.8): the QUIC connection's TLS exporter
        /// (RFC 8446 §7.5) with the fixed label <c>EXPORTER-WebTransport</c> and the "WebTransport
        /// Exporter Context" struct (session ID ‖ label ‖ context) — thereby different sessions of the
        /// same connection obtain separate material, but both ends of the same session identical
        /// material. The application-supplied label must be 1–255 UTF-8 bytes long, the context 0–255 bytes.
        /// </summary>
        public byte[] ExportKeyingMaterial(string label, ReadOnlySpan<byte> context, int length)
        {
            byte[] labelBytes = Encoding.UTF8.GetBytes(label);
            if (labelBytes.Length is < 1 or > 255)
                throw new ArgumentException("The exporter label must be 1–255 UTF-8 bytes long (draft §4.8).", nameof(label));
            if (context.Length > 255)
                throw new ArgumentException("The exporter context may be at most 255 bytes long (draft §4.8).", nameof(context));

            // WebTransport Exporter Context { Session ID (64) ‖ LabelLen (8) ‖ Label ‖ ContextLen (8) ‖ Context }
            byte[] exporterContext = new byte[8 + 1 + labelBytes.Length + 1 + context.Length];
            BinaryPrimitives.WriteUInt64BigEndian(exporterContext, SessionId);
            exporterContext[8] = (byte)labelBytes.Length;
            labelBytes.CopyTo(exporterContext, 9);
            exporterContext[9 + labelBytes.Length] = (byte)context.Length;
            context.CopyTo(exporterContext.AsSpan(10 + labelBytes.Length));

            return _host.ExportKeyingMaterial("EXPORTER-WebTransport", exporterContext, length);
        }

        // ---- Streams (§4.2/§4.3) --------------------------------------------------------------

        /// <summary>
        /// Opens a unidirectional WebTransport stream (header 0x54 ‖ session ID is written).
        /// <c>null</c> when the session is closed or the peer's stream limit is reached (§5.3) —
        /// a WT_STREAMS_BLOCKED capsule is then sent.
        /// </summary>
        public WebTransportStream? OpenUnidirectionalStream()
            => Open(bidirectional: false, ref _openedUni, _peerMaxStreamsUni, ref _blockedSaidUni,
                    WebTransportConstants.UniStreamType, WebTransportConstants.CapsuleStreamsBlockedUni);

        /// <summary>
        /// Opens a bidirectional WebTransport stream (header WT_STREAM 0x41 ‖ session ID); limit/state
        /// rules as in <see cref="OpenUnidirectionalStream"/>.
        /// </summary>
        public WebTransportStream? OpenBidirectionalStream()
            => Open(bidirectional: true, ref _openedBidi, _peerMaxStreamsBidi, ref _blockedSaidBidi,
                    WebTransportConstants.BidiStreamSignal, WebTransportConstants.CapsuleStreamsBlockedBidi);

        private WebTransportStream? Open(bool bidirectional, ref ulong opened, ulong limit, ref ulong? blockedSaid,
                                         ulong signal, ulong blockedCapsule)
        {
            if (IsClosed)
                return null;
            if (FlowControlEnabled && opened >= limit)
            {
                SayBlocked(ref blockedSaid, blockedCapsule, limit);
                return null;
            }
            opened++;

            byte[] header = Header(signal);
            QuicStream quic = _host.OpenStream(bidirectional);
            // §4.4: whatever ends the stream, the peer has to learn whose it was — both sides count
            // the session's streams.
            quic.Send.ReliablePrefix = (ulong)header.Length;
            quic.Write(header);

            var stream = new WebTransportStream(this, quic, bidirectional, openedByPeer: false, (ulong)header.Length);
            _allStreams.Add(stream);
            return stream;
        }

        private byte[] Header(ulong signal)
        {
            var writer = new BufferWriter(16);
            try
            {
                writer.WriteVarInt(signal);
                writer.WriteVarInt(SessionId);
                return writer.WrittenSpan.ToArray();
            }
            finally { writer.Dispose(); }
        }

        /// <summary>
        /// Accepts the next peer-opened unidirectional stream, if any.
        /// </summary>
        public WebTransportStream? AcceptUnidirectionalStream() => _incomingUni.Count > 0 ? _incomingUni.Dequeue() : null;

        /// <summary>
        /// Accepts the next peer-opened bidirectional stream, if any.
        /// </summary>
        public WebTransportStream? AcceptBidirectionalStream() => _incomingBidi.Count > 0 ? _incomingBidi.Dequeue() : null;

        // ---- Datagrams (§4.5) -----------------------------------------------------------------

        /// <summary>
        /// Sends a WebTransport datagram (unreliable); the payload directly follows the quarter stream
        /// ID of the CONNECT stream (§4.5). <c>false</c> when the session is closed or the datagram
        /// cannot be sent.
        /// </summary>
        public bool SendDatagram(byte[] payload) => !IsClosed && _host.SendWebTransportDatagram(SessionId, payload);

        /// <summary>
        /// Accepts the next received datagram, if any. Of those nobody accepts the latest 1024 are kept.
        /// </summary>
        public bool TryReceiveDatagram(out byte[]? payload)
        {
            if (_datagrams.Count > 0) { payload = _datagrams.Dequeue(); return true; }
            payload = null;
            return false;
        }

        // ---- Session end (§4.7/§6) ------------------------------------------------------------

        /// <summary>
        /// Asks the peer to wind the session up (WT_DRAIN_SESSION, §4.7). Nothing ends by that.
        /// </summary>
        public void Drain()
        {
            if (IsClosed || _drainSent)
                return;
            _drainSent = true;
            _host.WriteConnectStreamData(SessionId, WebTransportCapsule.Build(WebTransportConstants.CapsuleDrainSession, []));
        }

        /// <summary>
        /// Ends the session (§6): sends a WT_CLOSE_SESSION capsule and then a FIN on the CONNECT
        /// stream; all associated streams are aborted with WT_SESSION_GONE. Of the message at most 1024
        /// bytes are sent.
        /// </summary>
        public void Close(uint errorCode = 0, string reason = "")
        {
            if (IsClosed)
                return;
            if (errorCode != 0 || reason.Length > 0)
                _host.WriteConnectStreamData(SessionId, WebTransportCapsule.BuildCloseSession(errorCode, reason));
            MarkClosed(errorCode, reason); // FIN on the CONNECT stream
        }

        /// <summary>
        /// Ends the session with an error: the CONNECT stream is reset with <paramref name="errorCode"/>.
        /// </summary>
        internal void Fail(ulong errorCode)
        {
            if (IsClosed)
                return;
            SessionErrorCode = errorCode;
            MarkClosed(0, "");
        }

        /// <summary>
        /// The peer has closed the CONNECT stream (§6), or the connection is over. Without a
        /// WT_CLOSE_SESSION this means code 0 and no message.
        /// </summary>
        internal void OnConnectStreamClosed()
        {
            if (IsClosed)
                return;
            // RFC 9297 §3.3: a stream that ends within a capsule is malformed.
            if (_capsules.Count > 0 || _capsuleToSkip > 0)
                Fail(Http3Error.MessageError);
            else
                MarkClosed(0, "");
        }

        /// <summary>
        /// The peer has reset the CONNECT stream (§6).
        /// </summary>
        internal void OnConnectStreamReset(ulong errorCode)
        {
            if (IsClosed)
                return;
            SessionErrorCode = errorCode;
            MarkClosed(0, "", reset: false);
        }

        /// <summary>
        /// The connection is over: nothing arrives any more, on any stream.
        /// </summary>
        internal void OnConnectionEnded() => MarkClosed(0, "", reset: false);

        private void MarkClosed(uint code, string reason, bool reset = true)
        {
            if (IsClosed)
                return;
            IsClosed = true;
            CloseErrorCode = code;
            CloseReason = reason;
            foreach (WebTransportStream stream in _allStreams) // §6: abort all associated streams
                stream.AbortForSessionGone();
            _blockedStreams.Clear();

            // §6: whoever learns of the end closes its side of the CONNECT stream as well. Before
            // 2026-11-02 only the side that closed did, and the stream never ended on the other.
            if (reset && SessionErrorCode is { } errorCode)
                _host.ResetConnectStream(SessionId, errorCode);
            else
                _host.FinishConnectStream(SessionId);
        }

        // ---- Called by the manager ------------------------------------------------------------

        internal void OnIncomingStream(QuicStream stream, bool bidirectional, ulong headerLength, byte[] leftover)
        {
            var wt = new WebTransportStream(this, stream, bidirectional, openedByPeer: true, headerLength, leftover);

            ulong accepted = bidirectional ? ++_acceptedBidi : ++_acceptedUni;
            if (FlowControlEnabled && accepted > (bidirectional ? _localMaxStreamsBidi : _localMaxStreamsUni))
                Fail(WebTransportConstants.FlowControlError); // §5.6.2: more streams than we granted

            // A stream that arrives once the session has ended is aborted at once, as the streams it had
            // then were (§6). Until 2026-11-02 it was queued for an application that had moved on.
            if (IsClosed)
            {
                wt.AbortForSessionGone();
                _host.ReleaseStream(wt.StreamId);
                return;
            }
            _allStreams.Add(wt);
            (bidirectional ? _incomingBidi : _incomingUni).Enqueue(wt);
        }

        internal void OnDatagram(byte[] payload)
        {
            if (IsClosed) // §6: the session is over, and nobody would take it
                return;
            if (_datagrams.Count == MaxQueuedDatagrams)
                _datagrams.Dequeue();
            _datagrams.Enqueue(payload);
        }

        /// <summary>
        /// Settles what has happened on the streams since the last pump: lets go of those that are over
        /// in both directions, as far as they have them (<see cref="WebTransportStream.IsOver"/>) — QUIC
        /// closes each once nothing is left on it —, holds the peer to the limits we granted it, and
        /// raises them as the streams are read and end (§5.6).
        /// </summary>
        /// <remarks>
        /// Until 2026-11-02 a session kept every stream it ever had, and QUIC with it, for as long as
        /// the connection lived. Until 2026-12-29 nobody counted the data, neither what we sent nor what
        /// we received, and the peer was granted streams as it opened them, however many were open.
        /// </remarks>
        internal void Pump()
        {
            ulong received = 0, consumed = 0;
            for (int i = _allStreams.Count - 1; i >= 0; i--)
            {
                WebTransportStream stream = _allStreams[i];
                _dataSent -= stream.TakeReturnedCredit();
                ulong payload = stream.PayloadReceived;
                if (!stream.IsOver)
                {
                    received += payload;
                    consumed += stream.PayloadConsumed;
                    continue;
                }
                _dataReceivedOnGone += payload;
                if (stream.OpenedByPeer)
                {
                    if (stream.IsBidirectional) _overBidi++;
                    else                        _overUni++;
                }
                _allStreams[i] = _allStreams[^1];
                _allStreams.RemoveAt(_allStreams.Count - 1);
                _host.ReleaseStream(stream.StreamId);
            }

            if (IsClosed || !FlowControlEnabled)
                return;

            if (_dataReceivedOnGone + received > _localMaxData)
            {
                Fail(WebTransportConstants.FlowControlError); // §5.6.4: more data than we granted
                return;
            }
            SendBlockedData();
            Grant(ref _localMaxData, _dataReceivedOnGone + consumed, _host.LocalInitialMaxData, WebTransportConstants.CapsuleMaxData);
            Grant(ref _localMaxStreamsUni, _overUni, _host.LocalInitialMaxStreamsUni, WebTransportConstants.CapsuleMaxStreamsUni);
            Grant(ref _localMaxStreamsBidi, _overBidi, _host.LocalInitialMaxStreamsBidi, WebTransportConstants.CapsuleMaxStreamsBidi);
        }

        /// <summary>
        /// Raises a limit to what is used up plus the window we started with, once that is worth a
        /// capsule: half the window. We do not wait for the peer to say it is blocked (§5.6).
        /// </summary>
        private void Grant(ref ulong limit, ulong used, ulong window, ulong capsule)
        {
            ulong next = used + window;
            if (next <= limit || next - limit < (window + 1) / 2)
                return;
            limit = next;
            _host.WriteConnectStreamData(SessionId, WebTransportCapsule.BuildVarIntCapsule(capsule, limit));
        }

        // ---- Called by the streams: the data limit (§5.4) -------------------------------------

        /// <summary>
        /// How many of <paramref name="wanted"/> bytes the peer's limit lets out. They count as sent.
        /// </summary>
        internal int TakeSendCredit(int wanted)
        {
            if (!FlowControlEnabled)
                return wanted;
            int granted = (int)Math.Min((ulong)wanted, _peerMaxData - _dataSent);
            _dataSent += (ulong)granted;
            return granted;
        }

        internal void OnBlocked(WebTransportStream stream)
        {
            if (!_blockedStreams.Contains(stream))
                _blockedStreams.Add(stream);
            SayBlocked(ref _blockedSaidData, WebTransportConstants.CapsuleDataBlocked, _peerMaxData);
        }

        private void SendBlockedData()
        {
            if (_blockedStreams.Count == 0)
                return;
            _blockedStreams.RemoveAll(stream => stream.SendBlocked()); // in the order they were blocked
            if (_blockedStreams.Count > 0)
                SayBlocked(ref _blockedSaidData, WebTransportConstants.CapsuleDataBlocked, _peerMaxData);
        }

        /// <summary>
        /// Tells the peer once per limit that it holds us up (§5.6.3/§5.6.5).
        /// </summary>
        private void SayBlocked(ref ulong? said, ulong capsule, ulong limit)
        {
            if (said == limit)
                return;
            said = limit;
            _host.WriteConnectStreamData(SessionId, WebTransportCapsule.BuildVarIntCapsule(capsule, limit));
        }

        // ---- Called by the connection: the CONNECT stream (§5.6/§6) ---------------------------

        /// <summary>
        /// Takes what has arrived on the CONNECT stream: frames, of which DATA carries capsules.
        /// </summary>
        internal void OnConnectStreamData(ByteQueue buffer)
        {
            while (buffer.Count > 0)
            {
                if (_frameLeft == 0)
                {
                    if (!Http3Frames.TryReadFrameHeader(buffer.Span, out ulong type, out ulong length, out int headerLength))
                        return;
                    if (!IsAllowed(type))
                        return;
                    buffer.Consume(headerLength);
                    _frameIsData = type == Http3FrameType.Data;
                    _frameLeft = length;
                    continue;
                }
                int count = (int)Math.Min(_frameLeft, (ulong)buffer.Count);
                if (_frameIsData)
                    OnCapsuleData(buffer.Span[..count]);
                buffer.Consume(count);
                _frameLeft -= (ulong)count;
            }
        }

        /// <summary>
        /// The same for a frame that was read already, along with the one before the session.
        /// </summary>
        internal void OnConnectStreamFrame(Http3Frame frame)
        {
            if (IsAllowed(frame.Type) && frame.Type == Http3FrameType.Data)
                OnCapsuleData(frame.Payload.Span);
        }

        /// <summary>
        /// The stream ended cleanly within a frame.
        /// </summary>
        internal bool IsWithinFrame => _frameLeft > 0;

        /// <summary>
        /// RFC 9114 §4.4: only DATA frames on a CONNECT stream, and unknown ones, which are ignored.
        /// Anything else, the signal of a WebTransport stream included (§4.3), ends the connection.
        /// </summary>
        private bool IsAllowed(ulong frameType)
        {
            if (frameType is not (Http3FrameType.Headers or Http3FrameType.Settings or Http3FrameType.GoAway
                                  or Http3FrameType.MaxPushId or Http3FrameType.CancelPush or Http3FrameType.PushPromise
                                  or Http3FrameType.PriorityUpdateRequest or Http3FrameType.PriorityUpdatePush
                                  or WebTransportConstants.BidiStreamSignal) &&
                !Http3Qpack.IsReservedHttp2FrameType(frameType))
                return true;
            _host.CloseConnection(Http3Error.FrameUnexpected, "non-DATA frame on CONNECT stream");
            return false;
        }

        private void OnCapsuleData(ReadOnlySpan<byte> data)
        {
            if (_closeReceived && !data.IsEmpty)
            {
                RefuseDataAfterClose();
                return;
            }
            if (IsClosed)
                return;

            _capsules.Append(data);
            while (_capsules.Count > 0 && !IsClosed)
            {
                if (_capsuleToSkip > 0)
                {
                    int skip = (int)Math.Min(_capsuleToSkip, (ulong)_capsules.Count);
                    _capsules.Consume(skip);
                    _capsuleToSkip -= (ulong)skip;
                    continue;
                }

                var reader = new BufferReader(_capsules.Span);
                if (!reader.TryReadVarInt(out ulong type) || !reader.TryReadVarInt(out ulong length))
                    return; // capsule header incomplete
                int headerLength = reader.Position;

                // One we do not know, or must ignore, is skipped as it arrives (RFC 9297 §3.2).
                if (LongestValueOf(type) is not { } longest)
                {
                    _capsules.Consume(headerLength);
                    _capsuleToSkip = length;
                    continue;
                }
                if (length > longest)
                {
                    Fail(Http3Error.MessageError);
                    return;
                }
                if (_capsules.Count - headerLength < (int)length)
                    return; // value incomplete

                byte[] value = _capsules.Span.Slice(headerLength, (int)length).ToArray();
                _capsules.Consume(headerLength + (int)length);
                HandleCapsule(new WebTransportCapsule(type, value));
            }

            if (_closeReceived && _capsules.Count > 0)
                RefuseDataAfterClose();
        }

        /// <summary>
        /// §6: nothing may follow a WT_CLOSE_SESSION.
        /// </summary>
        private void RefuseDataAfterClose()
        {
            SessionErrorCode = Http3Error.MessageError;
            _host.ResetConnectStream(SessionId, Http3Error.MessageError);
        }

        private ulong? LongestValueOf(ulong capsuleType)
            => capsuleType switch
            {
                WebTransportConstants.CapsuleCloseSession => 4 + WebTransportConstants.MaxCloseReasonLength,
                WebTransportConstants.CapsuleDrainSession => 0,

                WebTransportConstants.CapsuleMaxStreamData or
                WebTransportConstants.CapsuleStreamDataBlocked => 16,

                // §5.1: ignored while there is no flow control.
                WebTransportConstants.CapsuleMaxStreamsUni or
                WebTransportConstants.CapsuleMaxStreamsBidi or
                WebTransportConstants.CapsuleMaxData or
                WebTransportConstants.CapsuleStreamsBlockedUni or
                WebTransportConstants.CapsuleStreamsBlockedBidi or
                WebTransportConstants.CapsuleDataBlocked => FlowControlEnabled ? 8 : null,

                _ => null,
            };

        private void HandleCapsule(WebTransportCapsule capsule)
        {
            switch (capsule.Type)
            {
                case WebTransportConstants.CapsuleCloseSession:
                    OnCloseSession(capsule.Value.Span);
                    return;

                case WebTransportConstants.CapsuleDrainSession:
                    _drainReceived = true;
                    return;

                // §5.4: QUIC limits the single stream, these are WebTransport over HTTP/2's.
                case WebTransportConstants.CapsuleMaxStreamData:
                case WebTransportConstants.CapsuleStreamDataBlocked:
                    Fail(WebTransportConstants.FlowControlError);
                    return;
            }

            var reader = new BufferReader(capsule.Value.Span);
            if (!reader.TryReadVarInt(out ulong limit) || !reader.IsEmpty)
            {
                Fail(Http3Error.MessageError);
                return;
            }
            switch (capsule.Type)
            {
                case WebTransportConstants.CapsuleMaxStreamsUni:
                    Raise(ref _peerMaxStreamsUni, limit, WebTransportConstants.MaxStreams);
                    break;
                case WebTransportConstants.CapsuleMaxStreamsBidi:
                    Raise(ref _peerMaxStreamsBidi, limit, WebTransportConstants.MaxStreams);
                    break;
                case WebTransportConstants.CapsuleMaxData:
                    Raise(ref _peerMaxData, limit, ulong.MaxValue);
                    SendBlockedData();
                    break;
                case WebTransportConstants.CapsuleStreamsBlockedUni or WebTransportConstants.CapsuleStreamsBlockedBidi
                    when limit > WebTransportConstants.MaxStreams:
                    Fail(WebTransportConstants.FlowControlError); // §5.6.3
                    break;
                // The *_BLOCKED are for information otherwise: we grant without being asked (Pump).
            }
        }

        /// <summary>
        /// A limit only ever goes up: capsules arrive in order, so one that does not raise it is an
        /// error (§5.6.2/§5.6.4). Before draft-17 one that repeated it was not.
        /// </summary>
        private void Raise(ref ulong limit, ulong value, ulong highest)
        {
            if (value > highest || value < limit || (value == limit && Version >= WebTransportVersion.Draft17))
                Fail(WebTransportConstants.FlowControlError);
            else
                limit = value;
        }

        private void OnCloseSession(ReadOnlySpan<byte> value)
        {
            if (value.Length < 4)
            {
                Fail(Http3Error.MessageError);
                return;
            }
            string reason;
            try
            {
                reason = StrictUtf8.GetString(value[4..]);
            }
            catch (DecoderFallbackException)
            {
                Fail(Http3Error.MessageError); // §6
                return;
            }
            _closeReceived = true;
            MarkClosed(BinaryPrimitives.ReadUInt32BigEndian(value), reason);
        }

        private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    }

}
