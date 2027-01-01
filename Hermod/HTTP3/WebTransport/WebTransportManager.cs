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

using org.GraphDefined.Vanaheimr.Hermod.Quic.Core.Buffers;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Streams;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP3.WebTransport
{

    /// <summary>
    /// Routes WebTransport streams, datagrams and capsules between the HTTP/3 connection and the
    /// <see cref="WebTransportSession"/>s (draft-ietf-webtrans-http3-17). Peer-initiated uni streams
    /// with type 0x54 (§4.2) and bidi streams with the WT_STREAM signal 0x41 (§4.3) are matched by
    /// their session ID; those of sessions still unknown are buffered to a limit, and datagrams as well
    /// (§4.6).
    /// </summary>
    internal sealed class WebTransportManager
    {
        private const int MaxBufferedStreams = 16; // §4.6: limit the buffer ⇒ WT_BUFFERED_STREAM_REJECTED
        private const int MaxBufferedDatagrams = 16; // §4.6: beyond that they are dropped

        private readonly IWebTransportHost _host;
        private readonly Dictionary<ulong, WebTransportSession> _sessions = [];   // session ID (CONNECT stream) → session
        private readonly List<BufferedStream> _bufferedForUnknownSession = [];    // §4.6: waiting for their session
        private readonly List<(ulong SessionId, byte[] Payload)> _bufferedDatagrams = [];
        private readonly List<ulong> _gone = [];

        public WebTransportManager(IWebTransportHost host) => _host = host;

        public void RegisterSession(WebTransportSession session)
        {
            _sessions[session.SessionId] = session;
            DrainBufferedStreams(); // §4.6: match early-arrived streams and datagrams now
            foreach ((ulong sessionId, byte[] payload) in _bufferedDatagrams)
                if (sessionId == session.SessionId)
                    session.OnDatagram(payload);
            _bufferedDatagrams.RemoveAll(d => d.SessionId == session.SessionId);
        }

        /// <summary>
        /// Whether the sessions of a connection have flow control of their own (§5.1): since draft-15
        /// where both sides announced any limit, in draft-13 where both took more than one session.
        /// Only with it a connection can have more than one session at a time.
        /// </summary>
        public static bool FlowControlAgreed(IWebTransportHost host, WebTransportVersion version)
            => version switch
            {
                >= WebTransportVersion.Draft15
                    => (host.LocalInitialMaxStreamsUni | host.LocalInitialMaxStreamsBidi | host.LocalInitialMaxData) != 0 &&
                       (host.PeerInitialMaxStreamsUni  | host.PeerInitialMaxStreamsBidi  | host.PeerInitialMaxData)  != 0,
                WebTransportVersion.Draft13 => host.LocalMaxSessions > 1 && host.PeerMaxSessions > 1,
                _ => false,
            };

        /// <summary>
        /// Our WebTransport SETTINGS (§9.2), with the codepoint of every draft we speak (§7.1).
        /// </summary>
        public void WriteSettings(ref BufferWriter writer)
        {
            writer.WriteVarInt(WebTransportConstants.SettingEnabled);
            writer.WriteVarInt(1);
            writer.WriteVarInt(WebTransportConstants.SettingEnabledDraft15);
            writer.WriteVarInt(1);
            writer.WriteVarInt(WebTransportConstants.SettingMaxSessions);
            writer.WriteVarInt(_host.LocalMaxSessions);
            writer.WriteVarInt(WebTransportConstants.SettingMaxSessionsDraft07); // browsers still use this codepoint
            writer.WriteVarInt(_host.LocalMaxSessions);
            writer.WriteVarInt(WebTransportConstants.SettingInitialMaxStreamsUni);
            writer.WriteVarInt(_host.LocalInitialMaxStreamsUni);
            writer.WriteVarInt(WebTransportConstants.SettingInitialMaxStreamsBidi);
            writer.WriteVarInt(_host.LocalInitialMaxStreamsBidi);
            writer.WriteVarInt(WebTransportConstants.SettingInitialMaxData);
            writer.WriteVarInt(_host.LocalInitialMaxData);
        }

        public bool TryGetSession(ulong sessionId, out WebTransportSession? session) => _sessions.TryGetValue(sessionId, out session);

        internal int SessionsForTest => _sessions.Count;

        /// <summary>
        /// Sessions that have not ended: what a server limits (§5.2).
        /// </summary>
        public int OpenSessions
        {
            get
            {
                int open = 0;
                foreach (WebTransportSession session in _sessions.Values)
                    if (!session.IsClosed)
                        open++;
                return open;
            }
        }

        /// <summary>
        /// Matches a recognised WebTransport data stream to its session (§4.2/§4.3). The caller has
        /// already parsed the header (uni type 0x54 or WT_STREAM 0x41 ‖ session ID, in all
        /// <paramref name="headerLength"/> bytes) and hands over the payload already read along as
        /// <paramref name="leftover"/>. When the session is not yet there, the stream is buffered to a
        /// limit (§4.6) or, on overflow, discarded with WT_BUFFERED_STREAM_REJECTED. One for a session
        /// that can no longer come is turned away on the same pump (<see cref="Pump"/>).
        /// A session ID that is not that of a client-initiated bidirectional stream ends the connection
        /// (§4).
        /// </summary>
        public void ClaimStream(QuicStream stream, ulong sessionId, int headerLength, byte[] leftover, bool bidirectional)
        {
            var id = new StreamId(sessionId);
            if (!id.IsBidirectional || !id.IsClientInitiated)
            {
                _host.CloseConnection(Http3Error.IdError, "session ID is not a client-initiated bidirectional stream");
                return;
            }
            if (_sessions.TryGetValue(sessionId, out WebTransportSession? session))
            {
                Deliver(session, stream, bidirectional, headerLength, leftover);
                return;
            }
            if (_bufferedForUnknownSession.Count >= MaxBufferedStreams)
            {
                Reject(stream, bidirectional, WebTransportConstants.BufferedStreamRejected);
                return;
            }
            _bufferedForUnknownSession.Add(new BufferedStream(stream, sessionId, headerLength, leftover, bidirectional));
        }

        /// <summary>
        /// Aborts a peer's stream no session takes, in the directions it has — a reset on a stream
        /// we cannot send on would be the peer's STREAM_STATE_ERROR — and lets go of it.
        /// </summary>
        private void Reject(QuicStream stream, bool bidirectional, ulong errorCode)
        {
            if (bidirectional)
                stream.Reset(errorCode);
            stream.AbortRead(errorCode);
            _host.ReleaseStream(stream.Id.Value);
        }

        /// <summary>
        /// Settles the sessions' flow control and lets go of what is over, on every pump: each session's finished streams; a session once it
        /// has ended and QUIC has closed its CONNECT stream; and buffered streams whose session can no
        /// longer come, because the stream they name is gone — they are aborted with WT_SESSION_GONE.
        /// </summary>
        /// <remarks>
        /// Until 2026-11-02 the manager kept every session for as long as the connection lived, and
        /// each session every stream it ever had. A stream for a session that had ended, and been let
        /// go of, waited in the buffer for ever, in the place of one whose session was still to come.
        /// </remarks>
        public void Pump()
        {
            foreach ((ulong id, WebTransportSession session) in _sessions)
            {
                session.Pump();
                // Until its CONNECT stream is gone, a late stream for it still finds it, and is
                // aborted there; afterwards ClaimStream knows the session ID is gone.
                if (session.IsClosed && _host.IsStreamClosed(id))
                    _gone.Add(id);
            }
            foreach (ulong id in _gone)
                _sessions.Remove(id);
            _gone.Clear();

            for (int i = _bufferedForUnknownSession.Count - 1; i >= 0; i--)
            {
                BufferedStream buffered = _bufferedForUnknownSession[i];
                if (!_host.IsStreamClosed(buffered.SessionId))
                    continue;
                _bufferedForUnknownSession.RemoveAt(i);
                Reject(buffered.Stream, buffered.Bidirectional, WebTransportConstants.SessionGone);
            }
            if (_bufferedDatagrams.Count > 0)
                _bufferedDatagrams.RemoveAll(d => _host.IsStreamClosed(d.SessionId));
        }

        private void DrainBufferedStreams()
        {
            // In the order they came, which the application is to see them in.
            foreach (BufferedStream buffered in _bufferedForUnknownSession.ToArray())
            {
                if (!_sessions.TryGetValue(buffered.SessionId, out WebTransportSession? session))
                    continue;
                _bufferedForUnknownSession.Remove(buffered);
                Deliver(session, buffered.Stream, buffered.Bidirectional, buffered.HeaderLength, buffered.Leftover);
            }
        }

        private static void Deliver(WebTransportSession session, QuicStream stream, bool bidi, int headerLength, byte[] leftover)
            => session.OnIncomingStream(stream, bidi, (ulong)headerLength, leftover);

        /// <summary>
        /// Keeps a datagram for a session that is still to come, to a limit (§4.6).
        /// </summary>
        public void BufferDatagram(ulong sessionId, byte[] payload)
        {
            if (_bufferedDatagrams.Count < MaxBufferedDatagrams)
                _bufferedDatagrams.Add((sessionId, payload));
        }

        /// <summary>
        /// Delivers a WebTransport datagram to its session (the quarter stream ID addresses the
        /// CONNECT stream, §4.5). <c>true</c> when it belonged to a known session.
        /// </summary>
        public bool TryDeliverDatagram(ulong sessionId, byte[] payload)
        {
            if (!_sessions.TryGetValue(sessionId, out WebTransportSession? session))
                return false;
            session.OnDatagram(payload);
            return true;
        }

        private sealed record BufferedStream(QuicStream Stream, ulong SessionId, int HeaderLength, byte[] Leftover, bool Bidirectional);
    }

}
