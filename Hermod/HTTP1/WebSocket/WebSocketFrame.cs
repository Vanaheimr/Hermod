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
using System.Diagnostics.CodeAnalysis;

using Microsoft.Extensions.Logging;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.WebSocket
{

    public static class WebSocketFrameExtensions
    {

        public static Boolean IsHostOrder(this ByteOrder order)
        {
            // true:  !(true ^ true)  or !(false ^ false)
            // false: !(true ^ false) or !(false ^ true)
            return !(BitConverter.IsLittleEndian ^ (order == ByteOrder.Little));
        }

        internal static Byte[] InternalToByteArray(this ushort value, ByteOrder order)
        {

            var ret = BitConverter.GetBytes(value);

            if (!order.IsHostOrder())
                Array.Reverse(ret);

            return ret;

        }

        internal static Byte[] InternalToByteArray(this ulong value, ByteOrder order)
        {

            var ret = BitConverter.GetBytes(value);

            if (!order.IsHostOrder())
                Array.Reverse(ret);

            return ret;

        }

        public static Boolean IsControl(this WebSocketFrame.Opcodes Opcode)
            => Opcode >= WebSocketFrame.Opcodes.Close;

        public static Boolean IsData   (this WebSocketFrame.Opcodes Opcode)
            => Opcode == WebSocketFrame.Opcodes.Text ||
               Opcode == WebSocketFrame.Opcodes.Binary;

        public static Boolean IsControl(this WebSocketFrame Frame)
            => Frame.IsControl();

        public static Boolean IsData   (this WebSocketFrame Frame)
            => Frame.IsData();


        public static WebSocketFrame.ClosingStatusCode GetClosingStatusCode(this WebSocketFrame Frame)
        {

            if (Frame.Opcode == WebSocketFrame.Opcodes.Close &&
                Frame.Payload.Length >= 2)
            {

                return BitConverter.IsLittleEndian
                           ? (WebSocketFrame.ClosingStatusCode) BitConverter.ToUInt16([ Frame.Payload[1], Frame.Payload[0] ], 0)
                           : (WebSocketFrame.ClosingStatusCode) BitConverter.ToUInt16(Frame.Payload, 0);

            }

            // https://www.rfc-editor.org/rfc/rfc6455#section-7.4.1
            // 1005 is a reserved value and MUST NOT be set as a status code in a
            // Close control frame by an endpoint.  It is designated for use in
            // applications expecting a status code to indicate that no status
            // code was actually present.
            return WebSocketFrame.ClosingStatusCode.NoStatusReceived;

        }

        public static String? GetClosingReason(this WebSocketFrame Frame)
        {

            if (Frame.Opcode == WebSocketFrame.Opcodes.Close &&
                Frame.Payload.Length > 2)
            {

                // https://www.rfc-editor.org/rfc/rfc6455#section-7.4.1
                //    0- 999: Not used
                // 1000-2999: Reserved for definition by the WebSocket specification and IETF
                // 3000-3999: Available for use by libraries and frameworks
                // 4000-4999: Available for use by applications
                return Encoding.UTF8.GetString(
                           Frame.Payload,
                           2,
                           Frame.Payload.Length - 2
                       );

            }

            return null;

        }


    }

    /// <summary>
    /// A web socket frame.
    /// </summary>
    public class WebSocketFrame
    {

        #region (enum) Opcodes

        /// <summary>
        /// Web socket frame opcodes.
        /// 
        /// All control frames MUST have a payload length of 125 bytes or less
        /// and MUST NOT be fragmented.
        /// 
        /// https://www.rfc-editor.org/rfc/rfc6455#section-5.2
        /// </summary>
        public enum Opcodes : byte
        {

            /// <summary>
            /// Equivalent to numeric value 0. Indicates continuation frame.
            /// </summary>
            Continuation  = 0x0,

            /// <summary>
            /// Equivalent to numeric value 1. Indicates text frame.
            /// </summary>
            Text          = 0x1,

            /// <summary>
            /// Equivalent to numeric value 2. Indicates binary frame.
            /// </summary>
            Binary        = 0x2,

            // 0x3 - 0x7 are reserved for further non-control frames


            /// <summary>
            /// Equivalent to numeric value 8. Indicates connection close frame.
            /// </summary>
            Close         = 0x8,

            /// <summary>
            /// Equivalent to numeric value 9. Indicates ping frame.
            /// </summary>
            Ping          = 0x9,

            /// <summary>
            /// Equivalent to numeric value 10. Indicates pong frame.
            /// </summary>
            Pong          = 0xa

            // 0xb - 0xf are reserved for further control frames

        }

        #endregion

        #region (enum) Fin

        public enum Fin : byte
        {

            /// <summary>
            /// Equivalent to numeric value 0. Indicates more frames of a message follow.
            /// </summary>
            More   = 0x0,

            /// <summary>
            /// Equivalent to numeric value 1. Indicates the final frame of a message.
            /// </summary>
            Final  = 0x1

        }

        #endregion

        #region (enum) Rsv

        public enum Rsv : byte
        {

            /// <summary>
            /// Equivalent to numeric value 0. Indicates zero.
            /// </summary>
            Off  = 0x0,

            /// <summary>
            /// Equivalent to numeric value 1. Indicates non-zero.
            /// </summary>
            On   = 0x1

        }

        #endregion

        #region (enum) MaskStatus

        public enum MaskStatus : byte
        {

            /// <summary>
            /// Equivalent to numeric value 0. Indicates not masked.
            /// </summary>
            Off  = 0x0,

            /// <summary>
            /// Equivalent to numeric value 1. Indicates masked.
            /// </summary>
            On   = 0x1

        }

        #endregion

        #region (enum) ClosingStatusCode

        /// <summary>
        /// When closing an established connection (e.g. when sending a Close
        /// frame, after the opening handshake has completed), an endpoint MAY
        /// indicate a reason for closure.
        /// 
        ///    0- 999: Not used
        /// 1000-2999: Reserved for definition by the WebSocket specification and IETF
        /// 3000-3999: Available for use by libraries and frameworks
        /// 4000-4999: Available for use by applications
        /// 
        /// https://www.rfc-editor.org/rfc/rfc6455#section-7.4
        /// </summary>
        public enum ClosingStatusCode : UInt16
        {

            /// <summary>
            /// 1000 indicates a normal closure, meaning that the purpose for
            /// which the connection was established has been fulfilled.
            /// </summary>
            NormalClosure           = 1000,

            /// <summary>
            /// 1001 indicates that an endpoint is "going away", such as a server
            /// going down or a browser having navigated away from a page.
            /// </summary>
            GoingAway               = 1001,

            /// <summary>
            /// 1002 indicates that an endpoint is terminating the connection
            /// due to a protocol error.
            /// </summary>
            ProtocolError           = 1002,

            /// <summary>
            /// 1003 indicates that an endpoint is terminating the connection
            /// because it has received a type of data it cannot accept (e.g., an
            /// endpoint that understands only text data MAY send this if it
            /// receives a binary message).
            /// </summary>
            UnsupportedData         = 1003,

            // 1004                   Reserved. The specific meaning might be defined in the future.

            /// <summary>
            /// 1005 is a reserved value and MUST NOT be set as a status code in a
            /// Close control frame by an endpoint.  It is designated for use in
            /// applications expecting a status code to indicate that no status
            /// code was actually present.
            /// </summary>
            NoStatusReceived        = 1005,

            /// <summary>
            /// 1006 is a reserved value and MUST NOT be set as a status code in a
            /// Close control frame by an endpoint.  It is designated for use in
            /// applications expecting a status code to indicate that the
            /// connection was closed abnormally, e.g., without sending or
            /// receiving a Close control frame.
            /// </summary>
            AbnormalClosure         = 1006,

            /// <summary>
            /// 1007 indicates that an endpoint is terminating the connection
            /// because it has received data within a message that was not
            /// consistent with the type of the message (e.g., non-UTF-8 [RFC3629]
            /// data within a text message).
            /// </summary>
            InvalidPayloadData      = 1007,

            /// <summary>
            /// 1008 indicates that an endpoint is terminating the connection
            /// because it has received a message that violates its policy.
            /// This is a generic status code that can be returned when there is no
            /// other more suitable status code (e.g., 1003 or 1009) or if there
            /// is a need to hide specific details about the policy.
            /// </summary>
            PolicyViolation         = 1008,

            /// <summary>
            /// 1009 indicates that an endpoint is terminating the connection
            /// because it has received a message that is too big for it to
            /// process.
            /// </summary>
            MessageTooBig           = 1009,

            /// <summary>
            /// 1010 indicates that an endpoint (client) is terminating the
            /// connection because it has expected the server to negotiate one or
            /// more extension, but the server didn't return them in the response
            /// message of the WebSocket handshake.  The list of extensions that
            /// are needed SHOULD appear in the /reason/ part of the Close frame.
            /// Note that this status code is not used by the server, because it
            /// can fail the WebSocket handshake instead.
            /// </summary>
            MandatoryExtension      = 1010,

            /// <summary>
            /// 1011 indicates that a server is terminating the connection because
            /// it encountered an unexpected condition that prevented it from
            /// fulfilling the request.
            /// </summary>
            InternalServerError     = 1011,

            /// <summary>
            /// This status code is meant to indicate that the server is restarting.
            /// A service can send this close frame to tell the client it's going
            /// down for a short period, usually for maintenance or deployment.
            /// </summary>
            ServiceRestart          = 1012,

            /// <summary>
            /// This status code is meant to indicate that the server is currently
            /// unable to handle the connection (e.g., due to overloading or
            /// maintenance), but it is suggested that the client reconnect at a
            /// later time.
            /// </summary>
            TryAgainLater           = 1013,

            /// <summary>
            /// This status code is not defined in any RFC for WebSockets.
            /// However, it is defined for HTTP and indicates that the server, while
            /// acting as a gateway or proxy, received an invalid response from an
            /// inbound server it accessed while attempting to fulfill the request.
            /// </summary>
            BadGateway              = 1014,

            /// <summary>
            /// 1015 is a reserved value and MUST NOT be set as a status code in a
            /// Close control frame by an endpoint.  It is designated for use in
            /// applications expecting a status code to indicate that the
            /// connection was closed due to a failure to perform a TLS handshake
            /// (e.g., the server certificate can't be verified).
            /// </summary>
            TlsHandshakeFailure     = 1015,

            /// <summary>
            /// 4000 (of the range for applications): replaced by a newer
            /// connection of the same identity - one that proved it is the
            /// same client, or under <see cref="WebSocketDuplicatePolicy.Replace"/>.
            /// A client that has no newer connection of its own should not come
            /// back at once (white paper "EVQI Transport", section 12.6).
            /// </summary>
            Superseded              = 4000,

            /// <summary>
            /// 4001 (of the range for applications): did not answer a probe,
            /// and was replaced by a newer connection of the same identity. The
            /// client may reconnect as usual: it was a network problem.
            /// </summary>
            Unresponsive            = 4001

        }

        #endregion


        #region (enum) ParseResult

        /// <summary>
        /// The result of parsing a WebSocket frame: Protocol violations must
        /// fail the connection (RFC 6455), while incomplete data just means
        /// that more bytes have to be read from the network.
        /// </summary>
        public enum ParseResult
        {

            /// <summary>
            /// The frame was parsed successfully.
            /// </summary>
            Success,

            /// <summary>
            /// More data is needed to parse the frame.
            /// </summary>
            IncompleteData,

            /// <summary>
            /// The frame violates the WebSocket protocol and the
            /// connection must be failed (see: SuggestedCloseCode).
            /// </summary>
            ProtocolViolation

        }

        #endregion

        #region Data

        /// <summary>
        /// The maximum allowed payload size for a single WebSocket frame (64 MB).
        /// </summary>
        public const UInt64  DefaultMaxPayloadSize   = 64 * 1024 * 1024;

        #endregion

        #region (static) IsValidCloseCode(Code)

        /// <summary>
        /// Whether the given close status code is valid within a received
        /// close frame (RFC 6455 Section 7.4).
        /// </summary>
        /// <param name="Code">A close status code.</param>
        public static Boolean IsValidCloseCode(UInt16 Code)

            => (Code >= 1000 && Code <= 1003) ||
               (Code >= 1007 && Code <= 1014) ||
               (Code >= 3000 && Code <= 4999);

        #endregion

        #region Properties

        /// <summary>
        /// The FIN bit indicates whether this frame is the final fragment in a message.
        /// </summary>
        public Fin         FIN           { get; }

        /// <summary>
        /// The MASK bit indicates whether the payload data is masked.
        /// If set to 1, a masking key is present in the frame and is used to unmask the payload data.
        /// If set to 0, no masking key is present and the payload data is not masked.
        /// </summary>
        public MaskStatus  Mask          { get; }

        /// <summary>
        /// The masking key is a 4-byte value used to mask the
        /// payload data of a WebSocket frame.
        /// </summary>
        public Byte[]      MaskingKey    { get; }

        /// <summary>
        /// The opcode defines the interpretation of the payload data
        /// and indicates the type of frame being sent.
        /// </summary>
        public Opcodes     Opcode        { get; }

        /// <summary>
        /// The payload is the actual data being sent in the WebSocket frame.
        /// </summary>
        public Byte[]      Payload       { get; }

        /// <summary>
        /// The RSV1 is reserved for future use and are typically set to 0.
        /// </summary>
        public Rsv         Rsv1          { get; }

        /// <summary>
        /// The RSV2 is reserved for future use and are typically set to 0.
        /// </summary>
        public Rsv         Rsv2          { get; }

        /// <summary>
        /// The RSV3 is reserved for future use and are typically set to 0.
        /// </summary>
        public Rsv         Rsv3          { get; }


        /// <summary>
        /// The frame is a Binary frame, which means that the payload data
        /// is binary data, not text.
        /// </summary>
        public Boolean IsBinary
            => Opcode == Opcodes.Binary;

        /// <summary>
        /// The frame is a Close frame, which is used to indicate that the sender
        /// is closing the connection and may include an optional status code
        /// and reason for closing.
        /// </summary>
        public Boolean IsClose
            => Opcode == Opcodes.Close;

        /// <summary>
        /// The frame is compressed, which means that the payload data
        /// is compressed using a compression algorithm.
        /// </summary>
        public Boolean IsCompressed
            => Rsv1   == Rsv.On;

        /// <summary>
        /// The frame is a continuation frame, which means that it is a fragment
        /// of a larger message and that more frames will follow to complete
        /// the message.
        /// </summary>
        public Boolean IsContinuation
            => Opcode == Opcodes.Continuation;

        /// <summary>
        /// The frame is a control frame, which means that it
        /// contains control information
        /// </summary>
        public Boolean IsControl
            => Opcode.IsControl();

        /// <summary>
        /// The frame is a data frame, which means that it contains
        /// application data and is not a control frame.
        /// </summary>
        public Boolean IsData
            => Opcode.IsData();

        /// <summary>
        /// The frame is the final frame of a message.
        /// </summary>
        public Boolean IsFinal
            => FIN    == Fin.Final;

        /// <summary>
        /// The frame is a fragment of a larger message, which means that it is
        /// not the final frame of the message and that more frames will follow
        /// to complete the message.
        /// </summary>
        public Boolean IsFragment
            => FIN    == Fin.More || Opcode == Opcodes.Continuation;

        /// <summary>
        /// The frame is masked, which means that the payload data is masked using a masking key.
        /// </summary>
        public Boolean IsMasked
            => Mask   == MaskStatus.On;

        /// <summary>
        /// The frame is a Ping frame, which is used to check the liveness
        /// of the connection and may contain an optional payload.
        /// </summary>
        public Boolean IsPing
            => Opcode == Opcodes.Ping;

        /// <summary>
        /// The frame is a Pong frame, which is used to respond to a
        /// Ping frame and may contain an optional payload.
        /// </summary>
        public Boolean IsPong
            => Opcode == Opcodes.Pong;

        /// <summary>
        /// The frame is a Text frame.
        /// </summary>
        public Boolean IsText
            => Opcode == Opcodes.Text;


        /// <summary>
        /// The event tracking identification for correlating this HTTP WebSocket frame with other events.</param>
        /// </summary>
        public EventTracking_Id  EventTrackingId    { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a new web socket frame.
        /// </summary>
        /// <param name="FIN">Whether this frame is the final frame of a larger fragmented frame.</param>
        /// <param name="Mask">The status of the frame mask.</param>
        /// <param name="MaskingKey">The masking key.</param>
        /// <param name="Opcode">The opcode.</param>
        /// <param name="Payload">The payload.</param>
        /// <param name="Rsv1">Reserved 1</param>
        /// <param name="Rsv2">Reserved 2</param>
        /// <param name="Rsv3">Reserved 3</param>
        /// 
        /// <param name="EventTrackingId">An optional event tracking identification for correlating this request with other events.</param></param>
        private WebSocketFrame(Opcodes            Opcode,
                               Byte[]?            Payload           = null,
                               Fin                FIN               = Fin.Final,
                               MaskStatus         Mask              = MaskStatus.Off,
                               Byte[]?            MaskingKey        = null,
                               Rsv                Rsv1              = Rsv.Off,
                               Rsv                Rsv2              = Rsv.Off,
                               Rsv                Rsv3              = Rsv.Off,

                               EventTracking_Id?  EventTrackingId   = null)

        {

            if (Mask == MaskStatus.On && (MaskingKey is null || MaskingKey.Length != 4))
                throw new ArgumentException("When a web socket mask is used the given masking key must be set!");

            this.Opcode           = Opcode;
            this.Payload          = Payload    ?? [];
            this.FIN              = FIN;
            this.Mask             = Mask;
            this.MaskingKey       = MaskingKey ?? [];
            this.Rsv1             = Rsv1;
            this.Rsv2             = Rsv2;
            this.Rsv3             = Rsv3;

            this.EventTrackingId  = EventTrackingId ?? EventTracking_Id.New;

        }

        #endregion


        #region (static) Continuation (Payload = null, ...)

        /// <summary>
        /// Create a new 'Continuation' frame.
        /// </summary>
        /// <param name="Payload">The payload.</param>
        /// <param name="FIN">Whether this frame is the final frame of a larger fragmented frame.</param>
        /// <param name="Mask">The status of the frame mask.</param>
        /// <param name="MaskingKey">The masking key.</param>
        /// <param name="Rsv1">Reserved 1</param>
        /// <param name="Rsv2">Reserved 2</param>
        /// <param name="Rsv3">Reserved 3</param>
        public static WebSocketFrame Continuation(Byte[]?     Payload      = null,
                                                  Fin         FIN          = Fin.Final,
                                                  MaskStatus  Mask         = MaskStatus.Off,
                                                  Byte[]?     MaskingKey   = null,
                                                  Rsv         Rsv1         = Rsv.Off,
                                                  Rsv         Rsv2         = Rsv.Off,
                                                  Rsv         Rsv3         = Rsv.Off)

            => new (Opcodes.Continuation,
                    Payload,
                    FIN,
                    Mask,
                    MaskingKey,
                    Rsv1,
                    Rsv2,
                    Rsv3);

        #endregion

        #region (static) Text         (Text    = null, ...)

        /// <summary>
        /// Create a new 'Text' frame.
        /// </summary>
        /// <param name="Text">The text payload.</param>
        /// <param name="FIN">Whether this frame is the final frame of a larger fragmented frame.</param>
        /// <param name="Mask">The status of the frame mask.</param>
        /// <param name="MaskingKey">The masking key.</param>
        /// <param name="Rsv1">Reserved 1</param>
        /// <param name="Rsv2">Reserved 2</param>
        /// <param name="Rsv3">Reserved 3</param>
        public static WebSocketFrame Text(String?     Text         = null,
                                          Fin         FIN          = Fin.Final,
                                          MaskStatus  Mask         = MaskStatus.Off,
                                          Byte[]?     MaskingKey   = null,
                                          Rsv         Rsv1         = Rsv.Off,
                                          Rsv         Rsv2         = Rsv.Off,
                                          Rsv         Rsv3         = Rsv.Off)

            => new (Opcodes.Text,
                    Text?.ToUTF8Bytes(),
                    FIN,
                    Mask,
                    MaskingKey,
                    Rsv1,
                    Rsv2,
                    Rsv3);

        /// <summary>
        /// Create a new 'Text' frame from a raw (e.g. already compressed) payload.
        /// </summary>
        /// <param name="Payload">The raw text frame payload.</param>
        /// <param name="FIN">Whether this frame is the final frame of a larger fragmented frame.</param>
        /// <param name="Mask">The status of the frame mask.</param>
        /// <param name="MaskingKey">The masking key.</param>
        /// <param name="Rsv1">Reserved 1 (set for permessage-deflate compressed messages).</param>
        /// <param name="Rsv2">Reserved 2</param>
        /// <param name="Rsv3">Reserved 3</param>
        public static WebSocketFrame TextRaw(Byte[]?     Payload      = null,
                                             Fin         FIN          = Fin.Final,
                                             MaskStatus  Mask         = MaskStatus.Off,
                                             Byte[]?     MaskingKey   = null,
                                             Rsv         Rsv1         = Rsv.Off,
                                             Rsv         Rsv2         = Rsv.Off,
                                             Rsv         Rsv3         = Rsv.Off)

            => new (Opcodes.Text,
                    Payload,
                    FIN,
                    Mask,
                    MaskingKey,
                    Rsv1,
                    Rsv2,
                    Rsv3);

        #endregion

        #region (static) Binary       (Payload = null, ...)

        /// <summary>
        /// Create a new 'Binary' frame.
        /// </summary>
        /// <param name="Payload">The payload.</param>
        /// <param name="FIN">Whether this frame is the final frame of a larger fragmented frame.</param>
        /// <param name="Mask">The status of the frame mask.</param>
        /// <param name="MaskingKey">The masking key.</param>
        /// <param name="Rsv1">Reserved 1</param>
        /// <param name="Rsv2">Reserved 2</param>
        /// <param name="Rsv3">Reserved 3</param>
        public static WebSocketFrame Binary(Byte[]?     Payload      = null,
                                            Fin         FIN          = Fin.Final,
                                            MaskStatus  Mask         = MaskStatus.Off,
                                            Byte[]?     MaskingKey   = null,
                                            Rsv         Rsv1         = Rsv.Off,
                                            Rsv         Rsv2         = Rsv.Off,
                                            Rsv         Rsv3         = Rsv.Off)

            => new (Opcodes.Binary,
                    Payload,
                    FIN,
                    Mask,
                    MaskingKey,
                    Rsv1,
                    Rsv2,
                    Rsv3);

        #endregion

        #region (static) Close        (StatusCode = 1000, Reason = null, ...)

        /// <summary>
        /// Create a new 'Close' frame.
        /// </summary>
        /// <param name="StatusCode">A status code for closing.</param>
        /// <param name="Reason">An optional reason for closing.</param>
        /// <param name="FIN">Whether this frame is the final frame of a larger fragmented frame.</param>
        /// <param name="Mask">The status of the frame mask.</param>
        /// <param name="MaskingKey">The masking key.</param>
        /// <param name="Rsv1">Reserved 1</param>
        /// <param name="Rsv2">Reserved 2</param>
        /// <param name="Rsv3">Reserved 3</param>
        public static WebSocketFrame Close(ClosingStatusCode  StatusCode   = ClosingStatusCode.NormalClosure,
                                           String?            Reason       = null,
                                           Fin                FIN          = Fin.Final,
                                           MaskStatus         Mask         = MaskStatus.Off,
                                           Byte[]?            MaskingKey   = null,
                                           Rsv                Rsv1         = Rsv.Off,
                                           Rsv                Rsv2         = Rsv.Off,
                                           Rsv                Rsv3         = Rsv.Off)
        {

            var reasonBytes = Reason?.ToUTF8Bytes();
            var payload     = new Byte[2 + (reasonBytes?.Length ?? 0)];

            var statusCode  = BitConverter.GetBytes((UInt16) StatusCode);

            if (BitConverter.IsLittleEndian)
                Array.Reverse(statusCode);

            Array.Copy(statusCode, 0, payload, 0, 2);

            if (reasonBytes is not null)
                Array.Copy(reasonBytes, 0, payload, 2, reasonBytes.Length);

            return new (Opcodes.Close,
                        payload,
                        FIN,
                        Mask,
                        MaskingKey,
                        Rsv1,
                        Rsv2,
                        Rsv3);

        }

        #endregion

        #region (static) Ping         (Payload = null, ...)

        /// <summary>
        /// Create a new 'Ping' frame.
        /// </summary>
        /// <param name="Payload">The payload.</param>
        /// <param name="FIN">Whether this frame is the final frame of a larger fragmented frame.</param>
        /// <param name="Mask">The status of the frame mask.</param>
        /// <param name="MaskingKey">The masking key.</param>
        /// <param name="Rsv1">Reserved 1</param>
        /// <param name="Rsv2">Reserved 2</param>
        /// <param name="Rsv3">Reserved 3</param>
        public static WebSocketFrame Ping(Byte[]?     Payload      = null,
                                          Fin         FIN          = Fin.Final,
                                          MaskStatus  Mask         = MaskStatus.Off,
                                          Byte[]?     MaskingKey   = null,
                                          Rsv         Rsv1         = Rsv.Off,
                                          Rsv         Rsv2         = Rsv.Off,
                                          Rsv         Rsv3         = Rsv.Off)

            => new (Opcodes.Ping,
                    Payload,
                    FIN,
                    Mask,
                    MaskingKey,
                    Rsv1,
                    Rsv2,
                    Rsv3);

        #endregion

        #region (static) Pong         (Payload = null, ...)

        /// <summary>
        /// Create a new 'Pong' frame.
        /// </summary>
        /// <param name="Payload">The payload.</param>
        /// <param name="FIN">Whether this frame is the final frame of a larger fragmented frame.</param>
        /// <param name="Mask">The status of the frame mask.</param>
        /// <param name="MaskingKey">The masking key.</param>
        /// <param name="Rsv1">Reserved 1</param>
        /// <param name="Rsv2">Reserved 2</param>
        /// <param name="Rsv3">Reserved 3</param>
        public static WebSocketFrame Pong(Byte[]?     Payload      = null,
                                          Fin         FIN          = Fin.Final,
                                          MaskStatus  Mask         = MaskStatus.Off,
                                          Byte[]?     MaskingKey   = null,
                                          Rsv         Rsv1         = Rsv.Off,
                                          Rsv         Rsv2         = Rsv.Off,
                                          Rsv         Rsv3         = Rsv.Off)

            => new (Opcodes.Pong,
                    Payload,
                    FIN,
                    Mask,
                    MaskingKey,
                    Rsv1,
                    Rsv2,
                    Rsv3);

        #endregion


        #region Documentation

        //   0                   1                   2                   3
        //   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
        //  +-+-+-+-+-------+-+-------------+-------------------------------+
        //  |F|R|R|R| opcode|M| Payload len |    Extended payload length    |
        //  |I|S|S|S|  (4)  |A|     (7)     |             (16/64)           |
        //  |N|V|V|V|       |S|             |   (if payload len==126/127)   |
        //  | |1|2|3|       |K|             |                               |
        //  +-+-+-+-+-------+-+-------------+ - - - - - - - - - - - - - - - +
        //  |     Extended payload length continued, if payload len == 127  |
        //  + - - - - - - - - - - - - - - - +-------------------------------+
        //  |                               |Masking-key, if MASK set to 1  |
        //  +-------------------------------+-------------------------------+
        //  | Masking-key (continued)       |          Payload Data         |
        //  +-------------------------------- - - - - - - - - - - - - - - - +
        //  :                     Payload Data continued ...                :
        //  + - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - +
        //  |                     Payload Data continued ...                |
        //  +---------------------------------------------------------------+

        #endregion

        #region TryParse(Bytes, out Frame, out Length, out ErrorResponse, ...)

        /// <summary>
        /// Try to parse the given byte span into a WebSocket frame.
        /// </summary>
        /// <param name="Bytes">The byte span to parse.</param>
        /// <param name="Frame">The parsed WebSocket frame.</param>
        /// <param name="Length">The total length of the frame in bytes, including the header and payload.</param>
        /// <param name="ErrorResponse">The error response if the parsing fails.</param>
        /// <param name="EventTrackingId">An optional event tracking identification for correlating this request with other events.</param>
        /// <param name="MaxPayloadSize">The maximum allowed payload size.</param>
        /// <param name="Logger">An optional logger for unexpected parser exceptions.</param>
        public static Boolean TryParse(ReadOnlySpan<Byte>                        Bytes,
                                       [NotNullWhen(true)]  out WebSocketFrame?  Frame,
                                       [NotNullWhen(true)]  out UInt64           Length,
                                       [NotNullWhen(false)] out String?          ErrorResponse,
                                       EventTracking_Id?                         EventTrackingId   = null,
                                       UInt64?                                   MaxPayloadSize    = null,
                                       ILogger?                                  Logger            = null)

            => Parse(Bytes,
                     out Frame,
                     out Length,
                     out ErrorResponse,
                     out _,
                     EventTrackingId,
                     MaxPayloadSize,
                     Logger) == ParseResult.Success;


        /// <summary>
        /// Parse the given byte span into a WebSocket frame, distinguishing
        /// between incomplete data and protocol violations.
        /// </summary>
        /// <param name="Bytes">The byte span to parse.</param>
        /// <param name="Frame">The parsed WebSocket frame.</param>
        /// <param name="Length">The total length of the frame in bytes, including the header and payload.</param>
        /// <param name="ErrorResponse">The error response if the parsing fails.</param>
        /// <param name="SuggestedCloseCode">The close status code to fail the connection with, when the result is a protocol violation.</param>
        /// <param name="EventTrackingId">An optional event tracking identification for correlating this request with other events.</param>
        /// <param name="MaxPayloadSize">The maximum allowed payload size.</param>
        /// <param name="Logger">An optional logger for unexpected parser exceptions.</param>
        public static ParseResult Parse(ReadOnlySpan<Byte>      Bytes,
                                        out WebSocketFrame?     Frame,
                                        out UInt64              Length,
                                        out String?             ErrorResponse,
                                        out ClosingStatusCode   SuggestedCloseCode,
                                        EventTracking_Id?       EventTrackingId   = null,
                                        UInt64?                 MaxPayloadSize    = null,
                                        ILogger?                Logger            = null,
                                        Boolean                 AllowRsv1         = false)
        {

            try
            {

                Frame               = null;
                Length              = 0;
                ErrorResponse       = null;
                SuggestedCloseCode  = ClosingStatusCode.ProtocolError;

                if (Bytes.Length < 2) {
                    ErrorResponse = "Invalid byte span!";
                    return ParseResult.IncompleteData;
                }

                var fin            = (Bytes[0] & 0x80) == 0x80 ? Fin.Final : Fin.More;
                var rsv1           = (Bytes[0] & 0x40) == 0x40 ? Rsv.On    : Rsv.Off;
                var rsv2           = (Bytes[0] & 0x20) == 0x20 ? Rsv.On    : Rsv.Off;
                var rsv3           = (Bytes[0] & 0x10) == 0x10 ? Rsv.On    : Rsv.Off;
                var opcode         = (Opcodes) (Byte) (Bytes[0] & 0x0f);

                // RFC 6455 Section 5.2: Reserved opcodes must fail the connection!
                if (opcode is not Opcodes.Continuation
                           and not Opcodes.Text
                           and not Opcodes.Binary
                           and not Opcodes.Close
                           and not Opcodes.Ping
                           and not Opcodes.Pong)
                {
                    ErrorResponse = $"A frame has the reserved opcode 0x{(Byte) opcode:x}!";
                    return ParseResult.ProtocolViolation;
                }

                // RFC 6455 Section 5.2: RSV bits must be zero, unless an extension
                // was negotiated. RSV1 is used by permessage-deflate (RFC 7692) and
                // is only valid on the first frame of a (data) message; RSV2 and RSV3
                // are never valid, as no extension using them is supported.
                if (rsv2 == Rsv.On || rsv3 == Rsv.On)
                {
                    ErrorResponse = "A frame has RSV2 or RSV3 set, but no such extension was negotiated!";
                    return ParseResult.ProtocolViolation;
                }

                if (rsv1 == Rsv.On &&
                    (!AllowRsv1 || opcode == Opcodes.Continuation || opcode.IsControl()))
                {
                    ErrorResponse = "A frame has RSV1 set, but permessage-deflate was not negotiated or the frame is not the first frame of a data message!";
                    return ParseResult.ProtocolViolation;
                }

                var mask           = (Bytes[1] & 0x80) == 0x80
                                          ? MaskStatus.On
                                          : MaskStatus.Off;


                // The payload length of HTTP WebSockets frames can be encoded using one of three
                // different formats, depending on the size of the payload:
                // 
                // If the payload length is between 0 and 125 bytes, the length is encoded as a
                // single byte in binary format, with the most significant bit set to 0. This
                // byte directly represents the length of the payload.
                // 
                // If the payload length is between 126 and 65535 bytes, the length is encoded
                // in two bytes in binary format, with the most significant bit of the first
                // byte set to 0 and the most significant bit of the second byte set to 1.
                // The remaining 15 bits of these two bytes are used to represent the length of
                // the payload.
                // 
                // If the payload length is greater than 65535 bytes, the length is encoded in
                // eight bytes in binary format. The first byte has the most significant bit set
                // to 0 and the next seven bits set to 1. The remaining seven bytes are used to
                // represent the length of the payload in network byte order (big-endian).
                // 
                // The encoding of the payload length is included in the WebSocket frame header,
                // along with other information such as the opcode, masking key (if any), and
                // payload data.

                var payloadLength  = (UInt64) (Bytes[1] & 0x7f);
                var offset         = 2U;

                if (opcode.IsControl() && fin == Fin.More)
                {
                    ErrorResponse = "Control frames must not be fragmented!";
                    return ParseResult.ProtocolViolation;
                }

                if (opcode.IsControl() && payloadLength > 125)
                {
                    ErrorResponse = "Control frame payload length must not exceed 125 bytes!";
                    return ParseResult.ProtocolViolation;
                }

                if (payloadLength == 126) {

                    if (Bytes.Length < 4) {
                        ErrorResponse = "Incomplete extended payload length!";
                        return ParseResult.IncompleteData;
                    }

                    payloadLength  = BinaryPrimitives.ReadUInt16BigEndian(Bytes.Slice(2, 2));

                    offset         = 4U;

                }

                else if (payloadLength == 127) {

                    if (Bytes.Length < 10) {
                        ErrorResponse = "Incomplete extended payload length!";
                        return ParseResult.IncompleteData;
                    }

                    payloadLength  = BinaryPrimitives.ReadUInt64BigEndian(Bytes.Slice(2, 8));

                    offset         = 10U;

                }

                if (payloadLength > (UInt64) Int32.MaxValue)
                {
                    ErrorResponse       = $"Payload length {payloadLength} exceeds maximum supported .NET array size!";
                    SuggestedCloseCode  = ClosingStatusCode.MessageTooBig;
                    return ParseResult.ProtocolViolation;
                }

                var maxSize = MaxPayloadSize ?? DefaultMaxPayloadSize;
                if (payloadLength > maxSize)
                {
                    ErrorResponse       = $"Payload length {payloadLength} exceeds maximum allowed size of {maxSize} bytes!";
                    SuggestedCloseCode  = ClosingStatusCode.MessageTooBig;
                    return ParseResult.ProtocolViolation;
                }

                var headerSize  = offset + (mask == MaskStatus.On ? 4U : 0U);

                if ((UInt64) Bytes.Length < headerSize + payloadLength)
                {
                    ErrorResponse = "Web socket frame is shorter than advertised!";
                    return ParseResult.IncompleteData;
                }

                var payload     = new Byte[(Int32) payloadLength];
                var maskingKey  = new Byte[4] { 0x00, 0x00, 0x00, 0x00 };

                if (mask == MaskStatus.Off)
                    Bytes.Slice((Int32) offset, (Int32) payloadLength).CopyTo(payload);

                else
                {

                    maskingKey = Bytes.Slice((Int32) offset, 4).ToArray();

                    offset += 4;

                    for (var i = 0UL; i < payloadLength; ++i)
                        payload[i] = (Byte) (Bytes[(Int32) (offset + i)] ^ maskingKey[i % 4]);

                }

                #region Close frame payload validation (RFC 6455 Section 5.5.1 and 7.4)

                if (opcode == Opcodes.Close)
                {

                    if (payload.Length == 1)
                    {
                        ErrorResponse = "A close frame payload of one byte is invalid!";
                        return ParseResult.ProtocolViolation;
                    }

                    if (payload.Length >= 2)
                    {

                        var closeCode = (UInt16) ((payload[0] << 8) | payload[1]);

                        if (!IsValidCloseCode(closeCode))
                        {
                            ErrorResponse = $"Invalid close frame status code {closeCode}!";
                            return ParseResult.ProtocolViolation;
                        }

                        if (!System.Text.Unicode.Utf8.IsValid(payload.AsSpan(2)))
                        {
                            ErrorResponse       = "The close frame reason is not valid UTF-8!";
                            SuggestedCloseCode  = ClosingStatusCode.InvalidPayloadData;
                            return ParseResult.ProtocolViolation;
                        }

                    }

                }

                #endregion

                Frame = new WebSocketFrame(
                            opcode,
                            payload,
                            fin,
                            mask,
                            maskingKey,
                            rsv1,
                            rsv2,
                            rsv3,
                            EventTrackingId
                        );

                Length  = offset + payloadLength;

                return ParseResult.Success;

            }
            catch (Exception e)
            {
                Logger?.LogError(e, "Could not parse WebSocket frame.");
                Frame               = null;
                Length              = 0;
                ErrorResponse       = "An exception occurred: " + e.Message;
                SuggestedCloseCode  = ClosingStatusCode.ProtocolError;
                return ParseResult.ProtocolViolation;
            }

        }

        #endregion

        #region ToByteArray()

        /// <summary>
        /// Return a byte array representation of this WebSocket frame, including the header and payload.
        /// </summary>
        public Byte[] ToByteArray()
        {

            var payloadLength  = (UInt64) Payload.Length;
            var offset         = 0U;

            Byte[] frameBytes;

            if (payloadLength < 126)
            {
                frameBytes     = new Byte[payloadLength + 2 + (IsMasked ? 4U : 0U)];
                frameBytes[1]  = (Byte) payloadLength;
                offset         = 2;
            }

            else if (payloadLength >= 126 && payloadLength <= 65535)
            {
                frameBytes = new Byte[payloadLength + 4 + (IsMasked ? 4U : 0U)];
                frameBytes[1] = (Byte) 126;
                var extPayloadLength = ((ushort) payloadLength).InternalToByteArray(ByteOrder.Big);
                frameBytes[2] = extPayloadLength[0];
                frameBytes[3] = extPayloadLength[1];
                offset = 4;
            }

            else
            {
                frameBytes = new Byte[payloadLength + 10 + (IsMasked ? 4U : 0U)];
                var extPayloadLength = payloadLength.InternalToByteArray(ByteOrder.Big);
                frameBytes[1] = (Byte) 127;
                frameBytes[2] = extPayloadLength[0];
                frameBytes[3] = extPayloadLength[1];
                frameBytes[4] = extPayloadLength[2];
                frameBytes[5] = extPayloadLength[3];
                frameBytes[6] = extPayloadLength[4];
                frameBytes[7] = extPayloadLength[5];
                frameBytes[8] = extPayloadLength[6];
                frameBytes[9] = extPayloadLength[7];
                offset = 10;
            }


            if (FIN == Fin.Final)
                frameBytes[0] |= 0x80;

            if (Rsv1 == Rsv.On)
                frameBytes[0] |= 0x40;

            if (Rsv2 == Rsv.On)
                frameBytes[0] |= 0x20;

            if (Rsv3 == Rsv.On)
                frameBytes[0] |= 0x10;

            frameBytes[0] |= (Byte) Opcode;


            // Mask is only required for client -> server communication!
            if (IsMasked)
            {

                frameBytes[1] |= 0x80;

                frameBytes[offset]     = MaskingKey[0];
                frameBytes[offset + 1] = MaskingKey[1];
                frameBytes[offset + 2] = MaskingKey[2];
                frameBytes[offset + 3] = MaskingKey[3];

                offset += 4;

                for (var i = 0U; i < payloadLength; ++i)
                    frameBytes[i + offset] = (Byte) (Payload[i] ^ MaskingKey[i % 4]);

            }
            else
                Array.Copy(Payload, 0, frameBytes, offset, Payload.Length);

            return frameBytes;

        }

        #endregion


        #region TryParse(JSON, out Frame, out ErrorResponse, ...)

        /// <summary>
        /// Try to parse the given JSON object into a WebSocket frame.
        /// </summary>
        /// <param name="JSON">The JSON object to parse.</param>
        /// <param name="Frame">The parsed WebSocket frame.</param>
        /// <param name="ErrorResponse">The error response if the parsing fails.</param>
        /// <param name="EventTrackingId">An optional event tracking identification for correlating this request with other events.</param>
        /// <param name="MaxPayloadSize">The maximum allowed payload size.</param>
        /// <param name="Logger">An optional logger for unexpected parser exceptions.</param>
        public static Boolean TryParse(JObject?                                  JSON,
                                       [NotNullWhen(true)]  out WebSocketFrame?  Frame,
                                       [NotNullWhen(false)] out String?          ErrorResponse,
                                       EventTracking_Id?                         EventTrackingId   = null,
                                       UInt64?                                   MaxPayloadSize    = null,
                                       ILogger?                                  Logger            = null)
        {

            static JToken? GetToken(JObject json, String propertyName)
            {

                foreach (var property in json.Properties())
                {
                    if (String.Equals(property.Name, propertyName, StringComparison.OrdinalIgnoreCase))
                        return property.Value;
                }

                return null;

            }

            static Boolean TryParseEnum<TEnum>(JObject json, String propertyName, out TEnum value, [NotNullWhen(false)] out String? errorResponse)
                where TEnum : struct
            {

                var token = GetToken(json, propertyName);
                if (token is null || token.Type == JTokenType.Null)
                {
                    value          = default;
                    errorResponse  = $"Missing '{propertyName}'!";
                    return false;
                }

                if (!Enum.TryParse(token.Value<String>(), true, out value))
                {
                    errorResponse  = $"Invalid '{propertyName}' value '{token}'!";
                    return false;
                }

                errorResponse = null;
                return true;

            }

            static Boolean TryParseOptionalEnum<TEnum>(JObject json, String propertyName, TEnum defaultValue, out TEnum value, [NotNullWhen(false)] out String? errorResponse)
                where TEnum : struct
            {

                var token = GetToken(json, propertyName);
                if (token is null || token.Type == JTokenType.Null)
                {
                    value          = defaultValue;
                    errorResponse  = null;
                    return true;
                }

                if (!Enum.TryParse(token.Value<String>(), true, out value))
                {
                    errorResponse  = $"Invalid '{propertyName}' value '{token}'!";
                    return false;
                }

                errorResponse = null;
                return true;

            }

            static Boolean TryGetUInt64(JObject json, String propertyName, out UInt64 value, [NotNullWhen(false)] out String? errorResponse)
            {

                var token = GetToken(json, propertyName);
                if (token is null || token.Type == JTokenType.Null)
                {
                    value          = 0;
                    errorResponse  = null;
                    return true;
                }

                if (!UInt64.TryParse(token.ToString(), out value))
                {
                    errorResponse  = $"Invalid '{propertyName}' value '{token}'!";
                    return false;
                }

                errorResponse = null;
                return true;

            }

            try
            {

                Frame          = null;
                ErrorResponse  = null;

                if (JSON is null)
                {
                    ErrorResponse = "Invalid JSON object!";
                    return false;
                }

                if (!TryParseEnum(JSON, "opcode", out Opcodes opcode, out ErrorResponse))
                    return false;

                if (!TryParseOptionalEnum(JSON, "FIN",  Fin.Final, out Fin fin,  out ErrorResponse) ||
                    !TryParseOptionalEnum(JSON, "Rsv1", Rsv.Off,   out Rsv rsv1, out ErrorResponse) ||
                    !TryParseOptionalEnum(JSON, "Rsv2", Rsv.Off,   out Rsv rsv2, out ErrorResponse) ||
                    !TryParseOptionalEnum(JSON, "Rsv3", Rsv.Off,   out Rsv rsv3, out ErrorResponse))
                {
                    return false;
                }

                if (!opcode.IsData() && rsv1 == Rsv.On)
                {
                    ErrorResponse = "A non data frame is compressed!";
                    return false;
                }

                Byte[] payload;

                if (opcode == Opcodes.Close)
                {

                    if (!TryParseOptionalEnum(JSON, "closingStatusCode", ClosingStatusCode.NormalClosure, out ClosingStatusCode statusCode, out ErrorResponse))
                        return false;

                    var reasonToken = GetToken(JSON, "closingReason");
                    var reason      = reasonToken is not null && reasonToken.Type != JTokenType.Null
                                          ? reasonToken.Value<String>()
                                          : null;

                    if (statusCode == ClosingStatusCode.NoStatusReceived && reason is null)
                    {
                        payload = [];
                    }
                    else
                    {

                        if (statusCode == ClosingStatusCode.NoStatusReceived)
                        {
                            ErrorResponse = "A close frame reason requires a close status code!";
                            return false;
                        }

                        var reasonBytes = reason?.ToUTF8Bytes();
                        payload         = new Byte[2 + (reasonBytes?.Length ?? 0)];
                        var statusBytes = BitConverter.GetBytes((UInt16) statusCode);

                        if (BitConverter.IsLittleEndian)
                            Array.Reverse(statusBytes);

                        Array.Copy(statusBytes, 0, payload, 0, 2);

                        if (reasonBytes is not null)
                            Array.Copy(reasonBytes, 0, payload, 2, reasonBytes.Length);

                    }

                }
                else
                {

                    var payloadToken = GetToken(JSON, "payload");
                    var payloadText  = payloadToken is not null && payloadToken.Type != JTokenType.Null
                                           ? payloadToken.Value<String>() ?? String.Empty
                                           : String.Empty;

                    if (opcode == Opcodes.Continuation ||
                        opcode == Opcodes.Binary)
                    {
                        try
                        {
                            payload = Convert.FromHexString(
                                          payloadText.
                                              Replace(" ", "").
                                              Replace("-", "").
                                              Replace(":", "")
                                      );
                        }
                        catch (Exception e)
                        {
                            ErrorResponse = $"Invalid hexadecimal WebSocket frame payload: {e.Message}";
                            return false;
                        }
                    }
                    else
                    {
                        payload = payloadText.ToUTF8Bytes();
                    }

                }

                var payloadLength = (UInt64) payload.Length;

                if (!TryGetUInt64(JSON, "length", out var expectedPayloadLength, out ErrorResponse))
                    return false;

                if (GetToken(JSON, "length") is not null &&
                    expectedPayloadLength != payloadLength)
                {
                    ErrorResponse = $"Payload length {payloadLength} does not match JSON length {expectedPayloadLength}!";
                    return false;
                }

                if (opcode.IsControl() && fin == Fin.More)
                {
                    ErrorResponse = "Control frames must not be fragmented!";
                    return false;
                }

                if (opcode.IsControl() && payloadLength > 125)
                {
                    ErrorResponse = "Control frame payload length must not exceed 125 bytes!";
                    return false;
                }

                var maxSize = MaxPayloadSize ?? DefaultMaxPayloadSize;
                if (payloadLength > maxSize)
                {
                    ErrorResponse = $"Payload length {payloadLength} exceeds maximum allowed size of {maxSize} bytes!";
                    return false;
                }

                Frame = new WebSocketFrame(
                            opcode,
                            payload,
                            fin,
                            MaskStatus.Off,
                            null,
                            rsv1,
                            rsv2,
                            rsv3,
                            EventTrackingId
                        );

                return true;

            }
            catch (Exception e)
            {
                Logger?.LogError(e, "Could not parse WebSocket frame JSON.");
                Frame          = null;
                ErrorResponse  = "An exception occurred: " + e.Message;
                return false;
            }

        }

        #endregion

        #region ToJSON(CustomWebSocketFrameSerializer = null, ...)

        /// <summary>
        /// Return a JSON representation of this object.
        /// </summary>
        /// <param name="CustomWebSocketFrameSerializer">A delegate to serialize WebSocketFrames.</param>
        public JObject ToJSON(CustomJObjectSerializerDelegate<WebSocketFrame>? CustomWebSocketFrameSerializer = null)
        {

            var json = JSONObject.Create(

                                 new JProperty("opcode",              Opcode.ToString()),

                                 new JProperty("payload",             Opcode switch {
                                                                          Opcodes.Continuation  => Payload.ToHexString(),
                                                                          Opcodes.Text          => Payload.ToUTF8String(),
                                                                          Opcodes.Binary        => Payload.ToHexString(),
                                                                          Opcodes.Ping          => Payload.ToUTF8String(),
                                                                          Opcodes.Pong          => Payload.ToUTF8String(),
                                                                          _                     => null // also: Close
                                                                      }),
                                 new JProperty("length",              Payload.Length),

                           Opcode == Opcodes.Close
                               ? new JProperty("closingStatusCode",   this.GetClosingStatusCode().ToString())
                               : null,

                           Opcode == Opcodes.Close
                               ? new JProperty("closingReason",       this.GetClosingReason())
                               : null,

                                 new JProperty("FIN",                 FIN.   ToString()),

                                 new JProperty("Rsv1",                Rsv1.  ToString()),
                                 new JProperty("Rsv2",                Rsv2.  ToString()),
                                 new JProperty("Rsv3",                Rsv3.  ToString())

                       );

            return CustomWebSocketFrameSerializer is not null
                       ? CustomWebSocketFrameSerializer(this, json)
                       : json;

        }

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Returns a text representation of this object.
        /// </summary>
        public override String ToString()

            => Opcode switch {
                   Opcodes.Continuation  => $"Continuation '{Payload.ToHexString().SubstringMax(50)}' ({Payload.Length})",
                   Opcodes.Text          => $"Text '{Payload.ToUTF8String().SubstringMax(50)}' ({Payload.ToUTF8String().Length})",
                   Opcodes.Binary        => $"Binary '{Payload.ToHexString().SubstringMax(50)}' ({Payload.Length})",
                   Opcodes.Close         => $"Close '{this.GetClosingStatusCode()}' '{this.GetClosingReason()}'",
                   Opcodes.Ping          => $"Ping '{Payload.ToUTF8String().SubstringMax(50)}' ({Payload.Length})",
                   Opcodes.Pong          => $"Pong '{Payload.ToUTF8String().SubstringMax(50)}' ({Payload.Length})",
                   _                     => $"Unknown web socket opcode '{Opcode}'!"
               };

        #endregion


    }

}
