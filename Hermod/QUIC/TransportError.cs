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

namespace org.GraphDefined.Vanaheimr.Hermod.Quic
{

    /// <summary>
    /// QUIC transport error codes (RFC 9000, §20.1) for CONNECTION_CLOSE (type 0x1c).
    /// </summary>
    public enum TransportError : ulong
    {
        NoError = 0x00,
        InternalError = 0x01,
        ConnectionRefused = 0x02,
        FlowControlError = 0x03,
        StreamLimitError = 0x04,
        StreamStateError = 0x05,
        FinalSizeError = 0x06,
        FrameEncodingError = 0x07,
        TransportParameterError = 0x08,
        ConnectionIdLimitError = 0x09,
        ProtocolViolation = 0x0a,
        InvalidToken = 0x0b,
        ApplicationError = 0x0c,
        CryptoBufferExceeded = 0x0d,
        KeyUpdateError = 0x0e,
        AeadLimitReached = 0x0f,
        NoViablePath = 0x10,

        /// <summary>
        /// Base value for crypto errors (0x0100–0x01ff): 0x0100 + TLS alert.
        /// </summary>
        CryptoErrorBase = 0x0100,
    }

}
