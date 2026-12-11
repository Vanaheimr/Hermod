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

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.WebSocket
{

    #region Delegates

    /// <summary>
    /// An event sent before the client waits and then attempts to reconnect
    /// after an unexpected loss of the WebSocket connection.
    /// </summary>
    /// <param name="Timestamp">The timestamp of the event.</param>
    /// <param name="Client">The WebSocket client.</param>
    /// <param name="Attempt">The 1-based reconnect attempt number.</param>
    /// <param name="Delay">The delay the client waits before this attempt.</param>
    /// <param name="CancellationToken">A cancellation token.</param>
    public delegate Task  OnWebSocketClientReconnectingDelegate          (DateTimeOffset                     Timestamp,
                                                                          WebSocketClient                    Client,
                                                                          UInt32                             Attempt,
                                                                          TimeSpan                           Delay,
                                                                          CancellationToken                  CancellationToken);

    /// <summary>
    /// An event sent whenever the server told the client that another
    /// connection of its identity is there: the upgrade answered 409, or the
    /// connection closed with 4000 or 4001.
    /// </summary>
    /// <param name="Timestamp">The timestamp of the event.</param>
    /// <param name="Client">The WebSocket client.</param>
    /// <param name="Signal">What the server said.</param>
    /// <param name="RefusalsInARow">How many upgrades in a row were answered 409, this one included where it is one.</param>
    /// <param name="NextAttemptIn">How long the client waits before it tries again, or null where it does not.</param>
    /// <param name="CancellationToken">A cancellation token.</param>
    public delegate Task  OnWebSocketClientDuplicateSignalDelegate       (DateTimeOffset                     Timestamp,
                                                                          WebSocketClient                    Client,
                                                                          WebSocketDuplicateSignal           Signal,
                                                                          UInt32                             RefusalsInARow,
                                                                          TimeSpan?                          NextAttemptIn,
                                                                          CancellationToken                  CancellationToken);

    /// <summary>
    /// The server gave the client's new connection a continuity token with its 101 - or none, where it gives
    /// none (white paper "EVQI Transport", section 12.5): the one to present on the next connection, to be
    /// kept where it survives a restart.
    /// </summary>
    /// <param name="Timestamp">The timestamp of the event.</param>
    /// <param name="Client">The WebSocket client.</param>
    /// <param name="Token">The token of the new connection, or null where the server gave none.</param>
    /// <param name="CancellationToken">A cancellation token.</param>
    public delegate Task  OnWebSocketClientContinuityTokenDelegate       (DateTimeOffset                     Timestamp,
                                                                          WebSocketClient                    Client,
                                                                          String?                            Token,
                                                                          CancellationToken                  CancellationToken);

    /// <summary>
    /// An event sent whenever the server has accepted the upgrade: its 101
    /// Switching Protocols has been validated, the connection is open, and
    /// nothing the server sent after the 101 has been read yet.
    /// </summary>
    /// <param name="Timestamp">The timestamp of the event.</param>
    /// <param name="Client">The WebSocket client.</param>
    /// <param name="Connection">The new WebSocket connection.</param>
    /// <param name="HTTPResponse">The server's 101 Switching Protocols.</param>
    /// <param name="CancellationToken">A cancellation token.</param>
    public delegate Task  OnWebSocketClientConnectionAcceptedDelegate    (DateTimeOffset                     Timestamp,
                                                                          WebSocketClient                    Client,
                                                                          WebSocketClientConnection          Connection,
                                                                          HTTPResponse                       HTTPResponse,
                                                                          CancellationToken                  CancellationToken);

    public delegate Task  OnWebSocketClientFrameSentDelegate             (DateTimeOffset                     Timestamp,
                                                                          WebSocketClient                    Client,
                                                                          WebSocketClientConnection          Connection,
                                                                          EventTracking_Id                   EventTrackingId,
                                                                          WebSocketFrame                     Frame,
                                                                          SentStatus                         SentStatus,
                                                                          CancellationToken                  CancellationToken);

    public delegate Task  OnWebSocketClientFrameReceivedDelegate         (DateTimeOffset                     Timestamp,
                                                                          WebSocketClient                    Client,
                                                                          WebSocketClientConnection          Connection,
                                                                          EventTracking_Id                   EventTrackingId,
                                                                          WebSocketFrame                     Frame,
                                                                          CancellationToken                  CancellationToken);


    public delegate Task  OnWebSocketClientTextMessageSentDelegate       (DateTimeOffset                     Timestamp,
                                                                          WebSocketClient                    Client,
                                                                          WebSocketClientConnection          Connection,
                                                                          WebSocketFrame                     Frame,
                                                                          EventTracking_Id                   EventTrackingId,
                                                                          String                             TextMessage,
                                                                          SentStatus                         SentStatus,
                                                                          CancellationToken                  CancellationToken);

    public delegate Task  OnWebSocketClientTextMessageReceivedDelegate   (DateTimeOffset                     Timestamp,
                                                                          WebSocketClient                    Client,
                                                                          WebSocketClientConnection          Connection,
                                                                          WebSocketFrame                     Frame,
                                                                          EventTracking_Id                   EventTrackingId,
                                                                          String                             TextMessage,
                                                                          CancellationToken                  CancellationToken);


    public delegate Task  OnWebSocketClientBinaryMessageSentDelegate     (DateTimeOffset                     Timestamp,
                                                                          WebSocketClient                    Client,
                                                                          WebSocketClientConnection          Connection,
                                                                          WebSocketFrame                     Frame,
                                                                          EventTracking_Id                   EventTrackingId,
                                                                          Byte[]                             BinaryMessage,
                                                                          SentStatus                         SentStatus,
                                                                          CancellationToken                  CancellationToken);

    public delegate Task  OnWebSocketClientBinaryMessageReceivedDelegate (DateTimeOffset                     Timestamp,
                                                                          WebSocketClient                    Client,
                                                                          WebSocketClientConnection          Connection,
                                                                          WebSocketFrame                     Frame,
                                                                          EventTracking_Id                   EventTrackingId,
                                                                          Byte[]                             BinaryMessage,
                                                                          CancellationToken                  CancellationToken);


    public delegate Task  OnWebSocketClientPingMessageSentDelegate       (DateTimeOffset                     Timestamp,
                                                                          WebSocketClient                    Client,
                                                                          WebSocketClientConnection          Connection,
                                                                          WebSocketFrame                     Frame,
                                                                          EventTracking_Id                   EventTrackingId,
                                                                          Byte[]                             PingMessage,
                                                                          SentStatus                         SentStatus,
                                                                          CancellationToken                  CancellationToken);

    public delegate Task  OnWebSocketClientPingMessageReceivedDelegate   (DateTimeOffset                     Timestamp,
                                                                          WebSocketClient                    Client,
                                                                          WebSocketClientConnection          Connection,
                                                                          WebSocketFrame                     Frame,
                                                                          EventTracking_Id                   EventTrackingId,
                                                                          Byte[]                             PingMessage,
                                                                          CancellationToken                  CancellationToken);


    public delegate Task  OnWebSocketClientPongMessageSentDelegate       (DateTimeOffset                     Timestamp,
                                                                          WebSocketClient                    Client,
                                                                          WebSocketClientConnection          Connection,
                                                                          WebSocketFrame                     Frame,
                                                                          EventTracking_Id                   EventTrackingId,
                                                                          Byte[]                             PongMessage,
                                                                          SentStatus                         SentStatus,
                                                                          CancellationToken                  CancellationToken);

    public delegate Task  OnWebSocketClientPongMessageReceivedDelegate   (DateTimeOffset                     Timestamp,
                                                                          WebSocketClient                    Client,
                                                                          WebSocketClientConnection          Connection,
                                                                          WebSocketFrame                     Frame,
                                                                          EventTracking_Id                   EventTrackingId,
                                                                          Byte[]                             PongMessage,
                                                                          CancellationToken                  CancellationToken);


    public delegate Task  OnWebSocketClientCloseMessageSentDelegate      (DateTimeOffset                     Timestamp,
                                                                          IWebSocketClient                   Client,
                                                                          WebSocketClientConnection          Connection,
                                                                          WebSocketFrame                     Frame,
                                                                          EventTracking_Id                   EventTrackingId,
                                                                          WebSocketFrame.ClosingStatusCode   StatusCode,
                                                                          String?                            Reason,
                                                                          SentStatus                         SentStatus,
                                                                          CancellationToken                  CancellationToken);

    public delegate Task  OnWebSocketClientCloseMessageReceivedDelegate  (DateTimeOffset                     Timestamp,
                                                                          IWebSocketClient                   Client,
                                                                          WebSocketClientConnection          Connection,
                                                                          WebSocketFrame                     Frame,
                                                                          EventTracking_Id                   EventTrackingId,
                                                                          WebSocketFrame.ClosingStatusCode   StatusCode,
                                                                          String?                            Reason,
                                                                          CancellationToken                  CancellationToken);

    #endregion


    /// <summary>
    /// The common interface of all HTTP WebSocket clients.
    /// </summary>
    public interface IWebSocketClient : IHTTPClient_Base
    {

        #region Events

        /// <summary>
        /// An event sent whenever a text message was sent.
        /// </summary>
        event OnWebSocketClientTextMessageSentDelegate?         OnTextMessageSent;

        /// <summary>
        /// An event sent whenever a text message was received.
        /// </summary>
        event OnWebSocketClientTextMessageReceivedDelegate?     OnTextMessageReceived;


        /// <summary>
        /// An event sent whenever a binary message was sent.
        /// </summary>
        event OnWebSocketClientBinaryMessageSentDelegate?       OnBinaryMessageSent;

        /// <summary>
        /// An event sent whenever a binary message was received.
        /// </summary>
        event OnWebSocketClientBinaryMessageReceivedDelegate?   OnBinaryMessageReceived;


        /// <summary>
        /// An event sent whenever a web socket ping frame was sent.
        /// </summary>
        event OnWebSocketClientPingMessageSentDelegate?         OnPingMessageSent;

        /// <summary>
        /// An event sent whenever a web socket ping frame was received.
        /// </summary>
        event OnWebSocketClientPingMessageReceivedDelegate?     OnPingMessageReceived;


        /// <summary>
        /// An event sent whenever a web socket pong frame was sent.
        /// </summary>
        event OnWebSocketClientPongMessageSentDelegate?         OnPongMessageSent;

        /// <summary>
        /// An event sent whenever a web socket pong frame was received.
        /// </summary>
        event OnWebSocketClientPongMessageReceivedDelegate?     OnPongMessageReceived;


        /// <summary>
        /// An event sent whenever a HTTP WebSocket CLOSE frame was sent.
        /// </summary>
        event OnWebSocketClientCloseMessageSentDelegate?        OnCloseMessageSent;

        /// <summary>
        /// An event sent whenever a HTTP WebSocket CLOSE frame was received.
        /// </summary>
        event OnWebSocketClientCloseMessageReceivedDelegate     OnCloseMessageReceived;

        #endregion


        IEnumerable<String>                                             SecWebSocketProtocols         { get; }
        Boolean                                                         DisableWebSocketPings         { get; }
        TimeSpan                                                        WebSocketPingEvery            { get; }

        TimeSpan?                                                       SlowNetworkSimulationDelay    { get; }


        /// <summary>
        /// The remote TLS certificate validator.
        /// </summary>
        RemoteTLSServerCertificateValidationHandler<IWebSocketClient>?  RemoteCertificateValidator    { get; }

    }

}
