/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Hermod <https://www.github.com/Vanaheimr/Hermod>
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
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP.WebSockets
{

    /// <summary>
    /// HTTP WebSocket tests.
    /// </summary>
    [TestFixture]
    public class WebSocketTests
    {

        #region Data

        private          AWebSocketServer?  webSocketServer;
        private          IPPort             port;

        #endregion

        #region SetupEachTest()

        [SetUp]
        public virtual void SetupEachTest()
        {

            webSocketServer = new WebSocketServer(
                                  HTTPPort:               IPPort.Zero,
                                  RequireAuthentication:  false,
                                  AutoStart:              true
                              );

            // The port the system picked: the tests reach the server on it.
            port            = webSocketServer.IPPort;

        }

        #endregion

        #region ShutdownEachTest()

        [TearDown]
        public virtual async Task ShutdownEachTest()
        {
            if (webSocketServer is not null)
            {
                await webSocketServer.Shutdown();
                await webSocketServer.DisposeAsync();
            }

            webSocketServer = null;
        }

        #endregion

        #region SendTwoTextFrames_Fast_Test()

        [Test]
        public async Task SendTwoTextFrames_Fast_Test()
        {

            Assert.That(webSocketServer, Is.Not.Null);

            if (webSocketServer is null)
                return;

            var validatedTCP            = false;
            var newTCPConnection        = false;
            var validatedWebSocket      = false;
            var newWebSocketConnection  = false;
            var httpRequests            = new List<HTTPRequest>();
            var httpResponses           = new List<HTTPResponse>();
            var messageRequests         = new List<WebSocketFrame>();
            var messageResponses        = new List<WebSocketFrame>();
            var textMessageRequests     = new List<String>();
            var textMessageResponses    = new List<String>();

            webSocketServer.OnValidateTCPConnection       += (timestamp, server, connection, eventTrackingId, cancellationToken) => {
                validatedTCP            = true;
                return Task.FromResult(ConnectionFilterResponse.Accepted());
            };

            webSocketServer.OnNewTCPConnection            += (timestamp, server, connection, eventTrackingId, cancellationToken) => {
                newTCPConnection        = true;
                return Task.CompletedTask;
            };

            webSocketServer.OnHTTPRequest                 += (timestamp, server, httpRequest, cancellationToken) => {
                httpRequests.Add(httpRequest);
                return Task.FromResult<HTTPResponse?>(null);
            };

            webSocketServer.OnValidateWebSocketConnection += (timestamp, server, connection, eventTrackingId, cancellationToken) => {
                validatedWebSocket      = true;
                return Task.FromResult<HTTPResponse?>(null);
            };

            webSocketServer.OnHTTPResponse                += (timestamp, server, httpRequest, httpResponse, cancellationToken) => {
                httpResponses.Add(httpResponse);
                return Task.CompletedTask;
            };

            webSocketServer.OnNewWebSocketConnection      += (timestamp, server, connection, eventTrackingId, sharedSubprotocols, selectedSubprotocol, cancellationToken) => {
                newWebSocketConnection  = true;
                return Task.CompletedTask;
            };

            webSocketServer.OnWebSocketFrameReceived      += (timestamp, server, connection, eventTrackingId, requestFrame, cancellationToken) => {
                messageRequests.     Add(requestFrame);
                return Task.CompletedTask;
            };

            //webSocketServer.OnWebSocketFrameResponseSent      += async (timestamp, server, connection, requestFrame, responseFrame, eventTrackingId) => {
            //    messageResponses.    Add(responseFrame);
            //};

            //webSocketServer.OnTextMessageReceived          += (timestamp, server, connection, frame, eventTrackingId, requestMessage, cancellationToken) => {
            //    textMessageRequests. Add(requestMessage);
            //    return Task.CompletedTask;
            //};

            //webSocketServer.OnTextMessageResponseSent         += async (timestamp, server, connection, eventTrackingId, requestTimestamp, requestMessage, responseTimestamp, responseMessage) => {
            //    textMessageResponses.Add(responseMessage ?? "-");
            //};

            await using var webSocketClient = new WebSocketClient(URL.Parse("ws://127.0.0.1:" + port));
            await webSocketClient.Connect();

            // Raised after the 101 was sent, OnHTTPResponse before it: the client may be connected already.
            await AsyncTestSync.WaitUntilAsync(() => newWebSocketConnection, FailureMessage: "WebSocket connection was not established.");

            Assert.That(validatedTCP,           Is.True);
            Assert.That(newTCPConnection,       Is.True);
            Assert.That(validatedWebSocket,     Is.True);
            Assert.That(newWebSocketConnection, Is.True);

            Assert.That(httpRequests. Count, Is.EqualTo(1));
            Assert.That(httpResponses.Count, Is.EqualTo(1));
            Assert.That(webSocketServer.WebSocketConnections.Count(), Is.EqualTo(1));

            // Send messages
            await webSocketClient.SendTextMessage("1234");
            await webSocketClient.SendTextMessage("ABCD");

            Assert.That(
                SpinWait.SpinUntil(() => messageRequests.Count >= 2, TimeSpan.FromSeconds(5)),
                Is.True,
                "Timed out waiting for WebSocket frames."
            );

            // Validate message delivery
            Assert.That(messageRequests. Count, Is.EqualTo(2));
            Assert.That(messageRequests.ElementAt(0).Payload.ToUTF8String(), Is.EqualTo("1234"));
            Assert.That(messageRequests.ElementAt(1).Payload.ToUTF8String(), Is.EqualTo("ABCD"));

            Assert.That(messageResponses.Count, Is.EqualTo(0));

            Assert.That(textMessageRequests.Count, Is.EqualTo(0));

            Assert.That(textMessageResponses.Count, Is.EqualTo(0));

            await webSocketClient.Close();

        }

        #endregion

        #region SendTwoTextFrames_Slow_Test()

        [Test]
        public async Task SendTwoTextFrames_Slow_Test()
        {

            Assert.That(webSocketServer, Is.Not.Null);

            if (webSocketServer is null)
                return;

            var validatedTCP            = false;
            var newTCPConnection        = false;
            var validatedWebSocket      = false;
            var newWebSocketConnection  = false;
            var httpRequests            = new List<HTTPRequest>();
            var httpResponses           = new List<HTTPResponse>();
            var messageRequests         = new List<WebSocketFrame>();
            var messageResponses        = new List<WebSocketFrame>();
            var textMessageRequests     = new List<String>();
            var textMessageResponses    = new List<String>();

            webSocketServer.OnValidateTCPConnection       += (timestamp, server, connection, eventTrackingId, cancellationToken) => {
                validatedTCP            = true;
                return Task.FromResult(ConnectionFilterResponse.Accepted());
            };

            webSocketServer.OnNewTCPConnection            += (timestamp, server, connection, eventTrackingId, cancellationToken) => {
                newTCPConnection        = true;
                return Task.CompletedTask;
            };

            webSocketServer.OnHTTPRequest                 += (timestamp, server, httpRequest, cancellationToken) => {
                httpRequests.Add(httpRequest);
                return Task.CompletedTask;
            };

            webSocketServer.OnValidateWebSocketConnection += (timestamp, server, connection, eventTrackingId, cancellationToken) => {
                validatedWebSocket      = true;
                return Task.FromResult<HTTPResponse?>(null);
            };

            webSocketServer.OnHTTPResponse                += (timestamp, server, httpRequest, httpResponse, cancellationToken) => {
                httpResponses.Add(httpResponse);
                return Task.CompletedTask;
            };

            webSocketServer.OnNewWebSocketConnection      += (timestamp, server, connection, eventTrackingId, sharedSubprotocols, selectedSubprotocol, cancellationToken) => {
                newWebSocketConnection  = true;
                return Task.CompletedTask;
            };

            webSocketServer.OnWebSocketFrameReceived      += (timestamp, server, connection, eventTrackingId, requestFrame, cancellationToken) => {
                messageRequests.     Add(requestFrame);
                return Task.CompletedTask;
            };

            //webSocketServer.OnWebSocketFrameResponseSent      += async (timestamp, server, connection, requestFrame, responseFrame, eventTrackingId) => {
            //    messageResponses.    Add(responseFrame);
            //};

            //webSocketServer.OnTextMessageReceived          += (timestamp, server, connection, frame, eventTrackingId, requestMessage, cancellationToken) => {
            //    textMessageRequests. Add(requestMessage);
            //    return Task.CompletedTask;
            //};

            //webSocketServer.OnTextMessageResponseSent         += async (timestamp, server, connection, eventTrackingId, requestTimestamp, requestMessage, responseTimestamp, responseMessage) => {
            //    textMessageResponses.Add(responseMessage ?? "-");
            //};

            await using var webSocketClient = new WebSocketClient(URL.Parse("ws://127.0.0.1:" + port));
            await webSocketClient.Connect();

            // Raised after the 101 was sent, OnHTTPResponse before it: the client may be connected already.
            await AsyncTestSync.WaitUntilAsync(() => newWebSocketConnection, FailureMessage: "WebSocket connection was not established.");

            Assert.That(validatedTCP,           Is.True);
            Assert.That(newTCPConnection,       Is.True);
            Assert.That(validatedWebSocket,     Is.True);
            Assert.That(newWebSocketConnection, Is.True);

            Assert.That(httpRequests. Count, Is.EqualTo(1));
            Assert.That(httpResponses.Count, Is.EqualTo(1));
            Assert.That(webSocketServer.WebSocketConnections.Count(), Is.EqualTo(1));

            // Send messages
            await webSocketClient.SendTextMessage("1234");

            Assert.That(
                SpinWait.SpinUntil(() => messageRequests.Count >= 1, TimeSpan.FromSeconds(5)),
                Is.True,
                "Timed out waiting for the first WebSocket frame."
            );

            await webSocketClient.SendTextMessage("ABCD");

            Assert.That(
                SpinWait.SpinUntil(() => messageRequests.Count >= 2, TimeSpan.FromSeconds(5)),
                Is.True,
                "Timed out waiting for the second WebSocket frame."
            );

            // Validate message delivery
            Assert.That(messageRequests. Count, Is.EqualTo(2));
            Assert.That(messageRequests.ElementAt(0).Payload.ToUTF8String(), Is.EqualTo("1234"));
            Assert.That(messageRequests.ElementAt(1).Payload.ToUTF8String(), Is.EqualTo("ABCD"));

            Assert.That(messageResponses.Count, Is.EqualTo(0));

            Assert.That(textMessageRequests.Count, Is.EqualTo(0));

            Assert.That(textMessageResponses.Count, Is.EqualTo(0));

            await webSocketClient.Close();

        }

        #endregion

    }

}
