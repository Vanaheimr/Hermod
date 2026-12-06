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

using System.Security.Cryptography.X509Certificates;

using Microsoft.Extensions.Logging;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.Channels;
using org.GraphDefined.Vanaheimr.Hermod.Messaging;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.WebSocket
{

    #region WebSocketChannelDial

    /// <summary>
    /// What a channel of a channel session over HTTP/1.x is dialled with: the client that opens it is
    /// made from this.
    /// </summary>
    /// <param name="Opening">The channel to be opened, of which session - and so with which role.</param>
    /// <param name="URL">Where to: the control channel's URL, or the channel endpoint the server announced.</param>
    /// <param name="Subprotocols">The subprotocols to offer: a further channel offers only the one its control channel agreed on.</param>
    public sealed record WebSocketChannelDial(ChannelOpening         Opening,
                                              URL                    URL,
                                              IReadOnlyList<String>  Subprotocols);

    #endregion

    #region WebSocketChannelBindingOptions

    /// <summary>
    /// How the channels of a channel session are opened over HTTP/1.x (white paper "EVQI Transport",
    /// sections 2.1 and 4.6): every channel a WebSocket on a TCP and TLS connection of its own.
    /// </summary>
    public sealed record WebSocketChannelBindingOptions
    {

        /// <summary>
        /// The control channel's URL, e.g. wss://csms.example.com/ocpp/CS001.
        /// </summary>
        public required URL                                        ControlURL       { get; init; }

        /// <summary>
        /// The channel endpoint the server announced for further channels, e.g.
        /// wss://csms.example.com/ocpp-channels/CS001 - a path of their own keeps them out of the "newest
        /// wins" of older peers. Null for the control channel's URL.
        /// </summary>
        public URL?                                                ChannelsURL      { get; init; }

        /// <summary>
        /// The endpoint of privileged channels (section 6.5), e.g. wss://ops.csms.example.com/ocpp/CS001.
        /// Null for <see cref="ChannelsURL"/>.
        /// </summary>
        public URL?                                                PrivilegedURL    { get; init; }

        /// <summary>
        /// Where a channel goes, where the three URLs above do not say it: null for <see cref="DefaultURLOf"/>.
        /// </summary>
        public Func<ChannelOpening, URL>?                          URLOf            { get; init; }

        /// <summary>
        /// The subprotocols the control channel offers, e.g. "ocpp2.1".
        /// </summary>
        public IReadOnlyList<String>                               Subprotocols     { get; init; } = [];

        /// <summary>
        /// Makes the client that opens a channel: with the client certificate or the credentials of the
        /// channel's role, its TLS settings, its pings. Null for a client with nothing but the URL and the
        /// subprotocols. The binding takes the client over: whatever reconnect policy it has is taken off,
        /// as the session and the channel classes decide when a channel comes back.
        /// </summary>
        public Func<WebSocketChannelDial, WebSocketClient>?        Client           { get; init; }

        /// <summary>
        /// How long the upgrade may take; null for the client's own.
        /// </summary>
        public TimeSpan?                                           RequestTimeout   { get; init; }

        /// <summary>
        /// Where the binding says what it does.
        /// </summary>
        public ILogger?                                            Logger           { get; init; }


        /// <summary>
        /// The control channel goes to <see cref="ControlURL"/>, a privileged channel to
        /// <see cref="PrivilegedURL"/>, and every other channel to <see cref="ChannelsURL"/> - each, where
        /// it is not given, to the one before.
        /// </summary>
        /// <param name="Opening">The channel to be opened.</param>
        public URL DefaultURLOf(ChannelOpening Opening)

            => Opening.IsControl
                   ? ControlURL
                   : Opening.Options.Class == ChannelClass.Privileged
                         ? PrivilegedURL ?? ChannelsURL ?? ControlURL
                         : ChannelsURL   ?? ControlURL;

    }

    #endregion

    #region WebSocketChannelBinding

    /// <summary>
    /// The channels of a channel session over HTTP/1.x (white paper "EVQI Transport", sections 2.1, 4.4 and
    /// 4.6): every channel a WebSocket of its own, on a TCP and TLS connection of its own, with an upgrade
    /// request of its own - which, for a further channel, says what it is in EVQI-Channel, EVQI-Session and,
    /// where it is privileged, EVQI-Ticket.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The session is a fiction of the application here: nothing on the wire joins the channels but the
    /// session token. A channel dies alone, with <see cref="ChannelCloseScope.Channel"/>; the server closes
    /// the further channels of a control channel that went (<see cref="AWebSocketEndpoint"/>).
    /// </para>
    /// <para>
    /// Priority is not carried: TCP shares fairly between the connections, and what a channel may send is
    /// the sender's to throttle.
    /// </para>
    /// </remarks>
    public sealed class WebSocketChannelBinding : IChannelBinding
    {

        #region Data

        private volatile String? agreedSubprotocol;

        #endregion

        #region Properties

        /// <summary>
        /// How the channels are opened.
        /// </summary>
        public WebSocketChannelBindingOptions  Options    { get; }

        /// <summary>
        /// HTTP/1.x.
        /// </summary>
        public TransportBinding                Binding
            => TransportBinding.HTTP1;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Open the channels of a channel session over HTTP/1.x.
        /// </summary>
        /// <param name="Options">How.</param>
        public WebSocketChannelBinding(WebSocketChannelBindingOptions Options)
        {

            ArgumentNullException.ThrowIfNull(Options);

            this.Options = Options;

        }

        #endregion


        #region OpenAsync(Opening, CancellationToken = default)

        /// <summary>
        /// Open a channel: a WebSocket of its own.
        /// </summary>
        /// <param name="Opening">What to open, of which session.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        /// <exception cref="ChannelRefusedException">The server answered the upgrade with something other than 101.</exception>
        public async Task<IChannelTransport> OpenAsync(ChannelOpening     Opening,
                                                       CancellationToken  CancellationToken   = default)
        {

            ArgumentNullException.ThrowIfNull(Opening);

            var url           = Options.URLOf?.Invoke(Opening) ?? Options.DefaultURLOf(Opening);

            // A further channel speaks what the control channel agreed on.
            var subprotocols  = !Opening.IsControl && agreedSubprotocol is String agreed
                                    ? [ agreed ]
                                    : Options.Subprotocols;

            var dial          = new WebSocketChannelDial(Opening, url, subprotocols);

            var client        = Options.Client?.Invoke(dial)
                                    ?? new WebSocketClient(url,
                                                           SecWebSocketProtocols: subprotocols,
                                                           RequestTimeout:        Options.RequestTimeout);

            // The session and the channel classes decide when a channel comes back, not the client.
            client.ReconnectPolicy = null;

            var hello         = WebSocketChannelHello.For(Opening);
            var transport     = new WebSocketChannelTransport(client, Opening);

            try
            {

                var (connection, response) = await client.Connect(
                                                       RequestTimeout:      Options.RequestTimeout,
                                                       HTTPRequestBuilder:  hello is null
                                                                                ? null
                                                                                : request => hello.AddTo(request),
                                                       CancellationToken:   CancellationToken
                                                   ).ConfigureAwait(false);

                CancellationToken.ThrowIfCancellationRequested();

                if (connection is null || response.HTTPStatusCode != HTTPStatusCode.SwitchingProtocols)
                    throw Refusal(Opening, url, client, response);

                transport.Connected(connection);

                if (Opening.IsControl)
                    agreedSubprotocol = connection.Subprotocol ?? response.SecWebSocketProtocol;

                Options.Logger?.LogDebug("The channel '{Channel}' of '{Identity}' is open at {URL}.", Opening.Options.Name, Opening.PeerIdentity, url);

                return transport;

            }
            catch
            {
                await transport.DisposeAsync().ConfigureAwait(false);
                throw;
            }

        }

        #endregion


        #region (private static) Refusal(Opening, URL, Client, Response)

        /// <summary>
        /// What an upgrade that did not succeed is to the session.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The server's answer is a <see cref="ChannelRefusedException"/>, with its status as the code. It is
        /// final where asking again is pointless - credentials refused (401, 403), an endpoint that is not
        /// there (404, 410) - and otherwise not: a 409 says that another connection of the channel is alive,
        /// and a 408, a 429 or a 5xx that the server cannot let the channel in yet; whatever Retry-After it
        /// sent goes with it.
        /// </para>
        /// <para>
        /// An attempt that got no answer from the server - nothing listening, no route, a timeout - is no
        /// refusal, and the session simply tries again.
        /// </para>
        /// </remarks>
        private static Exception Refusal(ChannelOpening   Opening,
                                         URL              URL,
                                         WebSocketClient  Client,
                                         HTTPResponse     Response)
        {

            var status   = Response.HTTPStatusCode.Code;
            var channel  = Opening.IsControl
                               ? $"The control channel of '{Opening.PeerIdentity}'"
                               : $"The channel '{Opening.Options.Name}' of '{Opening.PeerIdentity}'";

            // The client says why it gave up on an answer the server gave; an attempt that got none it
            // answers itself, without a word of why in ClientCloseMessage.
            if (Client.ClientCloseMessage is null)
                return new IOException($"{channel} could not be opened at {URL}: {Response.HTTPStatusCode}.");

            if (status == 101)
                return new ChannelRefusedException($"{channel} was refused at {URL}: {Client.ClientCloseMessage}",
                                                   Final:  true,
                                                   Code:   "handshake");

            // The client reads the head of a refusal, not its body: its status says what there is to say.
            return new ChannelRefusedException($"{channel} was refused at {URL} with {Response.HTTPStatusCode}.",
                                               WebSocketClientReconnectPolicy.RetryAfter(Response.RetryAfter, Response.Date ?? DateTimeOffset.UtcNow),
                                               Final:  status is 401 or 403 or 404 or 410,
                                               Code:   status.ToString());

        }

        #endregion

    }

    #endregion

    #region WebSocketChannelSecurity

    /// <summary>
    /// Who is at either end of a channel over HTTP/1.x, as far as this end knows.
    /// </summary>
    /// <remarks>
    /// .NET's SslStream exports no keying material (white paper "EVQI Transport", section 2.5), and so
    /// <see cref="ExportKeyingMaterial"/> has none.
    /// </remarks>
    /// <param name="LocalRole">The role this end opened the channel with.</param>
    public sealed class WebSocketChannelSecurity(String? LocalRole) : IChannelSecurity
    {

        /// <summary>
        /// The role this end opened the channel with.
        /// </summary>
        public String?            LocalRole          { get; } = LocalRole;

        /// <summary>
        /// Not known to the client.
        /// </summary>
        public String?            PeerRole           => null;

        /// <summary>
        /// Not known to the binding: the client validates it, in its RemoteCertificateValidator.
        /// </summary>
        public X509Certificate2?  PeerCertificate    => null;

        /// <summary>
        /// None: SslStream exports no keying material.
        /// </summary>
        public Byte[]?            ExportKeyingMaterial(String  Label,
                                                       Int32   Length)

            => null;

    }

    #endregion

    #region (internal) WebSocketChannelTransport

    /// <summary>
    /// One channel over HTTP/1.x: a WebSocket client of its own, and its connection.
    /// </summary>
    internal sealed class WebSocketChannelTransport : IChannelTransport
    {

        #region Data

        private readonly WebSocketClient                                      client;
        private readonly ChannelOpening                                       opening;
        private readonly System.Threading.Channels.Channel<ChannelMessage>   inbox       = System.Threading.Channels.Channel.CreateUnbounded<ChannelMessage>(new () { SingleReader = false, SingleWriter = true });
        private readonly TaskCompletionSource<ChannelCloseInfo>              completion  = new (TaskCreationOptions.RunContinuationsAsynchronously);
        private          WebSocketClientConnection?                          connection;
        private          Int32                                               disposed;

        #endregion

        #region Properties

        public TransportBinding        Binding           => TransportBinding.HTTP1;
        public String                  SubProtocol       => connection?.Subprotocol ?? "";
        public String                  Representation    => opening.Options.Representation;
        public IChannelSecurity        Security          { get; }
        public Task<ChannelCloseInfo>  Completion        => completion.Task;

        #endregion

        #region Constructor(s)

        public WebSocketChannelTransport(WebSocketClient  Client,
                                         ChannelOpening   Opening)
        {

            this.client    = Client;
            this.opening   = Opening;
            this.Security  = new WebSocketChannelSecurity(Opening.Options.Role);

            // Before the upgrade, so that nothing the server sends the moment its 101 is out is missed.
            client.OnTextMessageReceived   += (timestamp, sender, connection, frame, eventTrackingId, text,  cancellationToken) => Deliver(ChannelMessage.FromText  (text));
            client.OnBinaryMessageReceived += (timestamp, sender, connection, frame, eventTrackingId, bytes, cancellationToken) => Deliver(ChannelMessage.FromBinary(bytes));
            client.OnCloseMessageReceived  += (timestamp, sender, connection, frame, eventTrackingId, code, reason, cancellationToken) => {
                Ended((UInt16) code, reason);
                return Task.CompletedTask;
            };

        }

        #endregion


        #region (internal) Connected(Connection)

        /// <summary>
        /// The upgrade succeeded: from now on, the channel ends with its connection.
        /// </summary>
        internal void Connected(WebSocketClientConnection Connection)
        {

            this.connection = Connection;

            if (client.Networking is Task networking)
                _ = networking.ContinueWith(_ => Ended(null, null),
                                            CancellationToken.None,
                                            TaskContinuationOptions.ExecuteSynchronously,
                                            TaskScheduler.Default);

        }

        #endregion

        #region UpdatePriorityAsync(Priority, CancellationToken = default)

        /// <summary>
        /// Nothing: HTTP/1.x carries no priority between connections.
        /// </summary>
        public Task UpdatePriorityAsync(ChannelPriority    Priority,
                                        CancellationToken  CancellationToken   = default)

            => Task.CompletedTask;

        #endregion

        #region SendTextAsync  (Text, CancellationToken = default)

        public async Task SendTextAsync(String             Text,
                                        CancellationToken  CancellationToken   = default)
        {

            ThrowIfClosed();

            var status = await client.SendTextMessage(Text, CancellationToken: CancellationToken).ConfigureAwait(false);

            if (status != SentStatus.Success)
                throw new InvalidOperationException($"The text message was not sent on the channel '{opening.Options.Name}': {status}.");

        }

        #endregion

        #region SendBinaryAsync(Data, CancellationToken = default)

        public async Task SendBinaryAsync(ReadOnlyMemory<Byte>  Data,
                                          CancellationToken     CancellationToken   = default)
        {

            ThrowIfClosed();

            var status = await client.SendBinaryMessage(Data.ToArray(), CancellationToken: CancellationToken).ConfigureAwait(false);

            if (status != SentStatus.Success)
                throw new InvalidOperationException($"The binary message was not sent on the channel '{opening.Options.Name}': {status}.");

        }

        #endregion

        #region ReceiveAsync(CancellationToken = default)

        public async Task<ChannelMessage?> ReceiveAsync(CancellationToken CancellationToken = default)
        {

            while (await inbox.Reader.WaitToReadAsync(CancellationToken).ConfigureAwait(false))
                if (inbox.Reader.TryRead(out var message))
                    return message;

            return null;

        }

        #endregion

        #region CloseAsync(Code, Reason, CancellationToken = default)

        public async Task CloseAsync(UInt16             Code,
                                     String             Reason,
                                     CancellationToken  CancellationToken   = default)
        {

            completion.TrySetResult(new ChannelCloseInfo(Code, Reason, ChannelCloseScope.Channel, ClosedByPeer: false));

            try
            {
                await client.Close((WebSocketFrame.ClosingStatusCode) Code, Reason, CancellationToken: CancellationToken).ConfigureAwait(false);
            }
            finally
            {
                inbox.Writer.TryComplete();
            }

        }

        #endregion

        #region DisposeAsync()

        public async ValueTask DisposeAsync()
        {

            if (Interlocked.Exchange(ref disposed, 1) != 0)
                return;

            completion.TrySetResult(new ChannelCloseInfo((UInt16) MessageCloseCode.GoingAway, "Disposed.", ChannelCloseScope.Channel, ClosedByPeer: false));

            await client.DisposeAsync().ConfigureAwait(false);

            inbox.Writer.TryComplete();

        }

        #endregion


        #region (private) ThrowIfClosed()

        private void ThrowIfClosed()
        {
            if (connection is null || completion.Task.IsCompleted)
                throw new InvalidOperationException($"The channel '{opening.Options.Name}' is closed.");
        }

        #endregion

        #region (private) Deliver(Message)

        private Task Deliver(ChannelMessage Message)
        {
            inbox.Writer.TryWrite(Message);
            return Task.CompletedTask;
        }

        #endregion

        #region (private) Ended(Code, Reason)

        /// <summary>
        /// The channel ended: with the server's close, or with its connection, which over HTTP/1.x takes no
        /// other channel with it.
        /// </summary>
        private void Ended(UInt16?  Code,
                           String?  Reason)
        {

            completion.TrySetResult(new ChannelCloseInfo(Code   ?? (UInt16) WebSocketFrame.ClosingStatusCode.AbnormalClosure,
                                                         Reason ?? "The connection was lost.",
                                                         ChannelCloseScope.Channel,
                                                         ClosedByPeer: true));

            inbox.Writer.TryComplete();

        }

        #endregion

    }

    #endregion

}
