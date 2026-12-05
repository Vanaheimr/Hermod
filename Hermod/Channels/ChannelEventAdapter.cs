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

using Microsoft.Extensions.Logging;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Channels
{

    #region Delegates

    /// <summary>
    /// A text message arrived on a channel.
    /// </summary>
    public delegate Task OnChannelTextMessageDelegate  (DateTimeOffset        Timestamp,
                                                        IChannel              Channel,
                                                        String                Text,
                                                        CancellationToken     CancellationToken);

    /// <summary>
    /// A binary message arrived on a channel.
    /// </summary>
    public delegate Task OnChannelBinaryMessageDelegate(DateTimeOffset        Timestamp,
                                                        IChannel              Channel,
                                                        ReadOnlyMemory<Byte>  Data,
                                                        CancellationToken     CancellationToken);

    /// <summary>
    /// A channel closed.
    /// </summary>
    public delegate Task OnChannelClosedDelegate       (DateTimeOffset        Timestamp,
                                                        IChannel              Channel,
                                                        ChannelCloseInfo      Info,
                                                        CancellationToken     CancellationToken);

    #endregion

    #region ChannelEventAdapter

    /// <summary>
    /// Raises events for what arrives on a channel, for an application built on them - as the
    /// WebSocket and SSH message endpoints do - instead of pulling with <see cref="IChannel.ReceiveAsync"/>.
    /// </summary>
    /// <remarks>
    /// Messages are handed over one at a time, in order: the next is received once every handler of the
    /// last one is done. A failing handler is logged, and the next one called.
    /// </remarks>
    public sealed class ChannelEventAdapter : IAsyncDisposable
    {

        #region Data

        private readonly CancellationTokenSource  stopping = new ();
        private readonly TimeProvider             timeProvider;
        private readonly ILogger?                 logger;
        private          Task?                    running;
        private          Int32                    started;

        #endregion

        #region Properties

        /// <summary>
        /// The channel.
        /// </summary>
        public IChannel  Channel       { get; }

        /// <summary>
        /// Done once the channel closed and <see cref="OnClosed"/> was raised, or the adapter was disposed.
        /// </summary>
        public Task      Completion
            => running ?? Task.CompletedTask;

        #endregion

        #region Events

        /// <summary>
        /// A text message arrived.
        /// </summary>
        public event OnChannelTextMessageDelegate?    OnTextMessageReceived;

        /// <summary>
        /// A binary message arrived.
        /// </summary>
        public event OnChannelBinaryMessageDelegate?  OnBinaryMessageReceived;

        /// <summary>
        /// The channel closed.
        /// </summary>
        public event OnChannelClosedDelegate?         OnClosed;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// An adapter of the given channel; <see cref="Start"/> starts it, once its handlers are attached.
        /// </summary>
        /// <param name="Channel">The channel.</param>
        /// <param name="TimeProvider">The clock of the events' timestamps.</param>
        /// <param name="Logger">Where failing handlers are logged.</param>
        public ChannelEventAdapter(IChannel       Channel,
                                   TimeProvider?  TimeProvider   = null,
                                   ILogger?       Logger         = null)
        {

            ArgumentNullException.ThrowIfNull(Channel);

            this.Channel       = Channel;
            this.timeProvider  = TimeProvider ?? System.TimeProvider.System;
            this.logger        = Logger;

        }

        #endregion


        #region Start()

        /// <summary>
        /// Start receiving.
        /// </summary>
        /// <exception cref="InvalidOperationException">Started before.</exception>
        public void Start()
        {
            if (Interlocked.Exchange(ref started, 1) != 0)
                throw new InvalidOperationException("A channel event adapter is started once.");

            running = Task.Run(ReceiveLoop);
        }

        #endregion

        #region DisposeAsync()

        /// <summary>
        /// Stop raising events. The channel stays open.
        /// </summary>
        public async ValueTask DisposeAsync()
        {

            stopping.Cancel();

            try
            {
                await Completion.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            { }

            stopping.Dispose();

        }

        #endregion


        #region (private) ReceiveLoop()

        private async Task ReceiveLoop()
        {

            var token = stopping.Token;

            while (!token.IsCancellationRequested)
            {

                ChannelMessage? message;

                try
                {
                    message = await Channel.ReceiveAsync(token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception exception)
                {
                    logger?.LogDebug(exception, "Receiving on the channel '{Channel}' failed.", Channel.Name);
                    message = null;
                }

                if (message is null)
                    break;

                if (message.Kind == ChannelMessageKind.Text)
                    await Raise(OnTextMessageReceived,
                                nameof(OnTextMessageReceived),
                                handler => handler(timeProvider.GetUtcNow(), Channel, message.Text!, token)).ConfigureAwait(false);

                else
                    await Raise(OnBinaryMessageReceived,
                                nameof(OnBinaryMessageReceived),
                                handler => handler(timeProvider.GetUtcNow(), Channel, message.Payload, token)).ConfigureAwait(false);

            }

            if (token.IsCancellationRequested)
                return;

            ChannelCloseInfo info;

            try
            {
                info = await Channel.Completion.WaitAsync(token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                return;
            }

            await Raise(OnClosed,
                        nameof(OnClosed),
                        handler => handler(timeProvider.GetUtcNow(), Channel, info, token)).ConfigureAwait(false);

        }

        #endregion

        #region (private) Raise(Event, Name, Call)

        private async Task Raise<TDelegate>(TDelegate?             Event,
                                            String                 Name,
                                            Func<TDelegate, Task>  Call)

            where TDelegate : Delegate

        {

            if (Event is null)
                return;

            foreach (var handler in Event.GetInvocationList().Cast<TDelegate>())
            {
                try
                {
                    await Call(handler).ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    logger?.LogWarning(exception, "A handler of {Event} failed.", Name);
                }
            }

        }

        #endregion

    }

    #endregion

}
