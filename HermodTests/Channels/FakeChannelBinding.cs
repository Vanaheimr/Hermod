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

using System.Collections.Concurrent;

using org.GraphDefined.Vanaheimr.Hermod.Channels;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.Channels
{

    /// <summary>
    /// A binding that opens channels in memory: what is opened and sent is recorded, what arrives and
    /// what is lost is the test's to say.
    /// </summary>
    internal sealed class FakeChannelBinding(TransportBinding Binding = TransportBinding.SSH) : IChannelBinding
    {

        private readonly ConcurrentQueue<FakeChannelTransport> opened = new ();

        public TransportBinding                         Binding     { get; } = Binding;

        /// <summary>
        /// Decides whether an opening is refused: the exception to throw, or null to open.
        /// </summary>
        public Func<ChannelOpening, Exception?>?        Refuse      { get; set; }

        /// <summary>
        /// How long closing a channel opened from now on takes.
        /// </summary>
        public TimeSpan                                 CloseDelay  { get; set; }

        /// <summary>
        /// Every opening asked for, the refused ones included.
        /// </summary>
        public ConcurrentQueue<ChannelOpening>          Openings    { get; } = new ();

        /// <summary>
        /// Every channel opened, in order.
        /// </summary>
        public IReadOnlyList<FakeChannelTransport>      Opened      => [.. opened];

        /// <summary>
        /// The channel of the given name opened last.
        /// </summary>
        public FakeChannelTransport Latest(String Name)
            => Opened.Last(transport => transport.Opening.Options.Name == Name);

        /// <summary>
        /// How often a channel of the given name was opened.
        /// </summary>
        public Int32 OpenedCount(String Name)
            => Opened.Count(transport => transport.Opening.Options.Name == Name);

        public Task<IChannelTransport> OpenAsync(ChannelOpening     Opening,
                                                 CancellationToken  CancellationToken = default)
        {

            CancellationToken.ThrowIfCancellationRequested();

            Openings.Enqueue(Opening);

            if (Refuse?.Invoke(Opening) is Exception refused)
                return Task.FromException<IChannelTransport>(refused);

            var transport = new FakeChannelTransport(Opening, Binding) { CloseDelay = CloseDelay };
            opened.Enqueue(transport);

            return Task.FromResult<IChannelTransport>(transport);

        }

    }


    /// <summary>
    /// A channel in memory.
    /// </summary>
    internal sealed class FakeChannelTransport(ChannelOpening Opening, TransportBinding Binding) : IChannelTransport
    {

        private readonly System.Threading.Channels.Channel<ChannelMessage>  inbox       = System.Threading.Channels.Channel.CreateUnbounded<ChannelMessage>();
        private readonly TaskCompletionSource<ChannelCloseInfo>              completion  = new (TaskCreationOptions.RunContinuationsAsynchronously);
        private          Int32                                               disposed;

        public ChannelOpening                   Opening           { get; } = Opening;
        public TransportBinding                 Binding           { get; } = Binding;
        public String                           SubProtocol       => "ocpp2.1";
        public String                           Representation    => Opening.Options.Representation;
        public IChannelSecurity                 Security          => ChannelSecurity.None;
        public Task<ChannelCloseInfo>           Completion        => completion.Task;

        public ConcurrentQueue<ChannelMessage>  Sent              { get; } = new ();
        public ConcurrentQueue<ChannelPriority> Priorities        { get; } = new ();
        public (UInt16 Code, String Reason)?    ClosedWith        { get; private set; }
        public Boolean                          IsDisposed        => Volatile.Read(ref disposed) != 0;
        public Boolean                          IsClosed          => completion.Task.IsCompleted;
        public TimeSpan                         CloseDelay        { get; init; }


        /// <summary>
        /// A message arrives from the other end.
        /// </summary>
        public void Deliver(ChannelMessage Message)
            => inbox.Writer.TryWrite(Message);

        /// <summary>
        /// The other end closes the channel, or the connection is lost.
        /// </summary>
        public void LoseByPeer(UInt16             Code,
                               String?            Reason       = null,
                               ChannelCloseScope  Scope        = ChannelCloseScope.Channel,
                               TimeSpan?          RetryAfter   = null)
        {
            inbox.Writer.TryComplete();
            completion.TrySetResult(new ChannelCloseInfo(Code, Reason, Scope, ClosedByPeer: true, RetryAfter));
        }

        public Task UpdatePriorityAsync(ChannelPriority Priority, CancellationToken CancellationToken = default)
        {
            Priorities.Enqueue(Priority);
            return Task.CompletedTask;
        }

        public Task SendTextAsync(String Text, CancellationToken CancellationToken = default)
            => Send(ChannelMessage.FromText(Text));

        public Task SendBinaryAsync(ReadOnlyMemory<Byte> Data, CancellationToken CancellationToken = default)
            => Send(ChannelMessage.FromBinary(Data.ToArray()));

        private Task Send(ChannelMessage Message)
        {

            if (IsClosed)
                return Task.FromException(new InvalidOperationException("The channel is closed."));

            Sent.Enqueue(Message);
            return Task.CompletedTask;

        }

        public async Task<ChannelMessage?> ReceiveAsync(CancellationToken CancellationToken = default)
        {

            while (await inbox.Reader.WaitToReadAsync(CancellationToken).ConfigureAwait(false))
                if (inbox.Reader.TryRead(out var message))
                    return message;

            return null;

        }

        public async Task CloseAsync(UInt16 Code, String Reason, CancellationToken CancellationToken = default)
        {

            if (CloseDelay > TimeSpan.Zero)
                await Task.Delay(CloseDelay, CancellationToken);

            if (!IsClosed)
                ClosedWith = (Code, Reason);

            inbox.Writer.TryComplete();
            completion.TrySetResult(new ChannelCloseInfo(Code, Reason, ChannelCloseScope.Channel, ClosedByPeer: false));

        }

        public ValueTask DisposeAsync()
        {

            if (Interlocked.Exchange(ref disposed, 1) == 0)
            {
                inbox.Writer.TryComplete();
                completion.TrySetResult(new ChannelCloseInfo(1006, "Disposed.", ChannelCloseScope.Channel, ClosedByPeer: false));
            }

            return ValueTask.CompletedTask;

        }

    }

}
