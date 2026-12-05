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

using org.GraphDefined.Vanaheimr.Hermod.Messaging;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Channels
{

    #region Delegates

    /// <summary>
    /// A channel session moved on in its life (white paper "EVQI Transport", section 4.7).
    /// </summary>
    /// <param name="Timestamp">When.</param>
    /// <param name="Sender">The session.</param>
    /// <param name="Before">Where it was.</param>
    /// <param name="Now">Where it is now.</param>
    /// <param name="Why">Why, if there is more to say than the states do.</param>
    public delegate Task OnChannelSessionStateChangedDelegate(DateTimeOffset       Timestamp,
                                                              ChannelSession       Sender,
                                                              ChannelSessionState  Before,
                                                              ChannelSessionState  Now,
                                                              String?              Why);

    /// <summary>
    /// A channel session lost its control channel, or could not open it, and tries again.
    /// </summary>
    /// <param name="Timestamp">When.</param>
    /// <param name="Sender">The session.</param>
    /// <param name="Attempt">Which attempt in a row the next one is, from 1.</param>
    /// <param name="Delay">How long the session waits before it.</param>
    /// <param name="Why">What went wrong.</param>
    public delegate Task OnChannelSessionReconnectingDelegate(DateTimeOffset  Timestamp,
                                                              ChannelSession  Sender,
                                                              UInt32          Attempt,
                                                              TimeSpan        Delay,
                                                              String          Why);

    #endregion

    #region ChannelSessionOptions

    /// <summary>
    /// What a channel session is of, and how it comes back once it lost its control channel.
    /// </summary>
    public sealed record ChannelSessionOptions
    {

        /// <summary>
        /// The identity the session is of: the station's OCPP identity.
        /// </summary>
        public required String                                        PeerIdentity    { get; init; }

        /// <summary>
        /// What opens the session's channels.
        /// </summary>
        public required IChannelBinding                               Binding         { get; init; }

        /// <summary>
        /// The control channel. Default: one named "control".
        /// </summary>
        public ChannelOptions                                         Control         { get; init; } = ChannelOptions.ForControl();

        /// <summary>
        /// How the control channel comes back once lost, or could not be opened: the same back-off as a
        /// WebSocket client's, the 4000 (Superseded) of section 12.6 included. Null: the session closes
        /// at the first loss.
        /// </summary>
        public WebSocketClientReconnectPolicy?                        Reconnect       { get; init; }

        /// <summary>
        /// What is negotiated over a freshly opened control channel before the session counts as
        /// established, e.g. OCPP's NegotiateTransport (white paper "EVQI Transport", section 4.6). It
        /// gives the token that assigns further channels to the session, or null. Throwing fails the
        /// attempt, as a refused control channel does. Null: nothing to negotiate.
        /// </summary>
        public Func<IChannel, CancellationToken, Task<String?>>?      Negotiate       { get; init; }

        /// <summary>
        /// The clock of the session's back-off and its timestamps.
        /// </summary>
        public TimeProvider                                           TimeProvider    { get; init; } = TimeProvider.System;

        /// <summary>
        /// Where the session says what went wrong that nobody else hears of: a failing event handler.
        /// </summary>
        public ILogger?                                               Logger          { get; init; }

    }

    #endregion

    #region ChannelSession

    /// <summary>
    /// The client end of a channel session (white paper "EVQI Transport", sections 4.3 and 4.7): it
    /// opens the control channel, negotiates over it, opens further channels on request, and once the
    /// control channel is lost closes every other channel and opens the control channel again - as its
    /// <see cref="ChannelSessionOptions.Reconnect"/> policy allows.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Established while the control channel is up and no other channel was lost; Degraded once one
    /// was - closed by the other end, or with its connection, with any code but 1000 (NormalClosure) -
    /// until it is opened again or <see cref="Forget"/>-ten. The other channels are never reopened by
    /// the session itself: which of them come back, and when, is the application's, or that of its
    /// channel classes (section 8.2).
    /// </para>
    /// <para>
    /// Closing the control channel closes the session, as <see cref="CloseAsync"/> does.
    /// </para>
    /// </remarks>
    public sealed class ChannelSession : IChannelSession
    {

        #region Data

        private readonly ChannelSessionOptions                    options;
        private readonly Lock                                     sync              = new();
        private readonly Dictionary<String, SessionChannel>       channels          = new (StringComparer.Ordinal);
        private readonly HashSet<String>                          opening           = new (StringComparer.Ordinal);
        private readonly HashSet<String>                          lost              = new (StringComparer.Ordinal);
        private readonly CancellationTokenSource                  stopping          = new ();
        private readonly TaskCompletionSource<ChannelCloseInfo>   completion        = new (TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource                     established       = new (TaskCreationOptions.RunContinuationsAsynchronously);

        private ChannelSessionState  state = ChannelSessionState.Connecting;
        private SessionChannel?      control;
        private String?              sessionToken;
        private UInt64               incarnation;
        private ChannelCloseInfo?    closedBy;
        private Task?                running;

        #endregion

        #region Properties

        /// <inheritdoc/>
        public String               SessionId       { get; } = Guid.NewGuid().ToString("N")[..16];

        /// <inheritdoc/>
        public String               PeerIdentity
            => options.PeerIdentity;

        /// <inheritdoc/>
        public ChannelSessionState  State
        {
            get
            {
                lock (sync)
                    return state;
            }
        }

        /// <inheritdoc/>
        public IReadOnlyCollection<IChannel> Channels
        {
            get
            {
                lock (sync)
                    return [.. channels.Values];
            }
        }

        /// <summary>
        /// The control channel, while it is up.
        /// </summary>
        public IChannel? Control
        {
            get
            {
                lock (sync)
                    return control;
            }
        }

        /// <summary>
        /// The names of the channels lost since the control channel came up, and neither open again nor
        /// forgotten: while there is one, the session is Degraded.
        /// </summary>
        public IReadOnlyCollection<String> LostChannels
        {
            get
            {
                lock (sync)
                    return [.. lost];
            }
        }

        /// <inheritdoc/>
        public Task<ChannelCloseInfo> Completion
            => completion.Task;

        #endregion

        #region Events

        /// <summary>
        /// The session moved on in its life.
        /// </summary>
        public event OnChannelSessionStateChangedDelegate?  OnStateChanged;

        /// <summary>
        /// The session lost its control channel, or could not open it, and tries again.
        /// </summary>
        public event OnChannelSessionReconnectingDelegate?  OnReconnecting;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// A channel session of the given options; <see cref="StartAsync"/> starts it.
        /// </summary>
        /// <param name="Options">What the session is of.</param>
        public ChannelSession(ChannelSessionOptions Options)
        {

            ArgumentNullException.ThrowIfNull(Options);
            ArgumentNullException.ThrowIfNull(Options.Binding);

            if (String.IsNullOrWhiteSpace(Options.PeerIdentity))
                throw new ArgumentException("A channel session is of an identity.", nameof(Options));

            if (Options.Control.Class != ChannelClass.Control)
                throw new ArgumentException("The control channel is of the class Control.", nameof(Options));

            this.options = Options;

        }

        #endregion


        #region StartAsync(CancellationToken = default)

        /// <summary>
        /// Start the session: done once it is established for the first time.
        /// </summary>
        /// <param name="CancellationToken">Stops the wait - and the session with it.</param>
        /// <exception cref="ChannelRefusedException">The control channel was refused, and there is to be no further attempt.</exception>
        /// <exception cref="InvalidOperationException">Started before, or closed before it was established.</exception>
        public async Task StartAsync(CancellationToken CancellationToken = default)
        {

            lock (sync)
            {

                if (running is not null || state == ChannelSessionState.Closed)
                    throw new InvalidOperationException("A channel session is started once.");

                running = Task.Run(RunAsync, CancellationToken.None);

            }

            try
            {
                await established.Task.WaitAsync(CancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
            {
                await CloseAsync((UInt16) MessageCloseCode.GoingAway, "The start was cancelled.", CancellationToken.None).ConfigureAwait(false);
                throw;
            }

        }

        #endregion

        #region OpenChannelAsync(Options, CancellationToken = default)

        /// <inheritdoc/>
        /// <exception cref="ArgumentException">A control channel, or a name the session has open already.</exception>
        /// <exception cref="InvalidOperationException">The session is not established.</exception>
        /// <exception cref="ChannelRefusedException">The other end refused.</exception>
        public async Task<IChannel> OpenChannelAsync(ChannelOptions     Options,
                                                     CancellationToken  CancellationToken   = default)
        {

            ArgumentNullException.ThrowIfNull(Options);

            if (Options.Class == ChannelClass.Control)
                throw new ArgumentException("A session has one control channel, and opens it itself.", nameof(Options));

            String?  token;
            UInt64   openedIn;

            lock (sync)
            {

                if (state is not ChannelSessionState.Established and not ChannelSessionState.Degraded)
                    throw new InvalidOperationException($"A channel is opened in an established session, not in a {state} one.");

                if (channels.ContainsKey(Options.Name) || !opening.Add(Options.Name))
                    throw new ArgumentException($"The session has a channel '{Options.Name}' already.", nameof(Options));

                token     = sessionToken;
                openedIn  = incarnation;

            }

            try
            {

                using var cancel = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken, stopping.Token);

                var transport = await options.Binding.OpenAsync(new ChannelOpening(PeerIdentity, token, Options, IsControl: false),
                                                                cancel.Token).ConfigureAwait(false);

                var channel   = new SessionChannel(this, Options, transport);
                var welcome   = false;

                lock (sync)
                {
                    if (incarnation == openedIn &&
                        state is ChannelSessionState.Established or ChannelSessionState.Degraded)
                    {
                        channels.Add(Options.Name, channel);
                        welcome = true;
                    }
                }

                if (!welcome)
                {
                    await channel.CloseBySessionAsync(new ChannelCloseInfo((UInt16) MessageCloseCode.GoingAway,
                                                                           "The session lost its control channel while the channel was opened.",
                                                                           ChannelCloseScope.Session,
                                                                           ClosedByPeer: false)).ConfigureAwait(false);
                    throw new InvalidOperationException("The session lost its control channel while the channel was opened.");
                }

                channel.Watch();

                await Found(Options.Name).ConfigureAwait(false);

                return channel;

            }
            finally
            {
                lock (sync)
                    opening.Remove(Options.Name);
            }

        }

        #endregion

        #region AcceptChannelsAsync(CancellationToken = default)

        /// <summary>
        /// Not for a client: the other end opens no channels of it - until WebTransport.
        /// </summary>
        /// <exception cref="NotSupportedException">Always.</exception>
        public IAsyncEnumerable<IChannel> AcceptChannelsAsync(CancellationToken CancellationToken = default)
            => throw new NotSupportedException("The other end opens no channels of a client's session.");

        #endregion

        #region Forget(Name)

        /// <summary>
        /// Give up a lost channel: no longer wanted, the session is no longer Degraded by it.
        /// </summary>
        /// <param name="Name">The lost channel's name.</param>
        /// <returns>Whether it was lost.</returns>
        public async Task<Boolean> Forget(String Name)
        {

            ChannelSessionState before;

            lock (sync)
            {

                if (!lost.Remove(Name))
                    return false;

                before = state;

                if (state == ChannelSessionState.Degraded && lost.Count == 0)
                    state = ChannelSessionState.Established;

            }

            if (before == ChannelSessionState.Degraded && State == ChannelSessionState.Established)
                await RaiseStateChanged(before, ChannelSessionState.Established, $"'{Name}' was given up.").ConfigureAwait(false);

            return true;

        }

        #endregion

        #region CloseAsync(Code, Reason, CancellationToken = default)

        /// <inheritdoc/>
        public async Task CloseAsync(UInt16             Code,
                                     String             Reason,
                                     CancellationToken  CancellationToken   = default)
        {

            var info = new ChannelCloseInfo(Code, Reason, ChannelCloseScope.Session, ClosedByPeer: false);

            lock (sync)
            {

                if (closedBy is not null || state == ChannelSessionState.Closed)
                    return;

                closedBy = info;

            }

            stopping.Cancel();

            await TearDown(info, Code, Reason).ConfigureAwait(false);
            await Finish  (info, $"Closed: {Reason}").ConfigureAwait(false);

        }

        #endregion

        #region DisposeAsync()

        /// <summary>
        /// Close the session, as it goes away.
        /// </summary>
        public async ValueTask DisposeAsync()
        {

            await CloseAsync((UInt16) MessageCloseCode.GoingAway, "The session is disposed.").ConfigureAwait(false);

            var run = running;
            if (run is not null)
                await run.ConfigureAwait(false);

            stopping.Dispose();

        }

        #endregion


        #region (private) RunAsync()

        private async Task RunAsync()
        {

            var       attempt    = 0U;
            Exception? lastError = null;

            while (!stopping.IsCancellationRequested)
            {

                ChannelCloseInfo?  lostWith  = null;
                Exception?         error     = null;

                try
                {

                    var transport = await options.Binding.OpenAsync(new ChannelOpening(PeerIdentity, null, options.Control, IsControl: true),
                                                                    stopping.Token).ConfigureAwait(false);

                    var channel   = new SessionChannel(this, options.Control, transport);

                    lock (sync)
                    {
                        if (closedBy is null)
                        {
                            control = channel;
                            channels[channel.Name] = channel;
                        }
                    }

                    if (Control != channel)
                    {
                        await channel.CloseBySessionAsync(closedBy!).ConfigureAwait(false);
                        break;
                    }

                    channel.Watch();

                    var token = options.Negotiate is not null
                                    ? await options.Negotiate(channel, stopping.Token).ConfigureAwait(false)
                                    : null;

                    ChannelSessionState? before = null;

                    lock (sync)
                    {
                        if (closedBy is null && control == channel)
                        {
                            sessionToken  = token;
                            before        = state;
                            state         = ChannelSessionState.Established;
                        }
                    }

                    if (before is not null)
                    {
                        attempt = 0;
                        await RaiseStateChanged(before.Value, ChannelSessionState.Established, null).ConfigureAwait(false);
                        established.TrySetResult();
                    }

                    // Woken by CloseAsync as well, whether or not the transport ever completes.
                    lostWith = await channel.Completion.WaitAsync(stopping.Token).ConfigureAwait(false);

                    if (!lostWith.ClosedByPeer && lostWith.Scope == ChannelCloseScope.Channel)
                    {
                        // The application closed the control channel: the session goes with it. A lost
                        // connection is never that, whoever noticed first.
                        await CloseAsync(lostWith.Code, lostWith.Reason ?? "The control channel was closed.").ConfigureAwait(false);
                        break;
                    }

                }
                catch (OperationCanceledException) when (stopping.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception e)
                {
                    error      = e;
                    lastError  = e;
                }

                if (stopping.IsCancellationRequested)
                    break;

                var why      = error is not null
                                   ? $"The control channel could not be opened: {error.Message}"
                                   : $"The control channel was lost: {lostWith!.Code} {lostWith.Reason}".TrimEnd();

                var code     = lostWith?.Code ?? 1006;
                var lostInfo = new ChannelCloseInfo(code,
                                                    why,
                                                    ChannelCloseScope.Session,
                                                    ClosedByPeer: true,
                                                    lostWith?.RetryAfter ?? (error as ChannelRefusedException)?.RetryAfter);

                await TearDown(lostInfo, (UInt16) MessageCloseCode.GoingAway, "The session lost its control channel.").ConfigureAwait(false);

                attempt++;

                var policy   = options.Reconnect;
                var final    = error is ChannelRefusedException { Final: true };

                if (policy is null || final || (policy.MaxAttempts is UInt32 max && attempt > max))
                {

                    lock (sync)
                        closedBy ??= lostInfo;

                    break;

                }

                var delay = code == (UInt16) MessageCloseCode.Superseded
                                ? policy.DelayAfterSuperseded(attempt)
                                : policy.DelayForAttempt(attempt, lostInfo.RetryAfter);

                if (await Move(ChannelSessionState.Reconnecting, why).ConfigureAwait(false))
                    await RaiseReconnecting(attempt, delay, why).ConfigureAwait(false);

                try
                {
                    await Task.Delay(delay, options.TimeProvider, stopping.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                await Move(ChannelSessionState.Connecting, null).ConfigureAwait(false);

            }

            ChannelCloseInfo info;
            lock (sync)
                info = closedBy ??= new ChannelCloseInfo((UInt16) MessageCloseCode.GoingAway, "Stopped.", ChannelCloseScope.Session, ClosedByPeer: false);

            await Finish(info, info.Reason).ConfigureAwait(false);

            // Only once Closed, so that a start that fails sees the session closed.
            established.TrySetException(lastError as ChannelRefusedException
                                            ?? (Exception) new InvalidOperationException("The session closed before it was established.", lastError));

        }

        #endregion

        #region (private) TearDown(Info, Code, Reason)

        /// <summary>
        /// Close every channel of the session, and forget the lost ones: the session lost its control
        /// channel, or is closed.
        /// </summary>
        private async Task TearDown(ChannelCloseInfo  Info,
                                    UInt16            Code,
                                    String            Reason)
        {

            List<SessionChannel> all;

            lock (sync)
            {
                all           = [.. channels.Values];
                channels.Clear();
                lost.Clear();
                control       = null;
                sessionToken  = null;
                incarnation++;
            }

            foreach (var channel in all)
                await channel.CloseBySessionAsync(Info, Code, Reason).ConfigureAwait(false);

        }

        #endregion

        #region (private) Finish(Info, Why)

        private async Task Finish(ChannelCloseInfo  Info,
                                  String?           Why)
        {

            await Move(ChannelSessionState.Closed, Why).ConfigureAwait(false);

            completion.TrySetResult(Info);

        }

        #endregion

        #region (private) Move(Now, Why)

        /// <summary>
        /// Move to the given state, unless closed: whether it did.
        /// </summary>
        private async Task<Boolean> Move(ChannelSessionState  Now,
                                         String?              Why)
        {

            ChannelSessionState before;

            lock (sync)
            {

                before = state;

                if (before == Now || before == ChannelSessionState.Closed)
                    return false;

                if (closedBy is not null && Now != ChannelSessionState.Closed)
                    return false;

                state = Now;

            }

            await RaiseStateChanged(before, Now, Why).ConfigureAwait(false);

            return true;

        }

        #endregion

        #region (private) Found(Name)

        /// <summary>
        /// A channel was opened: if it had been lost, the session may be whole again.
        /// </summary>
        private async Task Found(String Name)
        {

            var whole = false;

            lock (sync)
            {
                if (lost.Remove(Name) && lost.Count == 0 && state == ChannelSessionState.Degraded)
                {
                    state = ChannelSessionState.Established;
                    whole = true;
                }
            }

            if (whole)
                await RaiseStateChanged(ChannelSessionState.Degraded, ChannelSessionState.Established, $"'{Name}' is open again.").ConfigureAwait(false);

        }

        #endregion

        #region (private) Ended(Channel, Info)

        /// <summary>
        /// A channel of the session closed by itself - by the other end, with its connection, or by the
        /// application.
        /// </summary>
        private async Task Ended(SessionChannel    Channel,
                                 ChannelCloseInfo  Info)
        {

            var degraded = false;

            lock (sync)
            {

                if (!channels.TryGetValue(Channel.Name, out var known) || known != Channel)
                    return;

                channels.Remove(Channel.Name);

                if (Channel == control)
                    return;

                if ((Info.ClosedByPeer || Info.Scope == ChannelCloseScope.Connection) &&
                    Info.Code != (UInt16) MessageCloseCode.NormalClosure)
                {

                    lost.Add(Channel.Name);

                    if (state == ChannelSessionState.Established)
                    {
                        state     = ChannelSessionState.Degraded;
                        degraded  = true;
                    }

                }

            }

            if (degraded)
                await RaiseStateChanged(ChannelSessionState.Established,
                                        ChannelSessionState.Degraded,
                                        $"'{Channel.Name}' was lost: {Info.Code} {Info.Reason}".TrimEnd()).ConfigureAwait(false);

        }

        #endregion


        #region (private) RaiseStateChanged(Before, Now, Why)

        private async Task RaiseStateChanged(ChannelSessionState  Before,
                                             ChannelSessionState  Now,
                                             String?              Why)
        {

            if (OnStateChanged is null)
                return;

            foreach (var handler in OnStateChanged.GetInvocationList().Cast<OnChannelSessionStateChangedDelegate>())
            {
                try
                {
                    await handler(options.TimeProvider.GetUtcNow(), this, Before, Now, Why).ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    options.Logger?.LogWarning(exception, "A handler of {Event} failed.", nameof(OnStateChanged));
                }
            }

        }

        #endregion

        #region (private) RaiseReconnecting(Attempt, Delay, Why)

        private async Task RaiseReconnecting(UInt32    Attempt,
                                             TimeSpan  Delay,
                                             String    Why)
        {

            if (OnReconnecting is null)
                return;

            foreach (var handler in OnReconnecting.GetInvocationList().Cast<OnChannelSessionReconnectingDelegate>())
            {
                try
                {
                    await handler(options.TimeProvider.GetUtcNow(), this, Attempt, Delay, Why).ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    options.Logger?.LogWarning(exception, "A handler of {Event} failed.", nameof(OnReconnecting));
                }
            }

        }

        #endregion


        #region (private class) SessionChannel

        /// <summary>
        /// A channel of the session: its transport, with its name and its class.
        /// </summary>
        private sealed class SessionChannel(ChannelSession     Session,
                                            ChannelOptions     Options,
                                            IChannelTransport  Transport) : IChannel
        {

            private readonly TaskCompletionSource<ChannelCloseInfo> completion = new (TaskCreationOptions.RunContinuationsAsynchronously);
            private          ChannelPriority                        priority   = Options.Priority;
            private          Int32                                  disposed;

            public String                  Name              => Options.Name;
            public ChannelClass            Class             => Options.Class;
            public TransportBinding        Binding           => Transport.Binding;
            public String                  SubProtocol       => Transport.SubProtocol;
            public String                  Representation    => Transport.Representation;
            public ChannelPriority         Priority          => priority;
            public IChannelSecurity        Security          => Transport.Security;
            public Task<ChannelCloseInfo>  Completion        => completion.Task;


            /// <summary>
            /// Hear of the transport's end.
            /// </summary>
            public void Watch()
            {
                _ = Transport.Completion.ContinueWith(async ended => {

                        var info = ended.IsCompletedSuccessfully
                                       ? ended.Result
                                       : new ChannelCloseInfo(1006, ended.Exception?.InnerException?.Message, ChannelCloseScope.Channel, ClosedByPeer: true);

                        if (completion.TrySetResult(info))
                            await Session.Ended(this, info).ConfigureAwait(false);

                    },
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default).Unwrap();
            }

            public async Task UpdatePriorityAsync(ChannelPriority    Priority,
                                                  CancellationToken  CancellationToken = default)
            {
                await Transport.UpdatePriorityAsync(Priority, CancellationToken).ConfigureAwait(false);
                priority = Priority;
            }

            public Task SendTextAsync(String             Text,
                                      CancellationToken  CancellationToken = default)

                => Transport.SendTextAsync(Text, CancellationToken);

            public Task SendBinaryAsync(ReadOnlyMemory<Byte>  Data,
                                        CancellationToken     CancellationToken = default)

                => Transport.SendBinaryAsync(Data, CancellationToken);

            public Task<ChannelMessage?> ReceiveAsync(CancellationToken CancellationToken = default)

                => Transport.ReceiveAsync(CancellationToken);

            /// <summary>
            /// The application closes the channel.
            /// </summary>
            public async Task CloseAsync(UInt16             Code,
                                         String             Reason,
                                         CancellationToken  CancellationToken = default)
            {

                var info = new ChannelCloseInfo(Code, Reason, ChannelCloseScope.Channel, ClosedByPeer: false);

                if (!completion.TrySetResult(info))
                    return;

                await Session.Ended(this, info).ConfigureAwait(false);

                try
                {
                    await Transport.CloseAsync(Code, Reason, CancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    await DisposeTransport().ConfigureAwait(false);
                }

            }

            /// <summary>
            /// The session closes the channel: it lost its control channel, or is closed.
            /// </summary>
            public Task CloseBySessionAsync(ChannelCloseInfo Info)
                => CloseBySessionAsync(Info, Info.Code, Info.Reason ?? "");

            /// <summary>
            /// The session closes the channel, telling the other end the given code and reason.
            /// </summary>
            public async Task CloseBySessionAsync(ChannelCloseInfo  Info,
                                                  UInt16            Code,
                                                  String            Reason)
            {

                completion.TrySetResult(Info);

                try
                {
                    await Transport.CloseAsync(Code, Reason).ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    Session.options.Logger?.LogDebug(exception, "Closing the channel '{Channel}' failed.", Name);
                }

                await DisposeTransport().ConfigureAwait(false);

            }

            public async ValueTask DisposeAsync()
            {

                if (!completion.Task.IsCompleted)
                {
                    try
                    {
                        await CloseAsync((UInt16) MessageCloseCode.NormalClosure, "").ConfigureAwait(false);
                    }
                    catch (Exception exception)
                    {
                        Session.options.Logger?.LogDebug(exception, "Closing the channel '{Channel}' failed.", Name);
                    }
                }

                await DisposeTransport().ConfigureAwait(false);

            }

            private async ValueTask DisposeTransport()
            {
                if (Interlocked.Exchange(ref disposed, 1) == 0)
                    await Transport.DisposeAsync().ConfigureAwait(false);
            }

            public override String ToString()
                => $"{Name} ({Class}, {Binding})";

        }

        #endregion

    }

    #endregion

}
