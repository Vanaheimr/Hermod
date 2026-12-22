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

    /// <summary>
    /// A channel of the session was opened: by the application, or again by the session itself.
    /// </summary>
    /// <param name="Timestamp">When.</param>
    /// <param name="Sender">The session.</param>
    /// <param name="Channel">The channel: a new one, also where it is opened again.</param>
    /// <param name="Reopened">Whether the session opened it again by itself, after it was lost.</param>
    public delegate Task OnChannelOpenedDelegate(DateTimeOffset  Timestamp,
                                                 ChannelSession  Sender,
                                                 IChannel        Channel,
                                                 Boolean         Reopened);

    /// <summary>
    /// The session is about to open a lost channel again (white paper "EVQI Transport", section 8.2).
    /// </summary>
    /// <param name="Timestamp">When.</param>
    /// <param name="Sender">The session.</param>
    /// <param name="Channel">The channel's name.</param>
    /// <param name="Attempt">Which attempt in a row the next one is, from 1.</param>
    /// <param name="Delay">How long the session waits before it.</param>
    /// <param name="Why">What went wrong.</param>
    public delegate Task OnChannelReopeningDelegate(DateTimeOffset  Timestamp,
                                                    ChannelSession  Sender,
                                                    String          Channel,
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
        /// Whether, when and how often a lost further channel is opened again by the session itself
        /// (white paper "EVQI Transport", section 8.2). Default: <see cref="ChannelReopenPolicy.ForClass"/>.
        /// </summary>
        public Func<ChannelOptions, ChannelReopenPolicy>              ReopenPolicyOf  { get; init; } = ChannelReopenPolicy.ForClass;

        /// <summary>
        /// Whether a channel has work pending - a bulk transfer to resume - for a policy that opens it
        /// again only then (<see cref="ChannelReopenPolicy.OnlyWithPendingWork"/>). Null: none ever has.
        /// </summary>
        public Func<ChannelOptions, Boolean>?                         PendingWork     { get; init; }

        /// <summary>
        /// What the session may open (white paper "EVQI Transport", section 9.2). Default:
        /// <see cref="ChannelSessionLimits.None"/>; a station's is <see cref="ChannelSessionLimits.Station"/>.
        /// </summary>
        public ChannelSessionLimits                                   Limits          { get; init; } = ChannelSessionLimits.None;

        /// <summary>
        /// The clock of the session's back-off and its timestamps. How long a channel is idle or open, and
        /// the pause between two openings, are measured by its timestamps (<see cref="TimeProvider.GetTimestamp"/>),
        /// not by its time of day: that one can be set, forwards and backwards.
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
        private readonly Dictionary<String, ChannelOptions>       opening           = new (StringComparer.Ordinal);
        private readonly Dictionary<String, ChannelOptions>       lost              = new (StringComparer.Ordinal);
        private readonly Dictionary<String, ChannelOptions>       carried           = new (StringComparer.Ordinal);
        private readonly CancellationTokenSource                  stopping          = new ();
        private readonly TaskCompletionSource<ChannelCloseInfo>   completion        = new (TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource                     established       = new (TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource                     closedByCaller    = new (TaskCreationOptions.RunContinuationsAsynchronously);

        private ChannelSessionState  state = ChannelSessionState.Connecting;
        private SessionChannel?      control;
        private String?              sessionToken;
        private UInt64               incarnation;
        private Boolean              negotiated;
        private Int64?               lastOpenAt;
        private ChannelCloseInfo?    closedBy;
        private Boolean              closing;
        private Task?                running;

        /// <summary>
        /// One opening at a time waits for its turn, the others wait for it: in order.
        /// </summary>
        private readonly SemaphoreSlim turns = new (1, 1);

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
                    return [.. lost.Keys];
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

        /// <summary>
        /// A channel of the session was opened: by the application, or again by the session itself -
        /// which is how the application learns of a channel the session opened again.
        /// </summary>
        public event OnChannelOpenedDelegate?               OnChannelOpened;

        /// <summary>
        /// The session is about to open a lost channel again.
        /// </summary>
        public event OnChannelReopeningDelegate?            OnChannelReopening;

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

            if (Options.Control.IdleTimeout is not null || Options.Control.MaxLifetime is not null)
                throw new ArgumentException("The control channel lives as long as the session does: no idle timeout, no maximum lifetime.", nameof(Options));

            ArgumentNullException.ThrowIfNull(Options.ReopenPolicyOf);
            ArgumentNullException.ThrowIfNull(Options.Limits);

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

        /// <summary>
        /// Open a further channel of the session - once it is established, and within its
        /// <see cref="ChannelSessionOptions.Limits"/>. Where the limits ask for a pause between two
        /// openings, this one waits for its turn.
        /// </summary>
        /// <param name="Options">What the channel is.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        /// <exception cref="ArgumentException">A control channel, or a name the session has a channel of already.</exception>
        /// <exception cref="ChannelLimitException">One channel too many for the session's limits.</exception>
        /// <exception cref="InvalidOperationException">The session is not established.</exception>
        /// <exception cref="ChannelRefusedException">The other end refused.</exception>
        public Task<IChannel> OpenChannelAsync(ChannelOptions     Options,
                                               CancellationToken  CancellationToken   = default)
        {

            ArgumentNullException.ThrowIfNull(Options);

            if (Options.Class == ChannelClass.Control)
                throw new ArgumentException("A session has one control channel, and opens it itself.", nameof(Options));

            if (Options.IdleTimeout is TimeSpan idle && idle <= TimeSpan.Zero)
                throw new ArgumentOutOfRangeException(nameof(Options), idle, "An idle timeout is longer than nothing.");

            if (Options.MaxLifetime is TimeSpan lifetime && lifetime <= TimeSpan.Zero)
                throw new ArgumentOutOfRangeException(nameof(Options), lifetime, "A maximum lifetime is longer than nothing.");

            return OpenAsync(Options, Reopened: false, CancellationToken);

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
        /// Give up a lost channel: no longer wanted, the session is no longer Degraded by it, and does not
        /// open it again by itself - nor once it is back, where it is reconnecting.
        /// </summary>
        /// <param name="Name">The lost channel's name.</param>
        /// <returns>Whether it was lost.</returns>
        public async Task<Boolean> Forget(String Name)
        {

            ChannelSessionState before;

            lock (sync)
            {

                carried.Remove(Name);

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

                closedBy  = info;
                closing   = true;

            }

            ChannelSessionState before;

            try
            {

                stopping.Cancel();

                await TearDown(info, Code, Reason).ConfigureAwait(false);

                lock (sync)
                {
                    before  = state;
                    state   = ChannelSessionState.Closed;
                }

            }
            finally
            {
                // RunAsync, woken by the cancellation, leaves the finishing to this close, and goes on
                // once the session is Closed: before the event, whose handler may well wait for it.
                closedByCaller.TrySetResult();
            }

            if (before != ChannelSessionState.Closed)
                await RaiseStateChanged(before, ChannelSessionState.Closed, $"Closed: {Reason}").ConfigureAwait(false);

            completion.TrySetResult(info);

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

                    ChannelSessionState?  before    = null;
                    ChannelSessionState   now       = ChannelSessionState.Established;
                    ChannelOptions[]      reopen    = [];
                    UInt64                current   = 0;

                    lock (sync)
                    {
                        if (closedBy is null && control == channel)
                        {

                            sessionToken  = token;
                            negotiated    = options.Negotiate is not null;

                            // What the session had, and is to have again (section 4.7): opened again
                            // only now, after the new negotiation, and lost until then.
                            foreach (var (name, channelOptions) in carried)
                                lost[name] = channelOptions;

                            carried.Clear();

                            reopen        = [.. lost.Values];
                            current       = incarnation;
                            before        = state;
                            now           = lost.Count > 0
                                                ? ChannelSessionState.Degraded
                                                : ChannelSessionState.Established;
                            state         = now;

                        }
                    }

                    if (before is not null)
                    {

                        attempt = 0;

                        await RaiseStateChanged(before.Value,
                                                now,
                                                reopen.Length > 0
                                                    ? $"To be opened again: {String.Join(", ", reopen.Select(channelOptions => $"'{channelOptions.Name}'"))}."
                                                    : null).ConfigureAwait(false);

                        established.TrySetResult();

                        foreach (var channelOptions in reopen)
                            Reopen(channelOptions, current);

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

                Carry();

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

            ChannelCloseInfo  info;
            Boolean           byCaller;

            lock (sync)
            {
                info      = closedBy ??= new ChannelCloseInfo((UInt16) MessageCloseCode.GoingAway, "Stopped.", ChannelCloseScope.Session, ClosedByPeer: false);
                byCaller  = closing;
            }

            // Closed by CloseAsync: it tears down and finishes, with its own reason - not this loop as
            // well, at the same time.
            if (byCaller)
                await closedByCaller.Task.ConfigureAwait(false);
            else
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
                negotiated    = false;
                incarnation++;

                if (closedBy is not null)
                    carried.Clear();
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

            var      degraded  = false;
            UInt64?  reopenIn  = null;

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

                    lost[Channel.Name] = Channel.Options;

                    if (state == ChannelSessionState.Established)
                    {
                        state     = ChannelSessionState.Degraded;
                        degraded  = true;
                    }

                    if (state == ChannelSessionState.Degraded && closedBy is null)
                        reopenIn = incarnation;

                }

            }

            if (degraded)
                await RaiseStateChanged(ChannelSessionState.Established,
                                        ChannelSessionState.Degraded,
                                        $"'{Channel.Name}' was lost: {Info.Code} {Info.Reason}".TrimEnd()).ConfigureAwait(false);

            if (reopenIn is UInt64 inIncarnation)
                Reopen(Channel.Options, inIncarnation);

        }

        #endregion


        #region (private) OpenAsync(Options, Reopened, CancellationToken)

        /// <summary>
        /// Open a further channel: for the application, or again for the session itself.
        /// </summary>
        private async Task<IChannel> OpenAsync(ChannelOptions     Options,
                                               Boolean            Reopened,
                                               CancellationToken  CancellationToken)
        {

            String?  token;
            UInt64   openedIn;

            lock (sync)
            {

                if (state is not ChannelSessionState.Established and not ChannelSessionState.Degraded)
                    throw new InvalidOperationException($"A channel is opened in an established session, not in a {state} one.");

                if (channels.ContainsKey(Options.Name) || opening.ContainsKey(Options.Name))
                    throw new ArgumentException($"The session has a channel '{Options.Name}' already.", nameof(Options));

                ThrowIfBeyondLimits(Options);

                opening[Options.Name] = Options;
                token     = sessionToken;
                openedIn  = incarnation;

            }

            try
            {

                using var cancel = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken, stopping.Token);

                await WaitForTurn(cancel.Token).ConfigureAwait(false);

                var transport = await options.Binding.OpenAsync(new ChannelOpening(PeerIdentity, token, Options, IsControl: false),
                                                                cancel.Token).ConfigureAwait(false);

                var channel   = new SessionChannel(this, Options, transport);
                var welcome   = false;

                lock (sync)
                {
                    // Not into a session that lost its control channel in the meantime: its channels
                    // were closed, and this one would be one of a session that is no more.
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
                await RaiseChannelOpened(channel, Reopened).ConfigureAwait(false);

                return channel;

            }
            finally
            {
                lock (sync)
                    opening.Remove(Options.Name);
            }

        }

        #endregion

        #region (private) ThrowIfBeyondLimits(Options)

        /// <summary>
        /// Whether the given channel is one too many for the session's limits (white paper "EVQI Transport",
        /// section 9.2). Called under the lock.
        /// </summary>
        private void ThrowIfBeyondLimits(ChannelOptions Options)
        {

            var limits = options.Limits;

            if (limits.RequireNegotiation && !negotiated)
                throw new ChannelLimitException($"No channel is opened without a negotiation on the control channel, and '{Options.Name}' would be one.");

            if (limits.RequireTicket && Options.Class == ChannelClass.Privileged && String.IsNullOrEmpty(Options.Ticket))
                throw new ChannelLimitException($"A privileged channel is opened only with a ticket, and '{Options.Name}' has none.");

            var open = channels.Values.Select(channel => channel.Class).
                           Concat(opening.Values.Select(channelOptions => channelOptions.Class)).
                           ToArray();

            if (limits.MaxChannels is UInt32 maxChannels && open.Length >= maxChannels)
                throw new ChannelLimitException($"The session has {open.Length} channels, as many as it may: '{Options.Name}' would be one more.");

            if (Options.Class == ChannelClass.Bulk &&
                limits.MaxBulkChannels is UInt32 maxBulk &&
                open.Count(@class => @class == ChannelClass.Bulk) >= maxBulk)
            {
                throw new ChannelLimitException($"The session has {maxBulk} bulk channel(s), as many as it may: '{Options.Name}' would be one more.");
            }

        }

        #endregion

        #region (private) WaitForTurn(CancellationToken)

        /// <summary>
        /// Wait for the turn of the next opening, where the limits ask for a pause between two: the turns
        /// are handed out in order, and each one comes <see cref="ChannelSessionLimits.MinOpenInterval"/>
        /// after the previous opening began - when it began, not when it was due to: an opening that was
        /// late does not bring the next one closer.
        /// </summary>
        private async Task WaitForTurn(CancellationToken CancellationToken)
        {

            if (options.Limits.MinOpenInterval is not TimeSpan interval || interval <= TimeSpan.Zero)
                return;

            await turns.WaitAsync(CancellationToken).ConfigureAwait(false);

            try
            {

                // Again until the time has come: a timer may fire a little ahead of the clock.
                while (lastOpenAt is Int64 last &&
                       interval - options.TimeProvider.GetElapsedTime(last) is var wait &&
                       wait > TimeSpan.Zero)
                {
                    await Task.Delay(wait, options.TimeProvider, CancellationToken).ConfigureAwait(false);
                }

                lastOpenAt = options.TimeProvider.GetTimestamp();

            }
            finally
            {
                turns.Release();
            }

        }

        #endregion

        #region (private) Carry()

        /// <summary>
        /// Remember the channels the session is to have again once it is back: the open ones and the lost
        /// ones whose policy opens them again - and that have work pending, where the policy asks for it.
        /// Kept over every failed attempt, until the session is back or closed.
        /// </summary>
        private void Carry()
        {

            ChannelOptions[] candidates;

            lock (sync)
                candidates = [.. channels.Values.Where (channel => channel != control).
                                                 Select(channel => channel.Options).
                                                 Concat(lost.Values)];

            foreach (var channelOptions in candidates)
            {

                var policy = PolicyOf(channelOptions);

                if (!policy.Reopen ||
                    (policy.OnlyWithPendingWork && !HasPendingWork(channelOptions)))
                {
                    continue;
                }

                lock (sync)
                    carried[channelOptions.Name] = channelOptions;

            }

        }

        #endregion

        #region (private) Reopen(Options, Incarnation)

        /// <summary>
        /// Open the given lost channel again, where its policy says so: in the background, for as long as
        /// it is lost in the given incarnation of the session.
        /// </summary>
        private void Reopen(ChannelOptions  Options,
                            UInt64          Incarnation)
        {

            if (!PolicyOf(Options).Reopen)
                return;

            _ = Task.Run(() => ReopenAsync(Options, Incarnation));

        }

        private async Task ReopenAsync(ChannelOptions  Options,
                                       UInt64          Incarnation)
        {

            var policy   = PolicyOf(Options);
            var backoff  = policy.Backoff ?? options.Reconnect;
            var attempt  = 1U;
            var why      = $"'{Options.Name}' was lost.";
            var delay    = policy.MaxInitialDelay > TimeSpan.Zero
                               ? TimeSpan.FromTicks((Int64) (Random.Shared.NextDouble() * policy.MaxInitialDelay.Ticks))
                               : TimeSpan.Zero;

            try
            {

                while (true)
                {

                    if (!IsStillLost(Options.Name, Incarnation) ||
                        (policy.OnlyWithPendingWork && !HasPendingWork(Options)))
                    {
                        return;
                    }

                    await RaiseChannelReopening(Options.Name, attempt, delay, why).ConfigureAwait(false);

                    if (delay > TimeSpan.Zero)
                        await Task.Delay(delay, options.TimeProvider, stopping.Token).ConfigureAwait(false);

                    // The application may have opened it, or forgotten it, in the meantime - or the work
                    // may be done.
                    if (!IsStillLost(Options.Name, Incarnation) ||
                        (policy.OnlyWithPendingWork && !HasPendingWork(Options)))
                    {
                        return;
                    }

                    try
                    {
                        await OpenAsync(Options, Reopened: true, stopping.Token).ConfigureAwait(false);
                        return;
                    }
                    catch (OperationCanceledException) when (stopping.IsCancellationRequested)
                    {
                        return;
                    }
                    catch (Exception e) when (e is ChannelRefusedException { Final: true } or ChannelLimitException or ArgumentException)
                    {
                        options.Logger?.LogInformation("The channel '{Channel}' is not opened again: {Why}", Options.Name, e.Message);
                        return;
                    }
                    catch (Exception e)
                    {

                        if (backoff is null || (backoff.MaxAttempts is UInt32 max && attempt >= max))
                        {
                            options.Logger?.LogInformation("The channel '{Channel}' is not opened again after {Attempts} attempt(s): {Why}", Options.Name, attempt, e.Message);
                            return;
                        }

                        delay = backoff.DelayForAttempt(attempt, (e as ChannelRefusedException)?.RetryAfter);
                        why   = $"Opening '{Options.Name}' again failed: {e.Message}";
                        attempt++;

                    }

                }

            }
            catch (OperationCanceledException) when (stopping.IsCancellationRequested)
            { }
            catch (Exception e)
            {
                options.Logger?.LogWarning(e, "Opening the channel '{Channel}' again failed.", Options.Name);
            }

        }

        #endregion

        #region (private) IsStillLost(Name, Incarnation) / PolicyOf(Options) / HasPendingWork(Options)

        private Boolean IsStillLost(String  Name,
                                    UInt64  Incarnation)
        {
            lock (sync)
                return closedBy is null &&
                       incarnation == Incarnation &&
                       state is ChannelSessionState.Established or ChannelSessionState.Degraded &&
                       lost.ContainsKey(Name) &&
                       !channels.ContainsKey(Name) &&
                       !opening.ContainsKey(Name);
        }

        private ChannelReopenPolicy PolicyOf(ChannelOptions Options)
        {
            try
            {
                return options.ReopenPolicyOf(Options) ?? ChannelReopenPolicy.Never;
            }
            catch (Exception exception)
            {
                options.Logger?.LogWarning(exception, "The reopen policy of the channel '{Channel}' failed.", Options.Name);
                return ChannelReopenPolicy.Never;
            }
        }

        private Boolean HasPendingWork(ChannelOptions Options)
        {
            try
            {
                return options.PendingWork?.Invoke(Options) ?? false;
            }
            catch (Exception exception)
            {
                options.Logger?.LogWarning(exception, "Asking whether the channel '{Channel}' has work pending failed.", Options.Name);
                return false;
            }
        }

        #endregion

        #region (private) RaiseChannelOpened(Channel, Reopened) / RaiseChannelReopening(Channel, Attempt, Delay, Why)

        private async Task RaiseChannelOpened(IChannel  Channel,
                                              Boolean   Reopened)
        {

            if (OnChannelOpened is null)
                return;

            foreach (var handler in OnChannelOpened.GetInvocationList().Cast<OnChannelOpenedDelegate>())
            {
                try
                {
                    await handler(options.TimeProvider.GetUtcNow(), this, Channel, Reopened).ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    options.Logger?.LogWarning(exception, "A handler of {Event} failed.", nameof(OnChannelOpened));
                }
            }

        }

        private async Task RaiseChannelReopening(String    Channel,
                                                 UInt32    Attempt,
                                                 TimeSpan  Delay,
                                                 String    Why)
        {

            if (OnChannelReopening is null)
                return;

            foreach (var handler in OnChannelReopening.GetInvocationList().Cast<OnChannelReopeningDelegate>())
            {
                try
                {
                    await handler(options.TimeProvider.GetUtcNow(), this, Channel, Attempt, Delay, Why).ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    options.Logger?.LogWarning(exception, "A handler of {Event} failed.", nameof(OnChannelReopening));
                }
            }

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
            private          Int64                                  lastActivity;

            private static readonly TimeSpan                        MaxWait    = TimeSpan.FromDays(1);

            /// <summary>
            /// What the channel was opened as.
            /// </summary>
            public ChannelOptions          Options           { get; } = Options;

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

                Touch();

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

                if (Options.IdleTimeout is not null || Options.MaxLifetime is not null)
                    _ = WatchTimeAsync();

            }

            public async Task UpdatePriorityAsync(ChannelPriority    Priority,
                                                  CancellationToken  CancellationToken = default)
            {
                await Transport.UpdatePriorityAsync(Priority, CancellationToken).ConfigureAwait(false);
                priority = Priority;
            }

            public async Task SendTextAsync(String             Text,
                                            CancellationToken  CancellationToken = default)
            {
                await Transport.SendTextAsync(Text, CancellationToken).ConfigureAwait(false);
                Touch();
            }

            public async Task SendBinaryAsync(ReadOnlyMemory<Byte>  Data,
                                              CancellationToken     CancellationToken = default)
            {
                await Transport.SendBinaryAsync(Data, CancellationToken).ConfigureAwait(false);
                Touch();
            }

            public async Task<ChannelMessage?> ReceiveAsync(CancellationToken CancellationToken = default)
            {

                var message = await Transport.ReceiveAsync(CancellationToken).ConfigureAwait(false);

                if (message is not null)
                    Touch();

                return message;

            }

            /// <summary>
            /// The channel was used: a message sent, or one received taken. A timestamp, not the time of
            /// day: a clock set forward would close a channel in use, one set back keep an idle one open.
            /// </summary>
            private void Touch()

                => Interlocked.Exchange(ref lastActivity, Session.options.TimeProvider.GetTimestamp());

            /// <summary>
            /// Close the channel, with 1000, once it was idle for its <see cref="ChannelOptions.IdleTimeout"/>
            /// or open for its <see cref="ChannelOptions.MaxLifetime"/>: closed by this end, it is not lost,
            /// and not opened again.
            /// </summary>
            private async Task WatchTimeAsync()
            {

                var clock     = Session.options.TimeProvider;
                var openedAt  = clock.GetTimestamp();

                try
                {

                    while (!completion.Task.IsCompleted)
                    {

                        var       now    = clock.GetTimestamp();
                        TimeSpan? until  = null;

                        if (Options.MaxLifetime is TimeSpan lifetime)
                        {

                            var left = lifetime - clock.GetElapsedTime(openedAt, now);

                            if (left <= TimeSpan.Zero)
                            {
                                await CloseAsync((UInt16) MessageCloseCode.NormalClosure, $"The channel was open for its maximum lifetime of {lifetime}.").ConfigureAwait(false);
                                return;
                            }

                            until = left;

                        }

                        if (Options.IdleTimeout is TimeSpan idle)
                        {

                            var left = idle - clock.GetElapsedTime(Interlocked.Read(ref lastActivity), now);

                            if (left <= TimeSpan.Zero)
                            {
                                await CloseAsync((UInt16) MessageCloseCode.NormalClosure, $"The channel was idle for {idle}.").ConfigureAwait(false);
                                return;
                            }

                            until = until is TimeSpan sooner && sooner < left
                                        ? sooner
                                        : left;

                        }

                        // At most a day at a time: Task.Delay takes no more than about 49 days.
                        using var timer = new CancellationTokenSource();

                        await Task.WhenAny(Task.Delay(until!.Value < MaxWait ? until.Value : MaxWait, clock, timer.Token),
                                           completion.Task).ConfigureAwait(false);

                        timer.Cancel();

                    }

                }
                catch (Exception exception)
                {
                    Session.options.Logger?.LogDebug(exception, "Closing the channel '{Channel}' in time failed.", Name);
                }

            }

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
