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

using Microsoft.Extensions.Logging;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.Messaging;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH
{

    /// <summary>
    /// Connecting failed, and the client will try again - or not, as <paramref name="NextAttemptIn"/> says.
    /// </summary>
    public delegate Task OnSshMessageConnectFailedDelegate(DateTimeOffset     Timestamp,
                                                           SshMessageClient   Sender,
                                                           Exception          Error,
                                                           UInt32             Attempt,
                                                           TimeSpan?          NextAttemptIn,
                                                           CancellationToken  CancellationToken);


    /// <summary>
    /// A server that judges a second connection of the client's identity (white paper "EVQI Transport",
    /// section 12.6) told the client what it decided: refused with "connection-exists", or closed with
    /// 4000 (Superseded) or 4001 (Unresponsive).
    /// </summary>
    /// <param name="Timestamp">When the client heard of it.</param>
    /// <param name="Sender">The client.</param>
    /// <param name="Signal">What the server said.</param>
    /// <param name="RefusalsInARow">How many HELLOs in a row were refused with "connection-exists" since the last connection.</param>
    /// <param name="NextAttemptIn">When the client tries again; null where it does not.</param>
    /// <param name="CancellationToken">A cancellation token.</param>
    public delegate Task OnSshMessageDuplicateSignalDelegate(DateTimeOffset            Timestamp,
                                                             SshMessageClient          Sender,
                                                             WebSocketDuplicateSignal  Signal,
                                                             UInt32                    RefusalsInARow,
                                                             TimeSpan?                 NextAttemptIn,
                                                             CancellationToken         CancellationToken);


    /// <summary>
    /// Where and how an <see cref="SshMessageClient"/> connects.
    /// </summary>
    public sealed record SshMessageClientOptions
    {

        /// <summary>
        /// The server's host name or address.
        /// </summary>
        public required String                           Host               { get; init; }

        /// <summary>
        /// The server's SSH port.
        /// </summary>
        public IPPort                                    Port               { get; init; } = IPPort.SSH;

        /// <summary>
        /// The SSH login of a connection of the client's own: user name, credentials, how the server's
        /// host key is checked, keepalive. Null where the client takes its connection from
        /// <see cref="Connection"/>.
        /// </summary>
        public SSHClientOptions?                         Ssh                { get; init; }

        /// <summary>
        /// The SSH connection the messages go over, where it is not the client's own: a connection that
        /// others share - an <see cref="SshSharedConnection"/>, mostly - asked for at every connect and
        /// reconnect. The client opens its subsystem as one more channel of it and closes that channel,
        /// never the connection; <see cref="Host"/>, <see cref="Port"/> and <see cref="Ssh"/> then say
        /// nothing about where it goes. Null where the client makes a connection of its own.
        /// </summary>
        public Func<CancellationToken, ValueTask<SSHClient>>?  Connection   { get; init; }

        /// <summary>
        /// The subsystem asked for, e.g. "ocpp@open.charging.cloud".
        /// </summary>
        public required String                           Subsystem          { get; init; }

        /// <summary>
        /// The subprotocols offered, by preference; empty to ask for none.
        /// </summary>
        public IReadOnlyList<String>                     Subprotocols       { get; init; } = [];

        /// <summary>
        /// Whether a server that welcomes the client without choosing one of its <see cref="Subprotocols"/>
        /// is left again, with CLOSE 1002: for a protocol of several versions, such as OCPP, where neither
        /// side could know which one is spoken. Not by default.
        /// </summary>
        public Boolean                                   RequireSubprotocol { get; init; }

        /// <summary>
        /// What the HELLO tells besides the subprotocols and the limit.
        /// </summary>
        public JObject?                                  HelloProperties    { get; init; }

        /// <summary>
        /// The largest message the client takes - told to the server in its HELLO.
        /// </summary>
        public UInt64                                    MaxMessageSizeIn   { get; init; } = SshMessageFraming.DefaultMaxMessageSize;

        /// <summary>
        /// The largest message the client sends - or the server's limit, where that is smaller.
        /// </summary>
        public UInt64                                    MaxMessageSizeOut  { get; init; } = SshMessageFraming.DefaultMaxMessageSize;

        /// <summary>
        /// How long the server has to answer the HELLO.
        /// </summary>
        public TimeSpan                                  WelcomeTimeout     { get; init; } = TimeSpan.FromSeconds(10);

        /// <summary>
        /// Every how long a PING is sent; null for none.
        /// </summary>
        public TimeSpan?                                 PingEvery          { get; init; }

        /// <summary>
        /// After how many <see cref="PingEvery"/> intervals without any frame from the server - a message,
        /// a PONG or anything else - the server is taken for dead and the channel is closed, without a
        /// CLOSE it could not read: 3 by default, as for a WebSocket; 0 never to give up on it.
        /// </summary>
        public UInt32                                    MaxOutstandingPings { get; init; } = SshMessageServerOptions.DefaultMaxOutstandingPings;

        /// <summary>
        /// How long closing waits for a server that takes nothing more, before the connection ends without
        /// a CLOSE: 30 seconds by default.
        /// </summary>
        public TimeSpan                                  CloseTimeout       { get; init; } = SshMessageConnection.DefaultCloseTimeout;

        /// <summary>
        /// How the client connects again after a connection ended that it did not end itself - or failed
        /// to be made; null to stay disconnected.
        /// </summary>
        public WebSocketClientReconnectPolicy?           Reconnect          { get; init; }

    }


    /// <summary>
    /// A client of messages over an SSH subsystem: it signs in, asks for the subsystem, says HELLO, and is
    /// welcomed or refused - see README.md. Where it has a reconnect policy, it connects again after the
    /// connection ended, until it is closed or disposed of.
    /// </summary>
    public sealed class SshMessageClient : ASshMessageEndpoint, IAsyncDisposable
    {

        #region Data

        private readonly CancellationTokenSource  stopping  = new ();
        private readonly SemaphoreSlim            connectLock = new (1, 1);
        private volatile SshMessageConnection?    connection;
        private volatile SSHClient?               sshClient;
        private volatile Boolean                  sshClientIsOwn;
        private          Task                     supervising = Task.CompletedTask;
        private          Int32                    stopped;
        private          Int32                    duplicateRefusals;

        #endregion

        #region Properties

        /// <summary>
        /// Where and how the client connects.
        /// </summary>
        public SshMessageClientOptions  Options       { get; }

        /// <summary>
        /// The connection made last - which may have ended since.
        /// </summary>
        public SshMessageConnection?    Connection    => connection;

        /// <summary>
        /// Whether the client has a connection that lasts.
        /// </summary>
        public Boolean                  IsConnected   => connection?.IsAlive == true;

        /// <summary>
        /// The SSH connection the messages go over, while they do - for a further channel on it, such as
        /// another subsystem of the same server: the key exchange of NTS, as section 8.3 of the white paper
        /// "NTS Key Establishment over SSH" has it, with the login, the host key and the exporter of this
        /// connection. Null where there is no connection that lasts.
        /// </summary>
        /// <remarks>
        /// It stays this client's, or whose it is by <see cref="SshMessageClientOptions.Connection"/>.
        /// Whoever opens a channel on it closes that channel, never the connection. A connection of the
        /// client's own ends with the messages, and the next one a reconnect makes is a connection of
        /// its own.
        /// </remarks>
        public SSHClient?               Ssh
            => connection?.IsAlive == true && sshClient is SSHClient ssh && !ssh.Closed.IsCompleted
                   ? ssh
                   : null;

        /// <summary>
        /// How many HELLOs in a row the server refused with "connection-exists" since the last connection:
        /// another connection of the client's identity is alive.
        /// </summary>
        public UInt32                   DuplicateRefusalsInARow
            => (UInt32) Volatile.Read(ref duplicateRefusals);

        #endregion

        #region Events

        /// <summary>
        /// Connecting failed.
        /// </summary>
        public event OnSshMessageConnectFailedDelegate?    OnConnectFailed;

        /// <summary>
        /// The server told of another connection of the client's identity: a HELLO refused with
        /// "connection-exists", or a connection closed with 4000 or 4001. What to make of it - a security
        /// event once connected again, a warning on the station's page - is the application's to say.
        /// </summary>
        public event OnSshMessageDuplicateSignalDelegate?  OnDuplicateSignal;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// A client of messages over the given SSH subsystem; <see cref="ConnectAsync"/> connects it.
        /// </summary>
        /// <exception cref="ArgumentException">The options name neither an SSH login nor a connection to take, or require a subprotocol but offer none.</exception>
        public SshMessageClient(SshMessageClientOptions Options)
        {

            if (Options.Ssh is null && Options.Connection is null)
                throw new ArgumentException("Neither an SSH login for a connection of its own, nor a connection to take.", nameof(Options));

            if (Options.RequireSubprotocol && Options.Subprotocols.Count == 0)
                throw new ArgumentException("A subprotocol is required, but none is offered.", nameof(Options));

            this.Options = Options;

        }

        #endregion


        #region ConnectAsync(CancellationToken = default)

        /// <summary>
        /// Connect: sign in, ask for the subsystem, say HELLO, and wait for the server's answer. With a
        /// reconnect policy, a connection that ends later is made again - but this first one is not
        /// retried: a failure here is the caller's.
        /// </summary>
        /// <exception cref="SshMessageRefusedException">The server answered REFUSED.</exception>
        /// <exception cref="SshAuthenticationException">The server took none of the credentials.</exception>
        /// <exception cref="SshMessageProtocolException">The server answered with something else than WELCOME or REFUSED, or chose a subprotocol that was not offered, or none where one is required.</exception>
        public async Task<SshMessageConnection> ConnectAsync(CancellationToken CancellationToken = default)
        {

            ObjectDisposedException.ThrowIf(Volatile.Read(ref stopped) != 0, this);

            return await ConnectOnceAsync(CancellationToken).ConfigureAwait(false);

        }

        #endregion

        #region Close(Code = NormalClosure, Reason = null)

        /// <summary>
        /// End the connection, if there is one, and connect no more.
        /// </summary>
        public async Task Close(MessageCloseCode  Code    = MessageCloseCode.NormalClosure,
                                String?           Reason  = null)
        {

            if (Interlocked.Exchange(ref stopped, 1) != 0)
                return;

            await stopping.CancelAsync().ConfigureAwait(false);

            if (connection is SshMessageConnection current)
                await current.Close(Code, Reason).ConfigureAwait(false);

            try
            {
                await supervising.ConfigureAwait(false);
            }
            catch
            { }

            // A connection of its own; one it was given goes on for whoever else is on it.
            if (sshClientIsOwn && sshClient is SSHClient ssh)
                await ssh.DisposeAsync().ConfigureAwait(false);

            stopping.Dispose();

        }

        #endregion

        #region DisposeAsync()

        /// <summary>
        /// End the connection (going away), and connect no more.
        /// </summary>
        public async ValueTask DisposeAsync()
        {
            await Close(MessageCloseCode.GoingAway).ConfigureAwait(false);
        }

        #endregion


        #region (private) ConnectOnceAsync(CancellationToken)

        private async Task<SshMessageConnection> ConnectOnceAsync(CancellationToken CancellationToken)
        {

            await connectLock.WaitAsync(CancellationToken).ConfigureAwait(false);

            try
            {

                // A connection of its own, or the one it is given - which is somebody else's to close.
                var own = Options.Connection is null;

                var ssh = Options.Connection is Func<CancellationToken, ValueTask<SSHClient>> given
                              ? await given(CancellationToken).ConfigureAwait(false)
                              : await SSHClient.Connect(Options.Host, Options.Port, Options.Ssh!, CancellationToken).ConfigureAwait(false);

                SshMuxChannel? opened = null;

                try
                {

                    var channel = opened = await ssh.OpenSubsystem(Options.Subsystem, CancellationToken).ConfigureAwait(false);
                    var hello   = SshMessageHello.Create(Options.Subprotocols, Options.MaxMessageSizeIn, Options.HelloProperties);

                    await channel.SendDataAsync(SshMessageFraming.Encode(SshMessageFrameType.Hello, hello.ToBytes()), CancellationToken).ConfigureAwait(false);

                    SshMessageFrame? answer;

                    using (var welcomeWithin = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken))
                    {

                        welcomeWithin.CancelAfter(Options.WelcomeTimeout);

                        try
                        {
                            answer = await SshMessageFraming.ReadAsync(channel.Input, 0, welcomeWithin.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (!CancellationToken.IsCancellationRequested)
                        {
                            throw new TimeoutException($"The server did not answer the HELLO within {Options.WelcomeTimeout.TotalSeconds:0.###} s.");
                        }

                    }

                    if (answer is not SshMessageFrame frame)
                        throw new SshMessageProtocolException(MessageCloseCode.ProtocolError, "The server closed the subsystem before it answered the HELLO.");

                    if (frame.Type == SshMessageFrameType.Refused)
                    {
                        var (code, description, retryAfter) = SshMessageRefusal.Decode(frame.Payload);

                        // Counted here, where every attempt passes - also those of a caller that tries again by itself.
                        if (code == SshMessageRefusal.ConnectionExists)
                            Interlocked.Increment(ref duplicateRefusals);

                        throw new SshMessageRefusedException(code, description, retryAfter);
                    }

                    if (frame.Type != SshMessageFrameType.Welcome)
                        throw new SshMessageProtocolException(MessageCloseCode.ProtocolError, $"The server answered the HELLO with a frame of kind 0x{(Byte) frame.Type:x2}.");

                    var welcome = SshMessageWelcome.Parse(frame.Payload);

                    // A server may choose none, unless one is required, but not one that was not offered.
                    var wrong   = welcome.Subprotocol is String chosen
                                      ? hello.Subprotocols.Contains(chosen, StringComparer.Ordinal)
                                            ? null
                                            : $"The server chose the subprotocol '{chosen}', which was not offered."
                                      : Options.RequireSubprotocol
                                            ? "The server chose no subprotocol."
                                            : null;

                    if (wrong is not null)
                    {

                        // The server takes the connection for made: it is told why it ends. The channel is closed
                        // before the SSH connection is, which could otherwise overtake the CLOSE.
                        try
                        {
                            await channel.SendDataAsync(SshMessageFraming.Encode(SshMessageFrameType.Close, SshMessageFraming.EncodeClose(MessageCloseCode.ProtocolError, wrong)), CancellationToken).ConfigureAwait(false);
                            await channel.CloseAsync(CancellationToken).ConfigureAwait(false);
                        }
                        catch (Exception exception) when (exception is not OperationCanceledException)
                        { }

                        throw new SshMessageProtocolException(MessageCloseCode.ProtocolError, wrong);

                    }

                    var made = new SshMessageConnection(
                                   this,
                                   ConnectionRole.Client,
                                   Options.Subsystem,
                                   ssh.Username,
                                   null,
                                   ssh.ServerHostKey,
                                   channel,
                                   ssh.LocalSocket  ?? IPSocket.Zero,
                                   ssh.RemoteSocket ?? IPSocket.Zero,
                                   hello,
                                   welcome,
                                   Options.MaxMessageSizeIn,
                                   Math.Min(Options.MaxMessageSizeOut, welcome.MaxMessageSize ?? Options.MaxMessageSizeOut)
                               ) {
                                   CloseTimeout = Options.CloseTimeout
                               };

                    // The connection before - ended, or it would not be replaced - and its SSH client go.
                    var previous    = sshClient;
                    var previousOwn = sshClientIsOwn;

                    sshClient       = ssh;
                    sshClientIsOwn  = own;
                    connection      = made;

                    Volatile.Write(ref duplicateRefusals, 0);

                    if (previousOwn && previous is not null && !ReferenceEquals(previous, ssh))
                        await previous.DisposeAsync().ConfigureAwait(false);

                    // From here on the channel is the connection's, which closes it when it ends.
                    opened = null;

                    await RaiseNewConnection(made, CancellationToken).ConfigureAwait(false);

                    supervising = SuperviseAsync(made, ssh, own);

                    return made;

                }
                catch
                {

                    if (own)
                        await ssh.DisposeAsync().ConfigureAwait(false);

                    // On a connection it was given, the channel is all it opened, and all it closes.
                    else if (opened is not null)
                    {
                        try   { await opened.CloseAsync(CancellationToken.None).ConfigureAwait(false); }
                        catch { }
                    }

                    throw;

                }

            }
            finally
            {
                connectLock.Release();
            }

        }

        #endregion

        #region (private) SuperviseAsync(Connection, Ssh, Own)

        /// <summary>
        /// Read the connection's messages until it ends; then tell, and - where the client was not
        /// stopped and has a reconnect policy - connect again.
        /// </summary>
        /// <param name="Connection">The connection of the messages.</param>
        /// <param name="Ssh">The SSH connection it goes over.</param>
        /// <param name="Own">Whether that is the client's own, to close when the messages end.</param>
        private async Task SuperviseAsync(SshMessageConnection  Connection,
                                          SSHClient             Ssh,
                                          Boolean               Own)
        {

            await Task.Yield();

            var pinging = Options.PingEvery is TimeSpan every
                              ? SshMessageServer.PingAsync(Connection, every, Options.MaxOutstandingPings)
                              : Task.CompletedTask;

            // Link directly to Ssh.EndedToken so disposing `gone` unregisters cleanly without
            // accumulating ContinueWith continuations on Ssh.Closed across reconnects over a shared connection.
            using (var gone = CancellationTokenSource.CreateLinkedTokenSource(stopping.Token, Ssh.EndedToken))
            {
                await Connection.RunAsync(gone.Token).ConfigureAwait(false);
            }

            await pinging.ConfigureAwait(false);

            await RaiseConnectionClosed(Connection,
                                        Connection.CloseInfo ?? new SshMessageCloseInfo(null, null, ByPeer: true),
                                        CancellationToken.None).ConfigureAwait(false);

            // A connection it was given goes on: the channel ended, and whoever else is on it stays.
            if (Own)
                await Ssh.DisposeAsync().ConfigureAwait(false);

            // A server that judged another connection of the identity said so in its CLOSE: 4000, a newer
            // connection took this one's place; 4001, this one did not answer its probe.
            var close      = Connection.CloseInfo;
            var duplicate  = close is { ByPeer: true, Code: MessageCloseCode.Superseded   } ? WebSocketDuplicateSignal.Superseded
                           : close is { ByPeer: true, Code: MessageCloseCode.Unresponsive } ? WebSocketDuplicateSignal.Unresponsive
                           : (WebSocketDuplicateSignal?) null;

            if (Volatile.Read(ref stopped) != 0 || Options.Reconnect is not WebSocketClientReconnectPolicy policy)
            {

                if (duplicate is WebSocketDuplicateSignal said)
                    await RaiseDuplicateSignal(said, null).ConfigureAwait(false);

                return;

            }

            // Superseded, the client stays away for the policy's SupersededBackOff: coming back at once, two
            // clients of one identity under "Replace" took each other's place every second for as long as both ran.
            var delay = duplicate == WebSocketDuplicateSignal.Superseded
                            ? policy.DelayAfterSuperseded(1)
                            : policy.DelayForAttempt     (1);

            if (duplicate is WebSocketDuplicateSignal signal)
                await RaiseDuplicateSignal(signal, delay).ConfigureAwait(false);

            for (var attempt = 1u; Volatile.Read(ref stopped) == 0; attempt++)
            {

                try
                {
                    await Task.Delay(delay, stopping.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }

                try
                {
                    // Supervised by the next SuperviseAsync from here on.
                    await ConnectOnceAsync(stopping.Token).ConfigureAwait(false);
                    return;
                }
                catch (OperationCanceledException) when (stopping.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception exception)
                {

                    var last = policy.MaxAttempts is UInt32 max && attempt >= max;

                    // A server that refused with a "retryAfter" is not asked again before then.
                    delay    = policy.DelayForAttempt(attempt + 1, (exception as SshMessageRefusedException)?.RetryAfter);

                    await RaiseConnectFailed(exception, attempt, last ? null : delay).ConfigureAwait(false);

                    if (IsDuplicateRefusal(exception))
                        await RaiseDuplicateSignal(WebSocketDuplicateSignal.Refused, last ? null : delay).ConfigureAwait(false);

                    if (last)
                        return;

                }

            }

        }

        #endregion

        #region (static) IsDuplicateRefusal(Error)

        /// <summary>
        /// Whether the given error is a HELLO refused with "connection-exists": another connection of the
        /// client's identity is alive.
        /// </summary>
        /// <param name="Error">An error of connecting.</param>
        public static Boolean IsDuplicateRefusal(Exception Error)

            => (Error as SshMessageRefusedException ?? Error.GetBaseException() as SshMessageRefusedException)?.Code == SshMessageRefusal.ConnectionExists;

        #endregion

        #region (private) RaiseDuplicateSignal(Signal, NextAttemptIn)

        /// <summary>
        /// Log what the server told of another connection of the client's identity, and tell every handler
        /// of <see cref="OnDuplicateSignal"/>, one after the other.
        /// </summary>
        /// <param name="Signal">What the server said.</param>
        /// <param name="NextAttemptIn">When the next attempt is made; null where none is.</param>
        private async Task RaiseDuplicateSignal(WebSocketDuplicateSignal  Signal,
                                                TimeSpan?                 NextAttemptIn)
        {

            var refusals = DuplicateRefusalsInARow;

            Logger?.LogWarning("{Subsystem} at {Host}: {What}; {Next}.",
                               Options.Subsystem,
                               Options.Host,
                               Signal switch {
                                   WebSocketDuplicateSignal.Refused     => $"refused with \"connection-exists\" ({refusals} in a row): another connection of this identity is alive",
                                   WebSocketDuplicateSignal.Superseded  => "closed with 4000: a newer connection of this identity took its place",
                                   _                                    => "closed with 4001: it did not answer the server's probe"
                               },
                               NextAttemptIn is TimeSpan next
                                   ? $"next attempt in {next.TotalSeconds:0.#} s"
                                   : "no further attempt");

            if (OnDuplicateSignal is null)
                return;

            foreach (var handler in OnDuplicateSignal.GetInvocationList().Cast<OnSshMessageDuplicateSignalDelegate>())
            {
                try
                {
                    await handler(Timestamp.Now, this, Signal, refusals, NextAttemptIn, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    Logger?.LogWarning(exception, "A handler of {Event} failed.", nameof(OnDuplicateSignal));
                }
            }

        }

        #endregion

        #region (private) RaiseConnectFailed(Error, Attempt, NextAttemptIn)

        private async Task RaiseConnectFailed(Exception  Error,
                                              UInt32     Attempt,
                                              TimeSpan?  NextAttemptIn)
        {

            if (OnConnectFailed is null)
                return;

            foreach (var handler in OnConnectFailed.GetInvocationList().Cast<OnSshMessageConnectFailedDelegate>())
            {
                try
                {
                    await handler(Timestamp.Now, this, Error, Attempt, NextAttemptIn, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    Logger?.LogWarning(exception, "A handler of {Event} failed.", nameof(OnConnectFailed));
                }
            }

        }

        #endregion

    }

}
