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
using System.Collections.Immutable;
using System.Security.Cryptography;

using Microsoft.Extensions.Logging;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.Channels;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.WebSocket
{

    /// <summary>
    /// What a second connection of an identity that is still connected gets (white paper "EVQI Transport",
    /// section 12.3). "Newest wins" alone lets anyone with a station's credentials knock it off as often as
    /// they like, and two stations configured alike knock each other off in a loop; "oldest wins" alone
    /// locks a station out for as long as its server takes to notice that the old connection is dead.
    /// </summary>
    public enum WebSocketDuplicatePolicy
    {

        /// <summary>
        /// The old connections are closed with <see cref="WebSocketFrame.ClosingStatusCode.Superseded"/>, and
        /// the newcomer is answered 101: newest wins, whatever the old ones' state.
        /// </summary>
        Replace,

        /// <summary>
        /// The old connections are probed with a ping (<see cref="AWebSocketEndpoint.ProbeTimeout"/>). One
        /// that is alive keeps the identity, and the newcomer is answered 409 with a Retry-After; those that
        /// are not are closed with <see cref="WebSocketFrame.ClosingStatusCode.Unresponsive"/>, and the
        /// newcomer is answered 101. While a probe of an identity runs, a further newcomer of it is refused
        /// at once. The default.
        /// </summary>
        Probe,

        /// <summary>
        /// The newcomer is refused while the identity has a connection, alive or not: the server's own pings
        /// (<see cref="AWebSocketEndpoint.MaxOutstandingPings"/>) remove a dead one. For strict sites that
        /// accept being locked out after a path change until they do.
        /// </summary>
        KeepExisting,

        /// <summary>
        /// The newcomer is served beside the old connections, up to <see cref="AWebSocketEndpoint.MaxPerIdentity"/>:
        /// the channels of one channel session, say.
        /// </summary>
        Parallel

    }


    /// <summary>
    /// What became of a newcomer of an identity that had a connection already.
    /// </summary>
    public enum WebSocketDuplicateDecision
    {

        /// <summary>
        /// Served, and the old connections closed with <see cref="WebSocketFrame.ClosingStatusCode.Superseded"/>.
        /// </summary>
        Replaced,

        /// <summary>
        /// Served, after the old connections did not answer the probe and were closed with
        /// <see cref="WebSocketFrame.ClosingStatusCode.Unresponsive"/>.
        /// </summary>
        ReplacedUnresponsive,

        /// <summary>
        /// Served beside the old connections.
        /// </summary>
        ServedAlongside,

        /// <summary>
        /// Refused: an old connection is alive, or is kept regardless.
        /// </summary>
        Refused,

        /// <summary>
        /// Refused at once: a probe of the identity was running.
        /// </summary>
        RefusedWhileProbing,

        /// <summary>
        /// Refused: the identity has as many connections as <see cref="AWebSocketEndpoint.MaxPerIdentity"/> allows.
        /// </summary>
        RefusedOverLimit,

        /// <summary>
        /// Served at once, without a probe: it presented the continuity token of the connection it replaces,
        /// which was closed with <see cref="WebSocketFrame.ClosingStatusCode.Superseded"/> (white paper "EVQI
        /// Transport", section 12.5) - its own client, coming back.
        /// </summary>
        ReplacedByContinuity,

        /// <summary>
        /// Served: it presented the token of the identity's previous holder, and
        /// <see cref="AWebSocketEndpoint.PreferPreviousHolder"/> let it displace the client that held the
        /// identity meanwhile, closed with <see cref="WebSocketFrame.ClosingStatusCode.Superseded"/>.
        /// </summary>
        ReplacedByPreviousHolder

    }


    /// <summary>
    /// Whom a connection is of, as far as a second connection is concerned, and the policy for one where it
    /// differs from the server's <see cref="AWebSocketEndpoint.DuplicatePolicy"/>.
    /// </summary>
    /// <param name="Identity">Whom the connection is of. Compared as it is, ordinal.</param>
    /// <param name="Policy">The policy for a second connection of it, or null for the server's.</param>
    public readonly record struct WebSocketDuplicateIdentity(String                     Identity,
                                                             WebSocketDuplicatePolicy?  Policy   = null);


    /// <summary>
    /// A newcomer of an identity that had a connection already, and what became of it - for the node's log
    /// and its alarms (white paper "EVQI Transport", section 12.7).
    /// </summary>
    /// <param name="Identity">Whom the connections are of.</param>
    /// <param name="Policy">The policy that decided.</param>
    /// <param name="Decision">What it decided.</param>
    /// <param name="Existing">The identity's connections the newcomer found.</param>
    /// <param name="Newcomer">The newcomer's connection: who it authenticated as, and from where.</param>
    /// <param name="RetryAfter">What a refused newcomer was told about trying again.</param>
    /// <param name="Channel">The further channel of a channel session the connections are of (white paper "EVQI Transport", section 4.6), or null for the identity's control channel.</param>
    /// <param name="Proof">What the continuity token the newcomer presented named (section 12.5).</param>
    public sealed record WebSocketDuplicateConnection(String                                    Identity,
                                                      WebSocketDuplicatePolicy                  Policy,
                                                      WebSocketDuplicateDecision                Decision,
                                                      IReadOnlyList<WebSocketServerConnection>  Existing,
                                                      WebSocketServerConnection                 Newcomer,
                                                      TimeSpan?                                 RetryAfter,
                                                      String?                                   Channel   = null,
                                                      WebSocketContinuityProof                  Proof     = WebSocketContinuityProof.None)
    {

        /// <summary>
        /// Whether the identity changed hands while its holder was away: the newcomer presented the token of
        /// a connection of the identity that ended, while another client holds it now (T3 of section 12.5) -
        /// a high-severity alarm, whatever was decided.
        /// </summary>
        public Boolean ChangedHandsWhileAway
            => Proof == WebSocketContinuityProof.PreviousHolder;

    }


    /// <summary>
    /// A newcomer of an identity that had a connection already was decided about.
    /// </summary>
    public delegate Task OnWebSocketDuplicateConnectionDelegate(DateTimeOffset                Timestamp,
                                                                AWebSocketEndpoint            Sender,
                                                                WebSocketDuplicateConnection  Duplicate,
                                                                CancellationToken             CancellationToken);


    public abstract partial class AWebSocketEndpoint
    {

        #region Data

        private readonly ConcurrentDictionary<WebSocketServerConnection, String>                identities  = new (ReferenceEqualityComparer.Instance);
        private readonly ConcurrentDictionary<String, ImmutableList<WebSocketServerConnection>>  byIdentity  = new (StringComparer.Ordinal);
        private readonly ConcurrentDictionary<String, SemaphoreSlim>                             deciding    = new (StringComparer.Ordinal);
        private readonly ConcurrentDictionary<String, Byte>                                      probing     = new (StringComparer.Ordinal);
        private readonly ConcurrentDictionary<WebSocketServerConnection, ChannelOnBooks>         channelOf   = new (ReferenceEqualityComparer.Instance);

        /// <summary>
        /// A further channel of a channel session, on the books: whose it is, what its upgrade request said,
        /// and the control channel it came under, if this server serves that.
        /// </summary>
        private sealed record ChannelOnBooks(String                      Identity,
                                             WebSocketChannelHello       Hello,
                                             WebSocketServerConnection?  Control);

        #endregion

        #region Properties

        /// <summary>
        /// What a second connection of an identity that is still connected gets - see
        /// <see cref="WebSocketDuplicatePolicy"/>: <see cref="WebSocketDuplicatePolicy.Probe"/> by default. Only
        /// connections that <see cref="DuplicateIdentityOf"/> names an identity of are judged at all.
        /// </summary>
        public WebSocketDuplicatePolicy  DuplicatePolicy      { get; set; } = WebSocketDuplicatePolicy.Probe;

        /// <summary>
        /// How long a connection that is probed has to show it is alive: 3 seconds by default, well below the
        /// handshake timeout the newcomer waits through, and below what clients wait for a 101.
        /// </summary>
        public TimeSpan                  ProbeTimeout         { get; set; } = TimeSpan.FromSeconds(3);

        /// <summary>
        /// How many connections an identity may have under <see cref="WebSocketDuplicatePolicy.Parallel"/>;
        /// null for no limit.
        /// </summary>
        public UInt32?                   MaxPerIdentity       { get; set; }

        /// <summary>
        /// After how long a newcomer refused as a duplicate may try again: its 409 says this much and up to as
        /// much again in Retry-After, chosen at random, so that two clients of one identity do not come back
        /// in step. 30 seconds by default.
        /// </summary>
        public TimeSpan                  DuplicateRetryAfter  { get; set; } = TimeSpan.FromSeconds(30);

        #endregion

        #region Events

        /// <summary>
        /// A newcomer of an identity that had a connection already was decided about: replaced, served
        /// alongside or refused.
        /// </summary>
        public event OnWebSocketDuplicateConnectionDelegate?  OnDuplicateConnection;

        #endregion


        #region ConnectionsOf(Identity)

        /// <summary>
        /// The connections of the given identity served now: one, as a rule; more under
        /// <see cref="WebSocketDuplicatePolicy.Parallel"/>. Its control channel's, where it has a channel
        /// session: a further channel is on books of its own (<see cref="ConnectionsOf(String, String)"/>).
        /// </summary>
        /// <param name="Identity">The identity, as <see cref="DuplicateIdentityOf"/> named it.</param>
        public IReadOnlyList<WebSocketServerConnection> ConnectionsOf(String Identity)

            => byIdentity.TryGetValue(Identity, out var current)
                   ? current
                   : [];

        #endregion

        #region ConnectionsOf(Identity, Channel)

        /// <summary>
        /// The connections of the given further channel of the given identity served now (white paper "EVQI
        /// Transport", section 4.6): one, as a rule.
        /// </summary>
        /// <param name="Identity">The identity, as <see cref="DuplicateIdentityOf"/> named it.</param>
        /// <param name="Channel">The channel's name, as its EVQI-Channel header says it; null for the control channel.</param>
        public IReadOnlyList<WebSocketServerConnection> ConnectionsOf(String   Identity,
                                                                      String?  Channel)

            => ConnectionsOf(ChannelWire.BooksOf(Identity, Channel));

        #endregion

        #region ChannelOf(Connection)

        /// <summary>
        /// What the given connection's upgrade request said of the further channel it is - its name, class
        /// and representation, its session token and its ticket - while it is served; null for a control
        /// channel, and for a connection not judged by an identity.
        /// </summary>
        /// <remarks>
        /// The session token and the ticket are the application's to check: the server only reads them.
        /// </remarks>
        /// <param name="Connection">A connection of this server.</param>
        public WebSocketChannelHello? ChannelOf(WebSocketServerConnection Connection)

            => channelOf.TryGetValue(Connection, out var channel)
                   ? channel.Hello
                   : null;

        #endregion

        #region ChannelsOf(Control)

        /// <summary>
        /// The further channels served now that came under the given control channel: those that end when it
        /// ends.
        /// </summary>
        /// <param name="Control">A control channel's connection of this server.</param>
        public IReadOnlyList<WebSocketServerConnection> ChannelsOf(WebSocketServerConnection Control)

            => [.. channelOf.Where (channel => ReferenceEquals(channel.Value.Control, Control)).
                             Select(channel => channel.Key)];

        #endregion

        #region IdentityOf(Connection)

        /// <summary>
        /// The identity the given connection is of, while it is served - or null, where it was not judged
        /// by one.
        /// </summary>
        /// <param name="Connection">A connection of this server.</param>
        public String? IdentityOf(WebSocketServerConnection Connection)

            => channelOf.TryGetValue(Connection, out var channel)
                   ? channel.Identity
                   : identities.TryGetValue(Connection, out var identity)
                         ? identity
                         : null;

        #endregion

        #region (protected virtual) DuplicateIdentityOf(Connection, Request)

        /// <summary>
        /// Whom the given connection is of, as far as a second connection is concerned - or null, where it is
        /// not to be judged by an identity at all. Asked once the client has authenticated, before its 101.
        /// </summary>
        /// <remarks>
        /// None by default, and so a server of its own changes nothing. Which identity is right is the
        /// application's to say: for OCPP, the pair of who authenticated and which networking node it
        /// connects as (white paper "EVQI Transport", section 12.3), as neither alone will do.
        /// </remarks>
        /// <param name="Connection">The newcomer's connection, with its <see cref="WebSocketServerConnection.Login"/>.</param>
        /// <param name="Request">Its upgrade request.</param>
        protected virtual WebSocketDuplicateIdentity? DuplicateIdentityOf(WebSocketServerConnection  Connection,
                                                                          HTTPRequest                Request)

            => null;

        #endregion

        #region ProbeAsync(Connection, Timeout, CancellationToken = default)

        /// <summary>
        /// Whether the given connection is alive: a ping of 16 random bytes, answered within the given time by
        /// a pong of the same payload, or by any frame other than a pong.
        /// </summary>
        /// <param name="Connection">A connection of this server.</param>
        /// <param name="Timeout">How long it has to answer.</param>
        /// <param name="CancellationToken">An optional cancellation token: cancelled, the probe throws.</param>
        public async Task<Boolean> ProbeAsync(WebSocketServerConnection  Connection,
                                              TimeSpan                   Timeout,
                                              CancellationToken          CancellationToken   = default)
        {

            if (Connection.IsClosed)
                return false;

            var payload   = RandomNumberGenerator.GetBytes(16);
            var answered  = Connection.Probing(payload);

            try
            {

                var sent = await SendWebSocketFrame(
                                     Connection,
                                     WebSocketFrame.Ping(payload),
                                     EventTracking_Id.New,
                                     CancellationToken
                                 ).ConfigureAwait(false);

                if (sent != SentStatus.Success)
                    return false;

                await answered.WaitAsync(Timeout, CancellationToken).ConfigureAwait(false);

                return true;

            }
            catch (TimeoutException)
            {
                return false;
            }
            finally
            {
                Connection.ProbeOver();
            }

        }

        #endregion


        #region (private) AdmitAsync(Connection, Request, CancellationToken)

        /// <summary>
        /// Whether a newcomer that authenticated is let in as far as its identity goes: null where it is, and
        /// is then on the books of its identity; otherwise the answer that refuses it.
        /// </summary>
        /// <remarks>
        /// One newcomer of an identity is decided about at a time, and its connection is on the books before
        /// the next one is decided about. While a probe runs, the next is not kept waiting but refused at once.
        /// </remarks>
        private async Task<HTTPResponse?> AdmitAsync(WebSocketServerConnection  Connection,
                                                     HTTPRequest                Request,
                                                     CancellationToken          CancellationToken)
        {

            WebSocketDuplicateIdentity? judged;

            // An override is somebody else's code. What it throws refuses the
            // newcomer as the server's fault, as a failing authentication does.
            try
            {
                judged = DuplicateIdentityOf(Connection, Request);
            }
            catch (Exception e)
            {

                Logger.LogError(e, "Exception while naming the identity of the WebSocket upgrade from {RemoteSocket}.", Connection.RemoteSocket);

                return new HTTPResponse.Builder(Request) {
                           HTTPStatusCode  = HTTPStatusCode.InternalServerError,
                           Server          = HTTPServiceName,
                           Connection      = ConnectionType.Close,
                           ContentType     = HTTPContentType.Text.PLAIN,
                           Content         = "WebSocket identity failed.".ToUTF8Bytes()
                       }.AsImmutable;

            }

            if (judged is not WebSocketDuplicateIdentity who)
                return null;

            var identity = who.Identity;
            var policy   = who.Policy ?? DuplicatePolicy;

            // A further channel of a channel session (white paper "EVQI Transport", section 4.6) is judged on
            // books of its own: it is no second connection of its control channel, nor the control channel a
            // second connection of it - while a second of the same channel is one, as a second control channel
            // is.
            WebSocketChannelHello? channel;

            try
            {
                channel = WebSocketChannelHello.Read(Request);
            }
            catch (FormatException invalid)
            {

                Logger.LogWarning("The WebSocket upgrade of {Identity} from {RemoteSocket} names its channel wrongly: {Why}", identity, Connection.RemoteSocket, invalid.Message);

                return new HTTPResponse.Builder(Request) {
                           HTTPStatusCode  = HTTPStatusCode.BadRequest,
                           Server          = HTTPServiceName,
                           Connection      = ConnectionType.Close,
                           ContentType     = HTTPContentType.Text.PLAIN,
                           Content         = invalid.Message.ToUTF8Bytes()
                       }.AsImmutable;

            }

            var books    = ChannelWire.BooksOf(identity, channel?.Name);
            var whose    = channel is null
                               ? $"'{identity}'"
                               : $"the channel '{channel.Name}' of '{identity}'";
            var Whose    = channel is null
                               ? whose
                               : $"The channel '{channel.Name}' of '{identity}'";

            // A token is looked at before anything touches the identity's books: one that names its current
            // connection waits for the gate rather than being turned away while that connection is probed.
            // Under Replace, the newest wins anyway, and a token has nothing to decide.
            String? presented = null;
            var proof    = policy == WebSocketDuplicatePolicy.Replace
                               ? WebSocketContinuityProof.None
                               : PresentedProof(Connection, Request, books, out presented);

            if (probing.ContainsKey(books) && proof != WebSocketContinuityProof.CurrentConnection)
                return await RefuseDuplicateAsync(Connection, Request, identity, channel?.Name, policy, WebSocketDuplicateDecision.RefusedWhileProbing, ConnectionsOf(books),
                                                  $"Another connection of {whose} is being checked.").ConfigureAwait(false);

            var gate = deciding.GetOrAdd(books, _ => new SemaphoreSlim(1, 1));

            try
            {
                await gate.WaitAsync(CancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return CalledOff(Request);
            }

            WebSocketDuplicateConnection?  duplicate  = null;
            HTTPResponse?                  refusal    = null;

            try
            {

                var existing = ConnectionsOf(books).Where(old => old.IsAlive && !old.IsClosed).ToArray();

                // Asked again behind the gate: the connection the token named may have gone meanwhile.
                if (presented is not null)
                    proof = PresentedProof(Connection, Request, books, out presented);

                if (existing.Length > 0)
                {

                    var (decision, replaced, code) = await DecideAsync(books, policy, existing, proof, presented, CancellationToken).ConfigureAwait(false);

                    if (decision is WebSocketDuplicateDecision.Refused or WebSocketDuplicateDecision.RefusedOverLimit)
                    {

                        var retryAfter = RetryAfterOfADuplicate();

                        refusal   = DuplicateRefusal(Request,
                                                     decision == WebSocketDuplicateDecision.RefusedOverLimit
                                                         ? $"{Whose} has as many connections as it may."
                                                         : $"{Whose} has a connection that is alive.",
                                                     retryAfter);

                        duplicate = new WebSocketDuplicateConnection(identity, policy, decision, existing, Connection, retryAfter, channel?.Name, proof);

                    }

                    else
                    {

                        // Off the books at once, so that nothing more goes to them; closed without holding
                        // the newcomer up, as one that stopped reading may take long to take its close.
                        foreach (var old in replaced)
                        {
                            old.IsAlive = false;
                            ForgetIdentityOf(old);
                            // A control channel replaced takes its session with it: its further channels.
                            // They are ended first, as superseded: the close of the old control channel
                            // can end its loop at once, and that would end them as gone instead.
                            EndChannelsOf(old, Replaced: true);
                            _ = EndReplacedAsync(old, code!.Value);
                        }

                        duplicate = new WebSocketDuplicateConnection(identity, policy, decision, existing, Connection, null, channel?.Name, proof);

                    }

                }

                if (refusal is null)
                {

                    // Under the control channel served now, which it ends with: a channel opens only after
                    // its control channel negotiated it. One that came to this server without (its control
                    // channel served elsewhere) is under none.
                    if (channel is not null)
                        channelOf[Connection] = new ChannelOnBooks(identity,
                                                                   channel,
                                                                   ConnectionsOf(identity).FirstOrDefault(control => control.IsAlive && !control.IsClosed));

                    identities[Connection] = books;
                    Register(books, Connection);

                    // The token presented has done its work, and the newcomer gets its own.
                    UseToken(presented);
                    GiveToken(books, Connection);

                }

            }
            catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
            {
                return CalledOff(Request);
            }
            finally
            {
                gate.Release();
            }

            if (duplicate is not null)
                await RaiseDuplicateConnection(duplicate).ConfigureAwait(false);

            return refusal;

        }

        #endregion

        #region (private) DecideAsync(Identity, Policy, Existing, CancellationToken)

        /// <summary>
        /// What the policy makes of a newcomer of an identity that has the given live connections: the
        /// decision, the connections to close, and the close code to close them with.
        /// </summary>
        private async Task<(WebSocketDuplicateDecision Decision, WebSocketServerConnection[] Replaced, WebSocketFrame.ClosingStatusCode? Code)>

            DecideAsync(String                       Identity,
                        WebSocketDuplicatePolicy     Policy,
                        WebSocketServerConnection[]  Existing,
                        WebSocketContinuityProof     Proof,
                        String?                      Token,
                        CancellationToken            CancellationToken)

        {

            // Proof of continuity replaces at once, under every policy: the connection the token names, and
            // no other - under Parallel, its siblings stay.
            if (Proof == WebSocketContinuityProof.CurrentConnection &&
                Token is not null &&
                ConnectionOfToken(Token) is WebSocketServerConnection named &&
                Existing.Contains(named))
            {
                return (WebSocketDuplicateDecision.ReplacedByContinuity, [ named ], WebSocketFrame.ClosingStatusCode.Superseded);
            }

            // The previous holder, back while another holds the identity: an alarm either way (raised with the
            // decision), and its way only where the site prefers it.
            if (Proof == WebSocketContinuityProof.PreviousHolder && PreferPreviousHolder)
                return (WebSocketDuplicateDecision.ReplacedByPreviousHolder, Existing, WebSocketFrame.ClosingStatusCode.Superseded);

            switch (Policy)
            {

                case WebSocketDuplicatePolicy.Replace:
                    return (WebSocketDuplicateDecision.Replaced, Existing, WebSocketFrame.ClosingStatusCode.Superseded);

                case WebSocketDuplicatePolicy.KeepExisting:
                    return (WebSocketDuplicateDecision.Refused, [], null);

                case WebSocketDuplicatePolicy.Parallel:
                    return MaxPerIdentity is UInt32 most && Existing.Length >= most
                               ? (WebSocketDuplicateDecision.RefusedOverLimit, [], null)
                               : (WebSocketDuplicateDecision.ServedAlongside,  [], null);

                default:

                    probing.TryAdd(Identity, 0);

                    try
                    {

                        var answered = await Task.WhenAll(Existing.Select(old => ProbeAsync(old, ProbeTimeout, CancellationToken))).ConfigureAwait(false);

                        return answered.Any(alive => alive)
                                   ? (WebSocketDuplicateDecision.Refused,              [],       null)
                                   : (WebSocketDuplicateDecision.ReplacedUnresponsive, Existing, WebSocketFrame.ClosingStatusCode.Unresponsive);

                    }
                    finally
                    {
                        probing.TryRemove(Identity, out _);
                    }

            }

        }

        #endregion

        #region (private) RefuseDuplicateAsync(Connection, Request, Identity, Channel, Policy, Decision, Existing, Description)

        /// <summary>
        /// The refusal of a newcomer decided about without waiting for the gate of its identity - and say so.
        /// </summary>
        private async Task<HTTPResponse> RefuseDuplicateAsync(WebSocketServerConnection                 Connection,
                                                              HTTPRequest                               Request,
                                                              String                                    Identity,
                                                              String?                                   Channel,
                                                              WebSocketDuplicatePolicy                  Policy,
                                                              WebSocketDuplicateDecision                Decision,
                                                              IReadOnlyList<WebSocketServerConnection>  Existing,
                                                              String                                    Description)
        {

            var retryAfter = RetryAfterOfADuplicate();

            await RaiseDuplicateConnection(new WebSocketDuplicateConnection(Identity, Policy, Decision, Existing, Connection, retryAfter, Channel)).ConfigureAwait(false);

            return DuplicateRefusal(Request, Description, retryAfter);

        }

        #endregion

        #region (private) RetryAfterOfADuplicate()

        /// <summary>
        /// A time to try again after, in whole seconds, between <see cref="DuplicateRetryAfter"/> and twice that.
        /// </summary>
        private TimeSpan RetryAfterOfADuplicate()

            => TimeSpan.FromSeconds(Math.Ceiling(DuplicateRetryAfter.TotalSeconds + Random.Shared.NextDouble() * DuplicateRetryAfter.TotalSeconds));

        #endregion

        #region (private) DuplicateRefusal(Request, Description, RetryAfter)

        /// <summary>
        /// 409 Conflict with a Retry-After: another connection of the identity is alive (white paper
        /// "EVQI Transport", section 12.6). Not 429 or 403: it says what is wrong, and clients do not take it
        /// as final.
        /// </summary>
        private HTTPResponse DuplicateRefusal(HTTPRequest  Request,
                                              String       Description,
                                              TimeSpan     RetryAfter)

            => new HTTPResponse.Builder(Request) {
                   HTTPStatusCode  = HTTPStatusCode.Conflict,
                   Server          = HTTPServiceName,
                   Connection      = ConnectionType.Close,
                   RetryAfter      = ((UInt64) RetryAfter.TotalSeconds).ToString(),
                   ContentType     = HTTPContentType.Text.PLAIN,
                   Content         = Description.ToUTF8Bytes()
               }.AsImmutable;

        #endregion

        #region (private static) EndReplacedAsync(Connection, Code)

        /// <summary>
        /// Close a replaced connection with the given code.
        /// </summary>
        private static async Task EndReplacedAsync(WebSocketServerConnection         Connection,
                                                   WebSocketFrame.ClosingStatusCode  Code)
        {
            try
            {
                await Connection.Close(Code,
                                       Code == WebSocketFrame.ClosingStatusCode.Superseded
                                           ? "Superseded by a newer connection of the same identity."
                                           : "Did not answer, and was replaced by a newer connection of the same identity.").ConfigureAwait(false);
            }
            catch
            { }
        }

        #endregion

        #region (private) Register(Identity, Connection) / Forget(Identity, Connection) / ForgetIdentityOf(Connection)

        /// <summary>
        /// Put the connection on the books of its identity.
        /// </summary>
        private void Register(String                     Identity,
                              WebSocketServerConnection  Connection)

            => byIdentity.AddOrUpdate(Identity,
                                      _        => [ Connection ],
                                      (_, all) => all.Add(Connection));

        /// <summary>
        /// Take the connection off the books of its identity - and no other one: a connection that was
        /// replaced ends after its successor was registered, and its end is not the successor's.
        /// </summary>
        private void Forget(String                     Identity,
                            WebSocketServerConnection  Connection)
        {

            while (byIdentity.TryGetValue(Identity, out var current) &&
                   current.Any(registered => ReferenceEquals(registered, Connection)))
            {

                var rest = current.RemoveAll(registered => ReferenceEquals(registered, Connection));

                if (rest.IsEmpty
                        ? byIdentity.TryRemove(KeyValuePair.Create(Identity, current))
                        : byIdentity.TryUpdate(Identity, rest, current))
                {
                    return;
                }

            }

        }

        /// <summary>
        /// Take the connection off the books of whatever identity it is of.
        /// </summary>
        private void ForgetIdentityOf(WebSocketServerConnection Connection)
        {

            channelOf.TryRemove(Connection, out _);

            if (identities.TryRemove(Connection, out var identity))
                Forget(identity, Connection);

            TokenEnded(Connection);

        }

        #endregion

        #region (private) EndChannelsOf(Control, Replaced)

        /// <summary>
        /// End the further channels that came under the given control channel, which ended or was replaced:
        /// over HTTP/1.x the session lives as long as its control channel does (white paper "EVQI Transport",
        /// section 4.5), and its channels would otherwise stay behind, orphaned.
        /// </summary>
        /// <remarks>
        /// Closed with <see cref="WebSocketFrame.ClosingStatusCode.Superseded"/> where a newer session of the
        /// identity replaced theirs, and with <see cref="WebSocketFrame.ClosingStatusCode.GoingAway"/> where
        /// their control channel went.
        /// </remarks>
        /// <param name="Control">A connection that ended or was replaced.</param>
        /// <param name="Replaced">Whether it was replaced.</param>
        private void EndChannelsOf(WebSocketServerConnection  Control,
                                   Boolean                    Replaced)
        {

            foreach (var (connection, channel) in channelOf)
            {

                if (!ReferenceEquals(channel.Control, Control) ||
                    !channelOf.TryRemove(KeyValuePair.Create(connection, channel)))
                {
                    continue;
                }

                connection.IsAlive = false;
                ForgetIdentityOf(connection);

                _ = EndChannelAsync(connection,
                                    Replaced
                                        ? WebSocketFrame.ClosingStatusCode.Superseded
                                        : WebSocketFrame.ClosingStatusCode.GoingAway,
                                    Replaced
                                        ? $"The session of '{channel.Identity}' was replaced by a newer one."
                                        : $"The control channel of '{channel.Identity}' is gone.");

            }

        }

        private static async Task EndChannelAsync(WebSocketServerConnection         Connection,
                                                  WebSocketFrame.ClosingStatusCode  Code,
                                                  String                            Reason)
        {
            try
            {
                await Connection.Close(Code, Reason).ConfigureAwait(false);
            }
            catch
            { }
        }

        #endregion

        #region (private) RaiseDuplicateConnection(Duplicate)

        /// <summary>
        /// Log the decision - in every build, as a takeover and a refusal are what an operator has to see -
        /// and run every handler of <see cref="OnDuplicateConnection"/>, one after the other: one that fails
        /// is logged, and the others run on.
        /// </summary>
        private async Task RaiseDuplicateConnection(WebSocketDuplicateConnection Duplicate)
        {

            var level = Duplicate.ChangedHandsWhileAway
                            ? LogLevel.Critical
                            : Duplicate.Decision is WebSocketDuplicateDecision.ServedAlongside or WebSocketDuplicateDecision.ReplacedByContinuity
                                  ? LogLevel.Information
                                  : LogLevel.Warning;

            if (Duplicate.ChangedHandsWhileAway)
                Logger.LogCritical("The WebSocket identity {Identity} changed hands while its holder was away: its previous holder came back from {RemoteSocket} with its continuity token while {ExistingRemoteSockets} held it.",
                                   Duplicate.Identity,
                                   Duplicate.Newcomer.RemoteSocket,
                                   String.Join(", ", Duplicate.Existing.Select(existing => existing.RemoteSocket.ToString())));

            Logger.Log(level,
                       "A second WebSocket connection of {Identity}{Channel} from {RemoteSocket}, authenticated as {Login}, while {Existing} connection(s) from {ExistingRemoteSockets}: {Decision} under {Policy}{RetryAfter}.",
                       Duplicate.Identity,
                       Duplicate.Channel is String channelName
                           ? $", channel '{channelName}',"
                           : "",
                       Duplicate.Newcomer.RemoteSocket,
                       Duplicate.Newcomer.Login ?? "nobody",
                       Duplicate.Existing.Count,
                       String.Join(", ", Duplicate.Existing.Select(existing => existing.RemoteSocket.ToString())),
                       Duplicate.Decision,
                       Duplicate.Policy,
                       Duplicate.RetryAfter is TimeSpan retryAfter
                           ? $", to try again after {retryAfter.TotalSeconds:0} s"
                           : "");

            if (OnDuplicateConnection is null)
                return;

            foreach (var handler in OnDuplicateConnection.GetInvocationList().Cast<OnWebSocketDuplicateConnectionDelegate>())
            {
                try
                {
                    await handler(Timestamp.Now, this, Duplicate, CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    Logger.LogWarning(exception, "A handler of {Event} failed.", nameof(OnDuplicateConnection));
                }
            }

        }

        #endregion

    }

}
