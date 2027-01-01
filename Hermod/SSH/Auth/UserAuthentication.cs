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
using System.Buffers;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH
{

    /// <summary>
    /// Drives the SSH authentication protocol (RFC 4252) over an established <see cref="SshTransport"/>:
    /// the <c>ssh-userauth</c> service request/accept, the <c>publickey</c> method with the query-then-sign
    /// flow, the authentication banner and success/failure handling.
    /// </summary>
    public static class UserAuthentication
    {

        #region Constants

        /// <summary>
        /// The authentication service name requested after the transport is up.
        /// </summary>
        public const String AuthService        = "ssh-userauth";

        /// <summary>
        /// The service a successful authentication grants access to (the connection protocol).
        /// </summary>
        public const String ConnectionService  = "ssh-connection";

        /// <summary>
        /// The <c>publickey</c> authentication method (RFC 4252 §7).
        /// </summary>
        public const String PublicKeyMethod     = "publickey";

        /// <summary>
        /// The <c>password</c> authentication method (RFC 4252 §8).
        /// </summary>
        public const String PasswordMethod       = "password";

        /// <summary>
        /// The <c>keyboard-interactive</c> authentication method (RFC 4256) — carries TOTP prompts.
        /// </summary>
        public const String KeyboardInteractiveMethod = "keyboard-interactive";

        /// <summary>
        /// The <c>totp@open.charging.cloud</c> method: a time-based one-time password bound to the connection
        /// by its keying material exporter, so that one read on the way - or by a server that is not the one
        /// meant - opens no other connection. See <see cref="SshSessionBoundTotp"/>.
        /// </summary>
        public const String SessionBoundTotpMethod = "totp@open.charging.cloud";

        /// <summary>
        /// The <c>none</c> method — used only to probe which methods the server will accept.
        /// </summary>
        public const String NoneMethod          = "none";

        /// <summary>
        /// The most requests a client may make before it is in, whatever they are: a question for the methods
        /// or for a key costs no attempt, and would be answered for ever. As OpenSSH's.
        /// </summary>
        private const Int32  MaxRequests         = 1024;

        #endregion


        #region ServerAuthenticateAsync(Transport, Authenticator, Banner = null, MaxAuthTries = 6, CancellationToken = default)

        /// <summary>
        /// Run the server side of authentication: accept the <c>ssh-userauth</c> service, optionally send a
        /// banner, then evaluate <c>publickey</c> requests until one succeeds or the attempt budget is spent.
        /// </summary>
        /// <param name="Transport">The established transport.</param>
        /// <param name="Authenticator">The authentication policy.</param>
        /// <param name="Banner">An optional pre-auth banner (SSH_MSG_USERAUTH_BANNER).</param>
        /// <param name="MaxAuthTries">The maximum number of failed attempts before disconnecting.</param>
        /// <param name="AuditSink">Where the attempts are recorded, and who is let in.</param>
        /// <param name="Client">The address of the client, which a password guess is asked about with; null where it can not be told.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        /// <exception cref="SshAuthenticationException">The client did not authenticate.</exception>
        /// <exception cref="SshAuditException">The client did, and the audit sink failed to record it.</exception>
        public static async ValueTask<SshAuthResult> ServerAuthenticateAsync(SshTransport           Transport,
                                                                             ISshUserAuthenticator  Authenticator,
                                                                             String?                Banner             = null,
                                                                             Int32                  MaxAuthTries       = 6,
                                                                             ISshAuditSink?         AuditSink          = null,
                                                                             TimeProvider?          TimeProvider       = null,
                                                                             System.Net.IPAddress?  Client             = null,
                                                                             CancellationToken      CancellationToken  = default)
        {

            var clock = TimeProvider ?? System.TimeProvider.System;

            // 1. Wait for SERVICE_REQUEST("ssh-userauth") — skipping a client-sent EXT_INFO.
            await ExpectServiceRequestAsync(Transport, CancellationToken).ConfigureAwait(false);
            await Transport.SendPacketAsync(BuildServiceAccept(AuthService), CancellationToken).ConfigureAwait(false);

            if (Banner is not null)
            {
                await Transport.SendPacketAsync(BuildBanner(Banner), CancellationToken).ConfigureAwait(false);
                await EmitAsync(AuditSink, new BannerSentEvent(clock.GetUtcNow()), CancellationToken).ConfigureAwait(false);
            }

            // 2. Process authentication requests, tracking the methods completed for a multi-factor chain.
            var      failedAttempts    = 0;
            var      requests          = 0;
            Byte[]?  instead           = null;
            var      completedMethods  = new HashSet<String>(StringComparer.Ordinal);
            User_Id? authenticatedUser = null;

            // Restrictions the succeeding credential imposes on the session. Read off the blob that was
            // actually authenticated — the certificate has already had its CA signature, validity,
            // principals and critical options checked by the authenticator at this point.
            var restrictions     = SshSessionRestrictions.None;

            // The key that authenticated, for whoever asks afterwards which one it was.
            Byte[]? authenticatedKey = null;

            while (true)
            {

                // The request a client made rather than answering the questions of the last one, if it did.
                var payload  = instead ?? await Transport.ReceiveMessageAsync(CancellationToken).ConfigureAwait(false);
                var request  = ParseAuthRequest(payload);   // fully parse before any await (ref struct)
                instead      = null;

                if (++requests > MaxRequests)
                {
                    await EmitAsync(AuditSink, new AuthenticationFailedEvent(clock.GetUtcNow(), request.Username, failedAttempts), CancellationToken).ConfigureAwait(false);
                    throw new SshAuthenticationException($"Not authenticated after {MaxRequests} requests.");
                }

                // RFC 4252 §5: once a factor has succeeded in a multi-factor exchange, pin the
                // username for the remainder of the exchange so factors from different accounts
                // can never be combined.
                if (authenticatedUser is not null && !request.Username.Equals(authenticatedUser.Value))
                {
                    await EmitAsync(AuditSink, new AuthMethodFailedEvent(clock.GetUtcNow(), request.Username, request.Method, "username changed during authentication"), CancellationToken).ConfigureAwait(false);
                    await EmitAsync(AuditSink, new AuthenticationFailedEvent(clock.GetUtcNow(), request.Username, failedAttempts + 1), CancellationToken).ConfigureAwait(false);
                    throw new SshAuthenticationException("Username changed during authentication.");
                }

                var rejected = request.ChangesPassword
                                   ? "changing the password is not supported"
                                   : "rejected";

                if (request.Method == KeyboardInteractiveMethod)
                {

                    var (answered, another) = await EvaluateKeyboardInteractiveAsync(Transport, Authenticator, request.Username, CancellationToken).ConfigureAwait(false);

                    // RFC 4256 §3.1: another request ends the questions of this one, and is what is answered.
                    if (another is not null)
                    {
                        instead = another;
                        continue;
                    }

                    request = request with { Answered = answered };

                }

                var (succeeded, isQueryOnly) = request.Method switch {
                    PublicKeyMethod            => await EvaluatePublicKeyAsync(Transport, Authenticator, request, CancellationToken).ConfigureAwait(false),
                    PasswordMethod when request.ChangesPassword
                                               => (false, false),
                    PasswordMethod             => (await Authenticator.AuthorizePasswordAsync(request.Username, request.Password, Client, CancellationToken).ConfigureAwait(false), false),
                    SessionBoundTotpMethod     => (await EvaluateSessionBoundTotpAsync(Transport, Authenticator, request.Username, request.Password, Client, CancellationToken).ConfigureAwait(false), false),
                    KeyboardInteractiveMethod  => (request.Answered, false),
                    _                          => (false, false)
                };

                if (isQueryOnly)
                    continue;   // a publickey probe answered with PK_OK — no attempt consumed

                if (succeeded)
                {

                    var confinedTo = await ConfinedToAsync(Authenticator, request, CancellationToken).ConfigureAwait(false);

                    // Two commands that are forced cannot both be kept, and to run one of them would be to
                    // forget the other: nobody is let in, as by sshd.
                    if (restrictions.Contradicts(confinedTo.OfTheCertificate) ||
                        restrictions.Contradicts(confinedTo.OfTheEntry)       ||
                        confinedTo.OfTheCertificate.Contradicts(confinedTo.OfTheEntry))
                    {
                        succeeded     = false;
                        rejected      = "two different commands are forced";
                    }
                    else
                        restrictions  = restrictions.And(confinedTo.OfTheCertificate).And(confinedTo.OfTheEntry);

                }

                if (succeeded)
                {

                    authenticatedUser ??= request.Username;
                    completedMethods.Add(request.Method);
                    await GrantAsync(AuditSink, new AuthMethodSucceededEvent(clock.GetUtcNow(), request.Username, request.Method) {
                                                    Identity = request.Method == PublicKeyMethod ? SshFingerprint.Sha256(request.PublicKeyBlob) : null
                                                }, request.Username, CancellationToken).ConfigureAwait(false);

                    if (request.Method == PublicKeyMethod)
                        authenticatedKey = request.PublicKeyBlob;

                    var remaining = Authenticator.RemainingMethods(request.Username, completedMethods);

                    if (remaining.Count == 0)
                    {
                        await GrantAsync(AuditSink, new AuthenticationSucceededEvent(clock.GetUtcNow(), request.Username, [.. completedMethods]), request.Username, CancellationToken).ConfigureAwait(false);
                        await Transport.SendPacketAsync(new Byte[] { (Byte) SshMessageNumber.UserAuthSuccess }, CancellationToken).ConfigureAwait(false);
                        return new SshAuthResult(request.Username, request.Method, restrictions, authenticatedKey);
                    }

                    // A factor succeeded but more are required — partial success (RFC 4252).
                    await Transport.SendPacketAsync(BuildFailure(remaining, PartialSuccess: true), CancellationToken).ConfigureAwait(false);
                    continue;

                }

                if (request.Method != NoneMethod)
                    await EmitAsync(AuditSink, new AuthMethodFailedEvent(clock.GetUtcNow(), request.Username, request.Method, rejected) {
                                                   Identity = request.Method == PublicKeyMethod && request.PublicKeyBlob.Length > 0 ? SshFingerprint.Sha256(request.PublicKeyBlob) : null
                                               }, CancellationToken).ConfigureAwait(false);

                // After a factor has succeeded, what can continue is what is still missing.
                await Transport.SendPacketAsync(BuildFailure(authenticatedUser is User_Id user
                                                                 ? Authenticator.RemainingMethods(user, completedMethods)
                                                                 : Authenticator.OfferedMethods,
                                                             PartialSuccess: false), CancellationToken).ConfigureAwait(false);

                // To ask for the methods first ("none") costs no attempt; to ask again does, as with sshd.
                if (request.Method != NoneMethod || requests > 1)
                {
                    failedAttempts++;
                    if (failedAttempts >= MaxAuthTries)
                    {
                        await EmitAsync(AuditSink, new AuthenticationFailedEvent(clock.GetUtcNow(), request.Username, failedAttempts), CancellationToken).ConfigureAwait(false);
                        throw new SshAuthenticationException($"Authentication failed after {failedAttempts} attempts.");
                    }
                }

            }

        }

        private static ValueTask EmitAsync(ISshAuditSink? Sink, SshAuditEvent Event, CancellationToken CancellationToken)
            => SshAudit.RecordAsync(Sink, Event, CancellationToken);

        // Nobody is let in unrecorded - and nobody is told that an attempt failed which did not.
        private static async ValueTask GrantAsync(ISshAuditSink? Sink, SshAuditEvent Event, User_Id Username, CancellationToken CancellationToken)
        {
            if (await SshAudit.GrantAsync(Sink, Event, "authentication", Username.ToString(), CancellationToken).ConfigureAwait(false) is Exception exception)
                throw new SshAuditException($"The authentication of '{Username}' could not be recorded.", exception);
        }

        #endregion

        #region (private) server method evaluation

        // Returns (succeeded, isQueryOnly). A publickey query (no signature) is answered with PK_OK here.
        private static async ValueTask<(Boolean Succeeded, Boolean QueryOnly)> EvaluatePublicKeyAsync(SshTransport Transport, ISshUserAuthenticator Authenticator, AuthRequest Request, CancellationToken CancellationToken)
        {

            var authorized = await Authenticator.AuthorizePublicKeyAsync(
                                     new SshPublicKeyAuthRequest(Request.Username, Request.Algorithm, Request.PublicKeyBlob),
                                     CancellationToken).ConfigureAwait(false);

            if (!Request.HasSignature)
            {
                if (authorized)
                {
                    await Transport.SendPacketAsync(BuildPublicKeyOk(Request.Algorithm, Request.PublicKeyBlob), CancellationToken).ConfigureAwait(false);
                    return (false, true);
                }
                return (false, false);
            }

            var signedData = BuildPublicKeySignedData(Transport.SessionId, Request.Username, Request.Algorithm, Request.PublicKeyBlob);
            return (authorized && SshSignature.Verify(Request.PublicKeyBlob, signedData, Request.Signature, Request.Algorithm), false);

        }

        /// <summary>
        /// The bound one-time password of <see cref="SessionBoundTotpMethod"/>, checked by the authenticator
        /// against the exporter material of this connection (<see cref="SshSessionBoundTotp.BindingOf"/>),
        /// which is wiped once it has answered. A connection without an exporter lets nobody in this way.
        /// </summary>
        private static async ValueTask<Boolean> EvaluateSessionBoundTotpAsync(SshTransport           Transport,
                                                                              ISshUserAuthenticator  Authenticator,
                                                                              User_Id                Username,
                                                                              String                 Totp,
                                                                              System.Net.IPAddress?  Client,
                                                                              CancellationToken      CancellationToken)
        {

            if (Transport.Exporter is not { } exporter)
                return false;

            var binding = SshSessionBoundTotp.BindingOf(exporter, Transport.SessionId);

            try
            {
                return await Authenticator.AuthorizeSessionBoundTotpAsync(Username, Totp, binding, Client, CancellationToken).ConfigureAwait(false);
            }
            finally
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(binding);
            }

        }

        // What a login is confined to, in two parts: a certificate carries the CA's constraints, an
        // authorized_keys entry the administrator's. Both can apply, and the stricter side wins - a credential
        // may only ever narrow what another source already permits. It does not depend on a key having let
        // somebody in: a password or a one-time password narrows the session as an entry does.
        private static async ValueTask<(SshSessionRestrictions OfTheCertificate, SshSessionRestrictions OfTheEntry)> ConfinedToAsync(ISshUserAuthenticator  Authenticator,
                                                                                                                                     AuthRequest            Request,
                                                                                                                                     CancellationToken      CancellationToken)
        {

            if (Request.Method != PublicKeyMethod)
                return (SshSessionRestrictions.None,
                        await Authenticator.GetRestrictionsAsync(Request.Username, Request.Method, CancellationToken).ConfigureAwait(false));

            return (SshCertificate.IsCertificateAlgorithm(Request.Algorithm) && SshCertificate.TryParse(Request.PublicKeyBlob, out var certificate)
                        ? SshCertificateRestrictions.FromCertificate(certificate!)
                        : SshSessionRestrictions.None,
                    await Authenticator.GetRestrictionsAsync(new SshPublicKeyAuthRequest(Request.Username, Request.Algorithm, Request.PublicKeyBlob),
                                                             CancellationToken).ConfigureAwait(false));

        }

        // Whether the answers were the right ones - or the request the client made rather than answering.
        private static async ValueTask<(Boolean Succeeded, Byte[]? Instead)> EvaluateKeyboardInteractiveAsync(SshTransport           Transport,
                                                                                 ISshUserAuthenticator  Authenticator,
                                                                                 User_Id                Username,
                                                                                 CancellationToken      CancellationToken)
        {

            var factor = Authenticator.GetKeyboardInteractive(Username);
            if (factor is null)
                return (false, null);

            var prompts         = factor.Prompts;

            await Transport.SendPacketAsync(BuildInfoRequest(factor, prompts), CancellationToken).ConfigureAwait(false);

            var responsePayload = await Transport.ReceiveMessageAsync(CancellationToken).ConfigureAwait(false);

            if (responsePayload[0] == (Byte) SshMessageNumber.UserAuthRequest)
                return (false, responsePayload);

            var responses       = ParseInfoResponse(responsePayload);

            // RFC 4256 §3.4: fewer or more answers than questions is a failure, whatever they are.
            return (responses.Length == prompts.Count &&
                    await factor.ValidateAsync(responses, CancellationToken).ConfigureAwait(false),
                    null);

        }

        #endregion

        #region ClientPublicKeyAuthenticateAsync(Transport, Username, Key, Algorithm = null, BannerCallback = null, CancellationToken = default)

        /// <summary>
        /// Run the client side of <c>publickey</c> authentication for a single key: request the
        /// <c>ssh-userauth</c> service, query whether the key is acceptable, and only then sign.
        /// </summary>
        /// <param name="Transport">The established transport.</param>
        /// <param name="Username">The login name.</param>
        /// <param name="Key">The signing key (the user's private key).</param>
        /// <param name="Algorithm">
        /// The signature algorithm to use; when null, chosen from the key's algorithms, preferring one the
        /// server advertised via <c>server-sig-algs</c> (so RSA keys use rsa-sha2-256/512, never SHA-1).
        /// </param>
        /// <param name="BannerCallback">An optional callback receiving a server banner (text, language).</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        /// <returns>True on success; false if the server rejected the key.</returns>
        public static async ValueTask<Boolean> ClientPublicKeyAuthenticateAsync(SshTransport             Transport,
                                                                                User_Id                  Username,
                                                                                ISshHostKey              Key,
                                                                                String?                  Algorithm       = null,
                                                                                Action<String, String>?  BannerCallback  = null,
                                                                                CancellationToken        CancellationToken = default)
        {
            await EnsureAuthServiceAsync(Transport, BannerCallback, CancellationToken).ConfigureAwait(false);
            return (await TryPublicKeyAsync(Transport, Username, Key, Algorithm, BannerCallback, CancellationToken).ConfigureAwait(false)).Outcome == AttemptOutcome.Success;
        }

        #endregion

        #region ClientPasswordAuthenticateAsync(Transport, Username, Password, …)

        /// <summary>
        /// Run the client side of <c>password</c> authentication (RFC 4252 §8).
        /// </summary>
        public static async ValueTask<Boolean> ClientPasswordAuthenticateAsync(SshTransport             Transport,
                                                                               User_Id                  Username,
                                                                               String                   Password,
                                                                               Action<String, String>?  BannerCallback  = null,
                                                                               CancellationToken        CancellationToken = default)
        {
            await EnsureAuthServiceAsync(Transport, BannerCallback, CancellationToken).ConfigureAwait(false);
            return (await TryPasswordAsync(Transport, Username, Password, BannerCallback, CancellationToken).ConfigureAwait(false)).Outcome == AttemptOutcome.Success;
        }

        #endregion

        #region ClientKeyboardInteractiveAuthenticateAsync(Transport, Username, Responder, …)

        /// <summary>
        /// Run the client side of <c>keyboard-interactive</c> authentication (RFC 4256): the
        /// <paramref name="Responder"/> answers each challenge (e.g. supplies a TOTP code).
        /// </summary>
        public static async ValueTask<Boolean> ClientKeyboardInteractiveAuthenticateAsync(SshTransport                                                                   Transport,
                                                                                          User_Id                                                                        Username,
                                                                                          Func<SshKeyboardInteractiveChallenge, CancellationToken, ValueTask<String[]>>  Responder,
                                                                                          Action<String, String>?                                                        BannerCallback      = null,
                                                                                          CancellationToken                                                              CancellationToken   = default)
        {
            await EnsureAuthServiceAsync(Transport, BannerCallback, CancellationToken).ConfigureAwait(false);
            return (await TryKeyboardInteractiveAsync(Transport, Username, Responder, BannerCallback, CancellationToken).ConfigureAwait(false)).Outcome == AttemptOutcome.Success;
        }

        #endregion

        #region ClientAuthenticateAsync(Transport, Username, Keys?, Password?, KeyboardInteractive?, …)

        /// <summary>
        /// Drive client authentication across methods: public keys first (query-then-sign), then a
        /// one-time password bound to the session (<see cref="SessionBoundTotpMethod"/>), then
        /// keyboard-interactive, then the password - each only while the server still lists the method
        /// among those that can continue (RFC 4252 §5.1). What cannot be replayed goes before what can.
        /// </summary>
        /// <remarks>
        /// <para>
        /// A <c>none</c> request opens the exchange, as OpenSSH's client does: it costs no attempt, and the
        /// methods the server answers with decide what is tried. A password therefore never goes to a server
        /// that does not take one, and a server that only takes a password is not first offered every key.
        /// A server that lets the user in on <c>none</c> alone ends the exchange right there.
        /// </para>
        /// <para>
        /// A partial success (a multi-factor chain such as OpenSSH's
        /// <c>AuthenticationMethods publickey,password</c>) moves on to the methods it lists - another key,
        /// keyboard-interactive or the password, whichever the server asks for next. Each method is tried
        /// once; each key once.
        /// </para>
        /// </remarks>
        public static async ValueTask<Boolean> ClientAuthenticateAsync(SshTransport                                                                  Transport,
                                                                       User_Id                                                                       Username,
                                                                       IEnumerable<ISshHostKey>?                                                     Keys                 = null,
                                                                       String?                                                                       Password             = null,
                                                                       Func<SshKeyboardInteractiveChallenge, CancellationToken, ValueTask<String[]>>?  KeyboardInteractive  = null,
                                                                       Action<String, String>?                                                       BannerCallback       = null,
                                                                       CancellationToken                                                             CancellationToken     = default,
                                                                       Func<Byte[], String>?                                                         SessionBoundTotp     = null)
        {

            await EnsureAuthServiceAsync(Transport, BannerCallback, CancellationToken).ConfigureAwait(false);

            var probe = await TryNoneAsync(Transport, Username, BannerCallback, CancellationToken).ConfigureAwait(false);
            if (probe.Outcome == AttemptOutcome.Success)
                return true;

            var canContinue          = probe.CanContinue;
            var keys                 = new Queue<ISshHostKey>(Keys ?? []);
            var keyboardInteractive  = KeyboardInteractive;
            var password             = Password;
            var sessionBoundTotp     = SessionBoundTotp;

            while (true)
            {

                Attempt attempt;

                if (keys.Count > 0 && canContinue.Contains(PublicKeyMethod))
                    attempt = await TryPublicKeyAsync(Transport, Username, keys.Dequeue(), null, BannerCallback, CancellationToken).ConfigureAwait(false);

                else if (sessionBoundTotp is not null && canContinue.Contains(SessionBoundTotpMethod))
                {
                    // Worked out now, from the exporter of the connection this request is sent in.
                    var exporter         = Transport.Exporter
                                               ?? throw new InvalidOperationException("A bound one-time password needs the exporter of a connection whose key exchange has completed.");
                    var binding          = SshSessionBoundTotp.BindingOf(exporter, Transport.SessionId);
                    String totp;

                    try
                    {
                        totp             = sessionBoundTotp(binding);
                    }
                    finally
                    {
                        System.Security.Cryptography.CryptographicOperations.ZeroMemory(binding);
                    }

                    attempt              = await TrySessionBoundTotpAsync(Transport, Username, totp, BannerCallback, CancellationToken).ConfigureAwait(false);
                    sessionBoundTotp     = null;
                }

                else if (keyboardInteractive is not null && canContinue.Contains(KeyboardInteractiveMethod))
                {
                    attempt              = await TryKeyboardInteractiveAsync(Transport, Username, keyboardInteractive, BannerCallback, CancellationToken).ConfigureAwait(false);
                    keyboardInteractive  = null;
                }

                else if (password is not null && canContinue.Contains(PasswordMethod))
                {
                    attempt              = await TryPasswordAsync(Transport, Username, password, BannerCallback, CancellationToken).ConfigureAwait(false);
                    password             = null;
                }

                else
                    return false;

                if (attempt.Outcome == AttemptOutcome.Success)
                    return true;

                canContinue = attempt.CanContinue;

            }

        }

        #endregion


        #region (private) Flow helpers

        private static async ValueTask ExpectServiceRequestAsync(SshTransport Transport, CancellationToken CancellationToken)
        {
            while (true)
            {

                var payload = await Transport.ReceiveMessageAsync(CancellationToken).ConfigureAwait(false);

                if (Transport.TryHandleExtInfo(payload))
                    continue;

                var reader = new SshPacketReader(payload);
                if (reader.ReadByte() != (Byte) SshMessageNumber.ServiceRequest)
                    throw new SshWireException("Expected SSH_MSG_SERVICE_REQUEST (5) after the key exchange.");

                var service = reader.ReadString();
                if (service != AuthService)
                    throw new SshWireException($"The client requested the unsupported service '{service}'.");

                return;

            }
        }

        // The client sends SERVICE_REQUEST and waits for SERVICE_ACCEPT (surfacing banners / ext-info),
        // once per connection: a second key, or a password after a key, goes straight to USERAUTH_REQUEST.
        private static async ValueTask EnsureAuthServiceAsync(SshTransport Transport, Action<String, String>? BannerCallback, CancellationToken CancellationToken)
        {

            if (Transport.UserAuthServiceAccepted)
                return;

            await Transport.SendPacketAsync(BuildServiceRequest(AuthService), CancellationToken).ConfigureAwait(false);

            while (true)
            {

                var payload = await Transport.ReceiveMessageAsync(CancellationToken).ConfigureAwait(false);

                if (Transport.TryHandleExtInfo(payload))
                    continue;

                var reader  = new SshPacketReader(payload);
                var message = (SshMessageNumber) reader.ReadByte();

                if (message == SshMessageNumber.UserAuthBanner)
                {
                    HandleBanner(ref reader, BannerCallback);
                    continue;
                }

                if (message == SshMessageNumber.ServiceAccept)
                {
                    Transport.UserAuthServiceAccepted = true;
                    return;
                }

                throw new SshWireException($"Expected SSH_MSG_SERVICE_ACCEPT (6), but found message number {(Byte) message}.");

            }

        }

        #endregion

        #region (private) client method attempts

        private enum AttemptOutcome { Success, PartialSuccess, Failure }

        // The outcome of one request, and the methods the server lists as able to continue after it
        // (empty after a success).
        private readonly record struct Attempt(AttemptOutcome Outcome, String[] CanContinue)
        {
            public static readonly Attempt Succeeded = new (AttemptOutcome.Success, []);
        }

        // The "none" request (RFC 4252 §5.2): asks which methods the server takes - or lets the user in.
        private static async ValueTask<Attempt> TryNoneAsync(SshTransport Transport, User_Id Username, Action<String, String>? BannerCallback, CancellationToken CancellationToken)
        {
            await Transport.SendPacketAsync(BuildNoneRequest(Username), CancellationToken).ConfigureAwait(false);
            return await ReadOutcomeAsync(Transport, BannerCallback, CancellationToken).ConfigureAwait(false);
        }

        private static async ValueTask<Attempt> TryPublicKeyAsync(SshTransport Transport, User_Id Username, ISshHostKey Key, String? Algorithm, Action<String, String>? BannerCallback, CancellationToken CancellationToken)
        {

            var algorithm      = Algorithm ?? ChooseAlgorithm(Key, Transport.PeerServerSignatureAlgorithms);
            var publicKeyBlob  = Key.PublicKeyBlob;

            // Query: offer the key unsigned; the server answers PK_OK (would accept) or FAILURE.
            await Transport.SendPacketAsync(BuildPublicKeyRequest(Username, algorithm, publicKeyBlob, Signature: null), CancellationToken).ConfigureAwait(false);

            var (queryReply, queryPayload) = await ReadReplyAsync(Transport, BannerCallback, CancellationToken).ConfigureAwait(false);
            if (queryReply == (Byte) SshMessageNumber.UserAuthFailure)
                return ParseFailure(queryPayload);
            if (queryReply != (Byte) SshMessageNumber.UserAuth60)
                throw new SshWireException($"Expected SSH_MSG_USERAUTH_PK_OK (60), but found message number {queryReply}.");

            // Sign the session-bound request and send it for real.
            var signedData = BuildPublicKeySignedData(Transport.SessionId, Username, algorithm, publicKeyBlob);
            var signature  = Key.Sign(algorithm, signedData);
            await Transport.SendPacketAsync(BuildPublicKeyRequest(Username, algorithm, publicKeyBlob, signature), CancellationToken).ConfigureAwait(false);

            return await ReadOutcomeAsync(Transport, BannerCallback, CancellationToken).ConfigureAwait(false);

        }

        private static async ValueTask<Attempt> TryPasswordAsync(SshTransport Transport, User_Id Username, String Password, Action<String, String>? BannerCallback, CancellationToken CancellationToken)
        {

            await Transport.SendPacketAsync(BuildPasswordRequest(Username, Password), CancellationToken).ConfigureAwait(false);

            var (message, payload) = await ReadReplyAsync(Transport, BannerCallback, CancellationToken).ConfigureAwait(false);

            // SSH_MSG_USERAUTH_PASSWD_CHANGEREQ: the password is right but expired. Changing it is not
            // something a login does on its own, so this ends the attempt - and, with nothing else to go
            // on, the authentication.
            if (message == (Byte) SshMessageNumber.UserAuth60)
                return new Attempt(AttemptOutcome.Failure, []);

            return ToAttempt(message, payload);

        }

        private static async ValueTask<Attempt> TrySessionBoundTotpAsync(SshTransport Transport, User_Id Username, String Totp, Action<String, String>? BannerCallback, CancellationToken CancellationToken)
        {
            await Transport.SendPacketAsync(BuildSessionBoundTotpRequest(Username, Totp), CancellationToken).ConfigureAwait(false);
            return await ReadOutcomeAsync(Transport, BannerCallback, CancellationToken).ConfigureAwait(false);
        }

        private static async ValueTask<Attempt> TryKeyboardInteractiveAsync(SshTransport Transport, User_Id Username, Func<SshKeyboardInteractiveChallenge, CancellationToken, ValueTask<String[]>> Responder, Action<String, String>? BannerCallback, CancellationToken CancellationToken)
        {

            await Transport.SendPacketAsync(BuildKeyboardInteractiveRequest(Username), CancellationToken).ConfigureAwait(false);

            while (true)
            {

                var (message, payload) = await ReadReplyAsync(Transport, BannerCallback, CancellationToken).ConfigureAwait(false);

                if (message == (Byte) SshMessageNumber.UserAuth60)   // INFO_REQUEST
                {
                    var challenge  = ParseInfoRequest(payload);
                    var responses  = await Responder(challenge, CancellationToken).ConfigureAwait(false);
                    await Transport.SendPacketAsync(BuildInfoResponse(responses), CancellationToken).ConfigureAwait(false);
                    continue;
                }

                if (message == (Byte) SshMessageNumber.UserAuthSuccess ||
                    message == (Byte) SshMessageNumber.UserAuthFailure)
                    return ToAttempt(message, payload);

                throw new SshWireException($"Unexpected message {message} during keyboard-interactive authentication.");

            }

        }

        // Read the next SUCCESS / FAILURE outcome (surfacing banners), distinguishing partial success.
        private static async ValueTask<Attempt> ReadOutcomeAsync(SshTransport Transport, Action<String, String>? BannerCallback, CancellationToken CancellationToken)
        {
            var (message, payload) = await ReadReplyAsync(Transport, BannerCallback, CancellationToken).ConfigureAwait(false);
            return ToAttempt(message, payload);
        }

        private static Attempt ToAttempt(Byte Message, Byte[] Payload)

            => Message == (Byte) SshMessageNumber.UserAuthSuccess ? Attempt.Succeeded
             : Message == (Byte) SshMessageNumber.UserAuthFailure ? ParseFailure(Payload)
             : throw new SshWireException($"Expected SSH_MSG_USERAUTH_SUCCESS/FAILURE, but found message number {Message}.");

        // Read the next reply, surfacing banners, returning both the message number and the raw payload.
        private static async ValueTask<(Byte Message, Byte[] Payload)> ReadReplyAsync(SshTransport Transport, Action<String, String>? BannerCallback, CancellationToken CancellationToken)
        {
            while (true)
            {

                var payload = await Transport.ReceiveMessageAsync(CancellationToken).ConfigureAwait(false);
                var reader  = new SshPacketReader(payload);
                var message = reader.ReadByte();

                if (message == (Byte) SshMessageNumber.UserAuthBanner)
                {
                    HandleBanner(ref reader, BannerCallback);
                    continue;
                }

                // RFC 8308 §2.4: right before its success a server may announce further extensions.
                if (Transport.TryHandleExtInfo(payload))
                    continue;

                return (message, payload);

            }
        }

        private static Attempt ParseFailure(ReadOnlySpan<Byte> FailurePayload)
        {
            var reader       = new SshPacketReader(FailurePayload);
            reader.ReadByte();                          // SSH_MSG_USERAUTH_FAILURE
            var canContinue  = reader.ReadNameList();   // authentications that can continue
            var partial      = reader.ReadBoolean();
            return new Attempt(partial ? AttemptOutcome.PartialSuccess : AttemptOutcome.Failure, canContinue);
        }

        private static void HandleBanner(ref SshPacketReader Reader, Action<String, String>? BannerCallback)
        {
            var text      = Reader.ReadString();
            var language  = Reader.ReadString();
            BannerCallback?.Invoke(text, language);
        }

        // Prefer a signature algorithm the server advertised (server-sig-algs); otherwise the key's default.
        // A certificate goes by what signs with it: server-sig-algs names rsa-sha2-256, and not its certificates.
        private static String ChooseAlgorithm(ISshHostKey Key, String[]? ServerSignatureAlgorithms)
        {

            if (ServerSignatureAlgorithms is not null)
                foreach (var candidate in Key.AlgorithmNames)
                    if (Array.IndexOf(ServerSignatureAlgorithms, candidate)                                    >= 0 ||
                        Array.IndexOf(ServerSignatureAlgorithms, SshSignature.SignatureAlgorithmFor(candidate)) >= 0)
                        return candidate;

            return Key.AlgorithmNames[0];

        }

        #endregion

        #region (private) ParseAuthRequest(Payload)

        private readonly record struct AuthRequest(User_Id  Username,
                                                   String   Method,
                                                   Boolean  HasSignature,
                                                   String   Algorithm,
                                                   Byte[]   PublicKeyBlob,
                                                   Byte[]   Signature,
                                                   String   Password,
                                                   Boolean  ChangesPassword  = false,
                                                   Boolean  Answered         = false);

        // Fully parse a USERAUTH_REQUEST synchronously — the ref-struct reader must not cross an await.
        private static AuthRequest ParseAuthRequest(ReadOnlySpan<Byte> Payload)
        {

            var reader        = new SshPacketReader(Payload);
            var messageNumber = reader.ReadByte();

            if (messageNumber != (Byte) SshMessageNumber.UserAuthRequest)
                throw new SshWireException($"Expected SSH_MSG_USERAUTH_REQUEST (50) during authentication, but found {(SshMessageNumber) messageNumber} ({messageNumber}).");

            var name      = reader.ReadString();
            var service   = reader.ReadString();

            if (!User_Id.TryParse(name, out var username))
                throw new SshWireException("The client gave no user name.");

            // RFC 4252 §5: what the login is for is part of it, and there is but one service here.
            if (service != ConnectionService)
                throw new SshWireException($"The client wants to sign in to the service '{SshText.Printable(service)}', which is not here.");

            var method    = reader.ReadString();

            if (method == PublicKeyMethod)
            {
                var hasSignature   = reader.ReadBoolean();
                var algorithm      = reader.ReadString();
                var publicKeyBlob  = reader.ReadBinaryString();
                var signature      = hasSignature ? reader.ReadBinaryString() : [];
                return new AuthRequest(username, method, hasSignature, algorithm, publicKeyBlob, signature, "");
            }

            if (method == PasswordMethod)
            {
                // With the flag, the old password is followed by a new one (RFC 4252 §8).
                var changes   = reader.ReadBoolean();
                var pw        = reader.ReadString();
                return new AuthRequest(username, method, false, "", [], [], pw, changes);
            }

            // string totp - and nothing else: there is no password to change.
            if (method == SessionBoundTotpMethod)
                return new AuthRequest(username, method, false, "", [], [], reader.ReadString());

            return new AuthRequest(username, method, false, "", [], [], "");

        }

        #endregion

        #region (private) Message builders

        private static Byte[] BuildServiceRequest(String Service)
        {
            var abw     = new ArrayBufferWriter<Byte>();
            var writer  = new SshPacketWriter(abw);
            writer.WriteByte((Byte) SshMessageNumber.ServiceRequest);
            writer.WriteString(Service);
            return abw.WrittenSpan.ToArray();
        }

        private static Byte[] BuildServiceAccept(String Service)
        {
            var abw     = new ArrayBufferWriter<Byte>();
            var writer  = new SshPacketWriter(abw);
            writer.WriteByte((Byte) SshMessageNumber.ServiceAccept);
            writer.WriteString(Service);
            return abw.WrittenSpan.ToArray();
        }

        private static Byte[] BuildBanner(String Message)
        {
            var abw     = new ArrayBufferWriter<Byte>();
            var writer  = new SshPacketWriter(abw);
            writer.WriteByte((Byte) SshMessageNumber.UserAuthBanner);
            writer.WriteString(Message);
            writer.WriteString("");   // language tag
            return abw.WrittenSpan.ToArray();
        }

        private static Byte[] BuildFailure(IReadOnlyList<String> Methods, Boolean PartialSuccess)
        {
            var abw     = new ArrayBufferWriter<Byte>();
            var writer  = new SshPacketWriter(abw);
            writer.WriteByte((Byte) SshMessageNumber.UserAuthFailure);
            writer.WriteNameList(Methods);
            writer.WriteBoolean(PartialSuccess);
            return abw.WrittenSpan.ToArray();
        }

        private static Byte[] BuildInfoRequest(ISshKeyboardInteractiveFactor Factor, IReadOnlyList<SshPrompt> Prompts)
        {

            var abw     = new ArrayBufferWriter<Byte>();
            var writer  = new SshPacketWriter(abw);

            writer.WriteByte((Byte) SshMessageNumber.UserAuth60);   // SSH_MSG_USERAUTH_INFO_REQUEST
            writer.WriteString(Factor.Name);
            writer.WriteString(Factor.Instruction);
            writer.WriteString("");                                 // language tag
            writer.WriteUInt32((UInt32) Prompts.Count);

            foreach (var prompt in Prompts)
            {
                writer.WriteString(prompt.Text);
                writer.WriteBoolean(prompt.Echo);
            }

            return abw.WrittenSpan.ToArray();

        }

        private static String[] ParseInfoResponse(ReadOnlySpan<Byte> Payload)
        {

            var reader = new SshPacketReader(Payload);

            if (reader.ReadByte() != (Byte) SshMessageNumber.UserAuthInfoResponse)
                throw new SshWireException("Expected SSH_MSG_USERAUTH_INFO_RESPONSE (61).");

            var count      = reader.ReadUInt32();
            if (count > 64)
                throw new SshWireException("Implausible keyboard-interactive response count.");

            var responses  = new String[count];
            for (var i = 0U; i < count; i++)
                responses[i] = reader.ReadString();

            return responses;

        }

        private static Byte[] BuildPublicKeyOk(String Algorithm, ReadOnlySpan<Byte> PublicKeyBlob)
        {
            var abw     = new ArrayBufferWriter<Byte>();
            var writer  = new SshPacketWriter(abw);
            writer.WriteByte((Byte) SshMessageNumber.UserAuth60);   // SSH_MSG_USERAUTH_PK_OK
            writer.WriteString(Algorithm);
            writer.WriteBinaryString(PublicKeyBlob);
            return abw.WrittenSpan.ToArray();
        }

        private static Byte[] BuildPublicKeyRequest(User_Id Username, String Algorithm, ReadOnlySpan<Byte> PublicKeyBlob, ReadOnlySpan<Byte> Signature)
        {

            var abw     = new ArrayBufferWriter<Byte>();
            var writer  = new SshPacketWriter(abw);

            writer.WriteByte((Byte) SshMessageNumber.UserAuthRequest);
            writer.WriteString(Username.ToString());
            writer.WriteString(ConnectionService);
            writer.WriteString(PublicKeyMethod);
            writer.WriteBoolean(!Signature.IsEmpty);
            writer.WriteString(Algorithm);
            writer.WriteBinaryString(PublicKeyBlob);

            if (!Signature.IsEmpty)
                writer.WriteBinaryString(Signature);

            return abw.WrittenSpan.ToArray();

        }

        private static Byte[] BuildNoneRequest(User_Id Username)
        {
            var abw     = new ArrayBufferWriter<Byte>();
            var writer  = new SshPacketWriter(abw);
            writer.WriteByte((Byte) SshMessageNumber.UserAuthRequest);
            writer.WriteString(Username.ToString());
            writer.WriteString(ConnectionService);
            writer.WriteString(NoneMethod);
            return abw.WrittenSpan.ToArray();
        }

        private static Byte[] BuildPasswordRequest(User_Id Username, String Password)
        {
            var abw     = new ArrayBufferWriter<Byte>();
            var writer  = new SshPacketWriter(abw);
            writer.WriteByte((Byte) SshMessageNumber.UserAuthRequest);
            writer.WriteString(Username.ToString());
            writer.WriteString(ConnectionService);
            writer.WriteString(PasswordMethod);
            writer.WriteBoolean(false);        // not a password change
            writer.WriteString(Password);
            return abw.WrittenSpan.ToArray();
        }

        private static Byte[] BuildSessionBoundTotpRequest(User_Id Username, String Totp)
        {
            var abw     = new ArrayBufferWriter<Byte>();
            var writer  = new SshPacketWriter(abw);
            writer.WriteByte((Byte) SshMessageNumber.UserAuthRequest);
            writer.WriteString(Username.ToString());
            writer.WriteString(ConnectionService);
            writer.WriteString(SessionBoundTotpMethod);
            writer.WriteString(Totp);
            return abw.WrittenSpan.ToArray();
        }

        private static Byte[] BuildKeyboardInteractiveRequest(User_Id Username)
        {
            var abw     = new ArrayBufferWriter<Byte>();
            var writer  = new SshPacketWriter(abw);
            writer.WriteByte((Byte) SshMessageNumber.UserAuthRequest);
            writer.WriteString(Username.ToString());
            writer.WriteString(ConnectionService);
            writer.WriteString(KeyboardInteractiveMethod);
            writer.WriteString("");            // language tag
            writer.WriteString("");            // submethods
            return abw.WrittenSpan.ToArray();
        }

        private static Byte[] BuildInfoResponse(IReadOnlyList<String> Responses)
        {
            var abw     = new ArrayBufferWriter<Byte>();
            var writer  = new SshPacketWriter(abw);
            writer.WriteByte((Byte) SshMessageNumber.UserAuthInfoResponse);
            writer.WriteUInt32((UInt32) Responses.Count);
            foreach (var response in Responses)
                writer.WriteString(response);
            return abw.WrittenSpan.ToArray();
        }

        private static SshKeyboardInteractiveChallenge ParseInfoRequest(ReadOnlySpan<Byte> Payload)
        {

            var reader = new SshPacketReader(Payload);
            reader.ReadByte();                 // SSH_MSG_USERAUTH_INFO_REQUEST

            var name         = reader.ReadString();
            var instruction  = reader.ReadString();
            _                = reader.ReadString();   // language tag
            var count        = reader.ReadUInt32();

            if (count > 64)
                throw new SshWireException("Implausible keyboard-interactive prompt count.");

            var prompts = new List<SshPrompt>((Int32) count);
            for (var i = 0U; i < count; i++)
            {
                var text = reader.ReadString();
                var echo = reader.ReadBoolean();
                prompts.Add(new SshPrompt(text, echo));
            }

            return new SshKeyboardInteractiveChallenge(name, instruction, prompts);

        }

        // The data a publickey signature covers (RFC 4252 §7): session id + the request up to the key blob.
        private static Byte[] BuildPublicKeySignedData(ReadOnlySpan<Byte> SessionId, User_Id Username, String Algorithm, ReadOnlySpan<Byte> PublicKeyBlob)
        {

            var abw     = new ArrayBufferWriter<Byte>();
            var writer  = new SshPacketWriter(abw);

            writer.WriteBinaryString(SessionId);
            writer.WriteByte((Byte) SshMessageNumber.UserAuthRequest);
            writer.WriteString(Username.ToString());
            writer.WriteString(ConnectionService);
            writer.WriteString(PublicKeyMethod);
            writer.WriteBoolean(true);
            writer.WriteString(Algorithm);
            writer.WriteBinaryString(PublicKeyBlob);

            return abw.WrittenSpan.ToArray();

        }

        #endregion

    }


    /// <summary>
    /// Thrown when SSH user authentication fails or is exhausted.
    /// </summary>
    public sealed class SshAuthenticationException : Exception
    {
        /// <summary>
        /// Create a new authentication exception.
        /// </summary>
        public SshAuthenticationException(String Message) : base(Message) { }
    }

}
