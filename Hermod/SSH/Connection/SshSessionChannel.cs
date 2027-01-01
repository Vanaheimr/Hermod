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

using org.GraphDefined.Vanaheimr.Illias;
using System.Buffers;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH
{

    /// <summary>
    /// Asked for a subsystem a session requests, at the moment it requests it: how to serve it on that
    /// session's channel, or null to refuse it.
    /// </summary>
    /// <param name="Name">The subsystem, as the client named it.</param>
    /// <param name="Terminal">The client's terminal, where it asked for one before the subsystem, and what it
    /// says about it while the subsystem runs - for a subsystem that is a console for people.</param>
    /// <param name="CancellationToken">Fires when the session ends while the answer is being made.</param>
    public delegate ValueTask<Func<SshMuxChannel, CancellationToken, ValueTask>?> SshSubsystemResolver(String             Name,
                                                                                                        SshTerminal        Terminal,
                                                                                                        CancellationToken  CancellationToken);


    /// <summary>
    /// Session-channel semantics (<c>exec</c> / <c>shell</c> with <c>pty-req</c>/<c>env</c>/<c>exit-status</c>)
    /// implemented over a multiplexed <see cref="SshMuxChannel"/>, so the client and server façades share one
    /// exec implementation that runs concurrently with any other channels.
    /// </summary>
    public static class SshSessionChannel
    {

        #region ExecuteAsync(Mux, Command, CancellationToken) — client

        /// <summary>
        /// Open a session channel, run <paramref name="Command"/> and capture stdout/stderr + exit status.
        /// </summary>
        public static async ValueTask<SshCommandResult> ExecuteAsync(SshChannelMultiplexer Mux, String Command, CancellationToken CancellationToken = default)
        {

            var channel = await Mux.OpenChannelAsync("session", CancellationToken: CancellationToken).ConfigureAwait(false);

            try
            {

                if (!await channel.SendRequestAsync("exec", true, EncodeString(Command), CancellationToken).ConfigureAwait(false))
                    throw new SshChannelClosedException($"The server refused the exec request for '{Command}'.");

                return await CaptureAsync(channel, CancellationToken).ConfigureAwait(false);

            }
            catch
            {
                // Refused, or nobody waits for it any more: the channel is nobody's, and closing it tells the
                // server. What went wrong is what the caller hears of, and not that closing failed as well.
                try { await channel.CloseAsync(CancellationToken.None).ConfigureAwait(false); } catch { }
                throw;
            }

        }

        /// <summary>
        /// Capture a session channel's stdout/stderr and its exit status.
        /// </summary>
        public static async ValueTask<SshCommandResult> CaptureAsync(SshMuxChannel Channel, CancellationToken CancellationToken = default)
        {

            var outTask = CopyToBytesAsync(Channel.Input, CancellationToken);
            var errTask = CopyToBytesAsync(Channel.Error, CancellationToken);

            var exit = -1;
            SshChannelRequest? request;
            while ((request = await Channel.ReadRequestAsync(CancellationToken).ConfigureAwait(false)) is not null)
            {
                if      (request.Value.Type == "exit-status") exit = (Int32) ReadUInt32(request.Value.Data);
                else if (request.Value.Type == "exit-signal") exit = 255;
            }

            return new SshCommandResult(exit, await outTask.ConfigureAwait(false), await errTask.ConfigureAwait(false));

        }

        #endregion

        #region ServeAsync(Channel, Username, Handler, CancellationToken) — server

        /// <summary>
        /// Serve a session channel: accept <c>pty-req</c>/<c>env</c>, dispatch <c>exec</c>/<c>shell</c> to
        /// <paramref name="Handler"/>, dispatch a <c>subsystem</c> request to a matching handler in
        /// <paramref name="Subsystems"/> (e.g. <c>sftp</c>), stream output and report the exit status.
        /// </summary>
        public static ValueTask ServeAsync(SshMuxChannel                                                                    Channel,
                                           User_Id                                                                          Username,
                                           SshExecHandler?                                                                  Handler,
                                           IReadOnlyDictionary<String, Func<SshMuxChannel, CancellationToken, ValueTask>>?  Subsystems          = null,
                                           CancellationToken                                                                CancellationToken   = default,
                                           SshSessionRestrictions?                                                          Restrictions        = null)

            => ServeAsync(Channel,
                          new SshSessionInfo("", Username, "", null, null, null, null, Restrictions ?? SshSessionRestrictions.None),
                          Handler,
                          ShellHandler:       null,
                          Subsystems:         Subsystems,
                          AuditSink:          null,
                          Stopping:           CancellationToken.None,
                          CancellationToken:  CancellationToken);


        /// <summary>
        /// Serve a session channel: accept <c>pty-req</c>/<c>env</c>; run a <c>shell</c> request with
        /// <paramref name="ShellHandler"/> where there is one, and an <c>exec</c> request - or a
        /// <c>shell</c> request where there is none - with <paramref name="ExecHandler"/>; dispatch a
        /// <c>subsystem</c> request to a matching handler in <paramref name="Subsystems"/>; and report
        /// the exit status. Everything else is refused.
        /// </summary>
        /// <remarks>
        /// <para>
        /// A shell is a conversation, and so is a subsystem, so the channel's requests go on being read
        /// while either runs: a <c>window-change</c>, a <c>signal</c> and a <c>break</c> reach it as they
        /// come (<see cref="SshTerminal"/>), and every other request is answered with failure rather than
        /// left waiting until it ends. A subsystem is given the terminal asked for before it, if any.
        /// </para>
        /// <para>
        /// A credential confined to one command (<c>force-command</c>) is never given a shell: its shell
        /// request runs that command with the exec handler instead, as before - and is refused where there
        /// is no exec handler, rather than widened into the shell it was not given. Nor is it given a
        /// subsystem: as with sshd, that request runs the forced command too, with the subsystem's name as
        /// the original command - except for a credential forced to plain <c>internal-sftp</c>, which is
        /// served SFTP, and only SFTP. Asking for a command or a shell, a credential forced to
        /// <c>internal-sftp</c> - with options or without - is told, as sshd tells it, that the service
        /// allows SFTP alone, and the channel ends with exit status 1: <c>internal-sftp</c> is no command
        /// for an exec handler to run.
        /// </para>
        /// </remarks>
        /// <param name="Channel">The session channel.</param>
        /// <param name="Session">Who the session is with.</param>
        /// <param name="ExecHandler">Runs <c>exec</c> requests; none, and they are refused.</param>
        /// <param name="ShellHandler">Runs <c>shell</c> requests; none, and they go to the exec handler.</param>
        /// <param name="Subsystems">The subsystems served, by name.</param>
        /// <param name="AuditSink">Where what the session asked for is recorded. What it is given is given
        /// only once that is done: a sink that fails refuses it.</param>
        /// <param name="Stopping">Fires when the server is stopping: a shell is then asked to end.</param>
        /// <param name="CancellationToken">Ends everything at once.</param>
        /// <param name="AcceptEnv">The variables an <c>env</c> request may set, as sshd's <c>AcceptEnv</c>
        /// names them (<c>*</c> and <c>?</c> as wildcards, case-sensitive); none, and every one is refused.</param>
        /// <param name="SubsystemFor">Asked for a subsystem <paramref name="Subsystems"/> does not name, when it is
        /// requested - for subsystems served differently from one session to the next. One that answers null,
        /// or fails, refuses it.</param>
        public static async ValueTask ServeAsync(SshMuxChannel                                                                    Channel,
                                                 SshSessionInfo                                                                   Session,
                                                 SshExecHandler?                                                                  ExecHandler,
                                                 SshShellHandler?                                                                 ShellHandler,
                                                 IReadOnlyDictionary<String, Func<SshMuxChannel, CancellationToken, ValueTask>>?  Subsystems,
                                                 ISshAuditSink?                                                                   AuditSink,
                                                 CancellationToken                                                                Stopping,
                                                 CancellationToken                                                                CancellationToken,
                                                 IReadOnlyList<String>?                                                           AcceptEnv     = null,
                                                 SshSubsystemResolver?                                                            SubsystemFor  = null)
        {

            var hasPty        = false;
            SshPty? pty       = null;
            var environment   = new Dictionary<String, String>(StringComparer.Ordinal);
            var restrictions  = Session.Restrictions;

            SshChannelRequest? request;
            while ((request = await Channel.ReadRequestAsync(CancellationToken).ConfigureAwait(false)) is not null)
            {

                var type = request.Value.Type;
                var said = "";

                // What the client asks for, read once for every answer below. A request that does not even
                // say it is refused as any other: the client waits for a reply, and would for ever.
                if (type is "exec" or "subsystem")
                {
                    try
                    {
                        said = ReadString(request.Value.Data);
                    }
                    catch (SshWireException)
                    {
                        await EmitAsync(AuditSink, new PolicyDeniedEvent(DateTimeOffset.UtcNow, type, "", "the request cannot be read"), CancellationToken).ConfigureAwait(false);
                        if (request.Value.WantReply) await Channel.ReplyAsync(false, CancellationToken).ConfigureAwait(false);
                        continue;
                    }
                }

                if (type == "subsystem")
                {
                    var name    = said;
                    var reason  = "not served";

                    // A credential confined to some subsystems gets those, and no other.
                    if (restrictions.PermittedSubsystems is { } permitted && !permitted.Contains(name))
                    {
                        await EmitAsync(AuditSink, new PolicyDeniedEvent(DateTimeOffset.UtcNow, "subsystem", name, "not permitted for this credential"), CancellationToken).ConfigureAwait(false);
                        if (request.Value.WantReply) await Channel.ReplyAsync(false, CancellationToken).ConfigureAwait(false);
                        continue;
                    }

                    // A credential confined to one command (force-command) is confined for a subsystem as
                    // well, as sshd does it: the forced command runs instead, with the subsystem's name as
                    // the original command. The one exception is sshd's too: a credential forced to plain
                    // "internal-sftp" is one meant for SFTP and nothing else, and is served SFTP.
                    if (restrictions.ForcedCommand is String forced && !(forced == InternalSftp && name == "sftp"))
                    {

                        // internal-sftp with options (-R for read-only, -d, -P ...) asks for limits this
                        // server cannot apply - and serving SFTP without them would grant more than the
                        // credential's issuer meant. Neither is it a command an exec handler could run.
                        // And a credential confined to subsystems as well runs no command at all.
                        if (IsInternalSftp(forced) || ExecHandler is null || restrictions.PermittedSubsystems is not null)
                        {
                            await EmitAsync(AuditSink, new PolicyDeniedEvent(DateTimeOffset.UtcNow, "subsystem", name, IsInternalSftp(forced)                       ? "force-command internal-sftp: only SFTP, without options, is served"
                                                                                                                  : restrictions.PermittedSubsystems is not null ? "force-command: the credential is confined to subsystems, and runs no command"
                                                                                                                                                                 : "force-command: no command is run here"), CancellationToken).ConfigureAwait(false);
                            if (request.Value.WantReply) await Channel.ReplyAsync(false, CancellationToken).ConfigureAwait(false);
                            continue;
                        }

                        await RunExecAsync(Channel, Session, ExecHandler, AuditSink, forced, name, hasPty, request.Value.WantReply, CancellationToken).ConfigureAwait(false);
                        return;

                    }

                    Func<SshMuxChannel, CancellationToken, ValueTask>? serve = null;

                    // The terminal the client asked for before the subsystem, if any: a subsystem may be a
                    // console for people as much as a protocol for programs (ssh -t -s).
                    var terminal = new SshTerminal(pty);

                    if (Subsystems is not null && Subsystems.TryGetValue(name, out var served))
                        serve = served;

                    else if (SubsystemFor is not null)
                    {
                        try
                        {
                            serve = await SubsystemFor(name, terminal, CancellationToken).ConfigureAwait(false);
                        }
                        catch (Exception exception) when (exception is not OperationCanceledException || !CancellationToken.IsCancellationRequested)
                        {
                            // Refused rather than left unanswered: the client waits for the reply.
                            reason = $"not served: {exception.Message}";
                        }
                    }

                    if (serve is not null)
                    {
                        if (!await GrantAsync(Channel, AuditSink, new SubsystemRequestedEvent(DateTimeOffset.UtcNow, name), "subsystem", name, request.Value.WantReply, CancellationToken).ConfigureAwait(false))
                            return;

                        if (request.Value.WantReply) await Channel.ReplyAsync(true, CancellationToken).ConfigureAwait(false);

                        // As for a shell, the channel's requests go on being read while the subsystem runs:
                        // a resize reaches a console as it comes, and a request it cannot serve is refused
                        // rather than left unanswered until the subsystem ends.
                        var running = Task.Run(async () => await serve(Channel, CancellationToken).ConfigureAwait(false));

                        await ReadRequestsBesideAsync(Channel, terminal, running, CancellationToken).ConfigureAwait(false);
                        await running.ConfigureAwait(false);
                        return;
                    }
                    await EmitAsync(AuditSink, new PolicyDeniedEvent(DateTimeOffset.UtcNow, "subsystem", name, reason), CancellationToken).ConfigureAwait(false);
                    if (request.Value.WantReply) await Channel.ReplyAsync(false, CancellationToken).ConfigureAwait(false);
                    continue;
                }

                // A credential confined to subsystems gets neither a shell nor a command.
                if (type is "exec" or "shell" && restrictions.PermittedSubsystems is not null)
                {
                    await EmitAsync(AuditSink, new PolicyDeniedEvent(DateTimeOffset.UtcNow, type, said, "the credential is confined to subsystems"), CancellationToken).ConfigureAwait(false);
                    if (request.Value.WantReply) await Channel.ReplyAsync(false, CancellationToken).ConfigureAwait(false);
                    continue;
                }

                // A credential forced to internal-sftp is meant for SFTP and nothing else. sshd answers its
                // shell or command with one line and exit status 1 (SUBSYSTEM_INT_SFTP_ERROR), rather than
                // running "internal-sftp" as a command - and so does this server, exec handler or not.
                if (type is "exec" or "shell" && restrictions.ForcedCommand is String sftpOnly && IsInternalSftp(sftpOnly))
                {

                    await EmitAsync(AuditSink, new PolicyDeniedEvent(DateTimeOffset.UtcNow, type, said, "force-command internal-sftp: only SFTP is served"), CancellationToken).ConfigureAwait(false);

                    if (request.Value.WantReply)
                        await Channel.ReplyAsync(true, CancellationToken).ConfigureAwait(false);

                    await Channel.SendDataAsync(System.Text.Encoding.UTF8.GetBytes(hasPty ? "This service allows sftp connections only.\r\n" : "This service allows sftp connections only.\n"), CancellationToken).ConfigureAwait(false);
                    await Channel.SendRequestAsync("exit-status", false, EncodeUInt32(1), CancellationToken).ConfigureAwait(false);
                    await Channel.CloseAsync(CancellationToken).ConfigureAwait(false);

                    return;

                }

                // A shell, where the credential is not confined to one command.
                if (type == "shell" && ShellHandler is not null && restrictions.ForcedCommand is null)
                {

                    if (!await GrantAsync(Channel, AuditSink, new SessionOpenedEvent(DateTimeOffset.UtcNow, Session.Username), "shell", "", request.Value.WantReply, CancellationToken).ConfigureAwait(false))
                        return;

                    if (request.Value.WantReply)
                        await Channel.ReplyAsync(true, CancellationToken).ConfigureAwait(false);

                    try
                    {
                        await RunShellAsync(Channel, Session, ShellHandler, pty, environment, Stopping, CancellationToken).ConfigureAwait(false);
                    }
                    finally
                    {
                        await EmitAsync(AuditSink, new SessionClosedEvent(DateTimeOffset.UtcNow, Session.Username), CancellationToken.None).ConfigureAwait(false);
                    }

                    return;

                }

                if (type is "exec" or "shell" && ExecHandler is not null)
                {

                    // A force-command certificate confines the session to the CA's command, whatever the
                    // client asked for — including a bare shell request. What it asked for is kept for
                    // the handler's information only (OpenSSH's SSH_ORIGINAL_COMMAND).
                    var forced    = restrictions.ForcedCommand;

                    await RunExecAsync(Channel, Session, ExecHandler, AuditSink, forced ?? said, forced is null ? null : said, hasPty, request.Value.WantReply, CancellationToken).ConfigureAwait(false);
                    return;
                }

                if (type is "exec" or "shell")
                {
                    await EmitAsync(AuditSink, new PolicyDeniedEvent(DateTimeOffset.UtcNow, type, said, "not served"), CancellationToken).ConfigureAwait(false);
                    if (request.Value.WantReply) await Channel.ReplyAsync(false, CancellationToken).ConfigureAwait(false);
                    continue;
                }

                if (type == "pty-req")
                {

                    // no-pty / restrict: refuse the terminal rather than granting it and pretending.
                    var allowed = restrictions.AllowPty;

                    if (allowed)
                    {
                        try
                        {
                            pty     = SshPty.Parse(request.Value.Data);
                            hasPty  = true;
                        }
                        catch (SshWireException)
                        {
                            // A terminal that cannot be read is not granted.
                            allowed = false;
                        }
                    }

                    if (request.Value.WantReply) await Channel.ReplyAsync(allowed, CancellationToken).ConfigureAwait(false);

                }
                else if (type == "env")
                {

                    // Kept for a shell to read, if AcceptEnv names it - as sshd, nothing otherwise: what a
                    // client may set is the server's to say, and LD_PRELOAD or PATH are not harmless - and
                    // within reason, as a client can send any number of these.
                    var accepted = false;

                    try
                    {

                        var (name, value) = ReadNameAndValue(request.Value.Data);

                        if (AcceptEnv is null || !AcceptEnv.Any(pattern => MatchesPattern(name, pattern)))
                            await EmitAsync(AuditSink, new PolicyDeniedEvent(DateTimeOffset.UtcNow, "env", name, "not in AcceptEnv"), CancellationToken).ConfigureAwait(false);

                        else if (environment.Count < MaxEnvironmentVariables && name.Length <= 256 && value.Length <= 4096)
                        {
                            environment[name] = value;
                            accepted = true;
                        }

                    }
                    catch (SshWireException)
                    { }

                    if (request.Value.WantReply) await Channel.ReplyAsync(accepted, CancellationToken).ConfigureAwait(false);

                }
                else if (type == "window-change")
                {

                    if (pty is not null)
                    {
                        try
                        {
                            pty = pty with { Size = SshWindowSize.ParseWindowChange(request.Value.Data) };
                        }
                        catch (SshWireException)
                        { }
                    }

                    if (request.Value.WantReply) await Channel.ReplyAsync(true, CancellationToken).ConfigureAwait(false);

                }
                else
                {

                    // X11 and agent forwarding are refused rather than served, and the refusal is
                    // audited because it is a decision and not an absence: an operator asking why
                    // their agent does not forward should find the answer in the log.
                    //
                    // Both spellings of the agent request. draft-ietf-sshm-ssh-agent assigns the
                    // unsuffixed "agent-req" (§5.2) and OpenSSH 10.3 implements it. The vendor name
                    // stays the one actually in use, because the draft permits the standard name only
                    // where support was advertised through EXT_INFO and we advertise nothing but
                    // server-sig-algs — so a conformant 10.3 peer still sends the @openssh.com
                    // spelling. The second string is therefore defensive rather than load-bearing: a
                    // peer that sends it anyway should still leave a trace instead of being refused in
                    // silence. ("agent-connect", the agent's channel, is not a request; a client that
                    // opens one is refused and audited where SshServer accepts channels.)
                    if (type is "x11-req" or "auth-agent-req@openssh.com" or "agent-req")
                        await EmitAsync(AuditSink, new PolicyDeniedEvent(DateTimeOffset.UtcNow, type, "", "not served"), CancellationToken).ConfigureAwait(false);

                    if (request.Value.WantReply)
                        await Channel.ReplyAsync(false, CancellationToken).ConfigureAwait(false);

                }

            }

        }

        #endregion

        #region (private) RunExecAsync(Channel, Session, Handler, AuditSink, Command, OriginalCommand, HasPty, WantReply, CancellationToken)

        /// <summary>
        /// The forced command of a credential confined to one (<c>force-command</c>), and sshd's name for
        /// its own SFTP server: a credential forced to it is served SFTP and nothing else.
        /// </summary>
        private const String InternalSftp = "internal-sftp";

        /// <summary>
        /// Whether a forced command is <c>internal-sftp</c>, with options or without - as sshd tells.
        /// </summary>
        private static Boolean IsInternalSftp(String ForcedCommand)

            => ForcedCommand.StartsWith(InternalSftp, StringComparison.Ordinal) &&
               (ForcedCommand.Length == InternalSftp.Length || ForcedCommand[InternalSftp.Length] is ' ' or '\t');


        /// <summary>
        /// Run a command with the exec handler, then tell the client its exit status and close the channel.
        /// </summary>
        /// <remarks>
        /// A handler that fails ends its command with exit status 255, as a shell handler that fails ends
        /// its shell. Why is audited (<see cref="ExecFailedEvent"/>) and not told to the client, which is
        /// waiting for the end of its command and not for the insides of the server.
        ///
        /// The channel's requests go on being read while the command runs, and a client that closes the
        /// channel cancels the handler's token - as with a shell.
        /// </remarks>
        /// <param name="Command">The command to run: the client's, or the credential's forced one.</param>
        /// <param name="OriginalCommand">What the client asked for, where a forced command replaced it.</param>
        private static async ValueTask RunExecAsync(SshMuxChannel      Channel,
                                                    SshSessionInfo     Session,
                                                    SshExecHandler     Handler,
                                                    ISshAuditSink?     AuditSink,
                                                    String             Command,
                                                    String?            OriginalCommand,
                                                    Boolean            HasPty,
                                                    Boolean            WantReply,
                                                    CancellationToken  CancellationToken)
        {

            if (!await GrantAsync(Channel, AuditSink, new ExecRequestedEvent(DateTimeOffset.UtcNow, Command), "exec", Command, WantReply, CancellationToken).ConfigureAwait(false))
                return;

            if (WantReply)
                await Channel.ReplyAsync(true, CancellationToken).ConfigureAwait(false);

            var context = new SshExecContext(
                              Command,
                              Session.Username,
                              (data, isErr, ct) => isErr
                                                       ? Channel.SendErrorAsync(data, ct)
                                                       : Channel.SendDataAsync (data, ct),
                              hasPty:           HasPty,
                              originalCommand:  OriginalCommand
                          );

            Int32       exit;
            Exception?  failure = null;

            try
            {

                using var closed  = new CancellationTokenSource();
                using var ended   = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken, closed.Token);

                _ = Channel.Closed.ContinueWith(_ => {
                        try { closed.Cancel(); } catch (ObjectDisposedException) { }
                    }, TaskScheduler.Default);

                var running       = Task.Run(async () => await Handler(context, ended.Token).ConfigureAwait(false));

                try
                {
                    await ReadRequestsBesideAsync(Channel, new SshTerminal(null), running, CancellationToken).ConfigureAwait(false);
                }
                catch
                {
                    await closed.CancelAsync().ConfigureAwait(false);
                    throw;
                }

                exit = await running.ConfigureAwait(false);

            }
            catch (Exception exception) when (!CancellationToken.IsCancellationRequested)
            {

                exit = 255;

                // A client that closed the channel fails the handler's next write: that is the client's
                // leaving, and no failure of the handler's.
                if (!Channel.IsOver)
                    failure = exception;

            }

            try
            {
                // Not on a channel the client closed: OpenSSH ends a connection that sends on one.
                await Channel.SendExitStatusAsync((UInt32) exit, CancellationToken).ConfigureAwait(false);
                await Channel.CloseAsync(CancellationToken).ConfigureAwait(false);
            }
            finally
            {
                // After the client was told, so that a slow audit sink does not keep it waiting.
                if (failure is not null)
                    await EmitAsync(AuditSink, new ExecFailedEvent(DateTimeOffset.UtcNow, Command, $"{failure.GetType().Name}: {failure.Message}"), CancellationToken).ConfigureAwait(false);
            }

        }

        #endregion

        #region (private) RunShellAsync(Channel, Session, Handler, Pty, Environment, Stopping, CancellationToken)

        /// <summary>
        /// Run a shell to its end, reading the channel's requests beside it, and tell the client its exit
        /// status - where the client is still there to be told.
        /// </summary>
        private static async Task RunShellAsync(SshMuxChannel                        Channel,
                                                SshSessionInfo                       Session,
                                                SshShellHandler                      Handler,
                                                SshPty?                              Pty,
                                                IReadOnlyDictionary<String, String>  Environment,
                                                CancellationToken                    Stopping,
                                                CancellationToken                    CancellationToken)
        {

            // The client closed the channel, or the connection went: the channel's Closed task ends either
            // way, faulted in the second case.
            using var closed  = new CancellationTokenSource();
            using var ended   = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken, Stopping, closed.Token);

            _ = Channel.Closed.ContinueWith(_ => {
                    try { closed.Cancel(); } catch (ObjectDisposedException) { }
                }, TaskScheduler.Default);

            var terminal  = new SshTerminal(Pty);
            var context   = new SshShellContext(Channel, Session, terminal, Environment, closed.Token, Stopping);

            // On a task of its own, so that a handler that does not await anything for a while does not
            // keep the requests from being read.
            var running   = Task.Run(async () => await Handler(context, ended.Token).ConfigureAwait(false));

            await ReadRequestsBesideAsync(Channel, terminal, running, CancellationToken).ConfigureAwait(false);

            Int32 exit;

            try
            {
                exit = await running.ConfigureAwait(false);
            }
            catch
            {
                exit = 255;
            }

            if (closed.IsCancellationRequested)
                return;

            try
            {
                await Channel.SendRequestAsync("exit-status", false, EncodeUInt32((UInt32) exit), CancellationToken).ConfigureAwait(false);
                await Channel.CloseAsync(CancellationToken).ConfigureAwait(false);
            }
            catch
            {
                // The client went while it was being told.
            }

        }

        #endregion

        #region (private) ReadRequestsBesideAsync(Channel, Terminal, Running, CancellationToken)

        /// <summary>
        /// Read the channel's requests while a shell, a subsystem or a command runs, until it ends or the channel is
        /// closed: a <c>window-change</c>, a <c>signal</c> and a <c>break</c> go to the terminal as they
        /// come, everything else is refused - a second pty, a second shell.
        /// </summary>
        private static async Task ReadRequestsBesideAsync(SshMuxChannel      Channel,
                                                          SshTerminal        Terminal,
                                                          Task               Running,
                                                          CancellationToken  CancellationToken)
        {

            var requested = Channel.ReadRequestAsync(CancellationToken).AsTask();

            while (true)
            {

                if (await Task.WhenAny(Running, requested).ConfigureAwait(false) == Running)
                    break;

                SshChannelRequest? request;

                try
                {
                    request = await requested.ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                // No more requests: the channel is closed. The handler hears of it through its token.
                if (request is not SshChannelRequest next)
                    break;

                var handled = false;

                try
                {
                    switch (next.Type)
                    {

                        case "window-change":
                            Terminal.OnWindowChange(SshWindowSize.ParseWindowChange(next.Data));
                            handled = true;
                            break;

                        case "signal":
                            Terminal.OnSignal(ReadString(next.Data));
                            handled = true;
                            break;

                        case "break":
                            Terminal.OnBreak(ReadUInt32(next.Data));
                            handled = true;
                            break;

                    }
                }
                catch (SshWireException)
                {
                    handled = false;
                }

                // Only a break is answered with success (RFC 4335); the others want no reply, and
                // whatever else arrives now is refused - a second pty, a second shell.
                if (next.WantReply)
                    await Channel.ReplyAsync(handled && next.Type == "break", CancellationToken).ConfigureAwait(false);

                requested = Channel.ReadRequestAsync(CancellationToken).AsTask();

            }

            // A read still waiting ends with the channel; nothing waits for it, and nothing it ends with
            // is anybody's business.
            _ = requested.ContinueWith(task => _ = task.Exception, TaskContinuationOptions.OnlyOnFaulted);

        }

        #endregion

        #region (private) EmitAsync(Sink, Event, CancellationToken)

        private static ValueTask EmitAsync(ISshAuditSink? Sink, SshAuditEvent Event, CancellationToken CancellationToken)
            => SshAudit.RecordAsync(Sink, Event, CancellationToken);

        #endregion

        #region (private) GrantAsync(Channel, Sink, Event, Type, Target, WantReply, CancellationToken)

        /// <summary>
        /// Record what the session is about to be given. Where the sink fails, the client is refused it and
        /// its channel closed: nothing runs unrecorded.
        /// </summary>
        /// <returns>Whether it is recorded, and may be given.</returns>
        private static async ValueTask<Boolean> GrantAsync(SshMuxChannel      Channel,
                                                           ISshAuditSink?     Sink,
                                                           SshAuditEvent      Event,
                                                           String             Type,
                                                           String             Target,
                                                           Boolean            WantReply,
                                                           CancellationToken  CancellationToken)
        {

            if (await SshAudit.GrantAsync(Sink, Event, Type, Target, CancellationToken).ConfigureAwait(false) is null)
                return true;

            if (WantReply)
                await Channel.ReplyAsync(false, CancellationToken).ConfigureAwait(false);

            await Channel.CloseAsync(CancellationToken).ConfigureAwait(false);

            return false;

        }

        #endregion

        /// <summary>
        /// How many <c>env</c> requests a session keeps.
        /// </summary>
        private const Int32 MaxEnvironmentVariables = 64;

        /// <summary>
        /// Whether <paramref name="Name"/> matches <paramref name="Pattern"/> as sshd's <c>match_pattern()</c>
        /// has it: <c>*</c> for any run of characters, <c>?</c> for any one, everything else as it stands -
        /// case-sensitive, as variable names are.
        /// </summary>
        internal static Boolean MatchesPattern(String Name, String Pattern)
        {

            Int32 n = 0, p = 0, star = -1, resume = 0;

            while (n < Name.Length)
            {
                if (p < Pattern.Length && (Pattern[p] == '?' || Pattern[p] == Name[n]))
                {
                    n++;
                    p++;
                }
                else if (p < Pattern.Length && Pattern[p] == '*')
                {
                    star   = p++;
                    resume = n;
                }
                else if (star >= 0)
                {
                    p = star + 1;
                    n = ++resume;
                }
                else
                    return false;
            }

            while (p < Pattern.Length && Pattern[p] == '*')
                p++;

            return p == Pattern.Length;

        }

        private static (String Name, String Value) ReadNameAndValue(Byte[] Data)
        {
            var r = new SshPacketReader(Data);
            return (r.ReadString(), r.ReadString());
        }


        #region (helpers) encode / decode

        /// <summary>
        /// Encode a single SSH string (for an <c>exec</c> command payload).
        /// </summary>
        public static Byte[] EncodeString(String Value)
        {
            var abw = new ArrayBufferWriter<Byte>(); var w = new SshPacketWriter(abw);
            w.WriteString(Value);
            return abw.WrittenSpan.ToArray();
        }

        /// <summary>
        /// Encode a single uint32 (for an <c>exit-status</c> payload).
        /// </summary>
        public static Byte[] EncodeUInt32(UInt32 Value)
        {
            var abw = new ArrayBufferWriter<Byte>(); var w = new SshPacketWriter(abw);
            w.WriteUInt32(Value);
            return abw.WrittenSpan.ToArray();
        }

        private static String ReadString(Byte[] Data) { var r = new SshPacketReader(Data); return r.ReadString(); }
        private static UInt32 ReadUInt32(Byte[] Data) { var r = new SshPacketReader(Data); return r.ReadUInt32(); }

        private static async ValueTask<Byte[]> CopyToBytesAsync(Stream Stream, CancellationToken CancellationToken)
        {
            using var buffer = new MemoryStream();
            await Stream.CopyToAsync(buffer, CancellationToken).ConfigureAwait(false);
            return buffer.ToArray();
        }

        #endregion

    }

}
