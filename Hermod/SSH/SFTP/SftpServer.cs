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

using System.Text;
using System.Text.Unicode;
using System.Buffers;
using System.Globalization;
using System.Buffers.Binary;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.SFTP
{

    /// <summary>
    /// Serves the SFTP protocol (version 3) over a channel duplex, dispatching requests to an
    /// <see cref="ISftpFileSystem"/> and returning the appropriate STATUS / HANDLE / DATA / NAME / ATTRS
    /// responses. One request is processed at a time (no pipelining), which is sufficient for correctness.
    /// </summary>
    public static class SftpServer
    {

        /// <summary>
        /// Default maximum number of concurrently open file and directory handles per SFTP session
        /// when <see cref="SftpLimits.MaxOpenHandles"/> is not specified.
        /// </summary>
        public const Int32 DefaultMaxOpenHandles = 256;

        /// <summary>
        /// The longest path served, in characters: 4096, as PATH_MAX has it on Linux, where OpenSSH's
        /// sftp-server gets no further either. A packet could carry one of 256 KiB, and the audit keeps
        /// what a client asked for.
        /// </summary>
        public const Int32 MaxPathLength = 4096;

        #region ServeAsync(Channel, FileSystem, CancellationToken)

        /// <summary>
        /// Run the SFTP server loop over an established subsystem channel. When <paramref name="Profile"/>
        /// is given, each operation is gated against it (least privilege): a denied operation returns
        /// SSH_FX_PERMISSION_DENIED without touching the file system. When <paramref name="Limits"/> is given,
        /// per-session size quotas are enforced (a quota overrun discards the partial upload) and upload/
        /// download throughput is throttled via a token bucket.
        /// </summary>
        /// <remarks>
        /// A client that breaks the protocol - a packet longer than <see cref="MaxPacketLength"/>, or one
        /// that cannot be read - ends the session, as with OpenSSH's sftp-server: the channel is closed,
        /// so that the client is not left waiting for answers that will not come, and the
        /// <see cref="SshWireException"/> is thrown for the caller to log.
        /// </remarks>
        /// <param name="ClientIdentification">
        /// What the client said it is in its identification string, where it is known. It decides one
        /// thing: in which order the client sends the two paths of SSH_FXP_SYMLINK - see
        /// <see cref="SendsSymlinkInDraftOrder"/>. Last, after the cancellation token, so that every
        /// caller that passed that token by position still compiles.
        /// </param>
        /// <param name="AuditSink">
        /// Where what the session does is recorded: an <see cref="SftpRequestedEvent"/> before anything is
        /// opened or changed, which is refused where the sink fails to record it, an
        /// <see cref="SftpOperationEvent"/> with how it ended, and a <see cref="PolicyDeniedEvent"/> for
        /// what the profile or a quota refused. Null records nothing.
        /// </param>
        public static async ValueTask ServeAsync(ISftpDuplex               Channel,
                                                 ISftpFileSystem           FileSystem,
                                                 SshAccessProfile?         Profile               = null,
                                                 SftpLimits?               Limits                = null,
                                                 CancellationToken         CancellationToken     = default,
                                                 SshIdentificationString?  ClientIdentification  = null,
                                                 ISshAuditSink?            AuditSink             = null)
        {

            var audit = new SftpAudit(AuditSink);

            try
            {
                await ServeRequestsAsync(Channel, FileSystem, Profile, Limits, audit, SendsSymlinkInDraftOrder(ClientIdentification), CancellationToken).ConfigureAwait(false);
            }
            catch (SshWireException exception)
            {

                await audit.UnreadableAsync(exception.Message).ConfigureAwait(false);

                try
                {
                    await Channel.CloseAsync(CancellationToken).ConfigureAwait(false);
                }
                catch
                { }

                throw;

            }

        }

        #region SendsSymlinkInDraftOrder(ClientIdentification)

        /// <summary>
        /// Whether a client sends the two paths of SSH_FXP_SYMLINK in the order of
        /// draft-ietf-secsh-filexfer-02 - the link first, then its target - rather than in OpenSSH's.
        ///
        /// <para>
        /// OpenSSH swapped the two against the draft long ago, and most clients followed it: the
        /// OpenSSH sftp client, pkg/sftp, Paramiko, libssh2. libssh did not. It sends OpenSSH's order
        /// only to a server whose identification string says OpenSSH, and the draft's to every other -
        /// so to this one, whose answer was a link at the target's path, pointing at where the link was
        /// meant to be. Nothing in the protocol tells the two orders apart, so the client's name has to.
        /// </para>
        ///
        /// <para>
        /// "libssh_" and not "libssh": libssh2 calls itself "libssh2_" and sends OpenSSH's order.
        /// </para>
        /// </summary>
        /// <param name="ClientIdentification">What the client said it is, where that is known.</param>
        public static Boolean SendsSymlinkInDraftOrder(SshIdentificationString? ClientIdentification)

            => ClientIdentification?.SoftwareVersion.StartsWith("libssh_", StringComparison.Ordinal) == true;

        #endregion


        private static async ValueTask ServeRequestsAsync(ISftpDuplex        Channel,
                                                          ISftpFileSystem    FileSystem,
                                                          SshAccessProfile?  Profile,
                                                          SftpLimits?        Limits,
                                                          SftpAudit          Audit,
                                                          Boolean            SymlinkInDraftOrder,
                                                          CancellationToken  CancellationToken)
        {

            var session = new SftpSession(
                               Limits is { HasSizeQuota: true } ? new SftpQuotaTracker(Limits) : null,
                               Limits is { UploadBytesPerSecond: > 0 }   ? new TokenBucketRateLimiter(Limits.UploadBytesPerSecond!.Value,   Limits.TimeProvider, Limits.BurstBytes) : null,
                               Limits is { DownloadBytesPerSecond: > 0 } ? new TokenBucketRateLimiter(Limits.DownloadBytesPerSecond!.Value, Limits.TimeProvider, Limits.BurstBytes) : null,
                               Limits);

            // 1. INIT → VERSION.
            var init = await ReadPacketAsync(Channel, CancellationToken).ConfigureAwait(false)
                       ?? throw new SshWireException("The SFTP client closed the channel before SSH_FXP_INIT.");

            if ((SftpPacketType) init[0] != SftpPacketType.Init)
                throw new SshWireException("Expected SSH_FXP_INIT.");

            await SendAsync(Channel, BuildVersion(), CancellationToken).ConfigureAwait(false);

            // 2. Request loop — always close any handles the client left behind when the session ends
            //    (abrupt disconnect, cancellation, or wire error) so backing file descriptors never leak.
            try
            {
                while (true)
                {

                    var packet = await ReadPacketAsync(Channel, CancellationToken).ConfigureAwait(false);
                    if (packet is null)
                    {
                        // The client closed the SFTP channel — complete the close handshake so the peer can exit.
                        try { await Channel.CloseAsync(CancellationToken).ConfigureAwait(false); } catch { }
                        return;
                    }

                    var request   = ParseRequest(packet, SymlinkInDraftOrder);
                    var response  = await AnswerAsync(FileSystem, session, Profile, Audit, request, CancellationToken).ConfigureAwait(false);

                    await SendAsync(Channel, response, CancellationToken).ConfigureAwait(false);

                }
            }
            finally
            {
                foreach (var (handle, open) in session.Handles.ToArray())
                {
                    session.Quota?.OnClose(handle);
                    session.Handles.Remove(handle);
                    try { await FileSystem.AbandonAsync(handle, CancellationToken.None).ConfigureAwait(false); } catch { }
                    await Audit.ClosedAsync(open, Abandoned: true).ConfigureAwait(false);
                }
            }

        }

        /// <summary>
        /// The most that is read at once, whatever a client asks for: what fits into a packet of
        /// <see cref="MaxPacketLength"/>, as with OpenSSH. A read may always return less than it was asked for.
        /// </summary>
        private const Int32 MaxReadLength = MaxPacketLength - 1024;

        private sealed record SftpSession(SftpQuotaTracker? Quota, TokenBucketRateLimiter? Upload, TokenBucketRateLimiter? Download, SftpLimits? Limits)
        {
            // The open handles: their path, so that handle-based requests (FSTAT) can resolve it, and what
            // came of them so far.
            public Dictionary<String, SftpOpenHandle> Handles { get; } = [];
        }

        /// <returns>Whether the partial upload was removed.</returns>
        private static async ValueTask<Boolean> CleanupPartialAsync(ISftpFileSystem FileSystem, String Handle, String? Path, CancellationToken CancellationToken)
        {

            if (Handle.Length > 0)
                try { await FileSystem.AbandonAsync(Handle, CancellationToken).ConfigureAwait(false); } catch { }

            if (Path is null)
                return false;

            try
            {
                await FileSystem.RemoveAsync(Path, CancellationToken).ConfigureAwait(false);
                return true;
            }
            catch
            {
                return false;
            }

        }

        #endregion


        #region (private) AnswerAsync(FileSystem, Session, Profile, Audit, Request, CancellationToken)

        /// <summary>
        /// Answer one request: refuse what the profile does not allow, and what cannot be recorded; carry
        /// out the rest, and record how it ended before the client is told.
        /// </summary>
        private static async ValueTask<Byte[]> AnswerAsync(ISftpFileSystem    FileSystem,
                                                           SftpSession        Session,
                                                           SshAccessProfile?  Profile,
                                                           SftpAudit          Audit,
                                                           SftpRequest        Request,
                                                           CancellationToken  CancellationToken)
        {

            var name        = SftpAudit.NameOf(Request.Type, Request.ExtendedName);
            var pathLength  = Math.Max(Request.Path.Length, Request.TargetPath.Length);

            if (pathLength > MaxPathLength)
            {
                await Audit.PathTooLongAsync(name, pathLength).ConfigureAwait(false);
                return BuildStatus(Request.RequestId, SftpStatusCode.Failure, $"The path is longer than {MaxPathLength} characters.");
            }

            var open        = Session.Handles.GetValueOrDefault(Request.Handle);
            var writingTo   = Session.Handles.GetValueOrDefault(Request.WriteHandle);

            #region What the profile does not allow

            if (Profile is not null && !Profile.AllowsSftp(RequiredPermission(Request)))
            {

                // One read or write refused is many: a client sends dozens before it sees the first answer.
                var perHandle = Request.Type is SftpPacketType.Read or SftpPacketType.Write or SftpPacketType.ReadDir;

                if (!perHandle || open?.DenialRecorded != true)
                    await Audit.DeniedAsync("sftp", open?.Path ?? Request.Path, $"{name} is not permitted by the access profile").ConfigureAwait(false);

                if (perHandle && open is not null)
                    open.DenialRecorded = true;

                return BuildStatus(Request.RequestId, SftpStatusCode.PermissionDenied, "Operation not permitted by the access profile.");

            }

            #endregion

            var operation = RecordedOperation(Request, name, open, writingTo);

            if (operation is not null &&
                !await Audit.GrantAsync(operation,
                                        Request.Type == SftpPacketType.Open ? Request.OpenFlags : null,
                                        Request.Attributes,
                                        CancellationToken).ConfigureAwait(false))
            {
                return BuildStatus(Request.RequestId, SftpStatusCode.PermissionDenied, "Operation not permitted.");
            }

            var writtenBefore = writingTo?.BytesWritten ?? 0;
            (SftpStatusCode Code, String Reason)? failure = null;
            Byte[] response;

            try
            {
                response = await DispatchAsync(FileSystem, Session, Request, CancellationToken).ConfigureAwait(false);
            }
            catch (SftpQuotaExceededException e)
            {

                // Mid-write overrun: discard the partial upload and keep the session healthy.
                if (Request.WriteHandle.Length > 0)
                {
                    Session.Quota?.OnClose(Request.WriteHandle);
                    Session.Handles.Remove(Request.WriteHandle);
                }

                var removed = await CleanupPartialAsync(FileSystem, Request.WriteHandle, e.PathToCleanup, CancellationToken).ConfigureAwait(false);

                failure     = (e.Code, e.Message);
                response    = BuildStatus(Request.RequestId, e.Code, e.Message);

                // Once a file: the writes the client had sent already find it closed, and are not recorded.
                if (operation is not null || writingTo is not null)
                    await Audit.DeniedAsync("sftp-quota", writingTo?.Path ?? Request.Path, e.Message).ConfigureAwait(false);

                if (writingTo is not null)
                {
                    writingTo.Failure ??= (e.Code, removed ? $"{e.Message} The file was removed." : e.Message);
                    await Audit.ClosedAsync(writingTo).ConfigureAwait(false);
                }

            }
            catch (Exception e)
            {

                // What an SftpException says is meant for the client. Anything else is for the audit alone: the
                // operating system names the server's own paths.
                var code  = (e as SftpException)?.Code ?? SftpStatusCode.Failure;

                failure   = (code, e is OperationCanceledException && CancellationToken.IsCancellationRequested
                                       ? "the session ended meanwhile"
                                       : e.Message);
                response  = BuildStatus(Request.RequestId, code, e is SftpException ? e.Message : "The operation failed.");

            }

            if (operation is not null)
            {

                var copied = Request.ExtendedName == "copy-data"
                                 ? writingTo!.BytesWritten - writtenBefore
                                 : 0;

                await Audit.EndedAsync(operation, failure?.Code ?? SftpStatusCode.Ok, failure?.Reason, copied, copied).ConfigureAwait(false);

            }

            // Closed, whatever the file system said to it: the handle is gone.
            else if (Request.Type == SftpPacketType.Close)
            {
                if (open is not null)
                    await Audit.ClosedAsync(open, failure).ConfigureAwait(false);
            }

            else if (failure is not null)
            {

                // A transfer that goes wrong is recorded with the file's end.
                if (open is { IsDirectory: false } && name is ("read" or "write" or "fsync"))
                    open.Failure ??= failure;

                // Merely looking is not recorded, but being refused a look is.
                else if (failure.Value.Code == SftpStatusCode.PermissionDenied)
                    await Audit.EndedAsync(new SftpAudit.Operation(name, open?.Path ?? Request.Path, null), failure.Value.Code, failure.Value.Reason).ConfigureAwait(false);

            }

            return response;

        }

        #endregion

        #region (private) RecordedOperation(Request, Name, Open, WritingTo)

        /// <summary>
        /// The operation a request asks for, where it is one that opens or changes something - and null
        /// where it is not, or where it names a handle that is not open, and so does nothing. OpenSSH's
        /// sftp-server logs the same ones.
        /// </summary>
        private static SftpAudit.Operation? RecordedOperation(SftpRequest      Request,
                                                              String           Name,
                                                              SftpOpenHandle?  Open,
                                                              SftpOpenHandle?  WritingTo)

            => Request.Type switch {

                   SftpPacketType.Open      or
                   SftpPacketType.OpenDir   or
                   SftpPacketType.MkDir     or
                   SftpPacketType.RmDir     or
                   SftpPacketType.Remove    or
                   SftpPacketType.SetStat   => new (Name, Request.Path, null),

                   SftpPacketType.Rename    or
                   SftpPacketType.Symlink   => new (Name, Request.Path, Request.TargetPath),

                   SftpPacketType.FSetStat  => Open is not null
                                                   ? new (Name, Open.Path, null)
                                                   : null,

                   SftpPacketType.Extended  => Request.ExtendedName switch {
                                                   "posix-rename@openssh.com"  => new (Name, Request.Path, Request.TargetPath),
                                                   "lsetstat@openssh.com"      => new (Name, Request.Path, null),
                                                   "copy-data"                 => Open is not null && WritingTo is not null
                                                                                      ? new (Name, Open.Path, WritingTo.Path)
                                                                                      : null,
                                                   _                           => null
                                               },

                   _                        => null

               };

        #endregion


        #region (private) DispatchAsync(FileSystem, Request, CancellationToken)

        private static async ValueTask<Byte[]> DispatchAsync(ISftpFileSystem FileSystem, SftpSession Session, SftpRequest Request, CancellationToken CancellationToken)
        {

            // Nothing here has such a name, and nothing gets one.
            if (Request.PathIsNoUTF8)
                throw new SftpException(CreatesAnEntry(Request) ? SftpStatusCode.Failure : SftpStatusCode.NoSuchFile,
                                        "The path is no valid UTF-8.");

            // A file system may serve many sessions, and number its handles for all of them: a handle this
            // session did not open is somebody else's, and here it is none.
            if (ActsOnAHandle(Request) && !Session.Handles.ContainsKey(Request.Handle))
                throw new SftpException(SftpStatusCode.Failure, "Invalid handle.");

            switch (Request.Type)
            {

                case SftpPacketType.RealPath:
                    return BuildName(Request.RequestId, new SftpDirectoryEntry(await FileSystem.RealPathAsync(Request.Path, CancellationToken).ConfigureAwait(false), SftpFileAttributes.Directory()));

                case SftpPacketType.Open:
                {
                    var maxOpenHandles = Session.Limits?.MaxOpenHandles ?? DefaultMaxOpenHandles;
                    if (maxOpenHandles > 0 && Session.Handles.Count >= maxOpenHandles)
                        throw new SftpException(SftpStatusCode.Failure, $"Maximum number of open handles ({maxOpenHandles}) reached.");

                    var writable = (Request.OpenFlags & (SftpOpenFlags.Write | SftpOpenFlags.Append | SftpOpenFlags.Create | SftpOpenFlags.Truncate)) != 0;
                    var creating = Request.OpenFlags.HasFlag(SftpOpenFlags.Create);

                    // Enforce the file-count quota before anything is created on the backing store. A file that
                    // is there already is not created, and not removed either where a write exceeds the quota -
                    // unless opening it empties it, and what is in it is what was uploaded.
                    var isNew    = creating && Session.Quota is not null && !await ExistsAsync(FileSystem, Request.Path, CancellationToken).ConfigureAwait(false);

                    if (isNew)
                        Session.Quota?.CheckCanCreate(Request.Path);

                    var handle = await FileSystem.OpenAsync(Request.Path, Request.OpenFlags, CancellationToken).ConfigureAwait(false);

                    if (writable)
                        Session.Quota?.RegisterWritable(handle, Request.Path, isNew, RemoveOnOverrun: isNew || Request.OpenFlags.HasFlag(SftpOpenFlags.Truncate));
                    Session.Handles[handle] = new SftpOpenHandle(Request.Path, IsDirectory: false) { Appends = Request.OpenFlags.HasFlag(SftpOpenFlags.Append) };

                    return BuildHandle(Request.RequestId, handle);
                }

                case SftpPacketType.OpenDir:
                {
                    var maxOpenHandles = Session.Limits?.MaxOpenHandles ?? DefaultMaxOpenHandles;
                    if (maxOpenHandles > 0 && Session.Handles.Count >= maxOpenHandles)
                        throw new SftpException(SftpStatusCode.Failure, $"Maximum number of open handles ({maxOpenHandles}) reached.");

                    var handle = await FileSystem.OpenDirectoryAsync(Request.Path, CancellationToken).ConfigureAwait(false);
                    Session.Handles[handle] = new SftpOpenHandle(Request.Path, IsDirectory: true);
                    return BuildHandle(Request.RequestId, handle);
                }

                case SftpPacketType.Close:
                    Session.Quota?.OnClose(Request.Handle);
                    Session.Handles.Remove(Request.Handle);
                    await FileSystem.CloseAsync(Request.Handle, CancellationToken).ConfigureAwait(false);
                    return BuildStatus(Request.RequestId, SftpStatusCode.Ok, "OK");

                case SftpPacketType.Read:
                {
                    var data = await FileSystem.ReadAsync(Request.Handle, Request.Offset, (Int32) Math.Min(Request.Length, MaxReadLength), CancellationToken).ConfigureAwait(false);
                    if (data.Length == 0)
                        return BuildStatus(Request.RequestId, SftpStatusCode.Eof, "EOF");
                    if (Session.Handles.TryGetValue(Request.Handle, out var readFrom))
                        readFrom.BytesRead += data.Length;
                    if (Session.Download is not null)
                        await Session.Download.ThrottleAsync(data.Length, CancellationToken).ConfigureAwait(false);
                    return BuildData(Request.RequestId, data);
                }

                case SftpPacketType.Write:
                {
                    var writtenTo = Session.Handles[Request.Handle];
                    var offset    = await WriteOffsetAsync(FileSystem, Request.Handle, writtenTo, Request.Offset, CancellationToken).ConfigureAwait(false);
                    // Meter first (throws on overrun → the partial file is discarded upstream), then write.
                    Session.Quota?.OnWrite(Request.Handle, offset, Request.Data.Length);
                    await FileSystem.WriteAsync(Request.Handle, offset, Request.Data, CancellationToken).ConfigureAwait(false);
                    writtenTo.BytesWritten += Request.Data.Length;
                    if (Session.Upload is not null)
                        await Session.Upload.ThrottleAsync(Request.Data.Length, CancellationToken).ConfigureAwait(false);
                    return BuildStatus(Request.RequestId, SftpStatusCode.Ok, "OK");
                }

                case SftpPacketType.ReadDir:
                {
                    var entries = await FileSystem.ReadDirectoryAsync(Request.Handle, CancellationToken).ConfigureAwait(false);
                    return entries.Count == 0
                               ? BuildStatus(Request.RequestId, SftpStatusCode.Eof, "EOF")
                               : BuildName(Request.RequestId, entries, DateTimeOffset.UtcNow);
                }

                case SftpPacketType.Stat:
                    return BuildAttrs(Request.RequestId, await FileSystem.StatAsync(Request.Path, CancellationToken).ConfigureAwait(false));

                case SftpPacketType.LStat:
                    return BuildAttrs(Request.RequestId, await FileSystem.LStatAsync(Request.Path, CancellationToken).ConfigureAwait(false));

                case SftpPacketType.ReadLink:
                    return BuildName(Request.RequestId, new SftpDirectoryEntry(await FileSystem.ReadLinkAsync(Request.Path, CancellationToken).ConfigureAwait(false), new ()));

                // A link is an entry of its own, so it counts against the file-count quota like a file.
                case SftpPacketType.Symlink:
                    Session.Quota?.CheckCanCreate(Request.Path);
                    await FileSystem.CreateSymbolicLinkAsync(Request.Path, Request.TargetPath, CancellationToken).ConfigureAwait(false);
                    Session.Quota?.RegisterCreated(Request.Path);
                    return BuildStatus(Request.RequestId, SftpStatusCode.Ok, "OK");

                case SftpPacketType.FStat:
                {
                    if (!Session.Handles.TryGetValue(Request.Handle, out var fstat))
                        return BuildStatus(Request.RequestId, SftpStatusCode.Failure, "Invalid handle.");
                    return BuildAttrs(Request.RequestId, await FileSystem.StatAsync(fstat.Path, CancellationToken).ConfigureAwait(false));
                }

                // Applied, or refused with a status that says why — never acknowledged and dropped, which is
                // what this used to do: chmod, a preserved mtime and a truncation all "succeeded" unchanged.
                case SftpPacketType.SetStat:
                    CheckSize(Session, Request);
                    await FileSystem.SetAttributesAsync(Request.Path, Request.Attributes ?? new (), CancellationToken).ConfigureAwait(false);
                    return BuildStatus(Request.RequestId, SftpStatusCode.Ok, "OK");

                case SftpPacketType.FSetStat:
                {
                    if (!Session.Handles.TryGetValue(Request.Handle, out var fsetstat))
                        return BuildStatus(Request.RequestId, SftpStatusCode.Failure, "Invalid handle.");
                    CheckSize(Session, Request);
                    await FileSystem.SetAttributesAsync(fsetstat.Path, Request.Attributes ?? new (), CancellationToken).ConfigureAwait(false);
                    return BuildStatus(Request.RequestId, SftpStatusCode.Ok, "OK");
                }

                case SftpPacketType.MkDir:
                    await FileSystem.MakeDirectoryAsync(Request.Path, CancellationToken).ConfigureAwait(false);
                    return BuildStatus(Request.RequestId, SftpStatusCode.Ok, "OK");

                case SftpPacketType.Remove:
                    await FileSystem.RemoveAsync(Request.Path, CancellationToken).ConfigureAwait(false);
                    return BuildStatus(Request.RequestId, SftpStatusCode.Ok, "OK");

                case SftpPacketType.RmDir:
                    await FileSystem.RemoveDirectoryAsync(Request.Path, CancellationToken).ConfigureAwait(false);
                    return BuildStatus(Request.RequestId, SftpStatusCode.Ok, "OK");

                case SftpPacketType.Rename:
                    await FileSystem.RenameAsync(Request.Path, Request.TargetPath, CancellationToken).ConfigureAwait(false);
                    return BuildStatus(Request.RequestId, SftpStatusCode.Ok, "OK");

                case SftpPacketType.Extended:
                    return await DispatchExtendedAsync(FileSystem, Session, Request, CancellationToken).ConfigureAwait(false);

                default:
                    return BuildStatus(Request.RequestId, SftpStatusCode.OpUnsupported, $"Unsupported request {Request.Type}.");

            }

        }

        #endregion

        #region (private) DispatchExtendedAsync — OpenSSH SFTP extensions

        // Handle the OpenSSH SFTP extensions advertised in our VERSION packet.
        private static async ValueTask<Byte[]> DispatchExtendedAsync(ISftpFileSystem FileSystem, SftpSession Session, SftpRequest Request, CancellationToken CancellationToken)
        {

            switch (Request.ExtendedName)
            {

                // Atomic rename with replace semantics (Path = old, TargetPath = new).
                case "posix-rename@openssh.com":
                    await FileSystem.RenameReplacingAsync(Request.Path, Request.TargetPath, CancellationToken).ConfigureAwait(false);
                    return BuildStatus(Request.RequestId, SftpStatusCode.Ok, "OK");

                // Flush a handle to stable storage. This must reach the file system: a client sends fsync
                // precisely because it does not trust that a successful WRITE is durable, and answering OK
                // without acting would leave it believing a guarantee it never got.
                case "fsync@openssh.com":
                    await FileSystem.FlushAsync(Request.Handle, CancellationToken).ConfigureAwait(false);
                    return BuildStatus(Request.RequestId, SftpStatusCode.Ok, "OK");

                // Report file-system stats — we surface the session quota as free space, deliberately:
                // the real numbers of the host file system are none of a jailed session's business.
                // Both variants therefore answer identically and neither consults its argument (a path
                // for statvfs, an open handle for fstatvfs) — the figures are per-session, not per-file.
                case "statvfs@openssh.com":
                case "fstatvfs@openssh.com":
                    return BuildStatVfs(Request.RequestId, Session);

                // Copy bytes between two open handles without them crossing the network twice.
                case "copy-data":
                    await CopyDataAsync(FileSystem, Session, Request, CancellationToken).ConfigureAwait(false);
                    return BuildStatus(Request.RequestId, SftpStatusCode.Ok, "OK");

                // SETSTAT that does not follow the last name if it is a symbolic link - what `chmod -h`
                // asks for.
                case "lsetstat@openssh.com":
                    CheckSize(Session, Request);
                    await FileSystem.SetLinkAttributesAsync(Request.Path, Request.Attributes ?? new (), CancellationToken).ConfigureAwait(false);
                    return BuildStatus(Request.RequestId, SftpStatusCode.Ok, "OK");

                // Report our protocol limits (max packet / read / write / open handles).
                case "limits@openssh.com":
                    return BuildLimits(Request.RequestId, Session);

                default:
                    return BuildStatus(Request.RequestId, SftpStatusCode.OpUnsupported, $"Unsupported extension '{Request.ExtendedName}'.");

            }

        }

        /// <summary>
        /// <c>copy-data</c>: copy <c>read-data-length</c> bytes (0 = to end of file) from one open handle
        /// to another, server-side.
        ///
        /// <para>
        /// The bytes never touch the network, which is the whole point — and also the reason this is the
        /// one operation that could quietly walk around every limit the session has, since the client
        /// pays nothing for it. So the copy is metered exactly like the upload it replaces: the quota
        /// tracker sees every written byte, and the upload rate limiter throttles the loop. The read side
        /// is deliberately *not* charged to the download limiter as well — that would bill the same bytes
        /// twice for a transfer that only ever happens once.
        /// </para>
        ///
        /// <para>
        /// A copy ends where the source ended when it began. Were it to read until it finds no more, a
        /// file copied behind its own end would grow as fast as it is read, and one request would fill the
        /// disk. A file copied into itself is refused, as OpenSSH does since 10.4 - but two names of one
        /// file are not always recognised (hard links), so it is the length that bounds the copy.
        /// </para>
        /// </summary>
        private static async ValueTask CopyDataAsync(ISftpFileSystem FileSystem, SftpSession Session, SftpRequest Request, CancellationToken CancellationToken)
        {

            if (!Session.Handles.TryGetValue(Request.Handle,       out var source) ||
                !Session.Handles.TryGetValue(Request.TargetHandle, out var target))
                throw new SftpException(SftpStatusCode.Failure, "Invalid handle.");

            // One file on both ends, through one handle or two: ranges that do not overlap could be copied,
            // but nothing in a file *copy* needs it, and a refusal is clearer than a best guess.
            if (Request.Handle == Request.TargetHandle ||
                source.Path    == target.Path          ||
                await FileSystem.IsSameFileAsync(Request.Handle, Request.TargetHandle, CancellationToken).ConfigureAwait(false))
                throw new SftpException(SftpStatusCode.OpUnsupported,
                                        "copy-data within the same file is not supported.");

            var length      = await FileSystem.LengthAsync(Request.Handle, CancellationToken).ConfigureAwait(false)
                                  ?? (await FileSystem.StatAsync(source.Path, CancellationToken).ConfigureAwait(false)).Size
                                  ?? throw new SftpException(SftpStatusCode.OpUnsupported,
                                                             "copy-data needs the length of the source, which this file system does not tell.");

            const Int32 chunk = 32_768;   // our advertised max read/write length

            // An offset beyond 2^63 arrives negative, and is past the end like any other that large.
            var available   = Request.Offset >= 0 && Request.Offset < length
                                  ? (UInt64) (length - Request.Offset)
                                  : 0;

            var toEndOfFile = Request.CopyLength == 0;            // 0 means "until EOF"
            var remaining   = toEndOfFile
                                  ? available
                                  : Math.Min(Request.CopyLength, available);
            var copied      = 0UL;
            var readAt      = Request.Offset;
            var writeAt     = await WriteOffsetAsync(FileSystem, Request.TargetHandle, target, Request.TargetOffset, CancellationToken).ConfigureAwait(false);

            while (remaining > 0)
            {

                var want = (Int32) Math.Min((UInt64) chunk, remaining);
                var data = await FileSystem.ReadAsync(Request.Handle, readAt, want, CancellationToken).ConfigureAwait(false);

                // The source has become shorter since.
                if (data.Length == 0)
                    break;

                // Metered before the write, exactly as SSH_FXP_WRITE is — an overrun must throw before
                // anything lands, so the partial-file cleanup upstream has something consistent to undo.
                Session.Quota?.OnWrite(Request.TargetHandle, writeAt, data.Length);
                await FileSystem.WriteAsync(Request.TargetHandle, writeAt, data, CancellationToken).ConfigureAwait(false);

                // Of both files, as OpenSSH counts it, though nothing of it went over the network.
                source.BytesRead    += data.Length;
                target.BytesWritten += data.Length;

                if (Session.Upload is not null)
                    await Session.Upload.ThrottleAsync(data.Length, CancellationToken).ConfigureAwait(false);

                readAt    += data.Length;
                writeAt   += data.Length;
                copied    += (UInt64) data.Length;
                remaining -= (UInt64) data.Length;

            }

            // A short source is an error only when a definite length was asked for: the caller named bytes
            // that do not exist, and silently copying fewer would look like success.
            if (!toEndOfFile && copied < Request.CopyLength)
                throw new SftpException(SftpStatusCode.Eof, "copy-data reached the end of the source before the requested length.");

        }

        // Whether a request names a handle - copy-data checks both of its own.
        private static Boolean ActsOnAHandle(SftpRequest Request)

            => Request.Type is SftpPacketType.Read  or SftpPacketType.Write or SftpPacketType.ReadDir or
                               SftpPacketType.Close or SftpPacketType.FStat or SftpPacketType.FSetStat ||
               Request.ExtendedName is "fsync@openssh.com" or "fstatvfs@openssh.com";

        // Where a write goes: to the offset it gives - or to the end of a file opened with SSH_FXF_APPEND,
        // whatever offset it gives.
        private static async ValueTask<Int64> WriteOffsetAsync(ISftpFileSystem FileSystem, String Handle, SftpOpenHandle Open, Int64 Offset, CancellationToken CancellationToken)

            => Open.Appends
                   ? await FileSystem.LengthAsync(Handle, CancellationToken).ConfigureAwait(false)
                         ?? (await FileSystem.StatAsync(Open.Path, CancellationToken).ConfigureAwait(false)).Size
                         ?? Offset
                   : Offset;

        private static async ValueTask<Boolean> ExistsAsync(ISftpFileSystem FileSystem, String Path, CancellationToken CancellationToken)
        {
            try
            {
                await FileSystem.StatAsync(Path, CancellationToken).ConfigureAwait(false);
                return true;
            }
            catch (SftpException e) when (e.Code == SftpStatusCode.NoSuchFile)
            {
                return false;
            }
        }

        // A file grows by being written to, and by its size being set: both within the quota.
        private static void CheckSize(SftpSession Session, SftpRequest Request)
        {
            if (Session.Limits?.MaxFileSize is { } max && Request.Attributes?.Size > max)
                throw new SftpException(SftpStatusCode.Failure, $"Per-file size quota ({max} bytes) exceeded.");
        }

        private static Byte[] BuildStatVfs(UInt32 RequestId, SftpSession Session)
        {

            const UInt64 blockSize = 1;   // byte-granular blocks → the byte quota maps to space exactly

            // Total/free blocks reflect the per-session byte quota, if any (otherwise a large nominal space).
            UInt64 totalBytes = Session.Limits?.MaxBytesPerSession is { } max ? (UInt64) max : 1UL << 44;   // ~16 TiB nominal
            UInt64 usedBytes  = Session.Quota is { } q ? (UInt64) q.SessionBytesWritten : 0;
            UInt64 freeBytes  = usedBytes >= totalBytes ? 0 : totalBytes - usedBytes;

            UInt64 totalFiles = Session.Limits?.MaxFileCount is { } fc ? (UInt64) fc : 1UL << 32;
            UInt64 usedFiles  = Session.Quota is { } q2 ? (UInt64) q2.FilesCreated : 0;
            UInt64 freeFiles  = usedFiles >= totalFiles ? 0 : totalFiles - usedFiles;

            var abw = new ArrayBufferWriter<Byte>(); var w = new SshPacketWriter(abw);
            w.WriteByte((Byte) SftpPacketType.ExtendedReply);
            w.WriteUInt32(RequestId);
            w.WriteUInt64(blockSize);                 // f_bsize
            w.WriteUInt64(blockSize);                 // f_frsize
            w.WriteUInt64(totalBytes / blockSize);    // f_blocks
            w.WriteUInt64(freeBytes  / blockSize);    // f_bfree
            w.WriteUInt64(freeBytes  / blockSize);    // f_bavail
            w.WriteUInt64(totalFiles);                // f_files
            w.WriteUInt64(freeFiles);                 // f_ffree
            w.WriteUInt64(freeFiles);                 // f_favail
            w.WriteUInt64(0);                         // f_sid
            w.WriteUInt64(0);                         // f_flag
            w.WriteUInt64(255);                       // f_namemax
            return abw.WrittenSpan.ToArray();

        }

        private static Byte[] BuildLimits(UInt32 RequestId, SftpSession Session)
        {

            var abw = new ArrayBufferWriter<Byte>(); var w = new SshPacketWriter(abw);
            w.WriteByte((Byte) SftpPacketType.ExtendedReply);
            w.WriteUInt32(RequestId);
            w.WriteUInt64(34_000);                    // max-packet-length
            w.WriteUInt64(32_768);                    // max-read-length
            w.WriteUInt64(32_768);                    // max-write-length
            w.WriteUInt64((UInt64) (Math.Max(0, Session.Limits?.MaxOpenHandles ?? DefaultMaxOpenHandles)));   // max-open-handles
            return abw.WrittenSpan.ToArray();

        }

        #endregion

        #region (private) request parsing

        private readonly record struct SftpRequest(SftpPacketType Type, UInt32 RequestId, String Path, String TargetPath,
                                                   String Handle, Int64 Offset, UInt32 Length, SftpOpenFlags OpenFlags, Byte[] Data,
                                                   String ExtendedName,
                                                   // copy-data alone names a second handle and a second offset, and its
                                                   // length is a uint64 rather than the uint32 a READ carries.
                                                   String TargetHandle = "", Int64 TargetOffset = 0, UInt64 CopyLength = 0,
                                                   SftpFileAttributes? Attributes = null,
                                                   // Of such a path, what Path and TargetPath hold is for the audit alone.
                                                   Boolean PathIsNoUTF8 = false)
        {

            /// <summary>
            /// The handle this request writes to — which for <c>copy-data</c> is the *destination*, not
            /// the handle in the usual position. A quota overrun cleans up what was being written, so
            /// getting this wrong would close the file the client was reading from and leave the
            /// half-written copy in place: exactly backwards.
            /// </summary>
            public String WriteHandle
                => ExtendedName == "copy-data" ? TargetHandle : Handle;

        }

        /// <summary>
        /// Whether a request puts something at a path that was not there, and so has to say why it cannot.
        /// </summary>
        private static Boolean CreatesAnEntry(SftpRequest Request)

            => Request.Type switch {
                   SftpPacketType.Open                                                         => Request.OpenFlags.HasFlag(SftpOpenFlags.Create),
                   SftpPacketType.MkDir or SftpPacketType.Symlink or SftpPacketType.Rename     => true,
                   SftpPacketType.Extended                                                     => Request.ExtendedName == "posix-rename@openssh.com",
                   _                                                                           => false
               };

        /// <summary>
        /// Read a path, and note when it is no valid UTF-8.
        /// </summary>
        /// <remarks>
        /// In version 3 of the protocol a path is bytes of no named encoding, and here it is UTF-8, as nearly
        /// every client sends it. Decoded all the same, each byte that is none became U+FFFD: a file was
        /// stored under another name than the client gave it, and the next one that differed from it in such
        /// bytes alone took its place - and the client was told that both had arrived.
        /// </remarks>
        private static String ReadPath(ref SshPacketReader Reader, ref Boolean IsNoUTF8)
        {

            var bytes = Reader.ReadBinaryStringSpan();

            if (!Utf8.IsValid(bytes))
                IsNoUTF8 = true;

            return Encoding.UTF8.GetString(bytes);

        }

        private static SftpRequest ParseRequest(Byte[] Packet, Boolean SymlinkInDraftOrder)
        {

            var reader     = new SshPacketReader(Packet);
            var type       = (SftpPacketType) reader.ReadByte();
            var requestId  = reader.ReadUInt32();

            String path = "", target = "", handle = "", extendedName = "", targetHandle = "";
            Int64 offset = 0, targetOffset = 0; UInt32 length = 0; UInt64 copyLength = 0;
            SftpOpenFlags flags = 0; Byte[] data = []; SftpFileAttributes? attributes = null;
            var noUTF8 = false;

            switch (type)
            {

                case SftpPacketType.Extended:
                    extendedName = reader.ReadString();
                    switch (extendedName)
                    {
                        case "posix-rename@openssh.com":
                            path   = ReadPath(ref reader, ref noUTF8);
                            target = ReadPath(ref reader, ref noUTF8);
                            break;
                        // Handle-based: fstatvfs is statvfs' f-variant, so its argument is an open
                        // handle, not a path — reading it into `path` happened to work only because
                        // both are wire strings and the reply consults neither.
                        case "fsync@openssh.com" or "fstatvfs@openssh.com":
                            handle = reader.ReadString();
                            break;
                        case "statvfs@openssh.com":
                            path = ReadPath(ref reader, ref noUTF8);
                            break;
                        case "lsetstat@openssh.com":
                            path       = ReadPath(ref reader, ref noUTF8);
                            attributes = SftpFileAttributes.Decode(ref reader);
                            break;
                        // read-from-handle, read-from-offset, read-data-length, write-to-handle, write-to-offset
                        case "copy-data":
                            handle       = reader.ReadString();
                            offset       = (Int64) reader.ReadUInt64();
                            copyLength   = reader.ReadUInt64();
                            targetHandle = reader.ReadString();
                            targetOffset = (Int64) reader.ReadUInt64();
                            break;
                    }
                    break;
                case SftpPacketType.Open:
                    path  = ReadPath(ref reader, ref noUTF8);
                    flags = (SftpOpenFlags) reader.ReadUInt32();
                    SftpFileAttributes.Decode(ref reader);
                    break;

                case SftpPacketType.OpenDir or SftpPacketType.RealPath or SftpPacketType.Stat or
                     SftpPacketType.LStat or SftpPacketType.MkDir or SftpPacketType.Remove or SftpPacketType.RmDir or
                     SftpPacketType.ReadLink:
                    path = ReadPath(ref reader, ref noUTF8);
                    break;

                // The target comes first and the link second: OpenSSH swapped the two against the draft
                // (draft-ietf-secsh-filexfer-02) long ago, and nearly every client speaks OpenSSH's order.
                // libssh speaks the draft's to every server that is not OpenSSH - SendsSymlinkInDraftOrder.
                case SftpPacketType.Symlink:
                    if (SymlinkInDraftOrder)
                    {
                        path   = ReadPath(ref reader, ref noUTF8);
                        target = ReadPath(ref reader, ref noUTF8);
                    }
                    else
                    {
                        target = ReadPath(ref reader, ref noUTF8);
                        path   = ReadPath(ref reader, ref noUTF8);
                    }
                    break;

                case SftpPacketType.SetStat:
                    path       = ReadPath(ref reader, ref noUTF8);
                    attributes = SftpFileAttributes.Decode(ref reader);
                    break;

                case SftpPacketType.FSetStat:
                    handle     = reader.ReadString();
                    attributes = SftpFileAttributes.Decode(ref reader);
                    break;

                case SftpPacketType.FStat:
                    handle = reader.ReadString();
                    break;

                case SftpPacketType.Rename:
                    path   = ReadPath(ref reader, ref noUTF8);
                    target = ReadPath(ref reader, ref noUTF8);
                    break;

                case SftpPacketType.Close:
                    handle = reader.ReadString();
                    break;

                case SftpPacketType.Read:
                    handle = reader.ReadString();
                    offset = (Int64) reader.ReadUInt64();
                    length = reader.ReadUInt32();
                    break;

                case SftpPacketType.Write:
                    handle = reader.ReadString();
                    offset = (Int64) reader.ReadUInt64();
                    data   = reader.ReadBinaryString();
                    break;

                case SftpPacketType.ReadDir:
                    handle = reader.ReadString();
                    break;
            }

            return new SftpRequest(type, requestId, path, target, handle, offset, length, flags, data, extendedName,
                                   targetHandle, targetOffset, copyLength, attributes, noUTF8);

        }

        /// <summary>
        /// Any open flag that ends up writing to the file. <c>Truncate</c> and <c>Append</c> modify the
        /// file just as surely as <c>Write</c> does — <see cref="LocalSftpFileSystem"/> opens for write
        /// whenever any of these is set, so the permission gate must use the very same mask or a
        /// read-only session could truncate (or create) files it may only read.
        /// </summary>
        private const SftpOpenFlags WritingOpenFlags = SftpOpenFlags.Write     |
                                                       SftpOpenFlags.Append    |
                                                       SftpOpenFlags.Create    |
                                                       SftpOpenFlags.Truncate;

        // The SFTP permission an operation requires, for access-profile gating.
        private static SftpPermissions RequiredPermission(SftpRequest Request)
            => Request.Type switch {
                   SftpPacketType.Open      => (Request.OpenFlags & WritingOpenFlags) != 0
                                                   ? (Request.OpenFlags.HasFlag(SftpOpenFlags.Create) ? SftpPermissions.Create : SftpPermissions.Write)
                                                   : SftpPermissions.Read,
                   SftpPacketType.Read      => SftpPermissions.Read,
                   SftpPacketType.Write     => SftpPermissions.Write,
                   SftpPacketType.OpenDir   => SftpPermissions.List,
                   SftpPacketType.ReadDir   => SftpPermissions.List,
                   SftpPacketType.MkDir     => SftpPermissions.MakeDirectory,
                   SftpPacketType.Remove    => SftpPermissions.Delete,
                   SftpPacketType.RmDir     => SftpPermissions.Delete,
                   SftpPacketType.Rename    => SftpPermissions.Rename,
                   SftpPacketType.Stat      => SftpPermissions.Stat,
                   SftpPacketType.LStat     => SftpPermissions.Stat,
                   SftpPacketType.FStat     => SftpPermissions.Stat,
                   SftpPacketType.ReadLink  => SftpPermissions.Stat,

                   // A link is a new entry, like a created file.
                   SftpPacketType.Symlink   => SftpPermissions.Create,

                   // Changing a file's size, times or permissions changes the file.
                   SftpPacketType.SetStat   => SftpPermissions.Write,
                   SftpPacketType.FSetStat  => SftpPermissions.Write,

                   // An extension is only as harmless as what it does: posix-rename mutates, so it must
                   // demand the same permissions as the plain operations it is built from.
                   SftpPacketType.Extended  => RequiredExtendedPermission(Request.ExtendedName),

                   // Deny by default. Only the three stateless, non-privileged packets are free; anything
                   // added later must classify itself here rather than slip through a permissive fallback.
                   SftpPacketType.Close     or
                   SftpPacketType.RealPath  or
                   SftpPacketType.Init      => SftpPermissions.None,
                   _                        => SftpPermissions.All
               };

        // The permission an extended request requires. Unknown extensions demand everything, so an
        // unimplemented name can never be a way around the profile.
        private static SftpPermissions RequiredExtendedPermission(String? ExtendedName)
            => ExtendedName switch {
                   "posix-rename@openssh.com"  => SftpPermissions.Delete | SftpPermissions.Rename,
                   "fsync@openssh.com"         => SftpPermissions.Write,
                   "statvfs@openssh.com"       => SftpPermissions.Stat,
                   "fstatvfs@openssh.com"      => SftpPermissions.Stat,
                   "lsetstat@openssh.com"      => SftpPermissions.Write,
                   // A server-side copy reads one file and writes another, so it must demand both — an
                   // upload-only session that could copy would be able to read what it may not read.
                   "copy-data"                 => SftpPermissions.Read | SftpPermissions.Write,
                   "limits@openssh.com"        => SftpPermissions.None,
                   _                           => SftpPermissions.All
               };

        #endregion

        #region (private) response builders

        private static Byte[] BuildVersion()
        {
            var abw = new ArrayBufferWriter<Byte>(); var w = new SshPacketWriter(abw);
            w.WriteByte((Byte) SftpPacketType.Version);
            w.WriteUInt32(SftpVersion.Three);
            // Advertise the OpenSSH extensions we support (name/data pairs). This list is the only thing
            // a peer may go by, so every name handled in DispatchExtendedAsync must appear here —
            // fstatvfs was answered but not advertised, which made a correct client never ask for it.
            w.WriteString("posix-rename@openssh.com"); w.WriteString("1");
            w.WriteString("fsync@openssh.com");        w.WriteString("1");
            w.WriteString("statvfs@openssh.com");      w.WriteString("2");
            w.WriteString("fstatvfs@openssh.com");     w.WriteString("2");
            w.WriteString("lsetstat@openssh.com");     w.WriteString("1");
            w.WriteString("limits@openssh.com");       w.WriteString("1");
            w.WriteString("copy-data");                w.WriteString("1");
            return abw.WrittenSpan.ToArray();
        }

        private static Byte[] BuildStatus(UInt32 RequestId, SftpStatusCode Code, String Message)
        {
            var abw = new ArrayBufferWriter<Byte>(); var w = new SshPacketWriter(abw);
            w.WriteByte((Byte) SftpPacketType.Status);
            w.WriteUInt32(RequestId); w.WriteUInt32((UInt32) Code); w.WriteString(Message); w.WriteString("");
            return abw.WrittenSpan.ToArray();
        }

        private static Byte[] BuildHandle(UInt32 RequestId, String Handle)
        {
            var abw = new ArrayBufferWriter<Byte>(); var w = new SshPacketWriter(abw);
            w.WriteByte((Byte) SftpPacketType.Handle);
            w.WriteUInt32(RequestId); w.WriteString(Handle);
            return abw.WrittenSpan.ToArray();
        }

        private static Byte[] BuildData(UInt32 RequestId, Byte[] Data)
        {
            var abw = new ArrayBufferWriter<Byte>(); var w = new SshPacketWriter(abw);
            w.WriteByte((Byte) SftpPacketType.Data);
            w.WriteUInt32(RequestId); w.WriteBinaryString(Data);
            return abw.WrittenSpan.ToArray();
        }

        private static Byte[] BuildAttrs(UInt32 RequestId, SftpFileAttributes Attributes)
        {
            var abw = new ArrayBufferWriter<Byte>(); var w = new SshPacketWriter(abw);
            w.WriteByte((Byte) SftpPacketType.Attrs);
            w.WriteUInt32(RequestId);
            Attributes.Encode(ref w);
            return abw.WrittenSpan.ToArray();
        }

        // READDIR: each entry's longname is its line of `ls -l`, which OpenSSH's sftp prints as it comes,
        // in the server's own time zone, as OpenSSH's server writes it.
        private static Byte[] BuildName(UInt32 RequestId, IReadOnlyList<SftpDirectoryEntry> Entries, DateTimeOffset Now)
            => BuildName(RequestId, Entries, entry => LongName(entry, Now, TimeZoneInfo.Local));

        // REALPATH, READLINK: the longname is the name, as OpenSSH's server answers them.
        private static Byte[] BuildName(UInt32 RequestId, SftpDirectoryEntry Entry)
            => BuildName(RequestId, [ Entry ], entry => entry.Name);

        private static Byte[] BuildName(UInt32 RequestId, IReadOnlyList<SftpDirectoryEntry> Entries, Func<SftpDirectoryEntry, String> LongNameOf)
        {
            var abw = new ArrayBufferWriter<Byte>(); var w = new SshPacketWriter(abw);
            w.WriteByte((Byte) SftpPacketType.Name);
            w.WriteUInt32(RequestId);
            w.WriteUInt32((UInt32) Entries.Count);
            foreach (var entry in Entries)
            {
                w.WriteString(entry.Name);
                w.WriteString(LongNameOf(entry));
                entry.Attributes.Encode(ref w);
            }
            return abw.WrittenSpan.ToArray();
        }

        /// <summary>
        /// The entry's line of <c>ls -l</c>, laid out as OpenSSH's server writes it: type and permission bits,
        /// one link, owner and group by number, size, modification time and name. A client shows it as it
        /// comes, so it says what the attributes say, and a '?' where they say nothing. The time is shown in
        /// <paramref name="Zone"/>, with the hour and minute when it lies within half a year before
        /// <paramref name="Now"/> and the year otherwise, as <c>ls</c> writes it.
        /// </summary>
        internal static String LongName(SftpDirectoryEntry Entry, DateTimeOffset Now, TimeZoneInfo Zone)
        {

            var attributes = Entry.Attributes;
            var modified   = attributes.ModifyTime ?? attributes.AccessTime;   // what Encode sends as the mtime

            var mode       = attributes.Permissions is { } permissions ? Mode(permissions) : "??????????";
            var owner      = attributes.UserId?.ToString(CultureInfo.InvariantCulture)  ?? "?";
            var group      = attributes.GroupId?.ToString(CultureInfo.InvariantCulture) ?? "?";
            var size       = attributes.Size?.ToString(CultureInfo.InvariantCulture)    ?? "?";
            var time       = modified is { } m ? Time(m, Now, Zone) : "?";

            return $"{mode}    1 {owner,-8} {group,-8} {size,8} {time,12} {Entry.Name}";

        }

        // strmode(3): the type, then read, write and execute for owner, group and others, with setuid,
        // setgid and sticky in the execute places - lower case where execute is set as well.
        private static String Mode(UInt32 Permissions)
        {

            Char Bit(UInt32 Mask, Char Letter)
                => (Permissions & Mask) != 0 ? Letter : '-';

            Char Execute(UInt32 Mask, UInt32 Special, Char Letter)
                => (Permissions & Special) == 0 ? Bit(Mask, 'x')
                 : (Permissions & Mask)    != 0 ? Letter
                                                : Char.ToUpperInvariant(Letter);

            var type = (Permissions & 0xF000) switch {
                           0x8000 => '-',
                           0x4000 => 'd',
                           0xA000 => 'l',
                           0x2000 => 'c',
                           0x6000 => 'b',
                           0x1000 => 'p',
                           0xC000 => 's',
                           _      => '?'
                       };

            return new String(new[] {
                                  type,
                                  Bit(0x100, 'r'), Bit(0x080, 'w'), Execute(0x040, 0x800, 's'),
                                  Bit(0x020, 'r'), Bit(0x010, 'w'), Execute(0x008, 0x400, 's'),
                                  Bit(0x004, 'r'), Bit(0x002, 'w'), Execute(0x001, 0x200, 't')
                              });

        }

        // ls(1): "Nov  4 16:10" within half a year before now, "Nov  4  2025" before that or in the future.
        private static String Time(DateTimeOffset Modified, DateTimeOffset Now, TimeZoneInfo Zone)
        {

            var shown = TimeZoneInfo.ConvertTime(Modified, Zone).DateTime;
            var month = shown.ToString("MMM", CultureInfo.InvariantCulture);
            var day   = shown.Day.ToString(CultureInfo.InvariantCulture).PadLeft(2);

            return Modified > Now - HalfAYear && Modified <= Now
                       ? $"{month} {day} {shown.ToString("HH:mm", CultureInfo.InvariantCulture)}"
                       : $"{month} {day}  {shown.Year.ToString(CultureInfo.InvariantCulture)}";

        }

        private static readonly TimeSpan HalfAYear = TimeSpan.FromSeconds(365 * 24 * 60 * 60 / 2);

        #endregion

        #region (private) framing

        /// <summary>
        /// The largest SFTP packet read from the other side, server or client: 256 KiB, as OpenSSH's
        /// sftp-server and sftp take it (SFTP_MAX_MSG_LENGTH). The packet's length comes from the peer,
        /// and its buffer is allocated before a byte of it has arrived - so without a bound, four bytes
        /// would have this side allocate up to 2 GiB, or fail on a length beyond Int32.
        /// </summary>
        /// <remarks>
        /// More than this server asks for in limits@openssh.com (34 000), so that a client that never
        /// asks, and sends what OpenSSH's server would take, is still served.
        /// </remarks>
        public const Int32 MaxPacketLength = 256 * 1024;

        internal static async ValueTask<Byte[]?> ReadPacketAsync(ISftpDuplex Channel, CancellationToken CancellationToken)
        {

            var lengthBytes = await Channel.TryReadExactAsync(4, CancellationToken).ConfigureAwait(false);
            if (lengthBytes is null)
                return null;

            var length = BinaryPrimitives.ReadUInt32BigEndian(lengthBytes);

            // Not even the packet type: nothing to read, and nothing to answer.
            if (length == 0)
                throw new SshWireException("An SFTP packet without a type.");

            if (length > MaxPacketLength)
                throw new SshWireException($"An SFTP packet of {length} bytes, more than the {MaxPacketLength} read.");

            return await Channel.ReadExactAsync((Int32) length, CancellationToken).ConfigureAwait(false);

        }

        internal static async ValueTask SendAsync(ISftpDuplex Channel, ReadOnlyMemory<Byte> Body, CancellationToken CancellationToken)
        {

            // Rent rather than allocate: on a bulk upload this runs once per 30 KiB chunk, and a fresh
            // array each time was a full copy of the transfer's worth of garbage.
            var framed = ArrayPool<Byte>.Shared.Rent(4 + Body.Length);
            try
            {
                BinaryPrimitives.WriteUInt32BigEndian(framed, (UInt32) Body.Length);
                Body.CopyTo(framed.AsMemory(4));
                await Channel.SendAsync(framed.AsMemory(0, 4 + Body.Length), CancellationToken).ConfigureAwait(false);
            }
            finally
            {
                ArrayPool<Byte>.Shared.Return(framed);
            }
        }

        #endregion

    }

}
