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

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.SFTP
{

    /// <summary>
    /// A file or directory a client has open: its path, and for a file what came of it so far.
    /// </summary>
    internal sealed class SftpOpenHandle(String Path, Boolean IsDirectory)
    {

        public String   Path          { get; } = Path;
        public Boolean  IsDirectory   { get; } = IsDirectory;
        public Int64    BytesRead     { get; set; }
        public Int64    BytesWritten  { get; set; }

        /// <summary>
        /// Whether what is written goes to the end of the file (SSH_FXF_APPEND).
        /// </summary>
        public Boolean  Appends       { get; init; }

        /// <summary>
        /// The first read, write or flush that failed.
        /// </summary>
        public (SftpStatusCode Code, String Reason)? Failure { get; set; }

        /// <summary>
        /// Whether a read, write or listing refused by the access profile is recorded already: once a
        /// handle is enough, however often the client tries.
        /// </summary>
        public Boolean  DenialRecorded  { get; set; }

    }


    /// <summary>
    /// What an SFTP session writes to the audit: before anything is opened or changed that it is asked
    /// for, and afterwards how it ended. A file's reads and writes are summed up when it is closed - one
    /// event each would be thousands for a single transfer.
    /// </summary>
    internal sealed class SftpAudit(ISshAuditSink? Sink)
    {

        /// <summary>
        /// An operation that is recorded before it is carried out.
        /// </summary>
        public sealed record Operation(String Name, String Path, String? TargetPath);


        #region (static) NameOf(Type, ExtendedName)

        /// <summary>
        /// What an operation is called in the audit. The name of an extension this server does not know
        /// comes from the client, at any length, and is not repeated.
        /// </summary>
        public static String NameOf(SftpPacketType Type, String ExtendedName)

            => Type switch {
                   SftpPacketType.Extended  => ExtendedName switch {
                                                   "posix-rename@openssh.com"  => "posix-rename",
                                                   "fsync@openssh.com"         => "fsync",
                                                   "statvfs@openssh.com"       => "statvfs",
                                                   "fstatvfs@openssh.com"      => "fstatvfs",
                                                   "lsetstat@openssh.com"      => "lsetstat",
                                                   "limits@openssh.com"        => "limits",
                                                   "copy-data"                 => "copy-data",
                                                   _                           => "unknown extension"
                                               },
                   SftpPacketType.Read      => "read",
                   SftpPacketType.Write     => "write",
                   SftpPacketType.Open      => "open",
                   SftpPacketType.Close     => "close",
                   SftpPacketType.OpenDir   => "opendir",
                   SftpPacketType.ReadDir   => "readdir",
                   SftpPacketType.Stat      => "stat",
                   SftpPacketType.LStat     => "lstat",
                   SftpPacketType.FStat     => "fstat",
                   SftpPacketType.SetStat   => "setstat",
                   SftpPacketType.FSetStat  => "fsetstat",
                   SftpPacketType.MkDir     => "mkdir",
                   SftpPacketType.RmDir     => "rmdir",
                   SftpPacketType.Remove    => "remove",
                   SftpPacketType.Rename    => "rename",
                   SftpPacketType.ReadLink  => "readlink",
                   SftpPacketType.Symlink   => "symlink",
                   SftpPacketType.RealPath  => "realpath",
                   _                        => $"unknown request {(Byte) Type}"
               };

        #endregion

        #region GrantAsync(Operation, OpenFlags, Attributes, CancellationToken)

        /// <summary>
        /// Record an operation the client may have. One that cannot be recorded must not be carried out.
        /// </summary>
        public async ValueTask<Boolean> GrantAsync(Operation            Operation,
                                                   SftpOpenFlags?       OpenFlags,
                                                   SftpFileAttributes?  Attributes,
                                                   CancellationToken    CancellationToken)

            => await SshAudit.GrantAsync(Sink,
                                         new SftpRequestedEvent(DateTimeOffset.UtcNow, Operation.Name, Operation.Path) {
                                             TargetPath  = Operation.TargetPath,
                                             OpenFlags   = OpenFlags,
                                             Attributes  = Attributes
                                         },
                                         "sftp",
                                         Operation.Path,
                                         CancellationToken).ConfigureAwait(false) is null;

        #endregion

        #region EndedAsync(Operation, Code, Reason, BytesRead = 0, BytesWritten = 0)

        /// <summary>
        /// How an operation ended.
        /// </summary>
        /// <remarks>
        /// Like every report, not cancelled with the session: what was done is recorded, the more so when
        /// the client is gone meanwhile.
        /// </remarks>
        public ValueTask EndedAsync(Operation       Operation,
                                    SftpStatusCode  Code,
                                    String?         Reason,
                                    Int64           BytesRead     = 0,
                                    Int64           BytesWritten  = 0)

            => SshAudit.RecordAsync(Sink,
                                    new SftpOperationEvent(DateTimeOffset.UtcNow, Operation.Name, Operation.Path, Code.ToString()) {
                                        TargetPath    = Operation.TargetPath,
                                        BytesRead     = BytesRead,
                                        BytesWritten  = BytesWritten,
                                        Reason        = Reason
                                    });

        #endregion

        #region ClosedAsync(Handle, Failure = null, Abandoned = false)

        /// <summary>
        /// A file is open no longer: what was read from it and written to it, and the first thing that
        /// went wrong. Closing a directory says nothing.
        /// </summary>
        /// <param name="Handle">What was open.</param>
        /// <param name="Failure">Why closing it failed, where it did.</param>
        /// <param name="Abandoned">Whether the session ended with it open.</param>
        public ValueTask ClosedAsync(SftpOpenHandle                           Handle,
                                     (SftpStatusCode Code, String Reason)?    Failure     = null,
                                     Boolean                                  Abandoned   = false)
        {

            if (Handle.IsDirectory)
                return ValueTask.CompletedTask;

            var failure = Handle.Failure ?? Failure;

            return SshAudit.RecordAsync(Sink,
                                        new SftpOperationEvent(DateTimeOffset.UtcNow,
                                                               "close",
                                                               Handle.Path,
                                                               Abandoned ? "Abandoned" : (failure?.Code ?? SftpStatusCode.Ok).ToString()) {
                                            BytesRead     = Handle.BytesRead,
                                            BytesWritten  = Handle.BytesWritten,
                                            Reason        = failure?.Reason ?? (Abandoned ? "the session ended with the file open" : null)
                                        });

        }

        #endregion

        #region DeniedAsync(PolicyType, Path, Reason)

        /// <summary>
        /// An access profile or a quota refused something.
        /// </summary>
        public ValueTask DeniedAsync(String PolicyType, String Path, String Reason)

            => SshAudit.RecordAsync(Sink, new PolicyDeniedEvent(DateTimeOffset.UtcNow, PolicyType, Path, Reason));

        #endregion

        #region PathTooLongAsync(Name, Length)

        /// <summary>
        /// A path was too long to be looked at. It is not repeated.
        /// </summary>
        public ValueTask PathTooLongAsync(String Name, Int32 Length)

            => SshAudit.RecordAsync(Sink,
                                    new LimitExceededEvent(DateTimeOffset.UtcNow,
                                                           "sftp path length",
                                                           $"{Name}: a path of {Length} characters, more than {SftpServer.MaxPathLength}"));

        #endregion

        #region UnreadableAsync(Reason)

        /// <summary>
        /// The client sent what is not SFTP, and its session ends.
        /// </summary>
        public ValueTask UnreadableAsync(String Reason)

            => SshAudit.RecordAsync(Sink,
                                    new SftpOperationEvent(DateTimeOffset.UtcNow, "session", "", nameof(SftpStatusCode.BadMessage)) {
                                        Reason = Reason
                                    });

        #endregion

    }

}
