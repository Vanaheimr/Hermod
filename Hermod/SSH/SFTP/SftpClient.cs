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

using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.SFTP
{

    /// <summary>
    /// An SFTP (version 3) client over a channel duplex: upload, download, directory listing and the common
    /// file-management operations. A background reader correlates replies to requests by request-id, so many
    /// requests may be outstanding at once — <see cref="UploadAsync"/> and <see cref="DownloadAsync"/>
    /// pipeline their WRITE/READ requests for throughput, and <see cref="SftpFileStream"/> can stream freely.
    /// </summary>
    public sealed class SFTPClient : IAsyncDisposable
    {

        #region Data

        private const Int32 TransferChunk         = 30 * 1024;   // stay under the 32 KiB channel packet
        private const Int32 MaxOutstanding        = 16;          // pipelining window (requests in flight)

        private readonly ISftpDuplex                                         channel;
        private readonly CancellationTokenSource                             cts       = new ();
        private readonly SemaphoreSlim                                       sendGate  = new (1, 1);
        private readonly ConcurrentDictionary<UInt32, TaskCompletionSource<Byte[]>>  pending = new ();
        private readonly Task                                                receiveLoop;
        private Int32                                                        requestIdSeed;

        // Set once the background reader has stopped: the channel answers nothing more.
        private Exception?                                                   ended;

        #endregion

        #region Properties

        /// <summary>
        /// The extensions the server advertised in its SSH_FXP_VERSION (name → data).
        /// </summary>
        public IReadOnlyDictionary<String, String> ServerExtensions { get; }

        /// <summary>
        /// Whether the server advertised the named extension.
        /// </summary>
        public Boolean Supports(String Extension) => ServerExtensions.ContainsKey(Extension);

        #endregion

        #region Constructor(s)

        private SFTPClient(ISftpDuplex Channel, IReadOnlyDictionary<String, String> ServerExtensions)
        {
            this.channel           = Channel;
            this.ServerExtensions  = ServerExtensions;
            this.receiveLoop       = Task.Run(ReceiveLoopAsync);
        }

        #endregion


        #region (static) OpenAsync(Transport, CancellationToken)

        /// <summary>
        /// Open the <c>sftp</c> subsystem on a single-channel transport and negotiate the protocol version.
        /// </summary>
        public static async ValueTask<SFTPClient> OpenAsync(SshTransport Transport, CancellationToken CancellationToken = default)
            => await OpenAsync(await SshConnection.OpenSubsystemAsync(Transport, "sftp", CancellationToken).ConfigureAwait(false), CancellationToken).ConfigureAwait(false);

        /// <summary>
        /// Run the SFTP client over an already-established duplex channel (e.g. a multiplexed <c>sftp</c> subsystem channel).
        /// </summary>
        public static async ValueTask<SFTPClient> OpenAsync(ISftpDuplex channel, CancellationToken CancellationToken = default)
        {

            var abw = new ArrayBufferWriter<Byte>(); var w = new SshPacketWriter(abw);
            w.WriteByte((Byte) SftpPacketType.Init);
            w.WriteUInt32(SftpVersion.Three);
            await SftpServer.SendAsync(channel, abw.WrittenSpan.ToArray(), CancellationToken).ConfigureAwait(false);

            // INIT → VERSION is handled synchronously, before the background reader takes over the channel.
            var version = await SftpServer.ReadPacketAsync(channel, CancellationToken).ConfigureAwait(false)
                          ?? throw new SshWireException("The SFTP server closed the channel before SSH_FXP_VERSION.");
            if ((SftpPacketType) version[0] != SftpPacketType.Version)
                throw new SshWireException("Expected SSH_FXP_VERSION.");

            // Parse the advertised extension name/data pairs that follow the version word.
            var extensions = new Dictionary<String, String>(StringComparer.Ordinal);
            var vReader    = new SshPacketReader(version);
            vReader.ReadByte(); vReader.ReadUInt32();   // type + version
            while (vReader.Position < version.Length)
            {
                var name = vReader.ReadString();
                var data = vReader.ReadString();
                extensions[name] = data;
            }

            return new SFTPClient(channel, extensions);

        }

        #endregion


        #region UploadAsync / DownloadAsync (pipelined)

        /// <summary>
        /// Upload bytes to a remote path (creating/truncating it), pipelining the WRITE requests.
        /// </summary>
        /// <param name="SyncToDisk">
        /// Ask the server to flush the file to stable storage before the handle is closed
        /// (<c>fsync@openssh.com</c>). Off by default because it costs a round trip and a real disk
        /// flush; worth it when the upload must survive the power going out a second later — writing
        /// firmware to a device is the case this exists for. Throws if the server does not offer the
        /// extension, rather than returning as if it had.
        /// </param>
        public async ValueTask UploadAsync(String             RemotePath,
                                           Byte[]             Content,
                                           CancellationToken  CancellationToken = default,
                                           Boolean            SyncToDisk        = false)
        {

            // Checked before the first byte goes out: a caller who demanded durability is better served by
            // an upload that never happened than by one that finished and cannot be confirmed.
            if (SyncToDisk && !Supports("fsync@openssh.com"))
                throw new SftpException(SftpStatusCode.OpUnsupported,
                                        "SyncToDisk was requested, but the server does not offer 'fsync@openssh.com'.");

            var handle   = await OpenFileAsync(RemotePath, SftpOpenFlags.Create | SftpOpenFlags.Write | SftpOpenFlags.Truncate, CancellationToken).ConfigureAwait(false);
            var inflight = new Queue<Task>();

            try
            {
                for (var offset = 0; offset < Content.Length; offset += TransferChunk)
                {
                    var chunk = Content.AsMemory(offset, Math.Min(TransferChunk, Content.Length - offset));
                    inflight.Enqueue(WriteAsync(handle, offset, chunk, CancellationToken).AsTask());
                    if (inflight.Count >= MaxOutstanding)
                        await inflight.Dequeue().ConfigureAwait(false);
                }

                while (inflight.Count > 0)
                    await inflight.Dequeue().ConfigureAwait(false);

                // After the last write is acknowledged, and before the close: a flush of a handle the
                // server has already closed would be answered by nothing at all.
                if (SyncToDisk)
                    await FsyncAsync(handle, CancellationToken).ConfigureAwait(false);
            }
            catch
            {
                await ObserveAsync(inflight).ConfigureAwait(false);   // don't leak faults from in-flight writes
                await CloseQuietlyAsync(handle).ConfigureAwait(false);
                throw;
            }

            // Not quietly: the close is where a server commits the file - or refuses it, when its handler
            // looks at what arrived - so the status of the close is the answer to the upload.
            await CloseAsync(handle, CancellationToken.None).ConfigureAwait(false);

        }

        /// <summary>
        /// Download a remote file's contents, pipelining the READ requests across its length.
        /// </summary>
        public async ValueTask<Byte[]> DownloadAsync(String RemotePath, CancellationToken CancellationToken = default)
        {

            var size   = (await StatAsync(RemotePath, CancellationToken).ConfigureAwait(false)).Size ?? -1;
            var handle = await OpenFileAsync(RemotePath, SftpOpenFlags.Read, CancellationToken).ConfigureAwait(false);

            try
            {

                if (size < 0)
                    return await SequentialDownloadAsync(handle, CancellationToken).ConfigureAwait(false);

                var output    = new Byte[size];
                var inflight  = new Queue<(Int64 Offset, Int32 Length, Task<Byte[]> Task)>();
                var nextIssue = 0L;

                void IssueMore()
                {
                    while (inflight.Count < MaxOutstanding && nextIssue < size)
                    {
                        var len = (Int32) Math.Min(TransferChunk, size - nextIssue);
                        var off = nextIssue;
                        inflight.Enqueue((off, len, ReadAsync(handle, off, len, CancellationToken).AsTask()));
                        nextIssue += len;
                    }
                }

                IssueMore();

                while (inflight.Count > 0)
                {
                    var (offset, length, task) = inflight.Dequeue();
                    var data = await task.ConfigureAwait(false);

                    // EOF earlier than the stat size. What is missing is not made up for: the caller would
                    // have a file of the right size, with zeros at its end.
                    if (data.Length == 0)
                    {
                        while (inflight.Count > 0)
                            try { await inflight.Dequeue().Task.ConfigureAwait(false); } catch { }
                        throw new SftpException(SftpStatusCode.Failure,
                                                FormattableString.Invariant($"'{RemotePath}' ended at byte {offset}, before the {size} bytes the server said it has."));
                    }

                    data.CopyTo(output, offset);

                    // A short read leaves a gap — re-issue the remainder (offset-based reads are independent).
                    if (data.Length < length)
                        inflight.Enqueue((offset + data.Length, length - data.Length,
                                          ReadAsync(handle, offset + data.Length, length - data.Length, CancellationToken).AsTask()));

                    IssueMore();
                }

                return output;

            }
            finally
            {
                try   { await CloseAsync(handle, CancellationToken.None).ConfigureAwait(false); }
                catch { }
            }

        }

        #endregion

        #region UploadAsync(RemotePath, Content, ...) / DownloadAsync(RemotePath, Destination, ...) (streams)

        /// <summary>
        /// Upload a stream to a remote path without holding it in memory, pipelining the WRITE requests.
        /// </summary>
        /// <param name="RemotePath">The remote file.</param>
        /// <param name="Content">What to upload, read from its current position to its end.</param>
        /// <param name="Exclusive">
        /// Create the file, and fail when it is there already (<c>SSH_FXF_CREAT | SSH_FXF_EXCL</c>):
        /// nothing on the server is ever written over. Otherwise the file is created or truncated.
        /// </param>
        /// <param name="Progress">Told the number of bytes the server acknowledged so far.</param>
        /// <param name="SyncToDisk">Ask the server to flush the file to stable storage before the handle is closed (<c>fsync@openssh.com</c>); throws when the server does not offer it.</param>
        /// <returns>The number of bytes uploaded.</returns>
        public async ValueTask<Int64> UploadAsync(String             RemotePath,
                                                  Stream             Content,
                                                  Boolean            Exclusive          = false,
                                                  IProgress<Int64>?  Progress           = null,
                                                  Boolean            SyncToDisk         = false,
                                                  CancellationToken  CancellationToken  = default)
        {

            ArgumentNullException.ThrowIfNull(Content);

            if (SyncToDisk && !Supports("fsync@openssh.com"))
                throw new SftpException(SftpStatusCode.OpUnsupported,
                                        "SyncToDisk was requested, but the server does not offer 'fsync@openssh.com'.");

            var flags    = SftpOpenFlags.Create | SftpOpenFlags.Write | (Exclusive ? SftpOpenFlags.Exclusive : SftpOpenFlags.Truncate);
            var handle   = await OpenFileAsync(RemotePath, flags, CancellationToken).ConfigureAwait(false);
            var inflight = new Queue<(Task Task, Int64 End)>();
            var buffer   = ArrayPool<Byte>.Shared.Rent(TransferChunk);
            var offset   = 0L;

            try
            {

                while (true)
                {

                    // Fill a whole chunk where the stream has one: a stream that hands out a few
                    // bytes at a time would otherwise cost a round trip per few bytes.
                    var filled = 0;
                    while (filled < TransferChunk)
                    {
                        var read = await Content.ReadAsync(buffer.AsMemory(filled, TransferChunk - filled), CancellationToken).ConfigureAwait(false);
                        if (read == 0)
                            break;
                        filled += read;
                    }

                    if (filled == 0)
                        break;

                    // WriteAsync copies the chunk into its packet before its first await, so the one
                    // buffer serves every request in flight.
                    inflight.Enqueue((WriteAsync(handle, offset, buffer.AsMemory(0, filled), CancellationToken).AsTask(), offset + filled));
                    offset += filled;

                    if (inflight.Count >= MaxOutstanding)
                    {
                        var (task, end) = inflight.Dequeue();
                        await task.ConfigureAwait(false);
                        Progress?.Report(end);
                    }

                    if (filled < TransferChunk)
                        break;

                }

                while (inflight.Count > 0)
                {
                    var (task, end) = inflight.Dequeue();
                    await task.ConfigureAwait(false);
                    Progress?.Report(end);
                }

                if (SyncToDisk)
                    await FsyncAsync(handle, CancellationToken).ConfigureAwait(false);

            }
            catch
            {
                while (inflight.Count > 0)
                    try { await inflight.Dequeue().Task.ConfigureAwait(false); } catch { }
                // An upload that failed is reported by what made it fail, not by a close that fails after it.
                await CloseQuietlyAsync(handle).ConfigureAwait(false);
                throw;
            }
            finally
            {
                ArrayPool<Byte>.Shared.Return(buffer);
            }

            // An upload that got through is answered by its close: that is where a server commits the
            // file, or refuses it.
            await CloseAsync(handle, CancellationToken.None).ConfigureAwait(false);

            return offset;

        }

        /// <summary>
        /// Download a remote file into a stream without holding it in memory, pipelining the READ
        /// requests, from an offset on: an interrupted download is taken up where it stopped.
        /// </summary>
        /// <param name="RemotePath">The remote file.</param>
        /// <param name="Destination">Where its bytes go, in order, from the stream's current position on.</param>
        /// <param name="Offset">The first byte of the remote file to read.</param>
        /// <param name="MaxSize">
        /// The most the whole remote file may have. A larger one is refused before a byte of it is
        /// read (<see cref="SftpFileTooLargeException"/>), and so is one that turns out larger while
        /// it is read.
        /// </param>
        /// <param name="Progress">Told the position in the remote file reached so far.</param>
        /// <returns>The number of bytes written to the destination.</returns>
        /// <exception cref="SftpException">The file ended before the size the server said it has, or the offset lies behind its end: what arrived is not the file.</exception>
        public async ValueTask<Int64> DownloadAsync(String             RemotePath,
                                                    Stream             Destination,
                                                    Int64              Offset             = 0,
                                                    Int64?             MaxSize            = null,
                                                    IProgress<Int64>?  Progress           = null,
                                                    CancellationToken  CancellationToken  = default)
        {

            ArgumentNullException.ThrowIfNull(Destination);
            ArgumentOutOfRangeException.ThrowIfNegative(Offset);

            var size = (await StatAsync(RemotePath, CancellationToken).ConfigureAwait(false)).Size ?? -1;

            if (size >= 0 && MaxSize is { } limit && size > limit)
                throw new SftpFileTooLargeException(RemotePath, size, limit);

            if (size >= 0 && Offset > size)
                throw new SftpException(SftpStatusCode.Failure,
                                        FormattableString.Invariant($"'{RemotePath}' has {size} bytes, less than the offset {Offset} to continue from."));

            var handle   = await OpenFileAsync(RemotePath, SftpOpenFlags.Read, CancellationToken).ConfigureAwait(false);
            var inflight = new Queue<(Int64 Offset, Int32 Length, Task<Byte[]> Task)>();
            var position = Offset;

            try
            {

                // A server that does not say the size is read until it says EOF.
                if (size < 0)
                {
                    while (true)
                    {
                        var data = await ReadAsync(handle, position, TransferChunk, CancellationToken).ConfigureAwait(false);
                        if (data.Length == 0)
                            break;
                        if (MaxSize is { } most && position + data.Length > most)
                            throw new SftpFileTooLargeException(RemotePath, position + data.Length, most);
                        await Destination.WriteAsync(data, CancellationToken).ConfigureAwait(false);
                        position += data.Length;
                        Progress?.Report(position);
                    }
                    return position - Offset;
                }

                var nextIssue = Offset;

                void IssueMore()
                {
                    while (inflight.Count < MaxOutstanding && nextIssue < size)
                    {
                        var len = (Int32) Math.Min(TransferChunk, size - nextIssue);
                        inflight.Enqueue((nextIssue, len, ReadAsync(handle, nextIssue, len, CancellationToken).AsTask()));
                        nextIssue += len;
                    }
                }

                IssueMore();

                while (inflight.Count > 0)
                {

                    var (offset, length, task) = inflight.Dequeue();
                    var data = await task.ConfigureAwait(false);
                    var got  = 0;

                    // The destination is written in order, so a short read is filled before the
                    // chunk after it is written.
                    while (true)
                    {

                        if (data.Length == 0)
                            throw new SftpException(SftpStatusCode.Failure,
                                                    FormattableString.Invariant($"'{RemotePath}' ended at byte {offset + got}, before the {size} bytes the server said it has."));

                        await Destination.WriteAsync(data, CancellationToken).ConfigureAwait(false);
                        got      += data.Length;
                        position += data.Length;
                        Progress?.Report(position);

                        if (got >= length)
                            break;

                        data = await ReadAsync(handle, offset + got, length - got, CancellationToken).ConfigureAwait(false);

                    }

                    IssueMore();

                }

                return position - Offset;

            }
            catch
            {
                while (inflight.Count > 0)
                    try { await inflight.Dequeue().Task.ConfigureAwait(false); } catch { }
                throw;
            }
            finally
            {
                try   { await CloseAsync(handle, CancellationToken.None).ConfigureAwait(false); }
                catch { }
            }

        }

        #endregion

        #region (private) SequentialDownloadAsync(Handle) / ObserveAsync(Inflight)

        private async ValueTask<Byte[]> SequentialDownloadAsync(String Handle, CancellationToken CancellationToken)
        {
            var output = new ArrayBufferWriter<Byte>();
            var offset = 0L;
            while (true)
            {
                var data = await ReadAsync(Handle, offset, TransferChunk, CancellationToken).ConfigureAwait(false);
                if (data.Length == 0)
                    break;
                output.Write(data);
                offset += data.Length;
            }
            return output.WrittenSpan.ToArray();
        }

        private static async ValueTask ObserveAsync(Queue<Task> Inflight)
        {
            while (Inflight.Count > 0)
                try { await Inflight.Dequeue().ConfigureAwait(false); } catch { }
        }

        #endregion

        #region ListDirectoryAsync(RemotePath)

        /// <summary>
        /// List a remote directory (excluding <c>.</c> and <c>..</c>).
        /// </summary>
        public async ValueTask<IReadOnlyList<SftpDirectoryEntry>> ListDirectoryAsync(String RemotePath, CancellationToken CancellationToken = default)
        {

            var handle   = await OpenDirectoryAsync(RemotePath, CancellationToken).ConfigureAwait(false);
            var entries  = new List<SftpDirectoryEntry>();

            try
            {
                while (true)
                {
                    var batch = await ReadDirectoryAsync(handle, CancellationToken).ConfigureAwait(false);
                    if (batch.Count == 0)
                        break;
                    entries.AddRange(batch);
                }
            }
            finally
            {
                try   { await CloseAsync(handle, CancellationToken.None).ConfigureAwait(false); }
                catch { }
            }

            // A name is a name, and no path: whoever puts it together with a directory of their own would write
            // where the server likes.
            return entries.Where(e => e.Name is not "" and not "." and not ".." && !e.Name.Contains('/')).ToList();

        }

        #endregion


        #region file-management operations

        /// <summary>
        /// Get the attributes of a remote path.
        /// </summary>
        public async ValueTask<SftpFileAttributes> StatAsync(String RemotePath, CancellationToken CancellationToken = default)
        {
            var response = await RoundtripAsync(SftpPacketType.Stat, (ref SshPacketWriter w) => w.WriteString(RemotePath), CancellationToken).ConfigureAwait(false);
            EnsureNotStatusError(response);
            var reader = new SshPacketReader(response); reader.ReadByte(); reader.ReadUInt32();
            return SftpFileAttributes.Decode(ref reader);
        }

        /// <summary>
        /// Get the attributes of a remote path without following it if it is a symbolic link (LSTAT): a
        /// link reports itself, <see cref="SftpFileAttributes.IsSymbolicLink"/>.
        /// </summary>
        public async ValueTask<SftpFileAttributes> LStatAsync(String RemotePath, CancellationToken CancellationToken = default)
        {
            var response = await RoundtripAsync(SftpPacketType.LStat, (ref SshPacketWriter w) => w.WriteString(RemotePath), CancellationToken).ConfigureAwait(false);
            EnsureNotStatusError(response);
            var reader = new SshPacketReader(response); reader.ReadByte(); reader.ReadUInt32();
            return SftpFileAttributes.Decode(ref reader);
        }

        /// <summary>
        /// The path a remote symbolic link holds (READLINK), as the server reports it.
        /// </summary>
        public ValueTask<String> ReadLinkAsync(String RemotePath, CancellationToken CancellationToken = default)
            => SingleNameAsync(SftpPacketType.ReadLink, RemotePath, CancellationToken);

        /// <summary>
        /// The server's canonical, absolute form of a remote path (REALPATH) - <c>"."</c> is where a
        /// session starts.
        /// </summary>
        public ValueTask<String> RealPathAsync(String RemotePath, CancellationToken CancellationToken = default)
            => SingleNameAsync(SftpPacketType.RealPath, RemotePath, CancellationToken);

        /// <summary>
        /// Create the remote symbolic link <paramref name="LinkPath"/>, holding <paramref name="TargetPath"/>
        /// (SYMLINK, <c>ln -s TargetPath LinkPath</c>).
        /// </summary>
        /// <remarks>
        /// Sent in OpenSSH's order, target first: OpenSSH swapped the two against the draft
        /// (draft-ietf-secsh-filexfer-02) long ago, and the servers that matter follow it.
        /// </remarks>
        public ValueTask CreateSymbolicLinkAsync(String LinkPath, String TargetPath, CancellationToken CancellationToken = default)
            => ExpectOkAsync(SftpPacketType.Symlink, (ref SshPacketWriter w) => { w.WriteString(TargetPath); w.WriteString(LinkPath); }, CancellationToken);

        /// <summary>
        /// Set attributes of a remote path (SETSTAT) — size, permissions, access and modification time,
        /// whichever are set in <paramref name="Attributes"/>. A server that cannot apply them answers
        /// with an error status, which surfaces here as an exception.
        /// </summary>
        public ValueTask SetAttributesAsync(String RemotePath, SftpFileAttributes Attributes, CancellationToken CancellationToken = default)
            => ExpectOkAsync(SftpPacketType.SetStat, (ref SshPacketWriter w) => { w.WriteString(RemotePath); Attributes.Encode(ref w); }, CancellationToken);

        /// <summary>
        /// Set attributes as <see cref="SetAttributesAsync"/> does, but on a symbolic link itself rather
        /// than what it points to (<c>lsetstat@openssh.com</c>, <c>chmod -h</c>).
        /// </summary>
        /// <remarks>
        /// A server that never offered the extension is refused here rather than sent a SETSTAT, which would
        /// follow the link and change what the caller meant to leave alone.
        /// </remarks>
        public ValueTask LSetAttributesAsync(String RemotePath, SftpFileAttributes Attributes, CancellationToken CancellationToken = default)
        {

            if (!Supports("lsetstat@openssh.com"))
                throw new SftpException(SftpStatusCode.OpUnsupported, "The server does not offer 'lsetstat@openssh.com'.");

            return ExpectOkAsync(SftpPacketType.Extended,
                                 (ref SshPacketWriter w) => { w.WriteString("lsetstat@openssh.com"); w.WriteString(RemotePath); Attributes.Encode(ref w); },
                                 CancellationToken);

        }

        /// <summary>
        /// Create a remote directory.
        /// </summary>
        public ValueTask MakeDirectoryAsync(String RemotePath, CancellationToken CancellationToken = default)
            => ExpectOkAsync(SftpPacketType.MkDir, (ref SshPacketWriter w) => { w.WriteString(RemotePath); SftpFileAttributes.Directory().Encode(ref w); }, CancellationToken);

        /// <summary>
        /// Remove a remote file.
        /// </summary>
        public ValueTask RemoveAsync(String RemotePath, CancellationToken CancellationToken = default)
            => ExpectOkAsync(SftpPacketType.Remove, (ref SshPacketWriter w) => w.WriteString(RemotePath), CancellationToken);

        /// <summary>
        /// Remove a remote directory.
        /// </summary>
        public ValueTask RemoveDirectoryAsync(String RemotePath, CancellationToken CancellationToken = default)
            => ExpectOkAsync(SftpPacketType.RmDir, (ref SshPacketWriter w) => w.WriteString(RemotePath), CancellationToken);

        /// <summary>
        /// Rename a remote file or directory.
        /// </summary>
        public ValueTask RenameAsync(String OldPath, String NewPath, CancellationToken CancellationToken = default)
            => ExpectOkAsync(SftpPacketType.Rename, (ref SshPacketWriter w) => { w.WriteString(OldPath); w.WriteString(NewPath); }, CancellationToken);

        /// <summary>
        /// Atomically rename with replace semantics via <c>posix-rename@openssh.com</c>.
        /// </summary>
        public ValueTask PosixRenameAsync(String OldPath, String NewPath, CancellationToken CancellationToken = default)
            => ExpectOkAsync(SftpPacketType.Extended, (ref SshPacketWriter w) => { w.WriteString("posix-rename@openssh.com"); w.WriteString(OldPath); w.WriteString(NewPath); }, CancellationToken);

        /// <summary>
        /// Ask the server to flush an open handle to stable storage via <c>fsync@openssh.com</c>.
        ///
        /// <para>
        /// A server that never advertised the extension is refused here rather than asked: silently
        /// skipping the request would hand the caller the appearance of a durability guarantee, which is
        /// the one thing an fsync must never do. Check <see cref="Supports"/> when the server is unknown.
        /// </para>
        /// </summary>
        internal ValueTask FsyncAsync(String Handle, CancellationToken CancellationToken = default)
        {

            if (!Supports("fsync@openssh.com"))
                throw new SftpException(SftpStatusCode.OpUnsupported,
                                        "The server does not offer 'fsync@openssh.com', so it cannot confirm the data reached stable storage.");

            return ExpectOkAsync(SftpPacketType.Extended,
                                 (ref SshPacketWriter w) => { w.WriteString("fsync@openssh.com"); w.WriteString(Handle); },
                                 CancellationToken);

        }

        /// <summary>
        /// Copy a remote file to another remote path **on the server** via the <c>copy-data</c> extension —
        /// the bytes never cross the network, where a download-then-upload would send them twice.
        /// </summary>
        /// <param name="SourcePath">The file to read.</param>
        /// <param name="DestinationPath">The file to create or overwrite.</param>
        /// <param name="Length">How many bytes to copy from <paramref name="SourceOffset"/>; 0 copies to the end of the file.</param>
        public async ValueTask CopyAsync(String             SourcePath,
                                         String             DestinationPath,
                                         CancellationToken  CancellationToken = default,
                                         UInt64             Length            = 0,
                                         Int64              SourceOffset      = 0,
                                         Int64              DestinationOffset = 0)
        {

            if (!Supports("copy-data"))
                throw new SftpException(SftpStatusCode.OpUnsupported,
                                        "The server does not offer 'copy-data', so a copy would have to go through this client — do it explicitly if that is what you want.");

            // Opening the destination empties it, and with it the source.
            if (SourcePath == DestinationPath)
                throw new ArgumentException("A file cannot be copied onto itself.", nameof(DestinationPath));

            var source = await OpenFileAsync(SourcePath, SftpOpenFlags.Read, CancellationToken).ConfigureAwait(false);

            try
            {

                var destination = await OpenFileAsync(DestinationPath,
                                                      SftpOpenFlags.Create | SftpOpenFlags.Write | SftpOpenFlags.Truncate,
                                                      CancellationToken).ConfigureAwait(false);

                try
                {
                    await CopyDataAsync(source, SourceOffset, Length, destination, DestinationOffset, CancellationToken).ConfigureAwait(false);
                }
                catch
                {
                    await CloseQuietlyAsync(destination).ConfigureAwait(false);
                    throw;
                }

                // As with an upload, the close of what was written may be where the server refuses it.
                await CloseAsync(destination, CancellationToken.None).ConfigureAwait(false);

            }
            finally
            {
                try   { await CloseAsync(source, CancellationToken.None).ConfigureAwait(false); }
                catch { }
            }

        }

        /// <summary>
        /// The raw <c>copy-data</c> request between two handles the caller already holds — what
        /// <see cref="CopyAsync"/> is built from, for callers driving their own handles.
        /// </summary>
        internal ValueTask CopyDataAsync(String             SourceHandle,
                                         Int64              SourceOffset,
                                         UInt64             Length,
                                         String             DestinationHandle,
                                         Int64              DestinationOffset,
                                         CancellationToken  CancellationToken = default)

            => ExpectOkAsync(SftpPacketType.Extended, (ref SshPacketWriter w) => {
                   w.WriteString("copy-data");
                   w.WriteString(SourceHandle);
                   w.WriteUInt64((UInt64) SourceOffset);
                   w.WriteUInt64(Length);
                   w.WriteString(DestinationHandle);
                   w.WriteUInt64((UInt64) DestinationOffset);
               }, CancellationToken);

        /// <summary>
        /// Query the server's protocol limits via <c>limits@openssh.com</c>.
        /// </summary>
        public async ValueTask<SftpProtocolLimits> LimitsAsync(CancellationToken CancellationToken = default)
        {
            var response = await RoundtripAsync(SftpPacketType.Extended, (ref SshPacketWriter w) => w.WriteString("limits@openssh.com"), CancellationToken).ConfigureAwait(false);
            EnsureNotStatusError(response);
            var reader = new SshPacketReader(response); reader.ReadByte(); reader.ReadUInt32();
            return new SftpProtocolLimits(reader.ReadUInt64(), reader.ReadUInt64(), reader.ReadUInt64(), reader.ReadUInt64());
        }

        /// <summary>
        /// Query file-system statistics via <c>statvfs@openssh.com</c> (we surface the session quota as free space).
        /// </summary>
        public async ValueTask<SftpFileSystemStats> StatVfsAsync(String RemotePath, CancellationToken CancellationToken = default)
            => ReadStatVfs(await RoundtripAsync(SftpPacketType.Extended, (ref SshPacketWriter w) => { w.WriteString("statvfs@openssh.com"); w.WriteString(RemotePath); }, CancellationToken).ConfigureAwait(false));

        // fstatvfs@openssh.com: the same, by an open handle.
        internal async ValueTask<SftpFileSystemStats> FStatVfsAsync(String Handle, CancellationToken CancellationToken = default)
            => ReadStatVfs(await RoundtripAsync(SftpPacketType.Extended, (ref SshPacketWriter w) => { w.WriteString("fstatvfs@openssh.com"); w.WriteString(Handle); }, CancellationToken).ConfigureAwait(false));

        private static SftpFileSystemStats ReadStatVfs(Byte[] response)
        {
            EnsureNotStatusError(response);
            var reader = new SshPacketReader(response); reader.ReadByte(); reader.ReadUInt32();
            return new SftpFileSystemStats(
                reader.ReadUInt64(), reader.ReadUInt64(), reader.ReadUInt64(), reader.ReadUInt64(),
                reader.ReadUInt64(), reader.ReadUInt64(), reader.ReadUInt64(), reader.ReadUInt64(),
                reader.ReadUInt64(), reader.ReadUInt64(), reader.ReadUInt64());
        }

        #endregion

        #region OpenFileStreamAsync(RemotePath, Flags, CancellationToken)

        /// <summary>
        /// Open a remote file as a seekable <see cref="SftpFileStream"/> — read and/or write bytes at
        /// arbitrary offsets without loading the whole file into memory.
        /// </summary>
        /// <remarks>
        /// Disposing a stream opened for writing throws where the server fails to close the file: some
        /// say only then that they could not keep what was written.
        /// </remarks>
        public async ValueTask<SftpFileStream> OpenFileStreamAsync(String             RemotePath,
                                                                   SftpOpenFlags      Flags,
                                                                   CancellationToken  CancellationToken = default)
        {
            var writable = (Flags & (SftpOpenFlags.Write | SftpOpenFlags.Append | SftpOpenFlags.Create | SftpOpenFlags.Truncate)) != 0;
            var readable = Flags.HasFlag(SftpOpenFlags.Read) || !writable;
            var initial  = Flags.HasFlag(SftpOpenFlags.Create) || Flags.HasFlag(SftpOpenFlags.Truncate)
                               ? 0L
                               : (await StatAsync(RemotePath, CancellationToken).ConfigureAwait(false)).Size ?? 0L;

            var handle = await OpenFileAsync(RemotePath, Flags, CancellationToken).ConfigureAwait(false);
            return new SftpFileStream(this, handle, readable, writable, initial);
        }

        #endregion


        #region (internal) file primitives — also used by SftpFileStream

        internal async ValueTask<String> OpenFileAsync(String Path, SftpOpenFlags Flags, CancellationToken CancellationToken)
        {
            var response = await RoundtripAsync(SftpPacketType.Open, (ref SshPacketWriter w) => { w.WriteString(Path); w.WriteUInt32((UInt32) Flags); SftpFileAttributes.File(0).Encode(ref w); }, CancellationToken).ConfigureAwait(false);
            return ReadHandle(response);
        }

        internal async ValueTask<Byte[]> ReadAsync(String Handle, Int64 Offset, Int32 Length, CancellationToken CancellationToken)
        {
            var response = await RoundtripAsync(SftpPacketType.Read, (ref SshPacketWriter w) => { w.WriteString(Handle); w.WriteUInt64((UInt64) Offset); w.WriteUInt32((UInt32) Length); }, CancellationToken).ConfigureAwait(false);
            if ((SftpPacketType) response[0] == SftpPacketType.Status)
            {
                // Only SSH_FX_EOF is the end of the file. Anything else - permission withdrawn, a
                // failing disk - is an error: taken for the end, it would hand the caller a file cut
                // short as if it were whole.
                var status = new SshPacketReader(response); status.ReadByte(); status.ReadUInt32();
                var code   = (SftpStatusCode) status.ReadUInt32();
                if (code is SftpStatusCode.Eof or SftpStatusCode.Ok)
                    return [];
                throw new SftpException(code, status.ReadString());
            }
            var reader = new SshPacketReader(response); reader.ReadByte(); reader.ReadUInt32();
            var data   = reader.ReadBinaryString();

            // Less than was asked for is fine, more is not: it would be written over what comes after it.
            return data.Length <= Length
                       ? data
                       : throw new SshWireException($"The SFTP server sent {data.Length} bytes where {Length} were asked for.");
        }

        internal ValueTask WriteAsync(String Handle, Int64 Offset, ReadOnlyMemory<Byte> Data, CancellationToken CancellationToken)
            // The body-writer runs synchronously inside RoundtripAsync, before the first await, so the
            // caller's buffer can be written straight through — copying it here cost a full chunk per
            // WRITE and was the largest single overhead on the upload path.
            => ExpectOkAsync(SftpPacketType.Write,
                             (ref SshPacketWriter w) => { w.WriteString(Handle); w.WriteUInt64((UInt64) Offset); w.WriteBinaryString(Data.Span); },
                             CancellationToken);

        internal ValueTask CloseAsync(String Handle, CancellationToken CancellationToken)
            => ExpectOkAsync(SftpPacketType.Close, (ref SshPacketWriter w) => w.WriteString(Handle), CancellationToken);

        /// <summary>
        /// Close a handle on a path that is already failing: the handle must not stay open on the server,
        /// and what made the operation fail is the caller's answer, not a close that fails after it.
        /// Never for a handle that was written to and is closed on success - that close is the answer.
        /// </summary>
        private async ValueTask CloseQuietlyAsync(String Handle)
        {
            try   { await CloseAsync(Handle, CancellationToken.None).ConfigureAwait(false); }
            catch { }
        }

        private async ValueTask<String> OpenDirectoryAsync(String Path, CancellationToken CancellationToken)
        {
            var response = await RoundtripAsync(SftpPacketType.OpenDir, (ref SshPacketWriter w) => w.WriteString(Path), CancellationToken).ConfigureAwait(false);
            return ReadHandle(response);
        }

        private async ValueTask<IReadOnlyList<SftpDirectoryEntry>> ReadDirectoryAsync(String Handle, CancellationToken CancellationToken)
        {
            var response = await RoundtripAsync(SftpPacketType.ReadDir, (ref SshPacketWriter w) => w.WriteString(Handle), CancellationToken).ConfigureAwait(false);
            if ((SftpPacketType) response[0] == SftpPacketType.Status)
            {
                // The end is a status of its own; any other is an error, and the listing not the whole one.
                var status = new SshPacketReader(response); status.ReadByte(); status.ReadUInt32();
                var code   = (SftpStatusCode) status.ReadUInt32();
                if (code is SftpStatusCode.Eof or SftpStatusCode.Ok)
                    return [];
                throw new SftpException(code, status.ReadString());
            }

            var reader = new SshPacketReader(response); reader.ReadByte(); reader.ReadUInt32();
            var count  = reader.ReadUInt32();
            var result = new List<SftpDirectoryEntry>((Int32) Math.Min(count, 1024u));
            for (var i = 0U; i < count; i++)
            {
                var name = reader.ReadString();
                reader.ReadString();   // longname
                var attrs = SftpFileAttributes.Decode(ref reader);
                result.Add(new SftpDirectoryEntry(name, attrs));
            }
            return result;
        }

        #endregion

        #region (private) request/response correlation

        private delegate void WriteBody(ref SshPacketWriter Writer);

        // Send a request (a body-writer that must not await) and await the reply matched by request-id.
        private async ValueTask<Byte[]> RoundtripAsync(SftpPacketType Type, WriteBody Write, CancellationToken CancellationToken)
        {

            var id  = unchecked((UInt32) System.Threading.Interlocked.Increment(ref requestIdSeed));
            var tcs = new TaskCompletionSource<Byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
            pending[id] = tcs;

            // A channel the server has closed answers nothing more: a request made after its end fails at
            // once, rather than waiting for a reply that cannot come. Checked after the request is pending,
            // so that one made while the reader stops is failed by one side or the other.
            if (Volatile.Read(ref ended) is not null)
            {
                pending.TryRemove(id, out _);
                throw new SshChannelClosedException();
            }

            var abw = new ArrayBufferWriter<Byte>();
            var w   = new SshPacketWriter(abw);
            w.WriteByte((Byte) Type);
            w.WriteUInt32(id);
            Write(ref w);

            try
            {
                await sendGate.WaitAsync(CancellationToken).ConfigureAwait(false);
                try
                {
                    if (Volatile.Read(ref ended) is not null)
                        throw new SshChannelClosedException();
                    await SftpServer.SendAsync(channel, abw.WrittenMemory, CancellationToken).ConfigureAwait(false);
                }
                finally { sendGate.Release(); }

                await using (CancellationToken.Register(static state => ((TaskCompletionSource<Byte[]>) state!).TrySetCanceled(), tcs).ConfigureAwait(false))
                    return await tcs.Task.ConfigureAwait(false);
            }
            catch
            {
                pending.TryRemove(id, out _);
                throw;
            }

        }

        private async ValueTask ExpectOkAsync(SftpPacketType Type, WriteBody Write, CancellationToken CancellationToken)
        {
            var response = await RoundtripAsync(Type, Write, CancellationToken).ConfigureAwait(false);
            EnsureNotStatusError(response);
        }

        // The single background reader: dispatch every reply to its waiting request by id.
        private async Task ReceiveLoopAsync()
        {
            try
            {
                while (true)
                {
                    var packet = await SftpServer.ReadPacketAsync(channel, cts.Token).ConfigureAwait(false);
                    if (packet is null)
                    {
                        var closed = new SshChannelClosedException();
                        Volatile.Write(ref ended, closed);
                        FailAllPending(closed);
                        return;
                    }

                    var id = BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(1, 4));
                    if (pending.TryRemove(id, out var tcs))
                        tcs.TrySetResult(packet);
                    // else: an unsolicited or already-cancelled reply — ignore.
                }
            }
            catch (Exception exception)
            {
                Volatile.Write(ref ended, exception);
                FailAllPending(exception);
            }
        }

        private void FailAllPending(Exception Exception)
        {
            foreach (var id in pending.Keys)
                if (pending.TryRemove(id, out var tcs))
                    tcs.TrySetException(Exception);
        }

        // A request answered by a NAME with one entry: REALPATH, READLINK.
        private async ValueTask<String> SingleNameAsync(SftpPacketType Type, String RemotePath, CancellationToken CancellationToken)
        {
            var response = await RoundtripAsync(Type, (ref SshPacketWriter w) => w.WriteString(RemotePath), CancellationToken).ConfigureAwait(false);
            EnsureNotStatusError(response);
            var reader = new SshPacketReader(response); reader.ReadByte(); reader.ReadUInt32();
            if (reader.ReadUInt32() != 1)
                throw new SftpException(SftpStatusCode.BadMessage, $"Expected one name in the reply to {Type}.");
            return reader.ReadString();
        }

        // FSETSTAT: attributes on an open handle.
        internal ValueTask SetHandleAttributesAsync(String Handle, SftpFileAttributes Attributes, CancellationToken CancellationToken = default)
            => ExpectOkAsync(SftpPacketType.FSetStat, (ref SshPacketWriter w) => { w.WriteString(Handle); Attributes.Encode(ref w); }, CancellationToken);

        private static String ReadHandle(Byte[] Response)
        {
            EnsureNotStatusError(Response);
            var reader = new SshPacketReader(Response); reader.ReadByte(); reader.ReadUInt32();
            return reader.ReadString();
        }

        private static void EnsureNotStatusError(Byte[] Response)
        {
            if ((SftpPacketType) Response[0] != SftpPacketType.Status)
                return;
            var reader = new SshPacketReader(Response); reader.ReadByte(); reader.ReadUInt32();
            var code   = (SftpStatusCode) reader.ReadUInt32();
            if (code != SftpStatusCode.Ok)
                throw new SftpException(code, reader.ReadString());
        }

        #endregion

        #region DisposeAsync()

        /// <summary>
        /// Close the SFTP channel and stop the background reader.
        /// </summary>
        public async ValueTask DisposeAsync()
        {
            var closed = new SshChannelClosedException();
            if (Interlocked.CompareExchange(ref ended, closed, null) is not null && cts.IsCancellationRequested)
                return;
            try { await channel.CloseAsync().ConfigureAwait(false); } catch { }
            try { await cts.CancelAsync().ConfigureAwait(false); } catch (ObjectDisposedException) { }
            try { await receiveLoop.ConfigureAwait(false); } catch { }
            FailAllPending(closed);
            try { cts.Dispose(); } catch (ObjectDisposedException) { }
        }

        #endregion

    }

}
