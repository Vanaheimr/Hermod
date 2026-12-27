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

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.SFTP
{

    /// <summary>
    /// One entry returned by a directory listing: the file name and its attributes.
    /// </summary>
    public sealed record SftpDirectoryEntry(String Name, SftpFileAttributes Attributes);


    /// <summary>
    /// An SFTP operation error carrying the status code to return on the wire.
    /// </summary>
    public class SftpException : Exception
    {
        /// <summary>
        /// The SFTP status code.
        /// </summary>
        public SftpStatusCode Code { get; }

        /// <summary>
        /// Create an SFTP exception with a status code and message.
        /// </summary>
        public SftpException(SftpStatusCode Code, String Message) : base(Message)
        {
            this.Code = Code;
        }
    }


    /// <summary>
    /// A remote file is larger than the caller is willing to take: nothing of it was read.
    /// </summary>
    public sealed class SftpFileTooLargeException : SftpException
    {

        /// <summary>
        /// The size of the remote file, in bytes.
        /// </summary>
        public Int64  Size   { get; }

        /// <summary>
        /// The most the caller would take, in bytes.
        /// </summary>
        public Int64  Limit  { get; }

        /// <summary>
        /// Create a new exception for a remote file over the caller's limit.
        /// </summary>
        public SftpFileTooLargeException(String Path, Int64 Size, Int64 Limit)

            : base(SftpStatusCode.Failure,
                   FormattableString.Invariant($"'{Path}' has {Size} bytes, more than the {Limit} bytes allowed."))

        {
            this.Size   = Size;
            this.Limit  = Limit;
        }

    }


    /// <summary>
    /// What <see cref="ISftpFileSystem"/>'s default implementations do, where there is more to it than
    /// one line.
    /// </summary>
    internal static class SftpFileSystemDefaults
    {

        /// <summary>
        /// What is at the new path removed, if anything is, then the old path renamed to it.
        /// </summary>
        public static async ValueTask RemoveThenRenameAsync(ISftpFileSystem    FileSystem,
                                                            String             OldPath,
                                                            String             NewPath,
                                                            CancellationToken  CancellationToken)
        {

            try
            {
                await FileSystem.RemoveAsync(NewPath, CancellationToken).ConfigureAwait(false);
            }
            catch (SftpException)
            {
                // Nothing there - fine.
            }

            await FileSystem.RenameAsync(OldPath, NewPath, CancellationToken).ConfigureAwait(false);

        }

    }


    /// <summary>
    /// The backing store an SFTP server exposes. Handles are opaque strings the file system manages;
    /// operations throw <see cref="SftpException"/> to map to an SFTP status. A concrete implementation
    /// (local directory with a root jail, in-memory, …) plugs in behind this seam.
    /// </summary>
    public interface ISftpFileSystem
    {

        /// <summary>
        /// Open (and, with the Create flag, create) a file, returning a handle.
        /// </summary>
        ValueTask<String> OpenAsync(String Path, SftpOpenFlags Flags, CancellationToken CancellationToken = default);

        /// <summary>
        /// Read up to <paramref name="Length"/> bytes at an offset; an empty result means end of file.
        /// </summary>
        ValueTask<Byte[]> ReadAsync(String Handle, Int64 Offset, Int32 Length, CancellationToken CancellationToken = default);

        /// <summary>
        /// Write bytes at an offset.
        /// </summary>
        ValueTask WriteAsync(String Handle, Int64 Offset, ReadOnlyMemory<Byte> Data, CancellationToken CancellationToken = default);

        /// <summary>
        /// Close a file or directory handle.
        /// </summary>
        ValueTask CloseAsync(String Handle, CancellationToken CancellationToken = default);

        /// <summary>
        /// Let go of a handle the client did not close: the session ended with it open - the connection
        /// went, the session was ended - or the upload through it was given up on. The default closes it,
        /// which is right for a file system that writes in place; one that makes a file only when it is
        /// closed - writing it elsewhere first, then renaming it over the old one - should throw away what
        /// was written instead, rather than make half an upload the file.
        /// </summary>
        ValueTask AbandonAsync(String Handle, CancellationToken CancellationToken = default)
            => CloseAsync(Handle, CancellationToken);

        /// <summary>
        /// Open a directory for listing, returning a handle.
        /// </summary>
        ValueTask<String> OpenDirectoryAsync(String Path, CancellationToken CancellationToken = default);

        /// <summary>
        /// Read the next batch of directory entries; an empty result means end of listing.
        /// </summary>
        ValueTask<IReadOnlyList<SftpDirectoryEntry>> ReadDirectoryAsync(String Handle, CancellationToken CancellationToken = default);

        /// <summary>
        /// Get the attributes of a path.
        /// </summary>
        ValueTask<SftpFileAttributes> StatAsync(String Path, CancellationToken CancellationToken = default);

        /// <summary>
        /// Get the attributes of a path without following it if it is a symbolic link (LSTAT). The default
        /// is <see cref="StatAsync"/>, which is the right answer for a file system without links.
        /// </summary>
        ValueTask<SftpFileAttributes> LStatAsync(String Path, CancellationToken CancellationToken = default)
            => StatAsync(Path, CancellationToken);

        /// <summary>
        /// The path a symbolic link holds (READLINK). The default refuses: a file system without links
        /// has none to read.
        /// </summary>
        ValueTask<String> ReadLinkAsync(String Path, CancellationToken CancellationToken = default)
            => throw new SftpException(SftpStatusCode.OpUnsupported, "This file system has no symbolic links.");

        /// <summary>
        /// Create the symbolic link <paramref name="LinkPath"/>, holding <paramref name="TargetPath"/>
        /// (SYMLINK). The default refuses: a file system without links cannot make one.
        /// </summary>
        ValueTask CreateSymbolicLinkAsync(String LinkPath, String TargetPath, CancellationToken CancellationToken = default)
            => throw new SftpException(SftpStatusCode.OpUnsupported, "This file system has no symbolic links.");

        /// <summary>
        /// Create a directory.
        /// </summary>
        ValueTask MakeDirectoryAsync(String Path, CancellationToken CancellationToken = default);

        /// <summary>
        /// Remove a file.
        /// </summary>
        ValueTask RemoveAsync(String Path, CancellationToken CancellationToken = default);

        /// <summary>
        /// Remove an (empty) directory.
        /// </summary>
        ValueTask RemoveDirectoryAsync(String Path, CancellationToken CancellationToken = default);

        /// <summary>
        /// Rename a file or directory.
        /// </summary>
        ValueTask RenameAsync(String OldPath, String NewPath, CancellationToken CancellationToken = default);

        /// <summary>
        /// Rename a file or directory, replacing what is at the new path - what a client asks for with
        /// <c>posix-rename@openssh.com</c>, which is atomic on a POSIX file system: whoever looks finds
        /// the old file or the new one there, never none.
        /// </summary>
        /// <remarks>
        /// The default removes what is at the new path, then renames - which is not atomic. A file
        /// system that can replace in one step should override this.
        /// </remarks>
        ValueTask RenameReplacingAsync(String OldPath, String NewPath, CancellationToken CancellationToken = default)
            => SftpFileSystemDefaults.RemoveThenRenameAsync(this, OldPath, NewPath, CancellationToken);

        /// <summary>
        /// Canonicalize a path to an absolute one.
        /// </summary>
        ValueTask<String> RealPathAsync(String Path, CancellationToken CancellationToken = default);

        /// <summary>
        /// Flush everything written through a handle to stable storage — what the client asked for with
        /// <c>fsync@openssh.com</c>.
        ///
        /// <para>
        /// The default does nothing, which is the honest answer for a store that has no cache between
        /// the write and its durability (an in-memory file system has nowhere to flush *to*). An
        /// implementation backed by an operating-system file **must** override this: a buffered write
        /// that returned successfully is not yet on the disk, and answering the request without acting
        /// on it turns the one call whose entire purpose is a durability guarantee into a lie.
        /// </para>
        /// </summary>
        ValueTask FlushAsync(String Handle, CancellationToken CancellationToken = default)
            => ValueTask.CompletedTask;

        /// <summary>
        /// The length in bytes of the file behind an open handle, or null where the file system cannot
        /// tell. <c>copy-data</c> asks for it, to copy no more than the source held when it began: the
        /// destination may be the same file under another name, and grow as fast as it is read. The
        /// default cannot tell, and the server then asks <see cref="StatAsync"/> for the path that was
        /// opened.
        /// </summary>
        ValueTask<Int64?> LengthAsync(String Handle, CancellationToken CancellationToken = default)
            => ValueTask.FromResult<Int64?>(null);

        /// <summary>
        /// Whether two open handles are known to be the same file. <c>copy-data</c> refuses to copy a file
        /// into itself. The default does not know, and answers false; the server compares the paths that
        /// were opened besides.
        /// </summary>
        ValueTask<Boolean> IsSameFileAsync(String Handle, String OtherHandle, CancellationToken CancellationToken = default)
            => ValueTask.FromResult(false);

        /// <summary>
        /// Apply the attributes a client asks for with SETSTAT or FSETSTAT — size, ownership, permissions,
        /// access and modification time, whichever are set. Either all of them are applied or none, and
        /// an attribute this file system cannot apply is refused with
        /// <see cref="SftpStatusCode.OpUnsupported"/> rather than acknowledged and dropped: a client that
        /// is told its <c>chmod</c> worked must be able to rely on it.
        /// </summary>
        /// <remarks>
        /// The default refuses everything, which is the truthful answer for a file system that does not
        /// model attributes.
        /// </remarks>
        ValueTask SetAttributesAsync(String Path, SftpFileAttributes Attributes, CancellationToken CancellationToken = default)
            => throw new SftpException(SftpStatusCode.OpUnsupported, "This file system does not set attributes.");

        /// <summary>
        /// Apply attributes as <see cref="SetAttributesAsync"/> does, but to a symbolic link itself rather
        /// than what it points to (<c>lsetstat@openssh.com</c>, what <c>chmod -h</c> sends). The default is
        /// <see cref="SetAttributesAsync"/>, which is the right answer for a file system without links.
        /// </summary>
        ValueTask SetLinkAttributesAsync(String Path, SftpFileAttributes Attributes, CancellationToken CancellationToken = default)
            => SetAttributesAsync(Path, Attributes, CancellationToken);

    }

}
