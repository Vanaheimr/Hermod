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

using System.Security.Cryptography;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.SFTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Tests
{

    /// <summary>
    /// M7 SFTP: the seekable <see cref="SftpFileStream"/> and pipelined large transfers.
    /// </summary>
    [TestFixture]
    public class SftpStreamingTests
    {

        private static async Task<(SFTPClient Sftp, SshTransport Client, Task Server)> ConnectAsync(ISftpFileSystem FileSystem, CancellationToken CancellationToken)
        {

            var (clientPipe, serverPipe) = DuplexPipe.CreateConnectedPair();
            var hostKey = Ed25519KeyPair.Generate();
            var userKey = SshHostKey.GenerateEd25519();
            var authenticator = SshUserAuthenticator.ForAuthorizedKeys(userKey.PublicKeyBlob);

            var server = Task.Run(async () =>
            {
                try
                {
                    using var t = await SshTransport.ServerHandshakeAsync(serverPipe, hostKey, CancellationToken: CancellationToken);
                    await UserAuthentication.ServerAuthenticateAsync(t, authenticator, CancellationToken: CancellationToken);
                    var duplex = await SshConnection.AcceptSubsystemAsync(t, "sftp", CancellationToken);
                    await SftpServer.ServeAsync(duplex, FileSystem, CancellationToken: CancellationToken);
                }
                catch { }
            }, CancellationToken);

            var client = await SshTransport.ClientHandshakeAsync(clientPipe, VerifyHostKey: SshHostKeyVerification.AcceptAnyUnsafe, CancellationToken: CancellationToken);
            await UserAuthentication.ClientPublicKeyAuthenticateAsync(client, User_Id.Parse("achim"), userKey, CancellationToken: CancellationToken);
            var sftp = await SFTPClient.OpenAsync(client, CancellationToken);
            return (sftp, client, server);

        }


        #region FileStream_WriteThenReadBack_RoundTrips

        [Test]
        [CancelAfter(20000)]
        public async Task FileStream_WriteThenReadBack_RoundTrips(CancellationToken CancellationToken)
        {

            var (sftp, client, server) = await ConnectAsync(new InMemorySftpFileSystem(), CancellationToken);
            var content = RandomNumberGenerator.GetBytes(90_000);   // several stream chunks

            // Write via a stream.
            await using (var ws = await sftp.OpenFileStreamAsync("/data.bin", SftpOpenFlags.Create | SftpOpenFlags.Write | SftpOpenFlags.Truncate, CancellationToken))
                await new MemoryStream(content).CopyToAsync(ws, CancellationToken);

            // Read the whole thing back via a stream.
            using var sink = new MemoryStream();
            await using (var rs = await sftp.OpenFileStreamAsync("/data.bin", SftpOpenFlags.Read, CancellationToken))
            {
                Assert.That(rs.Length, Is.EqualTo(content.Length), "the stream reports the remote size");
                await rs.CopyToAsync(sink, CancellationToken);
            }

            Assert.That(sink.ToArray(), Is.EqualTo(content));

            await sftp.DisposeAsync();
            using (client) { }
            await server;

        }

        #endregion

        #region FileStream_Seek_ReadsFromArbitraryOffset

        [Test]
        [CancelAfter(20000)]
        public async Task FileStream_Seek_ReadsFromArbitraryOffset(CancellationToken CancellationToken)
        {

            var fs = new InMemorySftpFileSystem();
            fs.AddFile("/log.txt", Encoding.UTF8.GetBytes("0123456789ABCDEF"));
            var (sftp, client, server) = await ConnectAsync(fs, CancellationToken);

            await using var rs = await sftp.OpenFileStreamAsync("/log.txt", SftpOpenFlags.Read, CancellationToken);

            rs.Seek(10, SeekOrigin.Begin);
            var buf = new Byte[4];
            await rs.ReadExactlyAsync(buf.AsMemory(), CancellationToken);

            var tail = new Byte[3];
            rs.Seek(-3, SeekOrigin.End);
            await rs.ReadExactlyAsync(tail.AsMemory(), CancellationToken);

            Assert.Multiple(() => {
                Assert.That(Encoding.UTF8.GetString(buf),  Is.EqualTo("ABCD"));
                Assert.That(Encoding.UTF8.GetString(tail), Is.EqualTo("DEF"));
            });

            await sftp.DisposeAsync();
            using (client) { }
            await server;

        }

        #endregion

        #region Pipelined_LargeTransfer_IsByteExact

        [Test]
        [CancelAfter(30000)]
        public async Task Pipelined_LargeTransfer_IsByteExact(CancellationToken CancellationToken)
        {

            var (sftp, client, server) = await ConnectAsync(new InMemorySftpFileSystem(), CancellationToken);

            // 1 MiB spans well over the 16-request pipelining window (16 × 30 KiB ≈ 480 KiB).
            var content = RandomNumberGenerator.GetBytes(1024 * 1024);

            await sftp.UploadAsync("/big.bin", content, CancellationToken);
            var downloaded = await sftp.DownloadAsync("/big.bin", CancellationToken);

            Assert.That(downloaded, Is.EqualTo(content), "pipelined upload+download must be byte-for-byte exact");

            await sftp.DisposeAsync();
            using (client) { }
            await server;

        }

        #endregion

        #region FileStream_ACloseThatFails_IsReported_AfterWriting

        /// <summary>
        /// A server may find only at the close that it cannot keep what was written. A stream that says
        /// nothing of it leaves its caller believing the file is there.
        /// </summary>
        [TestCase(true)]
        [TestCase(false)]
        [CancelAfter(20000)]
        public async Task FileStream_ACloseThatFails_IsReported_AfterWriting(Boolean Async, CancellationToken CancellationToken)
        {

            var (sftp, client, server) = await ConnectAsync(new FailingFileSystem(), CancellationToken);

            var stream = await sftp.OpenFileStreamAsync("/data.bin", SftpOpenFlags.Create | SftpOpenFlags.Write, CancellationToken);
            await stream.WriteAsync(new Byte[1000], CancellationToken);

            await Assert.ThatAsync(async () => {
                                       if (Async)
                                           await stream.DisposeAsync();
                                       else
                                           stream.Dispose();
                                   },
                                   Throws.InstanceOf<SftpException>().With.Message.Contains("No space left"));

            await Assert.ThatAsync(async () => await stream.DisposeAsync(), Throws.Nothing, "it was closed, and said so once");

            await sftp.DisposeAsync();
            using (client) { }
            await server;

        }

        #endregion

        #region FileStream_ACloseThatFails_IsNotReported_AfterReading

        [TestCase(true)]
        [TestCase(false)]
        [CancelAfter(20000)]
        public async Task FileStream_ACloseThatFails_IsNotReported_AfterReading(Boolean Async, CancellationToken CancellationToken)
        {

            var fileSystem = new FailingFileSystem();
            fileSystem.Files.AddFile("/data.bin", new Byte[10]);

            var (sftp, client, server) = await ConnectAsync(fileSystem, CancellationToken);

            var stream = await sftp.OpenFileStreamAsync("/data.bin", SftpOpenFlags.Read, CancellationToken);

            if (Async)
                await stream.DisposeAsync();
            else
                stream.Dispose();

            Assert.That(fileSystem.Closes, Is.EqualTo(1), "the server was asked to close, and failed");

            await sftp.DisposeAsync();
            using (client) { }
            await server;

        }

        #endregion

        #region FileStream_ACloseThatFails_DoesNotReplaceTheFailedWrite

        /// <summary>
        /// Where a write failed, its reason is what comes out of an <c>await using</c>, and not that the
        /// close failed after it - unless a later write went through: then the close is the answer again.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task FileStream_ACloseThatFails_DoesNotReplaceTheFailedWrite(CancellationToken CancellationToken)
        {

            var fileSystem = new FailingFileSystem();
            var (sftp, client, server) = await ConnectAsync(fileSystem, CancellationToken);

            fileSystem.WriteFails = true;

            await Assert.ThatAsync(async () => {
                                       await using var stream = await sftp.OpenFileStreamAsync("/a.bin", SftpOpenFlags.Create | SftpOpenFlags.Write, CancellationToken);
                                       await stream.WriteAsync(new Byte[10], CancellationToken);
                                   },
                                   Throws.InstanceOf<SftpException>().With.Message.Contains("The write failed"));

            await Assert.ThatAsync(async () => {

                                       await using var stream = await sftp.OpenFileStreamAsync("/b.bin", SftpOpenFlags.Create | SftpOpenFlags.Write, CancellationToken);

                                       try
                                       {
                                           await stream.WriteAsync(new Byte[10], CancellationToken);
                                       }
                                       catch (SftpException)
                                       {
                                           fileSystem.WriteFails = false;
                                           await stream.WriteAsync(new Byte[10], CancellationToken);
                                       }

                                   },
                                   Throws.InstanceOf<SftpException>().With.Message.Contains("No space left"));

            await sftp.DisposeAsync();
            using (client) { }
            await server;

        }

        #endregion


        #region (private) FailingFileSystem

        /// <summary>
        /// An in-memory file system that closes no file without a failure, and fails to write on demand.
        /// </summary>
        private sealed class FailingFileSystem : ISftpFileSystem
        {

            public InMemorySftpFileSystem  Files       { get; } = new ();
            public Boolean                 WriteFails  { get; set; }
            public Int32                   Closes      { get; private set; }

            public ValueTask CloseAsync(String Handle, CancellationToken CancellationToken = default)
            {
                Closes++;
                throw new SftpException(SftpStatusCode.Failure, "No space left on device");
            }

            public ValueTask WriteAsync(String Handle, Int64 Offset, ReadOnlyMemory<Byte> Data, CancellationToken CancellationToken = default)
                => WriteFails
                       ? throw new SftpException(SftpStatusCode.Failure, "The write failed")
                       : Files.WriteAsync(Handle, Offset, Data, CancellationToken);

            public ValueTask<String>                             OpenAsync           (String Path, SftpOpenFlags Flags, CancellationToken CancellationToken = default)           => Files.OpenAsync           (Path, Flags, CancellationToken);
            public ValueTask<Byte[]>                             ReadAsync           (String Handle, Int64 Offset, Int32 Length, CancellationToken CancellationToken = default)  => Files.ReadAsync           (Handle, Offset, Length, CancellationToken);
            public ValueTask<String>                             OpenDirectoryAsync  (String Path, CancellationToken CancellationToken = default)                                => Files.OpenDirectoryAsync  (Path, CancellationToken);
            public ValueTask<IReadOnlyList<SftpDirectoryEntry>>  ReadDirectoryAsync  (String Handle, CancellationToken CancellationToken = default)                              => Files.ReadDirectoryAsync  (Handle, CancellationToken);
            public ValueTask<SftpFileAttributes>                 StatAsync           (String Path, CancellationToken CancellationToken = default)                                => Files.StatAsync           (Path, CancellationToken);
            public ValueTask                                     MakeDirectoryAsync  (String Path, CancellationToken CancellationToken = default)                                => Files.MakeDirectoryAsync  (Path, CancellationToken);
            public ValueTask                                     RemoveAsync         (String Path, CancellationToken CancellationToken = default)                                => Files.RemoveAsync         (Path, CancellationToken);
            public ValueTask                                     RemoveDirectoryAsync(String Path, CancellationToken CancellationToken = default)                                => Files.RemoveDirectoryAsync(Path, CancellationToken);
            public ValueTask                                     RenameAsync         (String OldPath, String NewPath, CancellationToken CancellationToken = default)             => Files.RenameAsync         (OldPath, NewPath, CancellationToken);
            public ValueTask<String>                             RealPathAsync       (String Path, CancellationToken CancellationToken = default)                                => Files.RealPathAsync       (Path, CancellationToken);

        }

        #endregion

    }

}
