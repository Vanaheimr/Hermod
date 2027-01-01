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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;
using org.GraphDefined.Vanaheimr.Hermod.SSH.SFTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Tests
{

    /// <summary>
    /// What a session does over SFTP is in the audit: what it opens and changes before it is done and how
    /// it ended, what it transferred when a file is closed, and what was refused. The audit knew no more
    /// than that a session had asked for SFTP.
    /// </summary>
    [TestFixture]
    [Category("Security")]
    public class SftpAuditTests
    {

        #region ATransfer_IsRecorded_WithWhatWasTransferred

        /// <summary>
        /// Several packets either way, and still three events a file.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task ATransfer_IsRecorded_WithWhatWasTransferred(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);
            await using var client = await server.ConnectAsync(CancellationToken);
            await using var sftp   = await client.OpenSFTPClient(CancellationToken);

            await sftp.UploadAsync  ("/log.bin", new Byte[100_000], CancellationToken);
            await sftp.DownloadAsync("/log.bin",                    CancellationToken);

            var requested = server.Audit.Events.OfType<SftpRequestedEvent>().ToArray();

            Assert.Multiple(() => {

                Assert.That(server.Sftp, Is.EqualTo(new[] {
                                             "open /log.bin?",
                                             "open /log.bin: Ok",
                                             "close /log.bin: Ok, 0 read, 100000 written",
                                             "open /log.bin?",
                                             "open /log.bin: Ok",
                                             "close /log.bin: Ok, 100000 read, 0 written"
                                         }));

                Assert.That(requested[0].OpenFlags!.Value.HasFlag(SftpOpenFlags.Write | SftpOpenFlags.Create),  Is.True);
                Assert.That(requested[1].OpenFlags,                                                             Is.EqualTo(SftpOpenFlags.Read));
                Assert.That(requested.Select(asked => asked.ConnectionId).Distinct().Single(),                  Is.Not.Null.And.Not.Empty);
                Assert.That(requested.Select(asked => asked.PeerEndpoint),                                      Has.All.Not.Null);

            });

        }

        #endregion

        #region EveryChange_IsRecorded_BeforeAndAfter

        [Test]
        [CancelAfter(20000)]
        public async Task EveryChange_IsRecorded_BeforeAndAfter(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);

            server.Files.AddFile("/a", [ 1, 2, 3 ]);

            await using var client = await server.ConnectAsync(CancellationToken);
            await using var sftp   = await client.OpenSFTPClient(CancellationToken);

            await sftp.MakeDirectoryAsync  ("/dir",              CancellationToken);
            await sftp.RenameAsync         ("/a",    "/dir/b",   CancellationToken);
            await sftp.PosixRenameAsync    ("/dir/b", "/c",      CancellationToken);
            await sftp.ListDirectoryAsync  ("/dir",              CancellationToken);
            await sftp.RemoveDirectoryAsync("/dir",              CancellationToken);
            await sftp.CopyAsync           ("/c",    "/d",         CancellationToken);
            await sftp.RemoveAsync         ("/c",                CancellationToken);

            // What fails is recorded with why. This file system has neither links nor attributes to set.
            await Assert.CatchAsync<SftpException>(async () => await sftp.RemoveAsync            ("/c",                                                  CancellationToken));
            await Assert.CatchAsync<SftpException>(async () => await sftp.CreateSymbolicLinkAsync("/link", "/d",                                         CancellationToken));
            await Assert.CatchAsync<SftpException>(async () => await sftp.SetAttributesAsync     ("/d",    new SftpFileAttributes { Permissions = 511 },  CancellationToken));
            await Assert.CatchAsync<SftpException>(async () => await sftp.LSetAttributesAsync    ("/d",    new SftpFileAttributes { Permissions = 511 },  CancellationToken));

            var handle = await sftp.OpenFileAsync("/d", SftpOpenFlags.Read, CancellationToken);
            await Assert.CatchAsync<SftpException>(async () => await sftp.SetHandleAttributesAsync("no such handle", new SftpFileAttributes { Permissions = 511 }, CancellationToken));
            await Assert.CatchAsync<SftpException>(async () => await sftp.SetHandleAttributesAsync(handle, new SftpFileAttributes { Permissions = 511 }, CancellationToken));
            await sftp.CloseAsync(handle, CancellationToken);

            Assert.Multiple(() => {

                Assert.That(server.Sftp, Is.EqualTo(new[] {
                                             "mkdir /dir?",                   "mkdir /dir: Ok",
                                             "rename /a -> /dir/b?",          "rename /a -> /dir/b: Ok",
                                             "posix-rename /dir/b -> /c?",    "posix-rename /dir/b -> /c: Ok",
                                             "opendir /dir?",                 "opendir /dir: Ok",
                                             "rmdir /dir?",                   "rmdir /dir: Ok",
                                             "open /c?",                      "open /c: Ok",
                                             "open /d?",                      "open /d: Ok",
                                             "copy-data /c -> /d?",           "copy-data /c -> /d: Ok, 3 read, 3 written",
                                             "close /d: Ok, 0 read, 3 written",
                                             "close /c: Ok, 3 read, 0 written",
                                             "remove /c?",                    "remove /c: Ok",
                                             "remove /c?",                    "remove /c: NoSuchFile",
                                             "symlink /link -> /d?",          "symlink /link -> /d: OpUnsupported",
                                             "setstat /d?",                   "setstat /d: OpUnsupported",
                                             "lsetstat /d?",                  "lsetstat /d: OpUnsupported",
                                             "open /d?",                      "open /d: Ok",
                                             "fsetstat /d?",                  "fsetstat /d: OpUnsupported",
                                             "close /d: Ok"
                                         }));

                Assert.That(server.Ended("remove").Last().Reason,                                                                   Does.Contain("/c"));
                Assert.That(server.Audit.Events.OfType<SftpRequestedEvent>().Single(asked => asked.Operation == "setstat").Attributes!.Permissions,  Is.EqualTo(511));

            });

        }

        #endregion

        #region WhatIsNotRecorded_IsNotDone(Operation)

        [TestCase("open")]
        [TestCase("opendir")]
        [TestCase("mkdir")]
        [TestCase("rmdir")]
        [TestCase("remove")]
        [TestCase("rename")]
        [TestCase("posix-rename")]
        [TestCase("copy-data")]
        [CancelAfter(20000)]
        public async Task WhatIsNotRecorded_IsNotDone(String Operation, CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);

            server.Files.AddFile("/a", [ 1, 2, 3 ]);
            await server.Files.MakeDirectoryAsync("/empty", CancellationToken);

            await using var client = await server.ConnectAsync(CancellationToken);
            await using var sftp   = await client.OpenSFTPClient(CancellationToken);

            server.FailOn = auditEvent => auditEvent is SftpRequestedEvent asked && asked.Operation == Operation;

            var error = await Assert.CatchAsync<SftpException>(async () => await AskAsync());

            Assert.Multiple(() => {
                Assert.That(error!.Code,                                      Is.EqualTo(SftpStatusCode.PermissionDenied));
                Assert.That(server.Denied.Single().PolicyType,                Is.EqualTo("sftp"));
                Assert.That(server.Denied.Single().Reason,                    Is.EqualTo("not recorded: IOException: the disk is full"));
                Assert.That(server.Ended(Operation),                          Is.Empty, "what was not done did not end");
            });

            Assert.That(await server.Files.ReadAllAsync("/a", CancellationToken),  Is.EqualTo(new Byte[] { 1, 2, 3 }), "it is still there");
            Assert.That(await server.Files.ExistsAsync ("/empty", CancellationToken),  Is.True);
            Assert.That(await server.Files.ExistsAsync ("/new",   CancellationToken),  Is.False);

            if (Operation == "copy-data")
                Assert.That(await server.Files.ReadAllAsync("/copy", CancellationToken), Is.Empty);

            // The session goes on, and so does the operation once the sink is well again.
            server.FailOn = _ => false;
            await AskAsync();
            Assert.That(server.Ended(Operation).Last().Result, Is.EqualTo("Ok"));

            async Task AskAsync()
            {
                switch (Operation)
                {
                    case "open":          await sftp.UploadAsync         ("/new",   new Byte[] { 1 }, CancellationToken);  break;
                    case "opendir":       await sftp.ListDirectoryAsync  ("/",              CancellationToken);  break;
                    case "mkdir":         await sftp.MakeDirectoryAsync  ("/new",           CancellationToken);  break;
                    case "rmdir":         await sftp.RemoveDirectoryAsync("/empty",         CancellationToken);  break;
                    case "remove":        await sftp.RemoveAsync         ("/a",             CancellationToken);  break;
                    case "rename":        await sftp.RenameAsync         ("/a", "/new",     CancellationToken);  break;
                    case "posix-rename":  await sftp.PosixRenameAsync    ("/a", "/new",     CancellationToken);  break;
                    case "copy-data":     await sftp.CopyAsync           ("/a", "/copy",    CancellationToken);  break;
                }
            }

        }

        #endregion

        #region HowItEnded_IsMerelyReported

        /// <summary>
        /// A sink that takes what is asked for and fails on the rest loses the rest, and nothing else.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task HowItEnded_IsMerelyReported(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);

            server.FailOn = auditEvent => auditEvent is SftpOperationEvent;

            await using var client = await server.ConnectAsync(CancellationToken);
            await using var sftp   = await client.OpenSFTPClient(CancellationToken);

            await sftp.UploadAsync("/a", new Byte[] { 1, 2, 3 }, CancellationToken);
            Assert.That(await sftp.DownloadAsync("/a", CancellationToken), Is.EqualTo(new Byte[] { 1, 2, 3 }));

        }

        #endregion

        #region WhatTheProfileForbids_IsRecorded

        [Test]
        [CancelAfter(20000)]
        public async Task WhatTheProfileForbids_IsRecorded(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken, Profile: SshAccessProfile.SftpUploadOnly);

            server.Files.AddFile("/secret", [ 1, 2, 3 ]);

            await using var client = await server.ConnectAsync(CancellationToken);
            await using var sftp   = await client.OpenSFTPClient(CancellationToken);

            await Assert.CatchAsync<SftpException>(async () => await sftp.DownloadAsync("/secret", CancellationToken));
            await Assert.CatchAsync<SftpException>(async () => await sftp.RemoveAsync  ("/secret", CancellationToken));

            Assert.Multiple(() => {
                Assert.That(server.Denied.Select(denied => $"{denied.PolicyType} {denied.Target}: {denied.Reason}"), Is.EqualTo(new[] {
                                "sftp /secret: open is not permitted by the access profile",
                                "sftp /secret: remove is not permitted by the access profile"
                            }));
                Assert.That(server.Sftp, Is.Empty, "what was refused was not granted");
            });

        }

        #endregion

        #region WritesTheProfileForbids_AreRecordedOnce

        /// <summary>
        /// A profile that lets a file be created and not written to refuses every packet of an upload, and
        /// a client sends dozens before it sees the first answer.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task WritesTheProfileForbids_AreRecordedOnce(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken, Profile: new SshAccessProfile { Sftp = SftpPermissions.Create | SftpPermissions.Stat });
            await using var client = await server.ConnectAsync(CancellationToken);
            await using var sftp   = await client.OpenSFTPClient(CancellationToken);

            await Assert.CatchAsync<SftpException>(async () => await sftp.UploadAsync("/a", new MemoryStream(new Byte[1_000_000]), CancellationToken: CancellationToken));

            await server.UntilAsync(() => server.Ended("close").Any(), CancellationToken);

            Assert.Multiple(() => {
                Assert.That(server.Denied.Single().Target,             Is.EqualTo("/a"));
                Assert.That(server.Denied.Single().Reason,             Is.EqualTo("write is not permitted by the access profile"));
                Assert.That(server.Ended("close").Single().BytesWritten,  Is.Zero);
            });

        }

        #endregion

        #region AnUploadOverItsQuota_IsRecordedOnce_WithWhatBecameOfIt

        [Test]
        [CancelAfter(20000)]
        public async Task AnUploadOverItsQuota_IsRecordedOnce_WithWhatBecameOfIt(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken, Limits: new SftpLimits { MaxFileSize = 50_000 });
            await using var client = await server.ConnectAsync(CancellationToken);
            await using var sftp   = await client.OpenSFTPClient(CancellationToken);

            await Assert.CatchAsync<SftpException>(async () => await sftp.UploadAsync("/big", new MemoryStream(new Byte[1_000_000]), CancellationToken: CancellationToken));

            // The session goes on, and whatever the client sent before it heard of it is answered by now.
            await sftp.UploadAsync("/small", new Byte[10], CancellationToken);

            var closed = server.Ended("close").First();

            Assert.Multiple(() => {
                Assert.That(server.Denied.Single().PolicyType,  Is.EqualTo("sftp-quota"));
                Assert.That(server.Denied.Single().Target,      Is.EqualTo("/big"));
                Assert.That(server.Ended("close").Select(end => $"{end.Path} {end.Result}"), Is.EqualTo(new[] { "/big Failure", "/small Ok" }));
                Assert.That(closed.BytesWritten,                Is.GreaterThan(0).And.LessThanOrEqualTo(50_000));
                Assert.That(closed.Reason,                      Does.Contain("quota").And.EndsWith("The file was removed."));
            });

        }

        #endregion

        #region ACopyOverItsQuota_IsRecorded_WithWhatBecameOfIt

        [Test]
        [CancelAfter(20000)]
        public async Task ACopyOverItsQuota_IsRecorded_WithWhatBecameOfIt(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken, Limits: new SftpLimits { MaxFileSize = 50_000 });

            server.Files.AddFile("/a", new Byte[100_000]);

            await using var client = await server.ConnectAsync(CancellationToken);
            await using var sftp   = await client.OpenSFTPClient(CancellationToken);

            await Assert.CatchAsync<SftpException>(async () => await sftp.CopyAsync("/a", "/b", CancellationToken));

            Assert.Multiple(() => {
                Assert.That(server.Denied.Select(denied => $"{denied.PolicyType} {denied.Target}"), Is.EqualTo(new[] { "sftp-quota /b" }));
                Assert.That(server.Sftp[4..], Is.EqualTo(new[] {
                                                  "copy-data /a -> /b?",
                                                  "close /b: Failure, 0 read, 32768 written",
                                                  "copy-data /a -> /b: Failure, 32768 read, 32768 written",
                                                  "close /a: Ok, 32768 read, 0 written"
                                              }));
            });

            Assert.That(await server.Files.ExistsAsync("/b", CancellationToken), Is.False);

        }

        #endregion

        #region AWriteThatFails_IsRecordedWithTheFilesEnd

        /// <summary>
        /// The first of them, as every one after it fails for the same reason.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task AWriteThatFails_IsRecordedWithTheFilesEnd(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);

            server.Files.FullAt = 100_000;

            await using var client = await server.ConnectAsync(CancellationToken);
            await using var sftp   = await client.OpenSFTPClient(CancellationToken);

            await Assert.CatchAsync<SftpException>(async () => await sftp.UploadAsync("/big", new MemoryStream(new Byte[1_000_000]), CancellationToken: CancellationToken));

            await server.UntilAsync(() => server.Ended("close").Any(), CancellationToken);

            var closed = server.Ended("close").Single();

            Assert.Multiple(() => {
                Assert.That(closed.Result,        Is.EqualTo("Failure"));
                Assert.That(closed.Reason,        Is.EqualTo("no space left, 1"));
                Assert.That(closed.BytesWritten,  Is.GreaterThan(0).And.LessThanOrEqualTo(100_000));
            });

        }

        #endregion

        #region AFileLeftOpen_IsRecorded_BeforeTheConnectionsEnd(OneByOne)

        /// <summary>
        /// However it ends: the session alone, or the whole connection with it - and whether the session's
        /// file system is the server's or its own. The sink takes its time, so that the order is not left
        /// to chance.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task AFileLeftOpen_IsRecorded_BeforeTheConnectionsEnd([Values] Boolean   OneByOne,
                                                                           CancellationToken  CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken, SessionBySession: OneByOne);

            server.SlowOn = auditEvent => auditEvent is SftpOperationEvent { Operation: "close" };

            await using (var client = await server.ConnectAsync(CancellationToken))
            {

                var sftp = await client.OpenSFTPClient(CancellationToken);
                var file = await sftp.OpenFileStreamAsync("/a", SftpOpenFlags.Create | SftpOpenFlags.Write, CancellationToken);

                await file.WriteAsync(new Byte[] { 1, 2, 3 }, CancellationToken);
                await file.FlushAsync(CancellationToken);

            }

            await server.UntilAsync(() => server.Audit.Events.OfType<ConnectionClosedEvent>().Any(), CancellationToken);

            var events = server.Audit.Events.ToList();
            var closed = server.Ended("close").Single();

            Assert.Multiple(() => {
                Assert.That(closed.Result,           Is.EqualTo("Abandoned"));
                Assert.That(closed.BytesWritten,     Is.EqualTo(3));
                Assert.That(closed.Reason,           Is.EqualTo("the session ended with the file open"));
                Assert.That(events.IndexOf(closed),  Is.LessThan(events.FindIndex(auditEvent => auditEvent is ConnectionClosedEvent)));
            });

        }

        #endregion

        #region AFileLeftOpen_IsRecorded_BeforeTheConnectionsEnd_ThoughTheSessionHasNotPausedYet(OneByOne)

        /// <summary>
        /// A client need not wait for an answer before it goes on: here the first packets of the session are
        /// there before the session is, so that it opens the file without having waited for anything. The
        /// connection ends while the file system is still at it - and waits for a session it has not seen
        /// pause as for any other.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task AFileLeftOpen_IsRecorded_BeforeTheConnectionsEnd_ThoughTheSessionHasNotPausedYet([Values] Boolean   OneByOne,
                                                                                                            CancellationToken  CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken, SessionBySession: OneByOne);

            var opening = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            // Busy until the connection has ended without this session, or has had the time to.
            server.Files.Opening = () => {
                opening.TrySetResult();
                SpinWait.SpinUntil(() => server.Audit.Events.OfType<DisconnectedEvent>().    Any(), TimeSpan.FromSeconds(10));
                SpinWait.SpinUntil(() => server.Audit.Events.OfType<ConnectionClosedEvent>().Any(), TimeSpan.FromMilliseconds(200));
            };

            await using (var client = await server.ConnectAsync(CancellationToken))
            {

                var channel = await client.Multiplexer.OpenChannelAsync("session", CancellationToken: CancellationToken);

                // SSH_FXP_INIT, version 3 - and SSH_FXP_OPEN, id 7, of "/a", to create and write it.
                await channel.SendDataAsync(new Byte[] { 0, 0, 0,  5,  1,  0, 0, 0, 3 }, CancellationToken);
                await channel.SendDataAsync(new Byte[] { 0, 0, 0, 19,  3,  0, 0, 0, 7,  0, 0, 0, 2, 47, 97,  0, 0, 0, 10,  0, 0, 0, 0 }, CancellationToken);

                Assert.That(await channel.SendRequestAsync("subsystem", true, SshSessionChannel.EncodeString("sftp"), CancellationToken), Is.True);

                await opening.Task.WaitAsync(CancellationToken);

            }

            await server.UntilAsync(() => server.Audit.Events.OfType<ConnectionClosedEvent>().Any(), CancellationToken);

            Assert.That(server.Audit.Events.Select(auditEvent => auditEvent switch {
                                                       SftpOperationEvent ended  => $"{ended.Operation} {ended.Path}: {ended.Result}",
                                                       ConnectionClosedEvent     => "the connection",
                                                       _                         => null
                                                   }).OfType<String>(),
                        Is.EqualTo(new[] { "open /a: Ok", "close /a: Abandoned", "the connection" }));

        }

        #endregion

        #region OnlyARefusedLook_IsRecorded

        /// <summary>
        /// Attributes and canonical paths are looked at all the time, and say little; a path that leads out
        /// of the root is another matter.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task OnlyARefusedLook_IsRecorded(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);

            server.Files.AddFile("/a", [ 1, 2, 3 ]);
            server.Files.Forbidden = "/outside";

            await using var client = await server.ConnectAsync(CancellationToken);
            await using var sftp   = await client.OpenSFTPClient(CancellationToken);

            await sftp.StatAsync    ("/a", CancellationToken);
            await sftp.RealPathAsync(".",  CancellationToken);

            await Assert.CatchAsync<SftpException>(async () => await sftp.StatAsync("/nowhere", CancellationToken));
            Assert.That(server.Sftp, Is.Empty);

            await Assert.CatchAsync<SftpException>(async () => await sftp.StatAsync("/outside", CancellationToken));
            Assert.That(server.Sftp, Is.EqualTo(new[] { "stat /outside: PermissionDenied" }));

        }

        #endregion

        #region ATooLongPath_IsRefused_AndNotRepeated

        [Test]
        [CancelAfter(20000)]
        public async Task ATooLongPath_IsRefused_AndNotRepeated(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);
            await using var client = await server.ConnectAsync(CancellationToken);
            await using var sftp   = await client.OpenSFTPClient(CancellationToken);

            var longest = "/" + new String('a', SftpServer.MaxPathLength - 1);

            await sftp.MakeDirectoryAsync(longest, CancellationToken);

            await Assert.CatchAsync<SftpException>(async () => await sftp.MakeDirectoryAsync(longest + "a",       CancellationToken));
            await Assert.CatchAsync<SftpException>(async () => await sftp.RenameAsync       (longest, longest + "a", CancellationToken));

            Assert.Multiple(() => {
                Assert.That(server.Ended("mkdir").Single().Path,                               Is.EqualTo(longest));
                Assert.That(server.Ended("rename"),                                            Is.Empty);
                Assert.That(server.Audit.Events.OfType<LimitExceededEvent>().Select(e => e.Detail),  Is.EqualTo(new[] {
                                "mkdir: a path of 4097 characters, more than 4096",
                                "rename: a path of 4097 characters, more than 4096"
                            }));
            });

        }

        #endregion

        #region AClientThatDoesNotSpeakSftp_IsRecorded

        [Test]
        [CancelAfter(20000)]
        public async Task AClientThatDoesNotSpeakSftp_IsRecorded(CancellationToken CancellationToken)
        {

            await using var server = await StartAsync(CancellationToken);
            await using var client = await server.ConnectAsync(CancellationToken);

            var channel = await client.Multiplexer.OpenChannelAsync("session", CancellationToken: CancellationToken);

            Assert.That(await channel.SendRequestAsync("subsystem", true, SshSessionChannel.EncodeString("sftp"), CancellationToken), Is.True);

            await channel.AsStream().WriteAsync("GET / HTTP/1.1"u8.ToArray(), CancellationToken);
            await channel.Closed.WaitAsync(TimeSpan.FromSeconds(10), CancellationToken);

            var ended = server.Ended("session").Single();

            Assert.Multiple(() => {
                Assert.That(ended.Result,  Is.EqualTo("BadMessage"));
                Assert.That(ended.Reason,  Does.StartWith("An SFTP packet of "));
            });

        }

        #endregion


        #region (private) helpers

        /// <summary>
        /// A file system in memory that forbids a path and is full at some size.
        /// </summary>
        private sealed class TestFileSystem : ISftpFileSystem
        {

            private readonly InMemorySftpFileSystem inner = new ();
            private          Int32                  refusedWrites;

            public String?  Forbidden  { get; set; }
            public Int64    FullAt     { get; set; } = Int64.MaxValue;
            public Action?  Opening    { get; set; }

            public void AddFile(String Path, Byte[] Content)
                => inner.AddFile(Path, Content);

            public async Task<Byte[]> ReadAllAsync(String Path, CancellationToken CancellationToken)
                => await inner.ReadAsync(await inner.OpenAsync(Path, SftpOpenFlags.Read, CancellationToken), 0, 1_000_000, CancellationToken);

            public async Task<Boolean> ExistsAsync(String Path, CancellationToken CancellationToken)
            {
                try
                {
                    await inner.StatAsync(Path, CancellationToken);
                    return true;
                }
                catch (SftpException)
                {
                    return false;
                }
            }

            public ValueTask WriteAsync(String Handle, Int64 Offset, ReadOnlyMemory<Byte> Data, CancellationToken CancellationToken = default)
                => Offset + Data.Length <= FullAt
                       ? inner.WriteAsync(Handle, Offset, Data, CancellationToken)
                       : throw new SftpException(SftpStatusCode.Failure, $"no space left, {++refusedWrites}");

            public ValueTask<SftpFileAttributes> StatAsync(String Path, CancellationToken CancellationToken = default)
                => Path != Forbidden
                       ? inner.StatAsync(Path, CancellationToken)
                       : throw new SftpException(SftpStatusCode.PermissionDenied, "Path escapes the root jail.");

            public ValueTask<String> OpenAsync(String Path, SftpOpenFlags Flags, CancellationToken CancellationToken = default)
            {
                Opening?.Invoke();
                return inner.OpenAsync(Path, Flags, CancellationToken);
            }

            public ValueTask<Byte[]> ReadAsync(String Handle, Int64 Offset, Int32 Length, CancellationToken CancellationToken = default)
                => inner.ReadAsync(Handle, Offset, Length, CancellationToken);

            public ValueTask<Int64?> LengthAsync(String Handle, CancellationToken CancellationToken = default)
                => inner.LengthAsync(Handle, CancellationToken);

            public ValueTask CloseAsync(String Handle, CancellationToken CancellationToken = default)
                => inner.CloseAsync(Handle, CancellationToken);

            public ValueTask<String> OpenDirectoryAsync(String Path, CancellationToken CancellationToken = default)
                => inner.OpenDirectoryAsync(Path, CancellationToken);

            public ValueTask<IReadOnlyList<SftpDirectoryEntry>> ReadDirectoryAsync(String Handle, CancellationToken CancellationToken = default)
                => inner.ReadDirectoryAsync(Handle, CancellationToken);

            public ValueTask MakeDirectoryAsync(String Path, CancellationToken CancellationToken = default)
                => inner.MakeDirectoryAsync(Path, CancellationToken);

            public ValueTask RemoveAsync(String Path, CancellationToken CancellationToken = default)
                => inner.RemoveAsync(Path, CancellationToken);

            public ValueTask RemoveDirectoryAsync(String Path, CancellationToken CancellationToken = default)
                => inner.RemoveDirectoryAsync(Path, CancellationToken);

            public ValueTask RenameAsync(String OldPath, String NewPath, CancellationToken CancellationToken = default)
                => inner.RenameAsync(OldPath, NewPath, CancellationToken);

            public ValueTask<String> RealPathAsync(String Path, CancellationToken CancellationToken = default)
                => inner.RealPathAsync(Path, CancellationToken);

        }


        /// <summary>
        /// A server that serves SFTP, and whose audit sink fails, or takes its time, on demand.
        /// </summary>
        private sealed class TestServer : IAsyncDisposable
        {

            private readonly ISshHostKey userKey = SshHostKey.GenerateEd25519();

            public TestServer(SshAccessProfile? Profile, SftpLimits? Limits, Boolean SessionBySession)
            {

                Server = new SshServer(new SshServerOptions {
                             HostKeys        = [ SshHostKey.GenerateEd25519() ],
                             Authenticator   = SshUserAuthenticator.ForAuthorizedKeys(userKey.PublicKeyBlob),
                             SftpFileSystem  = Files,
                             SftpProfile     = Profile,
                             SftpLimits      = Limits,
                             SftpSessions    = SessionBySession
                                                   ? (session, ct) => ValueTask.FromResult<SftpSessionOptions?>(new SftpSessionOptions(Files) { Profile = Profile, Limits = Limits })
                                                   : null,
                             AuditSink       = new DelegateAuditSink(async (auditEvent, ct) => {

                                                   if (FailOn(auditEvent))
                                                       throw new IOException("the disk is full");

                                                   if (SlowOn(auditEvent))
                                                       await Task.Delay(100, ct);

                                                   await Audit.WriteAsync(auditEvent, ct);

                                               })
                         });

            }

            public SshServer                     Server  { get; }
            public TestFileSystem                Files   { get; } = new ();
            public CollectingAuditSink           Audit   { get; } = new ();
            public Func<SshAuditEvent, Boolean>  FailOn  { get; set; } = _ => false;
            public Func<SshAuditEvent, Boolean>  SlowOn  { get; set; } = _ => false;

            public PolicyDeniedEvent[] Denied
                => [ .. Audit.Events.OfType<PolicyDeniedEvent>() ];

            public SftpOperationEvent[] Ended(String Operation)
                => [ .. Audit.Events.OfType<SftpOperationEvent>().Where(ended => ended.Operation == Operation) ];

            /// <summary>
            /// What was asked for over SFTP - with a question mark - and how it ended, in order.
            /// </summary>
            public String[] Sftp
                => [ .. Audit.Events.Select(auditEvent => auditEvent switch {
                            SftpRequestedEvent asked  => $"{asked.Operation} {asked.Path}{To(asked.TargetPath)}?",
                            SftpOperationEvent ended  => $"{ended.Operation} {ended.Path}{To(ended.TargetPath)}: {ended.Result}{Bytes(ended)}",
                            _                         => null
                        }).OfType<String>() ];

            private static String To(String? TargetPath)
                => TargetPath is null ? "" : $" -> {TargetPath}";

            private static String Bytes(SftpOperationEvent Ended)
                => Ended.BytesRead + Ended.BytesWritten == 0 ? "" : $", {Ended.BytesRead} read, {Ended.BytesWritten} written";

            public async Task UntilAsync(Func<Boolean> Happened, CancellationToken CancellationToken)
            {
                while (!Happened())
                    await Task.Delay(10, CancellationToken);
            }

            public ValueTask<SSHClient> ConnectAsync(CancellationToken CancellationToken)
                => SSHClient.Connect("127.0.0.1", Server.LocalEndPoint.Port, new SSHClientOptions {
                       Username       = User_Id.Parse("achim"),
                       VerifyHostKey  = SshHostKeyVerification.AcceptAnyUnsafe,
                       Credentials    = [ userKey ]
                   }, CancellationToken);

            public ValueTask DisposeAsync()
                => Server.DisposeAsync();

        }

        private static async Task<TestServer> StartAsync(CancellationToken  CancellationToken,
                                                         SshAccessProfile?  Profile            = null,
                                                         SftpLimits?        Limits             = null,
                                                         Boolean            SessionBySession   = false)
        {
            var server = new TestServer(Profile, Limits, SessionBySession);
            await server.Server.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto), CancellationToken);
            return server;
        }

        #endregion

    }

}
