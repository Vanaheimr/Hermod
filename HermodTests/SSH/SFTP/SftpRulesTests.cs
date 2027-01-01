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

using System.Buffers;
using System.Buffers.Binary;
using System.IO.Pipelines;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SSH.SFTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Tests
{

    /// <summary>
    /// The SFTP server and client against packets the test writes itself: handles that are somebody
    /// else's, lengths nobody has, and answers that are none.
    /// </summary>
    [TestFixture]
    [Category("Unit")]
    public class SftpRulesTests
    {

        #region (private) helpers

        /// <summary>
        /// One end of a channel in memory.
        /// </summary>
        private sealed class MemoryDuplex(PipeReader In, PipeWriter Out) : ISftpDuplex
        {

            public static (MemoryDuplex One, MemoryDuplex Other) Pair()
            {
                var a = new Pipe(new PipeOptions(pauseWriterThreshold: 0));
                var b = new Pipe(new PipeOptions(pauseWriterThreshold: 0));
                return (new MemoryDuplex(a.Reader, b.Writer), new MemoryDuplex(b.Reader, a.Writer));
            }

            public async ValueTask<Byte[]?> TryReadExactAsync(Int32 Count, CancellationToken CancellationToken = default)
            {
                var result  = await In.ReadAtLeastAsync(Count, CancellationToken);
                if (result.Buffer.Length < Count)
                    return null;
                var bytes   = result.Buffer.Slice(0, Count).ToArray();
                In.AdvanceTo(result.Buffer.GetPosition(Count));
                return bytes;
            }

            public async ValueTask<Byte[]> ReadExactAsync(Int32 Count, CancellationToken CancellationToken = default)
                => await TryReadExactAsync(Count, CancellationToken) ?? throw new SshChannelClosedException();

            public async ValueTask SendAsync(ReadOnlyMemory<Byte> Data, CancellationToken CancellationToken = default)
                => await Out.WriteAsync(Data, CancellationToken);

            public async ValueTask CloseAsync(CancellationToken CancellationToken = default)
                => await Out.CompleteAsync();

        }

        private delegate void Body(ref SshPacketWriter Writer);

        private static Byte[] Packet(SftpPacketType Type, UInt32 Id, Body Body)
        {
            var abw = new ArrayBufferWriter<Byte>();
            var w   = new SshPacketWriter(abw);
            w.WriteByte((Byte) Type);
            w.WriteUInt32(Id);
            Body(ref w);
            return abw.WrittenSpan.ToArray();
        }

        /// <summary>
        /// A client that writes its packets by hand.
        /// </summary>
        private sealed class Session : IAsyncDisposable
        {

            private readonly MemoryDuplex       channel;
            private readonly Task               serving;
            private readonly CancellationToken  cancellationToken;
            private          UInt32             id;

            private Session(ISftpFileSystem FileSystem, SftpLimits? Limits, CancellationToken CancellationToken)
            {
                var (one, other)        = MemoryDuplex.Pair();
                channel                 = one;
                cancellationToken       = CancellationToken;
                serving                 = SftpServer.ServeAsync(other, FileSystem, Limits: Limits, CancellationToken: CancellationToken).AsTask();
            }

            public static async Task<Session> OpenAsync(ISftpFileSystem    FileSystem,
                                                        SftpLimits?        Limits            = null,
                                                        CancellationToken  CancellationToken = default)
            {
                var session = new Session(FileSystem, Limits, CancellationToken);
                await SftpServer.SendAsync(session.channel, new Byte[] { (Byte) SftpPacketType.Init, 0, 0, 0, 3 }, CancellationToken);
                await SftpServer.ReadPacketAsync(session.channel, CancellationToken);
                return session;
            }

            public async Task<Byte[]> AskAsync(SftpPacketType Type, Body Body)
            {
                await SftpServer.SendAsync(channel, Packet(Type, ++id, Body), cancellationToken);
                return (await SftpServer.ReadPacketAsync(channel, cancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(5), cancellationToken))!;
            }

            public async Task<(SftpStatusCode? Status, String Message)> StatusAsync(SftpPacketType Type, Body Body)
                => Read(await AskAsync(Type, Body));

            public static (SftpStatusCode? Status, String Message) Read(Byte[] Answer)
            {
                var reader = new SshPacketReader(Answer);
                if ((SftpPacketType) reader.ReadByte() != SftpPacketType.Status)
                    return (null, "");
                reader.ReadUInt32();
                return ((SftpStatusCode) reader.ReadUInt32(), reader.ReadString());
            }

            public async Task<String> HandleAsync(String Path, SftpOpenFlags Flags)
            {
                var answer = await AskAsync(SftpPacketType.Open, (ref SshPacketWriter w) => { w.WriteString(Path); w.WriteUInt32((UInt32) Flags); w.WriteUInt32(0); });
                var reader = new SshPacketReader(answer);
                Assert.That((SftpPacketType) reader.ReadByte(), Is.EqualTo(SftpPacketType.Handle), Read(answer).Message);
                reader.ReadUInt32();
                return reader.ReadString();
            }

            public Task<(SftpStatusCode? Status, String Message)> WriteAsync(String Handle, Int64 Offset, String Text)
                => StatusAsync(SftpPacketType.Write, (ref SshPacketWriter w) => { w.WriteString(Handle); w.WriteUInt64((UInt64) Offset); w.WriteBinaryString(Encoding.UTF8.GetBytes(Text)); });

            public async ValueTask DisposeAsync()
            {
                await channel.CloseAsync();
                await serving.WaitAsync(TimeSpan.FromSeconds(5));
            }

        }

        private String sandbox = "";

        [SetUp]
        public void CreateSandbox()
            => Directory.CreateDirectory(sandbox = Path.Combine(Path.GetTempPath(), "hermod-sftp-rules-" + Guid.NewGuid().ToString("N")));

        [TearDown]
        public void RemoveSandbox()
        {
            if (Directory.Exists(sandbox))
                Directory.Delete(sandbox, recursive: true);
        }

        private String OnDisk(String Name) => Path.Combine(sandbox, Name);

        #endregion


        #region AnotherSessionsHandle_IsNone

        /// <summary>
        /// A server has one file system for everybody, and that numbers its handles: h1, h2, h3. A client
        /// that counted could read, write and close what somebody else had open.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task AnotherSessionsHandle_IsNone(CancellationToken CancellationToken)
        {

            File.WriteAllText(OnDisk("secret"), "for somebody else");

            using var       files    = new LocalSftpFileSystem(sandbox);
            await using var theirs   = await Session.OpenAsync(files, CancellationToken: CancellationToken);
            await using var ours     = await Session.OpenAsync(files, CancellationToken: CancellationToken);

            var handle   = await theirs.HandleAsync("/secret", SftpOpenFlags.Read | SftpOpenFlags.Write);

            var read     = await ours.StatusAsync(SftpPacketType.Read,     (ref SshPacketWriter w) => { w.WriteString(handle); w.WriteUInt64(0); w.WriteUInt32(100); });
            var written  = await ours.WriteAsync(handle, 0, "XXX");
            var flushed  = await ours.StatusAsync(SftpPacketType.Extended, (ref SshPacketWriter w) => { w.WriteString("fsync@openssh.com"); w.WriteString(handle); });
            var closed   = await ours.StatusAsync(SftpPacketType.Close,    (ref SshPacketWriter w) => w.WriteString(handle));

            Assert.Multiple(() => {
                Assert.That(read.   Status, Is.EqualTo(SftpStatusCode.Failure));
                Assert.That(written.Status, Is.EqualTo(SftpStatusCode.Failure));
                Assert.That(flushed.Status, Is.EqualTo(SftpStatusCode.Failure));
                Assert.That(closed. Status, Is.EqualTo(SftpStatusCode.Failure));
                Assert.That(files.OpenHandleCount, Is.EqualTo(1), "theirs is still open");
            });

            Assert.That((await theirs.WriteAsync(handle, 0, "For")).Status, Is.EqualTo(SftpStatusCode.Ok));

        }

        /// <summary>
        /// The same of a directory being listed.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task AnotherSessionsListing_IsNone(CancellationToken CancellationToken)
        {

            using var       files    = new LocalSftpFileSystem(sandbox);
            await using var theirs   = await Session.OpenAsync(files, CancellationToken: CancellationToken);
            await using var ours     = await Session.OpenAsync(files, CancellationToken: CancellationToken);

            var reader   = new SshPacketReader(await theirs.AskAsync(SftpPacketType.OpenDir, (ref SshPacketWriter w) => w.WriteString("/")));
            reader.ReadByte(); reader.ReadUInt32();
            var handle   = reader.ReadString();

            Assert.That((await ours.  StatusAsync(SftpPacketType.ReadDir, (ref SshPacketWriter w) => w.WriteString(handle))).Status, Is.EqualTo(SftpStatusCode.Failure));
            Assert.That((await theirs.StatusAsync(SftpPacketType.ReadDir, (ref SshPacketWriter w) => w.WriteString(handle))).Status, Is.Null);

        }

        #endregion

        #region ALengthNobodyHas_IsNotReserved

        /// <summary>
        /// The length of a read is the client's to say, and was the size of the buffer: 2 GiB for a file of
        /// five bytes, as often as it was asked for.
        /// </summary>
        [TestCase(0x7FFF_FFC7u)]
        [TestCase(0xFFFF_FFFFu)]
        [TestCase(0x1000_0000u)]
        [CancelAfter(20000)]
        public async Task ALengthNobodyHas_IsNotReserved(UInt32 Length, CancellationToken CancellationToken)
        {

            File.WriteAllText(OnDisk("small"), "small");

            using var       files    = new LocalSftpFileSystem(sandbox);
            await using var session  = await Session.OpenAsync(files, CancellationToken: CancellationToken);
            var             handle   = await session.HandleAsync("/small", SftpOpenFlags.Read);

            var before   = GC.GetTotalAllocatedBytes();
            var answer   = await session.AskAsync(SftpPacketType.Read, (ref SshPacketWriter w) => { w.WriteString(handle); w.WriteUInt64(0); w.WriteUInt32(Length); });
            var reserved = GC.GetTotalAllocatedBytes() - before;

            Assert.Multiple(() => {
                Assert.That((SftpPacketType) answer[0],     Is.EqualTo(SftpPacketType.Data), Session.Read(answer).Message);
                Assert.That(Encoding.UTF8.GetString(answer.AsSpan(9)), Is.EqualTo("small"));
                Assert.That(reserved,                       Is.LessThan(50_000_000));
            });

        }

        #endregion

        #region WhatIsAppended_GoesToTheEnd

        /// <summary>
        /// SSH_FXF_APPEND: every write goes to the end of the file, whatever offset it gives. It went to the
        /// offset - and a client that leaves that at zero, as it may, overwrote the beginning.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task WhatIsAppended_GoesToTheEnd([Values] Boolean InMemory, CancellationToken CancellationToken)
        {

            var             memory   = new InMemorySftpFileSystem();
            using var       local    = new LocalSftpFileSystem(sandbox);

            memory.AddFile("/log", "one\n"u8.ToArray());
            File.WriteAllText(OnDisk("log"), "one\n");

            ISftpFileSystem files    = InMemory ? memory : local;
            await using var session  = await Session.OpenAsync(files, CancellationToken: CancellationToken);
            var             handle   = await session.HandleAsync("/log", SftpOpenFlags.Write | SftpOpenFlags.Append);

            await session.WriteAsync(handle, 0, "two\n");
            await session.WriteAsync(handle, 0, "three\n");

            var reading  = await files.OpenAsync("/log", SftpOpenFlags.Read, CancellationToken);

            Assert.That(Encoding.UTF8.GetString(await files.ReadAsync(reading, 0, 100, CancellationToken)), Is.EqualTo("one\ntwo\nthree\n"));

            await files.CloseAsync(reading, CancellationToken);

        }

        /// <summary>
        /// Without SSH_FXF_CREAT nothing is created, to append to it or otherwise.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task ToAppendToNothing_CreatesNothing(CancellationToken CancellationToken)
        {

            using var       files    = new LocalSftpFileSystem(sandbox);
            await using var session  = await Session.OpenAsync(files, CancellationToken: CancellationToken);

            var opened   = await session.StatusAsync(SftpPacketType.Open, (ref SshPacketWriter w) => { w.WriteString("/new"); w.WriteUInt32((UInt32) (SftpOpenFlags.Write | SftpOpenFlags.Append)); w.WriteUInt32(0); });

            Assert.Multiple(() => {
                Assert.That(opened.Status,             Is.EqualTo(SftpStatusCode.NoSuchFile));
                Assert.That(File.Exists(OnDisk("new")), Is.False);
            });

        }

        #endregion

        #region TheRoot_Stays

        /// <summary>
        /// An empty root could be removed by who is jailed in it, and with it went the service.
        /// </summary>
        [TestCase("/")]
        [TestCase("/sub/..")]
        [TestCase(".")]
        [CancelAfter(20000)]
        public async Task TheRoot_Stays(String Name, CancellationToken CancellationToken)
        {

            using var       files    = new LocalSftpFileSystem(sandbox);
            await using var session  = await Session.OpenAsync(files, CancellationToken: CancellationToken);

            var removed  = await session.StatusAsync(SftpPacketType.RmDir, (ref SshPacketWriter w) => w.WriteString(Name));

            Assert.Multiple(() => {
                Assert.That(removed.Status,             Is.Not.EqualTo(SftpStatusCode.Ok));
                Assert.That(Directory.Exists(sandbox),  Is.True);
            });

        }

        #endregion

        #region WhereTheFilesAre_IsNotSaid

        /// <summary>
        /// Where the root lies on the server is nobody's business, and what the operating system says of a
        /// failure names it.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task WhereTheFilesAre_IsNotSaid(CancellationToken CancellationToken)
        {

            File.WriteAllText(OnDisk("file"), "");
            Directory.CreateDirectory(OnDisk("full"));
            File.WriteAllText(Path.Combine(sandbox, "full", "inside"), "");

            using var       files    = new LocalSftpFileSystem(sandbox);
            await using var session  = await Session.OpenAsync(files, CancellationToken: CancellationToken);

            var said     = new List<(SftpStatusCode? Status, String Message)> {
                               await session.StatusAsync(SftpPacketType.MkDir,  (ref SshPacketWriter w) => { w.WriteString("/file"); w.WriteUInt32(0); }),
                               await session.StatusAsync(SftpPacketType.RmDir,  (ref SshPacketWriter w) => w.WriteString("/full")),
                               await session.StatusAsync(SftpPacketType.Rename, (ref SshPacketWriter w) => { w.WriteString("/file"); w.WriteString("/full/inside"); }),
                               await session.StatusAsync(SftpPacketType.Open,   (ref SshPacketWriter w) => { w.WriteString("/file"); w.WriteUInt32((UInt32) (SftpOpenFlags.Write | SftpOpenFlags.Create | SftpOpenFlags.Exclusive)); w.WriteUInt32(0); })
                           };

            Assert.Multiple(() => {
                foreach (var (status, message) in said)
                {
                    Assert.That(status,   Is.Not.Null.And.Not.EqualTo(SftpStatusCode.Ok));
                    Assert.That(message,  Is.Not.Empty);
                    Assert.That(message,  Does.Not.Contain(sandbox).IgnoreCase);
                }
            });

        }

        #endregion

        #region ADirectoryThatIsThere_IsNotMadeAgain

        /// <summary>
        /// To make a directory is how clients take a lock: of two one gets it. Both did. And the directories
        /// above it are not made along the way.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task ADirectoryThatIsThere_IsNotMadeAgain(CancellationToken CancellationToken)
        {

            using var       files    = new LocalSftpFileSystem(sandbox);
            await using var session  = await Session.OpenAsync(files, CancellationToken: CancellationToken);

            Task<(SftpStatusCode? Status, String Message)> Make(String Path)
                => session.StatusAsync(SftpPacketType.MkDir, (ref SshPacketWriter w) => { w.WriteString(Path); w.WriteUInt32(0); });

            var first    = await Make("/lock");
            var second   = await Make("/lock");
            var deep     = await Make("/none/such");

            Assert.Multiple(() => {
                Assert.That(first. Status, Is.EqualTo(SftpStatusCode.Ok));
                Assert.That(second.Status, Is.EqualTo(SftpStatusCode.Failure));
                Assert.That(deep.  Status, Is.EqualTo(SftpStatusCode.NoSuchFile));
                Assert.That(Directory.Exists(OnDisk("none")), Is.False);
            });

        }

        #endregion

        #region AFileThatWasThere_SurvivesTheQuota

        /// <summary>
        /// A write beyond the quota takes back what was uploaded. A file that had been there before, and was
        /// opened to change something in it, went as well.
        /// </summary>
        [TestCase(SftpOpenFlags.Write,                         false)]
        [TestCase(SftpOpenFlags.Write | SftpOpenFlags.Create,  false)]
        [TestCase(SftpOpenFlags.Write | SftpOpenFlags.Create,  true)]
        [CancelAfter(20000)]
        public async Task AFileThatWasThere_SurvivesTheQuota(SftpOpenFlags Flags, Boolean IsNew, CancellationToken CancellationToken)
        {

            if (!IsNew)
                File.WriteAllText(OnDisk("data"), "precious");

            using var       files    = new LocalSftpFileSystem(sandbox);
            await using var session  = await Session.OpenAsync(files, new SftpLimits { MaxFileSize = 20 }, CancellationToken);
            var             handle   = await session.HandleAsync("/data", Flags);

            var written  = await session.WriteAsync(handle, 10, "more than twenty bytes");

            Assert.Multiple(() => {
                Assert.That(written.Status,              Is.EqualTo(SftpStatusCode.Failure));
                Assert.That(File.Exists(OnDisk("data")), Is.EqualTo(!IsNew));
            });

            if (!IsNew)
                Assert.That(File.ReadAllText(OnDisk("data")), Is.EqualTo("precious"));

        }

        /// <summary>
        /// Nor does writing to a file that is there count as having made one.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task AFileThatWasThere_IsNoNewOne(CancellationToken CancellationToken)
        {

            File.WriteAllText(OnDisk("data"), "precious");

            using var       files    = new LocalSftpFileSystem(sandbox);
            await using var session  = await Session.OpenAsync(files, new SftpLimits { MaxFileCount = 1 }, CancellationToken);

            for (var i = 0; i < 3; i++)
                await session.HandleAsync("/data", SftpOpenFlags.Write | SftpOpenFlags.Create);

            await session.HandleAsync("/new", SftpOpenFlags.Write | SftpOpenFlags.Create);

        }

        #endregion

        #region TheSizeThatIsSet_IsWithinTheQuota

        /// <summary>
        /// A file is made larger by writing to it, and by saying so (truncate -s). The second was not asked
        /// whether it may.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task TheSizeThatIsSet_IsWithinTheQuota([Values] Boolean ByHandle, CancellationToken CancellationToken)
        {

            File.WriteAllText(OnDisk("data"), "precious");

            using var       files    = new LocalSftpFileSystem(sandbox);
            await using var session  = await Session.OpenAsync(files, new SftpLimits { MaxFileSize = 20 }, CancellationToken);
            var             name     = ByHandle ? await session.HandleAsync("/data", SftpOpenFlags.Write) : "/data";

            Task<(SftpStatusCode? Status, String Message)> Set(Int64 Size)
                => session.StatusAsync(ByHandle ? SftpPacketType.FSetStat : SftpPacketType.SetStat,
                                       (ref SshPacketWriter w) => { w.WriteString(name); w.WriteUInt32(1); w.WriteUInt64((UInt64) Size); });

            var beyond   = await Set(1_000_000);
            Assert.That(new FileInfo(OnDisk("data")).Length, Is.EqualTo(8));

            var within   = await Set(20);

            Assert.Multiple(() => {
                Assert.That(beyond.Status, Is.EqualTo(SftpStatusCode.Failure));
                Assert.That(within.Status, Is.EqualTo(SftpStatusCode.Ok));
            });

        }

        #endregion


        #region (private) AClientOf(Answer)

        /// <summary>
        /// Our client, and a server that answers each of its requests as it is told.
        /// </summary>
        private static async Task<SFTPClient> AClientOf(Func<SftpPacketType, UInt32, Byte[]>  Answer,
                                                        CancellationToken                     CancellationToken = default)
        {

            var (client, server) = MemoryDuplex.Pair();

            _ = Task.Run(async () => {

                    await SftpServer.ReadPacketAsync(server, CancellationToken);
                    await SftpServer.SendAsync(server, new Byte[] { (Byte) SftpPacketType.Version, 0, 0, 0, 3 }, CancellationToken);

                    while (await SftpServer.ReadPacketAsync(server, CancellationToken) is Byte[] request)
                        await SftpServer.SendAsync(server, Answer((SftpPacketType) request[0], BinaryPrimitives.ReadUInt32BigEndian(request.AsSpan(1))), CancellationToken);

                }, CancellationToken);

            return await SFTPClient.OpenAsync(client, CancellationToken);

        }

        private static Byte[] Status(UInt32 Id, SftpStatusCode Code, String Message = "")
            => Packet(SftpPacketType.Status, Id, (ref SshPacketWriter w) => { w.WriteUInt32((UInt32) Code); w.WriteString(Message); w.WriteString(""); });

        private static Byte[] Handle(UInt32 Id)
            => Packet(SftpPacketType.Handle, Id, (ref SshPacketWriter w) => w.WriteString("h"));

        private static Byte[] Size(UInt32 Id, UInt64 Bytes)
            => Packet(SftpPacketType.Attrs, Id, (ref SshPacketWriter w) => { w.WriteUInt32(1); w.WriteUInt64(Bytes); });

        private static Byte[] Data(UInt32 Id, String Text)
            => Packet(SftpPacketType.Data, Id, (ref SshPacketWriter w) => w.WriteString(Text));

        private static Byte[] Names(UInt32 Id, params String[] Names)
            => Packet(SftpPacketType.Name, Id, (ref SshPacketWriter w) => {
                   w.WriteUInt32((UInt32) Names.Length);
                   foreach (var name in Names) { w.WriteString(name); w.WriteString(name); w.WriteUInt32(0); }
               });

        #endregion

        #region AListingCutShort_IsNoListing

        /// <summary>
        /// Any status ended a listing as if it were complete: of a directory that could not be read on, the
        /// caller had the part before, and no word of the rest.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task AListingCutShort_IsNoListing(CancellationToken CancellationToken)
        {

            var reads            = 0;

            await using var sftp = await AClientOf((type, id) => type switch {
                                       SftpPacketType.OpenDir  => Handle(id),
                                       SftpPacketType.ReadDir  => reads++ == 0 ? Names(id, "one") : Status(id, SftpStatusCode.PermissionDenied, "no more of it"),
                                       _                       => Status(id, SftpStatusCode.Ok)
                                   }, CancellationToken);

            Assert.That(async () => await sftp.ListDirectoryAsync("/", CancellationToken),
                        Throws.InstanceOf<SftpException>().With.Message.Contains("no more of it"));

        }

        #endregion

        #region ANameThatIsAPath_IsNotListed

        /// <summary>
        /// A name in a directory is a name. Who copies a directory puts it together with their own, and a
        /// server that says "../../.ssh/authorized_keys" has them write there.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task ANameThatIsAPath_IsNotListed(CancellationToken CancellationToken)
        {

            var reads            = 0;

            await using var sftp = await AClientOf((type, id) => type switch {
                                       SftpPacketType.OpenDir  => Handle(id),
                                       SftpPacketType.ReadDir  => reads++ == 0 ? Names(id, ".", "..", "one", "../../.ssh/authorized_keys", "/etc/passwd", "") : Status(id, SftpStatusCode.Eof),
                                       _                       => Status(id, SftpStatusCode.Ok)
                                   }, CancellationToken);

            Assert.That((await sftp.ListDirectoryAsync("/", CancellationToken)).Select(entry => entry.Name), Is.EqualTo(new[] { "one" }));

        }

        #endregion

        #region AFileThatEndsEarly_IsNotFilledUp

        /// <summary>
        /// A file that is shorter than the server said it is: what was missing came back as zeros.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task AFileThatEndsEarly_IsNotFilledUp(CancellationToken CancellationToken)
        {

            var reads            = 0;

            await using var sftp = await AClientOf((type, id) => type switch {
                                       SftpPacketType.Stat     => Size(id, 10),
                                       SftpPacketType.Open     => Handle(id),
                                       SftpPacketType.Read     => reads++ == 0 ? Data(id, "four") : Status(id, SftpStatusCode.Eof),
                                       _                       => Status(id, SftpStatusCode.Ok)
                                   }, CancellationToken);

            Assert.That(async () => await sftp.DownloadAsync("/file", CancellationToken),
                        Throws.InstanceOf<SftpException>().With.Message.Contains("byte 4"));

        }

        #endregion

        #region MoreThanWasAskedFor_IsRefused

        /// <summary>
        /// A server that answers a read with more than was asked for: it went into the file, and everything
        /// after it to the wrong place.
        /// </summary>
        [Test]
        [CancelAfter(20000)]
        public async Task MoreThanWasAskedFor_IsRefused([Values] Boolean Streamed, CancellationToken CancellationToken)
        {

            await using var sftp = await AClientOf((type, id) => type switch {
                                       SftpPacketType.Stat     => Size(id, 4),
                                       SftpPacketType.Open     => Handle(id),
                                       SftpPacketType.Read     => Data(id, "more than four"),
                                       _                       => Status(id, SftpStatusCode.Ok)
                                   }, CancellationToken);

            Assert.That(async () => {
                            if (Streamed)
                                await sftp.DownloadAsync("/file", new MemoryStream(), CancellationToken: CancellationToken);
                            else
                                await sftp.DownloadAsync("/file", CancellationToken);
                        },
                        Throws.InstanceOf<SshWireException>());

        }

        #endregion

    }

}
