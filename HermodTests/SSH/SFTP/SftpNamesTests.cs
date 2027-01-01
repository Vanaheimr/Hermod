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

using System.Buffers.Binary;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SSH.SFTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Tests
{

    /// <summary>
    /// A path is UTF-8, and one that is not is refused. Decoded all the same, every byte that is none became
    /// U+FFFD: "na\xFEme.txt" and "na\xFFme.txt", two files on the disk of the client, were stored as one
    /// under a third name, and the client was told that both had arrived.
    /// </summary>
    [TestFixture]
    public class SftpNamesTests
    {

        #region (private) A scripted channel, and the packets for it

        private sealed class ScriptedChannel(IEnumerable<Byte[]> Incoming) : ISftpDuplex
        {

            private readonly Byte[]  incoming  = [ .. Incoming.SelectMany(bytes => bytes) ];
            private          Int32   position;

            public List<Byte[]>  Sent  { get; } = [];

            public ValueTask<Byte[]?> TryReadExactAsync(Int32 Count, CancellationToken CancellationToken = default)
            {

                if (Count < 0 || incoming.Length - position < Count)
                {
                    position = incoming.Length;
                    return ValueTask.FromResult<Byte[]?>(null);
                }

                var bytes = incoming.AsSpan(position, Count).ToArray();
                position += Count;

                return ValueTask.FromResult<Byte[]?>(bytes);

            }

            public async ValueTask<Byte[]> ReadExactAsync(Int32 Count, CancellationToken CancellationToken = default)
                => await TryReadExactAsync(Count, CancellationToken) ?? throw new SshChannelClosedException();

            public ValueTask SendAsync(ReadOnlyMemory<Byte> Data, CancellationToken CancellationToken = default)
            {
                Sent.Add(Data.ToArray());
                return ValueTask.CompletedTask;
            }

            public ValueTask CloseAsync(CancellationToken CancellationToken = default)
                => ValueTask.CompletedTask;

        }

        // SSH_FXP_INIT (1), version 3.
        private static readonly Byte[] Init = [ 0, 0, 0, 5,  1,  0, 0, 0, 3 ];

        /// <summary>
        /// A request with request id 7: its strings, and then whatever else it has.
        /// </summary>
        private static Byte[] Request(SftpPacketType Type, IEnumerable<Byte[]> Strings, params Byte[] Rest)
        {

            var packet = new List<Byte> { (Byte) Type, 0, 0, 0, 7 };

            foreach (var text in Strings)
            {
                packet.AddRange(UInt32Bytes(text.Length));
                packet.AddRange(text);
            }

            packet.AddRange(Rest);

            return [ .. UInt32Bytes(packet.Count), .. packet ];

        }

        private static Byte[] UInt32Bytes(Int32 Value)
        {
            var bytes = new Byte[4];
            BinaryPrimitives.WriteInt32BigEndian(bytes, Value);
            return bytes;
        }

        /// <summary>
        /// "/na?me.txt" with the given bytes for the question mark.
        /// </summary>
        private static Byte[] Name(params Byte[] Bytes)
            => [ .. "/na"u8, .. Bytes, .. "me.txt"u8 ];

        // SSH_FXP_OPEN to write a new file, without attributes.
        private static Byte[] Create(Byte[] Path)
            => Request(SftpPacketType.Open, [ Path ], 0, 0, 0, (Byte) (SftpOpenFlags.Write | SftpOpenFlags.Create | SftpOpenFlags.Truncate),  0, 0, 0, 0);

        /// <summary>
        /// What the server answers to each of the requests, in one session.
        /// </summary>
        private static async Task<List<(SftpPacketType Type, SftpStatusCode? Status, String Message)>> Answers(ISftpFileSystem FileSystem, params Byte[][] Requests)
        {

            var channel = new ScriptedChannel([ Init, .. Requests ]);

            await SftpServer.ServeAsync(channel, FileSystem);

            return [ .. channel.Sent.Skip(1).Select(packet => {

                            var type = (SftpPacketType) packet[4];

                            return type == SftpPacketType.Status
                                       ? (type,
                                          (SftpStatusCode?) BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(9)),
                                          Encoding.UTF8.GetString(packet.AsSpan(17, BinaryPrimitives.ReadInt32BigEndian(packet.AsSpan(13)))))
                                       : (type, null, "");

                        }) ];

        }

        private static async Task<IEnumerable<String>> Stored(InMemorySftpFileSystem FileSystem)
            => (await FileSystem.ReadDirectoryAsync(await FileSystem.OpenDirectoryAsync("/"))).Select(entry => entry.Name).Where(name => name is not ("." or ".."));

        #endregion


        #region AFileWhoseNameIsNoUTF8_IsNotStored_AndTheSessionGoesOn

        [Test]
        public async Task AFileWhoseNameIsNoUTF8_IsNotStored_AndTheSessionGoesOn()
        {

            var fileSystem  = new InMemorySftpFileSystem();
            var answers     = await Answers(fileSystem,
                                            Create(Name(0xFE)),
                                            Create(Name(0xFF)),
                                            Request(SftpPacketType.Stat, [ Name(0xFE) ]),
                                            Create(Name(0xC3, 0xAF)));

            Assert.That(answers,                   Is.EqualTo(new (SftpPacketType, SftpStatusCode?, String)[] {
                                                       (SftpPacketType.Status, SftpStatusCode.Failure,    "The path is no valid UTF-8."),
                                                       (SftpPacketType.Status, SftpStatusCode.Failure,    "The path is no valid UTF-8."),
                                                       (SftpPacketType.Status, SftpStatusCode.NoSuchFile, "The path is no valid UTF-8."),
                                                       (SftpPacketType.Handle, null,                      "")
                                                   }));
            Assert.That(await Stored(fileSystem),  Is.EqualTo(new[] { "naïme.txt" }));

        }

        #endregion

        #region WhatIsUTF8_IsAName

        /// <summary>
        /// What UTF-8 has no such bytes for, what it forbids, and the very character that used to take
        /// their place, which is one like any other.
        /// </summary>
        [TestCase(new Byte[] { 0xE4 },                    false,  TestName = "{m}(ä of Latin-1)")]
        [TestCase(new Byte[] { 0xC3 },                    false,  TestName = "{m}(half a character)")]
        [TestCase(new Byte[] { 0xC0, 0xAF },              false,  TestName = "{m}(an overlong slash)")]
        [TestCase(new Byte[] { 0xED, 0xA0, 0x80 },        false,  TestName = "{m}(half a surrogate pair)")]
        [TestCase(new Byte[] { 0xC3, 0xA4 },              true,   TestName = "{m}(ä)")]
        [TestCase(new Byte[] { 0xF0, 0x9F, 0x90, 0xBB },  true,   TestName = "{m}(a bear)")]
        [TestCase(new Byte[] { 0xEF, 0xBF, 0xBD },        true,   TestName = "{m}(U+FFFD)")]
        public async Task WhatIsUTF8_IsAName(Byte[] Bytes, Boolean IsUTF8)
        {

            var fileSystem  = new InMemorySftpFileSystem();
            var answers     = await Answers(fileSystem, Create(Name(Bytes)));

            Assert.That(answers.Single().Type,     Is.EqualTo(IsUTF8 ? SftpPacketType.Handle : SftpPacketType.Status));
            Assert.That(await Stored(fileSystem),  Is.EqualTo(IsUTF8 ? new[] { Encoding.UTF8.GetString(Name(Bytes))[1..] } : []));

        }

        #endregion

        #region EveryRequestWithAPath_RefusesOneThatIsNoUTF8

        /// <summary>
        /// Each request that names a path - the second one, too, where it has two. Who wants to make something
        /// is told why not, and who looks for something that it is not there.
        /// </summary>
        [Test]
        public async Task EveryRequestWithAPath_RefusesOneThatIsNoUTF8()
        {

            var      bad       = Name(0xFE);
            var      good      = "/good.txt"u8.ToArray();
            Byte[]   noAttrs   = [ 0, 0, 0, 0 ];

            Byte[] Extended(String Name, Byte[][] Paths, params Byte[] Rest)
                => Request(SftpPacketType.Extended, [ Encoding.ASCII.GetBytes(Name), .. Paths ], Rest);

            (String Name, Byte[] Packet, SftpStatusCode Expected)[] requests = [
                ("open to read",                Request(SftpPacketType.Open,      [ bad ], 0, 0, 0, 1,  0, 0, 0, 0),  SftpStatusCode.NoSuchFile),
                ("opendir",                     Request(SftpPacketType.OpenDir,   [ bad ]),                           SftpStatusCode.NoSuchFile),
                ("realpath",                    Request(SftpPacketType.RealPath,  [ bad ]),                           SftpStatusCode.NoSuchFile),
                ("stat",                        Request(SftpPacketType.Stat,      [ bad ]),                           SftpStatusCode.NoSuchFile),
                ("lstat",                       Request(SftpPacketType.LStat,     [ bad ]),                           SftpStatusCode.NoSuchFile),
                ("readlink",                    Request(SftpPacketType.ReadLink,  [ bad ]),                           SftpStatusCode.NoSuchFile),
                ("remove",                      Request(SftpPacketType.Remove,    [ bad ]),                           SftpStatusCode.NoSuchFile),
                ("rmdir",                       Request(SftpPacketType.RmDir,     [ bad ]),                           SftpStatusCode.NoSuchFile),
                ("setstat",                     Request(SftpPacketType.SetStat,   [ bad ], noAttrs),                  SftpStatusCode.NoSuchFile),
                ("lsetstat",                    Extended("lsetstat@openssh.com",  [ bad ], noAttrs),                  SftpStatusCode.NoSuchFile),
                ("statvfs",                     Extended("statvfs@openssh.com",   [ bad ]),                           SftpStatusCode.NoSuchFile),
                ("mkdir",                       Request(SftpPacketType.MkDir,     [ bad ], noAttrs),                  SftpStatusCode.Failure),
                ("rename to it",                Request(SftpPacketType.Rename,    [ good, bad ]),                     SftpStatusCode.Failure),
                ("rename from it",              Request(SftpPacketType.Rename,    [ bad, good ]),                     SftpStatusCode.Failure),
                ("posix-rename to it",          Extended("posix-rename@openssh.com", [ good, bad ]),                  SftpStatusCode.Failure),
                ("posix-rename from it",        Extended("posix-rename@openssh.com", [ bad, good ]),                  SftpStatusCode.Failure),
                ("symlink there",               Request(SftpPacketType.Symlink,   [ good, bad ]),                     SftpStatusCode.Failure),
                ("symlink to it",               Request(SftpPacketType.Symlink,   [ bad, good ]),                     SftpStatusCode.Failure)
            ];

            var fileSystem  = new InMemorySftpFileSystem();
            var answers     = await Answers(fileSystem, [ Create(good), .. requests.Select(request => request.Packet) ]);

            Assert.Multiple(() => {

                Assert.That(answers, Has.Count.EqualTo(requests.Length + 1), "the session goes on");

                foreach (var (request, answer) in requests.Zip(answers.Skip(1)))
                    Assert.That((answer.Status, answer.Message), Is.EqualTo(((SftpStatusCode?) request.Expected, "The path is no valid UTF-8.")), request.Name);

            });

            Assert.That(await Stored(fileSystem), Is.EqualTo(new[] { "good.txt" }));

        }

        #endregion

    }

}
