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

using System.Net;
using System.Text;
using System.Net.Sockets;
using System.Collections.Concurrent;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP
{

    /// <summary>
    /// A handler that answers with a stream gives it away: it returns before
    /// the body is read, and nothing but the response knows the stream after
    /// that. Nobody disposed the response either.
    ///
    /// What used to happen: the stream stayed open until the garbage collector
    /// came by - a file included, which on Windows could then be neither
    /// replaced nor deleted. That held for a body sent in full, for one a
    /// client stopped reading halfway, and for one never sent at all, as the
    /// answer to a HEAD request. The server closes it now, once it is done
    /// with it.
    /// </summary>
    [TestFixture]
    public class ResponseBodyStreamDisposalTests
    {

        #region (class) TrackedStream

        /// <summary>
        /// Length zero bytes, read without holding them anywhere, and a task
        /// that completes when the stream is disposed.
        /// </summary>
        private sealed class TrackedStream(Int64 TotalLength) : Stream
        {

            private Int64 position;

            private readonly TaskCompletionSource disposed = new (TaskCreationOptions.RunContinuationsAsynchronously);

            public Task    Disposed     => disposed.Task;
            public Boolean IsDisposed   => disposed.Task.IsCompleted;

            public override Boolean CanRead   => true;
            public override Boolean CanSeek   => false;
            public override Boolean CanWrite  => false;
            public override Int64   Length    => TotalLength;

            public override Int64 Position
            {
                get => position;
                set => throw new NotSupportedException();
            }

            public override Int32 Read(Byte[] Buffer, Int32 Offset, Int32 Count)
            {

                ObjectDisposedException.ThrowIf(IsDisposed, this);

                var read = (Int32) Math.Min(Count, TotalLength - position);
                Array.Clear(Buffer, Offset, read);
                position += read;

                return read;

            }

            public override void  Flush() { }
            public override Int64 Seek(Int64 Offset, SeekOrigin Origin) => throw new NotSupportedException();
            public override void  SetLength(Int64 Value)                => throw new NotSupportedException();
            public override void  Write(Byte[] Buffer, Int32 Offset, Int32 Count) => throw new NotSupportedException();

            protected override void Dispose(Boolean Disposing)
            {
                disposed.TrySetResult();
                base.Dispose(Disposing);
            }

        }

        #endregion

        #region Data

        private static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

        private HTTPServer?  httpServer;
        private HTTPAPI?     httpAPI;
        private String       directory = "";

        /// <summary>
        /// The stream each request to /tracked/{name} was answered with.
        /// </summary>
        private readonly ConcurrentDictionary<String, TrackedStream> handedOut = new ();

        private IPPort Port
            => httpServer!.TCPPort;

        private String FilePath
            => Path.Combine(directory, "file.bin");

        #endregion

        #region Setup / Teardown

        [OneTimeSetUp]
        public void Init()
        {

            directory  = Path.Combine(Path.GetTempPath(), "hermod-stream-disposal-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            File.WriteAllBytes(FilePath, [.. Enumerable.Range(0, 100_000).Select(i => (Byte) i)]);

            httpServer = new HTTPServer(
                             IPAddress:  IPv4Address.Localhost,
                             TCPPort:    IPPort.Zero,
                             AutoStart:  true
                         );

            httpAPI    = new HTTPAPI(httpServer);

            #region GET /tracked/{name}  - a stream of 1 KiB, or of 256 MiB for "large"

            httpAPI.AddHandler(HTTPPath.Root + "tracked/{name}",
                               HTTPMethod:    HTTPMethod.GET,
                               HTTPDelegate:  request => {

                                   var name    = request.ParsedURLParameters.Length > 0 ? request.ParsedURLParameters[0] : "";
                                   var length  = name.StartsWith("large") ? 256L * 1024 * 1024 : 1024L;
                                   var stream  = handedOut[name] = new TrackedStream(length);

                                   return Task.FromResult(
                                              new HTTPResponse.Builder(request) {
                                                  HTTPStatusCode  = HTTPStatusCode.OK,
                                                  ContentType     = HTTPContentType.Application.OCTETSTREAM,
                                                  ContentLength   = (UInt64) length,
                                                  ContentStream   = stream
                                              }.AsImmutable);

                               });

            #endregion

            #region GET /file            - a file on disk

            httpAPI.AddHandler(HTTPPath.Root + "file",
                               HTTPMethod:    HTTPMethod.GET,
                               HTTPDelegate:  request => {

                                   var stream = File.OpenRead(FilePath);

                                   return Task.FromResult(
                                              new HTTPResponse.Builder(request) {
                                                  HTTPStatusCode  = HTTPStatusCode.OK,
                                                  ContentType     = HTTPContentType.Application.OCTETSTREAM,
                                                  ContentLength   = (UInt64) stream.Length,
                                                  ContentStream   = stream
                                              }.AsImmutable);

                               });

            #endregion

            #region GET /chunked         - a live ChunkWorker, which must keep its stream

            httpAPI.AddHandler(HTTPPath.Root + "chunked",
                               HTTPMethod:    HTTPMethod.GET,
                               HTTPDelegate:  request => Task.FromResult(
                                                  new HTTPResponse.Builder(request) {
                                                      HTTPStatusCode    = HTTPStatusCode.OK,
                                                      ContentType       = HTTPContentType.Text.PLAIN,
                                                      TransferEncoding  = "chunked",
                                                      ChunkWorker       = async (response, stream) => {
                                                          await Task.Delay(50);
                                                          await stream.WriteAsync("one\n".ToUTF8Bytes(), null);
                                                          await stream.WriteAsync("two\n".ToUTF8Bytes(), null);
                                                          await stream.Finish();
                                                      }
                                                  }.AsImmutable));

            #endregion

        }

        [OneTimeTearDown]
        public async Task Shutdown()
        {

            if (httpServer is not null)
                await httpServer.DisposeAsync();

            try
            {
                Directory.Delete(directory, recursive: true);
            }
            catch (IOException)
            { }

        }

        #endregion

        #region (private) Client()

        private HttpClient Client()
            => new () { BaseAddress = new Uri($"http://127.0.0.1:{Port}") };

        #endregion


        #region A body sent in full

        [Test]
        public async Task AStreamSentInFull_IsClosed()
        {

            using var http  = Client();
            var body        = await http.GetByteArrayAsync("/tracked/full");

            Assert.That(body, Has.Length.EqualTo(1024));
            Assert.That(async () => await handedOut["full"].Disposed.WaitAsync(Patience), Throws.Nothing);

        }

        [Test]
        public async Task AFileSentInFull_CanBeOpenedExclusivelyAfterwards()
        {

            using var http  = Client();
            var body        = await http.GetByteArrayAsync("/file");

            Assert.That(body, Has.Length.EqualTo(100_000));

            // The client has the last byte before the server is through with
            // sending it, so give the server the moment it needs - but no
            // garbage collector: that would close the file as well.
            var deadline = DateTime.UtcNow + Patience;
            Exception? last = null;

            while (DateTime.UtcNow < deadline)
            {
                try
                {
                    new FileStream(FilePath, FileMode.Open, FileAccess.ReadWrite, FileShare.None).Dispose();
                    last = null;
                    break;
                }
                catch (IOException e)
                {
                    last = e;
                    await Task.Delay(20);
                }
            }

            Assert.That(last, Is.Null, "the file is still open: " + last?.Message);

        }

        #endregion

        #region A body never sent

        [Test]
        public async Task AStreamOfAResponseToHEAD_IsClosed()
        {

            using var http      = Client();
            using var response  = await http.SendAsync(new HttpRequestMessage(HttpMethod.Head, "/tracked/head"));

            Assert.That(response.StatusCode, Is.EqualTo(HttpStatusCode.OK));
            Assert.That(async () => await handedOut["head"].Disposed.WaitAsync(Patience), Throws.Nothing);
            Assert.That(handedOut["head"].Position, Is.Zero, "a HEAD response carries no body, so none is read");

        }

        #endregion

        #region A body the client stopped reading

        [Test]
        public async Task AStreamTheClientStoppedReading_IsClosed()
        {

            using (var client = new TcpClient())
            {

                await client.ConnectAsync(System.Net.IPAddress.Loopback, Port.ToUInt16());

                var network = client.GetStream();

                await network.WriteAsync(Encoding.ASCII.GetBytes($"GET /tracked/large-aborted HTTP/1.1\r\nHost: 127.0.0.1:{Port}\r\n\r\n"));

                // A little of the 256 MiB, then gone - with a reset, as a
                // browser tab that is closed.
                var buffer = new Byte[64 * 1024];
                var read   = 0;

                while (read < buffer.Length)
                {
                    var n = await network.ReadAsync(buffer.AsMemory(read));
                    if (n == 0)
                        break;
                    read += n;
                }

                Assert.That(read, Is.EqualTo(buffer.Length));

                client.Client.LingerState = new LingerOption(true, 0);

            }

            Assert.That(async () => await handedOut["large-aborted"].Disposed.WaitAsync(Patience), Throws.Nothing);
            Assert.That(handedOut["large-aborted"].Position, Is.LessThan(256L * 1024 * 1024));

        }

        #endregion

        #region What a live worker writes on

        [Test]
        public async Task ALiveChunkWorker_KeepsItsStream()
        {

            using var http = Client();

            Assert.That(await http.GetStringAsync("/chunked"), Is.EqualTo("one\ntwo\n"));
            Assert.That(await http.GetStringAsync("/chunked"), Is.EqualTo("one\ntwo\n"), "and the connection kept alive still works");

        }

        #endregion

    }

}
