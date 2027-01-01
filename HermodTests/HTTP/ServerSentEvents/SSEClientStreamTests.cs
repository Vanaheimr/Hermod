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

using System.IO.Compression;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP.ServerSentEvents
{

    /// <summary>
    /// An event stream reaches the caller of the HTTP client while it is running, however the server frames it.
    /// </summary>
    /// <remarks>
    /// Hermod's own server sends an event stream without any framing, and that worked. Most other servers, and the
    /// proxies in front of them, send it chunked, and that did not: the client read a chunked body to its end before
    /// it returned, which for a stream without an end is never. Told not to
    /// (ConsumeResponseChunkedTEImmediately: false), it handed over the octets of the connection, chunk-size lines
    /// and all.
    ///
    /// "While it is running" is not measured with a clock here. The server sends an event only after the test has
    /// read the one before it, so a client that waits for more than it was sent never gets any further.
    /// </remarks>
    [TestFixture]
    public class SSEClientStreamTests
    {

        private static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

        #region EveryEventArrivesBeforeTheNextOneIsSent(Framing, UseTLS)

        [TestCase("",                                                    false)]
        [TestCase("Connection: keep-alive\r\n",                          false)]
        [TestCase("Connection: close\r\n",                               false)]
        [TestCase("Transfer-Encoding: chunked\r\n",                      false)]
        [TestCase("Transfer-Encoding: chunked\r\nConnection: close\r\n", false)]
        [TestCase("",                                                    true)]
        [TestCase("Transfer-Encoding: chunked\r\n",                      true)]
        public async Task EveryEventArrivesBeforeTheNextOneIsSent(String   Framing,
                                                                  Boolean  UseTLS)
        {

            using var server    = new EventServer(Framing, UseTLS);
            await using var client = server.NewClient();

            var response        = await client.GET(HTTPPath.Root, RequestTimeout: Patience).WaitAsync(Patience);
            Assert.That(response.HTTPStatusCode, Is.EqualTo(HTTPStatusCode.OK));

            using var reader    = new StreamReader(response.HTTPBodyStream!);

            for (var i = 1; i <= 3; i++)
            {
                await server.Send($"id: {i}\ndata: event {i}\n\n");
                Assert.That(await NextLine(reader), Is.EqualTo($"id: {i}"));
                Assert.That(await NextLine(reader), Is.EqualTo($"data: event {i}"));
                Assert.That(await NextLine(reader), Is.Empty);
            }

        }

        #endregion

        #region ChunkedEvents_AreNeverReadAheadOfTheCaller(Consume)

        /// <summary>
        /// Whatever ConsumeResponseChunkedTEImmediately says: an event stream is never read ahead of its caller.
        /// </summary>
        [TestCase(null)]
        [TestCase(true)]
        [TestCase(false)]
        public async Task ChunkedEvents_AreNeverReadAheadOfTheCaller(Boolean? Consume)
        {

            using var server       = new EventServer("Transfer-Encoding: chunked\r\n");
            await using var client = server.NewClient();

            var response           = await client.GET(
                                               HTTPPath.Root,
                                               RequestTimeout:                       Patience,
                                               ConsumeResponseChunkedTEImmediately:  Consume
                                           ).WaitAsync(Patience);

            using var reader       = new StreamReader(response.HTTPBodyStream!);

            await server.Send("data: 1\n\n");
            Assert.That(await NextLine(reader), Is.EqualTo("data: 1"));

        }

        #endregion

        #region AnEventSplitOverSeveralChunks_IsOneEvent()

        /// <summary>
        /// The end of a chunk is no end of a line: a proxy cuts where its buffer ends.
        /// </summary>
        [Test]
        public async Task AnEventSplitOverSeveralChunks_IsOneEvent()
        {

            using var server       = new EventServer("Transfer-Encoding: chunked\r\n");
            await using var client = server.NewClient();

            var response           = await client.GET(HTTPPath.Root, RequestTimeout: Patience).WaitAsync(Patience);
            using var reader       = new StreamReader(response.HTTPBodyStream!);

            await server.Send("da");
            await server.Send("ta: one ");
            await server.Send("event\n");
            await server.Send("\n");

            Assert.That(await NextLine(reader), Is.EqualTo("data: one event"));
            Assert.That(await NextLine(reader), Is.Empty);

        }

        #endregion

        #region TheLastChunk_EndsTheStream()

        /// <summary>
        /// The zero-length chunk is the end, and the server need not close the connection to say so.
        /// </summary>
        [Test]
        public async Task TheLastChunk_EndsTheStream()
        {

            using var server       = new EventServer("Transfer-Encoding: chunked\r\n");
            await using var client = server.NewClient();

            var response           = await client.GET(HTTPPath.Root, RequestTimeout: Patience).WaitAsync(Patience);
            using var reader       = new StreamReader(response.HTTPBodyStream!);

            await server.Send("data: last\n\n");
            await server.SendRaw("0\r\n\r\n"u8.ToArray());

            Assert.That(await reader.ReadToEndAsync().WaitAsync(Patience), Is.EqualTo("data: last\n\n"));

        }

        #endregion

        #region AContentLength_EndsTheStream(Text)

        /// <summary>
        /// A stream of known length ends with its last octet, on a connection that stays open.
        /// </summary>
        [TestCase("")]
        [TestCase("data: all there is\n\n")]
        public async Task AContentLength_EndsTheStream(String Text)
        {

            using var server       = new EventServer($"Content-Length: {Text.Length}\r\n");
            await using var client = server.NewClient();

            var response           = await client.GET(HTTPPath.Root, RequestTimeout: Patience).WaitAsync(Patience);
            using var reader       = new StreamReader(response.HTTPBodyStream!);

            await server.Send(Text);

            Assert.That(await reader.ReadToEndAsync().WaitAsync(Patience), Is.EqualTo(Text));

        }

        #endregion

        #region AGzippedChunkedStream_IsDecodedAsItArrives()

        [Test]
        public async Task AGzippedChunkedStream_IsDecodedAsItArrives()
        {

            using var server       = new EventServer("Transfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n");
            await using var client = server.NewClient();
            client.AutomaticDecompression = true;

            var response           = await client.GET(HTTPPath.Root, RequestTimeout: Patience).WaitAsync(Patience);
            using var reader       = new StreamReader(response.HTTPBodyStream!);

            using var compressed   = new MemoryStream();
            using var gzip         = new GZipStream(compressed, CompressionMode.Compress);

            for (var i = 1; i <= 3; i++)
            {

                compressed.SetLength(0);
                gzip.Write(Encoding.UTF8.GetBytes($"data: {i}\n\n"));
                gzip.Flush();
                await server.Send(compressed.ToArray());

                Assert.That(await NextLine(reader), Is.EqualTo($"data: {i}"));
                Assert.That(await NextLine(reader), Is.Empty);

            }

        }

        #endregion

        #region AStreamOfManyChunks_IsNotCutOff(Extension)

        /// <summary>
        /// The limit on the metadata of a chunked body is one for all of its chunks together, 64 KByte, and a body
        /// with an end is well served by it. A stream without one reaches it by lasting: 5 octets for each event are
        /// the 64 KByte after some 13000 events. And what a chunk says in its extensions is not kept, since a list of
        /// it would grow for as long as the stream does.
        /// </summary>
        [TestCase("")]
        [TestCase(";note=x")]
        public async Task AStreamOfManyChunks_IsNotCutOff(String Extension)
        {

            const Int32 numberOfEvents = 40000;

            using var server       = new EventServer("Transfer-Encoding: chunked\r\n");
            await using var client = server.NewClient();

            var response           = await client.GET(HTTPPath.Root, RequestTimeout: Patience).WaitAsync(Patience);
            using var reader       = new StreamReader(response.HTTPBodyStream!);

            var chunks             = new StringBuilder();
            for (var i = 0; i < numberOfEvents; i++)
                chunks.Append($"9{Extension}\r\ndata: x\n\n\r\n");

            var sending            = server.SendRaw(Encoding.ASCII.GetBytes(chunks.ToString()));
            var received           = 0;

            while (received < numberOfEvents)
                if (await NextLine(reader) == "data: x")
                    received++;

            await sending.WaitAsync(Patience);

            Assert.That(received,                  Is.EqualTo(numberOfEvents));
            Assert.That(response.ChunkExtensions,  Is.Empty);

        }

        #endregion

        #region AnEndlessChunkSizeLine_IsStillRefused()

        /// <summary>
        /// No limit on all chunks together is not no limit: a single one may say as much as before.
        /// </summary>
        [Test]
        public async Task AnEndlessChunkSizeLine_IsStillRefused()
        {

            using var server       = new EventServer("Transfer-Encoding: chunked\r\n");
            await using var client = server.NewClient();

            var response           = await client.GET(HTTPPath.Root, RequestTimeout: Patience).WaitAsync(Patience);

            await server.SendRaw(Encoding.ASCII.GetBytes("9;note=" + new String('x', 10000)));

            await Assert.ThrowsAsync<HTTPChunkMetadataTooLargeException>(
                async () => await response.HTTPBodyStream!.ReadAsync(new Byte[128]).AsTask().WaitAsync(Patience)
            );

        }

        #endregion


        #region (private) NextLine(Reader)

        private static Task<String?> NextLine(StreamReader Reader)
            => Reader.ReadLineAsync().WaitAsync(Patience);

        #endregion

        #region (private class) EventServer

        /// <summary>
        /// Answers one request with the head of an event stream, and sends what it is told to when it is told to.
        /// A plain socket, as Hermod's own server never sends an event stream chunked.
        /// </summary>
        private sealed class EventServer : IDisposable
        {

            private readonly TcpListener        listener  = new (System.Net.IPAddress.Loopback, 0);
            private readonly X509Certificate2?  certificate;
            private readonly Boolean            chunked;
            private readonly Task<Stream>       connection;
            private          TcpClient?         tcpClient;

            public EventServer(String   Framing,
                               Boolean  UseTLS = false)
            {

                chunked      = Framing.Contains("chunked");
                certificate  = UseTLS ? NewCertificate() : null;

                listener.Start();
                connection   = Accept(Framing);

            }

            public AHTTPClient NewClient()
            {

                var port = ((System.Net.IPEndPoint) listener.LocalEndpoint).Port;

                return certificate is null
                           ? new HTTPClient (URL.Parse($"http://127.0.0.1:{port}"),  MaxNumberOfRetries: 0)
                           : new HTTPSClient(URL.Parse($"https://127.0.0.1:{port}"), (_, _, _, _, _) => TLSValidationResult.Success(), MaxNumberOfRetries: 0);

            }

            private async Task<Stream> Accept(String Framing)
            {

                tcpClient          = await listener.AcceptTcpClientAsync();
                tcpClient.NoDelay  = true;

                Stream stream      = tcpClient.GetStream();

                if (certificate is not null)
                {
                    var tls = new SslStream(stream);
                    await tls.AuthenticateAsServerAsync(certificate);
                    stream  = tls;
                }

                var request  = new StringBuilder();
                var buffer   = new Byte[4096];

                while (!request.ToString().Contains("\r\n\r\n"))
                {
                    var read = await stream.ReadAsync(buffer);
                    if (read == 0)
                        throw new IOException("The client left before it had asked.");
                    request.Append(Encoding.ASCII.GetString(buffer, 0, read));
                }

                await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n{Framing}\r\n"));

                return stream;

            }

            public Task Send(String Text)
                => Send(Encoding.UTF8.GetBytes(Text));

            public Task Send(Byte[] Data)
                => SendRaw(chunked
                               ? [.. Encoding.ASCII.GetBytes($"{Data.Length:x}\r\n"), .. Data, .. "\r\n"u8]
                               : Data);

            public async Task SendRaw(Byte[] Data)
            {
                var stream = await connection.WaitAsync(Patience);
                await stream.WriteAsync(Data);
                await stream.FlushAsync();
            }

            private static X509Certificate2 NewCertificate()
            {

                using var key    = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                using var issued = new CertificateRequest("CN=127.0.0.1", key, HashAlgorithmName.SHA256).
                                       CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

                // Windows does not take the private key of a certificate just made for a server's.
                return X509CertificateLoader.LoadPkcs12(issued.Export(X509ContentType.Pkcs12), null);

            }

            public void Dispose()
            {
                tcpClient?.  Dispose();
                listener.    Dispose();
                certificate?.Dispose();
            }

        }

        #endregion

    }

}
