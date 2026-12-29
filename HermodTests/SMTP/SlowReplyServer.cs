/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Hermod <https://www.github.com/Vanaheimr/Hermod>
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

using System.Globalization;
using System.Net.Sockets;
using System.Text;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// A server for the timers of RFC 5321 §4.5.3.2: it gives one of its replies in pieces, with
    /// a pause before each of them, or takes the message a buffer at a time, or not at all.
    /// </summary>
    internal sealed class SlowReplyServer : IDisposable
    {

        private readonly TcpListener  listener = new (System.Net.IPAddress.Loopback, 0);
        private          Int32        messages;

        /// <summary>
        /// The command whose reply comes in pieces: "" for the greeting, "." for the end of data.
        /// </summary>
        public String?    SlowReplyTo    { get; init; }

        /// <summary>
        /// Whether the pieces are the octets of one line, and not lines.
        /// </summary>
        public Boolean    ByOctets       { get; init; }

        /// <summary>
        /// The pause before each of the pieces, or before each buffer of the message.
        /// </summary>
        public TimeSpan   Pause          { get; init; } = TimeSpan.Zero;

        /// <summary>
        /// Offer CHUNKING, so that the message comes by BDAT.
        /// </summary>
        public Boolean    Chunking       { get; init; }

        /// <summary>
        /// Stop reading once the message begins.
        /// </summary>
        public Boolean    TakesNothing   { get; init; }

        /// <summary>
        /// The messages that arrived whole.
        /// </summary>
        public Int32      Messages       => Volatile.Read(ref messages);

        public IPPort     Port           => IPPort.Parse((UInt16) ((System.Net.IPEndPoint) listener.LocalEndpoint).Port);

        private const Int32 Pieces       = 12;


        public SlowReplyServer Start()
        {

            listener.Start();

            _ = Task.Run(async () => {
                    try
                    {
                        while (true)
                        {
                            var client = await listener.AcceptTcpClientAsync();
                            _ = Task.Run(() => ServeAsync(client));
                        }
                    }
                    catch
                    {
                        // stopped
                    }
                });

            return this;

        }

        private async Task ServeAsync(TcpClient Client)
        {
            try
            {

                using var client = Client;
                using var stream = new BufferedStream(client.GetStream(), 128 * 1024);

                async Task Write(String Text)
                {
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(Text));
                    await stream.FlushAsync();
                }

                async Task Reply(String To, String Code, String Text)
                {

                    if (To != SlowReplyTo)
                    {
                        await Write($"{Code} {Text}\r\n");
                        return;
                    }

                    if (ByOctets)
                        foreach (var octet in $"{Code} ".PadRight(Pieces, 'x') + "\r\n")
                        {
                            await Task.Delay(Pause);
                            await Write(octet.ToString());
                        }

                    else
                    {
                        for (var i = 0; i < Pieces; i++)
                        {
                            await Task.Delay(Pause);
                            await Write($"{Code}-{Text}\r\n");
                        }
                        await Write($"{Code} {Text}\r\n");
                    }

                }

                String? ReadLine()
                {
                    var line = new StringBuilder();
                    while (true)
                    {
                        var octet = stream.ReadByte();
                        if (octet < 0)
                            return null;
                        if (octet == '\n')
                            return line.ToString().TrimEnd('\r');
                        line.Append((Char) octet);
                    }
                }

                await Reply("", "220", "slow.test ESMTP");

                while (ReadLine() is { } line)
                {

                    var words = line.Split(' ', ':');

                    switch (words[0].ToUpperInvariant())
                    {

                        case "EHLO":
                            if (Chunking)
                                await Write("250-slow.test\r\n250-CHUNKING\r\n");
                            await Reply("EHLO", "250", "SIZE 104857600");
                            break;

                        case "MAIL":
                        case "RCPT":
                            await Reply(words[0], "250", "2.1.0 ok");
                            break;

                        case "DATA":
                            await Reply("DATA", "354", "go ahead");
                            while (ReadLine() is { } data && data != ".")
                            { }
                            Interlocked.Increment(ref messages);
                            await Reply(".", "250", "2.0.0 delivered");
                            break;

                        case "BDAT":

                            if (TakesNothing)
                            {
                                await Task.Delay(TimeSpan.FromSeconds(8));
                                return;
                            }

                            var left   = Int32.Parse(words[1], CultureInfo.InvariantCulture);
                            var buffer = new Byte[128 * 1024];

                            while (left > 0)
                            {
                                await Task.Delay(Pause);
                                var length = Math.Min(left, buffer.Length);
                                await stream.ReadExactlyAsync(buffer.AsMemory(0, length));
                                left -= length;
                            }

                            Interlocked.Increment(ref messages);
                            await Reply(".", "250", "2.0.0 delivered");
                            break;

                        case "QUIT":
                            await Write("221 2.0.0 bye\r\n");
                            return;

                        default:
                            await Write("250 2.0.0 ok\r\n");
                            break;

                    }

                }

            }
            catch
            {
                // the client hung up
            }
        }

        public void Dispose()
            => listener.Stop();

    }

}
