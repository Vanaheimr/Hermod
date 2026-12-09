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

namespace org.GraphDefined.Vanaheimr.Hermod.SSH
{

    /// <summary>
    /// Serves one <c>direct-tcpip</c> channel to a destination the application knows, rather than to a
    /// TCP connection: the bytes of the channel go wherever the handler takes them - a tunnel to a
    /// charging station, say. The server closes the channel once the handler returns.
    /// </summary>
    /// <param name="Context">Who asked, for which destination, and on which channel.</param>
    /// <param name="CancellationToken">Fires when the channel is closed, the server stops, or the connection ends.</param>
    public delegate ValueTask SshDestinationHandler(SshDestinationContext  Context,
                                                    CancellationToken      CancellationToken);


    /// <summary>
    /// Asked when a session opens a <c>direct-tcpip</c> channel - what <c>ssh -J</c> and <c>ssh -W</c> open -
    /// before any port forwarding: how to serve the destination for this session, or null where it is
    /// none of the application's. Then the channel is what it always was: a port forwarding, refused or
    /// allowed by the forwarding policy and the session's restrictions.
    /// </summary>
    /// <remarks>
    /// A destination answered for is no port forwarding: nothing on the network is connected to, and
    /// neither the forwarding policy nor <see cref="SshSessionRestrictions.AllowPortForwarding"/> is asked.
    /// Who may reach it is the factory's to decide - with the session, its login, key and restrictions.
    /// What it throws refuses the channel.
    /// <para>
    /// Compare host names without regard to case, as DNS does. OpenSSH writes the host name in lower
    /// case before it opens the jump: <c>ssh -J operator@csms operator@CP001</c> asks for "cp001" (seen with
    /// OpenSSH 9.5p2, 10.0p2 and 10.6p1). Only <c>ssh -W CP001:22</c>, typed by hand, keeps the case. A
    /// factory that compares names as typed, <c>host == "CP001"</c>, never reaches the station.
    /// </para>
    /// </remarks>
    /// <param name="Session">Who signed in: login, method, key, restrictions, peer.</param>
    /// <param name="Host">The host the client asked for, as the client sent it: "CP001", or "cp001" from OpenSSH's <c>-J</c>.</param>
    /// <param name="Port">The port the client asked for.</param>
    /// <param name="CancellationToken">Fires after five seconds, or when the connection ends while the answer is being made.</param>
    public delegate ValueTask<SshDestinationHandler?> SshDestinationFactory(SshSessionInfo     Session,
                                                                            String             Host,
                                                                            IPPort             Port,
                                                                            CancellationToken  CancellationToken);


    /// <summary>
    /// What a <see cref="SshDestinationHandler"/> is given: the session, the destination it asked for, and
    /// the channel to serve it on.
    /// </summary>
    /// <param name="Session">Who signed in: login, method, key, restrictions, peer.</param>
    /// <param name="Host">The host the client asked for.</param>
    /// <param name="Port">The port the client asked for.</param>
    /// <param name="Channel">The channel: read the client's bytes from <see cref="SshMuxChannel.Input"/>, send with
    /// <see cref="SshMuxChannel.SendDataAsync"/> - or both at once through <see cref="SshMuxChannel.AsStream"/>.</param>
    /// <param name="Closed">Fires when the client closed the channel, or the connection went.</param>
    /// <param name="Stopping">Fires when the server is stopping: the handler is asked to end.</param>
    public sealed record SshDestinationContext(SshSessionInfo     Session,
                                               String             Host,
                                               IPPort             Port,
                                               SshMuxChannel      Channel,
                                               CancellationToken  Closed,
                                               CancellationToken  Stopping)
    {

        #region RelayAsync(Pipe, CancellationToken = default)

        /// <summary>
        /// Relay the bytes of the channel to the given pipe and those of the pipe to the channel, until
        /// both ways have ended; then the pipe is completed both ways.
        /// </summary>
        /// <remarks>
        /// Either side may half-close, as over <c>direct-tcpip</c> to a TCP connection. A way that ends passes
        /// its end on and leaves the other running: the client's EOF completes the pipe's output, and the end
        /// of the pipe's input is a channel EOF. So an answer that comes after the end of the question still
        /// arrives - and so does the identification string of an SSH server behind the pipe, when
        /// <c>ssh -W</c> with nothing on its stdin sends its EOF at once. A way that breaks ends both, and so
        /// do the token and the client closing the channel.
        /// </remarks>
        /// <param name="Pipe">Where the destination is: the pipe of a tunnel, say.</param>
        /// <param name="CancellationToken">Ends the relay.</param>
        public async Task RelayAsync(System.IO.Pipelines.IDuplexPipe  Pipe,
                                     CancellationToken                CancellationToken   = default)
        {

            using var ending    = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken, Closed);

            var       toPipe    = ChannelToPipeAsync(Channel,    Pipe.Output, ending.Token);
            var       fromPipe  = PipeToChannelAsync(Pipe.Input, Channel,     ending.Token);

            var       first     = await Task.WhenAny(toPipe, fromPipe).ConfigureAwait(false);

            if (!await first.ConfigureAwait(false))
                try { ending.Cancel(); } catch (ObjectDisposedException) { }

            await Task.WhenAll(toPipe, fromPipe).ConfigureAwait(false);

            await Pipe.Output.CompleteAsync().ConfigureAwait(false);
            await Pipe.Input. CompleteAsync().ConfigureAwait(false);

        }

        // The client's bytes, then its EOF as the end of the pipe's output: true when the way ended so.
        private static async Task<Boolean> ChannelToPipeAsync(SshMuxChannel                    From,
                                                               System.IO.Pipelines.PipeWriter  To,
                                                               CancellationToken               CancellationToken)
        {
            try
            {
                await System.IO.Pipelines.StreamPipeExtensions.CopyToAsync(From.Input, To, CancellationToken).ConfigureAwait(false);
                await To.CompleteAsync().ConfigureAwait(false);
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        // The destination's bytes, then the end of its pipe as a channel EOF: true when the way ended so.
        private static async Task<Boolean> PipeToChannelAsync(System.IO.Pipelines.PipeReader  From,
                                                              SshMuxChannel                   To,
                                                              CancellationToken               CancellationToken)
        {
            try
            {
                while (true)
                {

                    var result = await From.ReadAsync(CancellationToken).ConfigureAwait(false);

                    foreach (var segment in result.Buffer)
                        await To.SendDataAsync(segment, CancellationToken).ConfigureAwait(false);

                    From.AdvanceTo(result.Buffer.End);

                    if (result.IsCompleted || result.IsCanceled)
                        break;

                }

                await To.SendEofAsync(CancellationToken).ConfigureAwait(false);
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        #endregion

    }

}
