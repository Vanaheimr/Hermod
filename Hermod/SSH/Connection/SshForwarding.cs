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

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH
{

    using IPAddress = System.Net.IPAddress;

    /// <summary>
    /// Resolves a forwarding target host name to the addresses that will actually be connected to.
    /// </summary>
    public delegate ValueTask<IReadOnlyList<IPAddress>> SshAddressResolver(String Host, CancellationToken CancellationToken);


    /// <summary>
    /// The client side of TCP/IP port forwarding (RFC 4254 §7) on a bare transport: a <c>direct-tcpip</c>
    /// channel (the <c>ssh -L</c> / in-process tunnel primitive) as a plain <see cref="Stream"/>. The server
    /// side is the <c>SshServer</c>, whose <see cref="ForwardingPolicy"/> says where tunnels may go.
    /// </summary>
    public static class SshForwarding
    {

        #region Constants

        private const UInt32 InitialWindow  = 2 * 1024 * 1024;
        private const UInt32 MaxPacket      = 32 * 1024;

        #endregion


        #region OpenTcpStreamAsync(Transport, Host, Port, CancellationToken)

        /// <summary>
        /// Open a <c>direct-tcpip</c> channel to <paramref name="Host"/>:<paramref name="Port"/> through the
        /// peer and return it as a plain <see cref="Stream"/> — an in-process tunnel with no local listener.
        /// </summary>
        public static async ValueTask<SshChannelStream> OpenTcpStreamAsync(SshTransport       Transport,
                                                                           String             Host,
                                                                           IPPort             Port,
                                                                           CancellationToken  CancellationToken = default)
        {

            const UInt32 localChannel = 0;

            await Transport.SendPacketAsync(BuildDirectTCPIPOpen(localChannel, Host, Port), CancellationToken).ConfigureAwait(false);

            while (true)
            {
                var payload = await Transport.ReceivePacketAsync(CancellationToken).ConfigureAwait(false);
                var message = (SshMessageNumber) payload[0];

                if (message == SshMessageNumber.ChannelOpenConfirmation)
                {
                    var reader = new SshPacketReader(payload);
                    reader.ReadByte();
                    reader.ReadUInt32();                      // our channel
                    var remoteChannel = reader.ReadUInt32();  // peer's channel
                    var remoteWindow  = reader.ReadUInt32();  // peer's initial window
                    return new SshChannelStream(new SshChannelDuplex(Transport, remoteChannel, remoteWindow));
                }

                if (message == SshMessageNumber.ChannelOpenFailure)
                {
                    var reader = new SshPacketReader(payload);
                    reader.ReadByte(); reader.ReadUInt32();
                    var reason = reader.ReadUInt32();
                    var text   = reader.ReadString();
                    throw new SshForwardingException($"The peer refused the direct-tcpip channel (reason {reason}): {text}");
                }
            }

        }

        #endregion

        #region (private) message builders / parsers

        private static Byte[] BuildDirectTCPIPOpen(UInt32  Sender,
                                                   String  Host,
                                                   IPPort  Port)
        {

            var abw = new ArrayBufferWriter<Byte>();
            var w   = new SshPacketWriter(abw);

            w.WriteByte((Byte) SshMessageNumber.ChannelOpen);
            w.WriteString("direct-tcpip");
            w.WriteUInt32(Sender);
            w.WriteUInt32(InitialWindow);
            w.WriteUInt32(MaxPacket);
            w.WriteString(Host);
            w.WriteUInt32(Port.ToUInt16());
            w.WriteString("127.0.0.1");
            w.WriteUInt32(0);       // originator

            return abw.WrittenSpan.ToArray();

        }

        #endregion

    }


    /// <summary>
    /// Thrown when a port-forwarding channel cannot be established.
    /// </summary>
    public sealed class SshForwardingException : Exception
    {

        /// <summary>
        /// Create a new forwarding exception.
        /// </summary>
        public SshForwardingException(String Message) : base(Message) { }

    }

}
