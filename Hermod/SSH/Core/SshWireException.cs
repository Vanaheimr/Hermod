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
    /// An error while reading or writing the SSH binary wire format (RFC 4251, section 5):
    /// truncated data, a length field that exceeds the available bytes or a configured limit,
    /// or otherwise malformed input.
    /// </summary>
    /// <remarks>
    /// This is always raised on untrusted, peer-supplied data, so it must be caught and turned
    /// into a clean protocol error / disconnect rather than being allowed to escape as an
    /// unexpected exception.
    /// </remarks>
    public class SshWireException : Exception
    {

        /// <summary>
        /// Create a new SSH wire-format exception.
        /// </summary>
        /// <param name="Message">A message describing what was malformed.</param>
        public SshWireException(String Message)

            : base(Message)

        { }


        /// <summary>
        /// Create a new SSH wire-format exception wrapping an inner exception.
        /// </summary>
        /// <param name="Message">A message describing what was malformed.</param>
        /// <param name="InnerException">The inner exception.</param>
        public SshWireException(String     Message,
                                Exception  InnerException)

            : base(Message, InnerException)

        { }

    }


    /// <summary>
    /// The connection ended while a packet was being read: the peer went away rather than sending
    /// something malformed.
    /// </summary>
    /// <remarks>
    /// A wire exception still, so that everything that catches those goes on catching this. Its own
    /// type so that a server can tell a client that closed its window from one that spoke nonsense -
    /// the first is not a protocol error, and a log that called every logout one would be no use.
    /// </remarks>
    public sealed class SshConnectionClosedException : SshWireException
    {

        /// <summary>
        /// Create a new connection-closed exception.
        /// </summary>
        /// <param name="Message">What was being read when the connection ended.</param>
        public SshConnectionClosedException(String Message)

            : base(Message)

        { }

    }


    /// <summary>
    /// The peer ended the connection with an SSH_MSG_DISCONNECT (RFC 4253, section 11.1), and this is what it
    /// gave as its reason.
    /// </summary>
    public sealed class SshDisconnectedException : SshWireException
    {

        /// <summary>
        /// The reason code the peer gave.
        /// </summary>
        public DisconnectReason  Reason         { get; }

        /// <summary>
        /// The peer's own words, without the control characters it may have put among them; empty where it
        /// gave none.
        /// </summary>
        public String            Description    { get; }

        /// <summary>
        /// Create a new disconnected exception.
        /// </summary>
        /// <param name="Reason">The reason code the peer gave.</param>
        /// <param name="Description">The peer's own words.</param>
        public SshDisconnectedException(DisconnectReason  Reason,
                                        String            Description)

            : base(MessageOf(Reason, SshText.Printable(Description)))

        {
            this.Reason       = Reason;
            this.Description  = SshText.Printable(Description);
        }

        private static String MessageOf(DisconnectReason Reason, String Description)

            => Description.Length == 0
                   ? $"The peer ended the connection ({Reason})."
                   : $"The peer ended the connection: {Description} ({Reason}).";

        /// <summary>
        /// What the given packet says, if it is an SSH_MSG_DISCONNECT; null for any other. One that ends in
        /// the middle still ends the connection.
        /// </summary>
        internal static SshDisconnectedException? From(ReadOnlySpan<Byte> Payload)
        {

            if (Payload.Length < 1 || Payload[0] != (Byte) SshMessageNumber.Disconnect)
                return null;

            var reason       = DisconnectReason.ByApplication;
            var description  = "";

            try
            {
                var reader   = new SshPacketReader(Payload[1..]);
                reason       = (DisconnectReason) reader.ReadUInt32();
                description  = reader.ReadString();
            }
            catch (SshWireException)
            { }

            return new SshDisconnectedException(reason, description);

        }

    }


    /// <summary>
    /// Text a peer sent, on its way into a message, a log or a terminal.
    /// </summary>
    internal static class SshText
    {

        private const Int32 MaxLength = 1024;

        /// <summary>
        /// The given text without its control characters - RFC 4253, section 11.1 and RFC 4254, section 5.1
        /// ask for that, lest a peer drives the terminal the text is shown on - and no longer than is of use.
        /// </summary>
        /// <param name="Text">A text the peer sent.</param>
        public static String Printable(String Text)
        {

            var text = Text.Length > MaxLength
                           ? Text[..MaxLength] + "..."
                           : Text;

            return text.Any(Char.IsControl)
                       ? String.Concat(text.Select(character => Char.IsControl(character) ? ' ' : character)).Trim()
                       : text;

        }

    }


    /// <summary>
    /// The server proved it holds a host key, and the host-key policy of this side does not take
    /// that key for the host it meant to reach.
    /// </summary>
    /// <remarks>
    /// A wire exception still, so that what catches those goes on catching this; its own type, so that
    /// a caller can tell a server it must not believe - asking again would only ask the same server
    /// again - from a server it could not reach or a packet it could not read. Nothing of this side
    /// was sent to that server but its key exchange: no login name, no key, no password.
    /// </remarks>
    public sealed class SshHostKeyRejectedException : SshWireException
    {

        /// <summary>
        /// The host key the server showed, as its public key blob - or the certificate it showed.
        /// </summary>
        public Byte[]  HostKey  { get; }

        /// <summary>
        /// Create a new exception for a host key the host-key policy did not take.
        /// </summary>
        /// <param name="HostKey">The host key the server showed.</param>
        public SshHostKeyRejectedException(Byte[] HostKey)

            : base("The server's host key was rejected by the host-key policy.")

        {
            this.HostKey = HostKey;
        }

    }


    /// <summary>
    /// The peer did not signal strict KEX in its first KEXINIT, and this side requires it.
    /// </summary>
    /// <remarks>
    /// Strict KEX (<c>kex-strict-c-v00@openssh.com</c>, <c>kex-strict-s-v00@openssh.com</c>) is what
    /// stops the prefix truncation attack Terrapin (CVE-2023-48795) on <c>chacha20-poly1305@openssh.com</c>
    /// and on CBC with Encrypt-then-MAC. A side that requires it ends the connection after the first
    /// key exchange, before anything is authenticated over it. A wire exception still, so that what
    /// catches those goes on catching this; its own type, so that a caller can say what went wrong
    /// rather than "the handshake failed".
    /// </remarks>
    public sealed class SshStrictKexRequiredException : SshWireException
    {

        /// <summary>
        /// Whether this side is the server, so the peer that did not signal strict KEX is a client.
        /// </summary>
        public Boolean  WeAreServer  { get; }

        /// <summary>
        /// Create a new exception for a peer that did not signal strict KEX.
        /// </summary>
        /// <param name="WeAreServer">Whether this side is the server.</param>
        public SshStrictKexRequiredException(Boolean WeAreServer)

            : base($"The {(WeAreServer ? "client" : "server")} does not signal strict KEX, which this side requires against Terrapin (CVE-2023-48795).")

        {
            this.WeAreServer = WeAreServer;
        }

    }


    /// <summary>
    /// The peer let this side in and answered a subsystem request with SSH_MSG_CHANNEL_FAILURE: it does
    /// not serve that subsystem, or not to this login.
    /// </summary>
    /// <remarks>
    /// A wire exception still, so that what catches those goes on catching this; its own type, so that
    /// a caller can tell an answer - asking again would not change it - from a server it could not
    /// reach or a packet it could not read. The connection itself is still there for whatever else
    /// the login may do.
    /// </remarks>
    public sealed class SshSubsystemRefusedException : SshWireException
    {

        /// <summary>
        /// The subsystem that was asked for, e.g. "sftp" or "ocpp@open.charging.cloud".
        /// </summary>
        public String  Subsystem  { get; }

        /// <summary>
        /// Create a new exception for a subsystem the peer refused.
        /// </summary>
        /// <param name="Subsystem">The subsystem that was asked for.</param>
        /// <param name="By">Who refused it: "server" or "peer".</param>
        public SshSubsystemRefusedException(String  Subsystem,
                                            String  By   = "server")

            : base($"The {By} refused the '{Subsystem}' subsystem.")

        {
            this.Subsystem = Subsystem;
        }

    }

}
