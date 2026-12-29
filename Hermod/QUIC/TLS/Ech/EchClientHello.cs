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

using org.GraphDefined.Vanaheimr.Hermod.Quic.Core.Buffers;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Crypto;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Ech
{

    /// <summary>
    /// Whether a ClientHello carries the encrypted ClientHelloInner, or is it (RFC 9849 §5).
    /// </summary>
    internal enum EchClientHelloType : byte
    {
        Outer = 0,
        Inner = 1,
    }

    /// <summary>
    /// The payload of an <c>encrypted_client_hello</c> extension in a ClientHello (RFC 9849 §5):
    /// the inner variant is empty, the outer one says which configuration and cipher suite the
    /// ClientHelloInner is encrypted for, and carries it.
    /// </summary>
    internal sealed class EchClientHelloExtension
    {

        /// <summary>
        /// The payload of the extension in a ClientHelloInner.
        /// </summary>
        public static byte[] InnerPayload => [(byte)EchClientHelloType.Inner];

        public EchClientHelloType        Type        { get; private init; }
        public HpkeSymmetricCipherSuite  CipherSuite { get; private init; }
        public byte                      ConfigId    { get; private init; }
        public byte[]                    Enc         { get; private init; } = [];
        public byte[]                    Payload     { get; private init; } = [];

        /// <summary>
        /// The payload of the outer variant.
        /// </summary>
        public static byte[] Outer(HpkeSymmetricCipherSuite cipherSuite, byte configId, ReadOnlySpan<byte> enc, ReadOnlySpan<byte> payload)
        {
            var w = new BufferWriter(16 + enc.Length + payload.Length);
            try
            {
                w.WriteByte((byte)EchClientHelloType.Outer);
                w.WriteUInt16((ushort)cipherSuite.Kdf);
                w.WriteUInt16((ushort)cipherSuite.Aead);
                w.WriteByte(configId);
                int e = TlsWriter.BeginVector(ref w, 2);
                w.WriteBytes(enc);
                TlsWriter.EndVector(ref w, e, 2);
                int p = TlsWriter.BeginVector(ref w, 2);
                w.WriteBytes(payload);
                TlsWriter.EndVector(ref w, p, 2);
                return w.WrittenSpan.ToArray();
            }
            finally
            {
                w.Dispose();
            }
        }

        /// <summary>
        /// Reads the payload of the extension. A type other than outer and inner is refused with
        /// illegal_parameter (§7), a payload that does not parse - or does not fill the extension -
        /// with decode_error.
        /// </summary>
        public static EchClientHelloExtension Parse(ReadOnlySpan<byte> data)
        {
            var r = new BufferReader(data);
            if (!r.TryReadByte(out byte type))
                throw new TlsHandshakeException(TlsAlert.DecodeError, "An empty encrypted_client_hello extension.");

            switch ((EchClientHelloType)type)
            {
                case EchClientHelloType.Inner:
                    if (!r.IsEmpty)
                        throw new TlsHandshakeException(TlsAlert.DecodeError, "The inner encrypted_client_hello extension is not empty.");
                    return new EchClientHelloExtension { Type = EchClientHelloType.Inner };

                case EchClientHelloType.Outer:
                    if (!r.TryReadUInt16(out ushort kdf) ||
                        !r.TryReadUInt16(out ushort aead) ||
                        !r.TryReadByte(out byte configId) ||
                        !r.TryReadUInt16(out ushort encLength) ||
                        !r.TryReadBytes(encLength, out ReadOnlySpan<byte> enc) ||
                        !r.TryReadUInt16(out ushort payloadLength) || payloadLength == 0 ||
                        !r.TryReadBytes(payloadLength, out ReadOnlySpan<byte> payload) ||
                        !r.IsEmpty)
                        throw new TlsHandshakeException(TlsAlert.DecodeError, "A malformed outer encrypted_client_hello extension.");
                    return new EchClientHelloExtension
                    {
                        Type        = EchClientHelloType.Outer,
                        CipherSuite = new HpkeSymmetricCipherSuite((HpkeKdfId)kdf, (HpkeAeadId)aead),
                        ConfigId    = configId,
                        Enc         = enc.ToArray(),
                        Payload     = payload.ToArray(),
                    };

                default:
                    throw new TlsHandshakeException(TlsAlert.IllegalParameter, $"An encrypted_client_hello extension of the unknown type {type}.");
            }
        }

    }

    /// <summary>
    /// One extension in a ClientHello, by its place in the message: where its type field starts,
    /// and how long it is with its four bytes of type and length.
    /// </summary>
    internal readonly record struct TlsExtensionPosition(ushort Type, int Start, int Length)
    {
        public int DataStart  => Start + 4;
        public int DataLength => Length - 4;
        public int End        => Start + Length;
    }

    /// <summary>
    /// Where the fields of a ClientHello body are (RFC 8446 §4.1.2), so that ECH can take one apart
    /// and put it together again without parsing what it does not touch. Offsets count from the
    /// start of the span the layout was read from.
    /// </summary>
    internal sealed class ClientHelloLayout
    {

        /// <summary>
        /// The offset of the legacy_session_id length byte.
        /// </summary>
        public int SessionIdStart { get; private init; }

        /// <summary>
        /// The offset just after legacy_session_id: cipher_suites follow.
        /// </summary>
        public int SessionIdEnd { get; private init; }

        /// <summary>
        /// The offset of the extensions' two-byte length.
        /// </summary>
        public int ExtensionsStart { get; private init; }

        /// <summary>
        /// The offset just after the last extension, where the ClientHello ends.
        /// </summary>
        public int End { get; private init; }

        public IReadOnlyList<TlsExtensionPosition> Extensions { get; private init; } = [];

        public TlsExtensionPosition? Find(ushort type)
        {
            foreach (TlsExtensionPosition extension in Extensions)
                if (extension.Type == type)
                    return extension;
            return null;
        }

        /// <summary>
        /// Reads the layout of a ClientHello body that starts at <paramref name="start"/>. What
        /// follows the extensions is not looked at - in an EncodedClientHelloInner that is the
        /// padding. False for a body that does not parse, or names an extension twice (RFC 8446 §4.2).
        /// </summary>
        public static bool TryRead(ReadOnlySpan<byte> buffer, int start, out ClientHelloLayout? layout)
        {
            layout = null;
            var r = new BufferReader(buffer[start..]);

            if (!r.TrySkip(2 + 32))                                                    // legacy_version, random
                return false;
            int sessionIdStart = start + r.Position;
            if (!r.TryReadByte(out byte sessionIdLength) || sessionIdLength > 32 || !r.TrySkip(sessionIdLength))
                return false;
            int sessionIdEnd = start + r.Position;
            if (!r.TryReadUInt16(out ushort cipherSuitesLength) || cipherSuitesLength < 2 || (cipherSuitesLength & 1) != 0 ||
                !r.TrySkip(cipherSuitesLength) ||
                !r.TryReadByte(out byte compressionLength) || compressionLength < 1 || !r.TrySkip(compressionLength))
                return false;

            int extensionsStart = start + r.Position;
            if (!r.TryReadUInt16(out ushort extensionsLength) || !r.TryReadBytes(extensionsLength, out ReadOnlySpan<byte> extensions))
                return false;

            var positions = new List<TlsExtensionPosition>();
            var types = new HashSet<ushort>();
            var e = new BufferReader(extensions);
            while (!e.IsEmpty)
            {
                int at = extensionsStart + 2 + e.Position;
                if (!e.TryReadUInt16(out ushort type) ||
                    !e.TryReadUInt16(out ushort length) ||
                    !e.TrySkip(length) ||
                    !types.Add(type))
                    return false;
                positions.Add(new TlsExtensionPosition(type, at, 4 + length));
            }

            layout = new ClientHelloLayout
            {
                SessionIdStart  = sessionIdStart,
                SessionIdEnd    = sessionIdEnd,
                ExtensionsStart = extensionsStart,
                End             = start + r.Position,
                Extensions      = positions,
            };
            return true;
        }

        /// <summary>
        /// Reads the layout of a whole ClientHello handshake message, which the body has to fill.
        /// </summary>
        public static bool TryReadMessage(ReadOnlySpan<byte> message, out ClientHelloLayout? layout)
        {
            layout = null;
            if (message.Length < 4 || message[0] != (byte)HandshakeType.ClientHello ||
                ((message[1] << 16) | (message[2] << 8) | message[3]) != message.Length - 4)
                return false;
            return TryRead(message, 4, out layout) && layout!.End == message.Length;
        }

    }

    /// <summary>
    /// What both sides of ECH do with ClientHellos (RFC 9849 §5, §6.1, §7): encode a ClientHelloInner
    /// for encryption, rebuild it from what was decrypted, and confirm that it was.
    /// </summary>
    internal static class EchCodec
    {

        /// <summary>
        /// The label of <c>accept_confirmation</c> in a ServerHello (§7.2).
        /// </summary>
        public const string AcceptConfirmationLabel = "ech accept confirmation";

        /// <summary>
        /// The label of <c>hrr_accept_confirmation</c> in a HelloRetryRequest (§7.2.1).
        /// </summary>
        public const string HelloRetryRequestConfirmationLabel = "hrr ech accept confirmation";

        /// <summary>
        /// Where the eight bytes of <c>accept_confirmation</c> are in a ServerHello message: the last
        /// of its random, after the handshake header and legacy_version.
        /// </summary>
        public const int AcceptConfirmationOffset = 4 + 2 + 24;

        public const int ConfirmationLength = 8;

        /// <summary>
        /// The tag every AEAD of HPKE adds (RFC 9180 §7.3): AES-128-GCM, AES-256-GCM and
        /// ChaCha20-Poly1305 alike.
        /// </summary>
        public const int AeadTagLength = 16;

        /// <summary>
        /// The info of the HPKE context (§6.1): "tls ech", a zero byte, and the ECHConfig as it came.
        /// </summary>
        public static byte[] HpkeInfo(EchConfig config)
            => [.. "tls ech\0"u8, .. config.Encoded.Span];

        #region Encode (client, §5.1, §6.1.3)

        /// <summary>
        /// The EncodedClientHelloInner of a ClientHelloInner message: its body with an empty
        /// legacy_session_id, the extensions of <paramref name="fromOuter"/> - which have to stand
        /// together in it, and in this order in the ClientHelloOuter - replaced by one
        /// <c>ech_outer_extensions</c>, and padded as §6.1.3 recommends.
        /// </summary>
        public static byte[] EncodeInner(ReadOnlySpan<byte> innerMessage, IReadOnlyList<ushort> fromOuter, byte maximumNameLength)
        {
            if (!ClientHelloLayout.TryReadMessage(innerMessage, out ClientHelloLayout? layout))
                throw new ArgumentException("Not a ClientHello.", nameof(innerMessage));

            var referenced = layout!.Extensions.Where(extension => fromOuter.Contains(extension.Type)).ToList();

            var w = new BufferWriter(innerMessage.Length + 64);
            try
            {
                w.WriteBytes(innerMessage[4..layout.SessionIdStart]);                  // legacy_version, random
                w.WriteByte(0);                                                        // legacy_session_id: empty
                w.WriteBytes(innerMessage[layout.SessionIdEnd..layout.ExtensionsStart]); // cipher_suites, compression

                int extensions = TlsWriter.BeginVector(ref w, 2);
                for (int i = 0; i < layout.Extensions.Count; i++)
                {
                    TlsExtensionPosition extension = layout.Extensions[i];
                    if (referenced.Count > 0 && extension == referenced[0])
                    {
                        for (int j = 0; j < referenced.Count; j++)
                            if (layout.Extensions[i + j] != referenced[j])
                                throw new ArgumentException("The extensions taken from the ClientHelloOuter must stand together.", nameof(fromOuter));

                        w.WriteUInt16((ushort)ExtensionType.EchOuterExtensions);
                        int data = TlsWriter.BeginVector(ref w, 2);
                        int list = TlsWriter.BeginVector(ref w, 1);
                        foreach (TlsExtensionPosition outer in referenced)
                            w.WriteUInt16(outer.Type);
                        TlsWriter.EndVector(ref w, list, 1);
                        TlsWriter.EndVector(ref w, data, 2);

                        i += referenced.Count - 1;
                        continue;
                    }
                    w.WriteBytes(innerMessage.Slice(extension.Start, extension.Length));
                }
                TlsWriter.EndVector(ref w, extensions, 2);

                // §6.1.3: pad the name up to maximum_name_length, then everything to a multiple of 32.
                int nameLength = ServerNameLength(innerMessage, layout);
                int padding = nameLength >= 0
                    ? Math.Max(0, maximumNameLength - nameLength)
                    : maximumNameLength + 9;
                int length = w.Length + padding;
                padding += 31 - ((length - 1) % 32);
                w.WriteRepeated(0, padding);

                return w.WrittenSpan.ToArray();
            }
            finally
            {
                w.Dispose();
            }
        }

        /// <summary>
        /// The length of the first host name in the server_name extension, or -1 without one.
        /// </summary>
        private static int ServerNameLength(ReadOnlySpan<byte> message, ClientHelloLayout layout)
        {
            if (layout.Find((ushort)ExtensionType.ServerName) is not { } sni)
                return -1;
            var r = new BufferReader(message.Slice(sni.DataStart, sni.DataLength));
            return r.TryReadUInt16(out _) && r.TryReadByte(out _) && r.TryReadUInt16(out ushort length)
                ? length
                : -1;
        }

        #endregion

        #region Decode (server, §5.1)

        /// <summary>
        /// Rebuilds the ClientHelloInner message from a decrypted EncodedClientHelloInner and the
        /// ClientHelloOuter it came in (§5.1): the legacy_session_id of the outer, and in place of
        /// <c>ech_outer_extensions</c> the extensions it names, taken from the outer. In linear time:
        /// the extensions named have to appear in the outer in their order, so one pass over the
        /// outer finds them all. Throws <see cref="TlsHandshakeException"/> with illegal_parameter
        /// for padding that is not zeros and for each of the §5.1 violations, and with decode_error
        /// for what does not parse.
        /// </summary>
        public static byte[] DecodeInner(ReadOnlySpan<byte> encoded, ReadOnlySpan<byte> outerMessage, ClientHelloLayout outer)
        {
            if (!ClientHelloLayout.TryRead(encoded, 0, out ClientHelloLayout? layout))
                throw new TlsHandshakeException(TlsAlert.DecodeError, "The EncodedClientHelloInner does not parse.");

            foreach (byte b in encoded[layout!.End..])
                if (b != 0)
                    throw new TlsHandshakeException(TlsAlert.IllegalParameter, "The padding of the EncodedClientHelloInner is not all zeros.");
            if (layout.SessionIdEnd - layout.SessionIdStart != 1)
                throw new TlsHandshakeException(TlsAlert.IllegalParameter, "The EncodedClientHelloInner carries a legacy_session_id.");

            var w = new BufferWriter(outerMessage.Length + encoded.Length);
            try
            {
                w.WriteByte((byte)HandshakeType.ClientHello);
                int body = TlsWriter.BeginVector(ref w, 3);

                w.WriteBytes(encoded[..layout.SessionIdStart]);                             // legacy_version, random
                w.WriteBytes(outerMessage[outer.SessionIdStart..outer.SessionIdEnd]);       // legacy_session_id of the outer
                w.WriteBytes(encoded[layout.SessionIdEnd..layout.ExtensionsStart]);

                int extensions = TlsWriter.BeginVector(ref w, 2);
                int cursor = 0;                                                             // the next outer extension to look at
                foreach (TlsExtensionPosition extension in layout.Extensions)
                {
                    if (extension.Type != (ushort)ExtensionType.EchOuterExtensions)
                    {
                        w.WriteBytes(encoded.Slice(extension.Start, extension.Length));
                        continue;
                    }

                    var r = new BufferReader(encoded.Slice(extension.DataStart, extension.DataLength));
                    if (!r.TryReadByte(out byte listLength) || listLength < 2 || listLength > 254 || (listLength & 1) != 0 ||
                        listLength != r.Remaining)
                        throw new TlsHandshakeException(TlsAlert.DecodeError, "A malformed ech_outer_extensions.");

                    while (!r.IsEmpty)
                    {
                        ushort type = r.ReadUInt16();
                        if (type == (ushort)ExtensionType.EncryptedClientHello)
                            throw new TlsHandshakeException(TlsAlert.IllegalParameter, "ech_outer_extensions names encrypted_client_hello.");

                        // Forward only: an extension named twice, or out of the outer's order, or not
                        // in the outer at all, is not found past the cursor.
                        while (cursor < outer.Extensions.Count && outer.Extensions[cursor].Type != type)
                            cursor++;
                        if (cursor == outer.Extensions.Count)
                            throw new TlsHandshakeException(TlsAlert.IllegalParameter,
                                                            $"ech_outer_extensions names extension {type}, which the ClientHelloOuter does not have where it is named.");

                        TlsExtensionPosition taken = outer.Extensions[cursor++];
                        w.WriteBytes(outerMessage.Slice(taken.Start, taken.Length));
                    }
                }
                TlsWriter.EndVector(ref w, extensions, 2);
                TlsWriter.EndVector(ref w, body, 3);

                byte[] inner = w.WrittenSpan.ToArray();
                // An extension the inner has itself and takes from the outer as well is in it twice.
                if (!ClientHelloLayout.TryReadMessage(inner, out _))
                    throw new TlsHandshakeException(TlsAlert.IllegalParameter, "The ClientHelloInner names an extension twice.");
                return inner;
            }
            finally
            {
                w.Dispose();
            }
        }

        #endregion

        #region The ClientHelloOuter

        /// <summary>
        /// Where the payload of the outer encrypted_client_hello extension is in a ClientHelloOuter
        /// message: it ends the extension.
        /// </summary>
        public static (int Offset, int Length) PayloadPosition(ClientHelloLayout outer, int payloadLength)
        {
            TlsExtensionPosition ech = outer.Find((ushort)ExtensionType.EncryptedClientHello)
                                       ?? throw new ArgumentException("The ClientHelloOuter has no encrypted_client_hello.", nameof(outer));
            return (ech.End - payloadLength, payloadLength);
        }

        /// <summary>
        /// The ClientHelloOuterAAD (§5.2): the ClientHelloOuter without its handshake header, the
        /// payload replaced by as many zeros.
        /// </summary>
        public static byte[] OuterAad(ReadOnlySpan<byte> outerMessage, int payloadOffset, int payloadLength)
        {
            byte[] aad = outerMessage[4..].ToArray();
            aad.AsSpan(payloadOffset - 4, payloadLength).Clear();
            return aad;
        }

        #endregion

        #region Confirmation (§7.2, §7.2.1)

        /// <summary>
        /// <c>HKDF-Expand-Label(HKDF-Extract(0, ClientHelloInner.random), label, transcript, 8)</c>,
        /// with the hash of the negotiated cipher suite.
        /// </summary>
        public static byte[] Confirmation(KeySchedule keySchedule, ReadOnlySpan<byte> innerRandom, string label, ReadOnlySpan<byte> transcriptHash)
        {
            byte[] secret = TlsHkdf.Extract(keySchedule.Hash, new byte[keySchedule.HashLength], innerRandom);
            return TlsHkdf.ExpandLabel(keySchedule.Hash, secret, label, transcriptHash, ConfirmationLength);
        }

        /// <summary>
        /// A copy of a ServerHello with the last eight bytes of its random zeroed, as the
        /// confirmation is computed over it.
        /// </summary>
        public static byte[] WithoutAcceptConfirmation(ReadOnlySpan<byte> serverHello)
        {
            byte[] copy = serverHello.ToArray();
            copy.AsSpan(AcceptConfirmationOffset, ConfirmationLength).Clear();
            return copy;
        }

        /// <summary>
        /// Constant-time comparison of a confirmation computed with one received.
        /// </summary>
        public static bool Confirms(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> received)
            => received.Length == ConfirmationLength && CryptographicOperations.FixedTimeEquals(expected, received);

        #endregion

    }

}
