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

using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// What a DSO message is, from its QR bit and its MESSAGE ID (RFC 8490 §8.1).
    /// </summary>
    public enum DSOMessageKind
    {

        /// <summary>
        /// QR = 0 and a MESSAGE ID other than zero: it expects a response with
        /// the same MESSAGE ID.
        /// </summary>
        Request,

        /// <summary>
        /// QR = 0 and MESSAGE ID zero: no response, not even to an error
        /// (RFC 8490 §5.4.3).
        /// </summary>
        Unidirectional,

        /// <summary>
        /// QR = 1 and a MESSAGE ID other than zero: the response to the request
        /// with that MESSAGE ID.
        /// </summary>
        Response

    }


    /// <summary>
    /// Why a DSO message could not be read.
    /// </summary>
    public enum DSOParseErrors
    {

        /// <summary>
        /// Shorter than the twelve octets of a DNS header. Whether it is a DSO
        /// message at all cannot be told.
        /// </summary>
        TooShort,

        /// <summary>
        /// The OPCODE is not DSO (6). An ordinary DNS message, for an ordinary
        /// DNS parser.
        /// </summary>
        NotDSO,

        /// <summary>
        /// QR = 1 with MESSAGE ID zero, which RFC 8490 §8.1 calls invalid and a
        /// fatal error.
        /// </summary>
        ResponseWithoutMessageId,

        /// <summary>
        /// QDCOUNT, ANCOUNT, NSCOUNT or ARCOUNT is not zero. RFC 8490 §5.4: "a
        /// FORMERR MUST be returned" - which a request can be given; a
        /// unidirectional message gets no response, even to an error (§5.4.3),
        /// and a response cannot be answered either.
        /// </summary>
        NonZeroCount,

        /// <summary>
        /// A request or unidirectional message without a TLV. RFC 8490 §5.4.2:
        /// such a message "MUST contain at least one TLV"; without one it has no
        /// Primary TLV and therefore no operation to answer.
        /// </summary>
        MissingPrimaryTLV,

        /// <summary>
        /// The message ends inside a TLV: in its four header octets, or before
        /// the DSO-LENGTH octets its header announced.
        /// </summary>
        TruncatedTLV,

        /// <summary>
        /// A TLV of a known type with a length its type does not allow - a
        /// Keepalive that is not eight octets, a Retry Delay that is not four.
        /// </summary>
        InvalidTLVLength

    }


    /// <summary>
    /// Why a DSO message could not be read, and what of its header was readable.
    /// </summary>
    /// <param name="Error">Why it could not be read.</param>
    /// <param name="MessageId">The MESSAGE ID, when the header was there to read it.</param>
    /// <param name="Kind">Request, unidirectional or response, when the header said so.</param>
    public sealed record DSOParseFailure(DSOParseErrors   Error,
                                         UInt16           MessageId,
                                         DSOMessageKind?  Kind)
    {

        /// <summary>
        /// Whether RFC 8490 asks for a FORMERR response rather than the end of
        /// the connection: only for a request whose counts were not zero
        /// (§5.4). Everything else that fails here is a message a compliant peer
        /// never sends, which §5.3.1 calls a fatal error: the connection is
        /// aborted. <see cref="DSOParseErrors.NotDSO"/> is neither; it is simply
        /// not a DSO message.
        /// </summary>
        public Boolean AnswerWithFormatError
            => Error == DSOParseErrors.NonZeroCount &&
               Kind  == DSOMessageKind.Request;

    }


    /// <summary>
    /// A DNS Stateful Operations message (RFC 8490 §5.4): a DNS header with
    /// OPCODE 6 and all four counts zero, followed by TLVs instead of questions
    /// and records.
    /// </summary>
    /// <remarks>
    /// <para>
    /// This class reads and writes the message and nothing more. Which TLV may
    /// stand where, who may send what, and what happens on an error belongs to
    /// the DSO session on either end of a connection.
    /// </para>
    /// <para>
    /// The octets between OPCODE and RCODE - AA, TC, RD, RA, Z, AD, CD in an
    /// ordinary DNS header - are "Z bits" in a DSO message: written as zero and
    /// ignored when read (RFC 8490 §5.4.1). The RCODE is kept in every message:
    /// in a request it is zero and ignored, but in the unidirectional message
    /// that carries a Retry Delay it gives the reason the session ends.
    /// </para>
    /// <para>
    /// The bytes handled here are the DNS message itself, without the two-octet
    /// length that frames it on a stream (RFC 1035 §4.2.2).
    /// </para>
    /// </remarks>
    public sealed class DSOMessage
    {

        #region Data

        /// <summary>
        /// The twelve octets of a DNS header.
        /// </summary>
        public const Int32 HeaderLength = 12;

        #endregion

        #region Properties

        /// <summary>
        /// The MESSAGE ID: zero for a unidirectional message, otherwise the
        /// number that pairs a request with its response.
        /// </summary>
        public UInt16                 MessageId       { get; }

        /// <summary>
        /// Request, unidirectional message or response.
        /// </summary>
        public DSOMessageKind         Kind            { get; }

        /// <summary>
        /// The RCODE: the outcome in a response, the reason in a unidirectional
        /// Retry Delay message, otherwise zero.
        /// </summary>
        public DNSResponseCodes       ResponseCode    { get; }

        /// <summary>
        /// All TLVs, in the order they stand in the message.
        /// </summary>
        public IReadOnlyList<DSOTLV>  TLVs            { get; }

        /// <summary>
        /// The Primary TLV - the first TLV, which names the operation - of a
        /// request or a unidirectional message. Null for a response, whose TLVs
        /// can only be told apart against the request they answer (RFC 8490
        /// §5.4.2): a Response Primary TLV has the request's DSO-TYPE.
        /// </summary>
        public DSOTLV?                PrimaryTLV
            => Kind == DSOMessageKind.Response
                   ? null
                   : TLVs[0];

        /// <summary>
        /// The TLVs after the Primary TLV of a request or a unidirectional
        /// message; all TLVs of a response.
        /// </summary>
        public IEnumerable<DSOTLV>    AdditionalTLVs
            => Kind == DSOMessageKind.Response
                   ? TLVs
                   : TLVs.Skip(1);

        /// <summary>
        /// The length of this message on the wire, without the stream's length prefix.
        /// </summary>
        public Int32                  Length
            => HeaderLength + TLVs.Sum(tlv => tlv.Length);

        #endregion

        #region Constructor(s)

        private DSOMessage(UInt16                 MessageId,
                           DSOMessageKind         Kind,
                           DNSResponseCodes       ResponseCode,
                           IReadOnlyList<DSOTLV>  TLVs)
        {

            this.MessageId     = MessageId;
            this.Kind          = Kind;
            this.ResponseCode  = ResponseCode;
            this.TLVs          = TLVs;

        }

        #endregion


        #region (static) Request        (MessageId, PrimaryTLV, params AdditionalTLVs)

        /// <summary>
        /// Create a DSO request.
        /// </summary>
        /// <param name="MessageId">The MESSAGE ID; not zero, and not one of a request still waiting for its response on this connection (RFC 8490 §5.5.2).</param>
        /// <param name="PrimaryTLV">The Primary TLV, which names the operation.</param>
        /// <param name="AdditionalTLVs">Additional TLVs.</param>
        public static DSOMessage Request(UInt16           MessageId,
                                         DSOTLV           PrimaryTLV,
                                         params DSOTLV[]  AdditionalTLVs)
        {

            if (MessageId == 0)
                throw new ArgumentOutOfRangeException(nameof(MessageId), "A DSO request needs a MESSAGE ID other than zero; zero makes it a unidirectional message!");

            return Checked(new DSOMessage(
                               MessageId,
                               DSOMessageKind.Request,
                               DNSResponseCodes.NoError,
                               [ PrimaryTLV, .. AdditionalTLVs ]
                           ));

        }

        #endregion

        #region (static) Unidirectional (PrimaryTLV,               params AdditionalTLVs)

        /// <summary>
        /// Create a unidirectional DSO message: MESSAGE ID zero, RCODE zero, no response.
        /// </summary>
        /// <param name="PrimaryTLV">The Primary TLV, which names the operation.</param>
        /// <param name="AdditionalTLVs">Additional TLVs.</param>
        public static DSOMessage Unidirectional(DSOTLV           PrimaryTLV,
                                                params DSOTLV[]  AdditionalTLVs)

            => Unidirectional(PrimaryTLV,
                              DNSResponseCodes.NoError,
                              AdditionalTLVs);

        #endregion

        #region (static) Unidirectional (PrimaryTLV, ResponseCode, params AdditionalTLVs)

        /// <summary>
        /// Create a unidirectional DSO message: MESSAGE ID zero, no response.
        /// </summary>
        /// <param name="PrimaryTLV">The Primary TLV, which names the operation.</param>
        /// <param name="ResponseCode">The RCODE: zero, except for a Retry Delay, where it is the reason the session ends (RFC 8490 §7.2.1).</param>
        /// <param name="AdditionalTLVs">Additional TLVs.</param>
        public static DSOMessage Unidirectional(DSOTLV            PrimaryTLV,
                                                DNSResponseCodes  ResponseCode,
                                                params DSOTLV[]   AdditionalTLVs)

            => Checked(new DSOMessage(
                           0,
                           DSOMessageKind.Unidirectional,
                           CheckedResponseCode(ResponseCode),
                           [ PrimaryTLV, .. AdditionalTLVs ]
                       ));

        #endregion

        #region (static) Response       (MessageId, ResponseCode, params TLVs)

        /// <summary>
        /// Create a DSO response.
        /// </summary>
        /// <param name="MessageId">The MESSAGE ID of the request it answers.</param>
        /// <param name="ResponseCode">The outcome.</param>
        /// <param name="TLVs">The Response Primary TLVs, if the operation has any, then the Response Additional TLVs. A response may have none (RFC 8490 §5.4.2).</param>
        public static DSOMessage Response(UInt16            MessageId,
                                          DNSResponseCodes  ResponseCode,
                                          params DSOTLV[]   TLVs)
        {

            if (MessageId == 0)
                throw new ArgumentOutOfRangeException(nameof(MessageId), "A DSO response carries the MESSAGE ID of its request, which is never zero!");

            return Checked(new DSOMessage(
                               MessageId,
                               DSOMessageKind.Response,
                               CheckedResponseCode(ResponseCode),
                               [ .. TLVs ]
                           ));

        }

        #endregion

        #region WithPadding(BlockSize)

        /// <summary>
        /// This message with an Encryption Padding TLV appended that brings it
        /// onto the next multiple of the block size (RFC 8467, as RFC 8490 §7.3
        /// asks), or as close to it as 65 535 octets allow.
        /// </summary>
        /// <param name="BlockSize">The block length; RFC 8467 §4.1 recommends <see cref="DNSPadding.QueryBlockSize"/> for a client and <see cref="DNSPadding.ResponseBlockSize"/> for a server.</param>
        public DSOMessage WithPadding(UInt16 BlockSize)
        {

            var measuredLength = Length + DSOTLV.HeaderLength;

            if (measuredLength > UInt16.MaxValue)
                throw new InvalidOperationException($"A DSO message of {Length} octets has no room for an Encryption Padding TLV!");

            var octets = DNSPadding.OctetsFor(measuredLength, BlockSize, UInt16.MaxValue);

            return new DSOMessage(
                       MessageId,
                       Kind,
                       ResponseCode,
                       [ .. TLVs, new DSOEncryptionPaddingTLV(octets) ]
                   );

        }

        #endregion


        #region (static) IsDSO(Message)

        /// <summary>
        /// Whether a DNS message has OPCODE 6 and is therefore a DSO message for
        /// <see cref="TryParse"/>, not an ordinary one for the DNS parser.
        /// </summary>
        /// <param name="Message">The DNS message, without the stream's length prefix.</param>
        public static Boolean IsDSO(ReadOnlySpan<Byte> Message)

            => Message.Length >= HeaderLength &&
               ((Message[2] >> 3) & 0x0F) == (Byte) DNSOpcode.DSO;

        #endregion

        #region (static) TryParse(Message, out DSOMessage, out Failure)

        /// <summary>
        /// Read a DSO message.
        /// </summary>
        /// <param name="Message">The DNS message, without the stream's length prefix.</param>
        /// <param name="DSOMessage">The message, if it could be read.</param>
        /// <param name="Failure">Why it could not be read, and what of its header could, if it could not.</param>
        public static Boolean TryParse(ReadOnlySpan<Byte>                         Message,
                                       [NotNullWhen(true)]  out DSOMessage?       DSOMessage,
                                       [NotNullWhen(false)] out DSOParseFailure?  Failure)
        {

            DSOMessage = null;

            if (Message.Length < HeaderLength)
            {
                Failure = new DSOParseFailure(DSOParseErrors.TooShort, 0, null);
                return false;
            }

            var messageId     = BinaryPrimitives.ReadUInt16BigEndian(Message);
            var flags1        = Message[2];
            var flags2        = Message[3];

            if (((flags1 >> 3) & 0x0F) != (Byte) DNSOpcode.DSO)
            {
                Failure = new DSOParseFailure(DSOParseErrors.NotDSO, messageId, null);
                return false;
            }

            var isResponse    = (flags1 & 0x80) != 0;

            if (isResponse && messageId == 0)
            {
                Failure = new DSOParseFailure(DSOParseErrors.ResponseWithoutMessageId, messageId, null);
                return false;
            }

            var kind          = isResponse
                                    ? DSOMessageKind.Response
                                    : messageId == 0
                                          ? DSOMessageKind.Unidirectional
                                          : DSOMessageKind.Request;

            // Everything between OPCODE and RCODE is Z in a DSO message, and the
            // receiver "MUST" ignore it (RFC 8490 §5.4.1).
            var responseCode  = (DNSResponseCodes) (flags2 & 0x0F);

            if (BinaryPrimitives.ReadUInt16BigEndian(Message[4..])  != 0 ||
                BinaryPrimitives.ReadUInt16BigEndian(Message[6..])  != 0 ||
                BinaryPrimitives.ReadUInt16BigEndian(Message[8..])  != 0 ||
                BinaryPrimitives.ReadUInt16BigEndian(Message[10..]) != 0)
            {
                Failure = new DSOParseFailure(DSOParseErrors.NonZeroCount, messageId, kind);
                return false;
            }

            var tlvs          = new List<DSOTLV>();
            var position      = HeaderLength;

            while (position < Message.Length)
            {

                if (Message.Length - position < DSOTLV.HeaderLength)
                {
                    Failure = new DSOParseFailure(DSOParseErrors.TruncatedTLV, messageId, kind);
                    return false;
                }

                var type      = (DSOType) BinaryPrimitives.ReadUInt16BigEndian(Message[position..]);
                var length    = BinaryPrimitives.ReadUInt16BigEndian(Message[(position + 2)..]);

                position     += DSOTLV.HeaderLength;

                if (Message.Length - position < length)
                {
                    Failure = new DSOParseFailure(DSOParseErrors.TruncatedTLV, messageId, kind);
                    return false;
                }

                if (!DSOTLV.TryDecode(type, Message.Slice(position, length), out var tlv))
                {
                    Failure = new DSOParseFailure(DSOParseErrors.InvalidTLVLength, messageId, kind);
                    return false;
                }

                tlvs.Add(tlv);
                position     += length;

            }

            if (kind != DSOMessageKind.Response && tlvs.Count == 0)
            {
                Failure = new DSOParseFailure(DSOParseErrors.MissingPrimaryTLV, messageId, kind);
                return false;
            }

            DSOMessage  = new DSOMessage(messageId, kind, responseCode, tlvs);
            Failure     = null;
            return true;

        }

        #endregion

        #region ToByteArray()

        /// <summary>
        /// This message on the wire, without the stream's length prefix.
        /// </summary>
        public Byte[] ToByteArray()
        {

            var message = new Byte[Length];

            BinaryPrimitives.WriteUInt16BigEndian(message, MessageId);

            message[2] = (Byte) ((Kind == DSOMessageKind.Response ? 0x80 : 0x00) |
                                 ((Byte) DNSOpcode.DSO << 3));

            message[3] = (Byte) ((Int32) ResponseCode & 0x0F);

            // The four counts stay zero (RFC 8490 §5.4).

            var position = HeaderLength;

            foreach (var tlv in TLVs)
            {
                tlv.WriteTo(message.AsSpan(position));
                position += tlv.Length;
            }

            return message;

        }

        #endregion


        #region (private static) Checked(Message)

        private static DSOMessage Checked(DSOMessage Message)
        {

            if (Message.Length > UInt16.MaxValue)
                throw new ArgumentException($"A DSO message cannot be longer than the {UInt16.MaxValue} octets a stream's length prefix can announce, but is {Message.Length}!");

            return Message;

        }

        #endregion

        #region (private static) CheckedResponseCode(ResponseCode)

        /// <summary>
        /// A DSO message has no OPT record, so its RCODE is the four bits of the
        /// header and nothing more: BADVERS, BADCOOKIE and the other extended
        /// RCODEs do not fit.
        /// </summary>
        private static DNSResponseCodes CheckedResponseCode(DNSResponseCodes ResponseCode)
        {

            if ((Int32) ResponseCode is < 0 or > 0x0F)
                throw new ArgumentOutOfRangeException(nameof(ResponseCode), $"A DSO message has room for an RCODE of four bits only, not for {ResponseCode}!");

            return ResponseCode;

        }

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this DSO message.
        /// </summary>
        public override String ToString()

            => Kind switch {
                   DSOMessageKind.Request         => $"DSO request {MessageId}: {String.Join(", ", TLVs)}",
                   DSOMessageKind.Unidirectional  => $"DSO unidirectional{(ResponseCode == DNSResponseCodes.NoError ? "" : $" ({ResponseCode})")}: {String.Join(", ", TLVs)}",
                   _                              => $"DSO response {MessageId} {ResponseCode}{(TLVs.Count == 0 ? "" : $": {String.Join(", ", TLVs)}")}"
               };

        #endregion

    }

}
