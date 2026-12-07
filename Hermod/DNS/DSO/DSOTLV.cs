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
    /// One TLV of a DNS Stateful Operations message (RFC 8490 §5.4.4): a 16-bit
    /// DSO-TYPE, a 16-bit DSO-LENGTH and that many octets of DSO-DATA.
    /// </summary>
    /// <remarks>
    /// A TLV of a type this library knows is read as its own class
    /// (<see cref="DSOKeepaliveTLV"/>, <see cref="DSORetryDelayTLV"/>,
    /// <see cref="DSOEncryptionPaddingTLV"/>, and of DNS Push
    /// <see cref="DSOSubscribeTLV"/>, <see cref="DSOUnsubscribeTLV"/>,
    /// <see cref="DSOReconfirmTLV"/> where their data can be read); every other
    /// one is read as this class and keeps its data as it came. Whether an unknown TLV is an error
    /// depends on where it stands, which is for the session to decide: as the
    /// Primary TLV of a request it is answered with DSOTYPENI, as an Additional
    /// TLV it is ignored (RFC 8490 §5.4.5).
    /// </remarks>
    public class DSOTLV
    {

        #region Data

        /// <summary>
        /// The four octets of DSO-TYPE and DSO-LENGTH in front of the data.
        /// </summary>
        public const Int32 HeaderLength = 4;

        private readonly Byte[] data;

        #endregion

        #region Properties

        /// <summary>
        /// The DSO-TYPE.
        /// </summary>
        public DSOType               Type    { get; }

        /// <summary>
        /// The DSO-DATA.
        /// </summary>
        public ReadOnlyMemory<Byte>  Data
            => data;

        /// <summary>
        /// The length of this TLV on the wire: its header and its data.
        /// </summary>
        public Int32                 Length
            => HeaderLength + data.Length;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a DSO TLV of any type from its data.
        /// </summary>
        /// <param name="Type">The DSO-TYPE.</param>
        /// <param name="Data">The DSO-DATA; at most 65 535 octets, as DSO-LENGTH has 16 bits.</param>
        public DSOTLV(DSOType               Type,
                      ReadOnlySpan<Byte>    Data)
        {

            if (Data.Length > UInt16.MaxValue)
                throw new ArgumentOutOfRangeException(nameof(Data), $"The data of a DSO TLV cannot be longer than {UInt16.MaxValue} octets, but is {Data.Length}!");

            this.Type  = Type;
            this.data  = Data.ToArray();

        }

        #endregion


        #region (static) TryDecode(Type, Data, out TLV)

        /// <summary>
        /// Read the data of a TLV as the class of its type.
        /// </summary>
        /// <param name="Type">The DSO-TYPE.</param>
        /// <param name="Data">The DSO-DATA.</param>
        /// <param name="TLV">The TLV; of a known type as its own class, of any other type as <see cref="DSOTLV"/>.</param>
        /// <returns>
        /// False when a TLV of a known type has a length its type does not allow -
        /// a Keepalive that is not eight octets, a Retry Delay that is not four.
        /// RFC 8490 names no answer to that; a peer that sends one is not
        /// compliant, which §5.3.1 calls a fatal error.
        /// </returns>
        public static Boolean TryDecode(DSOType                          Type,
                                        ReadOnlySpan<Byte>               Data,
                                        [NotNullWhen(true)] out DSOTLV?  TLV)
        {

            switch (Type)
            {

                case DSOType.Keepalive:
                    if (Data.Length != DSOKeepaliveTLV.DataLength)
                    {
                        TLV = null;
                        return false;
                    }
                    TLV = new DSOKeepaliveTLV(
                              BinaryPrimitives.ReadUInt32BigEndian(Data),
                              BinaryPrimitives.ReadUInt32BigEndian(Data[4..])
                          );
                    return true;

                case DSOType.RetryDelay:
                    if (Data.Length != DSORetryDelayTLV.DataLength)
                    {
                        TLV = null;
                        return false;
                    }
                    TLV = new DSORetryDelayTLV(
                              BinaryPrimitives.ReadUInt32BigEndian(Data)
                          );
                    return true;

                case DSOType.EncryptionPadding:
                    TLV = new DSOEncryptionPaddingTLV(Data);
                    return true;

                // What cannot be read of these stays a plain TLV: a SUBSCRIBE that
                // cannot is answered FORMERR (RFC 8765 §6.2.2), not a fatal error.
                case DSOType.Subscribe when DSOSubscribeTLV.TryRead(Data, out var subscribe):
                    TLV = subscribe;
                    return true;

                case DSOType.Unsubscribe when DSOUnsubscribeTLV.TryRead(Data, out var unsubscribe):
                    TLV = unsubscribe;
                    return true;

                case DSOType.Reconfirm when DSOReconfirmTLV.TryRead(Data, out var reconfirm):
                    TLV = reconfirm;
                    return true;

                default:
                    TLV = new DSOTLV(Type, Data);
                    return true;

            }

        }

        #endregion

        #region WriteTo(Buffer)

        /// <summary>
        /// Write this TLV into the given buffer, which must hold <see cref="Length"/> octets.
        /// </summary>
        /// <param name="Buffer">The buffer to write to.</param>
        public void WriteTo(Span<Byte> Buffer)
        {

            BinaryPrimitives.WriteUInt16BigEndian(Buffer,       (UInt16) Type);
            BinaryPrimitives.WriteUInt16BigEndian(Buffer[2..],  (UInt16) data.Length);

            data.CopyTo(Buffer[HeaderLength..]);

        }

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this TLV.
        /// </summary>
        public override String ToString()

            => Enum.IsDefined(Type)
                   ? $"{Type} ({data.Length} octets)"
                   : $"DSO-TYPE 0x{(UInt16) Type:X4} ({data.Length} octets)";

        #endregion

    }


    /// <summary>
    /// The Keepalive TLV (RFC 8490 §7.1): the inactivity timeout and the
    /// keepalive interval of a DSO session, each in milliseconds.
    /// </summary>
    /// <remarks>
    /// <para>
    /// In a client's request the two values are what the client would like; in
    /// the server's response they are what the client "MUST respect" from then
    /// on (§7.1). A server may also send this TLV unannounced, as a
    /// unidirectional message, to change them.
    /// </para>
    /// <para>
    /// 0xFFFFFFFF means infinity (§6.4.2, §6.5.2), shown here as
    /// <see cref="Timeout.InfiniteTimeSpan"/>. The keepalive interval may not be
    /// below ten seconds (§6.5.2); this class carries whatever value it is given
    /// so that a session can see a value that breaks the rule and act on it.
    /// </para>
    /// </remarks>
    public sealed class DSOKeepaliveTLV : DSOTLV
    {

        #region Data

        /// <summary>
        /// The length of the data of a Keepalive TLV: two 32-bit values.
        /// </summary>
        public const Int32 DataLength = 8;

        /// <summary>
        /// The wire value that means "infinity" (RFC 8490 §6.4.2, §6.5.2).
        /// </summary>
        public const UInt32 Infinity = UInt32.MaxValue;

        /// <summary>
        /// The smallest keepalive interval a server may grant (RFC 8490 §6.5.2:
        /// "MUST NOT be less than ten seconds").
        /// </summary>
        public static readonly TimeSpan MinimumKeepaliveInterval = TimeSpan.FromSeconds(10);

        #endregion

        #region Properties

        /// <summary>
        /// The inactivity timeout in milliseconds as on the wire;
        /// <see cref="Infinity"/> for none.
        /// </summary>
        public UInt32    InactivityTimeoutMilliseconds    { get; }

        /// <summary>
        /// The keepalive interval in milliseconds as on the wire;
        /// <see cref="Infinity"/> for none.
        /// </summary>
        public UInt32    KeepaliveIntervalMilliseconds    { get; }

        /// <summary>
        /// The inactivity timeout; <see cref="Timeout.InfiniteTimeSpan"/> for infinity.
        /// </summary>
        public TimeSpan  InactivityTimeout
            => ToTimeSpan(InactivityTimeoutMilliseconds);

        /// <summary>
        /// The keepalive interval; <see cref="Timeout.InfiniteTimeSpan"/> for infinity.
        /// </summary>
        public TimeSpan  KeepaliveInterval
            => ToTimeSpan(KeepaliveIntervalMilliseconds);

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a Keepalive TLV from the values on the wire.
        /// </summary>
        /// <param name="InactivityTimeoutMilliseconds">The inactivity timeout in milliseconds; <see cref="Infinity"/> for none.</param>
        /// <param name="KeepaliveIntervalMilliseconds">The keepalive interval in milliseconds; <see cref="Infinity"/> for none.</param>
        public DSOKeepaliveTLV(UInt32 InactivityTimeoutMilliseconds,
                               UInt32 KeepaliveIntervalMilliseconds)

            : base(DSOType.Keepalive,
                   Serialize(InactivityTimeoutMilliseconds,
                             KeepaliveIntervalMilliseconds))

        {
            this.InactivityTimeoutMilliseconds  = InactivityTimeoutMilliseconds;
            this.KeepaliveIntervalMilliseconds  = KeepaliveIntervalMilliseconds;
        }

        /// <summary>
        /// Create a Keepalive TLV.
        /// </summary>
        /// <param name="InactivityTimeout">The inactivity timeout; <see cref="Timeout.InfiniteTimeSpan"/> for none.</param>
        /// <param name="KeepaliveInterval">The keepalive interval; <see cref="Timeout.InfiniteTimeSpan"/> for none.</param>
        public DSOKeepaliveTLV(TimeSpan InactivityTimeout,
                               TimeSpan KeepaliveInterval)

            : this(ToMilliseconds(InactivityTimeout, nameof(InactivityTimeout)),
                   ToMilliseconds(KeepaliveInterval, nameof(KeepaliveInterval)))

        { }

        #endregion


        #region (internal static) ToMilliseconds(TimeSpan, ParameterName)

        /// <summary>
        /// A time span as the 32-bit milliseconds of a DSO TLV. Infinity is
        /// 0xFFFFFFFF; a finite value is capped one below it, so that a long but
        /// finite time never turns into infinity on the wire (§6.4.2: "the
        /// largest finite value is 0xFFFFFFFE").
        /// </summary>
        internal static UInt32 ToMilliseconds(TimeSpan  Value,
                                              String    ParameterName)
        {

            if (Value == Timeout.InfiniteTimeSpan)
                return Infinity;

            if (Value < TimeSpan.Zero)
                throw new ArgumentOutOfRangeException(ParameterName, $"A DSO time cannot be negative, but is {Value}!");

            return (UInt32) Math.Min(Math.Ceiling(Value.TotalMilliseconds), Infinity - 1);

        }

        #endregion

        #region (private static) ToTimeSpan(Milliseconds)

        private static TimeSpan ToTimeSpan(UInt32 Milliseconds)

            => Milliseconds == Infinity
                   ? Timeout.InfiniteTimeSpan
                   : TimeSpan.FromMilliseconds(Milliseconds);

        #endregion

        #region (private static) Serialize(InactivityTimeout, KeepaliveInterval)

        private static Byte[] Serialize(UInt32 InactivityTimeout,
                                        UInt32 KeepaliveInterval)
        {

            var data = new Byte[DataLength];

            BinaryPrimitives.WriteUInt32BigEndian(data,           InactivityTimeout);
            BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(4), KeepaliveInterval);

            return data;

        }

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this Keepalive TLV.
        /// </summary>
        public override String ToString()

            => $"Keepalive inactivity={Show(InactivityTimeoutMilliseconds)}, interval={Show(KeepaliveIntervalMilliseconds)}";

        private static String Show(UInt32 Milliseconds)

            => Milliseconds == Infinity
                   ? "infinite"
                   : $"{Milliseconds} ms";

        #endregion

    }


    /// <summary>
    /// The Retry Delay TLV (RFC 8490 §7.2): how long, in milliseconds, a client
    /// waits before it reconnects to this server or repeats a failed operation.
    /// </summary>
    /// <remarks>
    /// As the Primary TLV of a unidirectional message from the server it ends the
    /// session, and the message's RCODE gives the reason (§7.2.1). As a Response
    /// Additional TLV it applies to the one operation that failed (§7.2.2). A
    /// client never sends it as a Primary TLV. Unlike the Keepalive TLV,
    /// 0xFFFFFFFF is not infinity here but just under 50 days (§6.6.3).
    /// </remarks>
    public sealed class DSORetryDelayTLV : DSOTLV
    {

        #region Data

        /// <summary>
        /// The length of the data of a Retry Delay TLV: one 32-bit value.
        /// </summary>
        public const Int32 DataLength = 4;

        #endregion

        #region Properties

        /// <summary>
        /// The delay in milliseconds as on the wire.
        /// </summary>
        public UInt32    DelayMilliseconds    { get; }

        /// <summary>
        /// The delay.
        /// </summary>
        public TimeSpan  Delay
            => TimeSpan.FromMilliseconds(DelayMilliseconds);

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a Retry Delay TLV from the value on the wire.
        /// </summary>
        /// <param name="DelayMilliseconds">The delay in milliseconds.</param>
        public DSORetryDelayTLV(UInt32 DelayMilliseconds)

            : base(DSOType.RetryDelay,
                   Serialize(DelayMilliseconds))

        {
            this.DelayMilliseconds = DelayMilliseconds;
        }

        /// <summary>
        /// Create a Retry Delay TLV.
        /// </summary>
        /// <param name="Delay">The delay; capped at 0xFFFFFFFF milliseconds.</param>
        public DSORetryDelayTLV(TimeSpan Delay)

            : this(Delay < TimeSpan.Zero
                       ? throw new ArgumentOutOfRangeException(nameof(Delay), $"A retry delay cannot be negative, but is {Delay}!")
                       : (UInt32) Math.Min(Math.Ceiling(Delay.TotalMilliseconds), UInt32.MaxValue))

        { }

        #endregion


        #region (private static) Serialize(DelayMilliseconds)

        private static Byte[] Serialize(UInt32 DelayMilliseconds)
        {

            var data = new Byte[DataLength];

            BinaryPrimitives.WriteUInt32BigEndian(data, DelayMilliseconds);

            return data;

        }

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this Retry Delay TLV.
        /// </summary>
        public override String ToString()
            => $"RetryDelay {DelayMilliseconds} ms";

        #endregion

    }


    /// <summary>
    /// The Encryption Padding TLV (RFC 8490 §7.3): octets that hide the length
    /// of a message, only ever as an Additional or Response Additional TLV and
    /// only on an encrypted connection.
    /// </summary>
    /// <remarks>
    /// The octets "SHOULD be set to 0x00", but those of any value "MUST be
    /// accepted" (§7.3), so the data is kept as received. A request that carries
    /// padding must be answered with a response that carries padding too.
    /// </remarks>
    public sealed class DSOEncryptionPaddingTLV : DSOTLV
    {

        #region Constructor(s)

        /// <summary>
        /// Create an Encryption Padding TLV of the given number of zero octets.
        /// </summary>
        /// <param name="PaddingLength">The number of padding octets; zero still makes a TLV of four octets.</param>
        public DSOEncryptionPaddingTLV(UInt16 PaddingLength)

            : base(DSOType.EncryptionPadding,
                   new Byte[PaddingLength])

        { }

        /// <summary>
        /// Create an Encryption Padding TLV from received padding octets.
        /// </summary>
        /// <param name="Padding">The padding octets, of any value.</param>
        public DSOEncryptionPaddingTLV(ReadOnlySpan<Byte> Padding)

            : base(DSOType.EncryptionPadding,
                   Padding)

        { }

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this Encryption Padding TLV.
        /// </summary>
        public override String ToString()
            => $"EncryptionPadding {Data.Length} octets";

        #endregion

    }

}
