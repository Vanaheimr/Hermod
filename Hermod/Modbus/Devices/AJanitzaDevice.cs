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

using System.Text;
using System.Buffers.Binary;

using SunSpecModbusTCPClient = org.GraphDefined.Vanaheimr.Hermod.SunSpecModbusTLS.Common.ModbusTCPClient;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Modbus
{

    /// <summary>
    /// A snapshot of the primary 3-phase electrical measurements read from a Janitza power meter.
    /// </summary>
    public readonly record struct JanitzaMeasurement(
        DateTimeOffset  SysTime,
        Single          U1,
        Single          U2,
        Single          U3,
        Single          I1,
        Single          I2,
        Single          I3,
        Single          CosPhi1,
        Single          CosPhi2,
        Single          CosPhi3,
        Single          Frequency
    );

    /// <summary>
    /// Abstract base class for Janitza power quality analyzers accessed via the
    /// <see cref="SunSpecModbusTCPClient"/> (Modbus/TCP or Modbus/TLS).
    /// </summary>
    public abstract class AJanitzaDevice : IAsyncDisposable
    {

        #region Data & Properties

        public static readonly IPPort    DefaultTCPPort          = IPPort.Parse(502);
        public static readonly IPPort    DefaultTLSPort          = IPPort.Parse(802);
        public static readonly TimeSpan  DefaultConnectTimeout   = TimeSpan.FromSeconds(10);
        public static readonly TimeSpan  DefaultHandshakeTimeout = TimeSpan.FromSeconds(10);

        private readonly SunSpecModbusTCPClient  modbusClient;
        private readonly Boolean                 ownsClient;

        /// <summary>
        /// The Modbus unit/device identifier (default: 1).
        /// </summary>
        public Byte     UnitId  { get; }

        /// <summary>
        /// Whether the underlying Modbus connection uses TLS (mbaps).
        /// </summary>
        public Boolean  IsTLS   => modbusClient.IsTLS;

        #endregion

        #region Constructor

        /// <summary>
        /// Wrap an already connected <see cref="SunSpecModbusTCPClient"/> as a Janitza device.
        /// </summary>
        /// <param name="ModbusClient">The connected Modbus client.</param>
        /// <param name="UnitId">The Modbus unit identifier (default: 1).</param>
        /// <param name="OwnsClient">Whether disposing this instance also disposes <paramref name="ModbusClient"/>.</param>
        protected AJanitzaDevice(SunSpecModbusTCPClient  ModbusClient,
                                 Byte                    UnitId      = 1,
                                 Boolean                 OwnsClient  = true)
        {

            this.modbusClient  = ModbusClient ?? throw new ArgumentNullException(nameof(ModbusClient));
            this.UnitId        = UnitId;
            this.ownsClient    = OwnsClient;

        }

        #endregion

        #region Typed Register Readers

        /// <summary>
        /// Read raw 16-bit holding registers starting at <paramref name="StartingAddress"/>.
        /// </summary>
        public async Task<UInt16[]> ReadRegistersAsync(UInt16             StartingAddress,
                                                       UInt16             Quantity,
                                                       CancellationToken  CancellationToken = default)
        {

            var registers = await modbusClient.ReadHoldingRegistersAsync(
                                      UnitId,
                                      StartingAddress,
                                      Quantity,
                                      CancellationToken
                                  ).ConfigureAwait(false);

            if (registers.Length != Quantity)
                throw new InvalidDataException($"Expected {Quantity} Modbus registers at address {StartingAddress}, but received {registers.Length}.");

            return registers;

        }

        /// <summary>
        /// Read a signed 16-bit integer (1 register).
        /// </summary>
        public async Task<Int16> ReadInt16Async(UInt16             StartingAddress,
                                                CancellationToken  CancellationToken = default)
        {
            var regs = await ReadRegistersAsync(StartingAddress, 1, CancellationToken).ConfigureAwait(false);
            return unchecked((Int16) regs[0]);
        }

        /// <summary>
        /// Read an unsigned 16-bit integer (1 register).
        /// </summary>
        public async Task<UInt16> ReadUInt16Async(UInt16             StartingAddress,
                                                  CancellationToken  CancellationToken = default)
        {
            var regs = await ReadRegistersAsync(StartingAddress, 1, CancellationToken).ConfigureAwait(false);
            return regs[0];
        }

        /// <summary>
        /// Read a big-endian signed 32-bit integer (2 registers).
        /// </summary>
        public async Task<Int32> ReadInt32Async(UInt16             StartingAddress,
                                                CancellationToken  CancellationToken = default)
        {
            var regs = await ReadRegistersAsync(StartingAddress, 2, CancellationToken).ConfigureAwait(false);
            return (regs[0] << 16) | regs[1];
        }

        /// <summary>
        /// Read a big-endian unsigned 32-bit integer (2 registers).
        /// </summary>
        public async Task<UInt32> ReadUInt32Async(UInt16             StartingAddress,
                                                  CancellationToken  CancellationToken = default)
        {
            var regs = await ReadRegistersAsync(StartingAddress, 2, CancellationToken).ConfigureAwait(false);
            return ((UInt32) regs[0] << 16) | regs[1];
        }

        /// <summary>
        /// Read a big-endian signed 64-bit integer (4 registers).
        /// </summary>
        public async Task<Int64> ReadInt64Async(UInt16             StartingAddress,
                                                CancellationToken  CancellationToken = default)
        {
            var regs = await ReadRegistersAsync(StartingAddress, 4, CancellationToken).ConfigureAwait(false);
            return ((Int64) regs[0] << 48) |
                   ((Int64) regs[1] << 32) |
                   ((Int64) regs[2] << 16) |
                   regs[3];
        }

        /// <summary>
        /// Read a big-endian IEEE-754 32-bit floating-point value (2 registers).
        /// </summary>
        public async Task<Single> ReadSingleAsync(UInt16             StartingAddress,
                                                  CancellationToken  CancellationToken = default)
        {
            var regs = await ReadRegistersAsync(StartingAddress, 2, CancellationToken).ConfigureAwait(false);
            return BitConverter.Int32BitsToSingle((regs[0] << 16) | regs[1]);
        }

        /// <summary>
        /// Read multiple consecutive big-endian IEEE-754 32-bit floating-point values (2 registers each).
        /// </summary>
        public async Task<Single[]> ReadSinglesAsync(UInt16             StartingAddress,
                                                     Int32              Count,
                                                     CancellationToken  CancellationToken = default)
        {

            if (Count is <= 0 or > 62)
                throw new ArgumentOutOfRangeException(nameof(Count), Count, "Count must be between 1 and 62 (124 registers max per Modbus read).");

            var regs   = await ReadRegistersAsync(StartingAddress, (UInt16) (Count * 2), CancellationToken).ConfigureAwait(false);
            var values = new Single[Count];

            for (var i = 0; i < Count; i++)
                values[i] = BitConverter.Int32BitsToSingle((regs[2 * i] << 16) | regs[2 * i + 1]);

            return values;

        }

        /// <summary>
        /// Read a 32-bit Unix timestamp in seconds (2 registers).
        /// </summary>
        public async Task<DateTimeOffset> ReadDateTime32Async(UInt16             StartingAddress,
                                                              CancellationToken  CancellationToken = default)
        {
            var seconds = await ReadUInt32Async(StartingAddress, CancellationToken).ConfigureAwait(false);
            return DateTimeOffset.FromUnixTimeSeconds(seconds);
        }

        /// <summary>
        /// Read a 64-bit Unix timestamp in seconds (4 registers).
        /// </summary>
        public async Task<DateTimeOffset> ReadDateTime64Async(UInt16             StartingAddress,
                                                              CancellationToken  CancellationToken = default)
        {
            var seconds = await ReadInt64Async(StartingAddress, CancellationToken).ConfigureAwait(false);
            return DateTimeOffset.FromUnixTimeSeconds(seconds);
        }

        /// <summary>
        /// Read a null-terminated UTF-8 string stored across <paramref name="NumberOfRegisters"/> registers (2 bytes per register, big-endian).
        /// </summary>
        public async Task<String> ReadStringAsync(UInt16             StartingAddress,
                                                  UInt16             NumberOfRegisters,
                                                  CancellationToken  CancellationToken = default)
        {

            var regs  = await ReadRegistersAsync(StartingAddress, NumberOfRegisters, CancellationToken).ConfigureAwait(false);
            var bytes = new Byte[regs.Length * 2];

            for (var i = 0; i < regs.Length; i++)
                BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(i * 2, 2), regs[i]);

            var nullIndex = Array.IndexOf(bytes, (Byte) 0x00);
            var length    = nullIndex >= 0 ? nullIndex : bytes.Length;

            return Encoding.UTF8.GetString(bytes, 0, length);

        }

        #endregion

        #region DisposeAsync()

        public ValueTask DisposeAsync()
            => ownsClient
                   ? modbusClient.DisposeAsync()
                   : ValueTask.CompletedTask;

        #endregion

    }

}
