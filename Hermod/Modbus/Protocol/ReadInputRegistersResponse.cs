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

using System.Buffers.Binary;

namespace org.GraphDefined.Vanaheimr.Hermod.Modbus
{

    /// <summary>
    /// The Modbus/TCP Read Input Registers response.
    /// 
    /// The register data in the response message are packed as two bytes per register, with the
    /// binary contents right justified within each byte. For each register, the first byte contains the
    /// high order bits and the second contains the low order bits.
    /// </summary>
    public class ReadInputRegistersResponse : ModbusTCPResponse<ReadInputRegistersRequest>
    {

        #region Properties

        /// <summary>
        /// The enumeration of input registers.
        /// </summary>
        public IEnumerable<UInt16>  InputRegisters    { get; }

        #endregion

        #region Constructor(s)

        #region ReadInputRegistersResponse(Request, ResponseBytes, ResponseTimestamp = null)

        /// <summary>
        /// Create a new Modbus/TCP Read Input Registers Response.
        /// </summary>
        /// <param name="Request">The Modbus/TCP Read Input Registers request leading to this response.</param>
        /// <param name="ResponseBytes">The array of bytes to be parsed.</param>
        public ReadInputRegistersResponse(ReadInputRegistersRequest  Request,
                                          Byte[]                     ResponseBytes,
                                          DateTimeOffset?            ResponseTimestamp   = null)

            : base(Request,
                   ResponseTimestamp,
                   ResponseBytes)

        {

            if (ResponseBytes[7] != FunctionCode.ReadInputRegisters.Value)
                throw new ArgumentException("The given Modbus function code is invalid!", nameof(ResponseBytes));

            if (NumberOfBytes % 2 != 0)
                throw new ArgumentException("The number of register bytes must be even!", nameof(ResponseBytes));

            var inputRegisters = new List<UInt16>(NumberOfBytes / 2);

            for (var i = 0; i < NumberOfBytes / 2; i++)
                inputRegisters.Add(BinaryPrimitives.ReadUInt16BigEndian(ResponseBytes.AsSpan(9 + i * 2, 2)));

            this.InputRegisters = inputRegisters;

        }

        #endregion

        #region ReadInputRegistersResponse(Request, TransactionId, InputRegisters, ...)

        /// <summary>
        /// Create a new Modbus/TCP Read Input Registers Response.
        /// </summary>
        /// <param name="Request">The Modbus/TCP Read Input Registers request leading to this response.</param>
        /// <param name="InputRegisters">An enumeration of input registers.</param>
        public ReadInputRegistersResponse(ReadInputRegistersRequest  Request,
                                          UInt16                     TransactionId,
                                          IEnumerable<UInt16>        InputRegisters,
                                          UInt16                     ProtocolId          = 0,
                                          Byte                       UnitIdentifier      = 0,
                                          DateTimeOffset?            ResponseTimestamp   = null)

            : this(Request,
                   TransactionId,
                   InputRegisters as UInt16[] ?? [.. InputRegisters],
                   ProtocolId,
                   UnitIdentifier,
                   ResponseTimestamp)

        { }

        private ReadInputRegistersResponse(ReadInputRegistersRequest  Request,
                                           UInt16                     TransactionId,
                                           UInt16[]                   InputRegisters,
                                           UInt16                     ProtocolId,
                                           Byte                       UnitIdentifier,
                                           DateTimeOffset?            ResponseTimestamp)

            : base(Request,
                   ResponseTimestamp,
                   TransactionId,
                   ProtocolId,
                   (UInt16) (3 + 2 * InputRegisters.Length),
                   FunctionCode.ReadInputRegisters,
                   UnitIdentifier,
                   (Byte)   (2 * InputRegisters.Length),
                   new Byte[9 + 2 * InputRegisters.Length])

        {

            this.InputRegisters = InputRegisters;

            for (var i = 0; i < InputRegisters.Length; i++)
                BinaryPrimitives.WriteUInt16BigEndian(EntirePDU.AsSpan(9 + i * 2, 2), InputRegisters[i]);

        }

        #endregion

        #endregion

    }

}
