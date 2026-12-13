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

using System.Net.Sockets;

using org.GraphDefined.Vanaheimr.Hermod.Modbus;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.Modbus
{

    public class ModbusTests
    {

        #region Data

        private ModbusTCPServer?  ModbusTCPServer;
        //private TcpClient         TCPClient;
        //private NetworkStream     TCPStream;

        #endregion

        #region SetupEachTest()

        [SetUp]
        public virtual void SetupEachTest()
        {

            ModbusTCPServer = new ModbusTCPServer(
                                  TCPPort:   IPPort.Zero,
                                  AutoStart: true
                              );

        }

        #endregion

        #region ShutdownEachTest()

        [TearDown]
        public virtual async Task ShutdownEachTest()
        {

            if (ModbusTCPServer is not null)
                await ModbusTCPServer.DisposeAsync();

            ModbusTCPServer = null;

        }

        #endregion

        #region RAWTest1()

        [Test]
        public async Task RAWTest1()
        {

            Assert.That(ModbusTCPServer, Is.Not.Null);

            if (ModbusTCPServer is null)
                return;

            ReadHoldingRegistersRequest? readHoldingRegistersRequest1 = null;
            ReadHoldingRegistersRequest? readHoldingRegistersRequest2 = null;

            ModbusTCPServer.OnReadHoldingRegistersRequest += (timestamp,
                                                              modbusTCPServer,
                                                              remoteSocket,
                                                              connectionId,
                                                              request) => {

                readHoldingRegistersRequest1 = request;

                return Task.CompletedTask;

            };

            ModbusTCPServer.OnReadHoldingRegisters += (timestamp,
                                                       modbusTCPServer,
                                                       remoteSocket,
                                                       connectionId,
                                                       request) => {

                readHoldingRegistersRequest2 = request;

                return Task.FromResult(
                           new ReadHoldingRegistersResponse(request,
                               new Byte[17] {

                                   // Transaction identification
                                   request.EntirePDU[0], request.EntirePDU[1],

                                   // Protocol identification (always zero)
                                   request.EntirePDU[2], request.EntirePDU[3],

                                   // Length of frame
                                   0x00, 0x0B,

                                   // Unit address
                                   request.EntirePDU[6],

                                   // Function code
                                   request.EntirePDU[7],

                                   // Number of bytes
                                   0x08,

                                   0x00, 0x01,
                                   0x00, 0x02,
                                   0x00, 0x03,
                                   0x00, 0x04

                               }
                           )
                       );

            };

            var tcpClient = new TcpClient("127.0.0.1", ModbusTCPServer.TCPPort.ToInt32());
            var tcpStream = tcpClient.GetStream();

            await tcpStream.WriteAsync(new Byte[12] {

                                           // Transaction identification
                                           0x00, 0x01,

                                           // Protocol identification (always zero)
                                           0x00, 0x00,

                                           // Length of frame
                                           0x00, 0x06,

                                           // Unit address
                                           0x01,

                                           // Function code
                                           0x03,

                                           // Starting address
                                           0x00, 0x09,

                                           // Number of registers
                                           0x00, 0x04

                                       });

            await tcpStream.FlushAsync();

            //await Task.Delay(1000);

            var buffer    = new Byte[5000];
            var read      = tcpStream.Read(buffer, 0, buffer.Length);

            Assert.That(readHoldingRegistersRequest1, Is.Not.Null);
            Assert.That(readHoldingRegistersRequest2, Is.Not.Null);
            Assert.That(read, Is.GreaterThan(0));

            Array.Resize(ref buffer, read);

            var response  = new ReadHoldingRegistersResponse(buffer);

        }

        #endregion

        #region ReadHoldingRegisters_Test1()

        [Test]
        public async Task ReadHoldingRegisters_Test1()
        {

            Assert.That(ModbusTCPServer, Is.Not.Null);

            if (ModbusTCPServer is null)
                return;

            ReadHoldingRegistersRequest? readHoldingRegistersRequest1 = null;

            ModbusTCPServer.OnReadHoldingRegistersRequest += (timestamp,
                                                              modbusTCPServer,
                                                              remoteSocket,
                                                              connectionId,
                                                              request) => {

                readHoldingRegistersRequest1 = request;

                return Task.CompletedTask;

            };

            await using var client = new ModbusTCPClient(IPv4Address.Localhost,
                                                         ModbusTCPServer.TCPPort,
                                                         StartingAddressOffset: 0);

            var response = await client.ReadHoldingRegisters(9, 4);

            Assert.That(readHoldingRegistersRequest1, Is.Not.Null);

            if (readHoldingRegistersRequest1 is not null)
            {
                Assert.That(readHoldingRegistersRequest1.StartingAddress,   Is.EqualTo(9));
                Assert.That(readHoldingRegistersRequest1.NumberOfRegisters, Is.EqualTo(4));
            }

        }

        #endregion

        #region ExceptionPDU_ThrowsStructuredModbusException()

        [Test]
        public void ExceptionPDU_ThrowsStructuredModbusException()
        {

            // TransactionId=1, ProtocolId=0, Length=3, UnitId=1, Function=0x83 (ReadHoldingRegisters | 0x80), ExceptionCode=0x01 (IllegalFunction)
            Byte[] illegalFunction = [ 0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x01, 0x83, 0x01 ];

            var exception = Assert.Throws<SunSpecModbusTLS.Common.ModbusException>(() => new ReadHoldingRegistersResponse(illegalFunction));

            Assert.That(exception!.Code, Is.EqualTo(SunSpecModbusTLS.Common.ModbusExceptionCode.IllegalFunction));

        }

        #endregion

    }

}
