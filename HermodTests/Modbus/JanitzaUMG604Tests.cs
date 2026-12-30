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

using System.Text;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

using org.GraphDefined.Vanaheimr.Hermod.Modbus;
using org.GraphDefined.Vanaheimr.Hermod.Modbus.Toolbox;
using org.GraphDefined.Vanaheimr.Hermod.SunSpecModbusTLS.Common;

using LegacyModbusTCPClient  = org.GraphDefined.Vanaheimr.Hermod.Modbus.ModbusTCPClient;
using SunSpecModbusTCPClient = org.GraphDefined.Vanaheimr.Hermod.SunSpecModbusTLS.Common.ModbusTCPClient;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.Modbus
{

    public class JanitzaUMG604Tests
    {

        #region Helper: In-process loopback Janitza register simulator

        private sealed class FakeJanitzaServer : IAsyncDisposable
        {

            private readonly TcpListener                    listener;
            private readonly Dictionary<UInt16, UInt16>     registers = new();
            private readonly CancellationTokenSource        cts       = new();
            private readonly Task                           acceptLoop;

            public IPPort Port { get; }

            public FakeJanitzaServer()
            {
                listener = new TcpListener(System.Net.IPAddress.Loopback, 0);
                listener.Start();
                Port       = IPPort.Parse((UInt16) ((IPEndPoint) listener.LocalEndpoint).Port);
                acceptLoop = Task.Run(AcceptLoopAsync);
            }

            public void SetInt16(UInt16 address, Int16 value)
                => registers[address] = unchecked((UInt16) value);

            public void SetInt32(UInt16 address, Int32 value)
            {
                registers[address]               = unchecked((UInt16) (value >> 16));
                registers[(UInt16)(address + 1)] = unchecked((UInt16) (value & 0xFFFF));
            }

            public void SetInt64(UInt16 address, Int64 value)
            {
                registers[address]               = unchecked((UInt16) (value >> 48));
                registers[(UInt16)(address + 1)] = unchecked((UInt16) (value >> 32));
                registers[(UInt16)(address + 2)] = unchecked((UInt16) (value >> 16));
                registers[(UInt16)(address + 3)] = unchecked((UInt16) (value & 0xFFFF));
            }

            public void SetSingle(UInt16 address, Single value)
                => SetInt32(address, BitConverter.SingleToInt32Bits(value));

            public void SetString(UInt16 address, UInt16 registerCount, String text)
            {
                var bytes = new Byte[registerCount * 2];
                Encoding.UTF8.GetBytes(text, 0, Math.Min(text.Length, bytes.Length), bytes, 0);
                for (var i = 0; i < registerCount; i++)
                    registers[(UInt16)(address + i)] = BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(i * 2, 2));
            }

            private async Task AcceptLoopAsync()
            {
                while (!cts.IsCancellationRequested)
                {
                    TcpClient client;
                    try
                    {
                        client = await listener.AcceptTcpClientAsync(cts.Token).ConfigureAwait(false);
                    }
                    catch
                    {
                        break;
                    }

                    _ = Task.Run(() => HandleClientAsync(client), cts.Token);
                }
            }

            private async Task HandleClientAsync(TcpClient client)
            {
                using var _            = client;
                await using var stream = client.GetStream();

                while (!cts.IsCancellationRequested)
                {
                    ModbusFrame req;
                    try
                    {
                        req = await ModbusFrame.ReadAsync(stream, cts.Token).ConfigureAwait(false);
                    }
                    catch
                    {
                        break;
                    }

                    if (req.Pdu.Length == 5 && req.Pdu[0] == (Byte) ModbusFunctionCodes.ReadHoldingRegisters)
                    {
                        var start = BinaryPrimitives.ReadUInt16BigEndian(req.Pdu.AsSpan(1, 2));
                        var count = BinaryPrimitives.ReadUInt16BigEndian(req.Pdu.AsSpan(3, 2));
                        var regs  = new UInt16[count];

                        for (var i = 0; i < count; i++)
                            registers.TryGetValue((UInt16)(start + i), out regs[i]);

                        var respPdu = ModbusPDU.BuildReadHoldingResponse(regs);
                        var resp    = new ModbusFrame(req.TransactionId, req.UnitId, respPdu);
                        await stream.WriteAsync(resp.ToBytes(), cts.Token).ConfigureAwait(false);
                        await stream.FlushAsync(cts.Token).ConfigureAwait(false);
                    }
                    else
                    {
                        var exc  = ModbusPDU.BuildException((ModbusFunctionCodes) req.Pdu[0], ModbusExceptionCode.IllegalFunction);
                        var resp = new ModbusFrame(req.TransactionId, req.UnitId, exc);
                        await stream.WriteAsync(resp.ToBytes(), cts.Token).ConfigureAwait(false);
                        await stream.FlushAsync(cts.Token).ConfigureAwait(false);
                    }
                }
            }

            public async ValueTask DisposeAsync()
            {
                await cts.CancelAsync();
                listener.Stop();
                try { await acceptLoop.ConfigureAwait(false); } catch { }
                cts.Dispose();
            }

        }

        #endregion


        [Test]
        public async Task JanitzaUMG604_ReadsDeviceInfoClockAndMeasurements()
        {

            await using var server = new FakeJanitzaServer();

            const Int64  expectedRealTime = 1_765_638_000L;
            const Int32  expectedSysTime  = 1_765_638_005;
            server.SetInt64 (JanitzaUMG604.Addr.REALTIME,          expectedRealTime);
            server.SetInt32 (JanitzaUMG604.Addr.SYSTIME,           expectedSysTime);
            server.SetInt16 (JanitzaUMG604.Addr.Day,               13);
            server.SetInt16 (JanitzaUMG604.Addr.Month,             11);
            server.SetInt16 (JanitzaUMG604.Addr.Year,              2026);
            server.SetString(JanitzaUMG604.Addr.DeviceName,        32, "UMG604-Lab");
            server.SetString(JanitzaUMG604.Addr.DeviceDescription, 64, "Main Feeder");
            server.SetInt32 (JanitzaUMG604.Addr.Serialnumber,      987654321);
            server.SetInt32 (JanitzaUMG604.Addr.Productnumber,     5222061);

            server.SetSingle(JanitzaUMG604.Addr.U1,        230.5f);
            server.SetSingle(JanitzaUMG604.Addr.U2,        231.2f);
            server.SetSingle(JanitzaUMG604.Addr.U3,        229.8f);
            server.SetSingle(JanitzaUMG604.Addr.I1,         12.34f);
            server.SetSingle(JanitzaUMG604.Addr.I2,         11.50f);
            server.SetSingle(JanitzaUMG604.Addr.I3,         13.05f);
            server.SetSingle(JanitzaUMG604.Addr.CosPhi1,     0.99f);
            server.SetSingle(JanitzaUMG604.Addr.CosPhi2,     0.98f);
            server.SetSingle(JanitzaUMG604.Addr.CosPhi3,     0.97f);
            server.SetSingle(JanitzaUMG604.Addr.Frequency,  50.01f);

            await using var device = await JanitzaUMG604.ConnectAsync(IPv4Address.Localhost, server.Port, UnitId: 1);

            Assert.That(await device.ReadRealTimeAsync(),          Is.EqualTo(DateTimeOffset.FromUnixTimeSeconds(expectedRealTime)));
            Assert.That(await device.ReadSysTimeAsync(),           Is.EqualTo(DateTimeOffset.FromUnixTimeSeconds(expectedSysTime)));
            Assert.That(await device.ReadDayAsync(),               Is.EqualTo(13));
            Assert.That(await device.ReadMonthAsync(),             Is.EqualTo(11));
            Assert.That(await device.ReadYearAsync(),              Is.EqualTo(2026));
            Assert.That(await device.ReadDeviceNameAsync(),        Is.EqualTo("UMG604-Lab"));
            Assert.That(await device.ReadDeviceDescriptionAsync(), Is.EqualTo("Main Feeder"));
            Assert.That(await device.ReadSerialNumberAsync(),      Is.EqualTo(987654321));
            Assert.That(await device.ReadProductNumberAsync(),     Is.EqualTo(5222061));

            var m = await device.ReadMeasurementAsync();

            Assert.Multiple(() => {
                Assert.That(m.SysTime,   Is.EqualTo(DateTimeOffset.FromUnixTimeSeconds(expectedSysTime)));
                Assert.That(m.U1,        Is.EqualTo(230.5f).Within(0.001f));
                Assert.That(m.U2,        Is.EqualTo(231.2f).Within(0.001f));
                Assert.That(m.U3,        Is.EqualTo(229.8f).Within(0.001f));
                Assert.That(m.I1,        Is.EqualTo(12.34f).Within(0.001f));
                Assert.That(m.I2,        Is.EqualTo(11.50f).Within(0.001f));
                Assert.That(m.I3,        Is.EqualTo(13.05f).Within(0.001f));
                Assert.That(m.CosPhi1,   Is.EqualTo(0.99f).Within(0.001f));
                Assert.That(m.CosPhi2,   Is.EqualTo(0.98f).Within(0.001f));
                Assert.That(m.CosPhi3,   Is.EqualTo(0.97f).Within(0.001f));
                Assert.That(m.Frequency, Is.EqualTo(50.01f).Within(0.001f));
            });

        }

        [Test]
        public async Task JanitzaUMG103_ReadsMeasurements()
        {

            await using var server = new FakeJanitzaServer();

            const Int32 expectedSysTime = 1_765_638_100;
            server.SetInt32 (JanitzaUMG103.Addr.SYSTIME,   expectedSysTime);
            server.SetSingle(JanitzaUMG103.Addr.U1,        231.0f);
            server.SetSingle(JanitzaUMG103.Addr.U2,        230.0f);
            server.SetSingle(JanitzaUMG103.Addr.U3,        229.5f);
            server.SetSingle(JanitzaUMG103.Addr.I1,          5.25f);
            server.SetSingle(JanitzaUMG103.Addr.I2,          6.50f);
            server.SetSingle(JanitzaUMG103.Addr.I3,          4.75f);
            server.SetSingle(JanitzaUMG103.Addr.CosPhi1,     0.95f);
            server.SetSingle(JanitzaUMG103.Addr.CosPhi2,     0.96f);
            server.SetSingle(JanitzaUMG103.Addr.CosPhi3,     0.94f);
            server.SetSingle(JanitzaUMG103.Addr.Frequency,  49.98f);

            await using var device = await JanitzaUMG103.ConnectAsync(IPv4Address.Localhost, server.Port, UnitId: 2);

            var m = await device.ReadMeasurementAsync();

            Assert.Multiple(() => {
                Assert.That(device.UnitId, Is.EqualTo(2));
                Assert.That(m.SysTime,     Is.EqualTo(DateTimeOffset.FromUnixTimeSeconds(expectedSysTime)));
                Assert.That(m.U1,          Is.EqualTo(231.0f).Within(0.001f));
                Assert.That(m.U2,          Is.EqualTo(230.0f).Within(0.001f));
                Assert.That(m.U3,          Is.EqualTo(229.5f).Within(0.001f));
                Assert.That(m.I1,          Is.EqualTo(5.25f).Within(0.001f));
                Assert.That(m.I2,          Is.EqualTo(6.50f).Within(0.001f));
                Assert.That(m.I3,          Is.EqualTo(4.75f).Within(0.001f));
                Assert.That(m.CosPhi1,     Is.EqualTo(0.95f).Within(0.001f));
                Assert.That(m.CosPhi2,     Is.EqualTo(0.96f).Within(0.001f));
                Assert.That(m.CosPhi3,     Is.EqualTo(0.94f).Within(0.001f));
                Assert.That(m.Frequency,   Is.EqualTo(49.98f).Within(0.001f));
            });

        }

        [Test]
        public void MultiConverters_DecodesBigEndianCorrectly()
        {

            var singlesBytes = new Byte[8];
            BinaryPrimitives.WriteSingleBigEndian(singlesBytes.AsSpan(0, 4), 230.25f);
            BinaryPrimitives.WriteSingleBigEndian(singlesBytes.AsSpan(4, 4), 50.0f);

            var singles = MultiConverters.NetworkBytesToHostSingle(singlesBytes);
            Assert.That(singles, Is.EqualTo(new[] { 230.25f, 50.0f }));

            var int32Bytes = new Byte[8];
            BinaryPrimitives.WriteInt32BigEndian(int32Bytes.AsSpan(0, 4), -42);
            BinaryPrimitives.WriteInt32BigEndian(int32Bytes.AsSpan(4, 4), 123456);
            Assert.That(MultiConverters.NetworkBytesToHostInt32(int32Bytes), Is.EqualTo(new[] { -42, 123456 }));

            var uint16Bytes = new Byte[4];
            BinaryPrimitives.WriteUInt16BigEndian(uint16Bytes.AsSpan(0, 2), 0x1234);
            BinaryPrimitives.WriteUInt16BigEndian(uint16Bytes.AsSpan(2, 2), 0xABCD);
            Assert.That(MultiConverters.NetworkBytesToHostUInt16(uint16Bytes), Is.EqualTo(new UInt16[] { 0x1234, 0xABCD }));

        }

        [Test]
        public void ReadHoldingRegistersResponse_NumberOfBytesAndEqualsAreCorrect()
        {

            var req = new ReadHoldingRegistersRequest(null, 1, 10, 2, 1, 0);

            var r1 = new ReadHoldingRegistersResponse(req, 1, [100, 200], 0, 1);
            var r2 = new ReadHoldingRegistersResponse(req, 1, [100, 999], 0, 1);
            var r3 = new ReadHoldingRegistersResponse(req, 1, [200, 100], 0, 1);
            var r4 = new ReadHoldingRegistersResponse(req, 1, [100, 200], 0, 1);

            Assert.That(r1.NumberOfBytes, Is.EqualTo(4));
            Assert.That(r1.Equals(r2),    Is.False);
            Assert.That(r1.Equals(r3),    Is.False);
            Assert.That(r1.Equals(r4),    Is.True);

        }

        [Test]
        public async Task LegacyModbusTCPServerAndClient_HandleMultipleSequentialRequestsFast()
        {

            await using var server = new ModbusTCPServer(TCPPort: IPPort.Zero, AutoStart: true);

            var requestCount = 0;
            server.OnReadHoldingRegisters += (ts, srv, remote, connId, req) => {
                var n = (UInt16) Interlocked.Increment(ref requestCount);
                return Task.FromResult(new ReadHoldingRegistersResponse(req, req.TransactionId, [n, (UInt16)(n + 10)], req.ProtocolId, req.UnitId));
            };

            await using var client = new LegacyModbusTCPClient(IPv4Address.Localhost, server.TCPPort, StartingAddressOffset: 0);

            var r1 = await client.ReadHoldingRegisters(1, 2);
            var r2 = await client.ReadHoldingRegisters(1, 2);
            var r3 = await client.ReadHoldingRegisters(1, 2);

            Assert.Multiple(() => {
                Assert.That(r1.HoldingRegisters, Is.EqualTo(new UInt16[] { 1, 11 }));
                Assert.That(r2.HoldingRegisters, Is.EqualTo(new UInt16[] { 2, 12 }));
                Assert.That(r3.HoldingRegisters, Is.EqualTo(new UInt16[] { 3, 13 }));
            });

            // Previously had an artificial 500ms delay per request. Every request had it, and
            // so had the fastest one - which a busy machine, holding up one or another, has not.
            var fastest = TimeSpan.MaxValue;

            for (var i = 0; i < 20 && fastest >= TimeSpan.FromMilliseconds(400); i++)
            {

                var started = Stopwatch.GetTimestamp();
                await client.ReadHoldingRegisters(1, 2);
                var took    = Stopwatch.GetElapsedTime(started);

                if (took < fastest)
                    fastest = took;

            }

            Assert.That(fastest, Is.LessThan(TimeSpan.FromMilliseconds(400)), "every request is delayed");

        }

    }

}
