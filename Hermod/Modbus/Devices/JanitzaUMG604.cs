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

using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

using SunSpecModbusTCPClient = org.GraphDefined.Vanaheimr.Hermod.SunSpecModbusTLS.Common.ModbusTCPClient;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Modbus
{

    /// <summary>
    /// A Janitza UMG 604 power quality analyzer accessed via Modbus/TCP or Modbus/TLS.
    /// </summary>
    public sealed class JanitzaUMG604 : AJanitzaDevice
    {

        #region Register Addresses

        /// <summary>
        /// Zero-based Modbus holding register addresses for the Janitza UMG 604.
        /// </summary>
        public static class Addr
        {

            public const UInt16 REALTIME           = 0;      // Int64  (4 registers, Unix seconds)
            public const UInt16 SYSTIME            = 4;      // UInt32 (2 registers, Unix seconds)

            public const UInt16 Day                = 6;      // Int16  (1 .. 31)
            public const UInt16 Month              = 7;      // Int16  (0 = Jan .. 11 = Dec)
            public const UInt16 Year               = 8;      // Int16
            public const UInt16 Hour               = 9;      // Int16  (0 .. 23)
            public const UInt16 Minute             = 10;     // Int16  (0 .. 59)
            public const UInt16 Second             = 11;     // Int16  (0 .. 59)
            public const UInt16 Weekday            = 12;     // Int16  (0 = Sun .. 6 = Sat)

            public const UInt16 DeviceName         = 10072;  // String (32 registers / 64 bytes)
            public const UInt16 DeviceDescription  = 10104;  // String (64 registers / 128 bytes)
            public const UInt16 Serialnumber       = 10176;  // Int32  (2 registers)
            public const UInt16 Productnumber      = 10178;  // Int32  (2 registers)

            public const UInt16 U1                 = 1317;   // Single (2 registers, V)
            public const UInt16 U2                 = 1319;   // Single (2 registers, V)
            public const UInt16 U3                 = 1321;   // Single (2 registers, V)
            public const UInt16 U4                 = 1323;   // Single (2 registers, V)

            public const UInt16 I1                 = 1325;   // Single (2 registers, A)
            public const UInt16 I2                 = 1327;   // Single (2 registers, A)
            public const UInt16 I3                 = 1329;   // Single (2 registers, A)
            public const UInt16 I4                 = 1331;   // Single (2 registers, A)

            public const UInt16 CosPhi1            = 1423;   // Single (2 registers)
            public const UInt16 CosPhi2            = 1425;   // Single (2 registers)
            public const UInt16 CosPhi3            = 1427;   // Single (2 registers)
            public const UInt16 CosPhi4            = 1429;   // Single (2 registers)

            public const UInt16 Frequency          = 1439;   // Single (2 registers, Hz)

            // Reference registers from Janitza UMG 604 Modbus documentation:
            //   10168 string _LANGUAGE 16  Spracheauswahl, Homepage
            //   13437 string _RELEASE  16  Firmware-Release
            //   1333..1339 float _PLN[0..3]    W   Wirkleistung L1..L4
            //   1341..1347 float _QLN[0..3]    VAr Blindleistung L1..L4
            //   1349..1355 float _SLN[0..3]    VA  Scheinleistung L1..L4
            //   1415..1421 float _PHASE[0..3]  deg Phase ULx ILx
            //   2767..2773 float _ULN_AVG[0..3] V, 2775..2781 _ILN_AVG, 2829 _FREQ_AVG Hz
            //   3179..3185 float _ULN_MIN[0..3] V, 3193 _FREQ_MIN Hz
            //   4509..4515 float _ULN_MAX[0..3] V, 4517..4523 _ILN_MAX, 4571 _FREQ_MAX Hz
            //   9807..9861 float _WH_S / _WH / _QH / _WH_V / _WH_Z

        }

        #endregion

        #region Constructor & Factory Methods

        /// <summary>
        /// Wrap an already connected <see cref="SunSpecModbusTCPClient"/> as a Janitza UMG 604 device.
        /// </summary>
        public JanitzaUMG604(SunSpecModbusTCPClient  ModbusClient,
                             Byte                    UnitId      = 1,
                             Boolean                 OwnsClient  = true)
            : base(ModbusClient, UnitId, OwnsClient)
        { }

        /// <summary>
        /// Connect to a Janitza UMG 604 via plain Modbus/TCP.
        /// </summary>
        public static async Task<JanitzaUMG604> ConnectAsync(String             Host,
                                                             IPPort?            RemotePort          = null,
                                                             Byte               UnitId              = 1,
                                                             IDNSClient?        DNSClient           = null,
                                                             TimeSpan?          ConnectTimeout      = null,
                                                             CancellationToken  CancellationToken   = default)
        {

            var client = await SunSpecModbusTCPClient.ConnectAsync(
                                   Host,
                                   RemotePort     ?? DefaultTCPPort,
                                   DNSClient,
                                   ConnectTimeout ?? DefaultConnectTimeout,
                                   CancellationToken
                               ).ConfigureAwait(false);

            return new JanitzaUMG604(client, UnitId, OwnsClient: true);

        }

        /// <summary>
        /// Connect to a Janitza UMG 604 via plain Modbus/TCP using an <see cref="IPAddress"/>.
        /// </summary>
        public static Task<JanitzaUMG604> ConnectAsync(IPAddress          IPAddress,
                                                       IPPort?            RemotePort          = null,
                                                       Byte               UnitId              = 1,
                                                       TimeSpan?          ConnectTimeout      = null,
                                                       CancellationToken  CancellationToken   = default)

            => ConnectAsync(IPAddress.ToString(),
                            RemotePort,
                            UnitId,
                            DNSClient: null,
                            ConnectTimeout,
                            CancellationToken);

        /// <summary>
        /// Connect to a Janitza UMG 604 via plain Modbus/TCP using an <see cref="HTTPHostname"/>.
        /// </summary>
        public static Task<JanitzaUMG604> ConnectAsync(HTTPHostname       RemoteHostname,
                                                       IPPort?            RemotePort          = null,
                                                       Byte               UnitId              = 1,
                                                       IDNSClient?        DNSClient           = null,
                                                       TimeSpan?          ConnectTimeout      = null,
                                                       CancellationToken  CancellationToken   = default)

            => ConnectAsync(RemoteHostname.Name,
                            RemotePort,
                            UnitId,
                            DNSClient,
                            ConnectTimeout,
                            CancellationToken);

        /// <summary>
        /// Connect to a Janitza UMG 604 via Modbus/TLS (mbaps).
        /// </summary>
        public static async Task<JanitzaUMG604> ConnectTLSAsync(String             Host,
                                                                X509Certificate2   ClientCertificate,
                                                                X509Certificate2   TrustedCA,
                                                                IPPort?            RemotePort          = null,
                                                                Byte               UnitId              = 1,
                                                                IDNSClient?        DNSClient           = null,
                                                                TimeSpan?          ConnectTimeout      = null,
                                                                TimeSpan?          HandshakeTimeout    = null,
                                                                String?            TargetHost          = null,
                                                                SslProtocols       EnabledProtocols    = SslProtocols.Tls12 | SslProtocols.Tls13,
                                                                CancellationToken  CancellationToken   = default)
        {

            var client = await SunSpecModbusTCPClient.ConnectTLSAsync(
                                   Host,
                                   RemotePort       ?? DefaultTLSPort,
                                   DNSClient,
                                   ClientCertificate,
                                   TrustedCA,
                                   ConnectTimeout   ?? DefaultConnectTimeout,
                                   HandshakeTimeout ?? DefaultHandshakeTimeout,
                                   CancellationToken,
                                   TargetHost,
                                   EnabledProtocols
                               ).ConfigureAwait(false);

            return new JanitzaUMG604(client, UnitId, OwnsClient: true);

        }

        #endregion

        #region Device Metadata & Clock

        public Task<DateTimeOffset> ReadRealTimeAsync         (CancellationToken CancellationToken = default) => ReadDateTime64Async(Addr.REALTIME,          CancellationToken);
        public Task<DateTimeOffset> ReadSysTimeAsync          (CancellationToken CancellationToken = default) => ReadDateTime32Async(Addr.SYSTIME,           CancellationToken);
        public Task<Int32>          ReadSerialNumberAsync     (CancellationToken CancellationToken = default) => ReadInt32Async     (Addr.Serialnumber,      CancellationToken);
        public Task<Int32>          ReadProductNumberAsync    (CancellationToken CancellationToken = default) => ReadInt32Async     (Addr.Productnumber,     CancellationToken);
        public Task<String>         ReadDeviceNameAsync       (CancellationToken CancellationToken = default) => ReadStringAsync    (Addr.DeviceName, 32,    CancellationToken);
        public Task<String>         ReadDeviceDescriptionAsync(CancellationToken CancellationToken = default) => ReadStringAsync    (Addr.DeviceDescription, 64, CancellationToken);

        /// <summary>Day of month (1 .. 31).</summary>
        public Task<Int16> ReadDayAsync    (CancellationToken CancellationToken = default) => ReadInt16Async(Addr.Day,     CancellationToken);

        /// <summary>Month (0 = Jan .. 11 = Dec).</summary>
        public Task<Int16> ReadMonthAsync  (CancellationToken CancellationToken = default) => ReadInt16Async(Addr.Month,   CancellationToken);

        /// <summary>Year.</summary>
        public Task<Int16> ReadYearAsync   (CancellationToken CancellationToken = default) => ReadInt16Async(Addr.Year,    CancellationToken);

        /// <summary>Hour.</summary>
        public Task<Int16> ReadHourAsync   (CancellationToken CancellationToken = default) => ReadInt16Async(Addr.Hour,    CancellationToken);

        /// <summary>Minute (0 .. 59).</summary>
        public Task<Int16> ReadMinuteAsync (CancellationToken CancellationToken = default) => ReadInt16Async(Addr.Minute,  CancellationToken);

        /// <summary>Second (0 .. 59).</summary>
        public Task<Int16> ReadSecondAsync (CancellationToken CancellationToken = default) => ReadInt16Async(Addr.Second,  CancellationToken);

        /// <summary>Weekday (0 = Sun .. 6 = Sat).</summary>
        public Task<Int16> ReadWeekdayAsync(CancellationToken CancellationToken = default) => ReadInt16Async(Addr.Weekday, CancellationToken);

        #endregion

        #region Electrical Measurements

        public Task<Single>   ReadU1Async      (CancellationToken CancellationToken = default) => ReadSingleAsync (Addr.U1,        CancellationToken);
        public Task<Single>   ReadU2Async      (CancellationToken CancellationToken = default) => ReadSingleAsync (Addr.U2,        CancellationToken);
        public Task<Single>   ReadU3Async      (CancellationToken CancellationToken = default) => ReadSingleAsync (Addr.U3,        CancellationToken);
        public Task<Single>   ReadU4Async      (CancellationToken CancellationToken = default) => ReadSingleAsync (Addr.U4,        CancellationToken);
        public Task<Single[]> ReadVoltagesAsync(Int32 Count = 3, CancellationToken CancellationToken = default) => ReadSinglesAsync(Addr.U1, Count, CancellationToken);

        public Task<Single>   ReadI1Async      (CancellationToken CancellationToken = default) => ReadSingleAsync (Addr.I1,        CancellationToken);
        public Task<Single>   ReadI2Async      (CancellationToken CancellationToken = default) => ReadSingleAsync (Addr.I2,        CancellationToken);
        public Task<Single>   ReadI3Async      (CancellationToken CancellationToken = default) => ReadSingleAsync (Addr.I3,        CancellationToken);
        public Task<Single>   ReadI4Async      (CancellationToken CancellationToken = default) => ReadSingleAsync (Addr.I4,        CancellationToken);
        public Task<Single[]> ReadCurrentsAsync(Int32 Count = 3, CancellationToken CancellationToken = default) => ReadSinglesAsync(Addr.I1, Count, CancellationToken);

        public Task<Single>   ReadCosPhi1Async (CancellationToken CancellationToken = default) => ReadSingleAsync (Addr.CosPhi1,   CancellationToken);
        public Task<Single>   ReadCosPhi2Async (CancellationToken CancellationToken = default) => ReadSingleAsync (Addr.CosPhi2,   CancellationToken);
        public Task<Single>   ReadCosPhi3Async (CancellationToken CancellationToken = default) => ReadSingleAsync (Addr.CosPhi3,   CancellationToken);
        public Task<Single>   ReadCosPhi4Async (CancellationToken CancellationToken = default) => ReadSingleAsync (Addr.CosPhi4,   CancellationToken);
        public Task<Single[]> ReadCosPhisAsync (Int32 Count = 3, CancellationToken CancellationToken = default) => ReadSinglesAsync(Addr.CosPhi1, Count, CancellationToken);

        public Task<Single>   ReadFrequencyAsync(CancellationToken CancellationToken = default) => ReadSingleAsync(Addr.Frequency, CancellationToken);

        /// <summary>
        /// Read system time, 3-phase voltages, 3-phase currents, 3-phase cos phi, and grid frequency.
        /// </summary>
        public async Task<JanitzaMeasurement> ReadMeasurementAsync(CancellationToken CancellationToken = default)
        {

            var sysTime   = await ReadSysTimeAsync  (CancellationToken).ConfigureAwait(false);
            var voltages  = await ReadVoltagesAsync (3, CancellationToken).ConfigureAwait(false);
            var currents  = await ReadCurrentsAsync (3, CancellationToken).ConfigureAwait(false);
            var cosPhis   = await ReadCosPhisAsync  (3, CancellationToken).ConfigureAwait(false);
            var frequency = await ReadFrequencyAsync(CancellationToken).ConfigureAwait(false);

            return new JanitzaMeasurement(
                       sysTime,
                       voltages[0], voltages[1], voltages[2],
                       currents[0], currents[1], currents[2],
                       cosPhis[0],  cosPhis[1],  cosPhis[2],
                       frequency
                   );

        }

        #endregion

    }

}
