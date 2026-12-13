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
    /// A Janitza UMG 103 power meter accessed via Modbus/TCP (e.g. via Modbus/TCP-RTU gateway) or Modbus/TLS.
    /// </summary>
    public sealed class JanitzaUMG103 : AJanitzaDevice
    {

        #region Register Addresses

        /// <summary>
        /// Zero-based Modbus holding register addresses for the Janitza UMG 103.
        /// </summary>
        public static class Addr
        {

            public const UInt16 SYSTIME       = 4;     // UInt32 (2 registers, Unix seconds)

            // Instantaneous float values
            public const UInt16 U1            = 1000;  // Single (2 registers, V)
            public const UInt16 U2            = 1002;  // Single (2 registers, V)
            public const UInt16 U3            = 1004;  // Single (2 registers, V)

            public const UInt16 I1            = 1012;  // Single (2 registers, A)
            public const UInt16 I2            = 1014;  // Single (2 registers, A)
            public const UInt16 I3            = 1016;  // Single (2 registers, A)

            public const UInt16 CosPhi1       = 1044;  // Single (2 registers)
            public const UInt16 CosPhi2       = 1046;  // Single (2 registers)
            public const UInt16 CosPhi3       = 1048;  // Single (2 registers)

            public const UInt16 Frequency     = 1226;  // Single (2 registers, Hz)

            // Averaged float values
            public const UInt16 AvgU1         = 2000;
            public const UInt16 AvgU2         = 2002;
            public const UInt16 AvgU3         = 2004;
            public const UInt16 AvgI1         = 2012;
            public const UInt16 AvgI2         = 2014;
            public const UInt16 AvgI3         = 2016;
            public const UInt16 AvgCosPhi1    = 2044;
            public const UInt16 AvgCosPhi2    = 2046;
            public const UInt16 AvgCosPhi3    = 2048;
            public const UInt16 AvgFrequency  = 2226;

            // Maximum float values
            public const UInt16 MaxU1         = 3000;
            public const UInt16 MaxU2         = 3002;
            public const UInt16 MaxU3         = 3004;
            public const UInt16 MaxI1         = 3012;
            public const UInt16 MaxI2         = 3014;
            public const UInt16 MaxI3         = 3016;
            public const UInt16 MaxCosPhi1    = 3044;
            public const UInt16 MaxCosPhi2    = 3046;
            public const UInt16 MaxCosPhi3    = 3048;
            public const UInt16 MaxFrequency  = 3226;

            // Scaled integer registers (reference):
            //   200..202 SHORT Uln L1..L3 (scale 10, V)
            //   206..208 SHORT I   L1..L3 (scale 1000, mA)
            //   218..220 SHORT CosPhi L1..L3 (scale 100)
            //   275      USHORT Frequency (scale 100, Hz)
            //   73       Averaging period for U (0=5s, 1=10s, 2=30s, 3=60s, 4=5m, 5=8m, 6=15m, 7=30m, 8=60m)

        }

        #endregion

        #region Constructor & Factory Methods

        /// <summary>
        /// Wrap an already connected <see cref="SunSpecModbusTCPClient"/> as a Janitza UMG 103 device.
        /// </summary>
        public JanitzaUMG103(SunSpecModbusTCPClient  ModbusClient,
                             Byte                    UnitId      = 1,
                             Boolean                 OwnsClient  = true)
            : base(ModbusClient, UnitId, OwnsClient)
        { }

        /// <summary>
        /// Connect to a Janitza UMG 103 via plain Modbus/TCP.
        /// </summary>
        public static async Task<JanitzaUMG103> ConnectAsync(String             Host,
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

            return new JanitzaUMG103(client, UnitId, OwnsClient: true);

        }

        /// <summary>
        /// Connect to a Janitza UMG 103 via plain Modbus/TCP using an <see cref="IPAddress"/>.
        /// </summary>
        public static Task<JanitzaUMG103> ConnectAsync(IPAddress          IPAddress,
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
        /// Connect to a Janitza UMG 103 via plain Modbus/TCP using an <see cref="HTTPHostname"/>.
        /// </summary>
        public static Task<JanitzaUMG103> ConnectAsync(HTTPHostname       RemoteHostname,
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
        /// Connect to a Janitza UMG 103 via Modbus/TLS (mbaps).
        /// </summary>
        public static async Task<JanitzaUMG103> ConnectTLSAsync(String             Host,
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

            return new JanitzaUMG103(client, UnitId, OwnsClient: true);

        }

        #endregion

        #region Measurements

        public Task<DateTimeOffset> ReadSysTimeAsync  (CancellationToken CancellationToken = default) => ReadDateTime32Async(Addr.SYSTIME,   CancellationToken);

        public Task<Single>         ReadU1Async       (CancellationToken CancellationToken = default) => ReadSingleAsync    (Addr.U1,        CancellationToken);
        public Task<Single>         ReadU2Async       (CancellationToken CancellationToken = default) => ReadSingleAsync    (Addr.U2,        CancellationToken);
        public Task<Single>         ReadU3Async       (CancellationToken CancellationToken = default) => ReadSingleAsync    (Addr.U3,        CancellationToken);
        public Task<Single[]>       ReadVoltagesAsync (CancellationToken CancellationToken = default) => ReadSinglesAsync   (Addr.U1, 3,     CancellationToken);

        public Task<Single>         ReadI1Async       (CancellationToken CancellationToken = default) => ReadSingleAsync    (Addr.I1,        CancellationToken);
        public Task<Single>         ReadI2Async       (CancellationToken CancellationToken = default) => ReadSingleAsync    (Addr.I2,        CancellationToken);
        public Task<Single>         ReadI3Async       (CancellationToken CancellationToken = default) => ReadSingleAsync    (Addr.I3,        CancellationToken);
        public Task<Single[]>       ReadCurrentsAsync (CancellationToken CancellationToken = default) => ReadSinglesAsync   (Addr.I1, 3,     CancellationToken);

        public Task<Single>         ReadCosPhi1Async  (CancellationToken CancellationToken = default) => ReadSingleAsync    (Addr.CosPhi1,   CancellationToken);
        public Task<Single>         ReadCosPhi2Async  (CancellationToken CancellationToken = default) => ReadSingleAsync    (Addr.CosPhi2,   CancellationToken);
        public Task<Single>         ReadCosPhi3Async  (CancellationToken CancellationToken = default) => ReadSingleAsync    (Addr.CosPhi3,   CancellationToken);
        public Task<Single[]>       ReadCosPhisAsync  (CancellationToken CancellationToken = default) => ReadSinglesAsync   (Addr.CosPhi1, 3, CancellationToken);

        public Task<Single>         ReadFrequencyAsync(CancellationToken CancellationToken = default) => ReadSingleAsync    (Addr.Frequency, CancellationToken);

        /// <summary>
        /// Read system time, 3-phase voltages, 3-phase currents, 3-phase cos phi, and grid frequency.
        /// </summary>
        public async Task<JanitzaMeasurement> ReadMeasurementAsync(CancellationToken CancellationToken = default)
        {

            var sysTime   = await ReadSysTimeAsync  (CancellationToken).ConfigureAwait(false);
            var voltages  = await ReadVoltagesAsync (CancellationToken).ConfigureAwait(false);
            var currents  = await ReadCurrentsAsync (CancellationToken).ConfigureAwait(false);
            var cosPhis   = await ReadCosPhisAsync  (CancellationToken).ConfigureAwait(false);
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
