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

using System.Net.Security;
using System.Net.Sockets;
using System.Collections.Concurrent;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Microsoft.Extensions.Logging;

using org.GraphDefined.Vanaheimr.Hermod.SunSpecModbusTLS.Common;
using org.GraphDefined.Vanaheimr.Hermod.SunSpecModbusTLS.PKI;

using HermodModbusTCPClient = org.GraphDefined.Vanaheimr.Hermod.Modbus.ModbusTCPClient;
using NetIPAddress          = System.Net.IPAddress;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.Modbus
{

    public class SunSpecModbusTLSTests
    {

        #region Hermod_ModbusTLSClient_Reads_SunSpecEnergyMeter_Test()

        [Test]
        public async Task Hermod_ModbusTLSClient_Reads_SunSpecEnergyMeter_Test()
        {

            var pkiDirectory = Path.Combine(
                                   TestContext.CurrentContext.WorkDirectory,
                                   "SunSpecModbusTLS",
                                   Guid.NewGuid().ToString("N")
                               );

            await new ModbusPKI().BuildPKI(pkiDirectory);

            try
            {

                using var meter        = new SunSpecMeterDevice("meter-test-001",     SunSpecMeterMode.ImportOnly);
                using var frontendCts  = new CancellationTokenSource(StartUpTo + TimeoutsUpTo + TimeSpan.FromSeconds(20));
                using var frontend     = new ModbusTlsFrontend(
                                             new ModbusTlsFrontendOptions(
                                                 NetIPAddress.Loopback,
                                                 IPPort.Zero,  // any free port - the frontend says which
                                                 Path.Combine(pkiDirectory, "server.pfx"),
                                                 "demo",
                                                 Path.Combine(pkiDirectory, "issuing-clients-ca.crt"),
                                                 TimeoutsUpTo,
                                                 TimeoutsUpTo,
                                                 TimeoutsUpTo
                                             ),
                                             new SunSpecBackendFactory(meter),
                                             new AuthorizationPolicy(meter),
                                             new NUnitLogger<ModbusTlsFrontend>()
                                         );

                var frontendTask = frontend.RunAsync(frontendCts.Token);
                var listenPort   = await ListenPortOf(frontend);

                await ReadAndAssertEnergyMeterAsync(
                          listenPort,
                          null,
                          pkiDirectory,
                          frontendCts.Token
                      );

                await frontendCts.CancelAsync();
                await frontendTask.WaitAsync(TimeSpan.FromSeconds(2));

            }
            finally
            {
                RemoveInstalledAuthorities(pkiDirectory);
            }

        }

        #endregion

        #region Hermod_ModbusTLSClient_Reads_SunSpecEnergyMeter_WithTwoRootCAs_SelectedBySNI_Test()

        [Test]
        public async Task Hermod_ModbusTLSClient_Reads_SunSpecEnergyMeter_WithTwoRootCAs_SelectedBySNI_Test()
        {

            var pkiDirectory = Path.Combine(
                                   TestContext.CurrentContext.WorkDirectory,
                                   "SunSpecModbusTLS",
                                   Guid.NewGuid().ToString("N")
                               );

            var rootA = Path.Combine(pkiDirectory, "root-a");
            var rootB = Path.Combine(pkiDirectory, "root-b");

            await new ModbusPKI().BuildPKI(rootA);
            await new ModbusPKI().BuildPKI(rootB);

            try
            {

                const String sniRootA = "meter-a.sunspec.test";
                const String sniRootB = "meter-b.sunspec.test";

                using var meter        = new SunSpecMeterDevice("meter-test-sni-001", SunSpecMeterMode.ImportOnly);
                using var frontendCts  = new CancellationTokenSource(StartUpTo + TimeoutsUpTo + TimeSpan.FromSeconds(20));
                using var frontend     = new ModbusTlsFrontend(
                                             new ModbusTlsFrontendOptions(
                                                 NetIPAddress.Loopback,
                                                 IPPort.Zero,  // any free port - the frontend says which
                                                 Path.Combine(rootA, "server.pfx"),
                                                 "demo",
                                                 Path.Combine(rootA, "issuing-clients-ca.crt"),
                                                 TimeoutsUpTo,
                                                 TimeoutsUpTo,
                                                 TimeoutsUpTo,
                                                 [
                                                     new ModbusTlsFrontendSNIBinding(
                                                         sniRootA,
                                                         Path.Combine(rootA, "server.pfx"),
                                                         "demo",
                                                         Path.Combine(rootA, "issuing-clients-ca.crt")
                                                     ),
                                                     new ModbusTlsFrontendSNIBinding(
                                                         sniRootB,
                                                         Path.Combine(rootB, "server.pfx"),
                                                         "demo",
                                                         Path.Combine(rootB, "issuing-clients-ca.crt")
                                                     )
                                                 ]
                                             ),
                                             new SunSpecBackendFactory(meter),
                                             new AuthorizationPolicy(meter),
                                             new NUnitLogger<ModbusTlsFrontend>()
                                         );

                var frontendTask = frontend.RunAsync(frontendCts.Token);
                var listenPort   = await ListenPortOf(frontend);

                await ReadAndAssertEnergyMeterAsync(
                          listenPort,
                          sniRootA,
                          rootA,
                          frontendCts.Token
                      );

                await ReadAndAssertEnergyMeterAsync(
                          listenPort,
                          sniRootB,
                          rootB,
                          frontendCts.Token
                      );

                await frontendCts.CancelAsync();
                await frontendTask.WaitAsync(TimeSpan.FromSeconds(2));

            }
            finally
            {
                RemoveInstalledAuthorities(rootA);
                RemoveInstalledAuthorities(rootB);
            }

        }

        #endregion


        #region Hermod_ModbusTLSClient_WriteSingleRegister_SunSpecEnergyMeter_Test()

        /// <summary>
        /// Function code 06 over Modbus/TLS: the client writes the meter mode
        /// register, and reads back what the meter holds now.
        /// </summary>
        [Test]
        public async Task Hermod_ModbusTLSClient_WriteSingleRegister_SunSpecEnergyMeter_Test()
        {

            using       var meter    = new SunSpecMeterDevice("meter-test-write-06", SunSpecMeterMode.ImportOnly);
            await using var sunSpec  = await SunSpecMeterServer.StartAsync(meter);
            using       var client   = await sunSpec.ConnectAsync(SunSpecRoles.GridService,
                                                                  StartingAddressOffset: 1,
                                                                  UnitAddress:           7);

            var modeRegister  = SunSpecMeterMap.Addr(SunSpecMeterMap.OffMeterMeterMode);

            var response      = await client.WriteSingleRegister(
                                          modeRegister,
                                          [ 0x00, (Byte) SunSpecMeterMode.ExportOnly ]
                                      );

            var readBack      = (await client.ReadHoldingRegisters(modeRegister, 1)).HoldingRegisters.ToArray();

            var request       = sunSpec.Requests.Single(info => info.FunctionCode == ModbusFunctionCodes.WriteSingleRegister);

            Assert.Multiple(() => {

                // What the meter was asked...
                Assert.That(request.UnitId,         Is.EqualTo(7));
                Assert.That(request.Address,        Is.EqualTo(modeRegister));
                Assert.That(request.Quantity,       Is.EqualTo(1));
                Assert.That(request.Allowed,        Is.True, request.DenyReason);
                Assert.That(request.ExceptionCode,  Is.Null);

                // ...what it answered, which for this function code is the request itself...
                Assert.That(response, Is.EqualTo(new Byte[] {
                                          (Byte) (request.TransactionId >> 8), (Byte) request.TransactionId,
                                          0x00, 0x00,                                       // protocol identifier
                                          0x00, 0x06,                                       // length
                                          0x07,                                             // unit identifier
                                          0x06,                                             // write single register
                                          (Byte) (modeRegister >> 8), (Byte) modeRegister,
                                          0x00, (Byte) SunSpecMeterMode.ExportOnly
                                      }));

                // ...and what it is now.
                Assert.That(meter.Mode,  Is.EqualTo(SunSpecMeterMode.ExportOnly));
                Assert.That(readBack,    Is.EqualTo(new[] { (UInt16) SunSpecMeterMode.ExportOnly }));

            });

        }

        #endregion

        #region Hermod_ModbusTLSClient_WriteMultipleRegister_SunSpecEnergyMeter_Test()

        /// <summary>
        /// Function code 16 over Modbus/TLS: two registers in one request - the
        /// meter mode, and the register after it, which clears both energy
        /// counters when 0xCAFE is written to it.
        /// </summary>
        [Test]
        public async Task Hermod_ModbusTLSClient_WriteMultipleRegister_SunSpecEnergyMeter_Test()
        {

            // Stepped by hand rather than by its background task, so that between
            // the write and the reads nothing changes but what the write changed.
            using var meter = new SunSpecMeterDevice("meter-test-write-16", SunSpecMeterMode.ImportOnly, runSimulation: false);

            meter.Advance(TimeSpan.FromHours(1));

            Assert.That(meter.EnergyCounters.ImportedWh, Is.GreaterThan(0), "a meter in front of a load has counted something after an hour");

            await using var sunSpec  = await SunSpecMeterServer.StartAsync(meter);
            using       var client   = await sunSpec.ConnectAsync(SunSpecRoles.GridService,
                                                                  StartingAddressOffset: 1);

            var modeRegister  = SunSpecMeterMap.Addr(SunSpecMeterMap.OffMeterMeterMode);

            var response      = await client.WriteMultipleRegister(
                                          modeRegister,
                                          [ 0x00, (Byte) SunSpecMeterMode.ExportOnly,
                                            0xCA, 0xFE ]
                                      );

            // Both energy counters, their scale factor, the mode and the reset register
            var readBack      = (await client.ReadHoldingRegisters(
                                           SunSpecMeterMap.Addr(SunSpecMeterMap.OffMeterTotWhExp),
                                           SunSpecMeterMap.OffMeterResetEnergy - SunSpecMeterMap.OffMeterTotWhExp + 1
                                       )).HoldingRegisters.ToArray();

            var request       = sunSpec.Requests.Single(info => info.FunctionCode == ModbusFunctionCodes.WriteMultipleRegisters);

            Assert.Multiple(() => {

                Assert.That(request.UnitId,         Is.EqualTo(1));
                Assert.That(request.Address,        Is.EqualTo(modeRegister));
                Assert.That(request.Quantity,       Is.EqualTo(2));
                Assert.That(request.Allowed,        Is.True, request.DenyReason);
                Assert.That(request.ExceptionCode,  Is.Null);

                // Answered with where the registers were written, and how many
                Assert.That(response, Is.EqualTo(new Byte[] {
                                          (Byte) (request.TransactionId >> 8), (Byte) request.TransactionId,
                                          0x00, 0x00,                                       // protocol identifier
                                          0x00, 0x06,                                       // length
                                          0x01,                                             // unit identifier
                                          0x10,                                             // write multiple registers
                                          (Byte) (modeRegister >> 8), (Byte) modeRegister,
                                          0x00, 0x02                                        // two registers
                                      }));

                Assert.That(meter.Mode,                       Is.EqualTo(SunSpecMeterMode.ExportOnly));
                Assert.That(meter.EnergyCounters.ImportedWh,  Is.Zero);
                Assert.That(meter.EnergyCounters.ExportedWh,  Is.Zero);

                Assert.That(readBack, Is.EqualTo(new UInt16[] {
                                          0, 0,                                             // exported
                                          0, 0,                                             // imported
                                          unchecked((UInt16) meter.EnergyCounters.ScaleFactor),
                                          (UInt16) SunSpecMeterMode.ExportOnly,
                                          0                                                 // what was written to it is not kept
                                      }));

            });

        }

        #endregion

        #region Hermod_ModbusTLSClient_WritesTheRegisterItReads_Test(StartingAddressOffset)

        /// <summary>
        /// The client numbers registers from 1, as the Modbus data model does, and
        /// adds its StartingAddressOffset: a read of register N asks for address
        /// N + offset - 1. A write of register N has to go to the same address, or
        /// the client changes a register it does not read back.
        /// </summary>
        [TestCase((Int16)   0)]
        [TestCase((Int16)   1)]
        [TestCase((Int16) 100)]
        public async Task Hermod_ModbusTLSClient_WritesTheRegisterItReads_Test(Int16 StartingAddressOffset)
        {

            using       var meter    = new SunSpecMeterDevice($"meter-test-offset-{StartingAddressOffset}", SunSpecMeterMode.ImportOnly);
            await using var sunSpec  = await SunSpecMeterServer.StartAsync(meter);
            using       var client   = await sunSpec.ConnectAsync(SunSpecRoles.GridService,
                                                                  StartingAddressOffset);

            var modeAddress   = SunSpecMeterMap.Addr(SunSpecMeterMap.OffMeterMeterMode);
            var modeRegister  = (UInt16) (modeAddress + 1 - StartingAddressOffset);

            await client.WriteSingleRegister  (modeRegister, [ 0x00, (Byte) SunSpecMeterMode.ExportOnly ]);

            var modeAfterSingle        = meter.Mode;
            var readBackAfterSingle    = (await client.ReadHoldingRegisters(modeRegister, 1)).HoldingRegisters.ToArray();

            await client.WriteMultipleRegister(modeRegister, [ 0x00, (Byte) SunSpecMeterMode.Net ]);

            var modeAfterMultiple      = meter.Mode;
            var readBackAfterMultiple  = (await client.ReadHoldingRegisters(modeRegister, 1)).HoldingRegisters.ToArray();

            Assert.Multiple(() => {

                Assert.That(sunSpec.Requests.Select(info => (info.FunctionCode, info.Address)),
                            Is.EqualTo(new[] {
                                (ModbusFunctionCodes.WriteSingleRegister,    modeAddress),
                                (ModbusFunctionCodes.ReadHoldingRegisters,   modeAddress),
                                (ModbusFunctionCodes.WriteMultipleRegisters, modeAddress),
                                (ModbusFunctionCodes.ReadHoldingRegisters,   modeAddress)
                            }));

                Assert.That(modeAfterSingle,        Is.EqualTo(SunSpecMeterMode.ExportOnly));
                Assert.That(readBackAfterSingle,    Is.EqualTo(new[] { (UInt16) SunSpecMeterMode.ExportOnly }));

                Assert.That(modeAfterMultiple,      Is.EqualTo(SunSpecMeterMode.Net));
                Assert.That(readBackAfterMultiple,  Is.EqualTo(new[] { (UInt16) SunSpecMeterMode.Net }));

            });

        }

        #endregion

        #region Hermod_ModbusTLSFrontend_SaysWhoIsConnected_Test()

        /// <summary>
        /// A connection is said once its handshake held - before it asked
        /// anything - with where it comes from, the SunSpec role and the
        /// certificate of its client; and said again, the same, when it is over.
        /// A request on it names the connection by the same number.
        /// </summary>
        [Test]
        public async Task Hermod_ModbusTLSFrontend_SaysWhoIsConnected_Test()
        {

            using       var meter    = new SunSpecMeterDevice("meter-test-connections", SunSpecMeterMode.Net);
            await using var sunSpec  = await SunSpecMeterServer.StartAsync(meter);

            Assert.That(sunSpec.Opened, Is.Empty);

            var client = await sunSpec.ConnectAsync(SunSpecRoles.GridService, StartingAddressOffset: 1);

            try
            {

                // The client's handshake is done a moment before the frontend's.
                for (var attempt = 0; attempt < 50 && sunSpec.Opened.IsEmpty; attempt++)
                    await Task.Delay(100);

                var expected = X509CertificateLoader.LoadPkcs12FromFile(
                                   Path.Combine(sunSpec.PKIDirectory, $"client-{SunSpecRoles.GridService}.pfx"),
                                   "demo"
                               );

                var opened   = sunSpec.Opened.Single();

                Assert.Multiple(() => {

                    Assert.That(sunSpec.Requests,          Is.Empty, "known before it asked anything");
                    Assert.That(sunSpec.Closed,            Is.Empty);

                    Assert.That(opened.Role,               Is.EqualTo(SunSpecRoles.GridService));
                    Assert.That(opened.Peer,               Does.StartWith("127.0.0.1:"));
                    Assert.That(opened.ClientSubject,      Is.EqualTo(expected.Subject));
                    Assert.That(opened.ClientFingerprint,  Is.EqualTo(expected.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256)));
                    Assert.That(opened.Protocol,           Is.EqualTo(SslProtocols.Tls12).Or.EqualTo(SslProtocols.Tls13));
                    Assert.That(opened.Since,              Is.EqualTo(DateTimeOffset.UtcNow).Within(TimeSpan.FromSeconds(30)));

                });

                await client.ReadHoldingRegisters(SunSpecMeterMap.Addr(SunSpecMeterMap.OffMeterMeterMode), 1);

                Assert.Multiple(() => {
                    Assert.That(sunSpec.Requests.Single().ConnectionId,  Is.EqualTo(opened.ConnectionId));
                    Assert.That(sunSpec.Requests.Single().Peer,          Is.EqualTo(opened.Peer));
                    Assert.That(sunSpec.Closed,                          Is.Empty);
                });

                client.Dispose();

                for (var attempt = 0; attempt < 80 && sunSpec.Closed.IsEmpty; attempt++)
                    await Task.Delay(100);

                Assert.Multiple(() => {
                    Assert.That(sunSpec.Closed.Single(),  Is.EqualTo(opened), "the connection that began is the one that ended");
                    Assert.That(sunSpec.Opened,           Has.Count.EqualTo(1));
                });

            }
            finally
            {
                client.Dispose();
            }

        }

        #endregion

        #region Hermod_ModbusTLSFrontend_SaysWhyItCouldNotBind_Test()

        /// <summary>
        /// A frontend whose port is taken says so through BoundEndPoint, with the
        /// error its bind failed with - rather than leaving whoever waits for it
        /// to poll a port that something else answers.
        /// </summary>
        [Test]
        public async Task Hermod_ModbusTLSFrontend_SaysWhyItCouldNotBind_Test()
        {

            var pkiDirectory = Path.Combine(
                                   TestContext.CurrentContext.WorkDirectory,
                                   "SunSpecModbusTLS",
                                   Guid.NewGuid().ToString("N")
                               );

            await new ModbusPKI().BuildPKI(pkiDirectory);

            // Listening for as long as the test runs, so that the port is taken
            // when the frontend comes to bind it.
            using var occupied     = new TcpListener(NetIPAddress.Loopback, 0);
            occupied.Start();

            using var meter        = new SunSpecMeterDevice("meter-test-taken-port", SunSpecMeterMode.ImportOnly);
            using var frontend     = new ModbusTlsFrontend(
                                         new ModbusTlsFrontendOptions(
                                             NetIPAddress.Loopback,
                                             IPPort.Parse(((System.Net.IPEndPoint) occupied.LocalEndpoint).Port),
                                             Path.Combine(pkiDirectory, "server.pfx"),
                                             "demo",
                                             Path.Combine(pkiDirectory, "issuing-clients-ca.crt"),
                                             TimeoutsUpTo,
                                             TimeoutsUpTo,
                                             TimeoutsUpTo
                                         ),
                                         new SunSpecBackendFactory(meter),
                                         new AuthorizationPolicy(meter),
                                         new NUnitLogger<ModbusTlsFrontend>()
                                     );

            var frontendTask       = frontend.RunAsync();

            Assert.That(async () => await frontend.BoundEndPoint.WaitAsync(TimeSpan.FromSeconds(5)),
                        Throws.InstanceOf<SocketException>().
                               With.Property(nameof(SocketException.SocketErrorCode)).EqualTo(SocketError.AddressAlreadyInUse),
                        "BoundEndPoint did not say why the frontend could not bind.");

            Assert.That(async () => await frontendTask,
                        Throws.InstanceOf<SocketException>(),
                        "RunAsync() did not fail with the bind.");

        }

        #endregion


        #region Hermod_ModbusTLSFrontend_BuildsItsCertificateContextsBeforeItSaysWhereItListens_Test()

        /// <summary>
        /// The TLS contexts of the certificates a frontend is given are built by
        /// the time it says where it listens - not by the first handshake that
        /// needs one, which used to build them on its client's handshake clock.
        /// </summary>
        [Test]
        public async Task Hermod_ModbusTLSFrontend_BuildsItsCertificateContextsBeforeItSaysWhereItListens_Test()
        {

            var pkiDirectory = Path.Combine(
                                   TestContext.CurrentContext.WorkDirectory,
                                   "SunSpecModbusTLS",
                                   Guid.NewGuid().ToString("N")
                               );

            var rootA = Path.Combine(pkiDirectory, "root-a");
            var rootB = Path.Combine(pkiDirectory, "root-b");

            await new ModbusPKI().BuildPKI(rootA);
            await new ModbusPKI().BuildPKI(rootB);

            var chainA = LoadServerChain(Path.Combine(rootA, "server.pfx"));
            var chainB = LoadServerChain(Path.Combine(rootB, "server.pfx"));

            try
            {

                using var meter        = new SunSpecMeterDevice("meter-test-contexts", SunSpecMeterMode.ImportOnly);
                using var frontendCts  = new CancellationTokenSource(StartUpTo + TimeoutsUpTo + TimeSpan.FromSeconds(20));
                using var frontend     = new ModbusTlsFrontend(
                                             new ModbusTlsFrontendOptions(
                                                 NetIPAddress.Loopback,
                                                 IPPort.Zero,  // any free port - the frontend says which
                                                 Path.Combine(rootA, "server.pfx"),
                                                 "demo",
                                                 Path.Combine(rootA, "issuing-clients-ca.crt"),
                                                 TimeoutsUpTo,
                                                 TimeoutsUpTo,
                                                 TimeoutsUpTo,
                                                 [
                                                     new ModbusTlsFrontendSNIBinding(
                                                         "meter-b.sunspec.test",
                                                         Path.Combine(rootB, "server.pfx"),
                                                         "demo",
                                                         Path.Combine(rootB, "issuing-clients-ca.crt")
                                                     )
                                                 ]
                                             ),
                                             new SunSpecBackendFactory(meter),
                                             new AuthorizationPolicy(meter),
                                             new NUnitLogger<ModbusTlsFrontend>()
                                         );

                var frontendTask = frontend.RunAsync(frontendCts.Token);

                await ListenPortOf(frontend);

                Assert.Multiple(() => {
                    Assert.That(ModbusTlsFrontend.HasCertificateContextFor(chainA), Is.True, "the default certificate's TLS context was not built before the frontend said where it listens");
                    Assert.That(ModbusTlsFrontend.HasCertificateContextFor(chainB), Is.True, "the SNI certificate's TLS context was not built before the frontend said where it listens");
                });

                await frontendCts.CancelAsync();
                await frontendTask.WaitAsync(TimeSpan.FromSeconds(2));

            }
            finally
            {
                DisposeChain(chainA);
                DisposeChain(chainB);
                RemoveInstalledAuthorities(rootA);
                RemoveInstalledAuthorities(rootB);
            }

        }

        #endregion

        #region Hermod_ModbusTLSFrontend_AsksItsSelectorAtEveryHandshake_Test()

        /// <summary>
        /// A frontend with a certificate selector builds the context of what the
        /// selector answers at start before it says where it listens - and still
        /// asks the selector at every handshake, so that a certificate replaced
        /// under it is the one the next client sees, as a meter whose certificate
        /// is renewed at runtime needs.
        /// </summary>
        [Test]
        public async Task Hermod_ModbusTLSFrontend_AsksItsSelectorAtEveryHandshake_Test()
        {

            var pkiDirectory = Path.Combine(
                                   TestContext.CurrentContext.WorkDirectory,
                                   "SunSpecModbusTLS",
                                   Guid.NewGuid().ToString("N")
                               );

            var rootA = Path.Combine(pkiDirectory, "root-a");
            var rootB = Path.Combine(pkiDirectory, "root-b");

            await new ModbusPKI().BuildPKI(rootA);
            await new ModbusPKI().BuildPKI(rootB);

            var chainA   = LoadServerChain(Path.Combine(rootA, "server.pfx"));
            var chainB   = LoadServerChain(Path.Combine(rootB, "server.pfx"));
            var anchorA  = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(rootA, "issuing-clients-ca.crt"));
            var anchorB  = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(rootB, "issuing-clients-ca.crt"));
            var current  = chainA;

            try
            {

                using var meter        = new SunSpecMeterDevice("meter-test-selector", SunSpecMeterMode.ImportOnly);
                using var frontendCts  = new CancellationTokenSource(StartUpTo + TimeoutsUpTo + TimeSpan.FromSeconds(20));
                using var frontend     = new ModbusTlsFrontend(
                                             new ModbusTlsFrontendOptions(
                                                 NetIPAddress.Loopback,
                                                 IPPort.Zero,  // any free port - the frontend says which
                                                 null,
                                                 null,
                                                 null,
                                                 TimeoutsUpTo,
                                                 TimeoutsUpTo,
                                                 TimeoutsUpTo,
                                                 ServerCertificateSelector:  serverName => current,
                                                 ClientTrustAnchors:         () => [ anchorA, anchorB ]
                                             ),
                                             new SunSpecBackendFactory(meter),
                                             new AuthorizationPolicy(meter),
                                             new NUnitLogger<ModbusTlsFrontend>()
                                         );

                var frontendTask = frontend.RunAsync(frontendCts.Token);
                var listenPort   = await ListenPortOf(frontend);

                Assert.Multiple(() => {
                    Assert.That(ModbusTlsFrontend.HasCertificateContextFor(chainA), Is.True,  "the TLS context of the selector's first answer was not built before the frontend said where it listens");
                    Assert.That(ModbusTlsFrontend.HasCertificateContextFor(chainB), Is.False, "a TLS context was built for a certificate the selector had not answered with yet");
                });

                // Replaced under the running frontend: the next client is shown
                // the new certificate, which ReadAndAssertEnergyMeterAsync pins.
                current = chainB;

                await ReadAndAssertEnergyMeterAsync(
                          listenPort,
                          null,
                          rootB,
                          frontendCts.Token
                      );

                await frontendCts.CancelAsync();
                await frontendTask.WaitAsync(TimeSpan.FromSeconds(2));

            }
            finally
            {
                DisposeChain(chainA);
                DisposeChain(chainB);
                anchorA.Dispose();
                anchorB.Dispose();
                RemoveInstalledAuthorities(rootA);
                RemoveInstalledAuthorities(rootB);
            }

        }

        #endregion

        #region Hermod_ModbusTLSFrontend_FailsAtOnceWithoutACertificate_Test()

        /// <summary>
        /// A frontend whose selector has no certificate to show fails in the call
        /// to RunAsync() itself - before its first await, where a host that starts
        /// it sees so at once - and says why through BoundEndPoint as well.
        /// </summary>
        [Test]
        public void Hermod_ModbusTLSFrontend_FailsAtOnceWithoutACertificate_Test()
        {

            var noCertificate      = new InvalidOperationException("This meter has no valid Modbus/TLS certificate to show.");

            using var meter        = new SunSpecMeterDevice("meter-test-no-certificate", SunSpecMeterMode.ImportOnly);
            using var frontend     = new ModbusTlsFrontend(
                                         new ModbusTlsFrontendOptions(
                                             NetIPAddress.Loopback,
                                             IPPort.Zero,  // any free port - the frontend says which
                                             null,
                                             null,
                                             null,
                                             TimeoutsUpTo,
                                             TimeoutsUpTo,
                                             TimeoutsUpTo,
                                             ServerCertificateSelector:  serverName => throw noCertificate,
                                             ClientTrustAnchors:         () => []
                                         ),
                                         new SunSpecBackendFactory(meter),
                                         new AuthorizationPolicy(meter),
                                         new NUnitLogger<ModbusTlsFrontend>()
                                     );

            var frontendTask       = frontend.RunAsync();

            Assert.Multiple(() => {

                Assert.That(frontendTask.IsFaulted,                   Is.True,                 "RunAsync() did not fail at once");
                Assert.That(frontendTask.Exception?.InnerException,   Is.SameAs(noCertificate));

                Assert.That(async () => await frontend.BoundEndPoint.WaitAsync(TimeSpan.FromSeconds(5)),
                            Throws.Exception.SameAs(noCertificate),
                            "BoundEndPoint did not say why the frontend will not listen");

            });

        }

        #endregion

        #region Hermod_ModbusTLSFrontend_LetsGoOfItsPortWhenItsTLSContextFails_Test()

        /// <summary>
        /// A frontend that fails while it builds its TLS contexts at start lets go
        /// of the port it bound and says why through BoundEndPoint, rather than
        /// leaving the port open with nobody accepting on it. A context that
        /// cannot be built is no such failure - it is left to the handshake, with
        /// a warning - so what fails here is the logger that is told so.
        /// </summary>
        [Test]
        public async Task Hermod_ModbusTLSFrontend_LetsGoOfItsPortWhenItsTLSContextFails_Test()
        {

            using var key          = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var certificate        = new CertificateRequest("CN=meter-test-disposed", key, HashAlgorithmName.SHA256).
                                         CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            var chain              = new ServerCertificateChain(certificate);

            // A port that was free a moment ago: the frontend cannot say which it
            // bound when it fails.
            var probe              = new TcpListener(NetIPAddress.Loopback, 0);
            probe.Start();
            var port               = IPPort.Parse(((System.Net.IPEndPoint) probe.LocalEndpoint).Port);
            probe.Stop();

            using var meter        = new SunSpecMeterDevice("meter-test-disposed", SunSpecMeterMode.ImportOnly);
            using var frontend     = new ModbusTlsFrontend(
                                         new ModbusTlsFrontendOptions(
                                             NetIPAddress.Loopback,
                                             port,
                                             null,
                                             null,
                                             null,
                                             TimeoutsUpTo,
                                             TimeoutsUpTo,
                                             TimeoutsUpTo,
                                             ServerCertificateSelector:  serverName => chain,
                                             // Asked once at start, after the certificate was
                                             // logged and before its TLS context is built: the
                                             // certificate is gone by then, and its context
                                             // cannot be built.
                                             ClientTrustAnchors:         () => {
                                                                             certificate.Dispose();
                                                                             return [];
                                                                         }
                                         ),
                                         new SunSpecBackendFactory(meter),
                                         new AuthorizationPolicy(meter),
                                         new FailingAtWarningsLogger<ModbusTlsFrontend>()
                                     );

            var frontendTask       = frontend.RunAsync();

            Assert.That(async () => await frontend.BoundEndPoint.WaitAsync(TimeSpan.FromSeconds(10)),
                        Throws.InstanceOf<FailingAtWarningsLogger<ModbusTlsFrontend>.Failure>(),
                        "BoundEndPoint did not say why the frontend will not listen");

            Assert.That(async () => await frontendTask.WaitAsync(TimeSpan.FromSeconds(10)),
                        Throws.InstanceOf<FailingAtWarningsLogger<ModbusTlsFrontend>.Failure>(),
                        "RunAsync() did not fail");

            // The port is free again: nobody answers on it, and another listener
            // can have it.
            using (var client = new TcpClient())
                Assert.That(async () => await client.ConnectAsync(NetIPAddress.Loopback, port.ToInt32()),
                            Throws.InstanceOf<SocketException>(),
                            "something still accepts on the port of the frontend that failed");

            var again = new TcpListener(NetIPAddress.Loopback, port.ToInt32());

            Assert.That(() => again.Start(), Throws.Nothing, "the port of the frontend that failed is still taken");

            again.Stop();

        }

        #endregion

        #region (private) StartServeAndStop(Chain, PKIDirectory, MeterName)

        /// <summary>
        /// A frontend that shows the given chain is started, read from once by a
        /// client that pins the server certificate of the given PKI, and stopped.
        /// </summary>
        private static async Task StartServeAndStop(ServerCertificateChain  Chain,
                                                    String                  PKIDirectory,
                                                    String                  MeterName)
        {

            using var anchor       = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(PKIDirectory, "issuing-clients-ca.crt"));
            using var meter        = new SunSpecMeterDevice(MeterName, SunSpecMeterMode.ImportOnly);
            using var frontendCts  = new CancellationTokenSource(StartUpTo + TimeoutsUpTo + TimeSpan.FromSeconds(20));
            using var frontend     = new ModbusTlsFrontend(
                                         new ModbusTlsFrontendOptions(
                                             NetIPAddress.Loopback,
                                             IPPort.Zero,  // any free port - the frontend says which
                                             null,
                                             null,
                                             null,
                                             TimeoutsUpTo,
                                             TimeoutsUpTo,
                                             TimeoutsUpTo,
                                             ServerCertificateSelector:  serverName => Chain,
                                             ClientTrustAnchors:         () => [ anchor ]
                                         ),
                                         new SunSpecBackendFactory(meter),
                                         new AuthorizationPolicy(meter),
                                         new NUnitLogger<ModbusTlsFrontend>()
                                     );

            var frontendTask = frontend.RunAsync(frontendCts.Token);
            var listenPort   = await ListenPortOf(frontend);

            await ReadAndAssertEnergyMeterAsync(
                      listenPort,
                      null,
                      PKIDirectory,
                      frontendCts.Token
                  );

            await frontendCts.CancelAsync();
            await frontendTask.WaitAsync(TimeSpan.FromSeconds(2));

        }

        #endregion

        #region Hermod_ModbusTLSFrontend_StartsAgainWithTheSameCertificateLoadedAnew_Test()

        /// <summary>
        /// A frontend that was stopped, and whose certificate was disposed with
        /// it, is started again with the same certificate loaded anew - as a host
        /// does that reads its certificate again at every start: the TLS contexts
        /// of all frontends are kept by the thumbprints of the chain, and the one
        /// kept for the disposed certificate is not handed to the new start.
        /// </summary>
        [Test]
        public async Task Hermod_ModbusTLSFrontend_StartsAgainWithTheSameCertificateLoadedAnew_Test()
        {

            var pkiDirectory = Path.Combine(
                                   TestContext.CurrentContext.WorkDirectory,
                                   "SunSpecModbusTLS",
                                   Guid.NewGuid().ToString("N")
                               );

            await new ModbusPKI().BuildPKI(pkiDirectory);

            try
            {

                var first   = LoadServerChain(Path.Combine(pkiDirectory, "server.pfx"));

                await StartServeAndStop(first,  pkiDirectory, "meter-test-restart-first");

                DisposeChain(first);

                var again   = LoadServerChain(Path.Combine(pkiDirectory, "server.pfx"));

                Assert.That(again.CacheKey, Is.EqualTo(first.CacheKey), "the certificate loaded anew is not the same certificate");

                try
                {
                    await StartServeAndStop(again, pkiDirectory, "meter-test-restart-again");
                }
                finally
                {
                    DisposeChain(again);
                }

            }
            finally
            {
                RemoveInstalledAuthorities(pkiDirectory);
            }

        }

        #endregion

        #region Hermod_ModbusTLSFrontend_StartsAgainWithAnotherCertificate_Test()

        /// <summary>
        /// A frontend that was stopped, and whose certificate was disposed with
        /// it, is started again with another certificate - of another PKI here -
        /// and shows that one.
        /// </summary>
        [Test]
        public async Task Hermod_ModbusTLSFrontend_StartsAgainWithAnotherCertificate_Test()
        {

            var pkiDirectory = Path.Combine(
                                   TestContext.CurrentContext.WorkDirectory,
                                   "SunSpecModbusTLS",
                                   Guid.NewGuid().ToString("N")
                               );

            var rootA = Path.Combine(pkiDirectory, "root-a");
            var rootB = Path.Combine(pkiDirectory, "root-b");

            await new ModbusPKI().BuildPKI(rootA);
            await new ModbusPKI().BuildPKI(rootB);

            try
            {

                var first   = LoadServerChain(Path.Combine(rootA, "server.pfx"));

                await StartServeAndStop(first,  rootA, "meter-test-other-first");

                DisposeChain(first);

                var other   = LoadServerChain(Path.Combine(rootB, "server.pfx"));

                try
                {
                    await StartServeAndStop(other, rootB, "meter-test-other-again");
                }
                finally
                {
                    DisposeChain(other);
                }

            }
            finally
            {
                RemoveInstalledAuthorities(rootA);
                RemoveInstalledAuthorities(rootB);
            }

        }

        #endregion

        #region Hermod_ModbusTLSFrontend_ResumesNoSession_Test()

        /// <summary>
        /// A frontend resumes no TLS session: a client that would resume one is
        /// asked for its certificate at every handshake, because the role in it
        /// is what every request is decided by, and a resumed session carries
        /// none.
        /// </summary>
        /// <remarks>
        /// Two frontends in one process with one certificate, and a client that
        /// may resume asking both at the same name - as a charging station asks
        /// two meters of one installer's PKI behind one name. On Linux the first
        /// frontend, asked again at that name, resumed the session the client had
        /// with the second, found no client certificate, and hung up; Windows does
        /// not resume like this, so this is red only where it was wrong.
        /// </remarks>
        [Test]
        public async Task Hermod_ModbusTLSFrontend_ResumesNoSession_Test()
        {

            var pkiDirectory = Path.Combine(
                                   TestContext.CurrentContext.WorkDirectory,
                                   "SunSpecModbusTLS",
                                   Guid.NewGuid().ToString("N")
                               );

            await new ModbusPKI().BuildPKI(pkiDirectory);

            // Each frontend its own chain, read from the same files - as two meters of
            // one PKI are.
            var chainA = ServerCertificateChain.Load(Path.Combine(pkiDirectory, "server.chain.crt"), Path.Combine(pkiDirectory, "server.key"));
            var chainB = ServerCertificateChain.Load(Path.Combine(pkiDirectory, "server.chain.crt"), Path.Combine(pkiDirectory, "server.key"));
            var anchor = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(pkiDirectory, "ca.crt"));

            try
            {

                using var first        = new SunSpecMeterDevice("meter-test-resume-1", SunSpecMeterMode.ImportOnly);
                using var second       = new SunSpecMeterDevice("meter-test-resume-2", SunSpecMeterMode.ImportOnly);
                using var frontendCts  = new CancellationTokenSource(StartUpTo + TimeoutsUpTo + TimeSpan.FromSeconds(30));

                ModbusTlsFrontend FrontendOf(SunSpecMeterDevice Meter, ServerCertificateChain Chain)

                    => new (
                           new ModbusTlsFrontendOptions(
                               NetIPAddress.Loopback,
                               IPPort.Zero,  // any free port - the frontend says which
                               null,
                               null,
                               null,
                               TimeoutsUpTo,
                               TimeoutsUpTo,
                               TimeoutsUpTo,
                               ServerCertificateSelector:  serverName => Chain,
                               ClientTrustAnchors:         () => [ anchor ]
                           ),
                           new SunSpecBackendFactory(Meter),
                           new AuthorizationPolicy(Meter),
                           new NUnitLogger<ModbusTlsFrontend>()
                       );

                using var frontendOfFirst   = FrontendOf(first,  chainA);
                using var frontendOfSecond  = FrontendOf(second, chainB);

                var firstTask   = frontendOfFirst. RunAsync(frontendCts.Token);
                var secondTask  = frontendOfSecond.RunAsync(frontendCts.Token);

                // A client as .NET makes one by default: one that resumes where it
                // can.
                async Task<Byte[]> ReadMarker(IPPort Port, String Name)
                {

                    using var pem    = X509Certificate2.CreateFromPemFile(Path.Combine(pkiDirectory, "client-ReadOnlySunSpec.crt"),
                                                                          Path.Combine(pkiDirectory, "client-ReadOnlySunSpec.key"));
                    using var leaf   = X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pkcs12), null, OperatingSystem.IsLinux() ? X509KeyStorageFlags.EphemeralKeySet : X509KeyStorageFlags.UserKeySet);
                    var intermediates = new X509Certificate2Collection();
                    intermediates.ImportFromPemFile(Path.Combine(pkiDirectory, "client-ReadOnlySunSpec.chain.crt"));

                    using var tcp = new TcpClient();
                    await tcp.ConnectAsync(NetIPAddress.Loopback, Port.ToInt32(), frontendCts.Token);

                    using var tls = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);

                    await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
                              TargetHost                      = Name,
                              EnabledSslProtocols             = SslProtocols.Tls12 | SslProtocols.Tls13,
                              ClientCertificateContext        = SslStreamCertificateContext.Create(leaf, intermediates, offline: true),
                              CertificateRevocationCheckMode  = X509RevocationMode.NoCheck
                          }, frontendCts.Token);

                    await tls.WriteAsync(new ModbusFrame(1, 1, ModbusPDU.BuildReadHoldingRegisters(40000, 2)).ToBytes(), frontendCts.Token);

                    return (await ModbusFrame.ReadAsync(tls, frontendCts.Token)).Pdu;

                }

                var fromTheFirst      = await ReadMarker(await ListenPortOf(frontendOfFirst),  "127.0.0.1");
                var fromTheSecond     = await ReadMarker(await ListenPortOf(frontendOfSecond), "localhost");
                var fromTheFirstAgain = await ReadMarker(await ListenPortOf(frontendOfFirst),  "localhost");

                Assert.Multiple(() => {
                    Assert.That(ModbusPDU.DecodeReadResponse(fromTheFirst),       Is.EqualTo(new UInt16[] { 0x5375, 0x6E53 }));
                    Assert.That(ModbusPDU.DecodeReadResponse(fromTheSecond),      Is.EqualTo(new UInt16[] { 0x5375, 0x6E53 }), "the second frontend did not answer a client it could have resumed a session with");
                    Assert.That(ModbusPDU.DecodeReadResponse(fromTheFirstAgain),  Is.EqualTo(new UInt16[] { 0x5375, 0x6E53 }), "the first frontend did not answer the client again");
                });

                await frontendCts.CancelAsync();
                await Task.WhenAll(firstTask, secondTask).WaitAsync(TimeSpan.FromSeconds(2));

            }
            finally
            {
                DisposeChain(chainA);
                DisposeChain(chainB);
                anchor.Dispose();
                RemoveInstalledAuthorities(pkiDirectory);
            }

        }

        #endregion


        #region Hermod_ModbusTLSFrontend_AcceptsOnAHandedOverSocket_AndLeavesItOpen_Test()

        /// <summary>
        /// A frontend given a socket somebody else bound and made listen - as
        /// systemd hands a service the sockets of its .socket unit - accepts on
        /// it and not on the port of its options, says its port as the bound
        /// endpoint, and leaves the socket open when it stops: a frontend run
        /// on it afterwards accepts on it again.
        /// </summary>
        [Test]
        public async Task Hermod_ModbusTLSFrontend_AcceptsOnAHandedOverSocket_AndLeavesItOpen_Test()
        {

            var pkiDirectory = Path.Combine(
                                   TestContext.CurrentContext.WorkDirectory,
                                   "SunSpecModbusTLS",
                                   Guid.NewGuid().ToString("N")
                               );

            await new ModbusPKI().BuildPKI(pkiDirectory);

            using var socket = new Socket(System.Net.Sockets.AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new System.Net.IPEndPoint(NetIPAddress.Loopback, 0));
            socket.Listen();

            var socketPort = IPPort.Parse(((System.Net.IPEndPoint) socket.LocalEndPoint!).Port);

            try
            {

                for (var run = 1; run <= 2; run++)
                {

                    using var meter        = new SunSpecMeterDevice($"meter-handed-over-{run}", SunSpecMeterMode.ImportOnly);
                    using var frontendCts  = new CancellationTokenSource(StartUpTo + TimeoutsUpTo + TimeSpan.FromSeconds(20));
                    using var frontend     = new ModbusTlsFrontend(
                                                 new ModbusTlsFrontendOptions(
                                                     NetIPAddress.Loopback,
                                                     IPPort.Zero,  // not bound: the socket is
                                                     Path.Combine(pkiDirectory, "server.pfx"),
                                                     "demo",
                                                     Path.Combine(pkiDirectory, "issuing-clients-ca.crt"),
                                                     TimeoutsUpTo,
                                                     TimeoutsUpTo,
                                                     TimeoutsUpTo
                                                 ),
                                                 new SunSpecBackendFactory(meter),
                                                 new AuthorizationPolicy(meter),
                                                 new NUnitLogger<ModbusTlsFrontend>()
                                             );

                    frontend.ListenOn(socket);

                    var frontendTask = frontend.RunAsync(frontendCts.Token);

                    Assert.That(await ListenPortOf(frontend), Is.EqualTo(socketPort), $"Run {run}: the bound endpoint is not the socket's.");

                    Assert.That(() => frontend.ListenOn(socket),
                                Throws.InstanceOf<InvalidOperationException>(),
                                $"Run {run}: a running frontend was given a socket.");

                    await ReadAndAssertEnergyMeterAsync(
                              socketPort,
                              null,
                              pkiDirectory,
                              frontendCts.Token
                          );

                    await frontendCts.CancelAsync();
                    await frontendTask.WaitAsync(TimeSpan.FromSeconds(2));

                    // Stopped, and the socket is still open and listening.
                    Assert.That(socket.SafeHandle.IsClosed, Is.False, $"Run {run}: the frontend closed the socket it was handed.");
                    Assert.That(socket.GetSocketOption(SocketOptionLevel.Socket, SocketOptionName.AcceptConnection), Is.Not.EqualTo(0), $"Run {run}: the socket no longer listens.");

                }

            }
            finally
            {
                RemoveInstalledAuthorities(pkiDirectory);
            }

        }

        #endregion

        #region Hermod_ModbusTLSFrontend_NamesAnIPv4ClientOfADualStackSocketByItsIPv4Address_Test()

        /// <summary>
        /// A client of IPv4 on a socket of both families - BindIPv6Only=both of a
        /// .socket unit - is named by its IPv4 address in the connection said to
        /// be open, and not as ::ffff:127.0.0.1.
        /// </summary>
        [Test]
        public async Task Hermod_ModbusTLSFrontend_NamesAnIPv4ClientOfADualStackSocketByItsIPv4Address_Test()
        {

            Socket socket;

            try
            {
                socket = new Socket(System.Net.Sockets.AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp) { DualMode = true };
                socket.Bind(new System.Net.IPEndPoint(NetIPAddress.IPv6Any, 0));
                socket.Listen();
            }
            catch (SocketException e)
            {
                Assert.Ignore($"No socket of both families here: {e.Message}");
                return;
            }

            var pkiDirectory = Path.Combine(
                                   TestContext.CurrentContext.WorkDirectory,
                                   "SunSpecModbusTLS",
                                   Guid.NewGuid().ToString("N")
                               );

            await new ModbusPKI().BuildPKI(pkiDirectory);

            try
            {

                using var meter        = new SunSpecMeterDevice("meter-dual-stack", SunSpecMeterMode.ImportOnly);
                using var frontendCts  = new CancellationTokenSource(StartUpTo + TimeoutsUpTo + TimeSpan.FromSeconds(20));
                using var frontend     = new ModbusTlsFrontend(
                                             new ModbusTlsFrontendOptions(
                                                 NetIPAddress.Loopback,
                                                 IPPort.Zero,
                                                 Path.Combine(pkiDirectory, "server.pfx"),
                                                 "demo",
                                                 Path.Combine(pkiDirectory, "issuing-clients-ca.crt"),
                                                 TimeoutsUpTo,
                                                 TimeoutsUpTo,
                                                 TimeoutsUpTo
                                             ),
                                             new SunSpecBackendFactory(meter),
                                             new AuthorizationPolicy(meter),
                                             new NUnitLogger<ModbusTlsFrontend>()
                                         );

                var peers = new ConcurrentQueue<String?>();
                frontend.OnConnectionOpened += connection => peers.Enqueue(connection.Peer);

                frontend.ListenOn(socket);

                var frontendTask = frontend.RunAsync(frontendCts.Token);

                await ReadAndAssertEnergyMeterAsync(
                          await ListenPortOf(frontend),
                          null,
                          pkiDirectory,
                          frontendCts.Token
                      );

                await frontendCts.CancelAsync();
                await frontendTask.WaitAsync(TimeSpan.FromSeconds(2));

                Assert.That(peers,                                          Is.Not.Empty,               "No connection was said to be open.");
                Assert.That(peers.All(peer => peer?.StartsWith("127.0.0.1:") == true), Is.True, $"Named as: {String.Join(", ", peers)}");

            }
            finally
            {
                socket.Dispose();
                RemoveInstalledAuthorities(pkiDirectory);
            }

        }

        #endregion

        #region Hermod_ModbusTLSFrontend_IsGivenNoSocketThatDoesNotListen_Test()

        /// <summary>
        /// A socket that is bound and does not listen, and one of UDP, are not
        /// taken for one to accept on.
        /// </summary>
        [Test]
        public void Hermod_ModbusTLSFrontend_IsGivenNoSocketThatDoesNotListen_Test()
        {

            using var meter     = new SunSpecMeterDevice("meter-refuses-sockets", SunSpecMeterMode.ImportOnly);
            using var frontend  = new ModbusTlsFrontend(
                                      new ModbusTlsFrontendOptions(
                                          NetIPAddress.Loopback,
                                          IPPort.Zero,
                                          null,
                                          null,
                                          null,
                                          TimeoutsUpTo,
                                          TimeoutsUpTo,
                                          TimeoutsUpTo,
                                          ServerCertificateSelector:  serverName => throw new InvalidOperationException("not asked"),
                                          ClientTrustAnchors:         () => []
                                      ),
                                      new SunSpecBackendFactory(meter),
                                      new AuthorizationPolicy(meter),
                                      new NUnitLogger<ModbusTlsFrontend>()
                                  );

            using var bound = new Socket(System.Net.Sockets.AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            bound.Bind(new System.Net.IPEndPoint(NetIPAddress.Loopback, 0));

            using var udp   = new Socket(System.Net.Sockets.AddressFamily.InterNetwork, SocketType.Dgram,  ProtocolType.Udp);
            udp.Bind(new System.Net.IPEndPoint(NetIPAddress.Loopback, 0));

            Assert.That(() => frontend.ListenOn(bound), Throws.ArgumentException, "A socket that does not listen was taken.");
            Assert.That(() => frontend.ListenOn(udp),   Throws.ArgumentException, "A UDP socket was taken.");

        }

        #endregion


        /// <summary>
        /// A server's certificate chain out of its PKCS#12 file, as the frontend
        /// reads it: the certificate with the private key, and everything else
        /// in the file with it.
        /// </summary>
        private static ServerCertificateChain LoadServerChain(String PfxPath)
        {

            var certificates = X509CertificateLoader.LoadPkcs12CollectionFromFile(
                                   PfxPath,
                                   "demo",
                                   X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable
                               ).
                               OfType<X509Certificate2>().
                               ToArray();

            var leaf   = certificates.Single(certificate => certificate.HasPrivateKey);

            var chain  = new ServerCertificateChain(
                             leaf,
                             certificates.Where(certificate => certificate != leaf)
                         );

            // The root, which the chain leaves out, as the frontend's does.
            foreach (var certificate in certificates)
                if (certificate != leaf && !chain.Intermediates.Contains(certificate))
                    certificate.Dispose();

            return chain;

        }

        private static void DisposeChain(ServerCertificateChain Chain)
        {

            Chain.Certificate.Dispose();

            foreach (var intermediate in Chain.Intermediates)
                intermediate.Dispose();

        }

        /// <summary>
        /// How long a frontend may take to say where it listens. It builds the TLS
        /// contexts of its certificates first, which on Windows opens the
        /// intermediate CA store and took 6 to 15 seconds on a loaded machine (see
        /// ModbusTlsFrontend.AcceptAsync). Five seconds, as here once, ran out
        /// whenever other test fixtures or test suites kept the machine busy. The
        /// bound is only there so that a frontend which never says fails the test.
        /// Every frontend's own deadline starts before this and is longer by it,
        /// and by TimeoutsUpTo.
        ///
        /// 60 seconds ran out as well, at 68 and 74 s, in two of 18 processes that
        /// ran this fixture beside five others and the suites of other sessions.
        /// What takes the time is SslStreamCertificateContext.Create on Windows,
        /// not the thread pool: the Task.Run that calls it started within 100 ms
        /// throughout. With intermediates, it opens the current user's CA store,
        /// which every process of the user shares and every test PKI writes to.
        /// Measured on 2026-12-06, with 199 certificates in that store: opening it
        /// costs about 0.4 s of CPU (parsing them all, 17 ms), and a context with
        /// new intermediates 0.3 to 0.9 s. Six processes of this fixture at once
        /// took it to 3 s at the median and 10 s at most, and a frontend to 16 s
        /// before it said where it listens.
        /// </summary>
        private static readonly TimeSpan StartUpTo = TimeSpan.FromSeconds(120);

        /// <summary>
        /// The frontend's handshake, idle and write timeouts, and the client's
        /// request timeout, which bounds its connect and handshake as well. They
        /// were 5 seconds, and beside other test suites that ran out: a frontend
        /// whose selector answers with a new certificate builds its TLS context in
        /// the first handshake that needs it, a client of a test builds its own
        /// while the frontend's handshake clock runs, and a client that waits 1.1 s
        /// before its first read was closed for 5 s of idleness. None of the tests
        /// here is about these timeouts.
        /// </summary>
        private static readonly TimeSpan TimeoutsUpTo = TimeSpan.FromSeconds(30);

        /// <summary>
        /// The port the frontend was given for port 0 - known once it has bound
        /// its listener, which is also when a client may connect.
        /// </summary>
        private static async Task<IPPort> ListenPortOf(ModbusTlsFrontend Frontend)
            => IPPort.Parse((await Frontend.BoundEndPoint.WaitAsync(StartUpTo)).Port);

        /// <summary>
        /// Take the certificate authorities of a test PKI out of the intermediate
        /// CA stores again, where a frontend's TLS context has put them.
        /// </summary>
        /// <remarks>
        /// See <see cref="InstalledAuthorities"/>. Every test here builds a PKI of
        /// its own, with names of its own, so every run left one more CA behind: on
        /// 2026-10-02 the store held 3,900 certificates, 1,283 of them issuing
        /// device CAs of ModbusPKI. The frontend loads that store for each client
        /// certificate it checks, two or three times per handshake, which under
        /// load came to more than the 5 s handshake timeout.
        /// </remarks>
        private static void RemoveInstalledAuthorities(String PKIDirectory)
        {

            if (!OperatingSystem.IsWindows())
                return;

            var authorities = new[] { "ca.crt", "issuing-device-ca.crt", "issuing-clients-ca.crt" }.
                                  Select (fileName => Path.Combine(PKIDirectory, fileName)).
                                  Where  (File.Exists).
                                  Select (X509CertificateLoader.LoadCertificateFromFile).
                                  ToArray();

            try
            {
                InstalledAuthorities.Remove(authorities);
            }
            finally
            {
                foreach (var authority in authorities)
                    authority.Dispose();
            }

        }

        private static async Task ReadAndAssertEnergyMeterAsync(IPPort              listenPort,
                                                                String?            TLSHostname,
                                                                String             pkiDirectory,
                                                                CancellationToken  ct)
        {

            var expectedServerCertificate = X509CertificateLoader.LoadCertificateFromFile(
                                                Path.Combine(pkiDirectory, "server.crt")
                                            );

            var clientCertificateChain = LoadPkcs12CertificateChain(
                                             Path.Combine(pkiDirectory, $"client-{SunSpecRoles.ReadOnly}.pfx"),
                                             "demo",
                                             "Issuing Clients CA"
                                         );

            using var client = new HermodModbusTCPClient(
                                   IPv4Address.Localhost,
                                   listenPort,
                                   UnitAddress:                1,
                                   StartingAddressOffset:      1,
                                   RemoteCertificateValidator: (sender,
                                                                serverCertificate,
                                                                serverCertificateChain,
                                                                modbusClient,
                                                                policyErrors) =>
                                                                    ValidatePinnedServerCertificate(
                                                                        serverCertificate,
                                                                        expectedServerCertificate
                                                                    ),
                                   ClientCert:                 clientCertificateChain[0],
                                   ClientCertificateChain:     clientCertificateChain,
                                   TLSHostname:                TLSHostname,
                                   TLSProtocol:                SslProtocols.Tls12 | SslProtocols.Tls13,
                                   PreferIPv4:                 true,
                                   RequestTimeout:             TimeoutsUpTo,  // its connect and TLS handshake too
                                   MaxNumberOfRetries:         1
                               );

            var connectResult = await client.ReconnectAsync(ct);
            Assert.That(connectResult.IsSuccess,
                        Is.True,
                        String.Join(", ", connectResult.Errors.Select(error => error.ToString())));

            await Task.Delay(1100, ct);

            var commonResponse = await client.ReadHoldingRegisters(
                                     SunSpecMeterMap.BaseAddress,
                                     2
                                 );
            var commonRegisters = commonResponse.HoldingRegisters.ToArray();

            var meterResponse = await client.ReadHoldingRegisters(
                                    SunSpecMeterMap.Addr(SunSpecMeterMap.OffMeterId),
                                    (ushort) (SunSpecMeterMap.MeterModelLength + 4)
                                );
            var meterRegisters = meterResponse.HoldingRegisters.ToArray();

            Assert.Multiple(() => {

                Assert.That(commonRegisters, Has.Length.EqualTo(2));
                Assert.That(meterRegisters,  Has.Length.EqualTo(SunSpecMeterMap.MeterModelLength + 4));

                Assert.That(commonRegisters[0], Is.EqualTo((ushort)(SunSpecMeterMap.SunSpecMarker >> 16)));
                Assert.That(commonRegisters[1], Is.EqualTo((ushort)(SunSpecMeterMap.SunSpecMarker & 0xFFFF)));

                Assert.That(meterRegisters[0], Is.EqualTo(SunSpecMeterMap.MeterModelId));
                Assert.That(meterRegisters[1], Is.EqualTo(SunSpecMeterMap.MeterModelLength));

                Assert.That(meterRegisters[SunSpecMeterMap.OffMeterPhV - SunSpecMeterMap.OffMeterId], Is.InRange((ushort)2280, (ushort)2320));
                Assert.That(meterRegisters[SunSpecMeterMap.OffMeterHz  - SunSpecMeterMap.OffMeterId], Is.InRange((ushort)4990, (ushort)5010));

                // This meter is in front of a load, so it draws - and SunSpec "A"
                // is the TOTAL current, which is the three phases added up.
                Assert.That((short) meterRegisters[SunSpecMeterMap.OffMeterW - SunSpecMeterMap.OffMeterId], Is.GreaterThan(0));
                Assert.That((short) meterRegisters[SunSpecMeterMap.OffMeterA - SunSpecMeterMap.OffMeterId],
                            Is.EqualTo((short) meterRegisters[SunSpecMeterMap.OffMeterAphA - SunSpecMeterMap.OffMeterId] +
                                       (short) meterRegisters[SunSpecMeterMap.OffMeterAphB - SunSpecMeterMap.OffMeterId] +
                                       (short) meterRegisters[SunSpecMeterMap.OffMeterAphC - SunSpecMeterMap.OffMeterId]));

                Assert.That(meterRegisters[SunSpecMeterMap.OffMeterMeterMode - SunSpecMeterMap.OffMeterId],
                            Is.EqualTo((ushort) SunSpecMeterMode.ImportOnly));

                Assert.That(meterRegisters[SunSpecMeterMap.OffEndModelId  - SunSpecMeterMap.OffMeterId], Is.EqualTo(SunSpecMeterMap.EndModelId));
                Assert.That(meterRegisters[SunSpecMeterMap.OffEndModelLen - SunSpecMeterMap.OffMeterId], Is.EqualTo((ushort)0));

            });

            await client.Close();

        }

        private static X509Certificate2[] LoadPkcs12CertificateChain(String path,
                                                                     String password,
                                                                     String issuingCAName)
        {

            var certificates = X509CertificateLoader.LoadPkcs12CollectionFromFile(
                                   path,
                                   password,
                                   X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable
                               ).
                               OfType<X509Certificate2>().
                               ToArray();

            var clientCertificate = certificates.
                                        Single(certificate => certificate.HasPrivateKey &&
                                                              !IsCertificateAuthority(certificate));

            var issuingCA = certificates.
                                Single(certificate => IsCertificateAuthority(certificate) &&
                                                      certificate.Subject.Contains(issuingCAName, StringComparison.Ordinal));

            return [
                clientCertificate,
                issuingCA
            ];

        }

        private static Boolean IsCertificateAuthority(X509Certificate2 certificate)
            => certificate.Extensions.
                   OfType<X509BasicConstraintsExtension>().
                   Any(extension => extension.CertificateAuthority);

        private static TLSValidationResult ValidatePinnedServerCertificate(X509Certificate2? serverCertificate,
                                                                           X509Certificate2  expectedServerCertificate)
        {

            if (serverCertificate is null)
                return TLSValidationResult.Failed("The Modbus/TLS server certificate must not be null!");

            return String.Equals(serverCertificate.Thumbprint,
                                 expectedServerCertificate.Thumbprint,
                                 StringComparison.OrdinalIgnoreCase)
                       ? TLSValidationResult.Success()
                       : TLSValidationResult.Failed("The Modbus/TLS server certificate did not match the pinned test certificate!");

        }

        /// <summary>
        /// A simulated SunSpec energy meter behind Hermod's Modbus/TLS frontend, on
        /// a loopback port of the operating system's choosing and with a PKI of its
        /// own - and every request the frontend saw, as it saw it.
        /// </summary>
        private sealed class SunSpecMeterServer : IAsyncDisposable
        {

            private readonly ModbusTlsFrontend        frontend;
            private readonly CancellationTokenSource  frontendCts;
            private readonly Task                     frontendTask;

            public String                              PKIDirectory    { get; }

            /// <summary>
            /// The port the frontend was given, once StartAsync() has returned.
            /// </summary>
            public IPPort                               ListenPort      { get; private set; }

            /// <summary>
            /// Every Modbus request the frontend saw, refused ones included.
            /// </summary>
            public ConcurrentQueue<ModbusRequestInfo>  Requests        { get; } = new();

            /// <summary>
            /// Every connection the frontend said was open, and every one it said was over.
            /// </summary>
            public ConcurrentQueue<ModbusConnectionInfo>  Opened       { get; } = new();
            public ConcurrentQueue<ModbusConnectionInfo>  Closed       { get; } = new();

            private SunSpecMeterServer(String                   PKIDirectory,
                                       ModbusTlsFrontend        Frontend,
                                       CancellationTokenSource  FrontendCts)
            {

                this.PKIDirectory  = PKIDirectory;
                this.frontend      = Frontend;
                this.frontendCts   = FrontendCts;

                frontend.OnModbusRequest    += Requests.Enqueue;
                frontend.OnConnectionOpened += Opened.  Enqueue;
                frontend.OnConnectionClosed += Closed.  Enqueue;

                this.frontendTask  = frontend.RunAsync(frontendCts.Token);

            }

            public static async Task<SunSpecMeterServer> StartAsync(SunSpecMeterDevice Meter)
            {

                var pkiDirectory  = Path.Combine(
                                        TestContext.CurrentContext.WorkDirectory,
                                        "SunSpecModbusTLS",
                                        Guid.NewGuid().ToString("N")
                                    );

                await new ModbusPKI().BuildPKI(pkiDirectory);

                var server        = default(SunSpecMeterServer);

                try
                {

                    server        = new SunSpecMeterServer(
                                        pkiDirectory,
                                        new ModbusTlsFrontend(
                                            new ModbusTlsFrontendOptions(
                                                NetIPAddress.Loopback,
                                                IPPort.Zero,  // any free port - the frontend says which
                                                Path.Combine(pkiDirectory, "server.pfx"),
                                                "demo",
                                                Path.Combine(pkiDirectory, "issuing-clients-ca.crt"),
                                                TimeoutsUpTo,
                                                TimeoutsUpTo,
                                                TimeoutsUpTo
                                            ),
                                            new SunSpecBackendFactory(Meter),
                                            new AuthorizationPolicy(Meter),
                                            new NUnitLogger<ModbusTlsFrontend>()
                                        ),
                                        new CancellationTokenSource(StartUpTo + TimeoutsUpTo + TimeSpan.FromSeconds(20))
                                    );

                    server.ListenPort = await ListenPortOf(server.frontend);

                    return server;

                }
                catch
                {

                    // A server that did not start is stopped again, rather than left
                    // listening until its token runs out. The test is told what went
                    // wrong in the first place, not what stopping a half-started
                    // server has to say.
                    if (server is not null)
                    {
                        try
                        {
                            await server.DisposeAsync();
                        }
                        catch
                        { }
                    }

                    throw;

                }

            }

            /// <summary>
            /// A Hermod Modbus/TLS client, connected with the client certificate
            /// of the given SunSpec role.
            /// </summary>
            public async Task<HermodModbusTCPClient> ConnectAsync(String  Role,
                                                                  Int16   StartingAddressOffset,
                                                                  Byte    UnitAddress   = 1)
            {

                var expectedServerCertificate  = X509CertificateLoader.LoadCertificateFromFile(
                                                     Path.Combine(PKIDirectory, "server.crt")
                                                 );

                var clientCertificateChain     = LoadPkcs12CertificateChain(
                                                     Path.Combine(PKIDirectory, $"client-{Role}.pfx"),
                                                     "demo",
                                                     "Issuing Clients CA"
                                                 );

                var client                     = new HermodModbusTCPClient(
                                                     IPv4Address.Localhost,
                                                     ListenPort,
                                                     UnitAddress:                UnitAddress,
                                                     StartingAddressOffset:      StartingAddressOffset,
                                                     RemoteCertificateValidator: (sender,
                                                                                  serverCertificate,
                                                                                  serverCertificateChain,
                                                                                  modbusClient,
                                                                                  policyErrors) =>
                                                                                      ValidatePinnedServerCertificate(
                                                                                          serverCertificate,
                                                                                          expectedServerCertificate
                                                                                      ),
                                                     ClientCert:                 clientCertificateChain[0],
                                                     ClientCertificateChain:     clientCertificateChain,
                                                     TLSProtocol:                SslProtocols.Tls12 | SslProtocols.Tls13,
                                                     PreferIPv4:                 true,
                                                     RequestTimeout:             TimeoutsUpTo,  // its connect and TLS handshake too
                                                     MaxNumberOfRetries:         1
                                                 );

                var connectResult              = await client.ReconnectAsync(frontendCts.Token);

                Assert.That(connectResult.IsSuccess,
                            Is.True,
                            String.Join(", ", connectResult.Errors.Select(error => error.ToString())));

                return client;

            }

            public async ValueTask DisposeAsync()
            {

                try
                {
                    await frontendCts.CancelAsync();
                    await frontendTask.WaitAsync(TimeSpan.FromSeconds(2));
                }
                finally
                {

                    // Even when the frontend failed, which the wait above reports.
                    frontend.Dispose();
                    frontendCts.Dispose();

                    RemoveInstalledAuthorities(PKIDirectory);

                }

            }

        }

        /// <summary>
        /// A logger that fails where it is told a warning: what a frontend does
        /// when something it calls fails at start.
        /// </summary>
        private sealed class FailingAtWarningsLogger<T> : ILogger<T>
        {

            public sealed class Failure(String Message) : Exception(Message);

            public IDisposable? BeginScope<TState>(TState state) where TState : notnull
                => null;

            public Boolean IsEnabled(LogLevel logLevel)
                => true;

            public void Log<TState>(LogLevel                         logLevel,
                                    EventId                          eventId,
                                    TState                           state,
                                    Exception?                       exception,
                                    Func<TState, Exception?, String> formatter)
            {

                var message = formatter(state, exception);

                TestContext.Out.WriteLine($"{logLevel}: {message}");

                if (logLevel >= LogLevel.Warning)
                    throw new Failure(message);

            }

        }

        private sealed class NUnitLogger<T> : ILogger<T>
        {

            public IDisposable? BeginScope<TState>(TState state) where TState : notnull
                => null;

            public Boolean IsEnabled(LogLevel logLevel)
                => true;

            public void Log<TState>(LogLevel                         logLevel,
                                    EventId                          eventId,
                                    TState                           state,
                                    Exception?                       exception,
                                    Func<TState, Exception?, String> formatter)
            {

                TestContext.Out.WriteLine($"{logLevel}: {formatter(state, exception)}");

                if (exception is not null)
                    TestContext.Out.WriteLine(exception);

            }

        }

    }

}
