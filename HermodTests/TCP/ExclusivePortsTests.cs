/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.ACME;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP2;
using org.GraphDefined.Vanaheimr.Hermod.HTTP3;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;
using org.GraphDefined.Vanaheimr.Hermod.SunSpecModbusTLS.Common;
using org.GraphDefined.Vanaheimr.Hermod.TCP;
using org.GraphDefined.Vanaheimr.Hermod.UDP;

using NetIPAddress = System.Net.IPAddress;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.TCP
{

    /// <summary>
    /// A server has its port for itself. Windows lets somebody else bind 127.0.0.1 beside a server
    /// on every address, on the same port, unless the server says otherwise: the clients of
    /// 127.0.0.1 then reached somebody else, and nobody was told. On macOS that is so for TCP,
    /// whatever a server says. The SMTP server is tested
    /// with its own tests, SMTPSessionWireTests.
    /// </summary>
    [TestFixture]
    public class ExclusivePortsTests
    {

        #region (enum) Kind

        /// <summary>
        /// What listens.
        /// </summary>
        public enum Kind
        {
            TCP,
            TCPOnBothFamilies,
            HTTP2,
            HTTP3,
            HTTP3OnBothFamilies,
            DNSOverUDP,
            DNSOverTCP,
            DNSOverTLS,
            SSH,
            SSHOnBothFamilies,
            SSHLocalForward,
            SSHRemoteForward,
            ACME,
            Modbus,
            UDP
        }

        #endregion

        #region (private) Running

        /// <summary>
        /// A server that runs, on every address of its families.
        /// </summary>
        private sealed class Running(ProtocolType  Protocol,
                                     IPPort        Port,
                                     Func<Task>    Stop) : IAsyncDisposable
        {

            public ProtocolType  Protocol    { get; } = Protocol;
            public IPPort        Port        { get; } = Port;

            public async ValueTask DisposeAsync()
                => await Stop();

        }

        #endregion

        #region (private static) Start(Kind, Port)

        /// <summary>
        /// Start a server on every address.
        /// </summary>
        /// <param name="Kind">What is to listen.</param>
        /// <param name="Port">The port, 0 for one of the operating system's choosing.</param>
        private static async Task<Running> Start(Kind    Kind,
                                                 IPPort  Port)
        {

            switch (Kind)
            {

                case Kind.TCP:
                case Kind.TCPOnBothFamilies: {

                    var server = new TCPEchoTestServer(
                                     IPAddress:  Kind == Kind.TCP ? IPv4Address.Any : IPvXAddress.Any,
                                     TCPPort:    Port
                                 );

                    await server.Start();

                    return new (ProtocolType.Tcp, server.TCPPort, async () => await server.DisposeAsync());

                }

                case Kind.HTTP2: {

                    var server   = new HTTP2Server(
                                       NetIPAddress.Any,
                                       Port,
                                       Certificate:     null,
                                       RequestHandler:  (streamId, headers, body, token) => throw new InvalidOperationException("Nobody asks for anything here!"),
                                       Cleartext:       true
                                   );

                    var running  = server.RunAsync();
                    var bound    = await server.BoundEndPoint.WaitAsync(TestPatience.ForAnAnswer);

                    return new (ProtocolType.Tcp, IPPort.Parse(bound.Port), async () => {
                                   await server.StopAsync();
                                   try { await running; } catch (OperationCanceledException) { }
                               });

                }

                case Kind.HTTP3:
                case Kind.HTTP3OnBothFamilies: {

                    var server = new Http3Server(
                                     Port,
                                     (from, retry) => throw new InvalidOperationException("Nobody connects here!"),
                                     Kind == Kind.HTTP3 ? NetIPAddress.Any : NetIPAddress.IPv6Any
                                 );

                    try
                    {
                        server.Start();
                    }
                    catch
                    {
                        await server.DisposeAsync();
                        throw;
                    }

                    return new (ProtocolType.Udp, server.Port, async () => await server.DisposeAsync());

                }

                case Kind.DNSOverUDP:
                case Kind.DNSOverTCP:
                case Kind.DNSOverTLS: {

                    var certificate  = Kind == Kind.DNSOverTLS
                                           ? SelfSigned()
                                           : null;

                    var server       = new DNSServer(
                                           new AuthoritativeDNSRequestHandler(new InMemoryDNSZone()),
                                           new DNSServerOptions {
                                               EnableUDPMulticast    = false,
                                               EnableUDPUnicast      = Kind == Kind.DNSOverUDP,
                                               EnableTCPUnicast      = Kind == Kind.DNSOverTCP,
                                               EnableTLSUnicast      = Kind == Kind.DNSOverTLS,
                                               UDPUnicastSocket      = new IPSocket(IPvXAddress.Any, Port),
                                               TCPUnicastSocket      = new IPSocket(IPvXAddress.Any, Port),
                                               TLSUnicastSocket      = new IPSocket(IPvXAddress.Any, Port),
                                               TLSServerCertificate  = certificate
                                           }
                                       );

                    await server.Start();

                    var socket       = Kind switch {
                                           Kind.DNSOverUDP  => server.ActiveUDPUnicastSocket,
                                           Kind.DNSOverTCP  => server.ActiveTCPUnicastSocket,
                                           _                => server.ActiveTLSUnicastSocket
                                       };

                    return new (Kind == Kind.DNSOverUDP ? ProtocolType.Udp : ProtocolType.Tcp,
                                socket!.Value.Port,
                                async () => {
                                    await server.Stop();
                                    certificate?.Dispose();
                                });

                }

                case Kind.SSH:
                case Kind.SSHOnBothFamilies: {

                    var listener = SshTcpListener.Start(new IPSocket(Kind == Kind.SSH ? IPv4Address.Any : IPv6Address.Any, Port));

                    return new (ProtocolType.Tcp, listener.LocalEndPoint.Port, () => {
                                   listener.Dispose();
                                   return Task.CompletedTask;
                               });

                }

                case Kind.SSHLocalForward:
                case Kind.SSHRemoteForward: {

                    var hostKey  = SshHostKey.GenerateEd25519();
                    var userKey  = SshHostKey.GenerateEd25519();

                    var server   = new SshServer(new SshServerOptions {
                                       HostKeys          = [ hostKey ],
                                       Authenticator     = SshUserAuthenticator.ForAuthorizedKeys(userKey.PublicKeyBlob),
                                       ForwardingPolicy  = ForwardingPolicy.Custom(TcpIpForward: NetworkAcl.Subnet("0.0.0.0/0"))
                                   });

                    await server.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto));

                    var client   = await SSHClient.Connect("127.0.0.1", server.LocalEndPoint.Port, new SSHClientOptions {
                                       Username       = User_Id.Parse("achim"),
                                       VerifyHostKey  = blob => blob.AsSpan().SequenceEqual(hostKey.PublicKeyBlob),
                                       Credentials    = [ userKey ]
                                   });

                    IPPort port;

                    try
                    {
                        port = Kind == Kind.SSHLocalForward
                                   ? client.StartLocalForward(new IPSocket(IPv4Address.Any, Port), "127.0.0.1", IPPort.Parse(9)).LocalEndPoint.Port
                                   : (await client.RequestRemoteForward("0.0.0.0", Port, "127.0.0.1", IPPort.Parse(9))).BoundPort;
                    }
                    catch
                    {
                        await client.DisposeAsync();
                        await server.DisposeAsync();
                        throw;
                    }

                    return new (ProtocolType.Tcp, port, async () => {
                                   await client.DisposeAsync();
                                   await server.DisposeAsync();
                               });

                }

                case Kind.ACME: {

                    var responder = new TLSALPN01ChallengeResponder(new System.Net.IPEndPoint(NetIPAddress.IPv6Any, Port.ToUInt16()));

                    try
                    {
                        // It listens while a challenge is open.
                        await responder.PrepareAsync(
                                  new ACMEChallengeTask(
                                      ACMEIdentifier.From("www.example.org"),
                                      Wildcard:          false,
                                      Type:              "tls-alpn-01",
                                      Token:             "token",
                                      KeyAuthorization:  "token.thumbprint"
                                  ),
                                  CancellationToken.None
                              );
                    }
                    catch
                    {
                        await responder.DisposeAsync();
                        throw;
                    }

                    return new (ProtocolType.Tcp, IPPort.Parse(responder.LocalEndPoint!.Port), async () => await responder.DisposeAsync());

                }

                case Kind.Modbus: {

                    var certificate  = SelfSigned();
                    var stop         = new CancellationTokenSource();
                    var meter        = new SunSpecMeterDevice("meter", SunSpecMeterMode.ImportOnly, runSimulation: false);
                    var frontend     = new ModbusTlsFrontend(
                                           new ModbusTlsFrontendOptions(
                                               NetIPAddress.Any,
                                               Port,
                                               null,
                                               null,
                                               null,
                                               TestPatience.ForAnAnswer,
                                               TestPatience.ForAnAnswer,
                                               TestPatience.ForAnAnswer,
                                               ServerCertificateSelector:  serverName => new ServerCertificateChain(certificate, []),
                                               ClientTrustAnchors:         () => []
                                           ),
                                           new SunSpecBackendFactory(meter),
                                           new AuthorizationPolicy(meter)
                                       );

                    var running      = frontend.RunAsync(stop.Token);
                    var bound        = await frontend.BoundEndPoint.WaitAsync(TestPatience.ForAnAnswer);

                    return new (ProtocolType.Tcp, IPPort.Parse(bound.Port), async () => {
                                   await stop.CancelAsync();
                                   try { await running; } catch (OperationCanceledException) { }
                                   frontend.   Dispose();
                                   meter.      Dispose();
                                   certificate.Dispose();
                                   stop.       Dispose();
                               });

                }

                default: {

                    var receiver = new UDPReceiver<Byte[]>(
                                       new IPSocket(IPv4Address.Any, Port),
                                       Mapper:     (_, _, _, _, bytes) => bytes,
                                       AutoStart:  false
                                   );

                    return new (ProtocolType.Udp, receiver.LocalSocket.Port, () => {
                                   receiver.Dispose();
                                   return Task.CompletedTask;
                               });

                }

            }

        }

        #endregion

        #region (private static) SelfSigned()

        private static System.Security.Cryptography.X509Certificates.X509Certificate2 SelfSigned()
        {

            using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);

            return new System.Security.Cryptography.X509Certificates.CertificateRequest(
                       "CN=localhost",
                       key,
                       System.Security.Cryptography.HashAlgorithmName.SHA256
                   ).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1),
                                      DateTimeOffset.UtcNow.AddDays(1));

        }

        #endregion

        #region (private static) IsUDP(Kind) / SkipWhereItCannotBe(Kind) / SkipWithoutIPv6(Kind)

        private static Boolean IsUDP(Kind Kind)
            => Kind is Kind.HTTP3 or Kind.HTTP3OnBothFamilies or Kind.DNSOverUDP or Kind.UDP;

        private static void SkipWhereItCannotBe(Kind Kind)
        {

            if (OperatingSystem.IsMacOS() && !IsUDP(Kind))
                Assert.Ignore(SomebodyElse.NotOnMacOS);

            SkipWithoutIPv6(Kind);

        }

        private static void SkipWithoutIPv6(Kind Kind)
        {
            if (Kind is Kind.TCPOnBothFamilies or Kind.HTTP3OnBothFamilies or Kind.SSHOnBothFamilies && !Socket.OSSupportsIPv6)
                Assert.Ignore("This machine has no IPv6.");
        }

        #endregion


        #region NobodyElseGetsThePortOfARunningServer(Kind)

        /// <summary>
        /// While a server listens on every address, nobody else gets its port on 127.0.0.1.
        /// </summary>
        [Test]
        public async Task NobodyElseGetsThePortOfARunningServer([Values] Kind Kind)
        {

            SkipWhereItCannotBe(Kind);

            await using var server = await Start(Kind, IPPort.Zero);

            SomebodyElse.DoesNotGet(server.Protocol, server.Port);

        }

        #endregion

        #region AServerDoesNotStartBesideSomebodyElse(Kind)

        /// <summary>
        /// Where somebody else is on 127.0.0.1 already, a server for every address says that the
        /// port is taken, and does not start as one that is not reached there.
        /// </summary>
        /// <remarks>
        /// Without the DNS server, which binds within a task of its own, and without the forwards
        /// of SSH, which bind the way the SSH server does.
        /// </remarks>
        [Test]
        public async Task AServerDoesNotStartBesideSomebodyElse([Values(Kind.TCP,
                                                                        Kind.TCPOnBothFamilies,
                                                                        Kind.HTTP2,
                                                                        Kind.HTTP3,
                                                                        Kind.HTTP3OnBothFamilies,
                                                                        Kind.SSH,
                                                                        Kind.SSHOnBothFamilies,
                                                                        Kind.ACME,
                                                                        Kind.Modbus,
                                                                        Kind.UDP)] Kind Kind)
        {

            SkipWhereItCannotBe(Kind);

            using var somebodyElse  = SomebodyElse.On(NetIPAddress.Loopback,
                                                      IsUDP(Kind)
                                                          ? ProtocolType.Udp
                                                          : ProtocolType.Tcp,
                                                      IPPort.Zero);

            var thrown              = await Assert.CatchAsync<SocketException>(async () => {
                                                await using var server = await Start(Kind, SomebodyElse.PortOf(somebodyElse));
                                            },
                                            "the server started on a port somebody else has on 127.0.0.1");

            Assert.That(thrown!.SaysPortIsTaken(), Is.True, thrown.ToString());

        }

        #endregion

        #region ASecondServerDoesNotStartOnThePortOfTheFirst(Kind)

        /// <summary>
        /// Two servers do not share a port, each with a part of the clients: the second says that
        /// it is taken, on macOS too. Those of SSH did share it, everywhere but on Windows.
        /// </summary>
        /// <remarks>
        /// Without the DNS server, which binds within a task of its own, and without the remote
        /// forward of SSH, whose client is told by the server.
        /// </remarks>
        [Test]
        public async Task ASecondServerDoesNotStartOnThePortOfTheFirst([Values(Kind.TCP,
                                                                               Kind.TCPOnBothFamilies,
                                                                               Kind.HTTP2,
                                                                               Kind.HTTP3,
                                                                               Kind.HTTP3OnBothFamilies,
                                                                               Kind.SSH,
                                                                               Kind.SSHOnBothFamilies,
                                                                               Kind.SSHLocalForward,
                                                                               Kind.ACME,
                                                                               Kind.Modbus,
                                                                               Kind.UDP)] Kind Kind)
        {

            SkipWithoutIPv6(Kind);

            await using var first  = await Start(Kind, IPPort.Zero);

            var thrown             = await Assert.CatchAsync<SocketException>(async () => {
                                               await using var second = await Start(Kind, first.Port);
                                           },
                                           "a second server started on the port of the first");

            Assert.That(thrown!.SaysPortIsTaken(), Is.True, thrown.ToString());

        }

        #endregion

        #region AChosenPortSomebodyKeepsOnEveryAddress_IsChosenAnew()

        /// <summary>
        /// A port of the system's choosing that somebody took on every address, and for themselves,
        /// while the server was stopped: Windows says AccessDenied of it on 127.0.0.1, not
        /// AddressAlreadyInUse, and the server takes another port for that as well.
        /// </summary>
        [Test]
        [Platform(Exclude = "MacOsX", Reason = SomebodyElse.NotOnMacOS)]
        public async Task AChosenPortSomebodyKeepsOnEveryAddress_IsChosenAnew()
        {

            await using var server  = new TCPEchoTestServer(
                                          IPAddress:  IPv4Address.Localhost,
                                          TCPPort:    IPPort.Zero
                                      );

            await server.Start();

            var before              = server.TCPPort;

            await server.Stop();

            using var somebodyElse  = SomebodyElse.On(NetIPAddress.Any, ProtocolType.Tcp, before, Exclusively: true);

            await server.Start();

            Assert.That(server.TCPPort, Is.Not.EqualTo(before));

        }

        #endregion

    }

}
