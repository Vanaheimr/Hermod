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

using System.Net;
using System.Net.Sockets;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;
using org.GraphDefined.Vanaheimr.Hermod.Tests;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Tests
{

    using IPAddress = System.Net.IPAddress;

    /// <summary>
    /// M8/mux: remote (<c>-R</c>) forwarding — an external client reaches a client-side service through the server's forwarded listener.
    /// </summary>
    [TestFixture]
    public class RemoteForwardingTests
    {

        private static (TcpListener Listener, IPPort Port) StartEchoServer(CancellationToken CancellationToken)
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = IPPort.Parse(((IPEndPoint) listener.LocalEndpoint).Port);
            _ = Task.Run(async () =>
            {
                try
                {
                    while (true)
                    {
                        var conn = await listener.AcceptTcpClientAsync(CancellationToken);
                        _ = Task.Run(async () =>
                        {
                            try
                            {
                                using var s = conn.GetStream();
                                var buffer = new Byte[4096];
                                int n;
                                while ((n = await s.ReadAsync(buffer, CancellationToken)) > 0)
                                    await s.WriteAsync(buffer.AsMemory(0, n), CancellationToken);
                            }
                            catch { }
                        }, CancellationToken);
                    }
                }
                catch { }
            }, CancellationToken);
            return (listener, port);
        }


        #region RemoteForward_ReachesClientSideService_ThroughServerListener

        [Test]
        [CancelAfter(25000)]
        public async Task RemoteForward_ReachesClientSideService_ThroughServerListener(CancellationToken CancellationToken)
        {

            var (echo, echoPort) = StartEchoServer(CancellationToken);   // the client-side target service

            // Where the server should listen: a port chosen in advance, as the
            // policy names it, and held by the test until the server binds it -
            // rather than one that was free a moment before, and with other test
            // runs on the same machine was now and then given to one of them.
            using var bindPort   = new ClosedPort();

            try
            {

                var (clientPipe, serverPipe) = DuplexPipe.CreateConnectedPair();
                var hostKey = Ed25519KeyPair.Generate();
                var userKey = SshHostKey.GenerateEd25519();
                var authenticator = SshUserAuthenticator.ForAuthorizedKeys(userKey.PublicKeyBlob);

                var policy = ForwardingPolicy.Custom(TcpIpForward: NetworkAcl.DenyByDefault().Allow(Cidr: "127.0.0.1/32", Ports: bindPort.ToString()));

                var serverReady = new TaskCompletionSource();
                var serverDone  = new TaskCompletionSource();
                var server = Task.Run(async () =>
                {
                    try
                    {
                        using var t = await SshTransport.ServerHandshakeAsync(serverPipe, hostKey, CancellationToken: CancellationToken);
                        await UserAuthentication.ServerAuthenticateAsync(t, authenticator, CancellationToken: CancellationToken);
                        await using var mux = new SshChannelMultiplexer(t).Start();
                        SshRemoteForwarding.ServeRemoteForwards(mux, policy, CancellationToken);
                        serverReady.SetResult();
                        await serverDone.Task.WaitAsync(CancellationToken);
                    }
                    catch { serverReady.TrySetResult(); }
                }, CancellationToken);

                using var client = await SshTransport.ClientHandshakeAsync(clientPipe, VerifyHostKey: SshHostKeyVerification.AcceptAnyUnsafe, CancellationToken: CancellationToken);
                await UserAuthentication.ClientPublicKeyAuthenticateAsync(client, User_Id.Parse("achim"), userKey, CancellationToken: CancellationToken);
                await using var clientMux = new SshChannelMultiplexer(client).Start();

                await serverReady.Task.WaitAsync(CancellationToken);

                // The server binds 127.0.0.1 when it is asked to forward, next to
                // what keeps the port held while it is handed over.
                bindPort.HandOver();

                // ssh -R bindPort:127.0.0.1:echoPort — the server listens, we relay to our local echo service.
                await using var forward = await SshRemoteForwarding.RequestRemoteForward(
                                              clientMux, "127.0.0.1", bindPort.Number, "127.0.0.1", echoPort, CancellationToken);

                // An external client connects to the SERVER's forwarded port and must reach our echo service.
                using var external = new TcpClient();
                await external.ConnectAsync(IPAddress.Loopback, bindPort.Number.ToInt32(), CancellationToken);
                var stream  = external.GetStream();
                var payload = Encoding.UTF8.GetBytes("through the reverse tunnel");
                await stream.WriteAsync(payload, CancellationToken);

                var echoed = new Byte[payload.Length];
                await stream.ReadExactlyAsync(echoed, CancellationToken);

                serverDone.SetResult();
                await server;

                Assert.That(echoed, Is.EqualTo(payload), "the echo returned through the reverse (-R) tunnel");

            }
            finally
            {
                echo.Stop();
            }

        }

        #endregion


        #region (private) the façade pair the OpenSSH-shaped tests use

        // A real SshServer, so the remote-forward responder sits next to the host-key proofs exactly as in
        // production, and a client whose multiplexer the tests drive by hand to see the raw replies.
        private static async Task<(SshServer Server, SSHClient Client)> ConnectAsync(CancellationToken CancellationToken)
        {

            var userKey = SshHostKey.GenerateEd25519();
            var hostKey = SshHostKey.GenerateEd25519();

            var server  = new SshServer(new SshServerOptions {
                HostKeys           = [ hostKey ],
                Authenticator      = SshUserAuthenticator.ForAuthorizedKeys(userKey.PublicKeyBlob),
                ForwardingPolicy   = ForwardingPolicy.LoopbackOnly,
                AdvertiseHostKeys  = true
            });

            await server.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto), CancellationToken);

            var client  = await SSHClient.Connect("127.0.0.1", server.LocalEndPoint.Port, new SSHClientOptions {
                Username       = User_Id.Parse("achim"),
                VerifyHostKey  = blob => blob.AsSpan().SequenceEqual(hostKey.PublicKeyBlob),
                Credentials    = [ userKey ]
            }, CancellationToken);

            return (server, client);

        }

        private static Byte[] AddressAndPort(String Address, IPPort Port)
        {
            var abw = new System.Buffers.ArrayBufferWriter<Byte>();
            var w   = new SshPacketWriter(abw);
            w.WriteString(Address);
            w.WriteUInt32(Port.ToUInt16());
            return abw.WrittenSpan.ToArray();
        }

        /// <summary>
        /// Connect to the server's forwarded port and return the address and port the server named in the
        /// resulting <c>forwarded-tcpip</c> channel.
        /// </summary>
        private static async Task<(String Address, IPPort Port)> ForwardedChannelForAsync(SshChannelMultiplexer Mux, IPPort Port, CancellationToken CancellationToken)
        {

            var opened = new TaskCompletionSource<Byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);

            Mux.ChannelAcceptor = info => {
                if (info.ChannelType == "forwarded-tcpip")
                    opened.TrySetResult(info.TypeData);
                return ValueTask.FromResult(info.ChannelType == "forwarded-tcpip");
            };

            using var external = new TcpClient();
            await external.ConnectAsync(IPAddress.Loopback, Port.ToInt32(), CancellationToken);

            var typeData = await opened.Task.WaitAsync(CancellationToken);
            var reader   = new SshPacketReader(typeData);

            return (reader.ReadString(), IPPort.Parse((UInt16) reader.ReadUInt32()));

        }

        #endregion

        #region RemoteForward_OnPortZero_ReportsTheAllocatedPort

        /// <summary>
        /// <c>ssh -R 0:host:port</c>: the server chooses the port, says which in its <c>REQUEST_SUCCESS</c>
        /// (RFC 4254 §7.1), and names that port — never 0 — in the <c>forwarded-tcpip</c> channel, since
        /// OpenSSH refuses a channel that matches no forward it asked for. The reply travels through the
        /// same responder slot as the host-key proofs, which this server also serves.
        /// </summary>
        [Test]
        [CancelAfter(25000)]
        public async Task RemoteForward_OnPortZero_ReportsTheAllocatedPort(CancellationToken CancellationToken)
        {

            var (server, client) = await ConnectAsync(CancellationToken);

            try
            {

                var reply = await client.Multiplexer.SendGlobalRequestWithReplyAsync("tcpip-forward", true, AddressAndPort("127.0.0.1", IPPort.Zero), CancellationToken);

                Assert.That(reply.Success,     Is.True,              "a loopback forward on a chosen port is permitted");
                Assert.That(reply.Data.Length, Is.EqualTo(4),        "the reply to port 0 carries the allocated port");

                var chosen    = new SshPacketReader(reply.Data).ReadUInt32();
                Assert.That(chosen,            Is.InRange(1u, 65535u));

                var allocated = IPPort.Parse((UInt16) chosen);

                var (address, port) = await ForwardedChannelForAsync(client.Multiplexer, allocated, CancellationToken);

                Assert.Multiple(() => {
                    Assert.That(address, Is.EqualTo("127.0.0.1"), "the channel names the address as the client spelled it");
                    Assert.That(port,    Is.EqualTo(allocated),   "the channel names the allocated port, not 0");
                });

            }
            finally
            {
                await client.DisposeAsync();
                await server.DisposeAsync();
            }

        }

        #endregion

        #region RemoteForward_BindsLocalhostByName

        /// <summary>
        /// A plain <c>ssh -R 8080:host:80</c> sends the bind address <c>"localhost"</c>. It has to bind the
        /// loopback addresses — and the channel has to say <c>"localhost"</c> back, or OpenSSH does not
        /// recognise it as its own forward.
        /// </summary>
        [Test]
        [CancelAfter(25000)]
        public async Task RemoteForward_BindsLocalhostByName(CancellationToken CancellationToken)
        {

            var (server, client) = await ConnectAsync(CancellationToken);

            try
            {

                var reply = await client.Multiplexer.SendGlobalRequestWithReplyAsync("tcpip-forward", true, AddressAndPort("localhost", IPPort.Zero), CancellationToken);
                Assert.That(reply.Success, Is.True, "'localhost' is what ssh -R sends without a bind address");

                var allocated       = IPPort.Parse((UInt16) new SshPacketReader(reply.Data).ReadUInt32());
                var (address, port) = await ForwardedChannelForAsync(client.Multiplexer, allocated, CancellationToken);

                Assert.Multiple(() => {
                    Assert.That(address, Is.EqualTo("localhost"));
                    Assert.That(port,    Is.EqualTo(allocated));
                });

            }
            finally
            {
                await client.DisposeAsync();
                await server.DisposeAsync();
            }

        }

        #endregion

        #region RemoteForward_RefusesWhatItMustNotBind

        /// <summary>
        /// The other bind addresses keep their meaning: a name other than <c>localhost</c> is not resolved
        /// on the client's behalf, and the wildcard (<c>""</c> / <c>"*"</c>, every address) needs a policy
        /// that permits it — a loopback-only one does not.
        /// </summary>
        [Test]
        [CancelAfter(25000)]
        public async Task RemoteForward_RefusesWhatItMustNotBind(CancellationToken CancellationToken)
        {

            var (server, client) = await ConnectAsync(CancellationToken);

            try
            {

                foreach (var bindAddress in new[] { "example.com", "", "*", "0.0.0.0" })
                {
                    var reply = await client.Multiplexer.SendGlobalRequestWithReplyAsync("tcpip-forward", true, AddressAndPort(bindAddress, IPPort.Zero), CancellationToken);
                    Assert.That(reply.Success, Is.False, $"bind address '{bindAddress}' must be refused under a loopback-only policy");
                }

            }
            finally
            {
                await client.DisposeAsync();
                await server.DisposeAsync();
            }

        }

        #endregion

        #region CancelTcpIpForward_StopsTheListener

        /// <summary>
        /// <c>cancel-tcpip-forward</c> (RFC 4254 §7.1) closes the server's listener; cancelling a forward
        /// that does not exist is refused.
        /// </summary>
        [Test]
        [CancelAfter(25000)]
        public async Task CancelTcpIpForward_StopsTheListener(CancellationToken CancellationToken)
        {

            var (server, client) = await ConnectAsync(CancellationToken);

            try
            {

                var mux       = client.Multiplexer;
                var reply     = await mux.SendGlobalRequestWithReplyAsync("tcpip-forward", true, AddressAndPort("127.0.0.1", IPPort.Zero), CancellationToken);
                var allocated = IPPort.Parse((UInt16) new SshPacketReader(reply.Data).ReadUInt32());

                Assert.That(await mux.SendGlobalRequestAsync("cancel-tcpip-forward", true, AddressAndPort("127.0.0.1", allocated), CancellationToken),
                            Is.True, "an existing forward can be cancelled");

                Assert.That(await mux.SendGlobalRequestAsync("cancel-tcpip-forward", true, AddressAndPort("127.0.0.1", allocated), CancellationToken),
                            Is.False, "a forward that is gone cannot be cancelled twice");

                using var external = new TcpClient();
                await Assert.CatchAsync<SocketException>(async () => await external.ConnectAsync(IPAddress.Loopback, allocated.ToInt32(), CancellationToken),
                                                   "nothing listens on a cancelled forward");

            }
            finally
            {
                await client.DisposeAsync();
                await server.DisposeAsync();
            }

        }

        #endregion


        #region (private) the raw pair the client-side tests use

        // Our server's -R side on a bare multiplexer, so a test can also open channels from the server as it
        // pleases; and a client multiplexer for RequestRemoteForwardAsync.
        private static async Task<(SshChannelMultiplexer Server, SshChannelMultiplexer Client)> ConnectRawAsync(CancellationToken CancellationToken)
        {

            var (clientPipe, serverPipe) = DuplexPipe.CreateConnectedPair();
            var hostKey = Ed25519KeyPair.Generate();
            var userKey = SshHostKey.GenerateEd25519();

            var serverTask = Task.Run(async () => {
                var transport = await SshTransport.ServerHandshakeAsync(serverPipe, hostKey, CancellationToken: CancellationToken);
                await UserAuthentication.ServerAuthenticateAsync(transport, SshUserAuthenticator.ForAuthorizedKeys(userKey.PublicKeyBlob), CancellationToken: CancellationToken);
                var mux = new SshChannelMultiplexer(transport).Start();
                SshRemoteForwarding.ServeRemoteForwards(mux, ForwardingPolicy.LoopbackOnly, CancellationToken);
                return mux;
            }, CancellationToken);

            var client = await SshTransport.ClientHandshakeAsync(clientPipe, VerifyHostKey: SshHostKeyVerification.AcceptAnyUnsafe, CancellationToken: CancellationToken);
            await UserAuthentication.ClientPublicKeyAuthenticateAsync(client, User_Id.Parse("achim"), userKey, CancellationToken: CancellationToken);

            return (await serverTask, new SshChannelMultiplexer(client).Start());

        }

        /// <summary>
        /// A local target that says who it is and hangs up.
        /// </summary>
        private static (TcpListener Listener, IPPort Port) StartNamedServer(String Name, CancellationToken CancellationToken)
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            _ = Task.Run(async () => {
                try
                {
                    while (true)
                    {
                        using var conn = await listener.AcceptTcpClientAsync(CancellationToken);
                        await conn.GetStream().WriteAsync(Encoding.UTF8.GetBytes(Name), CancellationToken);
                    }
                }
                catch { }
            }, CancellationToken);
            return (listener, IPPort.Parse((UInt16) ((IPEndPoint) listener.LocalEndpoint).Port));
        }

        private static async Task<String> ReadAllFromAsync(IPPort Port, CancellationToken CancellationToken)
        {
            using var external = new TcpClient();
            await external.ConnectAsync(IPAddress.Loopback, Port.ToInt32(), CancellationToken);
            using var reader = new StreamReader(external.GetStream(), Encoding.UTF8);
            return await reader.ReadToEndAsync(CancellationToken);
        }

        #endregion

        #region RequestRemoteForward_OnPortZero_ReturnsTheAllocatedPort

        /// <summary>
        /// <c>ssh -R 0:host:port</c> from our client: the server chooses the port, and the forward says which
        /// - before, the reply's port was dropped, and nobody could know where to connect.
        /// </summary>
        [Test]
        [CancelAfter(25000)]
        public async Task RequestRemoteForward_OnPortZero_ReturnsTheAllocatedPort(CancellationToken CancellationToken)
        {

            var (target, targetPort) = StartNamedServer("the target", CancellationToken);
            var (server, client)     = await ConnectRawAsync(CancellationToken);

            try
            {

                await using var forward = await SshRemoteForwarding.RequestRemoteForward(client, "127.0.0.1", IPPort.Zero, "127.0.0.1", targetPort, CancellationToken);

                Assert.Multiple(() => {
                    Assert.That(forward.BindHost,  Is.EqualTo("127.0.0.1"));
                    Assert.That(forward.BoundPort.IsZero, Is.False, "the port the server chose");
                    Assert.That(forward.LocalPort,        Is.EqualTo(targetPort));
                });

                Assert.That(await ReadAllFromAsync(forward.BoundPort, CancellationToken), Is.EqualTo("the target"));

            }
            finally
            {
                target.Stop();
                await client.DisposeAsync();
                await server.DisposeAsync();
            }

        }

        #endregion

        #region CancellingARemoteForward_StopsItOnTheServer

        /// <summary>
        /// Cancelling the forward sends <c>cancel-tcpip-forward</c>: the server stops listening - before,
        /// the handle only stopped relaying, the server listened on until the connection ended, and its
        /// connections went nowhere.
        /// </summary>
        [Test]
        [CancelAfter(25000)]
        public async Task CancellingARemoteForward_StopsItOnTheServer(CancellationToken CancellationToken)
        {

            var (target, targetPort) = StartNamedServer("the target", CancellationToken);
            var (server, client)     = await ConnectRawAsync(CancellationToken);

            try
            {

                // The port the server chose is free on this machine only for as long as nothing else takes
                // it: on Linux, any other test's next outgoing connection may be given that very port as its
                // own, between the cancel and the next request, and the server is then refused it by the
                // system, not by its own book. A server that kept the port would refuse it every time, so a
                // refusal is tried again, on a port newly chosen, a few times.
                for (var attempt = 1; ; attempt++)
                {
                    try
                    {
                        await CancelAndAskAgain(client, targetPort, CancellationToken);
                        break;
                    }
                    catch (SshForwardingException) when (attempt < 5)
                    { }
                }

            }
            finally
            {
                target.Stop();
                await client.DisposeAsync();
                await server.DisposeAsync();
            }

        }

        /// <summary>
        /// One round: a forward on a port the server chooses, cancelled, asked for again on that port,
        /// disposed, and asked for once more.
        /// </summary>
        private static async Task CancelAndAskAgain(SshChannelMultiplexer Client, IPPort TargetPort, CancellationToken CancellationToken)
        {

            var forward = await SshRemoteForwarding.RequestRemoteForward(Client, "127.0.0.1", IPPort.Zero, "127.0.0.1", TargetPort, CancellationToken);
            var port    = forward.BoundPort;

            Assert.That(await ReadAllFromAsync(port, CancellationToken), Is.EqualTo("the target"));

            Assert.That(await forward.CancelAsync(CancellationToken), Is.True,  "the server stopped listening");
            Assert.That(await forward.CancelAsync(CancellationToken), Is.False, "a forward is cancelled once");

            using var external = new TcpClient();
            await Assert.CatchAsync<SocketException>(async () => await external.ConnectAsync(IPAddress.Loopback, port.ToInt32(), CancellationToken),
                                                     "nothing listens on a disposed forward");

            // The same port, asked for again, is free on the server's side. Disposing does not wait for
            // the server's answer, but the server takes requests in order: once the next one is
            // answered, the disposed forward is gone, and its port can be asked for once more.
            var again = await SshRemoteForwarding.RequestRemoteForward(Client, "127.0.0.1", port, "127.0.0.1", TargetPort, CancellationToken);
            Assert.That(again.BoundPort, Is.EqualTo(port));

            await again.DisposeAsync();

            await using var thrice = await SshRemoteForwarding.RequestRemoteForward(Client, "127.0.0.1", port, "127.0.0.1", TargetPort, CancellationToken);
            Assert.That(await ReadAllFromAsync(port, CancellationToken), Is.EqualTo("the target"), "a disposed forward is cancelled, too");

        }

        #endregion

        #region ACancelledRemoteForward_HasFreedItsPortWhenTheServerAnswers

        /// <summary>
        /// The server's answer to <c>cancel-tcpip-forward</c> means the port is free: it can be bound at
        /// once - before, the server answered when it had stopped its listener, and on Linux a listener
        /// stopped while it waits for a connection lets go of its port only later, on another thread.
        /// A client asking for the same port again right away was refused now and then (seen in a
        /// nightly on Debian). Two hundred rounds, so that one of them meets that window: fifty met it
        /// in about one run of four.
        ///
        /// All on one port that the test holds: one the server chose would be free for anybody once the
        /// forward is cancelled, and Windows gave it to another test before this one had looked.
        /// </summary>
        [Test]
        [CancelAfter(60000)]
        public async Task ACancelledRemoteForward_HasFreedItsPortWhenTheServerAnswers(CancellationToken CancellationToken)
        {

            using var port           = new ClosedPort();
            var (target, targetPort) = StartNamedServer("the target", CancellationToken);
            var (server, client)     = await ConnectRawAsync(CancellationToken);

            try
            {

                port.HandOver();

                for (var round = 1; round <= 200; round++)
                {

                    var forward = await SshRemoteForwarding.RequestRemoteForward(client, "127.0.0.1", port.Number, "127.0.0.1", targetPort, CancellationToken);

                    Assert.That(await forward.CancelAsync(CancellationToken), Is.True, "the server stopped listening");

                    var probe = new TcpListener(IPAddress.Loopback, port.Number.ToInt32());

                    try
                    {
                        probe.Start();
                    }
                    catch (SocketException e)
                    {
                        Assert.Fail($"In round {round} the port was still bound after the server's answer: {e.SocketErrorCode}");
                    }
                    finally
                    {
                        probe.Stop();
                    }

                }

            }
            finally
            {
                target.Stop();
                await client.DisposeAsync();
                await server.DisposeAsync();
            }

        }

        #endregion

        #region TwoRemoteForwards_EachRelayToTheirOwnTarget

        /// <summary>
        /// Two forwards on one connection: each connection comes out at the target of the forward it came
        /// in by - before, both took channels from one queue, and a connection went to whichever came first.
        /// </summary>
        [Test]
        [CancelAfter(25000)]
        public async Task TwoRemoteForwards_EachRelayToTheirOwnTarget(CancellationToken CancellationToken)
        {

            var (alpha, alphaPort) = StartNamedServer("alpha", CancellationToken);
            var (beta,  betaPort)  = StartNamedServer("beta",  CancellationToken);
            var (server, client)   = await ConnectRawAsync(CancellationToken);

            try
            {

                await using var toAlpha = await SshRemoteForwarding.RequestRemoteForward(client, "127.0.0.1", IPPort.Zero, "127.0.0.1", alphaPort, CancellationToken);
                await using var toBeta  = await SshRemoteForwarding.RequestRemoteForward(client, "127.0.0.1", IPPort.Zero, "127.0.0.1", betaPort,  CancellationToken);

                for (var i = 0; i < 4; i++)
                {
                    Assert.That(await ReadAllFromAsync(toAlpha.BoundPort, CancellationToken), Is.EqualTo("alpha"));
                    Assert.That(await ReadAllFromAsync(toBeta.BoundPort,  CancellationToken), Is.EqualTo("beta"));
                }

            }
            finally
            {
                alpha.Stop();
                beta.Stop();
                await client.DisposeAsync();
                await server.DisposeAsync();
            }

        }

        #endregion

        #region AForwardedChannelNobodyAskedFor_IsRefused

        /// <summary>
        /// A <c>forwarded-tcpip</c> channel that names no forward this client asked for is refused, as
        /// OpenSSH's client refuses it - before, any such channel was relayed to the local target of whichever
        /// forward happened to take it, so the server could reach it under any name.
        /// </summary>
        [Test]
        [CancelAfter(25000)]
        public async Task AForwardedChannelNobodyAskedFor_IsRefused(CancellationToken CancellationToken)
        {

            var (target, targetPort) = StartNamedServer("the target", CancellationToken);
            var (server, client)     = await ConnectRawAsync(CancellationToken);

            try
            {

                await using var forward = await SshRemoteForwarding.RequestRemoteForward(client, "127.0.0.1", IPPort.Zero, "127.0.0.1", targetPort, CancellationToken);

                foreach (var (address, port) in new[] { ("127.0.0.1",  (UInt16) (forward.BoundPort.ToUInt16() ^ 1)),
                                                        ("localhost",  forward.BoundPort.ToUInt16()),
                                                        ("127.0.0.1 ", forward.BoundPort.ToUInt16()) })
                {

                    var abw = new System.Buffers.ArrayBufferWriter<Byte>();
                    var w   = new SshPacketWriter(abw);
                    w.WriteString(address); w.WriteUInt32(port);
                    w.WriteString("127.0.0.1"); w.WriteUInt32(4711);

                    await Assert.CatchAsync(async () => await server.OpenChannelAsync("forwarded-tcpip", abw.WrittenSpan.ToArray(), CancellationToken),
                                            $"a channel for {address}:{port}, which was not asked for");

                }

                Assert.That(await ReadAllFromAsync(forward.BoundPort, CancellationToken), Is.EqualTo("the target"), "the forward that was asked for still works");

            }
            finally
            {
                target.Stop();
                await client.DisposeAsync();
                await server.DisposeAsync();
            }

        }

        #endregion

    }

}
