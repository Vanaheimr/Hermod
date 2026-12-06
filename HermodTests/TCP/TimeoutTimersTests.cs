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
using System.Net.Security;
using System.Net.Sockets;
using System.Diagnostics;
using System.Reflection;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.TCP
{

    /// <summary>
    /// The timeout of a TLS handshake, and that of a connect, end with the
    /// handshake or the connect, and leave no timer running.
    /// </summary>
    /// <remarks>
    /// Both raced the work against a Task.Delay of the timeout, with
    /// Task.WhenAny, and nothing cancelled the delay when the work won. Its
    /// timer then stayed in the timer queue for the whole timeout: 30 seconds
    /// for every TLS connection a server took, by default, and 5 seconds for
    /// every connect of a TCP client, whether the connect went through or not.
    /// Under load that comes to connections per second times the timeout: a
    /// server taking a hundred TLS connections a second kept 3,000 of them.
    ///
    /// What is counted is not Timer.ActiveCount, which counts every timer of
    /// the process, but the timers set to <see cref="LongTimeout"/> - a time
    /// nothing else in the process uses -, read from the timer queues of the
    /// runtime. Timer.ActiveCount was at the mercy of everything else that ran:
    /// even run by itself, the fixture saw timers that earlier fixtures had
    /// left behind go while it counted. On the Debian runner it counted 17 to
    /// 44 fewer timers after twenty handshakes had started their timeouts than
    /// before; in a Debian under load all twenty were there at once, and five
    /// seconds later some 27 timers of the fixtures before had run out and
    /// taken the count below where it began (2026-12-06). Counted by their due
    /// time, the timers of the handshakes and connects are all that is
    /// counted, so every check is exact, and the fixture need not run by
    /// itself.
    /// </remarks>
    [TestFixture]
    public class TimeoutTimersTests
    {

        #region Data

        /// <summary>
        /// How many handshakes or connects are counted.
        /// </summary>
        private const           Int32     Operations   = 20;

        /// <summary>
        /// The timeout of the handshakes and connects counted: long, so that a
        /// timer left behind is still running when it is counted, and odd, so
        /// that the timers set to it are theirs and nobody else's.
        /// </summary>
        private static readonly TimeSpan  LongTimeout  = TimeSpan.FromSeconds(437);

        /// <summary>
        /// How long a test waits for the server to be done with a connection.
        /// </summary>
        private static readonly TimeSpan  Patience     = TimeSpan.FromSeconds(10);

        #endregion

        #region (private static) TimersOfTheLongTimeout()

        private const BindingFlags Internal = BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic;

        private static readonly Type          TimerQueue       = typeof(Timer).Assembly.GetType("System.Threading.TimerQueue")      ?? throw RuntimeChanged("System.Threading.TimerQueue");
        private static readonly Type          TimerQueueTimer  = typeof(Timer).Assembly.GetType("System.Threading.TimerQueueTimer") ?? throw RuntimeChanged("System.Threading.TimerQueueTimer");

        private static readonly PropertyInfo  TimerQueues      =   TimerQueue.     GetProperty("Instances",    Internal) ?? throw RuntimeChanged("TimerQueue.Instances");
        private static readonly FieldInfo[]   TimerLists       = [ TimerQueue.     GetField   ("_shortTimers", Internal) ?? throw RuntimeChanged("TimerQueue._shortTimers"),
                                                                   TimerQueue.     GetField   ("_longTimers",  Internal) ?? throw RuntimeChanged("TimerQueue._longTimers") ];
        private static readonly FieldInfo     NextTimer        =   TimerQueueTimer.GetField   ("_next",        Internal) ?? throw RuntimeChanged("TimerQueueTimer._next");
        private static readonly FieldInfo     DueTime          =   TimerQueueTimer.GetField   ("_dueTime",     Internal) ?? throw RuntimeChanged("TimerQueueTimer._dueTime");

        private static InvalidOperationException RuntimeChanged(String What)
            => new ($"{What} is not where it was: the timer queues of this runtime ({Environment.Version}) cannot be read, so the timers of this fixture cannot be counted.");

        /// <summary>
        /// How many timers of the process are set to <see cref="LongTimeout"/>:
        /// the timeouts of the handshakes and connects counted, and nothing else.
        /// </summary>
        /// <remarks>
        /// Read from the timer queues of the runtime, under the lock each queue
        /// takes on itself to change its timers. A Task.Delay is a timer there,
        /// with the delay as its due time, until it is due or cancelled.
        /// </remarks>
        private static Int32 TimersOfTheLongTimeout()
        {

            var dueTime = (UInt32) LongTimeout.TotalMilliseconds;
            var count   = 0;

            foreach (var queue in (Array) TimerQueues.GetValue(null)!)
            {
                lock (queue!)
                {
                    foreach (var list in TimerLists)
                        for (var timer = list.GetValue(queue); timer is not null; timer = NextTimer.GetValue(timer))
                            if ((UInt32) DueTime.GetValue(timer)! == dueTime)
                                count++;
                }
            }

            return count;

        }

        #endregion

        #region (private static) SelfSignedServerCertificate()

        /// <summary>
        /// A certificate for localhost, signed by itself.
        /// </summary>
        private static X509Certificate2 SelfSignedServerCertificate()
        {

            using var key = RSA.Create(2048);

            var request = new CertificateRequest("CN=localhost",
                                                 key,
                                                 HashAlgorithmName.SHA256,
                                                 RSASignaturePadding.Pkcs1);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.1") ], false));

            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName("localhost");
            request.CertificateExtensions.Add(names.Build());

            using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),
                                                             DateTimeOffset.UtcNow.AddDays(1));

            // Through PKCS#12, or the key stays ephemeral and SslStream on
            // Windows refuses it.
            return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null);

        }

        #endregion

        #region (private) TLSServer

        /// <summary>
        /// A TCP server that does TLS and hangs up once its handshake is done,
        /// and counts what becomes of its connections.
        /// </summary>
        private sealed class TLSServer : IAsyncDisposable
        {

            public TCPServer                    Server      { get; }
            public X509Certificate2             Certificate { get; } = SelfSignedServerCertificate();

            public Int32                        Accepted    => accepted;
            public ConcurrentQueue<Exception>   Failures    { get; } = new();
            public SemaphoreSlim                Closed      { get; } = new (0);

            private Int32 accepted;
            private readonly ConcurrentDictionary<String, Byte> closed = new();

            public TLSServer()
            {

                Server = new TCPServer(
                             IPAddress:                  IPv4Address.Localhost,
                             TCPPort:                    IPPort.Zero,
                             // The timeout of every TLS handshake the server does.
                             ReceiveTimeout:             LongTimeout,
                             ServerCertificateSelector:  (tcpServer, tcpClient) => Certificate,
                             // Not the default, the two sockets: a client's port
                             // may come round again.
                             ConnectionIdBuilder:        (sender, timestamp, localSocket, remoteSocket) => Guid.NewGuid().ToString(),
                             DisableMaintenanceTasks:    true,
                             DisableWardenTasks:         true
                         );

                Server.OnNewTCPConnection     += (_, _, _, _, _, _)         => { Interlocked.Increment(ref accepted); return Task.CompletedTask; };
                Server.OnTCPConnectionFailed  += (_, _, _, _, _, exception) => { Failures.Enqueue(exception);       return Task.CompletedTask; };

                // Each connection is reported closed once, when the server is done
                // with it - one whose handshake failed as well. Counted by
                // connection all the same: reported twice, as every connection
                // was before ConnectionClosedTests, ten connections would pass
                // for twenty, while the handshakes of the other ten were still
                // under way, with their timers running.
                Server.OnTCPConnectionClosed  += (_, _, _, _, connectionId, _) => {
                                                     if (closed.TryAdd(connectionId, 0))
                                                         Closed.Release();
                                                     return Task.CompletedTask;
                                                 };

            }

            /// <summary>
            /// Wait until the server has closed the given number of connections.
            /// </summary>
            public async Task HasClosed(Int32 Connections)
            {
                for (var i = 0; i < Connections; i++)
                    Assert.That(await Closed.WaitAsync(Patience), Is.True, $"the server closed {i} of {Connections} connections in time");
            }

            public async ValueTask DisposeAsync()
            {
                await Server.DisposeAsync();
                Certificate.Dispose();
                Closed.Dispose();
            }

        }

        #endregion

        #region (private static) HandshakeAsync(Server)

        /// <summary>
        /// Open a TLS connection, and wait until the server is done with it.
        /// </summary>
        private static async Task HandshakeAsync(TLSServer Server)
        {

            using (var client = new TcpClient())
            {

                await client.ConnectAsync(System.Net.IPAddress.Loopback, Server.Server.TCPPort.ToUInt16());

                using var tls = new SslStream(
                                    client.GetStream(),
                                    leaveInnerStreamOpen:               false,
                                    // Signed by itself and trusted nowhere:
                                    // whether it validates is not the question.
                                    userCertificateValidationCallback:  (sender, certificate, chain, errors) => true
                                );

                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
                              TargetHost                      = "localhost",
                              CertificateRevocationCheckMode  = X509RevocationMode.NoCheck
                          });

                // Until the server hangs up, which it does once its own part of
                // the handshake is done. A client that closed first could have
                // the connection reset under that part.
                try
                {
                    while (await tls.ReadAsync(new Byte[1]) > 0) { }
                }
                catch (IOException)
                { }

            }

            await Server.HasClosed(1);

        }

        #endregion


        #region (SetUp) TheTimersCanBeCounted()

        /// <summary>
        /// The timer queues are read where this runtime keeps them, so a runtime
        /// that keeps them differently could leave nothing to be counted - and
        /// "no timer left" would then pass for any handshake. So before every
        /// test one delay of <see cref="LongTimeout"/> must be counted while it
        /// runs, and no more once it is cancelled.
        /// </summary>
        [SetUp]
        public async Task TheTimersCanBeCounted()
        {

            var before  = TimersOfTheLongTimeout();

            using var cancellation = new CancellationTokenSource();
            var delay   = Task.Delay(LongTimeout, cancellation.Token);
            var running = TimersOfTheLongTimeout() - before;

            await cancellation.CancelAsync();
            await delay.ContinueWith(_ => { }, TaskScheduler.Default);

            var left    = TimersOfTheLongTimeout() - before;

            Assert.Multiple(() => {
                Assert.That(running, Is.EqualTo(1), $"timers counted while one delay of {LongTimeout} ran (.NET {Environment.Version})");
                Assert.That(left,    Is.Zero,       $"timers counted after that delay was cancelled (.NET {Environment.Version})");
            });

        }

        #endregion


        #region ATLSHandshakeLeavesNoTimerRunning()

        /// <summary>
        /// The handshake wins, and the delay it was raced against ends with it.
        /// </summary>
        [Test]
        public async Task ATLSHandshakeLeavesNoTimerRunning()
        {

            await using var server = new TLSServer();

            await server.Server.Start();

            var before = TimersOfTheLongTimeout();

            for (var i = 0; i < Operations; i++)
                await HandshakeAsync(server);

            var left = TimersOfTheLongTimeout() - before;

            Assert.Multiple(() => {

                // Or the handshakes failed early, before anything was raced.
                Assert.That(server.Failures, Is.Empty,                  "connections the server could not handle");
                Assert.That(server.Accepted, Is.EqualTo(Operations),    "TLS handshakes the server completed");

                Assert.That(left,            Is.Zero,                   $"timers still running after {Operations} TLS handshakes");

            });

        }

        #endregion

        #region ATLSHandshakeRunsItsTimeoutUntilTheClientGivesUp()

        /// <summary>
        /// A client that never says hello: the server's handshake waits for it,
        /// with its timeout running, until the client hangs up. Then the
        /// handshake fails, and the delay it was raced against ends with it.
        /// </summary>
        /// <remarks>
        /// The first check is what makes the second one mean something: without
        /// a timer while the handshakes wait, nothing could be left behind.
        /// </remarks>
        [Test]
        public async Task ATLSHandshakeRunsItsTimeoutUntilTheClientGivesUp()
        {

            await using var server = new TLSServer();

            await server.Server.Start();

            async Task<TcpClient> SayNothing()
            {
                var client = new TcpClient();
                await client.ConnectAsync(System.Net.IPAddress.Loopback, server.Server.TCPPort.ToUInt16());
                return client;
            }

            var before   = TimersOfTheLongTimeout();
            var clients  = new List<TcpClient>();

            for (var i = 0; i < Operations; i++)
                clients.Add(await SayNothing());

            // The server takes the connections on a thread of its own, and makes
            // a handshake's timer as it takes its connection.
            var waited = Stopwatch.StartNew();

            while (TimersOfTheLongTimeout() - before < Operations && waited.Elapsed < Patience)
                await Task.Delay(10);

            var alive = TimersOfTheLongTimeout() - before;

            foreach (var client in clients)
                client.Dispose();

            await server.HasClosed(Operations);

            var left = TimersOfTheLongTimeout() - before;

            Assert.Multiple(() => {

                Assert.That(alive, Is.EqualTo(Operations), $"timers running while {Operations} TLS handshakes waited for a client hello");
                Assert.That(left,  Is.Zero,                $"timers still running after {Operations} TLS handshakes failed");

            });

        }

        #endregion


        #region AConnectLeavesNoTimerRunning()

        /// <summary>
        /// The connect wins, and the delay it was raced against ends with it.
        /// </summary>
        [Test]
        public async Task AConnectLeavesNoTimerRunning()
        {

            // Never accepts: the operating system completes a connect on its
            // own, as long as somebody listens.
            var listener = new TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();

            try
            {

                var url = URL.Parse($"tcp://127.0.0.1:{((IPEndPoint) listener.LocalEndpoint).Port}");

                // Lent to every client: one that makes its own also makes a timer
                // for its cache, which would be no harm to the count, but is
                // nothing the connects need either.
                await using var dnsClient = new DNSClient(ManualDNSServers: []);

                async Task ConnectAsync()
                {

                    var client = new TCPClient(url,
                                               ConnectTimeout:  LongTimeout,
                                               DNSClient:       dnsClient);

                    var result = await client.ConnectAsync();

                    await client.DisposeAsync();

                    Assert.That(result.IsSuccess, Is.True, $"the connect failed: {result}");

                }

                var before = TimersOfTheLongTimeout();

                for (var i = 0; i < Operations; i++)
                    await ConnectAsync();

                Assert.That(TimersOfTheLongTimeout() - before, Is.Zero, $"timers still running after {Operations} connects");

            }
            finally
            {
                listener.Stop();
            }

        }

        #endregion

    }

}
