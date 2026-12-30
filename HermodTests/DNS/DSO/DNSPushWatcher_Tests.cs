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

using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;

using static org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DSO.DNSServerDSOSession_Tests;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DSO
{

    /// <summary>
    /// The DNS Push watcher: push servers found by SOA and SRV, subscribed at over TLS and
    /// SSH, records asked for where none has them (RFC 8765 §6.8), and the DNS client
    /// answered with what was pushed.
    /// </summary>
    /// <remarks>
    /// Two zones of the same name: the one the resolver's name server serves - with the
    /// SRV records and the addresses of the push servers - and the one the push servers
    /// serve. A change made to the second only is seen by push alone, which tells where
    /// an answer came from.
    /// </remarks>
    [TestFixture]
    public class DNSPushWatcher_Tests
    {

        #region Helpers

        internal static readonly DNSServiceName Api  = DNSServiceName.Parse("api.example.test.");

        internal static readonly TimeSpan       Wait = TimeSpan.FromSeconds(10);

        /// <summary>
        /// What a query, a connection and a TLS handshake may take where a test does not ask how
        /// long. Where one of them ran out of its five seconds, the watch asked for its records
        /// instead, until their TTL of 300 s was over, and the test waited for a push that did not
        /// come. With the many tests that start together, they took 3.6 s between them.
        /// </summary>
        internal static readonly TimeSpan       Patience = TimeSpan.FromSeconds(30);

        internal static InMemoryDNSZone NewZone(Int32 ApiTTL = 300)

            => new InMemoryDNSZone().
                   Add(new SOA(
                           DomainName.        Parse("example.test."),
                           DNSQueryClasses.IN,
                           TimeSpan.          FromHours(1),
                           DomainName.        Parse("ns.example.test."),
                           SimpleEMailAddress.Parse("hostmaster@example.test"),
                           1,
                           TimeSpan.          FromHours(1),
                           TimeSpan.          FromMinutes(15),
                           TimeSpan.          FromDays(7),
                           TimeSpan.          FromSeconds(1)
                       )).
                   Add(AnA(Api, "127.0.0.42", ApiTTL));

        internal static A AnA(DNSServiceName Name, String Address, Int32 TTLSeconds = 300)

            => new (Name,
                    DNSQueryClasses.IN,
                    TimeSpan.FromSeconds(TTLSeconds),
                    IPv4Address.Parse(Address));

        internal static A AnA(String Name, String Address)
            => AnA(DNSServiceName.Parse(Name), Address);

        internal static SRV AnSRV(DNSPushServices Service, UInt16 Priority, IPPort Port, String Target)

            => new (DNSServiceName.Parse($"{DNSPushDiscovery.ServiceLabel(Service)}.example.test."),
                    DNSQueryClasses.IN,
                    TimeSpan.FromMinutes(5),
                    Priority,
                    0,
                    Port,
                    DomainName.Parse(Target));

        internal static X509Certificate2 CertificateFor(String Name)
        {

            using var rsa    = RSA.Create(2048);

            var request      = new CertificateRequest($"CN={Name}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var names        = new SubjectAlternativeNameBuilder();

            names.AddDnsName(Name);

            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.1") ], false));
            request.CertificateExtensions.Add(names.Build());

            using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));

            return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);

        }

        /// <summary>
        /// The resolver's name server: plain TCP, no push.
        /// </summary>
        internal static async Task<DNSServer> NameServer(IDNSZoneStore Zone)
        {

            var server = new DNSServer(
                             new AuthoritativeDNSRequestHandler(Zone),
                             new DNSServerOptions {
                                 EnableUDPUnicast    = false,
                                 EnableUDPMulticast  = false,
                                 TCPUnicastSocket    = new IPSocket(IPv4Address.Localhost, IPPort.Zero)
                             }
                         );

            await server.Start();

            return server;

        }

        /// <summary>
        /// A push server over TLS.
        /// </summary>
        internal static async Task<DNSServer> PushServer(IDNSZoneStore     Zone,
                                                        X509Certificate2  Certificate,
                                                        Boolean           EnablePush   = true)
        {

            var server = new DNSServer(
                             new AuthoritativeDNSRequestHandler(Zone),
                             new DNSServerOptions {
                                 EnableUDPUnicast      = false,
                                 EnableUDPMulticast    = false,
                                 EnableTCPUnicast      = false,
                                 EnableTLSUnicast      = true,
                                 TLSUnicastSocket      = new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                                 TLSServerCertificate  = Certificate,
                                 EnableDNSPush         = EnablePush
                             }
                         );

            await server.Start();

            return server;

        }

        internal static IPPort TLSPort(DNSServer Server)
            => Server.ActiveTLSUnicastSocket!.Value.Port;

        internal static DNSClient Resolver(DNSServer NameServer)

            => new (ManualDNSServers:  [ new DNSServerConfig(IPv4Address.Localhost, NameServer.ActiveTCPUnicastSocket!.Value.Port, DNSTransport.TCP) ],
                    QueryTimeout:      Patience,
                    UseQueryCache:     true);

        /// <summary>
        /// Self-signed test certificates have no trusted root: only the name counts.
        /// </summary>
        internal static TLSValidationResult NameOnly(DNSServerConfig    Server,
                                                    X509Certificate2?  Certificate,
                                                    X509Chain?         Chain,
                                                    SslPolicyErrors    PolicyErrors)

            => PolicyErrors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch) ||
               PolicyErrors.HasFlag(SslPolicyErrors.RemoteCertificateNotAvailable)
                   ? TLSValidationResult.Failed($"not {Server.DomainName}")
                   : TLSValidationResult.Success();

        internal static String[] Addresses(IEnumerable<IDNSResourceRecord> Records)
            => [ .. Records.OfType<A>().Select(record => record.IPv4Address.ToString()).Order() ];

        /// <summary>
        /// What the handlers of a watch were told, in order.
        /// </summary>
        private sealed class Told
        {

            private readonly Channel<DNSPushChanges> changes = Channel.CreateUnbounded<DNSPushChanges>();

            public Task Handler(DNSPushWatch Watch, DNSPushChanges Changes)
            {
                changes.Writer.TryWrite(Changes);
                return Task.CompletedTask;
            }

            public async Task<(String[] Added, String[] Removed)> Next(TimeSpan? Within = null)
            {
                var next = await changes.Reader.ReadAsync().AsTask().WaitAsync(Within ?? Wait);
                return (Addresses(next.Added), Addresses(next.Removed));
            }

            public async Task Nothing(TimeSpan For, String Because)
            {

                await Task.Delay(For);

                if (changes.Reader.TryRead(out var unexpected))
                    Assert.Fail($"{Because}, but was told: +[{String.Join(", ", Addresses(unexpected.Added))}] -[{String.Join(", ", Addresses(unexpected.Removed))}]");

            }

        }

        /// <summary>
        /// What a watcher and its push clients logged, from debug level up, each with the time
        /// it came: the course of a watch a failed test tells of.
        /// </summary>
        private sealed class WatcherLog : Microsoft.Extensions.Logging.ILoggerFactory
        {

            private readonly System.Collections.Concurrent.ConcurrentQueue<String> entries = new();

            public void Add(String Entry)
                => entries.Enqueue($"{DateTime.UtcNow:HH:mm:ss.fff} {Entry}");

            public override String ToString()
                => String.Join(Environment.NewLine, entries);

            public Microsoft.Extensions.Logging.ILogger CreateLogger(String CategoryName)
                => new Logger(this, CategoryName.Split('.').Last());

            public void AddProvider(Microsoft.Extensions.Logging.ILoggerProvider Provider)
            { }

            public void Dispose()
            { }

            private sealed class Logger(WatcherLog Into, String Category) : Microsoft.Extensions.Logging.ILogger
            {

                public IDisposable? BeginScope<TState>(TState state)
                    where TState : notnull
                    => null;

                public Boolean IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel)
                    => logLevel >= Microsoft.Extensions.Logging.LogLevel.Debug;

                public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, String> formatter)
                {
                    if (IsEnabled(logLevel))
                        Into.Add($"[{logLevel}] {Category}: {formatter(state, exception)}{(exception is null ? "" : $" <<{exception.GetType().Name}: {exception.Message}>>")}");
                }

            }

        }

        /// <summary>
        /// Where a watch stands, and how it came there.
        /// </summary>
        private static String CourseOf(DNSPushWatch Watch, WatcherLog Log)
            => $"mode {Watch.Mode}, subscription {Watch.subscription?.State.ToString() ?? "none"}" +
               $" ({Watch.subscription?.ResponseCode?.ToString() ?? "no response code"}), pushed yet: {Watch.pushedYet}," +
               $" records [{String.Join(", ", Addresses(Watch.Records))}]{Environment.NewLine}{Log}";

        internal static Task Eventually(Func<Boolean> Condition, String Because, TimeSpan? Within = null)
            => Eventually(Condition, () => Because, Within);

        /// <summary>
        /// Look until the condition holds, every 20 milliseconds, as often as
        /// that fits into the given time.
        ///
        /// The looks are counted, not the time: a runner that stands still for
        /// ten seconds uses up one of them, and what was waited for has the rest
        /// to happen in. By the clock, the time was up when it went on, and
        /// nobody looked again.
        /// </summary>
        /// <param name="Because">The message of the failure, made when it fails: it may tell how things stand then.</param>
        internal static async Task Eventually(Func<Boolean> Condition, Func<String> Because, TimeSpan? Within = null)
        {

            var pause = TimeSpan.FromMilliseconds(20);
            var looks = (Within ?? Wait) / pause;

            while (!Condition())
            {

                if (looks-- <= 0)
                    Assert.Fail(Because());

                await Task.Delay(pause);

            }

        }

        internal static async Task<String[]> Asked(DNSClient Resolver)
            => Addresses((await Resolver.Query(Api, [ DNSResourceRecordTypes.A ])).Answers);

        /// <summary>
        /// A name server, a push server over TLS for push.example.test, and the zones
        /// of both.
        /// </summary>
        internal sealed class Setup : IAsyncDisposable
        {

            public required InMemoryDNSZone  NameZone  { get; init; }
            public required InMemoryDNSZone  PushZone  { get; init; }
            public required DNSServer  Names      { get; init; }
            public required DNSServer  Push       { get; init; }
            public required X509Certificate2  Certificate  { get; init; }
            public required DNSClient  Resolver   { get; init; }

            public async ValueTask DisposeAsync()
            {
                await Resolver.DisposeAsync();
                await Push.Stop();
                await Names.Stop();
                Certificate.Dispose();
            }

        }

        internal static async Task<Setup> Start(String CertificateName = "push.example.test", Boolean PublishSRV = true)
        {

            var certificate = CertificateFor(CertificateName);
            var nameZone    = NewZone();
            var pushZone    = NewZone();
            var names       = await NameServer(nameZone);
            var push        = await PushServer(pushZone, certificate);

            nameZone.Add(AnA("push.example.test.", "127.0.0.1"));

            if (PublishSRV)
                nameZone.Add(AnSRV(DNSPushServices.TLS, 0, TLSPort(push), "push.example.test."));

            return new Setup {
                       NameZone     = nameZone,
                       PushZone     = pushZone,
                       Names        = names,
                       Push         = push,
                       Certificate  = certificate,
                       Resolver     = Resolver(names)
                   };

        }

        #endregion


        #region Pushed

        [Test]
        public async Task AWatch_IsPushed_ByTheServerItsZonePublishes()
        {

            await using var setup   = await Start();
            await using var watcher = new DNSPushWatcher(setup.Resolver) { CertificateValidator = NameOnly, ConnectTimeout = Patience };

            var told  = new Told();
            var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            Assert.That(watch.Mode,                     Is.EqualTo(DNSPushWatchModes.Pushed));
            Assert.That(watch.Server?.Service,          Is.EqualTo(DNSPushServices.TLS));
            Assert.That(watch.Server?.Target.FullName,  Is.EqualTo("push.example.test."));
            Assert.That(watcher.Sessions,               Is.EqualTo(1));

            // The records come in a PUSH after the NOERROR (§6.2), maybe after WatchAsync returned.
            Assert.That((await told.Next()).Added,      Is.EqualTo(new[] { "127.0.0.42" }), "the first records are a change, too");
            Assert.That(Addresses(watch.Records),       Is.EqualTo(new[] { "127.0.0.42" }));

            setup.PushZone.Add(AnA(Api, "127.0.0.45"));

            Assert.That((await told.Next()).Added,      Is.EqualTo(new[] { "127.0.0.45" }));
            Assert.That(Addresses(watch.Records),       Is.EqualTo(new[] { "127.0.0.42", "127.0.0.45" }));

            setup.PushZone.Set(AnA(Api, "127.0.0.45"));

            Assert.That((await told.Next()).Removed,    Is.EqualTo(new[] { "127.0.0.42" }));

        }

        /// <summary>
        /// A push server whose TLS handshake takes longer than the five seconds the TLS client
        /// gives it by default: with a <see cref="DNSPushWatcher.ConnectTimeout"/> it is waited for.
        /// </summary>
        [Test]
        public async Task ASlowPushServer_IsWaitedFor_AsLongAsTheConnectTimeoutSays()
        {

            await using var setup    = await Start(PublishSRV: false);

            using var ending         = new CancellationTokenSource();
            using var slow           = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);

            slow.Start();
            setup.NameZone.Add(AnSRV(DNSPushServices.TLS, 0, IPPort.Parse(((System.Net.IPEndPoint) slow.LocalEndpoint).Port), "push.example.test."));

            // Accepts at once, and hands the connection on to the push server six seconds later.
            var relay = Task.Run(async () => {

                using var client = await slow.AcceptTcpClientAsync(ending.Token);
                await Task.Delay(TimeSpan.FromSeconds(6), ending.Token);

                using var server = new System.Net.Sockets.TcpClient();
                await server.ConnectAsync(System.Net.IPAddress.Loopback, TLSPort(setup.Push).ToInt32(), ending.Token);

                await Task.WhenAny(client.GetStream().CopyToAsync(server.GetStream(), ending.Token),
                                   server.GetStream().CopyToAsync(client.GetStream(), ending.Token));

            });

            try
            {

                await using var watcher = new DNSPushWatcher(setup.Resolver) { CertificateValidator = NameOnly, ConnectTimeout = Patience };

                var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A);

                Assert.That(watch.Mode, Is.EqualTo(DNSPushWatchModes.Pushed));

            }
            finally
            {
                await ending.CancelAsync();
                await relay.ContinueWith(_ => { }, TaskScheduler.Default);
            }

        }

        [Test]
        public async Task ThePushedRecords_AnswerTheDNSClient()
        {

            await using var setup   = await Start();
            await using var watcher = new DNSPushWatcher(setup.Resolver) { CertificateValidator = NameOnly, ConnectTimeout = Patience };

            var told  = new Told();
            var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            await told.Next();

            // Cached: the name server's answer, for 300 s.
            watcher.AnswerQueries = false;
            Assert.That(await Asked(setup.Resolver), Is.EqualTo(new[] { "127.0.0.42" }));
            watcher.AnswerQueries = true;

            setup.PushZone.Add(AnA(Api, "127.0.0.45"));
            await told.Next();

            Assert.That(await Asked(setup.Resolver), Is.EqualTo(new[] { "127.0.0.42", "127.0.0.45" }), "what was pushed, not the cache nor the name server");

            // The name server's answer changes too; the cached one is gone with the push.
            setup.NameZone.Set(AnA(Api, "127.0.0.99"));

            watcher.AnswerQueries = false;
            Assert.That(await Asked(setup.Resolver), Is.EqualTo(new[] { "127.0.0.99" }), "unless told not to - and then not from what was cached before the push changed it");
            watcher.AnswerQueries = true;

            setup.Resolver.DnssecOK = true;
            Assert.That(await Asked(setup.Resolver), Is.EqualTo(new[] { "127.0.0.99" }), "a client that wants DNSSEC records is not answered from a PUSH");
            setup.Resolver.DnssecOK = false;

            await watch.DisposeAsync();

            Assert.That(watch.Mode,                  Is.EqualTo(DNSPushWatchModes.Ended));
            Assert.That(await Asked(setup.Resolver), Is.EqualTo(new[] { "127.0.0.99" }), "a watch that ended answers nothing");
            Assert.That(watcher.Sessions,            Is.Zero, "the session went with its last watch");

        }

        [Test]
        public async Task AnAlias_IsLeftToTheResolverToFollow()
        {

            await using var setup   = await Start();

            var alias = DNSServiceName.Parse("alias.example.test.");
            var cname = new CNAME(DomainName.Parse("alias.example.test."), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), DomainName.Parse("api.example.test."));

            setup.NameZone.Add(cname);
            setup.PushZone.Add(cname);

            await using var watcher = new DNSPushWatcher(setup.Resolver) { CertificateValidator = NameOnly, ConnectTimeout = Patience };

            var told  = new Told();
            var watch = await watcher.WatchAsync(alias, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            Assert.That(watch.Mode,                       Is.EqualTo(DNSPushWatchModes.Pushed));
            await told.Next();
            Assert.That(watch.Records.Single().Type,      Is.EqualTo(DNSResourceRecordTypes.CNAME), "§6.3.1: the CNAME stands in for every type");

            var answer = await setup.Resolver.Query(alias, [ DNSResourceRecordTypes.A ]);

            Assert.That(Addresses(answer.Answers),        Is.EqualTo(new[] { "127.0.0.42" }), "the alias followed to its address");

        }

        [Test]
        public async Task TwoWatches_ShareTheSessionWithTheirServer()
        {

            await using var setup   = await Start();
            await using var watcher = new DNSPushWatcher(setup.Resolver) { CertificateValidator = NameOnly, ConnectTimeout = Patience };

            setup.PushZone.Add(AnA("www.example.test.", "127.0.0.80"));

            var api = await watcher.WatchAsync(Api,                                     DNSResourceRecordTypes.A);
            var www = await watcher.WatchAsync(DNSServiceName.Parse("www.example.test."), DNSResourceRecordTypes.A);

            Assert.That(api.Mode,          Is.EqualTo(DNSPushWatchModes.Pushed));
            Assert.That(www.Mode,          Is.EqualTo(DNSPushWatchModes.Pushed));
            Assert.That(watcher.Sessions,  Is.EqualTo(1), "§6.1: a session there is is used");

            await api.DisposeAsync();
            Assert.That(watcher.Sessions,  Is.EqualTo(1));

            await www.DisposeAsync();
            Assert.That(watcher.Sessions,  Is.Zero);

        }

        [Test]
        public async Task TheSameWatchTwice_AndASecondWatcher_AreRefused()
        {

            await using var setup   = await Start();
            await using var watcher = new DNSPushWatcher(setup.Resolver) { CertificateValidator = NameOnly, ConnectTimeout = Patience };

            await watcher.WatchAsync(Api, DNSResourceRecordTypes.A);

            await Assert.ThatAsync(() => watcher.WatchAsync(DNSServiceName.Parse("API.example.test."), DNSResourceRecordTypes.A), Throws.InvalidOperationException);
            Assert.Throws     <InvalidOperationException>(() => new DNSPushWatcher(setup.Resolver));

        }

        #endregion

        #region Not pushed

        [Test]
        public async Task ACertificateForAnotherName_IsNotTrusted_AndTheRecordsAreAskedFor()
        {

            await using var setup   = await Start(CertificateName: "other.example.test");
            await using var watcher = new DNSPushWatcher(setup.Resolver) { CertificateValidator = NameOnly, ConnectTimeout = Patience };

            var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A);

            Assert.That(watch.Mode,                Is.EqualTo(DNSPushWatchModes.Polling), "RFC 8765 §6.1: the certificate must be valid for the SRV target");
            Assert.That(watch.Server,              Is.Null);
            Assert.That(Addresses(watch.Records),  Is.EqualTo(new[] { "127.0.0.42" }), "from the name server");
            Assert.That(watcher.Sessions,          Is.Zero);

        }

        [Test]
        public async Task WithoutPushServers_TheRecordsAreAskedForAgain_AtTheEndOfTheirTTL()
        {

            await using var setup   = await Start(PublishSRV: false);

            setup.NameZone.Set(AnA(Api, "127.0.0.42", TTLSeconds: 1));

            await using var watcher = new DNSPushWatcher(setup.Resolver) { CertificateValidator = NameOnly, ConnectTimeout = Patience };

            var told  = new Told();
            var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            Assert.That(watch.Mode,  Is.EqualTo(DNSPushWatchModes.Polling));
            Assert.That((await told.Next()).Added, Is.EqualTo(new[] { "127.0.0.42" }));

            setup.NameZone.Add(AnA(Api, "127.0.0.45", TTLSeconds: 1));

            // §6.8: the TTL plus two seconds.
            var stopwatch = System.Diagnostics.Stopwatch.StartNew();
            Assert.That((await told.Next(TimeSpan.FromSeconds(10))).Added, Is.EqualTo(new[] { "127.0.0.45" }));
            Assert.That(stopwatch.Elapsed, Is.LessThan(TimeSpan.FromSeconds(5)));

            await told.Nothing(TimeSpan.FromMilliseconds(500), "nothing changed again");

        }

        [Test]
        public async Task APushServerThatAppears_TakesOver_WithoutTheRecordsGoingAndComingBack()
        {

            await using var setup   = await Start(PublishSRV: false);

            setup.NameZone.Set(AnA(Api, "127.0.0.42", TTLSeconds: 1));

            await using var watcher = new DNSPushWatcher(setup.Resolver) { CertificateValidator = NameOnly, ConnectTimeout = Patience };

            var told  = new Told();
            var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            Assert.That(watch.Mode,                Is.EqualTo(DNSPushWatchModes.Polling));
            Assert.That((await told.Next()).Added, Is.EqualTo(new[] { "127.0.0.42" }));

            setup.NameZone.Add(AnSRV(DNSPushServices.TLS, 0, TLSPort(setup.Push), "push.example.test."));
            setup.Resolver.RemoveFromCache(DNSServiceName.Parse("_dns-push-tls._tcp.example.test."));

            await Eventually(() => watch.Mode == DNSPushWatchModes.Pushed, "subscribed before the next query");

            await told.Nothing(TimeSpan.FromMilliseconds(500), "the same records, pushed now: they neither went nor came back");
            Assert.That(Addresses(watch.Records),  Is.EqualTo(new[] { "127.0.0.42" }));

        }

        [Test]
        public async Task APushServerWithoutTheRecords_TakesThemAway_WhenItPushesNothing()
        {

            await using var setup   = await Start(PublishSRV: false);

            setup.NameZone.Set(AnA(Api, "127.0.0.42", TTLSeconds: 1));
            setup.PushZone.Remove(Api);

            // The query time is also what discovery and the TLS handshake may take:
            // not too short for a loaded machine. A failed attempt is tried again soon.
            // What the watcher and its push client log is the message of a failure - CI
            // saw the removal not come once (run 49096464837), and nothing said why.
            var log = new WatcherLog();

            // How long subscribing and the removal may take: on a loaded machine one
            // attempt at discovery alone - the SOA, the SRV, each with a query time of
            // 3 s, and the name server tried first - took 10 s, and failed, which is
            // Wait whole (the DNS suite under load in WSL: "SRV published" at
            // 13:03:24.740, "No zone found" at 13:03:34.422). Neither is about speed:
            // the test asks for the order, and that the records go once the push
            // server has shown it holds none.
            var loaded = TimeSpan.FromSeconds(30);

            await using var watcher = new DNSPushWatcher(setup.Resolver, LoggerFactory: log) {
                                          ConnectTimeout        = Patience,
                                          CertificateValidator  = NameOnly,
                                          QueryTimeout          = TimeSpan.FromSeconds(3),
                                          RetryDelay            = TimeSpan.FromMilliseconds(300)
                                      };

            var told  = new Told();
            var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            Assert.That((await told.Next()).Added, Is.EqualTo(new[] { "127.0.0.42" }));

            setup.NameZone.Add(AnSRV(DNSPushServices.TLS, 0, TLSPort(setup.Push), "push.example.test."));
            setup.Resolver.RemoveFromCache(DNSServiceName.Parse("_dns-push-tls._tcp.example.test."));
            log.Add("test: SRV published");

            await Eventually(() => watch.Mode == DNSPushWatchModes.Pushed, () => $"subscribed before the next query: {CourseOf(watch, log)}", loaded);
            log.Add("test: pushed");

            Assert.That(Addresses(watch.Records),          Is.EqualTo(new[] { "127.0.0.42" }), "kept while the first PUSH may still come");

            (String[] Added, String[] Removed) removal;

            try
            {
                removal = await told.Next(loaded);
            }
            catch (TimeoutException)
            {
                Assert.Fail($"No removal within {loaded.TotalSeconds} s: {CourseOf(watch, log)}");
                return;
            }

            Assert.That(removal.Removed,                   Is.EqualTo(new[] { "127.0.0.42" }), $"a query's time later, the server has shown it holds none: {CourseOf(watch, log)}");
            Assert.That(watch.Mode,                        Is.EqualTo(DNSPushWatchModes.Pushed), CourseOf(watch, log));

        }

        [Test]
        public async Task APolledAlias_IsItsCNAME_NotTheRecordsItLeadsTo()
        {

            await using var setup   = await Start(PublishSRV: false);

            var alias = DNSServiceName.Parse("alias.example.test.");

            setup.NameZone.Add(new CNAME(DomainName.Parse("alias.example.test."), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), DomainName.Parse("api.example.test.")));

            await using var watcher = new DNSPushWatcher(setup.Resolver) { CertificateValidator = NameOnly, ConnectTimeout = Patience };

            var watch = await watcher.WatchAsync(alias, DNSResourceRecordTypes.A);

            Assert.That(watch.Mode,                                Is.EqualTo(DNSPushWatchModes.Polling));
            Assert.That(watch.Records.Select(record => record.Type), Is.EqualTo(new[] { DNSResourceRecordTypes.CNAME }), "the address belongs to api.example.test");

        }

        [Test]
        public async Task ALongTTL_IsAskedForAtMostEveryMaximumPollInterval()
        {

            await using var setup   = await Start(PublishSRV: false);
            await using var watcher = new DNSPushWatcher(setup.Resolver) {
                                          ConnectTimeout        = Patience,
                                          CertificateValidator  = NameOnly,
                                          MaximumPollInterval   = TimeSpan.FromSeconds(1)
                                      };

            var told  = new Told();
            var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            await told.Next();

            setup.NameZone.Add(AnA(Api, "127.0.0.45"));

            Assert.That((await told.Next(TimeSpan.FromSeconds(5))).Added, Is.EqualTo(new[] { "127.0.0.45" }), "within a second or so, not 300");

        }

        [Test]
        public async Task AServerThatTurnsTheSubscriptionDown_IsSkipped()
        {

            await using var setup   = await Start(PublishSRV: false);

            using var refusingCertificate = CertificateFor("first.example.test");
            var refusing = await PushServer(setup.PushZone, refusingCertificate, EnablePush: false);

            try
            {

                setup.NameZone.Add(AnA("first.example.test.", "127.0.0.1"));
                setup.NameZone.Add(AnSRV(DNSPushServices.TLS,  0, TLSPort(refusing),   "first.example.test."));
                setup.NameZone.Add(AnSRV(DNSPushServices.TLS, 10, TLSPort(setup.Push), "push.example.test."));

                await using var watcher = new DNSPushWatcher(setup.Resolver) { CertificateValidator = NameOnly, ConnectTimeout = Patience };

                var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A);

                Assert.That(watch.Mode,                     Is.EqualTo(DNSPushWatchModes.Pushed));
                Assert.That(watch.Server?.Target.FullName,  Is.EqualTo("push.example.test."), "DSOTYPENI at the first: the next is tried");
                Assert.That(watcher.Sessions,               Is.EqualTo(1), "the session with the first went");

            }
            finally
            {
                await refusing.Stop();
            }

        }

        [Test]
        public async Task AServerThatTurnsTheSubscriptionDown_IsNotAskedAgain_BeforeItsRetryDelay()
        {

            await using var setup   = await Start(PublishSRV: false);

            using var refusingCertificate = CertificateFor("first.example.test");
            var refusing = await PushServer(setup.PushZone, refusingCertificate, EnablePush: false);

            using var proxy = new Proxy(TLSPort(refusing));

            try
            {

                // Asked for every 3 s, and the push servers tried before each time.
                setup.NameZone.Set(AnA(Api, "127.0.0.42", TTLSeconds: 1));
                setup.NameZone.Add(AnA("first.example.test.", "127.0.0.1"));
                setup.NameZone.Add(AnSRV(DNSPushServices.TLS, 0, proxy.Port, "first.example.test."));

                await using var watcher = new DNSPushWatcher(setup.Resolver) { CertificateValidator = NameOnly, ConnectTimeout = Patience };

                var told  = new Told();
                var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

                Assert.That(watch.Mode,      Is.EqualTo(DNSPushWatchModes.Polling));
                Assert.That(proxy.Accepted,  Is.EqualTo(1));

                setup.NameZone.Add(AnA(Api, "127.0.0.45", TTLSeconds: 1));

                await told.Next();
                Assert.That((await told.Next(TimeSpan.FromSeconds(10))).Added, Is.EqualTo(new[] { "127.0.0.45" }), "asked for again");
                Assert.That(proxy.Accepted,  Is.EqualTo(1), "DSOTYPENI: not tried again within the hour");
                Assert.That(watcher.Sessions, Is.Zero);

            }
            finally
            {
                await refusing.Stop();
            }

        }

        [Test]
        public async Task ALostSession_LeavesTheRecordsToTheNameServer()
        {

            await using var setup   = await Start();
            await using var watcher = new DNSPushWatcher(setup.Resolver) { CertificateValidator = NameOnly, ConnectTimeout = Patience };

            var told  = new Told();
            var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            await told.Next();

            setup.PushZone.Add(AnA(Api, "127.0.0.45"));
            await told.Next();

            await setup.Push.Stop();

            Assert.That((await told.Next()).Removed,  Is.EqualTo(new[] { "127.0.0.45" }), "the name server, asked now, knows nothing of it");

            Assert.That(watch.Mode,                   Is.EqualTo(DNSPushWatchModes.Polling));
            Assert.That(await Asked(setup.Resolver),  Is.EqualTo(new[] { "127.0.0.42" }));

        }

        [Test]
        public async Task ALostSession_WithNobodyToAsk_LetsTheRecordsAgeFromThen()
        {

            var certificate = CertificateFor("push.example.test");
            var nameZone    = new FailingZone(NewZone());
            var pushZone    = NewZone();
            var names       = await NameServer(nameZone);
            var push        = await PushServer(pushZone, certificate);

            nameZone.Zone.Add(AnA("push.example.test.", "127.0.0.1"));
            nameZone.Zone.Add(AnSRV(DNSPushServices.TLS, 0, TLSPort(push), "push.example.test."));

            pushZone.Set(AnA(Api, "127.0.0.42", TTLSeconds: 2));

            await using var resolver = Resolver(names);
            await using var watcher  = new DNSPushWatcher(resolver) {
                                           ConnectTimeout        = Patience,
                                           CertificateValidator  = NameOnly,
                                           RetryDelay            = TimeSpan.FromMilliseconds(300)
                                       };

            try
            {

                var told  = new Told();
                var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

                // Alone, the records are pushed at once and expire some 2.7 s after the
                // loss. On a loaded machine one of the two waits ran out after the ten
                // seconds of Wait - discovery and the TLS handshake of the push session,
                // or the queries after the loss. What is checked is what is told, and
                // that the expiry is not earlier than the records' TTL: both waits are
                // given thirty seconds.
                var patience = TimeSpan.FromSeconds(30);

                Assert.That((await told.Next(patience)).Added, Is.EqualTo(new[] { "127.0.0.42" }));

                await Task.Delay(TimeSpan.FromSeconds(2.5));
                Assert.That(Addresses(watch.Records), Is.EqualTo(new[] { "127.0.0.42" }), "§6.3.1: no aging while pushed");

                // The name server answers SERVFAIL at once: the first query after the
                // loss fails right away.
                nameZone.Failing = true;

                var lost = System.Diagnostics.Stopwatch.StartNew();
                await push.Stop();

                Assert.That((await told.Next(patience)).Removed, Is.EqualTo(new[] { "127.0.0.42" }), "expired");
                Assert.That(lost.Elapsed,  Is.GreaterThan(TimeSpan.FromSeconds(1.5)), "two seconds after the session was lost, not at the first failed query");
                Assert.That(watch.Mode,    Is.EqualTo(DNSPushWatchModes.Polling));

            }
            finally
            {
                await names.Stop();
                certificate.Dispose();
            }

        }

        [Test]
        public async Task ALostSession_WithNobodyToAsk_AnswersTheDNSClient_ForTheirTTL_AndThenStale()
        {

            // DNS Push for OCPP, criterion T8: a session that ends and does not come
            // back leaves its records for their TTL, from the end of the session, and
            // then to serving stale. RFC 8765 §6.3.1: "record aging resumes" - aged,
            // not dropped - and RFC 8767 §4 serves them stale while no name server
            // answers. DNSConformanceTests finding 118.
            var certificate = CertificateFor("push.example.test");
            var nameZone    = new FailingZone(NewZone());
            var pushZone    = NewZone();
            var names       = await NameServer(nameZone);
            var push        = await PushServer(pushZone, certificate);

            nameZone.Zone.Add(AnA("push.example.test.", "127.0.0.1"));
            nameZone.Zone.Add(AnSRV(DNSPushServices.TLS, 0, TLSPort(push), "push.example.test."));

            pushZone.Set(AnA(Api, "127.0.0.42", TTLSeconds: 4));

            await using var resolver = Resolver(names);
            resolver.ServeStale      = TimeSpan.FromMinutes(1);

            await using var watcher  = new DNSPushWatcher(resolver) {
                                           ConnectTimeout        = Patience,
                                           CertificateValidator  = NameOnly,
                                           RetryDelay            = TimeSpan.FromMilliseconds(300)
                                       };

            try
            {

                var told  = new Told();
                var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

                var patience = TimeSpan.FromSeconds(30);

                Assert.That((await told.Next(patience)).Added, Is.EqualTo(new[] { "127.0.0.42" }));

                // The name server answers SERVFAIL from now on, and the push server goes.
                nameZone.Failing = true;
                await push.Stop();

                var until = DateTime.UtcNow + patience;
                while (watch.Mode == DNSPushWatchModes.Pushed && DateTime.UtcNow < until)
                    await Task.Delay(25);

                Assert.That(watch.Mode, Is.EqualTo(DNSPushWatchModes.Polling), "the watch noticed the session's end");

                var aging = await resolver.Query(Api, [ DNSResourceRecordTypes.A ]);

                Assert.Multiple(() => {
                    Assert.That(Addresses(aging.Answers), Is.EqualTo(new[] { "127.0.0.42" }), "within their TTL, the records pushed answer");
                    Assert.That(aging.IsStale,            Is.False);
                    Assert.That(aging.Answers.Select(record => record.TimeToLive),
                                Is.All.LessThanOrEqualTo(TimeSpan.FromSeconds(4)).And.All.GreaterThan(TimeSpan.Zero),
                                "with what is left of their TTL");
                });

                Assert.That((await told.Next(patience)).Removed, Is.EqualTo(new[] { "127.0.0.42" }), "expired");

                var stale = await resolver.Query(Api, [ DNSResourceRecordTypes.A ]);

                Assert.Multiple(() => {
                    Assert.That(Addresses(stale.Answers), Is.EqualTo(new[] { "127.0.0.42" }), "after their TTL, served stale");
                    Assert.That(stale.IsStale,            Is.True);
                    Assert.That(stale.Answers.Select(record => record.TimeToLive), Is.All.EqualTo(TimeSpan.FromSeconds(30)), "RFC 8767 §4");
                });

            }
            finally
            {
                await names.Stop();
                certificate.Dispose();
            }

        }

        [Test]
        public async Task WhatThePushTookBack_IsNotServedStale_AfterALostSession()
        {

            // The name server's answer from before the subscription is kept for serving
            // stale. A push takes the record back, and no query ever says so: RFC 8767 §4
            // has what was refreshed not served from before.
            var certificate = CertificateFor("push.example.test");
            var nameZone    = new FailingZone(NewZone());
            var pushZone    = NewZone();
            var names       = await NameServer(nameZone);
            var push        = await PushServer(pushZone, certificate);

            nameZone.Zone.Add(AnA("push.example.test.", "127.0.0.1"));
            nameZone.Zone.Add(AnSRV(DNSPushServices.TLS, 0, TLSPort(push), "push.example.test."));
            nameZone.Zone.Set(AnA(Api, "127.0.0.42", TTLSeconds: 1));

            pushZone.Set(AnA(Api, "127.0.0.42", TTLSeconds: 1));

            await using var resolver = Resolver(names);
            resolver.ServeStale      = TimeSpan.FromMinutes(1);

            var before = await resolver.Query(Api, [ DNSResourceRecordTypes.A ]);
            Assert.That(Addresses(before.Answers), Is.EqualTo(new[] { "127.0.0.42" }));

            await using var watcher  = new DNSPushWatcher(resolver) {
                                           ConnectTimeout        = Patience,
                                           CertificateValidator  = NameOnly,
                                           RetryDelay            = TimeSpan.FromMilliseconds(300)
                                       };

            try
            {

                var told     = new Told();
                var watch    = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);
                var patience = TimeSpan.FromSeconds(30);

                Assert.That((await told.Next(patience)).Added,    Is.EqualTo(new[] { "127.0.0.42" }));

                pushZone.Remove(Api);

                Assert.That((await told.Next(patience)).Removed,  Is.EqualTo(new[] { "127.0.0.42" }));
                Assert.That(watch.Mode,                           Is.EqualTo(DNSPushWatchModes.Pushed), "taken back by a push");

                nameZone.Failing = true;
                await push.Stop();

                var until = DateTime.UtcNow + patience;
                while (watch.Mode == DNSPushWatchModes.Pushed && DateTime.UtcNow < until)
                    await Task.Delay(25);

                Assert.That(watch.Mode, Is.EqualTo(DNSPushWatchModes.Polling), "the watch noticed the session's end");

                var after = await resolver.Query(Api, [ DNSResourceRecordTypes.A ]);

                Assert.That(Addresses(after.Answers), Is.Empty);

            }
            finally
            {
                await names.Stop();
                certificate.Dispose();
            }

        }

        [Test]
        public async Task AServerThatTurnsTheSubscriptionDown_AfterALostSession_IsLeft()
        {

            var certificate = CertificateFor("push.example.test");
            var nameZone    = NewZone();
            var pushZone    = new FailingZone(NewZone());
            var names       = await NameServer(nameZone);
            var push        = await PushServer(pushZone, certificate);

            using var proxy = new Proxy(TLSPort(push));

            nameZone.Add(AnA("push.example.test.", "127.0.0.1"));
            nameZone.Add(AnSRV(DNSPushServices.TLS, 0, proxy.Port, "push.example.test."));

            await using var resolver = Resolver(names);
            await using var watcher  = new DNSPushWatcher(resolver) { CertificateValidator = NameOnly, ConnectTimeout = Patience };

            try
            {

                var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A);

                Assert.That(watch.Mode,        Is.EqualTo(DNSPushWatchModes.Pushed));
                Assert.That(proxy.Accepted,    Is.EqualTo(1));

                // The connection breaks, and the server answers the push client's new
                // SUBSCRIBE with SERVFAIL.
                pushZone.Failing = true;
                proxy.Cut();

                await Eventually(() => proxy.Accepted == 2 && watch.Mode == DNSPushWatchModes.Polling && watcher.Sessions == 0,
                                 "the server that turned the subscription down was left, and its session closed");

                await Task.Delay(TimeSpan.FromMilliseconds(500));

                Assert.That(proxy.Accepted,    Is.EqualTo(2), "not asked again before its Retry Delay");
                Assert.That(Addresses(watch.Records), Is.EqualTo(new[] { "127.0.0.42" }), "asked for instead");

            }
            finally
            {
                await push. Stop();
                await names.Stop();
                certificate.Dispose();
            }

        }

        [Test]
        public async Task ALostSession_MendedByThePushClient_AnswersTheDNSClientAgain()
        {

            var certificate = CertificateFor("push.example.test");
            var nameZone    = NewZone();
            var pushZone    = NewZone();
            var names       = await NameServer(nameZone);
            var push        = await PushServer(pushZone, certificate);

            using var proxy = new Proxy(TLSPort(push));

            nameZone.Add(AnA("push.example.test.", "127.0.0.1"));
            nameZone.Add(AnSRV(DNSPushServices.TLS, 0, proxy.Port, "push.example.test."));

            await using var resolver = Resolver(names);
            await using var watcher  = new DNSPushWatcher(resolver) { CertificateValidator = NameOnly, ConnectTimeout = Patience };

            try
            {

                var told  = new Told();
                var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

                Assert.That((await told.Next()).Added, Is.EqualTo(new[] { "127.0.0.42" }));

                // The connection breaks; the records are asked for meanwhile, and the
                // push client subscribes again on a new one.
                proxy.Cut();

                await Eventually(() => proxy.Accepted == 2, "a new connection to the push server");

                pushZone.Add(AnA(Api, "127.0.0.45"));

                Assert.That((await told.Next()).Added,    Is.EqualTo(new[] { "127.0.0.45" }), "pushed again");
                Assert.That(watch.Mode,                   Is.EqualTo(DNSPushWatchModes.Pushed));
                Assert.That(watch.Server?.Port,           Is.EqualTo(proxy.Port), "the server that pushes again");
                Assert.That(await Asked(resolver),        Is.EqualTo(new[] { "127.0.0.42", "127.0.0.45" }), "the DNS client is answered from what was pushed, not by its name server");

            }
            finally
            {
                await push. Stop();
                await names.Stop();
                certificate.Dispose();
            }

        }

        /// <summary>
        /// A zone whose lookups fail when told to: its server answers a SUBSCRIBE with SERVFAIL.
        /// </summary>
        internal sealed class FailingZone(InMemoryDNSZone Zone) : IDNSZoneStore, IDNSZoneChangeNotifier
        {

            public volatile Boolean Failing;

            public InMemoryDNSZone Zone { get; } = Zone;

            public Int64 Revision => Zone.Revision;

            public Task<DNSZoneLookupResult> Lookup(DNSQuestion Question, Boolean DNSSECOK = false, CancellationToken CancellationToken = default)
                => Failing
                       ? throw new InvalidOperationException("failing, as told")
                       : Zone.Lookup(Question, DNSSECOK, CancellationToken);

            public DNSZoneSubscription Subscribe(Action<DNSZoneChangeSet> OnChange, Func<IDNSResourceRecord, Boolean>? Filter = null)
                => Zone.Subscribe(OnChange, Filter);

        }

        /// <summary>
        /// Passes TCP connections on to a port, counts them, and cuts them when told to.
        /// </summary>
        private sealed class Proxy : IDisposable
        {

            private readonly System.Net.Sockets.TcpListener               listener;
            private readonly IPPort                                        target;
            private readonly List<System.Net.Sockets.TcpClient>           open     = [];
            private          Int32                                         accepted;

            public IPPort Port      { get; }
            public Int32  Accepted  => Volatile.Read(ref accepted);

            public Proxy(IPPort Target, UInt16 ListenOn = 0)
            {

                target   = Target;
                listener = new (System.Net.IPAddress.Loopback, ListenOn);
                listener.Start();
                Port   = IPPort.Parse((UInt16) ((System.Net.IPEndPoint) listener.LocalEndpoint).Port);

                _ = AcceptAsync();

            }

            private async Task AcceptAsync()
            {
                while (true)
                {

                    System.Net.Sockets.TcpClient client;

                    try
                    {
                        client = await listener.AcceptTcpClientAsync();
                    }
                    catch
                    {
                        return;
                    }

                    Interlocked.Increment(ref accepted);

                    var upstream = new System.Net.Sockets.TcpClient();
                    await upstream.ConnectAsync(System.Net.IPAddress.Loopback, target.ToUInt16());

                    lock (open)
                    {
                        open.Add(client);
                        open.Add(upstream);
                    }

                    _ = PumpAsync(client.GetStream(),   upstream.GetStream());
                    _ = PumpAsync(upstream.GetStream(), client.GetStream());

                }
            }

            private static async Task PumpAsync(Stream From, Stream To)
            {
                try
                {
                    await From.CopyToAsync(To);
                }
                catch
                { }
            }

            public void Cut()
            {
                lock (open)
                {

                    foreach (var client in open)
                        client.Dispose();

                    open.Clear();

                }
            }

            public void Dispose()
            {
                listener.Stop();
                Cut();
            }

        }

        #endregion

        #region At the DNS client's own name servers (DNS Push for OCPP, decision Q3)

        /// <summary>
        /// A DNS client that asks one name server over TLS, at the given port.
        /// </summary>
        internal static (DNSClient Resolver, DNSServerConfig NameServer) OverTLS(IPPort Port)
        {

            var nameServer = new DNSServerConfig(IPv4Address.Localhost, Port, DNSTransport.TLS);

            return (new DNSClient(ManualDNSServers:  [ nameServer ],
                                  QueryTimeout:      TimeSpan.FromSeconds(5),
                                  UseQueryCache:     true) {
                        RemoteCertificateValidator = (server, certificate, chain, policyErrors) => TLSValidationResult.Success()
                    },
                    nameServer);

        }

        [Test]
        public async Task AWatch_IsPushedByTheNameServer_OnTheConnectionTheDNSClientAsksItOn()
        {

            var certificate = CertificateFor("ns.example.test");
            var zone        = NewZone();
            var server      = await PushServer(zone, certificate);

            using var proxy = new Proxy(TLSPort(server));

            var (resolver, nameServer) = OverTLS(proxy.Port);

            await using var _        = resolver;
            await using var watcher  = new DNSPushWatcher(resolver);

            try
            {

                Assert.That(await Asked(resolver), Is.EqualTo(new[] { "127.0.0.42" }), "asked over TLS");

                var told  = new Told();
                var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

                Assert.That((await told.Next()).Added,  Is.EqualTo(new[] { "127.0.0.42" }));
                Assert.That(watch.Mode,                 Is.EqualTo(DNSPushWatchModes.Pushed));
                Assert.That(watch.NameServer,           Is.EqualTo(nameServer), "the DNS client's own name server");
                Assert.That(watch.Server,               Is.Null,                "no push server looked for: the zone publishes none");
                Assert.That(watcher.Sessions,           Is.EqualTo(1));

                zone.Add(AnA(Api, "127.0.0.45"));

                Assert.That((await told.Next()).Added,  Is.EqualTo(new[] { "127.0.0.45" }));
                Assert.That(await Asked(resolver),      Is.EqualTo(new[] { "127.0.0.42", "127.0.0.45" }));
                Assert.That(proxy.Accepted,             Is.EqualTo(1), "one connection for the queries and the push");

            }
            finally
            {
                await server.Stop();
                certificate.Dispose();
            }

        }

        [Test]
        public async Task ANameServerWithoutDNSPush_LeavesTheWatchToThePushServersOfTheZone()
        {

            var nameCertificate  = CertificateFor("ns.example.test");
            var pushCertificate  = CertificateFor("push.example.test");
            var nameZone         = NewZone();
            var pushZone         = NewZone();
            var names            = await PushServer(nameZone, nameCertificate, EnablePush: false);
            var push             = await PushServer(pushZone, pushCertificate);

            nameZone.Add(AnA("push.example.test.", "127.0.0.1"));
            nameZone.Add(AnSRV(DNSPushServices.TLS, 0, TLSPort(push), "push.example.test."));

            var (resolver, _) = OverTLS(TLSPort(names));

            await using var __       = resolver;
            await using var watcher  = new DNSPushWatcher(resolver) { CertificateValidator = NameOnly, ConnectTimeout = Patience };

            try
            {

                var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A);

                Assert.That(watch.Mode,          Is.EqualTo(DNSPushWatchModes.Pushed));
                Assert.That(watch.Server?.Port,  Is.EqualTo(TLSPort(push)), "the push server of the zone");
                Assert.That(watch.NameServer,    Is.Null);
                Assert.That(watcher.Sessions,    Is.EqualTo(1),             "the name server's session was let go of");

                var answer = await resolver.Query(DNSServiceName.Parse("push.example.test."), [ DNSResourceRecordTypes.A ]);

                Assert.That(Addresses(answer.Answers), Is.EqualTo(new[] { "127.0.0.1" }), "the name server is asked as before");

            }
            finally
            {
                await push. Stop();
                await names.Stop();
                nameCertificate.Dispose();
                pushCertificate.Dispose();
            }

        }

        [Test]
        public async Task TheDNSClientLettingGoOfItsConnection_TakesTheSubscriptionToTheNextOne()
        {

            var certificate = CertificateFor("ns.example.test");
            var www         = DNSServiceName.Parse("www.example.test.");
            var zone        = NewZone().Add(AnA(www, "127.0.0.7"));
            var server      = await PushServer(zone, certificate);

            using var proxy = new Proxy(TLSPort(server));

            var (resolver, nameServer) = OverTLS(proxy.Port);

            await using var _        = resolver;
            await using var watcher  = new DNSPushWatcher(resolver);

            try
            {

                // Two watches in one session: the first to notice leaves the old session
                // to the second, and both end up in the one new session.
                var told      = new Told();
                var watch     = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);
                var toldWWW   = new Told();
                var watchWWW  = await watcher.WatchAsync(www, DNSResourceRecordTypes.A, OnChanges: toldWWW.Handler);

                Assert.That((await told.   Next()).Added, Is.EqualTo(new[] { "127.0.0.42" }));
                Assert.That((await toldWWW.Next()).Added, Is.EqualTo(new[] { "127.0.0.7"  }));
                Assert.That(watcher.Sessions,             Is.EqualTo(1));
                Assert.That(proxy.Accepted,               Is.EqualTo(1));

                // A connection closed to be judged anew, as after a new certificate pin.
                Assert.That(resolver.CloseConnection(nameServer), Is.True);

                await Eventually(() => proxy.Accepted == 2 &&
                                       watch.   Mode == DNSPushWatchModes.Pushed && watch.   NameServer is not null &&
                                       watchWWW.Mode == DNSPushWatchModes.Pushed && watchWWW.NameServer is not null,
                                 "both subscribed again, on the DNS client's new connection");

                zone.Add(AnA(Api, "127.0.0.45"));
                zone.Add(AnA(www, "127.0.0.8"));

                Assert.That((await told.   Next()).Added, Is.EqualTo(new[] { "127.0.0.45" }), "nothing went and came back on the way");
                Assert.That((await toldWWW.Next()).Added, Is.EqualTo(new[] { "127.0.0.8"  }), "nothing went and came back on the way");
                Assert.That(watcher.Sessions,             Is.EqualTo(1), "one session again");

                // A query of the DNS client's goes over the connection the push is on.
                await resolver.Query(DNSServiceName.Parse("other.example.test."), [ DNSResourceRecordTypes.A ]);

                Assert.That(proxy.Accepted,            Is.EqualTo(2), "the push on the DNS client's new connection, not on the one it let go of");

            }
            finally
            {
                await server.Stop();
                certificate.Dispose();
            }

        }

        [Test]
        public async Task WithoutServices_NoPushServersAreLookedFor()
        {

            await using var setup   = await Start();
            await using var watcher = new DNSPushWatcher(setup.Resolver) {
                                          ConnectTimeout        = Patience,
                                          CertificateValidator  = NameOnly,
                                          Services              = []
                                      };

            var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A);

            Assert.That(watch.Mode,        Is.EqualTo(DNSPushWatchModes.Polling), "a station subscribes at its name servers only");
            Assert.That(watcher.Sessions,  Is.EqualTo(0));

        }

        [Test]
        public async Task WithoutSubscribeAtNameServers_TheNameServerIsOnlyAsked()
        {

            var certificate = CertificateFor("ns.example.test");
            var server      = await PushServer(NewZone(), certificate);

            var (resolver, _) = OverTLS(TLSPort(server));

            await using var __       = resolver;
            await using var watcher  = new DNSPushWatcher(resolver) { SubscribeAtNameServers = false };

            try
            {

                var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A);

                Assert.That(watch.Mode,                Is.EqualTo(DNSPushWatchModes.Polling));
                Assert.That(watcher.Sessions,          Is.EqualTo(0));
                Assert.That(Addresses(watch.Records),  Is.EqualTo(new[] { "127.0.0.42" }));

            }
            finally
            {
                await server.Stop();
                certificate.Dispose();
            }

        }

        #endregion

        #region Which name servers, their push port, and what they answered (DNS Push for OCPP, section 7.1)

        /// <summary>
        /// What the watcher was told of its name servers, in order.
        /// </summary>
        private static System.Collections.Concurrent.ConcurrentQueue<(DNSServerConfig NameServer, DNSServiceName Name, DNSPushAttemptResults Result, DNSResponseCodes? ResponseCode)> Answers(DNSPushWatcher Watcher)
        {

            var answers = new System.Collections.Concurrent.ConcurrentQueue<(DNSServerConfig, DNSServiceName, DNSPushAttemptResults, DNSResponseCodes?)>();

            Watcher.OnNameServerAnswered += (timestamp, watcher, nameServer, name, type, result, responseCode) => {
                answers.Enqueue((nameServer, name, result, responseCode));
                return Task.CompletedTask;
            };

            return answers;

        }

        [Test]
        public async Task SubscribeAt_LeavesANameServerOut_UntilItSaysOtherwise()
        {

            var certificate = CertificateFor("ns.example.test");
            var zone        = NewZone();
            var server      = await PushServer(zone, certificate);

            var (resolver, nameServer) = OverTLS(TLSPort(server));

            var allowed = false;

            await using var _        = resolver;
            await using var watcher  = new DNSPushWatcher(resolver) {
                                           Services     = [],
                                           SubscribeAt  = candidate => allowed && candidate.Equals(nameServer)
                                       };

            var answers = Answers(watcher);

            try
            {

                var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A);

                Assert.That(watch.Mode,                            Is.EqualTo(DNSPushWatchModes.Polling), "not to take subscriptions");
                Assert.That(watcher.Sessions,                      Is.EqualTo(0));
                Assert.That(answers,                               Is.Empty,                              "not asked, so nothing to tell");

                // Now it is: at once, not at the end of the TTL.
                allowed = true;
                watcher.Reconsider();

                await Eventually(() => watch.Mode == DNSPushWatchModes.Pushed, "not subscribed after Reconsider");

                Assert.That(watch.NameServer,                      Is.EqualTo(nameServer));
                Assert.That(watcher.SubscriptionsAt(nameServer),   Is.EqualTo(1));
                Assert.That(answers.Select(answer => answer.Result), Is.EqualTo(new[] { DNSPushAttemptResults.Subscribed }));

                // And no longer.
                allowed = false;
                watcher.Reconsider();

                await Eventually(() => watch.Mode == DNSPushWatchModes.Polling && watcher.Sessions == 0, "the subscription outlived SubscribeAt");

                Assert.That(watcher.SubscriptionsAt(nameServer),   Is.EqualTo(0));
                Assert.That(Addresses(watch.Records),              Is.EqualTo(new[] { "127.0.0.42" }), "the records stay, asked for");

            }
            finally
            {
                await server.Stop();
                certificate.Dispose();
            }

        }

        [Test]
        public async Task SubscribeOnlyAt_HoldsOneWatchToTheNameServersItPicks()
        {

            var certificate = CertificateFor("ns.example.test");
            var server      = await PushServer(NewZone(), certificate);

            var (resolver, nameServer) = OverTLS(TLSPort(server));

            // Push servers would be looked for, as by default: not for a watch held to
            // name servers.
            await using var _        = resolver;
            await using var watcher  = new DNSPushWatcher(resolver) {
                                           ConnectTimeout        = Patience,
                                           CertificateValidator  = NameOnly
                                       };

            var answers = Answers(watcher);

            try
            {

                var elsewhere = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A,    SubscribeOnlyAt: candidate => !candidate.Equals(nameServer));

                Assert.That(elsewhere.Mode,                        Is.EqualTo(DNSPushWatchModes.Polling), "held to no name server there is");
                Assert.That(elsewhere.SubscribeOnlyAt,             Is.Not.Null);
                Assert.That(watcher.Sessions,                      Is.EqualTo(0),                         "nor to a push server of the zone");
                Assert.That(answers,                               Is.Empty,                              "nothing asked, nothing to tell");
                Assert.That(Addresses(elsewhere.Records),          Is.EqualTo(new[] { "127.0.0.42" }),    "asked for instead");

                var there     = await watcher.WatchAsync(Api, DNSResourceRecordTypes.AAAA, SubscribeOnlyAt: candidate =>  candidate.Equals(nameServer));

                await Eventually(() => there.Mode == DNSPushWatchModes.Pushed, "not subscribed at the name server it was held to");

                Assert.That(there.NameServer,                      Is.EqualTo(nameServer));
                Assert.That(watcher.SubscriptionsAt(nameServer),   Is.EqualTo(1));
                Assert.That(elsewhere.Mode,                        Is.EqualTo(DNSPushWatchModes.Polling), "the other stays as it was");

            }
            finally
            {
                await server.Stop();
                certificate.Dispose();
            }

        }

        [Test]
        public async Task ANameServerWithoutDNSPush_IsToldOf_AsNotSupported()
        {

            var certificate = CertificateFor("ns.example.test");
            var server      = await PushServer(NewZone(), certificate, EnablePush: false);

            var (resolver, nameServer) = OverTLS(TLSPort(server));

            await using var _        = resolver;
            await using var watcher  = new DNSPushWatcher(resolver) { Services = [] };

            var answers = Answers(watcher);

            try
            {

                var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A);

                Assert.That(watch.Mode,  Is.EqualTo(DNSPushWatchModes.Polling));
                Assert.That(answers.Single().NameServer,  Is.EqualTo(nameServer));
                Assert.That(answers.Single().Name,        Is.EqualTo(Api));
                Assert.That(answers.Single().Result,      Is.EqualTo(DNSPushAttemptResults.NotSupported), $"{answers.Single().ResponseCode}");

            }
            finally
            {
                await server.Stop();
                certificate.Dispose();
            }

        }

        [Test]
        public async Task ANameOutsideTheZone_IsToldOf_AsRefused()
        {

            var certificate = CertificateFor("ns.example.test");
            var server      = await PushServer(NewZone(), certificate);

            var (resolver, _) = OverTLS(TLSPort(server));

            await using var __       = resolver;
            await using var watcher  = new DNSPushWatcher(resolver) { Services = [] };

            var answers = Answers(watcher);

            try
            {

                await watcher.WatchAsync(DNSServiceName.Parse("api.example.org."), DNSResourceRecordTypes.A);

                // NOTAUTH: an authoritative server is not one for the name (RFC 8765 §6.2.1).
                Assert.That(answers.Single().Result,        Is.EqualTo(DNSPushAttemptResults.Refused));
                Assert.That(answers.Single().ResponseCode,  Is.EqualTo(DNSResponseCodes.NotAuthorized));

            }
            finally
            {
                await server.Stop();
                certificate.Dispose();
            }

        }

        [Test]
        public async Task ThePushPort_IsDialled_WhereTheConnectionForQueriesTakesNoSubscription()
        {

            var certificate  = CertificateFor("ns.example.test");
            var zone         = NewZone();
            var queries      = await PushServer(zone, certificate, EnablePush: false);
            var push         = await PushServer(zone, certificate);

            var (resolver, nameServer) = OverTLS(TLSPort(queries));

            await using var _        = resolver;
            await using var watcher  = new DNSPushWatcher(resolver) {
                                           Services    = [],
                                           PushPortOf  = candidate => candidate.Equals(nameServer) ? TLSPort(push) : null
                                       };

            var answers = Answers(watcher);

            try
            {

                var told  = new Told();
                var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

                Assert.That((await told.Next()).Added,   Is.EqualTo(new[] { "127.0.0.42" }));
                Assert.That(watch.Mode,                  Is.EqualTo(DNSPushWatchModes.Pushed));
                Assert.That(watch.NameServer,            Is.EqualTo(nameServer), "pushed for the DNS client's own name server");
                Assert.That(watcher.Sessions,            Is.EqualTo(1),          "only the session on the push port is kept");
                Assert.That(answers.Select(answer => answer.Result),
                            Is.EqualTo(new[] { DNSPushAttemptResults.NotSupported, DNSPushAttemptResults.Subscribed }));

                zone.Add(AnA(Api, "127.0.0.45"));

                Assert.That((await told.Next()).Added,   Is.EqualTo(new[] { "127.0.0.45" }), "pushed over the push port");

            }
            finally
            {
                await push.   Stop();
                await queries.Stop();
                certificate.Dispose();
            }

        }

        [Test]
        public async Task ThePushPort_IsDialledAgain_WhileTheConnectionForQueriesIsHeldBack()
        {

            var certificate  = CertificateFor("ns.example.test");
            var zone         = NewZone(ApiTTL: 1);
            var queries      = await PushServer(zone, certificate, EnablePush: false);
            var push         = await PushServer(zone, certificate);

            // A port nobody listens on yet: the push port, at first not to be reached.
            var reserved = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            reserved.Start();
            var pushPort = (UInt16) ((System.Net.IPEndPoint) reserved.LocalEndpoint).Port;
            reserved.Stop();

            var (resolver, nameServer) = OverTLS(TLSPort(queries));

            await using var _        = resolver;
            await using var watcher  = new DNSPushWatcher(resolver) {
                                           Services    = [],
                                           RetryDelay  = TimeSpan.FromMilliseconds(300),
                                           PushPortOf  = candidate => candidate.Equals(nameServer) ? IPPort.Parse(pushPort) : null
                                       };

            var answers = Answers(watcher);

            Proxy? proxy = null;

            try
            {

                var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A);

                Assert.That(watch.Mode, Is.EqualTo(DNSPushWatchModes.Polling));
                Assert.That(answers.Select(answer => answer.Result),
                            Is.EqualTo(new[] { DNSPushAttemptResults.NotSupported, DNSPushAttemptResults.NotConnected }));

                // The push port comes up. The DSOTYPENI of the connection for queries holds
                // that connection back for an hour (RFC 8765 §6.2.2); the push port's own
                // hold, its retry delay, is over at once.
                proxy = new Proxy(TLSPort(push), pushPort);

                await Eventually(() => watch.Mode == DNSPushWatchModes.Pushed,
                                 () => $"the push port is dialled again, asked for every second, within the hour of the connection for queries: {watch.Mode}, {proxy.Accepted} connection(s) to it");

                Assert.That(watch.NameServer, Is.EqualTo(nameServer), "pushed for the DNS client's own name server");

            }
            finally
            {
                proxy?.Dispose();
                await push.   Stop();
                await queries.Stop();
                certificate.Dispose();
            }

        }

        [Test]
        public async Task WithoutAPushPort_ANameServerWithoutDNSPush_IsNotDialledAgain()
        {

            var certificate  = CertificateFor("ns.example.test");
            var server       = await PushServer(NewZone(), certificate, EnablePush: false);

            var (resolver, nameServer) = OverTLS(TLSPort(server));

            await using var _        = resolver;
            await using var watcher  = new DNSPushWatcher(resolver) {
                                           Services    = [],
                                           // Its own port: nothing else to dial.
                                           PushPortOf  = candidate => candidate.Port
                                       };

            var answers = Answers(watcher);

            try
            {

                var watch = await watcher.WatchAsync(Api, DNSResourceRecordTypes.A);

                Assert.That(watch.Mode,      Is.EqualTo(DNSPushWatchModes.Polling));
                Assert.That(answers.Select(answer => answer.Result), Is.EqualTo(new[] { DNSPushAttemptResults.NotSupported }));
                Assert.That(watcher.Sessions, Is.EqualTo(0));

            }
            finally
            {
                await server.Stop();
                certificate.Dispose();
            }

        }

        #endregion

        #region Services

        private readonly ISshHostKey  hostKey     = SshHostKey.GenerateEd25519();
        private readonly ISshHostKey  stationKey  = SshHostKey.GenerateEd25519();

        [Test]
        public async Task TheServicesAreTried_InTheOrderOfTheClient_NotOfTheRecords()
        {

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));

            await using var setup = await Start();

            var sshDNS = new DNSServer(new AuthoritativeDNSRequestHandler(setup.PushZone),
                                       new DNSServerOptions {
                                           EnableUDPUnicast    = false,
                                           EnableUDPMulticast  = false,
                                           EnableTCPUnicast    = false,
                                           EnableDNSPush       = true
                                       });

            await using var ssh = new SshServer(new SshServerOptions {
                                      HostKeys       = [ hostKey ],
                                      Authenticator  = SshUserAuthenticator.ForAuthorizedKeys(stationKey.PublicKeyBlob),
                                      Subsystems     = (session, name, ct) => ValueTask.FromResult<SshSubsystemHandler?>(
                                                           name == DNSServer.SSHSubsystemName
                                                               ? sshDNS.ServeSSHSubsystemAsync
                                                               : null
                                                       )
                                  });

            await ssh.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto), cts.Token);

            // The SSH server with the better priority: it does not count across services.
            setup.NameZone.Set(AnSRV(DNSPushServices.TLS, 10, TLSPort(setup.Push), "push.example.test."));
            setup.NameZone.Add(AnA("lc.example.test.", "127.0.0.1"));
            setup.NameZone.Add(AnSRV(DNSPushServices.SSH,  0, ssh.LocalEndPoint.Port, "lc.example.test."));

            var targets = new List<String>();

            SSHClientOptions? Login(DNSPushServer Server)
            {
                targets.Add(Server.Target.FullName);
                return new SSHClientOptions {
                           Username       = User_Id.Parse("lc-0815"),
                           VerifyHostKey  = blob => blob.AsSpan().SequenceEqual(hostKey.PublicKeyBlob),
                           Credentials    = [ stationKey ]
                       };
            }

            await using (var tlsFirst = new DNSPushWatcher(setup.Resolver) {
                                            ConnectTimeout        = Patience,
                                            CertificateValidator  = NameOnly,
                                            Services              = [ DNSPushServices.TLS, DNSPushServices.SSH ],
                                            SSHOptions            = Login
                                        })
            {
                var watch = await tlsFirst.WatchAsync(Api, DNSResourceRecordTypes.A, CancellationToken: cts.Token);
                Assert.That(watch.Server?.Service, Is.EqualTo(DNSPushServices.TLS));
                Assert.That(targets, Is.Empty, "no SSH server was needed");
            }

            await using (var sshFirst = new DNSPushWatcher(setup.Resolver) {
                                            ConnectTimeout        = Patience,
                                            CertificateValidator  = NameOnly,
                                            Services              = [ DNSPushServices.SSH, DNSPushServices.TLS ],
                                            SSHOptions            = Login
                                        })
            {

                var told  = new Told();
                var watch = await sshFirst.WatchAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler, CancellationToken: cts.Token);

                Assert.That(watch.Server?.Service,          Is.EqualTo(DNSPushServices.SSH));
                Assert.That(watch.Server?.Target.FullName,  Is.EqualTo("lc.example.test."));
                Assert.That(targets,                        Is.EqualTo(new[] { "lc.example.test." }), "the login is asked for per target");

                await told.Next();

                setup.PushZone.Add(AnA(Api, "127.0.0.45"));
                Assert.That((await told.Next()).Added,      Is.EqualTo(new[] { "127.0.0.45" }), "pushed in the SSH channel");

            }

            await using (var noLogin = new DNSPushWatcher(setup.Resolver) {
                                           ConnectTimeout        = Patience,
                                           CertificateValidator  = NameOnly,
                                           Services              = [ DNSPushServices.SSH, DNSPushServices.TLS ]
                                       })
            {
                var watch = await noLogin.WatchAsync(Api, DNSResourceRecordTypes.A, CancellationToken: cts.Token);
                Assert.That(watch.Server?.Service, Is.EqualTo(DNSPushServices.TLS), "without a login, the SSH server is not used");
            }

            // Looked up first - the SSHFP records of the target, say -, and asked
            // instead of SSHOptions where it is given.
            targets.Clear();

            await using (var lookedUp = new DNSPushWatcher(setup.Resolver) {
                                            ConnectTimeout        = Patience,
                                            CertificateValidator  = NameOnly,
                                            Services              = [ DNSPushServices.SSH, DNSPushServices.TLS ],
                                            SSHOptions            = _ => throw new InvalidOperationException("SSHOptions is asked where SSHOptionsAsync is given"),
                                            SSHOptionsAsync       = async (server, cancellationToken) => {
                                                                        await Task.Delay(10, cancellationToken);
                                                                        return Login(server);
                                                                    }
                                        })
            {
                var watch = await lookedUp.WatchAsync(Api, DNSResourceRecordTypes.A, CancellationToken: cts.Token);
                Assert.That(watch.Server?.Service,  Is.EqualTo(DNSPushServices.SSH));
                Assert.That(targets,                Is.EqualTo(new[] { "lc.example.test." }));
            }

            // What fails to be looked up leaves the server out, as no login does.
            await using (var failed = new DNSPushWatcher(setup.Resolver) {
                                          ConnectTimeout        = Patience,
                                          CertificateValidator  = NameOnly,
                                          Services              = [ DNSPushServices.SSH, DNSPushServices.TLS ],
                                          SSHOptionsAsync       = (_, _) => throw new InvalidOperationException("no SSHFP records")
                                      })
            {
                var watch = await failed.WatchAsync(Api, DNSResourceRecordTypes.A, CancellationToken: cts.Token);
                Assert.That(watch.Server?.Service, Is.EqualTo(DNSPushServices.TLS), "an SSH server whose login failed to be looked up is not used");
            }

        }

        #endregion

    }

}
