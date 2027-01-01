/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using System.Collections.Concurrent;
using System.Threading.Channels;

using Microsoft.Extensions.Logging;

using org.GraphDefined.Vanaheimr.Hermod.ACME;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.ACME
{

    /// <summary>
    /// The certificate manager against <see cref="TestACMEServer"/>: a missing
    /// certificate is fetched and written as certbot would, a kept one is used
    /// until it is due, the certificate authority's window decides where it
    /// gives one and a third of the lifetime where it does not, and a failed
    /// renewal leaves the certificate there is.
    /// </summary>
    [TestFixture]
    public class ACMECertificateManagerTests
    {

        #region Data

        private TestACMEServer?            ca;
        private HTTPServer?                port80;
        private HTTP01ChallengeResponder?  http01;
        private ACMEAccountKey?            accountKey;
        private DirectoryInfo?             directory;

        #endregion

        #region Setup / Teardown

        [SetUp]
        public async Task SetUp()
        {

            ca          = await TestACMEServer.StartAsync();

            port80      = new HTTPServer(
                              IPAddress:  IPv4Address.Localhost,
                              TCPPort:    IPPort.Zero,
                              AutoStart:  true
                          );

            http01      = new HTTP01ChallengeResponder();
            http01.RegisterAt(port80);

            ca.HTTP01Port = port80.TCPPort.ToUInt16();

            accountKey  = ACMEAccountKey.Generate();
            directory   = System.IO.Directory.CreateTempSubdirectory("hermod-acme-");

            using var client = NewClient();
            await client.CreateAccountAsync(TermsOfServiceAgreed: true);

        }

        [TearDown]
        public async Task TearDown()
        {
            if (port80 is not null)
                await port80.DisposeAsync();
            if (ca is not null)
                await ca.DisposeAsync();
            accountKey?.Dispose();
            directory?.Delete(true);
        }

        #endregion

        #region (private) NewClient()

        private ACMEClient NewClient()

            => new (ca!.DirectoryURL,
                    accountKey!,
                    PollInterval: TimeSpan.FromMilliseconds(100),
                    PollTimeout:  TestACMEServer.PollTimeout);

        #endregion

        #region (private) NewManager(Client, Names = null, Responders = null, TimeProvider = null)

        private ACMECertificateManager NewManager(ACMEClient                             Client,
                                                  String[]?                              Names        = null,
                                                  IACMEChallengeResponder[]?             Responders   = null,
                                                  TimeProvider?                          TimeProvider = null,
                                                  ILogger?                               Logger       = null)

            => new (Client,
                    Names      ?? [ "time.example.org" ],
                    Responders ?? [ http01! ],
                    Directory:     directory!.FullName,
                    RetryInterval: TimeSpan.FromSeconds(1),
                    TimeProvider:  TimeProvider,
                    Logger:        Logger);

        #endregion


        #region AMissingCertificateIsFetched_WrittenAsCertbotWould_AndSaid()

        [Test]
        public async Task AMissingCertificateIsFetched_WrittenAsCertbotWould_AndSaid()
        {

            using var client   = NewClient();
            await using var manager = NewManager(client);

            var renewed = new List<ACMECertificate>();
            manager.OnRenewed += renewed.Add;

            Assert.That(manager.Current, Is.Null);
            Assert.That(await manager.StartAsync(), Is.True);

            Assert.That(renewed,                   Has.Count.EqualTo(1));
            Assert.That(manager.Current,           Is.SameAs(renewed[0].Chain));
            Assert.That(manager.Selector("any"),   Is.SameAs(manager.Current));
            Assert.That(manager.LastError,         Is.Null);

            // What certbot's files hold, and what ServerCertificateFile reads.
            var files = new ServerCertificateFile(manager.FullChainPath!, manager.PrivateKeyPath!);

            Assert.That(files.LastError,                       Is.Null);
            Assert.That(files.Current?.Certificate.Thumbprint, Is.EqualTo(manager.Current!.Certificate.Thumbprint));
            Assert.That(files.Current?.Intermediates.Count,    Is.EqualTo(1));

            if (!OperatingSystem.IsWindows())
                Assert.That(File.GetUnixFileMode(manager.PrivateKeyPath!), Is.EqualTo(UnixFileMode.UserRead | UnixFileMode.UserWrite));

        }

        #endregion

        #region AKeptCertificateIsUsedUntilItIsDue()

        [Test]
        public async Task AKeptCertificateIsUsedUntilItIsDue()
        {

            using var client = NewClient();

            await using (var first = NewManager(client))
                await first.StartAsync();

            var orders = ca!.Orders;

            // As after a restart: the files are there, and not due.
            await using var second = NewManager(client);

            Assert.That(second.Current, Is.Not.Null, "read from the files in the constructor");
            Assert.That(await second.StartAsync(), Is.True);
            Assert.That(ca.Orders, Is.EqualTo(orders), "nothing ordered");

        }

        #endregion

        #region TheCertificateAuthoritysWindowDecides_AndTheRenewalSaysWhatItReplaces()

        [Test]
        public async Task TheCertificateAuthoritysWindowDecides_AndTheRenewalSaysWhatItReplaces()
        {

            using var client = NewClient();
            await using var manager = NewManager(client);

            await manager.StartAsync();

            var first       = manager.Certificate!;
            var identifier  = ACMEClient.CertificateIdentifier(first.Certificate);

            Assert.That(await manager.RenewIfDueAsync(), Is.Null, "the window lies in the future");

            // The authority moves the window into the past - a revocation is coming.
            ca!.DueAtOnce[first.Certificate.Thumbprint] = 0;

            var renewed = await manager.RenewIfDueAsync();

            Assert.That(renewed,                               Is.Not.Null);
            Assert.That(manager.Certificate,                   Is.SameAs(renewed));
            Assert.That(renewed!.Certificate.Thumbprint,       Is.Not.EqualTo(first.Certificate.Thumbprint));
            Assert.That(renewed.PrivateKeyPem,                 Is.Not.EqualTo(first.PrivateKeyPem), "a new key for every certificate");
            Assert.That(ca.Replaces,                           Is.EqualTo(new[] { identifier }));

            var files = new ServerCertificateFile(manager.FullChainPath!, manager.PrivateKeyPath!);
            Assert.That(files.Current?.Certificate.Thumbprint, Is.EqualTo(renewed.Certificate.Thumbprint));

        }

        #endregion

        #region WithoutRenewalInformation_AThirdOfTheLifetimeDecides()

        [Test]
        public async Task WithoutRenewalInformation_AThirdOfTheLifetimeDecides()
        {

            ca!.OfferRenewalInfo     = false;
            ca.CertificateLifetime   = TimeSpan.FromDays(90);

            var clock = new ManualTimeProvider(DateTimeOffset.UtcNow);

            using var client = NewClient();
            await using var manager = NewManager(client, TimeProvider: clock);

            await manager.StartAsync();

            var issued = manager.Certificate!;
            var due    = await manager.WhenDueAsync();

            Assert.That(due, Is.EqualTo(issued.NotAfter - (issued.NotAfter - issued.NotBefore) / 3).Within(TimeSpan.FromSeconds(1)));

            clock.Now = issued.NotBefore.AddDays(59);
            Assert.That(await manager.RenewIfDueAsync(), Is.Null);

            clock.Now = issued.NotBefore.AddDays(61);
            Assert.That(await manager.RenewIfDueAsync(), Is.Not.Null);

            Assert.That(ca.Replaces, Is.Empty, "without renewal information, nothing is said to be replaced");

        }

        #endregion

        #region ACertificateForOtherNamesIsDueAtOnce()

        [Test]
        public async Task ACertificateForOtherNamesIsDueAtOnce()
        {

            using var client = NewClient();

            await using (var first = NewManager(client))
                await first.StartAsync();

            var clock = new ManualTimeProvider(DateTimeOffset.UtcNow);

            await using var more = NewManager(client, [ "time.example.org", "ntp.example.org" ], TimeProvider: clock);

            Assert.That(await more.WhenDueAsync(), Is.EqualTo(clock.Now));

            await more.StartAsync();

            Assert.That(more.Certificate!.Identifiers.Select(identifier => identifier.Value),
                        Is.EquivalentTo(new[] { "time.example.org", "ntp.example.org" }));

        }

        #endregion

        #region AFailedRenewalKeepsTheCertificateThereIs()

        [Test]
        public async Task AFailedRenewalKeepsTheCertificateThereIs()
        {

            using var client = NewClient();

            await using (var first = NewManager(client))
                await first.StartAsync();

            var kept = File.ReadAllText(Path.Combine(directory!.FullName, ACMECertificateManager.FullChainFile));

            // Nothing answers on "port 80" any more.
            await using var manager = NewManager(client, Responders: [ new HTTP01ChallengeResponder() ]);

            var failures = new List<String>();
            manager.OnRenewalFailed += failures.Add;

            var before = manager.Certificate!;

            await Assert.ThrowsAsync<ACMEException>(() => manager.RenewAsync());

            Assert.That(manager.Certificate,  Is.SameAs(before));
            Assert.That(manager.LastError,    Does.Contain("time.example.org"));
            Assert.That(failures,             Has.Count.EqualTo(1));
            Assert.That(File.ReadAllText(Path.Combine(directory.FullName, ACMECertificateManager.FullChainFile)), Is.EqualTo(kept));

        }

        #endregion

        #region TheBackgroundLoopRenewsWhenTheWindowMoves()

        [Test]
        public async Task TheBackgroundLoopRenewsWhenTheWindowMoves()
        {

            using var client = NewClient();

            await using var manager = new ACMECertificateManager(
                                          client,
                                          [ "time.example.org" ],
                                          [ http01! ],
                                          Directory:      directory!.FullName,
                                          CheckInterval:  TimeSpan.FromMilliseconds(200),
                                          RetryInterval:  TimeSpan.FromMilliseconds(200)
                                      );

            var renewed = new TaskCompletionSource<ACMECertificate>(TaskCreationOptions.RunContinuationsAsynchronously);

            await manager.StartAsync();
            var first = manager.Certificate!;

            manager.OnRenewed += certificate => renewed.TrySetResult(certificate);

            ca!.DueAtOnce[first.Certificate.Thumbprint] = 0;

            var second = await renewed.Task.WaitAsync(TimeSpan.FromSeconds(20));

            Assert.That(second.Certificate.Thumbprint, Is.Not.EqualTo(first.Certificate.Thumbprint));
            Assert.That(manager.Certificate,           Is.SameAs(second));

        }

        #endregion

        #region TheFilesEndWithANewlineAsCertbotsDo()

        /// <summary>
        /// certbot ends privkey.pem and fullchain.pem with a newline - and
        /// "cat privkey.pem fullchain.pem", a file as HAProxy takes one, relies on it.
        /// </summary>
        [Test]
        public async Task TheFilesEndWithANewlineAsCertbotsDo()
        {

            using var client        = NewClient();
            await using var manager = NewManager(client);

            await manager.RenewAsync();

            Assert.That(File.ReadAllText(manager.PrivateKeyPath!), Does.EndWith("-----END PRIVATE KEY-----\n"));
            Assert.That(File.ReadAllText(manager.FullChainPath!),  Does.EndWith("-----END CERTIFICATE-----\n"));

        }

        #endregion

        #region AWindowOfNoLengthLeavesTheManagersOwnSchedule()

        /// <summary>
        /// RFC 9773, section 4.2: a window that ends when it starts is no window -
        /// then a third of the lifetime decides, as without one.
        /// </summary>
        [Test]
        public async Task AWindowOfNoLengthLeavesTheManagersOwnSchedule()
        {

            using var client        = NewClient();
            await using var manager = NewManager(client);

            var certificate = await manager.RenewAsync();

            ca!.RenewalWindowOfNoLength = true;

            Assert.That(await manager.WhenDueAsync(), Is.EqualTo(certificate.NotAfter - (certificate.NotAfter - certificate.NotBefore) / 3));

        }

        #endregion

        #region TheExplanationURLReachesTheOperator()

        /// <summary>
        /// RFC 9773, section 4.2: the explanationURL of a window is for the
        /// operator - in the log, and in RenewalInfo.
        /// </summary>
        [Test]
        public async Task TheExplanationURLReachesTheOperator()
        {

            const String why = "https://ca.example.org/incidents/2026-12-05";

            ca!.RenewalExplanationURL = why;

            var logger              = new ListLogger();
            using var client        = NewClient();
            await using var manager = NewManager(client, Logger: logger);

            await manager.RenewAsync();
            await manager.WhenDueAsync();

            Assert.That(manager.RenewalInfo?.ExplanationURL?.OriginalString, Is.EqualTo(why));
            Assert.That(logger.Messages,                                     Has.Some.Contains(why));

        }

        #endregion

        #region TheWindowIsAskedForAgainWhenItsRetryAfterSays()

        /// <summary>
        /// RFC 9773, section 4.3.2: the window is asked for again when the
        /// Retry-After of the last answer says - an hour here, not the six
        /// hours of CheckInterval.
        /// </summary>
        [Test]
        public async Task TheWindowIsAskedForAgainWhenItsRetryAfterSays()
        {

            ca!.RenewalRetryAfter = "3600";

            var clock               = new SteppedClock(DateTimeOffset.UtcNow);
            using var client        = NewClient();
            await using var manager = NewManager(client, TimeProvider: clock);

            await manager.StartAsync();

            Assert.That(await clock.NextDelayAsync(() => CourseOf(manager)), Is.EqualTo(TimeSpan.FromHours(1)));

            var asked = ca.RenewalInfoAsked.Count;
            clock.Advance(TimeSpan.FromHours(1));

            Assert.That(await clock.NextDelayAsync(() => CourseOf(manager)), Is.EqualTo(TimeSpan.FromHours(1)));
            Assert.That(ca.RenewalInfoAsked.Count,     Is.EqualTo(asked + 1));

            // Within reasonable limits: a second is a minute, a week a day.
            ca.RenewalRetryAfter = "1";
            clock.Advance(TimeSpan.FromHours(1));
            Assert.That(await clock.NextDelayAsync(() => CourseOf(manager)), Is.EqualTo(TimeSpan.FromMinutes(1)));

            ca.RenewalRetryAfter = "604800";
            clock.Advance(TimeSpan.FromMinutes(1));
            Assert.That(await clock.NextDelayAsync(() => CourseOf(manager)), Is.EqualTo(TimeSpan.FromDays(1)));

        }

        #endregion

        #region TheWindowOfARenewedCertificateIsAskedForAtOnce()

        /// <summary>
        /// RFC 9773, section 4.3: the window of a certificate is asked for right
        /// after its issuance - by the background loop as well, before it waits.
        /// </summary>
        [Test]
        public async Task TheWindowOfARenewedCertificateIsAskedForAtOnce()
        {

            var clock               = new SteppedClock(DateTimeOffset.UtcNow);
            using var client        = NewClient();
            await using var manager = NewManager(client, TimeProvider: clock);

            await manager.StartAsync();
            var first = manager.Certificate!;

            Assert.That(await clock.NextDelayAsync(() => CourseOf(manager)), Is.EqualTo(manager.CheckInterval));

            // The window moved into the past: the loop's next look renews.
            ca!.DueAtOnce[first.Certificate.Thumbprint] = 0;
            clock.Advance(manager.CheckInterval);

            await clock.NextDelayAsync(() => CourseOf(manager));

            var second = manager.Certificate!;

            Assert.That(second.Certificate.Thumbprint, Is.Not.EqualTo(first.Certificate.Thumbprint), "renewed by the loop");
            Assert.That(ca.RenewalInfoAsked,           Does.Contain(ACMEClient.CertificateIdentifier(second.Certificate)), "its window asked for before the loop waits");

        }

        #endregion


        #region (private) CourseOf(Manager)

        /// <summary>
        /// How far the background loop came: whether its question for the window
        /// reached the certificate authority, and what went wrong, if it says so.
        /// </summary>
        private String CourseOf(ACMECertificateManager Manager)
            => $"renewal information asked for {ca!.RenewalInfoAsked.Count} times, " +
               $"its window {(Manager.RenewalInfo is { } info ? $"{info.Start:u} - {info.End:u}, retry after {info.RetryAfter?.ToString() ?? "-"}" : "unknown")}, " +
               $"last error: {Manager.LastError ?? "none"}";

        #endregion

        #region (private) SteppedClock

        /// <summary>
        /// A clock whose time goes on only by <see cref="Advance"/> - and its
        /// timers with it: a Task.Delay on it is over when the clock is moved past
        /// its end. Every delay asked for is handed out by <see cref="NextDelayAsync"/>.
        /// </summary>
        private sealed class SteppedClock(DateTimeOffset Start) : TimeProvider
        {

            private readonly Lock                      gate    = new ();
            private readonly List<SteppedTimer>        timers  = [];
            private readonly Channel<TimeSpan>         delays  = Channel.CreateUnbounded<TimeSpan>();
            private          DateTimeOffset            now     = Start;

            public override DateTimeOffset GetUtcNow()
            {
                lock (gate)
                    return now;
            }

            /// <summary>The next delay a timer was made with - waited for, in real time, for ten seconds at most.</summary>
            /// <param name="Course">How things stand, for the message when there is none.</param>
            public async Task<TimeSpan> NextDelayAsync(Func<String> Course)
            {

                try
                {
                    return await delays.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(10));
                }
                catch (TimeoutException)
                {

                    Int32 waiting;

                    lock (gate)
                        waiting = timers.Count;

                    throw new TimeoutException($"No delay was asked for within ten seconds: {waiting} timers waiting, {Course()}");

                }

            }

            public void Advance(TimeSpan By)
            {

                List<SteppedTimer> due;

                lock (gate)
                {
                    now += By;
                    due  = timers.Where(timer => timer.DueAt <= now).ToList();
                    timers.RemoveAll(due.Contains);
                }

                foreach (var timer in due)
                    timer.Fire();

            }

            public override ITimer CreateTimer(TimerCallback  Callback,
                                               Object?        State,
                                               TimeSpan       DueTime,
                                               TimeSpan       Period)
            {

                var timer = new SteppedTimer(this, Callback, State);

                // Among the timers before its delay is handed out: whoever
                // waits for the delay moves the clock on at once, and the timer
                // is to be there to be fired - not added after the move, due
                // a whole delay after it.
                timer.Change(DueTime, Period);
                delays.Writer.TryWrite(DueTime);

                return timer;

            }

            private sealed class SteppedTimer(SteppedClock Clock, TimerCallback Callback, Object? State) : ITimer
            {

                public DateTimeOffset DueAt { get; private set; }

                public Boolean Change(TimeSpan DueTime, TimeSpan Period)
                {

                    lock (Clock.gate)
                    {

                        Clock.timers.Remove(this);

                        if (DueTime == Timeout.InfiniteTimeSpan)
                            return true;

                        DueAt = Clock.now + DueTime;
                        Clock.timers.Add(this);

                    }

                    return true;

                }

                public void Fire()
                    => ThreadPool.QueueUserWorkItem(_ => Callback(State));

                public void Dispose()
                {
                    lock (Clock.gate)
                        Clock.timers.Remove(this);
                }

                public ValueTask DisposeAsync()
                {
                    Dispose();
                    return ValueTask.CompletedTask;
                }

            }

        }

        #endregion

        #region APreferredChainIsTheOneKept()

        /// <summary>
        /// The manager asks for the chain it is told to prefer, and that is
        /// the one in fullchain.pem and the one presented.
        /// </summary>
        [Test]
        public async Task APreferredChainIsTheOneKept()
        {

            ca!.AlternateChains = 1;

            using var client        = NewClient();
            await using var manager = new ACMECertificateManager(
                                          client,
                                          [ "time.example.org" ],
                                          [ http01! ],
                                          Directory:       directory!.FullName,
                                          PreferredChain:  "Hermod Test ACME Alternate Root 1"
                                      );

            Assert.That(await manager.StartAsync(), Is.True);

            Assert.That(manager.Current!.Intermediates.Single().Issuer,             Is.EqualTo("CN=Hermod Test ACME Alternate Root 1"));
            Assert.That(ACMEClient.TopIssuer(File.ReadAllText(manager.FullChainPath!)), Is.EqualTo("Hermod Test ACME Alternate Root 1"));

        }

        #endregion

        #region (private) ListLogger

        private sealed class ListLogger : ILogger
        {

            public ConcurrentQueue<String> Messages { get; } = new ();

            public IDisposable? BeginScope<TState>(TState State) where TState : notnull
                => null;

            public Boolean IsEnabled(LogLevel LogLevel)
                => true;

            public void Log<TState>(LogLevel LogLevel, EventId EventId, TState State, Exception? Exception, Func<TState, Exception?, String> Formatter)
                => Messages.Enqueue(Formatter(State, Exception));

        }

        #endregion

        #region (private) ManualTimeProvider

        private sealed class ManualTimeProvider(DateTimeOffset Start) : TimeProvider
        {

            public DateTimeOffset Now { get; set; } = Start;

            public override DateTimeOffset GetUtcNow()
                => Now;

        }

        #endregion

    }

}
