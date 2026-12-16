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

using org.GraphDefined.Vanaheimr.Hermod.Argus;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.Argus
{

    [TestFixture]
    public class ArgusMeasurementTests
    {

        private static Measurement MakeMeasurement(DateTimeOffset  Timestamp,
                                                   Int32           TotalMs,
                                                   Boolean         Success    = true,
                                                   Int32           StatusCode = 200,
                                                   String?         Error      = null)
            => new(
                   Timestamp:      Timestamp,
                   DNS_Delay:      TimeSpan.FromMilliseconds(2),
                   TCP_Delay:      TimeSpan.FromMilliseconds(5),
                   TLS_Delay:      TimeSpan.FromMilliseconds(10),
                   TTFB_Delay:     TimeSpan.FromMilliseconds(Math.Max(0, TotalMs - 20)),
                   Download_Delay: TimeSpan.FromMilliseconds(3),
                   TotalTime:      TimeSpan.FromMilliseconds(TotalMs),
                   StatusCode:     StatusCode,
                   Success:        Success,
                   Error:          Error
               );

        #region MeasurementAggregator_ReturnsCopyWhenWithinLimit()

        [Test]
        public void MeasurementAggregator_ReturnsCopyWhenWithinLimit()
        {

            var t0    = DateTimeOffset.UtcNow;
            var items = new List<Measurement> {
                MakeMeasurement(t0,                       50),
                MakeMeasurement(t0.AddSeconds(10),        60),
                MakeMeasurement(t0.AddSeconds(20),        70)
            };

            var aggregated = MeasurementAggregator.Aggregate(items, maxPoints: 10);

            Assert.That(aggregated, Has.Count.EqualTo(3));
            Assert.That(aggregated[0].TotalTime, Is.EqualTo(TimeSpan.FromMilliseconds(50)));
            Assert.That(aggregated[2].TotalTime, Is.EqualTo(TimeSpan.FromMilliseconds(70)));

        }

        #endregion

        #region MeasurementAggregator_DownsamplesAndKeepsWorstTotalTimePerBucket()

        [Test]
        public void MeasurementAggregator_DownsamplesAndKeepsWorstTotalTimePerBucket()
        {

            var t0    = DateTimeOffset.UtcNow;
            var items = new List<Measurement> {
                // Bucket 1 (worst = 400ms)
                MakeMeasurement(t0.AddSeconds(0),  40),
                MakeMeasurement(t0.AddSeconds(10), 400, Success: false, StatusCode: 503, Error: "Timeout"),
                // Bucket 2 (worst = 250ms)
                MakeMeasurement(t0.AddSeconds(20), 250),
                MakeMeasurement(t0.AddSeconds(30), 60),
                // Bucket 3 (worst = 120ms)
                MakeMeasurement(t0.AddSeconds(40), 80),
                MakeMeasurement(t0.AddSeconds(50), 120)
            };

            var aggregated = MeasurementAggregator.Aggregate(items, maxPoints: 3);

            Assert.That(aggregated, Has.Count.EqualTo(3));
            Assert.Multiple(() => {
                Assert.That(aggregated[0].TotalTime,  Is.EqualTo(TimeSpan.FromMilliseconds(400)));
                Assert.That(aggregated[0].StatusCode, Is.EqualTo(503));
                Assert.That(aggregated[0].Timestamp,  Is.EqualTo(t0.AddSeconds(5)));

                Assert.That(aggregated[1].TotalTime,  Is.EqualTo(TimeSpan.FromMilliseconds(250)));
                Assert.That(aggregated[1].Timestamp,  Is.EqualTo(t0.AddSeconds(25)));

                Assert.That(aggregated[2].TotalTime,  Is.EqualTo(TimeSpan.FromMilliseconds(120)));
                Assert.That(aggregated[2].Timestamp,  Is.EqualTo(t0.AddSeconds(45)));
            });

        }

        #endregion

        #region MeasurementStore_AddGetRangeAndReloadHistorySkipsCorruptLines()

        [Test]
        public async Task MeasurementStore_AddGetRangeAndReloadHistorySkipsCorruptLines()
        {

            var tempDir = Path.Combine(Path.GetTempPath(), $"hermod-argus-test-{Guid.NewGuid():N}");

            try
            {

                // At noon, so that all three fall on the same day whenever the test runs.
                var now   = new DateTimeOffset(2026, 12, 16, 12, 0, 0, TimeSpan.Zero);
                var clock = new FixedClock(now);
                var m1    = MakeMeasurement(now.AddMinutes(-10), 45);
                var m2    = MakeMeasurement(now.AddMinutes(-5),  120, Success: false, StatusCode: 500, Error: "Internal error");
                var m3    = MakeMeasurement(now.AddMinutes(-1),  30);

                var store = new MeasurementStore(tempDir, clock);
                await store.AddAsync(m1);
                await store.AddAsync(m2);
                await store.AddAsync(m3);

                var middle = store.GetRange(now.AddMinutes(-6), now.AddMinutes(-4));
                Assert.That(middle, Has.Count.EqualTo(1));
                Assert.That(middle[0].StatusCode, Is.EqualTo(500));

                // Inject a corrupted JSON line into today's log file to verify LoadHistoryAsync skips it safely.
                var logFile = Path.Combine(tempDir, $"Argus-{now.UtcDateTime:yyyy-MM-dd}.jsonl");
                Assert.That(File.Exists(logFile), Is.True);
                await File.AppendAllTextAsync(logFile, "{ not valid json" + Environment.NewLine);

                var reloaded = new MeasurementStore(tempDir, clock);
                await reloaded.LoadHistoryAsync(TimeSpan.FromHours(1));

                var all = reloaded.GetRange(now.AddHours(-1), now.AddMinutes(1));
                Assert.That(all, Has.Count.EqualTo(3));
                Assert.That(all.Select(m => m.StatusCode), Is.EqualTo(new[] { 200, 500, 200 }));

            }
            finally
            {
                if (Directory.Exists(tempDir))
                    Directory.Delete(tempDir, recursive: true);
            }

        }

        #endregion

        #region MeasurementStore_AnHourJustAfterMidnight_IsLoadedFromYesterdaysFileToo()

        [Test]
        public async Task MeasurementStore_AnHourJustAfterMidnight_IsLoadedFromYesterdaysFileToo()
        {

            var tempDir = Path.Combine(Path.GetTempPath(), $"hermod-argus-test-{Guid.NewGuid():N}");

            try
            {

                var now     = new DateTimeOffset(2026, 12, 16, 0, 3, 0, TimeSpan.Zero);
                var clock   = new FixedClock(now);
                var store   = new MeasurementStore(tempDir, clock);

                await store.AddAsync(MakeMeasurement(now.AddMinutes(-93), 10));   // 22:30, before the hour
                await store.AddAsync(MakeMeasurement(now.AddMinutes(-10), 20));   // 23:53
                await store.AddAsync(MakeMeasurement(now.AddMinutes( -5), 30));   // 23:58
                await store.AddAsync(MakeMeasurement(now.AddMinutes( -1), 40));   // 00:02

                Assert.That(File.Exists(Path.Combine(tempDir, "Argus-2026-12-15.jsonl")), Is.True);
                Assert.That(File.Exists(Path.Combine(tempDir, "Argus-2026-12-16.jsonl")), Is.True);

                var reloaded = new MeasurementStore(tempDir, clock);
                await reloaded.LoadHistoryAsync(TimeSpan.FromHours(1));

                var all = reloaded.GetRange(DateTimeOffset.MinValue, DateTimeOffset.MaxValue);
                Assert.That(all.Select(m => (Int32) m.TotalTime.TotalMilliseconds), Is.EqualTo(new[] { 20, 30, 40 }));

            }
            finally
            {
                if (Directory.Exists(tempDir))
                    Directory.Delete(tempDir, recursive: true);
            }

        }

        #endregion

        #region MeasurementStore_AWindowOfTwoDays_ReadsTheFourDaysItTouches()

        [Test]
        public async Task MeasurementStore_AWindowOfTwoDays_ReadsTheFourDaysItTouches()
        {

            var tempDir = Path.Combine(Path.GetTempPath(), $"hermod-argus-test-{Guid.NewGuid():N}");

            try
            {

                // 49 hours back from 00:03 is 23:03 three days before.
                var now     = new DateTimeOffset(2026, 12, 16, 0, 3, 0, TimeSpan.Zero);
                var clock   = new FixedClock(now);
                var store   = new MeasurementStore(tempDir, clock);

                await store.AddAsync(MakeMeasurement(new DateTimeOffset(2026, 12, 13, 22,  0, 0, TimeSpan.Zero), 10));
                await store.AddAsync(MakeMeasurement(new DateTimeOffset(2026, 12, 13, 23, 30, 0, TimeSpan.Zero), 20));
                await store.AddAsync(MakeMeasurement(new DateTimeOffset(2026, 12, 14, 12,  0, 0, TimeSpan.Zero), 30));
                await store.AddAsync(MakeMeasurement(new DateTimeOffset(2026, 12, 15, 12,  0, 0, TimeSpan.Zero), 40));
                await store.AddAsync(MakeMeasurement(new DateTimeOffset(2026, 12, 16,  0,  1, 0, TimeSpan.Zero), 50));

                var reloaded = new MeasurementStore(tempDir, clock);
                await reloaded.LoadHistoryAsync(TimeSpan.FromHours(49));

                var all = reloaded.GetRange(DateTimeOffset.MinValue, DateTimeOffset.MaxValue);
                Assert.That(all.Select(m => (Int32) m.TotalTime.TotalMilliseconds), Is.EqualTo(new[] { 20, 30, 40, 50 }));

            }
            finally
            {
                if (Directory.Exists(tempDir))
                    Directory.Delete(tempDir, recursive: true);
            }

        }

        #endregion


        private sealed class FixedClock(DateTimeOffset Now) : TimeProvider
        {
            public override DateTimeOffset GetUtcNow() => Now;
        }

    }

}
