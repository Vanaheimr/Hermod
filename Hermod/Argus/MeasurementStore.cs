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

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Argus
{

    public class MeasurementStore
    {

        private readonly ConcurrentQueue<Measurement>  measurements   = new();
        private readonly String                        logDirectory;
        private readonly SemaphoreSlim                 writeLock      = new(1, 1);

        /// <summary>
        /// The clock.
        /// </summary>
        public TimeProvider TimeProvider { get; }

        /// <summary>
        /// Create a new measurement store.
        /// </summary>
        /// <param name="logDir">The directory of the daily log files.</param>
        /// <param name="TimeProvider">The clock, the system's if none is given.</param>
        public MeasurementStore(String         logDir,
                                TimeProvider?  TimeProvider   = null)
        {
            this.logDirectory  = logDir;
            this.TimeProvider  = TimeProvider ?? TimeProvider.System;
            Directory.CreateDirectory(logDir);
        }

        public async Task AddAsync(Measurement m)
        {

            measurements.Enqueue(m);

            var cutoff = TimeProvider.GetUtcNow().AddHours(-169);

            while (measurements.TryPeek(out var oldest) && oldest.Timestamp < cutoff)
                measurements.TryDequeue(out _);

            await AppendToFileAsync(m);

        }

        public IReadOnlyList<Measurement> GetRange(DateTimeOffset  from,
                                                   DateTimeOffset  to)

             => [.. measurements.Where(m => m.Timestamp >= from && m.Timestamp <= to)];

        /// <summary>
        /// Load the measurements of the given window up to now from the
        /// daily log files: every day the window touches, the day its
        /// start falls on included, even when the window is shorter than
        /// a day and began before midnight.
        /// </summary>
        /// <param name="window">How far back to load.</param>
        public async Task LoadHistoryAsync(TimeSpan window)
        {

            var now      = TimeProvider.GetUtcNow();
            var cutoff   = now - window;

            var count    = 0;
            var skipped  = 0;
            for (var day = cutoff.UtcDateTime.Date; day <= now.UtcDateTime.Date; day = day.AddDays(1))
            {

                var file = Path.Combine(logDirectory, $"Argus-{day:yyyy-MM-dd}.jsonl");
                if (!File.Exists(file))
                    continue;

                await foreach (var line in File.ReadLinesAsync(file))
                {
                    if (String.IsNullOrWhiteSpace(line)) continue;
                    try
                    {
                        var m = JsonSerializer.Deserialize<Measurement>(line, JSONSerializerOptions.Default);
                        if (m != null && m.Timestamp >= cutoff)
                        {
                            measurements.Enqueue(m);
                            count++;
                        }
                    }
                    catch
                    {
                        skipped++;
                    }
                }

            }

            if (count > 0)
                Debug.WriteLine($"  Loaded:    {count} measurements from log files");

            if (skipped > 0)
                Debug.WriteLine($"  Skipped: {skipped} defective log lines");

        }

        private async Task AppendToFileAsync(Measurement Measurement)
        {

            await writeLock.WaitAsync();

            try
            {

                await File.AppendAllTextAsync(
                          Path.Combine(
                              logDirectory,
                              $"Argus-{Measurement.Timestamp.UtcDateTime:yyyy-MM-dd}.jsonl"
                          ),
                          JsonSerializer.Serialize(
                              Measurement,
                              JSONSerializerOptions.Default
                          ) + "\n"
                      );

            }
            finally
            {
                writeLock.Release();
            }

        }

    }

}
