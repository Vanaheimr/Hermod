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

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.Channels
{

    /// <summary>
    /// A clock that stands still until it is told to move, and its timers with it (one-shot ones, as
    /// Task.Delay makes them). Its time of day can be set by itself, as a machine's can, which leaves
    /// its timestamps and its timers alone.
    /// </summary>
    internal sealed class ManualChannelClock : TimeProvider
    {

        private readonly Lock         sync     = new ();
        private readonly List<Timer>  waiting  = [];
        private          TimeSpan     elapsed;
        private          TimeSpan     set;

        private static readonly DateTimeOffset Start = new (2026, 7, 23, 12, 0, 0, TimeSpan.Zero);

        /// <summary>
        /// The number of timers that wait for their time.
        /// </summary>
        public Int32 Waiting
        {
            get
            {
                lock (sync)
                    return waiting.Count;
            }
        }

        public override Int64 TimestampFrequency
            => TimeSpan.TicksPerSecond;

        public override Int64 GetTimestamp()
        {
            lock (sync)
                return elapsed.Ticks;
        }

        public override DateTimeOffset GetUtcNow()
        {
            lock (sync)
                return Start + elapsed + set;
        }

        /// <summary>
        /// Set the time of day forward, or back.
        /// </summary>
        public void SetTimeOfDay(TimeSpan By)
        {
            lock (sync)
                set += By;
        }

        /// <summary>
        /// Let time pass, and every timer fire that is due then.
        /// </summary>
        public void Advance(TimeSpan By)
        {

            Timer[] due;

            lock (sync)
            {
                elapsed += By;
                due      = [.. waiting.Where(timer => timer.DueAt <= elapsed).OrderBy(timer => timer.DueAt)];
                waiting.RemoveAll(due.Contains);
            }

            foreach (var timer in due)
                timer.Fire();

        }

        public override ITimer CreateTimer(TimerCallback Callback, Object? State, TimeSpan DueTime, TimeSpan Period)
        {

            var timer = new Timer(this, Callback, State);
            timer.Change(DueTime, Period);

            return timer;

        }

        private sealed class Timer(ManualChannelClock Clock, TimerCallback Callback, Object? State) : ITimer
        {

            public TimeSpan DueAt { get; private set; }

            public void Fire()
                => Callback(State);

            public Boolean Change(TimeSpan DueTime, TimeSpan Period)
            {

                if (Period != Timeout.InfiniteTimeSpan)
                    throw new NotSupportedException("One-shot timers only.");

                lock (Clock.sync)
                {

                    Clock.waiting.Remove(this);

                    if (DueTime != Timeout.InfiniteTimeSpan)
                    {
                        DueAt = Clock.elapsed + DueTime;
                        Clock.waiting.Add(this);
                    }

                }

                return true;

            }

            public void Dispose()
            {
                lock (Clock.sync)
                    Clock.waiting.Remove(this);
            }

            public ValueTask DisposeAsync()
            {
                Dispose();
                return ValueTask.CompletedTask;
            }

        }

    }

}
