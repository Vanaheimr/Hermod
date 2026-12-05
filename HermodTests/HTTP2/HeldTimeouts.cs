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

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP2
{

    /// <summary>
    /// A clock that holds every timer of one of the given lengths until the
    /// test fires it, and leaves the rest to the system's clock.
    /// </summary>
    internal sealed class HeldTimeouts(params TimeSpan[] Held) : TimeProvider
    {

        private readonly Lock             sync    = new();
        private readonly List<HeldTimer>  timers  = [];
        private          TaskCompletionSource changed = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>
        /// The number of timers held so far: the timers a step sets are
        /// those held after its mark.
        /// </summary>
        public Int32 Mark
        {
            get
            {
                lock (sync)
                    return timers.Count;
            }
        }

        public override ITimer CreateTimer(TimerCallback  Callback,
                                           Object?        State,
                                           TimeSpan       DueTime,
                                           TimeSpan       Period)
        {

            if (!Held.Contains(DueTime))
                return TimeProvider.System.CreateTimer(Callback, State, DueTime, Period);

            var timer = new HeldTimer(Callback, State, DueTime);

            lock (sync)
                timers.Add(timer);

            Changed();

            return timer;

        }

        /// <summary>
        /// Fire the timers of the given length held since the mark and not
        /// yet disposed of, once there is one; false if there is none within
        /// the timeout.
        /// </summary>
        public async Task<Boolean> FireAsync(TimeSpan DueTime, Int32 Since, TimeSpan Timeout)
        {

            using var timeout = new CancellationTokenSource(Timeout);

            while (true)
            {

                List<HeldTimer> due;
                Task            next;

                lock (sync)
                {
                    due  = [.. timers.Skip(Since).Where(timer => timer.DueTime == DueTime)];
                    next = changed.Task;
                }

                var fired = false;

                foreach (var timer in due)
                    fired |= timer.Fire();

                if (fired)
                    return true;

                try
                {
                    await next.WaitAsync(timeout.Token);
                }
                catch (OperationCanceledException)
                {
                    return false;
                }

            }

        }

        private void Changed()
        {

            TaskCompletionSource previous;

            lock (sync)
            {
                previous = changed;
                changed  = new(TaskCreationOptions.RunContinuationsAsynchronously);
            }

            previous.TrySetResult();

        }

        private sealed class HeldTimer(TimerCallback  Callback,
                                       Object?        State,
                                       TimeSpan       DueTime) : ITimer
        {

            private Int32 done;

            public TimeSpan DueTime { get; } = DueTime;

            /// <summary>
            /// Run the callback on the thread pool, as a timer would, unless
            /// the timer was disposed of or has fired already.
            /// </summary>
            public Boolean Fire()
            {

                if (Interlocked.Exchange(ref done, 1) != 0)
                    return false;

                ThreadPool.UnsafeQueueUserWorkItem(_ => Callback(State), null);
                return true;

            }

            public Boolean Change(TimeSpan DueTime, TimeSpan Period)
                => Volatile.Read(ref done) == 0;

            public void Dispose()
                => Volatile.Write(ref done, 1);

            public ValueTask DisposeAsync()
            {
                Dispose();
                return ValueTask.CompletedTask;
            }

        }

    }

}
