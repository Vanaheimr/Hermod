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

using System.Diagnostics;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests
{

    /// <summary>
    /// Deterministic, bounded async synchronization helpers for tests — replaces
    /// unbounded <c>while (...) Thread.Sleep(10)</c> loops so failing tests fail
    /// promptly with a clear diagnostic instead of hanging the test runner.
    /// </summary>
    internal static class AsyncTestSync
    {

        /// <summary>
        /// Default maximum wait duration when a caller does not specify one.
        /// </summary>
        public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(5);

        /// <summary>
        /// Asynchronously waits until <paramref name="Condition"/> returns <c>true</c>,
        /// or fails the test via <see cref="Assert.Fail(string?)"/> once <paramref name="Timeout"/> elapses.
        /// </summary>
        public static async Task WaitUntilAsync(Func<Boolean>  Condition,
                                                TimeSpan?      Timeout          = null,
                                                String?        FailureMessage   = null)
        {

            if (Condition())
                return;

            var limit     = Timeout ?? DefaultTimeout;
            var stopwatch = Stopwatch.StartNew();

            // Give already-scheduled continuations a chance to run before sleeping.
            for (var i = 0; i < 4; i++)
            {
                await Task.Yield();
                if (Condition())
                    return;
            }

            while (stopwatch.Elapsed < limit)
            {
                await Task.Delay(5).ConfigureAwait(false);
                if (Condition())
                    return;
            }

            if (Condition())
                return;

            Assert.Fail(
                FailureMessage is not null
                    ? $"{FailureMessage} (timed out after {stopwatch.ElapsedMilliseconds} ms)"
                    : $"Condition was not satisfied within {stopwatch.ElapsedMilliseconds} ms."
            );

        }

        /// <summary>
        /// Creates a <see cref="TaskCompletionSource{TResult}"/> configured with
        /// <see cref="TaskCreationOptions.RunContinuationsAsynchronously"/> so signalling
        /// never hijacks a server/IO thread.
        /// </summary>
        public static TaskCompletionSource<T> CreateSignal<T>()
            => new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>
        /// Awaits <paramref name="Signal"/> with a bounded timeout, failing the test
        /// cleanly if it does not complete in time.
        /// </summary>
        public static async Task<T> WaitAsync<T>(TaskCompletionSource<T>  Signal,
                                                 TimeSpan?                Timeout          = null,
                                                 String?                  FailureMessage   = null)
        {

            var limit = Timeout ?? DefaultTimeout;

            try
            {
                return await Signal.Task.WaitAsync(limit).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                Assert.Fail(
                    FailureMessage is not null
                        ? $"{FailureMessage} (timed out after {(Int64) limit.TotalMilliseconds} ms)"
                        : $"Signal was not triggered within {(Int64) limit.TotalMilliseconds} ms."
                );
                throw; // unreachable
            }

        }

    }

}
