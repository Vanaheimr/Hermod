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

namespace org.GraphDefined.Vanaheimr.Hermod.Tests
{

    /// <summary>
    /// Takes the test thread's SynchronizationContext away until disposed, so that
    /// what completes a task on this thread runs the task's continuations right here.
    /// </summary>
    /// <remarks>
    /// The TPL never runs a continuation inline on a thread with a SynchronizationContext
    /// of its own, and NUnit gives its test threads one. An in-process pump that completes
    /// a handler's read would otherwise hand the handler to the thread pool and pump on
    /// without it: on a loaded machine the pool runs it only after the pump has used up
    /// all its rounds, in some 260 ms. Without the context the handler runs in the pump,
    /// as it does on a server's own pump thread, which has none.
    /// </remarks>
    internal readonly struct NoSynchronizationContext : IDisposable
    {

        private readonly SynchronizationContext? previous;

        private NoSynchronizationContext(SynchronizationContext? Previous)
        {
            previous = Previous;
        }

        /// <summary>
        /// Take the context away until the result is disposed.
        /// </summary>
        public static NoSynchronizationContext Enter()
        {
            var previous = SynchronizationContext.Current;
            SynchronizationContext.SetSynchronizationContext(null);
            return new NoSynchronizationContext(previous);
        }

        /// <summary>
        /// Give the context back.
        /// </summary>
        public void Dispose()
            => SynchronizationContext.SetSynchronizationContext(previous);

    }

}
