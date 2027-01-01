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
    /// How long a test waits for what is certain to come.
    /// </summary>
    /// <remarks>
    /// Other test runs may share the machine, and then a QUIC handshake over the loopback has taken
    /// more than ten seconds, and an answer over TCP more than three. Nobody waits this long: what
    /// is waited for ends the wait. A test that expects nothing to come waits its time out, and has
    /// a short one of its own.
    /// </remarks>
    internal static class TestPatience
    {

        /// <summary>
        /// For the answer of a server on this machine: a handshake, a response, an event.
        /// </summary>
        public static readonly TimeSpan ForAnAnswer  = TimeSpan.FromSeconds(60);

        /// <summary>
        /// For a whole test with several such waits, in milliseconds, for [CancelAfter].
        /// </summary>
        public const Int32              ForATest     = 180000;

    }

}
