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

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// A connection that carries DNS Stateful Operations has to be forcibly
    /// aborted (RFC 8490 §5.3): the peer sent what a compliant peer never sends
    /// (§5.3.1), or stayed silent for longer than its session allows (§6.4.1,
    /// §6.5.1), or did not close after a Retry Delay (§6.6.1).
    /// </summary>
    /// <remarks>
    /// To "forcibly abort" is "sending a TCP RST or the equivalent" (§5.3): the
    /// TCP and TLS listeners of <see cref="DNSServer"/> reset the connection, a
    /// DNS-over-SSH channel ends with exit status 1, as after any other
    /// protocol error.
    /// </remarks>
    public sealed class DSOSessionAbortedException : IOException
    {

        /// <summary>
        /// Create a new exception saying why the connection is aborted.
        /// </summary>
        /// <param name="Message">Why the connection is aborted.</param>
        public DSOSessionAbortedException(String Message)
            : base(Message)
        { }

    }

}
