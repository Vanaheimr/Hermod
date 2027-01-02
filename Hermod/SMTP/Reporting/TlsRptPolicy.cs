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

using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Globalization;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// The parsed TLS-RPT reporting policy of a domain (RFC 8460 §3).
    /// </summary>
    public sealed record TlsRptPolicy(IReadOnlyList<String> RuaMailto,
                                      IReadOnlyList<String> RuaHttps)
    {
        public Boolean HasDestination => RuaMailto.Count > 0 || RuaHttps.Count > 0;

        /// <summary>
        /// Whether the record could not be looked up: nothing is known of the domain then. RFC 8460
        /// §3 has "If the number of resulting records is not one, senders MUST assume the recipient
        /// domain does not implement TLSRPT" - a lookup that failed has no number of records.
        /// </summary>
        public Boolean LookupFailed { get; init; }

        public static readonly TlsRptPolicy None    = new([], []);

        /// <summary>
        /// The policy of a domain whose record could not be looked up.
        /// </summary>
        public static readonly TlsRptPolicy Unknown = new([], []) { LookupFailed = true };

    }

}
