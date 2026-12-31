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
    /// One policy block of a TLS-RPT report (RFC 8460 §4.2/§4.4).
    /// </summary>
    /// <param name="MxHosts">The "mx-host" of RFC 8460 §4.4: the mx patterns of the MTA-STS policy applied, empty when unknown or none;
    /// for the other policy types the MX hosts the sessions were with.</param>
    /// <param name="PolicyString">The policy applied, as RFC 8460 §4.5 encodes it; empty when unknown or none.</param>
    public sealed record TlsRptPolicyReport(String                          PolicyType,   // sts|tlsa|no-policy-found
                                            IReadOnlyList<String>           MxHosts,
                                            Int64                           SuccessCount,
                                            IReadOnlyList<TlsRptFailureRow> Failures,
                                            IReadOnlyList<String>?          PolicyString   = null);

}
