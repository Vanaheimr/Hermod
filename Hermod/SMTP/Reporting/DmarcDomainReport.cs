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

using System.Text.Json;
using System.Text.Json.Serialization;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// A per-domain aggregate report ready for XML serialization + delivery.
    /// </summary>
    public sealed record DmarcDomainReport(
        String            PolicyDomain,
        String            Rua,
        String            RequestedPolicy,
        String?           SubdomainPolicy,
        Int32             Percent,        // pct=, historic: RFC 9990 reports it no more
        String            Adkim,          // r|s
        String            Aspf,           // r|s
        DateTimeOffset    WindowBegin,
        DateTimeOffset    WindowEnd,
        IReadOnlyList<DmarcReportRow> Rows,
        String            FailureOptions     = "0",    // fo= as published; "0" by default, and without ruf= (RFC 9989 §4.7)
        String?           NonExistentPolicy  = null,   // np=
        Boolean           TestMode           = false   // t=y
    );

}
