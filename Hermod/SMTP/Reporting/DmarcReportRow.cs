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
    /// One aggregated &lt;record&gt; row of a DMARC aggregate report.
    /// </summary>
    public sealed record DmarcReportRow(
        String   SourceIp,
        Int64    Count,
        String   Disposition,   // none|pass|quarantine|reject
        String   DkimAligned,   // pass|fail  (policy_evaluated/dkim)
        String   SpfAligned,    // pass|fail  (policy_evaluated/spf)
        String   HeaderFrom,
        String?  DkimAuthDomain,
        String   DkimAuthResult,
        String?  SpfAuthDomain,
        String   SpfAuthResult,
        String   EnvelopeFrom   = "",       // RFC5321.MailFrom domain; empty for a null reverse-path
        String   SpfAuthScope   = "mfrom",  // "The only valid value" (RFC 9990 §3.1.1.13)
        IReadOnlyList<DmarcDkimAuthResult>?  DkimAuthResults  = null,   // every DKIM signature evaluated; null: only DkimAuthDomain and DkimAuthResult are known
        String?  PolicyOverride = null      // why the disposition is not the policy requested: policy_test_mode|local_policy|...  (policy_evaluated/reason/type)
    );

    /// <summary>
    /// One dkim element of a record's auth_results (RFC 7489 Appendix C, DKIMAuthResultType):
    /// the d= of a signature evaluated, its s= if known, and its result.
    /// </summary>
    public sealed record DmarcDkimAuthResult(
        String   Domain,
        String?  Selector,
        String   Result         // none|pass|fail|policy|neutral|temperror|permerror
    );

}
