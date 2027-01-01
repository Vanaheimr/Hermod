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

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    public sealed record DnsVerificationResult(
        SPFResult   Spf,
        String?     SpfRecord,
        DkimResult  Dkim,
        String?     DkimDetails,
        DmarcResult Dmarc,
        String?     DmarcPolicy,
        String[]    MxRecords,
        String?           DkimDomain = null,   // the d= tag of the evaluated DKIM signature - the author's, where one of theirs holds
        DmarcEvaluation?  DmarcDetail = null,  // full DMARC outcome for policy + reporting (RFC 7489 §7)
        ArcResult         Arc = ArcResult.None,// Authenticated Received Chain status (RFC 8617)
        Boolean           DkimAligned = false, // a DKIM signature of the From: domain holds - aligned as its DMARC record asks, relaxed without one
        IReadOnlyList<String>? Blocklists = null, // the DNS blocklists (RFC 5782) that name the client's address, without a customer's key in their names (SMTPServerConfig.DnsBlocklists)
        SPFResult         HeloSpf = SPFResult.None, // the HELO identity's own SPF result, checked beside a reverse-path's (RFC 7208 §2.3)
        String?           HeloSpfDomain = null,     // the HELO identity so checked - null where it was not: a null reverse-path, whose Spf is the HELO's already, or a HELO that is no multi-label domain name
        IReadOnlyList<DkimSignatureOutcome>? DkimSignatures = null // every DKIM signature tried that names its domain, each with a result of its own (RFC 8601 §2.7.1, RFC 6008)
    );

}
