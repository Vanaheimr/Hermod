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

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// The full outcome of a DMARC evaluation for one inbound message — everything needed
    /// both to enforce policy and to populate an aggregate/forensic report (RFC 7489 §7).
    /// Produced by <c>DNSVerifier.VerifyDmarcAsync</c> when a DMARC record was found.
    /// </summary>
    public sealed record DmarcEvaluation(

        String            HeaderFromDomain,   // RFC5322.From domain
        String            PolicyDomain,       // domain the DMARC record was published at (From or org)

        // Published policy (for <policy_published>)
        String            RequestedPolicy,    // p=
        String?           SubdomainPolicy,    // sp=
        String            EffectivePolicy,    // the policy that actually applies to this message
        Int32             Percent,            // pct=
        Boolean           StrictSpf,          // aspf=s
        Boolean           StrictDkim,         // adkim=s
        String?           Rua,                // aggregate report URIs
        String?           Ruf,                // forensic report URIs
        String?           FailureOptions,     // fo=

        // Authentication + alignment (for <auth_results> and <policy_evaluated>)
        SPFResult         SpfResult,
        String?           SpfDomain,          // MAIL FROM domain SPF authenticated
        Boolean           SpfAligned,
        DkimResult        DkimResult,
        String?           DkimDomain,         // d= of the passing signature
        Boolean           DkimAligned,

        // Result + applied disposition
        DmarcResult       Result,             // Pass / Fail
        DmarcDisposition  Disposition,

        // The envelope (for <identifiers> and the SPF <scope>, RFC 7489 Appendix C)
        String?           EnvelopeFromDomain  = null,    // RFC5321.MailFrom domain; "" for a null reverse-path
        Boolean           SpfOnHelo           = false,   // SPF checked the HELO identity (RFC 7208 §2.4): scope "helo", not "mfrom"

        // What a failure report names (RFC 7489 §7.3.1: SPF-DNS; DKIM-Domain, DKIM-Identity, DKIM-Selector)
        String?           SpfRecord           = null,    // the SPF record evaluated for SpfDomain, if there was one
        IReadOnlyList<DkimSignatureOutcome>?  DkimSignatures  = null,  // every DKIM signature tried; none: not signed, or not known
        IReadOnlyList<SpfRecordUsed>?         SpfRecordsLedTo = null,  // the SPF records SpfRecord led to through include: and redirect=,
                                                                       // each used to obtain the result as well (RFC 6591 §3.2.6)

        // The receiver did something else with the message than the policy asks: Disposition says what
        // (RFC 7489 Appendix C, PolicyOverrideType: "local_policy")
        Boolean           ExemptedByLocalPolicy = false

    )
    {

        /// <summary>
        /// True when the message failed DMARC (neither SPF nor DKIM aligned).
        /// </summary>
        public Boolean Failed => Result == DmarcResult.Fail;

        /// <summary>
        /// The policy the Domain Owner requests for this message before the pct= tag samples
        /// it: sp= for a subdomain whose organizational domain's record was used, else p=
        /// (RFC 7489 §6.3, §6.6.3).
        /// </summary>
        public String PolicyRequestedForMessage

            => SubdomainPolicy is not null && !HeaderFromDomain.Equals(PolicyDomain, StringComparison.OrdinalIgnoreCase)
                   ? SubdomainPolicy
                   : RequestedPolicy;

        /// <summary>
        /// The pct= tag exempted this failing message from the policy requested, and a weaker
        /// one applied: under "reject" the message is treated as though "quarantine" applied
        /// (RFC 7489 §6.6.4), under "quarantine" it is classified as any other message. The
        /// aggregate report says so by the reason "sampled_out" (Appendix C, PolicyOverrideType).
        /// </summary>
        public Boolean SampledOut

            => Failed && Percent < 100 &&
               !EffectivePolicy.Equals(PolicyRequestedForMessage, StringComparison.OrdinalIgnoreCase);

    }

}
