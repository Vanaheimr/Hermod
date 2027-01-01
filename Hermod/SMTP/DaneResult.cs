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

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// The outcome of a DANE TLSA lookup for one MX host.
    /// </summary>
    /// <param name="Status">The usability of the lookup.</param>
    /// <param name="Records">The TLSA records returned (only trustworthy when <see cref="Status"/> is <see cref="DaneStatus.Secure"/>).</param>
    /// <param name="Detail">An optional human-readable explanation.</param>
    public sealed record DaneResult(DaneStatus            Status,
                                    IReadOnlyList<TLSA>   Records,
                                    String?               Detail   = null)
    {

        /// <summary>
        /// DANE applies and the certificate must be matched against the usable <see cref="Records"/>:
        /// a "secure" TLSA RRset with at least one usable record (RFC 7672 §2.2).
        /// </summary>
        public Boolean  IsUsable
            => Status == DaneStatus.Secure && Records.Any(IsUsableRecord);

        /// <summary>
        /// The server has committed to TLS: a "secure" TLSA RRset, usable or not. RFC 7672 §2.2: with only
        /// unusable records "Any connection to the MTA MUST be made via TLS, but authentication is not
        /// required"; §2.2.3: "The SMTP client MUST NOT deliver mail via the corresponding host unless a
        /// TLS session is negotiated via STARTTLS."
        /// </summary>
        public Boolean  RequiresTls
            => Status == DaneStatus.Secure && Records.Count > 0;

        /// <summary>
        /// Whether DANE applies cannot be known, or the records cannot be trusted: delivery via this
        /// server must be deferred (RFC 7672 §2.1.2).
        /// </summary>
        public Boolean  MustDefer
            => Status is DaneStatus.Bogus or DaneStatus.LookupFailed;

        /// <summary>
        /// The TLSA base domain (RFC 7672 §2.2.2): the name whose TLSA records <see cref="Records"/> are -
        /// the host, or the CNAME-expanded name of a host that is an alias. It is what the client sends
        /// in SNI (§8.1) and the primary reference identifier of a DANE-TA(2) name check (§3.2.2).
        /// </summary>
        public String?  BaseDomain    { get; init; }

        /// <summary>
        /// A record SMTP can use (RFC 7672 §3.1): DANE-TA(2) or DANE-EE(3), a full certificate or a
        /// SubjectPublicKeyInfo, as they are or as SHA-256 or SHA-512. PKIX-TA(0) and PKIX-EE(1) are
        /// not used for SMTP (§3.1.3). Nor is a record whose association data cannot be what it says
        /// it is - RFC 6698 §4.1: "If the comparison data for a certificate is malformed, the
        /// certificate association MUST be considered unusable".
        /// </summary>
        public static Boolean IsUsableRecord(TLSA Record)
            => (TLSA_CertificateUsage) Record.CertificateUsage is TLSA_CertificateUsage.DANE_TA or TLSA_CertificateUsage.DANE_EE &&
               (TLSA_Selector)         Record.Selector         is TLSA_Selector.FullCertificate or TLSA_Selector.SubjectPublicKeyInfo &&
               (TLSA_MatchingType)     Record.MatchingType switch {
                                           TLSA_MatchingType.Full    => IsCertificateOrKey(Record),
                                           TLSA_MatchingType.SHA256  => Record.CertificateAssociationData.Length == SHA256.HashSizeInBytes,
                                           TLSA_MatchingType.SHA512  => Record.CertificateAssociationData.Length == SHA512.HashSizeInBytes,
                                           _                         => false
                                       };

        // The data of a full record: a certificate, or a SubjectPublicKeyInfo.
        private static Boolean IsCertificateOrKey(TLSA Record)
        {
            try
            {

                if ((TLSA_Selector) Record.Selector == TLSA_Selector.FullCertificate)
                {
                    using var certificate = X509CertificateLoader.LoadCertificate(Record.CertificateAssociationData);
                    return true;
                }

                PublicKey.CreateFromSubjectPublicKeyInfo(Record.CertificateAssociationData, out var read);
                return read == Record.CertificateAssociationData.Length;

            }
            catch (CryptographicException)
            {
                return false;
            }
        }

        /// <summary>
        /// The records of a TLSA RRset a server is authenticated by: of those SMTP can use, the full
        /// ones and, for each usage and selector, those with the strongest digest.
        /// </summary>
        /// <remarks>
        /// RFC 7672 §5: "SMTP clients and servers that implement this specification MUST comply with
        /// the requirements outlined in Section 9 of [RFC7671]" - "For each usage and selector, the
        /// client SHOULD process only any usable records with a matching type of Full(0) and the
        /// usable records whose digest algorithm is considered by the client to be the strongest among
        /// usable records with the given usage and selector", after the unusable and malformed ones
        /// were discarded. Else whoever breaks the weaker digest gets by the stronger one beside it.
        /// </remarks>
        /// <param name="Records">The records of the RRset.</param>
        public static IReadOnlyList<TLSA> RecordsToMatch(IEnumerable<TLSA> Records)

            => [.. Records.Where  (IsUsableRecord).
                           GroupBy(record => (record.CertificateUsage, record.Selector)).
                           SelectMany(ofOneKind => {

                               var strongest = ofOneKind.Max(record => record.MatchingType);

                               return ofOneKind.Where(record => record.MatchingType == (Byte) TLSA_MatchingType.Full ||
                                                                record.MatchingType == strongest);

                           })];

        public static DaneResult None(String? Detail = null)
            => new (DaneStatus.NoRecord, [], Detail);

        public static DaneResult Failed(String Detail)
            => new (DaneStatus.LookupFailed, [], Detail);

    }

}
