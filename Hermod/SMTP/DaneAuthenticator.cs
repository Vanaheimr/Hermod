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

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// Matches a TLS server certificate against DANE TLSA records (RFC 6698 §2.1, RFC 7672 §3.1).
    /// </summary>
    public static class DaneAuthenticator
    {

        /// <summary>
        /// Whether the presented server certificate (and chain) satisfies at least one
        /// of the given TLSA records under SMTP DANE rules.
        /// </summary>
        /// <param name="Records">The DNSSEC-validated TLSA records.</param>
        /// <param name="Leaf">The server's end-entity certificate.</param>
        /// <param name="Chain">The certificate chain presented by the server (may be null/incomplete).</param>
        /// <param name="ReferenceIdentifiers">
        /// The names the certificate must carry when a DANE-TA(2) record authenticates it (RFC 7672
        /// §3.2.2, §3.2.3): the TLSA base domain - the MX host or the relay - and, for an MX host, the
        /// next-hop domain.
        /// </param>
        /// <param name="Logger">A logger.</param>
        public static Boolean Matches(IReadOnlyList<TLSA>          Records,
                                      X509Certificate2             Leaf,
                                      X509Chain?                   Chain,
                                      IReadOnlyCollection<String>  ReferenceIdentifiers,
                                      ILogger                      Logger)
        {

            foreach (var record in Records)
            {

                switch ((TLSA_CertificateUsage) record.CertificateUsage)
                {

                    // DANE-EE(3): the TLSA record directly authenticates the end-entity
                    // certificate. No PKIX path or name check is required (RFC 7672 §3.1.1).
                    case TLSA_CertificateUsage.DANE_EE:
                        if (SelectedDataMatches(record, Leaf))
                            return true;
                        break;

                    // DANE-TA(2): the TLSA record names a trust anchor, and RFC 6698 §2.1.1: "The
                    // target certificate MUST pass PKIX certification path validation, with any
                    // certificate matching the TLSA record considered to be a trust anchor for this
                    // certification path validation" - every signature from the anchor down, every
                    // issuer an authority, every certificate within its validity period (RFC 7672 §3.1.1
                    // sets the expiration date aside for DANE-EE(3) alone). That the anchor turns up
                    // somewhere in the chain the platform built is not enough: the anchor is what the
                    // server sends along (§3.1.2), and a certificate that merely names it as issuer
                    // has it in its chain all the same. And the server certificate must carry one of
                    // the reference identifiers (§3.2.2): "With DANE-TA(2), the server certificate MUST
                    // contain a name that matches one of the reference identifiers". Else any
                    // certificate the trust anchor issued would do - with a public CA's intermediate as
                    // the anchor, any certificate of that CA.
                    case TLSA_CertificateUsage.DANE_TA:
                        var anchored = Certified(record, Leaf, Chain, Logger);
                        if (anchored && NameMatches(Leaf, ReferenceIdentifiers))
                            return true;
                        if (anchored)
                            Logger.Log(LogLevel.Warning,
                                       $"DANE: the certificate '{Leaf.Subject}' chains to the DANE-TA trust anchor but names none of {String.Join(", ", ReferenceIdentifiers)}");
                        break;

                    // PKIX-TA(0) / PKIX-EE(1) additionally require WebPKI validation, which is
                    // unreliable for SMTP MX certificates; RFC 7672 §3.1.3 says these SHOULD NOT
                    // be published and receivers commonly ignore them. We do not honour them.
                    default:
                        Logger.Log(LogLevel.Debug,
                                   $"DANE: ignoring unusable TLSA usage {record.CertificateUsage} (SMTP uses only DANE-EE/DANE-TA)");
                        break;

                }

            }

            return false;

        }


        // RFC 5280 §4.2.1.12: id-kp-serverAuth, and the special anyExtendedKeyUsage.
        private const String ServerAuth           = "1.3.6.1.5.5.7.3.1";
        private const String AnyExtendedKeyUsage  = "2.5.29.37.0";

        /// <summary>
        /// Whether a certificate matching the DANE-TA(2) record certifies the server certificate:
        /// RFC 6698 §2.1.1, a PKIX certification path from that certificate as the trust anchor down
        /// to the server certificate.
        /// </summary>
        /// <remarks>
        /// The path is built anew from what the platform found for the server - the certificates of
        /// its chain, those the server sent along - with no other trust: no root store, no downloads,
        /// no revocation (DANE has none). A trust anchor that is not self-signed - an intermediate, as
        /// RFC 7672 §3.1.2 allows - is no root to the platform, which reports the chain as partial
        /// or as ending at a root nobody trusts; so the path is judged element by element, every
        /// certificate below the anchor free of errors. What is above the anchor, and the anchor
        /// itself, is no part of the path (RFC 5280 §6.1: the trust anchor is an input to path
        /// validation, not a certificate of the path).
        /// </remarks>
        private static Boolean Certified(TLSA record, X509Certificate2 Leaf, X509Chain? Chain, ILogger Logger)
        {

            // RFC 5280 §4.2.1.12, of the extended key usage: "If the extension is present, then the
            // certificate MUST only be used for one of the purposes indicated" - id-kp-serverAuth, or
            // the anyExtendedKeyUsage of a CA that "does not wish to restrict usages of the key". The
            // certificates an authority gives its users, or for signing code, make no mail server.
            if (Leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any(usage => !usage.EnhancedKeyUsages.Cast<Oid>().Any(purpose => purpose.Value is ServerAuth or AnyExtendedKeyUsage)))
            {
                Logger.Log(LogLevel.Warning, $"DANE: the certificate of '{Leaf.Subject}' is for another purpose than TLS servers (RFC 5280 §4.2.1.12)");
                return false;
            }

            var known   = Chain is null
                              ? []
                              : Chain.ChainElements.Select(element => element.Certificate).
                                      Concat(Chain.ChainPolicy.ExtraStore).
                                      ToList();

            var anchors = known.Where(certificate => SelectedDataMatches(record, certificate)).ToList();

            // A server that does not send the anchor along, and a record that has it.
            if (anchors.Count == 0 && AnchorOf(record, Leaf, known, Logger) is { } published)
                anchors.Add(published);

            foreach (var anchor in anchors.DistinctBy(certificate => certificate.Thumbprint))
            {

                using var path = new X509Chain();
                path.ChainPolicy.TrustMode                    = X509ChainTrustMode.CustomRootTrust;
                path.ChainPolicy.RevocationMode               = X509RevocationMode.NoCheck;
                path.ChainPolicy.DisableCertificateDownloads  = true;
                path.ChainPolicy.CustomTrustStore.Add(anchor);
                path.ChainPolicy.ExtraStore.AddRange(known.ToArray());
                path.Build(Leaf);

                var elements = path.ChainElements.ToList();
                var top      = elements.FindIndex(element => element.Certificate.Thumbprint == anchor.Thumbprint);

                if (top < 0)
                    continue;

                var errors   = elements.Take(top).
                                        SelectMany(element => element.ChainElementStatus.
                                                                      Where (status => status.Status != X509ChainStatusFlags.NoError).
                                                                      Select(status => $"{element.Certificate.Subject}: {status.Status}")).
                                        ToList();

                if (errors.Count == 0)
                    return true;

                Logger.Log(LogLevel.Warning,
                           $"DANE: the DANE-TA trust anchor '{anchor.Subject}' does not certify '{Leaf.Subject}': {String.Join("; ", errors)}");

            }

            return false;

        }

        /// <summary>
        /// The trust anchor a DANE-TA(2) record has in it, not a digest of: the certificate of a
        /// Cert(0) Full(0) record, or one for the key of an SPKI(1) Full(0) record.
        /// </summary>
        /// <remarks>
        /// RFC 7671 §5.2.2: "DANE-TA(2) Cert(0) Full(0)" is "the only type of DANE-TA(2) record for
        /// which the client MUST be able to verify the server's certificate chain even if the TA
        /// certificate appears only in DNS and is absent from the TLS handshake server certificate
        /// message". Of SPKI(1) Full(0), §5.2.3: "it is RECOMMENDED that clients check to see whether
        /// or not the topmost certificate in the chain is signed by the provided public key". The
        /// platform verifies a certificate with that of its issuer, so the key is given one: with the
        /// issuer's name of the topmost certificate, and a signature that is none - it is the trust
        /// anchor, and nothing of it but its name and its key is looked at (RFC 5280 §6.1.1).
        /// </remarks>
        private static X509Certificate2? AnchorOf(TLSA record, X509Certificate2 Leaf, IReadOnlyList<X509Certificate2> Known, ILogger Logger)
        {

            if ((TLSA_MatchingType) record.MatchingType != TLSA_MatchingType.Full)
                return null;

            try
            {

                if ((TLSA_Selector) record.Selector == TLSA_Selector.FullCertificate)
                    return X509CertificateLoader.LoadCertificate(record.CertificateAssociationData);

                if ((TLSA_Selector) record.Selector != TLSA_Selector.SubjectPublicKeyInfo)
                    return null;

                // The topmost certificate the server sent: the last whose issuer it did not send.
                var top = Leaf;
                for (var i = 0; i < 16; i++)
                {
                    var issuer = Known.FirstOrDefault(certificate => certificate.SubjectName.RawData.AsSpan().SequenceEqual(top.IssuerName.RawData) &&
                                                                     !certificate.RawDataMemory.Span.SequenceEqual(top.RawDataMemory.Span));
                    if (issuer is null)
                        break;
                    top = issuer;
                }

                using var nobody = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                var request      = new CertificateRequest(top.IssuerName,
                                                          PublicKey.CreateFromSubjectPublicKeyInfo(record.CertificateAssociationData, out _),
                                                          HashAlgorithmName.SHA256);

                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));

                // What the topmost certificate says of the one it was issued with (RFC 5280 §4.2.1.1).
                var issuedWith = top.Extensions.OfType<X509AuthorityKeyIdentifierExtension>().FirstOrDefault();

                if (issuedWith?.KeyIdentifier is { } keyIdentifier)
                    request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(keyIdentifier.Span, false));

                return request.Create(issuedWith?.NamedIssuer ?? top.IssuerName,
                                      X509SignatureGenerator.CreateForECDsa(nobody),
                                      DateTimeOffset.UtcNow.AddDays(-1),
                                      DateTimeOffset.UtcNow.AddDays(1),
                                      issuedWith?.SerialNumber is { Length: > 0 } serialNumber
                                          ? serialNumber.ToArray()
                                          : RandomNumberGenerator.GetBytes(8));

            }
            catch (Exception e) when (e is CryptographicException or ArgumentException)
            {
                Logger.Log(LogLevel.Warning, $"DANE: the DANE-TA record has no usable trust anchor in it: {e.Message}");
                return null;
            }

        }

        // RFC 7672 §3.2.3: the subject alternative names, or the common name when there are none; a
        // wildcard stands for the left-most label only.
        private static Boolean NameMatches(X509Certificate2 Certificate, IReadOnlyCollection<String> ReferenceIdentifiers)
            => ReferenceIdentifiers.Any(name => Certificate.MatchesHostname(name.TrimEnd('.'), allowWildcards: true, allowCommonName: true));

        // Compare the selected certificate data (per Selector + MatchingType) against the
        // record's association data in constant time.
        private static Boolean SelectedDataMatches(TLSA record, X509Certificate2 certificate)
        {

            Byte[]? selected = (TLSA_Selector) record.Selector switch {
                TLSA_Selector.FullCertificate       => certificate.RawData,
                TLSA_Selector.SubjectPublicKeyInfo  => certificate.PublicKey.ExportSubjectPublicKeyInfo(),
                _                                   => null
            };

            if (selected is null)
                return false;

            Byte[]? computed = (TLSA_MatchingType) record.MatchingType switch {
                TLSA_MatchingType.Full    => selected,
                TLSA_MatchingType.SHA256  => SHA256.HashData(selected),
                TLSA_MatchingType.SHA512  => SHA512.HashData(selected),
                _                        => null
            };

            if (computed is null)
                return false;

            return CryptographicOperations.FixedTimeEquals(computed, record.CertificateAssociationData);

        }

    }

}
