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
    /// ARC (RFC 8617) chain validation, wiring the DNS-backed public-key lookup into the pure
    /// <see cref="ArcValidator"/>.
    /// </summary>
    public sealed partial class DNSVerifier
    {

        /// <summary>
        /// Validate the Authenticated Received Chain of a message (RFC 8617). Returns None when
        /// the message carries no ARC headers, Pass when the chain is intact, Fail otherwise.
        /// </summary>
        public Task<ArcResult> VerifyArcAsync(EMailMessage message, CancellationToken ct = default)
            => new ArcValidator(ResolveDkimPublicKeyAsync, Logger).ValidateAsync(message.GetBytes(), ct);

        /// <summary>
        /// The base64 p= public key for a (domain, selector), from its DKIM key record - or null
        /// when there is none, or the record is not to be used for an ARC signature. RFC 8617
        /// §4.1.4: "In all ARC header fields, the d= and s= tags can contain U-labels", and RFC
        /// 8616 §3: "those labels are translated to A-labels before being looked up in the DNS".
        /// </summary>
        private async Task<string?> ResolveDkimPublicKeyAsync(string domain, string selector, CancellationToken ct)
        {

            var (_, record) = await GetDkimKeyRecordAsync(Idna.ToAscii($"{selector}._domainkey.{domain}"), ct);
            if (record is null)
                return null;

            var unusable = UnusableForArc(record, out var key);
            if (unusable is not null)
            {
                Logger.Log(LogLevel.Debug, $"ARC: the key record at {selector}._domainkey.{domain} is not used: {unusable}");
                return null;
            }

            return key;

        }

        /// <summary>
        /// Why a DKIM key record is not to be used for the signature of an ARC set, or null when
        /// it is - its p= then in Key. RFC 8617 §5.2: "Canonicalization, hash functions, and
        /// signature validation methods are imported from [RFC6376]", and with them what RFC 6376
        /// says of the key record. An ARC signature is rsa-sha256 (<see cref="ArcValidator"/>
        /// verifies no other), so the record has to allow an RSA key and SHA-256.
        /// </summary>
        internal static String? UnusableForArc(String Record, out String? Key)
        {

            var tags = ParseDkimRecord(Record, out var duplicateTag);

            Key = null;

            // §3.2: "if a tag name does occur more than once, the entire tag-list is invalid".
            if (duplicateTag is not null)
                return $"it names {duplicateTag}= more than once (RFC 6376 §3.2)";

            // §3.6.1, v=: "This tag MUST be the first tag in the record".
            if (tags.ContainsKey("v") && FirstTagName(Record) != "v")
                return "its v= is not its first tag (RFC 6376 §3.6.1)";

            // §6.1.2: "If the public-key data is not suitable for use with the algorithm and key
            // types defined by the "a=" and "k=" tags in the DKIM-Signature header field, the
            // Verifier MUST immediately return PERMFAIL (inappropriate key algorithm)".
            var keyType = tags.GetValueOrDefault("k", "rsa").Trim();
            if (!keyType.Equals("rsa", StringComparison.OrdinalIgnoreCase))
                return $"it is a key of k={keyType}, the signature rsa-sha256 (RFC 6376 §6.1.2)";

            // §6.1.2: "If the "h=" tag exists in the public-key record and the hash algorithm
            // implied by the "a=" tag in the DKIM-Signature header field is not included in the
            // contents of the "h=" tag, the Verifier MUST ignore the key record".
            if (tags.TryGetValue("h", out var hashes) &&
                !hashes.Split(':').Any(hash => hash.Trim().Equals("sha256", StringComparison.OrdinalIgnoreCase)))
                return $"it allows h={hashes}, not sha256 (RFC 6376 §6.1.2)";

            // §3.6.1, s=: "Verifiers for a given service type MUST ignore this record if the
            // appropriate type is not listed" - "*" or "email".
            if (tags.TryGetValue("s", out var services) &&
                !services.Split(':').Any(service => service.Trim() == "*" || service.Trim().Equals("email", StringComparison.OrdinalIgnoreCase)))
                return $"it is for s={services}, not email (RFC 6376 §3.6.1)";

            Key = tags.GetValueOrDefault("p");

            return null;

        }

    }

}
