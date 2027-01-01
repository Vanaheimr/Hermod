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
using System.Text;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// Pure ARC (RFC 8617) chain validation, independent of DNS: the public key for a
    /// <c>(domain, selector)</c> is obtained through the injected resolver (which returns the
    /// base64 <c>p=</c> SubjectPublicKeyInfo, or null - also for a key record not to be used). <see cref="DNSVerifier"/> supplies a
    /// resolver backed by DNS; tests supply an in-memory one.
    /// </summary>
    public sealed class ArcValidator(
        Func<String, String, CancellationToken, Task<String?>>  publicKeyResolver,
        ILogger                                                 logger)
    {

        #region ValidateAsync(rawMessage)

        /// <summary>
        /// How the text of the message becomes the octets that were hashed: UTF-8 for a
        /// message given as text, Latin-1 for one given as octets.
        /// </summary>
        private Encoding octets = Encoding.UTF8;

        /// <summary>
        /// The ARC chain of a message given as the octets that arrived - exactly those,
        /// whatever charset an 8-bit body is in.
        /// </summary>
        public Task<ArcResult> ValidateAsync(Byte[] RawMessage, CancellationToken ct = default)
            => new ArcValidator(publicKeyResolver, logger) { octets = Encoding.Latin1 }.ValidateAsync(MessageOctets.ToText(RawMessage), ct);

        public async Task<ArcResult> ValidateAsync(String rawMessage, CancellationToken ct = default)
        {
            try
            {
                var (headerBlock, body) = DkimCanonicalization.Split(rawMessage);
                var fields              = DkimCanonicalization.ParseFields(headerBlock);

                var chain = ArcChain.Parse(fields);
                if (chain is null)
                    return ArcResult.None;
                if (!chain.WellFormed)
                    return ArcResult.Fail;

                // cv chain consistency: i=1 -> none, i>1 -> pass (RFC 8617 §5.2).
                foreach (var set in chain.Sets)
                {
                    var cv       = ArcChain.ParseTags(set.Seal.RawValue).GetValueOrDefault("cv", "").ToLowerInvariant();
                    var expected = set.Instance == 1 ? "none" : "pass";
                    if (cv != expected)
                    {
                        logger.Log(LogLevel.Debug, $"ARC: instance {set.Instance} cv={cv} (expected {expected}) => fail");
                        return ArcResult.Fail;
                    }
                }

                // Only the newest ARC-Message-Signature is validated against the message.
                if (!await VerifyMessageSignatureAsync(chain.Sets[^1].MessageSignature, fields, body, ct))
                {
                    logger.Log(LogLevel.Debug, "ARC: newest ARC-Message-Signature failed => fail");
                    return ArcResult.Fail;
                }

                // Every ARC-Seal must verify.
                foreach (var set in chain.Sets)
                {
                    if (!await VerifySealAsync(set, chain, ct))
                    {
                        logger.Log(LogLevel.Debug, $"ARC: seal at instance {set.Instance} failed => fail");
                        return ArcResult.Fail;
                    }
                }

                return ArcResult.Pass;
            }
            catch (Exception ex)
            {
                logger.Log(LogLevel.Warning, $"ARC validation error: {ex.Message}");
                return ArcResult.Fail;
            }
        }

        #endregion

        #region (private) ARC-Message-Signature

        private async Task<bool> VerifyMessageSignatureAsync(
            DkimHeaderField sigField, List<DkimHeaderField> fields, string body, CancellationToken ct)
        {
            var p = ArcChain.ParseTags(sigField.RawValue);

            if (!p.TryGetValue("d", out var domain) || !p.TryGetValue("s", out var selector) ||
                !p.TryGetValue("b", out var signature) || !p.TryGetValue("bh", out var bodyHash) ||
                !p.TryGetValue("h", out var signedFields))
                return false;

            if (!IsRsaSha256(p))
                return false;

            // RFC 8617 §4.1.2: the AMS "has the same syntax and semantics as the DKIM-Signature
            // field", and RFC 6376 §6.1.1: "If the "h=" tag does not include the From header
            // field, the Verifier MUST ignore the DKIM-Signature header field and return PERMFAIL
            // (From field not signed)".
            if (!signedFields.Split(':').Any(name => name.Trim().Equals("from", StringComparison.OrdinalIgnoreCase)))
                return false;

            // RFC 8617 §4.1.2: the ARC fields "MUST NOT be included in the list of header fields
            // covered by the signature of the AMS header field" - what a validator does with an AMS
            // that covers an ARC-Seal the RFC leaves open; the ARC test suite has it fail. One that
            // covers an ARC-Authentication-Results passes: the sealers of the drafts did that.
            if (signedFields.Split(':').Any(name => name.Trim().Equals("arc-seal", StringComparison.OrdinalIgnoreCase)))
            {
                logger.Log(LogLevel.Debug, "ARC: the newest ARC-Message-Signature covers an ARC-Seal");
                return false;
            }

            // RFC 6376 §6.1.1: "any inconsistency or unexpected values MUST cause the header field
            // to be completely ignored and the Verifier to return PERMFAIL (signature syntax
            // error)" - the t=, x=, l= and q= of the AMS, as the DKIM verifier reads them.
            if (DNSVerifier.OptionalTagError(p, out var bodyLength) is { } tagError)
            {
                logger.Log(LogLevel.Debug, $"ARC: the newest ARC-Message-Signature: {tagError}");
                return false;
            }

            var publicKey = await publicKeyResolver(Text(domain), Text(selector), ct);
            if (publicKey is null)
                return false;

            // RFC 8617 §4.1.2: the AMS "is syntactically and semantically identical to a
            // DKIM-Signature header field" - its c= is read as RFC 6376 §3.5 reads it: none is
            // simple/simple, one name is that name for the header and simple for the body; and
            // white space in its bh= is ignored.
            var (hdrCanon, bodyCanon) = DkimCanonicalization.ParseMethods(p.GetValueOrDefault("c"));

            var canonBody = DkimCanonicalization.CanonicalizeBody(body, bodyCanon);
            var bodyBytes = octets.GetBytes(canonBody);

            // RFC 6376 §3.5, l=: "This value MUST NOT be larger than the actual number of octets in
            // the canonicalized message body"; and as the DKIM verifier, what follows a shorter
            // l= is not taken as signed (§6.1.3: "PERMFAIL (unsigned content)").
            if (bodyLength is { } length && length != bodyBytes.Length)
            {
                logger.Log(LogLevel.Debug, $"ARC: the newest ARC-Message-Signature has l={length}, the body {bodyBytes.Length} octets");
                return false;
            }

            var computed  = Convert.ToBase64String(SHA256.HashData(bodyBytes));
            if (!DkimCanonicalization.SameBase64(computed, bodyHash))
                return false;

            var signingInput = DkimCanonicalization.BuildHeaderHashInput(
                                   fields, signedFields.Split(':'), sigField, hdrCanon);

            return RsaVerify(publicKey, signingInput, signature, HashAlgorithmName.SHA256);
        }

        #endregion

        #region (private) ARC-Seal

        private async Task<bool> VerifySealAsync(ArcSet set, ArcChain chain, CancellationToken ct)
        {
            var tags = ArcChain.ParseTags(set.Seal.RawValue);

            // "the DKIM "h" tag is NOT allowed and, if found, MUST result in a cv status of
            // "fail"" (RFC 8617 §4.1.3).
            if (tags.ContainsKey("h"))
                return false;

            if (!tags.TryGetValue("d", out var domain) || !tags.TryGetValue("s", out var selector) ||
                !tags.TryGetValue("b", out var signature))
                return false;

            if (!IsRsaSha256(tags))
                return false;

            // §4.1.3: the AS takes t= from RFC 6376 §3.5 - 1*12DIGIT, and §6.1.1: "unexpected
            // values MUST cause the header field to be completely ignored".
            if (tags.TryGetValue("t", out var timestamp) &&
                DNSVerifier.OptionalTagError(new (StringComparer.OrdinalIgnoreCase) { ["t"] = timestamp }, out _) is { } tagError)
            {
                logger.Log(LogLevel.Debug, $"ARC: the seal at instance {set.Instance}: {tagError}");
                return false;
            }

            var publicKey = await publicKeyResolver(Text(domain), Text(selector), ct);
            if (publicKey is null)
                return false;

            return RsaVerify(publicKey, chain.BuildSealSigningInput(set.Instance), signature, HashAlgorithmName.SHA256);
        }

        #endregion

        #region (private) Text(value)

        /// <summary>
        /// The value of a tag as text: of a message given as octets, read one character per
        /// octet, the UTF-8 those octets are - a d= or s= in U-labels (RFC 8617 §4.1.4) is the
        /// name it says, not its octets read as Latin-1.
        /// </summary>
        private String Text(String Value)
            => octets == Encoding.Latin1 ? DNSVerifier.Utf8OfOctets(Value) : Value;

        #endregion

        #region (private) IsRsaSha256(tags)

        /// <summary>
        /// Whether the a= of an AMS or AS is rsa-sha256 - the one algorithm verified here. ARC
        /// signs as DKIM does, and RFC 8301 §3.1: "rsa-sha1 MUST NOT be used for signing or
        /// verifying" - its signatures "have permanently failed evaluation"; an algorithm not
        /// known is not verified with another either. Nor is a signature without a=: RFC 6376
        /// §3.5 requires it, the AMS "has the same syntax and semantics as the DKIM-Signature
        /// field" (RFC 8617 §4.1.2) and the AS takes a= from there (§4.1.3), and RFC 6376 §6.1.1:
        /// "If any tag listed as "required" in Section 3.5 is omitted from the DKIM-Signature
        /// header field, the Verifier MUST ignore the DKIM-Signature header field".
        /// </summary>
        private static Boolean IsRsaSha256(Dictionary<String, String> tags)
            => tags.TryGetValue("a", out var algorithm) &&
               algorithm.Equals("rsa-sha256", StringComparison.OrdinalIgnoreCase);

        #endregion

        #region (private) RsaVerify

        private bool RsaVerify(string publicKeyBase64, string signingInput, string signatureBase64, HashAlgorithmName hash)
        {
            try
            {
                using var rsa = RSA.Create();
                rsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(publicKeyBase64), out _);

                // RFC 8617 §5.2 imports the signature validation of RFC 6376, which RFC 8301
                // updates - §3.2: "Verifiers MUST NOT consider signatures using RSA keys of less
                // than 1024 bits as valid signatures".
                if (rsa.KeySize < 1024)
                {
                    logger.Log(LogLevel.Debug, $"ARC: an RSA key of {rsa.KeySize} bits (RFC 8301 §3.2: at least 1024)");
                    return false;
                }
                var sig = Convert.FromBase64String(signatureBase64.Replace(" ", "").Replace("\r", "").Replace("\n", "").Replace("\t", ""));
                return rsa.VerifyData(octets.GetBytes(signingInput), sig, hash, RSASignaturePadding.Pkcs1);
            }
            catch
            {
                return false;
            }
        }

        #endregion

    }

}
