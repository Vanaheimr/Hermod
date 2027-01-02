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
    /// Adds a new ARC set (ARC-Authentication-Results, ARC-Message-Signature, ARC-Seal) to a
    /// message, extending or starting the Authenticated Received Chain (RFC 8617 §5.1). Used by
    /// an intermediary that re-sends a message it received (e.g. forwarding), so downstream
    /// receivers can still see the authentication results this hop observed even after SPF/DKIM
    /// break in transit. Reuses the shared DKIM canonicalizer so it interoperates with other
    /// ARC implementations.
    /// </summary>
    public sealed class ArcSealer
    {

        private readonly ArcConfig _config;
        private readonly RSA       _privateKey;
        private readonly String    _domain;
        private readonly String    _selector;
        private readonly ILogger   _logger;

        /// <summary>
        /// The header fields no AMS signs (RFC 8617 §4.1.2): those of an ARC set, and
        /// "Authentication-Results header fields MUST NOT be included in AMS signatures as they are
        /// likely to be deleted by downstream ADMDs".
        /// </summary>
        private static readonly HashSet<String> neverSigned = new (StringComparer.OrdinalIgnoreCase) {
                                                                      "Authentication-Results",
                                                                      "ARC-Authentication-Results",
                                                                      "ARC-Message-Signature",
                                                                      "ARC-Seal"
                                                                  };

        /// <exception cref="ArgumentException">An RSA key of fewer than 1024 bits.</exception>
        public ArcSealer(ArcConfig config, ILogger logger)
        {
            _config     = config;
            _logger     = logger;
            _privateKey = RSA.Create();
            _privateKey.ImportFromPem(config.PrivateKeyPem);

            // RFC 8301 §3.2: "Signers MUST use RSA keys of at least 1024 bits for all keys" - the
            // chain fails at every verifier that finds a seal made with a smaller one.
            if (_privateKey.KeySize < DkimKeyMaterial.MinimumRsaKeySize)
            {
                var bits = _privateKey.KeySize;
                _privateKey.Dispose();
                throw new ArgumentException($"The ARC key of {config.Domain} ({config.Selector}) has {bits} bits; RFC 8301 §3.2 asks for at least {DkimKeyMaterial.MinimumRsaKeySize}.", nameof(config));
            }

            // RFC 6376 §3.5, whose d= and s= the AMS and the AS have: "Internationalized domain names
            // MUST be encoded as A-labels", and "Internationalized selector names MUST be encoded as
            // A-labels" - however they are configured.
            _domain     = Idna.ToAscii(config.Domain);
            _selector   = Idna.ToAscii(config.Selector);

            logger.Log(LogLevel.Info, $"ARC sealer initialized: domain={config.Domain}, selector={config.Selector}");
        }

        #region Seal(message, authServId, authResults, chainStatus)

        /// <summary>
        /// Prepend a new ARC set to <paramref name="message"/>.
        /// </summary>
        /// <param name="authServId">The authserv-id (this host's identity).</param>
        /// <param name="authResults">The auth method results, e.g. "spf=pass smtp.mailfrom=…; dkim=pass header.d=…".</param>
        /// <param name="chainStatus">Validation status of the chain as received (from <c>VerifyArcAsync</c>).</param>
        public String Seal(String message, String authServId, String authResults, ArcResult chainStatus)
        {
            try
            {
                var (headerBlock, body) = DkimCanonicalization.Split(message);
                var fields              = DkimCanonicalization.ParseFields(headerBlock);

                var priorChain = ArcChain.Parse(fields);

                // "If the message already contains an Authenticated Received Chain with the most
                // recent AS reporting "cv=fail", then there is no need to proceed and the
                // algorithm stops here" (RFC 8617 §5.1 step 2).
                if (priorChain?.MaxInstance >= 1 &&
                    fields.Any(field => field.Name.Equals("ARC-Seal", StringComparison.OrdinalIgnoreCase) &&
                                        ArcChain.InstanceOf(field.RawValue) == priorChain.MaxInstance &&
                                        ArcChain.ParseTags(field.RawValue).GetValueOrDefault("cv", "").Equals("fail", StringComparison.OrdinalIgnoreCase)))
                {
                    _logger.Log(LogLevel.Info, $"ARC sealing skipped: the seal of instance {priorChain.MaxInstance} already says cv=fail");
                    return message;
                }

                // "Instance tag values can range from 1-50 (inclusive)" (RFC 8617 §4.2.1): a
                // chain that already reaches instance 50 gets no further set.
                if (priorChain?.MaxInstance >= ArcChain.MaxSets)
                {
                    _logger.Log(LogLevel.Info, $"ARC sealing skipped: the chain already has instance {priorChain.MaxInstance}, the highest is {ArcChain.MaxSets}");
                    return message;
                }

                // "1 more than the highest instance number found" (RFC 8617 §5.1 step 3).
                var instance   = (priorChain?.MaxInstance ?? 0) + 1;

                // cv: first hop -> none; otherwise the validation result of the received chain.
                // A chain that arrived broken is sealed cv=fail and stays dead (RFC 8617 §5.1.1).
                var cv = instance == 1
                             ? "none"
                             : chainStatus == ArcResult.Pass ? "pass" : "fail";

                var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

                // --- ARC-Authentication-Results (AAR) ---
                // "arc-info = instance [CFWS] ";" authres-payload" (RFC 8617 §4.1.1), and the
                // authres-payload ends in "( no-result / 1*resinfo )" (RFC 8601 §2.2): a hop
                // that authenticated nothing says "none", "used to indicate that no message
                // authentication was performed".
                var aarValue = $"i={instance}; {authServId}; " + (string.IsNullOrWhiteSpace(authResults) ? "none" : authResults);
                    aarValue = FoldAtSpaces("ARC-Authentication-Results", aarValue);
                var aarField = Field("ARC-Authentication-Results", aarValue);

                // --- ARC-Message-Signature (AMS) --- a DKIM-style signature over the message.
                var canonBody = DkimCanonicalization.CanonicalizeBody(body, "relaxed");
                var bodyHash  = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(canonBody)));

                // "ARC-related header fields (ARC-Authentication-Results, ARC-Message-Signature,
                // and ARC-Seal) MUST NOT be included" (RFC 8617 §4.1.2) - whatever the
                // configuration names.
                var signedNames = _config.SignedHeaders.Split(':')
                                      .Select(h => h.Trim())
                                      .Where(h => h.Length > 0 && !neverSigned.Contains(h) && fields.Any(f => f.Name.Equals(h, StringComparison.OrdinalIgnoreCase)))
                                      .ToList();

                // The AMS "is syntactically and semantically identical to a DKIM-Signature
                // header field" (RFC 8617 §4.1.2), and "The From header field MUST be signed"
                // (RFC 6376 §5.4) - whatever the configuration names. A message without From
                // has its absence signed.
                if (!signedNames.Contains("from", StringComparer.OrdinalIgnoreCase))
                    signedNames.Insert(0, "from");

                // "To preserve the ability to verify the integrity of a message, the signature of the
                // AMS header field SHOULD include any DKIM-Signature header fields already present in
                // the message" (RFC 8617 §4.1.2) - each of them, so h= names it once for each (RFC
                // 6376 §5.4.2).
                signedNames.RemoveAll(name => name.Equals("DKIM-Signature", StringComparison.OrdinalIgnoreCase));
                signedNames.AddRange(fields.Where (field => field.Name.Equals("DKIM-Signature", StringComparison.OrdinalIgnoreCase)).
                                            Select(_     => "dkim-signature"));

                var amsValue = FoldAtSpaces("ARC-Message-Signature",
                                            $"i={instance}; a=rsa-sha256; c=relaxed/relaxed; d={_domain}; s={_selector}; " +
                                            $"t={timestamp}; h={FoldNames(signedNames)}; bh={bodyHash};") + "\r\n\tb=";
                var amsField = Field("ARC-Message-Signature", amsValue);

                var amsInput = DkimCanonicalization.BuildHeaderHashInput(fields, signedNames, amsField, "relaxed");
                var amsSig   = Sign(amsInput);
                var foldedSig = Fold(amsSig);
                var amsFull  = $"ARC-Message-Signature: {amsValue}{foldedSig}";

                // Re-materialize the AMS field WITH its signature for the seal input. It must
                // use the FOLDED signature exactly as it appears in the message, because relaxed
                // canonicalization turns each fold into a space — so an unfolded copy here would
                // hash differently from what the verifier re-parses.
                var amsSignedField = Field("ARC-Message-Signature", amsValue + foldedSig);

                // --- ARC-Seal (AS) --- signs the whole chain incl. this instance.
                var asValue = FoldAtSpaces("ARC-Seal", $"i={instance}; a=rsa-sha256; d={_domain}; s={_selector}; t={timestamp}; cv={cv};") + "\r\n\tb=";
                var asField = Field("ARC-Seal", asValue);

                // A failed chain is signed "as if this newest ARC Set was the only set present"
                // (RFC 8617 §5.1.2) - a malformed one has no deterministic order to sign.
                var newSet  = new ArcSet(instance, asField, amsSignedField, aarField);
                var sets    = cv == "fail"
                                  ? new List<ArcSet> { newSet }
                                  : new List<ArcSet>(priorChain?.Sets ?? []) { newSet };
                var asInput = ArcChain.BuildSealSigningInput(sets, sets.Count);
                var asSig   = Sign(asInput);
                var asFull  = $"ARC-Seal: {asValue}{Fold(asSig)}";

                var aarFull = $"ARC-Authentication-Results: {aarValue}";

                // Prepend the new set (order among the three is irrelevant to verification).
                return $"{asFull}\r\n{amsFull}\r\n{aarFull}\r\n{message}";
            }
            catch (Exception ex)
            {
                _logger.Log(LogLevel.Error, $"ARC sealing failed: {ex.Message}");
                return message;
            }
        }

        #endregion

        #region (private) helpers

        private static DkimHeaderField Field(String name, String value)
            => new (name, " " + value, $"{name}: {value}");

        private String Sign(String input)
            => Convert.ToBase64String(_privateKey.SignData(Encoding.UTF8.GetBytes(input), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        // The length of a line from which a field goes on in the next one. RFC 5322 §2.1.1: "Each line
        // of characters MUST be no more than 998 characters, and SHOULD be no more than 78
        // characters, excluding the CRLF".
        private const Int32 LineLength = 78;

        /// <summary>
        /// A field value with a line break before the white space where a line gets too long: nothing
        /// is added but the break, and it unfolds to the value it was.
        /// </summary>
        private static String FoldAtSpaces(String name, String value)
        {

            var sb      = new StringBuilder(value.Length + 64);
            var length  = name.Length + 2;
            var first   = true;

            foreach (var word in value.Split(' '))
            {

                if (!first)
                {
                    if (word.Length > 0 && length + 1 + word.Length > LineLength)
                    {
                        sb.Append("\r\n");
                        length = 0;
                    }
                    sb.Append(' ');
                    length++;
                }

                sb.Append(word);

                var lineBreak = word.LastIndexOf('\n');
                length = lineBreak < 0
                             ? length + word.Length
                             : word.Length - lineBreak - 1;
                first  = false;

            }

            return sb.ToString();

        }

        /// <summary>
        /// The value of h=. RFC 6376 §3.5: sig-h-tag = %x68 [FWS] "=" [FWS] hdr-name *( [FWS] ":"
        /// [FWS] hdr-name ) - and a message may have any number of DKIM-Signature fields, each of
        /// which is named.
        /// </summary>
        private static String FoldNames(IEnumerable<String> names)
        {

            var sb      = new StringBuilder();
            var length  = 3;        // " h="

            foreach (var name in names)
            {

                if (sb.Length > 0)
                {
                    sb.Append(':');
                    length++;
                    if (length + name.Length + 1 > LineLength)
                    {
                        sb.Append("\r\n\t");
                        length = 1;
                    }
                }

                sb.Append(name);
                length += name.Length;

            }

            return sb.ToString();

        }

        private static String Fold(String base64)
            => String.Join("\r\n\t", base64.Chunk(72).Select(line => new String(line)));

        #endregion

    }

}
