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

using System.Text;
using System.Text.RegularExpressions;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// RFC 6376 canonicalization shared by the DKIM signer and verifier so both produce
    /// byte-identical hash input. Everything operates on the raw message text; callers hash
    /// the result as UTF-8 (which reconstructs the original wire octets for UTF-8 messages).
    /// </summary>
    public static partial class DkimCanonicalization
    {

        #region Split(message)

        /// <summary>
        /// Split a raw message into its header block and body. The body excludes the blank
        /// separator line. Line endings in the returned parts are normalized to CRLF. A message
        /// that begins with the empty line has no header fields (RFC 5322 §2.1): a signature below
        /// it is text of its body, and signs nothing.
        /// </summary>
        public static (String Headers, String Body) Split(String message)
        {

            var norm = message.Replace("\r\n", "\n");

            if (norm.StartsWith('\n'))
                return ("", norm[1..].Replace("\n", "\r\n"));

            var idx  = norm.IndexOf("\n\n", StringComparison.Ordinal);

            if (idx < 0)
                return (message, "");

            var headers = norm[..idx].       Replace("\n", "\r\n");
            var body    = norm[(idx + 2)..]. Replace("\n", "\r\n");

            return (headers, body);

        }

        #endregion

        #region ParseFields(headerBlock)

        /// <summary>
        /// Parse a raw header block into ordered fields, preserving original folding and whitespace.
        /// </summary>
        public static List<DkimHeaderField> ParseFields(String headerBlock)
        {

            var fields = new List<DkimHeaderField>();
            var lines  = headerBlock.Replace("\r\n", "\n").Split('\n');

            String? name = null;
            var     raw  = new StringBuilder();

            void Flush()
            {
                if (name is not null)
                {
                    var rawField = raw.ToString();
                    var colon    = rawField.IndexOf(':');
                    var rawValue = colon >= 0 ? rawField[(colon + 1)..] : "";
                    fields.Add(new DkimHeaderField(name, rawValue, rawField));
                }
                name = null;
                raw.Clear();
            }

            foreach (var line in lines)
            {
                // Continuation line (folded): starts with WSP.
                if (line.Length > 0 && (line[0] == ' ' || line[0] == '\t'))
                {
                    if (name is not null)
                        raw.Append("\r\n").Append(line);
                }
                else
                {
                    Flush();
                    var colon = line.IndexOf(':');
                    if (colon > 0)
                    {
                        name = line[..colon].Trim();
                        raw.Append(line);
                    }
                }
            }

            Flush();
            return fields;

        }

        #endregion

        #region CanonicalizeHeader(field, method)

        /// <summary>
        /// Canonicalize a header field (RFC 6376 §3.4.1 simple / §3.4.2 relaxed).
        /// No trailing CRLF is added; the caller appends it where required.
        /// </summary>
        public static String CanonicalizeHeader(DkimHeaderField field, String method)
        {

            if (method == "relaxed")
            {
                // §3.4.2: "Delete all WSP characters at the end of each unfolded header field
                // value", and "Delete any WSP characters remaining before and after the colon"
                // - WSP, a space or a tab (§2.8), not every character .NET takes for white space.
                var name  = field.Name.ToLowerInvariant();
                var value = WhitespaceRegex().Replace(Unfold(field.RawValue), " ").Trim(Wsp);
                return $"{name}:{value}";
            }

            // simple: exactly as it appears in the message.
            return field.RawField;

        }

        #endregion

        #region CanonicalizeBody(body, method)

        /// <summary>
        /// Canonicalize a message body (RFC 6376 §3.4.3 simple / §3.4.4 relaxed).
        /// </summary>
        public static String CanonicalizeBody(String body, String method)
        {

            if (method == "relaxed")
            {

                // §3.4.4: "Ignore all whitespace at the end of lines" - WSP, a space or a tab
                // (§2.8). Not TrimEnd(): it takes U+00A0 and U+0085 for white space, and read one
                // character per octet these are the last octets of à (C3 A0), ą (C4 85), х (D1 85)
                // and of the NO-BREAK SPACE (C2 A0); it takes a form feed, too.
                var lines = body.Replace("\r\n", "\n").Split('\n').
                                 Select(line => WhitespaceRegex().Replace(line, " ").TrimEnd(Wsp)).
                                 ToList();

                // Ignore all empty lines at the end of the body.
                while (lines.Count > 0 && lines[^1].Length == 0)
                    lines.RemoveAt(lines.Count - 1);

                // An empty relaxed body canonicalizes to the empty string.
                return lines.Count == 0 ? "" : String.Join("\r\n", lines) + "\r\n";

            }
            else
            {

                var result = body.Replace("\r\n", "\n").Replace("\r", "\n").Replace("\n", "\r\n");

                // An empty simple body canonicalizes to a single CRLF.
                if (result.Length == 0)
                    return "\r\n";

                // §3.4.3: "ignores all empty lines at the end of the message body. An empty line is
                // a line of zero length after removal of the line terminator" - compared ordinal.
                // EndsWith(String) compares under the current culture, which leaves out what has
                // no weight in its collation: a last line of a control character - a DOS
                // end-of-file, an ESC, a DEL, text by RFC 5322 §3.5 - was taken for an empty one.
                // They are counted first and cut off once: cut off one by one, the body is copied
                // for each of them, and whoever has a DKIM key in the DNS can send millions.
                var end = result.Length;

                while (end >= 4 && result.AsSpan(end - 4, 4).SequenceEqual("\r\n\r\n"))
                    end -= 2;

                result = result[..end];

                if (!result.EndsWith("\r\n", StringComparison.Ordinal))
                    result += "\r\n";

                return result;

            }

        }

        #endregion

        #region BuildHeaderHashInput(fields, signedHeaderNames, dkimSignatureField, method)

        /// <summary>
        /// Build the header hashing input: each header named in h= (selected bottom-up per
        /// name, RFC 6376 §5.4.2) canonicalized and CRLF-terminated, followed by the
        /// DKIM-Signature field with its b= value removed and NO trailing CRLF.
        /// Names in h= with no (remaining) matching field contribute nothing (§3.7).
        /// </summary>
        public static String BuildHeaderHashInput(List<DkimHeaderField>  fields,
                                                  IEnumerable<String>    signedHeaderNames,
                                                  DkimHeaderField        dkimSignatureField,
                                                  String                 method)
        {

            var sb = new StringBuilder();

            // The fields of each name, the last one on top. The sender chooses both how many names
            // h= has and how many fields the message: the fields are not gone through for each name.
            var remaining = new Dictionary<String, Stack<DkimHeaderField>>(StringComparer.OrdinalIgnoreCase);

            foreach (var field in fields)
            {

                if (!remaining.TryGetValue(field.Name, out var ofThisName))
                    remaining.Add(field.Name, ofThisName = new Stack<DkimHeaderField>());

                ofThisName.Push(field);

            }

            foreach (var rawName in signedHeaderNames)
            {

                var name = rawName.Trim();
                if (name.Length == 0)
                    continue;

                // Take instances from the bottom of the header block upward.
                if (remaining.TryGetValue(name, out var instances) && instances.TryPop(out var instance))
                    sb.Append(CanonicalizeHeader(instance, method)).Append("\r\n");

            }

            sb.Append(CanonicalizeHeader(RemoveSignatureValue(dkimSignatureField), method));
            return sb.ToString();

        }

        #endregion

        #region RemoveSignatureValue(field)

        /// <summary>
        /// Return the DKIM-Signature field with the value of its b= tag removed (tag-boundary
        /// aware, so a "b=" substring inside e.g. the bh= base64 is never touched). The tags
        /// of a tag-list come in any order (RFC 6376 §3.2), and the signature is computed
        /// "with the value of the "b=" tag (including all surrounding whitespace) deleted"
        /// (§3.7) - wherever b= stands, also as the first tag of the value.
        /// </summary>
        public static DkimHeaderField RemoveSignatureValue(DkimHeaderField field)
        {

            // On the value alone: there "^" is the start of the first tag, not of the name.
            var colon    = field.RawField.IndexOf(':');
            var rawValue = BValueRegex().Replace(colon >= 0 ? field.RawField[(colon + 1)..] : field.RawValue, "$1$2");
            var rawField = colon >= 0 ? field.RawField[..(colon + 1)] + rawValue : rawValue;

            return new DkimHeaderField(field.Name, rawValue, rawField);

        }

        #endregion


        #region ParseMethods(c)

        /// <summary>
        /// The header and the body canonicalization of a c= tag, of a DKIM-Signature or of an
        /// ARC-Message-Signature (RFC 8617 §4.1.2: "syntactically and semantically identical to a
        /// DKIM-Signature header field"), or of a signer's configuration. RFC 6376 §3.5: "If only
        /// one algorithm is named, that algorithm is used for the header and "simple" is used for
        /// the body. For example, "c=relaxed" is treated the same as "c=relaxed/simple"" - and
        /// "If no canonicalization algorithm is specified, the Signer MUST use "simple/simple"".
        /// </summary>
        /// <param name="c">The value of the c= tag; null or empty if there is none.</param>
        public static (String Header, String Body) ParseMethods(String? c)
        {

            if (String.IsNullOrWhiteSpace(c))
                return ("simple", "simple");

            var parts = c.Split('/');

            return (parts[0].Trim().ToLowerInvariant(),
                    parts.Length > 1 ? parts[1].Trim().ToLowerInvariant() : "simple");

        }

        #endregion

        #region SameBase64(a, b)

        /// <summary>
        /// Whether two values of a base64string - a bh= as a signature has it and a body hash as
        /// computed - are the same. RFC 6376 §3.5, bh=: "Whitespace is ignored in this value and
        /// MUST be ignored when reassembling the original signature"; base64string is
        /// ALPHADIGITPS *([FWS] ALPHADIGITPS) (§2.4), and a signer may fold it.
        /// </summary>
        public static Boolean SameBase64(String a, String b)
            => String.Equals(FwsRegex().Replace(a, ""), FwsRegex().Replace(b, ""), StringComparison.Ordinal);

        #endregion


        /// <summary>
        /// WSP: "SP / HTAB" (RFC 6376 §2.8, RFC 5234 Appendix B.1).
        /// </summary>
        private static readonly Char[] Wsp = [ ' ', '\t' ];

        private static String Unfold(String value)
            => value.Replace("\r\n", "").Replace("\n", "");

        [GeneratedRegex(@"[ \t\r\n]+")]
        private static partial Regex FwsRegex();

        [GeneratedRegex(@"[ \t]+")]
        private static partial Regex WhitespaceRegex();

        // The b= tag only at a tag boundary (start of the value or after ';'); keeps "b=", drops its value.
        [GeneratedRegex(@"(^|;)(\s*b\s*=)[^;]*")]
        private static partial Regex BValueRegex();

    }

}
