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

using System.Text;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// A pragmatic RFC 5322 address-list parser: extracts the addr-specs (local@domain)
    /// from a From/To/Cc-style header value. Handles display names, angle addresses,
    /// quoted local-parts, domain-literals, comments, groups, and commas inside quotes
    /// or angle brackets. Bare hosts without a dot (e.g. "user@localhost") are accepted.
    /// </summary>
    public static class MailAddressParser
    {

        /// <summary>
        /// Parse a header value and return the first addr-spec, or null.
        /// </summary>
        public static String? ParseSingle(String headerValue)
            => ParseAddressList(headerValue).FirstOrDefault();

        /// <summary>
        /// Parse a header value into its list of addr-specs (order preserved).
        /// </summary>
        public static List<String> ParseAddressList(String headerValue)
        {

            var result = new List<String>();
            if (String.IsNullOrWhiteSpace(headerValue))
                return result;

            var withoutComments = StripComments(headerValue);

            foreach (var mailbox in SplitTopLevel(withoutComments, ','))
            {
                var addr = TryExtractAddrSpec(mailbox);
                if (addr is not null)
                    result.Add(addr);
            }

            return result;

        }


        #region (private) Mailbox -> addr-spec

        private static String? TryExtractAddrSpec(String mailbox)
        {

            // name-addr: use the content of the (last) angle-addr "<addr-spec>" - its "<" and its
            // ">" outside the quoted-strings of the display-name and the local-part, and outside a
            // domain-literal. RFC 5322 §3.2.4: qtext = %d33 / %d35-91 / %d93-126 - "<" and ">"
            // among it, as in dtext (§3.4.1): "a<b"@example.org is an addr-spec, not the start
            // of an angle-addr.
            var lt = IndexOfUnquoted(mailbox, '<', Last: true);
            if (lt >= 0)
            {
                var gt    = IndexOfUnquoted(mailbox, '>', lt + 1);
                var inner = gt > lt ? mailbox[(lt + 1)..gt] : mailbox[(lt + 1)..];
                return CleanAddrSpec(inner);
            }

            // bare addr-spec: drop a leading group-name ("Group:") and a trailing ';'.
            var s     = mailbox;
            var colon = FindTopLevelColon(s);
            if (colon >= 0)
                s = s[(colon + 1)..];

            return CleanAddrSpec(s.Trim().TrimEnd(';'));

        }

        private static String? CleanAddrSpec(String s)
        {

            // RFC 5322 §4.4: the obsolete addr-spec has CFWS around its words and dots
            // ("jdoe@machine.  example"), and §4: obsolete forms "MUST be accepted and
            // parsed by a conformant receiver".
            s = NormalizeAddrSpec(s);

            // An obsolete source route ("@relay:joe@example.org") means only the part
            // after the colon (RFC 5322 §4.4, obs-route).
            if (s.StartsWith('@') && s.IndexOf(':') is var routeEnd and > 0)
                s = s[(routeEnd + 1)..].Trim();

            if (s.Length == 0)
                return null;

            var at = FindSeparatorAt(s);
            if (at <= 0 || at >= s.Length - 1)
                return null;

            var local  = s[..at].     Trim();
            var domain = s[(at + 1)..].Trim();

            if (!IsPlausibleLocalPart(local) || !IsPlausibleDomain(domain))
                return null;

            return $"{local}@{domain}";

        }

        #endregion

        #region (private) Validation

        private static Boolean IsPlausibleLocalPart(String local)
        {

            if (local.Length == 0)
                return false;

            // quoted-string local part, e.g. "john doe"
            if (local.Length >= 2 && local[0] == '"' && local[^1] == '"')
                return true;

            // dot-atom: reject only embedded whitespace (allows +, ., _, -, etc.)
            foreach (var c in local)
                if (Char.IsWhiteSpace(c))
                    return false;

            return true;

        }

        // RFC 5322 §3.4.1: domain = dot-atom / domain-literal / obs-domain - any dot-atom, and no host
        // name only: "ceo@x_y.example.org" is an address in a message, and its author domain is below
        // example.org, under its DMARC policy (RFC 9989 §4.10.1). Taken for no address, the message
        // had no author domain, and "p=reject" was nobody's. What the DNS has no name for has no
        // record of its own; the domains above it may. What an envelope may hold is another question
        // (RFC 5321 §4.1.2, SmtpPath).
        private static Boolean IsPlausibleDomain(String domain)
        {

            // domain-literal, e.g. [192.0.2.1] or [IPv6:2001:db8::1]
            if (domain.Length > 2 && domain[0] == '[' && domain[^1] == ']')
                return true;

            var d = domain.TrimEnd('.');   // tolerate a single trailing dot (FQDN)

            return d.Split('.').All(atom => atom.Length > 0 && atom.All(IsAtext));

        }

        // RFC 5322 §3.2.3: atext; RFC 6532 §3.2: atext =/ UTF8-non-ascii.
        private static Boolean IsAtext(Char Character)
            => Char.IsAsciiLetterOrDigit(Character) || "!#$%&'*+-/=?^_`{|}~".Contains(Character) || (Character > '\x7F' && !Char.IsWhiteSpace(Character) && !Char.IsControl(Character));

        #endregion

        #region (private) Scanning helpers

        // Split at the separator only at the top level (not inside quotes, angle brackets,
        // parentheses, or domain-literal brackets). RFC 5322 §3.2.2: in a comment a quotation
        // mark is ctext - (6'2" tall) opens no quoted-string - and a quoted-pair one character,
        // "\(" no comment in the comment; as StripComments has it.
        internal static List<String> SplitTopLevel(String s, Char sep)
        {

            var parts   = new List<String>();
            var sb      = new StringBuilder();
            var inQuote = false;
            int paren = 0, angle = 0, bracket = 0;

            for (var i = 0; i < s.Length; i++)
            {
                var c = s[i];

                if (inQuote)
                {
                    sb.Append(c);
                    if (c == '\\' && i + 1 < s.Length) { sb.Append(s[++i]); continue; }
                    if (c == '"') inQuote = false;
                    continue;
                }

                if (paren > 0)
                {
                    sb.Append(c);
                    if      (c == '\\' && i + 1 < s.Length) sb.Append(s[++i]);
                    else if (c == '(')  paren++;
                    else if (c == ')')  paren--;
                    continue;
                }

                switch (c)
                {
                    case '"': inQuote = true;                sb.Append(c); break;
                    case '(': paren++;                       sb.Append(c); break;
                    case '<': angle++;                       sb.Append(c); break;
                    case '>': if (angle   > 0) angle--;      sb.Append(c); break;
                    case '[': bracket++;                     sb.Append(c); break;
                    case ']': if (bracket > 0) bracket--;    sb.Append(c); break;
                    default:
                        if (c == sep && angle == 0 && bracket == 0)
                        {
                            parts.Add(sb.ToString());
                            sb.Clear();
                        }
                        else
                            sb.Append(c);
                        break;
                }
            }

            if (sb.Length > 0)
                parts.Add(sb.ToString());

            return parts;

        }

        // Remove RFC 5322 comments (nested parentheses), honoring quoted strings and escapes -
        // and leave a space for each, where words must stay two.
        internal static String StripComments(String s, Boolean ASpaceForEach = false)
        {

            var sb      = new StringBuilder(s.Length);
            var inQuote = false;
            var depth   = 0;

            for (var i = 0; i < s.Length; i++)
            {
                var c = s[i];

                if (inQuote)
                {
                    sb.Append(c);
                    if (c == '\\' && i + 1 < s.Length) { sb.Append(s[++i]); continue; }
                    if (c == '"') inQuote = false;
                    continue;
                }

                if (depth > 0)
                {
                    if (c == '\\' && i + 1 < s.Length) { i++; continue; }
                    if (c == '(') depth++;
                    else if (c == ')' && --depth == 0 && ASpaceForEach) sb.Append(' ');
                    continue;
                }

                if (c == '"') { inQuote = true; sb.Append(c); }
                else if (c == '(') depth++;
                else sb.Append(c);
            }

            return sb.ToString();

        }

        /// <summary>
        /// An addr-spec - or a msg-id's id-left "@" id-right, which in its obsolete form
        /// is one (RFC 5322 §4.5.4) - as RFC 5322 reads it: without its comments and
        /// without the white space the obsolete syntax allows around its words, dots and
        /// "@" (§4.4: obs-local-part = word *("." word), obs-domain = atom *("." atom),
        /// atoms and words with [CFWS] around them). Appendix A.6.3:
        /// "jdoe@machine(comment).  example" is jdoe@machine.example. Quoted strings
        /// and domain literals are kept as they are; two words with only white space
        /// between them stay two, which no address is.
        /// </summary>
        internal static String NormalizeAddrSpec(String s)
        {

            var sb      = new StringBuilder(s.Length);
            var spaced  = false;   // white space or a comment since the last character kept

            for (var i = 0; i < s.Length; i++)
            {

                var c = s[i];

                // A comment, with the comments nested in it, goes whole.
                if (c == '(')
                {

                    var depth = 1;

                    for (i++; i < s.Length && depth > 0; i++)
                    {
                        if      (s[i] == '\\') i++;
                        else if (s[i] == '(')  depth++;
                        else if (s[i] == ')')  depth--;
                    }

                    i--;
                    spaced = true;
                    continue;

                }

                if (c is ' ' or '\t' or '\r' or '\n')
                {
                    spaced = true;
                    continue;
                }

                if (c is '.' or '@')
                {
                    sb.Append(c);
                    spaced = false;
                    continue;
                }

                if (spaced && sb.Length > 0 && sb[^1] is not '.' and not '@')
                    sb.Append(' ');

                spaced = false;

                // A quoted-string or a domain-literal, escapes and all.
                if (c is '"' or '[')
                {

                    var close = c == '"' ? '"' : ']';

                    sb.Append(c);

                    for (i++; i < s.Length; i++)
                    {

                        sb.Append(s[i]);

                        if (s[i] == '\\' && i + 1 < s.Length)
                            sb.Append(s[++i]);

                        else if (s[i] == close)
                            break;

                    }

                    continue;

                }

                sb.Append(c);

            }

            return sb.ToString();

        }

        /// <summary>
        /// The index of the first - or the last - given character outside quoted-strings and
        /// domain-literals, from the start on; -1 without one.
        /// </summary>
        private static Int32 IndexOfUnquoted(String s, Char c, Int32 Start = 0, Boolean Last = false)
        {

            var found     = -1;
            var inQuote   = false;
            var inLiteral = false;

            for (var i = Start; i < s.Length; i++)
            {

                var ch = s[i];

                if (inQuote || inLiteral)
                {
                    if      (ch == '\\')                   i++;
                    else if (inQuote   && ch == '"')       inQuote   = false;
                    else if (inLiteral && ch == ']')       inLiteral = false;
                    continue;
                }

                if      (ch == '"')  inQuote   = true;
                else if (ch == '[')  inLiteral = true;
                else if (ch == c)
                {
                    if (!Last)
                        return i;
                    found = i;
                }

            }

            return found;

        }

        // First ':' at the top level (not inside quotes / brackets / angle brackets).
        private static int FindTopLevelColon(String s)
        {

            var inQuote = false;
            int angle = 0, bracket = 0;

            for (var i = 0; i < s.Length; i++)
            {
                var c = s[i];

                if (inQuote)
                {
                    if (c == '\\') { i++; continue; }
                    if (c == '"') inQuote = false;
                    continue;
                }

                switch (c)
                {
                    case '"': inQuote = true;              break;
                    case '<': angle++;                     break;
                    case '>': if (angle   > 0) angle--;    break;
                    case '[': bracket++;                   break;
                    case ']': if (bracket > 0) bracket--;  break;
                    case ':': if (angle == 0 && bracket == 0) return i; break;
                }
            }

            return -1;

        }

        // Index of the '@' separating local-part and domain (first one outside quotes).
        private static int FindSeparatorAt(String s)
        {

            var inQuote = false;

            for (var i = 0; i < s.Length; i++)
            {
                var c = s[i];

                if (inQuote)
                {
                    if (c == '\\') { i++; continue; }
                    if (c == '"') inQuote = false;
                    continue;
                }

                if (c == '"') inQuote = true;
                else if (c == '@') return i;
            }

            return -1;

        }

        #endregion

    }

}
