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
using System.Text.RegularExpressions;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Mail
{

    /// <summary>
    /// A mailbox as an address header names it: the address, and the name of
    /// whoever has it, decoded - "Jörg Müller" of
    /// "=?UTF-8?Q?J=C3=B6rg_M=C3=BCller?= &lt;joerg@example.org&gt;".
    /// </summary>
    /// <param name="Name">The display name, or null when there is none.</param>
    /// <param name="Address">The addr-spec, local@domain.</param>
    public sealed record MailboxAddress(String?  Name,
                                        String   Address)
    {

        #region Data

        private static readonly Regex Whitespace = new (@"\s+", RegexOptions.CultureInvariant);

        #endregion


        #region (static) ParseList(HeaderValue)

        /// <summary>
        /// The mailboxes of an address header - From, To, Cc, Reply-To - in their
        /// order. Groups ("Team: a@x, b@y;") are flattened into their members, an
        /// empty group ("undisclosed-recipients:;") into nothing.
        /// </summary>
        /// <remarks>
        /// The splitting is <see cref="MailAddressParser"/>'s, which knows that a
        /// comma inside quotes, angle brackets or a comment separates nothing:
        /// "Müller, Jörg" &lt;j@x&gt; is one mailbox. The name comes from the display
        /// name, unquoted and with its encoded words decoded, or - in the old form
        /// "joerg@example.org (Jörg Müller)" - from the comment.
        /// </remarks>
        /// <param name="HeaderValue">The raw header value.</param>
        public static IReadOnlyList<MailboxAddress> ParseList(String? HeaderValue)
        {

            var result = new List<MailboxAddress>();

            if (String.IsNullOrWhiteSpace(HeaderValue))
                return result;

            foreach (var piece in MailAddressParser.SplitTopLevel(HeaderValue, ','))
            {

                var mailbox = piece;

                // A group's name ends at its colon, the group at its semicolon - what
                // follows that is CFWS: "(the end of the group)" of Appendix A.5.
                var colon      = FirstTopLevel(mailbox, ':');

                if (colon >= 0)
                    mailbox = mailbox[(colon + 1)..];

                var semicolon  = FirstTopLevel(mailbox, ';');

                if (semicolon >= 0)
                    mailbox = mailbox[..semicolon];

                mailbox = mailbox.Trim();

                if (mailbox.Length == 0)
                    continue;

                if (Parse(mailbox) is { } address)
                    result.Add(address);

            }

            return result;

        }

        #endregion

        #region (internal static) HasGroup(Element)

        /// <summary>
        /// Whether an element of an address-list begins a group: a display-name, and a colon.
        /// </summary>
        internal static Boolean HasGroup(String Element)
            => FirstTopLevel(Element, ':') >= 0;

        #endregion

        #region (static) Parse(Mailbox)

        /// <summary>
        /// One mailbox: name-addr ("Name &lt;a@b&gt;") or a bare addr-spec, or null when
        /// there is no address in it.
        /// </summary>
        /// <remarks>
        /// RFC 5322 §3.4: angle-addr = [CFWS] "&lt;" addr-spec "&gt;" [CFWS] - a comment
        /// is CFWS wherever it is, never a mailbox: the "&lt;" of
        /// "a@evil.example (&lt;ceo@company.example&gt;)" is in a comment, and the
        /// mailbox is a@evil.example, as for every RFC 5322 reader and for
        /// <see cref="MailAddressParser"/>, which the DMARC check uses. Comments and
        /// the obsolete white space inside the addr-spec (§4.4, Appendix A.5 and
        /// A.6.3) are no part of the address either.
        /// </remarks>
        public static MailboxAddress? Parse(String Mailbox)
        {

            var lt = LastTopLevel(Mailbox, '<');

            if (lt >= 0)
            {

                var gt       = FirstTopLevel(Mailbox, '>', lt + 1);
                var address  = MailAddressParser.NormalizeAddrSpec(gt > lt ? Mailbox[(lt + 1)..gt] : Mailbox[(lt + 1)..]);

                // A source route ("<@relay:joe@example.org>") is obsolete and means
                // only the part after the colon - with the white space around it, as any
                // (§4.4: obs-angle-addr = [CFWS] "<" obs-route addr-spec ">" [CFWS]).
                if (address.StartsWith('@') && address.IndexOf(':') is var routeEnd and > 0)
                    address = address[(routeEnd + 1)..].Trim();

                if (address.Length == 0)
                    return null;

                return new MailboxAddress(DisplayName(Mailbox[..lt]), address);

            }

            var comment  = FirstComment(Mailbox);
            var bare     = MailAddressParser.NormalizeAddrSpec(Mailbox);

            if (!bare.Contains('@'))
                return null;

            // The old form "joerg@example.org (Jörg Müller)" names its mailbox in the
            // comment - but a comment that holds an address does not name this one.
            return new MailboxAddress(comment is not null && !comment.Contains('@') ? Collapsed(comment) : null, bare);

        }

        #endregion


        #region (private static) DisplayName(Phrase)

        /// <summary>
        /// A phrase as a person reads it: comments out, quotes and their escapes gone,
        /// encoded words decoded, white space collapsed - or null when nothing is left.
        /// </summary>
        /// <remarks>
        /// The comments go first, while the quotes still say where they cannot be: RFC
        /// 5322 §3.2.2, "Strings of characters enclosed in parentheses are considered
        /// comments so long as they do not appear within a "quoted-string"" -
        /// "Smith (Sales)" is Smith (Sales), and Smith (Sales) is Smith. Each leaves a space: a
        /// comment is CFWS, and what stands on both sides of it are two words (§3.2.3, atom).
        /// </remarks>
        private static String? DisplayName(String Phrase)
        {

            // Encoded words are decoded inside quotes too: RFC 2047 §5 forbids them
            // there, and mail programs write them there anyway.
            return Collapsed(Unquote(MailAddressParser.StripComments(Phrase, ASpaceForEach: true)));

        }

        // Its encoded words decoded, its white space collapsed - or null when nothing is left.
        private static String? Collapsed(String Text)
        {

            var name = Whitespace.Replace(EncodedWords.Decode(Text), " ").Trim();

            return name.Length > 0
                       ? name
                       : null;

        }

        #endregion

        #region (internal static) Unquote(Phrase)

        /// <summary>
        /// A phrase with the quotes of its words gone: RFC 5322 §3.2.5, phrase = 1*word,
        /// word = atom / quoted-string - every word may be quoted, not only a phrase
        /// that is one quoted string, and its quotes are no part of it (§3.2.4:
        /// "nor the quote characters themselves are part of the quoted-string").
        /// "Sales" "EU" is Sales EU, and so is Sales "EU".
        /// </summary>
        /// <remarks>
        /// Inside quotes a backslash makes the next character itself (§3.2.1,
        /// quoted-pair): "Sales \"EU\"" is Sales "EU".
        /// </remarks>
        internal static String Unquote(String Phrase)
        {

            var unquoted = new StringBuilder(Phrase.Length);
            var inQuote  = false;

            for (var i = 0; i < Phrase.Length; i++)
            {

                var c = Phrase[i];

                if (inQuote && c == '\\' && i + 1 < Phrase.Length)
                    unquoted.Append(Phrase[++i]);

                else if (c == '"')
                    inQuote = !inQuote;

                else
                    unquoted.Append(c);

            }

            return unquoted.ToString();

        }

        #endregion

        #region (private static) FirstTopLevel(Text, Character, Start = 0)

        /// <summary>
        /// The first of the given character outside quotes, angle brackets, domain
        /// literals and comments - the colon that ends a group's name, the semicolon
        /// that ends the group ("a@x (note: hi)" is no group), the "&gt;" that ends an
        /// angle-addr.
        /// </summary>
        private static Int32 FirstTopLevel(String  Text,
                                           Char    Character,
                                           Int32   Start   = 0)
        {

            var inQuote = false;
            Int32 angle = 0, bracket = 0, paren = 0;

            for (var i = Start; i < Text.Length; i++)
            {

                var c = Text[i];

                if (inQuote)
                {
                    if (c == '\\') { i++; continue; }
                    if (c == '"')  inQuote = false;
                    continue;
                }

                // In a comment a quoted-pair is one character, "\)" no end of it.
                if (paren > 0)
                {
                    if      (c == '\\') i++;
                    else if (c == '(')  paren++;
                    else if (c == ')')  paren--;
                    continue;
                }

                if (c == Character && angle == 0 && bracket == 0)
                    return i;

                switch (c)
                {
                    case '"': inQuote = true;              break;
                    case '<': angle++;                     break;
                    case '>': if (angle   > 0) angle--;    break;
                    case '[': bracket++;                   break;
                    case ']': if (bracket > 0) bracket--;  break;
                    case '(': paren++;                     break;
                }

            }

            return -1;

        }

        #endregion

        #region (private static) FirstComment(Text) / LastTopLevel(Text, Character)

        /// <summary>
        /// The text of the first comment, or null when there is none.
        /// </summary>
        /// <remarks>
        /// RFC 5322 §3.2.2: "the comment is what is contained between the two parentheses", a
        /// comment in it with its own; the backslash of a quoted-pair is no part of it, a
        /// quotation mark is - (6'2" tall) - and what stands in a quoted-string, the local-part
        /// "a(b)c", is no comment.
        /// </remarks>
        private static String? FirstComment(String Text)
        {

            var comment = new StringBuilder();
            var inQuote = false;
            var depth   = 0;

            for (var i = 0; i < Text.Length; i++)
            {

                var c = Text[i];

                if (depth == 0)
                {
                    if      (inQuote && c == '\\') i++;
                    else if (c == '"')             inQuote = !inQuote;
                    else if (c == '(' && !inQuote) depth++;
                    continue;
                }

                if (c == '\\' && i + 1 < Text.Length)
                {
                    comment.Append(Text[++i]);
                    continue;
                }

                if      (c == '(')                 depth++;
                else if (c == ')' && --depth == 0) return comment.ToString();

                comment.Append(c);

            }

            return null;

        }

        /// <summary>
        /// The last of the given character outside quotes and comments: a "&lt;" in a
        /// comment - "(sent via &lt;mallory@evil.example&gt;)" - starts no angle-addr.
        /// </summary>
        private static Int32 LastTopLevel(String Text, Char Character)
        {

            var found   = -1;
            var inQuote = false;
            var paren   = 0;

            for (var i = 0; i < Text.Length; i++)
            {

                var c = Text[i];

                if (inQuote)
                {
                    if (c == '\\') { i++; continue; }
                    if (c == '"')  inQuote = false;
                    continue;
                }

                if (paren > 0)
                {
                    if      (c == '\\') i++;
                    else if (c == '(')  paren++;
                    else if (c == ')')  paren--;
                    continue;
                }

                if (c == '"')
                    inQuote = true;

                else if (c == '(')
                    paren++;

                else if (c == Character)
                    found = i;

            }

            return found;

        }

        #endregion


        #region (override) ToString()

        public override String ToString()

            => Name is null
                   ? Address
                   : $"{Name} <{Address}>";

        #endregion

    }

}
