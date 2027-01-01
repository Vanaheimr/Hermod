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

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// The paths of MAIL and RCPT as RFC 5321 §4.1.2 has them:
    /// <code>
    /// Reverse-path   = Path / "&lt;&gt;"
    /// Forward-path   = Path
    /// Path           = "&lt;" [ A-d-l ":" ] Mailbox "&gt;"
    /// A-d-l          = At-domain *( "," At-domain )
    /// Mailbox        = Local-part "@" ( Domain / address-literal )
    /// Local-part     = Dot-string / Quoted-string
    /// </code>
    /// A Quoted-string may hold any ASCII graphic or space (qtextSMTP) - an "@", a "&gt;" - and a
    /// backslash quotes the character after it (quoted-pairSMTP). The source route "MUST BE
    /// accepted, SHOULD NOT be generated, and SHOULD be ignored". A local part is a Dot-string or a
    /// Quoted-string, a domain is a Domain, and a domain in brackets is an address-literal (§4.1.3,
    /// <see cref="AddressLiteral"/>) - or the path is none (<see cref="IsMailbox"/>).
    /// </summary>
    public static class SmtpPath
    {

        // At-domain = "@" Domain: a name, or an address literal, of the hosts the route names.
        private static readonly Regex SourceRoute = new (@"^@[^\s@,:<>""]+(?:,@[^\s@,:<>""]+)*$", RegexOptions.CultureInvariant);

        /// <summary>
        /// RFC 5321 §4.5.3.1.3: "The maximum total length of a reverse-path or forward-path is 256
        /// octets (including the punctuation and element separators)".
        /// </summary>
        public const Int32 MaxPathOctets = 256;


        /// <summary>
        /// Whether the path of a mailbox - "&lt;", the mailbox, "&gt;", its source route left out as
        /// it is ignored - is longer than RFC 5321 §4.5.3.1.3 allows. A longer one goes whole into
        /// the Return-Path, the Received field and the reports of a message, and makes lines there
        /// that RFC 5322 §2.1.1 forbids; §4.5.3.1.9 has the answer to it: "501 Path too long".
        /// </summary>
        /// <param name="Mailbox">The mailbox, as <see cref="TryParse"/> gives it; "" for "&lt;&gt;".</param>
        public static Boolean IsTooLong(String Mailbox)
            => Encoding.UTF8.GetByteCount(Mailbox) + 2 > MaxPathOctets;


        /// <summary>
        /// Whether a mailbox has an ASCII control character in it - one of decimal 0 to 31, or 127.
        /// RFC 5321 §4.1.2: "These characters MUST NOT be used in MAIL or RCPT commands or other
        /// commands that require mailbox names"; §2.3.8: "SMTP client implementations MUST NOT
        /// transmit these characters except when they are intended as line terminators". No
        /// encoding carries one in a mailbox - qtextSMTP and quoted-pairSMTP are %d32-126 -, and a
        /// client that put a CR LF between "&lt;" and "&gt;" would end its command there and make a
        /// command of its own of what follows.
        /// </summary>
        /// <param name="Mailbox">A mailbox, as a client is to put it into MAIL or RCPT.</param>
        public static Boolean HasControlCharacter(String Mailbox)
            => Mailbox.Any(character => character < ' ' || character == '\x7F');


        /// <summary>
        /// The path and the parameters of a MAIL or RCPT argument - "FROM:&lt;path&gt; parameters"
        /// or "TO:&lt;path&gt; parameters".
        /// </summary>
        /// <param name="Argument">What follows the command verb.</param>
        /// <param name="Keyword">"FROM:" or "TO:", without regard to case.</param>
        /// <param name="Mailbox">The mailbox, without its source route; "" for "&lt;&gt;".</param>
        /// <param name="Parameters">What follows the path, trimmed.</param>
        /// <returns>False when the argument is no path: no "&lt;", no "&gt;" after the mailbox, an unclosed quoted string, a malformed route, a mailbox that is none (<see cref="IsMailbox"/>) - a local part that is no Dot-string or Quoted-string, a domain that is no Domain, a domain in brackets that is no address literal -, except "&lt;Postmaster&gt;" in RCPT.</returns>
        public static Boolean TryParse(String      Argument,
                                       String      Keyword,
                                       out String  Mailbox,
                                       out String  Parameters)
        {

            Mailbox     = "";
            Parameters  = "";

            if (!Argument.StartsWith(Keyword, StringComparison.OrdinalIgnoreCase))
                return false;

            // §3.3 has no space after the colon; clients that write one are many, and taken.
            var position = Keyword.Length;
            while (position < Argument.Length && Argument[position] is ' ' or '\t')
                position++;

            if (position >= Argument.Length || Argument[position] != '<')
                return false;

            var start   = ++position;
            var quoted  = false;

            for (; position < Argument.Length; position++)
            {

                var character = Argument[position];

                if (quoted)
                {
                    if      (character == '\\') position++;       // quoted-pairSMTP: the next one is taken as it is
                    else if (character == '"')  quoted = false;
                }

                else if (character == '"')
                    quoted = true;

                else if (character == '>')
                    break;

            }

            if (position >= Argument.Length)
                return false;

            var path    = Argument[start..position];
            Parameters  = Argument[(position + 1)..].Trim();

            // [ A-d-l ":" ] - recognized, and ignored.
            if (path.StartsWith('@'))
            {

                var colon = path.IndexOf(':');

                if (colon < 0 || !SourceRoute.IsMatch(path[..colon]))
                    return false;

                path = path[(colon + 1)..];

            }

            // Reverse-path = Path / "<>"; and §4.1.1.3: "RCPT TO:" ( "<Postmaster@" Domain ">" /
            // "<Postmaster>" / Forward-path ) - the postmaster alone goes without a domain, and only
            // in RCPT. Every other path is a Mailbox of §4.1.2, or none: a relay queues a message
            // for a mailbox that is none - for a host no name of the grammar names, for a local
            // part no mailbox has -, and bounces it afterwards.
            // "<>" is no Mailbox, and is given as "" - RCPT says what it makes of one.
            var isPostmaster = Keyword.Equals("TO:", StringComparison.OrdinalIgnoreCase) &&
                               path.   Equals("Postmaster", StringComparison.OrdinalIgnoreCase);

            if (path.Length > 0 && !isPostmaster && !IsMailbox(path))
                return false;

            Mailbox = path;
            return true;

        }


        /// <summary>
        /// Whether a mailbox is one of RFC 5321 §4.1.2:
        /// <code>
        /// Mailbox        = Local-part "@" ( Domain / address-literal )
        /// Local-part     = Dot-string / Quoted-string
        /// Dot-string     = Atom *("."  Atom)
        /// Atom           = 1*atext
        /// Quoted-string  = DQUOTE *QcontentSMTP DQUOTE
        /// Domain         = sub-domain *("." sub-domain)
        /// sub-domain     = Let-dig [Ldh-str]
        /// </code>
        /// atext is that of RFC 5322 §3.2.3; RFC 6531 §3.3 adds UTF8-non-ascii to atext and to
        /// qtextSMTP, and U-labels to sub-domain - whether the session allows them is for SMTPUTF8
        /// to say, not the grammar. A domain with a bracket is an address literal of §4.1.3 (<see
        /// cref="AddressLiteral"/>), or nothing.
        /// </summary>
        /// <param name="Mailbox">A mailbox, without "&lt;", "&gt;" and a source route.</param>
        public static Boolean IsMailbox(String Mailbox)
        {

            var at = EndOfLocalPart(Mailbox);

            if (at < 0)
                return false;

            var localPart  = Mailbox[..at];
            var domain     = Mailbox[(at + 1)..];

            return (localPart.StartsWith('"') ? IsQuotedString(localPart) : IsDotString(localPart)) &&
                   (domain.   StartsWith('[') ? AddressLiteral.IsValid(domain) : IsDomain(domain));

        }

        // Dot-string = Atom *("."  Atom): no empty atom - no dot first, last or after another.
        private static Boolean IsDotString(String LocalPart)
            => LocalPart.Split('.').All(atom => atom.Length > 0 && atom.All(IsAtext));

        // RFC 5322 §3.2.3: atext = ALPHA / DIGIT / "!" / "#" / "$" / "%" / "&" / "'" / "*" / "+" /
        // "-" / "/" / "=" / "?" / "^" / "_" / "`" / "{" / "|" / "}" / "~"; RFC 6531 §3.3: atext =/
        // UTF8-non-ascii.
        private static Boolean IsAtext(Char Character)
            => Char.IsAsciiLetterOrDigit(Character) || "!#$%&'*+-/=?^_`{|}~".Contains(Character) || Character > '\x7F';

        // Quoted-string = DQUOTE *QcontentSMTP DQUOTE, QcontentSMTP = qtextSMTP / quoted-pairSMTP,
        // qtextSMTP = %d32-33 / %d35-91 / %d93-126 (=/ UTF8-non-ascii, RFC 6531 §3.3),
        // quoted-pairSMTP = %d92 %d32-126.
        private static Boolean IsQuotedString(String LocalPart)
        {

            if (LocalPart.Length < 2 || LocalPart[0] != '"' || LocalPart[^1] != '"')
                return false;

            for (var position = 1; position < LocalPart.Length - 1; position++)
            {

                var character = LocalPart[position];

                if (character == '\\')
                {
                    position++;
                    if (position >= LocalPart.Length - 1 || LocalPart[position] is < ' ' or > '~')
                        return false;
                }

                else if (character == '"' || character < ' ' || character == '\x7F')
                    return false;

            }

            return true;

        }

        // Domain = sub-domain *("." sub-domain), sub-domain = Let-dig [Ldh-str], Let-dig = ALPHA /
        // DIGIT, Ldh-str = *( ALPHA / DIGIT / "-" ) Let-dig; RFC 6531 §3.3: sub-domain =/ U-label -
        // label by label: one in ASCII is LDH, one with more is a U-label (RFC 5890 §2.3.2.1) whose
        // A-label is. Not the domain a mapping of user input makes of the whole: "hermod。test",
        // "ｈｅｒｍｏｄ.test" and "BÜCHER.test" name no domain, and none is "hermod.test" or
        // "bücher.test" (RFC 5891 §5.4: such labels "MUST be rejected prior to DNS lookup").
        private static Boolean IsDomain(String Domain)
            => Domain.Length > 0 &&
               Domain.Split('.').All(label => label.All(Char.IsAscii)
                                                  ? IsLdhLabel(label)
                                                  : Idna.IsULabel(label) && IsLdhLabel(Idna.ToAscii(label)));

        // RFC 5321 §2.3.5: the components of a domain name are labels of RFC 1035, and "Only
        // resolvable, fully-qualified domain names (FQDNs) are permitted when domain names are used
        // in SMTP"; RFC 1035 §2.3.4: "labels 63 octets or less" - a longer one is in no DNS, and no
        // query can ask for it: a message queued for it would be tried again, and never delivered.
        // RFC 5890 §2.3.1: an LDH label - an A-label too -, "Like all DNS labels, its total length
        // must not exceed 63 octets".
        internal const Int32 MaxLabelOctets = 63;

        private static Boolean IsLdhLabel(String Label)
            => Label.Length > 0 &&
               Label.Length <= MaxLabelOctets &&
               Label[0]  != '-' &&
               Label[^1] != '-' &&
               Label.All(character => Char.IsAsciiLetterOrDigit(character) || character == '-');


        /// <summary>
        /// The domain of a mailbox: what follows the "@" that ends its local part - a quoted local
        /// part may hold one of its own. "" when there is none.
        /// </summary>
        public static String DomainOf(String Mailbox)
        {
            var at = EndOfLocalPart(Mailbox);
            return at >= 0 ? Mailbox[(at + 1)..] : "";
        }

        /// <summary>
        /// The local part of a mailbox, quotes and all; the mailbox itself when it has no domain.
        /// </summary>
        public static String LocalPartOf(String Mailbox)
        {
            var at = EndOfLocalPart(Mailbox);
            return at >= 0 ? Mailbox[..at] : Mailbox;
        }

        /// <summary>
        /// The local part of a mailbox as the name it is: a Quoted-string without its DQUOTEs, each
        /// quoted-pair the character it quotes; a Dot-string as it is. RFC 5321 §4.1.2: "For any
        /// purposes that require generating or comparing Local-parts (e.g., to specific mailbox
        /// names), all quoted forms MUST be treated as equivalent"; RFC 5322 §3.2.4: "neither the
        /// optional CFWS outside of the quote characters nor the quote characters themselves are
        /// part of the quoted-string", and the "\" of a quoted-pair is semantically "invisible".
        /// postmaster, "postmaster" and "post\master" are one name.
        /// </summary>
        public static String UnquotedLocalPartOf(String Mailbox)
        {

            var localPart = LocalPartOf(Mailbox);

            if (localPart.Length < 2 || localPart[0] != '"' || localPart[^1] != '"')
                return localPart;

            var name = new StringBuilder(localPart.Length);

            for (var position = 1; position < localPart.Length - 1; position++)
            {

                // quoted-pairSMTP: the backslash is none of the name, what it quotes is.
                if (localPart[position] == '\\' && position + 1 < localPart.Length - 1)
                    position++;

                name.Append(localPart[position]);

            }

            return name.ToString();

        }

        /// <summary>
        /// Where the "@" after the local part is, or -1.
        /// </summary>
        private static Int32 EndOfLocalPart(String Mailbox)
        {

            if (!Mailbox.StartsWith('"'))
            {
                var at = Mailbox.IndexOf('@');
                return at > 0 ? at : -1;
            }

            for (var position = 1; position < Mailbox.Length; position++)
            {

                if (Mailbox[position] == '\\')
                {
                    position++;
                    continue;
                }

                if (Mailbox[position] == '"')
                    return position + 1 < Mailbox.Length && Mailbox[position + 1] == '@' ? position + 1 : -1;

            }

            return -1;

        }

    }

}
