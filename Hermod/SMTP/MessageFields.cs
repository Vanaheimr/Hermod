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
    /// The Date, the Message-ID and the address fields of a message as RFC 5322 has them - what the
    /// server, as the Message Submission Agent, keeps of what its client gave (RFC 6409 §8.2, §8.3)
    /// and what it sends on (§4.2, §5.1) - and the header fields it takes out to put its own in
    /// their place.
    /// </summary>
    internal static class MessageFields
    {

        #region Date

        // RFC 5322 §3.3, with the comments taken out and the folding unfolded:
        //
        //   date-time   = [ day-of-week "," ] date time [CFWS]
        //   date        = day month year
        //   day         = ([FWS] 1*2DIGIT FWS) / obs-day
        //   year        = (FWS 4*DIGIT FWS) / obs-year
        //   time-of-day = hour ":" minute [ ":" second ]
        //   zone        = (FWS ( "+" / "-" ) 4DIGIT) / obs-zone
        //
        // The obsolete forms of §4.3 - a year of two or three digits, "GMT", "EST", a military zone,
        // no white space around the month (obs-day = [CFWS] 1*2DIGIT [CFWS]: "21Nov97") -
        // "MUST be accepted and parsed by a conformant receiver" (§4): a date an older client wrote
        // that way is kept, not taken for none.
        private static readonly Regex DateTimeSyntax = new (
            @"^(?:(?<dow>Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s*,\s*)?" +
            @"(?<day>[0-9]{1,2})\s*(?<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s*(?<year>[0-9]{2,})\s+" +
            @"(?<hour>[0-9]{2})\s*:\s*(?<minute>[0-9]{2})(?:\s*:\s*(?<second>[0-9]{2}))?\s*" +
            @"(?<zone>[+-][0-9]{4}|UT|GMT|[ECMP][SD]T|[A-IK-Z])$",
            RegexOptions.CultureInvariant | RegexOptions.IgnoreCase | RegexOptions.ExplicitCapture);

        private static readonly String[] MonthNames  = [ "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec" ];
        private static readonly String[] DayNames    = [ "sun", "mon", "tue", "wed", "thu", "fri", "sat" ];

        /// <summary>
        /// Whether the value of a Date field is a date-time of RFC 5322 §3.3 - in its syntax, and
        /// "semantically valid. That is, the day-of-week (if included) MUST be the day implied by
        /// the date, the numeric day-of-month MUST be between 1 and the number of days allowed for
        /// the specified month (in the specified year), the time-of-day MUST be in the range
        /// 00:00:00 through 23:59:60 [...], and the last two digits of the zone MUST be within the
        /// range 00 through 59" - in "any numeric year 1900 or later".
        /// </summary>
        public static Boolean IsDateTime(String Value)
        {

            var match = DateTimeSyntax.Match(WithoutComments(Value));
            if (!match.Success)
                return false;

            var digits = match.Groups["year"].Value.TrimStart('0');
            if (digits.Length > 4)
                return false;

            var year   = digits.Length == 0 ? 0 : Int32.Parse(digits, System.Globalization.CultureInfo.InvariantCulture);

            // RFC 5322 §4.3: "If a two digit year is encountered whose value is between 00 and 49,
            // the year is interpreted by adding 2000 [...] between 50 and 99, or any three digit
            // year is encountered, the year is interpreted by adding 1900."
            year = match.Groups["year"].Value.Length switch {
                       2 => year < 50 ? year + 2000 : year + 1900,
                       3 => year + 1900,
                       _ => year
                   };

            var month  = Array.IndexOf(MonthNames, match.Groups["month"].Value.ToLowerInvariant()) + 1;
            var day    = Int32.Parse(match.Groups["day"].   Value, System.Globalization.CultureInfo.InvariantCulture);
            var hour   = Int32.Parse(match.Groups["hour"].  Value, System.Globalization.CultureInfo.InvariantCulture);
            var minute = Int32.Parse(match.Groups["minute"].Value, System.Globalization.CultureInfo.InvariantCulture);
            var second = match.Groups["second"].Success ? Int32.Parse(match.Groups["second"].Value, System.Globalization.CultureInfo.InvariantCulture) : 0;
            var zone   = match.Groups["zone"].Value;

            if (year < 1900 || day < 1 || day > System.DateTime.DaysInMonth(year, month) ||
                hour > 23   || minute > 59 || second > 60 ||
                zone.Length == 5 && zone[3] > '5')
                return false;

            return !match.Groups["dow"].Success ||
                   match.Groups["dow"].Value.Equals(DayNames[(Int32) new System.DateTime(year, month, day).DayOfWeek], StringComparison.OrdinalIgnoreCase);

        }

        #endregion

        #region Message-ID

        // RFC 5322 §3.6.4, the comments taken out:
        //
        //   msg-id          = [CFWS] "<" id-left "@" id-right ">" [CFWS]
        //   id-left         = dot-atom-text / obs-id-left
        //   id-right        = dot-atom-text / no-fold-literal / obs-id-right
        //   no-fold-literal = "[" *dtext "]"
        //
        // with the quoted-string an obs-id-left (a local-part) may be, and - RFC 6532 §3.2 - the
        // UTF-8 that "atext =/ UTF8-non-ascii" and "dtext =/ UTF8-non-ascii" let in.
        private const String Atext = @"[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~\u0080-￿]";

        private static readonly Regex MsgIdSyntax = new (
            $@"^<(?:{Atext}+(?:\.{Atext}+)*|""(?:[^""\\\r\n]|\\[^\r\n])*"")@(?:{Atext}+(?:\.{Atext}+)*|\[[!-Z^-~\u0080-￿]*\])>$",
            RegexOptions.CultureInvariant);

        /// <summary>
        /// Whether the value of a Message-ID field is one msg-id of RFC 5322 §3.6.4.
        /// </summary>
        public static Boolean IsMessageId(String Value)
            => MsgIdSyntax.IsMatch(WithoutComments(Value));

        #endregion

        #region Address fields

        /// <summary>
        /// The address fields of RFC 5322 §3.6.2, §3.6.3 and §3.6.6 - originator, destination and
        /// resent fields - each with how many addresses it holds: "Sender:" and "Resent-Sender:" one
        /// mailbox, "Bcc:" and "Resent-Bcc:" an address-list or none, the others an address-list.
        /// </summary>
        public static readonly IReadOnlyList<String> AddressFieldNames = [ "From", "Sender", "Reply-To", "To", "Cc", "Bcc",
                                                                           "Resent-From", "Resent-Sender", "Resent-To", "Resent-Cc", "Resent-Bcc" ];

        /// <summary>
        /// The domains of the addresses in the value of an address field, when the value is of the
        /// syntax of RFC 5322 §3.4:
        /// <code>
        /// address-list = (address *("," address)) / obs-addr-list
        /// address      = mailbox / group
        /// mailbox      = name-addr / addr-spec
        /// name-addr    = [display-name] angle-addr
        /// angle-addr   = [CFWS] "&lt;" addr-spec "&gt;" [CFWS] / obs-angle-addr
        /// group        = display-name ":" [group-list] ";" [CFWS]
        /// addr-spec    = local-part "@" domain
        /// </code>
        /// with the obsolete forms of §4.4 a reader accepts - commas without an address between
        /// them, a phrase with dots, a local-part of words, a source route - and the UTF-8 of
        /// RFC 6532 §3.2. A group is let through in every field; a "Sender:" holds one address.
        /// Null when the value is of no such syntax.
        /// </summary>
        public static IReadOnlyList<String>? DomainsOfAddressField(String Name, String Value)
            => ParseAddressField(Name, Value)?.Domains;

        /// <summary>
        /// The mailboxes in the value of an address field - local-part "@" domain each, without
        /// display names, comments and source routes, those of a group among them - or null when the
        /// value is of no such syntax, as in <see cref="DomainsOfAddressField"/>.
        /// </summary>
        public static IReadOnlyList<String>? MailboxesOfAddressField(String Name, String Value)
            => ParseAddressField(Name, Value)?.Mailboxes;

        private static (IReadOnlyList<String> Domains, IReadOnlyList<String> Mailboxes)? ParseAddressField(String Name, String Value)
        {

            var tokens = Tokenize(Value);
            if (tokens is null)
                return null;

            var parser  = new AddressParser(tokens);
            var domains = new List<String>();
            var count   = 0;

            while (true)
            {

                while (parser.Is(','))
                    parser.Next();

                if (parser.AtEnd)
                    break;

                if (!parser.Address(domains))
                    return null;

                count++;

                if (parser.AtEnd)
                    break;

                if (!parser.Is(','))
                    return null;

            }

            var empty = Name.Equals("Bcc", StringComparison.OrdinalIgnoreCase) || Name.Equals("Resent-Bcc", StringComparison.OrdinalIgnoreCase);
            var one   = Name.Equals("Sender", StringComparison.OrdinalIgnoreCase) || Name.Equals("Resent-Sender", StringComparison.OrdinalIgnoreCase);

            return count == 0 && !empty || count > 1 && one
                       ? null
                       : (domains, parser.Mailboxes);

        }


        private enum TokenKind { Atom, Quoted, Literal, Special }

        private readonly record struct Token(TokenKind Kind, String Text);

        /// <summary>
        /// The lexical tokens of a structured field body (RFC 5322 §3.2): atoms (§3.2.3), quoted
        /// strings (§3.2.4), domain literals (§3.4.1) and the specials between them - the white
        /// space and the comments (§3.2.2) left out. Null when a quoted string, a comment or a
        /// literal is not closed, or a character is none of these.
        /// </summary>
        private static List<Token>? Tokenize(String Value)
        {

            var tokens = new List<Token>();
            var i      = 0;

            while (i < Value.Length)
            {

                var c = Value[i];

                if (c is ' ' or '\t')
                    i++;

                else if (c == '(')
                {
                    var depth = 0;
                    do
                    {
                        if      (Value[i] == '\\')  i++;
                        else if (Value[i] == '(')   depth++;
                        else if (Value[i] == ')')   depth--;
                        i++;
                    }
                    while (depth > 0 && i < Value.Length);

                    if (depth > 0)
                        return null;
                }

                else if (c is '"' or '[')
                {
                    var close = c == '"' ? '"' : ']';
                    var start = i++;
                    while (i < Value.Length && Value[i] != close)
                    {
                        if (Value[i] == '\\')
                            i++;
                        else if (c == '[' && Value[i] == '[' || Value[i] is '\r' or '\n')
                            return null;
                        i++;
                    }

                    if (i >= Value.Length)
                        return null;

                    tokens.Add(new Token(c == '"' ? TokenKind.Quoted : TokenKind.Literal, Value[start..++i]));
                }

                else if (c is '<' or '>' or '@' or ',' or ';' or ':' or '.')
                {
                    tokens.Add(new Token(TokenKind.Special, c.ToString()));
                    i++;
                }

                else if (IsAtext(c))
                {
                    var start = i;
                    while (i < Value.Length && IsAtext(Value[i]))
                        i++;
                    tokens.Add(new Token(TokenKind.Atom, Value[start..i]));
                }

                else
                    return null;

            }

            return tokens;

        }

        private static Boolean IsAtext(Char c)
            => c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or >= '\u0080' ||
               "!#$%&'*+-/=?^_`{|}~".Contains(c);


        /// <summary>
        /// The grammar of RFC 5322 §3.4 over the tokens of a field body.
        /// </summary>
        private sealed class AddressParser(List<Token> Tokens)
        {

            private Int32 position;

            /// <summary>
            /// The mailboxes read so far.
            /// </summary>
            public List<String> Mailboxes { get; } = [];

            public Boolean AtEnd
                => position >= Tokens.Count;

            public Boolean Is(Char Special)
                => !AtEnd && Tokens[position].Kind == TokenKind.Special && Tokens[position].Text[0] == Special;

            private Boolean IsWord
                => !AtEnd && Tokens[position].Kind is TokenKind.Atom or TokenKind.Quoted;

            public void Next()
                => position++;

            /// <summary>
            /// address = mailbox / group
            /// </summary>
            public Boolean Address(List<String> Domains)
                => Mailbox(Domains, GroupAllowed: true);

            /// <summary>
            /// mailbox = name-addr / addr-spec - and, where it may be, a group: display-name ":"
            /// [group-list] ";" [CFWS], group-list = mailbox-list / CFWS / obs-group-list.
            /// </summary>
            private Boolean Mailbox(List<String> Domains, Boolean GroupAllowed)
            {

                if (Is('<'))
                    return AngleAddr(Domains);

                // A phrase (display-name, obs-phrase = word *(word / "." / CFWS)) or a local-part
                // (word *("." word)): which, the token after it tells.
                var start = position;
                while (IsWord || Is('.'))
                    Next();

                if (position == start)
                    return false;

                if (Is('@'))
                    return AddrSpec(start, Domains);

                if (!IsPhrase(start, position))
                    return false;

                if (Is('<'))
                    return AngleAddr(Domains);

                if (!GroupAllowed || !Is(':'))
                    return false;

                Next();

                while (true)
                {

                    while (Is(','))
                        Next();

                    if (Is(';'))
                    {
                        Next();
                        return true;
                    }

                    if (AtEnd || !Mailbox(Domains, GroupAllowed: false))
                        return false;

                    if (!Is(',') && !Is(';'))
                        return false;

                }

            }

            /// <summary>
            /// angle-addr = [CFWS] "&lt;" addr-spec "&gt;" [CFWS] / obs-angle-addr, obs-angle-addr =
            /// [CFWS] "&lt;" obs-route addr-spec "&gt;" [CFWS], obs-route = obs-domain-list ":".
            /// </summary>
            private Boolean AngleAddr(List<String> Domains)
            {

                Next();

                if (Is('@') || Is(','))
                {
                    var route = new List<String>();
                    while (Is(',') || Is('@'))
                    {
                        if (Is('@') && !AtDomain(route))
                            return false;
                        else if (Is(','))
                            Next();
                    }

                    if (!Is(':'))
                        return false;

                    Next();
                }

                var start = position;
                while (IsWord || Is('.'))
                    Next();

                if (!Is('@') || !AddrSpec(start, Domains) || !Is('>'))
                    return false;

                Next();
                return true;

            }

            /// <summary>
            /// addr-spec = local-part "@" domain, from the "@" on: the local-part began at the given
            /// token.
            /// </summary>
            private Boolean AddrSpec(Int32 Start, List<String> Domains)
            {

                var end = position;

                if (!IsLocalPart(Start, end) || !AtDomain(Domains))
                    return false;

                Mailboxes.Add($"{String.Concat(Tokens[Start..end].Select(token => token.Text))}@{Domains[^1]}");
                return true;

            }

            /// <summary>
            /// "@" domain, domain = dot-atom / domain-literal / obs-domain, obs-domain = atom *("." atom).
            /// </summary>
            private Boolean AtDomain(List<String> Domains)
            {

                Next();

                if (!AtEnd && Tokens[position].Kind == TokenKind.Literal)
                {
                    Domains.Add(Tokens[position].Text);
                    Next();
                    return true;
                }

                var labels = new List<String>();

                while (!AtEnd && Tokens[position].Kind == TokenKind.Atom)
                {
                    labels.Add(Tokens[position].Text);
                    Next();

                    if (!Is('.'))
                        break;

                    Next();

                    if (AtEnd || Tokens[position].Kind != TokenKind.Atom)
                        return false;
                }

                if (labels.Count == 0)
                    return false;

                Domains.Add(String.Join('.', labels));
                return true;

            }

            /// <summary>
            /// local-part = dot-atom / quoted-string / obs-local-part, obs-local-part = word *("." word):
            /// words with one dot between each two.
            /// </summary>
            private Boolean IsLocalPart(Int32 Start, Int32 End)
            {

                if (End == Start || (End - Start) % 2 == 0)
                    return false;

                for (var i = Start; i < End; i++)
                    if ((i - Start) % 2 == 0
                            ? Tokens[i].Kind is not (TokenKind.Atom or TokenKind.Quoted)
                            : Tokens[i].Kind != TokenKind.Special)
                        return false;

                return true;

            }

            /// <summary>
            /// display-name = phrase, phrase = 1*word / obs-phrase, obs-phrase = word *(word / "." / CFWS).
            /// </summary>
            private Boolean IsPhrase(Int32 Start, Int32 End)
                => End > Start && Tokens[Start].Kind is TokenKind.Atom or TokenKind.Quoted;

        }

        #endregion

        /// <summary>
        /// The fields RFC 5322 §3.6 has at most once in a message and that say what only its author
        /// knows - not the Date and the Message-ID, which the server can give, and not the Resent-
        /// fields, of which there may be a block for every time the message was sent again (§3.6.6).
        /// </summary>
        public static readonly IReadOnlyList<String> FieldNamesAtMostOnce = [ "From", "Sender", "Reply-To", "To", "Cc", "Bcc",
                                                                              "In-Reply-To", "References", "Subject" ];

        /// <summary>
        /// Whether the message begins with white space: with a line that is no header field (RFC 5322
        /// §2.2: "Header fields are lines beginning with a field name") but would continue whatever
        /// field is put above it (§2.2.3: "Unfolding is accomplished by simply removing any CRLF that
        /// is immediately followed by WSP").
        /// </summary>
        public static Boolean BeginsWithAContinuation(Byte[] Message)
            => Message.Length > 0 && Message[0] is (Byte) ' ' or (Byte) '\t';

        #region FirstLineThatIsNoField(Message)

        /// <summary>
        /// The number of the first line in the header section of the message - it begins with 1 -
        /// that is no header field and continues none, or null when every line is one. RFC 5322 §2.2:
        /// "Header fields are lines beginning with a field name, followed by a colon (":")", and "a
        /// field name MUST be composed of printable US-ASCII characters (i.e., characters that have
        /// values between 33 and 126, inclusive), except colon" - with SMTPUTF8 as well (RFC 6532 §3).
        /// White space between the name and the colon is obsolete (RFC 5322 §4.5.8), and is one that
        /// "MUST be accepted and parsed" (§4). The header section ends at the first empty line (§2.1).
        /// </summary>
        public static Int32? FirstLineThatIsNoField(Byte[] Message)
        {

            var position = 0;

            for (var number = 1; position < Message.Length; number++)
            {

                var lineFeed = Array.IndexOf(Message, (Byte) '\n', position);
                var next     = lineFeed < 0 ? Message.Length : lineFeed + 1;
                var line     = Message.AsSpan(position, next - position).TrimEnd("\r\n"u8);

                if (line.IsEmpty)
                    return null;

                // A folded field goes on (§2.2.3) - below a field: the first line continues none.
                if (number == 1 || line[0] is not ((Byte) ' ' or (Byte) '\t'))
                {

                    var colon = line.IndexOf((Byte) ':');
                    if (colon < 0)
                        return number;

                    var name  = line[..colon].TrimEnd(" \t"u8);
                    if (name.IsEmpty || name.ContainsAnyExceptInRange((Byte) 33, (Byte) 126))
                        return number;

                }

                position = next;

            }

            return null;

        }

        #endregion

        #region Without(Message, Names)

        /// <summary>
        /// The message without the header fields of these names - each with the lines it is folded
        /// onto (RFC 5322 §2.2.3) - and otherwise octet for octet as it came. The header section
        /// ends at the first empty line (§2.1).
        /// </summary>
        public static Byte[] Without(Byte[] Message, IReadOnlyCollection<String> Names)
        {

            using var kept = new MemoryStream(Message.Length);

            var position = 0;
            var dropping = false;

            while (position < Message.Length)
            {

                var lineFeed = Array.IndexOf(Message, (Byte) '\n', position);
                var next     = lineFeed < 0 ? Message.Length : lineFeed + 1;

                if (Message[position] == '\n' ||
                    Message[position] == '\r' && position + 1 < Message.Length && Message[position + 1] == '\n')
                    break;

                if (Message[position] is not ((Byte) ' ' or (Byte) '\t'))
                {
                    var colon = Array.IndexOf(Message, (Byte) ':', position, next - position);
                    dropping  = colon > position &&
                                Names.Contains(Encoding.ASCII.GetString(Message, position, colon - position).TrimEnd(' ', '\t'), StringComparer.OrdinalIgnoreCase);
                }

                if (!dropping)
                    kept.Write(Message, position, next - position);

                position = next;

            }

            kept.Write(Message, position, Message.Length - position);

            return kept.ToArray();

        }

        #endregion


        /// <summary>
        /// The value with its comments (RFC 5322 §3.2.2) - nested ones too - taken out, a space in
        /// the place of each, and the white space at either end.
        /// </summary>
        private static String WithoutComments(String Value)
        {

            var text   = new StringBuilder(Value.Length);
            var opened = new Stack<Int32>();

            for (var i = 0; i < Value.Length; i++)
            {

                switch (Value[i])
                {

                    case '(':
                        opened.Push(text.Length);
                        text.Append('(');
                        break;

                    // What was opened last is closed: the comment, and all that was in it, goes.
                    case ')' when opened.TryPop(out var start):
                        text.Length = start;
                        text.Append(' ');
                        break;

                    // quoted-pair = "\" (VCHAR / WSP): a parenthesis after it is one of the text.
                    case '\\' when opened.Count > 0 && i + 1 < Value.Length && Value[i + 1] != '\n':
                        text.Append('\\').Append(Value[++i]);
                        break;

                    // A "\" that quotes nothing is in no comment.
                    case '\\':
                        opened.Clear();
                        text.Append('\\');
                        break;

                    default:
                        text.Append(Value[i]);
                        break;

                }

            }

            return text.ToString().Trim();

        }

    }

}
