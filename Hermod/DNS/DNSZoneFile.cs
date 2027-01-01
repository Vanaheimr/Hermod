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

using System.Diagnostics.CodeAnalysis;
using System.Text;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// The master file format of RFC 1035 §5.1 — a whole zone file, as opposed to
    /// the single line of one that <see cref="ADNSResourceRecord.ParseZoneFileString"/>
    /// reads.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The difference is not cosmetic. §5.1 makes a name that does not end in a dot
    /// relative to the *current origin*, and the current origin is a property of the
    /// file: it comes from a <c>$ORIGIN</c> line, or from whoever loaded the zone.
    /// A reader that takes one line at a time has no origin and therefore no way to
    /// complete such a name — and completing it anyway, by treating it as though it
    /// already ended in a dot, turns <c>ns1</c> into the top-level name <c>ns1.</c>
    /// without an error. A zone loaded that way is wrong everywhere and complains
    /// nowhere.
    /// </para>
    /// <para>
    /// What this reader understands, and what it does not: <c>$ORIGIN</c> and
    /// <c>$TTL</c> (RFC 2308 §4) are honoured, <c>@</c> is the origin, an owner name
    /// omitted by beginning the line with a blank repeats the previous one,
    /// parentheses group a record across several lines, and <c>;</c> begins a
    /// comment everywhere except inside a quoted string. <c>$INCLUDE</c> needs a
    /// file system that a reader handed a string does not have, and <c>$GENERATE</c>
    /// is a BIND extension rather than part of §5.1; both are refused by name rather
    /// than skipped, because the records they stand for would otherwise be silently
    /// missing from the zone.
    /// </para>
    /// </remarks>
    public static class DNSZoneFile
    {

        #region (static) Parse   (Text, Origin = null, DefaultTimeToLive = null)

        /// <summary>
        /// Read a zone file.
        /// </summary>
        /// <param name="Text">The text of the zone file.</param>
        /// <param name="Origin">The origin relative names are completed against, unless the file names its own with $ORIGIN.</param>
        /// <param name="DefaultTimeToLive">A TTL for records that state none and are not covered by a $TTL.</param>
        public static List<IDNSResourceRecord> Parse(String       Text,
                                                     DomainName?  Origin              = null,
                                                     TimeSpan?    DefaultTimeToLive   = null)
        {

            if (TryParse(Text, out var records, out var errorResponse, Origin, DefaultTimeToLive))
                return records;

            throw new ArgumentException(errorResponse, nameof(Text));

        }

        #endregion

        #region (static) TryParse(Text, out Records, out ErrorResponse, Origin = null, DefaultTimeToLive = null)

        /// <summary>
        /// Try to read a zone file.
        /// </summary>
        /// <param name="Text">The text of the zone file.</param>
        /// <param name="Records">The resource records it holds.</param>
        /// <param name="ErrorResponse">An optional error response in case the parsing fails.</param>
        /// <param name="Origin">The origin relative names are completed against, unless the file names its own with $ORIGIN.</param>
        /// <param name="DefaultTimeToLive">A TTL for records that state none and are not covered by a $TTL.</param>
        public static Boolean TryParse(String                                            Text,
                                       [NotNullWhen(true)]  out List<IDNSResourceRecord> Records,
                                       [NotNullWhen(false)] out String?                  ErrorResponse,
                                       DomainName?                                       Origin              = null,
                                       TimeSpan?                                         DefaultTimeToLive   = null)
        {

            Records        = [];
            ErrorResponse  = null;

            var origin           = Origin;
            var dollarTTL        = (TimeSpan?) null;
            var lastExplicitTTL  = (TimeSpan?) null;
            var lastOwner        = (String?)   null;

            foreach (var (line, ownerOmitted, number, defect) in LogicalLines(Text))
            {

                if (defect is not null)
                {
                    ErrorResponse = $"Line {number}: {defect}";
                    return false;
                }

                #region $ORIGIN, $TTL — and the two that are refused by name

                if (line.StartsWith('$'))
                {

                    var directive = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
                    var keyword   = directive[0].ToUpperInvariant();

                    if (keyword == "$ORIGIN")
                    {

                        if (directive.Length < 2)
                        {
                            ErrorResponse = $"Line {number}: $ORIGIN needs a domain name!";
                            return false;
                        }

                        // A relative name here is completed like every other one in the
                        // file, with the origin there is so far.
                        if (origin is null && !DNSServiceName.IsAbsolute(directive[1]))
                        {
                            ErrorResponse = $"Line {number}: the $ORIGIN '{directive[1]}' is relative (RFC 1035 §5.1), and there is no origin yet to complete it with!";
                            return false;
                        }

                        if (!DomainName.TryParseLenient(
                                 origin is null
                                     ? directive[1]
                                     : DomainName.Complete(directive[1], origin),
                                 out var newOrigin,
                                 out var originError))
                        {
                            ErrorResponse = $"Line {number}: $ORIGIN '{directive[1]}' is not a domain name: {originError}";
                            return false;
                        }

                        origin = newOrigin;
                        continue;

                    }

                    if (keyword == "$TTL")
                    {

                        if (directive.Length < 2 ||
                            !ADNSResourceRecord.TryParseZoneFileTimeToLive(directive[1], out var directiveTTL))
                        {
                            ErrorResponse = $"Line {number}: $TTL needs a TTL — '{(directive.Length < 2 ? "" : directive[1])}' is not one!";
                            return false;
                        }

                        dollarTTL = directiveTTL;
                        continue;

                    }

                    // Refused, not ignored: a zone quietly missing whatever these
                    // stand for is worse than a zone that will not load.
                    ErrorResponse = keyword switch {
                                        "$INCLUDE"   => $"Line {number}: $INCLUDE names another file, which a reader given a string cannot open!",
                                        "$GENERATE"  => $"Line {number}: $GENERATE is a BIND extension and is not part of RFC 1035 §5.1!",
                                        _            => $"Line {number}: unknown zone-file directive '{directive[0]}'!"
                                    };

                    return false;

                }

                #endregion

                #region The owner name: stated, or repeated from the record before

                // Nothing but the owner is cut off here. What is left goes to the record
                // parser as it was written: between quotes every blank counts.
                String owner;
                var    rest = line;

                if (ownerOmitted)
                {

                    if (lastOwner is null)
                    {
                        ErrorResponse = $"Line {number}: the owner name is omitted, but there is no record before it to take one from!";
                        return false;
                    }

                    owner = lastOwner;

                }
                else
                {
                    var length  = LengthOfFirstItem(line);
                    owner       = line[..length];
                    rest        = line[length..];
                }

                // The one place where guessing is worse than failing. A relative
                // name needs an origin; with none, the older readers took it as
                // complete, which put "ns1" at the top level and said nothing.
                // A file has no way to be right about this, so it says so.
                if (origin is null && owner != "@" && !DNSServiceName.IsAbsolute(owner))
                {
                    ErrorResponse = $"Line {number}: the owner name '{owner}' is relative (RFC 1035 §5.1), " +
                                    "but the file declares no $ORIGIN and none was given. Taking it as complete " +
                                    "would put the record at the top level instead of in the zone.";
                    return false;
                }

                // Completed now, for a record further down that omits its owner: that is
                // the last stated one, whatever a $ORIGIN between them says.
                if (origin is not null)
                    owner = DomainName.Complete(owner, origin);

                lastOwner = owner;

                #endregion

                #region The TTL: RFC 2308 §4's $TTL, else the last one actually written down

                // RFC 1035 §5.1 defaults an omitted TTL to "the last explicitly
                // stated value"; RFC 2308 §4 added $TTL, which takes precedence
                // where it is present — so a file with a $TTL does not drift when
                // one record states a TTL of its own.
                // The class may come before the TTL as well as after it.
                foreach (var item in rest.Split([' ', '\t'], 3, StringSplitOptions.RemoveEmptyEntries).Take(2))
                {

                    if (ADNSResourceRecord.TryParseZoneFileTimeToLive(item, out var explicitTTL))
                    {
                        lastExplicitTTL = explicitTTL;
                        break;
                    }

                    if (!ADNSResourceRecord.TryParseDNSQueryClass(item, out _))
                        break;

                }

                var defaultTTL = dollarTTL ?? lastExplicitTTL ?? DefaultTimeToLive;

                #endregion

                if (!ADNSResourceRecord.TryParseZoneFileString($"{owner} {rest}",
                                                               out var record,
                                                               out var recordError,
                                                               defaultTTL,
                                                               origin))
                {
                    ErrorResponse = $"Line {number}: {recordError}";
                    return false;
                }

                Records.Add(record);

            }

            return true;

        }

        #endregion

        #region (private static) LogicalLines(Text)

        /// <summary>
        /// The entries of a zone file, with comments removed and what parentheses or
        /// quotes spread across several lines joined into one.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Whether the owner name was omitted has to be decided here and carried
        /// out, because it is a property of the *physical* line - "If an entry for an
        /// RR begins with a blank, then the RR is assumed to be owned by the last
        /// stated owner" - and joining lines destroys the evidence.
        /// </para>
        /// <para>
        /// Inside quotes nothing has a meaning but the closing one and the backslash
        /// (RFC 1035 §5.1): not a semicolon, and not the end of a line either, for
        /// "text literals can contain CRLF within the text". Everything else is left
        /// as it was written.
        /// </para>
        /// </remarks>
        private static IEnumerable<(String Line, Boolean OwnerOmitted, Int32 Number, String? Defect)> LogicalLines(String Text)
        {

            var text          = Text ?? "";
            var entry         = new StringBuilder();
            var depth         = 0;
            var inQuote       = false;
            var inComment     = false;
            var ownerOmitted  = false;
            var atStart       = true;
            var number        = 1;
            var startedAt     = 1;

            for (var i = 0; i <= text.Length; i++)
            {

                var atEnd = i == text.Length;
                var c     = atEnd ? '\n' : text[i];

                if (atStart)
                {
                    ownerOmitted  = c is ' ' or '\t';
                    startedAt     = number;
                    atStart       = false;
                }

                if (c == '\n' && (atEnd || !inQuote))
                {

                    inComment = false;

                    if (!atEnd && depth > 0)
                    {
                        entry.Append(' ');
                        number++;
                        continue;
                    }

                    var line = entry.ToString().TrimStart();

                    if (inQuote || depth > 0)
                        yield return (line, ownerOmitted, startedAt, $"the {(inQuote ? "quotation mark" : "parenthesis")} is never closed!");

                    else if (line.Trim().Length > 0)
                        yield return (line, ownerOmitted, startedAt, null);

                    entry.Clear();
                    atStart = true;
                    number++;
                    continue;

                }

                if (c == '\n')
                    number++;

                // The end of a line is CRLF as often as LF.
                if (inComment || (c == '\r' && !inQuote && (i + 1 == text.Length || text[i + 1] == '\n')))
                    continue;

                if (c == '\\' && i + 1 < text.Length && text[i + 1] is not ('\r' or '\n'))
                {
                    entry.Append(c).Append(text[++i]);
                    continue;
                }

                if (c == '"')
                    inQuote = !inQuote;

                else if (!inQuote)
                {

                    if (c == ';')
                    {
                        inComment = true;
                        continue;
                    }

                    if (c is '(' or ')')
                    {

                        depth += c == '(' ? 1 : -1;

                        if (depth < 0)
                        {
                            yield return (entry.ToString(), ownerOmitted, number, "there is a closing parenthesis without an opening one!");
                            yield break;
                        }

                        entry.Append(' ');
                        continue;

                    }

                }

                entry.Append(c);

            }

        }

        #endregion

        #region (private static) LengthOfFirstItem(Line)

        /// <summary>
        /// The length of the first item of an entry. A blank behind a backslash is
        /// part of it: a label may hold one.
        /// </summary>
        private static Int32 LengthOfFirstItem(String Line)
        {

            var index = 0;

            while (index < Line.Length && !Char.IsWhiteSpace(Line[index]))
                index += Line[index] == '\\' ? 2 : 1;

            return Math.Min(index, Line.Length);

        }

        #endregion

    }

}
