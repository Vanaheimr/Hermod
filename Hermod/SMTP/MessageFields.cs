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

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP;

/// <summary>
/// The Date and the Message-ID of a message as RFC 5322 has them - what the server, as the
/// Message Submission Agent, keeps of what its client gave (RFC 6409 §8.2, §8.3) - and the
/// header fields it takes out to put its own in their place.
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
    // The obsolete forms of §4.3 - a year of two or three digits, "GMT", "EST", a military zone -
    // "MUST be accepted and parsed by a conformant receiver" (§4): a date an older client wrote
    // that way is kept, not taken for none.
    private static readonly Regex DateTimeSyntax = new (
        @"^(?:(?<dow>Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s*,\s*)?" +
        @"(?<day>[0-9]{1,2})\s+(?<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(?<year>[0-9]{2,})\s+" +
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

        String before;

        do
        {
            before = Value;
            Value  = Comment.Replace(Value, " ");
        }
        while (Value != before);

        return Value.Trim();

    }

    private static readonly Regex Comment = new (@"\((?:[^()\\]|\\.)*\)", RegexOptions.CultureInvariant);

}
