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

using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Mail
{

    /// <summary>
    /// The Date: of a mail, as mail programs write it - which is RFC 5322 §3.3 far
    /// less often than one would hope.
    /// </summary>
    /// <remarks>
    /// Accepted besides the standard form: comments anywhere, nested to any depth
    /// ("(CET)"), white space and comments around the colons of the time (§4.3,
    /// obs-hour, obs-minute, obs-second), none where the obsolete syntax needs none
    /// ("21Nov97 09:55:06GMT": [CFWS] around day, month and year), no day name
    /// or a wrong one, two- and three-digit years (§4.3), no seconds, the zone names
    /// UT, GMT and the North American ones of §4.3, a zone written "+01:00", and the
    /// asctime() order "Wed Oct 14 09:30:00 2026". A military zone letter, or no zone
    /// at all, is read as UTC, as §4.3 says to.
    /// </remarks>
    public static class MimeDate
    {

        #region Data

        // RFC 5322 §3.3 writes the time and the zone of DIGIT, RFC 5234 Appendix B.1: DIGIT =
        // %x30-39 - "[0-9]", for "\d" is every decimal digit of Unicode, the Arabic-Indic and
        // the fullwidth ones too, which Int32.Parse does not read.
        private static readonly Regex Time     = new (@"^([0-9]{1,2}):([0-9]{2})(?::([0-9]{2}))?$", RegexOptions.CultureInvariant);
        private static readonly Regex Offset   = new (@"^([+-])([0-9]{2}):?([0-9]{2})$", RegexOptions.CultureInvariant);

        // The largest offset a DateTimeOffset has.
        private static readonly TimeSpan MaximumOffset = TimeSpan.FromHours(14);

        private static readonly String[] Months = [ "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec" ];

        private static readonly Dictionary<String, Int32> Zones = new (StringComparer.OrdinalIgnoreCase) {
            ["UT"]  =  0, ["UTC"] =  0, ["GMT"] =  0, ["Z"] = 0,
            ["EST"] = -5, ["EDT"] = -4,
            ["CST"] = -6, ["CDT"] = -5,
            ["MST"] = -7, ["MDT"] = -6,
            ["PST"] = -8, ["PDT"] = -7
        };

        #endregion


        #region TryParse(Text, out Date)

        /// <summary>
        /// Read the given Date: value.
        /// </summary>
        public static Boolean TryParse(String?             Text,
                                       out DateTimeOffset  Date)
        {

            Date = default;

            if (String.IsNullOrWhiteSpace(Text))
                return false;

            var text   = WordsApart(WithoutCFWSInTheTime(WithoutComments(Text)));

            // A digit of another script - Arabic-Indic, Devanagari, fullwidth - is no DIGIT
            // (RFC 5234 Appendix B.1: %x30-39), and a date-time with one is none: no token of it
            // read as a number of the date, and a time or a zone of it not passed over as noise.
            if (text.Any(c => Char.IsDigit(c) && !Char.IsAsciiDigit(c)))
                return false;

            var tokens = text.Replace(",", " ").
                              Split([ ' ', '\t', '\r', '\n' ], StringSplitOptions.RemoveEmptyEntries).
                              ToList();

            // The day name, wherever it is, says nothing the date does not.
            tokens.RemoveAll(token => token.Length >= 3 && Char.IsLetter(token[0]) && MonthOf(token) is null && !Zones.ContainsKey(token) && token.Length != 1);

            Int32? day = null, month = null, year = null;
            TimeSpan?   time    = null;
            TimeSpan    offset  = TimeSpan.Zero;

            foreach (var token in tokens)
            {

                if (time is null && Time.Match(token) is { Success: true } t)
                {
                    var hours   = Int32.Parse(t.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture);
                    var minutes = Int32.Parse(t.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture);
                    var seconds = t.Groups[3].Success ? Int32.Parse(t.Groups[3].Value, NumberStyles.None, CultureInfo.InvariantCulture) : 0;
                    if (hours > 23 || minutes > 59 || seconds > 60)
                        return false;
                    time = new TimeSpan(hours, minutes, Math.Min(seconds, 59));
                }

                else if (Offset.Match(token) is { Success: true } o)
                {
                    var span = new TimeSpan(Int32.Parse(o.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture),
                                            Int32.Parse(o.Groups[3].Value, NumberStyles.None, CultureInfo.InvariantCulture), 0);
                    offset   = o.Groups[1].Value == "-" ? -span : span;
                }

                else if (Zones.TryGetValue(token, out var hoursOffset))
                    offset = TimeSpan.FromHours(hoursOffset);

                // A military zone letter: RFC 5322 §4.3 says they were used so wrongly
                // that they mean nothing, i.e. -0000.
                else if (token.Length == 1 && Char.IsLetter(token[0]))
                    offset = TimeSpan.Zero;

                else if (MonthOf(token) is { } m)
                    month = m;

                else if (Int32.TryParse(token, out var number))
                {
                    if      (day  is null && number is >= 1 and <= 31 && token.Length <= 2 && (month is null || year is null))
                        day   = number;
                    else if (year is null)
                        year  = token.Length switch {
                                    2 => number < 50 ? 2000 + number : 1900 + number,
                                    3 => 1900 + number,
                                    _ => number
                                };
                }

            }

            if (day is null || month is null || year is null)
                return false;

            try
            {

                // RFC 5322 §3.3: zone = (FWS ( "+" / "-" ) 4DIGIT) / obs-zone, and of the hours it
                // says no more - .NET has no offset of more than 14 of them. The time is the same
                // in UTC.
                Date = offset.Duration() > MaximumOffset
                           ? new DateTimeOffset(year.Value, month.Value, day.Value, 0, 0, 0, TimeSpan.Zero) + (time ?? TimeSpan.Zero) - offset
                           : new DateTimeOffset(year.Value, month.Value, day.Value, 0, 0, 0, offset)        + (time ?? TimeSpan.Zero);

                return true;

            }
            catch (ArgumentOutOfRangeException)
            {
                return false;
            }

        }

        #endregion

        #region (private) WithoutComments(Text)

        /// <summary>
        /// The text with every comment a space - in one pass, however deep they nest:
        /// RFC 5322 §3.2.2, comment = "(" *([FWS] ccontent) [FWS] ")", ccontent =
        /// ctext / quoted-pair / comment.
        /// </summary>
        private static String WithoutComments(String Text)
        {

            if (!Text.Contains('('))
                return Text;

            var result = new StringBuilder(Text.Length);
            var depth  = 0;

            for (var i = 0; i < Text.Length; i++)
            {

                var c = Text[i];

                if (depth > 0)
                {
                    if      (c == '\\') i++;
                    else if (c == '(')  depth++;
                    else if (c == ')' && --depth == 0)
                        result.Append(' ');
                    continue;
                }

                if (c == '(')
                    depth++;

                else
                    result.Append(c);

            }

            return result.ToString();

        }

        #endregion

        #region (private) WithoutCFWSInTheTime(Text)

        /// <summary>
        /// The text with the white space around the colons of the time gone - which
        /// the obsolete syntax allows: RFC 5322 §4.3, obs-hour = [CFWS] 2DIGIT [CFWS],
        /// obs-minute and obs-second alike; Appendix A.6.3 "09(comment):   55  :  06".
        /// The comments are spaces by then.
        /// </summary>
        private static String WithoutCFWSInTheTime(String Text)
        {

            if (!Text.Contains(':'))
                return Text;

            var result = new StringBuilder(Text.Length);

            for (var i = 0; i < Text.Length; i++)
            {

                var c = Text[i];

                if (c == ':')
                {

                    while (result.Length > 0 && Char.IsWhiteSpace(result[^1]))
                        result.Length--;

                    result.Append(c);

                    while (i + 1 < Text.Length && Char.IsWhiteSpace(Text[i + 1]))
                        i++;

                }

                else
                    result.Append(c);

            }

            return result.ToString();

        }

        #endregion

        #region (private) WordsApart(Text)

        /// <summary>
        /// The text with a space wherever a letter follows a digit, or a digit a letter: RFC 5322
        /// §4.3, obs-day = [CFWS] 1*2DIGIT [CFWS], obs-year = [CFWS] 2*DIGIT [CFWS], and month and
        /// obs-zone have none of their own - "21Nov1997" is a date. No word of a date-time has both.
        /// </summary>
        private static String WordsApart(String Text)
        {

            var result = new StringBuilder(Text.Length + 4);

            for (var i = 0; i < Text.Length; i++)
            {

                if (i > 0 && (Char.IsAsciiDigit(Text[i - 1]) && Char.IsAsciiLetter(Text[i]) ||
                              Char.IsAsciiLetter(Text[i - 1]) && Char.IsAsciiDigit(Text[i])))
                    result.Append(' ');

                result.Append(Text[i]);

            }

            return result.ToString();

        }

        #endregion

        #region (private) MonthOf(Token)

        private static Int32? MonthOf(String Token)
        {

            if (Token.Length < 3)
                return null;

            var index = Array.IndexOf(Months, Token[..3].ToLowerInvariant());

            return index >= 0 && Token.All(Char.IsLetter)
                       ? index + 1
                       : null;

        }

        #endregion

    }

}
