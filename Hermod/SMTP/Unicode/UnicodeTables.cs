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
using System.Reflection;
using System.Text;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// What the SMTP stack has to know of Unicode, from tables of its own: the normalization forms
    /// C and KC (UAX #15), and the properties IDNA2008 asks for (RFC 5892, RFC 5893).
    /// </summary>
    /// <remarks>
    /// String.Normalize and IdnMapping leave this to ICU, or to Windows. Where .NET runs without
    /// ICU - DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1, which small container images set - they return
    /// what is not ASCII as it came, and say nothing of it: a password set on one machine did not
    /// open the account on another (RFC 4013 §2.2). The tables are those of make-tables.py.
    /// </remarks>
    internal sealed class UnicodeTables
    {

        #region Data

        private const String Resource = "org.GraphDefined.Vanaheimr.Hermod.SMTP.Unicode.UnicodeTables.txt";

        // Hangul syllables are computed: UAX #15, The Unicode Standard §3.12.
        private const Int32 SBase = 0xAC00, LBase = 0x1100, VBase = 0x1161, TBase = 0x11A7,
                            LCount = 19,    VCount = 21,    TCount = 28,    SCount = LCount * VCount * TCount;

        private readonly record struct ClassRange(Int32 From, Int32 To, String Class);

        private readonly Dictionary<String, List<ClassRange>>               classes         = [];
        private readonly Dictionary<Int32, (Boolean Canonical, Int32[] To)>  decompositions  = [];
        private readonly Dictionary<(Int32, Int32), Int32>                   compositions    = [];

        #endregion

        #region (static) Instance

        private static readonly Lazy<UnicodeTables> instance = new (() => new UnicodeTables());

        /// <summary>
        /// The tables, read when they are first asked for.
        /// </summary>
        public static UnicodeTables Instance => instance.Value;

        #endregion

        #region (private) Constructor

        private UnicodeTables()
        {

            using var stream  = Assembly.GetExecutingAssembly().GetManifestResourceStream(Resource)
                                    ?? throw new InvalidOperationException($"The resource {Resource} is missing.");
            using var reader  = new StreamReader(stream, Encoding.ASCII);

            static Int32 Hex(String Text)
                => Int32.Parse(Text, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);

            var section = "";

            while (reader.ReadLine() is { } line)
            {

                if (line.Length == 0 || line[0] == '#')
                    continue;

                if (line[0] == '@')
                {
                    section          = line[1..];
                    classes[section] = [];
                    continue;
                }

                var parts = line.Split(' ', 2);

                if (section == "decomposition")
                {

                    var from  = Hex(parts[0]);
                    var to    = parts[1][1..].Split(' ').Select(Hex).ToArray();

                    decompositions[from] = (parts[1][0] != '~', to);

                    if (parts[1][0] == '=')
                        compositions[(to[0], to[1])] = from;

                }

                else
                {
                    var range = parts[0].Split("..");
                    classes[section].Add(new ClassRange(Hex(range[0]), Hex(range[^1]), parts[1]));
                }

            }

        }

        #endregion


        #region (private) ClassOf(Section, CodePoint)

        // The ranges of a section are in order.
        private String? ClassOf(String Section, Int32 CodePoint)
        {

            var ranges  = classes[Section];
            var low     = 0;
            var high    = ranges.Count - 1;

            while (low <= high)
            {

                var middle = (low + high) / 2;
                var range  = ranges[middle];

                if      (CodePoint < range.From)  high = middle - 1;
                else if (CodePoint > range.To)    low  = middle + 1;
                else                              return range.Class;

            }

            return null;

        }

        #endregion

        #region IsLetterDigit / IsMark / CombiningClass / BidiClass / JoiningType / Script / IsUnstable

        /// <summary>
        /// Whether a code point is one of LetterDigits (RFC 5892 §2.1): a letter, a digit or a mark
        /// in the version of Unicode these tables are of. .NET may have a later one, and what is new
        /// in it is unassigned here: nothing else would be known of it.
        /// </summary>
        public Boolean IsLetterDigit(Int32 CodePoint)
            => ClassOf("letter", CodePoint) is not null;

        /// <summary>
        /// Whether a code point is a mark that is one of LetterDigits.
        /// </summary>
        public Boolean IsMark(Int32 CodePoint)
            => ClassOf("letter", CodePoint) == "M";

        /// <summary>
        /// The canonical combining class, 0 for a starter.
        /// </summary>
        public Int32 CombiningClass(Int32 CodePoint)
            => ClassOf("combining", CodePoint) is { } combiningClass
                   ? Int32.Parse(combiningClass, CultureInfo.InvariantCulture)
                   : 0;

        /// <summary>
        /// The bidirectional class of a letter, a digit, a mark, or of a character with a contextual
        /// rule: "L", "R", "AL", "AN", "EN", "NSM", ...
        /// </summary>
        public String BidiClass(Int32 CodePoint)
            => ClassOf("bidi", CodePoint) ?? "L";

        /// <summary>
        /// The joining type 'L', 'D', 'R' or 'T' - and null for a character that joins nothing.
        /// </summary>
        public Char? JoiningType(Int32 CodePoint)
            => ClassOf("joining", CodePoint)?[0];

        /// <summary>
        /// "Greek", "Hebrew", "Hiragana", "Katakana" or "Han" - and null for any other script.
        /// </summary>
        public String? Script(Int32 CodePoint)
            => ClassOf("script", CodePoint);

        /// <summary>
        /// Whether a code point is "Unstable" (RFC 5892 §2.2): cp .ne. NFKC(casefold(NFKC(cp))) -
        /// fullwidth letters, ligatures, capitals.
        /// </summary>
        public Boolean IsUnstable(Rune CodePoint)
        {

            if (decompositions.TryGetValue(CodePoint.Value, out var decomposition) && !decomposition.Canonical)
                return true;

            if (ClassOf("folded", CodePoint.Value) is not null)
                return true;

            if (Rune.GetUnicodeCategory(CodePoint) == UnicodeCategory.UppercaseLetter)
                return ClassOf("uncased", CodePoint.Value) is null;

            var text = CodePoint.ToString();

            return Normalize(text, Compatibility: true) != text;

        }

        #endregion

        #region Normalize(Text, Compatibility)

        /// <summary>
        /// A text in normalization form C, or KC. A surrogate without its partner becomes U+FFFD.
        /// </summary>
        /// <param name="Text">A text.</param>
        /// <param name="Compatibility">Whether to decompose compatibility characters as well: form KC.</param>
        public String Normalize(String Text, Boolean Compatibility)
        {

            if (Text.All(Char.IsAscii))
                return Text;

            #region Decompose

            var codePoints = new List<(Int32 CodePoint, Int32 Class)>(Text.Length);

            void Decompose(Int32 codePoint)
            {

                if (codePoint - SBase is >= 0 and < SCount and var syllable)
                {
                    codePoints.Add((LBase + syllable / (VCount * TCount), 0));
                    codePoints.Add((VBase + syllable % (VCount * TCount) / TCount, 0));
                    if (syllable % TCount > 0)
                        codePoints.Add((TBase + syllable % TCount, 0));
                }

                else if (decompositions.TryGetValue(codePoint, out var decomposition) && (decomposition.Canonical || Compatibility))
                {
                    foreach (var part in decomposition.To)
                        Decompose(part);
                }

                else
                    codePoints.Add((codePoint, CombiningClass(codePoint)));

            }

            foreach (var rune in Text.EnumerateRunes())
                Decompose(rune.Value);

            #endregion

            #region Canonical order: the marks behind a starter by their class, those of one class as they came

            for (var i = 0; i < codePoints.Count; i++)
            {

                if (codePoints[i].Class == 0)
                    continue;

                var end = i;
                while (end < codePoints.Count && codePoints[end].Class != 0)
                    end++;

                // List.Sort is not stable, OrderBy is.
                var marks = codePoints.GetRange(i, end - i).OrderBy(mark => mark.Class).ToList();

                for (var j = 0; j < marks.Count; j++)
                    codePoints[i + j] = marks[j];

                i = end - 1;

            }

            #endregion

            #region Compose

            var composed   = new List<Int32>(codePoints.Count);
            var starter    = -1;       // where the last starter is in "composed"
            var lastClass  = 0;        // the class of what is there behind it, when there is anything

            foreach (var (codePoint, combiningClass) in codePoints)
            {

                // Blocked from the starter by something of the same class or a higher one in between.
                var adjacent = starter == composed.Count - 1;

                if (starter >= 0 &&
                    (adjacent || (lastClass != 0 && lastClass < combiningClass)) &&
                    Compose(composed[starter], codePoint) is { } composite)
                {
                    composed[starter] = composite;
                    continue;
                }

                if (combiningClass == 0)
                    starter = composed.Count;

                composed.Add(codePoint);
                lastClass = combiningClass;

            }

            #endregion

            var result = new StringBuilder(composed.Count);

            foreach (var codePoint in composed)
                result.Append(new Rune(codePoint).ToString());

            return result.ToString();

        }

        private Int32? Compose(Int32 First, Int32 Second)
        {

            if (First - LBase is >= 0 and < LCount and var l && Second - VBase is >= 0 and < VCount and var v)
                return SBase + (l * VCount + v) * TCount;

            if (First - SBase is >= 0 and < SCount and var s && s % TCount == 0 && Second - TBase is > 0 and < TCount and var t)
                return First + t;

            return compositions.TryGetValue((First, Second), out var composite)
                       ? composite
                       : null;

        }

        #endregion

    }

}
