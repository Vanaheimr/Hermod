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

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// Internationalized domain names (RFC 5890) as SMTP needs them. RFC 6531 §3.2: "When doing
    /// lookups, the SMTPUTF8-aware SMTP client or server MUST either use a Unicode-aware DNS
    /// library, or transform the internationalized domain name to A-label form"; §3.7.1: EHLO,
    /// the greeting and the reply to EHLO have "only ASCII (LDH label or A-label [RFC5890])
    /// domains". A domain written in U-labels and the same domain in A-labels are one domain.
    /// </summary>
    public static class Idna
    {

        private static readonly IdnMapping idn = new () { AllowUnassigned = true, UseStd3AsciiRules = false };


        /// <summary>
        /// The domain in A-labels: "bücher.test" is "xn--bcher-kva.test". A name in ASCII - LDH
        /// labels, A-labels, an address literal - is returned as it is; so is one that is no valid
        /// internationalized name, to fail wherever a wrong name fails. A trailing dot is kept.
        /// </summary>
        /// <param name="Domain">A domain name, in U-labels, A-labels or both.</param>
        public static String ToAscii(String Domain)
        {

            if (String.IsNullOrEmpty(Domain) || IsAscii(Domain))
                return Domain;

            var root = Domain.EndsWith('.');

            // In U-labels already: nothing to map, and nothing to ask the platform for.
            var labels = (root ? Domain[..^1] : Domain).Split('.');
            if (labels.All(label => IsAscii(label) || IsULabel(label)))
                return String.Join('.', labels.Select(label => IsAscii(label) ? label : ALabelOf(label))) + (root ? "." : "");

            try
            {
                return idn.GetAscii(root ? Domain[..^1] : Domain) + (root ? "." : "");
            }
            catch (ArgumentException)
            {
                return Domain;
            }

        }


        /// <summary>
        /// The domain in U-labels: "xn--bcher-kva.test" is "bücher.test". A name without A-labels,
        /// or one that is no valid internationalized name, is returned as it is.
        /// </summary>
        /// <param name="Domain">A domain name, in U-labels, A-labels or both.</param>
        public static String ToUnicode(String Domain)
        {

            if (String.IsNullOrEmpty(Domain) || !Domain.Contains("xn--", StringComparison.OrdinalIgnoreCase))
                return Domain;

            var root = Domain.EndsWith('.');

            // Of A-labels, each the one of its U-label: nothing to ask the platform for.
            var labels = (root ? Domain[..^1] : Domain).Split('.').
                              Select(label => label.StartsWith("xn--", StringComparison.OrdinalIgnoreCase)
                                                  ? ULabelOf(label)
                                                  : IsAscii(label) ? label : null).
                              ToArray();
            if (labels.All(label => label is not null))
                return String.Join('.', labels) + (root ? "." : "");

            try
            {
                return idn.GetUnicode(root ? Domain[..^1] : Domain) + (root ? "." : "");
            }
            catch (ArgumentException)
            {
                return Domain;
            }

        }


        /// <summary>
        /// Whether two domain names are the same domain, whichever labels either is written in
        /// (and in whatever case).
        /// </summary>
        public static Boolean SameDomain(String? A, String? B)

            => A is not null &&
               B is not null &&
               String.Equals(ToAscii(A).TrimEnd('.'), ToAscii(B).TrimEnd('.'), StringComparison.OrdinalIgnoreCase);


        /// <summary>
        /// The one name of a domain, however it is written: in A-labels, in lower case, without a
        /// trailing dot - "Bücher.test." and "xn--bcher-kva.test" are both "xn--bcher-kva.test".
        /// RFC 5321 §2.4: "Mailbox domains follow normal DNS rules and are hence not case
        /// sensitive"; RFC 5890 §2.3.2.1: a U-label and its A-label are the same label.
        /// </summary>
        /// <param name="Domain">A domain name, in U-labels, A-labels or both, in any case.</param>
        public static String Key(String Domain)

            => ToAscii(Domain.TrimEnd('.')).ToLowerInvariant();


        /// <summary>
        /// The mailbox with its domain in A-labels, and nothing else changed:
        /// "Jörg@Bücher.test" is "Jörg@xn--bcher-kva.test", "a@Example.org" stays as it is.
        /// </summary>
        /// <param name="Mailbox">A mailbox, local-part "@" domain; the domain follows the last "@".</param>
        public static String MailboxToAscii(String Mailbox)
        {

            var at = Mailbox.LastIndexOf('@');

            return at < 0
                       ? Mailbox
                       : Mailbox[..(at + 1)] + ToAscii(Mailbox[(at + 1)..]);

        }


        /// <summary>
        /// The one name of a mailbox, however its domain is written: the local-part as it is, the
        /// domain as <see cref="Key"/> has it - "Smith@Example.org" is "Smith@example.org", and not
        /// "smith@example.org". RFC 5321 §2.4: "The local-part of a mailbox MUST BE treated as case
        /// sensitive ... for some hosts, the user "smith" is different from the user "Smith""; only
        /// the host of the domain can say whether two local-parts are one mailbox.
        /// </summary>
        /// <param name="Mailbox">A mailbox, local-part "@" domain; the domain follows the last "@".</param>
        public static String MailboxKey(String Mailbox)
        {

            var at = Mailbox.LastIndexOf('@');

            return at < 0
                       ? Mailbox
                       : Mailbox[..(at + 1)] + Key(Mailbox[(at + 1)..]);

        }


        /// <summary>
        /// Whether a label is a U-label (RFC 5890 §2.3.2.1): "an IDNA-valid string of Unicode
        /// characters, in Normalization Form C (NFC) and including at least one non-ASCII
        /// character", of which "an A-label A1 must be capable of being produced by conversion
        /// from a U-label U1, and that U-label U1 must be capable of being produced by conversion
        /// from A-label A1". Nothing is mapped here: fullwidth letters, a SOFT HYPHEN, U+3002 for a dot
        /// are a matter of the application a user types into (RFC 5895), and RFC 5891 §5.4 has a
        /// label "not in NFC" or "containing prohibited code points" "rejected prior to DNS lookup".
        /// The capitals of ASCII alone are taken as their small letters - "München": a domain of the
        /// DNS is not case sensitive in them (RFC 5321 §2.4, RFC 4343).
        /// </summary>
        /// <remarks>
        /// The rules are those of RFC 5891 §5.4, from tables of our own, and the same on every machine:
        /// what IdnMapping says depends on ICU, or on Windows, and without ICU it is IDNA2003.
        /// </remarks>
        /// <param name="Label">One label of a domain name, without a dot.</param>
        public static Boolean IsULabel(String Label)
        {

            if (String.IsNullOrEmpty(Label) || IsAscii(Label) || Label.Contains('.'))
                return false;

            var label   = AsciiLowerCase(Label);
            var tables  = UnicodeTables.Instance;
            var runes   = label.EnumerateRunes().ToArray();

            return tables.Normalize(label, Compatibility: false) == label                        &&

                   // RFC 5891 §4.2.3.1: no "--" in the third and fourth place, no hyphen at either end.
                   !(label.Length >= 4 && label[2] == '-' && label[3] == '-')                     &&
                   label[0] != '-' && label[^1] != '-'                                            &&

                   // §4.2.3.2: "The Unicode string MUST NOT begin with a combining mark".
                   !tables.IsMark(runes[0].Value)                                                 &&

                   !runes.Any(IsDisallowed)                                                       &&
                   KeepsTheContextualRules(runes, tables)                                         &&
                   KeepsTheBidiRule       (runes, tables)                                         &&

                   // RFC 1035 §2.3.4: 63 octets or less.
                   ALabelOf(label).Length <= 63;

        }

        // The A-label of a U-label.
        private static String ALabelOf(String ULabel)
            => "xn--" + Punycode.Encode(AsciiLowerCase(ULabel));

        // The U-label of an A-label, or null when it is none: its A-label would be another.
        private static String? ULabelOf(String ALabel)
            => Punycode.Decode(AsciiLowerCase(ALabel)[4..]) is { } label &&
               IsULabel(label) &&
               ALabelOf(label) == AsciiLowerCase(ALabel)
                   ? label
                   : null;

        /// <summary>
        /// The contextual rules of RFC 5892 Appendix A.
        /// </summary>
        private static Boolean KeepsTheContextualRules(Rune[] Label, UnicodeTables Tables)
        {

            // A.1: (Joining_Type:{L,D})(Joining_Type:T)*\u200C(Joining_Type:T)*(Joining_Type:{R,D})
            Boolean Joins(Int32 at, Int32 step, Char one, Char other)
            {

                var i = at + step;
                while (i >= 0 && i < Label.Length && Tables.JoiningType(Label[i].Value) == 'T')
                    i += step;

                return i >= 0 && i < Label.Length && Tables.JoiningType(Label[i].Value) is { } type && (type == one || type == other);

            }

            Boolean Is(Int32 at, Int32 codePoint)
                => at >= 0 && at < Label.Length && Label[at].Value == codePoint;

            String? ScriptAt(Int32 at)
                => at >= 0 && at < Label.Length ? Tables.Script(Label[at].Value) : null;

            for (var i = 0; i < Label.Length; i++)
            {

                // 9 is the class of a virama.
                var behindVirama = i > 0 && Tables.CombiningClass(Label[i - 1].Value) == 9;

                if (!(Label[i].Value switch {
                          0x200C                   => behindVirama || (Joins(i, -1, 'L', 'D') && Joins(i, +1, 'R', 'D')),
                          0x200D                   => behindVirama,
                          0x00B7                   => Is(i - 1, 'l') && Is(i + 1, 'l'),
                          0x0375                   => ScriptAt(i + 1) == "Greek",
                          0x05F3 or 0x05F4         => ScriptAt(i - 1) == "Hebrew",
                          0x30FB                   => Label.Any(rune => Tables.Script(rune.Value) is "Hiragana" or "Katakana" or "Han"),
                          >= 0x0660 and <= 0x0669  => !Label.Any(rune => rune.Value is >= 0x06F0 and <= 0x06F9),
                          >= 0x06F0 and <= 0x06F9  => !Label.Any(rune => rune.Value is >= 0x0660 and <= 0x0669),
                          _                        => true
                      }))
                    return false;

            }

            return true;

        }

        /// <summary>
        /// The Bidi Rule of RFC 5893 §2, for a label with a right-to-left character in it. RFC 5891
        /// §5.4: "the application SHOULD apply the following test", which is that one - a reader sees
        /// the characters of such a label in another order than the one they have.
        /// </summary>
        private static Boolean KeepsTheBidiRule(Rune[] Label, UnicodeTables Tables)
        {

            var classes = Label.Select(rune => Tables.BidiClass(rune.Value)).ToArray();

            if (!classes.Any(bidi => bidi is "R" or "AL" or "AN"))
                return true;

            var last    = classes.LastOrDefault(bidi => bidi != "NSM");

            return classes[0] is "R" or "AL"                                             // rule 1 - and 5: none in an LTR label
                       && !classes.Contains("L")                                         // rule 2
                       && last is "R" or "AL" or "EN" or "AN"                            // rule 3
                       && !(classes.Contains("EN") && classes.Contains("AN"));           // rule 4

        }

        /// <summary>
        /// Whether RFC 5892 §3 derives DISALLOWED or UNASSIGNED for a code point that is not ASCII:
        /// PVALID are letters, digits and marks (§2.1, LetterDigits) that are stable (§2.2), and the
        /// exceptions of §2.6; a code point with a contextual rule (§2.6 CONTEXTO, §2.8 CONTEXTJ) is
        /// let in, see <see cref="KeepsTheContextualRules"/>.
        /// </summary>
        private static Boolean IsDisallowed(Rune CodePoint)

            => CodePoint.Value switch {
                   <= 0x7F                                                       => false,
                   // §2.6, Exceptions: PVALID that would be DISALLOWED, and CONTEXTO.
                   0x00DF or 0x03C2                                              => false,
                   0x06FD or 0x06FE or 0x0F0B or 0x3007                          => false,
                   0x00B7 or 0x0375 or 0x05F3 or 0x05F4 or 0x30FB                => false,
                   // §2.8, JoinControl: CONTEXTJ.
                   0x200C or 0x200D                                              => false,
                   // §2.6, Exceptions: DISALLOWED that would be PVALID.
                   0x0640 or 0x07FA or 0x302E or 0x302F or >= 0x3031 and <= 0x3035 or 0x303B => true,
                   // §2.3, IgnorableProperties: the Default_Ignorable_Code_Points that are marks - nobody
                   // sees COMBINING GRAPHEME JOINER, two Khmer vowels, and the variation selectors.
                   0x034F or 0x17B4 or 0x17B5 or >= 0x180B and <= 0x180D or 0x180F or
                   >= 0xFE00 and <= 0xFE0F or >= 0xE0100 and <= 0xE01EF          => true,
                   // §2.4, IgnorableBlocks: Combining Diacritical Marks for Symbols, Musical Symbols,
                   // Ancient Greek Musical Notation.
                   >= 0x20D0 and <= 0x20FF or >= 0x1D100 and <= 0x1D1FF or >= 0x1D200 and <= 0x1D24F => true,
                   // §2.9, OldHangulJamo.
                   >= 0x1100 and <= 0x11FF or >= 0xA960 and <= 0xA97C or >= 0xD7B0 and <= 0xD7FB => true,
                   _ => !UnicodeTables.Instance.IsLetterDigit(CodePoint.Value) ||
                         UnicodeTables.Instance.IsUnstable(CodePoint)
               };

        // The capitals of ASCII in small letters, and nothing else.
        private static String AsciiLowerCase(String Text)
            => String.Create(Text.Length, Text, (span, text) => {
                   for (var i = 0; i < text.Length; i++)
                       span[i] = Char.IsAsciiLetterUpper(text[i]) ? (Char) (text[i] | 0x20) : text[i];
               });


        private static Boolean IsAscii(String Text)
        {

            foreach (var c in Text)
                if (c > 0x7F)
                    return false;

            return true;

        }

    }

}
