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
        /// from A-label A1". The conversion here maps what a user types (UTS #46) - fullwidth
        /// letters to ASCII, U+3002 to a dot, a SOFT HYPHEN to nothing, capitals to small letters -;
        /// a label it changes is no U-label: none of those characters is PVALID (RFC 5892), and
        /// RFC 5891 §5.4 has a label "not in NFC" or "containing prohibited code points" "rejected
        /// prior to DNS lookup". The capitals of ASCII alone are taken as their small letters -
        /// "München": a domain of the DNS is not case sensitive in them (RFC 5321 §2.4, RFC 4343).
        /// UTS #46 lets in what IDNA2003 had let in and IDNA2008 has not - symbols, emoji and
        /// punctuation -; RFC 5892 has those DISALLOWED, see <see cref="IsDisallowed"/>.
        /// </summary>
        /// <param name="Label">One label of a domain name, without a dot.</param>
        public static Boolean IsULabel(String Label)
        {

            if (String.IsNullOrEmpty(Label) || IsAscii(Label))
                return false;

            try
            {

                if (!Label.IsNormalized(NormalizationForm.FormC) || Label.EnumerateRunes().Any(IsDisallowed))
                    return false;

                var aLabel = idn.GetAscii(Label);

                return aLabel.StartsWith("xn--", StringComparison.OrdinalIgnoreCase) &&
                       !aLabel.Contains('.') &&
                       String.Equals(idn.GetUnicode(aLabel), AsciiLowerCase(Label), StringComparison.Ordinal);

            }
            catch (ArgumentException)
            {
                return false;
            }

        }

        /// <summary>
        /// Whether RFC 5892 §3 derives DISALLOWED or UNASSIGNED for a code point that is not ASCII, as
        /// far as its general category says: PVALID are letters, digits and marks (§2.1, LetterDigits)
        /// - which of the letters are changed by the mapping is for the caller - and the exceptions of
        /// §2.6; a code point with a contextual rule (§2.6 CONTEXTO, §2.8 CONTEXTJ) is let in, its
        /// rule for the conversion to judge.
        /// </summary>
        private static Boolean IsDisallowed(Rune CodePoint)

            => CodePoint.Value switch {
                   <= 0x7F                                                       => false,
                   // §2.6, Exceptions: PVALID that would be DISALLOWED, and CONTEXTO.
                   0x06FD or 0x06FE or 0x0F0B or 0x3007                          => false,
                   0x00B7 or 0x0375 or 0x05F3 or 0x05F4 or 0x30FB                => false,
                   // §2.8, JoinControl: CONTEXTJ.
                   0x200C or 0x200D                                              => false,
                   // §2.6, Exceptions: DISALLOWED that would be PVALID.
                   0x0640 or 0x07FA or 0x302E or 0x302F or >= 0x3031 and <= 0x3035 or 0x303B => true,
                   // §2.9, OldHangulJamo.
                   >= 0x1100 and <= 0x11FF or >= 0xA960 and <= 0xA97C or >= 0xD7B0 and <= 0xD7FB => true,
                   _ => Rune.GetUnicodeCategory(CodePoint) is not (
                            UnicodeCategory.UppercaseLetter     or UnicodeCategory.LowercaseLetter or UnicodeCategory.OtherLetter          or
                            UnicodeCategory.ModifierLetter      or UnicodeCategory.DecimalDigitNumber or
                            UnicodeCategory.NonSpacingMark      or UnicodeCategory.SpacingCombiningMark)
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
