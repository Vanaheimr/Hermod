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

using System.Diagnostics.CodeAnalysis;
using System.Text;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// The &lt;character-string&gt; of RFC 1035, as octets.
    /// </summary>
    /// <remarks>
    /// RFC 1035 §3.3: "&lt;character-string&gt; is treated as binary information". Most of
    /// them are text, and the records offer them as text; but what a record holds and
    /// writes are the octets it was made of. An octet that is no character of the
    /// encoding somebody reads it with would otherwise become another one, and a
    /// signature over the record would no longer verify.
    /// </remarks>
    internal static class CharacterStrings
    {

        #region Data

        /// <summary>
        /// The maximum length of a &lt;character-string&gt; in octets (RFC 1035 §3.3).
        /// </summary>
        internal const Int32 MaxLength = 255;

        private static readonly UTF8Encoding strictUTF8 = new (false, true);

        #endregion


        #region Encode(Text) / Decode(Octets)

        /// <summary>
        /// The octets of a text: UTF-8 (RFC 6763 §6.5), which for ASCII is ASCII.
        /// </summary>
        internal static Byte[] Encode(String Text)
            => Encoding.UTF8.GetBytes(Text);

        /// <summary>
        /// The text of some octets. What is not UTF-8 among them is shown as U+FFFD.
        /// </summary>
        internal static String Decode(Byte[] Octets)
            => Encoding.UTF8.GetString(Octets);

        #endregion

        #region Read(Stream) / ReadAll(Stream, RDLength)

        /// <summary>
        /// Read one &lt;character-string&gt;.
        /// </summary>
        internal static Byte[] Read(Stream Stream)
        {

            var length = Stream.ReadByte();

            if (length < 0)
                throw new EndOfStreamException("Unexpected end of stream while reading a character-string!");

            var octets = new Byte[length];
            Stream.ReadExactly(octets, 0, length);

            return octets;

        }

        /// <summary>
        /// Read the &lt;character-string&gt;s that fill exactly RDLength octets.
        /// </summary>
        internal static Byte[][] ReadAll(Stream Stream, Int32 RDLength)
        {

            var strings    = new List<Byte[]>();
            var remaining  = RDLength;

            while (remaining > 0)
            {

                var octets  = Read(Stream);
                remaining  -= 1 + octets.Length;

                if (remaining < 0)
                    throw new InvalidDataException($"character-string of {octets.Length} bytes exceeds the {octets.Length + remaining} bytes remaining within RDLENGTH!");

                strings.Add(octets);

            }

            return [.. strings];

        }

        #endregion

        #region Write(Stream, Octets)

        /// <summary>
        /// Write one &lt;character-string&gt;: its length and its octets.
        /// </summary>
        internal static void Write(Stream Stream, Byte[] Octets)
        {

            if (Octets.Length > MaxLength)
                throw new InvalidOperationException($"A character-string must not exceed {MaxLength} octets (RFC 1035 §3.3), but has {Octets.Length}!");

            Stream.WriteByte((Byte) Octets.Length);
            Stream.Write    (Octets, 0, Octets.Length);

        }

        #endregion


        #region TryParse(Text, out Strings)

        /// <summary>
        /// Read the character-strings of an RDATA in presentation format, each
        /// written either way RFC 1035 §5.1 allows.
        /// </summary>
        /// <remarks>
        /// RFC 1035 §5.1: a character-string "is expressed in one or two ways:
        /// as a contiguous set of characters without interior spaces, or as a
        /// string beginning with a " and ending with a "". The two may be mixed
        /// on one line, and the file's two escapes hold in both. A quote ends a
        /// string written without quotes and starts the next, as it does in
        /// BIND. Whatever this reader refuses is not read some other way: a
        /// fallback that took the text as it lay kept backslashes and quotes
        /// the record never had.
        /// </remarks>
        /// <param name="Text">The RDATA as written.</param>
        /// <param name="Strings">The octets of each character-string.</param>
        internal static Boolean TryParse(String                                 Text,
                                         [NotNullWhen(true)] out List<Byte[]>?  Strings)
        {

            Strings = null;

            var strings  = new List<Byte[]>();
            var i        = 0;

            while (i < Text.Length)
            {

                if (Char.IsWhiteSpace(Text[i]))
                {
                    i++;
                    continue;
                }

                var quoted  = Text[i] == '"';
                var octets  = new List<Byte>();

                if (quoted)
                    i++;

                while (true)
                {

                    if (i >= Text.Length)
                    {

                        // A quoted string ends in a quote, and one that runs out
                        // first is not one.
                        if (quoted)
                            return false;

                        break;

                    }

                    if (Text[i] == '"')
                    {

                        // The closing quote of this string, or the opening quote
                        // of the next one after a string without quotes.
                        if (quoted)
                            i++;

                        break;

                    }

                    if (!quoted && Char.IsWhiteSpace(Text[i]))
                        break;

                    if (Text[i] == '\\')
                    {

                        // A backslash at the very end quotes nothing.
                        if (++i >= Text.Length)
                            return false;

                        // RFC 1035 §5.1: "\DDD where each D is a digit is the octet
                        // corresponding to the decimal number described by DDD." A digit
                        // after the backslash makes this form, and it has three of them:
                        // one or two are neither form, and a number past 255 is no octet.
                        if (Char.IsAsciiDigit(Text[i]))
                        {

                            if (i + 2 >= Text.Length ||
                                !Char.IsAsciiDigit(Text[i + 1]) ||
                                !Char.IsAsciiDigit(Text[i + 2]))
                            {
                                return false;
                            }

                            var value = (Text[i]     - '0') * 100 +
                                        (Text[i + 1] - '0') *  10 +
                                        (Text[i + 2] - '0');

                            if (value > Byte.MaxValue)
                                return false;

                            octets.Add((Byte) value);
                            i += 3;
                            continue;

                        }

                        // And "\X where X is any character other than a digit (0-9), is
                        // used to quote that character so that its special meaning does
                        // not apply": X is taken below, whatever it is.

                    }

                    var length = Char.IsHighSurrogate(Text[i]) && i + 1 < Text.Length && Char.IsLowSurrogate(Text[i + 1])
                                     ? 2
                                     : 1;

                    octets.AddRange(Encoding.UTF8.GetBytes(Text.Substring(i, length)));
                    i += length;

                }

                strings.Add([.. octets]);

            }

            Strings = strings;
            return true;

        }

        #endregion

        #region TryParseOne(Text, out Octets)

        /// <summary>
        /// Read a text that is exactly one character-string.
        /// </summary>
        internal static Boolean TryParseOne(String                           Text,
                                            [NotNullWhen(true)] out Byte[]?  Octets)
        {

            Octets = TryParse(Text, out var strings) && strings.Count == 1
                         ? strings[0]
                         : null;

            return Octets is not null;

        }

        #endregion

        #region ToPresentation(Octets)

        /// <summary>
        /// The presentation format of a character-string: quoted, with a quote and a
        /// backslash escaped, and as \DDD what is no character that can be written down.
        /// </summary>
        internal static String ToPresentation(Byte[] Octets)
        {

            String? text;

            try
            {
                text = strictUTF8.GetString(Octets);
            }
            catch (DecoderFallbackException)
            {
                text = null;
            }

            var result = new StringBuilder("\"");

            // Octets that are not UTF-8 throughout are written one by one.
            foreach (var character in text ?? Encoding.Latin1.GetString(Octets))
            {

                if (character is '"' or '\\')
                    result.Append('\\').Append(character);

                else if (character < 0x20 || character == 0x7F || (text is null && character > 0x7F))
                    result.Append('\\').Append(((Int32) character).ToString("D3"));

                else
                    result.Append(character);

            }

            return result.Append('"').ToString();

        }

        #endregion

    }

}
