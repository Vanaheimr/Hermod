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

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// A label as text, for every label there is.
    /// </summary>
    /// <remarks>
    /// <para>
    /// RFC 2181 §11: "any binary string whatever can be used as the label of any resource
    /// record." Hermod holds a label as text and reads its octets as UTF-8, and not every
    /// octet string is that. An octet which is no part of a UTF-8 sequence becomes a
    /// character that no UTF-8 text can have: the half of a surrogate pair, U+DC00 plus
    /// the octet. Written, it is the octet again, and in the presentation format \DDD.
    /// </para>
    /// <para>
    /// So two different labels never have the same text, and the one that came is the one
    /// that goes out.
    /// </para>
    /// </remarks>
    internal static class DNSLabelText
    {

        private const Char Lowest  = '\uDC80';
        private const Char Highest = '\uDCFF';

        /// <summary>
        /// Whether a character stands for an octet that is not UTF-8.
        /// </summary>
        internal static Boolean IsOctet(Char Character)
            => Character is >= Lowest and <= Highest;

        /// <summary>
        /// The text of the octets of a label.
        /// </summary>
        internal static String Decode(ReadOnlySpan<Byte> Octets)
        {

            if (System.Text.Unicode.Utf8.IsValid(Octets))
                return Encoding.UTF8.GetString(Octets);

            var text = new StringBuilder();

            while (Octets.Length > 0)
            {

                if (Rune.DecodeFromUtf8(Octets, out var rune, out var consumed) == System.Buffers.OperationStatus.Done)
                    text.Append(rune.ToString());

                else
                    foreach (var octet in Octets[..consumed])
                        text.Append((Char) (0xDC00 + octet));

                Octets = Octets[consumed..];

            }

            return text.ToString();

        }

        /// <summary>
        /// The octets of a label that is given as text.
        /// </summary>
        /// <exception cref="EncoderFallbackException">The text has half a surrogate pair that stands for no octet.</exception>
        internal static Byte[] Encode(String Text)
        {

            if (!Text.Any(Char.IsSurrogate))
                return Encoding.UTF8.GetBytes(Text);

            var octets = new List<Byte>();

            for (var i = 0; i < Text.Length; i++)
            {

                if (Rune.TryGetRuneAt(Text, i, out var rune))
                {
                    octets.AddRange(Encoding.UTF8.GetBytes(rune.ToString()));
                    i += rune.Utf16SequenceLength - 1;
                }

                else if (IsOctet(Text[i]))
                    octets.Add((Byte) (Text[i] - 0xDC00));

                else
                    throw new EncoderFallbackException($"The character at index {i} is half a surrogate pair!");

            }

            return [.. octets];

        }

    }

}
