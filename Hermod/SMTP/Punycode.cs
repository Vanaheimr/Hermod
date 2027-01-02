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

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// Punycode (RFC 3492), the encoding of a U-label in an A-label.
    /// </summary>
    internal static class Punycode
    {

        // RFC 3492 §5.
        private const Int32 Base = 36, TMin = 1, TMax = 26, Skew = 38, Damp = 700, InitialBias = 72, InitialN = 0x80;

        // §6.1
        private static Int32 Adapt(Int32 Delta, Int32 NumberOfPoints, Boolean First)
        {

            Delta  = First ? Delta / Damp : Delta / 2;
            Delta += Delta / NumberOfPoints;

            var k = 0;

            for (; Delta > (Base - TMin) * TMax / 2; k += Base)
                Delta /= Base - TMin;

            return k + (Base - TMin + 1) * Delta / (Delta + Skew);

        }

        private static Int32 Threshold(Int32 K, Int32 Bias)
            => Math.Clamp(K - Bias, TMin, TMax);


        /// <summary>
        /// Encode a text (§6.3), without the "xn--" in front.
        /// </summary>
        public static String Encode(String Text)
        {

            var codePoints  = Text.EnumerateRunes().Select(rune => rune.Value).ToArray();
            var output      = new StringBuilder(String.Concat(codePoints.Where(c => c < 0x80).Select(c => (Char) c)));
            var basic       = output.Length;
            var handled     = basic;

            if (basic > 0)
                output.Append('-');

            var n      = InitialN;
            var delta  = 0;
            var bias   = InitialBias;

            while (handled < codePoints.Length)
            {

                var next = codePoints.Where(c => c >= n).Min();

                delta = checked (delta + (next - n) * (handled + 1));
                n     = next;

                foreach (var c in codePoints)
                {

                    if (c < n)
                        delta++;

                    else if (c == n)
                    {

                        var q = delta;

                        for (var k = Base; ; k += Base)
                        {
                            var t = Threshold(k, bias);
                            if (q < t)
                                break;
                            output.Append(Digit(t + (q - t) % (Base - t)));
                            q = (q - t) / (Base - t);
                        }

                        output.Append(Digit(q));
                        bias   = Adapt(delta, handled + 1, handled == basic);
                        delta  = 0;
                        handled++;

                    }

                }

                delta++;
                n++;

            }

            return output.ToString();

        }

        /// <summary>
        /// Decode a text (§6.2), without the "xn--" in front; null when it is no Punycode.
        /// </summary>
        public static String? Decode(String Text)
        {

            var last    = Text.LastIndexOf('-');
            var output  = Text[..Math.Max(last, 0)].Select(c => (Int32) c).ToList();

            if (output.Any(c => c >= 0x80))
                return null;

            Int64 n     = InitialN;
            Int64 i     = 0;
            var   bias  = InitialBias;

            for (var at = last + 1; at < Text.Length; )
            {

                var   before  = i;
                Int64 weight  = 1;

                for (var k = Base; ; k += Base)
                {

                    if (at >= Text.Length || Value(Text[at++]) is not { } digit)
                        return null;

                    i += digit * weight;
                    if (i > Int32.MaxValue)
                        return null;

                    var t = Threshold(k, bias);
                    if (digit < t)
                        break;

                    weight *= Base - t;
                    if (weight > Int32.MaxValue)
                        return null;

                }

                bias  = Adapt((Int32) (i - before), output.Count + 1, before == 0);
                n    += i / (output.Count + 1);
                i    %= output.Count + 1;

                if (!Rune.IsValid((Int32) Math.Min(n, Int32.MaxValue)))
                    return null;

                output.Insert((Int32) i++, (Int32) n);

            }

            return String.Concat(output.Select(codePoint => new Rune(codePoint).ToString()));

        }


        // a to z are 0 to 25, 0 to 9 are 26 to 35.
        private static Char Digit(Int32 Value)
            => (Char) (Value < 26 ? 'a' + Value : '0' + Value - 26);

        private static Int32? Value(Char Digit)
            => Digit switch {
                   >= 'a' and <= 'z' => Digit - 'a',
                   >= 'A' and <= 'Z' => Digit - 'A',
                   >= '0' and <= '9' => Digit - '0' + 26,
                   _                 => null
               };

    }

}
