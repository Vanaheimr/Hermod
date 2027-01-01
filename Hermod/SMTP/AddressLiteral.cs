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

using NetAddress = System.Net.IPAddress;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// The address literals of RFC 5321 §4.1.3, as its grammar has them - not as the platform reads
    /// an address:
    /// <code>
    /// address-literal      = "[" ( IPv4-address-literal / IPv6-address-literal / General-address-literal ) "]"
    /// IPv4-address-literal = Snum 3("."  Snum)
    /// IPv6-address-literal = "IPv6:" IPv6-addr
    /// Snum                 = 1*3DIGIT ; representing a decimal integer value in the range 0 through 255
    /// IPv6-addr            = IPv6-full / IPv6-comp / IPv6v4-full / IPv6v4-comp
    /// IPv6-hex             = 1*4HEXDIG
    /// IPv6-full            = IPv6-hex 7(":" IPv6-hex)
    /// IPv6-comp            = [IPv6-hex *5(":" IPv6-hex)] "::" [IPv6-hex *5(":" IPv6-hex)]
    /// IPv6v4-full          = IPv6-hex 5(":" IPv6-hex) ":" IPv4-address-literal
    /// IPv6v4-comp          = [IPv6-hex *3(":" IPv6-hex)] "::" [IPv6-hex *3(":" IPv6-hex) ":"] IPv4-address-literal
    /// </code>
    /// "IPv6:" is a quoted string of ABNF, and as such without regard to case (RFC 5234 §2.3). A
    /// General-address-literal needs a Standardized-tag that "MUST be specified in a Standards-Track
    /// RFC and registered with IANA" - and none but "IPv6" is: what has another tag names no host.
    /// The platform reads more than this grammar - "127.1", "2130706433", "0x7f.0.0.1", an IPv4
    /// address after "IPv6:", an IPv6 address without it -, and none of that is an address literal.
    /// </summary>
    public static class AddressLiteral
    {

        /// <summary>
        /// Whether a domain - of a mailbox, of a host - is an address literal of RFC 5321 §4.1.3,
        /// brackets and all; if so, the address it names.
        /// </summary>
        /// <param name="Text">"[192.0.2.1]", "[IPv6:2001:db8::1]", ...</param>
        /// <param name="Address">The address the literal names.</param>
        public static Boolean TryParse(String?                               Text,
                                       [NotNullWhen(true)] out NetAddress?  Address)
        {

            Address = null;

            if (Text is null || Text.Length < 3 || Text[0] != '[' || Text[^1] != ']')
                return false;

            var content = Text[1..^1];

            if (content.StartsWith("IPv6:", StringComparison.OrdinalIgnoreCase))
                return TryParseIPv6(content[5..], out Address);

            if (TryParseIPv4(content, out var octets))
            {
                Address = new NetAddress(octets);
                return true;
            }

            return false;

        }

        /// <summary>
        /// Whether a domain is an address literal of RFC 5321 §4.1.3, brackets and all.
        /// </summary>
        public static Boolean IsValid(String? Text)
            => TryParse(Text, out _);


        /// <summary>
        /// IPv4-address-literal = Snum 3("."  Snum): four decimal numbers of one to three digits,
        /// each 255 at most - a leading zero is a digit, not octal.
        /// </summary>
        private static Boolean TryParseIPv4(String Text, [NotNullWhen(true)] out Byte[]? Octets)
        {

            Octets = null;

            var snums = Text.Split('.');

            if (snums.Length != 4)
                return false;

            var octets = new Byte[4];

            for (var i = 0; i < 4; i++)
            {

                var snum = snums[i];

                if (snum.Length is < 1 or > 3 || !snum.All(Char.IsAsciiDigit))
                    return false;

                var value = Int32.Parse(snum, System.Globalization.CultureInfo.InvariantCulture);

                if (value > 255)
                    return false;

                octets[i] = (Byte) value;

            }

            Octets = octets;
            return true;

        }

        /// <summary>
        /// IPv6-addr: eight groups of one to four hex digits, or six of them and an IPv4 address;
        /// with "::" for at least two groups of zeros, six groups at most besides it, or four and an
        /// IPv4 address. No zone, no prefix length, no brackets.
        /// </summary>
        private static Boolean TryParseIPv6(String Text, [NotNullWhen(true)] out NetAddress? Address)
        {

            Address = null;

            // The last group may be an IPv4-address-literal - as two groups, and in decimal.
            var    lastColon  = Text.LastIndexOf(':');
            var    hexPart    = Text;
            Byte[]? ipv4      = null;

            if (Text.Contains('.'))
            {

                if (lastColon < 0 || !TryParseIPv4(Text[(lastColon + 1)..], out ipv4))
                    return false;

                // "::" right before the IPv4 address keeps its colons; a single ":" goes with it.
                hexPart = Text.EndsWith("::" + Text[(lastColon + 1)..], StringComparison.Ordinal)
                              ? Text[..(lastColon + 1)]
                              : Text[..lastColon];

            }

            var compressed = hexPart.IndexOf("::", StringComparison.Ordinal);

            if (compressed >= 0 && hexPart.LastIndexOf("::", StringComparison.Ordinal) != compressed)
                return false;

            Int32 groups;

            if (compressed < 0)
            {

                if (!TryCountGroups(hexPart, out groups))
                    return false;

                if (groups != (ipv4 is null ? 8 : 6))
                    return false;

            }

            else
            {

                if (!TryCountGroups(hexPart[..compressed],       out var before) ||
                    !TryCountGroups(hexPart[(compressed + 2)..], out var after))
                    return false;

                groups = before + after;

                // "The "::" represents at least 2 16-bit groups of zeros."
                if (groups > (ipv4 is null ? 6 : 4))
                    return false;

            }

            // Validated - the platform reads it now, the IPv4 octets as decimal.
            var normalized = ipv4 is null
                                 ? Text
                                 : hexPart + (hexPart.EndsWith(':') ? "" : ":") + String.Join('.', ipv4);

            if (!NetAddress.TryParse(normalized, out var address) ||
                address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6)
                return false;

            Address = address;
            return true;

        }

        /// <summary>
        /// How many groups of one to four hex digits, separated by single colons, a text is; "" is
        /// none.
        /// </summary>
        private static Boolean TryCountGroups(String Text, out Int32 Groups)
        {

            Groups = 0;

            if (Text.Length == 0)
                return true;

            foreach (var group in Text.Split(':'))
            {

                if (group.Length is < 1 or > 4 || !group.All(Char.IsAsciiHexDigit))
                    return false;

                Groups++;

            }

            return true;

        }

    }

}
