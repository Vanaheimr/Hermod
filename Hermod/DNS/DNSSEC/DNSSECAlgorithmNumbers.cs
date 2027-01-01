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

using System.Globalization;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// The algorithm field of DNSKEY, DS, RRSIG, CERT and their relatives in
    /// presentation format.
    /// </summary>
    /// <remarks>
    /// RFC 4034 §5.3, and §2.2 and §3.2 likewise: "The Algorithm field MUST be represented
    /// either as an unsigned decimal integer or as an algorithm mnemonic specified in
    /// Appendix A.1." Hermod writes the number, and reads both.
    /// </remarks>
    internal static class DNSSECAlgorithmNumbers
    {

        /// <summary>
        /// Read an algorithm: a number, or a mnemonic of IANA's registry "DNS Security
        /// Algorithm Numbers", or one of the three older names BIND writes.
        /// </summary>
        internal static Byte Parse(String Text)

            => Text.ToUpperInvariant() switch {
                   "RSAMD5"                                  =>   1,
                   "DH"                                      =>   2,
                   "DSA"                                     =>   3,
                   "RSASHA1"                                 =>   5,
                   "DSA-NSEC3-SHA1"     or "NSEC3DSA"        =>   6,
                   "RSASHA1-NSEC3-SHA1" or "NSEC3RSASHA1"    =>   7,
                   "RSASHA256"                               =>   8,
                   "RSASHA512"                               =>  10,
                   "ECC-GOST"           or "ECCGOST"         =>  12,
                   "ECDSAP256SHA256"                         =>  13,
                   "ECDSAP384SHA384"                         =>  14,
                   "ED25519"                                 =>  15,
                   "ED448"                                   =>  16,
                   "SM2SM3"                                  =>  17,
                   "ECC-GOST12"                              =>  23,
                   "INDIRECT"                                => 252,
                   "PRIVATEDNS"                              => 253,
                   "PRIVATEOID"                              => 254,
                   _                                         => Byte.Parse(Text, NumberStyles.None, CultureInfo.InvariantCulture)
               };

    }

}
