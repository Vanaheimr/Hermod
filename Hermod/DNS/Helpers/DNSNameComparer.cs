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

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// Compares names, and parts of names, the way the DNS does.
    /// </summary>
    /// <remarks>
    /// RFC 4343 §3 folds the letters of ASCII, and "the DNS case insensitivity does NOT
    /// correspond to the case folding specified in [ISO-8859-1]". .NET's OrdinalIgnoreCase
    /// folds every letter it knows, so that two names which differ in "Ü" and "ü", and
    /// are two names in the DNS, would be one: one entry in a cache, one owner in a zone.
    /// </remarks>
    internal sealed class DNSNameComparer : StringComparer
    {

        internal static readonly DNSNameComparer Instance = new ();

        private DNSNameComparer()
        { }

        public override Int32 Compare(String? Name1, String? Name2)

            => String.CompareOrdinal(
                   Name1 is null ? null : DNSServiceName.ASCIICaseFold(Name1),
                   Name2 is null ? null : DNSServiceName.ASCIICaseFold(Name2)
               );

        public override Boolean Equals(String? Name1, String? Name2)

            => Name1 is null || Name2 is null
                   ? Name1 is null && Name2 is null
                   : DNSServiceName.EqualsASCIICaseFolded(Name1, Name2);

        public override Int32 GetHashCode(String Name)

            => DNSServiceName.ASCIICaseFold(Name).GetHashCode(StringComparison.Ordinal);

        /// <summary>
        /// Whether a name is the given zone, or below it. Both are in the presentation
        /// format, with or without the dot of the root.
        /// </summary>
        /// <remarks>
        /// The dot in front of the zone has to end a label. In "a\.b.example." the first
        /// one is a character of the label, and the name is not below "b.example.": it
        /// belongs to "example.", whoever has the other zone.
        /// </remarks>
        internal static Boolean IsAtOrBelow(String Name, String Zone)
        {

            var name = (DNSServiceName.IsAbsolute(Name) ? Name[..^1] : Name).AsSpan();
            var zone = (DNSServiceName.IsAbsolute(Zone) ? Zone[..^1] : Zone).AsSpan();

            if (zone.Length == 0)
                return true;

            var dot  = name.Length - zone.Length - 1;

            return dot == -1
                       ? DNSServiceName.EqualsASCIICaseFolded(name, zone)
                       : dot > 0                                &&
                         name[dot] == '.'                       &&
                         !DNSServiceName.IsEscaped(name, dot)   &&
                         DNSServiceName.EqualsASCIICaseFolded(name[(dot + 1)..], zone);

        }

    }

}
