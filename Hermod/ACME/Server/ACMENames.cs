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
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.ACME.Server
{

    using IPAddress = System.Net.IPAddress;

    /// <summary>
    /// The names of a certificate, as text.
    /// </summary>
    internal static class ACMENames
    {

        private static readonly Regex HostName = new (@"^(\*\.)?([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?$");

        #region IsValid(Name, out Why)

        /// <summary>
        /// Whether a name is one a certificate can carry, and why not.
        /// </summary>
        public static Boolean IsValid(String                            Name,
                                      [NotNullWhen(false)] out String?  Why)
        {

            Why = null;

            if (IPAddress.TryParse(Name, out _))
                return true;

            if (Name.Contains("://"))
            {
                if (Uri.TryCreate(Name, UriKind.Absolute, out _))
                    return true;
                Why = $"'{Name}' looks like a URI and is none.";
                return false;
            }

            if (Name.Contains('@'))
            {
                if (Name.IndexOf('@') > 0 && Name.IndexOf('@') == Name.LastIndexOf('@') && Name.IndexOf('@') < Name.Length - 1)
                    return true;
                Why = $"'{Name}' looks like a mail address and is none.";
                return false;
            }

            if (Name.Length <= 253 && HostName.IsMatch(Name))
                return true;

            Why = $"'{Name}' is neither a host name, an IP address, a mail address nor a URI.";
            return false;

        }

        #endregion

        #region Of(Certificate) / Of(Extensions)

        /// <summary>
        /// The alternative names a certificate - or a request - carries, as text.
        /// </summary>
        public static List<String> Of(IEnumerable<X509Extension> Extensions)
        {

            var names = new List<String>();

            foreach (var extension in Extensions)
            {

                if (extension.Oid?.Value != "2.5.29.17")
                    continue;

                var san = extension as X509SubjectAlternativeNameExtension
                              ?? new X509SubjectAlternativeNameExtension(extension.RawData, extension.Critical);

                names.AddRange(san.EnumerateDnsNames());
                names.AddRange(san.EnumerateIPAddresses().Select(address => address.ToString()));

                // Mail addresses and URIs are not enumerated by .NET, and are
                // read from the extension's own words, as Format() writes them:
                // "RFC822 Name=" and "URL=" on Windows, "email:" and "URI:" where
                // OpenSSL formats it - one per line on the one, separated by
                // commas on the other.
                foreach (var part in san.Format(true).Split([ '\n', ',' ], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    foreach (var prefix in new[] { "RFC822 Name=", "email:", "URL=", "URI:" })
                    {
                        if (part.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                            names.Add(part[prefix.Length..]);
                    }
                }

            }

            return names;

        }

        public static List<String> Of(X509Certificate2 Certificate)

            => Of(Certificate.Extensions.Cast<X509Extension>());

        #endregion

    }

}
