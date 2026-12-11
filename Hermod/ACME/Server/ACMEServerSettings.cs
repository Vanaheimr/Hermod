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
using System.Net.Sockets;
using System.Text.RegularExpressions;

using Newtonsoft.Json.Linq;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.ACME.Server
{

    using IPAddress = System.Net.IPAddress;

    /// <summary>
    /// What an order is signed as: below which issuer, as what, for how long -
    /// and what a client is told of it. "issuer" and "profile" are the
    /// issuer's words (<see cref="IACMEIssuer.TryCheck"/>): a PKI's, the
    /// fingerprint of one of its CAs and "server" or "client".
    /// </summary>
    /// <param name="Issuer">What signs, in the issuer's words.</param>
    /// <param name="Profile">What is signed, in the issuer's words: "server" by default.</param>
    /// <param name="ValidDays">For how many days what it signs holds.</param>
    /// <param name="Description">What the directory says of it, where it is a named profile.</param>
    public sealed record ACMEServerProfile(String   Issuer,
                                           String   Profile,
                                           Int32    ValidDays,
                                           String?  Description = null)
    {

        /// <summary>
        /// For how many days at most anything is signed: a hundred years.
        /// </summary>
        public const Int32 MaxValidDays = 36_500;

        public JObject ToJSON()

            => new (
                   new JProperty("issuer",       Issuer),
                   new JProperty("profile",      Profile),
                   new JProperty("validDays",    ValidDays),
                   new JProperty("description",  Description)
               );

        /// <summary>
        /// One profile from its JSON, or why it is none - as far as it is the
        /// server's to say: whether the issuer signs it is the issuer's.
        /// </summary>
        public static Boolean TryParse(JToken?                                      JSON,
                                       String                                       Where,
                                       [NotNullWhen(true)]  out ACMEServerProfile?  Profile,
                                       [NotNullWhen(false)] out String?             Error)
        {

            Profile  = null;
            Error    = null;

            if (JSON is not JObject json)
            {
                Error = $"{Where} is {{ \"issuer\", \"profile\", \"validDays\", \"description\" }}.";
                return false;
            }

            var issuer = json["issuer"];

            if (issuer?.Type != JTokenType.String || String.IsNullOrWhiteSpace(issuer.Value<String>()))
            {
                Error = $"The \"issuer\" of {Where} names what signs.";
                return false;
            }

            var profile = json["profile"];

            if (profile is not null && profile.Type is not JTokenType.String and not JTokenType.Null)
            {
                Error = $"The \"profile\" of {Where} is text.";
                return false;
            }

            var token = json["validDays"];
            var days  = token is null || token.Type == JTokenType.Null ? ACMEServerSettings.DefaultValidDays : token.Type == JTokenType.Integer ? token.Value<Int32>() : -1;

            if (days < 1 || days > MaxValidDays)
            {
                Error = $"The \"validDays\" of {Where} is 1 to {MaxValidDays}.";
                return false;
            }

            var description = json["description"];

            if (description is not null && description.Type is not JTokenType.String and not JTokenType.Null)
            {
                Error = $"The \"description\" of {Where} is text.";
                return false;
            }

            Profile = new ACMEServerProfile(issuer.Value<String>()!.Trim(),
                                            profile?.Type == JTokenType.String ? profile.Value<String>()! : "server",
                                            days,
                                            description?.Type == JTokenType.String ? description.Value<String>() : null);
            return true;

        }

    }


    /// <summary>
    /// A rate limit of ACME (RFC 8555, section 6.6): so many within a window.
    /// </summary>
    /// <param name="Count">How many, one at least.</param>
    /// <param name="Window">Within how long, a second at least.</param>
    public sealed record ACMERateLimit(Int32     Count,
                                       TimeSpan  Window)
    {

        /// <summary>The window in words: "3600 seconds".</summary>
        public String InWords
            => $"{(Int64) Window.TotalSeconds} seconds";

        public JObject ToJSON()
            => new (new JProperty("count",    Count),
                    new JProperty("seconds",  (Int64) Window.TotalSeconds));

        /// <summary>
        /// { "count", "seconds" }, both whole and positive - or why not.
        /// </summary>
        public static Boolean TryParse(JToken                                    JSON,
                                       String                                    Where,
                                       [NotNullWhen(true)]  out ACMERateLimit?   Limit,
                                       [NotNullWhen(false)] out String?          Error)
        {

            Limit = null;
            Error = $"{Where} is {{ \"count\", \"seconds\" }}: how many within how many seconds, both one at least.";

            if (JSON is not JObject json ||
                json.Properties().Any(property => property.Name is not "count" and not "seconds") ||
                json["count"]?.  Type != JTokenType.Integer ||
                json["seconds"]?.Type != JTokenType.Integer)
            {
                return false;
            }

            var count   = json.Value<Int64>("count");
            var seconds = json.Value<Int64>("seconds");

            if (count < 1 || count > Int32.MaxValue || seconds < 1 || seconds > (Int64) TimeSpan.FromDays(3650).TotalSeconds)
                return false;

            Limit = new ACMERateLimit((Int32) count, TimeSpan.FromSeconds(seconds));
            Error = null;
            return true;

        }

    }


    /// <summary>
    /// What an ACME server (RFC 8555) signs, for whom and for which names - a
    /// PKI's, the "acme" of the "pki" section of its configuration file.
    /// </summary>
    /// <remarks>
    /// <code>
    /// "acme": {
    ///   "issuer": "&lt;fingerprint of a CA&gt;", "profile": "server", "validDays": 90,
    ///   "profiles": { "shortlived": { "issuer": "...", "validDays": 7, "description": "A week." } },
    ///   "externalAccountRequired": true,
    ///   "allowedNames": [ "lab.example.org", "10.0.0.0/8" ],
    ///   "challenges": [ "http-01", "dns-01", "tls-alpn-01" ],
    ///   "http01Port": 80,
    ///   "http01HTTPSPort": 443,
    ///   "tlsAlpn01Port": 443,
    ///   "caaIdentities": [ "pki.example.org" ],
    ///   "rateLimits": { "newOrdersPerAccount": { "count": 300, "seconds": 10800 } },
    ///   "termsOfService": "https://pki.example.org/terms"
    /// }
    /// </code>
    /// An order that names no profile is signed as the section itself says;
    /// one that names a profile - draft-ietf-acme-profiles, which Let's
    /// Encrypt speaks - as that profile says. Without an issuer, and without
    /// profiles, ACME signs nothing.
    /// <para>
    /// "allowedNames" are the names ACME signs for: a domain stands for itself
    /// and every name below it, an address for itself, and an address with a
    /// prefix length for every address of that network. None at all is every
    /// name whoever asks can prove control of - which is what a public CA does,
    /// and rarely what the PKI of a charging network should.
    /// </para>
    /// <para>
    /// With "externalAccountRequired", an account is opened with a key of the
    /// server's own only (RFC 8555, section 7.3.4): one that its operator made
    /// for it, once.
    /// </para>
    /// <para>
    /// With "caaIdentities", the domains CAA records name the CA by (RFC 8659,
    /// RFC 8555, section 7.1.1), the CAA records of every name are checked
    /// right before it is signed for: where they name other CAs only, or a
    /// critical property the server does not know, nothing is signed. Without
    /// them, CAA is not looked at - the PKI of a charging network signs for
    /// names of its own, which no CAA record names it in.
    /// </para>
    /// <para>
    /// "rateLimits" limit what an account creates (RFC 8555, section 6.6):
    /// "newOrdersPerAccount" how many new orders it places within so many
    /// seconds - beyond them the problem "rateLimited", with a Retry-After of
    /// when the next one is taken. None by default.
    /// </para>
    /// </remarks>
    /// <param name="Default">What an order without a profile is signed as; null for nothing.</param>
    /// <param name="Profiles">What an order with a profile is signed as, by the profile's name.</param>
    /// <param name="ExternalAccountRequired">Whether an account is opened only with a key the server's operator made for it.</param>
    /// <param name="AllowedNames">The domains and networks ACME signs for; empty for every one.</param>
    /// <param name="Challenges">The kinds of challenge offered: "http-01" and "dns-01" by default, "tls-alpn-01" (RFC 8737) where named.</param>
    /// <param name="HTTP01Port">The port http-01 asks at; 80 as RFC 8555 has it, another only on a bench.</param>
    /// <param name="TermsOfService">Where the terms of service are, which a new account then agrees to; none by default.</param>
    /// <param name="HTTP01HTTPSPort">The port of HTTPS a redirect of http-01 may lead to; 443 as Let's Encrypt has it, another only on a bench.</param>
    /// <param name="TLSALPN01Port">The port tls-alpn-01 asks at; 443 as RFC 8737 has it, another only on a bench.</param>
    public sealed record ACMEServerSettings(ACMEServerProfile?                              Default,
                                      IReadOnlyDictionary<String, ACMEServerProfile>  Profiles,
                                      Boolean                                   ExternalAccountRequired,
                                      IReadOnlyList<String>                     AllowedNames,
                                      IReadOnlyList<String>                     Challenges,
                                      UInt16                                    HTTP01Port      = 80,
                                      String?                                   TermsOfService  = null,
                                      UInt16                                    HTTP01HTTPSPort = 443,
                                      UInt16                                    TLSALPN01Port   = 443)
    {

        #region Data

        /// <summary>
        /// For how many days what ACME signs holds, where its profile says
        /// nothing: Let's Encrypt's 90.
        /// </summary>
        public const Int32 DefaultValidDays = 90;

        /// <summary>
        /// The kinds of challenge the server can check.
        /// </summary>
        public static readonly IReadOnlyList<String> KnownChallenges   = [ "http-01", "dns-01", "tls-alpn-01" ];

        /// <summary>
        /// The kinds of challenge offered where "challenges" names none:
        /// tls-alpn-01 is asked for, as it needs port 443 of the name for a
        /// TLS server of the ACME client's.
        /// </summary>
        public static readonly IReadOnlyList<String> DefaultChallenges = [ "http-01", "dns-01" ];

        private static readonly Regex ProfileName = new ("^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", RegexOptions.Compiled);

        /// <summary>
        /// A domain as CAA names an issuer: letters, digits and hyphens of
        /// labels (RFC 8659, section 4.2, "issuer-domain-name").
        /// </summary>
        private static readonly Regex IssuerDomainName = new (@"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$", RegexOptions.Compiled);

        /// <summary>
        /// ACME signing nothing.
        /// </summary>
        public static readonly ACMEServerSettings None = new (null, new Dictionary<String, ACMEServerProfile>(), false, [], DefaultChallenges);

        #endregion

        #region CAAIdentities

        /// <summary>
        /// The domains CAA records name the CA by, lower case; none for CAA
        /// not looked at.
        /// </summary>
        public IReadOnlyList<String> CAAIdentities { get; init; } = [];

        /// <summary>
        /// Whether the CAA records of a name are checked before it is signed for.
        /// </summary>
        public Boolean ChecksCAA
            => CAAIdentities.Count > 0;

        #endregion

        #region NewOrdersPerAccount

        /// <summary>
        /// How many new orders an account places within a window; null for no
        /// limit.
        /// </summary>
        public ACMERateLimit? NewOrdersPerAccount { get; init; }

        #endregion

        #region Enabled

        /// <summary>
        /// Whether ACME signs anything at all.
        /// </summary>
        public Boolean Enabled
            => Default is not null || Profiles.Count > 0;

        /// <summary>
        /// Whether ACME signs for every name, for everybody who reaches it - as
        /// a public CA does: neither "allowedNames" nor an external account
        /// binding says otherwise.
        /// </summary>
        public Boolean OpenToEverybody
            => Enabled && AllowedNames.Count == 0 && !ExternalAccountRequired;

        /// <summary>
        /// What is said of it where it is open to everybody.
        /// </summary>
        public const String OpenToEverybodyWarning = "ACME signs for every name whoever reaches it proves to be theirs, as a public CA does: " +
                                                     "neither \"allowedNames\" nor \"externalAccountRequired\" says otherwise.";

        #endregion

        #region For(ProfileName)

        /// <summary>
        /// What an order with the given profile - or none, null - is signed as,
        /// or null where it is nothing. An order without one, where there is
        /// no default and one profile only, is signed as that one.
        /// </summary>
        public ACMEServerProfile? For(String? ProfileName)

            => ProfileName is null
                   ? Default ?? (Profiles.Count == 1 ? Profiles.Values.First() : null)
                   : Profiles.TryGetValue(ProfileName, out var profile) ? profile : null;

        #endregion

        #region Allows(Type, Value)

        /// <summary>
        /// Whether ACME signs for the given identifier - "dns" or "ip" - at all,
        /// before anybody proves anything: "allowedNames" says so, or says none.
        /// </summary>
        /// <param name="Type">"dns" or "ip".</param>
        /// <param name="Value">A host name - without a wildcard's "*." - or an address.</param>
        public Boolean Allows(String  Type,
                              String  Value)
        {

            if (AllowedNames.Count == 0)
                return true;

            foreach (var allowed in AllowedNames)
            {

                if (Type == "ip")
                {

                    if (!IPAddress.TryParse(Value, out var address))
                        return false;

                    if (TryNetwork(allowed, out var network, out var prefixLength) && InNetwork(address, network, prefixLength))
                        return true;

                }

                else if (!allowed.Contains('/') && !IPAddress.TryParse(allowed, out _))
                {

                    var domain = allowed.TrimStart('*', '.').TrimEnd('.');

                    if (Value.Equals(domain, StringComparison.OrdinalIgnoreCase) ||
                        Value.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }

                }

            }

            return false;

        }

        /// <summary>
        /// An address, or a network as an address with its prefix length.
        /// </summary>
        private static Boolean TryNetwork(String                                Text,
                                          [NotNullWhen(true)] out IPAddress?    Network,
                                          out Int32                             PrefixLength)
        {

            var parts     = Text.Split('/', 2);

            PrefixLength  = -1;

            if (!IPAddress.TryParse(parts[0], out Network))
                return false;

            var bits      = Network.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32;

            if (parts.Length == 1)
            {
                PrefixLength = bits;
                return true;
            }

            return Int32.TryParse(parts[1], out PrefixLength) && PrefixLength >= 0 && PrefixLength <= bits;

        }

        private static Boolean InNetwork(IPAddress  Address,
                                         IPAddress  Network,
                                         Int32      PrefixLength)
        {

            if (Address.IsIPv4MappedToIPv6)
                Address = Address.MapToIPv4();

            if (Address.AddressFamily != Network.AddressFamily)
                return false;

            var address  = Address.GetAddressBytes();
            var network  = Network.GetAddressBytes();

            for (var bit = 0; bit < PrefixLength; bit++)
            {
                var mask = (Byte) (0x80 >> (bit % 8));
                if ((address[bit / 8] & mask) != (network[bit / 8] & mask))
                    return false;
            }

            return true;

        }

        #endregion

        #region ToJSON()

        public JObject ToJSON()
        {

            var json = Default?.ToJSON() ?? [];

            json.Remove("description");

            json.Add(new JProperty("profiles",                 new JObject(Profiles.OrderBy(profile => profile.Key, StringComparer.Ordinal).
                                                                                    Select (profile => new JProperty(profile.Key, profile.Value.ToJSON())))));
            json.Add(new JProperty("externalAccountRequired",  ExternalAccountRequired));
            json.Add(new JProperty("allowedNames",             new JArray(AllowedNames)));
            json.Add(new JProperty("challenges",               new JArray(Challenges)));
            json.Add(new JProperty("http01Port",               HTTP01Port));
            json.Add(new JProperty("http01HTTPSPort",          HTTP01HTTPSPort));
            json.Add(new JProperty("tlsAlpn01Port",            TLSALPN01Port));
            json.Add(new JProperty("caaIdentities",            new JArray(CAAIdentities)));
            json.Add(new JProperty("rateLimits",               NewOrdersPerAccount is ACMERateLimit limit
                                                                   ? new JObject(new JProperty("newOrdersPerAccount", limit.ToJSON()))
                                                                   : new JObject()));
            json.Add(new JProperty("termsOfService",           TermsOfService));

            return json;

        }

        #endregion

        #region (static) TryParse(JSON, out Settings, out Error)

        /// <summary>
        /// The settings from their JSON - none, where it says nothing - or why
        /// they are none. Where an issuer is given, it checks every profile,
        /// and has it in its own words (<see cref="IACMEIssuer.TryCheck"/>).
        /// </summary>
        public static Boolean TryParse(JToken?                                        JSON,
                                       [NotNullWhen(true)]  out ACMEServerSettings?   Settings,
                                       [NotNullWhen(false)] out String?               Error,
                                       IACMEIssuer?                                   Issuer   = null)
        {

            Settings  = null;
            Error     = null;

            if (JSON is null || JSON.Type == JTokenType.Null)
            {
                Settings = None;
                return true;
            }

            if (JSON is not JObject json)
            {
                Error = "\"acme\" is { \"issuer\", \"profile\", \"validDays\", \"profiles\", \"externalAccountRequired\", \"allowedNames\", \"challenges\", \"http01Port\", \"http01HTTPSPort\", \"tlsAlpn01Port\", \"caaIdentities\", \"rateLimits\", \"termsOfService\" }.";
                return false;
            }

            #region The default, and the profiles

            ACMEServerProfile? @default = null;

            if (!String.IsNullOrWhiteSpace(json.Value<String>("issuer")) &&
                (!ACMEServerProfile.TryParse(json, "\"acme\"", out @default, out Error) ||
                 (Issuer is not null && !Issuer.TryCheck(@default, "\"acme\"", out @default, out Error))))
            {
                return false;
            }

            if (@default is not null)
                @default = @default with { Description = null };

            var profiles = new Dictionary<String, ACMEServerProfile>(StringComparer.Ordinal);

            if (json["profiles"] is JToken profilesToken && profilesToken.Type != JTokenType.Null)
            {

                if (profilesToken is not JObject profilesJSON)
                {
                    Error = "The \"profiles\" of \"acme\" are { \"<name>\": { \"issuer\", \"profile\", \"validDays\", \"description\" } }.";
                    return false;
                }

                foreach (var named in profilesJSON.Properties())
                {

                    if (!ProfileName.IsMatch(named.Name))
                    {
                        Error = $"'{named.Name}' is no name of a profile of ACME: letters, digits, '.', '-' and '_'.";
                        return false;
                    }

                    if (!ACMEServerProfile.TryParse(named.Value, $"the profile '{named.Name}'", out var profile, out Error) ||
                        (Issuer is not null && !Issuer.TryCheck(profile, $"the profile '{named.Name}'", out profile, out Error)))
                    {
                        return false;
                    }

                    profiles[named.Name] = profile;

                }

            }

            #endregion

            #region Who may open an account

            var eab = json["externalAccountRequired"];

            if (eab is not null && eab.Type is not JTokenType.Boolean and not JTokenType.Null)
            {
                Error = "\"externalAccountRequired\" of \"acme\" is true or false.";
                return false;
            }

            #endregion

            #region For which names

            var allowed = new List<String>();

            if (json["allowedNames"] is JToken allowedToken && allowedToken.Type != JTokenType.Null)
            {

                if (allowedToken is not JArray allowedArray || allowedArray.Any(entry => entry.Type != JTokenType.String))
                {
                    Error = "\"allowedNames\" of \"acme\" is a list of domains and networks: [ \"lab.example.org\", \"10.0.0.0/8\" ].";
                    return false;
                }

                foreach (var entry in allowedArray.Select(entry => entry.Value<String>()!.Trim()).Where(entry => entry.Length > 0))
                {

                    var isNetwork = entry.Contains('/') || IPAddress.TryParse(entry, out _);

                    if (isNetwork ? !TryNetwork(entry, out _, out _)
                                  : !ACMENames.IsValid(entry.TrimStart('*', '.'), out _) || entry.TrimStart('*', '.').Contains('@') || entry.Contains("://"))
                    {
                        Error = $"'{entry}' of \"allowedNames\" is neither a domain nor an address, with or without its prefix length.";
                        return false;
                    }

                    if (!allowed.Contains(entry, StringComparer.OrdinalIgnoreCase))
                        allowed.Add(entry);

                }

            }

            #endregion

            #region How names are proven

            var challenges = new List<String>(DefaultChallenges);

            if (json["challenges"] is JToken challengesToken && challengesToken.Type != JTokenType.Null)
            {

                if (challengesToken is not JArray challengesArray || challengesArray.Any(entry => entry.Type != JTokenType.String))
                {
                    Error = $"\"challenges\" of \"acme\" is a list of {String.Join(" and ", KnownChallenges.Select(known => $"\"{known}\""))}.";
                    return false;
                }

                challenges = [.. challengesArray.Select(entry => entry.Value<String>()!).Distinct()];

                if (challenges.FirstOrDefault(challenge => !KnownChallenges.Contains(challenge)) is String unknown)
                {
                    Error = $"'{unknown}' is no challenge the server checks: {String.Join(", ", KnownChallenges)}.";
                    return false;
                }

                if (challenges.Count == 0)
                {
                    Error = "\"challenges\" of \"acme\" names at least one: nobody could prove anything otherwise.";
                    return false;
                }

            }

            var portToken = json["http01Port"];
            var port      = portToken is null || portToken.Type == JTokenType.Null ? 80 : portToken.Type == JTokenType.Integer ? portToken.Value<Int32>() : -1;

            if (port < 1 || port > 65535)
            {
                Error = "\"http01Port\" of \"acme\" is a TCP port, 80 unless on a bench.";
                return false;
            }

            var httpsPortToken = json["http01HTTPSPort"];
            var httpsPort      = httpsPortToken is null || httpsPortToken.Type == JTokenType.Null ? 443 : httpsPortToken.Type == JTokenType.Integer ? httpsPortToken.Value<Int32>() : -1;

            if (httpsPort < 1 || httpsPort > 65535)
            {
                Error = "\"http01HTTPSPort\" of \"acme\" is a TCP port, 443 unless on a bench.";
                return false;
            }

            var alpnPortToken = json["tlsAlpn01Port"];
            var alpnPort      = alpnPortToken is null || alpnPortToken.Type == JTokenType.Null ? 443 : alpnPortToken.Type == JTokenType.Integer ? alpnPortToken.Value<Int32>() : -1;

            if (alpnPort < 1 || alpnPort > 65535)
            {
                Error = "\"tlsAlpn01Port\" of \"acme\" is a TCP port, 443 unless on a bench.";
                return false;
            }

            #endregion

            #region CAA

            var caaIdentities = new List<String>();

            if (json["caaIdentities"] is JToken caaToken && caaToken.Type != JTokenType.Null)
            {

                if (caaToken is not JArray caaArray || caaArray.Any(entry => entry.Type != JTokenType.String))
                {
                    Error = "\"caaIdentities\" of \"acme\" is a list of the domains CAA records name the CA by: [ \"pki.example.org\" ].";
                    return false;
                }

                foreach (var entry in caaArray.Select(entry => entry.Value<String>()!.Trim()))
                {

                    if (!IssuerDomainName.IsMatch(entry))
                    {
                        Error = $"'{entry}' of \"caaIdentities\" is no domain a CAA record could name (RFC 8659, section 4.2).";
                        return false;
                    }

                    if (!caaIdentities.Contains(entry.ToLowerInvariant()))
                        caaIdentities.Add(entry.ToLowerInvariant());

                }

            }

            #endregion

            #region Rate limits

            ACMERateLimit? newOrdersPerAccount = null;

            if (json["rateLimits"] is JToken limitsToken && limitsToken.Type != JTokenType.Null)
            {

                if (limitsToken is not JObject limitsJSON || limitsJSON.Properties().Any(limit => limit.Name != "newOrdersPerAccount"))
                {
                    Error = "\"rateLimits\" of \"acme\" is { \"newOrdersPerAccount\": { \"count\", \"seconds\" } }.";
                    return false;
                }

                if (limitsJSON["newOrdersPerAccount"] is JToken limitToken && limitToken.Type != JTokenType.Null &&
                    !ACMERateLimit.TryParse(limitToken, "\"newOrdersPerAccount\" of \"rateLimits\"", out newOrdersPerAccount, out Error))
                {
                    return false;
                }

            }

            #endregion

            #region The terms of service

            var terms = json["termsOfService"];

            if (terms is not null && terms.Type != JTokenType.Null &&
                (terms.Type != JTokenType.String || !Uri.TryCreate(terms.Value<String>(), UriKind.Absolute, out _)))
            {
                Error = "\"termsOfService\" of \"acme\" is the URL of the terms of service.";
                return false;
            }

            #endregion

            Settings = new ACMEServerSettings(@default,
                                        profiles,
                                        eab?.Type == JTokenType.Boolean && eab.Value<Boolean>(),
                                        allowed,
                                        challenges,
                                        (UInt16) port,
                                        terms?.Type == JTokenType.String ? terms.Value<String>() : null,
                                        (UInt16) httpsPort,
                                        (UInt16) alpnPort) {
                           CAAIdentities        = caaIdentities,
                           NewOrdersPerAccount  = newOrdersPerAccount
                       };

            return true;

        }

        #endregion

    }

}
