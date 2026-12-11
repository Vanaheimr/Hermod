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

using System.Buffers.Text;
using System.Formats.Asn1;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.ACME.Server
{

    using IPAddress = System.Net.IPAddress;

    /// <summary>
    /// What looks at a challenge of ACME (RFC 8555, section 8): http-01 by a
    /// GET of the key authorization from the name, dns-01 by its digest in a
    /// TXT record below it, tls-alpn-01 (RFC 8737) by its digest in the
    /// certificate the name shows to a TLS handshake of "acme-tls/1" - and at
    /// the CAA records of a name (RFC 8659), before it is signed for.
    /// </summary>
    /// <remarks>
    /// The answer is never shown to whoever asked, but for whether it was
    /// right: what a server on the other side said is no business of the
    /// client's, which might have pointed the server anywhere.
    /// </remarks>
    public sealed class ACMEValidator : IDisposable
    {

        #region Data

        /// <summary>
        /// How much of an answer to http-01 is read at most: a key
        /// authorization is less than a hundred characters.
        /// </summary>
        public const Int32 MaxHTTP01Answer = 8192;

        /// <summary>
        /// What the GETs of http-01 say they come from, where the host says
        /// nothing else.
        /// </summary>
        public const String DefaultUserAgent = "Vanaheimr-Hermod-ACME/1.0";

        /// <summary>
        /// How many redirects of http-01 are followed at most (RFC 8555,
        /// section 10.2: "limit the number of redirects").
        /// </summary>
        public const Int32 MaxHTTP01Redirects = 10;

        /// <summary>
        /// The protocol of ALPN of tls-alpn-01 (RFC 8737, section 6.2).
        /// </summary>
        public static readonly SslApplicationProtocol ACMETLS1 = new ("acme-tls/1");

        /// <summary>
        /// id-pe-acmeIdentifier (RFC 8737, section 6.1).
        /// </summary>
        public const String ACMEIdentifierOID = "1.3.6.1.5.5.7.1.31";

        private readonly DNSClient  dnsClient;

        private readonly HttpClient httpClient;

        #endregion

        #region Properties

        /// <summary>
        /// The TXT records of a name - what dns-01 looks into. Through the name
        /// servers of the node by default; something else on a bench.
        /// </summary>
        public Func<String, CancellationToken, Task<IReadOnlyList<String>>>  LookupTXT  { get; set; }

        /// <summary>
        /// The CAA records of a name - not of its parents: those are asked one
        /// by one. Through the name servers of the node by default; something
        /// else on a bench. Throws where the name servers did not answer, or
        /// failed: an answer of no records, or of no such name, is none.
        /// </summary>
        public Func<String, CancellationToken, Task<IReadOnlyList<CAA>>>     LookupCAA  { get; set; }

        /// <summary>
        /// How long a look at a challenge may take.
        /// </summary>
        public TimeSpan                                                       Timeout    { get; set; } = TimeSpan.FromSeconds(15);

        #endregion

        #region Constructor(s)

        /// <summary>
        /// What looks at challenges, asking the given client for TXT records.
        /// </summary>
        /// <param name="DNSClient">What every name is resolved by: the name servers dns-01 asks, never the operating system's resolver.</param>
        /// <param name="UserAgent">What the GETs of http-01 say they come from.</param>
        public ACMEValidator(DNSClient  DNSClient,
                             String     UserAgent   = DefaultUserAgent)
        {

            dnsClient = DNSClient;

            // Redirects are followed here, one by one, as Let's Encrypt
            // follows them: to HTTP on the port of http-01 and to HTTPS on 443
            // alone; the certificate of HTTPS is not looked at, since it is
            // what is to be made. No proxy of the machine is asked: it is the
            // name itself that answers.
            httpClient = new HttpClient(new SocketsHttpHandler {
                                            AllowAutoRedirect          = false,
                                            UseProxy                   = false,
                                            UseCookies                 = false,
                                            ConnectTimeout             = TimeSpan.FromSeconds(10),
                                            // Every name - of the challenge, of a redirect - is
                                            // resolved through the node's DNSClient, never by
                                            // the operating system (T-S5 of the
                                            // PKIConformanceTests): the same name servers dns-01
                                            // asks, and on a bench the bench's.
                                            ConnectCallback            = (context, cancellationToken) => ConnectAsync(DNSClient, context.DnsEndPoint, cancellationToken),
                                            SslOptions                 = { RemoteCertificateValidationCallback = (_, _, _, _) => true }
                                        }) {
                             Timeout = System.Threading.Timeout.InfiniteTimeSpan
                         };

            httpClient.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgent);

            LookupTXT = async (name, cancellationToken) => {

                // "_acme-challenge" is no host name: its underscore is refused
                // by DomainName, which would end every dns-01 challenge before
                // a question is sent. A service name takes it.
                var info = await DNSClient.Query(DNSServiceName.Parse(name),
                                                 [ DNSResourceRecordTypes.TXT ],
                                                 ForceUpdate:        true,
                                                 CancellationToken:  cancellationToken);

                return [.. info.Answers.OfType<TXT>().Select(txt => String.Concat(txt.Strings))];

            };

            LookupCAA = async (name, cancellationToken) => {

                var info = await DNSClient.Query(DNSServiceName.Parse(name),
                                                 [ DNSResourceRecordTypes.CAA ],
                                                 ForceUpdate:        true,
                                                 CancellationToken:  cancellationToken);

                if (info.IsTimeout)
                    throw new TimeoutException($"no name server answered for the CAA records of '{name}'");

                if (info.ResponseCode is not DNSResponseCodes.NoError and not DNSResponseCodes.NameError)
                    throw new InvalidOperationException($"the name server answered {info.ResponseCode} for the CAA records of '{name}'");

                return [.. info.Answers.OfType<CAA>()];

            };

        }

        #endregion


        #region (private static) ConnectAsync(DNSClient, EndPoint, CancellationToken)

        /// <summary>
        /// A connection to the host and port: an address as it is, a name by
        /// its AAAA and A records through the DNSClient - each address tried
        /// in turn.
        /// </summary>
        private static async ValueTask<Stream> ConnectAsync(DNSClient          DNSClient,
                                                            DnsEndPoint        EndPoint,
                                                            CancellationToken  CancellationToken)
        {

            var host       = EndPoint.Host.TrimStart('[').TrimEnd(']');
            IPAddress[] addresses;

            if (IPAddress.TryParse(host, out var address))
                addresses = [ address ];

            else
            {

                var info   = await DNSClient.Query(DNSServiceName.Parse(host),
                                                   [ DNSResourceRecordTypes.AAAA, DNSResourceRecordTypes.A ],
                                                   CancellationToken: CancellationToken);

                addresses  = [ .. info.Answers.OfType<AAAA>().Select(aaaa => (IPAddress) aaaa.IPv6Address),
                               .. info.Answers.OfType<A>().   Select(a    => (IPAddress) a.   IPv4Address) ];

                if (addresses.Length == 0)
                    throw new HttpRequestException($"'{host}' has no address (AAAA or A).");

            }

            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };

            try
            {
                await socket.ConnectAsync(addresses, EndPoint.Port, CancellationToken);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }

        }

        #endregion


        #region ValidateAsync(Type, Identifier, Token, KeyAuthorization, HTTP01Port, HTTPSPort = 443, CancellationToken = default)

        /// <summary>
        /// Look at a challenge: null where it was answered as it should be, and
        /// the problem otherwise.
        /// </summary>
        /// <param name="Type">"http-01", "dns-01" or "tls-alpn-01".</param>
        /// <param name="Identifier">The name to prove.</param>
        /// <param name="Token">The token of the challenge.</param>
        /// <param name="KeyAuthorization">The token and the thumbprint of the account's key.</param>
        /// <param name="HTTP01Port">Where http-01 asks: port 80 but on a bench.</param>
        /// <param name="HTTPSPort">The port of HTTPS a redirect of http-01 may lead to: 443 but on a bench.</param>
        /// <param name="TLSALPN01Port">Where tls-alpn-01 asks: port 443 but on a bench.</param>
        /// <param name="CancellationToken">To give up.</param>
        public async Task<ACMEProblem?> ValidateAsync(String             Type,
                                                      ACMEIdentifier     Identifier,
                                                      String             Token,
                                                      String             KeyAuthorization,
                                                      UInt16             HTTP01Port,
                                                      UInt16             HTTPSPort          = 443,
                                                      UInt16             TLSALPN01Port      = 443,
                                                      CancellationToken  CancellationToken  = default)
        {

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            timeout.CancelAfter(Timeout);

            try
            {
                return Type switch {
                           "http-01"      => await HTTP01   (Identifier, Token, KeyAuthorization, HTTP01Port, HTTPSPort, timeout.Token),
                           "dns-01"       => await DNS01    (Identifier, KeyAuthorization, timeout.Token),
                           "tls-alpn-01"  => await TLSALPN01(Identifier, KeyAuthorization, TLSALPN01Port, timeout.Token),
                           _              => new ACMEProblem(400, "malformed", $"'{Type}' is no challenge this server looks at.")
                       };
            }
            catch (OperationCanceledException) when (!CancellationToken.IsCancellationRequested)
            {
                return new ACMEProblem(400, "connection", $"{Type}: no answer for '{Identifier.Proven}' within {Timeout.TotalSeconds:0} seconds.");
            }

        }

        #endregion

        #region (private) HTTP01(Identifier, Token, KeyAuthorization, Port, CancellationToken)

        /// <summary>
        /// http-01, RFC 8555, section 8.3: the key authorization at
        /// "/.well-known/acme-challenge/{token}" of the name, over plain HTTP -
        /// and where it redirects, as Let's Encrypt follows: to HTTP on the
        /// port of http-01 and to HTTPS on 443, nowhere else, so that a
        /// redirect cannot have the server ask a service of the host that does not
        /// serve the web (section 10.2).
        /// </summary>
        private async Task<ACMEProblem?> HTTP01(ACMEIdentifier     Identifier,
                                                String             Token,
                                                String             KeyAuthorization,
                                                UInt16             Port,
                                                UInt16             HTTPSPort,
                                                CancellationToken  CancellationToken)
        {

            var host = Identifier.Type == "ip" && IPAddress.Parse(Identifier.Value).AddressFamily == AddressFamily.InterNetworkV6
                           ? $"[{Identifier.Value}]"
                           : Identifier.Value;

            var url  = $"http://{host}{(Port == 80 ? "" : $":{Port}")}/.well-known/acme-challenge/{Token}";

            try
            {

                var       current   = new Uri(url);
                using var response  = await GetFollowingAsync(current, Port, HTTPSPort, CancellationToken);

                if (response is null)
                    return new ACMEProblem(400, "connection", $"http-01: {url} redirects more than {MaxHTTP01Redirects} times.");

                if (response.Problem is not null)
                    return response.Problem;

                if (!response.Message!.IsSuccessStatusCode)
                    return new ACMEProblem(403, "unauthorized", $"http-01: {url} answered {(Int32) response.Message.StatusCode}.");

                await using var stream = await response.Message.Content.ReadAsStreamAsync(CancellationToken);

                var buffer = new Byte[MaxHTTP01Answer];
                var length = 0;

                while (length < buffer.Length)
                {
                    var read = await stream.ReadAsync(buffer.AsMemory(length), CancellationToken);
                    if (read == 0)
                        break;
                    length += read;
                }

                // "The server SHOULD ignore whitespace characters at the end of
                // the body" - RFC 8555, section 8.3.
                var body = Encoding.ASCII.GetString(buffer, 0, length).TrimEnd();

                return body == KeyAuthorization
                           ? null
                           : new ACMEProblem(403, "incorrectResponse", $"http-01: what {url} answered is not the key authorization of the challenge.");

            }
            catch (HttpRequestException e)
            {
                return new ACMEProblem(400, "connection", $"http-01: {url} could not be reached: {e.Message}");
            }

        }

        #endregion

        #region (private) GetFollowingAsync(URL, HTTPPort, HTTPSPort, CancellationToken)

        /// <summary>
        /// The answer of a GET, or why there is none, or null where it
        /// redirected too often.
        /// </summary>
        private sealed class Followed(HttpResponseMessage? Message, ACMEProblem? Problem) : IDisposable
        {
            public HttpResponseMessage?  Message  { get; } = Message;
            public ACMEProblem?          Problem  { get; } = Problem;
            public void Dispose() => Message?.Dispose();
        }

        /// <summary>
        /// GET the URL, following its redirects - each to HTTP on the port of
        /// http-01 or to HTTPS on its port alone.
        /// </summary>
        private async Task<Followed?> GetFollowingAsync(Uri                URL,
                                                        UInt16             HTTPPort,
                                                        UInt16             HTTPSPort,
                                                        CancellationToken  CancellationToken)
        {

            var current = URL;

            for (var redirects = 0; redirects <= MaxHTTP01Redirects; redirects++)
            {

                var response = await httpClient.GetAsync(current, HttpCompletionOption.ResponseHeadersRead, CancellationToken);

                if ((Int32) response.StatusCode is not (301 or 302 or 303 or 307 or 308) || response.Headers.Location is null)
                    return new Followed(response, null);

                var target   = response.Headers.Location.IsAbsoluteUri
                                   ? response.Headers.Location
                                   : new Uri(current, response.Headers.Location);

                response.Dispose();

                var allowed  = (target.Scheme == Uri.UriSchemeHttp  && target.Port == HTTPPort) ||
                               (target.Scheme == Uri.UriSchemeHttps && target.Port == HTTPSPort);

                if (!allowed)
                    return new Followed(null, new ACMEProblem(400, "connection",
                                                              $"http-01: {URL} redirects to {target}, which is neither HTTP on port {HTTPPort} nor HTTPS on port {HTTPSPort}."));

                current      = target;

            }

            return null;

        }

        #endregion

        #region CheckCAAAsync(Identifier, Identities, CancellationToken = default)

        /// <summary>
        /// The tags of CAA the server acts on (RFC 8659, sections 4.2 and 4.3):
        /// a critical property of any other - "iodef" among them, as the
        /// server reports nothing - forbids a certificate (section 4.1).
        /// </summary>
        public static readonly IReadOnlyList<String> KnownCAATags = [ "issue", "issuewild" ];

        /// <summary>
        /// The value of "issue" and "issuewild" (RFC 8659, section 4.2): an
        /// issuer-domain-name, or none, then ";" and parameters, or none.
        /// </summary>
        private static readonly Regex IssueValue = new (@"^[ \t]*(?<issuer>[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*)?[ \t]*" +
                                                        @"(?:;[ \t]*(?:[A-Za-z0-9](?:-*[A-Za-z0-9])*[ \t]*=[ \t]*[\x21-\x3A\x3C-\x7E]*[ \t]*(?:;[ \t]*[A-Za-z0-9](?:-*[A-Za-z0-9])*[ \t]*=[ \t]*[\x21-\x3A\x3C-\x7E]*[ \t]*)*)?)?$",
                                                        RegexOptions.Compiled);

        /// <summary>
        /// Whether the CAA records of the identifier let a CA of the given
        /// identities sign for it (RFC 8659, section 3): null where they do, or
        /// where the identifier is an address, which CAA says nothing of - and
        /// otherwise why not, as the problem "caa", or "dns" where the records
        /// could not be read.
        /// </summary>
        /// <remarks>
        /// The Relevant RRset is the first CAA RRset of the name or, climbing,
        /// of a parent of it, the root not asked; a wildcard's is its base
        /// name's. The parameters of RFC 8657 are not acted on: a CA that does
        /// so asks a resolver that validates DNSSEC (section 5.6), which the
        /// node's name servers need not be.
        /// </remarks>
        /// <param name="Identifier">The identifier: "dns", a wildcard's too, or "ip".</param>
        /// <param name="Identities">The domains CAA records name this CA by.</param>
        /// <param name="CancellationToken">To give up.</param>
        public async Task<ACMEProblem?> CheckCAAAsync(ACMEIdentifier         Identifier,
                                                      IEnumerable<String>    Identities,
                                                      CancellationToken      CancellationToken = default)
        {

            if (Identifier.Type != "dns")
                return null;

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            timeout.CancelAfter(Timeout);

            var name         = Identifier.Proven.TrimEnd('.').ToLowerInvariant();
            IReadOnlyList<CAA> relevant = [];
            var at           = name;

            for (var labels = name.Split('.'); labels.Length > 0; labels = labels[1..])
            {

                at = String.Join('.', labels);

                try
                {
                    relevant = await LookupCAA(at, timeout.Token);
                }
                catch (Exception e) when (e is not OperationCanceledException || !CancellationToken.IsCancellationRequested)
                {
                    return new ACMEProblem(400, "dns", $"The CAA records of '{at}' could not be read, and '{Identifier.Value}' is not signed for without them: {e.Message}");
                }

                if (relevant.Count > 0)
                    break;

            }

            if (relevant.Count == 0)
                return null;

            if (relevant.FirstOrDefault(record => (record.Flags & 0x80) != 0 && !KnownCAATags.Contains(record.Tag.ToLowerInvariant())) is CAA critical)
                return new ACMEProblem(403, "caa", $"The CAA records of '{at}' have the critical property '{critical.Tag}', which this CA does not know: it signs nothing for '{Identifier.Value}' (RFC 8659, section 4.1).");

            var identities   = new HashSet<String>(Identities, StringComparer.OrdinalIgnoreCase);

            // RFC 8659, section 4.3: "issuewild" alone counts for a wildcard
            // where there is one, and never for any other name.
            var tag          = Identifier.IsWildcard && relevant.Any(record => record.Tag.Equals("issuewild", StringComparison.OrdinalIgnoreCase))
                                   ? "issuewild"
                                   : "issue";

            var properties   = relevant.Where(record => record.Tag.Equals(tag, StringComparison.OrdinalIgnoreCase)).ToArray();

            // Only "iodef", or properties not known and not critical: CAA does
            // not restrict issuance (RFC 8659, section 3).
            if (properties.Length == 0)
                return null;

            // A value that is no "issue-value" is as one that names nobody
            // (section 4.2); of several, one naming this CA is enough.
            if (properties.Any(property => IssueValue.Match(property.Value) is { Success: true } match &&
                                           match.Groups["issuer"].Success &&
                                           identities.Contains(match.Groups["issuer"].Value)))
            {
                return null;
            }

            return new ACMEProblem(403, "caa", $"The CAA records of '{at}' do not name this CA in an \"{tag}\" property: it signs nothing for '{Identifier.Value}' (RFC 8659, section 3).");

        }

        #endregion


        #region (private) DNS01(Identifier, KeyAuthorization, CancellationToken)

        /// <summary>
        /// dns-01, RFC 8555, section 8.4: the SHA-256 digest of the key
        /// authorization, base64url, as a TXT record of "_acme-challenge" below
        /// the name.
        /// </summary>
        private async Task<ACMEProblem?> DNS01(ACMEIdentifier     Identifier,
                                               String             KeyAuthorization,
                                               CancellationToken  CancellationToken)
        {

            var name      = $"_acme-challenge.{Identifier.Proven}";
            var expected  = Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(KeyAuthorization)));

            IReadOnlyList<String> records;

            try
            {
                records = await LookupTXT(name, CancellationToken);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                return new ACMEProblem(400, "dns", $"dns-01: the TXT records of '{name}' could not be read: {e.Message}");
            }

            if (records.Count == 0)
                return new ACMEProblem(400, "dns", $"dns-01: '{name}' has no TXT record.");

            return records.Any(record => record.Trim() == expected)
                       ? null
                       : new ACMEProblem(403, "incorrectResponse", $"dns-01: no TXT record of '{name}' is the digest of the key authorization of the challenge.");

        }

        #endregion


        #region (private) TLSALPN01(Identifier, KeyAuthorization, Port, CancellationToken)

        /// <summary>
        /// tls-alpn-01, RFC 8737, section 3: a TLS handshake with the name, on
        /// port 443, of ALPN "acme-tls/1" alone and SNI of the name - of an
        /// address, its reverse name (RFC 8738, section 6). The certificate
        /// shown has the name as its only subjectAltName, a dNSName - of an
        /// address its iPAddress - and a critical acmeIdentifier of the SHA-256
        /// digest of the key authorization. Its chain is not looked at: it is
        /// self-signed by design.
        /// </summary>
        private async Task<ACMEProblem?> TLSALPN01(ACMEIdentifier     Identifier,
                                                  String             KeyAuthorization,
                                                  UInt16             Port,
                                                  CancellationToken  CancellationToken)
        {

            var address     = Identifier.Type == "ip" && IPAddress.TryParse(Identifier.Value, out var ip) ? ip : null;
            var host        = address?.ToString() ?? Identifier.Proven;
            var serverName  = address is null ? Identifier.Proven : ReverseNameOf(address);

            Stream stream;

            try
            {
                stream = await ConnectAsync(dnsClient, new DnsEndPoint(host, Port), CancellationToken);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                return new ACMEProblem(400, "connection", $"tls-alpn-01: port {Port} of '{host}' could not be reached: {e.Message}");
            }

            X509Certificate2? shown = null;

            await using var tls = new SslStream(stream, leaveInnerStreamOpen: false, (_, certificate, _, _) => {
                                      if (certificate is not null)
                                          shown = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
                                      return true;
                                  });

            try
            {
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
                                                        TargetHost                      = serverName,
                                                        ApplicationProtocols            = [ ACMETLS1 ],
                                                        EnabledSslProtocols             = SslProtocols.Tls12 | SslProtocols.Tls13,
                                                        CertificateRevocationCheckMode  = X509RevocationMode.NoCheck
                                                    },
                                                    CancellationToken);
            }
            catch (Exception e) when (e is AuthenticationException or IOException)
            {
                return new ACMEProblem(400, "tls", $"tls-alpn-01: the TLS handshake with port {Port} of '{host}' failed: {e.Message}");
            }

            using var certificate = shown;

            if (tls.NegotiatedApplicationProtocol != ACMETLS1)
                return new ACMEProblem(403, "unauthorized", $"tls-alpn-01: port {Port} of '{host}' did not take the protocol \"acme-tls/1\".");

            if (certificate is null)
                return new ACMEProblem(400, "tls", $"tls-alpn-01: port {Port} of '{host}' showed no certificate.");

            var names       = SubjectAltNamesOf(certificate);
            var expected    = address is null ? $"dns:{Identifier.Proven.ToLowerInvariant()}" : $"ip:{address}";

            if (names.Count != 1 || names[0] != expected)
                return new ACMEProblem(403, "incorrectResponse", $"tls-alpn-01: the certificate of port {Port} of '{host}' is not of '{Identifier.Proven}' alone: {(names.Count == 0 ? "no subjectAltName" : String.Join(", ", names))}.");

            var extension   = certificate.Extensions[ACMEIdentifierOID];
            var digest      = new AsnWriter(AsnEncodingRules.DER);
            digest.WriteOctetString(SHA256.HashData(Encoding.UTF8.GetBytes(KeyAuthorization)));

            if (extension is null)
                return new ACMEProblem(403, "incorrectResponse", $"tls-alpn-01: the certificate of port {Port} of '{host}' has no acmeIdentifier.");

            if (!extension.Critical)
                return new ACMEProblem(403, "incorrectResponse", $"tls-alpn-01: the acmeIdentifier of the certificate of port {Port} of '{host}' is not critical.");

            return extension.RawData.AsSpan().SequenceEqual(digest.Encode())
                       ? null
                       : new ACMEProblem(403, "incorrectResponse", $"tls-alpn-01: the acmeIdentifier of the certificate of port {Port} of '{host}' is not the digest of the key authorization of the challenge.");

        }

        /// <summary>
        /// The reverse name of an address: "1.0.0.127.in-addr.arpa", or the
        /// nibbles of an IPv6 address below "ip6.arpa" (RFC 8738, section 6).
        /// </summary>
        public static String ReverseNameOf(IPAddress Address)
        {

            if (Address.IsIPv4MappedToIPv6)
                Address = Address.MapToIPv4();

            var bytes = Address.GetAddressBytes();

            return Address.AddressFamily == AddressFamily.InterNetwork
                       ? String.Join(".", bytes.Reverse()) + ".in-addr.arpa"
                       : String.Join(".", bytes.Reverse().SelectMany(b => new[] { b & 0x0F, b >> 4 }).Select(nibble => nibble.ToString("x"))) + ".ip6.arpa";

        }

        /// <summary>
        /// The names of the subjectAltName of a certificate, as "dns:..." in
        /// lower case, "ip:..." or "other:..." - every one, so that one too many
        /// is seen.
        /// </summary>
        private static IReadOnlyList<String> SubjectAltNamesOf(X509Certificate2 Certificate)
        {

            var extension = Certificate.Extensions["2.5.29.17"];

            if (extension is null)
                return [];

            var names = new List<String>();

            try
            {

                var sequence = new AsnReader(extension.RawData, AsnEncodingRules.DER).ReadSequence();

                while (sequence.HasData)
                {

                    var tag = sequence.PeekTag();

                    if      (tag == new Asn1Tag(TagClass.ContextSpecific, 2))
                        names.Add("dns:" + sequence.ReadCharacterString(UniversalTagNumber.IA5String, tag).ToLowerInvariant());

                    else if (tag == new Asn1Tag(TagClass.ContextSpecific, 7))
                        names.Add("ip:"  + new IPAddress(sequence.ReadOctetString(tag)));

                    else
                        names.Add("other:" + Convert.ToHexString(sequence.ReadEncodedValue().Span));

                }

            }
            catch (Exception e) when (e is AsnContentException or ArgumentException)
            {
                names.Add("unreadable: " + e.Message);
            }

            return names;

        }

        #endregion


        #region Dispose()

        public void Dispose()
            => httpClient.Dispose();

        #endregion

    }

}
