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

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// Resolves and DNSSEC-validates DANE TLSA records (RFC 6698 / RFC 7672) for outbound SMTP delivery.
    /// </summary>
    public sealed class DaneResolver
    {

        private readonly IDNSClient       dnsClient;
        private readonly DNSSECValidator  dnssecValidator;
        private readonly ILogger          logger;

        /// <summary>
        /// Create a new DANE resolver.
        /// </summary>
        /// <param name="DNSClient">A DNS client. Its DNSSEC-OK (DO) bit is enabled so RRSIG records are returned.</param>
        /// <param name="Logger">A logger.</param>
        /// <param name="DNSSECValidator">An optional DNSSEC validator; if omitted, one is created with the IANA root trust anchors.</param>
        public DaneResolver(IDNSClient       DNSClient,
                            ILogger          Logger,
                            DNSSECValidator? DNSSECValidator   = null)
        {

            ArgumentNullException.ThrowIfNull(DNSClient);

            if (DNSClient is not IDNSClientWithDNSSEC dnssecClient)
                throw new ArgumentException("DANE requires a DNS client that supports DNSSEC query configuration!", nameof(DNSClient));

            this.dnsClient        = DNSClient;
            this.logger           = Logger;
            this.dnssecValidator  = DNSSECValidator ?? DNS.DNSSECValidator.WithRootTrustAnchor(DNSClient);

            // DANE is meaningless without DNSSEC: make sure every query requests the
            // RRSIG/DNSKEY/DS records the validator needs (RFC 4035 §3.2.1).
            dnssecClient.DnssecOK = true;

        }


        /// <summary>
        /// Look up and DNSSEC-validate the TLSA records for the given MX host and port
        /// (owner name "_&lt;port&gt;._tcp.&lt;mxHost&gt;", RFC 7672 §2.1).
        /// </summary>
        /// <remarks>
        /// <para>
        /// RFC 7672 §2.2.2: "the SMTP client MUST perform any A and/or AAAA queries for the destination
        /// before attempting to locate the associated TLSA records ... If address records are found but
        /// the DNSSEC validation status of the first query response is 'insecure', the SMTP client
        /// SHOULD NOT proceed to search for any associated TLSA records" - nameservers of unsigned
        /// zones that answer TLSA queries with SERVFAIL would otherwise hold mail for good.
        /// </para>
        /// <para>
        /// Once the host is known to be in a signed zone, every failure counts (§2.1.2): an error,
        /// a timeout, records that do not validate - and "no TLSA records" without a validated denial
        /// of existence, which is what an attacker who strips the records produces (RFC 4035 §5.4).
        /// </para>
        /// </remarks>
        /// <param name="MxHost">The MX host name.</param>
        /// <param name="Port">The SMTP port (25 for MX delivery).</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        public Task<DaneResult> ResolveTlsaAsync(String             MxHost,
                                                 IPPort?            Port                = null,
                                                 CancellationToken  CancellationToken   = default)

            => ResolveTlsaAsync(MxHost, Port, ExpandCNAME: false, CancellationToken);


        /// <summary>
        /// Look up and DNSSEC-validate the TLSA records for the given host and port - with
        /// <paramref name="ExpandCNAME"/>, for a host that is a "secure" CNAME alias, those of its
        /// CNAME-expanded name first, and failing that those of the host itself (RFC 7672 §2.2.2).
        /// </summary>
        /// <remarks>
        /// <para>
        /// RFC 7672 §2.2.2, "Secure CNAME: The input domain is a CNAME alias, and the ultimate network
        /// address RRset is "secure" ... Two candidate TLSA base domains are tried: the fully
        /// CNAME-expanded initial name and, failing that, the initial name itself" - for a relay "that
        /// is configured by the sending MTA administrator"; "MTAs are not required to support CNAME
        /// expansion of next-hop names found via MX lookups". "And, as always, errors, "bogus" results,
        /// or "indeterminate" results for any query in the process MUST result in delaying or
        /// abandoning delivery": the TLSA lookup of the expanded name is failed over to the host's own
        /// name only when it finds no "secure" TLSA records, never when it fails.
        /// </para>
        /// <para>
        /// The name the records were found at is the result's <see cref="DaneResult.BaseDomain"/>.
        /// </para>
        /// </remarks>
        /// <param name="Host">The host name.</param>
        /// <param name="Port">The SMTP port.</param>
        /// <param name="ExpandCNAME">Whether to try the CNAME-expanded name of the host first - for a relay the administrator configured.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        public async Task<DaneResult> ResolveTlsaAsync(String             Host,
                                                       IPPort?            Port,
                                                       Boolean            ExpandCNAME,
                                                       CancellationToken  CancellationToken   = default)
        {

            var host = Host.TrimEnd('.');

            #region The address records first (§2.2.2)

            DNSSECValidationResult addressStatus = DNSSECValidationResult.Insecure;
            var                    addressFound  = false;
            var                    expanded      = host;
            var                    isAlias       = false;

            foreach (var type in new[] { DNSResourceRecordTypes.A, DNSResourceRecordTypes.AAAA })
            {

                DNSInfo addresses;

                try
                {
                    addresses = await dnsClient.Query(DomainName.ParseLenient(host), [ type ], CancellationToken: CancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    logger.Log(LogLevel.Warning, $"DANE: {type} lookup for '{host}' failed: {ex.Message}");
                    return DaneResult.Failed($"{type} lookup error: {ex.Message}");
                }

                if (Failed(addresses))
                    return DaneResult.Failed($"{type} lookup for {host}: {addresses.ResponseCode}");

                if (!addresses.Answers.Any(record => record.Type == type))
                    continue;

                addressFound  = true;
                addressStatus = await dnssecValidator.ValidateAsync(addresses, (DomainName.ParseLenient(host), type), CancellationToken: CancellationToken).ConfigureAwait(false);

                isAlias       = addresses.Answers.OfType<CNAME>().Any(record => record.DomainName.FullName.TrimEnd('.').Equals(host, StringComparison.OrdinalIgnoreCase));

                if (ExpandCNAME)
                    expanded = Expanded(host, type, addresses);

                break;

            }

            if (!addressFound)
                return DaneResult.Failed($"no address records for {host}");

            if (addressStatus is DNSSECValidationResult.Bogus or DNSSECValidationResult.Indeterminate)
                return new DaneResult(DaneStatus.Bogus, [], $"the address records of {host} did not validate ({addressStatus})");

            // An "Insecure CNAME" (§2.2.2): "If the initial CNAME response is also "insecure", DANE TLS does
            // not apply. Otherwise, this case is treated just like the non-CNAME case above, where a
            // search is performed for a TLSA record with the original input domain as the candidate
            // TLSA base domain." §2.1.3: "the SMTP client will need to perform an additional CNAME
            // query in order to determine whether or not the DNS zone in which the alias is published
            // is DNSSEC signed".
            if (addressStatus != DNSSECValidationResult.Secure && isAlias)
            {

                DNSInfo alias;

                try
                {
                    alias = await dnsClient.Query(DomainName.ParseLenient(host), [ DNSResourceRecordTypes.CNAME ], CancellationToken: CancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    logger.Log(LogLevel.Warning, $"DANE: CNAME lookup for '{host}' failed: {ex.Message}");
                    return DaneResult.Failed($"CNAME lookup error: {ex.Message}");
                }

                if (Failed(alias))
                    return DaneResult.Failed($"CNAME lookup for {host}: {(alias.IsTimeout ? "timeout" : alias.ResponseCode)}");

                addressStatus = await dnssecValidator.ValidateAsync(alias, (DomainName.ParseLenient(host), DNSResourceRecordTypes.CNAME), CancellationToken: CancellationToken).ConfigureAwait(false);

                if (addressStatus is DNSSECValidationResult.Bogus or DNSSECValidationResult.Indeterminate)
                    return new DaneResult(DaneStatus.Bogus, [], $"the CNAME record of {host} did not validate ({addressStatus})");

                // The name it leads to is in no signed zone: no base domain.
                expanded = host;

            }

            if (addressStatus != DNSSECValidationResult.Secure)
                return DaneResult.None($"the address records of {host} are not DNSSEC-signed; no TLSA lookup (RFC 7672 §2.2.2)") with { BaseDomain = host };

            #endregion

            // A secure CNAME (§2.2.2): the CNAME-expanded name is the preferred TLSA base domain.
            if (!expanded.Equals(host, StringComparison.OrdinalIgnoreCase))
            {

                var atExpanded = await LookupTlsaAsync(expanded, Port, CancellationToken).ConfigureAwait(false);

                if (atExpanded.MustDefer || atExpanded.Status == DaneStatus.Secure)
                    return atExpanded;

                logger.Log(LogLevel.Debug, $"DANE: no secure TLSA records at {expanded}, the CNAME-expanded name of {host} ({atExpanded.Detail}); trying {host}");

            }

            return await LookupTlsaAsync(host, Port, CancellationToken).ConfigureAwait(false);

        }


        /// <summary>
        /// The CNAME-expanded name of the host (RFC 7672 §2.2.2): the CNAME chain of the address
        /// answer followed from the host, up to a limit, to the name its address records are at - or
        /// the host itself, when the answer has no such chain.
        /// </summary>
        private static String Expanded(String Host, DNSResourceRecordTypes Type, DNSInfo Addresses)
        {

            var cnames = Addresses.Answers.OfType<CNAME>().ToList();
            var name   = Host;

            for (var i = 0; i < 16; i++)
            {

                var cname = cnames.FirstOrDefault(record => record.DomainName.FullName.TrimEnd('.').Equals(name, StringComparison.OrdinalIgnoreCase));

                if (cname is null)
                    break;

                name = cname.CName.FullName.TrimEnd('.');

            }

            return Addresses.Answers.Any(record => record.Type == Type &&
                                                   record.DomainName.FullName.TrimEnd('.').Equals(name, StringComparison.OrdinalIgnoreCase))
                       ? name
                       : Host;

        }


        /// <summary>
        /// Look up and DNSSEC-validate the TLSA records of one candidate TLSA base domain (§2.2.3).
        /// </summary>
        private async Task<DaneResult> LookupTlsaAsync(String             BaseDomain,
                                                       IPPort?            Port,
                                                       CancellationToken  CancellationToken)
            => (await LookupTlsaRecordsAsync(BaseDomain, Port, CancellationToken).ConfigureAwait(false)) with { BaseDomain = BaseDomain };


        private async Task<DaneResult> LookupTlsaRecordsAsync(String             host,
                                                              IPPort?            Port,
                                                              CancellationToken  CancellationToken)
        {

            var owner = $"_{Port ?? IPPort.SMTP}._tcp.{host}";

            DNSInfo response;

            try
            {
                response = await dnsClient.Query(
                                     DNSServiceName.Parse(owner),
                                     [ DNSResourceRecordTypes.TLSA ],
                                     CancellationToken: CancellationToken
                                 ).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                logger.Log(LogLevel.Warning, $"DANE: TLSA lookup for '{owner}' failed: {ex.Message}");
                return DaneResult.Failed($"lookup error: {ex.Message}");
            }

            if (Failed(response))
                return DaneResult.Failed($"TLSA lookup for {owner}: {response.ResponseCode}");

            var tlsaRecords = response.Answers.OfType<TLSA>().ToList();

            // No records in a signed zone: true only with a validated denial of existence.
            if (tlsaRecords.Count == 0)
            {

                var denial = await dnssecValidator.ValidateAsync(response,
                                                                 (DomainName.ParseLenient(owner), DNSResourceRecordTypes.TLSA),
                                                                 CancellationToken: CancellationToken).ConfigureAwait(false);

                logger.Log(LogLevel.Debug, $"DANE: '{owner}' has no TLSA records, denial {denial}");

                return denial is DNSSECValidationResult.Bogus or DNSSECValidationResult.Indeterminate
                           ? new DaneResult(DaneStatus.Bogus, [], $"no TLSA records for {owner}, and no valid proof that there are none")
                           : DaneResult.None("no TLSA records");

            }

            // The records only count if the zone is DNSSEC-signed and validates.
            var dnssec = await dnssecValidator.ValidateAsync(response,
                                                             (DomainName.ParseLenient(owner), DNSResourceRecordTypes.TLSA),
                                                             CancellationToken: CancellationToken).ConfigureAwait(false);

            logger.Log(LogLevel.Debug,
                       $"DANE: '{owner}' returned {tlsaRecords.Count} TLSA record(s), DNSSEC={dnssec}");

            return dnssec switch {
                DNSSECValidationResult.Secure         => new DaneResult(DaneStatus.Secure,   tlsaRecords),
                // Records claim to be signed but the chain of trust is broken or could not be
                // completed: fail closed and defer rather than deliver over an unauthenticated channel.
                DNSSECValidationResult.Bogus          => new DaneResult(DaneStatus.Bogus,    tlsaRecords, "DNSSEC validation bogus"),
                DNSSECValidationResult.Indeterminate  => new DaneResult(DaneStatus.Bogus,    tlsaRecords, "DNSSEC validation indeterminate"),
                // TLSA published in an unsigned zone: not authenticated, so not usable for DANE.
                _                                     => new DaneResult(DaneStatus.Insecure, tlsaRecords, "zone not DNSSEC-signed")
            };

        }

        /// <summary>
        /// Look up and DNSSEC-validate the records of a name and type: for a protocol that finds its
        /// servers by SRV records, DANE applies only where that RRset is "secure" (RFC 7673 §3.1).
        /// </summary>
        /// <returns>
        /// The records, how they validated - with none, how the proof that there are none validated -
        /// and why the lookup failed where it did. A lookup that failed is
        /// <see cref="DNSSECValidationResult.Indeterminate"/>: whether the records are secure cannot be
        /// known.
        /// </returns>
        /// <param name="Name">The name.</param>
        /// <param name="Type">The record type.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        public async Task<(IReadOnlyList<IDNSResourceRecord> Records, DNSSECValidationResult Status, String? Failure)>

            ResolveValidatedAsync(DNSServiceName          Name,
                                  DNSResourceRecordTypes  Type,
                                  CancellationToken       CancellationToken   = default)

        {

            DNSInfo response;

            try
            {
                response = await dnsClient.Query(Name, [ Type ], CancellationToken: CancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !CancellationToken.IsCancellationRequested)
            {
                return ([], DNSSECValidationResult.Indeterminate, $"{Type} lookup for {Name}: {ex.Message}");
            }

            if (Failed(response))
                return ([], DNSSECValidationResult.Indeterminate, $"{Type} lookup for {Name}: {(response.IsTimeout ? "timeout" : response.ResponseCode)}");

            var records = response.Answers.Where(record => record.Type == Type).ToList();

            var status  = await dnssecValidator.ValidateAsync(response, (DomainName.ParseLenient(Name.FullName), Type), CancellationToken: CancellationToken).ConfigureAwait(false);

            return (records, status, null);

        }

        // RFC 7672 §2.1.1: an answer is NOERROR or NXDOMAIN; SERVFAIL, a timeout, anything else is a
        // lookup error.
        private static Boolean Failed(DNSInfo Response)
            => Response.IsTimeout ||
               Response.ResponseCode is not (DNSResponseCodes.NoError or DNSResponseCodes.NameError);

    }

}
