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
    /// The services a DNS Push server is found by: SRV records below the apex
    /// of a zone.
    /// </summary>
    public enum DNSPushServices
    {

        /// <summary>
        /// DNS Push over TLS: <c>_dns-push-tls._tcp</c> (RFC 8765 §6.1).
        /// </summary>
        TLS,

        /// <summary>
        /// DNS Push in the DNS channel of an SSH connection: <c>_dns-push-ssh._tcp</c>
        /// (Internet-Draft "DNS over SSH", section 3.8).
        /// </summary>
        SSH

    }


    /// <summary>
    /// A push server of a zone, as an SRV record names it.
    /// </summary>
    /// <param name="Service">Which service the record is of.</param>
    /// <param name="Zone">The zone it serves.</param>
    /// <param name="Target">The host to connect to; over TLS, the name its certificate must carry.</param>
    /// <param name="Port">The port.</param>
    /// <param name="Priority">The SRV priority: lower first.</param>
    /// <param name="Weight">The SRV weight among records of one priority.</param>
    /// <param name="TimeToLive">How long the record may be used.</param>
    public sealed record DNSPushServer(DNSPushServices  Service,
                                       DNSServiceName   Zone,
                                       DomainName       Target,
                                       IPPort           Port,
                                       UInt16           Priority,
                                       UInt16           Weight,
                                       TimeSpan         TimeToLive)
    {

        /// <inheritdoc/>
        public override String ToString()
            => $"{DNSPushDiscovery.ServiceLabel(Service)}.{Zone.FullName}: {Target.FullName}:{Port}";

    }


    /// <summary>
    /// How a client finds the DNS Push servers of a name (RFC 8765 §6.1): the apex of
    /// the zone the name is in, by its SOA record, and then the SRV records of a push
    /// service below that apex, in the order RFC 2782 tries them.
    /// </summary>
    public static class DNSPushDiscovery
    {

        #region ServiceLabel(Service)

        /// <summary>
        /// The labels of a push service in front of the zone: <c>_dns-push-tls._tcp</c>
        /// or <c>_dns-push-ssh._tcp</c>.
        /// </summary>
        /// <param name="Service">The service.</param>
        public static String ServiceLabel(DNSPushServices Service)

            => Service switch {
                   DNSPushServices.TLS => "_dns-push-tls._tcp",
                   DNSPushServices.SSH => "_dns-push-ssh._tcp",
                   _                   => throw new ArgumentOutOfRangeException(nameof(Service), Service, null)
               };

        #endregion

        #region FindZoneAsync   (Resolver, Name, Timeout = null, CancellationToken = default)

        /// <summary>
        /// The apex of the zone a name is in, or null where none can be found.
        /// </summary>
        /// <remarks>
        /// RFC 8765 §6.1: an SOA query for the name. An SOA record in the answer, or with a
        /// negative answer in the authority section, names the apex; without one, the first
        /// label goes and the parent is asked, down to a name of two labels. The client gives
        /// up there, as it does when the resolver fails or does not answer: a name server that
        /// cannot be asked now will not tell about the parent either.
        /// <para>
        /// Only an SOA record of the name itself or of one of its ancestors counts. A resolver
        /// that follows a CNAME answers with the SOA of the zone the alias points into, and the
        /// records of the name are not served there but in the zone that holds the alias.
        /// </para>
        /// </remarks>
        /// <param name="Resolver">Where the SOA records are asked for.</param>
        /// <param name="Name">The name to be subscribed to.</param>
        /// <param name="Timeout">The timeout of every query.</param>
        /// <param name="CancellationToken">Ends the search.</param>
        public static async Task<DNSServiceName?> FindZoneAsync(IDNSClient         Resolver,
                                                                DNSServiceName     Name,
                                                                TimeSpan?          Timeout             = null,
                                                                CancellationToken  CancellationToken   = default)
        {

            ArgumentNullException.ThrowIfNull(Resolver);
            ArgumentNullException.ThrowIfNull(Name);

            var labels = Name.Labels.ToArray();

            for (var skip = 0; labels.Length - skip >= 2; skip++)
            {

                var candidate = DNSServiceName.FromLabels(labels[skip..]);

                var response  = await Resolver.Query(candidate,
                                                     [ DNSResourceRecordTypes.SOA ],
                                                     Timeout,
                                                     CancellationToken: CancellationToken).
                                               ConfigureAwait(false);

                var soa       = response.Answers.
                                    Concat(response.Authorities).
                                    OfType<SOA>().
                                    FirstOrDefault(record => IsAtOrAbove(record.DomainName, labels));

                if (soa is not null)
                    return soa.DomainName;

                if (response.IsTimeout ||
                    response.IsStale   ||
                    response.ResponseCode is not (DNSResponseCodes.NoError or DNSResponseCodes.NameError))
                {
                    return null;
                }

            }

            return null;

        }

        #endregion

        #region FindServersAsync(Resolver, Zone, Service, Timeout = null, Random = null, CancellationToken = default)

        /// <summary>
        /// The push servers of a zone for one service, in the order they are to be tried;
        /// none where the zone publishes none, or says it offers none.
        /// </summary>
        /// <remarks>
        /// RFC 2782: lower priorities first; among records of one priority, a random order
        /// in which a record's chance to come next is its share of the weights still left,
        /// those of weight 0 having a small chance only. A single record whose target is the
        /// root says that the service is decidedly not offered.
        /// </remarks>
        /// <param name="Resolver">Where the SRV records are asked for.</param>
        /// <param name="Zone">The apex of the zone, as <see cref="FindZoneAsync"/> found it.</param>
        /// <param name="Service">The push service.</param>
        /// <param name="Timeout">The timeout of the query.</param>
        /// <param name="Random">Where the weighted order comes from; <see cref="System.Random.Shared"/> when none is given.</param>
        /// <param name="CancellationToken">Ends the search.</param>
        public static async Task<IReadOnlyList<DNSPushServer>> FindServersAsync(IDNSClient         Resolver,
                                                                                DNSServiceName     Zone,
                                                                                DNSPushServices    Service,
                                                                                TimeSpan?          Timeout             = null,
                                                                                Random?            Random              = null,
                                                                                CancellationToken  CancellationToken   = default)
        {

            ArgumentNullException.ThrowIfNull(Resolver);
            ArgumentNullException.ThrowIfNull(Zone);

            var serviceName = DNSServiceName.FromLabels([ .. ServiceLabel(Service).Split('.'), .. Zone.Labels ]);

            var response    = await Resolver.Query(serviceName,
                                                   [ DNSResourceRecordTypes.SRV ],
                                                   Timeout,
                                                   CancellationToken: CancellationToken).
                                             ConfigureAwait(false);

            if (response.ResponseCode != DNSResponseCodes.NoError)
                return [];

            var records     = response.Answers.
                                  OfType<SRV>().
                                  Where (record => SameName(record.DomainName.Labels, serviceName.Labels)).
                                  ToArray();

            if (records.Any(record => record.Target.Labels.All(label => label.Length == 0)))
                return [];

            return [ .. Order(records, Random ?? System.Random.Shared).
                            Select(record => new DNSPushServer(Service,
                                                               Zone,
                                                               record.Target,
                                                               record.Port,
                                                               record.Priority,
                                                               record.Weight,
                                                               record.TimeToLive)) ];

        }

        #endregion


        #region (internal static) Order(Records, Random)

        /// <summary>
        /// SRV records in the order RFC 2782 tries them.
        /// </summary>
        internal static IEnumerable<SRV> Order(IEnumerable<SRV>  Records,
                                               Random            Random)
        {

            foreach (var priority in Records.GroupBy(record => record.Priority).OrderBy(group => group.Key))
            {

                // "arrange all SRV RRs (that have not been ordered yet) in any order, except
                // that all those with weight 0 are placed at the beginning of the list."
                var left = priority.OrderBy(record => record.Weight == 0 ? 0 : 1).ToList();

                while (left.Count > 0)
                {

                    var total   = left.Sum(record => (Int32) record.Weight);
                    var pick    = Random.Next(0, total + 1);
                    var running = 0;
                    var index   = 0;

                    for (; index < left.Count; index++)
                    {

                        running += left[index].Weight;

                        if (running >= pick)
                            break;

                    }

                    yield return left[index];

                    left.RemoveAt(index);

                }

            }

        }

        #endregion

        #region (private static) IsAtOrAbove(Owner, Labels)

        /// <summary>
        /// Whether a name is the given one or one of its ancestors.
        /// </summary>
        private static Boolean IsAtOrAbove(DNSServiceName  Owner,
                                           String[]        Labels)
        {

            var owner = Owner.Labels;

            return owner.Count <= Labels.Length &&
                   SameName(owner, Labels[(Labels.Length - owner.Count)..]);

        }

        #endregion

        #region (private static) SameName(A, B)

        private static Boolean SameName(IReadOnlyList<String> A,
                                        IReadOnlyList<String> B)

            => A.Count == B.Count &&
               A.Zip(B).All(pair => String.Equals(pair.First, pair.Second, StringComparison.OrdinalIgnoreCase));

        #endregion

    }

}
