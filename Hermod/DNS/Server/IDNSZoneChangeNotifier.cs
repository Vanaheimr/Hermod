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
    /// A zone store that tells what changes in it: the source of DNS Push
    /// notifications (RFC 8765).
    /// </summary>
    /// <remarks>
    /// <para>
    /// Optional on purpose. A store implements <see cref="IDNSZoneStore"/> to be
    /// served, and this as well only if it can say what changed; a store that
    /// cannot is still served, just not pushed from.
    /// </para>
    /// <para>
    /// The contract an implementation keeps:
    /// </para>
    /// <list type="bullet">
    /// <item><see cref="Subscribe"/> takes the snapshot and registers the handler
    /// as one step, so that no change falls between the two: the handler gets
    /// exactly the change sets with a revision above the snapshot's.</item>
    /// <item>Change sets arrive one at a time and in the order of their
    /// revisions.</item>
    /// <item>A record is identified by its owner name (case-insensitive), type,
    /// class and RDATA in canonical form (RFC 4034 §6.2), not by its TTL. A
    /// record whose TTL changes is in <see cref="DNSZoneChangeSet.Added"/> with
    /// its new TTL, and not in <see cref="DNSZoneChangeSet.Removed"/>.</item>
    /// </list>
    /// </remarks>
    public interface IDNSZoneChangeNotifier
    {

        /// <summary>
        /// The revision of the zone's records: it grows with every change. It may
        /// grow by more than one between two change sets, or without one.
        /// </summary>
        Int64 Revision { get; }

        /// <summary>
        /// The records that pass <paramref name="Filter"/> as they are now, and
        /// every later change to them, until the subscription is disposed.
        /// </summary>
        /// <param name="OnChange">Called with each change set that holds a record passing the filter, with only those records. It runs while the zone is being changed, so it must not block; it must not change the zone, and a handler that throws ends its subscription (<see cref="DNSZoneSubscription.Fault"/>).</param>
        /// <param name="Filter">Which records the subscription is about; all of them by default.</param>
        DNSZoneSubscription Subscribe(Action<DNSZoneChangeSet>             OnChange,
                                      Func<IDNSResourceRecord, Boolean>?  Filter   = null);

    }


    /// <summary>
    /// What one change did to the records of a zone.
    /// </summary>
    /// <param name="Revision">The zone's revision after the change.</param>
    /// <param name="Added">The records that are new, or whose TTL changed, as they are now.</param>
    /// <param name="Removed">The records that are gone, as they were.</param>
    public sealed record DNSZoneChangeSet(Int64                               Revision,
                                          IReadOnlyList<IDNSResourceRecord>  Added,
                                          IReadOnlyList<IDNSResourceRecord>  Removed)
    {

        /// <summary>
        /// Whether the change did nothing to the records.
        /// </summary>
        public Boolean IsEmpty
            => Added.Count == 0 && Removed.Count == 0;

        /// <summary>
        /// The part of this change set that passes the filter.
        /// </summary>
        /// <param name="Filter">Which records to keep.</param>
        public DNSZoneChangeSet Where(Func<IDNSResourceRecord, Boolean> Filter)
            => new (Revision,
                    [ .. Added.  Where(Filter) ],
                    [ .. Removed.Where(Filter) ]);

    }


    /// <summary>
    /// A subscription to the changes of a zone, and the records it started from.
    /// </summary>
    /// <param name="Revision">The zone's revision the records are a snapshot of: the subscription's change sets all have a higher one.</param>
    /// <param name="Records">The records that passed the filter at that revision.</param>
    /// <param name="Unsubscribe">Ends the subscription; called once, by <see cref="Dispose"/>.</param>
    public sealed class DNSZoneSubscription(Int64                               Revision,
                                            IReadOnlyList<IDNSResourceRecord>  Records,
                                            Action<DNSZoneSubscription>         Unsubscribe) : IDisposable
    {

        private Int32 disposed;

        /// <summary>
        /// The zone's revision the records are a snapshot of.
        /// </summary>
        public Int64                              Revision    { get; } = Revision;

        /// <summary>
        /// The records that passed the filter at that revision.
        /// </summary>
        public IReadOnlyList<IDNSResourceRecord>  Records     { get; } = Records;

        /// <summary>
        /// What the handler threw, which ended the subscription: from then on the
        /// subscriber's picture of the zone may be wrong, and only a new
        /// subscription sets it right.
        /// </summary>
        public Exception?                         Fault       { get; private set; }

        /// <summary>
        /// Whether the subscription has ended, by <see cref="Dispose"/> or by a
        /// <see cref="Fault"/>.
        /// </summary>
        public Boolean                            IsEnded
            => Volatile.Read(ref disposed) != 0;

        /// <summary>
        /// Ends the subscription because its handler threw.
        /// </summary>
        /// <param name="Exception">What it threw.</param>
        public void Faulted(Exception Exception)
        {
            Fault ??= Exception;
            Dispose();
        }

        /// <summary>
        /// Ends the subscription: no change set arrives after this returns, unless
        /// it is called from within the handler, while one is being delivered.
        /// </summary>
        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) == 0)
                Unsubscribe(this);
        }

    }


    /// <summary>
    /// What makes two records the same record for <see cref="IDNSZoneChangeNotifier"/>.
    /// </summary>
    public static class DNSZoneRecordIdentity
    {

        /// <summary>
        /// The record's owner name in lower case, type, class and canonical RDATA
        /// (RFC 4034 §6.2) - everything but its TTL.
        /// </summary>
        /// <param name="ResourceRecord">A record.</param>
        public static String Of(IDNSResourceRecord ResourceRecord)

            => String.Concat(
                   ZoneDenialOfExistence.Normalize(ResourceRecord.DomainName.FullName),
                   " ",
                   ((UInt16) ResourceRecord.Type). ToString(),
                   " ",
                   ((UInt16) ResourceRecord.Class).ToString(),
                   " ",
                   Convert.ToHexString(DNSSECCanonical.CanonicalRData(ResourceRecord))
               );

    }

}
