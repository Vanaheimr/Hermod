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

using Microsoft.Extensions.Logging;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// What a server pushes the changes of (RFC 8765): its own zone - the store it
    /// answers from, and what tells it what changes there -, and a push proxy for
    /// the names outside it.
    /// </summary>
    /// <param name="Store">Answers whether a name is in the zone at all; null without a zone of its own.</param>
    /// <param name="Notifier">Tells what changes in the zone; null for a zone that cannot.</param>
    /// <param name="Proxy">Keeps the names outside the zone up to date; null to answer them NOTAUTH.</param>
    /// <param name="Clients">Counts the subscriptions of the server's clients, and tells of them.</param>
    internal sealed record DNSPushSource(IDNSZoneStore?           Store,
                                         IDNSZoneChangeNotifier?  Notifier,
                                         DNSPushProxy?            Proxy,
                                         DNSPushClients           Clients);


    /// <summary>
    /// The DNS Push subscriptions of one DSO session (RFC 8765), and the PUSH
    /// messages on their way to its client.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Threads.</b> The subscriptions are begun and ended by the session's
    /// reader, one message at a time. The zone delivers its change sets on the
    /// thread that changed it, under its own lock (<see cref="IDNSZoneChangeNotifier"/>),
    /// so they only go into a queue here; one writer task per session takes them
    /// out and sends them. A client that does not read holds up its own writer,
    /// never the zone, and is aborted once it is
    /// <see cref="DNSServerOptions.DNSPushMaxQueuedChanges"/> changes behind.
    /// </para>
    /// <para>
    /// <b>Order.</b> A subscription's change sets are held back until its
    /// SUBSCRIBE response has gone out; then its snapshot and what was held back
    /// go into the queue, in that order, and everything after follows them
    /// (§6.3: "an initial PUSH message will be sent immediately following the
    /// SUBSCRIBE Response").
    /// </para>
    /// <para>
    /// <b>Once per change.</b> Two subscriptions that a record matches - an A
    /// and an ALL subscription of the same name - each get the change set, and
    /// the writer sends the record once (§6.3.1: "only one PUSH message is
    /// sent"): a change set of the revision it sent last is only sent for what
    /// it holds beyond that.
    /// </para>
    /// <para>
    /// <b>Lock order.</b> Zone, then subscription gate, then queue. Nothing here
    /// calls into the zone while it holds a gate or the queue: a subscription is
    /// ended outside its gate, because the zone may be waiting on that gate,
    /// under its own lock, to deliver to it.
    /// </para>
    /// </remarks>
    internal sealed class DNSPushSession : IAsyncDisposable
    {

        #region Data

        /// <summary>
        /// The longest PUSH message, counted from the start of its header (§6.3.1).
        /// </summary>
        public const Int32 MaximumMessageLength = 16_382;

        /// <summary>
        /// The delays RFC 8765 §6.2.2 recommends after an unsuccessful SUBSCRIBE.
        /// </summary>
        public static readonly TimeSpan FormatErrorRetryDelay      = TimeSpan.FromMinutes(5);
        public static readonly TimeSpan ServerFailureRetryDelay    = TimeSpan.FromMinutes(1);
        public static readonly TimeSpan RefusedRetryDelay          = TimeSpan.FromMinutes(5);
        public static readonly TimeSpan NotAuthoritativeRetryDelay = TimeSpan.FromMinutes(5);

        /// <summary>
        /// Where the data of a PUSH TLV begins in its message: the DSO header and
        /// the TLV's own type and length. Name compression counts from the start
        /// of the message (§6.3.1).
        /// </summary>
        private const Int32 DataOffset = DSOMessage.HeaderLength + DSOTLV.HeaderLength;

        private sealed class Subscription(UInt16                   MessageId,
                                          String                   Key,
                                          DNSPushSubscriptionInfo  Info)
        {

            public UInt16                   MessageId  { get; } = MessageId;
            public String                   Key        { get; } = Key;
            public DNSPushSubscriptionInfo  Info       { get; } = Info;

            // The reader's: whether its SUBSCRIBE was answered NOERROR, and so its
            // end is told of.
            public  Boolean                 Opened;

            public  readonly Lock          Gate       = new ();

            // Under Gate. Early holds the change sets that came before the
            // SUBSCRIBE response went out, and is null once it has.
            public  List<DNSZoneChangeSet>?  Early    = [];
            public  Int32                    EarlyChanges;
            public  Boolean                  Ended;

            public  DNSZoneSubscription?     Zone;

        }

        /// <summary>
        /// What waits for the writer: a change set, or a snapshot, which has no
        /// revision to be told apart by.
        /// </summary>
        private sealed record Batch(Int64?                             Revision,
                                    IReadOnlyList<IDNSResourceRecord>  Added,
                                    IReadOnlyList<IDNSResourceRecord>  Removed);

        private readonly DNSStreamSession        session;
        private readonly Int32                   maxQueuedChanges;
        private readonly ILogger                 logger;
        private readonly IPSocket                remoteSocket;
        private readonly DNSPushClients?         clients;
        private readonly String?                 clientIdentity;

        // The reader's alone.
        private readonly Dictionary<UInt16, Subscription>  byMessageId  = [];
        private readonly HashSet<String>                   byKey        = [];

        private readonly Lock           queueLock  = new ();
        private readonly SemaphoreSlim  pending    = new (0);

        // Under queueLock.
        private readonly Queue<Batch>   queue      = new ();
        private Int32                   queuedChanges;
        private Boolean                 signalled;
        private Boolean                 ended;

        private Task?                   writer;

        #endregion

        #region Properties

        /// <summary>
        /// How many subscriptions are active: long-lived operations, during which
        /// the session is not inactive (RFC 8490 §6.3). The reader's.
        /// </summary>
        public Int32 Count
            => byMessageId.Count;

        #endregion

        #region Constructor(s)

        /// <param name="Session">The DSO session.</param>
        /// <param name="MaxQueuedChanges">How many record changes may wait for the client.</param>
        /// <param name="Logger">The logger.</param>
        /// <param name="RemoteSocket">Where the client is.</param>
        /// <param name="Clients">Counts the subscriptions of the server's clients, and tells of them; null for neither.</param>
        /// <param name="ClientIdentity">Who the transport knows the client as, where it does.</param>
        public DNSPushSession(DNSStreamSession        Session,
                              Int32                   MaxQueuedChanges,
                              ILogger                 Logger,
                              IPSocket                RemoteSocket,
                              DNSPushClients?         Clients          = null,
                              String?                 ClientIdentity   = null)
        {

            this.session           = Session;
            this.maxQueuedChanges  = MaxQueuedChanges;
            this.logger            = Logger;
            this.remoteSocket      = RemoteSocket;
            this.clients           = Clients;
            this.clientIdentity    = ClientIdentity;

        }

        #endregion


        #region (static) KeyOf(Subscribe)

        /// <summary>
        /// What makes two SUBSCRIBEs the same: name (case-insensitive), type and
        /// class (§6.2.1).
        /// </summary>
        public static String KeyOf(DSOSubscribeTLV Subscribe)

            => $"{ZoneDenialOfExistence.Normalize(Subscribe.Name.FullName)} {(UInt16) Subscribe.RRType} {(UInt16) Subscribe.Class}";

        #endregion

        #region (static) Filter(Subscribe)

        /// <summary>
        /// The records a SUBSCRIBE is about: those of its name - literally, an
        /// asterisk is no wildcard (§6.2.1) -, of its type or of every type for
        /// 255, of its class or of every class for 255. A CNAME of the name belongs
        /// to every subscription of a single type as well: it is what a query for
        /// that type is answered with, and what a client accepts for it (§6.3.1).
        /// </summary>
        public static Func<IDNSResourceRecord, Boolean> Filter(DSOSubscribeTLV Subscribe)
        {

            var name    = ZoneDenialOfExistence.Normalize(Subscribe.Name.FullName);
            var rrType  = Subscribe.RRType;
            var @class  = Subscribe.Class;

            return record => (rrType == DNSResourceRecordTypes.Any || record.Type  == rrType || record.Type == DNSResourceRecordTypes.CNAME) &&
                             (@class == DNSQueryClasses.ANY        || record.Class == @class) &&
                             ZoneDenialOfExistence.Normalize(record.DomainName.FullName) == name;

        }

        #endregion


        #region IsActive(MessageId) / IsActive(Subscribe)

        /// <summary>
        /// Whether a subscription of this MESSAGE ID is active: the client may not
        /// use the ID for another request then (RFC 8490 §5.4.1).
        /// </summary>
        public Boolean IsActive(UInt16 MessageId)
            => byMessageId.ContainsKey(MessageId);

        /// <summary>
        /// Whether a subscription to the same name, type and class is active.
        /// </summary>
        public Boolean IsActive(DSOSubscribeTLV Subscribe)
            => byKey.Contains(KeyOf(Subscribe));

        #endregion

        #region Begin(MessageId, Subscribe)

        /// <summary>
        /// Subscribe to the zone or the push proxy, and hold back what it delivers
        /// until <see cref="Open"/>.
        /// </summary>
        /// <param name="MessageId">The MESSAGE ID of the SUBSCRIBE.</param>
        /// <param name="Subscribe">Its TLV.</param>
        /// <param name="Notifier">The zone, or the push proxy's feed of the name.</param>
        public void Begin(UInt16                  MessageId,
                          DSOSubscribeTLV         Subscribe,
                          IDNSZoneChangeNotifier  Notifier)
        {

            var subscription = new Subscription(MessageId, KeyOf(Subscribe), InfoOf(Subscribe));

            subscription.Zone = Notifier.Subscribe(changeSet => OnChange(subscription, changeSet),
                                                   Filter(Subscribe));

            byMessageId[MessageId] = subscription;
            byKey.Add(subscription.Key);

        }

        #endregion

        #region Open(MessageId)

        /// <summary>
        /// The SUBSCRIBE response has gone out: queue the snapshot, then what was
        /// held back, and from now on every change set as it comes.
        /// </summary>
        /// <param name="MessageId">The MESSAGE ID of the SUBSCRIBE.</param>
        public void Open(UInt16 MessageId)
        {

            if (!byMessageId.TryGetValue(MessageId, out var subscription))
                return;

            subscription.Opened = true;

            lock (subscription.Gate)
            {

                if (subscription.Ended)
                    return;

                if (subscription.Zone!.Records.Count > 0)
                    Enqueue(new Batch(null, subscription.Zone.Records, []));

                foreach (var changeSet in subscription.Early!)
                    Enqueue(new Batch(changeSet.Revision, changeSet.Added, changeSet.Removed));

                subscription.Early = null;

            }

            writer ??= Task.Run(WriteLoopAsync);

        }

        #endregion

        #region End(MessageId)

        /// <summary>
        /// End a subscription, for an UNSUBSCRIBE or a SUBSCRIBE whose response
        /// could not be sent. Change sets already queued still go out: the client
        /// ignores them (§6, "MUST be prepared to receive (and silently ignore)").
        /// </summary>
        /// <param name="MessageId">The MESSAGE ID of the SUBSCRIBE.</param>
        /// <returns>Whether a subscription of this MESSAGE ID was active; an UNSUBSCRIBE of one that was not is ignored (§6.4.1).</returns>
        public Boolean End(UInt16 MessageId)
        {

            if (!byMessageId.Remove(MessageId, out var subscription))
                return false;

            byKey.Remove(subscription.Key);

            End(subscription, DNSPushSubscriptionEndReasons.Unsubscribed);

            return true;

        }

        private void End(Subscription                   Subscription,
                         DNSPushSubscriptionEndReasons  Reason)
        {

            lock (Subscription.Gate)
                Subscription.Ended = true;

            // Outside the gate: the zone may hold its lock and wait on the gate.
            Subscription.Zone?.Dispose();

            clients?.Release(clientIdentity);

            if (Subscription.Opened)
                clients?.Ended(Subscription.Info, Reason);

        }

        #endregion

        #region InfoOf(Subscribe)

        /// <summary>
        /// A SUBSCRIBE of this session's client, as the server tells of it.
        /// </summary>
        public DNSPushSubscriptionInfo InfoOf(DSOSubscribeTLV Subscribe)

            => new (clientIdentity,
                    remoteSocket,
                    Subscribe.Name,
                    Subscribe.RRType,
                    Subscribe.Class);

        #endregion


        #region (private) OnChange(Subscription, ChangeSet)

        /// <summary>
        /// On the thread that changed the zone, under the zone's lock: only into
        /// the queue, or held back.
        /// </summary>
        private void OnChange(Subscription      Subscription,
                              DNSZoneChangeSet  ChangeSet)
        {

            lock (Subscription.Gate)
            {

                if (Subscription.Ended)
                    return;

                // The response may wait for a client that does not read: what is
                // held back for it counts as much as what is queued.
                if (Subscription.Early is not null)
                {

                    Subscription.Early.Add(ChangeSet);
                    Subscription.EarlyChanges += ChangeSet.Added.Count + ChangeSet.Removed.Count;

                    if (Subscription.EarlyChanges > maxQueuedChanges)
                        session.Abort($"the client fell {Subscription.EarlyChanges} record changes behind its DNS Push Notifications");

                    return;

                }

                Enqueue(new Batch(ChangeSet.Revision, ChangeSet.Added, ChangeSet.Removed));

            }

        }

        #endregion

        #region (private) Enqueue(Batch)

        private void Enqueue(Batch Batch)
        {

            Boolean signal;
            Int32   behind;

            lock (queueLock)
            {

                if (ended)
                    return;

                queue.Enqueue(Batch);

                queuedChanges += Batch.Added.Count + Batch.Removed.Count;
                behind         = queuedChanges;

                signal         = !signalled;
                signalled      = true;

            }

            if (behind > maxQueuedChanges)
            {
                session.Abort($"the client fell {behind} record changes behind its DNS Push Notifications");
                return;
            }

            if (signal)
                pending.Release();

        }

        #endregion

        #region (private) WriteLoopAsync()

        private async Task WriteLoopAsync()
        {

            // The revision whose change sets were sent last, and what of them.
            Int64?                                      lastRevision  = null;
            HashSet<(Boolean Removed, String Record)>   sent          = [];

            try
            {

                while (true)
                {

                    await pending.WaitAsync(session.Token).ConfigureAwait(false);

                    Batch[] batches;

                    lock (queueLock)
                    {
                        batches        = [ .. queue ];
                        queue.Clear();
                        queuedChanges  = 0;
                        signalled      = false;
                    }

                    var changes = new List<(IDNSResourceRecord Record, Boolean Removed)>();

                    foreach (var batch in batches)
                    {

                        if (batch.Revision is not Int64 revision)
                        {
                            changes.AddRange(batch.Added.Select(record => (record, false)));
                            continue;
                        }

                        if (revision != lastRevision)
                        {
                            lastRevision = revision;
                            sent.Clear();
                        }

                        foreach (var record in batch.Removed)
                            if (sent.Add((true, DNSZoneRecordIdentity.Of(record))))
                                changes.Add((record, true));

                        foreach (var record in batch.Added)
                            if (sent.Add((false, DNSZoneRecordIdentity.Of(record))))
                                changes.Add((record, false));

                    }

                    foreach (var message in PushMessages(changes, TooLarge))
                        await session.WriteAsync(message, session.MessageSent).ConfigureAwait(false);

                }

            }
            catch (OperationCanceledException)
            { }
            catch (Exception e) when (e is IOException or ObjectDisposedException)
            {
                logger.LogDebug(e, "Could not push to {RemoteSocket}", remoteSocket);
            }
            catch (Exception e)
            {

                // The client's picture of the zone would go wrong without a word:
                // better it reconnects and subscribes anew.
                logger.LogError(e, "Could not push to {RemoteSocket}", remoteSocket);
                session.Abort("the server could not send a DNS Push Notification");

            }

        }

        private void TooLarge(IDNSResourceRecord Record)

            => logger.LogWarning("A change of {Record} does not fit into a PUSH message of {Maximum} octets and is not pushed to {RemoteSocket}",
                                 Record, MaximumMessageLength, remoteSocket);

        #endregion


        #region (static) PushMessages(Changes, TooLarge = null)

        /// <summary>
        /// The PUSH messages that carry the given changes, in their order: as many
        /// to a message as fit into <see cref="MaximumMessageLength"/> octets
        /// (§6.3.1), with every owner name compressed against those before it in
        /// the same message.
        /// </summary>
        /// <remarks>
        /// RDATA goes uncompressed: compressing it is a "should" for some types
        /// only (§6.3.1, RFC 6762 §18.14), and a type whose writer compresses what
        /// it should not would be read wrongly. A removal is one record each (TTL
        /// 0xFFFFFFFF): a change set does not say whether a name has any records
        /// left, which a collective removal (0xFFFFFFFE) would have to know.
        /// </remarks>
        /// <param name="Changes">The records, and whether each was removed or added.</param>
        /// <param name="TooLarge">Told of a record that does not fit into a message of its own; it is left out.</param>
        internal static IEnumerable<Byte[]> PushMessages(IEnumerable<(IDNSResourceRecord Record, Boolean Removed)>  Changes,
                                                         Action<IDNSResourceRecord>?                                TooLarge   = null)
        {

            MemoryStream?               wire     = null;
            Dictionary<String, Int32>   offsets  = [];
            var                         count    = 0;

            foreach (var (record, removed) in Changes)
            {

                if (wire is null)
                {
                    wire     = Begun();
                    offsets  = [];
                    count    = 0;
                }

                var start   = wire.Length;
                var before  = new Dictionary<String, Int32>(offsets);

                WriteChange(wire, record, removed, offsets);

                if (wire.Length <= MaximumMessageLength)
                {
                    count++;
                    continue;
                }

                // It does not fit: take it back, send what does, and try it in a
                // message of its own.
                wire.SetLength(start);
                offsets = before;

                if (count > 0)
                {

                    yield return Finished(wire);

                    wire     = Begun();
                    offsets  = [];

                    WriteChange(wire, record, removed, offsets);

                    if (wire.Length <= MaximumMessageLength)
                    {
                        count = 1;
                        continue;
                    }

                    wire.SetLength(DataOffset);
                    offsets = [];

                }

                count = 0;
                TooLarge?.Invoke(record);

            }

            if (wire is not null && count > 0)
                yield return Finished(wire);

        }

        private static MemoryStream Begun()
        {

            var wire = new MemoryStream();

            wire.Write(new Byte[DataOffset]);

            return wire;

        }

        private static Byte[] Finished(MemoryStream Wire)

            => DSOMessage.Unidirectional(new DSOTLV(DSOType.Push, Wire.GetBuffer().AsSpan(DataOffset, (Int32) Wire.Length - DataOffset))).ToByteArray();

        /// <summary>
        /// One change notification (§6.3.1): the owner name, compressed against
        /// those before it, type, class, TTL - 0xFFFFFFFF for a removal -, RDLEN
        /// and the RDATA.
        /// </summary>
        private static void WriteChange(MemoryStream                Wire,
                                        IDNSResourceRecord          Record,
                                        Boolean                     Removed,
                                        Dictionary<String, Int32>   Offsets)
        {

            Wire.Position = Wire.Length;

            Record.DomainName.Serialize(Wire, (Int32) Wire.Position, UseCompression: true, Offsets);

            Wire.WriteUInt16BE((UInt16) Record.Type);
            Wire.WriteUInt16BE((UInt16) Record.Class);
            Wire.WriteUInt32BE(Removed
                                   ? UInt32.MaxValue
                                   : (UInt32) Math.Clamp(Record.TimeToLive.TotalSeconds, 0, ADNSResourceRecord.MaximumTimeToLive));

            var rdata = ADNSResourceRecord.RDataOf(Record);

            Wire.WriteUInt16BE((UInt16) rdata.Length);
            Wire.Write(rdata);

        }

        #endregion


        #region DisposeAsync()

        /// <summary>
        /// The session ends: every subscription with it (§6.7), and the writer,
        /// whose sends the session has cancelled already.
        /// </summary>
        public async ValueTask DisposeAsync()
        {

            lock (queueLock)
            {
                ended = true;
                queue.Clear();
            }

            foreach (var subscription in byMessageId.Values)
                End(subscription, DNSPushSubscriptionEndReasons.SessionEnded);

            byMessageId.Clear();
            byKey.Clear();

            // The semaphore stays undisposed: a zone thread that queued just before
            // may still release it.
            if (writer is not null)
                await writer.ConfigureAwait(false);

        }

        #endregion

    }

}
