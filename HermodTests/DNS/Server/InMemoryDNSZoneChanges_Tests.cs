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

using System.Collections.Concurrent;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.Server
{

    /// <summary>
    /// What an <see cref="InMemoryDNSZone"/> tells its subscribers: the source of
    /// DNS Push notifications (RFC 8765).
    /// </summary>
    [TestFixture]
    public class InMemoryDNSZoneChanges_Tests
    {

        #region Helpers

        private static readonly DomainName Apex = DomainName.Parse("example.test.");

        private static A AnA(String Name, String Address, Int32 TTLSeconds = 300)
            => new (DomainName.Parse(Name), DNSQueryClasses.IN, TimeSpan.FromSeconds(TTLSeconds), IPv4Address.Parse(Address));

        private static AAAA AnAAAA(String Name, String Address)
            => new (DomainName.Parse(Name), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), IPv6Address.Parse(Address));

        private static SOA TheSOA()
            => new (Apex,
                    DNSQueryClasses.IN,
                    TimeSpan.FromMinutes(5),
                    DomainName.Parse("ns.example.test."),
                    SimpleEMailAddress.Parse("hostmaster@example.test"),
                    1, TimeSpan.FromHours(1), TimeSpan.FromMinutes(10), TimeSpan.FromDays(1), TimeSpan.FromMinutes(1));

        /// <summary>
        /// Records as zone-file lines, sorted, which says both what they are and
        /// with which TTL.
        /// </summary>
        private static String[] Lines(IEnumerable<IDNSResourceRecord> Records)
            => [ .. Records.Select(record => record.ToZoneFileString()).Order(StringComparer.Ordinal) ];

        private static String[] Lines(params IDNSResourceRecord[] Records)
            => Lines((IEnumerable<IDNSResourceRecord>) Records);

        /// <summary>
        /// Every record of the zone, through a subscription of its own.
        /// </summary>
        private static String[] AllOf(InMemoryDNSZone Zone)
        {
            using var subscription = Zone.Subscribe(_ => { });
            return Lines(subscription.Records);
        }

        #endregion


        #region A subscription: its snapshot and what follows

        [Test]
        public void ASubscription_StartsFromTheRecordsAsTheyAre_AndGetsWhatChangesAfter()
        {

            var zone          = new InMemoryDNSZone().Add(AnA("host.example.test.", "192.0.2.1"));
            var changeSets    = new List<DNSZoneChangeSet>();

            using var subscription = zone.Subscribe(changeSets.Add);

            Assert.That(Lines(subscription.Records), Is.EqualTo(Lines(AnA("host.example.test.", "192.0.2.1"))));
            Assert.That(subscription.Revision,       Is.EqualTo(zone.Revision));
            Assert.That(changeSets,                  Is.Empty, "nothing has changed yet");

            zone.Add(AnA("host.example.test.", "192.0.2.2"));

            Assert.That(changeSets,                             Has.Count.EqualTo(1));
            Assert.That(Lines(changeSets[0].Added),             Is.EqualTo(Lines(AnA("host.example.test.", "192.0.2.2"))));
            Assert.That(changeSets[0].Removed,                  Is.Empty);
            Assert.That(changeSets[0].Revision,                 Is.GreaterThan(subscription.Revision));
            Assert.That(changeSets[0].Revision,                 Is.EqualTo(zone.Revision));

        }

        [Test]
        public void TheRevision_GrowsWithEveryChange()
        {

            var zone   = new InMemoryDNSZone();
            var before = zone.Revision;

            zone.Add(AnA("host.example.test.", "192.0.2.1"));

            var afterAdd = zone.Revision;

            zone.Remove(DNSServiceName.Parse("host.example.test."));

            Assert.That(afterAdd,       Is.GreaterThan(before));
            Assert.That(zone.Revision,  Is.GreaterThan(afterAdd));

        }

        [Test]
        public void ARecordAlreadyThere_IsNoChange_WhateverTheCaseOfItsName()
        {

            var zone        = new InMemoryDNSZone().Add(AnA("host.example.test.", "192.0.2.1"));
            var changeSets  = new List<DNSZoneChangeSet>();

            using var _ = zone.Subscribe(changeSets.Add);

            zone.Add(AnA("host.example.test.", "192.0.2.1"));
            zone.Add(AnA("HOST.Example.TEST.", "192.0.2.1"));
            zone.Remove(DNSServiceName.Parse("nowhere.example.test."));

            Assert.That(changeSets, Is.Empty);

        }

        [Test]
        public void Set_SaysWhichRecordsOfTheRRsetWentAndWhichCame_AndLeavesTheOtherTypesAlone()
        {

            var zone        = new InMemoryDNSZone().
                                  Add(AnA   ("host.example.test.", "192.0.2.1")).
                                  Add(AnA   ("host.example.test.", "192.0.2.2")).
                                  Add(AnAAAA("host.example.test.", "2001:db8::1"));

            var changeSets  = new List<DNSZoneChangeSet>();

            using var _ = zone.Subscribe(changeSets.Add);

            zone.Set(AnA("host.example.test.", "192.0.2.2"),
                     AnA("host.example.test.", "192.0.2.3"));

            Assert.That(changeSets,                    Has.Count.EqualTo(1), "one call, one change set");
            Assert.That(Lines(changeSets[0].Added),    Is.EqualTo(Lines(AnA("host.example.test.", "192.0.2.3"))));
            Assert.That(Lines(changeSets[0].Removed),  Is.EqualTo(Lines(AnA("host.example.test.", "192.0.2.1"))));

        }

        [Test]
        public void ARecordWhoseTTLChanges_IsAdded_WithItsNewTTL_AndNotRemoved()
        {

            var zone        = new InMemoryDNSZone().Add(AnA("host.example.test.", "192.0.2.1", TTLSeconds: 300));
            var changeSets  = new List<DNSZoneChangeSet>();

            using var _ = zone.Subscribe(changeSets.Add);

            zone.Set(AnA("host.example.test.", "192.0.2.1", TTLSeconds: 60));

            Assert.That(changeSets,                  Has.Count.EqualTo(1));
            Assert.That(Lines(changeSets[0].Added),  Is.EqualTo(Lines(AnA("host.example.test.", "192.0.2.1", TTLSeconds: 60))));
            Assert.That(changeSets[0].Removed,       Is.Empty, "the record is still there, only its TTL is new");

        }

        [Test]
        public void Remove_SaysWhatWasRemoved_AsItWas()
        {

            var zone        = new InMemoryDNSZone().
                                  Add(AnA   ("host.example.test.", "192.0.2.1", TTLSeconds: 77)).
                                  Add(AnAAAA("host.example.test.", "2001:db8::1"));

            var changeSets  = new List<DNSZoneChangeSet>();

            using var _ = zone.Subscribe(changeSets.Add);

            zone.Remove(DNSServiceName.Parse("host.example.test."), DNSResourceRecordTypes.A);
            zone.Remove(DNSServiceName.Parse("host.example.test."));

            Assert.That(changeSets,                    Has.Count.EqualTo(2));
            Assert.That(Lines(changeSets[0].Removed),  Is.EqualTo(Lines(AnA("host.example.test.", "192.0.2.1", TTLSeconds: 77))));
            Assert.That(Lines(changeSets[1].Removed),  Is.EqualTo(Lines(AnAAAA("host.example.test.", "2001:db8::1"))));
            Assert.That(changeSets.SelectMany(changeSet => changeSet.Added), Is.Empty);

        }

        [Test]
        public void AFilter_ShapesTheSnapshot_AndTheChangeSets_AndKeepsTheOthersAway()
        {

            var zone        = new InMemoryDNSZone().
                                  Add(AnA("one.example.test.", "192.0.2.1")).
                                  Add(AnA("two.example.test.", "192.0.2.2"));

            var changeSets  = new List<DNSZoneChangeSet>();

            using var subscription = zone.Subscribe(changeSets.Add,
                                                    record => record.DomainName.FullName.StartsWith("one.", StringComparison.OrdinalIgnoreCase));

            Assert.That(Lines(subscription.Records), Is.EqualTo(Lines(AnA("one.example.test.", "192.0.2.1"))));

            zone.Add(AnA("two.example.test.", "192.0.2.22"));

            Assert.That(changeSets, Is.Empty, "a change set with nothing for the subscription does not reach it");

            zone.Add(AnA("one.example.test.", "192.0.2.11"),
                     AnA("two.example.test.", "192.0.2.23"));

            Assert.That(changeSets,                  Has.Count.EqualTo(1));
            Assert.That(Lines(changeSets[0].Added),  Is.EqualTo(Lines(AnA("one.example.test.", "192.0.2.11"))), "only its own records");

        }

        [Test]
        public void Dispose_EndsTheChangeSets()
        {

            var zone          = new InMemoryDNSZone();
            var changeSets    = new List<DNSZoneChangeSet>();
            var subscription  = zone.Subscribe(changeSets.Add);

            zone.Add(AnA("host.example.test.", "192.0.2.1"));

            subscription.Dispose();

            zone.Add(AnA("host.example.test.", "192.0.2.2"));

            Assert.That(changeSets,             Has.Count.EqualTo(1));
            Assert.That(subscription.IsEnded,   Is.True);
            Assert.That(subscription.Fault,     Is.Null);

        }

        #endregion

        #region Signing

        [Test]
        public void Signing_IsOneChange_FromTheUnsignedZoneToTheSignedOne()
        {

            var zone        = new InMemoryDNSZone().
                                  Add(TheSOA()).
                                  Add(AnA("host.example.test.", "192.0.2.1"));

            var unsigned    = AllOf(zone);
            var changeSets  = new List<DNSZoneChangeSet>();

            using var _ = zone.Subscribe(changeSets.Add);

            zone.Sign([ DNSSECSigningKey.Generate(Apex, 13, KeySigningKey: true) ]);

            Assert.That(changeSets,              Has.Count.EqualTo(1), "not a removal of everything and an addition of everything");
            Assert.That(changeSets[0].Removed,   Is.Empty,             "the zone's own records are still there");
            Assert.That(changeSets[0].Added.Select(record => record.Type).Distinct(),
                        Is.SupersetOf(new[] { DNSResourceRecordTypes.RRSIG, DNSResourceRecordTypes.NSEC, DNSResourceRecordTypes.DNSKEY }));

            Assert.That(Lines(changeSets[0].Added).Concat(unsigned).Order(StringComparer.Ordinal),
                        Is.EqualTo(AllOf(zone)),
                        "the unsigned zone and what was added is the signed zone");

            var signed = AllOf(zone);

            zone.Sign([ DNSSECSigningKey.Generate(Apex, 13, KeySigningKey: true) ]);

            Assert.That(changeSets,                              Has.Count.EqualTo(2));
            Assert.That(changeSets[1].Removed.Select(record => record.Type),
                        Has.Some.EqualTo(DNSResourceRecordTypes.DNSKEY),
                        "signing with another key replaces the old key and its signatures");
            Assert.That(Lines(changeSets[1].Removed),
                        Is.SubsetOf(signed));

        }

        #endregion

        #region Handlers

        [Test]
        public void AHandlerThatChangesTheZone_EndsItsSubscription_AndTheOthersStillGetTheChange()
        {

            var zone          = new InMemoryDNSZone();
            var others        = new List<DNSZoneChangeSet>();

            var meddler       = zone.Subscribe(_ => zone.Add(AnA("meddled.example.test.", "192.0.2.99")));
            using var other   = zone.Subscribe(others.Add);

            zone.Add(AnA("host.example.test.", "192.0.2.1"));

            Assert.That(meddler.IsEnded,  Is.True);
            Assert.That(meddler.Fault,    Is.InstanceOf<InvalidOperationException>(),
                        "a change from within a handler would reach the subscribers out of order");

            Assert.That(others,                       Has.Count.EqualTo(1));
            Assert.That(Lines(others[0].Added),       Is.EqualTo(Lines(AnA("host.example.test.", "192.0.2.1"))));
            Assert.That(AllOf(zone),                  Is.EqualTo(Lines(AnA("host.example.test.", "192.0.2.1"))), "the change stands, the meddling did not happen");

            zone.Add(AnA("host.example.test.", "192.0.2.2"));

            Assert.That(others, Has.Count.EqualTo(2), "the zone goes on changing");

        }

        [Test]
        public void AHandlerThatThrows_EndsOnlyItsOwnSubscription()
        {

            var zone          = new InMemoryDNSZone();
            var others        = new List<DNSZoneChangeSet>();
            var thrown        = new Exception("handler broke");

            var broken        = zone.Subscribe(_ => throw thrown);
            using var other   = zone.Subscribe(others.Add);

            zone.Add(AnA("host.example.test.", "192.0.2.1"));
            zone.Add(AnA("host.example.test.", "192.0.2.2"));

            Assert.That(broken.Fault,   Is.SameAs(thrown));
            Assert.That(broken.IsEnded, Is.True);
            Assert.That(others,         Has.Count.EqualTo(2));

        }

        [Test]
        public void AHandler_MayEndItsOwnSubscription()
        {

            var zone          = new InMemoryDNSZone();
            var calls         = 0;

            DNSZoneSubscription? subscription = null;

            subscription = zone.Subscribe(_ => {
                               calls++;
                               subscription!.Dispose();
                           });

            zone.Add(AnA("host.example.test.", "192.0.2.1"));
            zone.Add(AnA("host.example.test.", "192.0.2.2"));

            Assert.That(calls,               Is.EqualTo(1));
            Assert.That(subscription.Fault,  Is.Null);

        }

        #endregion

        #region Concurrency

        [Test]
        public async Task ConcurrentChanges_ArriveOneAtATime_InTheOrderOfTheirRevisions()
        {

            var zone        = new InMemoryDNSZone();
            var revisions   = new List<Int64>();
            var inHandler   = 0;
            var overlapped  = false;

            using var _ = zone.Subscribe(changeSet => {

                              if (Interlocked.Increment(ref inHandler) > 1)
                                  overlapped = true;

                              revisions.Add(changeSet.Revision);

                              Interlocked.Decrement(ref inHandler);

                          });

            await Task.WhenAll(Enumerable.Range(0, 8).Select(writer => Task.Run(() => {
                      for (var i = 0; i < 50; i++)
                          zone.Add(AnA($"w{writer}.example.test.", $"192.0.{writer}.{i + 1}"));
                  })));

            Assert.That(overlapped,         Is.False, "one at a time");
            Assert.That(revisions,          Has.Count.EqualTo(8 * 50));
            Assert.That(revisions,          Is.Ordered.Ascending);
            Assert.That(revisions.Distinct().Count(), Is.EqualTo(revisions.Count));

        }

        [Test]
        public async Task ASubscription_WaitsForAChangeInProgress_AndStartsAfterIt()
        {

            // A change is in progress until every subscriber has been told. A
            // subscription that did not wait for it could take its snapshot
            // before the change and register after it, and never hear of it.
            var zone         = new InMemoryDNSZone();
            var inHandler    = new ManualResetEventSlim();
            var release      = new ManualResetEventSlim();

            using var holder = zone.Subscribe(_ => {
                                   inHandler.Set();
                                   release.Wait(TimeSpan.FromSeconds(30));
                               });

            var changing     = Task.Run(() => zone.Add(AnA("host.example.test.", "192.0.2.1")));

            Assert.That(inHandler.Wait(TimeSpan.FromSeconds(10)), Is.True, "the change reached its handler");

            var subscribing  = Task.Run(() => zone.Subscribe(_ => { }));

            await Task.Delay(300);

            Assert.That(subscribing.IsCompleted, Is.False, "the subscription waits while the change is being told");

            release.Set();
            await changing;

            using var late   = await subscribing.WaitAsync(TimeSpan.FromSeconds(10));

            Assert.That(late.Revision,       Is.EqualTo(zone.Revision));
            Assert.That(Lines(late.Records), Is.EqualTo(Lines(AnA("host.example.test.", "192.0.2.1"))));

        }

        [Test]
        public async Task ASnapshotAndTheChangesAfterIt_AddUpToTheZone_WhileItChanges()
        {

            var zone     = new InMemoryDNSZone();
            var stop     = new CancellationTokenSource();
            var views    = new ConcurrentBag<(DNSZoneSubscription Subscription, ConcurrentDictionary<String, IDNSResourceRecord> View)>();

            var writers  = Enumerable.Range(0, 4).Select(writer => Task.Run(() => {

                               var random = new Random(writer);

                               for (var i = 0; !stop.IsCancellationRequested; i++)
                               {

                                   var name = $"n{random.Next(8)}.example.test.";

                                   switch (random.Next(3))
                                   {
                                       case 0:  zone.Add(AnA(name, $"192.0.2.{random.Next(1, 20)}", TTLSeconds: random.Next(1, 4) * 100)); break;
                                       case 1:  zone.Set(AnA(name, $"192.0.2.{random.Next(1, 20)}"));                                       break;
                                       default: zone.Remove(DNSServiceName.Parse(name));                                                     break;
                                   }

                               }

                           })).ToArray();

            for (var s = 0; s < 20; s++)
            {

                var view     = new ConcurrentDictionary<String, IDNSResourceRecord>();
                var gate     = new Object();
                var early    = new List<DNSZoneChangeSet>();
                var ready    = false;

                void Apply(DNSZoneChangeSet ChangeSet)
                {
                    foreach (var removed in ChangeSet.Removed)
                        view.TryRemove(DNSZoneRecordIdentity.Of(removed), out var _);
                    foreach (var added in ChangeSet.Added)
                        view[DNSZoneRecordIdentity.Of(added)] = added;
                }

                // A change set may arrive before Subscribe has returned the
                // snapshot it follows: it waits until the snapshot is in.
                var subscription = zone.Subscribe(changeSet => {
                                       lock (gate)
                                       {
                                           if (ready) Apply(changeSet);
                                           else       early.Add(changeSet);
                                       }
                                   });

                lock (gate)
                {

                    foreach (var record in subscription.Records)
                        view[DNSZoneRecordIdentity.Of(record)] = record;

                    Assert.That(early.Select(changeSet => changeSet.Revision), Has.All.GreaterThan(subscription.Revision));

                    early.ForEach(Apply);
                    ready = true;

                }

                views.Add((subscription, view));

                await Task.Delay(5);

            }

            await stop.CancelAsync();
            await Task.WhenAll(writers);

            var zoneNow = AllOf(zone);

            foreach (var (subscription, view) in views)
            {
                Assert.That(Lines(view.Values), Is.EqualTo(zoneNow), "snapshot plus change sets is the zone");
                subscription.Dispose();
            }

        }

        #endregion

    }

}
