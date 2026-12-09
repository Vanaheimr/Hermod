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

using System.Buffers.Binary;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

using static org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DSO.DNSServerDSOSession_Tests;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DSO
{

    /// <summary>
    /// DNS Push Notifications from the DNS server (RFC 8765): SUBSCRIBE answered
    /// and followed by the records there are, every later change pushed,
    /// UNSUBSCRIBE and RECONFIRM taken, and what no compliant client sends
    /// answered by a forcibly aborted connection.
    /// </summary>
    /// <remarks>
    /// The clients are raw sockets, as in <see cref="DNSServerDSOSession_Tests"/>:
    /// the DNSPushClient comes later. Most tests run over plain TCP with
    /// <see cref="DNSServerOptions.DNSPushOverTCP"/>; one runs over TLS, as RFC
    /// 8765 §5 wants it.
    /// </remarks>
    [TestFixture]
    public class DNSPushServer_Tests
    {

        #region Helpers

        private const UInt32 Removal = 0xFFFFFFFF;

        private static readonly DNSServiceName Api   = DNSServiceName.Parse("api.example.test.");
        private static readonly DNSServiceName Fresh = DNSServiceName.Parse("fresh.example.test.");

        private static InMemoryDNSZone NewZone()

            => new InMemoryDNSZone().
                   Add(new SOA(
                           DomainName.        Parse("example.test."),
                           DNSQueryClasses.IN,
                           TimeSpan.          FromHours(1),
                           DomainName.        Parse("ns.example.test."),
                           SimpleEMailAddress.Parse("hostmaster@example.test"),
                           1,
                           TimeSpan.          FromHours(1),
                           TimeSpan.          FromMinutes(15),
                           TimeSpan.          FromDays(7),
                           TimeSpan.          FromMinutes(3)
                       )).
                   Add(AnA(Api, "127.0.0.42"));

        private static A AnA(DNSServiceName Name, String Address, Int32 TTLSeconds = 300)

            => new (Name,
                    DNSQueryClasses.IN,
                    TimeSpan.FromSeconds(TTLSeconds),
                    IPv4Address.Parse(Address));

        private static TXT ATXT(DNSServiceName Name, String Text)

            => new (Name,
                    DNSQueryClasses.IN,
                    TimeSpan.FromSeconds(60),
                    Text);

        private static async Task<DNSServer> StartServer(IDNSZoneStore      Zone,
                                                         Boolean            PushOverTCP         = true,
                                                         Boolean            EnablePush          = true,
                                                         X509Certificate2?  Certificate         = null,
                                                         TimeSpan?          Inactivity          = null,
                                                         TimeSpan?          MinimumAbortDelay   = null,
                                                         Int32              MaxQueuedChanges    = 10_000)
        {

            var server = new DNSServer(
                             new AuthoritativeDNSRequestHandler(Zone),
                             new DNSServerOptions {
                                 EnableUDPUnicast         = false,
                                 EnableUDPMulticast       = false,
                                 TCPUnicastSocket         = new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                                 EnableTLSUnicast         = Certificate is not null,
                                 TLSUnicastSocket         = new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                                 TLSServerCertificate     = Certificate,
                                 EnableDNSPush            = EnablePush,
                                 DNSPushOverTCP           = PushOverTCP,
                                 DNSPushMaxQueuedChanges  = MaxQueuedChanges,
                                 DSOInactivityTimeout     = Inactivity        ?? TimeSpan.FromSeconds(15),
                                 DSOMinimumAbortDelay     = MinimumAbortDelay ?? TimeSpan.FromSeconds(5)
                             }
                         );

            await server.Start();

            return server;

        }

        private static Byte[] SubscribeMessage(UInt16 Id, DNSServiceName Name, DNSResourceRecordTypes Type, DNSQueryClasses Class = DNSQueryClasses.IN)
            => DSOMessage.Request(Id, new DSOSubscribeTLV(Name, Type, Class)).ToByteArray();

        private static async Task<DSOMessage> Subscribe(Stream Stream, UInt16 Id, DNSServiceName Name, DNSResourceRecordTypes Type, DNSQueryClasses Class = DNSQueryClasses.IN)
        {

            await Send(Stream, SubscribeMessage(Id, Name, Type, Class));

            var response = await ReceiveDSO(Stream);

            Assert.That(response.Kind,       Is.EqualTo(DSOMessageKind.Response));
            Assert.That(response.MessageId,  Is.EqualTo(Id));

            return response;

        }

        private static async Task Subscribed(Stream Stream, UInt16 Id, DNSServiceName Name, DNSResourceRecordTypes Type, DNSQueryClasses Class = DNSQueryClasses.IN)
        {

            var response = await Subscribe(Stream, Id, Name, Type, Class);

            Assert.That(response.ResponseCode,  Is.EqualTo(DNSResponseCodes.NoError));
            Assert.That(response.TLVs,          Is.Empty, "§6.2.2: no SUBSCRIBE TLV in the response, and nothing else on success");

        }

        private static async Task Refused(Stream Stream, UInt16 Id, DNSServiceName Name, DNSResponseCodes Expected, TimeSpan RetryDelay)
        {

            var response = await Subscribe(Stream, Id, Name, DNSResourceRecordTypes.A);

            Assert.That(response.ResponseCode,                                   Is.EqualTo(Expected));
            Assert.That(response.TLVs.OfType<DSORetryDelayTLV>().Single().Delay,  Is.EqualTo(RetryDelay), "§6.2.2: a Retry Delay with the recommended value");

        }

        /// <summary>
        /// One change notification of a PUSH (RFC 8765 §6.3.1).
        /// </summary>
        private sealed record Change(String                  Name,
                                     DNSResourceRecordTypes  Type,
                                     DNSQueryClasses         Class,
                                     UInt32                  TTL,
                                     Byte[]                  RData)
        {
            public Boolean IsRemoval => TTL == Removal;
            public override String ToString() => $"{Name} {Type} {Class} {TTL} {Convert.ToHexString(RData)}";
        }

        /// <summary>
        /// The change notifications of a PUSH message, its owner names decompressed
        /// against the start of the message.
        /// </summary>
        private static List<Change> ReadPush(Byte[] Message)
        {

            Assert.That(Message.Length,                                  Is.LessThanOrEqualTo(16_382), "§6.3.1: at most 16 382 octets");
            Assert.That(BinaryPrimitives.ReadUInt16BigEndian(Message),    Is.Zero,       "a PUSH is unidirectional: MESSAGE ID zero");
            Assert.That(Message[2],                                       Is.EqualTo(6 << 3), "QR clear, OPCODE DSO");
            Assert.That(BinaryPrimitives.ReadUInt16BigEndian(Message.AsSpan(12)), Is.EqualTo((UInt16) DSOType.Push));
            Assert.That(BinaryPrimitives.ReadUInt16BigEndian(Message.AsSpan(14)), Is.EqualTo(Message.Length - 16), "one TLV, the whole message");

            var changes = new List<Change>();
            var wire    = new MemoryStream(Message) { Position = 16 };

            while (wire.Position < Message.Length)
            {

                var name    = DNSTools.ExtractName(wire);
                var fixedly = new Byte[10];

                wire.ReadExactly(fixedly);

                var rdata   = new Byte[BinaryPrimitives.ReadUInt16BigEndian(fixedly.AsSpan(8))];
                wire.ReadExactly(rdata);

                changes.Add(new Change(name.TrimEnd('.').ToLowerInvariant(),
                                       (DNSResourceRecordTypes) BinaryPrimitives.ReadUInt16BigEndian(fixedly),
                                       (DNSQueryClasses)        BinaryPrimitives.ReadUInt16BigEndian(fixedly.AsSpan(2)),
                                       BinaryPrimitives.ReadUInt32BigEndian(fixedly.AsSpan(4)),
                                       rdata));

            }

            Assert.That(changes, Is.Not.Empty, "§6.3.1: at least one change notification");

            return changes;

        }

        private static async Task<List<Change>> ReceivePush(Stream Stream)
            => ReadPush(await Receive(Stream));

        /// <summary>
        /// The changes of the PUSH messages up to and including the one that holds
        /// a change the predicate is true for.
        /// </summary>
        private static async Task<List<Change>> ReceiveUntil(Stream Stream, Func<Change, Boolean> Last)
        {

            var changes = new List<Change>();

            while (!changes.Any(Last))
                changes.AddRange(await ReceivePush(Stream));

            return changes;

        }

        private static Byte[] Address(String IPv4) => IPv4Address.Parse(IPv4).GetBytes();

        /// <summary>
        /// The zone, and how many subscriptions it has right now.
        /// </summary>
        private sealed class CountingZone(InMemoryDNSZone Zone, Boolean FailToSubscribe = false) : IDNSZoneStore, IDNSZoneChangeNotifier
        {

            private Int32 active;

            public Int32 Active => Volatile.Read(ref active);

            public Int64 Revision => Zone.Revision;

            public Task<DNSZoneLookupResult> Lookup(DNSQuestion Question, Boolean DNSSECOK = false, CancellationToken CancellationToken = default)
                => Zone.Lookup(Question, DNSSECOK, CancellationToken);

            public DNSZoneSubscription Subscribe(Action<DNSZoneChangeSet> OnChange, Func<IDNSResourceRecord, Boolean>? Filter = null)
            {

                if (FailToSubscribe)
                    throw new InvalidOperationException("No subscriptions today.");

                var inner = Zone.Subscribe(OnChange, Filter);

                Interlocked.Increment(ref active);

                return new DNSZoneSubscription(inner.Revision, inner.Records, _ => {
                           inner.Dispose();
                           Interlocked.Decrement(ref active);
                       });

            }

        }

        /// <summary>
        /// A zone that answers but cannot say what changes in it.
        /// </summary>
        private sealed class SilentZone(InMemoryDNSZone Zone) : IDNSZoneStore
        {
            public Task<DNSZoneLookupResult> Lookup(DNSQuestion Question, Boolean DNSSECOK = false, CancellationToken CancellationToken = default)
                => Zone.Lookup(Question, DNSSECOK, CancellationToken);
        }

        private static async Task Eventually(Func<Boolean> Condition, String Because)
        {

            var until = DateTime.UtcNow + TimeSpan.FromSeconds(10);

            while (!Condition())
            {

                if (DateTime.UtcNow > until)
                    Assert.Fail(Because);

                await Task.Delay(20);

            }

        }

        #endregion


        #region Subscribing

        [Test]
        public async Task ASubscription_IsAnsweredNOERROR_AndFollowedByTheRecordsThereAre()
        {

            var server = await StartServer(NewZone());

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                await Subscribed(stream, 0x0101, Api, DNSResourceRecordTypes.A);

                var changes = await ReceivePush(stream);

                Assert.That(changes,           Has.Count.EqualTo(1));
                Assert.That(changes[0].Name,   Is.EqualTo("api.example.test"));
                Assert.That(changes[0].Type,   Is.EqualTo(DNSResourceRecordTypes.A));
                Assert.That(changes[0].Class,  Is.EqualTo(DNSQueryClasses.IN));
                Assert.That(changes[0].TTL,    Is.EqualTo(300));
                Assert.That(changes[0].RData,  Is.EqualTo(Address("127.0.0.42")));

                // The SUBSCRIBE established the session: the client may now send
                // unidirectional messages, and queries still go.
                await Send(stream, DSOMessage.Unidirectional(new DSOUnsubscribeTLV(0x0101)).ToByteArray());
                await ExpectAnswer(stream, 0x0102);

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task ANameWithoutRecords_IsNoError_AndItsFirstRecordIsItsFirstPush()
        {

            var zone   = NewZone();
            var server = await StartServer(zone);

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                // §6.2.1: "The server MUST NOT return NXDOMAIN in this case."
                await Subscribed(stream, 0x0201, Fresh, DNSResourceRecordTypes.A);

                zone.Add(AnA(Fresh, "192.0.2.7"));

                var changes = await ReceivePush(stream);

                Assert.That(changes.Select(change => change.ToString()),
                            Is.EqualTo(new[] { $"fresh.example.test A IN 300 {Convert.ToHexString(Address("192.0.2.7"))}" }),
                            "no empty snapshot before it");

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task Changes_ArePushed_AdditionsRemovalsAndNewTTLs()
        {

            var zone   = NewZone();
            var server = await StartServer(zone);

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                await Subscribed(stream, 0x0301, Api, DNSResourceRecordTypes.A);
                await ReceivePush(stream);

                zone.Add(AnA(Api, "127.0.0.43"));

                var added = await ReceivePush(stream);
                Assert.That(added.Single().RData,      Is.EqualTo(Address("127.0.0.43")));
                Assert.That(added.Single().IsRemoval,  Is.False);

                zone.Set(AnA(Api, "127.0.0.43", TTLSeconds: 600));

                var replaced = await ReceivePush(stream);

                Assert.That(replaced.Select(change => change.ToString()),
                            Is.EquivalentTo(new[] {
                                $"api.example.test A IN {Removal} {Convert.ToHexString(Address("127.0.0.42"))}",
                                $"api.example.test A IN 600 {Convert.ToHexString(Address("127.0.0.43"))}"
                            }),
                            "one change, one PUSH: the removed record, and the kept one with its new TTL");

                zone.Remove(Api);

                var removed = await ReceivePush(stream);
                Assert.That(removed.Single().IsRemoval,  Is.True);
                Assert.That(removed.Single().RData,      Is.EqualTo(Address("127.0.0.43")));

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task AllTypes_GetEveryRecord_AndARecordTwoSubscriptionsMatchIsPushedOnce()
        {

            var zone   = NewZone();
            var server = await StartServer(zone);

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                await Subscribed(stream, 0x0401, Fresh, DNSResourceRecordTypes.A);
                await Subscribed(stream, 0x0402, Fresh, DNSResourceRecordTypes.Any, DNSQueryClasses.ANY);

                zone.Add(AnA (Fresh, "192.0.2.8"));
                zone.Add(ATXT(Fresh, "the end"));

                var changes = await ReceiveUntil(stream, change => change.Type == DNSResourceRecordTypes.TXT);

                Assert.That(changes.Count(change => change.Type == DNSResourceRecordTypes.A),  Is.EqualTo(1), "§6.3.1: only one PUSH for a change that two subscriptions match");
                Assert.That(changes,                                                            Has.Count.EqualTo(2));

                // And so is its removal.
                zone.Remove(Fresh);

                var removals = await ReceiveUntil(stream, change => change.IsRemoval && change.Type == DNSResourceRecordTypes.TXT);

                Assert.That(removals.Count(change => change.Type == DNSResourceRecordTypes.A),  Is.EqualTo(1), "§6.3.1: one removal for a record that two subscriptions match");
                Assert.That(removals,                                                            Has.All.Matches<Change>(change => change is { IsRemoval: true }));
                Assert.That(removals,                                                            Has.Count.EqualTo(2));

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task ACNAME_BelongsToASubscriptionOfASingleType_AndANameMatchesLiterally()
        {

            var zone   = NewZone();
            var server = await StartServer(zone);

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                // Upper case, as the client wrote it: the server matches without case.
                await Subscribed(stream, 0x0501, DNSServiceName.Parse("ALIAS.Example.TEST."), DNSResourceRecordTypes.AAAA);

                zone.Add(AnA(DNSServiceName.Parse("*.example.test."), "192.0.2.9"));
                // Mixed case in the zone, too: neither side is matched as written.
                zone.Add(new CNAME(DomainName.Parse("Alias.example.Test."), DNSQueryClasses.IN, TimeSpan.FromSeconds(60), DomainName.Parse("api.example.test.")));

                var changes = await ReceivePush(stream);

                Assert.That(changes.Single().Type,  Is.EqualTo(DNSResourceRecordTypes.CNAME),
                            "no wildcard record for the name - but the CNAME a query for its AAAA would be answered with");

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task AnUnsubscribe_EndsThePushes_AndTheZoneLetsGoOfIt()
        {

            var zone    = NewZone();
            var counted = new CountingZone(zone);
            var server  = await StartServer(counted);

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                await Subscribed(stream, 0x0601, Fresh, DNSResourceRecordTypes.A);
                await Subscribed(stream, 0x0602, Fresh, DNSResourceRecordTypes.TXT);

                Assert.That(counted.Active, Is.EqualTo(2));

                await Send(stream, DSOMessage.Unidirectional(new DSOUnsubscribeTLV(0x0601)).ToByteArray());

                // §6.4.1: one that is not active is silently ignored.
                await Send(stream, DSOMessage.Unidirectional(new DSOUnsubscribeTLV(0x7777)).ToByteArray());

                await ExpectAnswer(stream, 0x0603);

                Assert.That(counted.Active, Is.EqualTo(1));

                zone.Add(AnA (Fresh, "192.0.2.11"));
                zone.Add(ATXT(Fresh, "the end"));

                var changes = await ReceiveUntil(stream, change => change.Type == DNSResourceRecordTypes.TXT);

                Assert.That(changes.Select(change => change.Type), Is.EqualTo(new[] { DNSResourceRecordTypes.TXT }));

                // The MESSAGE ID is free again, and so are name, type and class.
                await Subscribed(stream, 0x0601, Fresh, DNSResourceRecordTypes.A);
                Assert.That((await ReceivePush(stream)).Single().Type, Is.EqualTo(DNSResourceRecordTypes.A));

                // The session ends, and its subscriptions with it (§6.7).
                client.Close();

                await Eventually(() => counted.Active == 0, "the subscriptions of a closed connection stay with the zone");

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task OverTLS_PushIsServed_WithoutTheTCPOption()
        {

            using var certificate = CreateSelfSignedServerCertificate();

            var zone   = NewZone();
            var server = await StartServer(zone, PushOverTCP: false, Certificate: certificate);

            try
            {

                var (client, stream) = await ConnectTLS(server);
                using var _ = client;

                await Subscribed(stream, 0x0701, Api, DNSResourceRecordTypes.A);
                Assert.That((await ReceivePush(stream)).Single().RData, Is.EqualTo(Address("127.0.0.42")));

                zone.Add(AnA(Api, "127.0.0.44"));
                Assert.That((await ReceivePush(stream)).Single().RData, Is.EqualTo(Address("127.0.0.44")));

                // And plain TCP on the same server is refused.
                var (tcpClient, tcpStream) = await Connect(server);
                using var __ = tcpClient;

                await Refused(tcpStream, 0x0702, Api, DNSResponseCodes.Refused, TimeSpan.FromMinutes(5));

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

        #region Unsuccessful subscriptions

        [Test]
        public async Task ANameOutsideTheZone_OrBelowADelegation_IsNOTAUTH()
        {

            var server = await StartServer(NewZone().
                                               Add(new NS(
                                                       DomainName.Parse("child.example.test."),
                                                       DNSQueryClasses.IN,
                                                       TimeSpan.  FromHours(1),
                                                       DomainName.Parse("ns.child.example.test.")
                                                   )));

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                await Refused(stream, 0x0801, DNSServiceName.Parse("www.example.other."),       DNSResponseCodes.NotAuthorized, TimeSpan.FromMinutes(5));

                // The child zone has its own server; this one is not authoritative there.
                await Refused(stream, 0x0803, DNSServiceName.Parse("www.child.example.test."),  DNSResponseCodes.NotAuthorized, TimeSpan.FromMinutes(5));

                // An unsuccessful SUBSCRIBE establishes nothing, and ends nothing.
                await ExpectAnswer(stream, 0x0802);

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task AZoneThatCannotTellItsChanges_IsREFUSED()
        {

            var server = await StartServer(new SilentZone(NewZone()));

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                await Refused(stream, 0x0901, Api, DNSResponseCodes.Refused, TimeSpan.FromMinutes(5));

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task AZoneThatFailsToSubscribe_IsSERVFAIL()
        {

            var server = await StartServer(new CountingZone(NewZone(), FailToSubscribe: true));

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                await Refused(stream, 0x0A01, Api, DNSResponseCodes.ServerFailure, TimeSpan.FromMinutes(1));
                await ExpectAnswer(stream, 0x0A02);

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task AnUnreadableSubscribe_IsFORMERR_AndTheConnectionStays()
        {

            var server = await StartServer(NewZone());

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                // A name, a type, a class - and one octet too many.
                var data = new DSOSubscribeTLV(Api, DNSResourceRecordTypes.A).Data.ToArray();

                await Send(stream, DSOMessage.Request(0x0B01, new DSOTLV(DSOType.Subscribe, [ .. data, 0x00 ])).ToByteArray());

                var response = await ReceiveDSO(stream);

                Assert.That(response.ResponseCode,                                   Is.EqualTo(DNSResponseCodes.FormatError));
                Assert.That(response.TLVs.OfType<DSORetryDelayTLV>().Single().Delay,  Is.EqualTo(TimeSpan.FromMinutes(5)));

                await ExpectAnswer(stream, 0x0B02);

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task WithoutDNSPush_ASubscribeIsDSOTYPENI()
        {

            var server = await StartServer(NewZone(), EnablePush: false);

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                var response = await Subscribe(stream, 0x0C01, Api, DNSResourceRecordTypes.A);

                Assert.That(response.ResponseCode, Is.EqualTo(DNSResponseCodes.DSOTypeNotImplemented));

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

        #region What a compliant client never sends

        private static IEnumerable<TestCaseData> FatalMessages()
        {

            static Byte[] Unidirectional(DSOType Type, Byte[] Data)
            {
                var message = DSOMessage.Request(0x0001, new DSOTLV(Type, Data)).ToByteArray();
                message[0] = message[1] = 0;
                return message;
            }

            yield return new TestCaseData(true,  SubscribeMessage(0x0D02, DNSServiceName.Parse("API.example.test."), DNSResourceRecordTypes.A)).
                             SetName("A second SUBSCRIBE of the same name, type and class (RFC 8765 §6.2.1)");

            yield return new TestCaseData(true,  Unidirectional(DSOType.Subscribe, new DSOSubscribeTLV(Fresh, DNSResourceRecordTypes.A).Data.ToArray())).
                             SetName("A SUBSCRIBE with MESSAGE ID zero (RFC 8490 §5.4.1)");

            yield return new TestCaseData(true,  DSOMessage.Request(0x0D03, new DSOUnsubscribeTLV(0x0D01)).ToByteArray()).
                             SetName("An UNSUBSCRIBE with a MESSAGE ID (RFC 8490 §5.4.1)");

            yield return new TestCaseData(true,  DSOMessage.Request(0x0D03, new DSOReconfirmTLV(AnA(Api, "127.0.0.42"))).ToByteArray()).
                             SetName("A RECONFIRM with a MESSAGE ID (RFC 8490 §5.4.1)");

            yield return new TestCaseData(true,  Unidirectional(DSOType.Push, [ 0x00, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 1, 0x00, 0x00 ])).
                             SetName("A PUSH from the client (RFC 8765 §6.3)");

            yield return new TestCaseData(true,  Unidirectional(DSOType.Unsubscribe, [ 0x0D, 0x01, 0x00 ])).
                             SetName("An UNSUBSCRIBE of three octets (RFC 8765 §6.4.1)");

            yield return new TestCaseData(true,  DSOMessage.Unidirectional(new DSOReconfirmTLV(Api, DNSResourceRecordTypes.Any, DNSQueryClasses.IN, [])).ToByteArray()).
                             SetName("A RECONFIRM of type ANY (RFC 8765 §6.5.1)");

            yield return new TestCaseData(true,  DSOMessage.Request(0x0D01, new DSOKeepaliveTLV(TimeSpan.FromSeconds(1), TimeSpan.FromMinutes(10))).ToByteArray()).
                             SetName("A request with the MESSAGE ID of an active subscription (RFC 8490 §5.4.1)");

            yield return new TestCaseData(false, DSOMessage.Unidirectional(new DSOUnsubscribeTLV(0x0D01)).ToByteArray()).
                             SetName("An UNSUBSCRIBE before a session was established (RFC 8490 §5.1)");

            yield return new TestCaseData(false, DSOMessage.Unidirectional(new DSOReconfirmTLV(AnA(Api, "127.0.0.42"))).ToByteArray()).
                             SetName("A RECONFIRM before a session was established (RFC 8490 §5.1)");

        }

        [TestCaseSource(nameof(FatalMessages))]
        public async Task AMessageNoCompliantClientSends_AbortsTheConnection(Boolean  Subscribed,
                                                                             Byte[]   Message)
        {

            var server = await StartServer(NewZone());

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                if (Subscribed)
                {
                    await DNSPushServer_Tests.Subscribed(stream, 0x0D01, Api, DNSResourceRecordTypes.A);
                    await ReceivePush(stream);
                }

                await Send(stream, Message);

                await ExpectReset(stream, "a message no compliant client sends");

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task AReconfirm_IsTaken_AndAnsweredByNothing()
        {

            var server = await StartServer(NewZone());

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                await Subscribed(stream, 0x0E01, Api, DNSResourceRecordTypes.A);
                await ReceivePush(stream);

                await Send(stream, DSOMessage.Unidirectional(new DSOReconfirmTLV(AnA(Api, "127.0.0.42"))).ToByteArray());

                // The next thing to arrive is the answer to the query after it.
                await ExpectAnswer(stream, 0x0E02);

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

        #region Timers and limits

        [Test]
        public async Task ASubscription_IsNoInactivity()
        {

            var server = await StartServer(NewZone(),
                                           Inactivity:         TimeSpan.FromMilliseconds(200),
                                           MinimumAbortDelay:  TimeSpan.FromMilliseconds(400));

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                await Establish(stream);
                await Subscribed(stream, 0x0F01, Api, DNSResourceRecordTypes.A);
                await ReceivePush(stream);

                // Three times what an idle session is given (§6.3: a subscription is
                // an operation in progress for as long as it is active).
                await Task.Delay(TimeSpan.FromMilliseconds(1_200));

                await ExpectAnswer(stream, 0x0F02);

                // Without it the session is idle again, and goes.
                await Send(stream, DSOMessage.Unidirectional(new DSOUnsubscribeTLV(0x0F01)).ToByteArray());

                await ExpectReset(stream, "an idle session");

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task AClientThatFallsTooFarBehind_IsAborted()
        {

            var zone   = NewZone();
            var server = await StartServer(zone, MaxQueuedChanges: 10);

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                await Subscribed(stream, 0x1001, Fresh, DNSResourceRecordTypes.A);

                zone.Add(Enumerable.Range(1, 11).Select(i => AnA(Fresh, $"192.0.2.{i}")));

                await ExpectReset(stream, "a client eleven changes behind, where ten are allowed,");

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task AnAbortBetweenTwoMessages_StillResets()
        {

            var zone   = NewZone();
            var server = await StartServer(zone, MaxQueuedChanges: 10);

            // After the answer to 0x1102 has gone out, and before the server reads
            // the next message: the client falls too far behind just then, and
            // nothing more of that message would notice the abort.
            server.OnDNSResponseSent += (timestamp, dnsServer, serverType, response, cancellationToken) => {

                if (response.TransactionId == 0x1102)
                    zone.Add(Enumerable.Range(1, 11).Select(i => AnA(Fresh, $"192.0.2.{i}")));

                return Task.CompletedTask;

            };

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                await Subscribed (stream, 0x1101, Fresh, DNSResourceRecordTypes.A);

                // The reset may overtake the answer: a reset connection loses what
                // was not read yet (Windows does so under load). Either way it is a
                // reset, and no graceful close.
                try
                {
                    await ExpectAnswer(stream, 0x1102);
                }
                catch (IOException e) when (IsReset(e))
                {
                    return;
                }

                await ExpectReset(stream, "a session aborted between two messages");

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

        #region PUSH messages

        [Test]
        public void ManyChanges_GoIntoSeveralMessages_OfAtMost16382Octets_WithCompressedOwnerNames()
        {

            var name     = DNSServiceName.Parse("many.example.test.");
            var records  = Enumerable.Range(0, 400).Select(i => (IDNSResourceRecord) ATXT(name, $"{i:D4} {new String('x', 96)}")).ToArray();
            var changes  = records.Select((record, i) => (record, i % 3 == 0)).ToArray();

            var messages = DNSPushSession.PushMessages(changes).ToArray();

            Assert.That(messages, Has.Length.GreaterThan(1));

            var read = messages.SelectMany(ReadPush).ToArray();

            Assert.That(read.Select(change => change.IsRemoval),                Is.EqualTo(changes.Select(change => change.Item2)), "every change, in order");
            Assert.That(read.Select(change => Convert.ToHexString(change.RData)), Is.EqualTo(records.Select(record => Convert.ToHexString(ADNSResourceRecord.RDataOf(record)))));
            Assert.That(read.All(change => change.Name == "many.example.test"),  Is.True);

            // The first owner name of each message is written out - 4 many 7 example
            // 4 test 0: 19 octets -, the others are a pointer to it (§6.3.1).
            foreach (var message in messages)
            {

                var inMessage = ReadPush(message);

                Assert.That(message.Length - 16,
                            Is.EqualTo(19 + 2 * (inMessage.Count - 1) + inMessage.Sum(change => 10 + change.RData.Length)),
                            "every owner name but the first is a two-octet pointer");

            }

        }

        [Test]
        public void ARecordTooLargeForAMessage_IsLeftOut_AndSaidSo()
        {

            var small   = (IDNSResourceRecord) ATXT(Fresh, "small");
            var large   = (IDNSResourceRecord) new UnknownRecord(Fresh, (DNSResourceRecordTypes) 65_280, DNSQueryClasses.IN, TimeSpan.FromSeconds(60), new Byte[20_000]);
            var tooLarge = new List<IDNSResourceRecord>();

            var messages = DNSPushSession.PushMessages([ (small, false), (large, false), (small, true) ], tooLarge.Add).ToArray();

            Assert.That(tooLarge,                                                       Is.EqualTo(new[] { large }));
            Assert.That(messages.SelectMany(ReadPush).Select(change => change.IsRemoval), Is.EqualTo(new[] { false, true }));

        }

        #endregion

        #region Concurrent changes

        [Test]
        public async Task WhatThePushesSay_IsWhatTheZoneHolds_WhileFourWritersChangeIt()
        {

            var zone   = NewZone();
            var server = await StartServer(zone);
            var live   = DNSServiceName.Parse("live.example.test.");
            var end    = DNSServiceName.Parse("end.example.test.");

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                zone.Add(AnA(live, "10.0.0.1"));

                var seen = new Dictionary<String, UInt32>();

                void See(Change change)
                {

                    if (change.Name != "live.example.test")
                        return;

                    var key = Convert.ToHexString(change.RData);

                    if (change.IsRemoval)
                        Assert.That(seen.Remove(key), Is.True, $"a removal of {change} that was never added");
                    else
                        seen[key] = change.TTL;

                }

                // The snapshot first: it follows the response before anything else.
                await Subscribed(stream, 0x1101, live, DNSResourceRecordTypes.Any, DNSQueryClasses.ANY);
                (await ReceivePush(stream)).ForEach(See);

                await Subscribed(stream, 0x1102, end,  DNSResourceRecordTypes.TXT);

                var writers = Enumerable.Range(0, 4).Select(writer => Task.Run(() => {

                                  var random = new Random(writer);

                                  for (var i = 0; i < 300; i++)
                                  {

                                      var address = AnA(live, $"10.0.0.{random.Next(16)}", TTLSeconds: 60);

                                      switch (random.Next(3))
                                      {
                                          case 0:  zone.Add(address);                                 break;
                                          case 1:  zone.Set(address);                                 break;
                                          default: zone.Remove(live, DNSResourceRecordTypes.A);       break;
                                      }

                                  }

                              })).ToArray();

                await Task.WhenAll(writers);

                zone.Add(ATXT(end, "the end"));

                (await ReceiveUntil(stream, change => change.Name == "end.example.test")).ForEach(See);

                using var now = zone.Subscribe(_ => { }, record => record.DomainName.FullName.TrimEnd('.') == "live.example.test");

                Assert.That(seen.OrderBy(pair => pair.Key).Select(pair => $"{pair.Key} {pair.Value}"),
                            Is.EqualTo(now.Records.Select(record => $"{Convert.ToHexString(ADNSResourceRecord.RDataOf(record))} {(UInt32) record.TimeToLive.TotalSeconds}").Order()));

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

    }

}
