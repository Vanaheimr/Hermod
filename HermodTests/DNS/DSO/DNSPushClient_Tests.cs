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
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Channels;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;

using static org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DSO.DNSServerDSOSession_Tests;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DSO
{

    /// <summary>
    /// The DNS Push Notifications client (RFC 8765): subscriptions over TCP, TLS
    /// and the DNS channel of an SSH connection, the changes they are told of,
    /// what the client does when the server refuses or the session ends, and
    /// the PUSH messages that are a fatal error.
    /// </summary>
    /// <remarks>
    /// Most tests talk to Hermod's own DNS server, the one of
    /// <see cref="DNSPushServer_Tests"/>. Those about what a compliant server
    /// never sends, and about a session that ends at a chosen moment, talk to a
    /// script on a raw socket.
    /// </remarks>
    [TestFixture]
    public class DNSPushClient_Tests
    {

        #region Helpers

        private static readonly TimeSpan        Wait  = TimeSpan.FromSeconds(10);

        private static readonly DNSServiceName  Api   = DNSServiceName.Parse("api.example.test.");
        private static readonly DNSServiceName  Fresh = DNSServiceName.Parse("fresh.example.test.");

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

        private static TXT ATXT(DNSServiceName Name, String Text, Int32 TTLSeconds = 60)

            => new (Name,
                    DNSQueryClasses.IN,
                    TimeSpan.FromSeconds(TTLSeconds),
                    Text);

        private static async Task<DNSServer> StartServer(IDNSZoneStore      Zone,
                                                         Boolean            PushOverTCP   = true,
                                                         Boolean            EnablePush    = true,
                                                         X509Certificate2?  Certificate   = null,
                                                         TimeSpan?          Inactivity    = null,
                                                         TimeSpan?          AbortDelay    = null)
        {

            var server = new DNSServer(
                             new AuthoritativeDNSRequestHandler(Zone),
                             new DNSServerOptions {
                                 EnableUDPUnicast      = false,
                                 EnableUDPMulticast    = false,
                                 TCPUnicastSocket      = new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                                 EnableTLSUnicast      = Certificate is not null,
                                 TLSUnicastSocket      = new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                                 TLSServerCertificate  = Certificate,
                                 EnableDNSPush         = EnablePush,
                                 DNSPushOverTCP        = PushOverTCP,
                                 DSOInactivityTimeout  = Inactivity ?? TimeSpan.FromSeconds(15),
                                 DSOMinimumAbortDelay  = AbortDelay ?? TimeSpan.FromSeconds(5)
                             }
                         );

            await server.Start();

            return server;

        }

        private static DNSTCPClient TCPClient(DNSServer Server)

            => new (IPv4Address.Localhost,
                    Port:          Server.ActiveTCPUnicastSocket!.Value.Port,
                    QueryTimeout:  Wait);

        private static DNSTCPClient TCPClient(ScriptedServer Server)

            => new (IPv4Address.Localhost,
                    Port:          Server.Port,
                    QueryTimeout:  Wait);

        /// <summary>
        /// A record as a test compares it: owner, type, TTL and RDATA.
        /// </summary>
        private static String Text(IDNSResourceRecord Record)

            => $"{Record.DomainName.FullName.TrimEnd('.').ToLowerInvariant()} {Record.Type} {(Int32) Record.TimeToLive.TotalSeconds} {Convert.ToHexString(ADNSResourceRecord.RDataOf(Record))}";

        private static String Text(A Record)
            => Text((IDNSResourceRecord) Record);

        private static String Text(TXT Record)
            => Text((IDNSResourceRecord) Record);

        /// <summary>
        /// What the handlers of a subscription were told, in order.
        /// </summary>
        private sealed class Told
        {

            private readonly Channel<DNSPushChanges> changes = Channel.CreateUnbounded<DNSPushChanges>();

            public Task Handler(DNSPushSubscription Subscription, DNSPushChanges Changes)
            {
                changes.Writer.TryWrite(Changes);
                return Task.CompletedTask;
            }

            public async Task<(String[] Added, String[] Removed)> Next(TimeSpan? Within = null)
            {

                var next = await changes.Reader.ReadAsync().AsTask().WaitAsync(Within ?? Wait);

                return ([.. next.Added.  Select(Text)],
                        [.. next.Removed.Select(Text)]);

            }

            public async Task Nothing(TimeSpan For, String Because)
            {

                await Task.Delay(For);

                if (changes.Reader.TryRead(out var unexpected))
                    Assert.Fail($"{Because}, but was told: +[{String.Join(", ", unexpected.Added.Select(Text))}] -[{String.Join(", ", unexpected.Removed.Select(Text))}]");

            }

        }

        private static Task Eventually(Func<Boolean> Condition, String Because)
            => DNSPushWatcher_Tests.Eventually(Condition, Because);

        /// <summary>
        /// The zone, and how many subscriptions it has right now.
        /// </summary>
        private sealed class CountingZone(InMemoryDNSZone Zone) : IDNSZoneStore, IDNSZoneChangeNotifier
        {

            private Int32 active;

            public Int32 Active => Volatile.Read(ref active);

            public Int64 Revision => Zone.Revision;

            public Task<DNSZoneLookupResult> Lookup(DNSQuestion Question, Boolean DNSSECOK = false, CancellationToken CancellationToken = default)
                => Zone.Lookup(Question, DNSSECOK, CancellationToken);

            public DNSZoneSubscription Subscribe(Action<DNSZoneChangeSet> OnChange, Func<IDNSResourceRecord, Boolean>? Filter = null)
            {

                var inner = Zone.Subscribe(OnChange, Filter);

                Interlocked.Increment(ref active);

                return new DNSZoneSubscription(inner.Revision, inner.Records, _ => {
                           inner.Dispose();
                           Interlocked.Decrement(ref active);
                       });

            }

        }

        /// <summary>
        /// The zone, whose first lookup waits until it is let go: a SUBSCRIBE the
        /// server has and has not answered.
        /// </summary>
        internal sealed class HoldingZone(InMemoryDNSZone Zone) : IDNSZoneStore, IDNSZoneChangeNotifier
        {

            private readonly TaskCompletionSource asked  = new (TaskCreationOptions.RunContinuationsAsynchronously);
            private readonly TaskCompletionSource held   = new (TaskCreationOptions.RunContinuationsAsynchronously);
            private          Int32                lookups;

            public Task   Asked    => asked.Task;

            public Int64  Revision => Zone.Revision;

            public void LetGo()
                => held.TrySetResult();

            public async Task<DNSZoneLookupResult> Lookup(DNSQuestion Question, Boolean DNSSECOK = false, CancellationToken CancellationToken = default)
            {

                if (Interlocked.Increment(ref lookups) == 1)
                {
                    asked.TrySetResult();
                    await held.Task.WaitAsync(CancellationToken);
                }

                return await Zone.Lookup(Question, DNSSECOK, CancellationToken);

            }

            public DNSZoneSubscription Subscribe(Action<DNSZoneChangeSet> OnChange, Func<IDNSResourceRecord, Boolean>? Filter = null)
                => Zone.Subscribe(OnChange, Filter);

        }

        #endregion

        #region Scripted server

        /// <summary>
        /// A DNS server that is whatever the test makes of the connections it accepts.
        /// </summary>
        private sealed class ScriptedServer : IDisposable
        {

            private readonly TcpListener listener = new (System.Net.IPAddress.Loopback, 0);

            public IPPort Port { get; }

            public ScriptedServer()
            {
                listener.Start();
                Port = IPPort.Parse(((IPEndPoint) listener.LocalEndpoint).Port);
            }

            public async Task<Peer> AcceptAsync()
                => new (await listener.AcceptTcpClientAsync().WaitAsync(Wait));

            public void Dispose()
                => listener.Stop();

        }

        /// <summary>
        /// The server's end of one connection.
        /// </summary>
        private sealed class Peer(TcpClient Client) : IDisposable
        {

            private readonly NetworkStream stream = Client.GetStream();

            public async Task SendAsync(Byte[] Message)
            {

                var framed = new Byte[Message.Length + 2];

                BinaryPrimitives.WriteUInt16BigEndian(framed, (UInt16) Message.Length);
                Message.CopyTo(framed, 2);

                await stream.WriteAsync(framed);
                await stream.FlushAsync();

            }

            public Task SendAsync(DSOMessage Message)
                => SendAsync(Message.ToByteArray());

            public async Task<DSOMessage> ReceiveDSOAsync(TimeSpan? Within = null)
            {

                using var timeout = new CancellationTokenSource(Within ?? Wait);

                var length = new Byte[2];
                await stream.ReadExactlyAsync(length, timeout.Token);

                var message = new Byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
                await stream.ReadExactlyAsync(message, timeout.Token);

                Assert.That(DSOMessage.TryParse(message, out var parsed, out var failure), Is.True, failure?.ToString());

                return parsed!;

            }

            /// <summary>
            /// How the client left: "FIN" for a graceful close, "RST" for a
            /// forcible abort, or "more" when it sent something instead.
            /// </summary>
            public async Task<String> EndAsync()
            {

                using var timeout = new CancellationTokenSource(Wait);

                try
                {
                    return await stream.ReadAsync(new Byte[1], timeout.Token) == 0
                               ? "FIN"
                               : "more";
                }
                catch (IOException e) when (IsReset(e))
                {
                    return "RST";
                }

            }

            public void Dispose()
                => Client.Dispose();

        }

        /// <summary>
        /// Take the Keepalive that establishes the session, and grant it.
        /// </summary>
        private static async Task<Peer> Established(ScriptedServer Server)
        {

            var peer       = await Server.AcceptAsync();
            var keepalive  = await peer.ReceiveDSOAsync();

            Assert.That(keepalive.PrimaryTLV, Is.TypeOf<DSOKeepaliveTLV>(), "the push client establishes the session first (RFC 8490 §5.1)");

            await peer.SendAsync(DSOMessage.Response(keepalive.MessageId,
                                                     DNSResponseCodes.NoError,
                                                     new DSOKeepaliveTLV(TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(5))));

            return peer;

        }

        /// <summary>
        /// Take the next SUBSCRIBE, check it, and answer it.
        /// </summary>
        private static async Task<DSOMessage> AnswerSubscribe(Peer                    Peer,
                                                              DNSServiceName          Name,
                                                              DNSResourceRecordTypes  Type,
                                                              DNSResponseCodes        ResponseCode   = DNSResponseCodes.NoError,
                                                              params DSOTLV[]         TLVs)
        {

            var subscribe = await Peer.ReceiveDSOAsync();

            Assert.That(subscribe.Kind,        Is.EqualTo(DSOMessageKind.Request));
            Assert.That(subscribe.PrimaryTLV,  Is.TypeOf<DSOSubscribeTLV>());

            var tlv = (DSOSubscribeTLV) subscribe.PrimaryTLV!;

            Assert.That(tlv.Name.FullName.TrimEnd('.'),  Is.EqualTo(Name.FullName.TrimEnd('.')).IgnoreCase);
            Assert.That(tlv.RRType,                      Is.EqualTo(Type));

            await Peer.SendAsync(DSOMessage.Response(subscribe.MessageId, ResponseCode, TLVs));

            return subscribe;

        }

        /// <summary>
        /// The PUSH that carries the given changes, as the server writes it.
        /// </summary>
        private static Byte[] Push(params (IDNSResourceRecord Record, Boolean Removed)[] Changes)
            => DNSPushSession.PushMessages(Changes).Single();

        /// <summary>
        /// One change notification as raw octets: an uncompressed owner name,
        /// then type, class, TTL, RDLEN and RDATA (RFC 8765 §6.3.1).
        /// </summary>
        private static Byte[] RawChange(String Name, UInt16 Type, UInt16 Class, UInt32 TTL, Byte[] RData, Int32? RDLength = null)
        {

            var wire = new MemoryStream();

            foreach (var label in Name.TrimEnd('.').Split('.'))
            {
                wire.WriteByte((Byte) label.Length);
                wire.Write(Encoding.ASCII.GetBytes(label));
            }

            wire.WriteByte(0);

            var fields = new Byte[10];

            BinaryPrimitives.WriteUInt16BigEndian(fields,             Type);
            BinaryPrimitives.WriteUInt16BigEndian(fields.AsSpan(2),   Class);
            BinaryPrimitives.WriteUInt32BigEndian(fields.AsSpan(4),   TTL);
            BinaryPrimitives.WriteUInt16BigEndian(fields.AsSpan(8),   (UInt16) (RDLength ?? RData.Length));

            wire.Write(fields);
            wire.Write(RData);

            return wire.ToArray();

        }

        /// <summary>
        /// A DSO message with one TLV, as raw octets: what a compliant server
        /// would not necessarily send.
        /// </summary>
        private static Byte[] RawDSO(UInt16 MessageId, UInt16 TLVType, params Byte[][] Data)
        {

            var data    = Data.SelectMany(part => part).ToArray();
            var message = new Byte[DSOMessage.HeaderLength + DSOTLV.HeaderLength + data.Length];

            BinaryPrimitives.WriteUInt16BigEndian(message, MessageId);
            message[2] = 6 << 3; // QR clear, OPCODE DSO

            BinaryPrimitives.WriteUInt16BigEndian(message.AsSpan(12), TLVType);
            BinaryPrimitives.WriteUInt16BigEndian(message.AsSpan(14), (UInt16) data.Length);
            data.CopyTo(message, 16);

            return message;

        }

        private static readonly Byte[] Address42 = [ 127, 0, 0, 42 ];

        /// <summary>
        /// A PUSH of the given length: an A record of api.example.test., then a
        /// TXT record of the same name whose RDATA fills the message up.
        /// </summary>
        private static Byte[] LongPush(Int32 Length)
        {

            var add      = RawChange("api.example.test", 1, 1, 300, Address42);
            var fixedLen = DSOMessage.HeaderLength + DSOTLV.HeaderLength + add.Length + RawChange("api.example.test", 16, 1, 300, []).Length;
            var rdata    = new Byte[Length - fixedLen];

            // TXT strings of at most 255 octets, each behind its length octet.
            for (var i = 0; i < rdata.Length; i += 256)
                rdata[i] = (Byte) Math.Min(255, rdata.Length - i - 1);

            var push = RawDSO(0, (UInt16) DSOType.Push, add, RawChange("api.example.test", 16, 1, 300, rdata));

            Assert.That(push, Has.Length.EqualTo(Length));

            return push;

        }

        #endregion


        #region Subscribing

        [Test]
        public async Task ASubscription_IsToldOfTheRecordsThereAre_AndOfEveryChange()
        {

            var zone   = NewZone();
            var server = await StartServer(zone);

            try
            {

                await using var client = TCPClient(server);
                await using var push   = new DNSPushClient(client);

                var told          = new Told();
                var subscription  = await push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

                Assert.That(subscription.State,         Is.EqualTo(DNSPushSubscriptionStates.Subscribed));
                Assert.That(subscription.ResponseCode,  Is.EqualTo(DNSResponseCodes.NoError));
                Assert.That(subscription.RetryAt,       Is.Null);
                Assert.That(client.DSOSessionState,     Is.EqualTo(DSOSessionStates.Established), "a session for the SUBSCRIBE (§6.2)");

                var snapshot = await told.Next();
                Assert.That(snapshot.Added,    Is.EqualTo(new[] { Text(AnA(Api, "127.0.0.42")) }), "the records there are come right after NOERROR (§6.2.2)");
                Assert.That(snapshot.Removed,  Is.Empty);

                zone.Add(AnA(Api, "127.0.0.43"));

                var added = await told.Next();
                Assert.That(added.Added,  Is.EqualTo(new[] { Text(AnA(Api, "127.0.0.43")) }));

                zone.Set(AnA(Api, "127.0.0.43", TTLSeconds: 600));

                var replaced = await told.Next();
                Assert.That(replaced.Added,    Is.EqualTo(new[] { Text(AnA(Api, "127.0.0.43", 600)) }), "a new TTL counts as added");
                Assert.That(replaced.Removed,  Is.EqualTo(new[] { Text(AnA(Api, "127.0.0.42")) }),      "one PUSH, one change set");

                zone.Remove(Api);

                var removed = await told.Next();
                Assert.That(removed.Removed,  Is.EqualTo(new[] { Text(AnA(Api, "127.0.0.43", 600)) }));

                Assert.That(subscription.Records,  Is.Empty);

                // A record of another type or name is no change of this subscription.
                zone.Add(ATXT(Api, "not an A"), AnA(Fresh, "127.0.0.50"));
                await told.Nothing(TimeSpan.FromMilliseconds(300), "neither a TXT record nor another name belongs to the subscription");

                // And the DNS client goes on answering queries on the very connection.
                var answer = await client.Query(DomainName.Parse("fresh.example.test."), [ DNSResourceRecordTypes.A ]);
                Assert.That(answer.Answers.OfType<A>().Select(a => a.IPv4Address.ToString()), Is.EqualTo(new[] { "127.0.0.50" }));

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task ANameWithoutRecords_IsSubscribed_AndItsFirstRecordIsItsFirstChange()
        {

            var zone   = NewZone();
            var server = await StartServer(zone);

            try
            {

                await using var client = TCPClient(server);
                await using var push   = new DNSPushClient(client);

                var told          = new Told();
                var subscription  = await push.SubscribeAsync(Fresh, DNSResourceRecordTypes.Any, OnChanges: told.Handler);

                Assert.That(subscription.State,    Is.EqualTo(DNSPushSubscriptionStates.Subscribed));
                Assert.That(subscription.Records,  Is.Empty);

                await told.Nothing(TimeSpan.FromMilliseconds(200), "no PUSH for a name without records (§6.2.2)");

                zone.Add(ATXT(Fresh, "hello"));

                Assert.That((await told.Next()).Added,                  Is.EqualTo(new[] { Text(ATXT(Fresh, "hello")) }));
                Assert.That(subscription.Records.Select(Text),          Is.EqualTo(new[] { Text(ATXT(Fresh, "hello")) }));

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task DisposingASubscription_Unsubscribes_AndAnotherOneMayFollow()
        {

            var inner  = NewZone();
            var zone   = new CountingZone(inner);
            var server = await StartServer(zone);

            try
            {

                await using var client = TCPClient(server);
                await using var push   = new DNSPushClient(client);

                var told          = new Told();
                var subscription  = await push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

                await told.Next();
                Assert.That(zone.Active, Is.EqualTo(1));

                Assert.That(async () => await push.SubscribeAsync(DNSServiceName.Parse("API.example.test."), DNSResourceRecordTypes.A),
                            Throws.InvalidOperationException,
                            "§6.2: the same name, type and class twice on one session; names compare case-insensitively");

                await subscription.DisposeAsync();

                Assert.That(subscription.State,   Is.EqualTo(DNSPushSubscriptionStates.Ended));
                Assert.That(push.Subscriptions,   Is.Empty);

                await Eventually(() => zone.Active == 0, "the UNSUBSCRIBE reached the server, which let go of the zone (§6.4)");

                inner.Add(AnA(Api, "127.0.0.43"));
                await told.Nothing(TimeSpan.FromMilliseconds(300), "no change after the subscription ended");

                var again = await push.SubscribeAsync(Api, DNSResourceRecordTypes.A);
                Assert.That(again.State, Is.EqualTo(DNSPushSubscriptionStates.Subscribed));

                await Eventually(() => again.Records.Count == 2, "the new subscription is told of both records");

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task OneDNSClient_HasOnePushClient_AtATime()
        {

            await using var client = new DNSTCPClient(IPv4Address.Localhost, Port: IPPort.Parse(53), QueryTimeout: Wait);

            var first = new DNSPushClient(client);

            Assert.That(() => new DNSPushClient(client), Throws.InvalidOperationException);

            await first.DisposeAsync();

            await using var second = new DNSPushClient(client);

        }

        [Test]
        public async Task ASubscription_IsActivity_AndKeepsAnIdleSessionOpen()
        {

            var zone   = NewZone();
            // The server gives a client that does not close its idle session
            // 30 s before it aborts it (RFC 8490 §6.4.1): a session that ends
            // within the 10 s of Eventually below was ended by the client.
            var server = await StartServer(zone, Inactivity: TimeSpan.FromSeconds(1), AbortDelay: TimeSpan.FromSeconds(30));

            try
            {

                await using var client = TCPClient(server);
                await using var push   = new DNSPushClient(client);

                var told          = new Told();
                var subscription  = await push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

                await told.Next();

                Assert.That(client.DSOInactivityTimeout, Is.EqualTo(TimeSpan.FromSeconds(1)), "the server decides (RFC 8490 §7.1)");

                // Watched all along, not looked at once: a session closed for
                // inactivity is re-established by the push client within a
                // second, and a single look could land on the new one.
                for (var waited = TimeSpan.Zero; waited < TimeSpan.FromSeconds(3); waited += TimeSpan.FromMilliseconds(100))
                {

                    await Task.Delay(TimeSpan.FromMilliseconds(100));

                    Assert.That(client.DSOSessionState,  Is.EqualTo(DSOSessionStates.Established),        $"a long-lived operation is no inactivity (RFC 8490 §6.3), after {waited}");
                    Assert.That(subscription.State,      Is.EqualTo(DNSPushSubscriptionStates.Subscribed), $"after {waited}");

                }

                zone.Add(AnA(Api, "127.0.0.43"));
                Assert.That((await told.Next()).Added, Is.EqualTo(new[] { Text(AnA(Api, "127.0.0.43")) }));

                await subscription.DisposeAsync();

                // The client closes it, well before the server would: the
                // UNSUBSCRIBE ended the long-lived operation.
                await Eventually(() => client.DSOSessionState == DSOSessionStates.None,
                                 "without the subscription, the session is idle and the client closes it after the inactivity timeout");

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task OverTLS_ASubscriptionIsServed()
        {

            using var certificate = CreateSelfSignedServerCertificate();

            var zone   = NewZone();
            var server = await StartServer(zone, PushOverTCP: false, Certificate: certificate);

            try
            {

                await using var client = new DNSTLSClient(IPv4Address.Localhost,
                                                          TCPPort:                     server.ActiveTLSUnicastSocket!.Value.Port,
                                                          QueryTimeout:                TimeSpan.FromSeconds(30),
                                                          TLSHostname:                 "localhost",
                                                          RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success());

                await using var push   = new DNSPushClient(client);

                var told          = new Told();
                var subscription  = await push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

                Assert.That(subscription.State,     Is.EqualTo(DNSPushSubscriptionStates.Subscribed));
                Assert.That((await told.Next()).Added,  Is.EqualTo(new[] { Text(AnA(Api, "127.0.0.42")) }));

                zone.Add(AnA(Api, "127.0.0.44"));
                Assert.That((await told.Next()).Added,  Is.EqualTo(new[] { Text(AnA(Api, "127.0.0.44")) }));

                Assert.That(await push.ReconfirmAsync(AnA(Api, "127.0.0.44")), Is.True, "a RECONFIRM goes out on the session (§6.5)");

                zone.Remove(Api, DNSResourceRecordTypes.A);
                Assert.That((await told.Next()).Removed, Has.Length.EqualTo(2), "and the session goes on after it");

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public void AReconfirm_NamesOneRecord()
        {

            using var client = new DNSTCPClient(IPv4Address.Localhost, Port: IPPort.Parse(53), QueryTimeout: Wait);
            var push = new DNSPushClient(client);

            try
            {

                Assert.That(() => push.ReconfirmAsync(new A(Api, DNSQueryClasses.ANY, TimeSpan.FromMinutes(1), IPv4Address.Parse("127.0.0.42"))),
                            Throws.ArgumentException);

            }
            finally
            {
                push.DisposeAsync().AsTask().Wait();
            }

        }

        #endregion

        #region Over SSH

        private readonly ISshHostKey  hostKey     = SshHostKey.GenerateEd25519();
        private readonly ISshHostKey  stationKey  = SshHostKey.GenerateEd25519();

        [Test]
        public async Task OverSSH_TheDNSChannelCarriesTheSession_AndThePushes()
        {

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));

            var zone = NewZone();

            var dns  = new DNSServer(
                           new AuthoritativeDNSRequestHandler(zone),
                           new DNSServerOptions {
                               EnableUDPUnicast    = false,
                               EnableUDPMulticast  = false,
                               EnableTCPUnicast    = false,
                               EnableDNSPush       = true
                           }
                       );

            await using var ssh = new SshServer(new SshServerOptions {
                                      HostKeys       = [ hostKey ],
                                      Authenticator  = SshUserAuthenticator.ForAuthorizedKeys(stationKey.PublicKeyBlob),
                                      Subsystems     = (session, name, ct) => ValueTask.FromResult<SshSubsystemHandler?>(
                                                           name == DNSServer.SSHSubsystemName
                                                               ? dns.ServeSSHSubsystemAsync
                                                               : null
                                                       )
                                  });

            await ssh.StartAsync(new IPSocket(IPv4Address.Localhost, IPPort.Auto), cts.Token);

            await using var client = new DNSSSHClient("127.0.0.1",
                                                      new SSHClientOptions {
                                                          Username       = User_Id.Parse("cs001"),
                                                          VerifyHostKey  = blob => blob.AsSpan().SequenceEqual(hostKey.PublicKeyBlob),
                                                          Credentials    = [ stationKey ]
                                                      },
                                                      ssh.LocalEndPoint.Port,
                                                      QueryTimeout: TimeSpan.FromSeconds(30));

            await using var push   = new DNSPushClient(client);

            var told          = new Told();
            var subscription  = await push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler, CancellationToken: cts.Token);

            Assert.That(subscription.State,       Is.EqualTo(DNSPushSubscriptionStates.Subscribed), "an SSH channel is secure: push is served without the TCP option");
            Assert.That(client.DSOSessionState,   Is.EqualTo(DSOSessionStates.Established));
            Assert.That(client.DSOInactivityTimeout, Is.EqualTo(TimeSpan.FromSeconds(15)));

            Assert.That((await told.Next()).Added,  Is.EqualTo(new[] { Text(AnA(Api, "127.0.0.42")) }));

            zone.Add(AnA(Api, "127.0.0.45"));
            Assert.That((await told.Next()).Added,  Is.EqualTo(new[] { Text(AnA(Api, "127.0.0.45")) }));

            // Queries go on, on the same channel.
            var answer = await client.Query(DomainName.Parse("api.example.test."), [ DNSResourceRecordTypes.A ], CancellationToken: cts.Token);
            Assert.That(answer.Answers.OfType<A>().Count(), Is.EqualTo(2));

            await subscription.DisposeAsync();

            zone.Add(AnA(Api, "127.0.0.46"));
            await told.Nothing(TimeSpan.FromMilliseconds(300), "no change after the UNSUBSCRIBE");

        }

        #endregion

        #region Refusals

        [Test]
        public async Task OverPlainTCP_WithoutTheOption_ASubscriptionWaits_ForTheServersRetryDelay()
        {

            var server = await StartServer(NewZone(), PushOverTCP: false);

            try
            {

                await using var client = TCPClient(server);
                await using var push   = new DNSPushClient(client);

                var before        = DateTimeOffset.UtcNow;
                var subscription  = await push.SubscribeAsync(Api, DNSResourceRecordTypes.A);

                Assert.That(subscription.State,         Is.EqualTo(DNSPushSubscriptionStates.Waiting));
                Assert.That(subscription.ResponseCode,  Is.EqualTo(DNSResponseCodes.Refused));
                Assert.That(subscription.RetryAt,       Is.InRange(before + TimeSpan.FromMinutes(5), DateTimeOffset.UtcNow + TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1)),
                                                        "the Retry Delay of the response (§6.2.2)");

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task WithoutDNSPush_ASubscriptionWaits_AnHour()
        {

            var server = await StartServer(NewZone(), EnablePush: false);

            try
            {

                await using var client = TCPClient(server);
                await using var push   = new DNSPushClient(client);

                var before        = DateTimeOffset.UtcNow;
                var subscription  = await push.SubscribeAsync(Api, DNSResourceRecordTypes.A);

                Assert.That(subscription.State,         Is.EqualTo(DNSPushSubscriptionStates.Waiting));
                Assert.That(subscription.ResponseCode,  Is.EqualTo(DNSResponseCodes.DSOTypeNotImplemented));
                Assert.That(subscription.RetryAt,       Is.GreaterThanOrEqualTo(before + push.NotSupportedDelay), "a server that does not do DNS Push is not asked again soon");

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task ARefusal_IsTriedAgain_AfterItsRetryDelay_OnTheSameSession()
        {

            using var server = new ScriptedServer();

            await using var client = TCPClient(server);
            await using var push   = new DNSPushClient(client);

            var told         = new Told();
            var subscribing  = push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            using var peer   = await Established(server);

            await AnswerSubscribe(peer, Api, DNSResourceRecordTypes.A, DNSResponseCodes.ServerFailure, new DSORetryDelayTLV(TimeSpan.FromMilliseconds(500)));

            var subscription = await subscribing.WaitAsync(Wait);

            Assert.That(subscription.State,         Is.EqualTo(DNSPushSubscriptionStates.Waiting));
            Assert.That(subscription.ResponseCode,  Is.EqualTo(DNSResponseCodes.ServerFailure));
            Assert.That(subscription.RetryAt,       Is.Not.Null);

            // The backoff (1 s) is longer than the server's 500 ms: it wins.
            var started = DateTimeOffset.UtcNow;

            await AnswerSubscribe(peer, Api, DNSResourceRecordTypes.A);
            await peer.SendAsync(Push((AnA(Api, "127.0.0.42"), false)));

            Assert.That(DateTimeOffset.UtcNow - started,  Is.GreaterThan(TimeSpan.FromMilliseconds(700)), "not before the backoff");
            Assert.That((await told.Next()).Added,        Is.EqualTo(new[] { Text(AnA(Api, "127.0.0.42")) }));

            // The reader hands the PUSH over as soon as it has read it, and the answer to
            // the SUBSCRIBE goes back to the attempt that waits for it on another thread:
            // the PUSH may well be told before that attempt took the subscription.
            await Eventually(() => subscription.State == DNSPushSubscriptionStates.Subscribed, "subscribed on the second attempt");

        }

        /// <summary>
        /// RFC 8765 §6.2.2: "For all other RCODEs [than NOTAUTH], the time delay applies to all
        /// subsequent requests to this server." A SUBSCRIBE for another name, asked for after an
        /// error, waits for its delay too: the server's Retry Delay, or the hour that DSOTYPENI's
        /// default is. REFUSED does not hold back the others (DNS Push for OCPP, section 5.2):
        /// <see cref="DNSPushOverADelegate_Tests.AName_TheClientMayNotResolve_IsRefused_AndTheOthersAreServed"/>.
        /// </summary>
        [TestCase(DNSResponseCodes.ServerFailure,          1500)]
        [TestCase(DNSResponseCodes.DSOTypeNotImplemented,  0)]
        public async Task ARefusal_HoldsBackTheSubscriptionsToOtherNames(DNSResponseCodes ResponseCode, Int32 RetryDelayMilliseconds)
        {

            using var server = new ScriptedServer();

            await using var client = TCPClient(server);
            await using var push   = new DNSPushClient(client);

            var subscribing  = push.SubscribeAsync(Api, DNSResourceRecordTypes.A);

            using var peer   = await Established(server);

            await AnswerSubscribe(peer, Api, DNSResourceRecordTypes.A, ResponseCode,
                                  RetryDelayMilliseconds > 0 ? [ new DSORetryDelayTLV(TimeSpan.FromMilliseconds(RetryDelayMilliseconds)) ] : []);

            var refused      = DateTimeOffset.UtcNow;

            await subscribing.WaitAsync(Wait);

            var other        = await push.SubscribeAsync(Fresh, DNSResourceRecordTypes.A).WaitAsync(Wait);

            Assert.That(other.State,         Is.EqualTo(DNSPushSubscriptionStates.Waiting), "held back, not sent");
            Assert.That(other.ResponseCode,  Is.EqualTo(ResponseCode),                      "by the refusal");
            Assert.That(other.RetryAt,       Is.GreaterThanOrEqualTo(refused + TimeSpan.FromMilliseconds(RetryDelayMilliseconds > 0 ? RetryDelayMilliseconds - 100 : 59 * 60_000)));

            Assert.That(async () => await peer.ReceiveDSOAsync(TimeSpan.FromMilliseconds(RetryDelayMilliseconds > 0 ? RetryDelayMilliseconds - 300 : 1000)),
                        Throws.InstanceOf<OperationCanceledException>(),
                        "no SUBSCRIBE within the delay");

            if (RetryDelayMilliseconds == 0)
                return;

            // Once it is over, both go out.
            var names = new[] { await peer.ReceiveDSOAsync(), await peer.ReceiveDSOAsync() }.
                            Select(message => ((DSOSubscribeTLV) message.PrimaryTLV!).Name.FullName.TrimEnd('.')).
                            Order().
                            ToArray();

            Assert.That(DateTimeOffset.UtcNow - refused,  Is.GreaterThanOrEqualTo(TimeSpan.FromMilliseconds(RetryDelayMilliseconds - 100)));
            Assert.That(names,                            Is.EqualTo(new[] { Api.FullName.TrimEnd('.'), Fresh.FullName.TrimEnd('.') }));

        }

        /// <summary>
        /// RFC 8490 §6.6.1: after a Retry Delay the client "MUST make note of the reconnect
        /// delay for this server". A subscription asked for inside it never gets to the server,
        /// and says why: it waits, RetryDelayed, until the delay is over - as the subscriptions
        /// of the session that the delay ended do. DNSPushWatcher subscribes again at its end
        /// on the strength of it, also when it woke a millisecond early by its own clock.
        /// </summary>
        [Test]
        public async Task ASubscription_AskedForInsideARetryDelay_WaitsRetryDelayed()
        {

            using var server = new ScriptedServer();

            await using var client = TCPClient(server);
            await using var push   = new DNSPushClient(client);

            var subscribing  = push.SubscribeAsync(Api, DNSResourceRecordTypes.A);

            using var peer   = await Established(server);

            await AnswerSubscribe(peer, Api, DNSResourceRecordTypes.A);

            var first        = await subscribing.WaitAsync(Wait);

            await Eventually(() => first.State == DNSPushSubscriptionStates.Subscribed, "subscribed");

            await peer.SendAsync(DSOMessage.Unidirectional(new DSORetryDelayTLV(TimeSpan.FromSeconds(2)), DNSResponseCodes.ServerFailure));

            var delayed      = DateTimeOffset.UtcNow;

            await Eventually(() => first.RetryDelayed, "the session the Retry Delay ended leaves its subscription RetryDelayed");

            var other        = await push.SubscribeAsync(Fresh, DNSResourceRecordTypes.A).WaitAsync(Wait);

            Assert.That(other.State,         Is.EqualTo(DNSPushSubscriptionStates.Waiting), "kept back, not sent");
            Assert.That(other.RetryDelayed,  Is.True,                                        "by the Retry Delay");
            Assert.That(other.RetryAt,       Is.GreaterThanOrEqualTo(delayed + TimeSpan.FromMilliseconds(1_900)));

        }

        #endregion

        #region The end of a session

        [Test]
        public async Task ALostSession_IsSubscribedAgain_AndTheRecordsAgeMeanwhile()
        {

            using var server = new ScriptedServer();

            await using var client = TCPClient(server);
            await using var push   = new DNSPushClient(client) {
                                         InitialBackoff = TimeSpan.FromMilliseconds(100)
                                     };

            var told          = new Told();
            var subscribing   = push.SubscribeAsync(Api, DNSResourceRecordTypes.Any, OnChanges: told.Handler);

            var zero          = AnA (Api, "127.0.0.40", TTLSeconds: 0);
            var gone          = AnA (Api, "127.0.0.41", TTLSeconds: 2);
            var kept          = ATXT(Api, "stays",      TTLSeconds: 2);

            var first         = await Established(server);

            await AnswerSubscribe(first, Api, DNSResourceRecordTypes.Any);
            await first.SendAsync(Push((zero, false), (gone, false), (kept, false)));

            var subscription  = await subscribing.WaitAsync(Wait);

            Assert.That((await told.Next()).Added,  Is.EquivalentTo(new[] { Text(zero), Text(gone), Text(kept) }), "a TTL of 0 is kept while subscribed (§6.3.1)");

            first.Dispose();

            Assert.That((await told.Next()).Removed, Is.EqualTo(new[] { Text(zero) }), "the end of the session ends a TTL of 0 at once");
            Assert.That(subscription.Records.Select(Text), Is.EquivalentTo(new[] { Text(gone), Text(kept) }));

            // The client subscribes again on a connection of its own.
            using var second = await Established(server);

            await AnswerSubscribe(second, Api, DNSResourceRecordTypes.Any);
            await second.SendAsync(Push((kept, false)));

            await Eventually(() => subscription.State == DNSPushSubscriptionStates.Subscribed, "subscribed again");

            // The record the server confirmed again stays; the other one runs out.
            Assert.That((await told.Next(TimeSpan.FromSeconds(5))).Removed,  Is.EqualTo(new[] { Text(gone) }), "the record nobody confirmed again expires after its TTL");

            await told.Nothing(TimeSpan.FromSeconds(1), "the confirmed record stops aging, and with the same TTL it is no change either");

            Assert.That(subscription.Records.Select(Text), Is.EqualTo(new[] { Text(kept) }));

            // Disposing the client unsubscribes.
            await push.DisposeAsync();

            var unsubscribe = await second.ReceiveDSOAsync();
            Assert.That(unsubscribe.Kind,        Is.EqualTo(DSOMessageKind.Unidirectional));
            Assert.That(unsubscribe.PrimaryTLV,  Is.TypeOf<DSOUnsubscribeTLV>());

        }

        #endregion

        #region A SUBSCRIBE given up on

        [Test]
        public async Task ACancelledSubscribe_ThatTheServerAccepts_IsUnsubscribed()
        {

            using var server = new ScriptedServer();

            await using var client = TCPClient(server);
            await using var push   = new DNSPushClient(client);

            using var cancel  = new CancellationTokenSource();
            var subscribing   = push.SubscribeAsync(Api, DNSResourceRecordTypes.A, CancellationToken: cancel.Token);

            using var peer    = await Established(server);

            var subscribe     = await peer.ReceiveDSOAsync();
            Assert.That(subscribe.PrimaryTLV, Is.TypeOf<DSOSubscribeTLV>());

            cancel.Cancel();

            Assert.That(async () => await subscribing, Throws.InstanceOf<OperationCanceledException>());
            Assert.That(push.Subscriptions, Is.Empty);

            // The server had it already: what it accepts now, nobody wants.
            await peer.SendAsync(DSOMessage.Response(subscribe.MessageId, DNSResponseCodes.NoError));

            var unsubscribe = await peer.ReceiveDSOAsync();

            Assert.That(unsubscribe.PrimaryTLV,                                         Is.TypeOf<DSOUnsubscribeTLV>(), "§6.4");
            Assert.That(((DSOUnsubscribeTLV) unsubscribe.PrimaryTLV!).SubscribeMessageId, Is.EqualTo(subscribe.MessageId));

        }

        /// <summary>
        /// "The client is NOT required to wait for the SUBSCRIBE response before
        /// issuing the UNSUBSCRIBE message" (RFC 8765 §6.4.1): it goes out at once,
        /// so that a SUBSCRIBE for the same name comes after it - and only once,
        /// whatever the server answers to the first.
        /// </summary>
        [Test]
        public async Task ASubscription_EndedBeforeItsAnswer_IsUnsubscribedAtOnce_AndTheNameMayFollow()
        {

            using var server = new ScriptedServer();

            await using var client = TCPClient(server);
            await using var push   = new DNSPushClient(client);

            using var cancel  = new CancellationTokenSource();
            var subscribing   = push.SubscribeAsync(Api, DNSResourceRecordTypes.A, CancellationToken: cancel.Token);

            using var peer    = await Established(server);

            var subscribe     = await peer.ReceiveDSOAsync();
            Assert.That(subscribe.PrimaryTLV, Is.TypeOf<DSOSubscribeTLV>());

            cancel.Cancel();

            // Without a word of the server's in between.
            var unsubscribe   = await peer.ReceiveDSOAsync();

            Assert.That(unsubscribe.PrimaryTLV,                                           Is.TypeOf<DSOUnsubscribeTLV>(), "§6.4.1");
            Assert.That(((DSOUnsubscribeTLV) unsubscribe.PrimaryTLV!).SubscribeMessageId,  Is.EqualTo(subscribe.MessageId));
            Assert.That(async () => await subscribing,                                    Throws.InstanceOf<OperationCanceledException>());

            await peer.SendAsync(DSOMessage.Response(subscribe.MessageId, DNSResponseCodes.NoError));

            var again         = push.SubscribeAsync(Api, DNSResourceRecordTypes.A);
            var second        = await AnswerSubscribe(peer, Api, DNSResourceRecordTypes.A);
            var subscription  = await again.WaitAsync(Wait);

            Assert.That(second.MessageId,    Is.Not.EqualTo(subscribe.MessageId));
            Assert.That(subscription.State,  Is.EqualTo(DNSPushSubscriptionStates.Subscribed), "the answer to the first ended nothing");

            await subscription.DisposeAsync();

            var last          = await peer.ReceiveDSOAsync();

            Assert.That(last.PrimaryTLV,                                                  Is.TypeOf<DSOUnsubscribeTLV>());
            Assert.That(((DSOUnsubscribeTLV) last.PrimaryTLV!).SubscribeMessageId,         Is.EqualTo(second.MessageId), "the first is not unsubscribed twice");

        }

        /// <summary>
        /// A push client let go of while its SUBSCRIBE is on the way, and the next one
        /// on the same connection for the same name: what a node does whose own watcher
        /// makes way for its push proxy. The server had both subscriptions - "a
        /// duplicate SUBSCRIBE message [...] is a fatal error" (RFC 8765 §6.2.1) - and
        /// closed the connection on the second.
        /// </summary>
        [Test]
        public async Task ANextPushClient_AfterOneLetGoOfBeforeItsAnswer_IsSubscribed_OnTheSameSession()
        {

            var zone = new HoldingZone(NewZone());

            var server = await StartServer(zone);

            try
            {
                await using var client = TCPClient(server);

                var first        = new DNSPushClient(client);
                var subscribing  = first.SubscribeAsync(Api, DNSResourceRecordTypes.A);

                await zone.Asked.WaitAsync(Wait);
                await first.DisposeAsync().AsTask().WaitAsync(Wait);

                await using var second  = new DNSPushClient(client);
                var told                = new Told();
                var again               = second.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

                zone.LetGo();

                var subscription        = await again.WaitAsync(Wait);

                Assert.That(subscription.State,         Is.EqualTo(DNSPushSubscriptionStates.Subscribed));
                Assert.That((await told.Next()).Added,  Is.EqualTo(new[] { Text(AnA(Api, "127.0.0.42")) }));

                await subscribing.WaitAsync(Wait);

            }
            finally
            {
                await server.Stop();
            }

        }

        /// <summary>
        /// "A client MUST be prepared to receive (and silently ignore) Push
        /// Notifications for subscriptions it has previously removed" (RFC 8765 §6):
        /// also between a push client let go of and the next one. It was a fatal
        /// error, after which the server was not asked for a DSO session for an hour.
        /// </summary>
        [Test]
        public async Task APushForAnEndedSubscription_BetweenTwoPushClients_IsIgnored()
        {

            using var server = new ScriptedServer();

            await using var client = TCPClient(server);

            Peer? connected = null;

            try
            {

                await using (var first = new DNSPushClient(client))
                {

                    var subscribing = first.SubscribeAsync(Api, DNSResourceRecordTypes.A);

                    connected       = await Established(server);

                    await AnswerSubscribe(connected, Api, DNSResourceRecordTypes.A);
                    await subscribing.WaitAsync(Wait);

                }

                var unsubscribe = await connected.ReceiveDSOAsync();
                Assert.That(unsubscribe.PrimaryTLV, Is.TypeOf<DSOUnsubscribeTLV>());

                // It crossed the UNSUBSCRIBE, and nobody is there to take it. The answer
                // behind it says when it was read.
                await connected.SendAsync(Push((AnA(Api, "127.0.0.42"), false)));
                await connected.SendAsync(DSOMessage.Unidirectional(new DSOKeepaliveTLV(TimeSpan.FromMinutes(4), TimeSpan.FromMinutes(4))));

                await Eventually(() => client.DSO.InactivityTimeout == TimeSpan.FromMinutes(4), "the PUSH was read, and the session lasts");

                await using var second = new DNSPushClient(client);

                var again        = second.SubscribeAsync(Api, DNSResourceRecordTypes.A);

                await AnswerSubscribe(connected, Api, DNSResourceRecordTypes.A);

                Assert.That((await again.WaitAsync(Wait)).State,  Is.EqualTo(DNSPushSubscriptionStates.Subscribed));

            }
            finally
            {
                connected?.Dispose();
            }

        }

        #endregion

        #region What a PUSH says

        [Test]
        public async Task CollectiveRemovals_IgnoredTTLs_AndChangesOfNobody()
        {

            using var server = new ScriptedServer();

            await using var client = TCPClient(server);
            await using var push   = new DNSPushClient(client);

            var told          = new Told();
            var subscribing   = push.SubscribeAsync(Api, DNSResourceRecordTypes.Any, OnChanges: told.Handler);

            using var peer    = await Established(server);

            var a42           = AnA (Api, "127.0.0.42");
            var a43           = AnA (Api, "127.0.0.43");
            var txt           = ATXT(Api, "text");

            await AnswerSubscribe(peer, Api, DNSResourceRecordTypes.Any);
            await peer.SendAsync(Push((a42, false), (a43, false), (txt, false)));

            var subscription  = await subscribing.WaitAsync(Wait);
            Assert.That((await told.Next()).Added, Has.Length.EqualTo(3));

            // A change with a TTL that means nothing is ignored; so is one of a
            // name nobody subscribed to.
            await peer.SendAsync(RawDSO(0, (UInt16) DSOType.Push,
                                        RawChange("api.example.test", 1, 1, 0x80000000, [ 127, 0, 0, 99 ]),
                                        RawChange("other.example.test", 1, 1, 300, [ 127, 0, 0, 98 ]),
                                        RawChange("api.example.test", 1, 1, 0xFFFFFFFF, [ 127, 0, 0, 97 ])));

            await told.Nothing(TimeSpan.FromMilliseconds(300), "a TTL from 0x80000000 on is ignored (§6.3.1), and so is a change of no subscription");
            Assert.That(client.DSOSessionState, Is.EqualTo(DSOSessionStates.Established), "none of it is an error");

            // All A records of the name in IN.
            await peer.SendAsync(RawDSO(0, (UInt16) DSOType.Push, RawChange("API.example.test", 1, 1, 0xFFFFFFFE, [])));

            Assert.That((await told.Next()).Removed, Is.EquivalentTo(new[] { Text(a42), Text(a43) }), "TYPE and CLASS name an RRset (§6.3.1)");

            // All records of the name in IN.
            await peer.SendAsync(Push((a42, false)));
            await told.Next();

            await peer.SendAsync(RawDSO(0, (UInt16) DSOType.Push, RawChange("api.example.test", 255, 1, 0xFFFFFFFE, [])));
            Assert.That((await told.Next()).Removed, Is.EquivalentTo(new[] { Text(a42), Text(txt) }), "TYPE ANY: every type of the class");

            // All records of the name.
            await peer.SendAsync(Push((txt, false)));
            await told.Next();

            await peer.SendAsync(RawDSO(0, (UInt16) DSOType.Push, RawChange("api.example.test", 1, 255, 0xFFFFFFFE, [])));
            Assert.That((await told.Next()).Removed, Is.EqualTo(new[] { Text(txt) }), "CLASS ANY: everything of the name, whatever TYPE says");

            Assert.That(subscription.Records, Is.Empty);

        }

        [Test]
        public async Task ACNAME_BelongsToASubscriptionOfAnyType_ButAnotherTypeOrClassDoesNot()
        {

            using var server = new ScriptedServer();

            await using var client = TCPClient(server);
            await using var push   = new DNSPushClient(client);

            var told          = new Told();
            var subscribing   = push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            using var peer    = await Established(server);

            await AnswerSubscribe(peer, Api, DNSResourceRecordTypes.A);

            var subscription  = await subscribing.WaitAsync(Wait);

            var cname         = new CNAME(DomainName.Parse("api.example.test."), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), DomainName.Parse("target.example.test."));
            var txt           = ATXT(Api, "not an A");
            var chaos         = new A(Api, DNSQueryClasses.CH, TimeSpan.FromMinutes(5), IPv4Address.Parse("127.0.0.7"));

            await peer.SendAsync(Push((txt, false), (chaos, false), (cname, false)));

            Assert.That((await told.Next()).Added,  Is.EqualTo(new[] { Text(cname) }), "a CNAME stands in for every type of its name (§6.3.1); TXT and class CH do not belong");
            Assert.That(subscription.Records.Select(Text), Is.EqualTo(new[] { Text(cname) }));

        }

        private static IEnumerable<TestCaseData> FatalPushes()
        {

            var add = RawChange("api.example.test", 1, 1, 300, Address42);

            yield return new TestCaseData(RawDSO(0, (UInt16) DSOType.Push)).
                             SetName("{m}(an empty PUSH)");

            yield return new TestCaseData(RawDSO(0, (UInt16) DSOType.Push, RawChange("api.example.test", 255, 1, 300, Address42))).
                             SetName("{m}(an added record of type ANY)");

            yield return new TestCaseData(RawDSO(0, (UInt16) DSOType.Push, RawChange("api.example.test", 1, 255, 300, Address42))).
                             SetName("{m}(an added record of class ANY)");

            yield return new TestCaseData(RawDSO(0, (UInt16) DSOType.Push, RawChange("api.example.test", 255, 1, 0xFFFFFFFF, Address42))).
                             SetName("{m}(a removed record of type ANY)");

            yield return new TestCaseData(RawDSO(0, (UInt16) DSOType.Push, RawChange("api.example.test", 1, 1, 0xFFFFFFFE, Address42))).
                             SetName("{m}(a collective removal with RDATA)");

            yield return new TestCaseData(RawDSO(0, (UInt16) DSOType.Push, add, RawChange("api.example.test", 1, 1, 300, Address42, RDLength: 8))).
                             SetName("{m}(a change past the end of its TLV)");

            yield return new TestCaseData(RawDSO(0, (UInt16) DSOType.Push, add[..^3])).
                             SetName("{m}(a change cut short in its fixed fields)");

            yield return new TestCaseData(RawDSO(0, (UInt16) DSOType.Push, RawChange("api.example.test", 1, 1, 300, [ 127, 0, 0 ]))).
                             SetName("{m}(an A record of three octets)");

            yield return new TestCaseData(RawDSO(0, (UInt16) DSOType.Push, RawChange("api.example.test", 1, 1, 300, [ 127, 0, 0, 42, 0, 0, 0, 0 ]))).
                             SetName("{m}(an A record of eight octets)");

            yield return new TestCaseData(RawDSO(0x4242, (UInt16) DSOType.Push, add)).
                             SetName("{m}(a PUSH as a request)");

            yield return new TestCaseData(RawDSO(0, (UInt16) DSOType.Subscribe, add)).
                             SetName("{m}(a unidirectional SUBSCRIBE)");

            // RFC 8765 §6.2, §6.4, §6.5: what only a client sends, as a request
            // from the server. Not DSOTYPENI, which an unknown TLV would get.
            yield return new TestCaseData(RawDSO(0x4243, (UInt16) DSOType.Subscribe, RawChange("api.example.test", 1, 1, 0, [])[..^6])).
                             SetName("{m}(a SUBSCRIBE request)");

            yield return new TestCaseData(RawDSO(0x4244, (UInt16) DSOType.Unsubscribe, [ 0x00, 0x01 ])).
                             SetName("{m}(an UNSUBSCRIBE request)");

            yield return new TestCaseData(RawDSO(0x4245, (UInt16) DSOType.Reconfirm, RawChange("api.example.test", 1, 1, 0, Address42)[..^(4 + 2 + 4)], Address42)).
                             SetName("{m}(a RECONFIRM request)");

            // §6.3.1: a DNS message length larger than 16,382 octets. One add
            // whose RDATA makes the message 16,383 octets long.
            yield return new TestCaseData(LongPush(16_383)).
                             SetName("{m}(a PUSH of 16,383 octets)");

        }

        [TestCaseSource(nameof(FatalPushes))]
        public async Task AMessageNoCompliantServerSends_AbortsTheConnection_AndTheSubscriptionWaits(Byte[] Message)
        {

            using var server = new ScriptedServer();

            await using var client = TCPClient(server);
            await using var push   = new DNSPushClient(client);

            var told          = new Told();
            var subscribing   = push.SubscribeAsync(Api, DNSResourceRecordTypes.A, OnChanges: told.Handler);

            using var peer    = await Established(server);

            await AnswerSubscribe(peer, Api, DNSResourceRecordTypes.A);

            var subscription  = await subscribing.WaitAsync(Wait);

            await peer.SendAsync(Message);

            Assert.That(await peer.EndAsync(), Is.EqualTo("RST"), "a fatal error: the connection is forcibly aborted (RFC 8490 §5.3)");

            await Eventually(() => subscription.State == DNSPushSubscriptionStates.Waiting, "the subscription waits for its next attempt");

            await told.Nothing(TimeSpan.FromMilliseconds(100), "nothing of the bad PUSH was taken");

        }

        #endregion

    }

}
