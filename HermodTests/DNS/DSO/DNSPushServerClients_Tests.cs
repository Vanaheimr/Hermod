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
using System.Net;
using System.Net.Sockets;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

using static org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DSO.DNSServerDSOSession_Tests;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DSO
{

    /// <summary>
    /// What a node needs of a DNS server to serve DNS Push to its clients (DNS Push for
    /// OCPP, sections 5.2 and 5.4): a limit of subscriptions per client - per identity
    /// over all its sessions, per session where the transport knows nobody -, and every
    /// SUBSCRIBE and the end of every subscription told, with who and why.
    /// </summary>
    [TestFixture]
    public class DNSPushServerClients_Tests
    {

        #region Helpers

        private static readonly DNSServiceName Api  = DNSServiceName.Parse("api.example.test.");
        private static readonly DNSServiceName Web  = DNSServiceName.Parse("web.example.test.");
        private static readonly DNSServiceName Ntp  = DNSServiceName.Parse("ntp.example.test.");
        private static readonly DNSServiceName Away = DNSServiceName.Parse("api.elsewhere.test.");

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
                   Add(AnA(Api, "127.0.0.42")).
                   Add(AnA(Web, "127.0.0.43")).
                   Add(AnA(Ntp, "127.0.0.44"));

        private static A AnA(DNSServiceName Name, String Address)

            => new (Name,
                    DNSQueryClasses.IN,
                    TimeSpan.FromSeconds(300),
                    IPv4Address.Parse(Address));

        private static async Task<DNSServer> StartServer(InMemoryDNSZone  Zone,
                                                         Int32?           MaxPerClient)
        {

            var server = new DNSServer(
                             new AuthoritativeDNSRequestHandler(Zone),
                             new DNSServerOptions {
                                 EnableUDPUnicast                  = false,
                                 EnableUDPMulticast                = false,
                                 TCPUnicastSocket                  = new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                                 DNSPushOverTCP                    = true,
                                 DNSPushMaxSubscriptionsPerClient  = MaxPerClient
                             }
                         );

            await server.Start();

            return server;

        }

        /// <summary>
        /// A stream the server serves as a channel of a transport that knows its client:
        /// a login, as over SSH.
        /// </summary>
        private sealed class KnownClient(TcpClient  Client,
                                         TcpClient  Accepted,
                                         Task       Served) : IAsyncDisposable
        {

            public Stream  Stream
                => Client.GetStream();

            public Task    Served  { get; } = Served;

            public async ValueTask DisposeAsync()
            {

                Client.Close();

                try   { await Served.WaitAsync(TimeSpan.FromSeconds(10)); }
                catch { }

                Accepted.Close();

            }

        }

        private static async Task<KnownClient> ConnectAs(DNSServer  Server,
                                                         String     Identity)
        {

            using var listener = new TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();

            var client     = new TcpClient();
            var connecting = client.ConnectAsync(System.Net.IPAddress.Loopback, ((IPEndPoint) listener.LocalEndpoint).Port);
            var accepted   = await listener.AcceptTcpClientAsync();

            await connecting;

            var served     = Server.ServeFramedStreamAsync(accepted.GetStream(),
                                                           IPSocket.FromIPEndPoint((IPEndPoint) accepted.Client.LocalEndPoint!),
                                                           IPSocket.FromIPEndPoint((IPEndPoint) accepted.Client.RemoteEndPoint!),
                                                           "SSH",
                                                           ClientIdentity:  Identity,
                                                           Secure:          true);

            return new KnownClient(client, accepted, served);

        }

        private static async Task<DSOMessage> Subscribe(Stream Stream, UInt16 Id, DNSServiceName Name)
        {

            await Send(Stream, DSOMessage.Request(Id, new DSOSubscribeTLV(Name, DNSResourceRecordTypes.A, DNSQueryClasses.IN)).ToByteArray());

            while (true)
            {

                var message = await ReceiveDSO(Stream);

                // PUSHes of the subscriptions before may come first.
                if (message.Kind == DSOMessageKind.Response && message.MessageId == Id)
                    return message;

            }

        }

        private static async Task Subscribed(Stream Stream, UInt16 Id, DNSServiceName Name)

            => Assert.That((await Subscribe(Stream, Id, Name)).ResponseCode, Is.EqualTo(DNSResponseCodes.NoError), $"a SUBSCRIBE of {Name}");

        private static async Task RefusedAsOverTheLimit(Stream Stream, UInt16 Id, DNSServiceName Name)
        {

            var response = await Subscribe(Stream, Id, Name);

            Assert.That(response.ResponseCode,                                   Is.EqualTo(DNSResponseCodes.Refused),  $"a SUBSCRIBE of {Name} beyond the limit");
            Assert.That(response.TLVs.OfType<DSORetryDelayTLV>().Single().Delay,  Is.EqualTo(TimeSpan.FromMinutes(5)),  "RFC 8765 §6.2.2: REFUSED with a Retry Delay of five minutes");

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


        #region A limit per client

        [Test]
        public async Task WithoutAnIdentity_TheLimitIsPerSession_AndTheSubscriptionsItHasStay()
        {

            var zone   = NewZone();
            var server = await StartServer(zone, MaxPerClient: 2);

            try
            {

                var (client, stream) = await Connect(server);
                using var _ = client;

                await Subscribed(stream, 0x0101, Api);
                await Subscribed(stream, 0x0102, Web);

                await RefusedAsOverTheLimit(stream, 0x0103, Ntp);

                // The ones it has stay: a change of one of them is pushed.
                zone.Add(AnA(Api, "192.0.2.1"));

                Byte[] newAddress = [ 192, 0, 2, 1 ];

                // The PUSH of the change, after any first PUSH still on its way.
                while ((await Receive(stream)).AsSpan().IndexOf(newAddress) < 0)
                { }

                // Another connection is another client.
                var (other, otherStream) = await Connect(server);
                using var __ = other;

                await Subscribed(otherStream, 0x0201, Ntp);

                // One taken back makes room for another.
                await Send(stream, DSOMessage.Unidirectional(new DSOUnsubscribeTLV(0x0102)).ToByteArray());
                await Subscribed(stream, 0x0104, Ntp);

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task AClientKnownByItsIdentity_IsCountedOverAllItsSessions()
        {

            var server = await StartServer(NewZone(), MaxPerClient: 2);

            try
            {

                await using var first   = await ConnectAs(server, "station-1");
                await using var second  = await ConnectAs(server, "station-1");
                await using var another = await ConnectAs(server, "station-2");

                await Subscribed(first.Stream,  0x0101, Api);
                await Subscribed(second.Stream, 0x0201, Web);

                await RefusedAsOverTheLimit(second.Stream, 0x0202, Ntp);
                await RefusedAsOverTheLimit(first.Stream,  0x0102, Ntp);

                Assert.That(server.DNSPushSubscriptionsOf("station-1"), Is.EqualTo(2));

                // Another login has a limit of its own.
                await Subscribed(another.Stream, 0x0301, Api);
                await Subscribed(another.Stream, 0x0302, Web);

                Assert.That(server.DNSPushSubscriptionsOf("station-2"), Is.EqualTo(2));

                // A session that ends gives its subscriptions back (RFC 8765 §6.7).
                await first.DisposeAsync();

                await Eventually(() => server.DNSPushSubscriptionsOf("station-1") == 1, "the subscription of a closed session is still counted");

                await Subscribed(second.Stream, 0x0203, Ntp);

                Assert.That(server.DNSPushSubscriptionsOf("station-1"), Is.EqualTo(2));
                Assert.That(server.DNSPushSubscriptionsOf("station-3"), Is.EqualTo(0));

            }
            finally
            {
                await server.Stop();
            }

        }

        [Test]
        public async Task WithoutALimit_EverySubscriptionIsTaken_AndStillCounted()
        {

            var server = await StartServer(NewZone(), MaxPerClient: null);

            try
            {

                await using var station = await ConnectAs(server, "station-1");

                await Subscribed(station.Stream, 0x0101, Api);
                await Subscribed(station.Stream, 0x0102, Web);
                await Subscribed(station.Stream, 0x0103, Ntp);

                Assert.That(server.DNSPushSubscriptionsOf("station-1"), Is.EqualTo(3));

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

        #region Told

        [Test]
        public async Task EverySubscribe_IsTold_AndTheEndOfEverySubscriptionWithItsReason()
        {

            var server   = await StartServer(NewZone(), MaxPerClient: 2);
            var answered = new ConcurrentQueue<(DNSPushSubscriptionInfo Subscription, DNSResponseCodes Code, String? Refusal)>();
            var ended    = new ConcurrentQueue<(DNSPushSubscriptionInfo Subscription, DNSPushSubscriptionEndReasons Reason)>();

            server.OnDNSPushSubscribe         += (_, _, subscription, code, refusal, _) => { answered.Enqueue((subscription, code, refusal)); return Task.CompletedTask; };
            server.OnDNSPushSubscriptionEnded += (_, _, subscription, reason, _)        => { ended.   Enqueue((subscription, reason));        return Task.CompletedTask; };

            try
            {

                var station = await ConnectAs(server, "station-1");

                await Subscribed(station.Stream, 0x0101, Api);
                await Subscribed(station.Stream, 0x0102, Web);

                // Outside the zone, and this server passes on no other name: NOTAUTH.
                var notAuth = await Subscribe(station.Stream, 0x0103, Away);
                Assert.That(notAuth.ResponseCode, Is.EqualTo(DNSResponseCodes.NotAuthorized));

                await RefusedAsOverTheLimit(station.Stream, 0x0104, Ntp);

                await Eventually(() => answered.Count == 4, "not every SUBSCRIBE was told");

                var told = answered.ToArray();

                Assert.That(told.Select(t => t.Subscription.ClientIdentity), Is.All.EqualTo("station-1"));
                Assert.That(told.Select(t => t.Subscription.Name.FullName),  Is.EqualTo(new[] { "api.example.test.", "web.example.test.", "api.elsewhere.test.", "ntp.example.test." }));
                Assert.That(told.Select(t => t.Subscription.Type),           Is.All.EqualTo(DNSResourceRecordTypes.A));
                Assert.That(told.Select(t => t.Code),                        Is.EqualTo(new[] { DNSResponseCodes.NoError, DNSResponseCodes.NoError, DNSResponseCodes.NotAuthorized, DNSResponseCodes.Refused }));
                Assert.That(told[0].Refusal,                                 Is.Null);
                Assert.That(told[2].Refusal,                                 Does.Contain("not in the zone"));
                Assert.That(told[3].Refusal,                                 Does.Contain("2 subscription(s)"));

                // An UNSUBSCRIBE ends one, and the session the other; a refused one
                // never began, and has no end.
                await Send(station.Stream, DSOMessage.Unidirectional(new DSOUnsubscribeTLV(0x0101)).ToByteArray());

                await Eventually(() => ended.Count == 1, "the UNSUBSCRIBE was not told");

                await station.DisposeAsync();

                await Eventually(() => ended.Count == 2, "the end of the session was not told");

                var gone = ended.ToArray();

                Assert.That(gone.Select(e => e.Subscription.Name.FullName), Is.EqualTo(new[] { "api.example.test.", "web.example.test." }));
                Assert.That(gone.Select(e => e.Reason),                     Is.EqualTo(new[] { DNSPushSubscriptionEndReasons.Unsubscribed, DNSPushSubscriptionEndReasons.SessionEnded }));
                Assert.That(gone.Select(e => e.Subscription.ClientIdentity), Is.All.EqualTo("station-1"));

                await Task.Delay(200);

                Assert.That(ended,                                      Has.Count.EqualTo(2), "an end told twice, or of a refused SUBSCRIBE");
                Assert.That(server.DNSPushSubscriptionsOf("station-1"), Is.EqualTo(0));

            }
            finally
            {
                await server.Stop();
            }

        }

        #endregion

    }

}
