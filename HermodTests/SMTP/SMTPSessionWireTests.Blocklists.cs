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

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// SMTPServerConfig.DnsBlocklists (RFC 5782): a client a list names is refused at
    /// RCPT - but for the postmaster - or its mail marked; any A record names it; a
    /// list that names the test entry 127.0.0.1 answers every name and names nobody;
    /// a private address is not asked about.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        /// <summary>
        /// A records by owner name - what a blocklist answers; every question is counted.
        /// With <see cref="Wildcard"/>, every name below a zone has an address, as "*.zone"
        /// would give it.
        /// </summary>
        private sealed class BlocklistDNS(params (String Name, String Address)[] Records) : IDNSClient
        {

            private static readonly DNSServerConfig origin = new (IPv4Address.Localhost, IPPort.Parse(53));

            public readonly ConcurrentQueue<String> Asked = new();

            public (String Zone, String Address)? Wildcard { get; set; }

            private Task<DNSInfo> Answer(String Name, IEnumerable<DNSResourceRecordTypes> Types)
            {

                var name    = Name.TrimEnd('.').ToLowerInvariant();

                if (Types.Contains(DNSResourceRecordTypes.A))
                    Asked.Enqueue(name);

                var found   = Records.Where(record => record.Name == name).Select(record => record.Address).ToArray();

                if (found.Length == 0 && Wildcard is { } wildcard && name.EndsWith("." + wildcard.Zone))
                    found = [ wildcard.Address ];

                var answers = Types.Contains(DNSResourceRecordTypes.A)
                                  ? found.Select(address => (IDNSResourceRecord) new A(DNSServiceName.Parse(name), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), IPv4Address.Parse(address))).
                                          ToArray()
                                  : [];

                return Task.FromResult(new DNSInfo(origin, 0, true, false, true, false, DNSResponseCodes.NoError,
                                                   answers, [], [], true, false, TimeSpan.FromSeconds(1), TimeSpan.Zero));

            }

            public Task<DNSInfo> Query(DomainName DomainName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                       Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
                => Answer(DomainName.FullName, ResourceRecordTypes);

            public Task<DNSInfo> Query(DNSServiceName DNSServiceName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                       Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
                => Answer(DNSServiceName.FullName, ResourceRecordTypes);

            public override String ToString()
                => nameof(BlocklistDNS);

            public void Dispose() { }

            public ValueTask DisposeAsync()
                => ValueTask.CompletedTask;

        }

        // The listed client of the wire tests is 127.0.0.9 - asked about, here, as if it were
        // any address. Not 127.0.0.1: a list "MUST NOT contain an entry for 127.0.0.1" (RFC
        // 5782 §5), and one that does names every address.
        private static readonly System.Net.IPAddress ListedClient = System.Net.IPAddress.Parse("127.0.0.9");

        private static Func<SMTPServerConfig, SMTPServerConfig> Blocklists(DnsBlocklistAction Action, Boolean CheckPrivate = true, TimeSpan? TestEntriesInterval = null, params String[] Zones)

            => config => config with {
                             DnsBlocklists = new DnsBlocklistConfig {
                                                 Zones                  = Zones.Length > 0 ? Zones : [ "dnsbl.test" ],
                                                 Action                 = Action,
                                                 CheckPrivateAddresses  = CheckPrivate,
                                                 TestEntriesInterval    = TestEntriesInterval ?? TimeSpan.FromMinutes(5)
                                             }
                         };

        private static readonly (String, String) Listed    = ("9.0.0.127.dnsbl.test", "127.0.0.2");

        // The test entry a list must have (RFC 5782 §5).
        private static readonly (String, String) TestEntry = ("2.0.0.127.dnsbl.test", "127.0.0.2");

        /// <summary>
        /// One message to the given recipients, from the listed client; each RCPT's reply, and
        /// the reply to its end of data - null when no recipient was taken.
        /// </summary>
        private static async Task<(Int32[] Rcpt, Int32? Data)> SendTo(Server Server, params String[] Recipients)
        {

            using var wire = await Server.ConnectAsync(From: ListedClient);

            Assert.That(await wire.CommandAsync("EHLO client.example"),              Is.EqualTo(250));
            Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));

            var replies = new List<Int32>();

            foreach (var recipient in Recipients)
                replies.Add(await wire.CommandAsync($"RCPT TO:<{recipient}>"));

            if (!replies.Contains(250))
                return ([.. replies], null);

            Assert.That(await wire.CommandAsync("DATA"), Is.EqualTo(354));
            await wire.SendAsync("From: sender@client.example\r\nSubject: listed\r\n\r\nbody\r\n.\r\n");

            return ([.. replies], (await wire.ReplyAsync()).Code);

        }


        [Test]
        public async Task A_client_a_blocklist_names_is_refused_but_for_the_postmaster()
        {

            await using var server = new Server(DNS: new BlocklistDNS(Listed, TestEntry), Configure: Blocklists(DnsBlocklistAction.Reject));

            using (var wire = await server.ConnectAsync(From: ListedClient))
            {

                Assert.That(await wire.CommandAsync("EHLO client.example"),              Is.EqualTo(250));
                Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));
                var (code, lines) = await wire.CommandLinesAsync("RCPT TO:<alice@hermod.test>");

                Assert.That(code,              Is.EqualTo(554));
                Assert.That(lines.Single(),    Does.StartWith("5.7.1 ").And.Contain("[127.0.0.9]").And.Contain("dnsbl.test"));

            }

            var toPostmaster = await SendTo(server, "postmaster@hermod.test");

            Assert.Multiple(() => {
                Assert.That(toPostmaster.Rcpt,          Is.EqualTo(new[] { 250 }), "the postmaster is reachable even for a listed client (RFC 5321 §4.5.1)");
                Assert.That(toPostmaster.Data,          Is.EqualTo(250));
                Assert.That(server.Storage.Messages.Single(), Does.Contain("X-DNSBL: dnsbl.test=127.0.0.2\r\n"), "and marked");
                Assert.That(server.Storage.Verifications.Single()?.Blocklists, Is.EqualTo(new[] { "dnsbl.test" }));
            });

        }


        /// <summary>
        /// RFC 5321 §4.1.2: "all quoted forms MUST be treated as equivalent" - a listed client
        /// reaches the postmaster in a quoted form as well; a quoted local part that names
        /// another mailbox it does not (S-85).
        /// </summary>
        [Test]
        public async Task A_client_a_blocklist_names_reaches_the_postmaster_in_a_quoted_form()
        {

            await using var server = new Server(DNS: new BlocklistDNS(Listed, TestEntry), Configure: Blocklists(DnsBlocklistAction.Reject));

            var toPostmaster = await SendTo(server, "\"postmaster\"@hermod.test", "\"PostMaster\"@hermod.test", "\"post\\master\"@hermod.test");
            var toSomebody   = await SendTo(server, "\"post master\"@hermod.test");

            Assert.Multiple(() => {
                Assert.That(toPostmaster.Rcpt, Is.EqualTo(new[] { 250, 250, 250 }), "the postmaster is reachable even for a listed client (RFC 5321 §4.5.1)");
                Assert.That(toPostmaster.Data, Is.EqualTo(250));
                Assert.That(toSomebody.Rcpt,   Is.EqualTo(new[] { 554 }));
                Assert.That(toSomebody.Data,   Is.Null);
            });

        }


        [Test]
        public async Task A_client_a_blocklist_names_is_marked_where_the_lists_only_mark()
        {

            var dns = new BlocklistDNS(Listed, TestEntry, ("2.0.0.127.other.test", "127.0.0.2"));
            await using var server = new Server(DNS: dns, Configure: Blocklists(DnsBlocklistAction.Mark, Zones: [ "dnsbl.test", "other.test" ]));

            var sent = await SendTo(server, "alice@hermod.test", "bob@hermod.test");

            Assert.Multiple(() => {
                Assert.That(sent.Rcpt,  Is.EqualTo(new[] { 250, 250 }));
                Assert.That(sent.Data,  Is.EqualTo(250));
                Assert.That(server.Storage.Messages.Single(), Does.Contain("X-DNSBL: dnsbl.test=127.0.0.2\r\n"));
                Assert.That(server.Storage.Verifications.Single()?.Blocklists, Is.EqualTo(new[] { "dnsbl.test" }), "other.test does not name it");
                Assert.That(dns.Asked.Where(name => name.StartsWith("9.0.0.127.")).Order(), Is.EqualTo(new[] { "9.0.0.127.dnsbl.test", "9.0.0.127.other.test" }),
                            "each list asked once a connection");
            });

        }


        /// <summary>
        /// RFC 5782 §6: "A client MUST interpret any returned A record as meaning that an address
        /// or domain is listed in a DNSxL" - one outside 127.0.0.0/8, one in 127.255.255.0/24, of a
        /// list whose test entries are as they must be.
        /// </summary>
        [TestCase("192.0.2.1")]
        [TestCase("127.255.255.254")]
        [TestCase("127.0.0.6")]
        public async Task Any_A_record_names_the_client(String Answer)
        {

            await using var server = new Server(DNS:       new BlocklistDNS(("9.0.0.127.dnsbl.test", Answer), TestEntry),
                                                Configure: Blocklists(DnsBlocklistAction.Reject));

            var sent = await SendTo(server, "alice@hermod.test");

            Assert.That(sent.Rcpt, Is.EqualTo(new[] { 554 }));

        }


        /// <summary>
        /// RFC 5782 §5: a list "MUST NOT contain an entry for 127.0.0.1"; one that does answers
        /// every name - a list that lists the world, a parked domain, a resolver that makes up
        /// answers, Spamhaus refusing a question through a public resolver - and names nobody.
        /// </summary>
        [TestCase("127.0.0.2")]
        [TestCase("192.0.2.80")]
        [TestCase("127.255.255.254")]
        public async Task A_list_that_names_127_0_0_1_names_nobody(String Answer)
        {

            var dns = new BlocklistDNS() { Wildcard = ("dnsbl.test", Answer) };
            await using var server = new Server(DNS: dns, Configure: Blocklists(DnsBlocklistAction.Reject));

            var sent = await SendTo(server, "alice@hermod.test");

            Assert.Multiple(() => {
                Assert.That(sent.Rcpt,  Is.EqualTo(new[] { 250 }));
                Assert.That(sent.Data,  Is.EqualTo(250));
                Assert.That(server.Storage.Messages.Single(), Does.Not.Contain("X-DNSBL"));
                Assert.That(server.Storage.Verifications.Single()?.Blocklists, Is.Null);
                Assert.That(dns.Asked, Does.Contain("1.0.0.127.dnsbl.test"), "the test entry was asked");
            });

        }


        /// <summary>
        /// RFC 5782 §5: "DNSxL clients SHOULD periodically check appropriate test entries" -
        /// what they said holds for the interval, and is asked again after it: a list that
        /// stopped answering every name names again.
        /// </summary>
        [Test]
        public async Task The_test_entries_are_asked_again_after_their_interval()
        {

            var listed   = System.Net.IPAddress.Parse("127.0.0.9");
            var dns      = new BlocklistDNS(Listed, TestEntry) { Wildcard = ("dnsbl.test", "127.0.0.2") };
            var verifier = new DNSVerifier(dns, new QuietLogger());
            var kept     = new DnsBlocklistConfig { Zones = [ "dnsbl.test" ], CheckPrivateAddresses = true };
            var everyone = kept with { TestEntriesInterval = TimeSpan.Zero };

            var first    = await verifier.CheckBlocklistsAsync(listed, kept);
            dns.Wildcard = null;                                                    // the list is mended
            var cached   = await verifier.CheckBlocklistsAsync(listed, kept);
            var asked    = await new DNSVerifier(dns, new QuietLogger()).CheckBlocklistsAsync(listed, everyone);

            Assert.Multiple(() => {
                Assert.That(first,   Is.Empty,                                                    "it named 127.0.0.1");
                Assert.That(cached,  Is.Empty,                                                    "what its test entries said still holds");
                Assert.That(asked,   Is.EqualTo(new[] { new DnsBlocklisting("dnsbl.test", "127.0.0.2") }), "asked again, it is a list again");
                Assert.That(dns.Asked.Count(name => name == "1.0.0.127.dnsbl.test"), Is.EqualTo(2), "once for the kept answer, once for the other verifier");
            });

        }


        /// <summary>
        /// RFC 5782 §5: an IPv6 list "MUST NOT contain an entry for ::FFFF:7F00:1" - one that
        /// does names nobody; one without it is asked as before.
        /// </summary>
        [Test]
        public async Task An_IPv6_list_that_names_the_mapped_127_0_0_1_names_nobody()
        {

            const String v6 = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.dnsbl.test";

            var wildcard = new BlocklistDNS() { Wildcard = ("dnsbl.test", "127.0.0.2") };
            var proper   = new BlocklistDNS((v6, "127.0.0.3"));
            var config   = new DnsBlocklistConfig { Zones = [ "dnsbl.test" ] };
            var client   = System.Net.IPAddress.Parse("2001:db8::1");

            var named    = await new DNSVerifier(wildcard, new QuietLogger()).CheckBlocklistsAsync(client, config);
            var listed   = await new DNSVerifier(proper,   new QuietLogger()).CheckBlocklistsAsync(client, config);

            Assert.Multiple(() => {
                Assert.That(named,           Is.Empty);
                Assert.That(wildcard.Asked,  Does.Contain("1.0.0.0.0.0.f.7.f.f.f.f." + String.Concat(Enumerable.Repeat("0.", 20)) + "dnsbl.test"), "the IPv6 test entry was asked");
                Assert.That(listed,          Is.EqualTo(new[] { new DnsBlocklisting("dnsbl.test", "127.0.0.3") }));
            });

        }


        // The key of a customer, made up: 26 letters and digits, as Spamhaus gives them out.
        private const String Key = "abcdefgh1jklmn0pqrstuvwxy2";

        /// <summary>
        /// A list that gives each customer a zone of their own, with their key in it, is asked
        /// there - and named without the key to the client it refuses, in the message, in the
        /// result the storage is told, and in the log.
        /// </summary>
        [Test]
        public async Task The_key_in_a_zone_is_asked_with_and_told_nobody()
        {

            var dns = new BlocklistDNS(($"9.0.0.127.{Key}.zen.dnsbl.test", "127.0.0.2"), ($"2.0.0.127.{Key}.zen.dnsbl.test", "127.0.0.2"));
            await using var server = new Server(DNS: dns, Configure: Blocklists(DnsBlocklistAction.Reject, Zones: [ $"{Key}.zen.dnsbl.test" ]));

            String[] refusal;

            using (var wire = await server.ConnectAsync(From: ListedClient))
            {
                Assert.That(await wire.CommandAsync("EHLO client.example"),               Is.EqualTo(250));
                Assert.That(await wire.CommandAsync("MAIL FROM:<sender@client.example>"), Is.EqualTo(250));
                refusal = [.. (await wire.CommandLinesAsync("RCPT TO:<alice@hermod.test>")).Lines];
            }

            await SendTo(server, "postmaster@hermod.test");

            Assert.Multiple(() => {
                Assert.That(dns.Asked,         Does.Contain($"9.0.0.127.{Key}.zen.dnsbl.test"), "the list is asked as the customer");
                Assert.That(refusal.Single(),  Does.EndWith("blocked using zen.dnsbl.test"));
                Assert.That(server.Storage.Messages.Single(),                   Does.Contain("X-DNSBL: zen.dnsbl.test=127.0.0.2\r\n").And.Not.Contain(Key));
                Assert.That(server.Storage.Verifications.Single()?.Blocklists,  Is.EqualTo(new[] { "zen.dnsbl.test" }));
            });

        }


        /// <summary>
        /// What is said of a list that is not used names it without the key as well: one that
        /// answers every name, and one that cannot be asked, whose error quotes the name.
        /// </summary>
        [Test]
        public async Task The_key_in_a_zone_is_not_logged()
        {

            var zone    = $"{Key}.zen.dnsbl.test";
            var client  = System.Net.IPAddress.Parse("192.0.2.99");
            var log     = new KeptLog();

            await new DNSVerifier(new BlocklistDNS() { Wildcard = (zone, "127.0.0.2") }, log).
                      CheckBlocklistsAsync(client, new DnsBlocklistConfig { Zones = [ zone ] });

            var everybody = log.Lines.ToArray();
            log.Lines.Clear();

            // An empty label, which no DNS name has.
            await new DNSVerifier(new BlocklistDNS(), log).
                      CheckBlocklistsAsync(client, new DnsBlocklistConfig { Zones = [ $"{Key}..zen.dnsbl.test" ] });

            Assert.Multiple(() => {
                Assert.That(everybody,  Has.Some.Contains("DNS blocklist zen.dnsbl.test names 127.0.0.1"));
                Assert.That(everybody,  Has.None.Contains(Key));
                Assert.That(log.Lines,  Has.Some.Contains("not asked"));
                Assert.That(log.Lines,  Has.None.Contains(Key));
            });

        }

        private sealed class KeptLog : ILogger
        {

            public readonly ConcurrentQueue<String> Lines = new();

            public void Log(LogLevel Level, String Message)
                => Lines.Enqueue(Message);

        }


        [TestCase("zen.spamhaus.org",                         "zen.spamhaus.org")]
        [TestCase("dnsbl-1.uceprotect.net",                   "dnsbl-1.uceprotect.net")]
        [TestCase("hostkarma.junkemailfilter.com",            "hostkarma.junkemailfilter.com")]
        [TestCase("a-rather-long-label.example.org",          "a-rather-long-label.example.org", TestName = "A label with a hyphen is no key")]
        [TestCase("bl.averylongproviderdomain.example",       "bl.averylongproviderdomain.example", TestName = "The domain of the list stays")]
        [TestCase("bl.averylongproviderdomain.co.uk",         "bl.averylongproviderdomain.co.uk", TestName = "The domain of the list stays below a suffix of two labels")]
        [TestCase($"{Key}.zen.dq.spamhaus.net",               "zen.dq.spamhaus.net")]
        [TestCase($"bl.{Key}.example.org",                    "bl.example.org")]
        [TestCase($"{Key}.example.org",                       "example.org")]
        public void A_list_is_named_without_a_key(String Zone, String Name)

            => Assert.That(DnsBlocklistConfig.NameOf(Zone), Is.EqualTo(Name));


        [Test]
        public async Task A_private_address_is_not_asked_about()
        {

            var dns = new BlocklistDNS(Listed);
            await using var server = new Server(DNS: dns, Configure: Blocklists(DnsBlocklistAction.Reject, CheckPrivate: false));

            var sent = await SendTo(server, "alice@hermod.test");

            Assert.Multiple(() => {
                Assert.That(sent.Rcpt,  Is.EqualTo(new[] { 250 }));
                Assert.That(sent.Data,  Is.EqualTo(250));
                Assert.That(dns.Asked.Where(name => name.EndsWith(".dnsbl.test")), Is.Empty, "no list names a loopback address");
            });

        }


        [Test]
        public async Task An_address_is_asked_about_backwards_IPv6_by_its_nibbles()
        {

            var dns      = new BlocklistDNS(("99.2.0.192.dnsbl.test", "127.0.0.4"),
                                            ("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.dnsbl.test", "127.0.0.3"));
            var verifier = new DNSVerifier(dns, new QuietLogger());
            var config   = new DnsBlocklistConfig { Zones = [ "dnsbl.test." ] };

            var v4       = await verifier.CheckBlocklistsAsync(System.Net.IPAddress.Parse("192.0.2.99"),      config);
            var mapped   = await verifier.CheckBlocklistsAsync(System.Net.IPAddress.Parse("::ffff:192.0.2.99"), config);
            var v6       = await verifier.CheckBlocklistsAsync(System.Net.IPAddress.Parse("2001:db8::1"),     config);
            var other    = await verifier.CheckBlocklistsAsync(System.Net.IPAddress.Parse("192.0.2.98"),      config);

            Assert.Multiple(() => {
                Assert.That(v4,      Is.EqualTo(new[] { new DnsBlocklisting("dnsbl.test", "127.0.0.4") }));
                Assert.That(mapped,  Is.EqualTo(new[] { new DnsBlocklisting("dnsbl.test", "127.0.0.4") }), "an IPv4 address in IPv6 clothes is asked as IPv4");
                Assert.That(v6,      Is.EqualTo(new[] { new DnsBlocklisting("dnsbl.test", "127.0.0.3") }));
                Assert.That(other,   Is.Empty);
            });

        }

    }

}
