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

using System.Net.Sockets;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.TLS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The addresses the submission client reaches a server at, when nobody says anything of IPv4 or
    /// IPv6. The finding C-49 of SMTPConformanceTests.
    /// </summary>
    [TestFixture]
    public class SMTPSubmissionClientAddressTests
    {

        /// <summary>
        /// The address records of mail.hermod.test, and no others.
        /// </summary>
        private sealed class AddressDNS(params IDNSResourceRecord[] Records) : IDNSClient
        {

            private static readonly DNSServerConfig origin = new (IPv4Address.Localhost, IPPort.Parse(53));

            private Task<DNSInfo> Answer(IEnumerable<DNSResourceRecordTypes> Types)
                => Task.FromResult(new DNSInfo(origin, 0, true, false, true, false, DNSResponseCodes.NoError,
                                               Records.Where(record => Types.Contains(record.Type)).ToArray(), [], [], true, false, TimeSpan.FromSeconds(1), TimeSpan.Zero));

            public Task<DNSInfo> Query(DomainName DomainName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                       Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
                => Answer(ResourceRecordTypes);

            public Task<DNSInfo> Query(DNSServiceName DNSServiceName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                       Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
                => Answer(ResourceRecordTypes);

            public override String ToString()
                => nameof(AddressDNS);

            public void Dispose() { }

            public ValueTask DisposeAsync()
                => ValueTask.CompletedTask;

        }

        private static async Task ServeAsync(TcpListener Listener)
        {

            using var tcp     = await Listener.AcceptTcpClientAsync();
            var       stream  = tcp.GetStream();
            using var reader  = new StreamReader(stream, Encoding.ASCII);

            Task Write(String Text)
                => stream.WriteAsync(Encoding.ASCII.GetBytes(Text + "\r\n")).AsTask();

            await Write("220 mail.hermod.test ESMTP");

            while (await reader.ReadLineAsync() is { } line)
            {
                switch (line.Split(' ')[0])
                {
                    case "DATA":  await Write("354 go ahead");
                                  while (await reader.ReadLineAsync() is { } data && data != ".") { }
                                  await Write("250 2.0.0 queued");  break;
                    case "QUIT":  await Write("221 2.0.0 bye");     return;
                    default:      await Write("250 2.0.0 ok");      break;
                }
            }

        }


        [TestCase("AAAA")]
        [TestCase("A")]
        [TestCase("A AAAA")]
        [Description("C-49 - RFC 6540 §2: \"New and updated IP networking implementations should support IPv4 and IPv6 coexistence (dual-stack), but must not require IPv4 for proper and complete function\"")]
        public async Task The_server_is_reached_at_the_addresses_it_has(String Records)
        {

            if (!Socket.OSSupportsIPv6)
                Assert.Ignore("There is no IPv6 on this machine.");

            using var listener = new TcpListener(Records == "AAAA" ? System.Net.IPAddress.IPv6Loopback : System.Net.IPAddress.Loopback, 0);
            listener.Start();
            _ = ServeAsync(listener);

            var name    = DomainName.Parse("mail.hermod.test");
            var records = new List<IDNSResourceRecord>();
            if (Records.Split(' ').Contains("A"))
                records.Add(new A   (name, DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Localhost));
            if (Records.Split(' ').Contains("AAAA"))
                records.Add(new AAAA(name, DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv6Address.Localhost));

            using var client = new SMTPSubmissionClient(name,
                                                        IPPort.Parse((UInt16) ((System.Net.IPEndPoint) listener.LocalEndpoint).Port),
                                                        LocalDomain:        "client.example",
                                                        UseTLS:             TLSUsage.NoTLS,
                                                        ConnectionTimeout:  TimeSpan.FromSeconds(10),
                                                        CommandTimeout:     TimeSpan.FromSeconds(10),
                                                        DNSClient:          new AddressDNS([ .. records ]));

            var result = await client.Send(new EMailEnvelop(EMail.Parse([ "From: app@client.example", "To: you@mail.hermod.test", "Subject: addresses", "", "hello" ])),
                                           NumberOfRetries: 0);

            Assert.That(result, Is.EqualTo(MailSentStatus.ok));

        }

    }

}
