/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Hermod <https://www.github.com/Vanaheimr/Hermod>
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

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The name the reverse DNS gives the client's address, in the TCP-info of the Received
    /// field (RFC 5321 §4.4). The PTR record is the client's to write - the owner of an address
    /// writes the record of its reverse name - and a DNS label may hold any octet (RFC 2181 §11).
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        /// <summary>
        /// One PTR record, the answer to every reverse query; every other query has no answer.
        /// </summary>
        private sealed class PtrDNS(String Target) : IDNSClient
        {

            private static readonly DNSServerConfig origin = new (IPv4Address.Localhost, IPPort.Parse(53));

            private Task<DNSInfo> Answer(String Name, IEnumerable<DNSResourceRecordTypes> Types)
            {

                var answers = Types.Contains(DNSResourceRecordTypes.PTR)
                                  ? new IDNSResourceRecord[] { new PTR(DNSServiceName.Parse(Name), DNSQueryClasses.IN, TimeSpan.FromHours(1), DNSServiceName.Parse(Target)) }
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

            public void Dispose() { }

            public ValueTask DisposeAsync()
                => ValueTask.CompletedTask;

            public override String ToString()
                => "one PTR record";

        }


        [TestCase("mail\r\nX-Injected: yes.client.example",  TestName = "A reverse name with CR LF and a header field is not in the Received field")]
        [TestCase("mail\n.client.example",                    TestName = "A reverse name with a bare LF is not in the Received field")]
        [TestCase("mail.client.example\n",                    TestName = "A reverse name ending in a LF is not in the Received field")]
        [TestCase("mail client.example",                      TestName = "A reverse name with a space is not in the Received field")]
        [TestCase("mail).client.example",                     TestName = "A reverse name with a parenthesis is not in the Received field")]
        [TestCase("mail_1.client.example",                    TestName = "A reverse name with an underscore is not in the Received field")]
        [TestCase("[192.0.2.1]",                              TestName = "A reverse name that is an address literal is not in the Received field")]
        [Test(Description = "RFC 5321 §4.4: TCP-info = address-literal / ( Domain FWS address-literal ), \"Information derived by server from TCP connection\"; RFC 2181 §11: \"any binary string whatever can be used as the label of any resource record\" - a reverse name that is no Domain is no name of the client's, and makes no header field of its own")]
        public async Task A_reverse_name_that_is_no_Domain_is_not_in_the_Received_field(String Target)
        {

            await using var server = new Server(DNS: new PtrDNS(Target));

            Assert.That((await SendTraced(server, "Subject: test\r\n\r\nbody\r\n")).Code, Is.EqualTo(250));

            var stored = server.Storage.Messages.Single();

            Assert.Multiple(() => {
                Assert.That(stored,               Does.Not.Contain("X-Injected"));
                Assert.That(stored,               Does.Contain("\r\nReceived: from client.example (unknown [127.0.0.1])\r\n"));
                Assert.That(ReceivedField(server), Does.Not.Contain("mail"));
            });

        }


        [TestCase("mail.client.example")]
        [TestCase("mail-1.sub.client.example")]
        [TestCase("MAIL.Client.Example")]
        [Test(Description = "RFC 5321 §4.4: TCP-info = Domain FWS address-literal - a reverse name that is a Domain is in the Received field with the address")]
        public async Task A_reverse_name_that_is_a_Domain_is_in_the_Received_field(String Target)
        {

            await using var server = new Server(DNS: new PtrDNS(Target));

            Assert.That((await SendTraced(server, "Subject: test\r\n\r\nbody\r\n")).Code, Is.EqualTo(250));

            Assert.That(server.Storage.Messages.Single(), Does.Contain($"\r\nReceived: from client.example ({Target} [127.0.0.1])\r\n"));

        }

    }

}
