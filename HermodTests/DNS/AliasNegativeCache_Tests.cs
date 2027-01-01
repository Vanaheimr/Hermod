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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS
{

    /// <summary>
    /// What the client keeps of an alias that leads to nothing. The negative answer is about
    /// the name at the end (RFC 2308 §1), and stands on the alias and on the SOA record.
    /// </summary>
    [TestFixture]
    public class AliasNegativeCache_Tests
    {

        #region (private) AskTwice(AliasTTL, NegativeTTL, Target, SecondType, Wait)

        /// <summary>
        /// Ask for the AAAA record of an alias, stop the server, and ask again.
        /// </summary>
        private static async Task<DNSInfo> AskTwice(Int32                   AliasTTL,
                                                    Int32                   NegativeTTL,
                                                    String                  Target,
                                                    DNSResourceRecordTypes  SecondType   = DNSResourceRecordTypes.AAAA,
                                                    TimeSpan?               Wait         = null)
        {

            var server = new DNSServer(
                             new AuthoritativeDNSRequestHandler(
                                 new InMemoryDNSZone().AddZoneFile(
                                     $"$ORIGIN example.\n$TTL 300\n@ IN SOA ns host.example. 1 2 3 4 {NegativeTTL}\n@ IN NS ns\na IN A 192.0.2.1\nalias {AliasTTL} IN CNAME {Target}\n"
                                 )
                             ),
                             new DNSServerOptions {
                                 UDPUnicastSocket    = new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                                 EnableUDPMulticast  = false,
                                 EnableTCPUnicast    = false
                             }
                         );

            await server.Start();

            using var client = new DNSClient(
                                   IPv4Address.Localhost,
                                   Port:          server.ActiveUDPUnicastSocket!.Value.Port,
                                   QueryTimeout:  TimeSpan.FromSeconds(2)
                               );

            try
            {

                var first = await client.Query(DomainName.Parse("alias.example."), [ DNSResourceRecordTypes.AAAA ]);

                Assert.That(first.IsValid,  Is.True, "the control");

            }
            finally
            {
                await server.Stop();
            }

            if (Wait.HasValue)
                await Task.Delay(Wait.Value);

            return await client.Query(DomainName.Parse("alias.example."), [ SecondType ]);

        }

        #endregion


        #region NothingAtTheEndOfAnAlias_IsKept(Target, ResponseCode)

        [TestCase("a",    DNSResponseCodes.NoError)]
        [TestCase("gone", DNSResponseCodes.NameError)]
        public async Task NothingAtTheEndOfAnAlias_IsKept(String Target, DNSResponseCodes ResponseCode)
        {

            var response = await AskTwice(300, 300, Target);

            Assert.That(response.ResponseCode,                         Is.EqualTo(ResponseCode));
            Assert.That(response.Answers.    Select(rr => rr.Type),    Is.EqualTo(new[] { DNSResourceRecordTypes.CNAME }));
            Assert.That(response.Authorities.Select(rr => rr.Type),    Is.EqualTo(new[] { DNSResourceRecordTypes.SOA   }));

        }

        #endregion

        #region NothingAtTheEndOfAnAlias_IsForgottenInTime(Target, AliasTTL, NegativeTTL)

        [TestCase("a",      1, 300)]
        [TestCase("a",    300,   1)]
        [TestCase("gone",   1, 300)]
        [TestCase("gone", 300,   1)]
        public async Task NothingAtTheEndOfAnAlias_IsForgottenInTime(String Target, Int32 AliasTTL, Int32 NegativeTTL)
        {

            var response = await AskTwice(AliasTTL, NegativeTTL, Target, Wait: TimeSpan.FromMilliseconds(1200));

            Assert.That(response.IsValid, Is.False, "the server is gone, and so is what it had said");

        }

        #endregion

        #region NothingAtTheEndOfAnAlias_IsNotAboutTheAlias()

        [Test]
        public async Task NothingAtTheEndOfAnAlias_IsNotAboutTheAlias()
        {

            var response = await AskTwice(300, 300, "gone", DNSResourceRecordTypes.CNAME);

            Assert.That(response.ResponseCode, Is.Not.EqualTo(DNSResponseCodes.NameError));

        }

        #endregion

    }

}
