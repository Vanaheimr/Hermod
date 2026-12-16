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

using NetAddress = System.Net.IPAddress;

using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// SMTPSession.IsOwnAddress: which addresses are the server's own, for the domain literals
    /// of RFC 1123 §5.2.17 - the one a client reached it on, and those it is configured to
    /// listen on, but for the wildcards. The finding S-86 of SMTPConformanceTests.
    /// </summary>
    [TestFixture]
    public class SMTPSessionOwnAddressTests
    {

        [TestCase("127.0.0.1",         "127.0.0.1",         "",                        true,   Description = "the address the client reached")]
        [TestCase("::ffff:127.0.0.1",  "127.0.0.1",         "",                        true,   Description = "the same address, mapped into IPv6")]
        [TestCase("127.0.0.1",         "::ffff:127.0.0.1",  "",                        true,   Description = "an IPv4 client of a dual-mode socket")]
        [TestCase("fe80::1",           "fe80::1%3",         "",                        true,   Description = "a link-local address, with its scope and without")]
        [TestCase("192.0.2.7",         "127.0.0.1",         "192.0.2.7",               true,   Description = "an address the server listens on")]
        [TestCase("2001:db8::7",       "127.0.0.1",         "0.0.0.0,::,2001:db8::7",  true,   Description = "an address the server listens on, beside the wildcards")]
        [TestCase("192.0.2.7",         "127.0.0.1",         "0.0.0.0",                 false,  Description = "the wildcard is no address of the server's")]
        [TestCase("0.0.0.0",           "127.0.0.1",         "0.0.0.0",                 false,  Description = "the wildcard names no host")]
        [TestCase("::",                "::1",               "::",                      false,  Description = "the IPv6 wildcard names no host")]
        [TestCase("192.0.2.1",         null,                "",                        false,  Description = "no address known")]
        [TestCase("127.0.0.1",         "192.0.2.7",         "192.0.2.8",               false,  Description = "another address")]
        public void An_address_is_the_servers_own(String Address, String? ServerAddress, String ListenAddresses, Boolean Own)

            => Assert.That(SMTPSession.IsOwnAddress(NetAddress.Parse(Address),
                                                    ServerAddress is null ? null : NetAddress.Parse(ServerAddress),
                                                    ListenAddresses.Split(',', StringSplitOptions.RemoveEmptyEntries).Select(NetAddress.Parse)),
                           Is.EqualTo(Own));

    }

}
