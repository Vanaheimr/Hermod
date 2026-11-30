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

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// <see cref="AddressLiteral"/>: the address literals of RFC 5321 §4.1.3, as its grammar has
    /// them - not as the platform reads an address. The findings S-59 and O-34 of
    /// SMTPConformanceTests.
    /// </summary>
    [TestFixture]
    public class AddressLiteralTests
    {

        [TestCase("[192.0.2.1]",                          "192.0.2.1")]
        [TestCase("[0.0.0.0]",                            "0.0.0.0")]
        [TestCase("[255.255.255.255]",                    "255.255.255.255")]
        [TestCase("[010.000.000.001]",                    "10.0.0.1")]
        [TestCase("[IPv6:2001:db8::1]",                   "2001:db8::1")]
        [TestCase("[ipv6:::1]",                           "::1")]
        [TestCase("[IPv6:::]",                            "::")]
        [TestCase("[IPv6:0:0:0:0:0:0:0:1]",               "::1")]
        [TestCase("[IPv6:2001:DB8:0:0:8:800:200C:417A]",  "2001:db8::8:800:200c:417a")]
        [TestCase("[IPv6:1:2:3:4:5:6::]",                 "1:2:3:4:5:6::")]
        [TestCase("[IPv6:::ffff:192.0.2.1]",              "::ffff:192.0.2.1")]
        [TestCase("[IPv6:::192.0.2.1]",                   "::192.0.2.1")]
        [TestCase("[IPv6:1:2:3:4:5:6:192.0.2.1]",         "1:2:3:4:5:6:192.0.2.1")]
        [TestCase("[IPv6:1:2:3:4::192.0.2.1]",            "1:2:3:4::192.0.2.1")]
        [TestCase("[IPv6:1::010.0.0.1]",                  "1::10.0.0.1")]
        [Description("RFC 5321 §4.1.3: IPv4-address-literal = Snum 3(\".\"  Snum), IPv6-address-literal = \"IPv6:\" IPv6-addr - and \"IPv6:\" without regard to case (RFC 5234 §2.3); a Snum with a leading zero is decimal")]
        public void An_address_literal_is_its_address(String Literal, String Address)
        {

            Assert.That(AddressLiteral.TryParse(Literal, out var address), Is.True);
            Assert.That(address, Is.EqualTo(System.Net.IPAddress.Parse(Address)));

        }

        [TestCase("[127.1]",                       Description = "two Snum")]
        [TestCase("[1.2.3]",                       Description = "three Snum")]
        [TestCase("[1.2.3.4.5]",                   Description = "five Snum")]
        [TestCase("[2130706433]",                  Description = "one number")]
        [TestCase("[0x7f.0.0.1]",                  Description = "hexadecimal")]
        [TestCase("[300.1.1.1]",                   Description = "a Snum above 255")]
        [TestCase("[1.2.3.0001]",                  Description = "a Snum of four digits")]
        [TestCase("[1..2.3]",                      Description = "an empty Snum")]
        [TestCase("[ 1.2.3.4]",                    Description = "a space")]
        [TestCase("[]",                            Description = "nothing")]
        [TestCase("[192.0.2.1",                    Description = "no closing bracket")]
        [TestCase("192.0.2.1",                     Description = "no brackets")]
        [TestCase("[::1]",                         Description = "IPv6 without \"IPv6:\"")]
        [TestCase("[IPv6:127.0.0.1]",              Description = "IPv4 after \"IPv6:\"")]
        [TestCase("[IPv6:1.2.3.4]",                Description = "IPv4 after \"IPv6:\"")]
        [TestCase("[IPv6:zz::1]",                  Description = "no hex digits")]
        [TestCase("[IPv6:12345::1]",               Description = "a group of five digits")]
        [TestCase("[IPv6:1:2:3:4:5:6:7]",          Description = "seven groups")]
        [TestCase("[IPv6:1:2:3:4:5:6:7:8:9]",      Description = "nine groups")]
        [TestCase("[IPv6:1:2:3:4:5:6:7::]",        Description = "seven groups and \"::\"")]
        [TestCase("[IPv6:1::2::3]",                Description = "two \"::\"")]
        [TestCase("[IPv6::::1]",                   Description = "\":::\"")]
        [TestCase("[IPv6::1]",                     Description = "a leading colon")]
        [TestCase("[IPv6:1::]:",                   Description = "after the bracket")]
        [TestCase("[IPv6:fe80::1%eth0]",           Description = "a zone")]
        [TestCase("[IPv6:1:2:3:4:5::192.0.2.1]",   Description = "five groups, \"::\" and IPv4")]
        [TestCase("[IPv6:1:2:3:4:5:192.0.2.1]",    Description = "five groups and IPv4")]
        [TestCase("[IPv6:::ffff:300.0.2.1]",       Description = "an IPv4 Snum above 255")]
        [TestCase("[IPv6:]",                       Description = "nothing after \"IPv6:\"")]
        [TestCase("[foo:bar]",                     Description = "a tag that is none")]
        [TestCase("[mail.example.org]",            Description = "a name")]
        [Description("RFC 5321 §4.1.3: what the grammar does not have is no address literal, however the platform would read it as an address")]
        public void What_is_no_address_literal(String Text)
        {

            Assert.That(AddressLiteral.TryParse(Text, out var address), Is.False);
            Assert.That(address, Is.Null);

        }

    }

}
