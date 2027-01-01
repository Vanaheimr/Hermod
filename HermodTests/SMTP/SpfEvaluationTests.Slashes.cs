/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    // A slash in the domain-spec of a mechanism, and the dual-cidr-length behind it.
    public partial class SpfEvaluationTests
    {

        [TestCase("a:foo:bar/baz.spec.test",        "foo:bar/baz.spec.test",   Client,         SPFResult.Pass)]
        [TestCase("mx:foo:bar/baz.spec.test",       "foo:bar/baz.spec.test",   Client,         SPFResult.Pass)]
        [TestCase("a:0/26.2.0.192.spec.test/24",    "0/26.2.0.192.spec.test",  "192.0.2.77",   SPFResult.Pass)]
        [TestCase("a:host.spec.test/24",            "host.spec.test",          "192.0.2.77",   SPFResult.Pass)]
        [TestCase("a:host.spec.test/24//64",        "host.spec.test",          "192.0.2.77",   SPFResult.Pass)]
        [TestCase("a:host.spec.test//64",           "host.spec.test",          Client,         SPFResult.Pass)]
        [TestCase("a:host.spec.test",               "host.spec.test",          "192.0.2.77",   SPFResult.Fail)]
        [TestCase("a:host.spec.test/33",            "host.spec.test",          Client,         SPFResult.PermError)]
        [TestCase("a:host.spec.test/024",           "host.spec.test",          Client,         SPFResult.PermError)]
        [TestCase("a:host.spec.test/abc",           "host.spec.test",          Client,         SPFResult.PermError)]
        [TestCase("a:host.spec.test/",              "host.spec.test",          Client,         SPFResult.PermError)]
        [Description("RFC 7208 §5.3: a = \"a\" [ \":\" domain-spec ] [ dual-cidr-length ]; §7.1: macro-literal = %x21-24 / %x26-7E - \"/\" among them, and a dual-cidr-length is \"/\" and digits at the end")]
        public async Task A_slash_is_one_of_the_name_unless_a_length_ends_the_argument(String Mechanism, String Name, String ClientAddress, SPFResult Expected)
        {

            var dns = new ZoneDNS().Txt("spec.test", $"v=spf1 {Mechanism} -all").
                                    Add(Name, DNSResourceRecordTypes.A,  new A (DomainName.Parse("host.spec.test"), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), IPv4Address.Parse(Client))).
                                    Add(Name, DNSResourceRecordTypes.MX, new MX(DomainName.Parse("host.spec.test"), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), 10, DomainName.Parse("mx.spec.test"))).
                                    A  ("mx.spec.test", Client);

            Assert.That(await CheckHost(dns, "spec.test", ClientAddress), Is.EqualTo(Expected), String.Join(", ", dns.Queried));

        }

    }

}
