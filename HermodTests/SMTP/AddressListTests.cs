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

using System.Net;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The addresses an operator writes into the limits of the server: an IPv6 address has many
    /// texts, and every one of them is that address.
    /// </summary>
    [TestFixture]
    public sealed class AddressListTests
    {

        private const String RFC5952 = "RFC 5952, Abstract: \"all implementations must accept and be able to handle any legitimate RFC 4291 format\"; RFC 4291 §2.2: upper and lower case, leading zeros and \"::\" are forms of one address";

        private sealed class QuietLogger : ILogger
        {
            public void Log(LogLevel level, String message) { }
        }

        private static ConnectionTracker TrackerWith(String Address, Boolean Blocked)

            => new (new RateLimitConfig {
                        BlacklistedIps                = Blocked ? [ Address ] : [],
                        WhitelistedIps                = Blocked ? [] : [ Address ],
                        MaxConnectionsPerIp           = 0,
                        MaxAuthAttemptsPerIpPerHour   = 0,
                        MaxMessagesPerIpPerHour       = 0
                    },
                    new QuietLogger());


        [TestCase("2001:DB8::25",                              "2001:db8::25",  true)]
        [TestCase("2001:0db8:0000:0000:0000:0000:0000:0025",   "2001:db8::25",  true)]
        [TestCase("2001:db8:0:0::25",                          "2001:db8::25",  true)]
        [TestCase("2001:db8::0.0.0.37",                        "2001:db8::25",  true)]
        [TestCase("2001:db8::25",                              "2001:db8::25",  true)]
        [TestCase("2001:db8::25",                              "2001:db8::26",  false)]
        [TestCase("192.0.2.25",                                "192.0.2.25",    true)]
        [TestCase("192.0.2.25",                                "192.0.2.26",    false)]
        [Description(RFC5952 + " - a client the operator blocks is blocked in whatever form its address was written")]
        public void A_blocked_address_is_blocked_in_every_form_of_it(String Listed, String Client, Boolean Blocked)
        {

            using var tracker = TrackerWith(Listed, Blocked: true);

            Assert.That(tracker.CanConnect(System.Net.IPAddress.Parse(Client)) == RateLimitResult.Blacklisted, Is.EqualTo(Blocked));

        }

        [TestCase("2001:DB8::25",        "2001:db8::25",  true)]
        [TestCase("2001:db8:0:0::25",    "2001:db8::25",  true)]
        [TestCase("2001:db8::25",        "2001:db8::25",  true)]
        [TestCase("2001:db8::25",        "2001:db8::26",  false)]
        [TestCase("192.0.2.25",          "192.0.2.25",    true)]
        [Description(RFC5952 + " - a client the operator exempts from the limits is exempt from each of them")]
        public void An_exempted_address_is_exempted_in_every_form_of_it(String Listed, String Client, Boolean Exempted)
        {

            using var tracker = TrackerWith(Listed, Blocked: false);
            var       client  = System.Net.IPAddress.Parse(Client);

            Assert.Multiple(() => {
                Assert.That(tracker.CanConnect    (client) == RateLimitResult.Allowed,  Is.EqualTo(Exempted),  "connections");
                Assert.That(tracker.CanAttemptAuth(client),                             Is.EqualTo(Exempted),  "AUTH");
                Assert.That(tracker.CanSendMessage(client, false),                      Is.EqualTo(Exempted),  "messages");
            });

        }

    }

}
