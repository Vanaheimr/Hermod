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

using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// Who counts as one client where a limit is one per client: an IPv4 address, and the /64 of an
    /// IPv6 one. The finding L-6 of SMTPConformanceTests.
    /// </summary>
    [TestFixture]
    public class ConnectionTrackerTests
    {

        private sealed class QuietLogger : ILogger
        {
            public void Log(LogLevel level, String message) { }
        }

        /// <summary>
        /// Whether a client may do once what another has done as often as one client may.
        /// </summary>
        private static Boolean IsAllowed(String Limit, String First, String Second)
        {

            using var tracker = new ConnectionTracker(new RateLimitConfig {
                                                          MaxConnectionsPerIp           = Limit == "connections" ? 1 : 0,
                                                          MaxAuthAttemptsPerIpPerHour   = Limit == "AUTH"        ? 1 : 0,
                                                          MaxMessagesPerIpPerHour       = Limit == "messages"    ? 1 : 0
                                                      },
                                                      new QuietLogger());

            var first   = System.Net.IPAddress.Parse(First);
            var second  = System.Net.IPAddress.Parse(Second);

            switch (Limit)
            {

                case "connections":
                    tracker.RegisterConnection(first);
                    return tracker.CanConnect(second) == RateLimitResult.Allowed;

                case "AUTH":
                    tracker.RecordAuthFailure(first);
                    return tracker.CanAttemptAuth(second);

                default:
                    tracker.RecordMessage(first);
                    return tracker.CanSendMessage(second, false);

            }

        }


        [Test]
        [Description("L-6 - RFC 4291 §2.5.1: \"For all unicast addresses, except those that start with the binary value 000, Interface IDs are required to be 64 bits long\" - a host has all the addresses of its /64, and the next of them is the same client")]
        public void The_next_address_of_a_slash_64_is_the_same_client([Values("connections", "AUTH", "messages")] String Limit)
        {
            Assert.Multiple(() => {
                Assert.That(IsAllowed(Limit, "2001:db8:1:2::1", "2001:db8:1:2:a:b:c:d"),   Is.False,  "another address of the /64");
                Assert.That(IsAllowed(Limit, "2001:db8:1:2::1", "2001:db8:1:2::1"),        Is.False,  "the same address");
                Assert.That(IsAllowed(Limit, "192.0.2.25",      "::ffff:192.0.2.25"),      Is.False,  "an IPv4 address, mapped");
                Assert.That(IsAllowed(Limit, "192.0.2.25",      "192.0.2.25"),             Is.False,  "the same IPv4 address");
            });
        }


        [Test]
        [Description("L-6 - what is no address of the same /64 is another client, and so is each link-local address and each of Teredo (RFC 4380), which share their first 64 bits with other hosts")]
        public void Another_client_is_another_client([Values("connections", "AUTH", "messages")] String Limit)
        {
            Assert.Multiple(() => {
                Assert.That(IsAllowed(Limit, "2001:db8:1:2::1",             "2001:db8:1:3::1"),              Is.True,  "another /64");
                Assert.That(IsAllowed(Limit, "192.0.2.25",                  "192.0.2.26"),                   Is.True,  "the next IPv4 address");
                Assert.That(IsAllowed(Limit, "::ffff:192.0.2.25",           "::ffff:192.0.2.26"),            Is.True,  "the next IPv4 address, both mapped");
                Assert.That(IsAllowed(Limit, "fe80::1",                     "fe80::2"),                      Is.True,  "link-local");
                Assert.That(IsAllowed(Limit, "2001:0:c000:201::1",          "2001:0:c000:201::2"),           Is.True,  "Teredo");
                Assert.That(IsAllowed(Limit, "64:ff9b::c000:219",           "64:ff9b::c000:21a"),            Is.True,  "two IPv4 clients behind NAT64");
            });
        }


        [Test(Description = "L-6 - a connection that ends makes room for another one of the same /64")]
        public void A_connection_that_ends_makes_room_for_one_of_the_same_slash_64()
        {

            using var tracker = new ConnectionTracker(new RateLimitConfig { MaxConnectionsPerIp = 1 }, new QuietLogger());

            var first   = System.Net.IPAddress.Parse("2001:db8:1:2::1");
            var second  = System.Net.IPAddress.Parse("2001:db8:1:2::2");

            tracker.RegisterConnection(first);
            Assert.That(tracker.GetConnectionCount(second),  Is.EqualTo(1));
            Assert.That(tracker.CanConnect(second),          Is.Not.EqualTo(RateLimitResult.Allowed));

            tracker.UnregisterConnection(first);
            Assert.That(tracker.GetConnectionCount(second),  Is.Zero);
            Assert.That(tracker.CanConnect(second),          Is.EqualTo(RateLimitResult.Allowed));

        }

    }

}
