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

using NUnit.Framework;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod.Channels;
using org.GraphDefined.Vanaheimr.Hermod.SSH;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SSH.Tests
{

    /// <summary>
    /// The HELLO of a further channel of a channel session over SSH (white paper "EVQI Transport",
    /// section 4.9): "evqiChannel", "evqiSession" and "evqiTicket" written and read back - and what is
    /// not as that section says refused.
    /// </summary>
    [TestFixture]
    [Category("Unit")]
    public class SshChannelHelloTests
    {

        private static SshMessageHello Hello(JObject Properties)
            => SshMessageHello.Parse(SshMessageHello.Create([ "ocpp2.1" ], null, Properties).ToBytes());


        [Test]
        public void TheControlChannel_SaysNothingOfSessions()
        {

            var opening = new ChannelOpening("cs001", "tok-1", ChannelOptions.ForControl(), IsControl: true);

            Assert.Multiple(() => {
                Assert.That(SshChannelHello.For(opening),                              Is.Null);
                Assert.That(SshChannelHello.Read(Hello(new JObject { ["a"] = 1 })),     Is.Null);
                Assert.That(SshChannelHello.Read(Hello(new JObject { ["evqiSession"] = "tok-1" })), Is.Null, "A session token alone makes no further channel.");
            });

        }

        [Test]
        public void AFurtherChannel_IsWrittenAndReadBack_TheTicketOnlyWherePrivileged()
        {

            var bulk        = new ChannelOpening("cs001", "tok-1", new ChannelOptions("logs", ChannelClass.Bulk) { Representation = "cbor", Ticket = "t-1" }, IsControl: false);
            var privileged  = new ChannelOpening("cs001", null,    new ChannelOptions("ops",  ChannelClass.Privileged) { Ticket = "t-2" },                IsControl: false);

            var bulkJSON    = SshChannelHello.For(bulk)!.AddTo(new JObject { ["networkingNodeId"] = "lc1" });
            var opsJSON     = SshChannelHello.For(privileged)!.AddTo(null);

            Assert.Multiple(() => {

                Assert.That(bulkJSON["networkingNodeId"]!.Value<String>(),     Is.EqualTo("lc1"));
                Assert.That(JToken.DeepEquals(bulkJSON["evqiChannel"],
                                              new JObject { ["name"] = "logs", ["class"] = "bulk", ["repr"] = "cbor" }), Is.True, bulkJSON.ToString());
                Assert.That(bulkJSON["evqiSession"]!.Value<String>(),          Is.EqualTo("tok-1"));
                Assert.That(bulkJSON.ContainsKey("evqiTicket"),                Is.False, "Only a privileged channel carries its ticket.");

                Assert.That(opsJSON.ContainsKey("evqiSession"),                Is.False);
                Assert.That(opsJSON["evqiTicket"]!.Value<String>(),            Is.EqualTo("t-2"));

                Assert.That(SshChannelHello.Read(Hello(bulkJSON)),             Is.EqualTo(new SshChannelHello("logs", ChannelClass.Bulk,       "cbor", "tok-1", null)));
                Assert.That(SshChannelHello.Read(Hello(opsJSON)),              Is.EqualTo(new SshChannelHello("ops",  ChannelClass.Privileged, "json", null,    "t-2")));

            });

        }

        [Test]
        public void ARepresentationLeftOut_IsJSON()
        {
            Assert.That(SshChannelHello.Read(Hello(new JObject { ["evqiChannel"] = new JObject { ["name"] = "live", ["class"] = "realtime" } }))!.Representation,
                        Is.EqualTo("json"));
        }

        [TestCase("""{ "evqiChannel": "logs" }""",                                                         "not an object")]
        [TestCase("""{ "evqiChannel": { "class": "bulk" } }""",                                            "no 'name'")]
        [TestCase("""{ "evqiChannel": { "name": "bad name", "class": "bulk" } }""",                        "is not 1 to 64")]
        [TestCase("""{ "evqiChannel": { "name": "logs" } }""",                                             "no 'class'")]
        [TestCase("""{ "evqiChannel": { "name": "logs", "class": "Bulk" } }""",                            "none of")]
        [TestCase("""{ "evqiChannel": { "name": "ctl",  "class": "control" } }""",                         "A control channel's HELLO")]
        [TestCase("""{ "evqiChannel": { "name": "logs", "class": "bulk", "repr": "xml" } }""",             "neither 'json' nor 'cbor'")]
        [TestCase("""{ "evqiChannel": { "name": "logs", "class": "bulk", "repr": 1 } }""",                 "evqiChannel.repr")]
        [TestCase("""{ "evqiChannel": { "name": "logs", "class": "bulk" }, "evqiSession": "" }""",         "evqiSession")]
        [TestCase("""{ "evqiChannel": { "name": "logs", "class": "bulk" }, "evqiTicket": "t" }""",         "Only a privileged channel")]
        public void WhatIsNotAsSection4_9Says_IsRefused(String JSON, String Says)
        {

            var refused = Assert.Throws<SshMessageProtocolException>(() => SshChannelHello.Read(Hello(JObject.Parse(JSON))));

            Assert.That(refused!.Message, Does.Contain(Says));

        }

        [Test]
        public void ChannelNames_AreLettersDigitsDotsUnderscoresAndDashes_UpTo64()
        {
            Assert.Multiple(() => {
                Assert.That(SshChannelHello.IsValidName("live-2.a_b"),         Is.True);
                Assert.That(SshChannelHello.IsValidName(new String('a', 64)),  Is.True);
                Assert.That(SshChannelHello.IsValidName(new String('a', 65)),  Is.False);
                Assert.That(SshChannelHello.IsValidName(""),                   Is.False);
                Assert.That(SshChannelHello.IsValidName("l\u00f6gs"),          Is.False);
                Assert.That(SshChannelHello.IsValidName("a\u001fb"),           Is.False);
            });
        }

    }

}
