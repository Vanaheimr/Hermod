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

using org.GraphDefined.Vanaheimr.Hermod.Channels;
using org.GraphDefined.Vanaheimr.Hermod.WebSocket;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.HTTP.WebSockets
{

    /// <summary>
    /// The upgrade request of a further channel of a channel session over HTTP (white paper "EVQI
    /// Transport", section 4.6): EVQI-Channel, EVQI-Session and EVQI-Ticket written and read back - and
    /// what is not as that section says refused.
    /// </summary>
    [TestFixture]
    [Category("Unit")]
    public class WebSocketChannelHelloTests
    {

        [Test]
        public void TheControlChannel_SaysNothingOfSessions()
        {

            var opening = new ChannelOpening("cs001", "tok-1", ChannelOptions.ForControl(), IsControl: true);

            Assert.Multiple(() => {
                Assert.That(WebSocketChannelHello.For(opening),             Is.Null);
                Assert.That(WebSocketChannelHello.Read(null, null, null),   Is.Null);
                Assert.That(WebSocketChannelHello.Read(null, "tok-1", null), Is.Null, "A session token alone makes no further channel.");
            });

        }

        [Test]
        public void AFurtherChannel_IsWrittenAndReadBack_TheTicketOnlyWherePrivileged()
        {

            var bulk        = WebSocketChannelHello.For(new ChannelOpening("cs001", "tok-1", new ChannelOptions("logs", ChannelClass.Bulk) { Representation = "cbor", Ticket = "t-1" }, IsControl: false))!;
            var privileged  = WebSocketChannelHello.For(new ChannelOpening("cs001", null,    new ChannelOptions("ops",  ChannelClass.Privileged) { Ticket = "t-2" },                IsControl: false))!;

            Assert.Multiple(() => {

                Assert.That(bulk.ChannelValue,        Is.EqualTo("logs; class=bulk; repr=cbor"));
                Assert.That(bulk.Session,             Is.EqualTo("tok-1"));
                Assert.That(bulk.Ticket,              Is.Null, "Only a privileged channel carries its ticket.");

                Assert.That(privileged.ChannelValue,  Is.EqualTo("ops; class=privileged; repr=json"));
                Assert.That(privileged.Session,       Is.Null);
                Assert.That(privileged.Ticket,        Is.EqualTo("t-2"));

                Assert.That(WebSocketChannelHello.Read(bulk.ChannelValue,       bulk.Session,       bulk.Ticket),       Is.EqualTo(bulk));
                Assert.That(WebSocketChannelHello.Read(privileged.ChannelValue, privileged.Session, privileged.Ticket), Is.EqualTo(privileged));

            });

        }

        [Test]
        public void TheParameters_AreReadInAnyOrder_WithAnyCase_AndWhatIsUnknownIsLeftAlone()
        {

            Assert.Multiple(() => {
                Assert.That(WebSocketChannelHello.Read(" live ;REPR=cbor; Class=realtime ;prio=u0", " tok ", null),
                            Is.EqualTo(new WebSocketChannelHello("live", ChannelClass.Realtime, "cbor", "tok")));
                Assert.That(WebSocketChannelHello.Read("live; class=realtime", null, null)!.Representation,
                            Is.EqualTo("json"), "A representation left out is JSON.");
            });

        }

        [TestCase("bad name; class=bulk",                null,  null,  "is not 1 to 64")]
        [TestCase("; class=bulk",                        null,  null,  "is not 1 to 64")]
        [TestCase("logs",                                null,  null,  "has no 'class'")]
        [TestCase("logs; class",                         null,  null,  "has no value")]
        [TestCase("logs; class=Bulk",                    null,  null,  "none of")]
        [TestCase("logs; class=bulk; class=realtime",    null,  null,  "'class' twice")]
        [TestCase("ctl; class=control",                  null,  null,  "A control channel's request")]
        [TestCase("logs; class=bulk; repr=xml",          null,  null,  "neither 'json' nor 'cbor'")]
        [TestCase("logs; class=bulk; repr=json; repr=json", null, null, "'repr' twice")]
        [TestCase("logs; class=bulk",                    "",    null,  "EVQI-Session")]
        [TestCase("logs; class=bulk",                    "a b", null,  "EVQI-Session")]
        [TestCase("logs; class=bulk",                    null,  "t",   "Only a privileged channel")]
        [TestCase("ops; class=privileged",               null,  "",    "EVQI-Ticket")]
        public void WhatIsNotAsSection4_6Says_IsRefused(String Channel, String? Session, String? Ticket, String Says)
        {

            var refused = Assert.Throws<FormatException>(() => WebSocketChannelHello.Read(Channel, Session, Ticket));

            Assert.That(refused!.Message, Does.Contain(Says));

        }

        [Test]
        public void ATokenLongerThanAllowed_IsRefused()
        {

            Assert.Multiple(() => {
                Assert.That(WebSocketChannelHello.Read("logs; class=bulk", new String('t', ChannelWire.MaxTokenLength), null)!.Session, Has.Length.EqualTo(ChannelWire.MaxTokenLength));
                Assert.That(() => WebSocketChannelHello.Read("logs; class=bulk", new String('t', ChannelWire.MaxTokenLength + 1), null), Throws.InstanceOf<FormatException>());
            });

        }

    }

}
