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

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.Channels
{

    /// <summary>
    /// How a further channel says what it is on the wire, in every binding: its name, its class, its
    /// representation - and the books a server keeps it on.
    /// </summary>
    [TestFixture]
    [Category("Unit")]
    public class ChannelWireTests
    {

        [Test]
        public void ChannelNames_AreLettersDigitsDotsUnderscoresAndDashes_UpTo64()
        {
            Assert.Multiple(() => {
                Assert.That(ChannelWire.IsValidName("live-2.a_b"),         Is.True);
                Assert.That(ChannelWire.IsValidName(new String('a', 64)),  Is.True);
                Assert.That(ChannelWire.IsValidName(new String('a', 65)),  Is.False);
                Assert.That(ChannelWire.IsValidName(""),                   Is.False);
                Assert.That(ChannelWire.IsValidName(null),                 Is.False);
                Assert.That(ChannelWire.IsValidName("l\u00f6gs"),          Is.False);
                Assert.That(ChannelWire.IsValidName("a\u001fb"),           Is.False);
                Assert.That(ChannelWire.IsValidName("a;b"),                Is.False);
            });
        }

        [Test]
        public void EveryClass_HasANameOnTheWire_AndIsReadBackFromIt()
        {

            foreach (var @class in Enum.GetValues<ChannelClass>())
            {
                Assert.That(ChannelWire.TryParseClass(ChannelWire.NameOf(@class), out var read), Is.True);
                Assert.That(read, Is.EqualTo(@class));
            }

            Assert.Multiple(() => {
                Assert.That(ChannelWire.NameOf(ChannelClass.Bulk),                Is.EqualTo("bulk"));
                Assert.That(ChannelWire.TryParseClass("Bulk", out _),             Is.False, "Names on the wire are lower case.");
                Assert.That(ChannelWire.TryParseClass(null,   out _),             Is.False);
                Assert.That(() => ChannelWire.NameOf((ChannelClass) 99),           Throws.InstanceOf<ArgumentOutOfRangeException>());
            });

        }

        [Test]
        public void ARepresentation_IsJSONOrCBOR()
        {
            Assert.Multiple(() => {
                Assert.That(ChannelWire.IsRepresentation("json"),  Is.True);
                Assert.That(ChannelWire.IsRepresentation("cbor"),  Is.True);
                Assert.That(ChannelWire.IsRepresentation("JSON"),  Is.False);
                Assert.That(ChannelWire.IsRepresentation(null),    Is.False);
            });
        }

        [Test]
        public void AFurtherChannel_IsOnBooksOfItsOwn_TheControlChannelOnTheIdentitys()
        {
            Assert.Multiple(() => {
                Assert.That(ChannelWire.BooksOf("cs001", null),    Is.EqualTo("cs001"));
                Assert.That(ChannelWire.BooksOf("cs001", "logs"),  Is.EqualTo("cs001\u001flogs"));
                Assert.That(ChannelWire.BooksOf("cs001", "logs"),  Is.Not.EqualTo(ChannelWire.BooksOf("cs001", "reports")));
            });
        }

    }

}
