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

using System.Globalization;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The relational operators of <see cref="SimpleEMailAddress"/> order two addresses as
    /// CompareTo does, and so as Equals has them one mailbox or two (RFC 5321 §2.4: the
    /// local-part case-sensitive, the domain not) - under every culture. The finding E-37 of
    /// SMTPConformanceTests.
    /// </summary>
    [TestFixture]
    public class SimpleEMailAddressOrderTests
    {

        #region (private) helpers

        private static readonly String[] Cultures = [ "", "en-US", "de-DE", "tr-TR", "az-Latn-AZ" ];

        /// <summary>
        /// What the action returns under each of the cultures, the current one restored after.
        /// </summary>
        private static T[] UnderEveryCulture<T>(Func<T> Action)
        {

            var current = CultureInfo.CurrentCulture;

            try
            {
                return [ .. Cultures.Select(name => { CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(name); return Action(); }) ];
            }
            finally
            {
                CultureInfo.CurrentCulture = current;
            }

        }

        private static (Boolean Less, Boolean AtMost, Boolean Greater, Boolean AtLeast, Int32 Compared, Boolean Equal) Order(String A, String B)
        {
            var a = SimpleEMailAddress.Parse(A);
            var b = SimpleEMailAddress.Parse(B);
            return (a < b, a <= b, a > b, a >= b, Math.Sign(a.CompareTo(b)), a == b);
        }

        #endregion


        [TestCase("bob@MAIL.EXAMPLE",  "bob@mail.example")]
        [TestCase("bob@İNFO.example",  "bob@İNFO.example")]
        [TestCase("Smith@EXAMPLE.COM", "Smith@example.com")]
        public void One_mailbox_is_neither_less_nor_greater_than_itself_under_every_culture(String A, String B)
        {

            var ordered = UnderEveryCulture(() => Order(A, B));

            Assert.That(ordered, Is.All.EqualTo((false, true, false, true, 0, true)));

        }

        [TestCase("Smith@example.com",     "smith@example.com")]
        [TestCase("bo­b@example.com", "bob@example.com")]
        [TestCase("Ilse@example.com",      "ılse@example.com")]
        [TestCase("alice@example.com",     "bob@example.com")]
        [TestCase("bob@example.org",       "bob@example.com")]
        public void Two_mailboxes_are_ordered_by_the_operators_as_by_CompareTo_under_every_culture(String A, String B)
        {

            var ordered = UnderEveryCulture(() => Order(A, B));

            Assert.Multiple(() => {
                Assert.That(ordered.Select(o => o.Equal),                        Is.All.False);
                Assert.That(ordered.Select(o => o.Compared),                     Is.All.Not.EqualTo(0));
                Assert.That(ordered.Select(o => o.Less    == o.Compared < 0),    Is.All.True, "<");
                Assert.That(ordered.Select(o => o.Greater == o.Compared > 0),    Is.All.True, ">");
                Assert.That(ordered.Select(o => o.AtMost  == o.Compared < 0),    Is.All.True, "<=");
                Assert.That(ordered.Select(o => o.AtLeast == o.Compared > 0),    Is.All.True, ">=");
                Assert.That(ordered.Select(o => o.Compared).Distinct().Count(),  Is.EqualTo(1), "one order under every culture");
            });

        }

    }

}
