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
    /// RFC 2919 §6: "There is only one operation defined for list identifiers, that of case
    /// insensitive equality", and "The comparison operation MUST ignore any part of the List-Id
    /// header outside of the angle brackets" - ==, Equals, CompareTo, the relational operators
    /// and the hash code of a <see cref="ListId"/>, under every culture. The finding E-36 of
    /// SMTPConformanceTests.
    /// </summary>
    [TestFixture]
    public class ListIdEqualityTests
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

        private static (Boolean Operator, Boolean NotOperator, Boolean Equal, Boolean EqualObject, Int32 Compared, Boolean Less, Boolean AtMost, Boolean Greater, Boolean AtLeast, Boolean SameHash, Int32 InASet) Compare(String A, String B)
        {
            var a = ListId.Parse(A)!;
            var b = ListId.Parse(B)!;
            return (a == b, a != b, a.Equals(b), a.Equals((Object) b), Math.Sign(a.CompareTo(b)),
                    a < b, a <= b, a > b, a >= b, a.GetHashCode() == b.GetHashCode(), new HashSet<ListId>([ a, b ]).Count);
        }

        #endregion


        [TestCase("<dev.lists.example.org>",                     "<Dev.Lists.EXAMPLE.org>")]
        [TestCase("<info.lists.example.org>",                    "<INFO.LISTS.EXAMPLE.ORG>")]
        [TestCase("Hermod developers <dev.lists.example.org>",   "<dev.lists.example.org>")]
        [TestCase("Hermod developers <dev.lists.example.org>",   "\"Developers of Hermod\" <DEV.lists.example.org>")]
        [TestCase("dev.lists.example.org",                       "Hermod developers <dev.lists.example.org>")]
        public void Two_List_Id_fields_with_one_identifier_in_any_case_are_one_list_under_every_culture(String A, String B)
        {

            var compared = UnderEveryCulture(() => Compare(A, B));

            Assert.That(compared, Is.All.EqualTo((true, false, true, true, 0, false, true, false, true, true, 1)));

        }

        [TestCase("<dev.lists.example.org>",  "<users.lists.example.org>")]
        [TestCase("<dev.lists.example.org>",  "<dev.lists.example.net>")]
        public void Two_identifiers_that_differ_in_more_than_case_are_two_lists_under_every_culture(String A, String B)
        {

            var compared = UnderEveryCulture(() => Compare(A, B));

            Assert.Multiple(() => {
                Assert.That(compared.Select(c => c.Operator),                   Is.All.False);
                Assert.That(compared.Select(c => c.NotOperator),                Is.All.True);
                Assert.That(compared.Select(c => c.Equal),                      Is.All.False);
                Assert.That(compared.Select(c => c.Compared),                   Is.All.Not.EqualTo(0));
                Assert.That(compared.Select(c => c.Less    == c.Compared < 0),  Is.All.True, "<");
                Assert.That(compared.Select(c => c.Greater == c.Compared > 0),  Is.All.True, ">");
                Assert.That(compared.Select(c => c.AtMost  == c.Compared < 0),  Is.All.True, "<=");
                Assert.That(compared.Select(c => c.AtLeast == c.Compared > 0),  Is.All.True, ">=");
                Assert.That(compared.Select(c => c.InASet),                     Is.All.EqualTo(2));
            });

        }

        [Test]
        public void The_name_and_the_identifier_are_kept_as_written()
        {

            var listId = ListId.Parse("Hermod developers <Dev.Lists.EXAMPLE.org>")!;

            Assert.Multiple(() => {
                Assert.That(listId.Name,           Is.EqualTo("Hermod developers"));
                Assert.That(listId.Identification, Is.EqualTo("Dev.Lists.EXAMPLE.org"));
                Assert.That(listId.Value,          Is.EqualTo("Hermod developers <Dev.Lists.EXAMPLE.org>"));
            });

        }

    }

}
