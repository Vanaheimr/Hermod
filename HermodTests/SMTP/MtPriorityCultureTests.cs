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

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// An MT-PRIORITY is read and written as RFC 6710 §7 has it, priority-value =
    /// (["-"] NZDIGIT) / "0", with the ASCII hyphen-minus - under every culture the process runs
    /// in, those whose minus sign is U+2212 (sv-SE) or has a mark of direction before it (he-IL,
    /// fa-IR, ar-SA, ps-AF) included. The findings Q-5 and Q-6 of SMTPConformanceTests.
    /// </summary>
    [TestFixture]
    public class MtPriorityCultureTests
    {

        #region (private) helpers

        internal static readonly String[] Cultures = [ "", "en-US", "de-DE", "sv-SE", "he-IL", "fa-IR", "ar-SA", "ps-AF" ];

        /// <summary>
        /// What the action returns under the culture, the current one restored after.
        /// </summary>
        internal static T Under<T>(String Culture, Func<T> Action)
        {

            var current = CultureInfo.CurrentCulture;

            try
            {
                CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(Culture);
                return Action();
            }
            finally
            {
                CultureInfo.CurrentCulture = current;
            }

        }

        #endregion


        [TestCaseSource(nameof(Cultures))]
        [Test(Description = "RFC 6710 §4.1: \"the value of this parameter is the message priority\" - \"-3\" is -3, \"3\" is 3, under every culture (Q-5)")]
        public void A_priority_is_read_under_every_culture(String Culture)
        {

            Assert.Multiple(() => {
                Assert.That(Under(Culture, () => MtPriority.Parse("-3")),                                   Is.EqualTo((SByte) (-3)));
                Assert.That(Under(Culture, () => MtPriority.Parse("-9")),                                   Is.EqualTo((SByte) (-9)));
                Assert.That(Under(Culture, () => MtPriority.Parse("3")),                                    Is.EqualTo((SByte)   3));
                Assert.That(Under(Culture, () => MtPriority.ParseFromMailParams("SIZE=10 MT-PRIORITY=-4")), Is.EqualTo((SByte) (-4)));
            });

        }


        [TestCase("−" + "3")]
        [TestCase("‎-3")]
        [TestCase("؜-3")]
        [TestCase(" -3")]
        [Test(Description = "RFC 6710 §7: priority-value = ([\"-\"] NZDIGIT) / \"0\" - a minus sign of a culture, a mark of direction or a space is no part of it")]
        public void A_minus_sign_other_than_the_hyphen_minus_is_no_priority(String Value)
        {

            Assert.That(Under("sv-SE", () => MtPriority.Parse(Value)), Is.EqualTo(MtPriority.Default));

        }


        [TestCaseSource(nameof(Cultures))]
        [Test(Description = "RFC 6710 §7, RFC 5321 §4.1.2: esmtp-value = 1*(%d33-60 / %d62-126) - MAIL carries \"MT-PRIORITY=-3\" in ASCII under every culture (Q-6)")]
        public void A_priority_is_written_in_ASCII_under_every_culture(String Culture)
        {

            Assert.Multiple(() => {
                Assert.That(Under(Culture, () => MtPriority.Format(-3)),                                                         Is.EqualTo("-3"));
                Assert.That(Under(Culture, () => MtPriority.AppendMailFromParam("MAIL FROM:<a@b.example>", -3, true)),          Is.EqualTo("MAIL FROM:<a@b.example> MT-PRIORITY=-3"));
                Assert.That(Under(Culture, () => MtPriority.AppendMailFromParam("MAIL FROM:<a@b.example>",  9, true)),          Is.EqualTo("MAIL FROM:<a@b.example> MT-PRIORITY=9"));
            });

        }

    }

}
