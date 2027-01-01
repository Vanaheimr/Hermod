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

using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The white space of a date-time that the obsolete syntax does not ask for: RFC 5322 §3.3 has
    /// time = time-of-day zone and zone = (FWS ( "+" / "-" ) 4DIGIT) / obs-zone, and §4.3 begins obs-zone
    /// with the letters of the zone; obs-day = [CFWS] 1*2DIGIT [CFWS] and obs-year = [CFWS] 2*DIGIT [CFWS]
    /// have theirs in brackets.
    /// </summary>
    [TestFixture]
    public sealed class ObsoleteDateSpacingTests
    {

        #region E-87: a date-time without the white space

        private static readonly DateTimeOffset Expected = new (1997, 11, 21, 9, 55, 6, TimeSpan.Zero);

        public static IEnumerable<TestCaseData> WithoutWhiteSpace()
        {

            static TestCaseData Case(String Date)
                => new TestCaseData(Date).SetName($"A date-time without the white space the obsolete syntax leaves out is read: {Date}");

            yield return Case("Fri, 21 Nov 1997 09:55:06GMT");
            yield return Case("21 Nov 97 04:55:06EST");
            yield return Case("21 Nov 97 09:55:06(comment)GMT");
            yield return Case("Fri, 21Nov1997 09:55:06 +0000");
            yield return Case("21Nov97 09:55:06 GMT");

            yield return Case("Fri, 21 Nov 1997 09:55:06 GMT");
            yield return Case("Fri,21 Nov 1997 04:55:06 -0500");

        }

        [TestCaseSource(nameof(WithoutWhiteSpace))]
        [Description("RFC 5322 §3.3: time = time-of-day zone, zone = (FWS ( \"+\" / \"-\" ) 4DIGIT) / obs-zone; §4.3: obs-day = [CFWS] 1*2DIGIT [CFWS], obs-year = [CFWS] 2*DIGIT [CFWS], obs-zone = \"UT\" / \"GMT\" / \"EST\" / ...; §4: the obsolete forms \"MUST be accepted and parsed by a conformant receiver\" - the time of the message, not midnight, and not no date at all")]
        public void A_date_time_without_the_white_space_the_obsolete_syntax_leaves_out_is_read(String Date)
        {

            var message = MimeMessage.Parse(Encoding.ASCII.GetBytes($"From: <alice@example.org>\r\nDate: {Date}\r\nSubject: spacing\r\n\r\nBody.\r\n"));

            Assert.That(message.Date?.ToUniversalTime(), Is.EqualTo(Expected));

        }

        #endregion

    }

}
