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
using System.Text;
using System.Text.RegularExpressions;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The close delimiter of a DSN after the message it returns, or after its header: on a
    /// line of its own (RFC 2046 §5.1.1: "The boundary delimiter MUST occur at the beginning of
    /// a line, i.e., following a CRLF"), when the last line is a control character, a ZERO
    /// WIDTH SPACE or a SOFT HYPHEN with no CRLF after it - under every culture. The finding
    /// D-19 of SMTPConformanceTests.
    /// </summary>
    [TestFixture]
    public class DsnCloseDelimiterTests
    {

        #region (private) helpers

        private static readonly String[] Cultures = [ "", "en-US", "de-DE", "tr-TR" ];

        private const String Header = "From: <sender@client.example>\r\nTo: <a@remote.example>\r\nSubject: Report\r\n";

        private static readonly DateTimeOffset Arrival = new (2026, 12, 10, 9, 0, 0, TimeSpan.Zero);

        private static readonly DsnRecipient[] Failed = [ new DsnRecipient("a@remote.example", DsnAction.Failed, "5.1.1", DiagnosticCode: "smtp; 550 5.1.1 No such user") ];

        private static DsnGenerator Generator
            => new (new SMTPServerConfig { Hostname = "relay.hermod.test" });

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

        /// <summary>
        /// Whether the report ends with the returned text, a CRLF of its own when the text had
        /// none at its end, and the close delimiter on a line of its own.
        /// </summary>
        private static Boolean EndsWithTheCloseDelimiterAfter(String Report, String Returned)
        {

            var boundary = Regex.Match(Report, "boundary=\"?([^\";\\r\\n]+)\"?").Groups[1].Value;
            var ending   = Returned.EndsWith("\r\n", StringComparison.Ordinal) ? Returned : Returned + "\r\n";

            return boundary.Length > 0 &&
                   Report.EndsWith(ending + "--" + boundary + "--\r\n", StringComparison.Ordinal);

        }

        #endregion


        [TestCase("Report attached.\r\n\x1A",   TestName = "After a last line of a DOS end-of-file")]
        [TestCase("Report attached.\r\n\x1B",   TestName = "After a last line of an ESC")]
        [TestCase("Report attached.\r\n\x7F",   TestName = "After a last line of a DEL")]
        [TestCase("Report attached.\r\n​", TestName = "After a last line of a ZERO WIDTH SPACE")]
        [TestCase("Report attached.\r\n­", TestName = "After a last line of a SOFT HYPHEN")]
        [TestCase("Report attached.",           TestName = "After a last line of text without a CRLF")]
        [TestCase("Report attached.\r\n",       TestName = "After a message ending in a CRLF")]
        [TestCase("Report attached.\r\n\x1A\r\n", TestName = "After a DOS end-of-file on a line that ends in a CRLF")]
        public void The_close_delimiter_follows_the_returned_message_on_a_line_of_its_own(String Body)
        {

            var message = Header + "\r\n" + Body;

            var reports = UnderEveryCulture(() => Generator.Generate("sender@client.example", null, null, Arrival, message, Failed));
            var octets  = UnderEveryCulture(() => Encoding.UTF8.GetString(Generator.GenerateOctets("sender@client.example", null, null, Arrival, Encoding.UTF8.GetBytes(message), Failed)));

            Assert.Multiple(() => {
                Assert.That(reports.Select(report => EndsWithTheCloseDelimiterAfter(report, message)), Is.All.True, "Generate");
                Assert.That(octets. Select(report => EndsWithTheCloseDelimiterAfter(report, message)), Is.All.True, "GenerateOctets");
            });

        }

        [TestCase("\x1A",   TestName = "After a header whose last line is a DOS end-of-file")]
        [TestCase("​", TestName = "After a header whose last line is a ZERO WIDTH SPACE")]
        public void The_close_delimiter_follows_a_returned_header_on_a_line_of_its_own(String Last)
        {

            // A message with no empty line: all of it is its header, returned as such (RET=HDRS).
            var message = Header + Last;

            var reports = UnderEveryCulture(() => Generator.Generate("sender@client.example", null, DsnRet.Hdrs, Arrival, message, Failed));

            Assert.That(reports.Select(report => EndsWithTheCloseDelimiterAfter(report, message)), Is.All.True);

        }

    }

}
