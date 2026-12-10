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
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The "simple" body canonicalization (RFC 6376 §3.4.3) of a body whose last line is a
    /// character of no weight in a collation - a control character, text by RFC 5322 §3.5, or a
    /// zero-width character: a line like any other, under every culture. The verifier, the
    /// signer and the ARC validator and sealer canonicalize with it. The findings V-43, P-7 and
    /// A-13 of SMTPConformanceTests.
    /// </summary>
    [TestFixture]
    public class DkimSimpleBodyTests
    {

        #region (private) helpers

        private sealed class QuietLogger : ILogger
        {
            public void Log(LogLevel level, String message) { }
        }

        private static readonly String[] Cultures = [ "", "en-US", "de-DE", "tr-TR" ];

        /// <summary>
        /// What the action returns under each of the cultures, the current one restored after.
        /// </summary>
        private static String[] UnderEveryCulture(Func<String> Action)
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

        #endregion


        [TestCase("Report attached.\r\n\x1A\r\n",          "Report attached.\r\n\x1A\r\n",  TestName = "A last line of a DOS end-of-file is kept")]
        [TestCase("Report attached.\r\n\x1B\r\n",          "Report attached.\r\n\x1B\r\n",  TestName = "A last line of an ESC is kept")]
        [TestCase("Report attached.\r\n\x7F\r\n",          "Report attached.\r\n\x7F\r\n",  TestName = "A last line of a DEL is kept")]
        [TestCase("Report attached.\r\n​\r\n",        "Report attached.\r\n​\r\n", TestName = "A last line of a ZERO WIDTH SPACE is kept")]
        [TestCase("Report attached.\r\n­\r\n",        "Report attached.\r\n­\r\n", TestName = "A last line of a SOFT HYPHEN is kept")]
        [TestCase("Report attached.\r\n\x1A\r\n\r\n\r\n",  "Report attached.\r\n\x1A\r\n",  TestName = "A last line of a DOS end-of-file keeps its CRLF when empty lines follow it")]
        [TestCase("Report attached.\r\n\x1A",              "Report attached.\r\n\x1A\r\n",  TestName = "A last line of a DOS end-of-file without CRLF gets one")]
        [Test(Description = "RFC 6376 §3.4.3: \"The \"simple\" body canonicalization algorithm ignores all empty lines at the end of the message body. An empty line is a line of zero length after removal of the line terminator\", \"It makes no other changes to the message body\" - a last line of a character of no weight in a collation is no empty line, under every culture")]
        public void A_last_line_of_no_weight_is_a_line(String Body, String Canonicalized)
        {

            Assert.That(UnderEveryCulture(() => DkimCanonicalization.CanonicalizeBody(Body, "simple")),
                        Is.All.EqualTo(Canonicalized));

        }


        [TestCase("Report attached.\r\n\r\n\r\n",  "Report attached.\r\n", TestName = "Empty lines at the end are ignored")]
        [TestCase("Report attached.",              "Report attached.\r\n", TestName = "A body without CRLF at its end gets one")]
        [TestCase("",                              "\r\n",                 TestName = "An empty body is one CRLF")]
        [TestCase("\r\n\r\n",                      "\r\n",                 TestName = "A body of empty lines is one CRLF")]
        [Test(Description = "RFC 6376 §3.4.3: \"converts \"*CRLF\" at the end of the body to a single \"CRLF\"\"; \"a completely empty or missing body is canonicalized as a single \"CRLF\"\" - as before")]
        public void Empty_lines_at_the_end_are_one_CRLF(String Body, String Canonicalized)
        {

            Assert.That(UnderEveryCulture(() => DkimCanonicalization.CanonicalizeBody(Body, "simple")),
                        Is.All.EqualTo(Canonicalized));

        }


        [TestCase("relaxed/simple")]
        [TestCase("simple/simple")]
        [Test(Description = "RFC 6376 §3.4.3, §3.5: the signer hashes a body \"simple\" whose last line is a DOS end-of-file as it is - the bh= is the SHA-256 of the body itself")]
        public void The_signer_hashes_a_last_line_of_a_control_character_as_it_is(String Canonicalization)
        {

            using var rsa    = RSA.Create(2048);
            var       signer = new DkimSigner(new DkimConfig {
                                                  Domain           = "hermod.test",
                                                  Selector         = "test",
                                                  PrivateKeyPem    = rsa.ExportPkcs8PrivateKeyPem(),
                                                  SignedHeaders    = "from:to:subject",
                                                  Canonicalization = Canonicalization
                                              },
                                              new QuietLogger());

            var body     = "Report attached.\r\n\x1A\r\n";
            var signed   = signer.SignMessage("From: <news@hermod.test>\r\nTo: <you@outbound.test>\r\nSubject: simple\r\n\r\n" + body);
            var field    = signed[..signed.IndexOf("\r\nFrom:", StringComparison.Ordinal)].Replace("\r\n", "");
            var bh       = Regex.Replace(Regex.Match(field, @";\s*bh=([^;]*)").Groups[1].Value, @"\s+", "");

            Assert.That(bh, Is.EqualTo(Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(body)))), signed);

        }

    }

}
