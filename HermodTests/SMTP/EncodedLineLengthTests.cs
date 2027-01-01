/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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
    /// RFC 2047 §2: "While there is no limit to the length of a multiple-line header field, each line of a
    /// header field that contains one or more 'encoded-word's is limited to 76 characters."
    /// </summary>
    [TestFixture]
    public sealed class EncodedLineLengthTests
    {

        #region E-92: the comma behind a mailbox

        private static String[] LinesOfTo(Int32 Letters, String? Second)
        {

            var builder = new MimeMessageBuilder {
                              From     = new MailboxAddress(null, "a@example.org"),
                              Subject  = "lines",
                              Body     = new MimeTextPart("Hello.")
                          };

            builder.To.Add(new MailboxAddress("é" + new String('q', Letters), "to@example.org"));

            if (Second is not null)
                builder.To.Add(new MailboxAddress(null, Second));

            return [ .. Encoding.ASCII.GetString(builder.ToBytes()).Split("\r\n\r\n")[0].Split("\r\n").Where(line => line.Contains("=?")) ];

        }


        [Test(Description = "RFC 2047 §2: \"each line of a header field that contains one or more 'encoded-word's is limited to 76 characters\" - with the comma that separates this mailbox from the next")]
        public void A_line_with_an_encoded_word_has_76_characters_with_its_comma()
        {

            // Names of every length, so that one of them fills its line.
            var tooLong = Enumerable.Range(1, 60).SelectMany(letters => LinesOfTo(letters, "two@example.org")).Where(line => line.Length > 76).ToArray();

            Assert.That(tooLong, Is.Empty, String.Join("\n", tooLong.Select(line => $"{line.Length}: {line}")));

        }


        [Test(Description = "RFC 2047 §2: the same with one mailbox alone, which has no comma behind it")]
        public void A_line_with_an_encoded_word_has_76_characters()
        {

            var lines = Enumerable.Range(1, 60).SelectMany(letters => LinesOfTo(letters, null)).ToArray();

            Assert.Multiple(() => {
                Assert.That(lines.Length,                        Is.GreaterThanOrEqualTo(60));
                Assert.That(lines.Where(line => line.Length > 76), Is.Empty);
                Assert.That(lines.Max(line => line.Length),      Is.EqualTo(76), "a line that is full is among them");
            });

        }

        #endregion

    }

}
