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
    /// What MimeMessageBuilder writes into a header when the text it is given is unusual: text
    /// that looks like an encoded word, white space where a line is folded, an address whose
    /// dots are not where a dot-atom has them, a Content-Description that is not US-ASCII.
    /// </summary>
    [TestFixture]
    public class MimeHeaderWritingTests
    {

        #region Setup

        private static MimeMessageBuilder Builder(String           Subject   = "A subject",
                                                  MailboxAddress?  To        = null,
                                                  String?          Further   = null)
        {

            var builder = new MimeMessageBuilder {
                              From     = new MailboxAddress("Mary Smith", "mary@example.net"),
                              Subject  = Subject,
                              Body     = new MimeTextPart("Hello.\r\n")
                          };

            builder.To.Add(To ?? new MailboxAddress(null, "john@example.org"));

            if (Further is not null)
                builder.Headers.Add(("X-Further", Further));

            return builder;

        }

        /// <summary>
        /// The lines of the field as it is written, without its name.
        /// </summary>
        private static String[] Lines(MimeMessageBuilder Builder, String Name)
        {

            var header = Encoding.ASCII.GetString(Builder.ToBytes()).Split("\r\n\r\n")[0].Split("\r\n");
            var start  = Array.FindIndex(header, line => line.StartsWith(Name + ":", StringComparison.Ordinal));

            return [ header[start][(Name.Length + 1)..], .. header.Skip(start + 1).TakeWhile(line => line.StartsWith(' ') || line.StartsWith('\t')) ];

        }

        #endregion


        #region Text that looks like an encoded word

        [TestCase("The pattern =?foo?= in a header",               true)]
        [TestCase("How to write =?UTF-8?Q?=C3=A4?= in a subject",  true)]
        [TestCase("=?iso-8859-1?q?this is no encoded word?=",      true)]
        [TestCase("What does x =? y mean?",                        false)]
        [TestCase("Is a==b?=c or not =?",                          false)]
        public void A_subject_that_looks_like_an_encoded_word_is_written_as_encoded_words(String Subject, Boolean Encoded)
        {

            var builder = Builder(Subject);

            Assert.Multiple(() => {
                Assert.That(String.Concat(Lines(builder, "Subject")).Contains("=?UTF-8?Q?=3D=3F", StringComparison.Ordinal) ||
                            String.Concat(Lines(builder, "Subject")).Contains("_=3D=3F",          StringComparison.Ordinal),  Is.EqualTo(Encoded));
                Assert.That(MimeMessage.Parse(builder.ToBytes()).Subject,                                                     Is.EqualTo(Subject));
            });

        }

        [TestCase("John =?foo?= Doe")]
        [TestCase("=?UTF-8?Q?J=C3=B6rg?=")]
        [TestCase("John =? Doe")]
        public void A_display_name_that_looks_like_an_encoded_word_is_read_as_it_was_given(String Name)
        {

            var mailbox = new MailboxAddress(Name, "john@example.org");

            Assert.That(MimeMessage.Parse(Builder(To: mailbox).ToBytes()).To, Is.EqualTo(new[] { mailbox }));

        }

        #endregion

        #region A folded line of white space and nothing else

        public static IEnumerable<TestCaseData> TextsWithSpaces()
        {
            yield return new TestCaseData(new String('x', 69) + " ").                                             SetArgDisplayNames("a space at the end");
            yield return new TestCaseData(new String('x', 69) + "  " + new String('y', 77)).                      SetArgDisplayNames("two spaces");
            yield return new TestCaseData(new String('x', 60) + new String(' ', 90) + "y").                       SetArgDisplayNames("ninety spaces");
            yield return new TestCaseData(new String('x', 69) + " \t " + new String('y', 77)).                    SetArgDisplayNames("a tab between two spaces");
            yield return new TestCaseData("Two  spaces and  two more").                                           SetArgDisplayNames("a short line");
            yield return new TestCaseData(new String('x', 1100) + "  " + new String('y', 1100) + "  z").          SetArgDisplayNames("words too long for a line");
        }

        [TestCaseSource(nameof(TextsWithSpaces))]
        public void No_line_of_a_folded_field_is_white_space_alone(String Text)
        {

            var builder = Builder(Text, Further: Text);

            Assert.Multiple(() => {
                foreach (var name in new[] { "Subject", "X-Further" })
                    Assert.That(Lines(builder, name).Where(String.IsNullOrWhiteSpace), Is.Empty, name);
                Assert.That(MimeMessage.Parse(builder.ToBytes()).Subject,              Is.EqualTo(Text.Trim()));
            });

        }

        [TestCase("")]
        [TestCase(" ")]
        public void A_subject_of_nothing_is_still_a_field(String Subject)

            => Assert.That(Lines(Builder(Subject), "Subject"), Has.Length.EqualTo(1));

        #endregion

        #region An address whose dots are no dot-atom

        // RFC 5322 §3.4.1: local-part = dot-atom / quoted-string / obs-local-part.
        [TestCase("john..doe@example.org",       " \"john..doe\"@example.org")]
        [TestCase(".john@example.org",           " \".john\"@example.org")]
        [TestCase("john.@example.org",           " \"john.\"@example.org")]
        [TestCase("john.doe@example.org",        " john.doe@example.org")]
        [TestCase("\"john..doe\"@example.org",   " \"john..doe\"@example.org")]
        [TestCase("\"john \\\"x\\\"\"@example.org", " \"john \\\"x\\\"\"@example.org")]
        public void A_local_part_that_is_no_dot_atom_is_written_in_quotes(String Address, String Written)

            => Assert.That(Lines(Builder(To: new MailboxAddress(null, Address)), "To"), Is.EqualTo(new[] { Written }));

        [TestCase("john@example..org")]
        [TestCase("john@.example.org")]
        [TestCase("\"john\"doe\"@example.org")]
        [TestCase("\"john\"@example..org")]
        public void An_address_that_is_none_in_any_way_is_refused(String Address)

            => Assert.That(() => Builder(To: new MailboxAddress(null, Address)).ToBytes(), Throws.ArgumentException);

        #endregion

        #region A Content-Description

        [Test]
        public void A_description_is_written_in_ASCII_and_read_decoded()
        {

            var part = new EMailBodypart(_ => new MailContentType(MailContentTypes.text_plain), ContentDescription: "Grüße aus Köln", Content: [ "Text." ]);

            Assert.Multiple(() => {
                Assert.That(String.Join("\r\n", part.ToText()).All(Char.IsAscii),  Is.True);
                Assert.That(part.ContentDescription,                               Is.EqualTo("Grüße aus Köln"));
            });

        }

        [Test]
        public void A_description_with_a_line_break_is_refused()

            => Assert.That(() => new EMailBodypart(_ => new MailContentType(MailContentTypes.text_plain), ContentDescription: "A\r\nX-Injected: yes", Content: [ "Text." ]),
                           Throws.ArgumentException);

        #endregion

    }

}
