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
    /// What <see cref="MimeMessage"/> gives a mail program to show and to save: every text of a
    /// multipart/mixed, in the body or beside it (RFC 2049 §2), and the file name of an attachment without
    /// the directories it may seem to have (RFC 2183 §2.3).
    /// </summary>
    [TestFixture]
    public sealed class ShownAndSavedPartsTests
    {

        private static MimeMessage Parsed(String Message)
            => MimeMessage.Parse(Encoding.ASCII.GetBytes($"From: mary@example.net\r\nSubject: Hi\r\nMIME-Version: 1.0\r\n{Message}"));

        private static String Multipart(String SubType, String Boundary, params String[] Parts)
            => $"Content-Type: multipart/{SubType}; boundary={Boundary}\r\n\r\n" +
               String.Concat(Parts.Select(part => $"--{Boundary}\r\n{part}\r\n")) +
               $"--{Boundary}--\r\n";


        #region E-60: the second text of a multipart/mixed

        private const String First   = "Content-Type: text/plain\r\n\r\nThe message.";
        private const String Footer  = "Content-Type: text/plain\r\n\r\n-- \r\nThe footer of the list.";
        private const String Html    = "Content-Type: text/html\r\n\r\n<p>The message.</p>";
        private const String Picture = "Content-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo=";

        public static IEnumerable<TestCaseData> MessagesWithTexts()
        {

            static TestCaseData Case(String Message, String[] Texts, String What, Boolean Open)
            {
                var testCase = new TestCaseData(Message, Texts).SetName($"Every text of a multipart/mixed is shown or listed: {What}");
                return Open ? testCase : testCase;
            }

            String[] messageAndFooter = [ "The message.", "The footer of the list." ];

            yield return Case(Multipart("mixed", "m", First, Footer),                                                    messageAndFooter,     "the footer of a mailing list",                     true);
            yield return Case(Multipart("mixed", "m", First, Picture, Footer),                                           messageAndFooter,     "a text after a picture",                           true);
            yield return Case(Multipart("mixed", "m", Multipart("alternative", "a", First, Html), Footer),               messageAndFooter,     "the footer after a text in two versions",          true);
            yield return Case(Multipart("mixed", "m", Html, Html.Replace("message", "footer")),                          [ "The message.", "The footer." ], "two in HTML",                         true);
            yield return Case(Multipart("x-unknown", "m", First, Footer),                                                messageAndFooter,     "two texts of a multipart of an unknown subtype",   true);
            yield return Case(Multipart("mixed", "m", First, Footer.Replace("text/plain", "text/plain; name=footer.txt")), messageAndFooter,   "the second with a file name",                      false);
            yield return Case(Multipart("mixed", "m", First, Picture),                                                   [ "The message." ],   "one text",                                         false);

        }

        [TestCaseSource(nameof(MessagesWithTexts))]
        [Description("RFC 2049 §2 (6), of multipart/mixed: a mail user agent that is MIME-conformant MUST \"Recognize the mixed subtype. Display all relevant information on the message level and the body part header level and then display or offer to display each of the body parts individually\", and \"Treat any unrecognized subtypes as if they were \"mixed\"\"; RFC 2046 §5.1.3: its \"body parts are independent\" - a text that is neither TextBody nor HtmlBody nor among the Attachments is offered to nobody")]
        public void Every_text_of_a_multipart_mixed_is_shown_or_listed(String Message, String[] Texts)
        {

            var message = Parsed(Message);
            var offered = new[] { message.TextBody, message.HtmlBody }.Concat(message.Attachments).
                              Where (part => part is not null && part.ContentType.Is("text/*")).
                              Select(part => part!.GetText()).
                              ToArray();

            foreach (var text in Texts)
                Assert.That(offered, Has.Some.Contains(text));

        }


        [Test]
        [Description("RFC 2049 §2 (6): \"Recognize the \"alternative\" subtype, and avoid showing the user redundant parts of multipart/alternative mail\" - the versions of one text are no second one")]
        public void The_versions_of_one_text_are_not_listed_beside_it()

            => Assert.That(Parsed(Multipart("mixed", "m", Multipart("alternative", "a", First, Html, Html), Picture)).Attachments.Select(part => part.ContentType.MimeType),
                           Is.EqualTo(new[] { "image/png" }));

        #endregion

        #region E-61: the file name of an attachment

        [TestCase("Content-Disposition: attachment; filename=\"../../etc/passwd\"",              "passwd")]
        [TestCase("Content-Disposition: attachment; filename=\"/etc/passwd\"",                   "passwd")]
        [TestCase("Content-Disposition: attachment; filename=\"C:\\\\temp\\\\a.exe\"",           "a.exe")]
        [TestCase("Content-Disposition: attachment; filename*=utf-8''..%2Fa.txt",                "a.txt")]
        [TestCase("Content-Type: application/octet-stream; name=\"../a.txt\"",                   "a.txt")]
        [TestCase("Content-Disposition: attachment; filename=\"Report 2026.pdf\"",               "Report 2026.pdf")]
        [TestCase("Content-Disposition: attachment; filename=\".login\"",                        ".login")]
        [TestCase("Content-Disposition: attachment",                                             null)]
        [Description("RFC 2183 §2.3: \"The receiving MUA SHOULD NOT respect any directory path information that may seem to be present in the filename parameter. The filename should be treated as a terminal component only.\" - a SHOULD NOT; who joins the name with a directory writes the file somewhere else")]
        public void The_file_name_of_an_attachment_is_a_terminal_component(String Field, String? FileName)

            => Assert.That(Parsed($"{Field}\r\n\r\nData.\r\n").Root.FileName, Is.EqualTo(FileName));

        #endregion

    }

}
