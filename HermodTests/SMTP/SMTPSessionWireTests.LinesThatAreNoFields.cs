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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// Lines in the header section of a message that are no header fields (RFC 5322 §2.2): the
    /// Message Submission Agent sends none on (RFC 6409 §8), mail from other servers is not
    /// refused for one (RFC 5321 §3.3). The finding S-93 of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPSessionWireTests
    {

        #region Submission

        [TestCase("This line is no field\r\n",                               "",                                 1, TestName = "A submission whose first line has no colon is 554")]
        [TestCase("",                                                        "This line is no field\r\n",        3, TestName = "A submission with a line without a colon below its fields is 554")]
        [TestCase("X-Folded: one\r\n two\r\nX Tag: a\r\n",                   "",                                 3, TestName = "A submission with a space in a field name is 554")]
        [TestCase("From alice@hermod.test Thu Nov 26 10:00:00 2026\r\n",     "",                                 1, TestName = "A submission that begins with the From_ line of an mbox file is 554")]
        [TestCase("X-\u0001Tag: c\r\n",                                      "",                                 1, TestName = "A submission with a control character in a field name is 554")]
        [TestCase("",                                                        ": d\r\n",                          3, TestName = "A submission with a line that begins with a colon is 554")]
        public async Task A_submission_with_a_line_that_is_no_field_is_554(String Above, String Below, Int32 Line)
        {

            await using var server = SubmissionAgent();

            var reply              = await SubmitAsync(server, $"{Above}From: <alice@hermod.test>\r\n{SubmittedDate}\r\n{Below}");

            Assert.That(reply.Code,              Is.EqualTo(554));
            Assert.That(reply.Text,              Does.StartWith($"5.6.0 Line {Line} "));
            Assert.That(server.Storage.Messages, Is.Empty);

        }


        [Test]
        public async Task A_submission_with_fields_of_every_name_goes_on_as_it_is()
        {

            await using var server = SubmissionAgent();

            const String fields    = "X_Tag/1.0(a)!#$%&'*+-.;<=>?@[\\]^`{|}~\": a\r\n" +
                                     "0: b\r\n" +
                                     "X-Empty:\r\n" +
                                     "X-Obsolete : c\r\n" +
                                     "X-Folded: one\r\n two, and no colon\r\n";

            Assert.That((await SubmitAsync(server, $"{fields}From: <alice@hermod.test>\r\n{SubmittedDate}\r\n")).Code, Is.EqualTo(250));
            Assert.That(server.Storage.Messages.Single(), Does.Contain("\r\n" + fields));

        }


        [Test]
        public async Task A_submission_whose_body_has_lines_that_are_no_fields_goes_on_as_it_is()
        {

            await using var server = SubmissionAgent();

            Assert.That((await SubmitAsync(server, $"From: <alice@hermod.test>\r\n{SubmittedDate}\r\n\r\nThis line is no field\r\n: d\r\n")).Code, Is.EqualTo(250));
            Assert.That(server.Storage.Messages.Single(), Does.Contain("\r\n\r\nThis line is no field\r\n: d\r\n"));

        }

        #endregion

        #region Mail from other servers

        [Test(Description = "RFC 5321 §3.3: \"Server SMTP systems SHOULD NOT reject messages based on perceived defects in the RFC 822 or MIME (RFC 2045 [21]) message header section\"")]
        public async Task Mail_from_another_server_with_a_line_that_is_no_field_is_delivered_as_it_came()
        {

            await using var server = new Server();

            var message            = "This line is no field\r\nX Tag: a\r\n" + Letter();

            Assert.That((await SendAsIs(server, message)).Code, Is.EqualTo(250));
            Assert.That(server.Storage.Messages.Single(),       Does.EndWith("+0000\r\n" + message));

        }

        #endregion

        #region MessageFields.FirstLineThatIsNoField

        [TestCase("",                                               null, TestName = "First line that is no field: an empty message has none")]
        [TestCase("\r\nno field\r\n",                               null, TestName = "First line that is no field: none in a body below an empty first line")]
        [TestCase("A: a\r\nB: b\r\n\r\nno field\r\n",               null, TestName = "First line that is no field: none in a body")]
        [TestCase("A: a\r\n b\r\n\tc\r\n \r\nB:\r\n\r\n",           null, TestName = "First line that is no field: none in folded fields")]
        [TestCase("A \t: a\r\n\r\n",                                null, TestName = "First line that is no field: white space before the colon is obsolete syntax")]
        [TestCase("!~: a\r\n\r\n",                                  null, TestName = "First line that is no field: the first and the last character of ftext")]
        [TestCase("A: a",                                           null, TestName = "First line that is no field: a field without a line end")]
        [TestCase("A: a\nB: b\n\nno field\n",                       null, TestName = "First line that is no field: lines that end with LF")]
        [TestCase("A: a\r\nno field",                                  2, TestName = "First line that is no field: the last line, without a line end")]
        [TestCase("A: a\r\n b\r\nno field\r\n\r\n",                    3, TestName = "First line that is no field: below a folded field")]
        [TestCase(" A: a\r\nB: b\r\n\r\n",                             1, TestName = "First line that is no field: a first line that begins with white space")]
        [TestCase(" \t: a\r\n\r\n",                                    1, TestName = "First line that is no field: white space and a colon")]
        [TestCase("X-\u00DCbung: a\r\n\r\n",                              1, TestName = "First line that is no field: a name that is not US-ASCII")]
        [TestCase("A\u007F: a\r\n\r\n",                                1, TestName = "First line that is no field: a DEL in the name")]
        [TestCase("A\u00A0: a\r\n\r\n",                                1, TestName = "First line that is no field: a NO-BREAK SPACE before the colon")]
        [TestCase("A\tB: a\r\n\r\n",                                   1, TestName = "First line that is no field: a tab in the name")]
        public void The_first_line_that_is_no_field(String Message, Int32? Line)
            => Assert.That(MessageFields.FirstLineThatIsNoField(Encoding.UTF8.GetBytes(Message)), Is.EqualTo(Line));

        #endregion

    }

}
