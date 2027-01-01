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

using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// A comment between two words of a display name. RFC 5322 §3.2.2: "Runs of FWS, comment, or CFWS that
    /// occur between lexical tokens in a structured header field are semantically interpreted as a single
    /// space character."
    /// </summary>
    [TestFixture]
    public sealed class DisplayNameCommentTests
    {

        #region E-90: a comment that is all there is between two words

        [TestCase("Pete(A nice \\) chap)Smith <pete@silly.test>",   TestName = "A comment between two words separates them: Pete(A nice chap)Smith")]
        [TestCase("\"Pete\"(nice)\"Smith\" <pete@silly.test>",        TestName = "A comment between two words separates them: two quoted strings")]
        [Description("RFC 5322 §3.2.2: \"Runs of FWS, comment, or CFWS that occur between lexical tokens in a structured header field are semantically interpreted as a single space character\" - a comment is such a run, and the phrase has two words")]
        public void A_comment_between_two_words_separates_them(String Value)
        {

            Assert.That(MailboxAddress.ParseList(Value)[0].Name, Is.EqualTo("Pete Smith"));

        }


        [TestCase("Pete (nice) Smith <pete@silly.test>",              "Pete Smith",    TestName = "A comment with white space around it is one space")]
        [TestCase("\"Pete (nice) Smith\" <pete@silly.test>",          "Pete (nice) Smith", TestName = "In a quoted string it is no comment")]
        [TestCase("(nice) Pete(chap) <pete@silly.test>",              "Pete",          TestName = "A comment at either end leaves nothing behind")]
        [Description("RFC 5322 §3.2.2, §3.2.4: a comment is a comment outside of a quoted-string, and CFWS around a phrase is no part of it")]
        public void A_comment_elsewhere_is_read_as_before(String Value, String Name)
        {

            Assert.That(MailboxAddress.ParseList(Value)[0].Name, Is.EqualTo(Name));

        }

        #endregion

    }

}
