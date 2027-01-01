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
    /// The names a character set is registered under with IANA (https://www.iana.org/assignments/character-sets):
    /// a text may name its charset by any of them, and a reader that has the character set reads it, whichever
    /// of its names was written.
    /// </summary>
    [TestFixture]
    public sealed class CharsetNameTests
    {

        #region E-93: a charset that is known, by a name that is not

        // The octets are written by the code page of the platform, never by the code under test.
        private static String ReadBack(String Charset, Int32 CodePage, String Text)
        {

            Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);

            var octets   = Encoding.GetEncoding(CodePage).GetBytes(Text);
            var message  = MimeMessage.Parse(Encoding.ASCII.GetBytes($"From: jane@example.org\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset={Charset}\r\nContent-Transfer-Encoding: base64\r\n\r\n{Convert.ToBase64String(octets)}\r\n"));

            return message.TextBody?.GetText() ?? "";

        }

        private const String Japanese  = "\u9AD9\u6A4B \u2460";         // with two characters Shift_JIS itself has not
        private const String Chinese   = "\u4F60\u597D\uFF0C\u4E16\u754C";
        private const String Hebrew    = "\u05E9\u05DC\u05D5\u05DD";
        private const String Arabic    = "\u0645\u0631\u062D\u0628\u0627";

        [TestCase("Windows-31J",   932,   Japanese,  TestName = "A text is read by every registered name of its charset: Windows-31J")]
        [TestCase("CP936",         936,   Chinese,   TestName = "A text is read by every registered name of its charset: CP936, which is GBK")]
        [TestCase("windows-936",   936,   Chinese,   TestName = "A text is read by every registered name of its charset: windows-936, which is GBK")]
        [TestCase("ISO-8859-8-E",  28598, Hebrew,    TestName = "A text is read by every registered name of its charset: ISO-8859-8-E")]
        [TestCase("ISO-8859-6-E",  28596, Arabic,    TestName = "A text is read by every registered name of its charset: ISO-8859-6-E")]
        [TestCase("ISO-8859-6-I",  28596, Arabic,    TestName = "A text is read by every registered name of its charset: ISO-8859-6-I")]
        [Description("No requirement: RFC 2049 §2 wants ISO-8859-* recognized for its US-ASCII half alone. The names are IANA's - CP936 and windows-936 are aliases of GBK, Windows-31J is a charset of its own -, and the \"-e\" and \"-i\" are RFC 1556's: the same octets for the same letters, with another order of display. Each of them is a charset the reader has by another name")]
        public void A_text_is_read_by_every_registered_name_of_its_charset(String Charset, Int32 CodePage, String Text)
        {
            Assert.That(ReadBack(Charset, CodePage, Text), Is.EqualTo(Text));
        }


        [TestCase("csWindows31J",  932,   Japanese,  TestName = "A text in a charset named otherwise is read: csWindows31J")]
        [TestCase("GBK",           936,   Chinese,   TestName = "A text in a charset named otherwise is read: GBK")]
        [TestCase("ISO-8859-8-I",  28598, Hebrew,    TestName = "A text in a charset named otherwise is read: ISO-8859-8-I")]
        [TestCase("ISO-8859-6",    28596, Arabic,    TestName = "A text in a charset named otherwise is read: ISO-8859-6")]
        [Description("RFC 2046 §4.1.2: the charset parameter names the character set of the text - by these names the same octets are read already")]
        public void A_text_in_a_charset_named_otherwise_is_read(String Charset, Int32 CodePage, String Text)
        {
            Assert.That(ReadBack(Charset, CodePage, Text), Is.EqualTo(Text));
        }

        #endregion

    }

}
