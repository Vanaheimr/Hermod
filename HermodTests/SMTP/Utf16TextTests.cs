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
    /// Text in UTF-16 (RFC 2781): its byte order is in its first two octets, where the charset's name
    /// does not say it. Its names "are NOT suitable for use in media types under the "text"
    /// top-level type" (Appendix A), and there they are, with the .txt and .csv of Windows programs.
    /// </summary>
    [TestFixture]
    public sealed class Utf16TextTests
    {

        #region E-74: the byte order of UTF-16

        private static readonly Byte[] BigEndian     = Encoding.BigEndianUnicode.GetBytes("Gr\u00FC\u00DFe");
        private static readonly Byte[] LittleEndian  = Encoding.Unicode.         GetBytes("Gr\u00FC\u00DFe");

        private static IEnumerable<TestCaseData> Texts()
        {

            yield return new TestCaseData("utf-16",    (Byte[]) [ 0xFE, 0xFF, .. BigEndian    ]).SetArgDisplayNames("UTF-16, 0xFE 0xFF, big-endian");
            yield return new TestCaseData("utf-16",    (Byte[]) [ 0xFF, 0xFE, .. LittleEndian ]).SetArgDisplayNames("UTF-16, 0xFF 0xFE, little-endian");
            yield return new TestCaseData("utf-16",    BigEndian).                               SetArgDisplayNames("UTF-16, nothing said");
            yield return new TestCaseData("utf-16be",  BigEndian).                               SetArgDisplayNames("UTF-16BE");
            yield return new TestCaseData("utf-16le",  LittleEndian).                            SetArgDisplayNames("UTF-16LE");

        }

        [TestCaseSource(nameof(Texts))]
        [Description("RFC 2781 §4.3: \"If the first two octets of the text is 0xFE followed by 0xFF, then the text can be interpreted as being big-endian. If the first two octets of the text is 0xFF followed by 0xFE, then the text can be interpreted as being little-endian. If the first two octets of the text is not 0xFE followed by 0xFF, and is not 0xFF followed by 0xFE, then the text SHOULD be interpreted as being big-endian\", and \"All applications that process text with the \"UTF-16\" charset label MUST be able to interpret both big-endian and little-endian text\"; §3.2: the two octets are a byte order mark, no part of the text")]
        public void A_text_in_UTF16_is_read_in_its_byte_order(String Charset, Byte[] Octets)
        {

            var message = MimeMessage.Parse(Encoding.ASCII.GetBytes($"From: jane@example.org\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset={Charset}\r\nContent-Transfer-Encoding: base64\r\n\r\n{Convert.ToBase64String(Octets)}\r\n"));

            Assert.That(message.TextBody?.GetText(), Is.EqualTo("Gr\u00FC\u00DFe"));

        }

        #endregion

    }

}
