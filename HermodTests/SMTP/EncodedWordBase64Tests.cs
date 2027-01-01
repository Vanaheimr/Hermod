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
    /// Encoded words in the B encoding as some senders write them: RFC 2047 §4.1 has "The "B"
    /// encoding is identical to the "BASE64" encoding defined by RFC 2045", and a part in that
    /// encoding is read by Hermod whatever the last bits of it are. RFC 4648 §3.5 leaves it to the
    /// decoder whether it takes data whose pad bits are not zero - no requirement.
    /// </summary>
    [TestFixture]
    public sealed class EncodedWordBase64Tests
    {

        [TestCase("=?utf-8?B?RGVsaXZlcnkgZmFpbHVyZSBub3RpZmljYXRpb25=?=", "Delivery failure notification", TestName = "A subject in base64 whose pad bits are not zero is read: one octet of padding")]
        [TestCase("=?utf-8?B?TWFpbB==?=",                                   "Mail",                         TestName = "A subject in base64 whose pad bits are not zero is read: two octets of padding")]
        [Description("RFC 2047 §4.1: \"The \"B\" encoding is identical to the \"BASE64\" encoding defined by RFC 2045\"; RFC 4648 §3.5: \"decoders MAY chose to reject an encoding if the pad bits have not been set to zero\" - no requirement; the first subject is that of a report a mail server sent")]
        public void A_base64_word_a_part_in_base64_would_be_read_as_is_read(String Subject, String Text)
            => Assert.That(EncodedWords.Decode(Subject), Is.EqualTo(Text));


        [TestCase("=?utf-8?B?TWFpbA==?=", "Mail",                TestName = "A subject in base64 is read")]
        [TestCase("=?utf-8?B?TWFpbA?=",   "Mail",                TestName = "A subject in base64 without its padding is read")]
        [TestCase("=?utf-8?B?TWFpb?=",    "=?utf-8?B?TWFpb?=",   TestName = "A subject in base64 that ends in the middle of an octet stays as it is")]
        [Description("RFC 2047 §6.3: \"A mail reader need not attempt to display the text associated with an 'encoded-word' that is incorrectly formed\", and one \"which encodes a non-integral number of characters or octets is incorrectly formed\"")]
        public void What_is_read_already_stays(String Subject, String Text)
            => Assert.That(EncodedWords.Decode(Subject), Is.EqualTo(Text));


        [Test(Description = "RFC 2045 §6.8: the same octets as a part in base64")]
        public void A_part_in_base64_whose_pad_bits_are_not_zero_is_read()
            => Assert.That(TransferEncodings.DecodeBase64("TWFpbB=="u8.ToArray()), Is.EqualTo("Mail"u8.ToArray()));

    }

}
