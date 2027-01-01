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
    /// What the older message model makes of a text: of an address, as a program gets it from its
    /// user or from a header field, of the importance of a message, and of the Content-Type of a
    /// signed one.
    /// </summary>
    [TestFixture]
    public class AddressTextTests
    {

        #region Helpers

        private static String Written(EMailAddress Recipient)
        {

            var builder = new TextEMailBuilder {
                              From     = EMailAddress.Parse("mary@example.net"),
                              Subject  = "Addresses",
                              Text     = "Hello"
                          };

            builder.To = EMailAddressListBuilder.Create(Recipient);

            return String.Join("\r\n", builder.AsImmutable.ToText());

        }

        #endregion


        #region E-75: the text of one address

        private const String RFC5322_3_4 = "RFC 5322 §3.4: name-addr = [display-name] angle-addr, \"Normally, a mailbox is composed of two parts: (1) an optional display name that indicates the name of the recipient (which can be a person or a system) that could be displayed to the user of a mail application\"; §3.2.4: \"Semantically, neither the optional CFWS outside of the quote characters nor the quote characters themselves are part of the quoted-string\"";

        [TestCase("\"Doe, John\" <john@example.org>",                   "Doe, John",          "john@example.org")]
        [TestCase("\"J. \\\"Joe\\\" Doe\" <john@example.org>",          "J. \"Joe\" Doe",     "john@example.org")]
        [TestCase("\"a<b>c\" <john@example.org>",                       "a<b>c",              "john@example.org")]
        [TestCase("John Doe <\"a>b\"@example.org>",                     "John Doe",           "\"a>b\"@example.org")]
        [TestCase("John Doe (Sales) <john@example.org>",                "John Doe",           "john@example.org")]
        [TestCase("John Doe <john@example.org> (Sales)",                "John Doe",           "john@example.org")]
        [TestCase("=?UTF-8?Q?J=C3=B6rg?= <john@example.org>",           "Jörg",               "john@example.org")]
        [TestCase("john . doe @ example.org",                           null,                 "john.doe@example.org")]
        [TestCase("<@relay.example.net:john@example.org>",              null,                 "john@example.org")]
        [TestCase("John Doe <john@example.org>",                        "John Doe",           "john@example.org")]
        [TestCase("Jörg Müller <john@example.org>",                     "Jörg Müller",        "john@example.org")]
        [TestCase("john@example.org",                                   null,                 "john@example.org")]
        [TestCase("<john@example.org>",                                 null,                 "john@example.org")]
        [TestCase("\"john doe\"@example.org",                           null,                 "\"john doe\"@example.org")]
        [Description(RFC5322_3_4 + " - and comments, encoded words (RFC 2047 §5) and the obsolete forms of §4.4 are read as in a header field; the last five are guards")]
        public void The_text_of_an_address_is_read_as_a_mailbox(String Text, String? Name, String Address)
        {

            var address = EMailAddress.Parse(Text);

            Assert.Multiple(() => {
                Assert.That(String.IsNullOrEmpty(address?.OwnerName) ? null : address.OwnerName,  Is.EqualTo(Name),     Text);
                Assert.That(address?.Address.ToString(),                                          Is.EqualTo(Address),  Text);
            });

        }

        [TestCase("\"Doe, John\" <john@example.org>",          "Doe, John")]
        [TestCase("=?UTF-8?Q?J=C3=B6rg?= <john@example.org>",  "Jörg")]
        [TestCase("John Doe <john@example.org>",               "John Doe")]
        [Description("RFC 5322 §3.2.4, RFC 2047 §5 - the name of an address that was read comes out of the message that is written to it as it went in: no second pair of quotation marks that belong to the name, no encoded word of an encoded word")]
        public void A_name_that_was_read_is_written_as_the_same_name(String Text, String Name)
        {

            var message = MimeMessage.Parse(System.Text.Encoding.UTF8.GetBytes(Written(EMailAddress.Parse(Text)!)));

            Assert.That(message.To.Single().Name, Is.EqualTo(Name));

        }

        #endregion

        #region E-76: the text of a list of addresses

        public static IEnumerable<TestCaseData> Lists()
        {

            static TestCaseData Open (String What, String Text, params String[] Mailboxes)
                => Guard(What, Text, Mailboxes);

            static TestCaseData Guard(String What, String Text, params String[] Mailboxes)
                => new TestCaseData(Text, Mailboxes).SetName($"{{m}}({What})");

            yield return Open ("a comma in a quoted name",        "\"Doe, John\" <john@example.org>, mary@example.net",           "Doe, John <john@example.org>", "<mary@example.net>");
            yield return Open ("a semicolon in a quoted name",    "\"Doe; John\" <john@example.org>",                             "Doe; John <john@example.org>");
            yield return Open ("a comma in a quoted local-part",  "<\"a,b\"@example.org>",                                        "<\"a,b\"@example.org>");
            yield return Open ("a comma in a comment",            "John Doe (Sales, EU) <john@example.org>, mary@example.net",    "John Doe <john@example.org>", "<mary@example.net>");
            yield return Open ("a group",                         "Friends: john@example.org, Mary <mary@example.net>;",          "<john@example.org>", "Mary <mary@example.net>");
            yield return Open ("an empty group",                  "Undisclosed recipients:;");
            yield return Guard("two addresses",                   "John Doe <john@example.org>, mary@example.net",                "John Doe <john@example.org>", "<mary@example.net>");
            yield return Guard("a semicolon between two",         "John Doe <john@example.org>; mary@example.net",                "John Doe <john@example.org>", "<mary@example.net>");
            yield return Guard("empty elements",                  "john@example.org, , mary@example.net",                         "<john@example.org>", "<mary@example.net>");

        }

        [TestCaseSource(nameof(Lists))]
        [Description("RFC 5322 §3.4: address-list = (address *(\",\" address)) / obs-addr-list, group = display-name \":\" [group-list] \";\" [CFWS]; §3.2.4: qtext has the comma and the semicolon, and §3.2.2 a comment - there they separate nothing. The last three are guards; a semicolon between two addresses is no RFC 5322, and was read before")]
        public void The_text_of_a_list_of_addresses_is_read_as_one(String Text, String[] Mailboxes)
        {

            static String Of(EMailAddress Address)
                => $"{Address.OwnerName} <{Address.Address}>".Trim();

            Assert.Multiple(() => {
                Assert.That(() => EMailAddressList.       Parse(Text).Select(Of).ToArray(),  Is.EqualTo(Mailboxes),  "EMailAddressList");
                Assert.That(() => EMailAddressListBuilder.Parse(Text).Select(Of).ToArray(),  Is.EqualTo(Mailboxes),  "EMailAddressListBuilder");
            });

        }

        #endregion


        #region E-77: the importance of a message with a comment

        [TestCase("Importance: high (really)",         MailImportance.High)]
        [TestCase("Importance: (no hurry) low",        MailImportance.Low)]
        [TestCase("X-MSMail-Priority: High (1)",       MailImportance.High)]
        [TestCase("Importance: high",                  MailImportance.High)]
        [TestCase("Importance: LOW",                   MailImportance.Low)]
        [TestCase("Importance: normal (not high)",     MailImportance.Normal)]
        [TestCase("X-Priority: 1 (Highest)",           MailImportance.High)]
        [Description("RFC 2156 Appendix E: importance = \"low\" / \"normal\" / \"high\", in the notation of RFC 822, where a comment may stand between the lexical tokens of a structured field; RFC 5322 §3.2.2 - the word is the value, the comment is none of it")]
        public void A_comment_does_not_hide_the_importance_of_a_message(String Field, MailImportance Importance)

            => Assert.That(EMail.Parse([ "From: mary@example.net", "To: john@example.org", Field, "Subject: Importance", "", "Hello" ]).Importance,
                           Is.EqualTo(Importance));

        #endregion

        #region E-78: micalg and protocol of a Content-Type

        [TestCase("multipart/signed; boundary=b; micalg=pgp-sha512; protocol=\"application/pgp-signature\"",    "pgp-sha512",  "application/pgp-signature")]
        [TestCase("multipart/encrypted; boundary=b; protocol=\"application/pgp-encrypted\"",                    null,          "application/pgp-encrypted")]
        [TestCase("multipart/mixed; boundary=b",                                                               null,          null)]
        [Description("RFC 1847 §2.1: \"Required parameters: boundary, protocol, and micalg\", §2.2: \"Required parameters: boundary, protocol\" - a Content-Type that was read has them, and is written with them")]
        public void The_parameters_of_a_signed_or_encrypted_multipart_are_read(String ContentType, String? MicAlg, String? Protocol)
        {

            var contentType = MailContentType.Parse(ContentType);

            Assert.Multiple(() => {
                Assert.That(contentType?.MicAlg,                                                      Is.EqualTo(MicAlg));
                Assert.That(contentType?.Protocol,                                                    Is.EqualTo(Protocol));
                Assert.That(MimeContentType.Parse(contentType!.ToString(), null!).Parameters.ContainsKey("protocol"),  Is.EqualTo(Protocol is not null),  contentType.ToString());
            });

        }

        #endregion

    }

}
