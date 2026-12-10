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

using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The name of a header field is US-ASCII and the same name in any case (RFC 5234 §2.3),
    /// and an address is one mailbox when its local-part is the same in the same case and its
    /// domain in any case (RFC 5321 §2.4) - under every culture the process runs in, the
    /// Turkish and the Azerbaijani one included, where the upper case of "i" is "İ" and the
    /// lower case of "I" is "ı". The findings E-34, E-35 and K-16 of SMTPConformanceTests.
    /// </summary>
    [TestFixture]
    public class EMailCultureTests
    {

        #region (private) helpers

        private static readonly String[] Cultures = [ "", "en-US", "de-DE", "tr-TR", "az-Latn-AZ" ];

        private static readonly EMailAddress Reader = new ("Bob", SimpleEMailAddress.Parse("bob@example.org"));

        /// <summary>
        /// What the action returns under each of the cultures, the current one restored after.
        /// </summary>
        private static T[] UnderEveryCulture<T>(Func<T> Action)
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

        private static EMail Message(params String[] Fields)

            => EMail.Parse([ "From: Alice <alice@example.com>", "To: bob@example.org", "Subject: Hi", .. Fields, "", "Hello." ]);

        #endregion


        #region Fields by their names, in any case (E-34, K-16)

        [TestCase("Message-ID")]
        [TestCase("MESSAGE-ID")]
        [TestCase("message-id")]
        public void EMail_Parse_reads_the_Message_ID_in_any_case_under_every_culture(String Name)
        {

            var ids = UnderEveryCulture(() => Message($"{Name}: <orig-1@example.com>").MessageId?.ToString());

            Assert.That(ids, Is.All.EqualTo("orig-1@example.com"));

        }

        [TestCase("importance: high")]
        [TestCase("IMPORTANCE: high")]
        [TestCase("X-PRIORITY: 1")]
        [TestCase("x-priority: 1")]
        [TestCase("X-MSMAIL-PRIORITY: High")]
        public void The_importance_is_read_from_a_field_in_any_case_under_every_culture(String Field)
        {

            var importances = UnderEveryCulture(() => Message(Field).Importance);

            Assert.That(importances, Is.All.EqualTo(MailImportance.High));

        }

        [Test]
        public void GetEMailHeader_finds_a_field_in_any_case_under_every_culture()
        {

            var values = UnderEveryCulture(() => Message("X-MAILING-LIST: dev").GetEMailHeader("X-Mailing-List"));

            Assert.That(values, Is.All.EqualTo("dev"));

        }

        [Test]
        public void A_request_written_in_capitals_is_answered_under_every_culture()
        {

            var receipts = UnderEveryCulture(() => {
                               var message = Message("Message-ID: <orig-1@example.com>", "DISPOSITION-NOTIFICATION-TO: alice@example.com");
                               return (message.IsReadReceiptRequested,
                                       Header: message.CreateReadReceipt(Reader)?.ToText().TakeWhile(line => line.Length > 0).ToArray());
                           });

            Assert.Multiple(() => {
                Assert.That(receipts.Select(receipt => receipt.IsReadReceiptRequested), Is.All.True);
                Assert.That(receipts.Select(receipt => receipt.Header?.Contains("To: alice@example.com")), Is.All.True);
            });

        }

        [Test]
        public void The_receipt_names_a_Message_ID_written_in_lower_case_under_every_culture()
        {

            var receipts = UnderEveryCulture(() => Message("message-id: <orig-3@example.com>", "Disposition-Notification-To: alice@example.com").
                                                       CreateReadReceipt(Reader)?.ToText().ToArray());

            Assert.That(receipts.Select(receipt => receipt?.Contains("Original-Message-ID: <orig-3@example.com>")), Is.All.True);

        }

        [Test]
        public void A_body_part_reads_its_content_fields_in_any_case_under_every_culture()
        {

            var parts = UnderEveryCulture(() => {
                            var part = new EMailBodypart([ "CONTENT-TYPE: text/plain; charset=utf-8",
                                                           "CONTENT-TRANSFER-ENCODING: base64",
                                                           "CONTENT-DISPOSITION: inline",
                                                           "CONTENT-DESCRIPTION: a greeting",
                                                           "CONTENT-LANGUAGE: de",
                                                           "",
                                                           "SGFsbG8u" ]);
                            return (part.ContentTransferEncoding, part.ContentDisposition, part.ContentDescription, part.ContentLanguage);
                        });

            Assert.That(parts, Is.All.EqualTo(("base64", "inline", "a greeting", "de")));

        }

        #endregion

        #region One mailbox, two mailboxes (E-35)

        [TestCase("Smith@example.com", "smith@example.com")]
        [TestCase("ALICE@example.com", "alice@example.com")]
        [TestCase("Ilse@example.com",  "ılse@example.com")]
        public void Local_parts_differing_in_case_are_two_mailboxes_under_every_culture(String A, String B)
        {

            var compared = UnderEveryCulture(() => {
                               var a = SimpleEMailAddress.Parse(A);
                               var b = SimpleEMailAddress.Parse(B);
                               return (Operator: a == b, NotOperator: a != b, Equal: a.Equals(b), EqualObject: a.Equals((Object) b),
                                       Compared: Math.Sign(a.CompareTo(b)), Reversed: Math.Sign(b.CompareTo(a)),
                                       InASet: new HashSet<SimpleEMailAddress>([ a, b ]).Count);
                           });

            Assert.Multiple(() => {
                Assert.That(compared.Select(c => c.Operator),    Is.All.False);
                Assert.That(compared.Select(c => c.NotOperator), Is.All.True);
                Assert.That(compared.Select(c => c.Equal),       Is.All.False);
                Assert.That(compared.Select(c => c.EqualObject), Is.All.False);
                Assert.That(compared.Select(c => c.Compared),    Is.All.Not.EqualTo(0));
                Assert.That(compared.Select(c => c.Compared + c.Reversed), Is.All.EqualTo(0), "antisymmetric");
                Assert.That(compared.Select(c => c.InASet),      Is.All.EqualTo(2));
            });

        }

        [TestCase("bob@MAIL.EXAMPLE",   "bob@mail.example")]
        [TestCase("bob@Example.ORG",    "bob@example.org")]
        [TestCase("bob@İNFO.example",   "bob@info.example")]
        [TestCase("Smith@EXAMPLE.COM",  "Smith@example.com")]
        public void Domains_differing_in_case_are_one_mailbox_with_one_hash_code_under_every_culture(String A, String B)
        {

            // "İ" (U+0130) is not a case of "i" outside Turkish and Azerbaijani: the address is
            // another mailbox under every culture, the Turkish one included, since the domain
            // is compared as the DNS compares it, by ASCII case only.
            var expected = !A.Contains('İ');

            var compared = UnderEveryCulture(() => {
                               var a = SimpleEMailAddress.Parse(A);
                               var b = SimpleEMailAddress.Parse(B);
                               return (Operator: a == b, Equal: a.Equals(b), Compared: a.CompareTo(b) == 0,
                                       SameHash: a.GetHashCode() == b.GetHashCode(),
                                       InASet: new HashSet<SimpleEMailAddress>([ a, b ]).Count);
                           });

            Assert.Multiple(() => {
                Assert.That(compared.Select(c => c.Operator), Is.All.EqualTo(expected));
                Assert.That(compared.Select(c => c.Equal),    Is.All.EqualTo(expected));
                Assert.That(compared.Select(c => c.Compared), Is.All.EqualTo(expected));
                Assert.That(compared.Select(c => c.InASet),   Is.All.EqualTo(expected ? 1 : 2));
                if (expected)
                    Assert.That(compared.Select(c => c.SameHash), Is.All.True);
            });

        }

        [Test]
        public void An_address_is_equal_to_itself_and_the_empty_address_to_the_empty_address()
        {

            var a = SimpleEMailAddress.Parse("Smith@example.com");

            Assert.Multiple(() => {
                Assert.That(a == SimpleEMailAddress.Parse("Smith@example.com"), Is.True);
                Assert.That(a.CompareTo(SimpleEMailAddress.Parse("Smith@example.com")), Is.EqualTo(0));
                Assert.That(a.GetHashCode(), Is.EqualTo(SimpleEMailAddress.Parse("Smith@example.com").GetHashCode()));
                Assert.That(default(SimpleEMailAddress) == default(SimpleEMailAddress), Is.True);
                Assert.That(default(SimpleEMailAddress).CompareTo(default),             Is.EqualTo(0));
                Assert.That(default(SimpleEMailAddress) == a,                           Is.False);
            });

        }

        [Test]
        public void Addresses_sort_by_their_local_parts_then_by_their_domains()
        {

            String[] addresses = [ "carol@example.com", "Bob@example.org", "bob@example.org", "alice@B.example", "alice@a.example" ];

            var sorted = UnderEveryCulture(() => String.Join(" ", addresses.Select(SimpleEMailAddress.Parse).Order().Select(address => address.ToString())));

            Assert.That(sorted, Is.All.EqualTo("alice@a.example alice@B.example Bob@example.org bob@example.org carol@example.com"));

        }

        #endregion

    }

}
