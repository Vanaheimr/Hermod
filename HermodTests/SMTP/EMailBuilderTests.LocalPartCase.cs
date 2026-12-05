/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr Hermod <https://www.github.com/Vanaheimr/Hermod>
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
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// RFC 5321 §2.4: "The local-part of a mailbox MUST BE treated as case sensitive ... for
    /// some hosts, the user "smith" is different from the user "Smith""; "Mailbox domains follow
    /// normal DNS rules and are hence not case sensitive". The recipients of an envelope are
    /// each mailbox once - and Smith@ and smith@ are two mailboxes. Before, the envelope and
    /// MimeMessageBuilder made them distinct in lower case: one of the two got nothing.
    /// </summary>
    public partial class EMailBuilderTests
    {

        #region Idna.MailboxKey

        [TestCase("Smith@example.org",            "Smith@example.org")]
        [TestCase("Smith@EXAMPLE.Org",            "Smith@example.org")]
        [TestCase("smith@example.org.",           "smith@example.org")]
        [TestCase("smith@Bücher.test",            "smith@xn--bcher-kva.test")]
        [TestCase("\"a@b\"@Example.org",          "\"a@b\"@example.org")]
        [TestCase("Postmaster",                   "Postmaster")]
        public void The_key_of_a_mailbox_keeps_its_local_part_and_folds_its_domain(String Mailbox, String Key)
        {
            Assert.That(Idna.MailboxKey(Mailbox), Is.EqualTo(Key));
        }

        #endregion

        #region EMailEnvelop

        private static EMailEnvelop EnvelopeOf(params String[] Fields)

            => new (EMail.Parse([
                        "From: app@example.com",
                        .. Fields,
                        "Subject: case",
                        "",
                        "hello"
                    ]));


        [TestCase("To and Cc",   new[] { "To: Smith@example.org",                   "Cc: smith@example.org"  })]
        [TestCase("To and Bcc",  new[] { "To: Smith@example.org",                   "Bcc: smith@example.org" })]
        [TestCase("both in To",  new[] { "To: Smith@example.org, smith@example.org"                          })]
        public void Recipients_that_differ_in_the_case_of_the_local_part_are_two(String Where, String[] Fields)
        {

            var envelope = EnvelopeOf(Fields);

            Assert.That(envelope.RcptTo.Select(rcpt => rcpt.Address.ToString()),
                        Is.EqualTo(new[] { "Smith@example.org", "smith@example.org" }),
                        Where);

        }


        [Test]
        public void Recipients_that_differ_in_the_case_of_the_domain_are_one()
        {

            var envelope = EnvelopeOf("To: smith@example.org", "Cc: smith@EXAMPLE.org", "Bcc: smith@example.ORG");

            Assert.That(envelope.RcptTo.Select(rcpt => rcpt.Address.ToString()),
                        Is.EqualTo(new[] { "smith@example.org" }),
                        "the first as it is written");

        }


        [Test]
        public void The_same_recipient_twice_is_one()
        {

            var envelope = EnvelopeOf("To: Smith@example.org", "Cc: Smith@example.org");

            Assert.That(envelope.RcptTo.Select(rcpt => rcpt.Address.ToString()),
                        Is.EqualTo(new[] { "Smith@example.org" }));

        }


        [Test]
        public void The_envelope_of_a_builder_keeps_recipients_that_differ_in_case()
        {

            var builder = new TextEMailBuilder {
                              From     = Address("alice@example.com"),
                              Subject  = "case",
                              Text     = "hello"
                          };

            builder.To.Add(Address("Smith@example.org"));
            builder.Cc.Add(Address("smith@example.org"));

            var envelope = new EMailEnvelop((AbstractEMail.Builder) builder);

            Assert.That(envelope.RcptTo.Select(rcpt => rcpt.Address.ToString()),
                        Is.EqualTo(new[] { "Smith@example.org", "smith@example.org" }));

        }


        [Test]
        public async Task MailSender_queues_recipients_that_differ_in_case_alone()
        {

            var queue = new KeepingQueue();

            await new MailSender(queue, new QuietLogger()).SendAsync(EnvelopeOf("To: Smith@example.org", "Cc: smith@example.org"));

            Assert.That(queue.Queued.SelectMany(mail => mail.EnvelopeTo),
                        Is.EquivalentTo(new[] { "Smith@example.org", "smith@example.org" }));

        }

        #endregion

        #region MimeMessageBuilder.Recipients

        private static MimeMessageBuilder MimeBuilder()

            => new () {
                   From     = new MailboxAddress(null, "mary@example.net"),
                   Subject  = "case",
                   Body     = new MimeTextPart("hello\r\n")
               };


        [Test]
        public void The_recipients_of_a_MIME_builder_keep_local_parts_that_differ_in_case()
        {

            var builder = MimeBuilder();
            builder.To. Add(new MailboxAddress(null, "Smith@example.org"));
            builder.Cc. Add(new MailboxAddress(null, "smith@example.org"));
            builder.Bcc.Add(new MailboxAddress(null, "SMITH@example.org"));

            Assert.That(builder.Recipients, Is.EqualTo(new[] { "Smith@example.org", "smith@example.org", "SMITH@example.org" }));

        }


        [Test]
        public void The_recipients_of_a_MIME_builder_are_one_whatever_the_domain_is_written_in()
        {

            var builder = MimeBuilder();
            builder.To.Add(new MailboxAddress(null, "smith@bücher.test"));
            builder.Cc.Add(new MailboxAddress(null, "smith@XN--BCHER-KVA.test"));
            builder.Cc.Add(new MailboxAddress(null, "smith@Bücher.Test"));

            Assert.That(builder.Recipients, Is.EqualTo(new[] { "smith@bücher.test" }));

        }

        #endregion

    }

}
