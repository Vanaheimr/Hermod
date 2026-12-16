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

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// <see cref="SmtpPath"/>: Path = "&lt;" [ A-d-l ":" ] Mailbox "&gt;" (RFC 5321 §4.1.2).
    /// </summary>
    [TestFixture]
    public class SmtpPathTests
    {

        [TestCase("FROM:<sender@client.example>",                        "sender@client.example",         "")]
        [TestCase("from:<sender@client.example> SIZE=10 BODY=8BITMIME",  "sender@client.example",         "SIZE=10 BODY=8BITMIME")]
        [TestCase("FROM: <sender@client.example>",                       "sender@client.example",         "")]
        [TestCase("FROM:<>",                                             "",                              "")]
        [TestCase("FROM:<> RET=HDRS",                                    "",                              "RET=HDRS")]
        [TestCase("FROM:<\"a>b\"@client.example> SMTPUTF8",              "\"a>b\"@client.example",        "SMTPUTF8")]
        [TestCase("FROM:<\"a\\\">\"@client.example>",                    "\"a\\\">\"@client.example",     "")]
        [TestCase("FROM:<@one.example,@two.example:joe@three.example>",  "joe@three.example",             "")]
        public void A_path_and_its_parameters(String Argument, String Mailbox, String Parameters)
        {

            Assert.That(SmtpPath.TryParse(Argument, "FROM:", out var mailbox, out var parameters), Is.True);

            Assert.Multiple(() => {
                Assert.That(mailbox,    Is.EqualTo(Mailbox));
                Assert.That(parameters, Is.EqualTo(Parameters));
            });

        }


        [TestCase("FROM:sender@client.example")]
        [TestCase("FROM:<sender@client.example")]
        [TestCase("FROM:<\"sender@client.example>")]
        [TestCase("FROM:<@relay.example>")]
        [TestCase("FROM:<@relay.example;joe@three.example>")]
        [TestCase("TO:<sender@client.example>")]
        [TestCase("XFROM:<sender@client.example>")]
        public void What_is_no_path(String Argument)

            => Assert.That(SmtpPath.TryParse(Argument, "FROM:", out _, out _), Is.False);


        [TestCase("FROM:<bob@[300.1.1.1]>")]
        [TestCase("FROM:<bob@[1.2.3]>")]
        [TestCase("FROM:<bob@[]>")]
        [TestCase("FROM:<bob@[IPv6:zz::1]>")]
        [TestCase("FROM:<bob@[IPv6:1.2.3.4]>")]
        [TestCase("FROM:<bob@[192.0.2.1>")]
        [TestCase("FROM:<bob@192.0.2.1]>")]
        [TestCase("FROM:<bob@[127.1]>")]
        [TestCase("FROM:<@relay.example:bob@[300.1.1.1]>")]
        [Description("RFC 5321 §4.1.2: Mailbox = Local-part \"@\" ( Domain / address-literal ); §4.1.3: \"Snum = 1*3DIGIT ; representing a decimal integer value in the range 0 through 255\", IPv6-address-literal = \"IPv6:\" IPv6-addr - a domain in brackets that is no address literal makes no path (S-59)")]
        public void S59_A_path_with_no_address_literal_is_no_path(String Argument)

            => Assert.That(SmtpPath.TryParse(Argument, "FROM:", out _, out _), Is.False);


        [TestCase("FROM:<bob@[192.0.2.1]>",               "bob@[192.0.2.1]")]
        [TestCase("FROM:<bob@[IPv6:2001:db8::1]>",        "bob@[IPv6:2001:db8::1]")]
        [TestCase("FROM:<bob@[IPv6:::ffff:192.0.2.1]>",   "bob@[IPv6:::ffff:192.0.2.1]")]
        [TestCase("FROM:<\"[x]\"@hermod.test>",            "\"[x]\"@hermod.test")]
        [Description("RFC 5321 §4.1.3: an address literal is a domain of a path - and a bracket in a quoted local part is no domain (a guard for S-59)")]
        public void S59_A_path_with_an_address_literal(String Argument, String Mailbox)
        {

            Assert.That(SmtpPath.TryParse(Argument, "FROM:", out var mailbox, out _), Is.True);
            Assert.That(mailbox, Is.EqualTo(Mailbox));

        }


        [TestCase("FROM:<alice@\uFF48\uFF45\uFF52\uFF4D\uFF4F\uFF44.test>")]
        [TestCase("FROM:<alice@hermod\u3002test>")]
        [TestCase("FROM:<alice@hermod\uFF0Etest>")]
        [TestCase("FROM:<alice@hermod.test\u3002>")]
        [TestCase("FROM:<alice@her\u00ADmod.test>")]
        [TestCase("FROM:<alice@B\u00DCCHER.test>")]
        [TestCase("FROM:<alice@bu\u0308cher.test>")]
        [Description("RFC 6531 §3.3: sub-domain =/ U-label; RFC 5891 §5.4: a label not in NFC or with a DISALLOWED code point \"MUST be rejected prior to DNS lookup\" - it is no U-label, and the domain a mapping of user input makes of it is not the domain of the path (S-83)")]
        public void S83_A_domain_that_is_no_U_label_is_no_path(String Argument)

            => Assert.That(SmtpPath.TryParse(Argument, "FROM:", out _, out _), Is.False);


        [TestCase("FROM:<alice@b\u00FCcher.test>",        "alice@b\u00FCcher.test")]
        [TestCase("FROM:<alice@stra\u00DFe.test>",        "alice@stra\u00DFe.test")]
        [TestCase("FROM:<alice@M\u00FCnchen.example>",    "alice@M\u00FCnchen.example")]
        [TestCase("FROM:<alice@mx.b\u00FCcher.test>",     "alice@mx.b\u00FCcher.test")]
        [TestCase("FROM:<alice@xn--bcher-kva.test>",      "alice@xn--bcher-kva.test")]
        [Description("RFC 6531 §3.3, RFC 5890 §2.3.2.1: a domain in U-labels or A-labels is the domain of a path (a guard for S-83)")]
        public void S83_A_domain_in_U_labels_is_a_path(String Argument, String Mailbox)
        {

            Assert.That(SmtpPath.TryParse(Argument, "FROM:", out var mailbox, out _), Is.True);
            Assert.That(mailbox, Is.EqualTo(Mailbox));

        }


        // "{64}" stands for a label of 64 times "d", "{63}" for one of 63.
        private static String Labels(String Text)
            => Text.Replace("{64}", new String('d', 64)).Replace("{63}", new String('d', 63));

        [TestCase("FROM:<bob@{64}.example>")]
        [TestCase("FROM:<bob@client.{64}>")]
        [TestCase("FROM:<bob@mx.{64}.example>")]
        [TestCase("FROM:<bob@{64}{64}.example>")]
        [TestCase("FROM:<bob@b\u00FCcher{64}.example>")]
        [Description("RFC 5321 §2.3.5: the components of a domain are labels of RFC 1035, and \"Only resolvable, fully-qualified domain names (FQDNs) are permitted\"; RFC 1035 §2.3.4: \"labels 63 octets or less\" - a domain with a longer label is no domain of a path (S-84)")]
        public void S84_A_domain_with_a_label_of_more_than_63_octets_is_no_path(String Argument)

            => Assert.That(SmtpPath.TryParse(Labels(Argument), "FROM:", out _, out _), Is.False);


        [TestCase("FROM:<bob@{63}.example>")]
        [TestCase("FROM:<bob@client.{63}>")]
        [TestCase("FROM:<bob@{63}.{63}.{63}.example>")]
        [TestCase("FROM:<{63}x@client.example>")]
        [Description("RFC 1035 §2.3.4: \"labels 63 octets or less\" - a domain whose labels have 63 octets is the domain of a path; the local-part has a limit of its own, 64 octets (RFC 5321 §4.5.3.1.1) (a guard for S-84)")]
        public void S84_A_domain_with_labels_of_63_octets_is_a_path(String Argument)
        {

            Assert.That(SmtpPath.TryParse(Labels(Argument), "FROM:", out var mailbox, out _), Is.True);
            Assert.That(mailbox, Is.EqualTo(Labels(Argument)["FROM:<".Length..^1]));

        }


        [TestCase("FROM:<a..b@client.example>")]
        [TestCase("FROM:<.alice@client.example>")]
        [TestCase("FROM:<alice.@client.example>")]
        [TestCase("FROM:<.@client.example>")]
        [TestCase("FROM:<john doe@client.example>")]
        [TestCase("FROM:<a,b@client.example>")]
        [TestCase("FROM:<a(b)@client.example>")]
        [TestCase("FROM:<a\\b@client.example>")]
        [TestCase("FROM:<\"a\"b@client.example>")]
        [TestCase("FROM:<\"a\\\"@client.example>")]
        [TestCase("FROM:<\"a\tb\"@client.example>")]
        [TestCase("FROM:<@relay.example:a..b@client.example>")]
        [Description("RFC 5321 §4.1.2: Local-part = Dot-string / Quoted-string, Dot-string = Atom *(\".\"  Atom), Atom = 1*atext, qtextSMTP = %d32-33 / %d35-91 / %d93-126 - a local part that is neither makes no path (S-68)")]
        public void S68_A_local_part_that_is_no_dot_string_is_no_path(String Argument)

            => Assert.That(SmtpPath.TryParse(Argument, "FROM:", out _, out _), Is.False);


        [TestCase("FROM:<first.last@client.example>",                 "first.last@client.example")]
        [TestCase("FROM:<!#$%&'*+-/=?^_`{|}~@client.example>",        "!#$%&'*+-/=?^_`{|}~@client.example")]
        [TestCase("FROM:<\"a..b\"@client.example>",                   "\"a..b\"@client.example")]
        [TestCase("FROM:<\"john doe\"@client.example>",               "\"john doe\"@client.example")]
        [TestCase("FROM:<\"\"@client.example>",                       "\"\"@client.example")]
        [TestCase("FROM:<jöran.ü@client.example>",                     "jöran.ü@client.example")]
        [TestCase("FROM:<\"jöran doe\"@client.example>",               "\"jöran doe\"@client.example")]
        [Description("RFC 5321 §4.1.2: atoms of atext (RFC 5322 §3.2.3) with dots between them, a Quoted-string of qtextSMTP and quoted-pairSMTP; RFC 6531 §3.3: atext =/ UTF8-non-ascii, qtextSMTP =/ UTF8-non-ascii (a guard for S-68)")]
        public void S68_A_local_part_that_is_a_dot_string_or_a_quoted_string(String Argument, String Mailbox)
        {

            Assert.That(SmtpPath.TryParse(Argument, "FROM:", out var mailbox, out _), Is.True);
            Assert.That(mailbox, Is.EqualTo(Mailbox));

        }


        [TestCase("FROM:<bob@client..example>")]
        [TestCase("FROM:<bob@.client.example>")]
        [TestCase("FROM:<bob@client.example.>")]
        [TestCase("FROM:<bob@-client.example>")]
        [TestCase("FROM:<bob@client-.example>")]
        [TestCase("FROM:<bob@cli_ent.example>")]
        [TestCase("FROM:<bob@client example>")]
        [TestCase("FROM:<bob@>")]
        [TestCase("FROM:<bob@a@client.example>")]
        [TestCase("FROM:<bob>")]
        [TestCase("FROM:<Postmaster>")]
        [TestCase("FROM:<bob@bü_cher.example>")]
        [Description("RFC 5321 §4.1.2: Domain = sub-domain *(\".\" sub-domain), sub-domain = Let-dig [Ldh-str], Ldh-str = *( ALPHA / DIGIT / \"-\" ) Let-dig - a domain that is none makes no path, nor does a mailbox without one in MAIL (S-69)")]
        public void S69_A_domain_that_is_no_domain_is_no_path(String Argument)

            => Assert.That(SmtpPath.TryParse(Argument, "FROM:", out _, out _), Is.False);


        [TestCase("TO:<bob>")]
        [TestCase("TO:<bob@>")]
        [TestCase("TO:<bob@client..example>")]
        [TestCase("TO:<Postmaster.x>")]
        [Description("RFC 5321 §4.1.1.3: \"RCPT TO:\" ( \"<Postmaster@\" Domain \">\" / \"<Postmaster>\" / Forward-path ) - in RCPT too, only the postmaster goes without a domain (S-69)")]
        public void S69_A_recipient_with_no_domain_is_no_path(String Argument)

            => Assert.That(SmtpPath.TryParse(Argument, "TO:", out _, out _), Is.False);


        [TestCase("FROM:<bob@x-1.client.example>",     "FROM:", "bob@x-1.client.example")]
        [TestCase("FROM:<bob@1client.example>",        "FROM:", "bob@1client.example")]
        [TestCase("FROM:<bob@intranet>",               "FROM:", "bob@intranet")]
        [TestCase("FROM:<bob@xn--bcher-kva.example>",  "FROM:", "bob@xn--bcher-kva.example")]
        [TestCase("FROM:<bob@bücher.example>",          "FROM:", "bob@bücher.example")]
        [TestCase("TO:<Postmaster>",                   "TO:",   "Postmaster")]
        [TestCase("TO:<postmaster>",                   "TO:",   "postmaster")]
        [TestCase("TO:<Postmaster@hermod.test>",       "TO:",   "Postmaster@hermod.test")]
        [TestCase("TO:<>",                             "TO:",   "")]
        [Description("RFC 5321 §4.1.2: letters, digits and hyphens inside a label, a digit first, one label; RFC 6531 §3.3: sub-domain =/ U-label; §4.1.1.3: \"<Postmaster>\" in RCPT - and \"<>\" is given as \"\", for RCPT to refuse (a guard for S-69)")]
        public void S69_A_path_with_a_domain(String Argument, String Keyword, String Mailbox)
        {

            Assert.That(SmtpPath.TryParse(Argument, Keyword, out var mailbox, out _), Is.True);
            Assert.That(mailbox, Is.EqualTo(Mailbox));

        }


        [TestCase("alice@hermod.test",             "hermod.test",         "alice")]
        [TestCase("\"alice@home\"@hermod.test",     "hermod.test",         "\"alice@home\"")]
        [TestCase("\"a\\\"@b\"@hermod.test",        "hermod.test",         "\"a\\\"@b\"")]
        [TestCase("alice@[IPv6:2001:db8::1]",       "[IPv6:2001:db8::1]",  "alice")]
        [TestCase("postmaster",                     "",                    "postmaster")]
        [TestCase("\"unclosed@hermod.test",         "",                    "\"unclosed@hermod.test")]
        public void The_domain_follows_the_local_part(String Mailbox, String Domain, String LocalPart)
        {

            Assert.Multiple(() => {
                Assert.That(SmtpPath.DomainOf   (Mailbox), Is.EqualTo(Domain));
                Assert.That(SmtpPath.LocalPartOf(Mailbox), Is.EqualTo(LocalPart));
            });

        }


        [TestCase("postmaster@hermod.test",                          "postmaster")]
        [TestCase("\"postmaster\"@hermod.test",                      "postmaster")]
        [TestCase("\"PostMaster\"@hermod.test",                      "PostMaster")]
        [TestCase("\"post\\master\"@hermod.test",                    "postmaster")]
        [TestCase("\"\\p\\o\\s\\t\\m\\a\\s\\t\\e\\r\"@hermod.test",  "postmaster")]
        [TestCase("\"post master\"@hermod.test",                     "post master")]
        [TestCase("\"a\\\"@b\"@hermod.test",                         "a\"@b")]
        [TestCase("\"post\\\\master\"@hermod.test",                  "post\\master")]
        [TestCase("\"\"@hermod.test",                                "")]
        [TestCase("postmaster",                                      "postmaster")]
        [Description("RFC 5321 §4.1.2: \"all quoted forms MUST be treated as equivalent\"; RFC 5322 §3.2.4: the quote characters are no part of the quoted-string, and the \"\\\" of a quoted-pair is semantically \"invisible\" (S-85)")]
        public void S85_A_local_part_is_the_name_it_quotes(String Mailbox, String Name)

            => Assert.That(SmtpPath.UnquotedLocalPartOf(Mailbox), Is.EqualTo(Name));


        [TestCase("you@hermod.test\r\nRCPT TO:<postmaster",  TestName = "A mailbox with CR LF and a command has a control character")]
        [TestCase("you\nthere@hermod.test",                  TestName = "A mailbox with a bare LF has a control character")]
        [TestCase("you@hermod.test\r",                       TestName = "A mailbox with a bare CR has a control character")]
        [TestCase("you\there@hermod.test",                   TestName = "A mailbox with an HT has a control character")]
        [TestCase("you\0@hermod.test",                       TestName = "A mailbox with a NUL has a control character")]
        [TestCase("you\x1F@hermod.test",                     TestName = "A mailbox with a US has a control character")]
        [TestCase("you\x7F@hermod.test",                     TestName = "A mailbox with a DEL has a control character")]
        [Description("RFC 5321 §4.1.2: ASCII \"control characters\" (decimal value 0-31 and 127) \"MUST NOT be used in MAIL or RCPT commands\" (C-29, O-39)")]
        public void A_mailbox_with_a_control_character(String Mailbox)

            => Assert.That(SmtpPath.HasControlCharacter(Mailbox), Is.True);


        [TestCase("you@hermod.test")]
        [TestCase("\"you there\"@hermod.test")]
        [TestCase("a-b+c~!#$%&'*/=?^_`{|}@hermod.test")]
        [TestCase("jörg@bücher.example")]
        [TestCase("")]
        [Description("RFC 5321 §4.1.2: a space, graphic ASCII and UTF-8 are no control characters (a guard for C-29, O-39)")]
        public void A_mailbox_without_a_control_character(String Mailbox)

            => Assert.That(SmtpPath.HasControlCharacter(Mailbox), Is.False);

    }

}
