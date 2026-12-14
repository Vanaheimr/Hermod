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

using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// MAIL and RCPT parameters (RFC 5321 §4.1.1.11, §4.1.2): what is accepted, what is
    /// 501 (a known parameter with an invalid value) and what is 555 (not recognised or
    /// not implemented).
    /// </summary>
    [TestFixture]
    public class ESMTPParametersTests
    {

        private static Int32 Mail(String Parameters, Boolean ExtendedSmtp = true)
        {
            var (parsed, error) = ESMTPParameters.Parse(Parameters);
            return (error ?? ESMTPParameters.ValidateMail(parsed, ExtendedSmtp))?.Code ?? 250;
        }

        private static Int32 Rcpt(String Parameters, Boolean ExtendedSmtp = true)
        {
            var (parsed, error) = ESMTPParameters.Parse(Parameters);
            return (error ?? ESMTPParameters.ValidateRcpt(parsed, ExtendedSmtp))?.Code ?? 250;
        }


        [TestCase("",                                      250)]
        [TestCase("SIZE=12345",                            250)]
        [TestCase("size=12345 body=8bitmime",              250, TestName = "Keywords and values are case-insensitive")]
        [TestCase("BODY=7BIT",                             250)]
        [TestCase("SMTPUTF8",                              250)]
        [TestCase("SMTPUTF8 SMTPUTF8",                     250, TestName = "A repeated identical parameter is tolerated (smtplib does this)")]
        [TestCase("RET=HDRS ENVID=QQ314159+2B42",          250)]
        [TestCase("MT-PRIORITY=-9",                        250)]
        [TestCase("MT-PRIORITY=0",                         250)]
        [TestCase("MT-PRIORITY=9",                         250)]
        [TestCase("REQUIRETLS",                            250)]
        [TestCase("AUTH=<>",                               250)]
        [TestCase("AUTH=alice+40hermod.test",              250)]
        [TestCase("AUTH=+22a+20b+22+40hermod.test",        250, TestName = "An AUTH that stands for a mailbox with a quoted local part is taken (RFC 4954 §5)")]
        [TestCase("AUTH=alice+40+5B192.0.2.1+5D",          250, TestName = "An AUTH that stands for a mailbox at an address literal is taken (RFC 4954 §5)")]
        [TestCase("AUTH=+3C+3E",                           250, TestName = "An AUTH whose hexchars stand for <> is taken (RFC 4954 §8)")]
        [TestCase("AUTH=nobody",                           501, TestName = "An AUTH that stands for a name without a domain is 501 (RFC 4954 §8)")]
        [TestCase("AUTH=alice+40",                         501, TestName = "An AUTH that stands for a mailbox without a domain is 501 (RFC 4954 §8)")]
        [TestCase("AUTH=+40hermod.test",                   501, TestName = "An AUTH that stands for a mailbox without a local part is 501 (RFC 4954 §8)")]
        [TestCase("AUTH=alice+0D+0A+40hermod.test",        501, TestName = "An AUTH that stands for CR LF in the local part is 501 (RFC 4954 §8)")]
        [TestCase("AUTH=a..b+40hermod.test",               501, TestName = "An AUTH that stands for a local part with an empty atom is 501 (RFC 4954 §8)")]
        [TestCase("AUTH=alice+40-hermod.test",             501, TestName = "An AUTH that stands for a domain that is none is 501 (RFC 4954 §8)")]
        [TestCase("AUTH=a+C3+40hermod.test",               501, TestName = "An AUTH that stands for octets that are no UTF-8 is 501 (RFC 4954 §8)")]
        [TestCase("AUTH=<",                                501, TestName = "An AUTH that stands for half of <> is 501 (RFC 4954 §8)")]
        [TestCase("AUTH",                                  501, TestName = "An AUTH without a value is 501 (RFC 4954 §5)")]
        [TestCase("X-NO-SUCH-PARAM=1",                     555)]
        [TestCase("BODY=BINARYMIME",                       555, TestName = "BODY=BINARYMIME is not advertised, so 555")]
        [TestCase("SIZE=huge",                             501)]
        [TestCase("SIZE=123456789012345678901",            501, TestName = "SIZE has at most 20 digits")]
        [TestCase("SIZE",                                  501)]
        [TestCase("BODY=9BITMIME",                         501)]
        [TestCase("SMTPUTF8=yes",                          501)]
        [TestCase("RET=BODY",                              501)]
        [TestCase("ENVID=has+zzbadhex",                    501)]
        [TestCase("ENVID=a+0D+0Ab",                        501, TestName = "An ENVID that stands for CR LF is 501 (RFC 3461 §4.4, §5.1)")]
        [TestCase("ENVID=a+00b",                           501, TestName = "An ENVID that stands for a NUL is 501 (RFC 3461 §4.4, §5.1)")]
        [TestCase("ENVID=a+7Fb",                           501, TestName = "An ENVID that stands for DEL is 501 (RFC 3461 §4.4, §5.1)")]
        [TestCase("ENVID=caf+C3+A9",                       501, TestName = "An ENVID that stands for octets beyond US-ASCII is 501 (RFC 3461 §4.4, §5.1)")]
        [TestCase("ENVID=QQ+20314159+2B42",                250, TestName = "An ENVID that stands for a space and a plus sign is taken (RFC 3461 §4.4)")]
        [TestCase("ENVID=tab+09ok",                        250, TestName = "An ENVID that stands for a tab is taken (RFC 3461 §4.4)")]
        [TestCase("MT-PRIORITY=10",                        501)]
        [TestCase("MT-PRIORITY=+3",                        501, TestName = "MT-PRIORITY has no plus sign (RFC 6710 §7)")]
        [TestCase("MT-PRIORITY=-0",                        501, TestName = "MT-PRIORITY has no minus zero (RFC 6710 §7)")]
        [TestCase("MT-PRIORITY=05",                        501, TestName = "MT-PRIORITY has no leading zero (RFC 6710 §7)")]
        [TestCase("MT-PRIORITY=3 MT-PRIORITY=3",           501, TestName = "MT-PRIORITY twice is 501, even with the same value (RFC 6710 §4.1)")]
        [TestCase("MT-PRIORITY=3 mt-priority=-3",          501)]
        [TestCase("SIZE=1 SIZE=2",                         501, TestName = "One parameter with two different values is 501")]
        [TestCase("SIZE=1000 SIZE=1000",                   501, TestName = "SIZE twice is 501, even with the same value (RFC 1870 §6)")]
        [TestCase("RET=HDRS RET=HDRS",                     501, TestName = "RET twice is 501, even with the same value (RFC 3461 §4.5)")]
        [TestCase("ENVID=QQ314159 envid=QQ314159",         501, TestName = "ENVID twice is 501, even with the same value (RFC 3461 §4.5)")]
        [TestCase("BODY=8BITMIME SMTPUTF8 BODY=8BITMIME SMTPUTF8", 250, TestName = "BODY and SMTPUTF8 twice with the same value are tolerated (smtplib adds both)")]
        [TestCase("SIZE=",                                 501)]
        [TestCase("-BAD=1",                                501)]
        public void Mail_parameters(String Parameters, Int32 Expected)
            => Assert.That(Mail(Parameters), Is.EqualTo(Expected));


        [Test]
        public void After_HELO_no_parameter_is_available()
            => Assert.That(Mail("SIZE=100", ExtendedSmtp: false), Is.EqualTo(555));


        [TestCase("",                                      250)]
        [TestCase("NOTIFY=SUCCESS,FAILURE",                250)]
        [TestCase("NOTIFY=never",                          250)]
        [TestCase("NOTIFY=DELAY ORCPT=rfc822;bob@example.org", 250)]
        [TestCase("NOTIFY=NEVER,SUCCESS",                  501, TestName = "NEVER must appear by itself (RFC 3461 §4.1)")]
        [TestCase("NOTIFY=SUCCESS,SUCCESS",                501)]
        [TestCase("NOTIFY=FAILURE NOTIFY=FAILURE",         501, TestName = "NOTIFY twice is 501, even with the same value (RFC 3461 §4.5)")]
        [TestCase("ORCPT=rfc822;bob@example.org ORCPT=rfc822;bob@example.org", 501, TestName = "ORCPT twice is 501, even with the same value (RFC 3461 §4.5)")]
        [TestCase("NOTIFY=SOMETIMES",                      501)]
        [TestCase("ORCPT=bob@example.org",                 501, TestName = "ORCPT needs an addr-type")]
        [TestCase("ORCPT=rfc822;a+0D+0Ab@example.org",     501, TestName = "An ORCPT that stands for CR LF is 501 (RFC 3461 §4.2, §5.1)")]
        [TestCase("ORCPT=rfc822;a+00b@example.org",        501, TestName = "An ORCPT that stands for a NUL is 501 (RFC 3461 §4.2, §5.1)")]
        [TestCase("ORCPT=rfc822;bob+2Bdsn@example.org",    250, TestName = "An ORCPT that stands for a plus sign is taken (RFC 3461 §4.2)")]
        [TestCase("ORCPT=rfc822;a+7Fb@example.org",        501, TestName = "An ORCPT that stands for DEL is 501 (RFC 3461 §4.2, §5.1)")]
        [TestCase("ORCPT=rfc822;a+C2+85b@example.org",     501, TestName = "An ORCPT that stands for a C1 control is 501 (RFC 3461 §4.2, §5.1)")]
        [TestCase("ORCPT=rfc822;a+C3b@example.org",        501, TestName = "An ORCPT that stands for octets that are no UTF-8 is 501 (RFC 3461 §4.2, §5.1)")]
        [TestCase("ORCPT=rfc822;j+C3+B6ran@example.org",   250, TestName = "An ORCPT that stands for a UTF-8 address is taken, as Postfix writes it (RFC 6533 §3)")]
        [TestCase("X-NO-SUCH-PARAM",                       555)]
        public void Rcpt_parameters(String Parameters, Int32 Expected)
            => Assert.That(Rcpt(Parameters), Is.EqualTo(Expected));

    }

}
