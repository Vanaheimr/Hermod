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
    /// The addresses a TLS-RPT record names: an internationalized domain in A-labels, each mailbox
    /// once. The finding T-20 of SMTPConformanceTests.
    /// </summary>
    public partial class TlsRptTests
    {

        [TestCase("mailto:tlsrpt@b%C3%BCcher.test",                                       new[] { "tlsrpt@xn--bcher-kva.test" },                  TestName = "TLSRPT rua: an internationalized domain, percent-encoded")]
        [TestCase("mailto:tlsrpt@b%C3%BCcher.test,mailto:tlsrpt@xn--bcher-kva.test",      new[] { "tlsrpt@xn--bcher-kva.test" },                  TestName = "TLSRPT rua: one mailbox, its domain in both forms")]
        [TestCase("mailto:tlsrpt@policy.test,mailto:tlsrpt@POLICY.test",                  new[] { "tlsrpt@policy.test" },                         TestName = "TLSRPT rua: one mailbox, its domain in another case")]
        [TestCase("mailto:tlsrpt@xn--bcher-kva.test",                                     new[] { "tlsrpt@xn--bcher-kva.test" },                  TestName = "TLSRPT rua: an internationalized domain, in A-labels (a guard)")]
        [TestCase("mailto:TLSRPT@policy.test,mailto:tlsrpt@policy.test",                  new[] { "TLSRPT@policy.test", "tlsrpt@policy.test" },   TestName = "TLSRPT rua: two local-parts that differ in case (a guard)")]
        [Description("T-20 - RFC 8460 §3: \"In the case of \"mailto\", reports should be submitted to the specified email address [RFC6068]\"; RFC 6068 §2: \"When the internationalized domain name is used to compose a message, the name MUST be transformed to the Internationalizing Domain Names in Applications (IDNA) encoding [RFC5891] where appropriate\"")]
        public void A_TLSRPT_record_names_its_mailboxes(String Rua, String[] Addresses)
            => Assert.That(TlsRptResolver.Parse($"v=TLSRPTv1; rua={Rua}").RuaMailto, Is.EqualTo(Addresses));

    }

}
