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

using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// RFC 5322 §4.4: obs-angle-addr = [CFWS] "&lt;" obs-route addr-spec "&gt;" [CFWS], obs-route = obs-domain-list
    /// ":" - a route an address was once sent along, and white space or a comment behind its colon, since
    /// addr-spec begins with [CFWS].
    /// </summary>
    [TestFixture]
    public sealed class AddressRouteSpacingTests
    {

        #region E-88: white space behind the route

        public static IEnumerable<TestCaseData> Routes()
        {

            static TestCaseData Case(String Value)
                => new TestCaseData(Value).SetName($"The address behind a route is the addr-spec alone: {Value}");

            yield return Case("Mary Smith <@two.example.com: mary@example.net>");
            yield return Case("<@one.example.com, @two.example.com: mary@example.net>");
            yield return Case("Mary Smith <@two.example.com:(behind the route) mary@example.net>");

            yield return Case("Mary Smith <@two.example.com:mary@example.net>");
            yield return Case("Mary Smith <@machine.tld:mary@example.net>, , jdoe@test.example");
            yield return Case("Mary Smith < mary@example.net >");

        }

        [TestCaseSource(nameof(Routes))]
        [Description("RFC 5322 §4.4: obs-angle-addr = [CFWS] \"<\" obs-route addr-spec \">\" [CFWS], obs-route = obs-domain-list \":\"; §3.4.1: local-part = dot-atom / quoted-string / obs-local-part, §3.2.3: dot-atom = [CFWS] dot-atom-text [CFWS]; §4.4: \"When interpreting addresses, the route portion SHOULD be ignored\" - the address is what is left, without the white space")]
        public void The_address_behind_a_route_is_the_addr_spec_alone(String Value)
        {

            Assert.That(MailboxAddress.ParseList(Value)[0].Address, Is.EqualTo("mary@example.net"));

        }

        #endregion

    }

}
