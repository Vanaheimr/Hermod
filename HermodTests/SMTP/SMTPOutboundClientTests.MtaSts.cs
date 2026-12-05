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

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// MTA-STS (RFC 8461): which TXT records and policies count, how a policy is fetched and
    /// kept, which MX hosts it allows, what the relay does under it, and why a policy could not be
    /// had. The findings M-1 to M-7, M-9 to M-11 and T-8 of SMTPConformanceTests.
    /// </summary>
    public partial class SMTPOutboundClientTests
    {

        #region Setup

        private const String PolicyDomain = "next.example";

        private const String EnforcePolicy = "version: STSv1\r\nmode: enforce\r\nmx: mail.next.example\r\nmx: *.mx.next.example\r\nmax_age: 604800\r\n";

        /// <summary>
        /// A DNS client with the _mta-sts TXT records and MX records a test gives it.
        /// </summary>
        private sealed class PolicyDns : IDNSClient
        {

            private static readonly DNSServerConfig origin = new (IPv4Address.Localhost, IPPort.Parse(53));

            public volatile String[]  Txt     = [ "v=STSv1; id=20261004;" ];
            public          String[]  Mx      = [];
            public          String    Domain  = PolicyDomain;

            private Task<DNSInfo> Answer(String Name, IEnumerable<DNSResourceRecordTypes> Types)
            {

                var answers = new List<IDNSResourceRecord>();

                if (Types.Contains(DNSResourceRecordTypes.TXT) && Name.TrimEnd('.') == $"_mta-sts.{Domain}")
                    answers.AddRange(Txt.Select(text => new TXT(DomainName.ParseLenient(Name), DNSQueryClasses.IN, TimeSpan.FromHours(1), text)));

                if (Types.Contains(DNSResourceRecordTypes.MX) && Name.TrimEnd('.') == Domain)
                    answers.AddRange(Mx.Select(host => new MX(DomainName.Parse(Domain), DNSQueryClasses.IN, TimeSpan.FromHours(1), 10, DomainName.Parse(host))));

                return Task.FromResult(new DNSInfo(origin, 0, true, false, true, false, DNSResponseCodes.NoError,
                                                   answers, [], [], true, false, TimeSpan.FromSeconds(1), TimeSpan.Zero));

            }

            public Task<DNSInfo> Query(DomainName DomainName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                       Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
                => Answer(DomainName.FullName, ResourceRecordTypes);

            public Task<DNSInfo> Query(DNSServiceName DNSServiceName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                       Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
                => Answer(DNSServiceName.FullName, ResourceRecordTypes);

            public override String ToString()
                => nameof(PolicyDns);

            public void Dispose() { }

            public ValueTask DisposeAsync()
                => ValueTask.CompletedTask;

        }

        /// <summary>
        /// The Policy Host: answers https://mta-sts.next.example/.well-known/mta-sts.txt (or that
        /// of another <see cref="Domain"/>) as told.
        /// </summary>
        private sealed class PolicyHost : HttpMessageHandler
        {

            public          String          Domain        = PolicyDomain;
            public volatile String          Policy        = EnforcePolicy;

            /// <summary>
            /// The octets of the policy, when not <see cref="Policy"/> in UTF-8.
            /// </summary>
            public volatile Byte[]?         Body;

            /// <summary>
            /// The Content-Type header field as it is sent - parameters and all; none when null.
            /// </summary>
            public volatile String?         ContentType   = "text/plain";
            public          HttpStatusCode  Status        = HttpStatusCode.OK;
            public          Uri?            RedirectedTo;
            public          Exception?      Throws;
            public          Int32           Requests;

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage Request, CancellationToken CancellationToken)
            {

                Interlocked.Increment(ref Requests);

                Assert.That(Request.RequestUri, Is.EqualTo(new Uri($"https://mta-sts.{Domain}/.well-known/mta-sts.txt")));

                if (Throws is not null)
                    return Task.FromException<HttpResponseMessage>(Throws);

                var content  = new ByteArrayContent(Body ?? Encoding.UTF8.GetBytes(Policy));
                if (ContentType is not null)
                    content.Headers.TryAddWithoutValidation("Content-Type", ContentType);

                var response = new HttpResponseMessage(Status) { Content = content };

                if (Status is HttpStatusCode.MovedPermanently or HttpStatusCode.Found)
                    response.Headers.Location = new Uri($"https://elsewhere.example/policy.txt");

                // As a handler that follows redirects would hand it back: from where it ended up.
                response.RequestMessage = RedirectedTo is not null
                                              ? new HttpRequestMessage(HttpMethod.Get, RedirectedTo)
                                              : Request;

                return Task.FromResult(response);

            }

        }

        private static async Task<MtaStsPolicy> PolicyFor(PolicyDns Dns, PolicyHost Host)
        {
            using var resolver = new MtaStsResolver(Dns, new QuietLogger(), Host);
            return await resolver.GetPolicyAsync(PolicyDomain);
        }

        #endregion


        #region M-1: MX host validation

        [TestCase("*.example.com",    "mail.example.com",      true)]
        [TestCase("*.example.com",    "MAIL.Example.COM.",     true)]
        [TestCase("mail.example.com", "mail.example.com",      true)]
        [TestCase("*.example.com",    "example.com",           false)]
        [TestCase("*.example.com",    "foo.bar.example.com",   false)]
        [TestCase("*.example.com",    "mailexample.com",       false)]
        [TestCase("mail.example.com", "mail.example.com.evil", false)]
        [Description("M-1 - RFC 8461 §4.1: \"*\" matches exactly the left-most label")]
        public void An_mx_pattern_matches_as_RFC_8461_says(String Pattern, String MxHost, Boolean Matches)
        {
            Assert.That(new MtaStsPolicy { Mode = MtaStsMode.Enforce, MxPatterns = [ Pattern ], MaxAge = TimeSpan.FromDays(1) }.MatchesMx(MxHost),
                        Is.EqualTo(Matches));
        }

        #endregion

        #region M-2: the TXT record

        [TestCase(new[] { "v=STSv1; id=20261004;" },                                   MtaStsMode.Enforce, TestName = "TXT: a valid record")]
        [TestCase(new[] { "v=STSv1;id=20261004" },                                     MtaStsMode.Enforce, TestName = "TXT: no spaces, no trailing delimiter")]
        [TestCase(new[] { "v=STSv1; id=20261004; ext_1=x", "google-site-verification=abc" }, MtaStsMode.Enforce, TestName = "TXT: an extension, and a record of another kind next to it")]
        [TestCase(new[] { "id=20261004; v=STSv1;" },                                   MtaStsMode.None,    TestName = "TXT: not beginning with v=STSv1")]
        [TestCase(new[] { "v=STSv1; id=20261004;", "v=STSv1; id=20261005;" },         MtaStsMode.None,    TestName = "TXT: two records")]
        [TestCase(new[] { "v=STSv1;" },                                                MtaStsMode.None,    TestName = "TXT: no id")]
        [TestCase(new[] { "v=STSv1; id=2026-10-04;" },                                 MtaStsMode.None,    TestName = "TXT: an id with a dash")]
        [TestCase(new[] { "v=STSv1; id=123456789012345678901234567890123;" },          MtaStsMode.None,    TestName = "TXT: an id of 33 characters")]
        [TestCase(new[] { "v=STSv10; id=20261004;" },                                  MtaStsMode.None,    TestName = "TXT: another version")]
        [Description("M-2 - RFC 8461 §3.1: records not beginning with \"v=STSv1;\" are discarded; not exactly one left, or one syntactically invalid, means no policy")]
        public async Task Only_one_valid_TXT_record_announces_a_policy(String[] Txt, MtaStsMode Mode)
        {

            var host   = new PolicyHost();
            var policy = await PolicyFor(new PolicyDns { Txt = Txt }, host);

            Assert.That(policy.Mode, Is.EqualTo(Mode));

            if (Mode == MtaStsMode.None)
                Assert.That(host.Requests, Is.Zero, "no TXT record, no HTTPS request");

        }

        #endregion

        #region M-3: the policy

        [TestCase("version: STSv1\nmode: enforce\nmx: mail.next.example\nmax_age: 604800",                      MtaStsMode.Enforce, TestName = "Policy: LF line ends")]
        [TestCase("version: STSv1\r\nmode: testing\r\nmx: mail.next.example\r\nmax_age: 86400\r\nfoo: bar\r\n", MtaStsMode.Testing, TestName = "Policy: an unknown field is ignored")]
        [TestCase("version: STSv1\r\nmode: none\r\nmax_age: 86400\r\n",                                         MtaStsMode.None,    TestName = "Policy: mode none needs no mx")]
        [TestCase("version: STSv1\r\nmode: enforce\r\nmode: none\r\nmx: mail.next.example\r\nmax_age: 86400\r\n", MtaStsMode.Enforce, TestName = "Policy: a repeated field counts the first time")]
        [TestCase("mode: enforce\r\nmx: mail.next.example\r\nmax_age: 86400\r\n",                               MtaStsMode.None,    TestName = "Policy: no version")]
        [TestCase("version: STSv1\r\nmode: enforce\r\nmx: mail.next.example\r\n",                               MtaStsMode.None,    TestName = "Policy: no max_age")]
        [TestCase("version: STSv1\r\nmode: enforce\r\nmax_age: 86400\r\n",                                      MtaStsMode.None,    TestName = "Policy: enforce without mx")]
        [TestCase("version: STSv1\r\nmode: strict\r\nmx: mail.next.example\r\nmax_age: 86400\r\n",              MtaStsMode.None,    TestName = "Policy: an unknown mode")]
        [TestCase("version: STSv1\r\nmode: enforce\r\nmx: mail.next.example\r\nmax_age: soon\r\n",              MtaStsMode.None,    TestName = "Policy: max_age not a number")]
        [TestCase("<html><body>Not found</body></html>",                                                       MtaStsMode.None,    TestName = "Policy: not a policy")]
        [Description("M-3 - RFC 8461 §3.2: version, mode and max_age required once, mx at least once unless mode is none; a repeated field counts the first time, unknown ones are ignored")]
        public async Task Only_a_valid_policy_counts(String Policy, MtaStsMode Mode)
        {
            Assert.That((await PolicyFor(new PolicyDns(), new PolicyHost { Policy = Policy })).Mode, Is.EqualTo(Mode));
        }


        [Test(Description = "M-3 - RFC 8461 §3.2: max_age has a maximum of 31557600 seconds")]
        public async Task A_max_age_above_a_year_is_a_year()
        {

            var policy = await PolicyFor(new PolicyDns(), new PolicyHost { Policy = EnforcePolicy.Replace("604800", "9999999999") });

            Assert.That(policy.MaxAge, Is.EqualTo(TimeSpan.FromSeconds(MtaStsResolver.MaxMaxAge)));

        }


        [Test(Description = "M-3 - RFC 8461 §3.2: \"senders SHOULD validate that the media type is 'text/plain'\"")]
        public async Task A_policy_that_is_not_text_plain_does_not_count()
        {
            Assert.That((await PolicyFor(new PolicyDns(), new PolicyHost { ContentType = "text/html" })).Mode, Is.EqualTo(MtaStsMode.None));
        }

        #endregion

        #region M-4: redirects

        [Test(Description = "M-4 - RFC 8461 §3.3: \"Policies fetched via HTTPS are only valid if the HTTP response code is 200 (OK). HTTP 3xx redirects MUST NOT be followed\"")]
        public async Task A_redirect_is_not_a_policy()
        {
            Assert.That((await PolicyFor(new PolicyDns(), new PolicyHost { Status = HttpStatusCode.MovedPermanently })).Mode, Is.EqualTo(MtaStsMode.None));
        }


        [Test(Description = "M-4 - RFC 8461 §3.3: a policy that a handler of the operator's fetched by following a redirect is not taken")]
        public async Task A_policy_reached_through_a_redirect_is_not_taken()
        {
            Assert.That((await PolicyFor(new PolicyDns(), new PolicyHost { RedirectedTo = new Uri("https://elsewhere.example/policy.txt") })).Mode,
                        Is.EqualTo(MtaStsMode.None));
        }


        [Test(Description = "M-4 - RFC 8461 §3.3: the resolver's own handler follows no redirects")]
        public void The_default_handler_follows_no_redirects()
        {
            using var handler = (SocketsHttpHandler) MtaStsResolver.CreateDefaultHandler(null);
            Assert.That(handler.AllowAutoRedirect, Is.False);
        }

        #endregion

        #region M-5: a new policy is looked for; an enforce failure is transient

        [Test(Description = "M-5 - RFC 8461 §3, §5: a new id in the TXT record means a new policy - fetched, not the cached one used until its max_age")]
        public async Task A_new_policy_id_fetches_the_new_policy()
        {

            var dns  = new PolicyDns();
            var host = new PolicyHost();
            using var resolver = new MtaStsResolver(dns, new QuietLogger(), host);

            var first = await resolver.GetPolicyAsync(PolicyDomain);
            var again = await resolver.GetPolicyAsync(PolicyDomain);

            dns.Txt     = [ "v=STSv1; id=20261005;" ];
            host.Policy = "version: STSv1\r\nmode: none\r\nmax_age: 86400\r\n";

            var updated = await resolver.GetPolicyAsync(PolicyDomain);

            Assert.Multiple(() => {
                Assert.That(first.Mode,     Is.EqualTo(MtaStsMode.Enforce));
                Assert.That(again.Mode,     Is.EqualTo(MtaStsMode.Enforce));
                Assert.That(updated.Mode,   Is.EqualTo(MtaStsMode.None), "the policy of id 20261005");
                Assert.That(host.Requests,  Is.EqualTo(2),               "the same id is not fetched twice");
            });

        }


        [Test(Description = "M-5 - RFC 8461 §3.3: \"if no 'live' policy can be discovered via DNS or fetched via HTTPS, but a valid (non-expired) policy exists in the sender's cache, the sender MUST apply that cached policy\"")]
        public async Task The_cached_policy_applies_when_no_live_one_can_be_had()
        {

            var dns  = new PolicyDns();
            var host = new PolicyHost();
            using var resolver = new MtaStsResolver(dns, new QuietLogger(), host);

            await resolver.GetPolicyAsync(PolicyDomain);

            dns.Txt     = [ "v=STSv1; id=20261005;" ];
            host.Status = HttpStatusCode.InternalServerError;
            var fetchFails = await resolver.GetPolicyAsync(PolicyDomain);

            dns.Txt     = [];
            var noTxt   = await resolver.GetPolicyAsync(PolicyDomain);

            Assert.Multiple(() => {
                Assert.That(fetchFails.Mode, Is.EqualTo(MtaStsMode.Enforce));
                Assert.That(noTxt.Mode,      Is.EqualTo(MtaStsMode.Enforce));
            });

        }


        [Test(Description = "M-5 - RFC 8461 §5: under enforce, no MX the policy allows is no reason to fail for good - \"MTAs SHOULD treat such failures as transient errors\"")]
        public async Task No_allowed_MX_is_a_temporary_failure()
        {

            var client = new SMTPOutboundClient(new SmtpOutboundConfig { LocalHostname = "relay.hermod.test", ConnectTimeoutMs = 3_000, MtaStsHttpHandler = new PolicyHost() },
                                                null,
                                                new PolicyDns { Mx = [ "mx.elsewhere.example" ] },
                                                new QuietLogger());

            var result = await client.SendAsync(PolicyDomain, "sender@client.example", [ "you@next.example" ], "Subject: sts\r\n\r\nhello\r\n");

            Assert.Multiple(() => {
                Assert.That(result.Status,        Is.EqualTo(SendStatus.TempFail), result.ResponseText);
                Assert.That(result.ResponseText,  Does.Contain("MTA-STS"));
            });

        }

        #endregion

        #region M-6: through a smart host

        [Test(Description = "M-6 - RFC 8461 §3.4: \"When sending mail via a 'smart host' ... compliant senders MUST treat the smart host domain as the Policy Domain\" - the recipient domain's policy is not applied to the smart host")]
        public async Task Through_a_smart_host_the_recipient_domains_policy_does_not_apply()
        {

            using var nextHop = new NextHop();

            var client = new SMTPOutboundClient(new SmtpOutboundConfig {
                                                    LocalHostname      = "relay.hermod.test",
                                                    SmartHost          = "127.0.0.1",
                                                    SmartHostPort      = nextHop.Port,
                                                    ConnectTimeoutMs   = 3_000,
                                                    ReadTimeoutMs      = 5_000,
                                                    MtaStsHttpHandler  = new PolicyHost()
                                                },
                                                null,
                                                new PolicyDns(),
                                                new QuietLogger());

            var result = await client.SendAsync(PolicyDomain, "sender@client.example", [ "you@next.example" ], "Subject: sts\r\n\r\nhello\r\n");

            Assert.That(result.Status, Is.EqualTo(SendStatus.Success), "the smart host has no policy of its own; next.example's names other hosts: " + result.ResponseText);

        }

        #endregion

        #region M-7: a policy that could not be fetched

        [TestCase(HttpStatusCode.InternalServerError, TestName = "M-7: a policy host that answered 500 is not asked again at once for the same id")]
        [TestCase(HttpStatusCode.NotFound,            TestName = "M-7: a policy host that answered 404 is not asked again at once for the same id")]
        [Description("RFC 8461 §3.3: \"In the case where the HTTPS GET fails, implementers SHOULD limit further attempts to a period of five minutes or longer per version ID, to avoid overwhelming resource-constrained recipients with cascading failures\"")]
        public async Task A_policy_id_whose_fetch_failed_is_not_fetched_again_at_once(HttpStatusCode Status)
        {

            var dns  = new PolicyDns();
            var host = new PolicyHost { Status = Status };
            using var resolver = new MtaStsResolver(dns, new QuietLogger(), host);

            var policies = new List<MtaStsPolicy>();
            for (var attempt = 0; attempt < 3; attempt++)
                policies.Add(await resolver.GetPolicyAsync(PolicyDomain));

            Assert.Multiple(() => {
                Assert.That(policies.Select(policy => policy.Mode),         Is.All.EqualTo(MtaStsMode.None));
                Assert.That(policies.Select(policy => policy.FailureType),  Is.All.EqualTo("sts-policy-fetch-error"), "each delivery is told why there is none");
                Assert.That(host.Requests,                                  Is.EqualTo(1),                            "one GET for id 20261004 within five minutes");
            });

        }


        [Test(Description = "M-7 - RFC 8461 §3.3: the limit is \"a period of five minutes or longer\" - after it, the policy host is asked again")]
        public async Task After_the_hold_a_policy_id_whose_fetch_failed_is_fetched_again()
        {

            var dns  = new PolicyDns();
            var host = new PolicyHost { Status = HttpStatusCode.InternalServerError };
            using var resolver = new MtaStsResolver(dns, new QuietLogger(), host) { FailedFetchHold = TimeSpan.Zero };

            var failed  = await resolver.GetPolicyAsync(PolicyDomain);
            host.Status = HttpStatusCode.OK;
            var fetched = await resolver.GetPolicyAsync(PolicyDomain);

            Assert.Multiple(() => {
                Assert.That(failed.Mode,            Is.EqualTo(MtaStsMode.None));
                Assert.That(fetched.Mode,           Is.EqualTo(MtaStsMode.Enforce));
                Assert.That(fetched.FailureType,    Is.Null);
                Assert.That(host.Requests,          Is.EqualTo(2));
            });

        }


        [Test(Description = "M-7 - RFC 8461 §3.3: the limit is \"per version ID\" - a new id in the TXT record is fetched at once")]
        public async Task After_a_fetch_that_failed_a_new_policy_id_is_fetched_at_once()
        {

            var dns  = new PolicyDns();
            var host = new PolicyHost { Status = HttpStatusCode.InternalServerError };
            using var resolver = new MtaStsResolver(dns, new QuietLogger(), host);

            var failed  = await resolver.GetPolicyAsync(PolicyDomain);

            dns.Txt     = [ "v=STSv1; id=20261005;" ];
            host.Status = HttpStatusCode.OK;
            var fetched = await resolver.GetPolicyAsync(PolicyDomain);

            Assert.Multiple(() => {
                Assert.That(failed.Mode,    Is.EqualTo(MtaStsMode.None));
                Assert.That(fetched.Mode,   Is.EqualTo(MtaStsMode.Enforce), "the policy of id 20261005");
                Assert.That(host.Requests,  Is.EqualTo(2));
            });

        }


        [Test(Description = "M-7 - RFC 8461 §3.3: while the fetch of a new id is held back, the cached policy applies as before")]
        public async Task While_a_new_id_is_held_back_the_cached_policy_applies()
        {

            var dns  = new PolicyDns();
            var host = new PolicyHost();
            using var resolver = new MtaStsResolver(dns, new QuietLogger(), host);

            await resolver.GetPolicyAsync(PolicyDomain);

            dns.Txt     = [ "v=STSv1; id=20261005;" ];
            host.Status = HttpStatusCode.InternalServerError;
            var first   = await resolver.GetPolicyAsync(PolicyDomain);
            var second  = await resolver.GetPolicyAsync(PolicyDomain);

            Assert.Multiple(() => {
                Assert.That(first.Mode,     Is.EqualTo(MtaStsMode.Enforce));
                Assert.That(second.Mode,    Is.EqualTo(MtaStsMode.Enforce));
                Assert.That(host.Requests,  Is.EqualTo(2), "one GET for id 20261004, one for 20261005");
            });

        }

        #endregion

        #region M-9: a cached policy is refreshed before it expires

        [Test(Description = "M-9 - RFC 8461 §3.3: \"MTAs SHOULD proactively refresh cached policies before they expire; a suggested refresh frequency is once per day\"; §10.2: \"regardless of the state of the \"_mta-sts\" TXT record\" - the same id, after the refresh interval")]
        public async Task A_cached_policy_is_fetched_again_after_the_refresh_interval()
        {

            var dns  = new PolicyDns();
            var host = new PolicyHost();
            using var resolver = new MtaStsResolver(dns, new QuietLogger(), host) { RefreshAfter = TimeSpan.Zero };

            await resolver.GetPolicyAsync(PolicyDomain);
            host.Policy = EnforcePolicy.Replace("mx: mail.next.example", "mx: mail2.next.example");
            var refreshed = await resolver.GetPolicyAsync(PolicyDomain);

            Assert.Multiple(() => {
                Assert.That(host.Requests,          Is.EqualTo(2));
                Assert.That(refreshed.MxPatterns,   Does.Contain("mail2.next.example"), "the policy as it is now");
                Assert.That(refreshed.FailureType,  Is.Null);
            });

        }


        [Test(Description = "M-9 - RFC 8461 §3.3: a suggested refresh frequency is \"once per day\" - within a day, the same id is not fetched again")]
        [NonParallelizable]
        public async Task Within_a_day_a_cached_policy_is_not_fetched_again()
        {

            var dns  = new PolicyDns();
            var host = new PolicyHost();
            using var resolver = new MtaStsResolver(dns, new QuietLogger(), host);

            await resolver.GetPolicyAsync(PolicyDomain);

            Timestamp.TravelForwardInTime(TimeSpan.FromHours(23));
            try
            {
                await resolver.GetPolicyAsync(PolicyDomain);
            }
            finally
            {
                Timestamp.TravelBackInTime(TimeSpan.FromHours(23));
            }

            Assert.That(host.Requests, Is.EqualTo(1));

        }


        [Test(Description = "M-9 - RFC 8461 §10.2: \"an attacker would have to foil policy discovery consistently over the lifetime of a cached policy to prevent a successful refresh\" - a policy of max_age one week, refreshed on the second day, still applies on the eighth when its policy host fails from then on")]
        [NonParallelizable]
        public async Task A_refreshed_policy_outlives_a_policy_host_that_fails_afterwards()
        {

            var dns  = new PolicyDns();
            var host = new PolicyHost();
            using var resolver = new MtaStsResolver(dns, new QuietLogger(), host);

            await resolver.GetPolicyAsync(PolicyDomain);

            MtaStsPolicy secondDay, eighthDay;

            Timestamp.TravelForwardInTime(TimeSpan.FromDays(2));
            try
            {

                secondDay   = await resolver.GetPolicyAsync(PolicyDomain);
                host.Status = HttpStatusCode.InternalServerError;

                Timestamp.TravelForwardInTime(TimeSpan.FromDays(6));
                try
                {
                    eighthDay = await resolver.GetPolicyAsync(PolicyDomain);
                }
                finally
                {
                    Timestamp.TravelBackInTime(TimeSpan.FromDays(6));
                }

            }
            finally
            {
                Timestamp.TravelBackInTime(TimeSpan.FromDays(2));
            }

            Assert.Multiple(() => {
                Assert.That(secondDay.Mode,         Is.EqualTo(MtaStsMode.Enforce));
                Assert.That(eighthDay.Mode,         Is.EqualTo(MtaStsMode.Enforce),          "the policy refreshed on the second day");
                Assert.That(eighthDay.FailureType,  Is.EqualTo("sts-policy-fetch-error"),    "and why it was not refreshed again");
                Assert.That(host.Requests,          Is.EqualTo(3));
            });

        }


        [TestCase("enforce", "sts-policy-fetch-error", TestName = "M-9: a refresh that fails leaves a cached enforce policy in force, and says why")]
        [TestCase("testing", "sts-policy-fetch-error", TestName = "M-9: a refresh that fails leaves a cached testing policy in force, and says why")]
        [TestCase("none",    null,                     TestName = "M-9: a refresh that fails leaves a cached policy of mode none as it is")]
        [Description("RFC 8461 §3.3: \"if no 'live' policy can be ... fetched via HTTPS, but a valid (non-expired) policy exists in the sender's cache, the sender MUST apply that cached policy\"; §6: \"Policy fetch failures of any kind when a valid policy exists in the policy cache, except if that policy's mode is \"none\"\" are reportable failures")]
        public async Task A_refresh_that_fails_leaves_the_cached_policy_in_force(String Mode, String? FailureType)
        {

            var dns  = new PolicyDns();
            var host = new PolicyHost { Policy = $"version: STSv1\r\nmode: {Mode}\r\nmx: mail.next.example\r\nmax_age: 604800\r\n" };
            using var resolver = new MtaStsResolver(dns, new QuietLogger(), host) { RefreshAfter = TimeSpan.Zero };

            var fetched = await resolver.GetPolicyAsync(PolicyDomain);
            host.Status = HttpStatusCode.InternalServerError;
            var cached  = await resolver.GetPolicyAsync(PolicyDomain);
            var held    = await resolver.GetPolicyAsync(PolicyDomain);

            Assert.Multiple(() => {
                Assert.That(cached.Mode,            Is.EqualTo(fetched.Mode));
                Assert.That(cached.FailureType,     Is.EqualTo(FailureType));
                Assert.That(held.Mode,              Is.EqualTo(fetched.Mode),   "while the failed refresh is held back");
                Assert.That(held.FailureType,       Is.EqualTo(FailureType));
                Assert.That(host.Requests,          Is.EqualTo(2),              "no GET again within five minutes (M-7)");
            });

        }

        #endregion

        #region M-10, M-11: the media type of the policy

        [Test(Description = "M-10 - RFC 8461 §3.2: \"senders SHOULD validate that the media type is \"text/plain\"\" - an answer without a Content-Type has none (RFC 9110 §8.3)")]
        public async Task A_policy_without_a_media_type_does_not_count()
        {

            var policy = await PolicyFor(new PolicyDns(), new PolicyHost { ContentType = null });

            Assert.Multiple(() => {
                Assert.That(policy.Mode,            Is.EqualTo(MtaStsMode.None));
                Assert.That(policy.FailureType,     Is.EqualTo("sts-policy-invalid"));
                Assert.That(policy.FailureReason,   Is.EqualTo("no media type"));
            });

        }


        [TestCase("text/plain; charset=utf-16",       TestName = "M-11: a policy of text/plain; charset=utf-16 is read as UTF-8")]
        [TestCase("text/plain; charset=x-unknown",    TestName = "M-11: a policy of text/plain; charset=x-unknown is read as UTF-8")]
        [TestCase("text/plain; charset=\"utf-8\"",    TestName = "M-11: a policy of text/plain; charset=\"utf-8\" counts")]
        [TestCase("text/plain; charset=us-ascii",     TestName = "M-11: a policy of text/plain; charset=us-ascii counts")]
        [TestCase("text/plain; charset=iso-8859-1",   TestName = "M-11: a policy of text/plain; charset=iso-8859-1 is read as UTF-8")]
        [TestCase("text/plain; format=flowed",        TestName = "M-11: a policy of text/plain; format=flowed counts")]
        [TestCase("Text/Plain",                       TestName = "M-11: a policy of Text/Plain counts")]
        [Description("RFC 8461 §3.2: \"All parameters other than charset=utf-8 or charset=us-ascii are ignored. Additional \"Content-Type\" parameters are also ignored.\"")]
        public async Task A_policy_of_text_plain_counts_whatever_its_parameters(String ContentType)
        {
            Assert.That((await PolicyFor(new PolicyDns(), new PolicyHost { ContentType = ContentType })).Mode, Is.EqualTo(MtaStsMode.Enforce));
        }


        [Test(Description = "M-11 - RFC 8461 §3.2: an extension value of the policy is UTF-8 - \"sts-policy-vchar = %x21-7E / UTF8-2 / UTF8-3 / UTF8-4\" - and counts, whatever the charset parameter says")]
        public async Task A_policy_with_UTF_8_in_an_extension_value_counts()
        {

            var policy = await PolicyFor(new PolicyDns(), new PolicyHost { Policy = EnforcePolicy + "note: Grüße\r\n", ContentType = "text/plain; charset=iso-8859-1" });

            Assert.Multiple(() => {
                Assert.That(policy.Mode,    Is.EqualTo(MtaStsMode.Enforce));
                Assert.That(policy.Lines,   Does.Contain("note: Grüße"));
            });

        }


        [Test(Description = "M-11 - RFC 8461 §3.2: a policy is UTF-8 - octets that are no UTF-8 are no policy")]
        public async Task A_policy_that_is_no_UTF_8_does_not_count()
        {

            var policy = await PolicyFor(new PolicyDns(), new PolicyHost { Body = [ .. Encoding.ASCII.GetBytes(EnforcePolicy + "note: "), 0xFF, 0x0D, 0x0A ] });

            Assert.Multiple(() => {
                Assert.That(policy.Mode,            Is.EqualTo(MtaStsMode.None));
                Assert.That(policy.FailureType,     Is.EqualTo("sts-policy-invalid"));
                Assert.That(policy.FailureReason,   Is.EqualTo("not UTF-8"));
            });

        }


        [Test(Description = "M-11 - a policy that begins with a UTF-8 byte order mark counts, as before")]
        public async Task A_policy_with_a_byte_order_mark_counts()
        {
            Assert.That((await PolicyFor(new PolicyDns(), new PolicyHost { Body = [ 0xEF, 0xBB, 0xBF, .. Encoding.ASCII.GetBytes(EnforcePolicy) ] })).Mode,
                        Is.EqualTo(MtaStsMode.Enforce));
        }

        #endregion

        #region T-8: why a policy could not be had

        [TestCase("500",          "sts-policy-fetch-error", "HTTP 500",                  TestName = "T-8: a 500 is a sts-policy-fetch-error")]
        [TestCase("redirect",     "sts-policy-fetch-error", "HTTP 302",                  TestName = "T-8: a redirect is a sts-policy-fetch-error")]
        [TestCase("unreachable",  "sts-policy-fetch-error", "connection refused",        TestName = "T-8: an unreachable policy host is a sts-policy-fetch-error")]
        [TestCase("webpki",       "sts-webpki-invalid",     "untrusted",                 TestName = "T-8: a policy host whose certificate does not validate is a sts-webpki-invalid")]
        [TestCase("text/html",    "sts-policy-invalid",     "media type text/html",      TestName = "T-8: a policy that is not text/plain is a sts-policy-invalid")]
        [TestCase("no max_age",   "sts-policy-invalid",     "not a valid STSv1 policy",  TestName = "T-8: a policy without max_age is a sts-policy-invalid")]
        [Description("RFC 8460 §4.3.2.2: sts-policy-fetch-error, sts-policy-invalid, sts-webpki-invalid - a policy the TXT record announces and that cannot be had applies as none, and says why")]
        public async Task A_policy_that_could_not_be_had_says_why(String Case, String FailureType, String Reason)
        {

            var host   = Case switch {
                             "500"          => new PolicyHost { Status = HttpStatusCode.InternalServerError },
                             "redirect"     => new PolicyHost { Status = HttpStatusCode.Found },
                             "unreachable"  => new PolicyHost { Throws = new HttpRequestException("connection refused") },
                             "webpki"       => new PolicyHost { Throws = new HttpRequestException("TLS", new System.Security.Authentication.AuthenticationException("untrusted")) },
                             "text/html"    => new PolicyHost { ContentType = "text/html" },
                             _              => new PolicyHost { Policy = "version: STSv1\r\nmode: enforce\r\nmx: mail.next.example\r\n" }
                         };

            var policy = await PolicyFor(new PolicyDns(), host);

            Assert.Multiple(() => {
                Assert.That(policy.Mode,            Is.EqualTo(MtaStsMode.None));
                Assert.That(policy.PolicyId,        Is.EqualTo("20261004"));
                Assert.That(policy.FailureType,     Is.EqualTo(FailureType));
                Assert.That(policy.FailureReason,   Is.EqualTo(Reason));
            });

        }


        [Test(Description = "RFC 8460 §4.3.2.2: without a TXT record there is no policy to be had, and nothing that failed - a guard for T-8")]
        public async Task Without_a_TXT_record_there_is_no_failure()
        {

            var policy = await PolicyFor(new PolicyDns { Txt = [] }, new PolicyHost());

            Assert.Multiple(() => {
                Assert.That(policy.Mode,            Is.EqualTo(MtaStsMode.None));
                Assert.That(policy.FailureType,     Is.Null);
            });

        }

        #endregion

    }

}
