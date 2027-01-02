/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// The time check_host() may take (RFC 7208 §4.6.4). The finding V-63 of SMTPConformanceTests.
    /// </summary>
    public partial class SpfEvaluationTests
    {

        /// <summary>
        /// A DNS that answers the first query, and no other - not even when it is told to stop.
        /// </summary>
        private sealed class SilentAfterTheFirst(IDNSClient Answers) : IDNSClient
        {

            private Int32 queries;

            private Task<DNSInfo> Answer(Func<Task<DNSInfo>> Query)
                => Interlocked.Increment(ref queries) == 1
                       ? Query()
                       : new TaskCompletionSource<DNSInfo>().Task;

            public Task<DNSInfo> Query(DomainName DomainName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                       Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
                => Answer(() => Answers.Query(DomainName, ResourceRecordTypes, Timeout, RecursionDesired, ForceUpdate, CancellationToken));

            public Task<DNSInfo> Query(DNSServiceName DNSServiceName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                       Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
                => Answer(() => Answers.Query(DNSServiceName, ResourceRecordTypes, Timeout, RecursionDesired, ForceUpdate, CancellationToken));

            public override String ToString()
                => nameof(SilentAfterTheFirst);

            public void Dispose() { }

            public ValueTask DisposeAsync()
                => ValueTask.CompletedTask;

        }


        [Test(Description = "V-63 - RFC 7208 §4.6.4: \"MTAs or other processors SHOULD impose a limit on the maximum amount of elapsed time to evaluate check_host(). Such a limit SHOULD allow at least 20 seconds. If such a limit is exceeded, the result of authorization SHOULD be \"temperror\"\"")]
        public async Task An_evaluation_that_takes_too_long_is_a_temporary_error()
        {

            var clock   = System.Diagnostics.Stopwatch.StartNew();
            var check   = new DNSVerifier(new SilentAfterTheFirst(new ZoneDNS().Txt("x.example", "v=spf1 a:mail.x.example -all")), new QuietLogger()).
                              CheckSpfAsync("x.example", System.Net.IPAddress.Parse(Client));

            var (result, _) = await check.WaitAsync(TimeSpan.FromSeconds(60));

            Assert.Multiple(() => {
                Assert.That(result,         Is.EqualTo(SPFResult.TempError));
                Assert.That(clock.Elapsed,  Is.GreaterThan(TimeSpan.FromSeconds(19)), "at least 20 seconds are allowed");
            });

        }


        [Test(Description = "V-63 - a caller who stops the evaluation stops it, and gets no result (a guard)")]
        public void An_evaluation_that_is_stopped_has_no_result()
        {

            using var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));

            Assert.That(async () => await new DNSVerifier(new SilentAfterTheFirst(new ZoneDNS().Txt("x.example", "v=spf1 a:mail.x.example -all")), new QuietLogger()).
                                              CheckSpfAsync("x.example", System.Net.IPAddress.Parse(Client), ct: stop.Token).WaitAsync(TimeSpan.FromSeconds(10)),
                        Throws.InstanceOf<OperationCanceledException>());

        }

    }

}
