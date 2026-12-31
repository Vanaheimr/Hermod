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

using System.Diagnostics;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.Server
{

    /// <summary>
    /// <see cref="ForwardingDNSRequestHandler"/>: what a client asks is asked further up,
    /// what the local zones answer is answered from them, and only what they do not know goes on.
    /// </summary>
    [TestFixture]
    public class ForwardingDNSRequestHandler_Tests
    {

        #region (private) Fixture

        private static readonly DNSServerConfig  origin   = new (IPv4Address.Localhost, IPPort.Parse(53));

        /// <summary>
        /// A resolver further up that answers as it is told and writes down what it was asked.
        /// </summary>
        private sealed class ScriptedUpstream(Func<DNSServiceName, DNSResourceRecordTypes, DNSInfo> Answer) : IDNSClient
        {

            public List<(DNSServiceName Name, DNSResourceRecordTypes[] Types, Boolean? RecursionDesired, TimeSpan? Timeout)> Asked { get; } = [];

            public Int32 Disposed;

            public Task<DNSInfo> Query(DomainName                           DomainName,
                                       IEnumerable<DNSResourceRecordTypes>  ResourceRecordTypes,
                                       TimeSpan?                            Timeout             = null,
                                       Boolean?                             RecursionDesired    = null,
                                       Boolean?                             ForceUpdate         = false,
                                       CancellationToken                    CancellationToken   = default)

                => Query(DNSServiceName.Parse(DomainName.FullName), ResourceRecordTypes, Timeout, RecursionDesired, ForceUpdate, CancellationToken);

            public Task<DNSInfo> Query(DNSServiceName                       DNSServiceName,
                                       IEnumerable<DNSResourceRecordTypes>  ResourceRecordTypes,
                                       TimeSpan?                            Timeout             = null,
                                       Boolean?                             RecursionDesired    = null,
                                       Boolean?                             ForceUpdate         = false,
                                       CancellationToken                    CancellationToken   = default)
            {
                var types = ResourceRecordTypes.ToArray();
                Asked.Add((DNSServiceName, types, RecursionDesired, Timeout));
                return Task.FromResult(Answer(DNSServiceName, types[0]));
            }

            public void Dispose()
                => Interlocked.Increment(ref Disposed);

            public ValueTask DisposeAsync()
            {
                Interlocked.Increment(ref Disposed);
                return ValueTask.CompletedTask;
            }

            public override String ToString()
                => "scripted upstream";

        }

        private static DNSInfo Found(params IDNSResourceRecord[] Answers)

            => new (origin, 1, false, false, true, true, DNSResponseCodes.NoError,
                    Answers, [], [], IsValid: true, IsTimeout: false, TimeSpan.FromSeconds(1), TimeSpan.Zero,
                    AuthenticData: true);

        private static DNSInfo NoSuchName(params IDNSResourceRecord[] Authorities)

            => new (origin, 1, false, false, true, true, DNSResponseCodes.NameError,
                    [], Authorities, [], IsValid: true, IsTimeout: false, TimeSpan.FromSeconds(1), TimeSpan.Zero);

        private static A AnA(String Name, String Address)

            => new (DomainName.Parse(Name), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), IPv4Address.Parse(Address));

        private static DNSPacket QueryFor(String                  Name,
                                          DNSResourceRecordTypes  Type,
                                          Boolean                 WithOPT          = false,
                                          Boolean                 RecursionDesired = true)

            => DNSPacket.Query(DNSServiceName.Parse(Name), (UInt16) (WithOPT ? 1232 : 0), RecursionDesired, Type);

        /// <summary>
        /// The zone of "lc.example.test", which a local controller answers itself.
        /// </summary>
        private static InMemoryDNSZone LocalZone()

            => new InMemoryDNSZone().
                   Add(new SOA(DomainName.Parse("lc.example.test."),
                               DNSQueryClasses.IN,
                               TimeSpan.FromMinutes(5),
                               DomainName.Parse("ns.lc.example.test."),
                               SimpleEMailAddress.Parse("hostmaster@lc.example.test"),
                               1, TimeSpan.FromHours(1), TimeSpan.FromMinutes(10), TimeSpan.FromDays(1), TimeSpan.FromMinutes(1))).
                   Add(AnA("csms.lc.example.test.", "10.0.0.7"));

        #endregion


        #region Passes_A_Query_On_And_Hands_Back_What_It_Learns()

        [Test]
        public async Task Passes_A_Query_On_And_Hands_Back_What_It_Learns()
        {

            var upstream = new ScriptedUpstream((name, type) => Found(AnA("csms.example.org.", "192.0.2.10")));
            var handler  = new ForwardingDNSRequestHandler(upstream);

            var request  = QueryFor("csms.example.org.", DNSResourceRecordTypes.A);
            var response = await handler.ProcessDNSRequest(request);

            Assert.That(response,                                              Is.Not.Null);
            Assert.That(response!.ResponseCode,                                Is.EqualTo(DNSResponseCodes.NoError));
            Assert.That(response.TransactionId,                                Is.EqualTo(request.TransactionId));
            Assert.That(response.QueryOrResponse,                              Is.EqualTo(DNSQueryResponse.Response));
            Assert.That(response.AnswerRRs.OfType<A>().Single().IPv4Address,   Is.EqualTo(IPv4Address.Parse("192.0.2.10")));
            Assert.That(response.Questions.Single().DomainName.FullName,       Does.StartWith("csms.example.org"));

            Assert.That(upstream.Asked,                                        Has.Count.EqualTo(1));
            Assert.That(upstream.Asked[0].Name.FullName,                       Does.StartWith("csms.example.org"));
            Assert.That(upstream.Asked[0].Types,                               Is.EqualTo(new[] { DNSResourceRecordTypes.A }));
            Assert.That(upstream.Asked[0].RecursionDesired,                    Is.True);

        }

        #endregion

        #region Says_It_Recurses_And_Is_Not_Authoritative()

        [Test]
        public async Task Says_It_Recurses_And_Is_Not_Authoritative()
        {

            var handler  = new ForwardingDNSRequestHandler(new ScriptedUpstream((name, type) => Found(AnA("csms.example.org.", "192.0.2.10"))));

            var response = await handler.ProcessDNSRequest(QueryFor("csms.example.org.", DNSResourceRecordTypes.A));

            Assert.That(response!.RecursionAvailable,   Is.True);
            Assert.That(response.AuthoritativeAnswer,   Is.False);
            Assert.That(response.RecursionDesired,      Is.True);
            // RFC 4035 §3.2.3: nothing was validated here, whatever the resolver further up said.
            Assert.That(response.AuthenticData,         Is.False);

        }

        #endregion

        #region Hands_Back_A_Name_Error_With_Its_Authority()

        [Test]
        public async Task Hands_Back_A_Name_Error_With_Its_Authority()
        {

            var soa      = new SOA(DomainName.Parse("example.org."), DNSQueryClasses.IN, TimeSpan.FromMinutes(5),
                                   DomainName.Parse("ns.example.org."), SimpleEMailAddress.Parse("hostmaster@example.org"),
                                   7, TimeSpan.FromHours(1), TimeSpan.FromMinutes(10), TimeSpan.FromDays(1), TimeSpan.FromMinutes(1));

            var handler  = new ForwardingDNSRequestHandler(new ScriptedUpstream((name, type) => NoSuchName(soa)));

            var response = await handler.ProcessDNSRequest(QueryFor("missing.example.org.", DNSResourceRecordTypes.A));

            Assert.That(response!.ResponseCode,                       Is.EqualTo(DNSResponseCodes.NameError));
            Assert.That(response.AnswerRRs,                           Is.Empty);
            Assert.That(response.AuthorityRRs.OfType<SOA>().Single().Serial, Is.EqualTo(7));

        }

        #endregion

        #region An_Upstream_That_Times_Out_Is_A_Server_Failure()

        [Test]
        public async Task An_Upstream_That_Times_Out_Is_A_Server_Failure()
        {

            var handler  = new ForwardingDNSRequestHandler(new ScriptedUpstream((name, type) => DNSInfo.TimedOut(origin, 1, TimeSpan.FromSeconds(1))));

            var response = await handler.ProcessDNSRequest(QueryFor("slow.example.org.", DNSResourceRecordTypes.A));

            Assert.That(response!.ResponseCode,  Is.EqualTo(DNSResponseCodes.ServerFailure));
            Assert.That(response.AnswerRRs,      Is.Empty);

        }

        #endregion

        #region What_The_Upstream_Did_Not_Get_In_Time_Or_Whole_Is_Not_Handed_Back()

        /// <summary>
        /// An answer the client further up marks as timed out or not valid is no answer,
        /// whatever its response code and records say.
        /// </summary>
        [Test]
        public async Task What_The_Upstream_Did_Not_Get_In_Time_Or_Whole_Is_Not_Handed_Back()
        {

            DNSInfo Marked(Boolean IsValid, Boolean IsTimeout)

                => new (origin, 1, false, false, true, true, DNSResponseCodes.NoError,
                        [ AnA("csms.example.org.", "192.0.2.10") ], [], [],
                        IsValid, IsTimeout, TimeSpan.FromSeconds(1), TimeSpan.Zero);

            var late    = await new ForwardingDNSRequestHandler(new ScriptedUpstream((name, type) => Marked(IsValid: true,  IsTimeout: true))).
                                    ProcessDNSRequest(QueryFor("csms.example.org.", DNSResourceRecordTypes.A));

            var invalid = await new ForwardingDNSRequestHandler(new ScriptedUpstream((name, type) => Marked(IsValid: false, IsTimeout: false))).
                                    ProcessDNSRequest(QueryFor("csms.example.org.", DNSResourceRecordTypes.A));

            Assert.That(late!   .ResponseCode,  Is.EqualTo(DNSResponseCodes.ServerFailure));
            Assert.That(late    .AnswerRRs,     Is.Empty);
            Assert.That(invalid!.ResponseCode,  Is.EqualTo(DNSResponseCodes.ServerFailure));
            Assert.That(invalid .AnswerRRs,     Is.Empty);

        }

        #endregion

        #region An_Upstream_That_Throws_Is_A_Server_Failure()

        [Test]
        public async Task An_Upstream_That_Throws_Is_A_Server_Failure()
        {

            var handler  = new ForwardingDNSRequestHandler(new ScriptedUpstream((name, type) => throw new InvalidOperationException("no name server")));

            var response = await handler.ProcessDNSRequest(QueryFor("broken.example.org.", DNSResourceRecordTypes.A));

            Assert.That(response!.ResponseCode,  Is.EqualTo(DNSResponseCodes.ServerFailure));

        }

        #endregion

        #region Asks_The_Upstream_Of_The_Time()

        [Test]
        public async Task Asks_The_Upstream_Of_The_Time()
        {

            var first    = new ScriptedUpstream((name, type) => Found(AnA("csms.example.org.", "192.0.2.1")));
            var second   = new ScriptedUpstream((name, type) => Found(AnA("csms.example.org.", "192.0.2.2")));
            IDNSClient now = first;

            var handler  = new ForwardingDNSRequestHandler(() => now, Timeout: TimeSpan.FromSeconds(3));

            var before   = await handler.ProcessDNSRequest(QueryFor("csms.example.org.", DNSResourceRecordTypes.A));
            now          = second;
            var after    = await handler.ProcessDNSRequest(QueryFor("csms.example.org.", DNSResourceRecordTypes.A));

            Assert.That(before!.AnswerRRs.OfType<A>().Single().IPv4Address,  Is.EqualTo(IPv4Address.Parse("192.0.2.1")));
            Assert.That(after! .AnswerRRs.OfType<A>().Single().IPv4Address,  Is.EqualTo(IPv4Address.Parse("192.0.2.2")));
            Assert.That(second.Asked[0].Timeout,                              Is.EqualTo(TimeSpan.FromSeconds(3)));
            Assert.That(first.Disposed + second.Disposed,                     Is.Zero, "the handler borrows its upstream, it does not own it");

        }

        #endregion

        #region Answers_EDNS_With_Its_Own_OPT_Record()

        [Test]
        public async Task Answers_EDNS_With_Its_Own_OPT_Record()
        {

            var upstreamOPT = new OPT(UDPPayloadSize: 4096, ExtendedRCODE: 0, Version: 0, Flags: 0x8000);

            var handler  = new ForwardingDNSRequestHandler(
                               new ScriptedUpstream((name, type) =>
                                   new DNSInfo(origin, 1, false, false, true, true, DNSResponseCodes.NoError,
                                               [ AnA("csms.example.org.", "192.0.2.10") ], [], [ upstreamOPT ],
                                               IsValid: true, IsTimeout: false, TimeSpan.FromSeconds(1), TimeSpan.Zero))
                           );

            var withOPT    = await handler.ProcessDNSRequest(QueryFor("csms.example.org.", DNSResourceRecordTypes.A, WithOPT: true));
            var withoutOPT = await handler.ProcessDNSRequest(QueryFor("csms.example.org.", DNSResourceRecordTypes.A, WithOPT: false));

            var opt = withOPT!.AdditionalRRs.OfType<OPT>().Single();
            Assert.That(opt.UDPPayloadSize,                      Is.EqualTo(ForwardingDNSRequestHandler.DefaultUDPPayloadSize));
            Assert.That(opt.DnssecOK,                            Is.False, "the OPT record of the hop further up is not passed on");
            Assert.That(withoutOPT!.AdditionalRRs.OfType<OPT>(), Is.Empty);

        }

        #endregion

        #region Refuses_What_It_Does_Not_Implement()

        [Test]
        public async Task Refuses_What_It_Does_Not_Implement()
        {

            var upstream = new ScriptedUpstream((name, type) => Found(AnA("csms.example.org.", "192.0.2.10")));
            var handler  = new ForwardingDNSRequestHandler(upstream);

            var notify   = new DNSPacket(4711, DNSQueryResponse.Query, 4, false, false, false, false, DNSResponseCodes.NoError,
                                         [ new DNSQuestion(DNSServiceName.Parse("example.org."), DNSResourceRecordTypes.SOA, DNSQueryClasses.IN) ],
                                         [], [], []);

            var twoQuestions = new DNSPacket(4712, DNSQueryResponse.Query, 0, false, false, true, false, DNSResponseCodes.NoError,
                                             [ new DNSQuestion(DNSServiceName.Parse("a.example.org."), DNSResourceRecordTypes.A, DNSQueryClasses.IN),
                                               new DNSQuestion(DNSServiceName.Parse("b.example.org."), DNSResourceRecordTypes.A, DNSQueryClasses.IN) ],
                                             [], [], []);

            var chaos    = new DNSPacket(4713, DNSQueryResponse.Query, 0, false, false, true, false, DNSResponseCodes.NoError,
                                         [ new DNSQuestion(DNSServiceName.Parse("version.bind."), DNSResourceRecordTypes.TXT, (DNSQueryClasses) 3) ],
                                         [], [], []);

            var badVersion = new DNSPacket(4714, DNSQueryResponse.Query, 0, false, false, true, false, DNSResponseCodes.NoError,
                                           [ new DNSQuestion(DNSServiceName.Parse("csms.example.org."), DNSResourceRecordTypes.A, DNSQueryClasses.IN) ],
                                           [], [], [ new OPT(UDPPayloadSize: 1232, ExtendedRCODE: 0, Version: 1, Flags: 0) ]);

            Assert.That((await handler.ProcessDNSRequest(notify))!      .ResponseCode,  Is.EqualTo(DNSResponseCodes.NotImplemented));
            Assert.That((await handler.ProcessDNSRequest(twoQuestions))!.ResponseCode,  Is.EqualTo(DNSResponseCodes.FormatError));
            Assert.That((await handler.ProcessDNSRequest(chaos))!       .ResponseCode,  Is.EqualTo(DNSResponseCodes.Refused));
            Assert.That((await handler.ProcessDNSRequest(badVersion))!  .ResponseCode,  Is.EqualTo(DNSResponseCodes.BadVersion));
            Assert.That(upstream.Asked,                                                Is.Empty);

        }

        #endregion

        #region Does_Not_Answer_A_Response()

        [Test]
        public async Task Does_Not_Answer_A_Response()
        {

            var upstream = new ScriptedUpstream((name, type) => Found(AnA("csms.example.org.", "192.0.2.10")));

            var response = new DNSPacket(4715, DNSQueryResponse.Response, 0, false, false, true, true, DNSResponseCodes.NoError,
                                         [ new DNSQuestion(DNSServiceName.Parse("csms.example.org."), DNSResourceRecordTypes.A, DNSQueryClasses.IN) ],
                                         [], [], []);

            Assert.That(await new ForwardingDNSRequestHandler(upstream).ProcessDNSRequest(response), Is.Null);
            Assert.That(upstream.Asked, Is.Empty);

        }

        #endregion

        #region Answers_Its_Own_Zone_Itself_And_Passes_The_Rest_On()

        [Test]
        public async Task Answers_Its_Own_Zone_Itself_And_Passes_The_Rest_On()
        {

            var upstream = new ScriptedUpstream((name, type) => Found(AnA(name.FullName, "192.0.2.99")));
            var handler  = new ForwardingDNSRequestHandler(upstream, Local: new AuthoritativeDNSRequestHandler(LocalZone()));

            var own      = await handler.ProcessDNSRequest(QueryFor("csms.lc.example.test.",    DNSResourceRecordTypes.A));
            var missing  = await handler.ProcessDNSRequest(QueryFor("missing.lc.example.test.", DNSResourceRecordTypes.A));
            var foreign  = await handler.ProcessDNSRequest(QueryFor("csms.example.org.",        DNSResourceRecordTypes.A));

            Assert.That(own!.AnswerRRs.OfType<A>().Single().IPv4Address,     Is.EqualTo(IPv4Address.Parse("10.0.0.7")));
            Assert.That(own.AuthoritativeAnswer,                             Is.True);
            Assert.That(own.RecursionAvailable,                              Is.True, "RFC 1034 §4.3.1: in all responses");

            // A name of its own zone that is not there is not there: no question further up.
            Assert.That(missing!.ResponseCode,                               Is.EqualTo(DNSResponseCodes.NameError));

            Assert.That(foreign!.AnswerRRs.OfType<A>().Single().IPv4Address, Is.EqualTo(IPv4Address.Parse("192.0.2.99")));
            Assert.That(foreign.AuthoritativeAnswer,                         Is.False);

            Assert.That(upstream.Asked.Select(asked => asked.Name.FullName), Has.Exactly(1).StartsWith("csms.example.org"));
            Assert.That(upstream.Asked,                                      Has.Count.EqualTo(1));

        }

        #endregion

        #region (private) LocalZoneWithAliases(), ErrorOf(Response)

        /// <summary>
        /// The local zone with aliases that lead within it, out of it and in a circle, and
        /// with a name that is delegated.
        /// </summary>
        private static AuthoritativeDNSRequestHandler LocalZoneWithAliases(Byte[]? CookieSecret = null)

            => new (LocalZone().Add(DNSZoneFile.Parse(
                        """
                        $ORIGIN lc.example.test.
                        $TTL 300
                        inside   IN  CNAME  csms
                        nowhere  IN  CNAME  missing
                        notype   IN  CNAME  csms
                        outside  IN  CNAME  csms.example.org.
                        twice    IN  CNAME  outside
                        round    IN  CNAME  about
                        about    IN  CNAME  round
                        cut      IN  NS     ns.cut
                        ns.cut   IN  A      10.0.0.8
                        tocut    IN  CNAME  www.cut
                        """,
                        DomainName.Parse("lc.example.test.")
                    )),
                    DNSCookieSecret: CookieSecret);

        private static ExtendedDNSErrorCode? ErrorOf(DNSResponse Response)

            => Response.AdditionalRRs.OfType<OPT>().Single().Options.OfType<EDNSExtendedDNSError>().SingleOrDefault()?.InfoCode;

        #endregion

        #region Asks_Nobody_Without_The_RD_Bit(WithLocal)

        /// <summary>
        /// RFC 1034 §4.3.1: "the name server should never perform recursive service unless asked
        /// via RD"; RFC 8914 §4.21 has the extended error for the refusal.
        /// </summary>
        [TestCase(false)]
        [TestCase(true)]
        public async Task Asks_Nobody_Without_The_RD_Bit(Boolean WithLocal)
        {

            var upstream = new ScriptedUpstream((name, type) => Found(AnA(name.FullName, "192.0.2.99")));
            var handler  = new ForwardingDNSRequestHandler(upstream, WithLocal ? LocalZoneWithAliases() : null);

            var response = (await handler.ProcessDNSRequest(QueryFor("csms.example.org.", DNSResourceRecordTypes.A, WithOPT: true, RecursionDesired: false)))!;

            Assert.That(upstream.Asked,                Is.Empty);
            Assert.That(response.ResponseCode,         Is.EqualTo(DNSResponseCodes.Refused));
            Assert.That(response.RecursionAvailable,   Is.True);
            Assert.That(response.RecursionDesired,     Is.False);
            Assert.That(ErrorOf(response),             Is.EqualTo(ExtendedDNSErrorCode.NotAuthoritative));

        }

        #endregion

        #region Follows_An_Alias_Of_Its_Own_Zone(Alias, ...)

        /// <summary>
        /// RFC 1034 §4.3.1: with recursion "the answer to the query, possibly preface by one or
        /// more CNAME RRs", or "a name error [...] This may include CNAME RRs". A name of the own
        /// zone is asked for there, and never further up.
        /// </summary>
        [TestCase("inside",   1, "10.0.0.7",    null)]
        [TestCase("outside",  1, "192.0.2.99",  "csms.example.org")]
        [TestCase("twice",    2, "192.0.2.99",  "csms.example.org")]
        [TestCase("tocut",    1, "192.0.2.99",  "www.cut.lc.example.test")]
        [TestCase("nowhere",  1, null,          null)]
        public async Task Follows_An_Alias_Of_Its_Own_Zone(String Alias, Int32 Aliases, String? Address, String? AskedFor)
        {

            var upstream = new ScriptedUpstream((name, type) => Found(AnA(name.FullName, "192.0.2.99")));
            var handler  = new ForwardingDNSRequestHandler(upstream, LocalZoneWithAliases());

            var response = (await handler.ProcessDNSRequest(QueryFor(Alias + ".lc.example.test.", DNSResourceRecordTypes.A)))!;

            Assert.That(response.ResponseCode,                                                Is.EqualTo(Address is null ? DNSResponseCodes.NameError : DNSResponseCodes.NoError));
            Assert.That(response.AnswerRRs.OfType<CNAME>().Count(),                           Is.EqualTo(Aliases));
            Assert.That(response.AnswerRRs.OfType<A>().Select(a => a.IPv4Address.ToString()), Is.EqualTo(Address is null ? [] : new[] { Address }));
            Assert.That(response.AuthorityRRs.OfType<SOA>().Any(),                            Is.EqualTo(Address is null), "the lack of a name is said with the SOA record");
            Assert.That(response.AuthoritativeAnswer,                                         Is.True, "the first owner name in the answer section is this server's (RFC 1035 §4.1.1)");
            Assert.That(response.RecursionAvailable,                                          Is.True);
            Assert.That(response.Questions.Single().DomainName.FullName,                      Does.StartWith(Alias), "the question stays the one that was asked");
            Assert.That(upstream.Asked.Select(asked => asked.Name.FullName.TrimEnd('.')),     Is.EqualTo(AskedFor is null ? [] : new[] { AskedFor }));

        }

        #endregion

        #region An_Alias_To_A_Name_Without_The_Type_Is_No_Data()

        [Test]
        public async Task An_Alias_To_A_Name_Without_The_Type_Is_No_Data()
        {

            var upstream = new ScriptedUpstream((name, type) => Found(AnA(name.FullName, "192.0.2.99")));
            var response = (await new ForwardingDNSRequestHandler(upstream, LocalZoneWithAliases()).
                                      ProcessDNSRequest(QueryFor("notype.lc.example.test.", DNSResourceRecordTypes.TXT)))!;

            Assert.That(response.ResponseCode,                      Is.EqualTo(DNSResponseCodes.NoError));
            Assert.That(response.AnswerRRs.Single(),                Is.InstanceOf<CNAME>());
            Assert.That(response.AuthorityRRs.OfType<SOA>().Any(),  Is.True);
            Assert.That(upstream.Asked,                             Is.Empty);

        }

        #endregion

        #region An_Alias_Asked_For_Itself_Is_The_Answer()

        [Test]
        public async Task An_Alias_Asked_For_Itself_Is_The_Answer()
        {

            var upstream = new ScriptedUpstream((name, type) => Found(AnA(name.FullName, "192.0.2.99")));
            var response = (await new ForwardingDNSRequestHandler(upstream, LocalZoneWithAliases()).
                                      ProcessDNSRequest(QueryFor("outside.lc.example.test.", DNSResourceRecordTypes.CNAME)))!;

            Assert.That(response.AnswerRRs.Single(),                Is.InstanceOf<CNAME>());
            Assert.That(upstream.Asked,                             Is.Empty);

        }

        #endregion

        #region Aliases_In_A_Circle_Come_To_An_End()

        [Test, CancelAfter(10_000)]
        public async Task Aliases_In_A_Circle_Come_To_An_End(CancellationToken CancellationToken)
        {

            var upstream = new ScriptedUpstream((name, type) => Found(AnA(name.FullName, "192.0.2.99")));
            var response = (await new ForwardingDNSRequestHandler(upstream, LocalZoneWithAliases()).
                                      ProcessDNSRequest(QueryFor("round.lc.example.test.", DNSResourceRecordTypes.A), CancellationToken))!;

            Assert.That(response.AnswerRRs.OfType<A>(),             Is.Empty);
            Assert.That(response.AnswerRRs.Count(),                 Is.LessThanOrEqualTo(4));
            Assert.That(upstream.Asked,                             Is.Empty);

        }

        #endregion

        #region An_Alias_Whose_Target_Nobody_Answers_For_Is_A_Server_Failure()

        [Test]
        public async Task An_Alias_Whose_Target_Nobody_Answers_For_Is_A_Server_Failure()
        {

            var upstream = new ScriptedUpstream((name, type) => throw new InvalidOperationException("no way up"));
            var response = (await new ForwardingDNSRequestHandler(upstream, LocalZoneWithAliases()).
                                      ProcessDNSRequest(QueryFor("outside.lc.example.test.", DNSResourceRecordTypes.A, WithOPT: true)))!;

            Assert.That(response.ResponseCode,                      Is.EqualTo(DNSResponseCodes.ServerFailure));
            Assert.That(response.AnswerRRs,                         Is.Empty);
            Assert.That(ErrorOf(response),                          Is.EqualTo(ExtendedDNSErrorCode.NetworkError));

        }

        #endregion

        #region A_Delegated_Name_Is_Asked_For_Further_Up(RecursionDesired)

        /// <summary>
        /// RFC 1034 §4.3.1: in recursive mode a server "returns either an error or the answer, but
        /// never referrals" - and a referral is what it returns without.
        /// </summary>
        [TestCase(true)]
        [TestCase(false)]
        public async Task A_Delegated_Name_Is_Asked_For_Further_Up(Boolean RecursionDesired)
        {

            var upstream = new ScriptedUpstream((name, type) => Found(AnA(name.FullName, "192.0.2.99")));
            var response = (await new ForwardingDNSRequestHandler(upstream, LocalZoneWithAliases()).
                                      ProcessDNSRequest(QueryFor("www.cut.lc.example.test.", DNSResourceRecordTypes.A, RecursionDesired: RecursionDesired)))!;

            Assert.That(response.AnswerRRs.OfType<A>().Count(),     Is.EqualTo(RecursionDesired ? 1 : 0));
            Assert.That(response.AuthorityRRs.OfType<NS>().Any(),   Is.EqualTo(!RecursionDesired));
            Assert.That(response.AuthoritativeAnswer,               Is.False);
            Assert.That(upstream.Asked,                             Has.Count.EqualTo(RecursionDesired ? 1 : 0));

        }

        #endregion

        #region Hands_On_DNSSEC_Records_Only_Where_They_Were_Asked_For(Type, DnssecOK, Expected)

        /// <summary>
        /// RFC 3225 §3: without the DO bit DNSSEC records "MUST NOT be returned in the response
        /// (unless DNSSEC security RRs are explicitly queried for)" - by their type, or by ANY.
        /// </summary>
        [TestCase(DNSResourceRecordTypes.A,      false, 1)]
        [TestCase(DNSResourceRecordTypes.A,      true,  2)]
        [TestCase(DNSResourceRecordTypes.DNSKEY, false, 1)]
        [TestCase(DNSResourceRecordTypes.Any,    false, 2)]
        public async Task Hands_On_DNSSEC_Records_Only_Where_They_Were_Asked_For(DNSResourceRecordTypes Type, Boolean DnssecOK, Int32 Expected)
        {

            using var key = DNSSECSigningKey.Generate(DomainName.Parse("example.org."), 13);

            var zone      = new InMemoryDNSZone().Add(DNSZoneFile.Parse(
                                """
                                $ORIGIN example.org.
                                $TTL 300
                                @  IN  SOA  ns hostmaster 1 7200 3600 1209600 300
                                @  IN  NS   ns
                                @  IN  A    192.0.2.99
                                """,
                                DomainName.Parse("example.org.")
                            )).Sign([ key ]);

            var first     = Type == DNSResourceRecordTypes.DNSKEY ? DNSResourceRecordTypes.DNSKEY : DNSResourceRecordTypes.A;
            var signed    = (await zone.Lookup(new DNSQuestion(DNSServiceName.Parse("example.org."), first, DNSQueryClasses.IN), DNSSECOK: true)).AnswerRRs.ToArray();

            Assert.That(signed.Select(record => record.Type),       Is.EquivalentTo(new[] { first, DNSResourceRecordTypes.RRSIG }), "what the resolver further up answers");

            var request   = new DNSPacket(4716, DNSQueryResponse.Query, 0, false, false, true, false, DNSResponseCodes.NoError,
                                          [ new DNSQuestion(DNSServiceName.Parse("example.org."), Type, DNSQueryClasses.IN) ],
                                          [], [], [ new OPT(UDPPayloadSize: 1232, ExtendedRCODE: 0, Version: 0, Flags: (UInt16) (DnssecOK ? 0xFFFF : 0x7FFF)) ]);

            var response  = (await new ForwardingDNSRequestHandler(new ScriptedUpstream((name, type) => Found(signed))).ProcessDNSRequest(request))!;

            Assert.That(response.AnswerRRs.Count(),                           Is.EqualTo(Expected));
            Assert.That(response.AnswerRRs.First().Type,                      Is.EqualTo(first));

            // RFC 3225 §3: the DO bit is copied; RFC 6891 §6.1.4: every other one is sent as zero.
            Assert.That(response.AdditionalRRs.OfType<OPT>().Single().Flags,  Is.EqualTo(DnssecOK ? 0x8000 : 0));

        }

        #endregion

        #region Hands_Back_The_Cookie_Of_The_Local_Handler(Name, RecursionDesired, WayUp, Expected)

        /// <summary>
        /// RFC 7873 §5.2.3: a server that answers a query with a client cookie "SHALL generate its
        /// own COOKIE option", and §5.3 has a client that expects one discard an answer without -
        /// whoever knew the answer, and whether there was one.
        /// </summary>
        [TestCase("csms.lc.example.test.",    true,  true,   DNSResponseCodes.NoError)]
        [TestCase("outside.lc.example.test.", true,  true,   DNSResponseCodes.NoError)]
        [TestCase("www.cut.lc.example.test.", true,  true,   DNSResponseCodes.NoError)]
        [TestCase("csms.example.org.",        true,  true,   DNSResponseCodes.NoError)]
        [TestCase("csms.example.org.",        true,  false,  DNSResponseCodes.ServerFailure)]
        [TestCase("csms.example.org.",        false, true,   DNSResponseCodes.Refused)]
        public async Task Hands_Back_The_Cookie_Of_The_Local_Handler(String Name, Boolean RecursionDesired, Boolean WayUp, DNSResponseCodes Expected)
        {

            var clientCookie  = Convert.FromHexString("a1a2a3a4a5a6a7a8");
            var upstream      = new ScriptedUpstream((name, type) => WayUp
                                                                         ? Found(AnA(name.FullName, "192.0.2.99"))
                                                                         : throw new InvalidOperationException("no way up"));

            var request       = new DNSPacket(4717, DNSQueryResponse.Query, 0, false, false, RecursionDesired, false, DNSResponseCodes.NoError,
                                              [ new DNSQuestion(DNSServiceName.Parse(Name), DNSResourceRecordTypes.A, DNSQueryClasses.IN) ],
                                              [], [], [ new OPT(UDPPayloadSize: 1232, ExtendedRCODE: 0, Version: 0, Flags: 0, Options: [ new EDNSCookieOption(clientCookie) ]) ],
                                              LocalSocket:   new IPSocket(IPv4Address.Localhost, IPPort.Parse(53)),
                                              RemoteSocket:  new IPSocket(IPv4Address.Localhost, IPPort.Parse(40000)));

            var response      = (await new ForwardingDNSRequestHandler(
                                           upstream,
                                           LocalZoneWithAliases(Convert.FromHexString("0123456789abcdef0123456789abcdef"))
                                       ).ProcessDNSRequest(request))!;

            var cookie        = response.AdditionalRRs.OfType<OPT>().Single().Options.OfType<EDNSCookieOption>().SingleOrDefault();

            Assert.That(response.ResponseCode,         Is.EqualTo(Expected));
            Assert.That(cookie,                        Is.Not.Null);
            Assert.That(cookie!.ClientCookie,          Is.EqualTo(clientCookie));
            Assert.That(cookie.ServerCookie,           Is.Not.Null);
            Assert.That(response.AuthoritativeAnswer,  Is.EqualTo(Name.StartsWith("csms.lc") || Name.StartsWith("outside")));

        }

        #endregion

        #region Hands_On_What_Is_Left_Of_A_TTL()

        /// <summary>
        /// RFC 1035 §3.2.1: the TTL began when the record arrived. RFC 2308 §5: the lack of a record
        /// may be cached for the SOA's MINIMUM or its TTL, whichever is less - an SOA record asked
        /// for by its type is a record like any other.
        /// </summary>
        [Test]
        public async Task Hands_On_What_Is_Left_Of_A_TTL()
        {

            // A busy machine takes its time: once the 2.2 seconds below took eleven.
            // So no record may have lost more than has passed since it was made.
            var age      = Stopwatch.StartNew();

            var a        = AnA("csms.example.org.", "192.0.2.10");
            var soa      = new SOA(DomainName.Parse("example.org."), DNSQueryClasses.IN, TimeSpan.FromMinutes(5),
                                   DomainName.Parse("ns.example.org."), SimpleEMailAddress.Parse("hostmaster@example.org"),
                                   1, TimeSpan.FromHours(1), TimeSpan.FromMinutes(10), TimeSpan.FromDays(1), TimeSpan.FromMinutes(1));

            var handler  = new ForwardingDNSRequestHandler(new ScriptedUpstream((name, type) => type switch {
                               DNSResourceRecordTypes.A    => Found(a),
                               DNSResourceRecordTypes.SOA  => Found(soa),
                               _                           => NoSuchName(soa)
                           }));

            async Task<Double[]> Ask()
                => [ (await handler.ProcessDNSRequest(QueryFor("csms.example.org.", DNSResourceRecordTypes.A)))!.  AnswerRRs.   Single().TimeToLive.TotalSeconds,
                     (await handler.ProcessDNSRequest(QueryFor("example.org.",      DNSResourceRecordTypes.SOA)))!.AnswerRRs.   Single().TimeToLive.TotalSeconds,
                     (await handler.ProcessDNSRequest(QueryFor("csms.example.org.", DNSResourceRecordTypes.TXT)))!.AuthorityRRs.Single().TimeToLive.TotalSeconds ];

            var first      = await Ask();
            var firstAge   = age.Elapsed.TotalSeconds;

            await Task.Delay(TimeSpan.FromSeconds(2.2));

            var second     = await Ask();
            var secondAge  = age.Elapsed.TotalSeconds;

            var whole      = new[] { 300.0, 300.0, 60.0 };

            Assert.Multiple(() => {
                for (var i = 0; i < whole.Length; i++)
                {
                    Assert.That(first [i],  Is.InRange(whole[i] - firstAge  - 1, whole[i]));
                    Assert.That(second[i],  Is.InRange(whole[i] - secondAge - 1, first[i] - 2));
                }
            });

        }

        #endregion

        #region A_Server_Forwards_Over_TCP_To_A_Server_Further_Up()

        /// <summary>
        /// The whole way: a client asks a DNS server over TCP, whose handler asks a second
        /// DNS server over UDP with Hermod's DNS client - the server further up knows the name.
        /// </summary>
        [Test]
        public async Task A_Server_Forwards_Over_TCP_To_A_Server_Further_Up()
        {

            var further = new DNSServer(
                              new AuthoritativeDNSRequestHandler(new InMemoryDNSZone().Add(AnA("csms.example.test.", "127.0.0.42"))),
                              new DNSServerOptions {
                                  UDPUnicastSocket    = new IPSocket(IPv4Address.Localhost, IPPort.Zero),
                                  EnableUDPMulticast  = false,
                                  EnableTCPUnicast    = false
                              }
                          );

            DNSServer? forwarder = null;

            try
            {

                await further.Start();

                // The client waits longer than the forwarder for the server
                // further up, so that a slow way up comes back as its answer, not
                // as a timeout of the client's own; with 2 s up and 3 s in all the
                // test failed after 3 s while the other suites ran beside it
                // (2026-12-07).
                using var upstream = new DNSClient(
                                         IPv4Address.Localhost,
                                         Port:           further.ActiveUDPUnicastSocket!.Value.Port,
                                         QueryTimeout:   TimeSpan.FromSeconds(15),
                                         UseQueryCache:  false
                                     );

                forwarder = new DNSServer(
                                new ForwardingDNSRequestHandler(upstream),
                                new DNSServerOptions {
                                    EnableUDPUnicast    = false,
                                    EnableUDPMulticast  = false,
                                    EnableTCPUnicast    = true,
                                    TCPUnicastSocket    = new IPSocket(IPv4Address.Localhost, IPPort.Zero)
                                }
                            );

                await forwarder.Start();

                using var client = new DNSTCPClient(
                                       IPv4Address.Localhost,
                                       Port:          forwarder.ActiveTCPUnicastSocket!.Value.Port,
                                       QueryTimeout:  TimeSpan.FromSeconds(30)
                                   );

                var response = await client.Query<A>(DomainName.Parse("csms.example.test."), Timeout: TimeSpan.FromSeconds(30), ForceUpdate: true);

                Assert.That(response.ResponseCode,                          Is.EqualTo(DNSResponseCodes.NoError));
                Assert.That(response.RecursionAvailable,                    Is.True);
                Assert.That(response.AuthoritativeAnswer,                   Is.False);
                Assert.That(response.FilteredAnswers.Single().IPv4Address,  Is.EqualTo(IPv4Address.Parse("127.0.0.42")));

            }
            finally
            {
                if (forwarder is not null)
                    await forwarder.Stop();
                await further.Stop();
            }

        }

        #endregion

    }

}
