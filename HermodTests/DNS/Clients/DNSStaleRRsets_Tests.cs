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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.Clients
{

    /// <summary>
    /// What a DNS client keeps for serving stale (RFC 8767): what was last said of every name, by
    /// whichever answer said it.
    /// </summary>
    [TestFixture]
    public class DNSStaleRRsets_Tests
    {

        #region (private) Fixture

        private const           DNSResourceRecordTypes  TypeA    = DNSResourceRecordTypes.A;
        private static readonly TimeSpan                AnHour   = TimeSpan.FromHours(1);

        private static DNSServiceName Name(String Text)
            => DNSServiceName.Parse(Text);

        private static A Address(String Owner, String IPAddress, Int32 TTLSeconds = 300)
            => new (DomainName.Parse(Owner), DNSQueryClasses.IN, TimeSpan.FromSeconds(TTLSeconds), IPv4Address.Parse(IPAddress));

        private static AAAA Address6(String Owner)
            => new (DomainName.Parse(Owner), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), IPv6Address.Parse("2001:db8::1"));

        private static CNAME Alias(String Owner, String Target, Int32 TTLSeconds = 300)
            => new (DomainName.Parse(Owner), DNSQueryClasses.IN, TimeSpan.FromSeconds(TTLSeconds), DomainName.Parse(Target));

        private static DNAME Subtree(String Owner, String Target)
            => new (DomainName.Parse(Owner), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), DomainName.Parse(Target));

        private static readonly SOA Zone
            = new (DomainName.Parse("test."),
                   DNSQueryClasses.IN,
                   TimeSpan.FromMinutes(5),
                   DomainName.Parse("ns.test."),
                   SimpleEMailAddress.Parse("hostmaster@example.test"),
                   1, TimeSpan.FromHours(1), TimeSpan.FromMinutes(10), TimeSpan.FromDays(1), TimeSpan.FromMinutes(1));

        private static DNSInfo Answer(DNSResponseCodes             ResponseCode,
                                      Boolean                      AA,
                                      Boolean                      TC,
                                      Boolean                      SOA,
                                      params IDNSResourceRecord[]  Answers)

            => new (new DNSServerConfig(IPv4Address.Localhost, IPPort.DNS),
                    0, AA, TC, true, true, ResponseCode, Answers, SOA ? [ Zone ] : [], [], true, false, TimeSpan.FromSeconds(1), TimeSpan.Zero);

        private static DNSInfo Of(params IDNSResourceRecord[] Answers)
            => Answer(DNSResponseCodes.NoError, true, false, false, Answers);

        /// <summary>What is served for the given name: its records, one after the other, or nothing.</summary>
        private static String Served(DNSStaleRRsets          Kept,
                                     String                  Owner,
                                     DNSResourceRecordTypes  Type          = TypeA,
                                     TimeSpan?               MaxStale      = null,
                                     Boolean                 AliasesAlone  = false)

            => Kept.TryGet(Name(Owner), Type, MaxStale ?? AnHour, AliasesAlone, out var answer)
                   ? String.Join(", ", answer.Answers.Select(record => record switch {
                                                                 A     a     => a.IPv4Address.ToString(),
                                                                 CNAME cname => $"-> {cname.CName.FullName.TrimEnd('.')}",
                                                                 DNAME dname => $"=> {dname.Target.FullName.TrimEnd('.')}",
                                                                 _           => record.Type.ToString()
                                                             }))
                   : "nothing";

        #endregion


        /// <summary>
        /// An answer through an alias refreshes both names, and each is served by itself.
        /// </summary>
        [Test]
        public void An_Answer_Through_An_Alias_Is_Two_RRsets()
        {

            var kept = new DNSStaleRRsets();

            kept.Refresh(Name("host.test."), TypeA, Of(Address("host.test.", "192.0.2.1")),                                AnHour);
            kept.Refresh(Name("www.test."),  TypeA, Of(Alias("www.test.", "HOST.test."), Address("Host.test.", "192.0.2.2")), AnHour);

            Assert.That(kept.Count,                                          Is.EqualTo(2));
            Assert.That(Served(kept, "www.test."),                           Is.EqualTo("-> HOST.test, 192.0.2.2"));
            Assert.That(Served(kept, "host.test."),                          Is.EqualTo("192.0.2.2"));
            Assert.That(Served(kept, "www.test.", DNSResourceRecordTypes.CNAME), Is.EqualTo("-> HOST.test"));
            Assert.That(Served(kept, "www.test.", DNSResourceRecordTypes.AAAA),  Is.EqualTo("nothing"), "nobody said anything about that");

        }

        /// <summary>
        /// RFC 2308 §2.1, §2.2: behind aliases an NXDOMAIN and a NODATA are about the last name. The first is for
        /// all its types. Without an SOA a NODATA behind an alias is none: the server may not know the target.
        /// </summary>
        [TestCase(DNSResponseCodes.NameError, true,  "nothing",   "nothing")]
        [TestCase(DNSResponseCodes.NameError, false, "nothing",   "nothing")]
        [TestCase(DNSResponseCodes.NoError,   true,  "nothing",   "AAAA")]
        [TestCase(DNSResponseCodes.NoError,   false, "192.0.2.1", "AAAA")]
        public void What_Is_Denied_Is_The_Last_Name(DNSResponseCodes ResponseCode, Boolean SOA, String A, String AAAA)
        {

            var kept = new DNSStaleRRsets();

            kept.Refresh(Name("host.test."),  TypeA,                       Of(Address ("host.test.", "192.0.2.1")),  AnHour);
            kept.Refresh(Name("host.test."),  DNSResourceRecordTypes.AAAA, Of(Address6("host.test.")),               AnHour);
            kept.Refresh(Name("other.test."), TypeA,                       Of(Address ("other.test.", "192.0.2.9")), AnHour);

            kept.Refresh(Name("www.test."),   TypeA, Answer(ResponseCode, true, false, SOA, Alias("www.test.", "mid.test."), Alias("mid.test.", "host.test.")), AnHour);

            Assert.That(Served(kept, "host.test."),                              Is.EqualTo(A));
            Assert.That(Served(kept, "host.test.",  DNSResourceRecordTypes.AAAA), Is.EqualTo(AAAA));
            Assert.That(Served(kept, "other.test."),                             Is.EqualTo("192.0.2.9"));
            Assert.That(Served(kept, "www.test.",   AliasesAlone: true),         Does.StartWith("-> mid.test, -> host.test"), "the aliases exist");

        }

        /// <summary>
        /// RFC 1034 §3.6.2: an alias has nothing beside it. A name that becomes one, and an alias that
        /// becomes a name of its own or has no such record any more, leaves nothing of what it was.
        /// </summary>
        [Test]
        public void An_Alias_And_Other_Records_Take_Each_Others_Place()
        {

            var kept = new DNSStaleRRsets();

            kept.Refresh(Name("host.test."), TypeA,                       Of(Address ("host.test.", "192.0.2.1")), AnHour);
            kept.Refresh(Name("www.test."),  TypeA,                       Of(Address ("www.test.",  "192.0.2.2")), AnHour);
            kept.Refresh(Name("www.test."),  DNSResourceRecordTypes.AAAA, Of(Address6("www.test.")),               AnHour);

            kept.Refresh(Name("www.test."),  TypeA, Of(Alias("www.test.", "host.test.")), AnHour);
            Assert.That(Served(kept, "www.test."),                              Is.EqualTo("-> host.test, 192.0.2.1"));
            Assert.That(Served(kept, "www.test.", DNSResourceRecordTypes.AAAA), Is.EqualTo("nothing"));

            kept.Refresh(Name("www.test."),  DNSResourceRecordTypes.AAAA, Of(Address6("www.test.")), AnHour);
            Assert.That(Served(kept, "www.test."),                              Is.EqualTo("nothing"));

            kept.Refresh(Name("www.test."),  TypeA, Of(Alias("www.test.", "host.test.")), AnHour);
            kept.Refresh(Name("www.test."),  TypeA, Of(),                                 AnHour);
            Assert.That(Served(kept, "www.test."),                              Is.EqualTo("nothing"));
            Assert.That(Served(kept, "host.test."),                             Is.EqualTo("192.0.2.1"));

        }

        /// <summary>
        /// What says nothing about the data: a failure, a referral, and a part of a set (RFC 1035 §7.4). That a
        /// name does not exist, a truncated answer does say.
        /// </summary>
        [TestCase(DNSResponseCodes.ServerFailure, true,  false, true,  "192.0.2.1")]
        [TestCase(DNSResponseCodes.NoError,       false, false, false, "192.0.2.1")]
        [TestCase(DNSResponseCodes.NoError,       true,  true,  true,  "192.0.2.1")]
        [TestCase(DNSResponseCodes.NoError,       true,  false, false, "nothing")]
        [TestCase(DNSResponseCodes.NoError,       false, false, true,  "nothing")]
        [TestCase(DNSResponseCodes.NameError,     false, true,  false, "nothing")]
        public void What_Counts_As_Refreshed(DNSResponseCodes ResponseCode, Boolean AA, Boolean TC, Boolean SOA, String Expected)
        {

            var kept = new DNSStaleRRsets();

            kept.Refresh(Name("host.test."), TypeA, Of(Address("host.test.", "192.0.2.1")),     AnHour);
            kept.Refresh(Name("host.test."), TypeA, Answer(ResponseCode, AA, TC, SOA),          AnHour);

            Assert.That(Served(kept, "host.test."), Is.EqualTo(Expected));

        }

        /// <summary>
        /// RFC 6672: a DNAME leads every name below it elsewhere, with the CNAME made from it in the answer or without.
        /// </summary>
        [TestCase(true)]
        [TestCase(false)]
        public void A_DNAME_Is_Followed(Boolean WithItsCNAME)
        {

            var kept   = new DNSStaleRRsets();
            var moved  = Subtree("old.test.", "new.test.");

            kept.Refresh(Name("a.b.old.test."),
                         TypeA,
                         WithItsCNAME
                             ? Of(moved, Alias("a.b.old.test.", "a.b.new.test."), Address("a.b.new.test.", "192.0.2.1"))
                             : Of(moved,                                          Address("a.b.new.test.", "192.0.2.1")),
                         AnHour);

            Assert.That(Served(kept, "a.b.old.test."), Is.EqualTo(WithItsCNAME ? "-> a.b.new.test, => new.test, 192.0.2.1" : "=> new.test, 192.0.2.1"));
            Assert.That(Served(kept, "old.test."),     Is.EqualTo("nothing"), "its owner is not redirected itself (RFC 6672 §2.3)");

        }

        /// <summary>
        /// Everything at a name refreshes every RRset it consists of, and is over as soon as one of them is.
        /// </summary>
        [Test]
        public void ANY_Consists_Of_RRsets()
        {

            var kept = new DNSStaleRRsets();
            var any  = DNSResourceRecordTypes.Any;

            kept.Refresh(Name("host.test."), TypeA, Of(Address("host.test.", "192.0.2.1")),                         AnHour);
            kept.Refresh(Name("host.test."), any,   Of(Address("host.test.", "192.0.2.2"), Address6("host.test.")), AnHour);

            Assert.That(Served(kept, "host.test."),                              Is.EqualTo("192.0.2.2"));
            Assert.That(Served(kept, "host.test.", DNSResourceRecordTypes.AAAA), Is.EqualTo("AAAA"));
            Assert.That(Served(kept, "host.test.", any),                         Is.EqualTo("192.0.2.2, AAAA"));

            kept.Refresh(Name("host.test."), TypeA, Of(), AnHour);
            Assert.That(Served(kept, "host.test.", any),                         Is.EqualTo("nothing"));
            Assert.That(Served(kept, "host.test.", DNSResourceRecordTypes.AAAA), Is.EqualTo("AAAA"));

            kept.Refresh(Name("host.test."), any,   Of(), AnHour);
            Assert.That(kept.Count,                                              Is.EqualTo(0));

        }

        /// <summary>
        /// An alias loop is no answer, and ends.
        /// </summary>
        [Test]
        public void An_Alias_Loop_Ends()
        {

            var kept = new DNSStaleRRsets();

            kept.Refresh(Name("a.test."), TypeA, Of(Alias("a.test.", "b.test."), Alias("b.test.", "a.test.")), AnHour);

            Assert.That(kept.Count,               Is.EqualTo(2));
            Assert.That(Served(kept, "a.test."),  Is.EqualTo("nothing"));

        }

        /// <summary>
        /// With no room left what is new is not kept, and what was taken back goes all the same. What
        /// may not be served any more makes room.
        /// </summary>
        [Test]
        public async Task Without_Room_What_Was_Taken_Back_Goes_All_The_Same()
        {

            var kept   = new DNSStaleRRsets(MaxRRsets: 2);
            var short_ = TimeSpan.FromMilliseconds(100);

            kept.Refresh(Name("a.test."), TypeA, Of(Address("a.test.", "192.0.2.1", TTLSeconds: 1)), AnHour);
            kept.Refresh(Name("b.test."), TypeA, Of(Address("b.test.", "192.0.2.2")),                AnHour);
            kept.Refresh(Name("c.test."), TypeA, Of(Address("c.test.", "192.0.2.3")),                AnHour);

            Assert.That(Served(kept, "c.test."),  Is.EqualTo("nothing"));

            // An alias and an address in the place of one address: there is room for the first.
            kept.Refresh(Name("b.test."), TypeA, Of(Alias("b.test.", "d.test."), Address("d.test.", "192.0.2.4")), AnHour);

            Assert.That(kept.Count,                                   Is.EqualTo(2));
            Assert.That(Served(kept, "b.test.", AliasesAlone: true),  Is.EqualTo("-> d.test"));

            await Task.Delay(1500);

            Assert.That(Served(kept, "a.test."),                      Is.EqualTo("192.0.2.1"));
            Assert.That(Served(kept, "a.test.", MaxStale: short_),    Is.EqualTo("nothing"));

            kept.Refresh(Name("c.test."), TypeA, Of(Address("c.test.", "192.0.2.3")), short_);

            Assert.That(kept.Count,               Is.EqualTo(2));
            Assert.That(Served(kept, "c.test."),  Is.EqualTo("192.0.2.3"));
            Assert.That(Served(kept, "a.test."),  Is.EqualTo("nothing"));

        }

        /// <summary>
        /// A time to live of zero is for the transaction in progress alone (RFC 8767 §4), and so is
        /// everything where nothing is served stale. Both take the place of what was there.
        /// </summary>
        [TestCase(0,   3600)]
        [TestCase(300, 0)]
        public void What_Is_Not_Kept_Takes_The_Place_Of_What_Was(Int32 TTLSeconds, Int32 MaxStaleSeconds)
        {

            var kept = new DNSStaleRRsets();

            kept.Refresh(Name("host.test."), TypeA, Of(Address("host.test.", "192.0.2.1")),             AnHour);
            kept.Refresh(Name("host.test."), TypeA, Of(Address("host.test.", "192.0.2.2", TTLSeconds)), TimeSpan.FromSeconds(MaxStaleSeconds));

            Assert.That(kept.Count, Is.EqualTo(0));

        }

    }

}
