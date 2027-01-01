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

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.Server
{

    /// <summary>
    /// Requests that are not formed as they have to be, and the FORMERR for them: with an
    /// OPT record when the request had one (RFC 6891 §7).
    /// </summary>
    [TestFixture]
    public class DNSRequestFormat_Tests
    {

        #region (private) Requests

        private static readonly Byte[] Question = [ 1, 0x61, 0,  0, 1,  0, 1 ];

        private static Byte[] OPT(params Byte[] Options)
            => [ 0,  0, 41,  4, 208,  0, 0, 0, 0,  0, (Byte) Options.Length,  .. Options ];

        private static Byte[] Request(Byte Questions, Byte Additionals, params Byte[] Rest)
            => [ 0x12, 0x34, 0, 0,  0, Questions,  0, 0,  0, 0,  0, Additionals,  .. Rest ];

        #endregion


        #region ARequest_IsAnsweredByItsForm(What, IsMalformed)

        [TestCase("one question",        false)]
        [TestCase("two questions",       true)]
        [TestCase("an unknown option",   false)]
        [TestCase("two OPT records",     true)]
        [TestCase("an option too long",  true)]
        [TestCase("half an option",      true)]
        [TestCase("an OPT with a name",  true)]
        public async Task ARequest_IsAnsweredByItsForm(String What, Boolean IsMalformed)
        {

            var request   = What switch {
                                "two questions"       => Request(2, 0, [ .. Question, .. Question ]),
                                "an unknown option"   => Request(1, 1, [ .. Question, .. OPT(0xFD, 0xE9, 0, 1, 7) ]),
                                "two OPT records"     => Request(1, 2, [ .. Question, .. OPT(), .. OPT() ]),
                                "an option too long"  => Request(1, 1, [ .. Question, .. OPT(0xFD, 0xE9, 0, 9, 7) ]),
                                "half an option"      => Request(1, 1, [ .. Question, .. OPT(0xFD, 0xE9, 0) ]),
                                "an OPT with a name"  => Request(1, 1, [ .. Question, 1, 0x62, .. OPT() ]),
                                _                     => Request(1, 0, Question)
                            };

            var response  = await new AuthoritativeDNSRequestHandler(new InMemoryDNSZone().AddZoneFile("$TTL 300\na. IN A 192.0.2.1\n")).
                                      ProcessDNSRequest(DNSPacket.Parse(IPSocket.Zero, IPSocket.Zero, new MemoryStream(request)));

            Assert.That(response?.ResponseCode,                           Is.EqualTo(IsMalformed ? DNSResponseCodes.FormatError : DNSResponseCodes.NoError));
            Assert.That(response?.AdditionalRRs.OfType<OPT>().Count(),    Is.EqualTo(What.Contains("option") || What.Contains("OPT") ? 1 : 0));

        }

        #endregion

        #region AFormatError_SaysWhatCouldBeRead(...)

        private static IEnumerable<TestCaseData> Unreadable()
        {

            // A COOKIE of one octet (RFC 7873 §5.2.2).
            yield return new TestCaseData(Request(1, 1, [ .. Question, .. OPT(0, 10, 0, 1, 7) ]), (Byte[]) [ .. Question, .. OPT() ]).
                             SetName("AFormatError_SaysWhatCouldBeRead(a question and an OPT record)");

            // An additional record that is cut off.
            yield return new TestCaseData(Request(1, 1, [ .. Question, 0, 0, 1, 0 ]),             Question).
                             SetName("AFormatError_SaysWhatCouldBeRead(a question)");

            // A name that is a pointer to itself.
            yield return new TestCaseData(Request(1, 0, [ 0xC0, 12, 0, 1, 0, 1 ]),                Array.Empty<Byte>()).
                             SetName("AFormatError_SaysWhatCouldBeRead(nothing)");

            // An OPT record behind another additional one.
            yield return new TestCaseData(Request(1, 2, [ .. Question, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, 1, .. OPT() ]), (Byte[]) [ .. Question, .. OPT() ]).
                             SetName("AFormatError_SaysWhatCouldBeRead(an OPT record behind another)");

            // The longest name there is.
            Byte[] longest = [ .. Enumerable.Repeat((Byte[]) [ 63, .. Enumerable.Repeat((Byte) 'a', 63) ], 3).SelectMany(label => label),
                               61, .. Enumerable.Repeat((Byte) 'a', 61), 0, 0, 1, 0, 1 ];

            yield return new TestCaseData(Request(1, 1, [ .. longest, 0, 0, 1, 0 ]),              longest).
                             SetName("AFormatError_SaysWhatCouldBeRead(a question of 255 octets)");

        }

        [TestCaseSource(nameof(Unreadable))]
        public void AFormatError_SaysWhatCouldBeRead(Byte[] RequestBytes, Byte[] Echoed)
        {

            var response = DNSMessagePipeline.BuildFormatErrorResponse(RequestBytes)!;

            Assert.That(response[3] & 0x0F,  Is.EqualTo(1),                            "FORMERR");
            Assert.That(response[..2],       Is.EqualTo(RequestBytes[..2]),            "the ID");
            Assert.That(response[5],         Is.EqualTo(Echoed.Length > 0  ? 1 : 0),   "QDCOUNT");
            Assert.That(response[11],        Is.EqualTo(Echoed.AsSpan().EndsWith(OPT()) ? 1 : 0), "ARCOUNT");
            Assert.That(response[12..],      Is.EqualTo(Echoed));

        }

        #endregion

    }

}
