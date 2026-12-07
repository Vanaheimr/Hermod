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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DSO
{

    /// <summary>
    /// The DNS Stateful Operations message (RFC 8490 §5.4) and its TLVs (§7):
    /// read from octets written out by hand here, so that reader and writer are
    /// not only checked against each other, and every way a message can be
    /// broken told apart - one of them answered with FORMERR, the others fatal.
    /// </summary>
    [TestFixture]
    public class DSOMessage_Tests
    {

        #region Helpers

        /// <summary>
        /// A DSO header: MESSAGE ID, QR, OPCODE 6, RCODE and four zero counts.
        /// </summary>
        private static Byte[] Header(UInt16   MessageId,
                                     Boolean  Response       = false,
                                     Byte     ResponseCode   = 0,
                                     Byte     ZBits1         = 0,
                                     Byte     ZBits2         = 0)

            => [
                   (Byte) (MessageId >> 8), (Byte) MessageId,
                   (Byte) ((Response ? 0x80 : 0x00) | (6 << 3) | ZBits1),
                   (Byte) (ZBits2 | ResponseCode),
                   0, 0,  0, 0,  0, 0,  0, 0
               ];

        /// <summary>
        /// A TLV: DSO-TYPE, DSO-LENGTH, DSO-DATA.
        /// </summary>
        private static Byte[] TLV(UInt16 Type, params Byte[] Data)

            => [
                   (Byte) (Type >> 8),        (Byte) Type,
                   (Byte) (Data.Length >> 8), (Byte) Data.Length,
                   .. Data
               ];

        /// <summary>
        /// A Keepalive TLV of 60 s inactivity timeout and 3 600 s keepalive interval.
        /// </summary>
        private static readonly Byte[] KeepaliveTLV = TLV(0x0001,
                                                          0x00, 0x00, 0xEA, 0x60,   //    60 000 ms
                                                          0x00, 0x36, 0xEE, 0x80);  // 3 600 000 ms

        private static DSOMessage Parsed(Byte[] Message)
        {

            Assert.That(DSOMessage.TryParse(Message, out var message, out var failure), Is.True, failure?.ToString());

            return message!;

        }

        private static DSOParseFailure Failed(Byte[] Message)
        {

            Assert.That(DSOMessage.TryParse(Message, out var message, out var failure), Is.False, message?.ToString());

            return failure!;

        }

        #endregion


        #region The code points

        [Test]
        public void TheOpcodeAndTheResponseCode_HaveTheirIANAValues()
        {

            Assert.That((Int32) DNSOpcode.DSO,                             Is.EqualTo(6));
            Assert.That((Int32) DNSResponseCodes.DSOTypeNotImplemented,    Is.EqualTo(11));

            Assert.That((UInt16) DSOType.Keepalive,                        Is.EqualTo(0x0001));
            Assert.That((UInt16) DSOType.RetryDelay,                       Is.EqualTo(0x0002));
            Assert.That((UInt16) DSOType.EncryptionPadding,                Is.EqualTo(0x0003));
            Assert.That((UInt16) DSOType.Subscribe,                        Is.EqualTo(0x0040));
            Assert.That((UInt16) DSOType.Push,                             Is.EqualTo(0x0041));
            Assert.That((UInt16) DSOType.Unsubscribe,                      Is.EqualTo(0x0042));
            Assert.That((UInt16) DSOType.Reconfirm,                        Is.EqualTo(0x0043));

        }

        #endregion

        #region Request, response and unidirectional message

        [Test]
        public void AKeepaliveRequest_IsReadAndWrittenOctetForOctet()
        {

            Byte[] wire     = [ .. Header(0x1234), .. KeepaliveTLV ];

            var message     = Parsed(wire);

            Assert.That(message.MessageId,     Is.EqualTo(0x1234));
            Assert.That(message.Kind,          Is.EqualTo(DSOMessageKind.Request));
            Assert.That(message.ResponseCode,  Is.EqualTo(DNSResponseCodes.NoError));
            Assert.That(message.TLVs,          Has.Count.EqualTo(1));
            Assert.That(message.PrimaryTLV,    Is.TypeOf<DSOKeepaliveTLV>());
            Assert.That(message.AdditionalTLVs, Is.Empty);

            var keepalive   = (DSOKeepaliveTLV) message.PrimaryTLV!;

            Assert.That(keepalive.InactivityTimeoutMilliseconds,  Is.EqualTo(60_000));
            Assert.That(keepalive.KeepaliveIntervalMilliseconds,  Is.EqualTo(3_600_000));
            Assert.That(keepalive.InactivityTimeout,              Is.EqualTo(TimeSpan.FromSeconds(60)));
            Assert.That(keepalive.KeepaliveInterval,              Is.EqualTo(TimeSpan.FromHours(1)));

            var built       = DSOMessage.Request(
                                  0x1234,
                                  new DSOKeepaliveTLV(TimeSpan.FromSeconds(60), TimeSpan.FromHours(1))
                              );

            Assert.That(built.ToByteArray(),   Is.EqualTo(wire));
            Assert.That(built.Length,          Is.EqualTo(wire.Length));
            Assert.That(message.ToByteArray(), Is.EqualTo(wire));

        }


        [Test]
        public void AResponse_HasNoPrimaryTLV_ForItsTLVsAreToldApartOnlyAgainstTheRequest()
        {

            Byte[] wire     = [ .. Header(0x1234, Response: true), .. KeepaliveTLV ];

            var message     = Parsed(wire);

            Assert.That(message.Kind,            Is.EqualTo(DSOMessageKind.Response));
            Assert.That(message.MessageId,       Is.EqualTo(0x1234));
            Assert.That(message.PrimaryTLV,      Is.Null);
            Assert.That(message.AdditionalTLVs,  Has.Exactly(1).TypeOf<DSOKeepaliveTLV>());

            Assert.That(DSOMessage.Response(0x1234, DNSResponseCodes.NoError, message.TLVs.ToArray()).ToByteArray(),
                        Is.EqualTo(wire));

        }


        [Test]
        public void AResponse_MayCarryNoTLVAtAll()
        {

            // RFC 8490 §5.4.2: "A DSO response message may contain no TLVs". The
            // answer to an unknown Primary TLV is one: DSOTYPENI and nothing else.
            Byte[] wire     = Header(0x0042, Response: true, ResponseCode: 11);

            var message     = Parsed(wire);

            Assert.That(message.Kind,          Is.EqualTo(DSOMessageKind.Response));
            Assert.That(message.ResponseCode,  Is.EqualTo(DNSResponseCodes.DSOTypeNotImplemented));
            Assert.That(message.TLVs,          Is.Empty);

            Assert.That(DSOMessage.Response(0x0042, DNSResponseCodes.DSOTypeNotImplemented).ToByteArray(),
                        Is.EqualTo(wire));

        }


        [Test]
        public void AUnidirectionalRetryDelay_KeepsItsRCODE_WhichIsTheReasonTheSessionEnds()
        {

            // RFC 8490 §5.4.1 and §7.2.1: the one message whose RCODE is not zero
            // although it is not a response.
            Byte[] wire     = [ .. Header(0, ResponseCode: 5), .. TLV(0x0002, 0x00, 0x00, 0x13, 0x88) ];

            var message     = Parsed(wire);

            Assert.That(message.Kind,          Is.EqualTo(DSOMessageKind.Unidirectional));
            Assert.That(message.MessageId,     Is.Zero);
            Assert.That(message.ResponseCode,  Is.EqualTo(DNSResponseCodes.Refused));
            Assert.That(message.PrimaryTLV,    Is.TypeOf<DSORetryDelayTLV>());
            Assert.That(((DSORetryDelayTLV) message.PrimaryTLV!).Delay, Is.EqualTo(TimeSpan.FromSeconds(5)));

            Assert.That(DSOMessage.Unidirectional(new DSORetryDelayTLV(TimeSpan.FromSeconds(5)), DNSResponseCodes.Refused).ToByteArray(),
                        Is.EqualTo(wire));

        }


        [Test]
        public void TheZBits_AreIgnoredWhenRead_AndWrittenAsZero()
        {

            // AA, TC, RD in the first flag octet; RA, Z, AD, CD in the second.
            Byte[] wire     = [ .. Header(0x0001, ZBits1: 0x07, ZBits2: 0xF0), .. KeepaliveTLV ];

            var message     = Parsed(wire);

            Assert.That(message.Kind,          Is.EqualTo(DSOMessageKind.Request));
            Assert.That(message.ResponseCode,  Is.EqualTo(DNSResponseCodes.NoError));

            Assert.That(message.ToByteArray(), Is.EqualTo((Byte[]) [ .. Header(0x0001), .. KeepaliveTLV ]));

        }


        [Test]
        public void IsDSO_LooksAtTheOpcodeOnly()
        {

            Assert.That(DSOMessage.IsDSO([ .. Header(0x1234), .. KeepaliveTLV ]),            Is.True);
            Assert.That(DSOMessage.IsDSO(Header(0x1234, Response: true)),                    Is.True);

            // An ordinary query (OPCODE 0, RD) and a NOTIFY (OPCODE 4).
            Assert.That(DSOMessage.IsDSO([ 0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 ]), Is.False);
            Assert.That(DSOMessage.IsDSO([ 0x12, 0x34, 0x20, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 ]), Is.False);

            Assert.That(DSOMessage.IsDSO(Header(0x1234)[..11]),                              Is.False);

        }

        #endregion

        #region TLVs

        [Test]
        public void ATLVOfAnUnknownType_IsKeptAsItCame()
        {

            Byte[] wire     = [ .. Header(0x0007), .. TLV(0xF00D, 0xCA, 0xFE, 0x01), .. TLV(0x7777) ];

            var message     = Parsed(wire);

            Assert.That(message.TLVs,                       Has.Count.EqualTo(2));
            Assert.That(message.PrimaryTLV!.GetType(),      Is.EqualTo(typeof(DSOTLV)));
            Assert.That((UInt16) message.PrimaryTLV.Type,   Is.EqualTo(0xF00D));
            Assert.That(message.PrimaryTLV.Data.ToArray(),  Is.EqualTo((Byte[]) [ 0xCA, 0xFE, 0x01 ]));

            // An empty TLV of an unknown type is no error either: DSO-LENGTH has no minimum.
            Assert.That((UInt16) message.TLVs[1].Type,      Is.EqualTo(0x7777));
            Assert.That(message.TLVs[1].Data.Length,        Is.Zero);

            Assert.That(message.ToByteArray(),              Is.EqualTo(wire));

        }


        [Test]
        public void EncryptionPadding_OfAnyValueAndOfLengthZero_IsAccepted()
        {

            // RFC 8490 §7.3: "PADDING bytes of any value MUST be accepted", and a
            // DSO-LENGTH of zero still makes a TLV of four octets.
            Byte[] wire     = [ .. Header(0x0001), .. KeepaliveTLV, .. TLV(0x0003, 0xAA, 0x55), .. TLV(0x0003) ];

            var message     = Parsed(wire);

            Assert.That(message.AdditionalTLVs,              Has.Exactly(2).TypeOf<DSOEncryptionPaddingTLV>());
            Assert.That(message.TLVs[1].Data.ToArray(),      Is.EqualTo((Byte[]) [ 0xAA, 0x55 ]));
            Assert.That(message.TLVs[2].Data.Length,         Is.Zero);
            Assert.That(message.ToByteArray(),               Is.EqualTo(wire));

        }


        [Test]
        public void WithPadding_FillsTheMessageUpToTheBlockSize_WithZeroOctets()
        {

            var request     = DSOMessage.Request(0x0001, new DSOKeepaliveTLV(TimeSpan.FromSeconds(60), TimeSpan.FromHours(1)));

            Assert.That(request.Length, Is.EqualTo(24));

            var padded      = request.WithPadding(DNSPadding.QueryBlockSize);

            Assert.That(padded.Length,                                Is.EqualTo(128));
            Assert.That(padded.TLVs[^1],                              Is.TypeOf<DSOEncryptionPaddingTLV>());
            Assert.That(padded.TLVs[^1].Data.ToArray(),               Is.All.Zero);
            Assert.That(padded.ToByteArray(),                         Has.Length.EqualTo(128));
            Assert.That(Parsed(padded.ToByteArray()).TLVs,            Has.Count.EqualTo(2));

            // On the boundary already with the padding TLV's own header: no padding octets.
            var onBoundary  = DSOMessage.Request(0x0001, new DSOTLV((DSOType) 0x7777, new Byte[128 - 12 - 4 - 4]));

            Assert.That(onBoundary.WithPadding(128).Length,           Is.EqualTo(128));
            Assert.That(onBoundary.WithPadding(128).TLVs[^1].Data.Length, Is.Zero);

        }


        [Test]
        public void KeepaliveTimes_KeepInfinityApart_FromTheLargestFiniteValue()
        {

            var infinite    = new DSOKeepaliveTLV(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);

            Assert.That(infinite.InactivityTimeoutMilliseconds,   Is.EqualTo(0xFFFFFFFF));
            Assert.That(infinite.KeepaliveIntervalMilliseconds,   Is.EqualTo(0xFFFFFFFF));
            Assert.That(infinite.InactivityTimeout,               Is.EqualTo(Timeout.InfiniteTimeSpan));

            // RFC 8490 §6.4.2: "the largest finite value is 0xFFFFFFFE". A long but
            // finite time must not turn into infinity on the wire.
            var long_       = new DSOKeepaliveTLV(TimeSpan.FromDays(365), TimeSpan.FromDays(365));

            Assert.That(long_.InactivityTimeoutMilliseconds,      Is.EqualTo(0xFFFFFFFE));
            Assert.That(long_.InactivityTimeout,                  Is.Not.EqualTo(Timeout.InfiniteTimeSpan));

            Assert.That(() => new DSOKeepaliveTLV(TimeSpan.FromSeconds(-1), TimeSpan.FromHours(1)),
                        Throws.TypeOf<ArgumentOutOfRangeException>());

        }


        [Test]
        public void ARetryDelayOfAllOnes_IsAlmostFiftyDays_NotInfinity()
        {

            var delay       = new DSORetryDelayTLV(0xFFFFFFFF);

            Assert.That(delay.Delay,           Is.EqualTo(TimeSpan.FromMilliseconds(UInt32.MaxValue)));
            Assert.That(delay.Delay.TotalDays, Is.EqualTo(49.7).Within(0.1));

            Assert.That(new DSORetryDelayTLV(TimeSpan.FromDays(100)).DelayMilliseconds, Is.EqualTo(UInt32.MaxValue));

        }

        #endregion

        #region Broken messages

        [Test]
        public void ANonZeroCountInARequest_IsAnsweredWithFORMERR_InAnyOtherMessageItIsFatal()
        {

            // RFC 8490 §5.4: "a FORMERR MUST be returned" - but a unidirectional
            // message gets no response, even to an error (§5.4.3).
            var request         = Header(0x0BAD);
            request[5]          = 1;   // QDCOUNT

            var requestFailure  = Failed([ .. request, .. KeepaliveTLV ]);

            Assert.That(requestFailure.Error,                  Is.EqualTo(DSOParseErrors.NonZeroCount));
            Assert.That(requestFailure.MessageId,              Is.EqualTo(0x0BAD));
            Assert.That(requestFailure.Kind,                   Is.EqualTo(DSOMessageKind.Request));
            Assert.That(requestFailure.AnswerWithFormatError,  Is.True);

            var unidirectional  = Header(0);
            unidirectional[11]  = 1;   // ARCOUNT

            var oneWayFailure   = Failed([ .. unidirectional, .. KeepaliveTLV ]);

            Assert.That(oneWayFailure.Error,                   Is.EqualTo(DSOParseErrors.NonZeroCount));
            Assert.That(oneWayFailure.Kind,                    Is.EqualTo(DSOMessageKind.Unidirectional));
            Assert.That(oneWayFailure.AnswerWithFormatError,   Is.False);

            var response        = Header(0x0BAD, Response: true);
            response[7]         = 1;   // ANCOUNT

            Assert.That(Failed(response).AnswerWithFormatError, Is.False);

        }


        [Test]
        public void AResponseWithMessageIdZero_IsInvalid()
        {

            var failure     = Failed([ .. Header(0, Response: true), .. KeepaliveTLV ]);

            Assert.That(failure.Error,                  Is.EqualTo(DSOParseErrors.ResponseWithoutMessageId));
            Assert.That(failure.AnswerWithFormatError,  Is.False);

        }


        [Test]
        public void ARequestOrUnidirectionalMessageWithoutATLV_LacksItsPrimaryTLV()
        {

            var request     = Failed(Header(0x0001));

            Assert.That(request.Error,                  Is.EqualTo(DSOParseErrors.MissingPrimaryTLV));
            Assert.That(request.Kind,                   Is.EqualTo(DSOMessageKind.Request));
            Assert.That(request.AnswerWithFormatError,  Is.False);

            Assert.That(Failed(Header(0)).Error,        Is.EqualTo(DSOParseErrors.MissingPrimaryTLV));

        }


        [Test]
        public void AMessageThatEndsInsideATLV_IsTruncated()
        {

            // One to three octets where a TLV header of four should be.
            for (var extra = 1; extra <= 3; extra++)
                Assert.That(Failed([ .. Header(0x0001), .. KeepaliveTLV, .. new Byte[extra] ]).Error,
                            Is.EqualTo(DSOParseErrors.TruncatedTLV),
                            $"{extra} trailing octet(s)");

            // A DSO-LENGTH that runs past the end of the message.
            Assert.That(Failed([ .. Header(0x0001), .. KeepaliveTLV[..^1] ]).Error,
                        Is.EqualTo(DSOParseErrors.TruncatedTLV));

        }


        [Test]
        public void AKnownTLVOfTheWrongLength_IsInvalid()
        {

            Assert.That(Failed([ .. Header(0x0001), .. TLV(0x0001, 0, 0, 0, 1) ]).Error,
                        Is.EqualTo(DSOParseErrors.InvalidTLVLength),
                        "a Keepalive of four octets");

            Assert.That(Failed([ .. Header(0), .. TLV(0x0002, 0, 0, 0, 0, 0, 0, 0, 1) ]).Error,
                        Is.EqualTo(DSOParseErrors.InvalidTLVLength),
                        "a Retry Delay of eight octets");

        }


        [Test]
        public void NotADSOMessage_OrNotEvenAHeader()
        {

            Assert.That(Failed([ 0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 ]).Error, Is.EqualTo(DSOParseErrors.NotDSO));
            Assert.That(Failed(Header(0x1234)[..11]).Error,                                Is.EqualTo(DSOParseErrors.TooShort));
            Assert.That(Failed([]).Error,                                                  Is.EqualTo(DSOParseErrors.TooShort));

        }

        #endregion

        #region The TLVs of DNS Push (RFC 8765)

        /// <summary>
        /// "www.example" uncompressed: 3 www 7 example 0.
        /// </summary>
        private static readonly Byte[] WWWExample = [ 3, (Byte) 'w', (Byte) 'w', (Byte) 'w',
                                                      7, (Byte) 'e', (Byte) 'x', (Byte) 'a', (Byte) 'm', (Byte) 'p', (Byte) 'l', (Byte) 'e',
                                                      0 ];

        [Test]
        public void ASubscribe_IsReadAndWritten_AsRFC8765Says()
        {

            var tlv = Parsed([ .. Header(0x4242), .. TLV(0x0040, [ .. WWWExample, 0x00, 0x1C, 0x00, 0x01 ]) ]).PrimaryTLV;

            Assert.That(tlv,                                       Is.TypeOf<DSOSubscribeTLV>());

            var subscribe = (DSOSubscribeTLV) tlv!;

            Assert.That(subscribe.Name.FullName.TrimEnd('.'),     Is.EqualTo("www.example"));
            Assert.That(subscribe.RRType,                          Is.EqualTo(DNSResourceRecordTypes.AAAA));
            Assert.That(subscribe.Class,                           Is.EqualTo(DNSQueryClasses.IN));

            Assert.That(new DSOSubscribeTLV(DNSServiceName.Parse("www.example."), DNSResourceRecordTypes.AAAA).Data.ToArray(),
                        Is.EqualTo((Byte[]) [ .. WWWExample, 0x00, 0x1C, 0x00, 0x01 ]));

            var all = (DSOSubscribeTLV) Parsed([ .. Header(0x4242), .. TLV(0x0040, [ .. WWWExample, 0x00, 0xFF, 0x00, 0xFF ]) ]).PrimaryTLV!;

            Assert.That(all.RRType,                                Is.EqualTo(DNSResourceRecordTypes.Any));
            Assert.That(all.Class,                                 Is.EqualTo(DNSQueryClasses.ANY));

        }

        [Test]
        public void ASubscribeThatCannotBeRead_StaysAPlainTLV()
        {

            static DSOTLV? Read(params Byte[] Data) => Parsed([ .. Header(0x4242), .. TLV(0x0040, Data) ]).PrimaryTLV;

            Assert.Multiple(() => {
                Assert.That(Read([ .. WWWExample, 0x00, 0x01, 0x00, 0x01, 0x00 ]),  Is.Not.InstanceOf<DSOSubscribeTLV>(), "an octet after the class");
                Assert.That(Read([ .. WWWExample, 0x00, 0x01, 0x00 ]),              Is.Not.InstanceOf<DSOSubscribeTLV>(), "a class of one octet");
                Assert.That(Read([ 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01 ]),           Is.Not.InstanceOf<DSOSubscribeTLV>(), "a compression pointer");
                Assert.That(Read([ 3, (Byte) 'w', (Byte) 'w' ]),                     Is.Not.InstanceOf<DSOSubscribeTLV>(), "a label that runs past the end");
                Assert.That(Read([ 64, .. new Byte[64], 0, 0x00, 0x01, 0x00, 0x01 ]), Is.Not.InstanceOf<DSOSubscribeTLV>(), "a label of 64 octets");
                Assert.That(Read([ .. Enumerable.Repeat((Byte[]) [ 63, .. new Byte[63] ], 4).SelectMany(label => label), 0, 0x00, 0x01, 0x00, 0x01 ]),
                                                                                     Is.Not.InstanceOf<DSOSubscribeTLV>(), "a name of 257 octets");
                Assert.That(Read([ .. Enumerable.Repeat((Byte[]) [ 63, .. Enumerable.Repeat((Byte) 'a', 63) ], 3).SelectMany(label => label),
                                   61, .. Enumerable.Repeat((Byte) 'b', 61), 0, 0x00, 0x01, 0x00, 0x01 ]),
                                                                                     Is.InstanceOf<DSOSubscribeTLV>(),     "a name of 255 octets, the most there may be");
                Assert.That(Read([ 0x00, 0x00, 0x06, 0x00, 0x01 ]),                  Is.InstanceOf<DSOSubscribeTLV>(),     "the root is a name");
            });

        }

        [Test]
        public void AnUnsubscribe_IsTwoOctets()
        {

            var unsubscribe = Parsed([ .. Header(0), .. TLV(0x0042, 0x42, 0x42) ]).PrimaryTLV;

            Assert.That(unsubscribe,                                          Is.TypeOf<DSOUnsubscribeTLV>());
            Assert.That(((DSOUnsubscribeTLV) unsubscribe!).SubscribeMessageId,  Is.EqualTo(0x4242));
            Assert.That(new DSOUnsubscribeTLV(0x4242).Data.ToArray(),          Is.EqualTo(new Byte[] { 0x42, 0x42 }));

            Assert.That(Parsed([ .. Header(0), .. TLV(0x0042, 0x42) ]).PrimaryTLV,             Is.Not.InstanceOf<DSOUnsubscribeTLV>());
            Assert.That(Parsed([ .. Header(0), .. TLV(0x0042, 0x42, 0x42, 0x42) ]).PrimaryTLV, Is.Not.InstanceOf<DSOUnsubscribeTLV>());

        }

        [Test]
        public void AReconfirm_KeepsItsRDATA_AsItCame()
        {

            var reconfirm = (DSOReconfirmTLV) Parsed([ .. Header(0), .. TLV(0x0043, [ .. WWWExample, 0x00, 0x01, 0x00, 0x01, 192, 0, 2, 1 ]) ]).PrimaryTLV!;

            Assert.That(reconfirm.Name.FullName.TrimEnd('.'),  Is.EqualTo("www.example"));
            Assert.That(reconfirm.RRType,                       Is.EqualTo(DNSResourceRecordTypes.A));
            Assert.That(reconfirm.Class,                        Is.EqualTo(DNSQueryClasses.IN));
            Assert.That(reconfirm.RData.ToArray(),              Is.EqualTo(new Byte[] { 192, 0, 2, 1 }));

            var record = new A(DNSServiceName.Parse("www.example."), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), IPv4Address.Parse("192.0.2.1"));

            Assert.That(new DSOReconfirmTLV(record).Data.ToArray(),
                        Is.EqualTo((Byte[]) [ .. WWWExample, 0x00, 0x01, 0x00, 0x01, 192, 0, 2, 1 ]),
                        "no TTL, no RDLEN (§6.5.1)");

            Assert.That(Parsed([ .. Header(0), .. TLV(0x0043, [ .. WWWExample, 0x00, 0x01, 0x00 ]) ]).PrimaryTLV,
                        Is.Not.InstanceOf<DSOReconfirmTLV>(),
                        "no room for the class");

        }

        #endregion

        #region What cannot be built

        [Test]
        public void MessagesThatCannotExist_CannotBeBuilt()
        {

            var keepalive   = new DSOKeepaliveTLV(TimeSpan.FromSeconds(60), TimeSpan.FromHours(1));

            Assert.That(() => DSOMessage.Request (0, keepalive),                                        Throws.TypeOf<ArgumentOutOfRangeException>(), "a request without MESSAGE ID");
            Assert.That(() => DSOMessage.Response(0, DNSResponseCodes.NoError),                         Throws.TypeOf<ArgumentOutOfRangeException>(), "a response without MESSAGE ID");
            Assert.That(() => DSOMessage.Response(1, DNSResponseCodes.BadVersion),                      Throws.TypeOf<ArgumentOutOfRangeException>(), "an RCODE beyond four bits");
            Assert.That(() => DSOMessage.Unidirectional(keepalive, DNSResponseCodes.BadCookie),         Throws.TypeOf<ArgumentOutOfRangeException>(), "an RCODE beyond four bits");
            Assert.That(() => new DSOTLV((DSOType) 0x7777, new Byte[UInt16.MaxValue + 1]),              Throws.TypeOf<ArgumentOutOfRangeException>(), "a TLV beyond 16 bits of length");

            Assert.That(() => DSOMessage.Request(1,
                                                 new DSOTLV((DSOType) 0x7777, new Byte[40_000]),
                                                 new DSOTLV((DSOType) 0x7778, new Byte[40_000])),
                        Throws.ArgumentException,
                        "a message beyond what a stream's length prefix can announce");

        }

        #endregion

    }

}
