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

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.DNSSEC
{
    /// <summary>
    /// How much a validator tries before it says that an answer is forged, and where it stops.
    /// </summary>
    [TestFixture]
    public class DNSSECValidatorWork_Tests
    {

        #region Data

        private DNSSECSigningKey key = null!;

        [OneTimeSetUp]
        public void MakeTheKey()
            => key = DNSSECSigningKey.Generate(DomainName.Parse("example"), 13, KeySigningKey: true);

        [OneTimeTearDown]
        public void DropTheKey()
            => key.Dispose();

        private static IDNSResourceRecord Record(String Line)
            => ADNSResourceRecord.ParseZoneFileString(Line);

        private RRSIG Sign(params IDNSResourceRecord[] RRSet)
            => DNSSECZoneSigner.SignRRSet(RRSet, key, DateTime.UtcNow.AddDays(-1), DateTime.UtcNow.AddDays(14));

        /// <summary>A signature of the right key, over something else.</summary>
        private RRSIG Wrong(IDNSResourceRecord Record, Int32 Number)
            => Sign(ADNSResourceRecord.ParseZoneFileString($"{Record.DomainName.FullName} 300 IN A 198.51.100.{Number}"));

        private Task<DNSSECValidationResult> Validate(String                QName,
                                                      IDNSResourceRecord[]  Answers,
                                                      IDNSResourceRecord[]  Authorities,
                                                      params DNSKEY[]       Keys)
        {

            DNSKEY[] keys  = Keys.Length > 0 ? Keys : [ key.DNSKEY ];

            var resolver   = new CannedDNSClient().
                                 Answer("example", DNSResourceRecordTypes.DNSKEY, [ .. keys, Sign([ .. keys ]) ]);

            var response   = new DNSInfo(
                                 new DNSServerConfig(IPv4Address.Localhost, IPPort.DNS),
                                 0, true, false, true, false,
                                 DNSResponseCodes.NoError,
                                 Answers,
                                 Authorities,
                                 [],
                                 true, false,
                                 TimeSpan.FromSeconds(5),
                                 TimeSpan.Zero
                             );

            return new DNSSECValidator(resolver, [ key.DelegationSigner() ]).
                       ValidateAsync(response, (DomainName.Parse(QName), DNSResourceRecordTypes.A));

        }

        #endregion


        #region OneSignatureOfSeveral_IsEnough(Before, After, Verdict)

        /// <summary>
        /// RFC 6840 §5.4, and the end of it: hundreds of signatures are not tried.
        /// </summary>
        [TestCase(0, 0, DNSSECValidationResult.Secure)]
        [TestCase(1, 0, DNSSECValidationResult.Secure)]
        [TestCase(0, 1, DNSSECValidationResult.Secure)]
        [TestCase(7, 0, DNSSECValidationResult.Secure)]
        [TestCase(8, 0, DNSSECValidationResult.Bogus)]
        public async Task OneSignatureOfSeveral_IsEnough(Int32 Before, Int32 After, DNSSECValidationResult Verdict)
        {

            var www   = Record("www.example. 300 IN A 192.0.2.1");
            var nsec  = Record("example. 300 IN NSEC example. NS SOA RRSIG NSEC DNSKEY");

            IDNSResourceRecord[] With(IDNSResourceRecord Record)
                => [ Record,
                     .. Enumerable.Range(1, Before).Select(i => Wrong(www, i)).Select(rrsig => Retyped(rrsig, Record)),
                     Sign(Record),
                     .. Enumerable.Range(1, After). Select(i => Wrong(www, i)).Select(rrsig => Retyped(rrsig, Record)) ];

            Assert.Multiple(async () => {
                Assert.That(await Validate("www.example.",   With(www), []),          Is.EqualTo(Verdict), "an answer");
                Assert.That(await Validate("x.example.",     [],        With(nsec)),  Is.EqualTo(Verdict), "a denial");
            });

        }

        /// <summary>A signature as if it was over the given record.</summary>
        private static RRSIG Retyped(RRSIG Signature, IDNSResourceRecord Record)

            => new (DomainName.ParseLenient(Record.DomainName.FullName),
                    Signature.Class,
                    Signature.TimeToLive,
                    Record.Type,
                    Signature.Algorithm,
                    (Byte) DNSSECCanonical.LabelCount(Record.DomainName.FullName),
                    Signature.OriginalTTL,
                    Signature.SignatureExpiration,
                    Signature.SignatureInception,
                    Signature.KeyTag,
                    Signature.SignerName,
                    Signature.Signature);

        #endregion

        #region OneKeyOfSeveralWithTheSameTag_IsFound(Before, Verdict)

        /// <summary>
        /// "It is possible for more than one DNSKEY RR to match the conditions above" (RFC 4035
        /// §5.3.1). The tag is a sum of 16-bit words (RFC 4034, Appendix B), and the same for
        /// the same words in another order.
        /// </summary>
        [TestCase(0, DNSSECValidationResult.Secure)]
        [TestCase(3, DNSSECValidationResult.Secure)]
        [TestCase(4, DNSSECValidationResult.Bogus)]
        public async Task OneKeyOfSeveralWithTheSameTag_IsFound(Int32 Before, DNSSECValidationResult Verdict)
        {

            DNSKEY Shuffled(Int32 Words)
                => new (DomainName.Parse("example"),
                        key.DNSKEY.Class,
                        key.DNSKEY.TimeToLive,
                        key.DNSKEY.Flags,
                        key.DNSKEY.Protocol,
                        key.DNSKEY.Algorithm,
                        [ .. key.DNSKEY.PublicKey.Skip(2 * Words), .. key.DNSKEY.PublicKey.Take(2 * Words) ]);

            DNSKEY[] keys = [ .. Enumerable.Range(1, Before).Select(Shuffled), key.DNSKEY ];

            Assert.That(keys.Select(DNSSECValidator.ComputeKeyTag).Distinct().Count(), Is.EqualTo(1), "the keys have one tag");

            var www       = Record("www.example. 300 IN A 192.0.2.1");

            Assert.That(await Validate("www.example.", [ www, Sign(www) ], [], keys), Is.EqualTo(Verdict));

        }

        #endregion

        #region AnNSEC3_ThatIsNotUnderstood_IsIgnored(Algorithm, Flags, Verdict)

        /// <summary>
        /// RFC 5155 §8.1 and §8.2, and with a denial beside it.
        /// </summary>
        [TestCase(1, 0, DNSSECValidationResult.Secure)]
        [TestCase(1, 1, DNSSECValidationResult.Insecure)]
        [TestCase(1, 2, DNSSECValidationResult.Bogus)]
        [TestCase(1, 3, DNSSECValidationResult.Bogus)]
        [TestCase(2, 0, DNSSECValidationResult.Bogus)]
        public async Task AnNSEC3_ThatIsNotUnderstood_IsIgnored(Int32 Algorithm, Int32 Flags, DNSSECValidationResult Verdict)
        {

            var hash    = NSEC3.Base32HexEncode(NSEC3.ComputeHash(DomainName.Parse("example"), 0, [], 1));
            var zeros   = new String('0', 32);

            var alone   = Record($"{hash}.example.  300 IN NSEC3 {Algorithm} {Flags} 0 - {hash}  NS SOA RRSIG DNSKEY NSEC3PARAM");
            var beside  = Record($"{zeros}.example. 300 IN NSEC3 {Algorithm} {Flags} 0 - {zeros} NS");
            var denial  = Record($"{hash}.example.  300 IN NSEC3 1 0 0 - {hash} NS SOA RRSIG DNSKEY NSEC3PARAM");

            Assert.That(await Validate("x.example.", [], [ alone, Sign(alone) ]),                            Is.EqualTo(Verdict));

            if (Verdict == DNSSECValidationResult.Bogus)
                Assert.That(await Validate("x.example.", [], [ beside, Sign(beside), denial, Sign(denial) ]), Is.EqualTo(DNSSECValidationResult.Secure));

        }

        #endregion

        #region AHashRepeatedTooOften_IsNotComputed(Iterations, Wildcard, Verdict)

        /// <summary>
        /// RFC 9276 §3.2. What the records would have proven is then not known, and the answer
        /// is Insecure.
        /// </summary>
        [TestCase((UInt16)     0, false, DNSSECValidationResult.Secure)]
        [TestCase((UInt16)   100, false, DNSSECValidationResult.Secure)]
        [TestCase((UInt16)   101, false, DNSSECValidationResult.Insecure)]
        [TestCase((UInt16) 65535, false, DNSSECValidationResult.Insecure)]
        [TestCase((UInt16)   100, true,  DNSSECValidationResult.Secure)]
        [TestCase((UInt16)   101, true,  DNSSECValidationResult.Insecure)]
        public async Task AHashRepeatedTooOften_IsNotComputed(UInt16 Iterations, Boolean Wildcard, DNSSECValidationResult Verdict)
        {

            // The one NSEC3 of a zone that has nothing but its apex.
            var hash      = NSEC3.Base32HexEncode(NSEC3.ComputeHash(DomainName.Parse("example"), Iterations, [], 1));
            var nsec3     = Record($"{hash}.example. 300 IN NSEC3 1 0 {Iterations} - {hash} NS SOA RRSIG DNSKEY NSEC3PARAM");

            var wildcard  = Record("*.example. 300 IN A 192.0.2.3");

            IDNSResourceRecord[] answers = Wildcard
                                               ? [ .. new[] { wildcard, Sign(wildcard) }.Select(record => ADNSResourceRecord.CloneWithOwner(record, DNSServiceName.Parse("x.example."))) ]
                                               : [];

            Assert.That(await Validate("x.example.", answers, [ nsec3, Sign(nsec3) ]), Is.EqualTo(Verdict));

        }

        #endregion

    }

}
