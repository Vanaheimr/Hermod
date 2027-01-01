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

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// What a set of NSEC or NSEC3 records proves about a name that was not
    /// answered.
    /// </summary>
    public enum DenialOfExistence
    {

        /// <summary>
        /// The name provably does not exist (RFC 4035 §5.4, RFC 5155 §8.4).
        /// </summary>
        NameDoesNotExist,

        /// <summary>
        /// The name exists, and provably holds no record of the queried type.
        /// </summary>
        NoDataForType,

        /// <summary>
        /// An opt-out span covers the name (RFC 5155 §6). Nothing is proven either
        /// way — the zone declined to sign this part of the namespace, so an
        /// unsigned delegation may or may not be there.
        /// </summary>
        OptedOut,

        /// <summary>
        /// The records do not prove the denial. A validator must treat the answer
        /// as Bogus rather than believe it.
        /// </summary>
        NotProven,

        /// <summary>
        /// The NSEC3 records ask for more hash iterations than
        /// <see cref="DenialOfExistenceValidator.MaxIterations"/>, and were not read. A
        /// validator may treat the answer as Insecure (RFC 9276 §3.2).
        /// </summary>
        TooManyIterations

    }


    /// <summary>
    /// Authenticated denial of existence — checking that an NXDOMAIN or NODATA
    /// answer is backed by the records that prove it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// This is the half of DNSSEC that matters for answers which contain nothing.
    /// A signature proves that data came from the zone; only these records prove
    /// that data is *absent*, and without checking them a validator cannot tell a
    /// genuine "no such name" from an attacker who removed the answer.
    /// </para>
    /// <para>
    /// The records are assumed to have been signature-checked already. This
    /// answers a different question: granting that they are authentic, do they
    /// actually prove what the response claims?
    /// </para>
    /// </remarks>
    public static class DenialOfExistenceValidator
    {

        #region MaxIterations / HasTooManyIterations(Records)

        /// <summary>
        /// The most additional hash iterations an NSEC3 record may ask for.
        /// </summary>
        /// <remarks>
        /// The field has 16 bits, each ancestor of a name takes a hash, and a name can have
        /// 127: one response could have cost seconds. RFC 9276 §3.1 wants zones to use none,
        /// and its Appendix A found "an upper limit of 100 iterations for treating a zone as
        /// insecure" to be "interoperable without significant problems".
        /// </remarks>
        public const UInt16 MaxIterations = 100;

        internal static Boolean HasTooManyIterations(IEnumerable<IDNSResourceRecord> Records)

            => UnderstoodNSEC3s(Records).FirstOrDefault()?.Iterations > MaxIterations;

        #endregion

        #region (static) Verify(QName, QType, Records)

        /// <summary>
        /// Check whether the given records prove that <paramref name="QName"/>
        /// does not exist, or holds no <paramref name="QType"/>.
        /// </summary>
        /// <param name="QName">The name that was queried.</param>
        /// <param name="QType">The type that was queried.</param>
        /// <param name="Records">The authority-section records of the response.</param>
        public static DenialOfExistence Verify(DomainName                       QName,
                                               DNSResourceRecordTypes           QType,
                                               IEnumerable<IDNSResourceRecord>  Records)
        {

            var records = Records.ToArray();
            var nsec3s  = UnderstoodNSEC3s(records);
            var nsecs   = records.OfType<NSEC>(). ToArray();

            // RFC 5155 §8.2: NSEC3 takes precedence where present. A zone signs
            // with one or the other, never both.
            if (nsec3s.Length > 0)
                return VerifyNSEC3(QName, QType, nsec3s);

            if (nsecs.Length > 0)
                return VerifyNSEC (QName, QType, nsecs);

            return DenialOfExistence.NotProven;

        }

        #endregion

        #region (static) VerifyNoDelegationSigner(Child, Records)

        /// <summary>
        /// Check whether the given records, all from the parent zone, prove that
        /// the delegation to <paramref name="Child"/> is unsigned: that there is
        /// a delegation there and no DS for it (RFC 4035 §5.2), or that it lies
        /// in an opt-out span (RFC 5155 §8.6).
        /// </summary>
        /// <param name="Child">The zone whose DS was asked for.</param>
        /// <param name="Records">The verified NSEC or NSEC3 records of the parent's answer.</param>
        /// <returns>
        /// <see cref="DenialOfExistence.NoDataForType"/> for a proven unsigned
        /// delegation, <see cref="DenialOfExistence.OptedOut"/> for one inside an
        /// opt-out span, and <see cref="DenialOfExistence.NotProven"/> otherwise.
        /// </returns>
        /// <remarks>
        /// <para>
        /// "No DS here" is not enough, which is why this is more than
        /// <see cref="Verify"/> with the type set to DS. RFC 6840 §4.4: the
        /// validator "MUST check for the presence of the NS bit in the matching
        /// NSEC (or NSEC3) RR (proving that there is, indeed, a delegation)", and
        /// for the absence of the SOA bit, which marks the child's own apex —
        /// whose NSEC never lists DS, because DS does not live there. Without
        /// these, the genuine NSEC of any ordinary name, www.example.com. say,
        /// proves that it has no DS, and an attacker who invents a zone cut
        /// there and signs with their own key gets Insecure instead of Bogus.
        /// </para>
        /// <para>
        /// An opt-out span is believed only below a closest encloser that is
        /// not itself a delegation (RFC 6840 §4.1). A zone says nothing about
        /// the names under a zone cut inside it; otherwise com.'s opt-out spans,
        /// which cover nearly every hash there is, would prove every zone below
        /// every signed .com delegation unsigned.
        /// </para>
        /// </remarks>
        public static DenialOfExistence VerifyNoDelegationSigner(DomainName                       Child,
                                                                 IEnumerable<IDNSResourceRecord>  Records)
        {

            var records = Records.ToArray();
            var verdict = Verify(Child, DNSResourceRecordTypes.DS, records);

            switch (verdict)
            {

                case DenialOfExistence.NoDataForType:

                    // The record at the child's own name, not one at a wildcard
                    // that a NODATA can also be read from.
                    var match = BitMapAt(Child, records);

                    return match is not null && IsDelegation(match)
                               ? DenialOfExistence.NoDataForType
                               : DenialOfExistence.NotProven;

                case DenialOfExistence.OptedOut:

                    var closestEncloser = ClosestEncloserBitMap(Child, records);

                    return closestEncloser is not null &&
                           !IsDelegation(closestEncloser) &&
                           !ADNSResourceRecord.TypeBitMapContains(closestEncloser, DNSResourceRecordTypes.DNAME)
                               ? DenialOfExistence.OptedOut
                               : DenialOfExistence.NotProven;

                case DenialOfExistence.TooManyIterations:
                    return verdict;

                // A parent that says the child does not exist at all is not
                // saying that it is unsigned; the keys came from somewhere else.
                default:
                    return DenialOfExistence.NotProven;

            }

        }

        #endregion

        #region (private static) BitMapAt(Name, Records) / ClosestEncloserBitMap(Name, Records) / IsDelegation(BitMap)

        /// <summary>
        /// The type bitmap of the NSEC owned by, or the NSEC3 matching, exactly
        /// this name — or null if the records hold none.
        /// </summary>
        private static Byte[]? BitMapAt(DomainName            Name,
                                        IDNSResourceRecord[]  Records)
        {

            var nsec3s = UsableNSEC3s(Records);

            if (nsec3s.Length > 0)
                return FindMatch(Name, nsec3s, nsec3s[0])?.TypeBitMaps;

            return Records.OfType<NSEC>().
                           FirstOrDefault(nsec => CompareCanonical(nsec.DomainName.ToString(), Name.FullName) == 0)?.
                           TypeBitMaps;

        }

        /// <summary>
        /// The type bitmap of the NSEC3 matching the closest encloser of the
        /// name (RFC 5155 §8.3), or null if the records prove none.
        /// </summary>
        private static Byte[]? ClosestEncloserBitMap(DomainName            Name,
                                                     IDNSResourceRecord[]  Records)
        {

            var nsec3s = UsableNSEC3s(Records);

            if (nsec3s.Length == 0)
                return null;

            var labels = DNSServiceName.PresentationLabelsOf(Name.FullName);

            for (var skip = 1; skip <= labels.Length; skip++)
            {

                var match = FindMatch(DomainName.ParseLenient(String.Join('.', labels.Skip(skip)) + "."), nsec3s, nsec3s[0]);

                if (match is not null)
                    return match.TypeBitMaps;

            }

            return null;

        }

        /// <summary>
        /// The NSEC3 records that are not to be ignored: "A validator MUST ignore NSEC3 RRs
        /// with unknown hash types", and "with a Flag fields value other than zero or one"
        /// (RFC 5155 §8.1, §8.2).
        /// </summary>
        private static NSEC3[] UnderstoodNSEC3s(IEnumerable<IDNSResourceRecord> Records)

            => Records.OfType<NSEC3>().
                       Where (nsec3 => IsSupportedHashAlgorithm(nsec3.HashAlgorithm) && nsec3.Flags <= 1).
                       ToArray();


        /// <summary>
        /// The NSEC3 records sharing the first one's parameters (RFC 5155 §8.2),
        /// or none if its hash is repeated too often.
        /// </summary>
        private static NSEC3[] UsableNSEC3s(IDNSResourceRecord[] Records)
        {

            var nsec3s = UnderstoodNSEC3s(Records);

            if (nsec3s.Length == 0 || nsec3s[0].Iterations > MaxIterations)
                return [];

            var reference = nsec3s[0];

            return nsec3s.Where(nsec3 => nsec3.HashAlgorithm == reference.HashAlgorithm &&
                                         nsec3.Iterations    == reference.Iterations    &&
                                         nsec3.Salt.SequenceEqual(reference.Salt)).
                          ToArray();

        }

        /// <summary>
        /// Whether a type bitmap marks a zone cut seen from the parent's side:
        /// NS without SOA.
        /// </summary>
        private static Boolean IsDelegation(Byte[] BitMap)

            =>  ADNSResourceRecord.TypeBitMapContains(BitMap, DNSResourceRecordTypes.NS) &&
               !ADNSResourceRecord.TypeBitMapContains(BitMap, DNSResourceRecordTypes.SOA);

        #endregion


        #region (private static) VerifyNSEC3(QName, QType, Records)

        private static DenialOfExistence VerifyNSEC3(DomainName              QName,
                                                     DNSResourceRecordTypes  QType,
                                                     NSEC3[]                 Records)
        {

            // §8.2: every NSEC3 considered must share one parameter set. Records
            // with different iterations or salt belong to a different chain — mid
            // re-signing, both may be present — and mixing them proves nothing.
            var reference  = Records[0];

            // Before the first hash, as each takes that many rounds.
            if (reference.Iterations > MaxIterations)
                return DenialOfExistence.TooManyIterations;

            var usable     = Records.Where(nsec3 => nsec3.HashAlgorithm == reference.HashAlgorithm &&
                                                    nsec3.Iterations    == reference.Iterations    &&
                                                    nsec3.Salt.SequenceEqual(reference.Salt)).
                                     ToArray();

            // §8.5 — NODATA: an NSEC3 that *matches* QNAME, with the queried type
            // absent from its bitmap. This comes first because a matching record
            // settles the question without any closest-encloser reasoning.
            var match = FindMatch(QName, usable, reference);

            if (match is not null && !SpeaksFor(match.TypeBitMaps, QName, QType))
                return DenialOfExistence.NotProven;

            if (match is not null)
                return HasTypeOrAlias(match.TypeBitMaps, QType)
                           ? DenialOfExistence.NotProven      // the type is there; nothing is being denied
                           : DenialOfExistence.NoDataForType;

            // §8.3 — the closest encloser proof. Walk up from QNAME to find the
            // longest ancestor that has a matching NSEC3; the name one label
            // longer than that ("next closer") must be covered.
            var labels = DNSServiceName.PresentationLabelsOf(QName.FullName);

            for (var skip = 1; skip <= labels.Length; skip++)
            {

                var candidate = DomainName.ParseLenient(String.Join('.', labels.Skip(skip)) + ".");

                if (FindMatch(candidate, usable, reference) is not { } encloser)
                    continue;

                // What lies below a zone cut or a DNAME is not this zone's to deny.
                if (!SpeaksForNamesBelow(encloser.TypeBitMaps))
                    return DenialOfExistence.NotProven;

                // Found the closest encloser.
                var nextCloser  = DomainName.ParseLenient(String.Join('.', labels.Skip(skip - 1)) + ".");
                var covering    = FindCover(nextCloser, usable, reference);

                if (covering is null)
                    return DenialOfExistence.NotProven;

                // §6: an opt-out span makes no promise about the names inside it.
                if ((covering.Flags & 0x01) != 0)
                    return DenialOfExistence.OptedOut;

                // §8.7 — a wildcard at the closest encloser may answer the query,
                // in which case this is NODATA rather than NXDOMAIN.
                var wildcard      = DomainName.ParseLenient("*." + candidate.FullName.TrimStart('.'));
                var wildcardMatch = FindMatch(wildcard, usable, reference);

                if (wildcardMatch is not null)
                    return HasTypeOrAlias(wildcardMatch.TypeBitMaps, QType)
                               ? DenialOfExistence.NotProven
                               : DenialOfExistence.NoDataForType;

                // §8.4 — NXDOMAIN needs the wildcard proven absent too, otherwise
                // the name could still have been synthesised.
                return FindCover(wildcard, usable, reference) is not null
                           ? DenialOfExistence.NameDoesNotExist
                           : DenialOfExistence.NotProven;

            }

            return DenialOfExistence.NotProven;

        }

        #endregion

        #region (private static) VerifyNSEC (QName, QType, Records)

        private static DenialOfExistence VerifyNSEC(DomainName              QName,
                                                    DNSResourceRecordTypes  QType,
                                                    NSEC[]                  Records)
        {

            // RFC 4035 §5.4 — NODATA: an NSEC whose owner *is* QNAME, with the
            // queried type absent from its bitmap.
            foreach (var nsec in Records)
            {
                if (CompareCanonical(nsec.DomainName.FullName, QName.FullName) == 0 &&
                    SpeaksFor(nsec.TypeBitMaps, QName, QType))
                {
                    return HasTypeOrAlias(nsec.TypeBitMaps, QType)
                               ? DenialOfExistence.NotProven
                               : DenialOfExistence.NoDataForType;
                }
            }

            // No NSEC at the name: one that covers it, and that may be used for a
            // name below its own.
            var covering = CoveringNSEC(QName.FullName, Records);

            if (covering is null)
                return DenialOfExistence.NotProven;

            // An empty non-terminal owns no NSEC: it exists only because a name
            // below it does. The NSEC whose span holds it names that descendant
            // as its next name, and that is the proof the name exists and holds
            // nothing — the way Unbound reads it. Read as a covering NSEC
            // instead, it made the name one that does not exist, and every DS
            // query for a label between a zone and a delegation below it
            // unprovable.
            if (IsStrictlyBelow(covering.NextDomainName.FullName, QName.FullName))
                return DenialOfExistence.NoDataForType;

            // §5.4 — NXDOMAIN needs more: "it is possible that a wildcard could be
            // used to match the requested RR owner name and type, so proving that the
            // requested RRset does not exist also requires proving that no possible
            // wildcard RRset exists". The one wildcard possible is that of the closest
            // encloser (RFC 4592 §3.3.1), and the covering NSEC names it: of the two
            // names at its ends, which exist, the one that shares more labels with
            // QNAME. Another ancestor's wildcard being absent says nothing.
            var wildcard          = WildcardAt(ClosestEncloserOf(QName.FullName, covering));
            var atWildcard        = Records.FirstOrDefault(nsec => CompareCanonical(nsec.DomainName.FullName, wildcard) == 0);

            // The wildcard is there. Then it is what answers, and its bitmap says
            // whether it holds the type.
            if (atWildcard is not null)
                return HasTypeOrAlias(atWildcard.TypeBitMaps, QType)
                           ? DenialOfExistence.NotProven
                           : DenialOfExistence.NoDataForType;

            var coveringWildcard  = CoveringNSEC(wildcard, Records);

            if (coveringWildcard is null)
                return DenialOfExistence.NotProven;

            // An empty non-terminal wildcard (RFC 4592 §4.9): no data.
            return IsStrictlyBelow(coveringWildcard.NextDomainName.FullName, wildcard)
                       ? DenialOfExistence.NoDataForType
                       : DenialOfExistence.NameDoesNotExist;

        }

        #endregion

        #region (private static) SpeaksFor(...) / SpeaksForNamesBelow(...) / HasTypeOrAlias(...)

        /// <summary>
        /// Whether the NSEC or NSEC3 at a name may be read for a type there.
        /// </summary>
        /// <remarks>
        /// RFC 6840 §4.1: the one of a zone cut, seen from the parent, "MUST NOT be used to
        /// assume nonexistence of any RRs below that zone cut, which include all RRs at that
        /// (original) owner name other than DS RRs". And the other way round: the one at the
        /// apex of a zone never lists DS, which is the parent's to hold (RFC 4035 §3.1.4.1),
        /// so it denies none. The root has no parent.
        /// </remarks>
        private static Boolean SpeaksFor(Byte[]                  TypeBitMaps,
                                         DomainName              Name,
                                         DNSResourceRecordTypes  QType)

            => QType == DNSResourceRecordTypes.DS
                   ? !ADNSResourceRecord.TypeBitMapContains(TypeBitMaps, DNSResourceRecordTypes.SOA) || Name.FullName == "."
                   : !IsDelegation(TypeBitMaps);


        /// <summary>
        /// Whether the NSEC or NSEC3 at a name may be used for the names below that name:
        /// not that of a zone cut, and "An NSEC or NSEC3 RR with the DNAME bit set MUST NOT
        /// be used to assume the nonexistence of any subdomain" of it (RFC 6840 §4.1).
        /// </summary>
        private static Boolean SpeaksForNamesBelow(Byte[] TypeBitMaps)

            => !IsDelegation(TypeBitMaps) &&
               !ADNSResourceRecord.TypeBitMapContains(TypeBitMaps, DNSResourceRecordTypes.DNAME);


        private static Boolean HasTypeOrAlias(Byte[]                  TypeBitMaps,
                                              DNSResourceRecordTypes  QType)

            => ADNSResourceRecord.TypeBitMapContains(TypeBitMaps, QType) ||
               ADNSResourceRecord.TypeBitMapContains(TypeBitMaps, DNSResourceRecordTypes.CNAME);

        #endregion

        #region (private static) CoveringNSEC(...) / ClosestEncloserOf(...) / WildcardAt(...) / IsStrictlyBelow(...)

        /// <summary>
        /// The NSEC that covers a name, and that may be used for it.
        /// </summary>
        private static NSEC? CoveringNSEC(String             Name,
                                          IEnumerable<NSEC>  Records)

            => Records.FirstOrDefault(nsec => Covers(nsec, Name) &&
                                              (SpeaksForNamesBelow(nsec.TypeBitMaps) ||
                                               !IsStrictlyBelow(Name, nsec.DomainName.FullName)));


        /// <summary>
        /// The closest encloser of a name that an NSEC covers: the longest ancestor it
        /// shares with the names at the two ends of the NSEC, both of which exist.
        /// </summary>
        private static String[] ClosestEncloserOf(String  Name,
                                                  NSEC    Covering)
        {

            var name   = DNSServiceName.PresentationLabelsOf(Name);
            var shared = Math.Max(SharedLabels(name, Covering.DomainName.    FullName),
                                  SharedLabels(name, Covering.NextDomainName.FullName));

            return name[(name.Length - Math.Min(shared, name.Length - 1))..];

        }


        /// <summary>
        /// How many labels two names have in common, counted from the root.
        /// </summary>
        private static Int32 SharedLabels(String[]  Name,
                                          String    Other)
        {

            var other = DNSServiceName.PresentationLabelsOf(Other);
            var count = 0;

            while (count < Name.Length  &&
                   count < other.Length &&
                   CompareCanonical(Name[^(count + 1)], other[^(count + 1)]) == 0)
            {
                count++;
            }

            return count;

        }


        private static String WildcardAt(String[] ClosestEncloser)

            => $"*.{String.Concat(ClosestEncloser.Select(label => label + "."))}";


        /// <summary>
        /// Whether a name is a proper subdomain of another.
        /// </summary>
        private static Boolean IsStrictlyBelow(String  Name,
                                               String  Ancestor)
        {

            var name      = DNSServiceName.PresentationLabelsOf(Name);
            var ancestor  = DNSServiceName.PresentationLabelsOf(Ancestor).Length;

            return name.Length > ancestor &&
                   SharedLabels(name, Ancestor) == ancestor;

        }

        #endregion

        #region (static) VerifyWildcardExpansion(Owner, Labels, Records)

        /// <summary>
        /// Check whether the given records prove that an RRset at <paramref name="Owner"/>
        /// was rightly made from a wildcard: that there is neither the name itself nor a
        /// wildcard closer to it.
        /// </summary>
        /// <remarks>
        /// RFC 4035 §5.3.4: "If the number of labels in an RRset's owner name is greater than
        /// the Labels field of the covering RRSIG RR, then the RRset and its covering RRSIG RR
        /// were created as a result of wildcard expansion. Once the validator has verified the
        /// signature [...] it must take additional steps to verify the non-existence of an
        /// exact match or closer wildcard match for the query." The signature is the same for
        /// every name the wildcard could stand for, so without this whoever has seen one
        /// answer of it can put its data at any name below, one that exists included.
        /// </remarks>
        /// <param name="Owner">The owner name of the RRset as it arrived.</param>
        /// <param name="Labels">The Labels field of the RRSIG that covers it.</param>
        /// <param name="Records">NSEC and NSEC3 records with verified signatures of the zone that signed the RRset.</param>
        public static Boolean VerifyWildcardExpansion(DomainName                       Owner,
                                                      Byte                             Labels,
                                                      IEnumerable<IDNSResourceRecord>  Records)
        {

            var records = Records.ToArray();
            var labels  = DNSServiceName.PresentationLabelsOf(Owner.FullName);

            if (Labels >= labels.Length)
                return false;

            // RFC 5155 §8.8: "Validators MUST verify that there is an NSEC3 RR that
            // covers the "next closer" name to QNAME present in the response."
            var nsec3s  = UsableNSEC3s(records);

            if (nsec3s.Length > 0)
                return FindCover(DomainName.ParseLenient(String.Join('.', labels[(labels.Length - Labels - 1)..]) + "."),
                                 nsec3s,
                                 nsec3s[0]) is not null;

            // An NSEC that covers the name proves it absent, and its closest encloser is
            // where the wildcard has to have been.
            return CoveringNSEC(Owner.FullName, records.OfType<NSEC>()) is NSEC covering &&
                   !IsStrictlyBelow(covering.NextDomainName.FullName, Owner.FullName)   &&
                   ClosestEncloserOf(Owner.FullName, covering).Length <= Labels;

        }

        #endregion


        #region (private static) FindMatch(Name, Records, Parameters)

        /// <summary>
        /// The NSEC3 whose owner name is the hash of <paramref name="Name"/>
        /// (RFC 5155 §8.3, "matches").
        /// </summary>
        private static NSEC3? FindMatch(DomainName  Name,
                                        NSEC3[]     Records,
                                        NSEC3       Parameters)
        {

            var hash = NSEC3.ComputeHash(Name,
                                         Parameters.Iterations,
                                         Parameters.Salt,
                                         Parameters.HashAlgorithm);

            return Records.FirstOrDefault(nsec3 => OwnerHashOf(nsec3) is Byte[] owner &&
                                                   owner.SequenceEqual(hash));

        }

        #endregion

        #region (private static) FindCover(Name, Records, Parameters)

        /// <summary>
        /// The NSEC3 whose span strictly contains the hash of
        /// <paramref name="Name"/> (RFC 5155 §8.3, "covers").
        /// </summary>
        private static NSEC3? FindCover(DomainName  Name,
                                        NSEC3[]     Records,
                                        NSEC3       Parameters)
        {

            var hash = NSEC3.ComputeHash(Name,
                                         Parameters.Iterations,
                                         Parameters.Salt,
                                         Parameters.HashAlgorithm);

            foreach (var nsec3 in Records)
            {

                var owner = OwnerHashOf(nsec3);

                if (owner is null)
                    continue;

                var next     = nsec3.NextHashedOwnerName;
                var afterLow = CompareHashes(hash, owner) >  0;
                var beforeHi = CompareHashes(hash, next)  <  0;

                // The chain is a ring: its last record wraps past the highest
                // hash back to the lowest, and for that one record the span is
                // everything above the owner *or* below the next.
                var wraps    = CompareHashes(owner, next) >= 0;

                if (wraps ? (afterLow || beforeHi)
                          : (afterLow && beforeHi))
                    return nsec3;

            }

            return null;

        }

        #endregion

        #region (private static) OwnerHashOf(Record)

        /// <summary>
        /// The hash an NSEC3 record's owner name carries in its leftmost label.
        /// </summary>
        private static Byte[]? OwnerHashOf(NSEC3 Record)
        {

            var label = DNSServiceName.PresentationLabelsOf(Record.DomainName.FullName).FirstOrDefault();

            if (label is null || label.Length == 0)
                return null;

            try
            {
                return NSEC3.Base32HexDecode(label);
            }
            catch (FormatException)
            {
                // Not a hashed owner name at all; it cannot be part of the chain.
                return null;
            }

        }

        #endregion

        #region (private static) CompareHashes(Left, Right)

        private static Int32 CompareHashes(Byte[] Left, Byte[] Right)
        {

            var shared = Math.Min(Left.Length, Right.Length);

            for (var i = 0; i < shared; i++)
                if (Left[i] != Right[i])
                    return Left[i] < Right[i] ? -1 : 1;

            return Left.Length.CompareTo(Right.Length);

        }

        #endregion

        #region (private static) Covers(Record, Name)

        /// <summary>
        /// Whether an NSEC record's span strictly contains the given name.
        /// </summary>
        private static Boolean Covers(NSEC Record, String Name)
        {

            var owner  = Record.DomainName.ToString();
            var next   = Record.NextDomainName.FullName;

            var above  = CompareCanonical(Name, owner) > 0;
            var below  = CompareCanonical(Name, next)  < 0;

            // The last NSEC of a zone points back at the apex, so its span wraps.
            return CompareCanonical(owner, next) >= 0
                       ? above || below
                       : above && below;

        }

        #endregion

        #region (private static) CompareCanonical(Left, Right)

        /// <summary>
        /// Canonical DNS name ordering, RFC 4034 §6.1: compare label by label
        /// from the rightmost, each label as a case-insensitive octet string.
        /// </summary>
        /// <remarks>
        /// This is not string ordering. "z.example." sorts before "a.b.example."
        /// because the comparison starts at the far end, and getting it wrong
        /// makes NSEC spans include names they do not cover — which would let a
        /// forged denial through.
        /// </remarks>
        public static Int32 CompareCanonical(String Left, String Right)
        {

            var leftLabels   = DNSServiceName.PresentationLabelsOf(Left);
            var rightLabels  = DNSServiceName.PresentationLabelsOf(Right);

            var index = 0;

            while (true)
            {

                var leftIndex   = leftLabels. Length - 1 - index;
                var rightIndex  = rightLabels.Length - 1 - index;

                if (leftIndex < 0 && rightIndex < 0)  return 0;
                if (leftIndex < 0)                    return -1;   // a prefix sorts first
                if (rightIndex < 0)                   return  1;

                // "unsigned left-justified octet strings": the octets on the wire, so
                // without the escapes of the presentation form, and with no letters but
                // those of US-ASCII lowercased.
                var left       = leftLabels [leftIndex];
                var right      = rightLabels[rightIndex];

                var comparison = left. All(IsPlain) &&
                                 right.All(IsPlain)
                                     ? String.CompareOrdinal  (DNSServiceName. ASCIICaseFold         (left),
                                                               DNSServiceName. ASCIICaseFold         (right))
                                     : DNSSECCanonical.Compare(DNSTools.       SerializeCanonicalName(left) [1..],
                                                               DNSTools.       SerializeCanonicalName(right)[1..]);

                if (comparison != 0)
                    return comparison < 0 ? -1 : 1;

                index++;

            }

            static Boolean IsPlain(Char Character)
                => Character is < (Char) 0x80 and not '\\';

        }

        #endregion

        #region (private static) IsSupportedHashAlgorithm(HashAlgorithm)

        /// <summary>
        /// Whether the NSEC3 hash algorithm is one this implementation computes.
        /// An unknown algorithm means the chain cannot be walked, and RFC 5155
        /// §8.1 says such records are simply not usable as proof.
        /// </summary>
        private static Boolean IsSupportedHashAlgorithm(Byte HashAlgorithm)

            => HashAlgorithm == NSEC3.HashAlgorithmSHA1;

        #endregion

    }

}
