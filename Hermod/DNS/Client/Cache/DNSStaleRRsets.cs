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

using System.Diagnostics.CodeAnalysis;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// The RRsets a DNS client keeps beyond their time to live, for when no name server answers:
    /// serving stale data, RFC 8767.
    /// </summary>
    /// <remarks>
    /// RRsets, and not the answers they came in. An answer through an alias holds the data of
    /// several names, and whatever is said of one of them later has to reach it: kept as a whole
    /// under the name that was asked for, an address went on being served through an alias after
    /// its own name was gone, and by its own name after an answer through the alias had brought
    /// another one. So every name has what was last said of it, once, and an answer is put
    /// together from that when it is needed.
    /// </remarks>
    /// <param name="MaxRRsets">The most RRsets kept.</param>
    internal sealed class DNSStaleRRsets(Int32 MaxRRsets = DNSStaleRRsets.DefaultMaxRRsets)
    {

        #region Data

        /// <summary>
        /// The most RRsets kept, by default.
        /// </summary>
        public const Int32 DefaultMaxRRsets = 10000;

        /// <summary>
        /// An RRset with its signatures, the response it came in, and when its time to live ran out.
        /// </summary>
        private sealed record Kept(DNSInfo                            Response,
                                   IReadOnlyList<IDNSResourceRecord>  Records,
                                   DateTimeOffset                     Expired);

        private readonly Dictionary<DNSServiceName, Dictionary<DNSResourceRecordTypes, Kept>>  names  = [];
        private readonly Lock                                                                  sync   = new();
        private          Int32                                                                 count;

        #endregion

        #region Properties

        /// <summary>
        /// How many RRsets are kept.
        /// </summary>
        public Int32 Count
        {
            get
            {
                lock (sync)
                    return count;
            }
        }

        #endregion


        #region Refresh(Name, Type, Response, MaxStale)

        /// <summary>
        /// Take in what a name server answered: "Answers from authoritative servers that have a DNS
        /// response code of either 0 (NoError) or 3 (NXDomain) [...] MUST be considered to have
        /// refreshed the data at the resolver" (RFC 8767 §4) - the data of every name on the way
        /// from the one that was asked for to the one its aliases lead to.
        /// </summary>
        /// <param name="Name">The name that was asked for.</param>
        /// <param name="Type">The type that was asked for.</param>
        /// <param name="Response">A response of a name server. Any other than NoError and NXDomain says nothing.</param>
        /// <param name="MaxStale">How long an RRset may be served after its time to live. Where this is zero nothing is kept, but what is kept already is taken back all the same.</param>
        public void Refresh(DNSServiceName          Name,
                            DNSResourceRecordTypes  Type,
                            DNSInfo                 Response,
                            TimeSpan                MaxStale)
        {

            if (Response.ResponseCode is not (DNSResponseCodes.NoError or DNSResponseCodes.NameError))
                return;

            // A part of a set is not kept (RFC 1035 §7.4), and does not say what is gone.
            // That there is no such name it does say.
            if (Response.IsTruncated && Response.ResponseCode == DNSResponseCodes.NoError)
                return;

            var now      = Timestamp.Now;
            var owner    = Name;
            var visited  = new HashSet<DNSServiceName>();

            lock (sync)
            {

                while (visited.Add(owner))
                {

                    var atOwner = Response.Answers.Where(record => record.DomainName == owner).ToArray();

                    // Everything there is at the name - or what the server chose to tell (RFC 8482).
                    if (Type == DNSResourceRecordTypes.Any && atOwner.Length > 0)
                    {

                        foreach (var type in atOwner.Select(record => record.Type).Where(type => type != DNSResourceRecordTypes.RRSIG).Distinct())
                            Keep(owner, type, RRsetOf(atOwner, type), Response, now, MaxStale);

                        Keep(owner, Type, atOwner, Response, now, MaxStale);
                        return;

                    }

                    if (atOwner.Any(record => record.Type == Type))
                    {
                        Keep(owner, Type, RRsetOf(atOwner, Type), Response, now, MaxStale);
                        return;
                    }

                    if (!TryFollow(owner, Type, Response, atOwner, now, MaxStale, out var target))
                    {

                        // An NXDomain is for the name, whatever type was asked for (RFC 2308 §5), and
                        // where there are aliases for the last one of them (RFC 2308 §2.1).
                        if (Response.ResponseCode == DNSResponseCodes.NameError)
                            Remove(owner);

                        // A NODATA, told from a referral by its SOA, or by its AA bit (RFC 2308 §2.2).
                        // The latter is about the name that was asked for (RFC 1035 §4.1.1): behind an
                        // alias it does not say that the server knows what the alias leads to.
                        else if (Response.Authorities.OfType<SOA>().Any() ||
                                 (Response.AuthoritativeAnswer && owner == Name))
                        {
                            RemoveNoData(owner, Type);
                        }

                        return;

                    }

                    owner = target;

                }

            }

        }

        #endregion

        #region NoData(Name, Type)

        /// <summary>
        /// There is no record of the given type at the given name any more.
        /// </summary>
        /// <param name="Name">A name.</param>
        /// <param name="Type">A type.</param>
        public void NoData(DNSServiceName          Name,
                           DNSResourceRecordTypes  Type)
        {
            lock (sync)
                RemoveNoData(Name, Type);
        }

        #endregion

        #region Clear()

        /// <summary>
        /// Forget everything.
        /// </summary>
        public void Clear()
        {
            lock (sync)
            {
                names.Clear();
                count = 0;
            }
        }

        #endregion

        #region TryGet(Name, Type, MaxStale, AliasesAlone, out Answer)

        /// <summary>
        /// Put the answer to the given question together from what is kept.
        /// </summary>
        /// <param name="Name">The name that is asked for.</param>
        /// <param name="Type">The type that is asked for.</param>
        /// <param name="MaxStale">How long an RRset may be served after its time to live.</param>
        /// <param name="AliasesAlone">Whether aliases are an answer where nothing is kept of the name they lead to: to a client that does not follow them.</param>
        /// <param name="Answer">The answer, with the times to live its records came with.</param>
        public Boolean TryGet(DNSServiceName                    Name,
                              DNSResourceRecordTypes            Type,
                              TimeSpan                          MaxStale,
                              Boolean                           AliasesAlone,
                              [NotNullWhen(true)] out DNSInfo?  Answer)
        {

            Answer = null;

            var now      = Timestamp.Now;
            var owner    = Name;
            var visited  = new HashSet<DNSServiceName>();
            var chain    = new List<Kept>();

            lock (sync)
            {

                while (visited.Add(owner))
                {

                    if (TryKept(owner, Type, now, MaxStale, out var kept))
                    {
                        chain.Add(kept);
                        Answer = AnswerOf(chain);
                        return true;
                    }

                    if (!TryKeptAlias(owner, Type, now, MaxStale, out kept, out var target))
                        break;

                    chain.Add(kept);
                    owner = target;

                }

            }

            if (!AliasesAlone || chain.Count == 0)
                return false;

            Answer = AnswerOf(chain);
            return true;

        }

        #endregion


        #region (private) TryFollow(Owner, Type, Response, AtOwner, Now, MaxStale, out Target)

        /// <summary>
        /// Keep the alias the given response has at the given name, and say where it leads.
        /// </summary>
        private Boolean TryFollow(DNSServiceName                           Owner,
                                  DNSResourceRecordTypes                   Type,
                                  DNSInfo                                  Response,
                                  IDNSResourceRecord[]                     AtOwner,
                                  DateTimeOffset                           Now,
                                  TimeSpan                                 MaxStale,
                                  [NotNullWhen(true)] out DNSServiceName?  Target)
        {

            Target = null;

            // A CNAME stands in for every other type at its name, unless it is what was
            // asked for (RFC 1034 §3.6.2).
            if (Type == DNSResourceRecordTypes.CNAME)
                return false;

            if (AtOwner.OfType<CNAME>().FirstOrDefault() is CNAME cname)
            {

                if (!DNSServiceName.TryParse(cname.CName.FullName, out Target, out _))
                    return false;

                // Where it was made from a DNAME (RFC 6672 §5.3.1) it is unsigned, and the DNAME
                // is what a validator verifies it by.
                var madeFrom = Response.Answers.
                                   OfType<DNAME>().
                                   Where     (dname => DNAME.TrySubstitute(Owner, dname.DomainName, dname.Target, out _) == DNAMESubstitution.Redirected).
                                   Take      (1).
                                   SelectMany(dname => RRsetOf(Response.Answers.Where(record => record.DomainName == dname.DomainName), DNSResourceRecordTypes.DNAME));

                Keep(Owner,
                     DNSResourceRecordTypes.CNAME,
                     [ .. RRsetOf(AtOwner, DNSResourceRecordTypes.CNAME), .. madeFrom ],
                     Response,
                     Now,
                     MaxStale);

                return true;

            }

            foreach (var dname in Response.Answers.OfType<DNAME>())
            {
                if (DNAME.TrySubstitute(Owner, dname.DomainName, dname.Target, out Target) == DNAMESubstitution.Redirected)
                {

                    Keep(dname.DomainName,
                         DNSResourceRecordTypes.DNAME,
                         RRsetOf(Response.Answers.Where(record => record.DomainName == dname.DomainName), DNSResourceRecordTypes.DNAME),
                         Response,
                         Now,
                         MaxStale);

                    return Target is not null;

                }
            }

            Target = null;
            return false;

        }

        #endregion

        #region (private) Keep(Owner, Type, Records, Response, Now, MaxStale)

        /// <summary>
        /// Put an RRset in the place of what it refreshes: the one of its type, an alias at its
        /// name - or everything there, where it is an alias itself (RFC 1034 §3.6.2) - and the
        /// answer to a query for everything.
        /// </summary>
        private void Keep(DNSServiceName                     Owner,
                          DNSResourceRecordTypes             Type,
                          IReadOnlyList<IDNSResourceRecord>  Records,
                          DNSInfo                            Response,
                          DateTimeOffset                     Now,
                          TimeSpan                           MaxStale)
        {

            // What came with ANY goes beside the RRsets it consists of.
            if (Type == DNSResourceRecordTypes.CNAME)
                Remove(Owner);

            else if (Type != DNSResourceRecordTypes.Any)
                RemoveNoData(Owner, Type);

            var timeToLive = Records.Min(record => record.TimeToLive);

            // "Zero values are interpreted to mean that the RR can only be used for the
            // transaction in progress, and should not be cached" (RFC 8767 §4).
            if (MaxStale <= TimeSpan.Zero || timeToLive <= TimeSpan.Zero || Response.IsTruncated)
                return;

            if (count >= MaxRRsets)
            {

                RemoveOverdue(Now, MaxStale);

                if (count >= MaxRRsets)
                    return;

            }

            if (!names.TryGetValue(Owner, out var types))
                names.Add(Owner, types = []);

            if (!types.ContainsKey(Type))
                count++;

            types[Type] = new Kept(Response, Records, Now + timeToLive);

        }

        #endregion

        #region (private) Remove(Owner) / Remove(Owner, Type) / RemoveNoData(Owner, Type) / RemoveOverdue(Now, MaxStale)

        private void Remove(DNSServiceName Owner)
        {
            if (names.Remove(Owner, out var types))
                count -= types.Count;
        }

        private void Remove(DNSServiceName          Owner,
                            DNSResourceRecordTypes  Type)
        {

            if (names.TryGetValue(Owner, out var types) &&
                types.Remove(Type))
            {

                count--;

                if (types.Count == 0)
                    names.Remove(Owner);

            }

        }

        /// <summary>
        /// There is none of the given type at the given name, so there is no alias either, and
        /// what was answered to a query for everything is no longer true. None of any type is
        /// nothing at all.
        /// </summary>
        private void RemoveNoData(DNSServiceName          Owner,
                                  DNSResourceRecordTypes  Type)
        {

            if (Type == DNSResourceRecordTypes.Any)
            {
                Remove(Owner);
                return;
            }

            Remove(Owner, Type);
            Remove(Owner, DNSResourceRecordTypes.CNAME);
            Remove(Owner, DNSResourceRecordTypes.Any);

        }

        private void RemoveOverdue(DateTimeOffset  Now,
                                   TimeSpan        MaxStale)
        {

            foreach (var (name, types) in names.ToArray())
            {

                foreach (var (type, kept) in types.ToArray())
                    if (kept.Expired + MaxStale < Now && types.Remove(type))
                        count--;

                if (types.Count == 0)
                    names.Remove(name);

            }

        }

        #endregion

        #region (private) TryKept(Owner, Type, Now, MaxStale, out Kept) / TryKeptAlias(...)

        private Boolean TryKept(DNSServiceName                 Owner,
                                DNSResourceRecordTypes         Type,
                                DateTimeOffset                 Now,
                                TimeSpan                       MaxStale,
                                [NotNullWhen(true)] out Kept?  Kept)
        {

            Kept = null;

            return names.TryGetValue(Owner, out var types) &&
                   types.TryGetValue(Type, out Kept)                &&
                   Kept.Expired + MaxStale >= Now;

        }

        private Boolean TryKeptAlias(DNSServiceName                           Owner,
                                     DNSResourceRecordTypes                   Type,
                                     DateTimeOffset                           Now,
                                     TimeSpan                                 MaxStale,
                                     [NotNullWhen(true)] out Kept?            Kept,
                                     [NotNullWhen(true)] out DNSServiceName?  Target)
        {

            Kept    = null;
            Target  = null;

            if (Type is DNSResourceRecordTypes.CNAME or DNSResourceRecordTypes.Any)
                return false;

            if (TryKept(Owner, DNSResourceRecordTypes.CNAME, Now, MaxStale, out Kept))
                return DNSServiceName.TryParse(Kept.Records.OfType<CNAME>().First().CName.FullName, out Target, out _);

            // A DNAME is at a name above.
            for (var dot = Owner.FullName.IndexOf('.'); dot >= 0 && dot < Owner.FullName.Length - 1; dot = Owner.FullName.IndexOf('.', dot + 1))
            {
                if (DNSServiceName.TryParse(Owner.FullName[(dot + 1)..], out var above, out _)          &&
                    TryKept(above, DNSResourceRecordTypes.DNAME, Now, MaxStale, out Kept)               &&
                    Kept.Records.OfType<DNAME>().First() is DNAME dname                                 &&
                    DNAME.TrySubstitute(Owner, dname.DomainName, dname.Target, out Target) == DNAMESubstitution.Redirected &&
                    Target is not null)
                {
                    return true;
                }
            }

            return false;

        }

        #endregion

        #region (private static) RRsetOf(Records, Type) / AnswerOf(Chain)

        /// <summary>
        /// The records of the given type, and the signatures over them.
        /// </summary>
        private static IDNSResourceRecord[] RRsetOf(IEnumerable<IDNSResourceRecord>  Records,
                                                    DNSResourceRecordTypes           Type)

            => [ .. Records.Where(record => record.Type == Type ||
                                            record is RRSIG signature && signature.TypeCovered == Type) ];

        /// <summary>
        /// One answer out of RRsets that may have come in several. It says of itself what all
        /// of them said.
        /// </summary>
        private static DNSInfo AnswerOf(IReadOnlyList<Kept> Chain)
        {

            var responses  = Chain.Select(kept => kept.Response).Distinct<DNSInfo>(ReferenceEqualityComparer.Instance).ToArray();
            var last       = responses[^1];

            return new DNSInfo(
                       last.Origin,
                       last.QueryId,
                       responses[0].AuthoritativeAnswer,
                       false,
                       last.RecursionRequested,
                       last.RecursionAvailable,
                       DNSResponseCodes.NoError,
                       Chain.    SelectMany(kept     => kept.Records).        Distinct<IDNSResourceRecord>(ReferenceEqualityComparer.Instance).ToArray(),
                       responses.SelectMany(response => response.Authorities).Distinct<IDNSResourceRecord>(ReferenceEqualityComparer.Instance).ToArray(),
                       last.AdditionalRecords,
                       last.IsValid,
                       false,
                       last.Timeout,
                       last.Runtime,
                       responses.All(response => response.AuthenticData == true),
                       last.CheckingDisabled
                   ) {

                       DNSSECStatus = responses.All(response => response.DNSSECStatus == last.DNSSECStatus)
                                          ? last.DNSSECStatus
                                          : null

                   };

        }

        #endregion

    }

}
