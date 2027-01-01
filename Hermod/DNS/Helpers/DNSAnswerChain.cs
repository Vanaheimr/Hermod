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
    /// The records of an answer section that answer the question: those at the name that
    /// was asked for, and where an alias leads on, those at its target.
    /// </summary>
    /// <remarks>
    /// RFC 1034 §4.3.2 puts nothing else there: step 3a copies the records at QNAME that
    /// match QTYPE into the answer section, or the CNAME and then those at the canonical
    /// name, and RFC 6672 §3.1 the DNAME that redirects a name below it. Whoever takes the
    /// records of a response by their type alone takes those of any other name along, which
    /// somebody put there who was not asked about it.
    /// </remarks>
    internal sealed class DNSAnswerChain
    {

        #region Data

        private readonly HashSet<IDNSResourceRecord> records;

        /// <summary>
        /// How many aliases are followed. Nobody has as many, and a response of 64 KB has
        /// room for thousands.
        /// </summary>
        private const Int32 MaxAliases = 128;

        #endregion

        #region Properties

        /// <summary>
        /// The name at the end of the chain: the one that was asked for, without an alias.
        /// </summary>
        public DNSServiceName  End        { get; }

        /// <summary>
        /// Whether there is a record of a type that was asked for at the end of the chain.
        /// </summary>
        public Boolean         HasData    { get; }

        /// <summary>
        /// Whether the chain ends at a DNAME that would make the name longer than a name can
        /// be. The DNAME is the answer then, "as proof for the YXDOMAIN (value 6) RCODE" (RFC
        /// 6672 §2.2).
        /// </summary>
        public Boolean         IsTooLong  { get; }

        #endregion

        #region Constructor(s)

        private DNSAnswerChain(HashSet<IDNSResourceRecord>  Records,
                               DNSServiceName               End,
                               Boolean                      HasData,
                               Boolean                      IsTooLong   = false)
        {

            this.records    = Records;
            this.End        = End;
            this.HasData    = HasData;
            this.IsTooLong  = IsTooLong;

        }

        #endregion


        #region Contains(Record)

        /// <summary>
        /// Whether a record of the answer section belongs to the answer.
        /// </summary>
        public Boolean Contains(IDNSResourceRecord Record)
            => records.Contains(Record);

        #endregion

        #region (static) Of(QName, QTypes, Answers)

        /// <summary>
        /// Follow an answer from the name that was asked for.
        /// </summary>
        /// <param name="QName">The name that was asked for.</param>
        /// <param name="QTypes">The types that were asked for.</param>
        /// <param name="Answers">The answer section of the response.</param>
        public static DNSAnswerChain Of(DNSServiceName                       QName,
                                        IEnumerable<DNSResourceRecordTypes>  QTypes,
                                        IEnumerable<IDNSResourceRecord>      Answers)
        {

            var types     = QTypes. ToHashSet();
            var answers   = Answers.ToLookup(record => record.DomainName);
            var dnames    = Answers.OfType<DNAME>().ToArray();
            var records   = new HashSet<IDNSResourceRecord>(ReferenceEqualityComparer.Instance);
            var visited   = new HashSet<DNSServiceName>();
            var name      = QName;

            while (visited.Count < MaxAliases && visited.Add(name))
            {

                var atName = answers[name].ToArray();

                records.UnionWith(atName);

                var target = atName.OfType<CNAME>().FirstOrDefault() is CNAME cname &&
                             DNSServiceName.TryParse(cname.CName.FullName, out var canonicalName, out _)
                                 ? canonicalName
                                 : null;

                // The CNAME of a redirection is synthesized, and a server may leave it out;
                // the DNAME is what it follows from (RFC 6672 §3.1).
                foreach (var dname in dnames)
                {

                    var substitution  = DNAME.TrySubstitute(name, dname.DomainName, dname.Target, out var rewritten);
                    var isTooLong     = substitution == DNAMESubstitution.ExceedsNameLimit && target is null;

                    if (isTooLong ||
                        (substitution == DNAMESubstitution.Redirected &&
                         rewritten is not null &&
                         (target is null || rewritten == target)))
                    {

                        records.UnionWith(
                            answers[dname.DomainName].
                                Where(record => record.Type == DNSResourceRecordTypes.DNAME ||
                                                record is RRSIG { TypeCovered: DNSResourceRecordTypes.DNAME })
                        );

                        if (isTooLong)
                            return new DNSAnswerChain(records, name, false, true);

                        target = rewritten;
                        break;

                    }

                }

                if (types.Contains(DNSResourceRecordTypes.Any)
                        ? atName.Length > 0
                        : atName.Any(record => types.Contains(record.Type)))
                {
                    return new DNSAnswerChain(records, name, true);
                }

                if (target is null)
                    return new DNSAnswerChain(records, name, false);

                name = target;

            }

            // An alias loop, or as good as one.
            return new DNSAnswerChain(records, name, false);

        }

        #endregion

    }

}
