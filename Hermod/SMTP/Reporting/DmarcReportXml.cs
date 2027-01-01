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

using System.Text;
using System.Xml;
using System.Xml.Linq;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// Serializes a <see cref="DmarcDomainReport"/> to the DMARC aggregate feedback XML
    /// (RFC 9990, its schema in Appendix A).
    /// </summary>
    public static class DmarcReportXml
    {

        /// <summary>
        /// The XML namespace of the reports (RFC 9990 §3.1.1.1, §6.1). RFC 7489 had none.
        /// </summary>
        public const String Namespace = "urn:ietf:params:xml:ns:dmarc-2.0";

        public static String Build(DmarcDomainReport report,
                                   String            orgName,
                                   String            reportEmail,
                                   String            reportId)
        {

            var metadata = new XElement("report_metadata",
                new XElement("org_name",  Text(orgName)),
                new XElement("email",     Text(reportEmail)),
                new XElement("report_id", Text(reportId)),
                new XElement("date_range",
                    new XElement("begin", report.WindowBegin.ToUnixTimeSeconds()),
                    new XElement("end",   report.WindowEnd.  ToUnixTimeSeconds())));

            // RFC 9990 §3.1.1.5: "The elements from "p" and onwards contain the discovered or default
            // value for the DMARC policy applied. Unspecified tags have their default values." Without
            // an sp= the p= applies to subdomains too, and without an np= what sp= says; fo= is "0" and
            // t= is "n" by default. pct= is no part of it any more.
            var policyPublished = new XElement("policy_published",
                new XElement("domain",            Text(report.PolicyDomain)),
                new XElement("discovery_method",  "treewalk"),
                new XElement("p",                 report.RequestedPolicy),
                new XElement("sp",                report.SubdomainPolicy   ?? report.RequestedPolicy),
                new XElement("np",                report.NonExistentPolicy ?? report.SubdomainPolicy ?? report.RequestedPolicy),
                new XElement("fo",                Text(report.FailureOptions)),
                new XElement("adkim",             report.Adkim),
                new XElement("aspf",              report.Aspf),
                new XElement("testing",           report.TestMode ? "y" : "n"));

            var feedback = new XElement("feedback",
                new XElement("version", "1.0"),
                metadata,
                policyPublished);

            foreach (var row in report.Rows)
            {

                var authResults = new XElement("auth_results");

                // dkim is 0+ - "There may be no DKIM signatures, or multiple DKIM signatures": one
                // for every signature evaluated, its d=, its s= and its result, each REQUIRED (RFC 9990
                // §3.1.1.12) - a signature without an s= has an empty one. A row that knows only the
                // passing signature - of a state kept before - has that one.
                var dkimResults = row.DkimAuthResults ??
                                  (string.IsNullOrEmpty(row.DkimAuthDomain)
                                       ? Array.Empty<DmarcDkimAuthResult>()
                                       : new[] { new DmarcDkimAuthResult(row.DkimAuthDomain, null, row.DkimAuthResult) });

                foreach (var dkim in dkimResults)
                    authResults.Add(new XElement("dkim",
                        new XElement("domain", Text(dkim.Domain)),
                        new XElement("selector", Text(dkim.Selector ?? "")),
                        new XElement("result", dkim.Result)));

                // spf is OPTIONAL (§3.1.1.11), and there is none where there was no domain to check.
                // "The only valid value for the "scope" element is "mfrom"" (§3.1.1.13) - whatever a
                // state kept before says.
                if (!string.IsNullOrEmpty(row.SpfAuthDomain))
                    authResults.Add(new XElement("spf",
                        new XElement("domain", Text(row.SpfAuthDomain)),
                        new XElement("scope",  "mfrom"),
                        new XElement("result", row.SpfAuthResult)));

                feedback.Add(new XElement("record",
                    new XElement("row",
                        new XElement("source_ip", row.SourceIp),
                        new XElement("count",     row.Count),
                        new XElement("policy_evaluated",
                            new XElement("disposition", row.Disposition),
                            new XElement("dkim",        row.DkimAligned),
                            new XElement("spf",         row.SpfAligned),
                            // reason is 0+: why the disposition is not the policy requested (PolicyOverrideReason).
                            row.PolicyOverride is null ? null : new XElement("reason", new XElement("type", row.PolicyOverride)))),
                    // envelope_from "MAY exist but be empty if the message had a null reverse-path" (§3.1.1.10).
                    new XElement("identifiers",
                        new XElement("envelope_from", Text(row.EnvelopeFrom)),
                        new XElement("header_from",   Text(row.HeaderFrom))),
                    authResults));

            }

            // "DMARC aggregate feedback reports have the root element "feedback" with its XML namespace
            // set to the DMARC namespace" (§3.1.1.1) - and everything in it.
            XNamespace dmarc = Namespace;

            foreach (var element in feedback.DescendantsAndSelf())
                element.Name = dmarc + element.Name.LocalName;

            var doc = new XDocument(new XDeclaration("1.0", "UTF-8", null), feedback);

            // A plain StringWriter reports UTF-16, which XmlWriter would then stamp into the
            // <?xml encoding?> declaration — but the report bytes are gzipped as UTF-8. Use a
            // writer that reports UTF-8 so the declaration matches the actual octets.
            using var sw = new Utf8StringWriter();
            using (var xw = XmlWriter.Create(sw, new XmlWriterSettings { Indent = true, Encoding = System.Text.Encoding.UTF8 }))
                doc.Save(xw);

            return sw.ToString();

        }

        /// <summary>
        /// A value as an XML document can have it: U+FFFD for each character it has no place for,
        /// not as a character reference either (XML 1.0 §2.2: most control characters, U+FFFE and
        /// U+FFFF, half a surrogate pair). The d= and s= of a DKIM signature are what somebody wrote
        /// who needs no key for it; the writer throws at such a character, and one message took the
        /// report on all the others with it (RFC 9990 §3.5: "An attempt MUST be made to deliver an
        /// aggregate report to every remaining URI").
        /// </summary>
        internal static String Text(String Value)
        {

            StringBuilder? text = null;

            for (var i = 0; i < Value.Length; i++)
            {

                if (XmlConvert.IsXmlChar(Value[i]))
                {
                    text?.Append(Value[i]);
                    continue;
                }

                if (i + 1 < Value.Length && XmlConvert.IsXmlSurrogatePair(Value[i + 1], Value[i]))
                {
                    text?.Append(Value, i, 2);
                    i++;
                    continue;
                }

                text ??= new StringBuilder(Value, 0, i, Value.Length);
                text.Append('\uFFFD');

            }

            return text?.ToString() ?? Value;

        }

        private sealed class Utf8StringWriter : StringWriter
        {
            public override System.Text.Encoding Encoding => System.Text.Encoding.UTF8;
        }

    }

}
