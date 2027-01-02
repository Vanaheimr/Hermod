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

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using System.IO.Compression;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.Server
{

    /// <summary>
    /// Detects and ingests inbound SMTP TLS Reporting (TLS-RPT, RFC 8460) aggregate reports —
    /// the reports other sending MTAs deliver to the <c>rua</c> mailbox of a domain that publishes
    /// a <c>_smtp._tls</c> policy. A report arrives as a MIME message carrying an
    /// <c>application/tlsrpt+gzip</c> (or <c>+json</c>) part; this class extracts the JSON, parses
    /// the RFC 8460 §4 schema, persists the raw report, and logs a summary.
    /// </summary>
    /// <remarks>
    /// What is read is limited: <paramref name="maxReportSize"/> octets of JSON at most, unpacked -
    /// a report is something a stranger sends (RFC 8460 §7, RFC 6713 §4).
    /// </remarks>
    /// <param name="storageDir">Where the reports that were read are kept.</param>
    /// <param name="logger">Where what was read is logged.</param>
    /// <param name="maxReportSize">How large the JSON of a report may be, unpacked.</param>
    public sealed class TlsRptIngestor(String   storageDir,
                                       ILogger  logger,
                                       Int32    maxReportSize = TlsRptIngestor.DefaultMaxReportSize)
    {

        #region Data

        /// <summary>
        /// How large the JSON of a report may be by default, unpacked: 10 MiB - a report
        /// with 20000 failure-details is under 3 MiB.
        /// </summary>
        public const Int32 DefaultMaxReportSize = 10 * 1024 * 1024;

        /// <summary>
        /// How large the JSON of a report may be, unpacked.
        /// </summary>
        public Int32 MaxReportSize { get; } = maxReportSize;

        #endregion

        #region IsTlsRptReport(message)

        /// <summary>
        /// Whether a received message looks like a TLS-RPT report: it carries the
        /// <c>report-type="tlsrpt"</c> / <c>application/tlsrpt</c> media type or a
        /// <c>TLS-Report-Domain</c> header (RFC 8460 §5.3).
        /// </summary>
        public static Boolean IsTlsRptReport(EMailMessage message)
        {
            foreach (var (name, value) in message.Headers)
            {
                if (name.Equals("TLS-Report-Domain", StringComparison.OrdinalIgnoreCase))
                    return true;
                if (name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase) &&
                    value.Contains("tlsrpt", StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        #endregion

        #region Ingest(message)

        /// <summary>
        /// Extract, parse, persist and log a TLS-RPT report from a received message.
        /// Returns the parsed report, or null if extraction/parsing failed.
        /// </summary>
        /// <remarks>
        /// Whether the report is signed is for the caller to ask before
        /// (<see cref="DNSVerifier.IsSignedTlsReportAsync"/>): RFC 8460 §3 has a report without a
        /// valid DKIM signature of the reporting domain ignored.
        /// </remarks>
        public TlsRptReceivedReport? Ingest(EMailMessage message)
        {

            try
            {

                if (!TryExtractReportJson(message, MaxReportSize, out var json, out var tooLarge))
                {
                    logger.Log(LogLevel.Warning, tooLarge
                                                     ? $"TLS-RPT ingest: the report is larger than the {MaxReportSize} octets allowed, unpacked"
                                                     : "TLS-RPT ingest: message looked like a report but no tlsrpt part could be extracted");
                    return null;
                }

                var report = ParseJson(json);
                if (report is null)
                {
                    logger.Log(LogLevel.Warning, "TLS-RPT ingest: report JSON could not be parsed");
                    return null;
                }

                Persist(report, json);

                var org = report.OrganizationName ?? "unknown";
                logger.Log(LogLevel.Info,
                    $"TLS-RPT report ingested from {org}: {report.TotalSuccess} successful, {report.TotalFailure} failed session(s) across {report.Policies.Count} policy block(s)");

                foreach (var p in report.Policies.Where(p => p.FailureCount > 0))
                    foreach (var f in p.Failures)
                        logger.Log(LogLevel.Info,
                            $"TLS-RPT failure [{p.PolicyType} {p.PolicyDomain}]: {f.ResultType} × {f.FailedSessionCount} (mx={f.ReceivingMxHostname}, from={f.SendingMtaIp})");

                return report;

            }
            catch (Exception ex)
            {
                logger.Log(LogLevel.Warning, $"TLS-RPT ingest failed: {ex.Message}");
                return null;
            }

        }

        #endregion

        #region (private) MIME extraction

        /// <summary>
        /// Locate the <c>application/tlsrpt+*</c> body part, decode its transfer encoding and,
        /// if gzip-compressed, decompress it — yielding the report JSON; none when it is larger
        /// than <paramref name="maxOctets"/>, and <paramref name="tooLarge"/> says so.
        /// </summary>
        private static Boolean TryExtractReportJson(EMailMessage  message,
                                                    Int32         maxOctets,
                                                    out String    json,
                                                    out Boolean   tooLarge)
        {

            json     = "";
            tooLarge = false;

            var contentType = HeaderValue(message.Headers, "Content-Type") ?? "";
            var boundary    = BoundaryOf(contentType);

            // Candidate raw parts: either the multipart pieces or the whole body.
            var candidates = new List<(String Headers, String Body)>();

            if (boundary is not null)
            {
                foreach (var part in SplitMultipart(message.Body, boundary))
                    candidates.Add(part);
            }
            else
            {
                // Non-multipart: the whole message body is the report (Content-Transfer-Encoding
                // is taken from the top-level headers).
                var cte = HeaderValue(message.Headers, "Content-Transfer-Encoding") ?? "";
                candidates.Add(($"Content-Type: {contentType}\r\nContent-Transfer-Encoding: {cte}", message.Body));
            }

            foreach (var (partHeaders, partBody) in candidates)
            {

                var partType = HeaderValueFromBlock(partHeaders, "Content-Type") ?? "";
                if (!partType.Contains("tlsrpt", StringComparison.OrdinalIgnoreCase))
                    continue;

                // RFC 2045 §1: comments "have no semantic content and should be ignored".
                var cte   = MailAddressParser.StripComments(HeaderValueFromBlock(partHeaders, "Content-Transfer-Encoding") ?? "").Trim();
                var bytes = DecodeBody(partBody, cte);

                // Gunzip when the payload is gzip (declared +gzip, or by magic number 0x1f 0x8b).
                // RFC 8460 §6.5 refers to RFC 6713 for gzip, whose §4 says "Applications should
                // treat any data with due skepticism": what unpacks to more than allowed is not
                // unpacked further, neither held nor kept - no report.
                if (bytes.Length >= 2 && bytes[0] == 0x1F && bytes[1] == 0x8B)
                    bytes = GunzipAtMost(bytes, maxOctets);

                if (bytes is null || bytes.Length > maxOctets)
                {
                    tooLarge = true;
                    return false;
                }

                // RFC 7159 §8.1: "implementations that parse JSON texts MAY ignore the presence of a
                // byte order mark rather than treating it as an error".
                json = Encoding.UTF8.GetString(bytes).TrimStart('\uFEFF');
                return json.Contains('{');

            }

            return false;

        }

        /// <summary>
        /// Split a multipart body into (headers, body) pairs using the given boundary. RFC 2046
        /// §5.1.1: "The boundary delimiter MUST occur at the beginning of a line", the CRLF before
        /// it belongs to the delimiter, and "implementations must ignore anything that appears
        /// before the first boundary delimiter line or after the last one" - the preamble and the
        /// epilogue are no parts. A body that ends without its close-delimiter keeps its last part.
        /// </summary>
        private static List<(String Headers, String Body)> SplitMultipart(String body, String boundary)
        {

            var dashBoundary = "--" + boundary;
            var parts        = new List<(String Headers, String Body)>();
            var partStart    = -1;      // where the current part begins, after its delimiter line
            var lineStart    = 0;

            while (lineStart < body.Length)
            {

                var lineFeed = body.IndexOf('\n', lineStart);
                var lineEnd  = lineFeed < 0 ? body.Length : lineFeed;
                var line     = body.AsSpan(lineStart, lineEnd - lineStart).TrimEnd('\r');

                // dash-boundary [ "--" ] transport-padding, at the start of a line
                if (line.StartsWith(dashBoundary, StringComparison.Ordinal))
                {

                    var rest    = line[dashBoundary.Length..];
                    var isClose = rest.StartsWith("--", StringComparison.Ordinal);

                    if (isClose)
                        rest = rest[2..];

                    if (rest.Trim(" \t").IsEmpty)
                    {

                        if (partStart >= 0)
                            parts.Add(Part(body, partStart, lineStart));

                        if (isClose)
                            return parts;

                        partStart = lineFeed < 0 ? body.Length : lineFeed + 1;

                    }

                }

                lineStart = lineFeed < 0 ? body.Length : lineFeed + 1;

            }

            if (partStart >= 0 && partStart < body.Length)
                parts.Add(Part(body, partStart, body.Length));

            return parts;

        }

        // A body part from start up to the line break that belongs to the next delimiter: its
        // header fields up to the first empty line, and its body after it.
        private static (String Headers, String Body) Part(String body, Int32 start, Int32 end)
        {

            if (end > start && body[end - 1] == '\n') end--;
            if (end > start && body[end - 1] == '\r') end--;

            var part = body[start..end];

            // No header fields at all: the part begins with its empty line.
            if (part.StartsWith("\r\n", StringComparison.Ordinal)) return ("", part[2..]);
            if (part.StartsWith('\n'))                              return ("", part[1..]);

            var split = part.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            var sep   = 4;
            if (split < 0) { split = part.IndexOf("\n\n", StringComparison.Ordinal); sep = 2; }

            return split < 0
                       ? (part, "")
                       : (part[..split], part[(split + sep)..]);

        }

        private static Byte[] DecodeBody(String body, String cte)
        {
            // RFC 2045 §6.8: "All line breaks or other characters not found in Table 1 must be ignored
            // by decoding software".
            if (cte.Equals("base64", StringComparison.OrdinalIgnoreCase))
                return TransferEncodings.DecodeBase64(Encoding.UTF8.GetBytes(body));
            // RFC 2049 §2: a MIME-conformant agent MUST "decode all received data encoded by either
            // quoted-printable or base64 implementations" - an uncompressed report is one JSON line
            // longer than the 998 octets RFC 5322 §2.1.1 allows, so a sender may well encode it so.
            if (cte.Equals("quoted-printable", StringComparison.OrdinalIgnoreCase))
                return TransferEncodings.DecodeQuotedPrintable(Encoding.UTF8.GetBytes(body));
            // 7bit / 8bit / binary: treat as raw text bytes.
            return Encoding.UTF8.GetBytes(body);
        }

        // Gunzip at most maxOctets octets; null when there are more.
        private static Byte[]? GunzipAtMost(Byte[] data, Int32 maxOctets)
        {

            using var input  = new MemoryStream(data);
            using var gz     = new GZipStream(input, CompressionMode.Decompress);
            using var output = new MemoryStream();
            var       buffer = new Byte[81920];
            Int32     read;

            while ((read = gz.Read(buffer, 0, buffer.Length)) > 0)
            {
                if (output.Length + read > maxOctets)
                    return null;
                output.Write(buffer, 0, read);
            }

            return output.ToArray();

        }

        private static String? BoundaryOf(String contentType)
        {
            // Read as MimeMessage reads it: with comments, and in the sections of RFC 2231 §3.
            return MimeContentType.Parse(contentType, MimeContentType.TextPlain).Boundary is { Length: > 0 } boundary
                       ? boundary
                       : null;
        }

        private static String? HeaderValue(IEnumerable<KeyValuePair<String, String>> headers, String name)
        {
            foreach (var (k, v) in headers)
                if (k.Equals(name, StringComparison.OrdinalIgnoreCase))
                    return v;
            return null;
        }

        // Read a header from a raw (already unfolded-ish) header block of a MIME part.
        private static String? HeaderValueFromBlock(String block, String name)
        {
            var unfolded = Regex.Replace(block, @"\r?\n[ \t]+", " ");
            foreach (var line in unfolded.Split(["\r\n", "\n"], StringSplitOptions.RemoveEmptyEntries))
            {
                var colon = line.IndexOf(':');
                if (colon > 0 && line[..colon].Trim().Equals(name, StringComparison.OrdinalIgnoreCase))
                    return line[(colon + 1)..].Trim();
            }
            return null;
        }

        #endregion

        #region (public static) ParseJson(json) — RFC 8460 §4

        public static TlsRptReceivedReport? ParseJson(String json)
        {

            try
            {

                using var doc = JsonDocument.Parse(json);
                var root = doc.RootElement;

                if (root.ValueKind != JsonValueKind.Object)
                    return null;

                String? Str(JsonElement e, String prop)
                    => e.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

                // RFC 8460 §4.4: "an integer, encoded as a JSON number" - and RFC 7159 §6: number =
                // [ minus ] int [ frac ] [ exp ], so 5326.0 and 5.326e3 are the integer 5326. One that
                // is none, or is too large, counts nothing, and does not lose the rest of the report.
                Int64 Num(JsonElement e, String prop)
                    => e.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.Number
                           ? v.TryGetInt64(out var integer)
                                 ? integer
                                 : v.TryGetDecimal(out var number) && Decimal.IsInteger(number) && number is >= Int64.MinValue and <= Int64.MaxValue
                                       ? (Int64) number
                                       : 0
                           : 0;

                DateTimeOffset? Date(JsonElement e, String prop)
                    => e.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.String &&
                       DateTimeOffset.TryParse(v.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ? d : null;

                DateTimeOffset? start = null, end = null;
                if (root.TryGetProperty("date-range", out var dr) && dr.ValueKind == JsonValueKind.Object)
                {
                    start = Date(dr, "start-datetime");
                    end   = Date(dr, "end-datetime");
                }

                var policies = new List<TlsRptReceivedPolicy>();
                if (root.TryGetProperty("policies", out var pols) && pols.ValueKind == JsonValueKind.Array)
                {
                    foreach (var pol in pols.EnumerateArray())
                    {

                        var policyType   = "no-policy-found";
                        String? policyDomain = null;
                        var mxHosts      = new List<String>();

                        if (pol.TryGetProperty("policy", out var pElem) && pElem.ValueKind == JsonValueKind.Object)
                        {
                            policyType   = Str(pElem, "policy-type") ?? "no-policy-found";
                            policyDomain = Str(pElem, "policy-domain");
                            // RFC 8460 §4.4: "a JSON array of strings" - and the example of its
                            // Appendix B has one string, as who followed that writes it.
                            if (pElem.TryGetProperty("mx-host", out var mx))
                            {
                                if (mx.ValueKind == JsonValueKind.Array)
                                {
                                    foreach (var h in mx.EnumerateArray())
                                        if (h.ValueKind == JsonValueKind.String) mxHosts.Add(h.GetString()!);
                                }
                                else if (mx.ValueKind == JsonValueKind.String)
                                    mxHosts.Add(mx.GetString()!);
                            }
                        }

                        Int64 success = 0, failure = 0;
                        if (pol.TryGetProperty("summary", out var sum) && sum.ValueKind == JsonValueKind.Object)
                        {
                            success = Num(sum, "total-successful-session-count");
                            failure = Num(sum, "total-failure-session-count");
                        }

                        var failures = new List<TlsRptReceivedFailure>();
                        if (pol.TryGetProperty("failure-details", out var fds) && fds.ValueKind == JsonValueKind.Array)
                            foreach (var fd in fds.EnumerateArray())
                                failures.Add(new TlsRptReceivedFailure(
                                    ResultType:          Str(fd, "result-type") ?? "unknown",
                                    SendingMtaIp:        Str(fd, "sending-mta-ip"),
                                    ReceivingMxHostname: Str(fd, "receiving-mx-hostname"),
                                    ReceivingIp:         Str(fd, "receiving-ip"),
                                    FailedSessionCount:  Num(fd, "failed-session-count")));

                        policies.Add(new TlsRptReceivedPolicy(policyType, policyDomain, mxHosts, success, failure, failures));

                    }
                }

                return new TlsRptReceivedReport(
                    OrganizationName: Str(root, "organization-name"),
                    ReportId:         Str(root, "report-id"),
                    ContactInfo:      Str(root, "contact-info"),
                    StartDateTime:    start,
                    EndDateTime:      end,
                    Policies:         policies);

            }
            catch
            {
                return null;
            }

        }

        #endregion

        #region (private) Persist(report, json)

        private void Persist(TlsRptReceivedReport report, String json)
        {
            try
            {
                Directory.CreateDirectory(storageDir);
                var org   = Sanitize(report.OrganizationName ?? "unknown");
                var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd'T'HHmmss'Z'", CultureInfo.InvariantCulture);
                var name  = $"{stamp}-{org}-{UUIDv7.Generate():N}.json";
                File.WriteAllText(Path.Combine(storageDir, name), json);
            }
            catch (Exception ex)
            {
                logger.Log(LogLevel.Warning, $"TLS-RPT ingest: failed to persist report: {ex.Message}");
            }
        }

        private static String Sanitize(String s)
        {
            var chars = s.Where(c => Char.IsLetterOrDigit(c) || c is '-' or '.').Take(40).ToArray();
            return chars.Length > 0 ? new String(chars) : "unknown";
        }

        #endregion

    }

}
