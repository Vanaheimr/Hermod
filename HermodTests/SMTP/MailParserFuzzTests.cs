/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.SMTP
{

    /// <summary>
    /// Fuzzing the parsers of the mail stack: whatever anybody writes into a message, a command,
    /// a DNS record or a report, a parser answers in the way its caller expects - with "that is
    /// none", or with what could be read - and never with an exception that no caller waits for.
    ///
    /// Every input is one that is right, changed in a few places. The seed is fixed, and a failure
    /// names the parser, the round and the input, so that it can be repeated. The default is a
    /// budget that keeps the suite fast; <c>HERMOD_FUZZ_ITERATIONS</c> searches for longer:
    ///
    ///   HERMOD_FUZZ_ITERATIONS=1000000 dotnet test --filter FullyQualifiedName~MailParserFuzz
    ///
    /// The second half is about time: the inputs that a parser once took the square of their
    /// length for - minutes of a processor for a few hundred kilobytes, and days for a message of
    /// the size the server accepts.
    /// </summary>
    [TestFixture]
    public class MailParserFuzzTests
    {

        #region (private) helpers

        private static Int32 Iterations
            => Int32.TryParse(Environment.GetEnvironmentVariable("HERMOD_FUZZ_ITERATIONS"), out var configured) && configured > 0
                   ? configured
                   : 3_000;

        /// <summary>
        /// Keeps what went wrong inside of the verifier: it answers every exception with a
        /// "temperror" and a line in the log, which hides a fault behind a failed lookup.
        /// </summary>
        private sealed class ErrorLogger : ILogger
        {

            public String? Error { get; private set; }

            public void Log(LogLevel level, String message)
            {
                if (message.Contains("verification error", StringComparison.OrdinalIgnoreCase) ||
                    message.Contains("ingest failed",      StringComparison.OrdinalIgnoreCase))
                    Error = message;
            }

        }

        /// <summary>
        /// A DNS that answers a question for TXT records with a text of the test's choice.
        /// </summary>
        private sealed class TextDNS(Func<String, String?> TextOf) : IDNSClient
        {

            private static readonly DNSServerConfig Origin = new (IPv4Address.Localhost, IPPort.Parse(53));

            public Task<DNSInfo> Query(DomainName DomainName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                       Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
                => Query(DNSServiceName.Parse(DomainName.FullName), ResourceRecordTypes, Timeout, RecursionDesired, ForceUpdate, CancellationToken);

            public Task<DNSInfo> Query(DNSServiceName DNSServiceName, IEnumerable<DNSResourceRecordTypes> ResourceRecordTypes, TimeSpan? Timeout = null,
                                       Boolean? RecursionDesired = true, Boolean? ForceUpdate = false, CancellationToken CancellationToken = default)
            {

                var text    = ResourceRecordTypes.Contains(DNSResourceRecordTypes.TXT)
                                  ? TextOf(DNSServiceName.FullName.TrimEnd('.'))
                                  : null;

                var answers = text is null
                                  ? Array.Empty<IDNSResourceRecord>()
                                  : [ new TXT(DNSServiceName, DNSQueryClasses.IN, TimeSpan.FromMinutes(5), text) ];

                return Task.FromResult(new DNSInfo(Origin, 0, true, false, true, true, DNSResponseCodes.NoError,
                                                   answers, [], [], true, false, TimeSpan.FromSeconds(5), TimeSpan.Zero));

            }

            public void Dispose() { }

            public ValueTask DisposeAsync()
                => ValueTask.CompletedTask;

            public override String ToString()
                => "a DNS of texts";

        }

        private static Byte[] Octets(String Text)
            => Encoding.Latin1.GetBytes(Text);

        private static String Repeated(String Text, Int32 Times)
            => new StringBuilder().Insert(0, Text, Times).ToString();

        #endregion

        #region (private) Mutate(Seed, Random)

        // What means something to one of the grammars.
        private static readonly String[] Fragments = [
            "(", ")", "\"", "\\", "<", ">", "@", ",", ";", ":", "=", "?", "[", "]", "{", "}", "%", "*", "'", "''", "/", ".", "-", "+", "!",
            " ", "\t", "\r\n", "\r\n ", "\r\n\r\n", "\r", "\n", "\0", "\u00FF", "\u0130", "\u212A", "\uD800", "a", "A", "0", "1",
            "-1", "2147483648", "99999999999999999999", "=?utf-8?q?", "?=", "*0*=", "%{", "%41", "=\r\n", "\\(", "()", "<>", "a@b", "a.",
            ":;", "a=b;", "i=1;", "from:", "\r\nFrom: ", "\r\nDKIM-Signature: v=1;", "\r\nARC-Seal: i=1;", "--b\r\n", "[{", "<a>", "&lt;"
        ];

        private static String Mutate(String Seed, Random Random)
        {

            var text = new StringBuilder(Seed);

            for (var changes = Random.Next(1, 6); changes > 0; changes--)
            {

                var at = Random.Next(text.Length + 1);

                switch (Random.Next(7))
                {
                    case 0:  text.Insert(at, Fragments[Random.Next(Fragments.Length)]);                                    break;
                    case 1:  text.Insert(at, Repeated(Fragments[Random.Next(Fragments.Length)], Random.Next(2, 40)));      break;
                    case 2:  text.Remove(at, Math.Min(text.Length - at, Random.Next(1, 12)));                              break;
                    case 3:  text.Length = at;                                                                             break;
                    case 4:  if (at < text.Length) text[at] = (Char) Random.Next(256);                                     break;
                    case 5:  if (at < text.Length) text[at] = (Char) Random.Next(65536);                                   break;
                    default: text.Insert(at, text.ToString(at, Math.Min(text.Length - at, Random.Next(1, 60))));           break;
                }

            }

            return text.ToString();

        }

        #endregion

        #region (private) Verify(Message, TextOf, MailFrom = ...)

        private static void Verify(String Message, Func<String, String?> TextOf, String MailFrom = "joe@example.org")
        {

            var logger = new ErrorLogger();

            new DNSVerifier(new TextDNS(TextOf), logger).
                VerifyAsync(SmtpPath.DomainOf(MailFrom), System.Net.IPAddress.Parse("192.0.2.1"), MailFrom, "mail.example.org", EMailMessage.Parse(Octets(Message))).
                GetAwaiter().GetResult();

            if (logger.Error is not null)
                throw new InvalidOperationException(logger.Error);

        }

        #endregion


        #region (private) the parsers, and what is right for each

        private const String Mail =
            "Received: from a.example ([192.0.2.1]) by b.example with ESMTP; Tue, 29 Dec 2026 10:00:00 +0000\r\n" +
            "Authentication-Results: mx.hermod.test 1; spf=pass (ok) smtp.mailfrom=x.org\r\n" +
            "From: =?utf-8?B?SsO2cmc=?= <joerg@example.org>\r\nTo: \"B, C\" <b@example.org>, c@example.org\r\nCc: G: d@example.org;\r\n" +
            "Subject: =?utf-8?q?Gr=C3=BC=C3=9Fe?=\r\nDate: Tue, 29 Dec 2026 10:00:00 +0100 (CET)\r\nMessage-ID: <1.2@example.org>\r\n" +
            "References: <0@example.org> <00@example.org>\r\nList-Id: The List <list.example.org>\r\nList-Post: <mailto:list@example.org?subject=x> (post)\r\n" +
            "Disposition-Notification-To: <joerg@example.org>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"; name*0*=utf-8''a%20; name*1=b\r\n\r\npre\r\n" +
            "--b\r\nContent-Type: multipart/alternative; boundary=c\r\n\r\n--c\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nGr=FC=DFe=\r\n soft\r\n" +
            "--c\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\nPGI+aGk8L2I+\r\n--c--\r\n" +
            "--b\r\nContent-Type: message/rfc822\r\n\r\nFrom: x@y.org\r\nSubject: in\r\n\r\ntext\r\n" +
            "--b\r\nContent-Type: application/pdf; name=\"=?utf-8?B?w6QucGRm?=\"\r\nContent-Disposition: attachment; filename*=utf-8''%C3%A4.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERg==\r\n--b--\r\n";

        private const String EmptyBodyHash  = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

        private const String Signature      =
            "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.org; s=sel; t=1700000000; x=9900000000;\r\n h=from:to:subject:date; bh=" + EmptyBodyHash + ";\r\n b=AAAA\r\n BBBB\r\n";

        private const String Arc            =
            "ARC-Seal: i=1; a=rsa-sha256; t=12345; cv=none; d=example.org; s=arc; b=AAAA\r\n" +
            "ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=example.org; s=arc; h=from:to; bh=" + EmptyBodyHash + "; b=AAAA\r\n" +
            "ARC-Authentication-Results: i=1; example.org; spf=pass\r\n";

        // The public half of an RSA key that was made for this test and thrown away.
        private static readonly String PublicKey  = Convert.ToBase64String(System.Security.Cryptography.RSA.Create(2048).ExportSubjectPublicKeyInfo());

        private static readonly String KeyRecord  = "v=DKIM1; k=rsa; h=sha256; s=email; t=s:y; p=" + PublicKey;

        private const String TlsReport =
            "{\"organization-name\":\"Example\",\"date-range\":{\"start-datetime\":\"2026-12-28T00:00:00Z\",\"end-datetime\":\"2026-12-28T23:59:59Z\"}," +
            "\"contact-info\":\"x@y.org\",\"report-id\":\"1\",\"policies\":[{\"policy\":{\"policy-type\":\"sts\",\"policy-string\":[\"version: STSv1\"],\"policy-domain\":\"example.org\"}," +
            "\"summary\":{\"total-successful-session-count\":5,\"total-failure-session-count\":1},\"failure-details\":[{\"result-type\":\"certificate-expired\",\"failed-session-count\":1}]}]}";

        private const String DmarcReport =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><feedback><version>1.0</version><report_metadata><org_name>x</org_name><email>a@b.org</email><report_id>1</report_id>" +
            "<date_range><begin>1700000000</begin><end>1700086399</end></date_range></report_metadata><policy_published><domain>example.org</domain><adkim>r</adkim><p>none</p><pct>100</pct></policy_published>" +
            "<record><row><source_ip>192.0.2.1</source_ip><count>2</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row>" +
            "<identifiers><header_from>example.org</header_from></identifiers><auth_results><spf><domain>x.org</domain><result>fail</result></spf></auth_results></record></feedback>";


        /// <summary>
        /// Each parser: a name, inputs that are right for it, and how it is called.
        /// </summary>
        private static readonly (String Name, String[] Seeds, Action<String> Parse)[] Parsers = [

            ("a MIME message", [ Mail ], text => {
                var message = MimeMessage.Parse(Octets(text));
                foreach (var part in message.Root.Descendants()) { part.GetContent(); part.GetText(); _ = part.FileName; }
                message.FindPart("2.1");
                MailReplies.InReplyTo(message);
                MailReplies.References(message);
                MailReplies.ListPost(message);
                DispositionNotification.RequestedBy(message);
                MimeMessage.HasUtf8InPartHeaders(Octets(text));
            }),

            ("the header fields of a submitted message", [ Mail ], text => {
                var octets = Octets(text);
                foreach (var (name, value) in EMailMessage.Parse(octets).Headers)
                {
                    MessageFields.DomainsOfAddressField(name, value);
                    MessageFields.IsDateTime(value);
                    MessageFields.IsMessageId(value);
                }
                MessageFields.FirstLineThatIsNoField(octets);
                MessageFields.Without(octets, [ "Date", "Message-ID" ]);
                AuthenticationResultsFields.WithoutForeign(octets, "mx.hermod.test");
            }),

            ("addresses", [ "\"M\\\"ller, J\" <j@x.example>, bob@example.org (Bob (B.)), Team: a@x.org, \"q r\"@y.org;", "<@relay,@r2:joe@example.org>", "jdoe@machine(comment).  example" ], text => {
                MailAddressParser.ParseAddressList(text);
                MailAddressParser.NormalizeAddrSpec(text);
                MailboxAddress.   ParseList(text);
                MessageFields.    DomainsOfAddressField("To", text);
            }),

            ("dates and identifications", [ "Tue, 29 Dec 2026 10:00:00 +0100 (CET (x))", "<1.2@example.org>", "\"The, List\" (c) <list.example.org>", "<mailto:a@b.org?subject=x>, <https://x/> (y)" ], text => {
                MessageFields.IsDateTime(text);
                MessageFields.IsMessageId(text);
                MimeDate.     TryParse(text, out _);
                ListId.       TryParse(text, out _);
                Message_Id.   TryParse(text);
                _ = MailReplies.ListUrls(text).ToList();
            }),

            ("encoded words and parameters", [ "=?utf-8?B?SsO2cmc=?= =?iso-8859-1*de?q?M=FCller_?= x", "multipart/mixed; boundary=\"b\\\"b\"; name*0*=utf-8''a%20; name*1=b; x*=iso-8859-1'de'%E4 (c)" ], text => {
                EncodedWords.          Decode(text);
                MimeContentType.       Parse(text, MimeContentType.TextPlain);
                MimeContentDisposition.Parse(text);
                TransferEncodings.     DecodeQuotedPrintable(Octets(text));
                TransferEncodings.     DecodeBase64(Octets(text));
            }),

            ("paths of MAIL and RCPT", [ "FROM:<@a,@b:\"a b\"@example.org> SIZE=10", "TO:<bob@[IPv6:2001:db8::1]> NOTIFY=NEVER", "FROM:<jöran@bücher.example> SMTPUTF8" ], text => {
                foreach (var keyword in new[] { "FROM:", "TO:" })
                    if (SmtpPath.TryParse(text, keyword, out var path, out _))
                    {
                        SmtpPath.IsTooLong(path);
                        SmtpPath.DomainOf(path);
                        Idna.MailboxKey(path);
                    }
                AddressLiteral.IsValid(text);
            }),

            ("parameters of MAIL and RCPT", [ "SIZE=10 BODY=8BITMIME RET=HDRS ENVID=a+2Bb MT-PRIORITY=-3 SMTPUTF8 REQUIRETLS AUTH=<>", "NOTIFY=SUCCESS,FAILURE ORCPT=utf-8;a\\x{40}b" ], text => {
                var (parameters, _) = ESMTPParameters.Parse(text);
                ESMTPParameters.  ValidateMail(parameters, true);
                ESMTPParameters.  ValidateRcpt(parameters, true, true);
                DsnParser.        ParseMailFromParams(text);
                DsnParser.        ParseRcptToParams(text);
                MtPriority.       ParseFromMailParams(text);
                RequireTlsHandler.ParseRequireTls(text);
            }),

            ("names and passwords", [ "bücher.example", "xn--bcher-kva.example", "p\u00E4ss\u00ADw\u00F6rd", "a=2Cb=3D", "AGpvZQBzZWNyZXQ=" ], text => {
                Idna.                  Key(text);
                Idna.                  ToUnicode(text);
                Idna.                  IsULabel(text);
                PublicSuffixList.      GetOrganizationalDomain(text);
                SaslPrep.              Prepare(text);
                SaslBase64.            Decode(text);
                ScramSha256AuthHandler.DecodeSaslName(text);
            }),

            ("signatures of DKIM and ARC", [ Signature + "From: a@example.org\r\n\r\n", Signature + Arc + "From: a@example.org\r\n\r\n", Signature.Replace("relaxed/relaxed", "simple/simple") + "From: a@example.org\r\n\r\nx\r\n" ],
                text => Verify(text, name => name.Contains("_domainkey") ? "v=DKIM1; k=rsa; p=" + PublicKey : name.StartsWith("_dmarc") ? "v=DMARC1; p=reject" : "v=spf1 ip4:192.0.2.1 -all")),

            ("a DKIM key",  [ KeyRecord ],
                text => Verify(Signature + "From: a@example.org\r\n\r\n", name => name.Contains("_domainkey") ? text : null)),

            ("a DMARC record", [ "v=DMARC1; p=reject; sp=none; adkim=s; aspf=r; np=quarantine; psd=n; t=y; fo=1:d; rua=mailto:a@b.org!10m,mailto:c@d.org; ruf=mailto:e@f.org" ], text => {
                Verify("From: a@example.org\r\n\r\n", name => name.StartsWith("_dmarc") ? text : null);
                _ = DmarcReportService.ParseReportUris(text).ToList();
            }),

            ("an SPF record", [ "v=spf1 a:x.org/24//64 mx ptr ip4:192.0.2.0/24 ip6:2001:db8::/32 include:%{d2}.x.org exists:%{l1r-}.%{ir}.%{v}._spf.%{S} redirect=y.org ~all exp=z.org" ],
                text => Verify("From: a@example.org\r\n\r\n", name => name == "example.org" ? text : null)),

            ("policies of MTA-STS and TLSRPT", [ "version: STSv1\r\nmode: enforce\r\nmx: *.example.org\r\nmax_age: 604800\r\n", "v=STSv1; id=2026;", "v=TLSRPTv1; rua=mailto:a@b.org,https://x.org/r" ], text => {
                MtaStsResolver.ParsePolicyId(text);
                MtaStsResolver.ParsePolicy(text, "1");
                TlsRptResolver.Parse(text);
            }),

            ("a TLS report",   [ TlsReport   ], text => TlsRptIngestor.ParseJson(text)),

            ("a DMARC report", [ DmarcReport ], text => {
                if (DmarcReportReader.Unpack(Octets(text)) is { } xml)
                    DmarcReportReader.Parse(xml);
            })

        ];

        private static IEnumerable<String> ParserNames
            => Parsers.Select(parser => parser.Name);

        #endregion


        #region ChangedInput_ThrowsNothing(Parser)

        [TestCaseSource(nameof(ParserNames))]
        public void ChangedInput_ThrowsNothing(String Parser)
        {

            var (_, seeds, parse) = Parsers.Single(parser => parser.Name == Parser);

            // What is right has to go through, or the rounds below test nothing but refusals.
            foreach (var seed in seeds)
                parse(seed);

            for (var round = 0; round < Iterations; round++)
            {

                var random = new Random(round);
                var input  = Mutate(seeds[random.Next(seeds.Length)], random);

                try
                {
                    parse(input);
                }
                catch (Exception e)
                {
                    Assert.Fail($"{Parser}, round {round}: {e.GetType().Name}: {e.Message}{Environment.NewLine}" +
                                $"input: {System.Text.Json.JsonSerializer.Serialize(input)}{Environment.NewLine}{e.StackTrace}");
                }

            }

        }

        #endregion


        #region ItsLengthIsNotSquared(Input, Parse)

        /// <summary>
        /// What each of these takes is a fraction of a second, and each of them was not done after
        /// the limit when it was written: far enough away for a machine that is slow or busy.
        /// </summary>
        private static readonly TimeSpan Limit = TimeSpan.FromSeconds(10);

        private static IEnumerable<TestCaseData> LongInput()
        {

            // The simple canonicalization of DKIM, which "ignores all empty lines at the end of
            // the message body", took them off one by one.
            var body         = "text" + Repeated("\r\n", 200_000);
            yield return new TestCaseData((Action) (() => DkimCanonicalization.CanonicalizeBody(body, "simple"))).
                             SetArgDisplayNames("a body that ends in 200,000 empty lines");

            // For every name in h= all fields of the message were gone through.
            var fields       = DkimCanonicalization.ParseFields(Repeated("a: b\r\n", 60_000));
            var signedNames  = Enumerable.Repeat("a", 60_000).ToArray();
            var signature    = new DkimHeaderField("DKIM-Signature", " b=", "DKIM-Signature: b=");
            yield return new TestCaseData((Action) (() => DkimCanonicalization.BuildHeaderHashInput(fields, signedNames, signature, "relaxed"))).
                             SetArgDisplayNames("60,000 signed names over 60,000 fields");

            // Comments were taken out one layer at a time.
            var comments     = "Tue, 29 Dec 2026 10:00:00 +0000 " + Repeated("(", 30_000) + Repeated(")", 30_000);
            yield return new TestCaseData((Action) (() => MessageFields.IsDateTime(comments))).
                             SetArgDisplayNames("30,000 comments, one within another");

            var parentheses  = Repeated("\\(", 40_000);
            yield return new TestCaseData((Action) (() => MessageFields.IsMessageId(parentheses))).
                             SetArgDisplayNames("40,000 quoted parentheses");

            // Every suffix of a name was put together and looked up.
            var domain       = Repeated("a.", 60_000) + "org";
            yield return new TestCaseData((Action) (() => PublicSuffixList.GetOrganizationalDomain(domain))).
                             SetArgDisplayNames("a domain name of 60,000 labels");

            // Every blank was tried as the last one of the name.
            var listId       = "a" + Repeated(" ", 120_000) + "b";
            yield return new TestCaseData((Action) (() => ListId.TryParse(listId, out _))).
                             SetArgDisplayNames("a List-Id with 120,000 blanks");

            // Labels were taken off one by one until 253 characters were left.
            var localPart    = Repeated("a.", 250_000);
            yield return new TestCaseData((Action) (() => SpfMacros.Expand("%{l}.example.org", "example.org", System.Net.IPAddress.Loopback, new SpfMacroContext(localPart + "@example.org", localPart, "example.org", "mail.example.org")))).
                             SetArgDisplayNames("an SPF macro over 250,000 labels");

        }

        [TestCaseSource(nameof(LongInput))]
        public void ItsLengthIsNotSquared(Action Parse)
        {

            var parsing = Task.Run(Parse);

            Assert.That(parsing.Wait(Limit), Is.True, $"not done after {Limit.TotalSeconds:0} seconds");

        }

        #endregion


        #region What the parsers say

        [Test]
        public void EmptyLinesAtTheEnd_AreIgnored_AndNothingElse()
        {
            Assert.Multiple(() =>
            {
                Assert.That(DkimCanonicalization.CanonicalizeBody("",                       "simple"), Is.EqualTo("\r\n"));
                Assert.That(DkimCanonicalization.CanonicalizeBody("\r\n",                   "simple"), Is.EqualTo("\r\n"));
                Assert.That(DkimCanonicalization.CanonicalizeBody("\r\n\r\n\r\n",           "simple"), Is.EqualTo("\r\n"));
                Assert.That(DkimCanonicalization.CanonicalizeBody("a",                      "simple"), Is.EqualTo("a\r\n"));
                Assert.That(DkimCanonicalization.CanonicalizeBody("a\r\n\r\nb\r\n\r\n\r\n", "simple"), Is.EqualTo("a\r\n\r\nb\r\n"));
                Assert.That(DkimCanonicalization.CanonicalizeBody("a\r\n \r\n\r\n",         "simple"), Is.EqualTo("a\r\n \r\n"));
            });
        }

        [Test]
        public void TheFieldsOfAName_AreSigned_FromTheLastOneUp()
        {

            // RFC 6376 §5.4.2: "Signers MUST sign such header fields in order from the bottom of
            // the header field block to the top"; a name too many is that of a field that is not.
            var fields = DkimCanonicalization.ParseFields("To: 1\r\nX: 2\r\nTO: 3\r\nto: 4");

            Assert.That(DkimCanonicalization.BuildHeaderHashInput(fields, [ "to", " To ", "y", "x", "tO", "to" ], new DkimHeaderField("D", " b=z", "D: b=z"), "simple"),
                        Is.EqualTo("to: 4\r\nTO: 3\r\nX: 2\r\nTo: 1\r\nD: b="));

        }

        [TestCase("Tue, 29 Dec 2026 10:00:00 +0000 (a (b) c)",       true)]
        [TestCase("Tue, 29 Dec 2026 10:00:00 +0000 (a \\) b)",       true)]
        // RFC 5322 §3.2.1: a quoted parenthesis is one of the text, after a comment within the
        // comment as well - where it was taken for the start of another one.
        [TestCase("Tue, 29 Dec 2026 10:00:00 +0000 (a (b) \\( c)",   true)]
        [TestCase("Tue, 29 Dec 2026 10:00:00 +0000 (a (b)",          false)]
        [TestCase("Tue, 29 Dec 2026 10:00:00 +0000 (a) b)",          false)]
        public void CommentsOfADate_AreTakenOut(String Value, Boolean IsADate)
        {
            Assert.That(MessageFields.IsDateTime(Value), Is.EqualTo(IsADate));
        }

        [TestCase("Hermod developers <hermod-dev.lists.example.org>", "hermod-dev.lists.example.org")]
        [TestCase("a < b <c.d>",                                      "c.d")]
        [TestCase("c.d",                                              "c.d")]
        [TestCase("<c.>",                                             null)]
        [TestCase("<.d>",                                             null)]
        [TestCase("<c d.e>",                                          null)]
        [TestCase("<c@d.e>",                                          null)]
        [TestCase("<c.d> x",                                          null)]
        [TestCase("\"c.d",                                            null)]
        public void ListIds_AreReadAsBefore(String Value, String? Identification)
        {
            Assert.That(ListId.TryParse(Value, out var listId) ? listId.Identification : null, Is.EqualTo(Identification));
        }

        [Test]
        public void ANameTooLongForTheDNS_HasNoOrganizationalDomain()
        {

            // RFC 1035 §2.3.4: 255 octets, 253 characters as it is written.
            var longest = Repeated("a.", 121) + "example.org";

            Assert.Multiple(() =>
            {
                Assert.That(longest,                                                 Has.Length.EqualTo(253));
                Assert.That(PublicSuffixList.GetRegistrableDomain(longest),          Is.EqualTo("example.org"));
                Assert.That(PublicSuffixList.GetRegistrableDomain(longest + "."),    Is.EqualTo("example.org"));
                Assert.That(PublicSuffixList.GetRegistrableDomain("b" + longest),    Is.Null);
            });

        }

        [Test]
        public void ADmarcReportThatIsNoUTF8_IsNone()
        {
            Assert.That(DmarcReportReader.Unpack(Octets("<?xml version=\"1.0\" encoding=\"UTF-8\"?><feedback\u00ED>")), Is.Null);
        }

        #endregion

    }

}
