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

using System.Text;
using System.Text.RegularExpressions;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.Server
{

    /// <summary>
    /// A refusal of MAIL or RCPT parameters: 555 for a parameter the server does not
    /// recognise or implement (RFC 5321 §4.1.1.11), 501 for one it knows with a value
    /// that is not valid.
    /// </summary>
    public sealed record ESMTPParameterError(Int32   Code,
                                             String  Text);


    /// <summary>
    /// The Mail-parameters and Rcpt-parameters of RFC 5321 §4.1.2, checked against the
    /// extensions this server advertises.
    /// </summary>
    /// <remarks>
    /// <para>
    /// RFC 5321 §4.1.1.11: "If the server SMTP does not recognize or cannot implement one
    /// or more of the parameters associated with a particular MAIL FROM or RCPT TO
    /// command, it will return code 555." Silently ignoring one is the worse answer: the
    /// client believes a request was accepted - a DSN, a size, a body type - that the
    /// server never honours.
    /// </para>
    /// <para>
    /// Grammar: <c>esmtp-param = esmtp-keyword ["=" esmtp-value]</c>,
    /// <c>esmtp-keyword = (ALPHA / DIGIT) *(ALPHA / DIGIT / "-")</c>,
    /// <c>esmtp-value = 1*(%d33-60 / %d62-126)</c> - extended to UTF-8 by RFC 6531 §3.3.
    /// Keywords are case-insensitive; a keyword given twice with different values is an error,
    /// and MT-PRIORITY given twice is one whatever the values (RFC 6710 §4.1).
    /// </para>
    /// </remarks>
    public static partial class ESMTPParameters
    {

        [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9-]*$")]
        private static partial Regex Keyword();

        // RFC 6533 §3: utf-8-addr-unitext = 1*(QUCHAR / EmbeddedUnicodeChar), QUCHAR = QCHAR /
        // UTF8-2 / UTF8-3 / UTF8-4, QCHAR = %x21-2a / %x2c-3c / %x3e-5b / %x5d-7e - "+", "=" and
        // "\" only as EmbeddedUnicodeChar, "\x{" HEXPOINT "}".
        [GeneratedRegex(@"^(?:[!-*,-<>-\[\]-~]|\\x\{[0-9A-Fa-f]{2,6}\}|[^\x00-\x7F])+$")]
        private static partial Regex Utf8AddressUnitext();

        // xtext (RFC 3461 §4): xchar = "!".."~" except "+" and "="; hexchar = "+" 2(%x30-39 / %x41-46)
        [GeneratedRegex(@"^(?:[!-*,-<>-~]|\+[0-9A-F]{2})+$")]
        private static partial Regex XText();

        /// <summary>
        /// The octets an xtext stands for (RFC 3461 §4): every hexchar decoded, every other
        /// character as it is. The xtext is one <see cref="XText"/> matched.
        /// </summary>
        private static Byte[] XTextDecoded(String XTextValue)
        {

            var octets = new List<Byte>(XTextValue.Length);

            for (var i = 0; i < XTextValue.Length; i++)
            {
                if (XTextValue[i] == '+')
                {
                    octets.Add(Convert.ToByte(XTextValue.Substring(i + 1, 2), 16));
                    i += 2;
                }
                else
                    octets.Add((Byte) XTextValue[i]);
            }

            return [.. octets];

        }

        /// <summary>
        /// Whether an xtext stands for printable US-ASCII only - graphic characters, the space
        /// and the tab (RFC 3461 §4.2, §4.4): a hexchar of a control character, of DEL or of an
        /// octet beyond US-ASCII does not.
        /// </summary>
        private static Boolean StandsForPrintableAscii(String XTextValue)

            => XTextDecoded(XTextValue).All(octet => octet is (>= 0x20 and <= 0x7E) or 0x09);

        private static readonly UTF8Encoding StrictUtf8 = new (encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

        /// <summary>
        /// Whether an xtext stands for printable characters - of US-ASCII, or well-formed UTF-8 -
        /// and no control character but the tab: neither a C0 control nor DEL nor a C1 control.
        /// </summary>
        private static Boolean StandsForPrintableUtf8(String XTextValue)
        {

            String text;

            try
            {
                text = StrictUtf8.GetString(XTextDecoded(XTextValue));
            }
            catch (DecoderFallbackException)
            {
                return false;
            }

            return text.All(c => c == '\t' || !Char.IsControl(c));

        }

        /// <summary>
        /// Whether an xtext stands for what the AUTH parameter of MAIL may stand for (RFC 4954
        /// §5, §8): a Mailbox of RFC 5321 §4.1.2 (<see cref="SmtpPath.IsMailbox"/>) or the two
        /// characters "&lt;&gt;". Its octets are read as UTF-8 - octets that are no UTF-8 stand
        /// for neither.
        /// </summary>
        private static Boolean StandsForMailboxOrNone(String XTextValue)
        {

            String text;

            try
            {
                text = StrictUtf8.GetString(XTextDecoded(XTextValue));
            }
            catch (DecoderFallbackException)
            {
                return false;
            }

            return text == "<>" || SmtpPath.IsMailbox(text);

        }

        // ORCPT (RFC 3461 §4.2): addr-type ";" xtext, with addr-type an atom.
        [GeneratedRegex(@"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+;(.+)$")]
        private static partial Regex OriginalRecipient();

        /// <summary>
        /// The parameters that may be given once only, the same value twice included: RFC 3461
        /// §4.5, "The RET and ENVID parameters MUST NOT appear more than once each in any single
        /// MAIL command. If more than one of either of these parameters appears in a MAIL command,
        /// the ESMTP server SHOULD respond with "501 syntax error in parameters or arguments"", and
        /// the same for NOTIFY and ORCPT on RCPT; RFC 1870 §6, "Only one SIZE parameter may be
        /// specified in a single MAIL command"; RFC 6710 §4.1, "if there is more than one
        /// MT-PRIORITY parameter in a particular MAIL FROM command, the server MUST return an error".
        /// </summary>
        private static readonly HashSet<String> OnceOnly = [ "RET", "ENVID", "NOTIFY", "ORCPT", "SIZE", "MT-PRIORITY" ];

        // MT-PRIORITY (RFC 6710 §7): priority-value = (["-"] NZDIGIT) / "0" - no "+", no "-0", no leading zero.
        [GeneratedRegex(@"^(?:-?[1-9]|0)$")]
        private static partial Regex PriorityValue();


        /// <summary>
        /// Split a parameter string into keywords (upper-cased) and values.
        /// </summary>
        /// <returns>The parameters, or the error that makes the whole list invalid.</returns>
        public static (IReadOnlyDictionary<String, String?> Parameters, ESMTPParameterError? Error) Parse(String Text)
        {

            var parameters = new Dictionary<String, String?>(StringComparer.Ordinal);

            foreach (var param in Text.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            {

                var equals  = param.IndexOf('=');
                var keyword = (equals < 0 ? param : param[..equals]).ToUpperInvariant();
                var value   =  equals < 0 ? null  : param[(equals + 1)..];

                if (!Keyword().IsMatch(keyword))
                    return (parameters, new (501, $"5.5.4 Invalid parameter \"{param}\""));

                if (value is not null && (value.Length == 0 || value.Any(c => c < '!' || c == '=' || c == '\x7F')))
                    return (parameters, new (501, $"5.5.4 Invalid value for {keyword}"));

                // The same parameter twice with the same value is redundant, not contradictory -
                // and real: CPython's smtplib adds SMTPUTF8 and BODY=8BITMIME on its own when a
                // message needs them, next to those its caller passed. Two different values are a
                // contradiction. And a parameter its RFC allows once only is an error the second
                // time, whatever its value.
                if (!parameters.TryAdd(keyword, value))
                {

                    if (OnceOnly.Contains(keyword))
                        return (parameters, new (501, $"5.5.4 {keyword} given more than once"));

                    if (!String.Equals(parameters[keyword], value, StringComparison.OrdinalIgnoreCase))
                        return (parameters, new (501, $"5.5.4 Parameter {keyword} given twice with different values"));

                }

            }

            return (parameters, null);

        }


        /// <summary>
        /// Check the parameters of a MAIL command.
        /// </summary>
        /// <param name="Parameters">The parsed parameters.</param>
        /// <param name="ExtendedSmtp">Whether the session began with EHLO. After HELO no extension was negotiated, so no parameter is.</param>
        public static ESMTPParameterError? ValidateMail(IReadOnlyDictionary<String, String?> Parameters,
                                                        Boolean                              ExtendedSmtp)
        {

            foreach (var (keyword, value) in Parameters)
            {

                if (!ExtendedSmtp)
                    return new (555, $"5.5.4 {keyword} not available after HELO");

                var error = keyword switch {

                    // RFC 1870 §3: size-value ::= 1*20DIGIT
                    "SIZE"        => value is not null && value.Length <= 20 && value.All(Char.IsAsciiDigit)
                                         ? null
                                         : "5.5.4 Invalid SIZE value",

                    // RFC 6152 §2: body-value ::= "7BIT" / "8BITMIME". BINARYMIME (RFC 3030 §3)
                    // is not advertised, so it is a value this server does not implement.
                    "BODY"        => value?.ToUpperInvariant() switch {
                                         "7BIT" or "8BITMIME" => null,
                                         "BINARYMIME"         => "!5.5.4 BODY=BINARYMIME not supported",
                                         _                    => "5.5.4 Invalid BODY value"
                                     },

                    // RFC 6531 §3.4, RFC 8689 §4.1: keywords without a value.
                    "SMTPUTF8"    => value is null ? null : "5.5.4 SMTPUTF8 takes no value",
                    "REQUIRETLS"  => value is null ? null : "5.5.4 REQUIRETLS takes no value",

                    // RFC 3461 §4.3, §4.4
                    "RET"         => value?.ToUpperInvariant() is "FULL" or "HDRS"
                                         ? null
                                         : "5.5.4 Invalid RET value",
                    // RFC 3461 §4.4: "the value of the ENVID parameter prior to encoding as "xtext"
                    // MUST consist entirely of printable (graphic and white space) characters from
                    // the US-ASCII [4] repertoire"; §5.1 (a): one that "contains illegal characters"
                    // gets 501.
                    "ENVID"       => value is not null && value.Length <= 100 && XText().IsMatch(value) && StandsForPrintableAscii(value)
                                         ? null
                                         : "5.5.4 Invalid ENVID value",

                    // RFC 6710 §7: priority-value = (["-"] NZDIGIT) / "0"; §4.1: a value that is
                    // not syntactically valid MUST be refused.
                    "MT-PRIORITY" => value is not null && PriorityValue().IsMatch(value)
                                         ? null
                                         : "5.5.4 Invalid MT-PRIORITY value",

                    // RFC 4954 §5: AUTH=mailbox, "A <mailbox> (see Section 4.1.2 of [SMTP]) [...] or
                    // the two character sequence "<>"", encoded inside an xtext; §8: "The decoded
                    // form of the xtext MUST be either a <mailbox> or the two characters "<>"". An
                    // xtext that stands for anything else is a parameter with an invalid value:
                    // 501 (RFC 5321 §4.2.2).
                    "AUTH"        => value is not null && XText().IsMatch(value) && StandsForMailboxOrNone(value)
                                         ? null
                                         : "5.5.4 Invalid AUTH value",

                    _             => $"!5.5.4 Unsupported parameter {keyword}"

                };

                if (error is not null)
                    return error.StartsWith('!')
                               ? new (555, error[1..])
                               : new (501, error);

            }

            return null;

        }


        /// <summary>
        /// Check the parameters of a RCPT command.
        /// </summary>
        /// <param name="Parameters">The parsed parameters.</param>
        /// <param name="ExtendedSmtp">Whether the session began with EHLO.</param>
        /// <param name="Smtputf8">Whether MAIL had SMTPUTF8: an ORCPT of the UTF-8 address type may then be in UTF-8 (RFC 6533 §3).</param>
        public static ESMTPParameterError? ValidateRcpt(IReadOnlyDictionary<String, String?> Parameters,
                                                        Boolean                              ExtendedSmtp,
                                                        Boolean                              Smtputf8   = false)
        {

            foreach (var (keyword, value) in Parameters)
            {

                if (!ExtendedSmtp)
                    return new (555, $"5.5.4 {keyword} not available after HELO");

                switch (keyword)
                {

                    // RFC 3461 §4.1: "NEVER" alone, or a list of SUCCESS, FAILURE, DELAY.
                    case "NOTIFY":
                        var values = (value ?? "").ToUpperInvariant().Split(',');
                        var valid  = values is [ "NEVER" ] ||
                                     (values.Length > 0 && values.All(v => v is "SUCCESS" or "FAILURE" or "DELAY") && values.Distinct().Count() == values.Length);
                        if (!valid)
                            return new (501, "5.5.4 Invalid NOTIFY value");
                        break;

                    // RFC 3461 §4.2: ORCPT=addr-type;xtext
                    case "ORCPT":
                        var match = value is not null ? OriginalRecipient().Match(value) : null;

                        // RFC 6533 §3: "An SMTP server that advertises both the SMTPUTF8 extension
                        // [RFC6531] and the DSN extension [RFC3461] MUST accept a UTF-8 address type
                        // in the ORCPT parameter including 8-bit UTF-8 characters" - in a transaction
                        // that is SMTPUTF8; in another one, utf-8-addr-xtext is ASCII and xtext.
                        var utf8 = Smtputf8 &&
                                   value is not null &&
                                   match is { Success: true } &&
                                   value[..value.IndexOf(';')].Equals("utf-8", StringComparison.OrdinalIgnoreCase) &&
                                   Utf8AddressUnitext().IsMatch(match.Groups[1].Value);

                        // RFC 3461 §4.2: the original recipient address "prior to encoding as
                        // "xtext" MUST consist entirely of printable (graphic and white space)
                        // characters from the US-ASCII [4] repertoire"; §5.1 (b): SHOULD 501.
                        // A control character - CR LF, NUL - is refused, and so is what is not
                        // UTF-8 at all. UTF-8 is not: Postfix writes the "rfc822" type and the
                        // xtext of the UTF-8 octets for a UTF-8 original recipient
                        // ("rfc822;j+C3+B6ran@example"), and RFC 6533 §3 asks a server that
                        // offers SMTPUTF8 and DSN to take a UTF-8 address in an ORCPT.
                        if (!utf8 && (match is null || !match.Success || !XText().IsMatch(match.Groups[1].Value) || !StandsForPrintableUtf8(match.Groups[1].Value)))
                            return new (501, "5.5.4 Invalid ORCPT value");
                        break;

                    default:
                        return new (555, $"5.5.4 Unsupported parameter {keyword}");

                }

            }

            return null;

        }

    }

}
