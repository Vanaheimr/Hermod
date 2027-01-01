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

using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// Who sends the DMARC and TLS reports of this host, as they name it: its domain in A-labels,
    /// however it is configured. RFC 8460 §5.1, of the sender in a filename: "In the case of
    /// Internationalized Domain Names [RFC5891], the domain MUST consist of the Punycode-encoded
    /// A-labels [RFC3492] and not the U-labels". And a report whose MAIL FROM or header fields have
    /// UTF-8 in them goes to no server without SMTPUTF8 (RFC 6531 §3.2), though nothing else in it
    /// needs that.
    /// </summary>
    internal static class ReportSender
    {

        internal static DmarcReportingOptions InSevenBit(DmarcReportingOptions Options)

            => Options with {
                   ReportFromDisplay  = From(Options.ReportFromDisplay),
                   ReportFromAddress  = ArfReport.AsciiMailbox(Options.ReportFromAddress),
                   ReportingDomain    = Idna.ToAscii(Options.ReportingDomain)
               };

        internal static TlsRptReportingOptions InSevenBit(TlsRptReportingOptions Options)

            => Options with {
                   ReportFromDisplay  = From(Options.ReportFromDisplay),
                   ReportFromAddress  = ArfReport.AsciiMailbox(Options.ReportFromAddress),
                   ReportingDomain    = Idna.ToAscii(Options.ReportingDomain),
                   ContactInfo        = Options.ContactInfo.Contains('@') ? ArfReport.AsciiMailbox(Options.ContactInfo) : Options.ContactInfo
               };

        /// <summary>
        /// A mailbox for the From field: the domain in A-labels, and a display name that is not
        /// ASCII in encoded words (RFC 2047 §5 (3)). One in ASCII is returned as it is. A
        /// local-part that is not ASCII stays so: there is no other way to write it.
        /// </summary>
        /// <param name="Mailbox">A mailbox, with or without a display name.</param>
        internal static String From(String Mailbox)
        {

            if (Ascii.IsValid(Mailbox) || MailboxAddress.Parse(Mailbox) is not { } mailbox)
                return Mailbox;

            var address = ArfReport.AsciiMailbox(mailbox.Address);

            return String.IsNullOrWhiteSpace(mailbox.Name)
                       ? address
                       : $"{String.Join(" ", MimeEncoding.Phrase(mailbox.Name))} <{address}>";

        }

    }

}
