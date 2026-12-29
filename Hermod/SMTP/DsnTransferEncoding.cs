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

using org.GraphDefined.Vanaheimr.Hermod.Mail;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// A report of <see cref="DsnGenerator"/> in a form the server of the reverse-path takes.
    /// </summary>
    /// <remarks>
    /// What that server offers is known when it has answered EHLO, not when the report is written. A
    /// message of somebody else is not converted on its way - that would break its signatures -, and
    /// its sender is told when it cannot go on. A report is this host's own, and it is the telling:
    /// it has a null reverse-path, and when it cannot go on, nobody learns that the message was lost
    /// (RFC 5321 §6.1).
    /// </remarks>
    internal static partial class DsnTransferEncoding
    {

        /// <summary>
        /// The report for a server with these extensions; the very same octets where there is nothing
        /// to change.
        /// </summary>
        /// <remarks>
        /// A part the server cannot take is quoted-printable, save one: message/rfc822 allows "No
        /// encoding other than "7bit", "8bit", or "binary"" (RFC 2046 §5.2.1). RFC 6522 §3 has two ways
        /// to return such a message - "re-encoded into a legal 7-bit MIME message", or "the
        /// text/rfc822-headers media type MAY be used to return only the original message headers" -,
        /// and this takes the second: the message as it was is what its sender has.
        /// </remarks>
        /// <param name="Report">A report of DsnGenerator.</param>
        /// <param name="SmtpUtf8">Whether the server offers SMTPUTF8 (RFC 6531).</param>
        /// <param name="EightBitMime">Whether the server offers 8BITMIME (RFC 6152).</param>
        /// <param name="BinaryMime">Whether the server offers BINARYMIME with CHUNKING (RFC 3030).</param>
        internal static Byte[] For(Byte[]   Report,
                                   Boolean  SmtpUtf8,
                                   Boolean  EightBitMime,
                                   Boolean  BinaryMime)
        {

            if (!MessageOctets.Has8Bit(Report) && !MessageOctets.IsBinary(Report))
                return Report;

            // One character per octet, and back the same way.
            var text      = MessageOctets.ToText(Report);
            var headerEnd = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);

            if (headerEnd < 0 || Boundary().Match(text, 0, headerEnd) is not { Success: true } boundary)
                return Report;

            // The header of the report, its parts, and what follows the last delimiter.
            var delimiter = $"\r\n--{boundary.Groups[1].Value}";
            var pieces    = text.Split(delimiter, StringSplitOptions.None);
            var changed   = false;

            for (var i = 1; i < pieces.Length - 1; i++)
                if (Encoded(pieces[i], SmtpUtf8, EightBitMime, BinaryMime) is { } encoded)
                {
                    pieces[i] = encoded;
                    changed   = true;
                }

            return changed
                       ? MessageOctets.ToOctets(String.Join(delimiter, pieces))
                       : Report;

        }


        /// <summary>
        /// A part of the report, from the line break after its delimiter on, in a form the server
        /// takes - or null when it takes the part as it is.
        /// </summary>
        private static String? Encoded(String Part, Boolean SmtpUtf8, Boolean EightBitMime, Boolean BinaryMime)
        {

            var headerEnd = Part.IndexOf("\r\n\r\n", StringComparison.Ordinal);

            if (headerEnd < 0)
                return null;

            var content     = Part[(headerEnd + 4)..];
            var contentType = ContentType().Match(Part, 0, headerEnd).Groups[1].Value;

            // RFC 6533 §4.5: "If the return-path SMTP server does not support SMTPUTF8, then the
            // undeliverable body part and headers MUST be encoded using a 7-bit Content-Transfer-Encoding
            // such as "base64" or "quoted-printable"" - though that server may well take 8-bit text.
            var isReturnedUtf8 = contentType is "message/global" or "message/global-headers";

            Boolean IsTaken(String Content)
            {
                var octets = MessageOctets.ToOctets(Content);
                return (EightBitMime && (SmtpUtf8 || !isReturnedUtf8) || !MessageOctets.Has8Bit(octets)) &&
                       (BinaryMime                                    || !MessageOctets.IsBinary(octets));
            }

            if (IsTaken(content))
                return null;

            switch (contentType)
            {

                // RFC 3464 §2.1: "7bit" "MUST be used".
                case "message/delivery-status":
                    return null;

                case "message/rfc822":

                    var end  = content.IndexOf("\r\n\r\n", StringComparison.Ordinal);

                    contentType = "text/rfc822-headers";
                    content     = end < 0 ? content : content[..end];

                    if (IsTaken(content))
                        return $"\r\nContent-Type: {contentType}\r\n\r\n{content}";

                    break;

            }

            // RFC 6522 §4 for text/rfc822-headers: "if the headers are broken or extended and require
            // encoding to make them legal 7-bit content, they MAY be encoded with quoted-printable".
            return $"\r\nContent-Type: {contentType}{(contentType == "text/plain" ? "; charset=utf-8" : "")}\r\n" +
                    "Content-Transfer-Encoding: quoted-printable\r\n\r\n" +
                    Encoding.ASCII.GetString(MimeEncoding.QuotedPrintable(MessageOctets.ToOctets(content)));

        }


        [GeneratedRegex("^Content-Type: multipart/report;[^\r\n]* boundary=\"([^\"\r\n]+)\"", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
        private static partial Regex Boundary();

        [GeneratedRegex("^Content-Type: ([^;\r\n]+)", RegexOptions.Multiline | RegexOptions.CultureInvariant)]
        private static partial Regex ContentType();

    }

}
