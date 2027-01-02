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
using System.Security.Cryptography;
using System.Globalization;
using System.Text;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.Server
{

    public sealed class FileMailStorage(string basePath, ILogger logger) : IMailStorage
    {

        /// <summary>
        /// The most octets of a Message-ID that go into a file name as they are. A longer one is
        /// cut, and a hash of the whole of it keeps the name its own: NTFS and ext4 take no name
        /// of more than 255 characters or octets, and a Message-ID has no length of its own but
        /// the line's (RFC 5322 §3.6.4, §2.1.1).
        /// </summary>
        internal const Int32 MaxMessageIdOctetsInFileName = 100;

        /// <summary>
        /// Store the message, with what the envelope said in X- fields: one file for the recipients
        /// its To and Cc name, and one of his own for each other recipient.
        /// </summary>
        /// <remarks>
        /// RFC 5321 §7.2: "Especially when more than one RCPT command is present, and in order to
        /// avoid defeating some of the purpose of these mechanisms, SMTP clients and servers SHOULD
        /// NOT copy the full set of RCPT command arguments into the header section, either as part of
        /// trace header fields or as informational or private-extension header fields." Whoever reads
        /// the message would read there who got a blind copy.
        /// </remarks>
        /// <param name="message">The message.</param>
        /// <param name="envelopeFrom">The reverse-path of its envelope.</param>
        /// <param name="envelopeTo">The recipients of its envelope that are delivered here.</param>
        /// <param name="ct">A cancellation token.</param>
        /// <returns>The path of the first file written.</returns>
        public async Task<string> StoreAsync(
            EMailMessage        message,
            string              envelopeFrom,
            IEnumerable<string> envelopeTo,
            CancellationToken   ct = default)
        {

            var written = new List<String>();

            try
            {

                // Every copy is on the disk before the first is a message of the store: a full disk
                // leaves none, and the client, which sends the message again, doubles none.
                foreach (var recipients in CopiesFor(message, envelopeTo))
                    written.Add(await WriteAsync(message, envelopeFrom, recipients, ct).ConfigureAwait(false));

                String? first = null;

                foreach (var temporary in written)
                {
                    var filePath = MoveIntoStore(temporary,
                                                 basePath,
                                                 String.Create(CultureInfo.InvariantCulture, $"{Timestamp.Now:yyyyMMdd_HHmmss_fff}_") + FileNameOf(message.MessageId ?? UUIDv7.Generate().ToString("N")[..16]));
                    logger.Log(LogLevel.Info, $"Stored message: {filePath}");
                    first ??= filePath;
                }

                return first!;

            }
            catch
            {
                foreach (var temporary in written)
                    try { File.Delete(temporary); } catch { }
                throw;
            }

        }


        #region (private static) CopiesFor(Message, EnvelopeTo)

        /// <summary>
        /// Who shares a copy of the message: the recipients its To and Cc fields name, who know of
        /// each other, and each other one alone.
        /// </summary>
        private static IEnumerable<String[]> CopiesFor(EMailMessage Message, IEnumerable<String> EnvelopeTo)
        {

            var recipients  = EnvelopeTo.ToArray();

            if (recipients.Length < 2)
                return [ recipients ];

            var named       = Message.Headers.
                                      Where     (field => field.Key.Equals("To", StringComparison.OrdinalIgnoreCase) ||
                                                          field.Key.Equals("Cc", StringComparison.OrdinalIgnoreCase)).
                                      SelectMany(field => Mail.MailboxAddress.ParseList(field.Value)).
                                      Select    (mailbox => Idna.MailboxKey(mailbox.Address)).
                                      ToHashSet (StringComparer.Ordinal);

            var open        = recipients.Where(recipient =>  named.Contains(Idna.MailboxKey(recipient))).ToArray();
            var blind       = recipients.Where(recipient => !named.Contains(Idna.MailboxKey(recipient)));

            return open.Length > 0
                       ? blind.Select(recipient => new[] { recipient }).Prepend(open)
                       : blind.Select(recipient => new[] { recipient });

        }

        #endregion

        #region (private) WriteAsync(...)

        /// <summary>
        /// Write one copy of the message to the disk, under a name that is no message of the store
        /// yet, and say which.
        /// </summary>
        private async Task<String> WriteAsync(
            EMailMessage      message,
            string            envelopeFrom,
            string[]          envelopeTo,
            CancellationToken ct)
        {
            Directory.CreateDirectory(basePath);

            // Build metadata header (CRLF line endings, independent of host OS). A value is what
            // the server was told - by the client, by DNS, by the message - and goes in as a field
            // body (RFC 5322 §2.2): no line break of its own, folded where it is long.
            var metadata = new StringBuilder();
            void AddHeader(string name, string value) => metadata.Append(HeaderField.Of(name, value));

            AddHeader("X-Envelope-From", envelopeFrom);
            AddHeader("X-Envelope-To",   string.Join(", ", envelopeTo));
            AddHeader("X-Received-At",   $"{message.ReceivedAt:O}");

            if (message.Verification is not null)
            {
                var v = message.Verification;
                AddHeader("X-SPF-Result",   $"{v.Spf}");
                AddHeader("X-DKIM-Result",  $"{v.Dkim}");
                AddHeader("X-DMARC-Result", $"{v.Dmarc}");
                if (v.SpfRecord is not null)
                    AddHeader("X-SPF-Record", v.SpfRecord);
                if (v.DkimDetails is not null)
                    AddHeader("X-DKIM-Details", v.DkimDetails);
                if (v.DmarcPolicy is not null)
                    AddHeader("X-DMARC-Policy", v.DmarcPolicy);
                if (v.MxRecords.Length > 0)
                    AddHeader("X-MX-Records", string.Join(", ", v.MxRecords));
            }

            // The metadata as UTF-8 without BOM, followed by the message exactly as it arrived: an
            // 8-bit body that is not UTF-8 must not come out of the store as U+FFFD. It goes behind
            // the Return-Path, which the delivery server puts "at the beginning of the mail data"
            // (RFC 5321 §4.4) - or first, for a message without one.
            var metadataBytes = Encoding.UTF8.GetBytes(metadata.ToString());
            var messageBytes  = message.GetBytes();
            var at            = EndOfReturnPath(messageBytes);
            var fullMessage   = new Byte[metadataBytes.Length + messageBytes.Length];
            messageBytes.AsSpan(0, at).CopyTo(fullMessage);
            metadataBytes.CopyTo(fullMessage, at);
            messageBytes.AsSpan(at).CopyTo(fullMessage.AsSpan(at + metadataBytes.Length));

            // It is written under another name, and is a message of the store when it is whole and on
            // the disk. RFC 5321 §6.1: a server that has said 250 "MUST NOT lose the message for
            // frivolous reasons, such as because the host later crashes" - and a part of a message,
            // left by a write that was broken off, is none. The name begins with a dot and ends in
            // .tmp: no "*.eml" ever lists it.
            var temporary = Path.Combine(basePath, $".{Timestamp.Now:yyyyMMdd_HHmmss_fff}_{Guid.NewGuid():N}.tmp");

            try
            {

                await using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    await file.WriteAsync(fullMessage, ct);
                    await file.FlushAsync(ct);
                    file.Flush(flushToDisk: true);
                }

                return temporary;

            }
            catch
            {
                try { File.Delete(temporary); } catch { }
                throw;
            }

        }

        #endregion

        #region (internal static) MoveIntoStore(Temporary, Directory, Name)

        /// <summary>
        /// Give a copy that is written the name of a message of the store.
        /// </summary>
        /// <param name="Temporary">The path of the copy.</param>
        /// <param name="Directory">The directory of the store.</param>
        /// <param name="Name">The name it is to have, without its ".eml".</param>
        /// <returns>The path it has now: with a number when the name was taken.</returns>
        internal static String MoveIntoStore(String Temporary, String Directory, String Name)
        {

            var filePath = Path.Combine(Directory, $"{Name}.eml");

            // One message can be stored more than once in the same millisecond - a copy for each
            // ORCPT, with its own Original-Recipient field (RFC 8098 §2.3), and for each blind
            // recipient - and a copy must not overwrite the one before: a file that is there already
            // gets a number.
            for (var number = 1; ; number++)
            {

                // File.Move(..., overwrite: false) is one step on Windows alone. Elsewhere .NET looks
                // whether the name is taken, and renames after it: of two copies that looked at the
                // same time the second replaced the first, and both were said to be stored. So the
                // name is reserved there first, which O_EXCL does in one step, for other processes
                // as well, by a file that no "*.eml" lists and that is gone when the copy is in its
                // place.
                var reservation = Path.Combine(Directory, $".{Path.GetFileName(filePath)}.tmp");

                try
                {

                    using var reserved = OperatingSystem.IsWindows()
                                             ? null
                                             : new FileStream(reservation, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose);

                    File.Move(Temporary, filePath, overwrite: false);
                    return filePath;

                }
                catch (IOException exception) when (number < 1000 && IsNameTaken(exception))
                {
                    filePath = Path.Combine(Directory, $"{Name}_{number}.eml");
                }
            }

        }

        #endregion


        #region (private static) IsNameTaken(Exception)

        /// <summary>
        /// Whether a file could not be made or moved because there is one of that name.
        /// </summary>
        /// <remarks>
        /// The exception says it, and the directory no longer does: between the failure and a
        /// look whether the name or its reservation is there, the other copy can have been moved
        /// and its reservation be gone. Neither was seen then, a name that was merely taken was
        /// an error, and the client was told 451 for a message the store had room for.
        /// </remarks>
        private static Boolean IsNameTaken(IOException Exception)

            => OperatingSystem.IsWindows()
                   ? Exception.HResult is unchecked((Int32) 0x80070050) or     // ERROR_FILE_EXISTS
                                          unchecked((Int32) 0x800700B7)        // ERROR_ALREADY_EXISTS
                   : Exception.HResult == 17;                                  // EEXIST, on Linux as on macOS

        #endregion

        #region (internal static) EndOfReturnPath(Message)

        /// <summary>
        /// Where the Return-Path field the message begins with ends, its CR LF included - or 0
        /// when it does not begin with one.
        /// </summary>
        internal static Int32 EndOfReturnPath(ReadOnlySpan<Byte> Message)
        {

            var name = "Return-Path:"u8;

            if (Message.Length < name.Length || !Ascii.EqualsIgnoreCase(Message[..name.Length], name))
                return 0;

            var start = 0;

            while (true)
            {

                var eol = Message[start..].IndexOf("\r\n"u8);
                if (eol < 0)
                    return 0;

                start += eol + 2;

                // A folded field goes on in a line that begins with white space.
                if (start >= Message.Length || Message[start] is not ((Byte) ' ' or (Byte) '\t'))
                    return start;

            }

        }

        #endregion

        #region (internal static) FileNameOf(MessageId)

        /// <summary>
        /// The part of a file name that names the message: its Message-ID, without what no file
        /// name may have - and, when it is longer than <see cref="MaxMessageIdOctetsInFileName"/>
        /// octets, its beginning and a hash of the whole of it.
        /// </summary>
        internal static String FileNameOf(String MessageId)
        {

            var name = SanitizeFileName(MessageId);

            if (Encoding.UTF8.GetByteCount(name) <= MaxMessageIdOctetsInFileName)
                return name;

            var hash   = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(MessageId)))[..16];
            var prefix = new StringBuilder();
            var octets = 0;

            foreach (var rune in name.EnumerateRunes())
            {
                octets += rune.Utf8SequenceLength;
                if (octets > MaxMessageIdOctetsInFileName - hash.Length - 1)
                    break;
                prefix.Append(rune.ToString());
            }

            return $"{prefix}_{hash}";

        }

        #endregion

        private static string SanitizeFileName(string name)
        {
            var invalid = Path.GetInvalidFileNameChars();
            return string.Join("_", name.Split(invalid, StringSplitOptions.RemoveEmptyEntries));
        }

    }

}
