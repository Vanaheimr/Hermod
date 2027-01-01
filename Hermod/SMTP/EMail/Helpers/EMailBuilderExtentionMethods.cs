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

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Mail
{

    /// <summary>
    /// Extension methods for e-mail builders.
    /// </summary>
    public static class EMailBuilderExtensionMethods
    {

        #region (private) Base64Lines(Octets)

        /// <summary>
        /// Octets as the lines of a base64 body part: 76 characters each (RFC 2045 §6.8) -
        /// not one line of the whole file, which no line of a message may be (RFC 5322 §2.1.1).
        /// </summary>
        private static String[] Base64Lines(Byte[] Octets)

            => System.Text.Encoding.ASCII.GetString(MimeEncoding.Base64(Octets)).Split("\r\n", StringSplitOptions.RemoveEmptyEntries);

        #endregion

        #region (private) Attachment(Octets, Filename, ContentType, ContentLanguage)

        /// <summary>
        /// The body part of a file: in base64, but for a message.
        /// </summary>
        /// <remarks>
        /// RFC 2046 §5.2.1: "No encoding other than "7bit", "8bit", or "binary" is permitted for
        /// the body of a "message/rfc822" entity". A message that is no UTF-8 cannot be written so
        /// here, where a body is lines of text: it is attached as the file it is.
        /// </remarks>
        private static EMailBodypart Attachment(Byte[]            Octets,
                                                String            Filename,
                                                MailContentTypes  ContentType,
                                                String?           ContentLanguage)
        {

            var message = ContentType == MailContentTypes.message_rfc822
                              ? MessageText(Octets)
                              : null;

            if (ContentType == MailContentTypes.message_rfc822 && message is null)
                ContentType = MailContentTypes.application_octet__stream;

            // text/plain is what the callers say when they say nothing. RFC 2046 §4.1.1: "Use of CR and
            // LF outside of line break sequences is also forbidden" in MIME text, and the charset is
            // UTF-8 - a reader may convert both. What is no such text is "arbitrary binary data"
            // (§4.5.1), and arrives as it is.
            if (ContentType is MailContentTypes.text_plain or MailContentTypes.text_html && !IsText(Octets))
                ContentType = MailContentTypes.application_octet__stream;

            var lines = message?.Split([ "\r\n", "\r", "\n" ], StringSplitOptions.None);

            return new EMailBodypart(
                       ContentTypeBuilder:       AMail => lines is null
                                                              ? new MailContentType(ContentType) { CharSet = "utf-8" }
                                                              : new MailContentType(ContentType),
                       ContentTransferEncoding:  lines is null                                                                          ? "base64"
                                               : lines.Any(line => line.Contains('\0') || System.Text.Encoding.UTF8.GetByteCount(line) > 998) ? "binary"
                                               : lines.All(line => line.All(Char.IsAscii))                                              ? "7bit"
                                               :                                                                                          "8bit",
                       ContentLanguage:          ContentLanguage,
                       Content:                  lines ?? Base64Lines(Octets)
                   ).
                   SetEMailHeader("Content-Disposition", ContentDispositions.attachment.ToString() + "; " + MimeEncoding.Parameter("filename", Filename));

        }

        /// <summary>
        /// Whether the octets are text in UTF-8 as MIME has it: lines that end in CR LF, and no control
        /// characters but for a tab or a form feed.
        /// </summary>
        private static Boolean IsText(Byte[] Octets)
        {

            if (MessageText(Octets) is not { } text)
                return false;

            for (var i = 0; i < text.Length; i++)
            {

                if (text[i] == '\r' && i + 1 < text.Length && text[i + 1] == '\n')
                    i++;

                else if (Char.IsControl(text[i]) && text[i] is not ('\t' or '\f'))
                    return false;

            }

            return true;

        }

        private static String? MessageText(Byte[] Octets)
        {
            try
            {
                return new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(Octets);
            }
            catch (System.Text.DecoderFallbackException)
            {
                return null;
            }
        }

        #endregion


        #region AddAttachment(this MailBuilder, ByteArray, Filename, ContentType = GlobalMIMETypes.text_plain, ContentLanguage = null)

        /// <summary>
        /// Adds the given array of bytes as a file attachment to the given e-mail.
        /// </summary>
        /// <typeparam name="T">The type of the e-mail builder.</typeparam>
        /// <param name="MailBuilder">An e-mail builder.</param>
        /// <param name="ByteArray">An array of bytes as file attachment.</param>
        /// <param name="Filename">The name of the file within the e-mail attachment.</param>
        /// <param name="ContentType">The content type of the file within the e-mail attachment.</param>
        /// <param name="ContentLanguage">The content language of the file within the e-mail attachment.</param>
        public static T AddAttachment<T>(this T            MailBuilder,
                                         Byte[]            ByteArray,
                                         String            Filename,
                                         MailContentTypes  ContentType       = MailContentTypes.text_plain,
                                         String?           ContentLanguage   = null)

            where T : AbstractEMail.Builder

        {

            #region Initial checks

            if (ByteArray.Length == 0)
                throw new ArgumentException("The given byte array name must not be null or empty!", nameof(ByteArray));

            if (Filename.IsNullOrEmpty())
                throw new ArgumentException("The given file name must not be null or empty!", nameof(Filename));

            #endregion

            return MailBuilder.AddAttachment<T>(
                       Attachment(ByteArray, Filename, ContentType, ContentLanguage)
                   );

        }

        #endregion

        #region AddAttachment(this MailBuilder, FileStream, Filename, ContentType = GlobalMIMETypes.text_plain, ContentLanguage = null)

        /// <summary>
        /// Adds the given file as an attachment to the given e-mail.
        /// </summary>
        /// <typeparam name="T">The type of the e-mail builder.</typeparam>
        /// <param name="MailBuilder">An e-mail builder.</param>
        /// <param name="FileStream">The file attachment as a stream of bytes.</param>
        /// <param name="Filename">The name of the file to add.</param>
        /// <param name="ContentType">The content type of the file to add.</param>
        /// <param name="ContentLanguage">The content language of the file to add.</param>
        public static T AddAttachment<T>(this T            MailBuilder,
                                         Stream            FileStream,
                                         String            Filename,
                                         MailContentTypes  ContentType       = MailContentTypes.text_plain,
                                         String?           ContentLanguage   = null)

            where T : AbstractEMail.Builder
        {

            #region Initial checks

            if (Filename.IsNullOrEmpty())
                throw new ArgumentException("The given file name must not be null or empty!", nameof(Filename));

            #endregion

            var memoryStream = new MemoryStream();
            FileStream.CopyTo(memoryStream);

            return MailBuilder.AddAttachment<T>(

                Attachment(memoryStream.ToArray(), Filename, ContentType, ContentLanguage)

            );

        }

        #endregion

        #region AddAttachment(this MailBuilder, FileInfo, ContentType = GlobalMIMETypes.text_plain, ContentLanguage = null)

        /// <summary>
        /// Adds the given file as an attachment to the given e-mail.
        /// </summary>
        /// <typeparam name="T">The type of the e-mail builder.</typeparam>
        /// <param name="MailBuilder">An e-mail builder.</param>
        /// <param name="FileInfo">The file to add.</param>
        /// <param name="ContentType">The content type of the file to add.</param>
        /// <param name="ContentLanguage">The content language of the file to add.</param>
        public static T AddAttachment<T>(this AbstractEMail.Builder  MailBuilder,
                                         FileInfo                    FileInfo,
                                         MailContentTypes            ContentType       = MailContentTypes.text_plain,
                                         String?                     ContentLanguage   = null)

            where T : AbstractEMail.Builder

        {

            #region Initial checks

            if (!FileInfo.Exists)
                throw new ArgumentException("The given file does not exist!", nameof(FileInfo));

            #endregion

            return MailBuilder.AddAttachment<T>(

                Attachment(File.ReadAllBytes(FileInfo.FullName), FileInfo.Name, ContentType, ContentLanguage)

            );

        }

        #endregion

    }

}
