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

using System.Diagnostics;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// How the queue delivers a message for one of this server's own domains: into the mail
    /// store, as the SMTP server stores what arrives for them - not out through the SMTP client,
    /// to an MX that is this server again.
    /// </summary>
    /// <param name="IsLocalDomain">Whether a domain is one of this server's own.</param>
    /// <param name="Storage">The mail store the SMTP server stores into.</param>
    public sealed record LocalDelivery(Func<String, Boolean>  IsLocalDomain,
                                       IMailStorage           Storage)
    {

        /// <summary>
        /// Store the given message for its recipients, with the Return-Path a final delivery
        /// puts in front (RFC 5321 §4.4) - "&lt;&gt;" for a bounce or a report - in place of any
        /// the message brought along: "exactly one return path SHOULD be present when the
        /// message is delivered", as for a message that arrives over SMTP.
        /// </summary>
        /// <param name="Mail">A queued message for a local domain.</param>
        /// <param name="CancellationToken">A cancellation token.</param>
        public async Task<SendResult> DeliverAsync(QueuedMail         Mail,
                                                   CancellationToken  CancellationToken)
        {

            var clock       = Stopwatch.StartNew();

            var returnPath  = Encoding.UTF8.GetBytes($"Return-Path: <{Mail.EnvelopeFrom}>\r\n");
            var content     = SMTPSession.WithoutReturnPath(Mail.MessageOctets ?? Encoding.UTF8.GetBytes(Mail.MessageContent));

            var stored      = await Storage.StoreAsync(EMailMessage.Parse([ .. returnPath, .. content ]),
                                                       Mail.EnvelopeFrom.Length > 0 ? Mail.EnvelopeFrom : "<>",
                                                       Mail.EnvelopeTo,
                                                       CancellationToken).ConfigureAwait(false);

            return SendResult.Success($"2.0.0 stored here, as {Path.GetFileName(stored)}", "local mail store", clock.Elapsed);

        }

    }

}
