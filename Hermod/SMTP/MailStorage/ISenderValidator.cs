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

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.Server
{

    /// <summary>
    /// What an <see cref="ISenderValidator"/> says about an address a signed-in account
    /// wants to send as.
    /// </summary>
    public enum SenderCheck
    {

        /// <summary>
        /// The address is the account's to send as.
        /// </summary>
        Accept,

        /// <summary>
        /// It is not: MAIL - or the end of data, for an address in the message - is answered
        /// 550 5.7.1 (RFC 6409 §6.1).
        /// </summary>
        NotAllowed,

        /// <summary>
        /// The question cannot be answered right now: 451 4.3.0, and the client tries again
        /// later.
        /// </summary>
        TryLater

    }


    /// <summary>
    /// Decides which addresses an account may send as.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Without one, whoever signed in may send as anybody: as another account of this server,
    /// or as somebody at a domain that is not its own - and the message leaves with this
    /// server's good name, and its DKIM signature. RFC 6409 §6.1: the server MAY "enforce
    /// address syntax and submission rights" - "issue an error response to a MAIL command if
    /// the address in MAIL FROM appears to have insufficient submission rights, or is not
    /// authorized with the authentication used".
    /// </para>
    /// <para>
    /// It is asked about the reverse-path at MAIL, so that a mail program hears at once, and at
    /// the end of data about every mailbox of the From: field - what a reader is shown, and
    /// what DMARC is about - and of the Sender: field. Not about a null reverse-path: a receipt
    /// has one (RFC 8098 §3), and its From: is asked about like any other. A message that is
    /// sent on with Resent- fields keeps the From: of its author, and is refused for it.
    /// </para>
    /// <para>
    /// Only a client that signed in is asked about; mail from other servers is SPF's, DKIM's
    /// and DMARC's to judge. Where an <see cref="IMailSubmission"/> takes the messages of
    /// signed-in clients, that decides, and this is not asked. A validator that throws counts
    /// as <see cref="SenderCheck.TryLater"/>.
    /// </para>
    /// </remarks>
    public interface ISenderValidator
    {

        /// <summary>
        /// Whether the signed-in account may send as the given address.
        /// </summary>
        /// <param name="user">Whom the client signed in as - as the user store accepted it.</param>
        /// <param name="address">A mailbox, local-part "@" domain, as the client wrote it.</param>
        /// <param name="ct">A cancellation token.</param>
        Task<SenderCheck> CheckAsync(String             user,
                                     String             address,
                                     CancellationToken  ct = default);

    }

}
