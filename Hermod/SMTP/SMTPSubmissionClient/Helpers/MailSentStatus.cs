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

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    public enum MailSentStatus
    {
        ok,
        InvalidLogin,
        failed,
        InvalidDomainName,
        InvalidRemoteHost,
        NoIPAddressFound,
        MessageSizeExceeded,
        ConnectionClosed,   // the server closed the TCP connection unexpectedly
        Timeout,            // the server stopped responding (read/command timeout)
        UnknownError,
        ExceptionOccurred,
        TLSUnavailable,     // TLS was required (STARTTLS), but not offered, refused, or the handshake failed; nothing was sent in cleartext
        EightBitNotSupported, // the message has 8-bit content and the server does not offer 8BITMIME (RFC 6152 §3); nothing was sent
        PartiallySent,       // the server accepted the message for some recipients and refused the others; SMTPSendResult.Recipients says which
        SmtpUtf8NotSupported, // the message has UTF-8 in an envelope address or in the header and the server does not offer SMTPUTF8 (RFC 6531 §3.2); nothing was sent
        InvalidEnvelopeId,   // the DSN envelope identifier is no ENVID: not printable US-ASCII, or longer than 100 characters as xtext (RFC 3461 §4.4); nothing was sent
        BinaryNotSupported,  // the message has binary data - a line of more than 998 octets, a NUL - and the server does not offer BINARYMIME with CHUNKING (RFC 3030 §3); nothing was sent
        InvalidEnvelopeAddress, // an envelope address has an ASCII control character in it - a CR, an LF, an HT - which RFC 5321 §4.1.2 keeps out of MAIL and RCPT; nothing was sent
        AuthenticationUnavailable // the server could not check the login now (454, RFC 4954 §6): that says nothing of the password; nothing was sent
    }

}
