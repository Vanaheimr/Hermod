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
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Channels;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    public sealed class QueuedMail
    {

        // Constructed only inside this library (via MailSender or the internal report/relay paths);
        // external callers must go through MailSender with a typed EMail/EMailEnvelop instead of
        // hand-crafting a raw message string. [JsonConstructor] keeps FileMailQueue persistence working.
        [JsonConstructor]
        internal QueuedMail() { }

        public required String    Id                { get; init; }
        public required String    EnvelopeFrom      { get; init; }
        public required String[]  EnvelopeTo        { get; init; }
        public required String    MessageContent    { get; init; }

        // The message as the octets it is - when it was given as octets: relayed as it arrived, an 8-bit
        // body in a charset other than UTF-8 included. Then this is what is signed and sent, and
        // MessageContent - its UTF-8 decoding - is only there to be read.
        public Byte[]?            MessageOctets     { get; init; }
        public required String    TargetDomain      { get; init; }
        public DateTimeOffset     QueuedAt          { get; init; }  = Timestamp.Now;
        public DateTimeOffset     NextRetry         { get; set;  }  = Timestamp.Now;
        public UInt16             RetryCount        { get; set;  }  = 0;
        public String?            LastError         { get; set;  }
        public QueueItemStatus    Status            { get; set;  }  = QueueItemStatus.Pending;
        public DateTimeOffset?    DeliveredAt       { get; set;  }
        public String?            RemoteMx          { get; set;  }
        public String?            RemoteResponse    { get; set;  }
        /// <summary>
        /// When its sender was told that it is late (RFC 3461 §5.2.5) - once, whoever keeps the
        /// queue by then. Null: not yet.
        /// </summary>
        public DateTimeOffset?    DelayReportedAt   { get; set;  }
        public Boolean            RequireTls        { get; init; } = false;  // RFC 8689

        // Whether its sender said that it needs SMTPUTF8 (RFC 6531 §3.6: the parameter "asserts that a
        // message is an internationalized message or the message being sent needs the SMTPUTF8 support"):
        // MAIL had the parameter, or - for a message of our own (MailSender) - it does need it.
        public Boolean            SmtpUtf8          { get; init; } = false;

        // Whether it is a report of this host on another message (BounceHandler): it goes to a server
        // that takes less than it needs in another form (DsnTransferEncoding), as no message of anybody
        // else does.
        public Boolean            IsReport          { get; init; } = false;

        // Whether it is a TLS report of this host (TlsRptReportService): the sessions it goes by are in
        // no TLS report (RFC 8460 §3).
        public Boolean            IsTlsReport       { get; init; } = false;

        // DSN request (RFC 3461) attached by the sender; carried onto the outbound MAIL FROM / RCPT TO
        // (if the remote advertises DSN) and used to decide whether to emit a success DSN on delivery.
        public DsnNotify          Notify            { get; init; } = DsnNotify.Never;
        public DsnRet?            Ret               { get; init; }          // null: no RET was given
        public String?            EnvId             { get; init; }

        // Transport priority (MT-PRIORITY, RFC 6710): -9..9, higher is more urgent. Used to order the
        // queue and re-emitted on the outbound MAIL FROM when the next hop advertises MT-PRIORITY.
        public SByte              Priority          { get; init; } = 0;

        // DSN per recipient (RFC 3461 §5.2.1): NOTIFY and ORCPT belong to each RCPT, not to the
        // message, and a relaying MTA must pass them on as received. Empty for mail that was not
        // relayed (MailSender), which keeps using Notify above for every recipient.
        public RecipientDsn[]     RecipientDsns     { get; init; } = [];

    }

}
