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

using System.Security.Cryptography;
using System.Text;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    public sealed record DkimConfig
    {
        public required string  Domain          { get; init; }
        public required string  Selector        { get; init; }
        public required string  PrivateKeyPem   { get; init; }
        public          string  Canonicalization{ get; init; } = "relaxed/relaxed";

        /// <summary>
        /// The header fields a signature covers, those of them a message has. RFC 6376 §5.4.1: "The
        /// basic rule for choosing fields to include is to select those fields that constitute the
        /// "core" of the message content", with the common examples these are - a Reply-To that is not
        /// among them can be put in on the way, and the signature holds. RFC 8058 §4: List-Unsubscribe
        /// and List-Unsubscribe-Post "MUST be covered by the signature and included in the "h=" tag",
        /// or nobody offers the one-click unsubscription.
        /// </summary>
        public          string  SignedHeaders   { get; init; } = CoreOfTheMessage;

        internal const String CoreOfTheMessage = "from:reply-to:subject:date:message-id:to:cc:in-reply-to:references:mime-version:content-type:" +
                                                  "resent-date:resent-from:resent-to:resent-cc:" +
                                                  "list-id:list-help:list-unsubscribe:list-unsubscribe-post:list-subscribe:list-post:list-owner:list-archive";
    }

}
