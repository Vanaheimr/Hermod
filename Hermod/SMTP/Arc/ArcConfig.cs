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

    public sealed record ArcConfig
    {
        public required String  Domain        { get; init; }
        public required String  Selector      { get; init; }
        public required String  PrivateKeyPem { get; init; }

        /// <summary>
        /// The header fields an ARC-Message-Signature covers, those of them a message has - the ones
        /// a DKIM signature does (RFC 8617 §4.1.2, RFC 6376 §5.4.1).
        /// </summary>
        public          String  SignedHeaders { get; init; } = DkimConfig.CoreOfTheMessage;
    }

}
