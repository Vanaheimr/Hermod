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
using System.Text;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// DSN parameters from MAIL FROM and RCPT TO
    /// </summary>
    public sealed class DsnRequest
    {
        // From MAIL FROM
        public string?      EnvId       { get; set; }   // ENVID=
        public DsnRet?      Ret         { get; set; }                   // null: no RET

        // Per-recipient from RCPT TO
        public DsnNotify?   Notify      { get; set; }                   // null: no NOTIFY
        public string?      OriginalRecipient { get; set; }  // ORCPT=
    }

}
