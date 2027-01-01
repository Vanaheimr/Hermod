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

using System.Globalization;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP
{

    /// <summary>
    /// SMTP transport priority (MT-PRIORITY, RFC 6710): a message priority in the range -9..9,
    /// default 0, where a higher value is more urgent. This is the transport-level priority used for
    /// queue scheduling — distinct from the header-level <c>Importance</c> shown in a mail client.
    /// </summary>
    public static class MtPriority
    {

        /// <summary>
        /// The lowest priority (-9).
        /// </summary>
        public const SByte Min      = -9;

        /// <summary>
        /// The highest priority (9).
        /// </summary>
        public const SByte Max      =  9;

        /// <summary>
        /// The default priority (0).
        /// </summary>
        public const SByte Default  =  0;

        /// <summary>
        /// The EHLO keyword advertising the extension.
        /// </summary>
        public const String Keyword = "MT-PRIORITY";


        /// <summary>
        /// Clamp a value into the valid -9..9 range.
        /// </summary>
        public static SByte Clamp(Int32 value)
            => (SByte) Math.Clamp(value, Min, Max);

        /// <summary>
        /// Parse a single MT-PRIORITY value; returns <see cref="Default"/> if absent or invalid.
        /// </summary>
        /// <remarks>
        /// RFC 6710 §7: priority-value = (["-"] NZDIGIT) / "0" - the ASCII hyphen-minus, read under
        /// the invariant culture: the current one may have another minus sign (U+2212 under sv-SE,
        /// a mark of direction before it under he-IL, fa-IR or ar-SA), and would not read "-3".
        /// </remarks>
        public static SByte Parse(String? value)
            => SByte.TryParse(value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var p) ? Clamp(p) : Default;

        /// <summary>
        /// A priority as RFC 6710 §7 writes it, priority-value = (["-"] NZDIGIT) / "0": with the
        /// ASCII hyphen-minus, whatever the current culture's minus sign - for MAIL and Received.
        /// </summary>
        public static String Format(SByte priority)
            => priority.ToString(CultureInfo.InvariantCulture);

        /// <summary>
        /// Extract the MT-PRIORITY value from a MAIL FROM parameter string (0 if not present).
        /// </summary>
        public static SByte ParseFromMailParams(String parameters)
        {

            foreach (var part in parameters.Split(' ', StringSplitOptions.RemoveEmptyEntries))
                if (part.StartsWith("MT-PRIORITY=", StringComparison.OrdinalIgnoreCase))
                    return Parse(part["MT-PRIORITY=".Length..]);

            return Default;

        }

        /// <summary>
        /// Append "MT-PRIORITY=&lt;n&gt;" to a MAIL FROM command, but only when the remote advertised the
        /// extension - and, unless the message is relayed, a non-default priority was set.
        /// </summary>
        /// <remarks>
        /// <para>
        /// RFC 6710 §4.2: "An MT-PRIORITY parameter with the value determined by the procedure from
        /// Section 4.1 MUST appear in the MAIL FROM command issued when the message is relayed to an
        /// MTA/MDA (Mail Delivery Agent) that also supports the MT-PRIORITY extension" - priority 0
        /// included, §4.1: "By default, each message has priority 0". Without the parameter, the next
        /// hop sets the priority by its own policy, and may raise one this server lowered.
        /// </para>
        /// <para>
        /// A client that submits a message gives no priority it was not asked for: without the
        /// parameter, the MSA "may use its normal policies to set the message's priority" (§4.1).
        /// </para>
        /// </remarks>
        /// <param name="mailFromCommand">The MAIL FROM command so far.</param>
        /// <param name="priority">The priority of the message.</param>
        /// <param name="remoteSupportsMtPriority">Whether the remote advertised MT-PRIORITY.</param>
        /// <param name="relayed">Whether the message is relayed (RFC 6710 §4.2): then the priority goes even when it is 0.</param>
        public static String AppendMailFromParam(String mailFromCommand, SByte priority, Boolean remoteSupportsMtPriority, Boolean relayed = false)
            => remoteSupportsMtPriority && (relayed || priority != Default)
                   ? $"{mailFromCommand} MT-PRIORITY={Format(priority)}"
                   : mailFromCommand;

    }

}
