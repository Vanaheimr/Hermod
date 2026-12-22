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

using System.Security.Authentication;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod
{

    /// <summary>
    /// What Hermod's TLS clients speak where nobody told them.
    /// </summary>
    public static class TLSDefaults
    {

        /// <summary>
        /// The TLS protocols a client offers unless it is told others: TLS 1.3
        /// alone, and on macOS TLS 1.2 as well.
        /// </summary>
        /// <remarks>
        /// SslStream has no TLS 1.3 on macOS: it runs on Apple's Secure
        /// Transport, which ends at TLS 1.2, and asked for TLS 1.3 alone it
        /// fails before the first byte is sent. An application there may switch
        /// .NET to Apple's Network.framework (System.Net.Security.UseNetworkFramework),
        /// which speaks TLS 1.3 as a client - that is why TLS 1.3 is offered
        /// there, too, and taken where both sides have it.
        ///
        /// A client that is told to speak TLS 1.3 alone is not given TLS 1.2 on
        /// any platform: it fails there, and says so.
        /// </remarks>
        public static SslProtocols  ClientProtocols    { get; }
            = ClientProtocolsOn(OperatingSystem.IsMacOS());


        /// <summary>
        /// The TLS protocols a client offers unless it is told others, on macOS
        /// or elsewhere.
        /// </summary>
        /// <param name="MacOS">Whether the client runs on macOS.</param>
        internal static SslProtocols ClientProtocolsOn(Boolean MacOS)

            => MacOS
                   ? SslProtocols.Tls12 | SslProtocols.Tls13
                   : SslProtocols.Tls13;

    }

}
