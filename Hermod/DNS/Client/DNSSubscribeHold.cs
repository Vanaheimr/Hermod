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

namespace org.GraphDefined.Vanaheimr.Hermod.DNS
{

    /// <summary>
    /// The SUBSCRIBEs a server turned down hold back every further SUBSCRIBE to it for
    /// their retry delay - RFC 8765 §6.2.2: "For RCODE = 9 (NOTAUTH), the time delay
    /// applies to requests for other names falling within the same zone. [...] For all
    /// other RCODEs, the time delay applies to all subsequent requests to this server."
    /// One per server, kept with its DSO channel: it outlives the connection, and every
    /// DNS Push client that subscribes there.
    /// </summary>
    /// <remarks>
    /// REFUSED holds back the refused subscription alone. The white paper "DNS Push for
    /// OCPP" refuses one name at a time - a name the login may not resolve, one beyond
    /// <c>maxSubscriptions</c> (section 5.2, T11 and T12) - and the other names of the
    /// station are to be subscribed all the same; held back for the server's delay, a single
    /// name the station may not have would keep every other one from being pushed.
    /// </remarks>
    internal sealed class DNSSubscribeHold
    {

        #region Data

        private readonly Object            sync = new ();
        private          Int64             until;
        private          DNSResponseCodes  responseCode;

        #endregion

        #region Current

        /// <summary>
        /// Until when, and for which RCODE, further SUBSCRIBEs wait; null where they do not.
        /// </summary>
        public (DateTimeOffset Until, DNSResponseCodes ResponseCode)? Current
        {
            get
            {
                lock (sync)
                {

                    var left = until - Environment.TickCount64;

                    return left > 0
                               ? (DateTimeOffset.UtcNow.AddMilliseconds(left), responseCode)
                               : null;

                }
            }
        }

        #endregion

        #region Hold(Delay, ResponseCode)

        /// <summary>
        /// A SUBSCRIBE was turned down with the given RCODE: hold back every further one for
        /// the given delay, unless an earlier refusal holds them back longer already.
        /// </summary>
        /// <param name="Delay">The server's Retry Delay, or the default for the RCODE.</param>
        /// <param name="ResponseCode">The RCODE; NOTAUTH holds back nothing here, as its delay is the zone's, and REFUSED nothing, as it is the name's.</param>
        public void Hold(TimeSpan          Delay,
                         DNSResponseCodes  ResponseCode)
        {

            if (ResponseCode is DNSResponseCodes.NoError or DNSResponseCodes.NotAuthorized or DNSResponseCodes.Refused)
                return;

            var tick = Environment.TickCount64 + (Int64) Math.Ceiling(Math.Max(0, Delay.TotalMilliseconds));

            lock (sync)
            {
                if (tick > until)
                {
                    until         = tick;
                    responseCode  = ResponseCode;
                }
            }

        }

        #endregion

    }

}
