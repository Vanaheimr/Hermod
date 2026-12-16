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

using System.Net.Sockets;

using NetAddress = System.Net.IPAddress;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod
{

    /// <summary>
    /// Whom something that comes from an address is counted against - a
    /// connection, a guessed password.
    /// </summary>
    public static class SourceAddress
    {

        #region KeyOf(Address)

        /// <summary>
        /// Whom something from the given address is counted against: the address
        /// itself, an IPv4 address inside an IPv6 one (::ffff:a.b.c.d) as that IPv4
        /// address, and an IPv6 address by its /64 - "2001:db8:1:2::/64". A /64 is
        /// what one host, or one home, has to itself, and it picks any of its
        /// 2^64 addresses at will: counted one by one, they would be no limit.
        /// </summary>
        /// <param name="Address">The address.</param>
        public static String KeyOf(NetAddress Address)
        {

            var address = Address.IsIPv4MappedToIPv6
                              ? Address.MapToIPv4()
                              : Address;

            if (address.AddressFamily == AddressFamily.InterNetworkV6)
            {
                var octets = address.GetAddressBytes();
                Array.Clear(octets, 8, 8);
                return new NetAddress(octets) + "/64";
            }

            return address.ToString();

        }

        #endregion

    }

}
