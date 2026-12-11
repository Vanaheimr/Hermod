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
    /// A subscription to DNS Push Notifications (RFC 8765), as a server tells of it.
    /// </summary>
    /// <param name="ClientIdentity">Who the transport knows the client as - the login of a DNS-over-SSH channel -, or null where it knows nobody.</param>
    /// <param name="RemoteSocket">Where the client is.</param>
    /// <param name="Name">The name subscribed to.</param>
    /// <param name="Type">The record type; <see cref="DNSResourceRecordTypes.Any"/> for all.</param>
    /// <param name="Class">The class; <see cref="DNSQueryClasses.ANY"/> for all.</param>
    public sealed record DNSPushSubscriptionInfo(String?                 ClientIdentity,
                                                 IPSocket                RemoteSocket,
                                                 DNSServiceName          Name,
                                                 DNSResourceRecordTypes  Type,
                                                 DNSQueryClasses         Class)
    {

        /// <inheritdoc/>
        public override String ToString()
            => $"{Name.FullName} {Type} {Class} for {ClientIdentity ?? RemoteSocket.ToString()}";

    }


    /// <summary>
    /// Why a subscription to DNS Push Notifications ended.
    /// </summary>
    public enum DNSPushSubscriptionEndReasons
    {

        /// <summary>
        /// The client sent an UNSUBSCRIBE (RFC 8765 §6.4).
        /// </summary>
        Unsubscribed,

        /// <summary>
        /// Its DSO session ended - the connection, the channel, the server (RFC 8765 §6.7).
        /// </summary>
        SessionEnded

    }


    /// <summary>
    /// A SUBSCRIBE was answered: NOERROR, or the error it was refused with.
    /// </summary>
    /// <param name="Timestamp">When.</param>
    /// <param name="Server">The server.</param>
    /// <param name="Subscription">What was asked for, and by whom.</param>
    /// <param name="ResponseCode">The answer.</param>
    /// <param name="Refusal">Why it was refused, in words; null where it was not.</param>
    /// <param name="CancellationToken">An optional cancellation token.</param>
    public delegate Task OnDNSPushSubscribeDelegate         (DateTimeOffset                 Timestamp,
                                                             DNSServer                      Server,
                                                             DNSPushSubscriptionInfo        Subscription,
                                                             DNSResponseCodes               ResponseCode,
                                                             String?                        Refusal,
                                                             CancellationToken              CancellationToken);

    /// <summary>
    /// A subscription that was answered NOERROR ended.
    /// </summary>
    /// <param name="Timestamp">When.</param>
    /// <param name="Server">The server.</param>
    /// <param name="Subscription">What it was, and whose.</param>
    /// <param name="Reason">Why it ended.</param>
    /// <param name="CancellationToken">An optional cancellation token.</param>
    public delegate Task OnDNSPushSubscriptionEndedDelegate (DateTimeOffset                 Timestamp,
                                                             DNSServer                      Server,
                                                             DNSPushSubscriptionInfo        Subscription,
                                                             DNSPushSubscriptionEndReasons  Reason,
                                                             CancellationToken              CancellationToken);


    /// <summary>
    /// The subscriptions of a server's clients, counted per client over all its
    /// sessions, and what the server tells of them.
    /// </summary>
    /// <remarks>
    /// A client is known by its identity where its transport knows it - the login of
    /// a DNS-over-SSH channel -, and counted over every session it has, so that two
    /// channels do not get it twice the limit. One without an identity is counted
    /// per session: two connections from one address may be two clients.
    /// </remarks>
    /// <param name="Server">The server.</param>
    /// <param name="MaxPerClient">How many subscriptions one client may hold; null for no limit.</param>
    internal sealed class DNSPushClients(DNSServer  Server,
                                         Int32?     MaxPerClient)
    {

        #region Data

        private readonly Lock                       gate    = new ();
        private readonly Dictionary<String, Int32>  counts  = new (StringComparer.Ordinal);

        #endregion

        #region Properties

        /// <summary>
        /// How many subscriptions one client may hold; null for no limit.
        /// </summary>
        public Int32?  MaxPerClient  { get; } = MaxPerClient;

        #endregion


        #region TryReserve(ClientIdentity, OfSession)

        /// <summary>
        /// Count one more subscription of a client, where the limit leaves room for it.
        /// </summary>
        /// <param name="ClientIdentity">The client, where it is known.</param>
        /// <param name="OfSession">How many subscriptions the session holds already: what a client without an identity is counted by.</param>
        public Boolean TryReserve(String?  ClientIdentity,
                                  Int32    OfSession)
        {

            if (ClientIdentity is null)
                return MaxPerClient is not Int32 max || OfSession < max;

            lock (gate)
            {

                counts.TryGetValue(ClientIdentity, out var count);

                if (MaxPerClient is Int32 max && count >= max)
                    return false;

                counts[ClientIdentity] = count + 1;

                return true;

            }

        }

        #endregion

        #region Release(ClientIdentity)

        /// <summary>
        /// One subscription of a client fewer.
        /// </summary>
        public void Release(String? ClientIdentity)
        {

            if (ClientIdentity is null)
                return;

            lock (gate)
            {

                if (!counts.TryGetValue(ClientIdentity, out var count))
                    return;

                if (count <= 1)
                    counts.Remove(ClientIdentity);
                else
                    counts[ClientIdentity] = count - 1;

            }

        }

        #endregion

        #region CountOf(ClientIdentity)

        /// <summary>
        /// How many subscriptions a client known by its identity holds, over all its sessions.
        /// </summary>
        public Int32 CountOf(String ClientIdentity)
        {
            lock (gate)
                return counts.TryGetValue(ClientIdentity, out var count) ? count : 0;
        }

        #endregion


        #region Answered(Subscription, ResponseCode, Refusal = null)

        /// <summary>
        /// Tell that a SUBSCRIBE was answered. Not waited for: the session reads on.
        /// </summary>
        public void Answered(DNSPushSubscriptionInfo  Subscription,
                             DNSResponseCodes         ResponseCode,
                             String?                  Refusal   = null)

            => _ = Server.PushSubscribeAnswered(Subscription, ResponseCode, Refusal);

        #endregion

        #region Ended(Subscription, Reason)

        /// <summary>
        /// Tell that a subscription answered NOERROR ended. Not waited for.
        /// </summary>
        public void Ended(DNSPushSubscriptionInfo        Subscription,
                          DNSPushSubscriptionEndReasons  Reason)

            => _ = Server.PushSubscriptionEnded(Subscription, Reason);

        #endregion

    }

}
