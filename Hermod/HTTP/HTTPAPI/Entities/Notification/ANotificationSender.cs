/*
 * Copyright (c) 2014-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of HTTPExtAPI <https://www.github.com/Vanaheimr/HTTPExtAPI>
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

using Newtonsoft.Json.Linq;

using Org.BouncyCastle.Bcpg.OpenPgp;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.HTTP.Notifications
{

    public abstract class ANotificationSender : IDisposable,
                                                IAsyncDisposable
    {

        #region Data

        /// <summary>
        /// The default service check interval.
        /// </summary>
        public readonly static TimeSpan       DefaultSendNotificationsEvery   = TimeSpan.FromSeconds(31);


        protected readonly     SemaphoreSlim  SendNotificationsLock           = new (1, 1);
        protected readonly     ITimer         SendNotificationsTimer;

        /// <summary>
        /// Whether this sender made its DNS client itself, and so is the one
        /// to dispose of it. One that was handed in belongs to whoever handed
        /// it in, and may be serving others as well.
        /// </summary>
        private   readonly     Boolean        ownsDNSClient;

        #endregion

        #region Properties

        public HTTPExtAPI HTTPExtAPI { get; }

        /// <summary>
        /// This service can be disabled, e.g. for debugging reasons.
        /// </summary>
        public Boolean DisableSendNotifications { get; set; }

        #region FlushNotificationsEvery

        protected UInt32 sendNotificationsEvery;

        public TimeSpan FlushNotificationsEvery
        {

            get
            {
                return TimeSpan.FromSeconds(sendNotificationsEvery);
            }

            set
            {
                sendNotificationsEvery = (UInt32) value.TotalSeconds;
            }

        }

        #endregion


        public DateTimeOffset LatestNotificationTimestamp { get; private set; }

        /// <summary>
        /// The attached DNS service.
        /// </summary>
        public IDNSClient DNSClient { get; }

        #endregion

        #region Constructor(s)

        protected ANotificationSender(HTTPExtAPI        HTTPExtAPI,
                                      TimeSpan?          SendNotificationsEvery     = null,
                                      Boolean            DisableSendNotifications   = false,
                                      PgpPublicKeyRing?  PublicKeyRing              = null,
                                      PgpSecretKeyRing?  SecretKeyRing              = null,
                                      IDNSClient?         DNSClient                  = null,
                                      TimeProvider?      TimeProvider               = null)
        {

            this.HTTPExtAPI                   = HTTPExtAPI;
            this.DisableSendNotifications     = DisableSendNotifications;

            this.sendNotificationsEvery       = (UInt32) (SendNotificationsEvery.HasValue
                                                    ? SendNotificationsEvery.Value. TotalSeconds
                                                    : DefaultSendNotificationsEvery.TotalSeconds);

            // The schedule is kept in whole seconds. Handed to the timer as it
            // was, a UInt32, it took the overload that counts milliseconds: 31
            // seconds came to 31 milliseconds, about 32 callbacks a second on
            // the thread pool for as long as the sender lived.
            this.SendNotificationsTimer       = (TimeProvider ?? System.TimeProvider.System).CreateTimer(
                                                    SendNotifications,
                                                    null,
                                                    FlushNotificationsEvery,
                                                    FlushNotificationsEvery
                                                );

            this.LatestNotificationTimestamp  = DateTimeOffset.MinValue;
            this.ownsDNSClient                = DNSClient is null;
            this.DNSClient                    = DNSClient ?? new DNSClient();

        }

        #endregion


        #region (timer) SendNotifications(State)

        private void SendNotifications(Object? State)
        {
            if (!DisableSendNotifications)
                _ = SendNotifications2(State);
        }

        private async Task SendNotifications2(Object? State)
        {

            var lockTaken = false;

            try
            {

                lockTaken = await SendNotificationsLock.WaitAsync(0).ConfigureAwait(false);

                if (lockTaken)
                {

                    //var NotificationMessages  = HTTPExtAPI.NotificationMessages.
                    //                                     Where (notificationMessage => notificationMessage.Timestamp > LatestNotificationTimestamp).
                    //                                     ToArray();

                    //if (NotificationMessages.Length > 0)
                    //{

                    //    LatestNotificationTimestamp  = NotificationMessages.
                    //                                       Max   (notificationMessage => notificationMessage.Timestamp);

                    //    await SendNotifications(NotificationMessages.
                    //                                       Select(notificationMessage => notificationMessage.Value));

                    //}

                }

            }
            catch (ObjectDisposedException)
            {
            }
            catch (Exception e)
            {

                while (e.InnerException is not null)
                    e = e.InnerException;

                //DebugX.LogT(GetType().Name + ".SendNotifications '" + Id + "' led to an exception: " + e.Message + Environment.NewLine + e.StackTrace);

                //OnWWCPCPOAdapterException?.Invoke(Timestamp.Now,
                //                                  this,
                //                                  e);

            }

            finally
            {

                if (lockTaken)
                {
                    try
                    {
                        SendNotificationsLock.Release();
                    }
                    catch (ObjectDisposedException)
                    {
                    }
               //     DebugX.LogT("SendNotificationsLock released!");
                }

                else
                    DebugX.LogT("SendNotificationsLock exited!");

            }

        }

        #endregion


        public abstract Task SendNotifications(IEnumerable<JObject> JSONData);


        #region Dispose/Async()

        /// <summary>
        /// Stop the timer, once a callback that is running has returned, and
        /// dispose of the DNS client where this sender made it. The timer calls
        /// an instance method, so it kept the sender alive, and ticking, for as
        /// long as the process ran. A DNS client that was handed in is left to
        /// whoever handed it in.
        /// </summary>
        public virtual async ValueTask DisposeAsync()
        {

            await SendNotificationsTimer.DisposeAsync().ConfigureAwait(false);

            if (ownsDNSClient)
                await DNSClient.DisposeAsync().ConfigureAwait(false);

            GC.SuppressFinalize(this);

        }

        /// <summary>
        /// Stop the timer, without waiting for a callback that is running, and
        /// dispose of the DNS client where this sender made it.
        /// </summary>
        public virtual void Dispose()
        {

            SendNotificationsTimer.Dispose();

            if (ownsDNSClient)
                DNSClient.Dispose();

            GC.SuppressFinalize(this);

        }

        #endregion


    }

}
