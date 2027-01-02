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

using System.Collections.Concurrent;

using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.SMTP.Server
{

    /// <summary>
    /// Tracks connections and enforces rate limits.
    /// Thread-safe for concurrent access.
    /// </summary>
    public sealed class ConnectionTracker : IDisposable
    {

        private readonly RateLimitConfig _config;
        private readonly ILogger         _logger;

        // Current connections
        private int _totalConnections;
        private readonly ConcurrentDictionary<String, Int32>          _connectionsPerIp   = new();

        // Rate tracking with sliding windows
        private readonly ConcurrentDictionary<String, SlidingWindow>  _connectionRates    = new();
        private readonly ConcurrentDictionary<String, SlidingWindow>  _authAttempts       = new();
        private readonly ConcurrentDictionary<String, SlidingWindow>  _messageRates       = new();

        // Cleanup timer
        private readonly Timer _cleanupTimer;

        public ConnectionTracker(RateLimitConfig config, ILogger logger)
        {
            _config = config;
            _logger = logger;

            // Cleanup old entries every 5 minutes
            _cleanupTimer = new Timer(_ => Cleanup(), null, TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(5));
        }

        /// <summary>
        /// Whether a list of the configuration names an address - as an address: an IPv6 address has
        /// many texts, and "all implementations must accept and be able to handle any legitimate RFC
        /// 4291 format" (RFC 5952).
        /// </summary>
        private static Boolean Names(IReadOnlySet<String> Addresses, System.Net.IPAddress Address)

            => Addresses.Contains(Address.ToString()) ||
               Addresses.Any(text => System.Net.IPAddress.TryParse(text, out var address) && address.Equals(Address));

        /// <summary>
        /// The client an address is counted as. An IPv4 address is one client. An IPv6 host has
        /// all the addresses of its /64 - RFC 4291 §2.5.1: "For all unicast addresses, except those
        /// that start with the binary value 000, Interface IDs are required to be 64 bits long" -,
        /// and may take another for each connection (RFC 8981): its first 64 bits are the client.
        /// A link-local address and one of Teredo (RFC 4380) share those with others, and are
        /// clients of their own.
        /// </summary>
        private static String ClientOf(System.Net.IPAddress Address)
        {

            if (Address.IsIPv4MappedToIPv6)
                return Address.MapToIPv4().ToString();

            if (Address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6 ||
                Address.IsIPv6LinkLocal                                                  ||
                Address.IsIPv6Teredo)
                return Address.ToString();

            var octets = Address.GetAddressBytes();

            if (octets[0] >> 5 == 0)
                return Address.ToString();

            Array.Clear(octets, 8, 8);

            return $"{new System.Net.IPAddress(octets)}/64";

        }

        public int TotalConnections => _totalConnections;
        public int GetConnectionCount(System.Net.IPAddress ip) => _connectionsPerIp.GetValueOrDefault(ClientOf(ip), 0);

        /// <summary>
        /// Check if a new connection is allowed
        /// </summary>
        public RateLimitResult CanConnect(System.Net.IPAddress ip)
        {

            var ipStr = ClientOf(ip);

            // Check blacklist
            if (Names(_config.BlacklistedIps, ip))
            {
                _logger.Log(LogLevel.Warning, $"Blacklisted IP rejected: {ipStr}");
                return RateLimitResult.Blacklisted;
            }

            // Check whitelist (bypass all limits)
            if (Names(_config.WhitelistedIps, ip))
            {
                return RateLimitResult.Allowed;
            }

            // Check total connections
            if (_totalConnections >= _config.MaxTotalConnections)
            {
                _logger.Log(LogLevel.Warning, $"Max total connections reached ({_totalConnections})");
                return RateLimitResult.TooManyConnections;
            }

            // Check per-IP connections
            var ipConnections = _connectionsPerIp.GetValueOrDefault(ipStr, 0);
            if (ipConnections >= _config.MaxConnectionsPerIp)
            {
                _logger.Log(LogLevel.Warning, $"Max connections per IP reached for {ipStr} ({ipConnections})");
                return RateLimitResult.TooManyConnectionsPerIp;
            }

            // Check connection rate
            var window = _connectionRates.GetOrAdd(ipStr, _ => new SlidingWindow(TimeSpan.FromMinutes(1)));
            if (window.Count >= _config.MaxConnectionsPerIpPerMinute)
            {
                _logger.Log(LogLevel.Warning, $"Connection rate exceeded for {ipStr}");
                return RateLimitResult.ConnectionRateExceeded;
            }

            return RateLimitResult.Allowed;

        }

        /// <summary>
        /// Register a new connection
        /// </summary>
        public void RegisterConnection(System.Net.IPAddress ip)
        {

            var ipStr = ClientOf(ip);

            Interlocked.Increment(ref _totalConnections);
            _connectionsPerIp.AddOrUpdate(ipStr, 1, (_, count) => count + 1);

            var window = _connectionRates.GetOrAdd(ipStr, _ => new SlidingWindow(TimeSpan.FromMinutes(1)));
            window.Increment();

        }

        /// <summary>
        /// Unregister a closed connection
        /// </summary>
        public void UnregisterConnection(System.Net.IPAddress ip)
        {

            var ipStr = ClientOf(ip);

            Interlocked.Decrement(ref _totalConnections);
            _connectionsPerIp.AddOrUpdate(ipStr, 0, (_, count) => Math.Max(0, count - 1));

        }

        /// <summary>
        /// Check if AUTH attempt is allowed
        /// </summary>
        public bool CanAttemptAuth(System.Net.IPAddress ip)
        {

            var ipStr = ClientOf(ip);

            if (Names(_config.WhitelistedIps, ip))
                return true;

            var window = _authAttempts.GetOrAdd(ipStr, _ => new SlidingWindow(TimeSpan.FromHours(1)));
            return window.Count < _config.MaxAuthAttemptsPerIpPerHour;

        }

        /// <summary>
        /// Record a failed AUTH attempt
        /// </summary>
        public void RecordAuthFailure(System.Net.IPAddress ip)
        {

            var ipStr = ClientOf(ip);
            var window = _authAttempts.GetOrAdd(ipStr, _ => new SlidingWindow(TimeSpan.FromHours(1)));
            window.Increment();

            _logger.Log(LogLevel.Warning, $"AUTH failure from {ipStr} (attempt {window.Count}/{_config.MaxAuthAttemptsPerIpPerHour})");

        }

        /// <summary>
        /// Check if sending a message is allowed (for unauthenticated senders)
        /// </summary>
        public bool CanSendMessage(System.Net.IPAddress ip, bool isAuthenticated)
        {

            if (isAuthenticated)
                return true; // Authenticated users have per-session limits only

            var ipStr = ClientOf(ip);

            if (Names(_config.WhitelistedIps, ip))
                return true;

            var window = _messageRates.GetOrAdd(ipStr, _ => new SlidingWindow(TimeSpan.FromHours(1)));

            return window.Count < _config.MaxMessagesPerIpPerHour;

        }

        /// <summary>
        /// Record a sent message
        /// </summary>
        public void RecordMessage(System.Net.IPAddress ip)
        {
            var ipStr = ClientOf(ip);
            var window = _messageRates.GetOrAdd(ipStr, _ => new SlidingWindow(TimeSpan.FromHours(1)));
            window.Increment();
        }

        private void Cleanup()
        {

            var now = Timestamp.Now;

            // Clean up expired windows
            foreach (var kvp in _connectionRates)
            {
                if (kvp.Value.IsExpired(now))
                    _connectionRates.TryRemove(kvp.Key, out _);
            }

            foreach (var kvp in _authAttempts)
            {
                if (kvp.Value.IsExpired(now))
                    _authAttempts.TryRemove(kvp.Key, out _);
            }

            foreach (var kvp in _messageRates)
            {
                if (kvp.Value.IsExpired(now))
                    _messageRates.TryRemove(kvp.Key, out _);
            }

            // Clean up IPs with 0 connections
            foreach (var kvp in _connectionsPerIp)
            {
                if (kvp.Value == 0)
                    _connectionsPerIp.TryRemove(kvp.Key, out _);
            }

        }

        public void Dispose()
        {
            _cleanupTimer.Dispose();
        }

    }

}
