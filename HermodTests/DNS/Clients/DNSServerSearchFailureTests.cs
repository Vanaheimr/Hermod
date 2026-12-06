/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Hermod <https://www.github.com/Vanaheimr/Hermod>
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
using System.Net.NetworkInformation;

using Microsoft.Extensions.Logging;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.DNS.Clients
{

    /// <summary>
    /// A machine whose network configuration cannot be read: under a systemd unit whose
    /// RestrictAddressFamilies= leaves out AF_NETLINK, .NET cannot list the network interfaces,
    /// and throws. Out of the DNS client's constructor, that took the whole program down at its
    /// start - an SMTP server under systemd, restarted every five seconds. The client is made
    /// without the machine's servers now, and says why.
    /// </summary>
    [TestFixture]
    public class DNSServerSearchFailureTests
    {

        #region (private) Warnings

        private sealed class Warnings : Microsoft.Extensions.Logging.ILogger
        {

            public readonly List<String> Logged = [];

            public IDisposable? BeginScope<TState>(TState State) where TState : notnull
                => null;

            public Boolean IsEnabled(LogLevel LogLevel)
                => true;

            public void Log<TState>(LogLevel LogLevel, EventId EventId, TState State, Exception? Exception, Func<TState, Exception?, String> Formatter)
            {
                if (LogLevel >= LogLevel.Warning)
                    Logged.Add(Formatter(State, Exception));
            }

        }

        #endregion


        [TestCase(AddressFamily.InterNetwork)]
        [TestCase(AddressFamily.InterNetworkV6)]
        public void InterfacesThatCannotBeRead_AreNoServers_AndAWarning(AddressFamily AddressFamily)
        {

            var warnings = new Warnings();

            // What .NET throws on Linux where the process may not open a netlink socket.
            var servers  = DNSClient.DNSServersOfTheMachine(AddressFamily,
                                                            () => throw new NetworkInformationException(97),
                                                            warnings);

            Assert.Multiple(() => {
                Assert.That(servers,          Is.Empty);
                Assert.That(warnings.Logged,  Has.Count.EqualTo(1));
                Assert.That(warnings.Logged,  Has.Some.Contains("could not be read").And.Contains(nameof(NetworkInformationException)));
            });

        }


        [Test]
        public void InterfacesThatCanBeRead_SayNoWarning()
        {

            var warnings = new Warnings();

            DNSClient.DNSServersOfTheMachine(AddressFamily.InterNetwork, NetworkInterface.GetAllNetworkInterfaces, warnings);

            Assert.That(warnings.Logged, Is.Empty);

        }

    }

}
