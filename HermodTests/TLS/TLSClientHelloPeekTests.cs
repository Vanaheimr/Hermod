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

using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;

using NUnit.Framework;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.Tests.TLS
{

    using IPAddress = System.Net.IPAddress;

    /// <summary>
    /// What the ClientHello of a real TLS client says before any TLS stack has
    /// seen it: the server name (RFC 6066) and the application protocols
    /// (RFC 7301) - by which a tls-alpn-01 handshake is told from any other.
    /// </summary>
    [TestFixture]
    public class TLSClientHelloPeekTests
    {

        #region (private) PeekAsync(TargetHost, Protocols)

        /// <summary>
        /// The ClientHello of an SslStream client, as a server reads it.
        /// </summary>
        private static async Task<TLSClientHelloPeek> PeekAsync(String TargetHost, params String[] Protocols)
        {

            using var timeout   = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            using var listener  = new TcpListener(IPAddress.Loopback, 0);

            listener.Start();

            using var tcp       = new TcpClient(AddressFamily.InterNetwork);
            await tcp.ConnectAsync(IPAddress.Loopback, ((System.Net.IPEndPoint) listener.LocalEndpoint).Port, timeout.Token);

            using var accepted  = await listener.AcceptTcpClientAsync(timeout.Token);

            var tls             = new SslStream(tcp.GetStream(), false, (sender, certificate, chain, errors) => true);
            var handshake       = tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
                                                                    TargetHost            = TargetHost,
                                                                    ApplicationProtocols  = Protocols.Length > 0
                                                                                                ? [ .. Protocols.Select(protocol => new SslApplicationProtocol(protocol)) ]
                                                                                                : null,
                                                                    EnabledSslProtocols   = SslProtocols.Tls12 | SslProtocols.Tls13
                                                                }, timeout.Token);

            var clientHello     = await TLSClientHelloPeek.ReadAsync(accepted.GetStream(), timeout.Token);

            // Nobody answers: the client gives up.
            accepted.Close();

            try
            {
                await handshake;
            }
            catch (Exception e) when (e is AuthenticationException or IOException)
            { }

            await tls.DisposeAsync();

            return clientHello;

        }

        #endregion


        [Test]
        public async Task TheServerNameAndTheProtocols_AreRead()
        {

            var clientHello = await PeekAsync("www.example.org", "acme-tls/1", "h2");

            Assert.That(clientHello.ServerName,            Is.EqualTo("www.example.org"));
            Assert.That(clientHello.ApplicationProtocols,  Is.EqualTo(new[] { "acme-tls/1", "h2" }));

        }

        [Test]
        public async Task AReverseName_IsAServerNameLikeAnyOther()
        {

            var clientHello = await PeekAsync("7.2.0.192.in-addr.arpa", "acme-tls/1");

            Assert.That(clientHello.ServerName,            Is.EqualTo("7.2.0.192.in-addr.arpa"));
            Assert.That(clientHello.ApplicationProtocols,  Is.EqualTo(new[] { "acme-tls/1" }));

        }

        [Test]
        public async Task NoNameAndNoProtocols_AreNull()
        {

            var clientHello = await PeekAsync("");

            Assert.That(clientHello.ServerName,            Is.Null);
            Assert.That(clientHello.ApplicationProtocols,  Is.Null);
            Assert.That(clientHello.Bytes,                 Is.Not.Empty, "the ClientHello was read all the same");

        }

    }

}
