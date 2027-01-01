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
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using org.GraphDefined.Vanaheimr.Hermod.Sockets;
using org.GraphDefined.Vanaheimr.Hermod.TCP;

#endregion

namespace org.GraphDefined.Vanaheimr.Hermod.ACME
{

    using IPAddress = System.Net.IPAddress;

    /// <summary>
    /// Answers tls-alpn-01 challenges (RFC 8737): to a TLS handshake on port
    /// 443 that asks for the name to be proven and offers the application
    /// protocol "acme-tls/1", it shows a self-signed certificate for that name
    /// alone, with the digest of the key authorization in a critical
    /// acmeIdentifier extension.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Port 443, while a challenge is open.</b> Made with an end point - by
    /// default port 443 of every address, IPv4 and IPv6 - the responder listens
    /// there from the first challenge prepared to the last one cleaned up, and
    /// not a moment longer: as certbot and lego do it "standalone". On Linux a
    /// port below 1024 takes CAP_NET_BIND_SERVICE, or a lower
    /// net.ipv4.ip_unprivileged_port_start.
    /// </para>
    /// <para>
    /// <b>A TLS server that is there already</b> - the HTTPS server of the
    /// name, say - cannot share its port. It takes a responder made by
    /// <see cref="WithoutListener"/>. Hermod's own (<c>HTTPServer</c> and every
    /// other TCP server, <c>HTTP2Server</c>) are given it as their
    /// <c>TLSALPN01Responder</c>, and do the rest. Any other reads the
    /// ClientHello first (<see cref="TLSClientHelloPeek"/> says the server
    /// name and the application protocols), and hands a handshake that
    /// offers <see cref="ApplicationProtocol"/> to <see cref="AnswerAsync"/> -
    /// or shows the certificate of <see cref="TryGetCertificate"/> itself,
    /// negotiating "acme-tls/1".
    /// </para>
    /// <para>
    /// <b>Names and addresses, no wildcards.</b> A DNS name is asked for by
    /// itself; an IP address (RFC 8738, section 6) by its reverse name, as
    /// "4.3.2.1.in-addr.arpa", for SNI takes no addresses - and the
    /// certificate names the address. A wildcard is proven through DNS only,
    /// as with http-01.
    /// </para>
    /// <para>
    /// <b>Everything else is left unanswered.</b> A connection that does not
    /// offer "acme-tls/1", or asks for a name without an open challenge, is
    /// closed without a word: the validation certificate is for the
    /// certificate authority alone (RFC 8737, section 3), and this listener
    /// has nothing else to show.
    /// </para>
    /// </remarks>
    public sealed class TLSALPN01ChallengeResponder : IACMEChallengeResponder,
                                                      IAsyncDisposable
    {

        #region Data

        /// <summary>
        /// The application protocol of the validation handshake (RFC 8737, section 4).
        /// </summary>
        public const String  ApplicationProtocol  = "acme-tls/1";

        /// <summary>
        /// id-pe-acmeIdentifier (RFC 8737, section 3): the extension with the
        /// digest of the key authorization.
        /// </summary>
        public const String  ACMEIdentifierOID    = "1.3.6.1.5.5.7.1.31";

        private sealed record Answer(String                        Token,
                                     String                        ServerName,
                                     X509Certificate2              Certificate,
                                     SslStreamCertificateContext   Context,
                                     TaskCompletionSource          Given);

        private readonly ConcurrentDictionary<String, Answer>  byServerName  = new (StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<String, Answer>  byToken       = new (StringComparer.Ordinal);
        private readonly SemaphoreSlim                         listenerLock  = new (1, 1);

        private TcpListener?              listener;
        private CancellationTokenSource?  listening;
        private Task?                     acceptLoop;
        private Int32                     answered;
        private Int32                     refused;

        #endregion

        #region Properties

        /// <inheritdoc/>
        public String       ChallengeType
            => "tls-alpn-01";

        /// <summary>
        /// Where it listens while a challenge is open; null for a responder
        /// whose challenges another TLS server answers (<see cref="WithoutListener"/>).
        /// </summary>
        public IPEndPoint?  EndPoint            { get; }

        /// <summary>
        /// Where it listens right now - with the port the system chose for a
        /// port 0; null while no challenge is open.
        /// </summary>
        public IPEndPoint?  LocalEndPoint       { get; private set; }

        /// <summary>
        /// How long a connection may take to say what it asks for and to
        /// complete its handshake.
        /// </summary>
        public TimeSpan     HandshakeTimeout    { get; }

        /// <summary>
        /// How many challenges are open.
        /// </summary>
        public Int32        Open
            => byToken.Count;

        /// <summary>
        /// How many validation handshakes were completed.
        /// </summary>
        public Int32        Answered
            => Volatile.Read(ref answered);

        /// <summary>
        /// How many connections were closed unanswered: no "acme-tls/1", no
        /// open challenge for the name, or a handshake that did not complete.
        /// </summary>
        public Int32        Refused
            => Volatile.Read(ref refused);

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Answer tls-alpn-01 challenges on the given end point, while a
        /// challenge is open.
        /// </summary>
        /// <param name="EndPoint">Where to listen; port 443 of every address, IPv4 and IPv6, by default.</param>
        /// <param name="HandshakeTimeout">How long a connection may take; 10 seconds by default.</param>
        public TLSALPN01ChallengeResponder(IPEndPoint?  EndPoint           = null,
                                           TimeSpan?    HandshakeTimeout   = null)

            : this(EndPoint ?? new IPEndPoint(IPAddress.IPv6Any, 443),
                   HandshakeTimeout,
                   Listen: true)

        { }

        private TLSALPN01ChallengeResponder(IPEndPoint?  EndPoint,
                                            TimeSpan?    HandshakeTimeout,
                                            Boolean      Listen)
        {

            if (HandshakeTimeout <= TimeSpan.Zero)
                throw new ArgumentOutOfRangeException(nameof(HandshakeTimeout), HandshakeTimeout, "A handshake needs some time.");

            this.EndPoint          = Listen ? EndPoint : null;
            this.HandshakeTimeout  = HandshakeTimeout ?? TimeSpan.FromSeconds(10);

        }

        #endregion

        #region (static) WithoutListener()

        /// <summary>
        /// A responder that listens nowhere: its certificates are shown by a
        /// TLS server of the caller's, through <see cref="TryGetCertificate"/>.
        /// </summary>
        public static TLSALPN01ChallengeResponder WithoutListener()

            => new (null, null, Listen: false);

        #endregion


        #region CanAnswer(Identifier, Wildcard)

        /// <inheritdoc/>
        public Boolean CanAnswer(ACMEIdentifier  Identifier,
                                 Boolean         Wildcard)

            => !Wildcard &&
               (Identifier.Type == "dns" ||
                (Identifier.Type == "ip" && IPAddress.TryParse(Identifier.Value, out _)));

        #endregion

        #region PrepareAsync(Challenge, CancellationToken)

        /// <inheritdoc/>
        public async Task PrepareAsync(ACMEChallengeTask  Challenge,
                                       CancellationToken  CancellationToken)
        {

            var certificate  = CreateValidationCertificate(Challenge);
            var answer       = new Answer(
                                   Challenge.Token,
                                   ServerNameOf(Challenge.Identifier),
                                   certificate,
                                   SslStreamCertificateContext.Create(certificate, additionalCertificates: null, offline: true),
                                   new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)
                               );

            await listenerLock.WaitAsync(CancellationToken).ConfigureAwait(false);

            try
            {

                byToken     [answer.Token]       = answer;
                byServerName[answer.ServerName]  = answer;

                if (EndPoint is not null && listener is null)
                    StartListening(EndPoint);

            }
            catch
            {
                Withdraw(answer);
                throw;
            }
            finally
            {
                listenerLock.Release();
            }

        }

        #endregion

        #region AwaitValidationAsync(Challenge, CancellationToken)

        /// <summary>
        /// Completes once the certificate of the challenge was shown in a
        /// handshake that negotiated "acme-tls/1" - by the listener, or by
        /// <see cref="TryGetCertificate"/> to another TLS server.
        /// </summary>
        public Task AwaitValidationAsync(ACMEChallengeTask  Challenge,
                                         CancellationToken  CancellationToken)

            => byToken.TryGetValue(Challenge.Token, out var answer)
                   ? answer.Given.Task.WaitAsync(CancellationToken)
                   : Task.CompletedTask;

        #endregion

        #region CleanUpAsync(Challenge, CancellationToken)

        /// <inheritdoc/>
        public async Task CleanUpAsync(ACMEChallengeTask  Challenge,
                                       CancellationToken  CancellationToken)
        {

            // Cleaned up whether or not the caller has given up meanwhile: a
            // listener left on port 443 would be worse than a late return.
            await listenerLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);

            try
            {

                if (byToken.TryGetValue(Challenge.Token, out var answer))
                    Withdraw(answer);

                if (byToken.IsEmpty)
                    await StopListeningAsync().ConfigureAwait(false);

            }
            finally
            {
                listenerLock.Release();
            }

        }

        #endregion


        #region (static) IsValidation(ClientHello)

        /// <summary>
        /// Whether a ClientHello is that of a tls-alpn-01 validation: it offers
        /// <see cref="ApplicationProtocol"/>. Nobody else does (RFC 8737,
        /// section 4) - and such a connection is for <see cref="AnswerAsync"/>,
        /// not for the server's own protocol.
        /// </summary>
        /// <param name="ClientHello">The ClientHello, as it was read.</param>
        public static Boolean IsValidation(TLSClientHelloPeek ClientHello)

            => ClientHello.ApplicationProtocols?.Contains(ApplicationProtocol) == true;

        #endregion

        #region AnswerAsync(ClientHello, Connection, CancellationToken = default)

        /// <summary>
        /// Answer the validation handshake of a connection whose ClientHello
        /// was read already - by a TLS server that holds the port, and found
        /// <see cref="IsValidation"/>: the validation certificate is shown, and
        /// "acme-tls/1" negotiated, where the server name has an open
        /// challenge. Nothing follows the handshake (RFC 8737, section 4); the
        /// caller closes the connection, answered or not.
        /// </summary>
        /// <param name="ClientHello">The ClientHello, as it was read.</param>
        /// <param name="Connection">The connection it was read from: what follows the ClientHello. It is left open.</param>
        /// <param name="CancellationToken">A cancellation token; <see cref="HandshakeTimeout"/> bounds the handshake besides.</param>
        /// <returns>Whether the certificate was shown: false for another protocol, a name without an open challenge, and a handshake that did not complete.</returns>
        public async Task<Boolean> AnswerAsync(TLSClientHelloPeek  ClientHello,
                                               Stream              Connection,
                                               CancellationToken   CancellationToken   = default)
        {

            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);

            deadline.CancelAfter(HandshakeTimeout);

            try
            {

                if (!IsValidation(ClientHello)                                 ||
                    ClientHello.ServerName is not String serverName           ||
                    !byServerName.TryGetValue(serverName, out var answer))
                {
                    Interlocked.Increment(ref refused);
                    return false;
                }

                await using var tls = new SslStream(new PrefixedStream(ClientHello.Bytes, Connection, LeaveOpen: true), leaveInnerStreamOpen: false);

                await tls.AuthenticateAsServerAsync(
                          new SslServerAuthenticationOptions {
                              ServerCertificateContext        = answer.Context,
                              ApplicationProtocols            = [ new SslApplicationProtocol(ApplicationProtocol) ],
                              EnabledSslProtocols             = SslProtocols.Tls12 | SslProtocols.Tls13,
                              ClientCertificateRequired       = false,
                              CertificateRevocationCheckMode  = X509RevocationMode.NoCheck,
                              EncryptionPolicy                = EncryptionPolicy.RequireEncryption
                          },
                          deadline.Token
                      ).ConfigureAwait(false);

                if (tls.NegotiatedApplicationProtocol.ToString() != ApplicationProtocol)
                {
                    Interlocked.Increment(ref refused);
                    return false;
                }

                Interlocked.Increment(ref answered);
                answer.Given.TrySetResult();

                return true;

            }
            catch (Exception)
            {
                // A connection from anywhere may end in any way: it is not
                // answered, and nobody waits for it.
                Interlocked.Increment(ref refused);
                return false;
            }

        }

        #endregion

        #region TryGetCertificate(ServerName, out Certificate)

        /// <summary>
        /// The validation certificate for the given server name, while a
        /// challenge for it is open - for a TLS server other than this
        /// responder's to show, in a handshake that negotiates
        /// <see cref="ApplicationProtocol"/>, and in no other.
        /// </summary>
        /// <param name="ServerName">The server name of the ClientHello: a DNS name, or the reverse name of an address.</param>
        /// <param name="Certificate">The certificate, with its key.</param>
        public Boolean TryGetCertificate(String                                     ServerName,
                                         [NotNullWhen(true)] out X509Certificate2?  Certificate)
        {

            if (!byServerName.TryGetValue(ServerName.TrimEnd('.'), out var answer))
            {
                Certificate = null;
                return false;
            }

            answer.Given.TrySetResult();
            Certificate = answer.Certificate;
            return true;

        }

        #endregion

        #region (static) ServerNameOf(Identifier)

        /// <summary>
        /// The server name the certificate authority asks for: the DNS name,
        /// or for an IP address its reverse name (RFC 8738, section 6) - as
        /// "4.3.2.1.in-addr.arpa", or the 32 nibbles of an IPv6 address under
        /// "ip6.arpa".
        /// </summary>
        public static String ServerNameOf(ACMEIdentifier Identifier)
        {

            if (Identifier.Type != "ip" || !IPAddress.TryParse(Identifier.Value, out var address))
                return Identifier.Value.TrimEnd('.').ToLowerInvariant();

            var bytes = address.GetAddressBytes();

            if (address.AddressFamily == AddressFamily.InterNetwork)
                return String.Join('.', bytes.Reverse()) + ".in-addr.arpa";

            var name = new StringBuilder(32 * 2 + 8);

            for (var i = bytes.Length - 1; i >= 0; i--)
                name.Append("0123456789abcdef"[bytes[i] & 0x0F]).Append('.').
                     Append("0123456789abcdef"[bytes[i] >> 4  ]).Append('.');

            return name.Append("ip6.arpa").ToString();

        }

        #endregion

        #region (static) CreateValidationCertificate(Challenge)

        /// <summary>
        /// The certificate that answers the challenge (RFC 8737, section 3):
        /// self-signed, with the name or address to be proven as its only
        /// subject alternative name, and the SHA-256 digest of the key
        /// authorization in a critical acmeIdentifier extension. Its key is a
        /// new P-256 one, and goes with it.
        /// </summary>
        public static X509Certificate2 CreateValidationCertificate(ACMEChallengeTask Challenge)
        {

            using var key       = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var       request   = new CertificateRequest("CN=ACME tls-alpn-01 challenge", key, HashAlgorithmName.SHA256);
            var       names     = new SubjectAlternativeNameBuilder();

            if (Challenge.Identifier.Type == "ip")
                names.AddIpAddress(IPAddress.Parse(Challenge.Identifier.Value));
            else
                names.AddDnsName(Challenge.Identifier.Value.TrimEnd('.'));

            request.CertificateExtensions.Add(names.Build(critical: false));

            // extnValue: Authorization ::= OCTET STRING (SIZE (32)).
            request.CertificateExtensions.Add(new X509Extension(
                                                  new Oid(ACMEIdentifierOID),
                                                  [ 0x04, 0x20, .. SHA256.HashData(Encoding.UTF8.GetBytes(Challenge.KeyAuthorization)) ],
                                                  critical: true
                                              ));

            var       now       = DateTimeOffset.UtcNow;
            using var created   = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(7));

            // Through PKCS#12, for SChannel shows no certificate whose key
            // lives in memory alone.
            return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.UserKeySet);

        }

        #endregion


        #region (private) Withdraw(Answer)

        private void Withdraw(Answer Answer)
        {

            byToken.     TryRemove(new KeyValuePair<String, Answer>(Answer.Token,      Answer));
            byServerName.TryRemove(new KeyValuePair<String, Answer>(Answer.ServerName, Answer));

            Answer.Certificate.Dispose();

        }

        #endregion

        #region (private) StartListening(EndPoint)

        private void StartListening(IPEndPoint EndPoint)
        {

            TcpListener started;

            try
            {
                started = Listen(EndPoint);
            }
            catch (SocketException e) when (EndPoint.Address.Equals(IPAddress.IPv6Any) &&
                                            e.SocketErrorCode is SocketError.AddressFamilyNotSupported or SocketError.ProtocolNotSupported)
            {
                // A system without IPv6.
                started = Listen(new IPEndPoint(IPAddress.Any, EndPoint.Port));
            }

            listener       = started;
            listening      = new CancellationTokenSource();
            LocalEndPoint  = (IPEndPoint) started.LocalEndpoint;
            acceptLoop     = AcceptAsync(started, listening.Token);

        }

        private static TcpListener Listen(IPEndPoint EndPoint)
        {

            var listener = new TcpListener(EndPoint);

            try
            {

                if (EndPoint.Address.Equals(IPAddress.IPv6Any))
                    listener.Server.DualMode = true;

                listener.Server.KeepPortToItself();
                listener.Start();

                return listener;

            }
            catch
            {
                listener.Dispose();
                throw;
            }

        }

        #endregion

        #region (private) StopListeningAsync()

        private async Task StopListeningAsync()
        {

            if (listener is null)
                return;

            listening!.Cancel();
            listener.Stop();

            try
            {
                await acceptLoop!.ConfigureAwait(false);
            }
            catch
            { }

            listener.Dispose();
            listening.Dispose();

            listener       = null;
            listening      = null;
            acceptLoop     = null;
            LocalEndPoint  = null;

        }

        #endregion

        #region (private) AcceptAsync(Listener, CancellationToken)

        private async Task AcceptAsync(TcpListener        Listener,
                                       CancellationToken  CancellationToken)
        {

            while (!CancellationToken.IsCancellationRequested)
            {

                TcpClient client;

                try
                {
                    client = await Listener.AcceptTcpClientAsync(CancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (ObjectDisposedException)
                {
                    return;
                }
                catch (SocketException) when (!CancellationToken.IsCancellationRequested)
                {
                    // A connection reset before it was accepted.
                    continue;
                }
                catch (SocketException)
                {
                    return;
                }

                _ = HandshakeAsync(client, CancellationToken);

            }

        }

        #endregion

        #region (private) HandshakeAsync(Client, CancellationToken)

        private async Task HandshakeAsync(TcpClient          Client,
                                          CancellationToken  CancellationToken)
        {

            await Task.Yield();

            using var client    = Client;
            using var deadline  = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);

            deadline.CancelAfter(HandshakeTimeout);

            try
            {

                var network      = client.GetStream();
                var clientHello  = await TLSClientHelloPeek.ReadAsync(network, deadline.Token).ConfigureAwait(false);

                // Nothing follows the handshake (RFC 8737, section 4): the
                // certificate authority closes the connection, and so does this.
                await AnswerAsync(clientHello, network, deadline.Token).ConfigureAwait(false);

            }
            catch (Exception)
            {
                // A ClientHello that never came, or was none.
                Interlocked.Increment(ref refused);
            }

        }

        #endregion


        #region DisposeAsync()

        /// <summary>
        /// Stop listening, and forget every open challenge.
        /// </summary>
        public async ValueTask DisposeAsync()
        {

            await listenerLock.WaitAsync().ConfigureAwait(false);

            try
            {

                await StopListeningAsync().ConfigureAwait(false);

                foreach (var answer in byToken.Values)
                    Withdraw(answer);

            }
            finally
            {
                listenerLock.Release();
            }

        }

        #endregion

    }

}
