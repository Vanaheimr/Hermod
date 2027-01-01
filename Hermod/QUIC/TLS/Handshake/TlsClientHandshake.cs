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

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Core.Buffers;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Crypto;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Ech;
using org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Messages;

#endregion

#pragma warning disable SYSLIB5009 // HPKE in .NET 11 is experimental: see HpkeIds.cs

namespace org.GraphDefined.Vanaheimr.Hermod.Quic.Tls.Handshake
{

    /// <summary>
    /// Drives the client side of the TLS 1.3 handshake for QUIC (RFC 8446 + RFC 9001). Offers key shares
    /// for multiple groups (default: X25519 + P-256) and handles HelloRetryRequest (RFC 8446 §4.1.4).
    /// Interface to the QUIC layer as established (CRYPTO in/out, keys appear as properties).
    /// <para>Validates the server certificate: the CertificateVerify signature always, chain/hostname per
    /// <see cref="CertificateValidationOptions"/>; likewise the server Finished MAC.</para>
    /// </summary>
    public sealed class TlsClientHandshake : ITlsHandshake
    {
        private enum State { New, WaitServerHello, WaitServerFinished, Complete }

        private readonly string _serverName;
        private readonly byte[] _quicTransportParameters;
        private readonly IReadOnlyList<NamedGroup> _keyShareGroups;
        private readonly IReadOnlyList<NamedGroup> _supportedGroups;
        private readonly IReadOnlyList<CipherSuite> _cipherSuites;
        private readonly CertificateValidationOptions _validation;
        private readonly Dictionary<NamedGroup, IKeyExchange> _keyExchanges = [];
        private readonly Queue<(EncryptionLevel Level, byte[] Data)> _outgoing = new();
        private readonly Dictionary<EncryptionLevel, List<byte>> _recvBuffers = new();

        private State _state = State.New;
        private byte[] _clientHello1 = [];
        private byte[] _clientRandom = []; // drawn once, kept across an HRR rebuild (RFC 8446 §4.1.2)
        private bool _hrrHandled;
        private KeySchedule? _ks;
        private Transcript? _transcript;
        private List<byte[]>? _serverCertChain;

        // Session resumption (RFC 8446 §2.2): the offered ticket, the binder key derived from it,
        // this connection's resumption_master_secret and the new tickets received from the server.
        // The binder and the early secret go by the hash of the ticket's suite, the handshake by the
        // one the server chooses - which may be another where it does not take the ticket.
        private readonly ResumptionTicket? _resumptionTicket;
        private KeySchedule? _ticketKeySchedule;
        private byte[]? _binderKey;
        private bool _pskOffered; // in the ClientHello sent last
        private bool _pskAccepted;
        private byte[]? _resumptionMasterSecret;
        private byte[]? _exporterMasterSecret; // exporter_master_secret (RFC 8446 §7.1) for §7.5 exports
        private readonly List<ResumptionTicket> _newSessionTickets = [];

        // 0-RTT (RFC 8446 §2.3): offered/derived early traffic secret + whether the server accepted it.
        private bool _earlyDataOffered;
        private byte[]? _earlyTrafficSecret;

        // What stands in the ClientHelloOuter for the ticket of the ClientHelloInner (RFC 9849 §6.1.2).
        private PskIdentity? _greasePskIdentity;

        // Wall clock for the obfuscated ticket age (RFC 8446 §4.2.11); injectable for tests.
        private readonly TimeProvider _timeProvider;

        // Optional key log (NSS format) for Wireshark; null = off. See KeyLog for the security note.
        private readonly KeyLog? _keyLog;

        // Client authentication (RFC 8446 §4.3.2): our own credential, used only if the server asks.
        // Null means we answer any CertificateRequest with an empty Certificate.
        private readonly ServerCertificate? _clientCertificate;
        private bool _certificateRequested;
        private byte[] _certificateRequestContext = [];

        // Raw public keys (RFC 7250): what this client offers in its ClientHello - the types it takes
        // from the server, which the key pins of the endpoint say, and the types it can show itself,
        // which its own credential says. Empty: the extension is not sent, and the type is X.509.
        private readonly IReadOnlyList<TLSCertificateType> _offeredServerCertificateTypes;
        private readonly IReadOnlyList<TLSCertificateType> _offeredClientCertificateTypes;
        private bool _encryptedExtensionsSeen;

        // Encrypted Client Hello (RFC 9849): the configuration chosen, the HPKE context the
        // ClientHelloInner is sealed with - one for both flights (§6.1.5) - and the ClientHelloInner
        // of each flight beside the ClientHelloOuter that is sent, until the server's first message
        // says which of the two the handshake goes on with.
        private readonly EchConfig? _echConfig;
        private readonly HpkeSymmetricCipherSuite _echCipherSuite;
        private Hpke? _echPublicKey;
        private HpkeSender? _echSender;
        private byte[] _echEnc = [];
        private byte[] _outerRandom = [];
        private byte[] _clientHelloInner1 = [];
        private byte[] _currentInner = [];
        private bool? _helloRetryRequestAcceptedEch;
        private List<EchConfig>? _receivedEchRetryConfigs; // taken only once the server is authenticated (§6.1.6)

        // GREASE ECH (§6.2.1): where there is no configuration to offer, an encrypted_client_hello
        // that looks like one - drawn for the first ClientHello and sent again as it is in the second.
        private readonly bool _greaseEch;
        private byte[]? _greaseEchExtension;

        /// <summary>
        /// The extensions the ClientHelloInner takes from the ClientHelloOuter (§5.1) rather than
        /// carry them twice: the key shares above all. Both hellos have them, together and in this order.
        /// </summary>
        private static readonly ushort[] EchFromOuter =
        [
            (ushort)ExtensionType.SupportedGroups,
            (ushort)ExtensionType.SignatureAlgorithms,
            (ushort)ExtensionType.SupportedVersions,
            (ushort)ExtensionType.KeyShare,
        ];

        /// <summary>
        /// What became of Encrypted Client Hello (RFC 9849) in this handshake.
        /// </summary>
        public EchStatus EchStatus { get; private set; } = EchStatus.NotOffered;

        /// <summary>
        /// The configurations a server that did not accept ECH handed out to retry with (§6.1.6), once
        /// it is authenticated for the public name - not before, and not where it is not: a client
        /// "MUST NOT use the retry configurations" then. Empty or <c>null</c> where the server sent none
        /// it could be retried with: it has ECH disabled, and a retry goes without.
        /// </summary>
        public IReadOnlyList<EchConfig>? EchRetryConfigs { get; private set; }

        /// <summary>
        /// Whether the ClientHello carries a GREASE encrypted_client_hello (§6.2.1): one that looks
        /// like ECH, from a client that had no configuration to offer. It is not ECH -
        /// <see cref="EchStatus"/> stays <see cref="Ech.EchStatus.NotOffered"/> - and whatever the
        /// server answers to it is checked for its syntax and otherwise left alone.
        /// </summary>
        public bool EchGreased => _greaseEchExtension is not null;

        /// <summary>
        /// The name the server's certificate is checked against: the name asked for, or - where the
        /// server did not accept ECH and the handshake runs on the ClientHelloOuter - the public name
        /// of the configuration (§6.1.7).
        /// </summary>
        private string AuthenticatedName
            => EchStatus == EchStatus.Rejected ? _echConfig!.PublicName : _serverName;

        /// <summary>
        /// The certificate type the server authenticates with, as negotiated (RFC 7250):
        /// <see cref="TLSCertificateType.X509"/> unless the server chose a raw public key.
        /// </summary>
        public TLSCertificateType ServerCertificateType { get; private set; } = TLSCertificateType.X509;

        /// <summary>
        /// The certificate type this client authenticates with where it is asked to, as negotiated
        /// (RFC 7250): <see cref="TLSCertificateType.X509"/> unless the server chose a raw public key.
        /// </summary>
        public TLSCertificateType ClientCertificateType { get; private set; } = TLSCertificateType.X509;

        /// <summary>
        /// The key the server proved to hold, validated: the key of its certificate, or its raw public
        /// key. Only available after CertificateVerify, and <c>null</c> for a resumed handshake, in
        /// which the server shows no key - see <see cref="ServerKeyPin"/>.
        /// </summary>
        public TLSPeerKey? ServerKey { get; private set; }

        /// <summary>
        /// The key pin of the server's key: of <see cref="ServerKey"/>, or for a resumed handshake of
        /// the key the server showed when the ticket was issued.
        /// </summary>
        public KeyPin? ServerKeyPin => ServerKey?.KeyPin ?? (_pskAccepted ? _resumptionTicket?.ServerKeyPin : null);

        /// <summary>
        /// <c>true</c> when the server asked us to authenticate (RFC 8446 §4.3.2).
        /// </summary>
        public bool ClientCertificateRequested => _certificateRequested;

        /// <summary>
        /// <c>true</c> when we actually sent a certificate — false if none was configured, in which case
        /// an empty Certificate went out instead and the server decides what to do about it.
        /// </summary>
        public bool ClientCertificateSent { get; private set; }

        /// <summary>
        /// The random of the ClientHello most recently built — the connection identifier of the key log.
        /// It survives a HelloRetryRequest unchanged (RFC 8446 §4.1.2), so both hellos of a connection
        /// name it identically and the key log stays unambiguous.
        /// </summary>
        private ReadOnlySpan<byte> ClientRandom => ClientHelloParser.ClientRandom(_currentClientHello);

        private byte[] _currentClientHello = [];

        private void LogHandshakeSecrets()
        {
            if (_keyLog is null || HandshakeSecrets is null)
                return;
            _keyLog.Write(KeyLog.ClientHandshakeTrafficSecret, ClientRandom, HandshakeSecrets.ClientHandshakeTrafficSecret);
            _keyLog.Write(KeyLog.ServerHandshakeTrafficSecret, ClientRandom, HandshakeSecrets.ServerHandshakeTrafficSecret);
        }

        private void LogApplicationSecrets()
        {
            if (_keyLog is null || ApplicationSecrets is null)
                return;
            _keyLog.Write(KeyLog.ClientTrafficSecret0, ClientRandom, ApplicationSecrets.ClientApplicationTrafficSecret);
            _keyLog.Write(KeyLog.ServerTrafficSecret0, ClientRandom, ApplicationSecrets.ServerApplicationTrafficSecret);
            if (_exporterMasterSecret is { } exporter)
                _keyLog.Write(KeyLog.ExporterSecret, ClientRandom, exporter);
        }

        public TlsClientHandshake(
            string serverName,
            byte[] quicTransportParameters,
            IReadOnlyList<NamedGroup>? keyShareGroups = null,
            IReadOnlyList<NamedGroup>? supportedGroups = null,
            CertificateValidationOptions? certificateValidation = null,
            IReadOnlyList<CipherSuite>? cipherSuites = null,
            ResumptionTicket? resumptionTicket = null,
            TimeProvider? timeProvider = null,
            KeyLog? keyLog = null,
            ServerCertificate? clientCertificate = null,
            IReadOnlyList<EchConfig>? echConfigs = null,
            bool greaseEch = true)
        {
            _clientCertificate = clientCertificate;

            // ECH (RFC 9849 §6.1): the first configuration that can be used, and its first cipher
            // suite that can. Without one the ClientHello goes out as it always did.
            if (echConfigs is not null &&
                EchConfigList.SelectUsable(echConfigs) is { } echConfig &&
                echConfig.TrySelectCipherSuite(out HpkeSymmetricCipherSuite echCipherSuite))
            {
                _echConfig      = echConfig;
                _echCipherSuite = echCipherSuite;
                EchStatus       = EchStatus.Offered;
            }
            // A client without one SHOULD send a GREASE extension instead (§6.2.1), so that a
            // ClientHello with ECH does not stand out among those without.
            _greaseEch = greaseEch && _echConfig is null;
            _keyLog = keyLog;
            _serverName = serverName;
            _quicTransportParameters = quicTransportParameters;
            _keyShareGroups = keyShareGroups ?? KeyExchange.DefaultGroups;
            _supportedGroups = supportedGroups ?? [NamedGroup.X25519, NamedGroup.Secp256r1, NamedGroup.Secp384r1];
            _cipherSuites = cipherSuites ?? [CipherSuite.Aes128GcmSha256, CipherSuite.Aes256GcmSha384];
            _validation = certificateValidation ?? CertificateValidationOptions.Default;
            _timeProvider = timeProvider ?? TimeProvider.System;

            // A ticket remembers the key pin it was issued under. At a key-pinned endpoint a ticket of
            // a server whose pin is no longer among the pins - or of one that was never checked
            // against any - is not offered: the handshake is a full one, and the key is checked.
            _resumptionTicket = _validation.KeyPins is { } pins &&
                                resumptionTicket is not null &&
                                (resumptionTicket.ServerKeyPin is not { } ticketPin || !pins.Contains(ticketPin))
                                    ? null
                                    : resumptionTicket;

            // RFC 8446 §4.6.1: a ticket is good for its lifetime, and for the name whose certificate was
            // checked when it was issued - a resumption shows none. Until 2026-12-29 every ticket given
            // was offered.
            if (_resumptionTicket is { } given &&
                (given.IsExpired(_timeProvider.GetUtcNow()) ||
                 !string.Equals(given.ServerName, serverName, StringComparison.OrdinalIgnoreCase)))
                _resumptionTicket = null;

            // server_certificate_type: raw public keys are taken from a key-pinned server alone.
            _offeredServerCertificateTypes = OfferedTypes(_validation.KeyPins?.RawPublicKeys);

            // client_certificate_type: what our own key may be shown as.
            _offeredClientCertificateTypes = OfferedTypes(_clientCertificate?.RawPublicKeys);
        }

        /// <summary>
        /// The certificate types offered for a mode, by preference: none for <c>Off</c> (X.509, and no
        /// extension), a raw public key before X.509 for <c>Prefer</c>, a raw public key alone for
        /// <c>Require</c>.
        /// </summary>
        private static IReadOnlyList<TLSCertificateType> OfferedTypes(RawPublicKeyMode? mode)
            => mode switch
            {
                RawPublicKeyMode.Prefer => [TLSCertificateType.RawPublicKey, TLSCertificateType.X509],
                RawPublicKeyMode.Require => [TLSCertificateType.RawPublicKey],
                _ => [],
            };

        /// <summary>
        /// <c>true</c> when the server accepted our PSK offer (handshake via resumption instead of certificate).
        /// </summary>
        public bool ResumptionAccepted => _pskAccepted;

        /// <summary>
        /// The session tickets issued by the server after the handshake (RFC 8446 §4.6.1) for later resumption.
        /// </summary>
        public IReadOnlyList<ResumptionTicket> NewSessionTickets => _newSessionTickets;

        /// <summary>
        /// Diagnostics: number of received NewSessionTicket messages (including those unusable as tickets).
        /// </summary>
        public int NewSessionTicketMessagesSeen { get; private set; }

        public byte[]? EarlyTrafficSecret => _earlyTrafficSecret;
        public CipherSuite? EarlyDataCipherSuite => _earlyDataOffered ? _resumptionTicket?.CipherSuite : null;
        public bool EarlyDataAccepted { get; private set; }

        public CipherSuite? NegotiatedCipherSuite { get; private set; }
        public HandshakeTrafficSecrets? HandshakeSecrets { get; private set; }
        public ApplicationTrafficSecrets? ApplicationSecrets { get; private set; }

        /// <summary>
        /// TLS keying-material exporter (RFC 8446 §7.5) based on the <c>exporter_master_secret</c>;
        /// available once the application secrets are derived (after the server Finished).
        /// </summary>
        public byte[] ExportKeyingMaterial(string label, ReadOnlySpan<byte> context, int length)
            => _exporterMasterSecret is { } secret && _ks is { } ks
                ? ks.ExportKeyingMaterial(secret, label, context, length)
                : throw new InvalidOperationException("Keying-material export only possible after the server Finished (RFC 8446 §7.5).");
        public bool ServerFinishedValid { get; private set; }
        public bool IsComplete => _state == State.Complete;
        public byte[]? PeerQuicTransportParameters { get; private set; }

        /// <summary>
        /// The server's validated leaf certificate (only available after CertificateVerify).
        /// </summary>
        public X509Certificate2? ServerCertificate { get; private set; }

        /// <summary>
        /// <c>true</c> once the server certificate incl. the CertificateVerify signature has been validated.
        /// </summary>
        public bool ServerCertificateValid { get; private set; }

        /// <summary>
        /// The group with which the handshake was ultimately completed (after a possible HRR).
        /// </summary>
        public NamedGroup? NegotiatedGroup { get; private set; }

        /// <summary>
        /// Starts the handshake: generates key shares and builds the (first) ClientHello.
        /// </summary>
        public void Start()
        {
            foreach (NamedGroup group in _keyShareGroups)
                _keyExchanges[group] = KeyExchange.Create(group);

            // Resumption: prepare the key schedule (bound to the ticket suite) and the binder key so the
            // ClientHello can carry the PSK binder.
            if (_resumptionTicket is { } ticket)
            {
                _ticketKeySchedule = new KeySchedule(ticket.CipherSuite);
                _binderKey = _ticketKeySchedule.ResumptionBinderKey(ticket.Psk);
                _earlyDataOffered = ticket.AllowsEarlyData; // if the ticket allows 0-RTT, we offer it
            }

            // ECH: the HPKE context for the configuration (§6.1) - its enc rides in the first
            // ClientHelloOuter - and a random of the outer's own; the inner keeps _clientRandom.
            if (_echConfig is { } config)
            {
                if (!HpkeSuites.TryCreate(config.KemId, _echCipherSuite, out HpkeSuite? suite))
                    throw new InvalidOperationException("The ECH configuration's cipher suite is not supported.");
                _echPublicKey = Hpke.ImportEncapsulationKey(suite!, config.PublicKey.Span);
                _echSender    = _echPublicKey.CreateSender(out _echEnc, EchCodec.HpkeInfo(config));
                _outerRandom  = RandomNumberGenerator.GetBytes(32);
            }

            _clientHello1 = BuildClientHello(_keyShareGroups);
            _clientHelloInner1 = _currentInner;
            _outgoing.Enqueue((EncryptionLevel.Initial, _clientHello1));

            // 0-RTT: derive the early traffic secret over the hash of the (complete) ClientHello – from it
            // the QUIC layer installs the 0-RTT write keys in order to send application data immediately.
            // With ECH that is the ClientHelloInner, which carries the ticket (RFC 9849 §6.1.5): a server
            // that does not decrypt it cannot read the early data either.
            if (_earlyDataOffered && _resumptionTicket is { } t && _ticketKeySchedule is { } tks)
            {
                byte[] hello = _echConfig is null ? _clientHello1 : _clientHelloInner1;
                _earlyTrafficSecret = tks.ClientEarlyTrafficSecret(t.Psk, tks.TranscriptHash(hello));
                _keyLog?.Write(KeyLog.ClientEarlyTrafficSecret, ClientHelloParser.ClientRandom(hello), _earlyTrafficSecret);
            }

            _state = State.WaitServerHello;
        }

        /// <summary>
        /// After a QUIC Retry, sends the same ClientHello again (unchanged content, RFC 9000 §17.2.5).
        /// The transcript hash still only starts at the ServerHello, so no rebuild is needed.
        /// </summary>
        public void ResendClientHello()
        {
            if (_clientHello1.Length > 0)
                _outgoing.Enqueue((EncryptionLevel.Initial, _clientHello1));
        }

        public bool TryGetOutgoingCrypto(out EncryptionLevel level, out byte[] data)
        {
            if (_outgoing.Count > 0)
            {
                (level, data) = _outgoing.Dequeue();
                return true;
            }
            level = default;
            data = [];
            return false;
        }

        public void ProvideCrypto(EncryptionLevel level, ReadOnlySpan<byte> data)
        {
            if (data.IsEmpty)
                return;
            if (!_recvBuffers.TryGetValue(level, out List<byte>? buffer))
                _recvBuffers[level] = buffer = [];
            buffer.AddRange(data);

            foreach (HandshakeMessage message in HandshakeMessages.TakeComplete(buffer))
                ProcessMessage(message);
        }

        private void ProcessMessage(HandshakeMessage message)
        {
            switch (message.Type)
            {
                case HandshakeType.ServerHello when _state == State.WaitServerHello:
                    ProcessServerHello(message);
                    break;
                case HandshakeType.Finished when _state == State.WaitServerFinished:
                    VerifyServerFinished(message);
                    RequireAuthenticatedServer();
                    RequireAcceptedEch();
                    _transcript!.Append(message.Full.Span);
                    GenerateClientFinishedAndAppKeys();
                    break;
                case HandshakeType.EncryptedExtensions:
                    ProcessEncryptedExtensions(message.Body.Span);
                    _transcript?.Append(message.Full.Span);
                    break;
                case HandshakeType.Certificate:
                    ProcessCertificate(message);
                    break;
                case HandshakeType.CertificateVerify:
                    ProcessCertificateVerify(message);
                    break;
                case HandshakeType.CertificateRequest:
                    ProcessCertificateRequest(message);
                    break;
                case HandshakeType.NewSessionTicket:
                    // Post-handshake message: do NOT append to the handshake transcript.
                    NewSessionTicketMessagesSeen++;
                    ProcessNewSessionTicket(message);
                    break;
                default:
                    _transcript?.Append(message.Full.Span);
                    break;
            }
        }

        /// <summary>
        /// The server asks us to authenticate (RFC 8446 §4.3.2). We only record it here — the answer
        /// (Certificate + CertificateVerify) belongs at the END of the client flight, after the server's
        /// Finished, per the §4.4 handshake-context table.
        /// </summary>
        private void ProcessCertificateRequest(HandshakeMessage message)
        {
            // RFC 9001 §4.4: "servers MUST NOT send post-handshake TLS CertificateRequest messages, and
            // clients MUST treat receipt of such messages as a connection error of type
            // PROTOCOL_VIOLATION." QUIC's multiplexing means the client could not correlate the request
            // with whatever triggered it, so the mechanism is banned outright rather than merely unused.
            if (_state == State.Complete)
                throw new PostHandshakeAuthenticationException(
                    "Server sent a post-handshake CertificateRequest, which RFC 9001 §4.4 forbids.");

            if (!CertificateRequestMessage.TryParse(message.Body.Span, out byte[] context, out _))
                throw new InvalidOperationException("Invalid CertificateRequest message.");

            _certificateRequested = true;
            _certificateRequestContext = context; // echoed back in our Certificate (§4.4.2)
            _transcript?.Append(message.Full.Span);
        }

        private void ProcessCertificate(HandshakeMessage message)
        {
            if (!CertificateMessage.TryParse(message.Body.Span, out List<byte[]> chain))
                throw new InvalidOperationException("Invalid Certificate message.");
            // What the entries are - certificates or a raw public key - is said by the certificate
            // type negotiated in EncryptedExtensions, which came before, and by nothing in here.
            _serverCertChain = chain;
            _transcript?.Append(message.Full.Span);
        }

        /// <summary>
        /// The server's Finished ends its flight, and by then it has to be authenticated: by a
        /// Certificate and a CertificateVerify that were validated, or by the PSK of a resumption.
        /// A server that leaves both out has proven a key exchange and nothing about who it is - with
        /// it, no certificate would have been checked, and no key pin either.
        /// </summary>
        private void RequireAuthenticatedServer()
        {
            if (!ServerFinishedValid)
                throw new TlsHandshakeException(TlsAlert.DecryptError, "The server's Finished does not verify.");

            if (!_pskAccepted && !ServerCertificateValid)
                throw new TlsHandshakeException(
                    TlsAlert.UnexpectedMessage,
                    "The server sent its Finished without a Certificate and a CertificateVerify: it did not authenticate.");
        }

        /// <summary>
        /// A server that did not accept ECH is now authenticated for the public name, and the
        /// handshake is complete: the client ends it with ech_required, before any application data
        /// (§6.1.6), and leaves <see cref="EchRetryConfigs"/> to retry with.
        /// </summary>
        private void RequireAcceptedEch()
        {
            if (EchStatus != EchStatus.Rejected)
                return;
            EchRetryConfigs = _receivedEchRetryConfigs;
            throw new TlsHandshakeException(
                TlsAlert.EchRequired,
                EchRetryConfigs is { Count: > 0 } retry
                    ? $"The server did not accept ECH; it handed out {retry.Count} configuration(s) to retry with."
                    : "The server did not accept ECH and handed out no configuration to retry with: it has ECH disabled.");
        }

        private void ProcessCertificateVerify(HandshakeMessage message)
        {
            if (_serverCertChain is null)
                throw new InvalidOperationException("CertificateVerify without a preceding Certificate.");
            if (!CertificateVerify.TryParse(message.Body.Span, out SignatureScheme scheme, out byte[] signature))
                throw new InvalidOperationException("Invalid CertificateVerify message.");

            // The signed transcript hash extends up to and including Certificate – i.e. BEFORE appending this message.
            byte[] transcriptHash = _transcript!.CurrentHash();

            if (ServerCertificateType == TLSCertificateType.RawPublicKey)
            {
                // RFC 7250: the one entry is the server's SubjectPublicKeyInfo. No certificate, no name.
                ServerKey = PeerCertificateValidator.ValidateRawPublicKey(
                    _serverCertChain, scheme, signature, transcriptHash, CertificateVerify.ServerContext, _validation);
            }
            else
            {
                ServerCertificate = PeerCertificateValidator.Validate(
                    _serverCertChain, scheme, signature, transcriptHash, AuthenticatedName, _validation);
                ServerKey = TLSPeerKey.FromCertificate(ServerCertificate);
            }

            ServerCertificateValid = true;

            _transcript.Append(message.Full.Span);
        }

        private void ProcessServerHello(HandshakeMessage message)
        {
            if (!ServerHello.TryParse(message.Full.Span, out ServerHelloInfo? sh) || sh is null)
                throw new InvalidOperationException("Invalid ServerHello.");

            // RFC 8446 §4.1.4: the cipher suite of a HelloRetryRequest is kept - the transcript, and
            // the ticket's place in the second ClientHello, went by it.
            if (_hrrHandled && !sh.IsHelloRetryRequest && sh.CipherSuite != NegotiatedCipherSuite)
                throw new TlsHandshakeException(TlsAlert.IllegalParameter,
                                                $"The server asked for {NegotiatedCipherSuite} in its HelloRetryRequest and chose {sh.CipherSuite} in its ServerHello.");

            NegotiatedCipherSuite = sh.CipherSuite;

            if (sh.IsHelloRetryRequest)
            {
                HandleHelloRetryRequest(message, sh);
                return;
            }

            if (sh.KeyShareGroup is not { } group || sh.KeySharePublicKey is null)
                throw new InvalidOperationException("ServerHello without a key share.");
            if (!_keyExchanges.TryGetValue(group, out IKeyExchange? kex))
                throw new InvalidOperationException($"Server chose unoffered group {group}.");

            // ECH: the server's first message says which ClientHello the handshake runs on (§6.1.4).
            if (EchStatus == EchStatus.Offered)
                DecideEch(message.Full.Span, sh);

            // Did the server accept our PSK offer? Then the handshake runs via resumption (no certificate).
            _pskAccepted = AcceptsPsk(sh);

            // Create the transcript at the first (non-HRR-triggered) ServerHello.
            if (_transcript is null)
            {
                _ks = new KeySchedule(sh.CipherSuite);
                _transcript = new Transcript(_ks.Hash);
                _transcript.Append(_clientHello1);
            }
            _transcript.Append(message.Full.Span);

            NegotiatedGroup = group;
            byte[] shared = kex.DeriveSharedSecret(sh.KeySharePublicKey);
            // With accepted resumption, the PSK flows into the early secret (RFC 8446 §7.1).
            ReadOnlySpan<byte> psk = _pskAccepted ? _resumptionTicket!.Psk : default;
            HandshakeSecrets = _ks!.DeriveHandshakeSecrets(shared, _transcript.CurrentHash(), psk);
            LogHandshakeSecrets();
            _state = State.WaitServerFinished;
        }

        /// <summary>
        /// Whether the ServerHello resumes the session of the ticket offered. A pre_shared_key in it is
        /// refused where the ClientHello the handshake runs on offered no ticket: unsupported_extension
        /// (RFC 8446 §4.2), or illegal_parameter where ECH was not accepted, as the one in a
        /// ClientHelloOuter is GREASE (RFC 9849 §6.1.2). So is one that names another identity than the
        /// one offered, or comes with a cipher suite of another hash than the ticket's (RFC 8446
        /// §4.2.11): illegal_parameter.
        /// </summary>
        private bool AcceptsPsk(ServerHelloInfo sh)
        {
            if (sh.SelectedPskIdentity is not { } selected)
                return false;
            if (EchStatus == EchStatus.Rejected)
                throw new TlsHandshakeException(TlsAlert.IllegalParameter,
                                                "The server did not accept ECH and took the GREASE pre_shared_key of the ClientHelloOuter.");
            if (!_pskOffered)
                throw new TlsHandshakeException(TlsAlert.UnsupportedExtension,
                                                "The server sent pre_shared_key, which was not offered.");
            if (selected != 0)
                throw new TlsHandshakeException(TlsAlert.IllegalParameter,
                                                $"The server selected the PSK identity {selected}, where one was offered.");
            if (new KeySchedule(sh.CipherSuite).Hash != _ticketKeySchedule!.Hash)
                throw new TlsHandshakeException(TlsAlert.IllegalParameter,
                                                $"The server took the ticket with {sh.CipherSuite}, whose hash is not the ticket's.");
            return true;
        }

        private void HandleHelloRetryRequest(HandshakeMessage hrr, ServerHelloInfo sh)
        {
            if (_hrrHandled)
                throw new InvalidOperationException("A second HelloRetryRequest is not permitted.");
            _hrrHandled = true;

            if (sh.KeyShareGroup is not { } group)
                throw new InvalidOperationException("HRR without a requested group.");
            if (!_supportedGroups.Contains(group) || !KeyExchange.IsSupported(group))
                throw new InvalidOperationException($"HRR requests unsupported group {group}.");

            _ks = new KeySchedule(sh.CipherSuite);
            _transcript = new Transcript(_ks.Hash);

            // ECH (§6.1.4): the HelloRetryRequest says whether the server decrypted the inner. If it
            // did, the transcript is the inner one from here on; if not, the outer one - and ECH is
            // rejected, whatever the ServerHello says.
            // GREASE (§6.2.1): an encrypted_client_hello in the HelloRetryRequest is checked for its
            // syntax - the eight bytes of a confirmation - and otherwise ignored.
            if (EchGreased && sh.EchConfirmation is { Length: not EchCodec.ConfirmationLength })
                throw new TlsHandshakeException(TlsAlert.DecodeError, "The encrypted_client_hello of the HelloRetryRequest is not a confirmation.");

            if (EchStatus == EchStatus.Offered)
            {
                _helloRetryRequestAcceptedEch = HelloRetryRequestAcceptsEch(hrr.Full.Span, sh);
                if (_helloRetryRequestAcceptedEch == true)
                    _clientHello1 = _clientHelloInner1;
                else
                    EchStatus = EchStatus.Rejected;
            }

            // RFC 8446 §4.4.1: ClientHello1 is replaced by the synthetic message_hash message.
            _transcript.Append(SyntheticMessageHash(_ks.TranscriptHash(_clientHello1), _ks.HashLength));
            _transcript.Append(hrr.Full.Span);

            if (!_keyExchanges.ContainsKey(group))
                _keyExchanges[group] = KeyExchange.Create(group);

            byte[] clientHello2 = BuildClientHello([group]);
            if (_helloRetryRequestAcceptedEch == true)
            {
                _currentClientHello = _currentInner;
                _transcript.Append(_currentInner);
            }
            else
                _transcript.Append(clientHello2);
            _outgoing.Enqueue((EncryptionLevel.Initial, clientHello2));
            _state = State.WaitServerHello;
        }

        private byte[] BuildClientHello(IReadOnlyList<NamedGroup> keyShareGroups)
        {
            // RFC 8446 §4.1.2: after a HelloRetryRequest the second ClientHello must be sent "without
            // modification" apart from an enumerated list of permitted changes — replacing the key share,
            // adding a cookie, adjusting the PSK offer. The random is NOT on that list, so it is drawn
            // once here and reused for every rebuild. Left to ClientHello.Build it would draw a fresh
            // one for ClientHello2, which is a MUST violation and also makes the key log ambiguous,
            // because the two hellos would then identify the same connection under two different names.
            if (_clientRandom.Length == 0)
                _clientRandom = RandomNumberGenerator.GetBytes(32);

            var shares = new List<KeyShareEntry>(keyShareGroups.Count);
            foreach (NamedGroup group in keyShareGroups)
                shares.Add(new KeyShareEntry(group, _keyExchanges[group].PublicKey));

            PskIdentity? pskIdentity = null;
            int binderLength = 0;
            Func<ReadOnlyMemory<byte>, byte[]>? computeBinder = null;
            // A HelloRetryRequest names the cipher suite. A ticket of another hash cannot be taken with
            // it, and is left out of the second ClientHello (RFC 8446 §4.1.4).
            _pskOffered = _ticketKeySchedule is not null && (!_hrrHandled || _ticketKeySchedule.Hash == _ks!.Hash);
            if (_pskOffered && _resumptionTicket is { } ticket && _ticketKeySchedule is { } ks && _binderKey is { } binderKey)
            {
                pskIdentity = new PskIdentity(ticket.Identity, ticket.ObfuscatedTicketAge(_timeProvider.GetUtcNow()));
                binderLength = ks.HashLength;
                // Binder = HMAC(finished_key(binder_key), transcript hash(truncated ClientHello)) - after a
                // HelloRetryRequest over what came before as well: message_hash, HelloRetryRequest and
                // the truncated second ClientHello (RFC 8446 §4.2.11.2).
                computeBinder = truncated => ks.FinishedVerifyData(
                    binderKey, _hrrHandled ? _transcript!.HashWith(truncated.Span) : ks.TranscriptHash(truncated.Span));
            }

            byte[] Build(byte[]? encryptedClientHello) => ClientHello.Build(new ClientHelloOptions
            {
                Random = _clientRandom,
                ServerName = _serverName,
                CipherSuites = _cipherSuites,
                SupportedGroups = _supportedGroups,
                KeyShares = shares,
                QuicTransportParameters = _quicTransportParameters,
                PskIdentity = pskIdentity,
                PskBinderLength = binderLength,
                ComputeBinder = computeBinder,
                OfferEarlyData = OffersEarlyData,
                ServerCertificateTypes = _offeredServerCertificateTypes,
                ClientCertificateTypes = _offeredClientCertificateTypes,
                EncryptedClientHello = encryptedClientHello,
            });

            // GREASE (§6.2.1): sized from this very hello, as a ClientHelloInner would be.
            if (_greaseEch && _greaseEchExtension is null)
                _greaseEchExtension = GreaseEchExtension(Build(EchClientHelloExtension.InnerPayload));

            byte[] hello = Build(_echConfig is not null ? EchClientHelloExtension.InnerPayload : _greaseEchExtension);

            if (_echConfig is not { } config)
                return _currentClientHello = hello;

            // ECH: what was built is the ClientHelloInner; what is sent is the ClientHelloOuter it is
            // encrypted into.
            _currentInner = hello;
            return _currentClientHello = BuildClientHelloOuter(config, shares, binderLength);
        }

        /// <summary>
        /// Early data is offered in the first ClientHello alone: after a HelloRetryRequest it is not
        /// permitted, and the extension has to go (RFC 8446 §4.1.2, §4.2.10). <c>false</c> before
        /// <see cref="Start"/>.
        /// </summary>
        public bool OffersEarlyData => _earlyDataOffered && !_hrrHandled;

        /// <summary>
        /// A GREASE encrypted_client_hello (§6.2.1): a random config_id, a cipher suite of those in
        /// common use - HKDF-SHA256 with AES-128-GCM or ChaCha20-Poly1305, drawn anew for every
        /// connection - an X25519 key for enc, as a real one would be, and a random payload as long as
        /// the sealed EncodedClientHelloInner of <paramref name="asInner"/> would be: padded as §6.1.3
        /// has it, plus the AEAD's tag.
        /// </summary>
        private static byte[] GreaseEchExtension(byte[] asInner)
        {
            byte[] encoded = EchCodec.EncodeInner(asInner, EchFromOuter, 0);
            var suite = new HpkeSymmetricCipherSuite(HpkeKdfId.HkdfSha256,
                                                     RandomNumberGenerator.GetInt32(2) == 0 ? HpkeAeadId.Aes128Gcm : HpkeAeadId.ChaCha20Poly1305);
            using IKeyExchange enc = KeyExchange.Create(NamedGroup.X25519);
            return EchClientHelloExtension.Outer(suite,
                                                 (byte)RandomNumberGenerator.GetInt32(256),
                                                 enc.PublicKey,
                                                 RandomNumberGenerator.GetBytes(encoded.Length + EchCodec.AeadTagLength));
        }

        /// <summary>
        /// The ClientHelloOuter (RFC 9849 §6.1.1) for the ClientHelloInner just built: the public
        /// name in server_name, the same key shares - which the inner takes from it - no raw public
        /// keys (a server that does not decrypt the inner is authenticated for the public name by its
        /// certificate), and the encrypted_client_hello whose payload is the sealed
        /// EncodedClientHelloInner, with this very hello as the AAD.
        /// <para>
        /// Where the inner offers a ticket, the outer carries a GREASE pre_shared_key (§6.1.2), so that
        /// the pre_shared_key in the answer of a server that takes the ticket does not look unasked
        /// for: a random identity as long as the ticket, a random age and a random binder as long as
        /// the inner's (<paramref name="innerBinderLength"/>, 0 for no ticket). The ticket itself never
        /// shows outside the inner. Where the inner offers early data, so does the outer (§6.1, rule
        /// 7): a server that goes on with the outer then knows to skip it.
        /// </para>
        /// </summary>
        private byte[] BuildClientHelloOuter(EchConfig config, IReadOnlyList<KeyShareEntry> shares, int innerBinderLength)
        {
            // Drawn once: a real identity is the same in both ClientHellos, the binder is not.
            if (innerBinderLength > 0)
                _greasePskIdentity ??= new PskIdentity(
                    RandomNumberGenerator.GetBytes(_resumptionTicket!.Identity.Length),
                    BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(4)));

            byte[] encoded = EchCodec.EncodeInner(_currentInner, EchFromOuter, config.MaximumNameLength);
            int payloadLength = encoded.Length + EchCodec.AeadTagLength;

            // §6.1.5: after a HelloRetryRequest the same context seals again, and enc is empty.
            byte[] enc = _hrrHandled ? [] : _echEnc;

            byte[] outer = ClientHello.Build(new ClientHelloOptions
            {
                Random = _outerRandom,
                ServerName = config.PublicName,
                CipherSuites = _cipherSuites,
                SupportedGroups = _supportedGroups,
                KeyShares = shares,
                QuicTransportParameters = _quicTransportParameters,
                PskIdentity = innerBinderLength > 0 ? _greasePskIdentity : null,
                PskBinderLength = innerBinderLength,
                ComputeBinder = _ => RandomNumberGenerator.GetBytes(innerBinderLength),
                OfferEarlyData = OffersEarlyData,
                EncryptedClientHello = EchClientHelloExtension.Outer(_echCipherSuite, config.ConfigId, enc, new byte[payloadLength]),
            });

            // The payload is zeros as yet, which is what the AAD wants in its place (§5.2).
            if (!ClientHelloLayout.TryReadMessage(outer, out ClientHelloLayout? layout))
                throw new InvalidOperationException("The ClientHelloOuter just built does not parse.");
            (int offset, int length) = EchCodec.PayloadPosition(layout!, payloadLength);
            byte[] aad = EchCodec.OuterAad(outer, offset, length);
            byte[] payload = _echSender!.Seal(encoded, aad);
            payload.CopyTo(outer, offset);
            return outer;
        }

        /// <summary>
        /// Whether the server's ServerHello confirms that it decrypted the ClientHelloInner (§6.1.4,
        /// §7.2): the last eight bytes of its random are the confirmation over the inner transcript.
        /// After a HelloRetryRequest that accepted ECH, a ServerHello that does not is
        /// illegal_parameter (§6.1.5).
        /// </summary>
        private void DecideEch(ReadOnlySpan<byte> serverHello, ServerHelloInfo sh)
        {
            byte[] withoutConfirmation = EchCodec.WithoutAcceptConfirmation(serverHello);
            ReadOnlySpan<byte> received = serverHello.Slice(EchCodec.AcceptConfirmationOffset, EchCodec.ConfirmationLength);
            ReadOnlySpan<byte> innerRandom = ClientHelloParser.ClientRandom(_clientHelloInner1);

            bool accepted;
            if (_helloRetryRequestAcceptedEch == true)
            {
                // The transcript is the inner one already: message_hash, HelloRetryRequest, inner 2.
                byte[] hash = _transcript!.HashWith(withoutConfirmation);
                if (!EchCodec.Confirms(EchCodec.Confirmation(_ks!, innerRandom, EchCodec.AcceptConfirmationLabel, hash), received))
                    throw new TlsHandshakeException(TlsAlert.IllegalParameter,
                                                    "The server accepted ECH in its HelloRetryRequest and not in its ServerHello.");
                accepted = true;
            }
            else
            {
                var ks = new KeySchedule(sh.CipherSuite);
                byte[] hash = ks.TranscriptHash([.. _clientHelloInner1, .. withoutConfirmation]);
                accepted = EchCodec.Confirms(EchCodec.Confirmation(ks, innerRandom, EchCodec.AcceptConfirmationLabel, hash), received);
                if (accepted)
                {
                    _clientHello1 = _clientHelloInner1;
                    _currentClientHello = _currentInner;
                }
            }
            EchStatus = accepted ? EchStatus.Accepted : EchStatus.Rejected;
        }

        /// <summary>
        /// Whether a HelloRetryRequest confirms that the server decrypted the ClientHelloInner
        /// (§6.1.4, §7.2.1): no encrypted_client_hello in it, it did not; one that is not eight bytes
        /// long is decode_error; else it did where the eight bytes are the confirmation over the
        /// message_hash of the first inner and the HelloRetryRequest with the eight bytes zeroed.
        /// </summary>
        private bool HelloRetryRequestAcceptsEch(ReadOnlySpan<byte> helloRetryRequest, ServerHelloInfo sh)
        {
            if (sh.EchConfirmation is not { } confirmation)
                return false;
            if (confirmation.Length != EchCodec.ConfirmationLength)
                throw new TlsHandshakeException(TlsAlert.DecodeError, "The encrypted_client_hello of the HelloRetryRequest is not eight bytes long.");

            byte[] zeroed = helloRetryRequest.ToArray();
            zeroed.AsSpan(sh.EchConfirmationOffset, EchCodec.ConfirmationLength).Clear();
            byte[] hash = _ks!.TranscriptHash([.. SyntheticMessageHash(_ks.TranscriptHash(_clientHelloInner1), _ks.HashLength), .. zeroed]);
            byte[] expected = EchCodec.Confirmation(_ks, ClientHelloParser.ClientRandom(_clientHelloInner1),
                                                    EchCodec.HelloRetryRequestConfirmationLabel, hash);
            return EchCodec.Confirms(expected, confirmation);
        }

        /// <summary>
        /// The synthetic message_hash message (RFC 8446 §4.4.1): type 0xFE ‖ 3-byte length ‖ hash.
        /// </summary>
        private static byte[] SyntheticMessageHash(byte[] hash, int hashLength)
        {
            byte[] message = new byte[4 + hashLength];
            message[0] = 0xFE; // message_hash
            message[3] = (byte)hashLength;
            hash.CopyTo(message, 4);
            return message;
        }

        /// <summary>
        /// EncryptedExtensions: the server's transport parameters, its word on 0-RTT, and the
        /// certificate types it chose (RFC 7250 §4.2) - which have to be among those offered.
        /// </summary>
        private void ProcessEncryptedExtensions(ReadOnlySpan<byte> encryptedExtensionsBody)
        {
            // The certificate types are negotiated once. A second EncryptedExtensions could otherwise
            // change what the entries of a Certificate already received are taken for.
            if (_encryptedExtensionsSeen)
                throw new TlsHandshakeException(TlsAlert.UnexpectedMessage, "A second EncryptedExtensions.");
            _encryptedExtensionsSeen = true;

            var reader = new BufferReader(encryptedExtensionsBody);
            if (!reader.TryReadUInt16(out ushort extensionsLength) || extensionsLength > reader.Remaining)
                return;
            while (reader.Remaining >= 4)
            {
                if (!reader.TryReadUInt16(out ushort type) ||
                    !reader.TryReadUInt16(out ushort length) ||
                    !reader.TryReadBytes(length, out ReadOnlySpan<byte> data))
                    return;
                if (type == (ushort)ExtensionType.QuicTransportParameters)
                    PeerQuicTransportParameters = data.ToArray();
                else if (type == (ushort)ExtensionType.EarlyData)
                    AcceptEarlyData();
                else if (type == (ushort)ExtensionType.ServerCertificateType)
                    ServerCertificateType = ChosenCertificateType(data, OfferedServerCertificateTypes, "server_certificate_type");
                else if (type == (ushort)ExtensionType.ClientCertificateType)
                    ClientCertificateType = ChosenCertificateType(data, OfferedClientCertificateTypes, "client_certificate_type");
                else if (type == (ushort)ExtensionType.EncryptedClientHello)
                    ProcessEchRetryConfigs(data);
            }
        }

        /// <summary>
        /// The server confirms 0-RTT (RFC 8446 §4.2.10). It can only where early data was offered in
        /// the ClientHello it answers - unsupported_extension otherwise - and only along with the
        /// ticket and its cipher suite: illegal_parameter otherwise. Taken for granted, early data the
        /// server never read would not be sent again.
        /// </summary>
        private void AcceptEarlyData()
        {
            if (!OffersEarlyData)
                throw new TlsHandshakeException(TlsAlert.UnsupportedExtension,
                                                "The server sent early_data, which was not offered.");
            if (!_pskAccepted || NegotiatedCipherSuite != _resumptionTicket!.CipherSuite)
                throw new TlsHandshakeException(TlsAlert.IllegalParameter,
                                                "The server accepted early data without the ticket and the cipher suite it belongs to.");
            EarlyDataAccepted = true;
        }

        /// <summary>
        /// The certificate types offered in the ClientHello the handshake runs on: none in a
        /// ClientHelloOuter, which offers X.509 alone.
        /// </summary>
        private IReadOnlyList<TLSCertificateType> OfferedServerCertificateTypes
            => EchStatus == EchStatus.Rejected ? [] : _offeredServerCertificateTypes;

        private IReadOnlyList<TLSCertificateType> OfferedClientCertificateTypes
            => EchStatus == EchStatus.Rejected ? [] : _offeredClientCertificateTypes;

        /// <summary>
        /// The encrypted_client_hello of EncryptedExtensions (§5): the retry_configs of a server that
        /// did not accept ECH, which has to be an ECHConfigList (§6.1.6: decode_error otherwise), and
        /// unsupported_extension from a server that did. After a GREASE extension it is checked as
        /// well, and then ignored: its retry_configs are not kept (§6.2.1). Where nothing was offered
        /// it is left alone, as other extensions the client did not ask for are.
        /// </summary>
        private void ProcessEchRetryConfigs(ReadOnlySpan<byte> data)
        {
            switch (EchStatus)
            {
                case EchStatus.Accepted:
                    throw new TlsHandshakeException(TlsAlert.UnsupportedExtension,
                                                    "The server accepted ECH and sent retry_configs all the same.");
                case EchStatus.Rejected:
                    if (!EchConfigList.TryParse(data, out List<EchConfig> configs))
                        throw new TlsHandshakeException(TlsAlert.DecodeError, "The retry_configs are not an ECHConfigList.");
                    _receivedEchRetryConfigs = configs;
                    break;
                case EchStatus.NotOffered when EchGreased:
                    if (!EchConfigList.TryParse(data, out _))
                        throw new TlsHandshakeException(TlsAlert.DecodeError, "The retry_configs are not an ECHConfigList.");
                    break;
            }
        }

        /// <summary>
        /// The certificate type the server chose (RFC 7250 §4.2: a single <c>CertificateType</c>).
        /// An extension that was not offered is answered with unsupported_extension (RFC 8446 §4.2), a
        /// type that was not among those offered with illegal_parameter: without this, a server could
        /// have a raw public key taken by a client that never asked for one.
        /// </summary>
        private static TLSCertificateType ChosenCertificateType(ReadOnlySpan<byte> data, IReadOnlyList<TLSCertificateType> offered, string extension)
        {
            if (offered.Count == 0)
                throw new TlsHandshakeException(TlsAlert.UnsupportedExtension,
                                                $"The server sent {extension}, which was not offered.");
            if (data.Length != 1)
                throw new TlsHandshakeException(TlsAlert.DecodeError, $"Invalid {extension} extension.");

            var chosen = (TLSCertificateType)data[0];
            if (!offered.Contains(chosen))
                throw new TlsHandshakeException(TlsAlert.IllegalParameter,
                                                $"The server chose the certificate type {data[0]} in {extension}, which was not offered.");
            return chosen;
        }

        private void VerifyServerFinished(HandshakeMessage finished)
        {
            byte[] expected = _ks!.FinishedVerifyData(HandshakeSecrets!.ServerHandshakeTrafficSecret, _transcript!.CurrentHash());
            ServerFinishedValid = CryptographicOperations.FixedTimeEquals(expected, finished.Body.Span);
        }

        private void GenerateClientFinishedAndAppKeys()
        {
            byte[] transcriptThroughServerFinished = _transcript!.CurrentHash();
            // The application secrets are anchored at the server Finished (RFC 8446 §7.1) and do NOT move
            // when client authentication adds messages after it.
            ApplicationSecrets = _ks!.DeriveApplicationSecrets(HandshakeSecrets!.HandshakeSecret, transcriptThroughServerFinished);
            // exporter_master_secret (RFC 8446 §7.1) over CH…server Finished — for §7.5 keying-material exports.
            _exporterMasterSecret = _ks.ExporterMasterSecret(ApplicationSecrets.MasterSecret, transcriptThroughServerFinished);
            LogApplicationSecrets();

            if (_certificateRequested)
                SendClientAuthentication();

            // §4.4: Finished is a MAC over Transcript-Hash(Handshake Context, Certificate,
            // CertificateVerify) — the current hash, which the two messages above have just extended.
            byte[] verifyData = _ks.FinishedVerifyData(HandshakeSecrets.ClientHandshakeTrafficSecret, _transcript.CurrentHash());
            byte[] clientFinished = Finished.BuildMessage(verifyData);
            _outgoing.Enqueue((EncryptionLevel.Handshake, clientFinished));
            _transcript.Append(clientFinished);

            // resumption_master_secret (RFC 8446 §7.1) over CH…client Finished – the basis of the
            // resumption PSKs issued later via NewSessionTicket.
            _resumptionMasterSecret = _ks.ResumptionMasterSecret(
                ApplicationSecrets.MasterSecret, _transcript.CurrentHash());
            _state = State.Complete;
        }

        /// <summary>
        /// Answers a CertificateRequest (RFC 8446 §4.4.2/§4.4.3). Without a configured credential the
        /// answer is an EMPTY Certificate — the legal way to decline (§4.4.2.4) — and no CertificateVerify
        /// follows it, since there is no key to prove possession of. The server then decides whether to
        /// continue.
        /// </summary>
        private void SendClientAuthentication()
        {
            // Our key as it was negotiated: raw (RFC 7250), or in its certificate. A key that is shown
            // raw alone is not shown to a server that chose X.509: the answer is the empty Certificate
            // then, as without a key.
            ServerCertificate? credential =
                _clientCertificate is { RawPublicKeys: RawPublicKeyMode.Require } &&
                ClientCertificateType != TLSCertificateType.RawPublicKey
                    ? null
                    : _clientCertificate;

            byte[] certificate = ClientCertificateType == TLSCertificateType.RawPublicKey
                ? CertificateMessage.BuildRawPublicKey(
                      credential is null ? ReadOnlySpan<byte>.Empty : credential.SubjectPublicKeyInfo,
                      _certificateRequestContext)
                : CertificateMessage.Build(
                      credential is null ? ReadOnlySpan<byte>.Empty : credential.Der,
                      credential?.IntermediatesDer ?? [],
                      _certificateRequestContext);
            _outgoing.Enqueue((EncryptionLevel.Handshake, certificate));
            _transcript!.Append(certificate);

            if (credential is null)
                return;

            // Signed over the transcript INCLUDING our Certificate, with the client context string —
            // "TLS 1.3, client CertificateVerify" is what keeps this signature from being replayable as
            // a server's (§4.4.3).
            byte[] content = CertificateVerify.BuildSignatureContent(
                CertificateVerify.ClientContext, _transcript.CurrentHash());
            byte[] signature = credential.SignCertificateVerify(content);

            var w = new BufferWriter(signature.Length + 16);
            try
            {
                w.WriteByte((byte)HandshakeType.CertificateVerify);
                int bodyLen = TlsWriter.BeginVector(ref w, 3);
                w.WriteUInt16((ushort)credential.SignatureScheme);
                int sigLen = TlsWriter.BeginVector(ref w, 2);
                w.WriteBytes(signature);
                TlsWriter.EndVector(ref w, sigLen, 2);
                TlsWriter.EndVector(ref w, bodyLen, 3);

                byte[] certificateVerify = w.WrittenSpan.ToArray();
                _outgoing.Enqueue((EncryptionLevel.Handshake, certificateVerify));
                _transcript.Append(certificateVerify);
            }
            finally { w.Dispose(); }

            ClientCertificateSent = true;
        }

        private void ProcessNewSessionTicket(HandshakeMessage message)
        {
            if (_resumptionMasterSecret is null || _ks is null || NegotiatedCipherSuite is not { } suite)
                return; // invalid before handshake completion
            if (!Messages.NewSessionTicket.TryParse(message.Body.Span, out NewSessionTicketInfo? info) || info is null)
                return;

            byte[] psk = _ks.ResumptionPsk(_resumptionMasterSecret, info.Nonce);
            _newSessionTickets.Add(new ResumptionTicket(
                psk, info.Ticket, info.AgeAdd, suite, _serverName,
                info.LifetimeSeconds, info.MaxEarlyDataSize, PeerQuicTransportParameters ?? [],
                receivedAt: _timeProvider.GetUtcNow(),
                serverKeyPin: ServerKeyPin));
        }

        public void Dispose()
        {
            foreach (IKeyExchange kex in _keyExchanges.Values)
                kex.Dispose();
            _transcript?.Dispose();
            ServerCertificate?.Dispose();
            _echSender?.Dispose();
            _echPublicKey?.Dispose();
        }
    }

}
